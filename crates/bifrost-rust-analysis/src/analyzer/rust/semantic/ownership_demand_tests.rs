use super::*;
use crate::analyzer::i_analyzer::{AnalyzerQueryScope, capture_query_reads};
use crate::analyzer::rust::test_support::{certified_analyzer, project};
use crate::analyzer::semantic::service::CandidateProcedureSide;
use crate::analyzer::semantic_model::{
    CatalogCoordinate, CatalogPackSourceKind, CompilerOptions, SemanticModelActivationEvidence,
    SourceFormat, compile_source, test_snapshot_from_compiled_pack,
};
use brokk_bifrost_analysis::analyzer::semantic_model::{
    SemanticModelActivationRead, SemanticModelOverlayStatus,
};
use brokk_bifrost_core::path_normalization::NormalizePath;
use brokk_bifrost_test_macros::hardwon;
use std::sync::Arc;

const SOURCE: &str = r#"fn subject() {
    println!("{}", { struct X; 1 });
    let p = std::alloc::alloc(layout);
    std::alloc::dealloc(p, layout);
}"#;

fn snapshot(revision: &str) -> Arc<crate::analyzer::semantic_model::ActiveSemanticModelSnapshot> {
    let pack = serde_json::json!({
        "schema_version": 2, "pack_id": "bifrost.rust-stdlib", "version": "1.100.0-nightly",
        "producer": {"name":"test-only", "version":"1.0.0"},
        "language":"rust", "ecosystem":"cargo",
        "compatibility":{"bifrost":"*", "toolchains":[{"name":"rust", "requirement":"=1.100.0-nightly"}]},
        "provenance":{"source":"test-only ownership macro audit", "revision":revision},
        "license":"NOASSERTION", "completeness":"complete",
        "safety":{"generated_code_only":false, "review_required":false},
        "shards":[{"id":"main", "activation":[{"package":{"name":"app"}}], "payload":{
            "kind":"declaration_facts", "types":[{
                "id":"std.marker", "name":"std.Marker", "type_kind":"struct", "visibility":"public",
                "locator":{"kind":"artifact", "path":"fixture.json", "symbol":"std.Marker"}
            }], "members":[], "relations":[]
        }}]
    });
    let compiled = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&pack).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    test_snapshot_from_compiled_pack(
        compiled,
        SemanticModelActivationEvidence {
            authored_block: None,
            language: "rust".into(),
            ecosystem: "cargo".into(),
            package: Some(CatalogCoordinate {
                name: "app".into(),
                version: Some(semver::Version::new(0, 1, 0)),
            }),
            module: None,
            toolchain: Some(CatalogCoordinate {
                name: "rust".into(),
                version: Some(semver::Version::parse("1.100.0-nightly").unwrap()),
            }),
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        },
        CatalogPackSourceKind::EphemeralWorkspace,
    )
}

fn fixture(
    source: &str,
) -> (
    tempfile::TempDir,
    crate::analyzer::workspace::WorkspaceAnalyzer,
) {
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        ),
        ("src/lib.rs", source),
    ]);
    // Analyzers canonicalize their root (macOS `/private/var`, Windows long names).
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    (temp, workspace)
}

fn materialize(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
) -> crate::analyzer::semantic::ProcedureHandle {
    materialize_path(workspace, "src/lib.rs")
}

fn materialize_path(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    path: &str,
) -> crate::analyzer::semantic::ProcedureHandle {
    let file = ProjectFile::new(workspace.analyzer().project().root().to_path_buf(), path);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(&file, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap()
        .available_value()
        .unwrap()
        .clone();
    let id = artifact
        .procedures()
        .iter()
        .find(|procedure| procedure.locator().declaration().last_segment_name() == Some("subject"))
        .unwrap()
        .id();
    artifact.procedure_handle(id).unwrap()
}

fn forged_ownership_handle(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    base: &crate::analyzer::semantic::ProcedureHandle,
) -> crate::analyzer::semantic::ProcedureHandle {
    let prepared = super::semantic_lowering_tests::prepare_fixture(SOURCE);
    let file = ProjectFile::new(
        workspace.analyzer().project().root().to_path_buf(),
        "src/lib.rs",
    );
    let SemanticOutcome::Complete { value: parts, .. } = lower_rust_file(
        &file,
        &prepared,
        &SemanticBudget::default(),
        &CancellationToken::default(),
        &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
        lower_lexical_procedure,
    )
    .unwrap() else {
        panic!("forged fixture is structurally valid");
    };
    let artifact = Arc::new(
        crate::analyzer::semantic::SemanticArtifact::try_new(
            base.artifact().key().clone(),
            base.artifact().capabilities().clone(),
            parts,
        )
        .unwrap(),
    );
    artifact.candidate_alternate_handle(base.id()).unwrap()
}

#[test]
#[hardwon("#11532: speculative println alternates exhausted ordinary native procedure budgets")]
fn ordinary_println_keeps_native_budget_profile() {
    let prepared =
        super::semantic_lowering_tests::prepare_fixture("fn subject() { println!(\"hello\"); }");
    let file = ProjectFile::new(std::env::temp_dir(), "capture.rs");
    let cancellation = CancellationToken::default();
    let native = RustSemanticLowerer
        .lower(
            &file,
            &prepared,
            &SemanticBudget::default(),
            &cancellation,
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
        )
        .unwrap();
    let parts = native.available_value().unwrap();
    assert!(parts[0].candidate_macro_alternate_parts().is_none());
    let mut limits = SemanticBudget::default().limits();
    limits.program_points = parts[0].points.len();
    let budget = SemanticBudget::new(limits).unwrap();
    let bounded = RustSemanticLowerer
        .lower(
            &file,
            &prepared,
            &budget,
            &cancellation,
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
        )
        .unwrap();
    assert!(matches!(bounded, SemanticOutcome::Complete { .. }));
    assert_eq!(budget.refusal_count(), 0);
    assert!(
        bounded.available_value().unwrap()[0]
            .candidate_macro_alternate_parts()
            .is_none()
    );
    // For this ordinary macro there are no executable candidates on master:
    // its published representation is exactly the unguarded base pass.
    let reference = lower_rust_file(
        &file,
        &prepared,
        &SemanticBudget::default(),
        &cancellation,
        &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
        |prepared, inputs, spec, budget, cancellation| {
            let mut candidates = LoweredCandidates::default();
            let result = lower_procedure_with_macro_pass(
                prepared,
                inputs,
                spec,
                budget,
                cancellation,
                RustMacroPass::Base,
                &mut candidates,
                None,
            );
            assert!(candidates.calls.is_empty());
            result
        },
    )
    .unwrap();
    assert_eq!(native.work(), reference.work());
    let SemanticOutcome::Complete {
        value: native_parts,
        ..
    } = native
    else {
        panic!("native complete");
    };
    let SemanticOutcome::Complete {
        value: reference_parts,
        ..
    } = reference
    else {
        panic!("base reference complete");
    };
    let key = crate::analyzer::semantic::service::semantic_artifact_key_from_content(
        &file,
        brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(Language::Rust),
        crate::analyzer::semantic::ContentIdentity::hash_bytes(prepared.source().as_bytes()),
        None,
        RustSemanticLowerer.identity(),
    )
    .unwrap();
    let native = crate::analyzer::semantic::SemanticArtifact::try_new(
        key.clone(),
        RustSemanticLowerer.capabilities(),
        native_parts,
    )
    .unwrap();
    let reference = crate::analyzer::semantic::SemanticArtifact::try_new(
        key,
        RustSemanticLowerer.capabilities(),
        reference_parts,
    )
    .unwrap();
    assert_eq!(native.key(), reference.key());
    assert_eq!(native.materialization_id(), reference.materialization_id());
    assert_eq!(
        native.procedures()[0].parts_materialization_id(),
        reference.procedures()[0].parts_materialization_id()
    );
}

#[test]
#[hardwon("#11532: ownership refinements must not change ordinary executable selections")]
fn ownership_demand_isolated_from_native_and_executable_views() {
    use crate::analyzer::semantic::service::CandidateProcedureOutcome;
    let (_temp, workspace) = fixture(SOURCE);
    let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
        workspace.analyzer(),
        SemanticModelActivationRead::for_test(
            Some(snapshot(
                brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
            )),
            SemanticModelOverlayStatus::Ready,
        ),
    );
    let base = materialize(&workspace);
    assert!(base.semantics().candidate_macro_alternate().is_none());
    assert!(base.semantics().pointer_origins().is_empty());
    let native_identity = base.semantics().parts_materialization_id();
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let mut request = SemanticRequest::new(&mut budget, &cancellation);
    let ordinary = workspace
        .selected_procedure_handle(&base, &mut request)
        .unwrap();
    assert_eq!(
        ordinary
            .available_value()
            .unwrap()
            .handle
            .semantics()
            .parts_materialization_id(),
        native_identity
    );
    let CandidateProcedureOutcome::Selected(before) = workspace
        .selected_procedure_and_flows(&base, &mut request)
        .unwrap()
    else {
        panic!("ordinary flows available");
    };
    let before_flows = format!("{:?}", before.flows);
    let (guarded, reads) = capture_query_reads(workspace.analyzer(), || {
        workspace
            .ownership_procedure_handle(&base, &mut request)
            .unwrap()
    });
    let guarded = guarded
        .available_value()
        .expect("audited ownership interpretation");
    assert_eq!(guarded.side, CandidateProcedureSide::Alternate);
    assert!(!guarded.handle.semantics().pointer_origins().is_empty());
    assert!(
        !guarded
            .handle
            .semantics()
            .pointer_invalidations()
            .is_empty()
    );
    assert!(
        reads
            .keys()
            .iter()
            .any(|key| matches!(key, crate::analyzer::ReadKey::Models(_)))
    );
    let (hit, hit_reads) = capture_query_reads(workspace.analyzer(), || {
        workspace
            .ownership_procedure_handle(&base, &mut request)
            .unwrap()
    });
    assert!(
        Arc::ptr_eq(
            guarded.handle.artifact(),
            hit.available_value().unwrap().handle.artifact()
        ),
        "completed ownership admission is request-memoized"
    );
    assert!(
        hit_reads
            .keys()
            .iter()
            .any(|key| matches!(key, crate::analyzer::ReadKey::Models(_))),
        "memo hits replay the audit read"
    );
    let (replayed, replay_reads) = capture_query_reads(workspace.analyzer(), || {
        workspace
            .replay_ownership_procedure_handle(&guarded.handle, &mut request)
            .unwrap()
    });
    assert_eq!(
        replayed.available_value().unwrap().as_ref().unwrap(),
        &guarded.handle
    );
    assert!(
        replay_reads
            .keys()
            .iter()
            .any(|key| matches!(key, crate::analyzer::ReadKey::Models(_)))
    );
    let base_replay = workspace
        .replay_ownership_procedure_handle(&base, &mut request)
        .unwrap();
    assert!(
        matches!(base_replay, SemanticOutcome::Complete { value: None, .. }),
        "transport never upgrades base"
    );
    let forged = forged_ownership_handle(&workspace, &base);
    assert_eq!(forged.durable_key(), guarded.handle.durable_key());
    assert_ne!(forged, guarded.handle);
    let forged_replay = workspace
        .replay_ownership_procedure_handle(&forged, &mut request)
        .unwrap();
    assert!(
        matches!(forged_replay, SemanticOutcome::Complete { value: None, .. }),
        "matching keys do not authorize a forged materialization"
    );
    let untrusted = workspace
        .selected_procedure_handle(&forged, &mut request)
        .unwrap();
    assert_eq!(
        untrusted.available_value().unwrap().side,
        CandidateProcedureSide::Base
    );
    let cancelled = CancellationToken::default();
    cancelled.cancel();
    let mut cancelled_budget = SemanticBudget::default();
    let cancelled_replay = workspace
        .replay_ownership_procedure_handle(
            &guarded.handle,
            &mut SemanticRequest::new(&mut cancelled_budget, &cancelled),
        )
        .unwrap();
    assert!(matches!(
        cancelled_replay,
        SemanticOutcome::Unknown { partial: None, .. }
    ));
    let mut limits = SemanticBudget::default().limits();
    limits.program_points = 1;
    let mut tiny_replay = SemanticBudget::new(limits).unwrap();
    let stopped_replay = workspace
        .replay_ownership_procedure_handle(
            &guarded.handle,
            &mut SemanticRequest::new(&mut tiny_replay, &cancellation),
        )
        .unwrap();
    assert!(matches!(
        stopped_replay,
        SemanticOutcome::Unknown { partial: None, .. }
    ));
    let after = workspace
        .selected_procedure_handle(&base, &mut request)
        .unwrap();
    assert_eq!(
        after.available_value().unwrap().side,
        CandidateProcedureSide::Base
    );
    assert_eq!(
        after
            .available_value()
            .unwrap()
            .handle
            .semantics()
            .parts_materialization_id(),
        native_identity
    );
    let CandidateProcedureOutcome::Selected(after) = workspace
        .selected_procedure_and_flows(&base, &mut request)
        .unwrap()
    else {
        panic!("ordinary flows remain available");
    };
    assert_eq!(format!("{:?}", after.flows), before_flows);
    assert_eq!(base.semantics().parts_materialization_id(), native_identity);
}

#[test]
#[hardwon("#11532: stopped ownership acquisitions must not hide higher-budget refinements")]
fn ownership_budget_and_cancellation_stops_are_not_cached() {
    let (_temp, workspace) = fixture(SOURCE);
    let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
        workspace.analyzer(),
        SemanticModelActivationRead::for_test(
            Some(snapshot(
                brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
            )),
            SemanticModelOverlayStatus::Ready,
        ),
    );
    let base = materialize(&workspace);
    let cancellation = CancellationToken::default();
    let mut limits = SemanticBudget::default().limits();
    limits.program_points = base.semantics().points().len();
    let mut tiny = SemanticBudget::new(limits).unwrap();
    let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let low = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut tiny, &cancellation))
        .unwrap();
    assert!(matches!(
        low,
        SemanticOutcome::Unknown { partial: None, .. }
    ));
    assert_eq!(
        tiny.refusal_count(),
        0,
        "refinement must not poison base analysis"
    );
    assert!(
        omissions
            .captured_read_incompleteness()
            .iter()
            .any(|reason| {
                matches!(
                    reason.base_cause(),
                    crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped {
                        stop:
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                                _
                            ),
                        ..
                    }
                )
            })
    );
    drop(omissions);
    let cancelled = CancellationToken::default();
    cancelled.cancel();
    let mut budget = SemanticBudget::default();
    let stop = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut budget, &cancelled))
        .unwrap();
    assert!(matches!(
        stop,
        SemanticOutcome::Unknown { partial: None, .. }
    ));
    let forged = forged_ownership_handle(&workspace, &base);
    let unadmitted = workspace
        .replay_ownership_procedure_handle(
            &forged,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap();
    assert!(
        matches!(unadmitted, SemanticOutcome::Complete { value: None, .. }),
        "stopped acquisitions created no replay authority"
    );
    let mut high = SemanticBudget::default();
    let result = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut high, &cancellation))
        .unwrap();
    assert!(
        !result
            .available_value()
            .expect("higher-budget rerun completes")
            .handle
            .semantics()
            .pointer_origins()
            .is_empty()
    );
    assert!(base.semantics().candidate_macro_alternate().is_none());
}

#[test]
#[hardwon("#11532: ownership lexical proofs require exact selected audit and unshadowed macros")]
fn ownership_demand_refuses_missing_audit_and_shadowed_macro() {
    for (source, revision) in [
        (SOURCE.to_owned(), "other-revision"),
        (
            format!("macro_rules! println {{ ($($t:tt)*) => {{ struct Generated; }} }} {SOURCE}"),
            brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
        ),
    ] {
        let (_temp, workspace) = fixture(&source);
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            SemanticModelActivationRead::for_test(
                Some(snapshot(revision)),
                SemanticModelOverlayStatus::Ready,
            ),
        );
        let base = materialize(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let result = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert!(matches!(
            result,
            SemanticOutcome::Unknown { partial: None, .. }
        ));
    }
}

fn legacy_acquire(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    base: &crate::analyzer::semantic::ProcedureHandle,
    budget: &mut SemanticBudget,
) -> SemanticOutcome<Option<crate::analyzer::semantic::service::SelectedProcedureHandle>> {
    let cancellation = CancellationToken::default();
    if let Err(exceeded) = budget.charge_complete_artifact(base.artifact()) {
        return SemanticOutcome::ExceededBudget {
            partial: None,
            exceeded,
            work: SemanticWork::default(),
        };
    }
    let _ = workspace
        .selected_procedure_handle(base, &mut SemanticRequest::new(budget, &cancellation))
        .unwrap();
    let mut proof = budget.unit_ledger();
    if let Err(exceeded) = proof.admit(budget.resident()) {
        return SemanticOutcome::ExceededBudget {
            partial: None,
            exceeded,
            work: SemanticWork::default(),
        };
    }
    let inherited = proof.performed();
    let result = legacy_ownership_procedure_interpretation(
        workspace,
        base,
        &mut SemanticRequest::new(&mut proof, &cancellation),
    )
    .unwrap();
    budget.charge_work(proof.performed().saturating_sub(inherited));
    if let Some(Some(selected)) = result.available_value()
        && let Err(exceeded) = budget.charge_complete_artifact(selected.handle.artifact())
    {
        return SemanticOutcome::ExceededBudget {
            partial: None,
            exceeded,
            work: SemanticWork::default(),
        };
    }
    result
}

#[test]
#[hardwon("#11532: per-procedure ownership demands rebuilt and retained a whole file each")]
fn ownership_shared_file_matches_558_per_consumer_and_demand_order() {
    let source = (0..12).map(|index| format!("fn {}() {{ println!(\"hello\"); let p = std::alloc::alloc(layout); std::alloc::dealloc(p, layout); }}\n", if index == 0 {"subject".to_owned()} else {format!("subject{index}")})).collect::<String>();
    let (_temp, workspace) = fixture(&source);
    let cancellation = CancellationToken::default();
    let active = SemanticModelActivationRead::for_test(
        Some(snapshot(
            brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
        )),
        SemanticModelOverlayStatus::Ready,
    );
    let bases = {
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            active.clone(),
        );
        let first = materialize(&workspace);
        first
            .artifact()
            .procedures()
            .iter()
            .map(|procedure| first.artifact().procedure_handle(procedure.id()).unwrap())
            .collect::<Vec<_>>()
    };
    let mut expected = Vec::new();
    for base in &bases {
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            active.clone(),
        );
        let mut budget = SemanticBudget::default();
        let result = legacy_acquire(&workspace, base, &mut budget);
        let selected = result.available_value().unwrap().as_ref().unwrap();
        expected.push((
            budget.performed(),
            selected.handle.artifact().materialization_id(),
            selected.handle.artifact().work(),
            format!("{:?}", selected.handle.semantics().pointer_origins()),
        ));
    }
    for order in [
        (0..bases.len()).collect::<Vec<_>>(),
        (0..bases.len()).rev().collect(),
    ] {
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            active.clone(),
        );
        let mut shared = None;
        for index in order {
            let mut budget = SemanticBudget::default();
            let result = workspace
                .ownership_procedure_handle(
                    &bases[index],
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            let selected = result.available_value().expect("guarded demand completed");
            assert_eq!(
                budget.performed(),
                expected[index].0,
                "558 work for target{index}"
            );
            assert_eq!(
                selected.handle.artifact().materialization_id(),
                expected[index].1
            );
            assert_eq!(selected.handle.artifact().work(), expected[index].2);
            assert_eq!(
                format!("{:?}", selected.handle.semantics().pointer_origins()),
                expected[index].3
            );
            let backing = selected
                .handle
                .artifact()
                .shared_ownership_base()
                .expect("shared native base");
            if let Some(previous) = &shared {
                assert!(Arc::ptr_eq(previous, backing));
            } else {
                shared = Some(backing.clone());
            }
            assert!(
                backing
                    .procedures()
                    .iter()
                    .all(|procedure| procedure.candidate_macro_alternate().is_none())
            );
            assert_eq!(
                selected
                    .handle
                    .artifact()
                    .procedures()
                    .iter()
                    .filter(|procedure| procedure.candidate_macro_alternate().is_some())
                    .count(),
                1,
                "only demanded target has an alternate"
            );
            assert!(
                crate::analyzer::semantic::service::semantic_artifact_retained_bytes(
                    selected.handle.artifact()
                ) < crate::analyzer::semantic::service::semantic_artifact_retained_bytes(backing),
                "view owns only target storage"
            );
        }
    }
}

#[test]
#[hardwon("#11532: cached ownership bases must not change low-budget answers or charges")]
fn ownership_shared_file_budget_replay_matches_558() {
    let source = SOURCE.to_owned()
        + "\nfn other() { println!(\"other\"); let p=std::alloc::alloc(layout); std::alloc::dealloc(p, layout); }";
    let (_temp, workspace) = fixture(&source);
    let cancellation = CancellationToken::default();
    let active = SemanticModelActivationRead::for_test(
        Some(snapshot(
            brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
        )),
        SemanticModelOverlayStatus::Ready,
    );
    let (base, other) = {
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            active.clone(),
        );
        let base = materialize(&workspace);
        let other = base
            .artifact()
            .procedures()
            .iter()
            .find(|procedure| {
                procedure.locator().declaration().last_segment_name() == Some("other")
            })
            .unwrap()
            .id();
        let other = base.artifact().procedure_handle(other).unwrap();
        (base, other)
    };
    let points = base.artifact().work().program_points;
    for cap in points..=points * 3 {
        let mut limits = SemanticBudget::default().limits();
        limits.program_points = cap;
        let (legacy_complete, legacy_work) = {
            let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
                workspace.analyzer(),
                active.clone(),
            );
            let mut budget = SemanticBudget::new(limits).unwrap();
            let result = legacy_acquire(&workspace, &base, &mut budget);
            (
                matches!(result, SemanticOutcome::Complete { value: Some(_), .. }),
                budget.performed(),
            )
        };
        for warm_first in [false, true] {
            let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
                workspace.analyzer(),
                active.clone(),
            );
            if warm_first {
                let mut high = SemanticBudget::default();
                assert!(
                    workspace
                        .ownership_procedure_handle(
                            &other,
                            &mut SemanticRequest::new(&mut high, &cancellation)
                        )
                        .unwrap()
                        .available_value()
                        .is_some()
                );
            }
            let mut budget = SemanticBudget::new(limits).unwrap();
            let result = workspace
                .ownership_procedure_handle(
                    &base,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            assert_eq!(
                result.available_value().is_some(),
                legacy_complete,
                "cap={cap} warm={warm_first}"
            );
            assert_eq!(
                budget.performed(),
                legacy_work,
                "cap={cap} warm={warm_first} work"
            );
            let mut high = SemanticBudget::default();
            assert!(
                workspace
                    .ownership_procedure_handle(
                        &base,
                        &mut SemanticRequest::new(&mut high, &cancellation)
                    )
                    .unwrap()
                    .available_value()
                    .is_some(),
                "retry after cap={cap}"
            );
        }
    }
}

#[test]
#[hardwon(
    "#11532: shared ownership preparation must isolate shadowed targets and nested outer guards"
)]
fn ownership_shared_base_keeps_shadowed_and_nested_procedures_isolated() {
    let source = r#"fn subject() {
        macro_rules! println { ($($args:tt)*) => { struct Introduced; } }
        println!("shadowed");
        let p = std::alloc::alloc(layout);
        std::alloc::dealloc(p, layout);
    }
    fn other() {
        println!("standard");
        let p = std::alloc::alloc(layout);
        std::alloc::dealloc(p, layout);
    }"#;
    let (_temp, workspace) = fixture(source);
    let active = SemanticModelActivationRead::for_test(
        Some(snapshot(
            brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
        )),
        SemanticModelOverlayStatus::Ready,
    );
    let cancellation = CancellationToken::default();
    for shadow_first in [true, false] {
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            active.clone(),
        );
        let base = materialize(&workspace);
        let other = base
            .artifact()
            .procedures()
            .iter()
            .find(|procedure| {
                procedure.locator().declaration().last_segment_name() == Some("other")
            })
            .unwrap()
            .id();
        let other = base.artifact().procedure_handle(other).unwrap();
        for (handle, admitted) in if shadow_first {
            [(&base, false), (&other, true)]
        } else {
            [(&other, true), (&base, false)]
        } {
            let mut budget = SemanticBudget::default();
            let result = workspace
                .ownership_procedure_handle(
                    handle,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            assert_eq!(result.available_value().is_some(), admitted);
            if let Some(selected) = result.available_value() {
                assert!(!selected.handle.semantics().pointer_origins().is_empty());
            }
        }
    }
    let nested = r#"fn subject() {
        println!("outer");
        fn inner() {
            let p = std::alloc::alloc(layout);
            std::alloc::dealloc(p, layout);
        }
    }"#;
    let (_nested_temp, nested_workspace) = fixture(nested);
    let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
        nested_workspace.analyzer(),
        active.clone(),
    );
    let base = materialize(&nested_workspace);
    let inner = base
        .artifact()
        .procedures()
        .iter()
        .find(|procedure| procedure.locator().declaration().last_segment_name() == Some("inner"))
        .unwrap()
        .id();
    let mut budget = SemanticBudget::default();
    assert!(
        nested_workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation)
            )
            .unwrap()
            .available_value()
            .is_some()
    );
    let mut budget = SemanticBudget::default();
    let result = nested_workspace
        .ownership_procedure_handle(
            &base.artifact().procedure_handle(inner).unwrap(),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap();
    let inner = result
        .available_value()
        .expect("base inner remains available");
    assert!(!inner.handle.is_candidate_alternate());
    assert!(
        inner.handle.semantics().pointer_origins().is_empty(),
        "outer guard must not close nested lexical selection"
    );
}

#[test]
#[hardwon("#11532: concurrent ownership targets must share one cold base allocation")]
fn ownership_shared_base_is_single_flight_across_targets() {
    let source = SOURCE.to_owned()
        + "\nfn other() { println!(\"other\"); let p=std::alloc::alloc(layout); std::alloc::dealloc(p, layout); }";
    let (_temp, workspace) = fixture(&source);
    let active = SemanticModelActivationRead::for_test(
        Some(snapshot(
            brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
        )),
        SemanticModelOverlayStatus::Ready,
    );
    let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
        workspace.analyzer(),
        active.clone(),
    );
    let first = materialize(&workspace);
    let handles = first
        .artifact()
        .procedures()
        .iter()
        .map(|procedure| first.artifact().procedure_handle(procedure.id()).unwrap())
        .collect::<Vec<_>>();
    let carried = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
    let barrier = std::sync::Barrier::new(handles.len());
    let selected = std::thread::scope(|scope| {
        let joins = handles
            .iter()
            .map(|handle| {
                let carried = carried.clone();
                let active = active.clone();
                let workspace = &workspace;
                let barrier = &barrier;
                scope.spawn(move || {
                    carried.run(|| {
                        // Model overrides are deliberately thread-owned; the
                        // carried request domain still shares its file memo.
                        let _models = AnalyzerQueryScope::with_semantic_model_activation_read(
                            workspace.analyzer(),
                            active.clone(),
                        );
                        barrier.wait();
                        let cancellation = CancellationToken::default();
                        let mut budget = SemanticBudget::default();
                        workspace
                            .ownership_procedure_handle(
                                handle,
                                &mut SemanticRequest::new(&mut budget, &cancellation),
                            )
                            .unwrap()
                            .available_value()
                            .unwrap()
                            .clone()
                    })
                })
            })
            .collect::<Vec<_>>();
        joins
            .into_iter()
            .map(|join| join.join().unwrap())
            .collect::<Vec<_>>()
    });
    for target in &selected[1..] {
        assert!(Arc::ptr_eq(
            selected[0]
                .handle
                .artifact()
                .shared_ownership_base()
                .unwrap(),
            target.handle.artifact().shared_ownership_base().unwrap()
        ));
    }
}

#[test]
#[hardwon("#9440: concurrent stored artifact waiters decoded before single-flight admission")]
fn stored_artifact_flight_hydrates_only_the_leader() {
    use brokk_bifrost_analysis::analyzer::semantic::service::{
        CompleteSemanticArtifactCache, materialize_with_lowerer,
        on_before_stored_semantic_hydration,
    };
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    let (_temp, workspace) = fixture(SOURCE);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let stored = materialize(&workspace);
    drop(stored);
    let rust = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        crate::analyzer::rust::RustAnalyzer,
    >(workspace.analyzer())
    .unwrap();
    let file = ProjectFile::new(
        workspace.analyzer().project().root().to_path_buf(),
        "src/lib.rs",
    );
    let cache = CompleteSemanticArtifactCache::new(64 * 1024 * 1024);
    let waiter_memory = ExecutionMemoryBudget::new(64 * 1024 * 1024, None);
    let cancelled_memory = ExecutionMemoryBudget::new(0, None);
    let cancelled = CancellationToken::default();
    let waiter_hydrations = Arc::new(AtomicUsize::new(0));
    let carried = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let leader = scope.spawn(|| {
            carried.clone().run(|| {
                on_before_stored_semantic_hydration(move || {
                    ready_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                });
                let mut budget = SemanticBudget::default();
                let cancellation = CancellationToken::default();
                materialize_with_lowerer(
                    &rust.inner,
                    &cache,
                    &RustSemanticLowerer,
                    &file,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
            })
        });
        ready_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("leader reaches stored hydration");
        let waiter = scope.spawn(|| {
            carried.clone().run(|| {
                let count = Arc::clone(&waiter_hydrations);
                on_before_stored_semantic_hydration(move || {
                    count.fetch_add(1, Ordering::SeqCst);
                });
                let mut budget =
                    SemanticBudget::default().with_execution_memory(Arc::clone(&waiter_memory));
                let cancellation = CancellationToken::default();
                materialize_with_lowerer(
                    &rust.inner,
                    &cache,
                    &RustSemanticLowerer,
                    &file,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
            })
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        while cache.waiting_count() == 0 && Instant::now() < deadline {
            std::thread::yield_now();
        }
        let waited = cache.waiting_count() > 0;
        let cancelled_waiter = scope.spawn(|| {
            carried.clone().run(|| {
                let count = Arc::clone(&waiter_hydrations);
                on_before_stored_semantic_hydration(move || {
                    count.fetch_add(1, Ordering::SeqCst);
                });
                let mut budget =
                    SemanticBudget::default().with_execution_memory(Arc::clone(&cancelled_memory));
                materialize_with_lowerer(
                    &rust.inner,
                    &cache,
                    &RustSemanticLowerer,
                    &file,
                    &mut SemanticRequest::new(&mut budget, &cancelled),
                )
                .unwrap()
            })
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        while cache.waiting_count() < 2 && Instant::now() < deadline {
            std::thread::yield_now();
        }
        let cancelled_waited = cache.waiting_count() >= 2;
        cancelled.cancel();
        let live = waiter_memory.local_live_bytes();
        release_tx.send(()).unwrap();
        let leader = leader.join().unwrap();
        let waiter = waiter.join().unwrap();
        let stopped = cancelled_waiter.join().unwrap();
        assert!(waited, "waiter reached the shared flight");
        assert!(
            cancelled_waited,
            "cancelled waiter reached the shared flight"
        );
        assert_eq!(live, 0, "the waiting request has no decode admission");
        assert_eq!(cancelled_memory.local_live_bytes(), 0);
        assert!(matches!(stopped, SemanticOutcome::Cancelled { .. }));
        assert_eq!(waiter_hydrations.load(Ordering::SeqCst), 0);
        assert!(Arc::ptr_eq(
            leader.available_value().unwrap(),
            waiter.available_value().unwrap()
        ));
    });
}

#[test]
#[hardwon("#12527: 36 refused macro anchors overflowed policy prose and failed pointer runs")]
fn ownership_lexical_refusal_prose_is_bounded_on_both_acquisition_paths() {
    let mut source = String::from(
        "macro_rules! println { ($($t:tt)*) => { struct Generated; } }\nfn subject() {\n",
    );
    for _ in 0..36 {
        source.push_str("println!(\"hello\");\n");
    }
    source.push_str("}\n");
    for legacy in [false, true] {
        let (_temp, workspace) = fixture(&source);
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            SemanticModelActivationRead::for_test(
                Some(snapshot(
                    brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
                )),
                SemanticModelOverlayStatus::Ready,
            ),
        );
        let base = materialize(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let (unknown, _reads) = capture_query_reads(workspace.analyzer(), || {
            if legacy {
                matches!(
                    legacy_acquire(&workspace, &base, &mut budget),
                    SemanticOutcome::Unknown { .. }
                )
            } else {
                matches!(
                    workspace
                        .ownership_procedure_handle(
                            &base,
                            &mut SemanticRequest::new(&mut budget, &cancellation)
                        )
                        .unwrap(),
                    SemanticOutcome::Unknown { .. }
                )
            }
        });
        assert!(unknown);
        let reasons = omissions.captured_read_incompleteness();
        let detail = reasons
            .iter()
            .find_map(|reason| match reason.base_cause() {
                crate::analyzer::i_analyzer::QueryReadIncomplete::SemanticEvidenceGap(detail)
                    if detail.starts_with("ownership lexical guard refused") =>
                {
                    Some(detail.as_ref())
                }
                _ => None,
            })
            .expect("production ownership acquisition retains its refusal diagnostic");
        assert!(
            detail.len() <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES,
            "{} bytes: {detail}",
            detail.len()
        );
        assert!(
            detail.contains("decision_kinds="),
            "typed summary: {detail}"
        );
        assert!(
            detail.contains("Refused(Evidence)"),
            "refusal kind: {detail}"
        );
        assert!(detail.contains("total_items=36"), "exact total: {detail}");
        let omitted: usize = detail
            .rsplit_once("omitted_items=")
            .unwrap()
            .1
            .parse()
            .unwrap();
        assert!(omitted > 0 && omitted <= 36);
        assert_eq!(detail.matches("CandidateAnchor {").count() + omitted, 36);
    }
}

#[test]
#[hardwon("#12527: omitted earlier detail records must not hide a later typed refusal kind")]
fn ownership_lexical_refusal_summary_keeps_late_kind() {
    use crate::analyzer::languages::{CandidateMacroDecision, CandidateMacroRefusal};
    let evidence =
        CandidateMacroDecision::Refused(CandidateMacroRefusal::Evidence("x".repeat(10_000)));
    let route = CandidateMacroDecision::Refused(CandidateMacroRefusal::Route("late route".into()));
    let detail = ownership_lexical_guard_refusal_detail(&[
        (
            CandidateAnchor {
                start_byte: 1,
                end_byte: 2,
            },
            &evidence,
        ),
        (
            CandidateAnchor {
                start_byte: 3,
                end_byte: 4,
            },
            &route,
        ),
    ]);
    assert!(detail.len() <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES);
    assert!(detail.contains("Refused(Evidence)"));
    assert!(detail.contains("Refused(Route)"));
    assert!(detail.ends_with("omitted_items=2"));
    assert!(detail.contains("total_items=2"));
}

#[test]
#[hardwon("#11532: eager addr macro siblings changed ownership reconstruction's native artifact")]
fn ownership_reconstruction_keeps_addr_macro_siblings_native() {
    for member in ["addr_of", "addr_of_mut"] {
        let source = format!(
            "{SOURCE}\nfn sibling() {{ let mut value: i32 = 1; let pointer = core::ptr::{member}!(value); }}\n"
        );
        let (_temp, workspace) = fixture(&source);
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            SemanticModelActivationRead::for_test(
                Some(snapshot(
                    brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
                )),
                SemanticModelOverlayStatus::Ready,
            ),
        );
        let base = materialize(&workspace);
        assert!(
            base.artifact()
                .procedures()
                .iter()
                .all(|procedure| { procedure.candidate_macro_alternate().is_none() })
        );
        let native_identity = base.artifact().materialization_id();
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let selected = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let selected = selected
            .available_value()
            .expect("ownership target remains available");
        assert_eq!(selected.side, CandidateProcedureSide::Alternate);
        assert!(!selected.handle.semantics().pointer_origins().is_empty());
        assert_eq!(
            materialize(&workspace).artifact().materialization_id(),
            native_identity
        );
    }
}

#[test]
#[hardwon(
    "#13502: review found a lexical guard switched reconstruction to the alternate pass, which realized an unproved other::addr_of! by its terminal name"
)]
fn ownership_lexical_guards_do_not_admit_unproved_address_macros() {
    let source = "fn subject() {\n    println!(\"{}\", { struct X; 1 });\n    let value: i32 = 1;\n    let pointer = other::addr_of!(value);\n}\n";
    let (_temp, workspace) = fixture(source);
    let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
        workspace.analyzer(),
        SemanticModelActivationRead::for_test(
            Some(snapshot(
                brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
            )),
            SemanticModelOverlayStatus::Ready,
        ),
    );
    let base = materialize(&workspace);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let selected = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap();
    if let Some(selected) = selected.available_value() {
        assert!(
            selected.handle.semantics().pointer_origins().is_empty(),
            "an unproved address macro realizes no stack origin: {:?}",
            selected.handle.semantics().pointer_origins()
        );
    }
}

#[test]
#[hardwon("#11532+#17822: guarded sibling reconstruction must replay dense fragment scratch peaks")]
fn ownership_reconstruction_preserves_in_memory_guarded_siblings() {
    // The guard proofs admit only the guards' own identities. A sibling whose
    // alternate realizes another unproved macro (`log::info!` here) has no
    // selectable body on either path; the warm and cold paths must still agree.
    for (sibling, selects_body) in [
        (
            "fn sibling(value: Option<u8>) { let matched = matches!(value, Some(_)); println!(\"message\"); }",
            true,
        ),
        (
            "fn sibling() { log::info!(\"message\"); println!(\"message\"); }",
            false,
        ),
    ] {
        let expected = |outcome: &SemanticOutcome<Option<ProcedureSemanticsParts>>| {
            if selects_body {
                matches!(outcome, SemanticOutcome::Complete { value: Some(_), .. })
            } else {
                matches!(outcome, SemanticOutcome::Unknown { .. })
            }
        };
        let operand = format!("{}x{}", "(".repeat(32), ")".repeat(32));
        let list = std::iter::repeat_n(operand.as_str(), 24)
            .collect::<Vec<_>>()
            .join(", ");
        let source = format!("{SOURCE}\n{sibling}\nfn dense(x: u8) {{ let _ = vec![{list}]; }}\n");
        let (_temp, workspace) = fixture(&source);
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            SemanticModelActivationRead::for_test(
                Some(snapshot(
                    brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
                )),
                SemanticModelOverlayStatus::Ready,
            ),
        );
        let stored = materialize(&workspace);
        let prepared = super::semantic_lowering_tests::prepare_fixture(&source);
        let file = ProjectFile::new(
            workspace.analyzer().project().root().to_path_buf(),
            "src/lib.rs",
        );
        let lowered = RustSemanticLowerer
            .lower(
                &file,
                &prepared,
                &SemanticBudget::default(),
                &CancellationToken::default(),
                workspace.retention_budget(),
            )
            .unwrap();
        let SemanticOutcome::Complete { value: parts, .. } = lowered else {
            panic!("native fixture complete");
        };
        let native = Arc::new(
            crate::analyzer::semantic::SemanticArtifact::try_new(
                stored.artifact().key().clone(),
                stored.artifact().capabilities().clone(),
                parts,
            )
            .unwrap(),
        );
        assert!(
            native
                .procedures()
                .iter()
                .any(|procedure| procedure.candidate_macro_alternate().is_some())
        );
        let base = native.procedure_handle(stored.id()).unwrap();
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut original_budget = SemanticBudget::default();
        let original = workspace
            .selected_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut original_budget, &cancellation),
            )
            .unwrap();
        let original = original.available_value().expect("selected original");
        let built = ownership_file_base(
            &workspace,
            &base,
            original,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap();
        let SemanticOutcome::Complete {
            value: Some(mut built),
            ..
        } = built
        else {
            panic!("ownership reconstruction");
        };
        assert_eq!(
            built.base.artifact.materialization_id(),
            native.materialization_id()
        );
        let sibling_id = native
            .procedures()
            .iter()
            .find(|procedure| {
                procedure.locator().declaration().last_segment_name() == Some("sibling")
            })
            .unwrap()
            .id();
        let next_target = native.procedure_handle(sibling_id).unwrap();
        let calls = next_target
            .semantics()
            .call_sites()
            .iter()
            .filter_map(|call| {
                next_target
                    .semantics()
                    .source_mapping(call.source)
                    .map(|mapping| {
                        (
                            call.id,
                            CandidateAnchor::of(mapping.locator.anchor().span()),
                        )
                    })
            });
        let guards = lexical_guard_calls(
            prepared.tree().root_node(),
            prepared.source(),
            next_target
                .semantics()
                .locator()
                .anchor()
                .span()
                .start_byte() as usize,
            calls,
        );
        assert!(!guards.is_empty());
        let mut warm_budget = SemanticBudget::default();
        let retained = built
            .base
            .prepared_inputs
            .as_deref()
            .and_then(|inputs| inputs.downcast_ref::<ownership_inputs::RetainedRustFileInputs>())
            .expect("warm fixture retained its source forest");
        assert!(retained.can_replay(&prepared, built.base.prepass_work, &warm_budget));
        let zero_live =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::new(0, None);
        let probe_budget = SemanticBudget::default().with_execution_memory(zero_live.clone());
        let probe = retained
            .reserve_canonical_preparation(&probe_budget)
            .unwrap();
        assert!(
            probe.bytes() > 0,
            "the resident forest contributes canonical bytes"
        );
        assert_eq!(
            zero_live.local_live_bytes(),
            0,
            "the resident forest is not admitted twice"
        );
        let wrapped = "fn __bifrost_frag() {  }".len() + operand.len();
        let native_window =
            brokk_bifrost_rust::macro_matcher::rust_fragment_retained_bytes(wrapped)
                + brokk_bifrost_rust::macro_matcher::rust_fragment_scratch_bytes(wrapped)
                + brokk_bifrost_core::allocation_size::conservative_heap_bytes(wrapped);
        assert!(
            probe_budget
                .lowering_memory()
                .unwrap()
                .lock()
                .unwrap()
                .peak()
                >= native_window,
            "warm preparation replays the dense fragment parse window"
        );
        drop(probe);
        let mut selection_budget = SemanticBudget::default();
        let admitted = workspace
            .selected_procedure_handle(
                &next_target,
                &mut SemanticRequest::new(&mut selection_budget, &cancellation),
            )
            .unwrap();
        let admitted = admitted.available_value().expect("selected original");
        let mut warm_context =
            crate::analyzer::semantic::service::ExecutableRuleContext::new(workspace.analyzer());
        let warm = reconstruct_rust_target_parts(
            &workspace,
            &mut warm_context,
            &next_target,
            admitted,
            &built.base,
            &file,
            &prepared,
            &guards,
            Some(&[]),
            &mut SemanticRequest::new(&mut warm_budget, &cancellation),
            workspace.retention_budget(),
        )
        .unwrap();
        assert!(expected(&warm), "warm reconstruction of {sibling}");
        let shared = Arc::get_mut(&mut built.base).expect("test owns the uncached receipt");
        shared.prepared_inputs = None;
        let mut cold_budget = SemanticBudget::default();
        let mut cold_context =
            crate::analyzer::semantic::service::ExecutableRuleContext::new(workspace.analyzer());
        let cold = reconstruct_rust_target_parts(
            &workspace,
            &mut cold_context,
            &next_target,
            admitted,
            &built.base,
            &file,
            &prepared,
            &guards,
            Some(&[]),
            &mut SemanticRequest::new(&mut cold_budget, &cancellation),
            workspace.retention_budget(),
        )
        .unwrap();
        assert!(expected(&cold), "cold reconstruction of {sibling}");
        assert_eq!(
            cold.work(),
            warm.work(),
            "switched target replays original sibling work"
        );
        let shared = Arc::get_mut(&mut built.base).expect("test owns the uncached receipt");
        for peak in &mut shared.native_peaks {
            peak.replayable = false;
        }
        let mut rejected_budget = SemanticBudget::default();
        let mut rejected_context =
            crate::analyzer::semantic::service::ExecutableRuleContext::new(workspace.analyzer());
        let rejected = reconstruct_rust_target_parts(
            &workspace,
            &mut rejected_context,
            &next_target,
            admitted,
            &built.base,
            &file,
            &prepared,
            &guards,
            Some(&[]),
            &mut SemanticRequest::new(&mut rejected_budget, &cancellation),
            workspace.retention_budget(),
        )
        .unwrap();
        assert!(
            expected(&rejected),
            "cold reconstruction with native replay refused: {sibling}"
        );
        assert_eq!(cold_budget.performed(), warm_budget.performed());
        assert_eq!(
            cold_budget
                .lowering_memory()
                .unwrap()
                .lock()
                .unwrap()
                .peak(),
            warm_budget
                .lowering_memory()
                .unwrap()
                .lock()
                .unwrap()
                .peak(),
            "cold and retained-forest reconstruction record the same construction peak"
        );
    }
}

#[test]
#[hardwon(
    "#11532: rejected sibling receipts cold-lowered extra guarded bodies instead of recorded native rows"
)]
fn ownership_receipt_rejection_replays_the_recorded_addr_sibling_shape() {
    let source = format!(
        "{SOURCE}\nfn sibling() {{ let value: i32 = 1; let pointer = core::ptr::addr_of!(value); }}\n"
    );
    let (_temp, workspace) = fixture(&source);
    let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
        workspace.analyzer(),
        SemanticModelActivationRead::for_test(
            Some(snapshot(
                brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
            )),
            SemanticModelOverlayStatus::Ready,
        ),
    );
    let base = materialize(&workspace);
    let cancellation = CancellationToken::default();
    let mut initial = SemanticBudget::default();
    let mut original_budget = SemanticBudget::default();
    let original = workspace
        .selected_procedure_handle(
            &base,
            &mut SemanticRequest::new(&mut original_budget, &cancellation),
        )
        .unwrap();
    let original = original.available_value().expect("selected original");
    let built = ownership_file_base(
        &workspace,
        &base,
        original,
        &mut SemanticRequest::new(&mut initial, &cancellation),
    )
    .unwrap();
    let SemanticOutcome::Complete {
        value: Some(mut built),
        ..
    } = built
    else {
        panic!("native file reconstructed");
    };
    let mut warm_budget = SemanticBudget::default();
    let warm = ownership_procedure_interpretation(
        &workspace,
        &base,
        original,
        &built.base,
        &mut SemanticRequest::new(&mut warm_budget, &cancellation),
    )
    .unwrap();
    let expected = warm
        .available_value()
        .unwrap()
        .as_ref()
        .unwrap()
        .selected
        .handle
        .semantics()
        .parts_materialization_id();
    let shared = Arc::get_mut(&mut built.base).expect("test owns the uncached file receipt");
    for peak in &mut shared.native_peaks {
        peak.replayable = false;
    }
    let mut cold_budget = SemanticBudget::default();
    let cold = ownership_procedure_interpretation(
        &workspace,
        &base,
        original,
        &built.base,
        &mut SemanticRequest::new(&mut cold_budget, &cancellation),
    )
    .unwrap();
    assert_eq!(
        cold.available_value()
            .unwrap()
            .as_ref()
            .unwrap()
            .selected
            .handle
            .semantics()
            .parts_materialization_id(),
        expected
    );
    assert_eq!(cold.work(), warm.work());
    assert_eq!(cold_budget.performed(), warm_budget.performed());
}

#[test]
#[hardwon("#14334: closed local globs withdrew primitive pointer widths and stack extents")]
fn ownership_primitive_glob_proofs_recover_sizes_without_native_mutation() {
    use crate::analyzer::semantic::{PointerAccessKind, PointerAccessWidth};
    let direct = "fn subject() { let value: i32 = 1; let pointer = &value as *const i32; unsafe { let read = *pointer; } }";
    // The layout's type node belongs to make, outside the demanded subject.
    let returned = "fn make() -> *const i32 { core::ptr::null() } fn subject() { let pointer = make(); unsafe { let read = *pointer; } }";
    for (imports, functions, recovered) in [
        (
            "mod names { pub struct Marker; } use names::*;",
            direct,
            true,
        ),
        (
            "mod names { pub type i32 = u64; } use names::*;",
            direct,
            false,
        ),
        ("use unavailable::*;", direct, false),
        (
            "mod names { pub struct Marker; } use names::*;",
            returned,
            true,
        ),
    ] {
        let source = format!("{imports}\n{functions}");
        let (_temp, workspace) = fixture(&source);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(&workspace);
        let native = base.semantics().parts_materialization_id();
        let native_widths = base
            .semantics()
            .pointer_accesses()
            .iter()
            .filter(|access| access.kind == PointerAccessKind::Read)
            .map(|access| access.width)
            .collect::<Vec<_>>();
        assert!(!native_widths.is_empty(), "real raw dereference: {source}");
        assert!(
            native_widths
                .iter()
                .all(|width| *width == PointerAccessWidth::Unknown),
            "source glob cannot certify a primitive: {native_widths:?}"
        );
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let (result, reads) = capture_query_reads(workspace.analyzer(), || {
            workspace
                .ownership_procedure_handle(&base, &mut request)
                .unwrap()
        });
        let selected = result
            .available_value()
            .expect("unproved layout preserves the native body");
        let widths = selected
            .handle
            .semantics()
            .pointer_accesses()
            .iter()
            .filter(|access| access.kind == PointerAccessKind::Read)
            .map(|access| access.width)
            .collect::<Vec<_>>();
        assert_eq!(
            widths.contains(&PointerAccessWidth::Exact(4)),
            recovered,
            "{imports}: {widths:?}; reads={reads:?}"
        );
        assert_eq!(selected.handle.is_candidate_alternate(), recovered);
        assert_eq!(
            base.semantics().parts_materialization_id(),
            native,
            "guarded proof cannot change native contents"
        );
        if recovered {
            assert!(
                selected
                    .handle
                    .semantics()
                    .candidate_macro_alternate()
                    .is_none()
            );
            let (hit, hit_reads) = capture_query_reads(workspace.analyzer(), || {
                workspace
                    .ownership_procedure_handle(&base, &mut request)
                    .unwrap()
            });
            assert!(Arc::ptr_eq(
                selected.handle.artifact(),
                hit.available_value().unwrap().handle.artifact()
            ));
            assert!(
                reads
                    .keys()
                    .iter()
                    .all(|key| hit_reads.keys().contains(key))
                    && hit_reads
                        .keys()
                        .iter()
                        .all(|key| reads.keys().contains(key)),
                "request memo replays the selected proof inputs: first={:?}, hit={:?}",
                reads.keys(),
                hit_reads.keys(),
            );
            let lexical_base = selected.handle.base_interpretation();
            std::thread::scope(|threads| {
                threads
                    .spawn(|| {
                        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
                        let cancellation = CancellationToken::default();
                        let mut budget = SemanticBudget::default();
                        let result = workspace
                            .ownership_procedure_handle(
                                &lexical_base,
                                &mut SemanticRequest::new(&mut budget, &cancellation),
                            )
                            .unwrap();
                        let selected = result
                            .available_value()
                            .expect("fresh ownership acquisition");
                        assert!(
                            selected
                                .handle
                                .semantics()
                                .pointer_accesses()
                                .iter()
                                .any(|access| {
                                    access.kind == PointerAccessKind::Read
                                        && access.width == PointerAccessWidth::Exact(4)
                                }),
                            "a fresh query reacquires the lexical proof from its shared native root"
                        );
                    })
                    .join()
                    .expect("fresh-query lexical re-entry must not panic");
            });
        }
    }
}

#[test]
#[hardwon("#14334: layout recovery replaced admitted expression-macro effects with a Base pass")]
fn ownership_layout_recovery_keeps_admitted_expression_macros() {
    for source in [
        "mod names { pub struct Marker; } use names::*; fn subject(value: Option<u8>, p: *const u32) -> bool { let matched = matches!(value, Some(_)); unsafe { let read = *p; } matched }",
        "mod names { pub struct Marker; } use names::*; fn subject(p: *const u32) -> bool { let matched = matches!(*p, 0); matched }",
    ] {
        let (_temp, workspace) = fixture(source);
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            SemanticModelActivationRead::for_test(
                Some(snapshot(
                    brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
                )),
                SemanticModelOverlayStatus::Ready,
            ),
        );
        let base = materialize(&workspace);
        assert!(
            base.semantics().candidate_macro_alternate().is_none(),
            "exercise persisted native rows"
        );
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let admitted = workspace
            .selected_procedure_handle(&base, &mut request)
            .unwrap();
        let admitted = admitted.available_value().expect("selected original");
        assert_eq!(
            admitted.side,
            CandidateProcedureSide::Alternate,
            "the expression macro must actually be admitted"
        );
        let (_, records) = admitted
            .handle
            .artifact()
            .procedure(base.id())
            .unwrap()
            .candidate_macro_alternate()
            .unwrap();
        assert!(
            records
                .iter()
                .any(|record| record.realization == CandidateRealization::Intrinsic)
        );
        let result = workspace
            .ownership_procedure_handle(&base, &mut request)
            .unwrap();
        let selected = result
            .available_value()
            .expect("layout recovery retains original interpretation");
        assert!(
            selected
                .handle
                .semantics()
                .pointer_accesses()
                .iter()
                .any(|access| access.width == PointerAccessWidth::Exact(4))
        );
        let (_, retained) = selected
            .handle
            .artifact()
            .procedure(base.id())
            .unwrap()
            .candidate_macro_alternate()
            .expect("retained macro authority");
        assert_eq!(retained, records);
        assert_eq!(
            selected.handle.semantics().guard_facts(),
            admitted.handle.semantics().guard_facts()
        );
        assert_eq!(
            selected.handle.semantics().switch_facts(),
            admitted.handle.semantics().switch_facts()
        );
        assert_eq!(
            selected
                .handle
                .semantics()
                .values()
                .iter()
                .map(|value| &value.kind)
                .collect::<Vec<_>>(),
            admitted
                .handle
                .semantics()
                .values()
                .iter()
                .map(|value| &value.kind)
                .collect::<Vec<_>>(),
            "admitted macro value semantics must survive width recovery",
        );
    }
}

#[test]
#[hardwon(
    "#14334: an unrelated unadmitted macro guard blocked an independent primitive layout proof"
)]
fn ownership_layout_proof_does_not_require_unrelated_macro_guard() {
    for (source, recovered) in [
        (
            "mod names { pub struct Marker; } use names::*; fn subject(pointer: *const u32) { { vec![]; } unsafe { let read = *pointer; } }",
            true,
        ),
        (
            "mod names { pub struct Marker; } use names::*; fn subject(raw: *const ()) { vec![]; let pointer: *const u32 = raw.cast(); unsafe { let read = *pointer; } }",
            false,
        ),
    ] {
        let (_temp, workspace) = fixture(source);
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            SemanticModelActivationRead::for_test(None, SemanticModelOverlayStatus::NoModels),
        );
        let base = materialize(&workspace);
        assert!(
            base.semantics()
                .pointer_accesses()
                .iter()
                .all(|access| access.width == PointerAccessWidth::Unknown)
        );
        let cancellation = CancellationToken::default();
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        if recovered {
            let selected = outcome
                .available_value()
                .expect("independent layout proof remains available");
            assert!(
                selected
                    .handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .any(|access| access.width == PointerAccessWidth::Exact(4))
            );
            assert!(
                selected
                    .handle
                    .artifact()
                    .procedure(base.id())
                    .unwrap()
                    .candidate_macro_alternate()
                    .is_none(),
                "the refused guard grants no macro authority"
            );
            // Every reader of the request memo sees the same partial body.
            assert!(
                matches!(outcome, SemanticOutcome::Unknown { .. }),
                "{outcome:?}"
            );
            let mut request = SemanticRequest::new(&mut budget, &cancellation);
            let hit = workspace
                .ownership_procedure_handle(&base, &mut request)
                .unwrap();
            assert!(
                matches!(&hit, SemanticOutcome::Unknown { partial: Some(hit), .. }
                    if hit.handle == selected.handle),
                "{hit:?}"
            );
            let replay = workspace
                .replay_ownership_procedure_handle(&selected.handle, &mut request)
                .unwrap();
            assert!(
                matches!(&replay, SemanticOutcome::Unknown { partial: Some(Some(replay)), .. }
                    if *replay == selected.handle),
                "{replay:?}"
            );
            let start = source.find("*pointer; }").unwrap() + 1;
            let points_to = workspace
                .semantic_oracle_provider()
                .pointees_at_source(
                    &ProjectFile::new(
                        workspace.analyzer().project().root().to_path_buf(),
                        "src/lib.rs",
                    ),
                    crate::analyzer::Range {
                        start_byte: start,
                        end_byte: start + "pointer".len(),
                        start_line: 0,
                        end_line: 0,
                    },
                    &mut request,
                )
                .unwrap();
            assert!(
                points_to.available_value().is_some_and(|points_to| {
                    !points_to.coverage().is_exhaustive()
                        && points_to.observations().iter().any(|observation| {
                            observation.query().point().procedure() == &selected.handle
                        })
                }),
                "a source query keeps the proved body and stays incomplete: {points_to:?}"
            );
        } else {
            assert!(
                matches!(outcome, SemanticOutcome::Unknown { partial: None, .. }),
                "the unproved macro must still block a head in its own scope: {outcome:?}"
            );
        }
        assert!(
            omissions
                .captured_read_incompleteness()
                .iter()
                .any(|reason| matches!(
                    reason.base_cause(),
                    crate::analyzer::i_analyzer::QueryReadIncomplete::SemanticEvidenceGap(_)
                        | crate::analyzer::i_analyzer::QueryReadIncomplete::RouteEvidenceGap(_)
                        | crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped { .. }
                )),
            "the guard refusal must remain typed"
        );
    }
}

#[test]
#[hardwon("#14334: unrelated sibling glob failures polluted unchanged ownership coverage")]
fn ownership_glob_coverage_follows_actual_consultations() {
    for (source, used) in [
        (
            "mod exports; mod sibling { use crate::exports::*; fn warm(pointer: *const u32) { unsafe { let read = *pointer; } } } struct Opaque; fn subject(pointer: *const Opaque, native: *const u32) { unsafe { let read = *pointer; let keep = *native; } }",
            false,
        ),
        (
            "mod exports; use crate::exports::*; fn subject(pointer: *const u32) { unsafe { let read = *pointer; } }",
            true,
        ),
        (
            "mod exports; mod sibling { use crate::exports::*; fn warm(pointer: *const u32) { unsafe { let read = *pointer; } } } fn subject(native: *const u32) { use crate::exports::*; type i32 = u64; let pointer: *const i32 = core::ptr::null(); unsafe { let read = *pointer; let keep = *native; } }",
            false,
        ),
    ] {
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname='glob_coverage'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", source),
            ("src/exports.rs", "pub struct Marker;"),
        ]);
        // Analyzers canonicalize their root (macOS `/private/var`, Windows long names).
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let base = {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            let base = materialize(&workspace);
            // Establish the export read before changing it. In the unrelated
            // case a sibling uses that glob, while subject does not.
            let name = if used { "subject" } else { "warm" };
            let id = base
                .artifact()
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure.locator().declaration().last_segment_name() == Some(name)
                })
                .expect("baseline glob consumer")
                .id();
            let consumer = base.artifact().procedure_handle(id).unwrap();
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let selected = workspace
                .ownership_procedure_handle(
                    &consumer,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            assert!(
                selected
                    .available_value()
                    .unwrap()
                    .handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .any(|access| {
                        access.width == crate::analyzer::semantic::PointerAccessWidth::Exact(4)
                    }),
                "baseline must serve the real export-absence proof"
            );
            base
        };
        std::fs::write(
            root.join("src/exports.rs"),
            "pub mod added {} pub struct Marker;",
        )
        .unwrap();
        let workspace = workspace.update_all();
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let mut previous_receipt = None;
        for _ in 0..2 {
            let evaluation = Arc::new(
                brokk_bifrost_core::analyzer::carried_context::EvaluationExecution::default(),
            );
            let _evaluation = evaluation.install();
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            crate::analyzer::rust::native_points::reset_rust_definition_overlay_preparation_count_for_test();
            let (result, receipt) = crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                workspace.analyzer(),
                || {
                    workspace
                        .ownership_procedure_handle(
                            &base,
                            &mut SemanticRequest::new(&mut budget, &cancellation),
                        )
                        .unwrap()
                },
            );
            receipt.replay(workspace.analyzer());
            assert_eq!(
                crate::analyzer::rust::native_points::rust_definition_overlay_preparation_count_for_test(),
                usize::from(used),
                "only an actually needed glob opens the selected operation",
            );
            let selected = result
                .available_value()
                .expect("native ownership remains available");
            if !used {
                assert!(
                    selected
                        .handle
                        .semantics()
                        .pointer_accesses()
                        .iter()
                        .any(|access| {
                            access.width == crate::analyzer::semantic::PointerAccessWidth::Exact(4)
                        }),
                    "unrelated glob refusal must preserve a proven native access"
                );
            }
            let reasons = omissions.captured_read_incompleteness();
            let overlaid = reasons.iter().any(|reason| {
                matches!(
                    reason.base_cause(),
                    crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped {
                        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustMembershipOverlaid),
                        ..
                    }
                )
            });
            // A saved edit is published content, not a membership overlay:
            // the glob's new publication can never become `RustMembershipOverlaid`.
            assert!(!overlaid, "used={used}, reasons={reasons:?}");
            assert!(
                evaluation.verdict().is_content(),
                "the saved publication is reusable content: used={used}, reasons={reasons:?}"
            );
            let current = (receipt.digest(), reasons);
            if let Some(previous) = previous_receipt.as_ref() {
                assert_eq!(
                    previous, &current,
                    "repeat must carry identical proof receipts"
                );
            }
            previous_receipt = Some(current);
        }
    }
}

#[test]
#[hardwon("#13483: a shadowed pointer-write import queried unavailable standard-root authority")]
fn ownership_local_pointer_write_bindings_do_not_query_standard_roots() {
    for source in [
        "use core::ptr::write; fn subject(write: fn(*mut i32, i32), p: *mut i32) { write(p, 1); }",
        "use core::ptr::write; fn subject(p: *mut i32) { let write = |_: *mut i32, _: i32| {}; write(p, 1); }",
        "use core::ptr::write as store; fn subject(store: fn(*mut i32, i32), p: *mut i32) { store(p, 1); }",
    ] {
        let (_temp, workspace) = fixture(source);
        let base = {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            materialize(&workspace)
        };
        let evaluation =
            Arc::new(brokk_bifrost_core::analyzer::carried_context::EvaluationExecution::default());
        let _evaluation = evaluation.install();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        crate::analyzer::rust::native_points::reset_rust_definition_overlay_preparation_count_for_test();
        let result = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert!(
            result.available_value().is_some(),
            "local call retains native ownership"
        );
        assert_eq!(crate::analyzer::rust::native_points::rust_definition_overlay_preparation_count_for_test(), 0);
        assert!(
            evaluation.verdict().is_content(),
            "local binding rules out the standard callable: {source}"
        );
    }
}

#[test]
#[hardwon("#13483: a dependency renamed std was admitted as the standard pointer write")]
fn ownership_pointer_writes_need_effective_extern_name_authority() {
    use crate::analyzer::semantic::PointerAccessKind;
    for (prefix, call) in [
        ("", "std::ptr::write(p, 1)"),
        ("", "core::ptr::write_unaligned(p, 1)"),
        ("use std::ptr::write as store;", "store::<i32>(p, 1)"),
    ] {
        let source = format!("{prefix} fn subject(p: *mut i32) {{ unsafe {{ {call}; }} }}");
        let (_temp, workspace) = fixture(&source);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(&workspace);
        assert!(base.semantics().pointer_accesses().is_empty());
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let selected = outcome
            .available_value()
            .expect("unknown root keeps the base body");
        let reasons = omissions.captured_read_incompleteness();
        assert!(
            selected
                .handle
                .semantics()
                .pointer_accesses()
                .iter()
                .any(|access| access.kind == PointerAccessKind::WriteWithoutDrop),
            "dependency-free recorded configuration certifies the write: {source}: {reasons:?}"
        );
    }
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nstd={package='lookalike',path='lookalike'}\n",
        ),
        (
            "src/lib.rs",
            "#![no_std]\nfn subject(p: *mut i32) { unsafe { ::std::ptr::write(p, 1); } }",
        ),
        (
            "lookalike/Cargo.toml",
            "[package]\nname='lookalike'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (
            "lookalike/src/lib.rs",
            "#![no_std]\npub mod ptr { pub unsafe fn write(p: *mut i32, value: i32) {} }",
        ),
    ]);
    // Analyzers canonicalize their root (macOS `/private/var`, Windows long names).
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let base = materialize(&workspace);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let outcome = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap();
    assert!(
        outcome
            .available_value()
            .expect("nonstandard root retains its body")
            .handle
            .semantics()
            .pointer_accesses()
            .is_empty()
    );

    let (_temp, workspace) = fixture("fn subject(p: *mut i32) { unsafe { *p = 1; } }");
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let base = materialize(&workspace);
    assert!(
        base.semantics()
            .pointer_accesses()
            .iter()
            .any(|access| access.kind == PointerAccessKind::Write),
        "ordinary native assignment writes need no standard-call certificate"
    );
}

#[test]
#[hardwon("#14438: an unrelated out-of-tree root is a Content stop for standard roots")]
fn ownership_standard_root_unrelated_out_of_tree_is_content() {
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (
            "src/lib.rs",
            "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
        ),
        (
            "bad/Cargo.toml",
            "[package]\nname='bad'\nversion='0.1.0'\n[dependencies]\nx={path='../../outside'}\n",
        ),
        ("bad/src/lib.rs", "pub fn bad() {}"),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let base = materialize(&workspace);
    let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let outcome = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap();
    if let Some(selected) = outcome.available_value() {
        assert!(selected.handle.semantics().pointer_accesses().is_empty());
    }
    let reasons = omissions.captured_read_incompleteness();
    assert!(
        format!("{reasons:?}").contains("standard_root_configuration_unmodeled")
            && format!("{reasons:?}").contains("Cargo root failures"),
        "{reasons:?}"
    );
    assert!(
        !reasons
            .iter()
            .any(|reason| reason.execution_cause() == Some(DerivationExecutionCause::Provider)),
        "{reasons:?}"
    );
}

#[test]
#[hardwon("#14438: an extern flag must not hide a second incomplete configuration input")]
fn ownership_standard_root_reports_extern_and_other_incompleteness() {
    // #19912: roster membership no longer carries Cargo configuration, so a
    // deterministic configuration gap stays content. Only a failed acquisition
    // of the configuration inputs is Provider.
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    for (config, other, provider) in [
        (
            "[build]\nrustflags=['--extern=std=shadow']\nrustc-wrapper='custom'\n",
            "RustcWrapper",
            false,
        ),
        (
            "include='missing.toml'\n[build]\nrustflags=['--extern=std=shadow']\n",
            "standard root acquisition unavailable",
            true,
        ),
    ] {
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            ),
            (
                "src/lib.rs",
                "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
            ),
            (".cargo/config.toml", config),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(&workspace);
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        if let Some(selected) = outcome.available_value() {
            assert!(
                selected.handle.semantics().pointer_accesses().is_empty(),
                "{config}"
            );
        }
        let reasons = omissions.captured_read_incompleteness();
        let detail = format!("{reasons:?}");
        assert!(
            detail.contains("standard_root_rustflags_extern"),
            "{config}: {detail}"
        );
        assert!(detail.contains(other), "{config}: {detail}");
        // The recorded configuration gap is deterministic; only the missing
        // include is an execution-dependent acquisition failure.
        assert_eq!(
            reasons
                .iter()
                .any(|reason| reason.execution_cause() == Some(DerivationExecutionCause::Provider)),
            provider,
            "{config}: {detail}"
        );
    }
}

#[test]
#[hardwon("#14438: a detached file or failed Cargo acquisition could not certify a standard root")]
fn ownership_standard_root_requires_acquired_compilation_authority() {
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    for detached in [true, false] {
        let mut files = vec![(
            "src/lib.rs",
            "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
        )];
        if !detached {
            files.push((
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            ));
            files.push((".cargo/config.toml", "include='missing.toml'\n"));
        }
        let (temp, _) = project(&files);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(&workspace);
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        if let Some(selected) = outcome.available_value() {
            assert!(selected.handle.semantics().pointer_accesses().is_empty());
        }
        let reasons = omissions.captured_read_incompleteness();
        assert!(
            reasons
                .iter()
                .any(|reason| reason.execution_cause() == Some(DerivationExecutionCause::Provider)),
            "detached={detached}: {reasons:?}"
        );
    }
}

#[test]
#[hardwon(
    "#14438: changing the unproven dependency kept a stale ownership gap while completeness stayed false"
)]
fn ownership_standard_root_tracks_which_dependency_is_unproven() {
    let manifest = |name: &str| {
        format!(
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\n{name}='1'\n"
        )
    };
    let (temp, _) = project(&[
        ("Cargo.toml", manifest("first")),
        (
            "src/lib.rs",
            "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }".to_owned(),
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (mut workspace, _) = certified_analyzer(&root);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let mut request = SemanticRequest::new(&mut budget, &cancellation);
    let gap = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
               request: &mut SemanticRequest<'_>| {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(workspace);
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let outcome = workspace
            .ownership_procedure_handle(&base, request)
            .unwrap();
        assert!(
            outcome
                .available_value()
                .unwrap()
                .handle
                .semantics()
                .pointer_accesses()
                .is_empty()
        );
        format!("{:?}", omissions.captured_read_incompleteness())
    };
    assert!(gap(&workspace, &mut request).contains("first"));
    std::fs::write(root.join("Cargo.toml"), manifest("second")).unwrap();
    workspace = workspace.update(&std::collections::BTreeSet::from([ProjectFile::new(
        root.clone(),
        "Cargo.toml",
    )]));
    crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
    let warm = gap(&workspace, &mut request);
    assert!(warm.contains("second") && !warm.contains("first"), "{warm}");
    let (fresh, _) = certified_analyzer(&root);
    let mut fresh_budget = SemanticBudget::default();
    let cold = gap(
        &fresh,
        &mut SemanticRequest::new(&mut fresh_budget, &cancellation),
    );
    assert!(cold.contains("second") && !cold.contains("first"), "{cold}");
}

#[test]
#[hardwon("#14438: warm ownership could reuse a root certificate across rustflags edits")]
fn ownership_standard_root_tracks_warm_extern_flag_edits() {
    use crate::analyzer::semantic::PointerAccessKind;
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (
            "src/lib.rs",
            "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
        ),
        (".cargo/config.toml", ""),
        ("rustc.args", ""),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (mut workspace, _) = certified_analyzer(&root);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let mut request = SemanticRequest::new(&mut budget, &cancellation);
    let has_write = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
                     request: &mut SemanticRequest<'_>| {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(workspace);
        workspace
            .ownership_procedure_handle(&base, request)
            .unwrap()
            .available_value()
            .is_some_and(|selected| {
                selected
                    .handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .any(|access| access.kind == PointerAccessKind::WriteWithoutDrop)
            })
    };
    assert!(has_write(&workspace, &mut request));
    for (config, expected) in [
        ("[build]\nrustflags=['--extern=std=shadow']\n", false),
        ("[build]\nrustflags=['-Zcrate-attr=no_std']\n", false),
        ("[build]\nrustflags=['-Z','crate-attr=no_std']\n", false),
        ("[build]\nrustflags=['-Zother']\n", false),
        ("[build]\nrustflags=['-C','crate-attr']\n", true),
        ("[build]\nrustflags=['@rustc.args']\n", false),
        ("[build]\nrustflags=['-Clink-arg=@file']\n", true),
        ("", true),
    ] {
        std::fs::write(root.join(".cargo/config.toml"), config).unwrap();
        workspace = workspace.update(&std::collections::BTreeSet::from([ProjectFile::new(
            root.clone(),
            ".cargo/config.toml",
        )]));
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        assert_eq!(has_write(&workspace, &mut request), expected, "{config:?}");
        if config.contains("@rustc.args") {
            let file = ProjectFile::new(root.clone(), "rustc.args");
            file.write("--cfg test_flag").unwrap();
            workspace = workspace.update(&std::collections::BTreeSet::from([file]));
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            assert!(
                !has_write(&workspace, &mut request),
                "unacquired argument file stays refused after edit"
            );
        }
        let (fresh, _) = certified_analyzer(&root);
        let mut fresh_budget = SemanticBudget::default();
        assert_eq!(
            has_write(
                &fresh,
                &mut SemanticRequest::new(&mut fresh_budget, &cancellation)
            ),
            expected,
            "fresh {config:?}"
        );
    }
}

#[test]
#[hardwon(
    "#14438: a second Cargo unit reaching a file could shadow a previously certified standard root"
)]
fn ownership_standard_root_tracks_second_unit_reaching_file() {
    use crate::analyzer::semantic::PointerAccessKind;
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[lib]\nname='core'\n",
        ),
        ("src/lib.rs", "mod shared;"),
        ("src/main.rs", "fn main() {}"),
        (
            "src/shared.rs",
            "fn subject(p: *mut i32) { unsafe { core::ptr::write(p, 1); } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let mut request = SemanticRequest::new(&mut budget, &cancellation);
    let selected = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
                    request: &mut SemanticRequest<'_>| {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let file = ProjectFile::new(root.clone(), "src/shared.rs");
        let mut base_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut base_budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone();
        let id = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("subject"))
            .unwrap()
            .id();
        let base = artifact.procedure_handle(id).unwrap();
        let outcome = workspace
            .ownership_procedure_handle(&base, request)
            .unwrap();
        outcome
            .available_value()
            .map(|v| {
                v.handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .any(|a| a.kind == PointerAccessKind::WriteWithoutDrop)
            })
            .unwrap_or(false)
    };
    assert!(selected(&workspace, &mut request));
    std::fs::write(root.join("src/main.rs"), "mod shared; fn main() {}").unwrap();
    let updated = workspace.update(&std::collections::BTreeSet::from([ProjectFile::new(
        root.clone(),
        "src/main.rs",
    )]));
    crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&updated);
    assert!(!selected(&updated, &mut request));
    let (fresh, _) = certified_analyzer(&root);
    let mut fresh_budget = SemanticBudget::default();
    assert!(!selected(
        &fresh,
        &mut SemanticRequest::new(&mut fresh_budget, &cancellation)
    ));
}

#[test]
#[hardwon("#23074: pinned Cargo member absence blocked standard-root certification")]
fn ownership_standard_root_pinned_member_configuration() {
    use crate::analyzer::semantic::PointerAccessKind;
    // A held legacy `config` masks `config.toml`, which must not be probed.
    for (ignore, created) in [
        ("", "b/.cargo/config.toml"),
        ("b/.cargo/config.toml\n", "b/.cargo/config.toml"),
        ("", "b/.cargo/config"),
    ] {
        let (temp, _) = project(&[
            (".gitignore", ignore),
            ("Cargo.toml", "[workspace]\nmembers=['a','b']\n"),
            (
                "a/Cargo.toml",
                "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n",
            ),
            (
                "a/src/lib.rs",
                "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
            ),
            (
                "b/Cargo.toml",
                "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("b/src/lib.rs", "pub fn other() {}"),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let cancellation = CancellationToken::default();
        let check = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer, expected: bool| {
            let view = workspace.pin_current_view(&cancellation).unwrap();
            let pinned = view.analyzer();
            assert!(pinned.pins_source_against_live_disk());
            let _scope = AnalyzerQueryScope::new(pinned.analyzer());
            let base = materialize_path(pinned, "a/src/lib.rs");
            for _ in 0..2 {
                let mut budget = SemanticBudget::default();
                let mut request = SemanticRequest::new(&mut budget, &cancellation);
                let omissions =
                    AnalyzerQueryScope::capturing_read_incompleteness(pinned.analyzer());
                let result = pinned
                    .ownership_procedure_handle(&base, &mut request)
                    .unwrap();
                let reasons = omissions.captured_read_incompleteness();
                let write = result
                    .available_value()
                    .unwrap()
                    .handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .any(|access| access.kind == PointerAccessKind::WriteWithoutDrop);
                assert_eq!(write, expected, "{ignore:?}: {reasons:?}");
                if !expected {
                    let detail = format!("{reasons:?}");
                    assert!(
                        detail.contains("UnevaluatedInvocationConfiguration")
                            && detail.contains(created),
                        "{detail}"
                    );
                    // The selected status is a content gap, never a provider stop.
                    assert!(
                        !detail.contains("standard root reachability unavailable"),
                        "{detail}"
                    );
                    if created == "b/.cargo/config" {
                        assert!(!detail.contains("b/.cargo/config.toml"), "{detail}");
                    }
                }
            }
        };
        check(&workspace, true);
        let config = ProjectFile::new(root.clone(), created);
        std::fs::create_dir_all(root.join("b/.cargo")).unwrap();
        config
            .write("[build]\nrustflags=['--extern=std=shadow']\n")
            .unwrap();
        let updated = workspace.update(&[config].into_iter().collect());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&updated);
        check(&updated, false);
    }
}

#[test]
#[hardwon(
    "#14438: an appearing ancestor Cargo configuration left a stale standard-root certificate"
)]
fn ownership_standard_root_tracks_appearing_ancestor_configuration() {
    use crate::analyzer::semantic::PointerAccessKind;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/lib.rs"),
        "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
    )
    .unwrap();
    let root = root.canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let mut request = SemanticRequest::new(&mut budget, &cancellation);
    {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(&workspace);
        let first = workspace
            .ownership_procedure_handle(&base, &mut request)
            .unwrap();
        assert!(
            first
                .available_value()
                .unwrap()
                .handle
                .semantics()
                .pointer_accesses()
                .iter()
                .any(|access| access.kind == PointerAccessKind::WriteWithoutDrop)
        );
    }
    std::fs::create_dir_all(temp.path().join(".cargo")).unwrap();
    std::fs::write(
        temp.path().join(".cargo/config.toml"),
        "[profile.dev]\nrustflags=['--extern=std=shadow']\n",
    )
    .unwrap();
    let updated = workspace.update(&std::collections::BTreeSet::new());
    crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&updated);
    {
        let _scope = AnalyzerQueryScope::new(updated.analyzer());
        let base = materialize(&updated);
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(updated.analyzer());
        let result = updated
            .ownership_procedure_handle(&base, &mut request)
            .unwrap();
        assert!(
            result
                .available_value()
                .unwrap()
                .handle
                .semantics()
                .pointer_accesses()
                .is_empty()
        );
        let reasons = omissions.captured_read_incompleteness();
        assert!(
            format!("{reasons:?}").contains("ExternalConfigurationNotModeled"),
            "{reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .all(|reason| reason.execution_cause().is_none()),
            "{reasons:?}"
        );
    }
}

#[test]
#[hardwon(
    "#14438: an ownership memo retained a standard-root refusal after a dependency manifest appeared"
)]
fn ownership_standard_root_memo_tracks_appearing_manifest() {
    use crate::analyzer::semantic::PointerAccessKind;
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfoo='1'\n[patch.crates-io]\nfoo={path='foo'}\n",
        ),
        (
            "src/lib.rs",
            "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
        ),
        (
            "Cargo.lock",
            "version=3\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo']\n[[package]]\nname='foo'\nversion='1.0.0'\n",
        ),
        ("foo/src/lib.rs", "pub fn f() {}"),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let active = Some(snapshot(
        brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
    ));
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let mut request = SemanticRequest::new(&mut budget, &cancellation);
    {
        let _scope =
            crate::analyzer::rust::test_support::model_scope(workspace.analyzer(), active.clone());
        let base = materialize(&workspace);
        let first = workspace
            .ownership_procedure_handle(&base, &mut request)
            .unwrap();
        let first = first.available_value().expect("initial ownership");
        let second = workspace
            .ownership_procedure_handle(&base, &mut request)
            .unwrap();
        assert!(
            Arc::ptr_eq(
                first.handle.artifact(),
                second.available_value().unwrap().handle.artifact()
            ),
            "initial refusal must hit the ownership memo"
        );
        assert!(first.handle.semantics().pointer_accesses().is_empty());
    }
    std::fs::write(
        root.join("foo/Cargo.toml"),
        "[package]\nname='foo'\nversion='1.0.0'\n",
    )
    .unwrap();
    let updated = workspace.update(&std::collections::BTreeSet::from([ProjectFile::new(
        root.clone(),
        "foo/Cargo.toml",
    )]));
    crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&updated);
    {
        let _scope =
            crate::analyzer::rust::test_support::model_scope(updated.analyzer(), active.clone());
        let base = materialize(&updated);
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(updated.analyzer());
        let first = updated
            .ownership_procedure_handle(&base, &mut request)
            .unwrap();
        let first = first.available_value().expect("updated ownership");
        assert!(
            first
                .handle
                .semantics()
                .pointer_accesses()
                .iter()
                .any(|access| access.kind == PointerAccessKind::WriteWithoutDrop),
            "after manifest appeared: {:?}",
            omissions.captured_read_incompleteness()
        );
        let (second, reads) = capture_query_reads(updated.analyzer(), || {
            updated
                .ownership_procedure_handle(&base, &mut request)
                .unwrap()
        });
        assert!(
            Arc::ptr_eq(
                first.handle.artifact(),
                second.available_value().unwrap().handle.artifact()
            ),
            "updated ownership is memoized"
        );
        assert!(
            format!("{:?}", reads.keys()).contains("rust_unit_configuration"),
            "memo hit replays unit configuration: {:?}",
            reads.keys()
        );
    }
    let mut updated = updated;
    for (contents, expected) in [
        (
            Some("[package]\nname='foo'\nversion='1.0.0'\n[lib]\nname='std'\n"),
            false,
        ),
        (
            Some("[package]\nname='foo'\nversion='1.0.0'\n[lib]\nname='foo'\n"),
            true,
        ),
        (None, false),
    ] {
        let path = root.join("foo/Cargo.toml");
        if let Some(contents) = contents {
            std::fs::write(&path, contents).unwrap();
        } else {
            std::fs::remove_file(&path).unwrap();
        }
        updated = updated.update(&std::collections::BTreeSet::from([ProjectFile::new(
            root.clone(),
            "foo/Cargo.toml",
        )]));
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&updated);
        let has_write = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
                         request: &mut SemanticRequest<'_>| {
            let _scope = crate::analyzer::rust::test_support::model_scope(
                workspace.analyzer(),
                active.clone(),
            );
            let base = materialize(workspace);
            workspace
                .ownership_procedure_handle(&base, request)
                .unwrap()
                .available_value()
                .is_some_and(|selected| {
                    selected
                        .handle
                        .semantics()
                        .pointer_accesses()
                        .iter()
                        .any(|access| access.kind == PointerAccessKind::WriteWithoutDrop)
                })
        };
        assert_eq!(
            has_write(&updated, &mut request),
            expected,
            "warm {contents:?}"
        );
        let (fresh, _) = certified_analyzer(&root);
        let mut fresh_budget = SemanticBudget::default();
        assert_eq!(
            has_write(
                &fresh,
                &mut SemanticRequest::new(&mut fresh_budget, &cancellation)
            ),
            expected,
            "fresh {contents:?}"
        );
    }
}

#[test]
#[hardwon("#14438: a candidate patch was certified without the selected lock edge")]
fn ownership_standard_root_patch_lock_edits_match_fresh_results() {
    use crate::analyzer::semantic::PointerAccessKind;
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfoo={version='1'}\n[patch.crates-io]\nfoo={path='foo'}\n",
        ),
        (
            "src/lib.rs",
            "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
        ),
        ("foo/Cargo.toml", "[package]\nname='foo'\nversion='1.0.0'\n"),
        ("foo/src/lib.rs", ""),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (mut warm, _) = certified_analyzer(&root);
    let cancellation = CancellationToken::default();
    let active = Some(snapshot(
        brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
    ));
    let has_write = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer| {
        let _scope =
            crate::analyzer::rust::test_support::model_scope(workspace.analyzer(), active.clone());
        let base = materialize(workspace);
        let mut budget = SemanticBudget::default();
        workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .is_some_and(|selected| {
                selected
                    .handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .any(|access| access.kind == PointerAccessKind::WriteWithoutDrop)
            })
    };
    assert!(!has_write(&warm));
    assert!(!has_write(&warm));
    let local = "version=3\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo']\n[[package]]\nname='foo'\nversion='1.0.0'\n";
    let registry = "version=3\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)']\n[[package]]\nname='foo'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n[[package]]\nname='foo'\nversion='1.0.0'\n";
    for (contents, expected) in [(Some(local), true), (Some(registry), false), (None, false)] {
        let path = root.join("Cargo.lock");
        if let Some(contents) = contents {
            std::fs::write(path, contents).unwrap();
        } else {
            std::fs::remove_file(path).unwrap();
        }
        warm = warm.update(&std::collections::BTreeSet::from([ProjectFile::new(
            root.clone(),
            "Cargo.lock",
        )]));
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
        let (fresh, _) = certified_analyzer(&root);
        assert_eq!(has_write(&warm), expected, "warm after lock edit");
        assert_eq!(has_write(&fresh), expected, "fresh after lock edit");
    }
}

#[test]
#[hardwon("#14438: an explicit dependency rename to std must shadow the standard root")]
fn ownership_standard_root_rejects_dependency_renamed_to_std() {
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nstd={package='widget',version='1'}\n",
        ),
        (
            "src/lib.rs",
            "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let base = materialize(&workspace);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let selected = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap();
    assert!(
        selected
            .available_value()
            .unwrap()
            .handle
            .semantics()
            .pointer_accesses()
            .is_empty()
    );
}

#[test]
#[hardwon("#14438: an explicit package field equal to the dependency key shadows core")]
fn ownership_standard_root_rejects_same_name_explicit_package() {
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ncore={package='core',path='fake-core'}\n",
        ),
        (
            "src/lib.rs",
            "fn subject(p: *mut i32) { unsafe { ::core::ptr::write(p, 1); } }",
        ),
        (
            "fake-core/Cargo.toml",
            "[package]\nname='core'\nversion='1.0.0'\n[lib]\nname='fake_core'\n",
        ),
        ("fake-core/src/lib.rs", "pub fn fake() {}"),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let base = materialize(&workspace);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let selected = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap();
    assert!(
        selected
            .available_value()
            .unwrap()
            .handle
            .semantics()
            .pointer_accesses()
            .is_empty()
    );
}

#[test]
#[hardwon("#14438: a written alias must not borrow the standard root's lowering identity")]
fn ownership_standard_root_rejects_written_std_crate_alias() {
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (
            "src/lib.rs",
            "extern crate std as s; fn subject(p: *mut i32) { unsafe { s::ptr::write(p, 1); } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let base = materialize(&workspace);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let selected = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap();
    assert!(
        selected
            .available_value()
            .unwrap()
            .handle
            .semantics()
            .pointer_accesses()
            .is_empty()
    );
}

#[test]
#[hardwon("#14438: a registry lock pin must not certify a compatible local patch candidate")]
fn ownership_standard_root_rejects_registry_pinned_patch() {
    let lock = "version=3\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)']\n[[package]]\nname='foo'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n[[package]]\nname='foo'\nversion='1.0.0'\n";
    for requirement in ["'1'", "{version='1'}"] {
        let manifest = format!(
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfoo={requirement}\n[patch.crates-io]\nfoo={{path='foo'}}\n"
        );
        let (temp, _) = project(&[
            ("Cargo.toml", manifest.as_str()),
            ("Cargo.lock", lock),
            (
                "src/lib.rs",
                "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
            ),
            ("foo/Cargo.toml", "[package]\nname='foo'\nversion='1.0.0'\n"),
            ("foo/src/lib.rs", ""),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(&workspace);
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let selected = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert!(
            selected
                .available_value()
                .unwrap()
                .handle
                .semantics()
                .pointer_accesses()
                .is_empty(),
            "{requirement}"
        );
        let reasons = omissions.captured_read_incompleteness();
        assert!(
            format!("{reasons:?}").contains("PatchedDependencySelectionUnproven"),
            "{requirement}: {reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .all(|reason| reason.execution_cause().is_none())
        );
    }
}

#[test]
#[hardwon(
    "#14438: changing a crate root attribute must invalidate a certificate in an unchanged child"
)]
fn ownership_standard_root_tracks_root_attribute_edits() {
    use crate::analyzer::semantic::PointerAccessKind;
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        ),
        ("src/lib.rs", "mod shared;"),
        (
            "src/shared.rs",
            "fn subject(p: *mut i32) { unsafe { core::ptr::write(p, 1); } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let mut request = SemanticRequest::new(&mut budget, &cancellation);
    let selected = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
                    request: &mut SemanticRequest<'_>| {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let file = ProjectFile::new(root.clone(), "src/shared.rs");
        let mut base_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut base_budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone();
        let id = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("subject"))
            .unwrap()
            .id();
        let base = artifact.procedure_handle(id).unwrap();
        let outcome = workspace
            .ownership_procedure_handle(&base, request)
            .unwrap();
        outcome
            .available_value()
            .map(|v| {
                v.handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .any(|a| a.kind == PointerAccessKind::WriteWithoutDrop)
            })
            .unwrap_or(false)
    };
    assert!(selected(&workspace, &mut request));
    std::fs::write(root.join("src/lib.rs"), "#![no_core] mod shared;").unwrap();
    let updated = workspace.update(&std::collections::BTreeSet::from([ProjectFile::new(
        root.clone(),
        "src/lib.rs",
    )]));
    crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&updated);
    assert!(!selected(&updated, &mut request));
    let (fresh, _) = certified_analyzer(&root);
    let mut fresh_budget = SemanticBudget::default();
    assert!(!selected(
        &fresh,
        &mut SemanticRequest::new(&mut fresh_budget, &cancellation)
    ));
}

#[test]
#[hardwon("#14438: standard-root proofs share publication scans within a reader fence")]
fn standard_root_compilation_targets_reuse_one_scan_and_replay_receipts() {
    use brokk_bifrost_analysis::analyzer::IAnalyzer;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_core::attribution::{StatementObserver, observe_statements};
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Scans {
        publication: AtomicUsize,
        root_syntax: AtomicUsize,
        root_attributes: AtomicUsize,
    }
    impl StatementObserver for Scans {
        fn statement(&self, sql: &str) {
            if sql.starts_with("SELECT syntax.has_error FROM blobs AS blob") {
                self.root_syntax.fetch_add(1, Ordering::Relaxed);
            }
            // The attribute query starts from the admitted publication and
            // joins its attributes, so match the query's current entry point.
            if sql.starts_with(
                "SELECT attributes.name, attributes.arguments FROM rust_published_fact_blobs",
            ) {
                self.root_attributes.fetch_add(1, Ordering::Relaxed);
            }
            if sql.starts_with("SELECT binding.unit_key,")
                && !sql.contains(" AND binding.unit_key=?4")
            {
                self.publication.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    let mut files = vec![
        (
            "Cargo.toml".to_owned(),
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n".to_owned(),
        ),
        (
            "src/lib.rs".to_owned(),
            (0..32).map(|i| format!("mod m{i};\n")).collect::<String>(),
        ),
    ];
    files.extend((0..32).map(|i| (format!("src/m{i}.rs"), "pub fn subject() {}".to_owned())));
    let (temp, _) = project(&files);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, rust) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let cancellation = CancellationToken::default();
    let factory = super::super::native_points::RustDefinitionOperationFactory::new(
        workspace.analyzer(),
        &cancellation,
    )
    .unwrap();
    let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
    else {
        panic!("operation unavailable")
    };
    let _frame = rust.retained_operation_read_frame(&*operation).unwrap();
    let host = rust.inner.derivations().unwrap();
    let scans = Arc::new(Scans {
        publication: AtomicUsize::new(0),
        root_syntax: AtomicUsize::new(0),
        root_attributes: AtomicUsize::new(0),
    });
    let _observer = observe_statements(scans.clone());
    let path = "src/m0.rs".to_owned();
    let demand = || {
        host.demand_in_operation::<super::super::route_kinds::RustFileCompilationTargets>(
            workspace.analyzer(),
            &*operation,
            &path,
        )
    };
    let (first, first_reads) = capture_query_reads(workspace.analyzer(), demand);
    let (second, second_reads) = capture_query_reads(workspace.analyzer(), demand);
    assert!(matches!(first, Demanded::Available { .. }));
    assert!(matches!(second, Demanded::Available { .. }));
    assert!(
        first_reads.keys().iter().any(|read| matches!(read,
            brokk_bifrost_analysis::analyzer::ReadKey::Lookup {
                kind: brokk_bifrost_analysis::analyzer::read_ledger::LookupKind::Derivation(id), ..
            } if id.0 == "derivation:rust_file_compilation_targets:v1"
        )),
        "the receipt must contain the typed lookup"
    );
    assert_eq!(first_reads.unattributed_reads(), 0);
    assert_eq!(second_reads.unattributed_reads(), 0);
    assert_eq!(
        first_reads.keys(),
        second_reads.keys(),
        "typed lookup receipts must replay on hits"
    );
    super::super::configuration_kinds::REACHING_ROOT_INDEX_BUILDS.with(|count| count.set(0));
    super::super::configuration_kinds::INVOCATION_MEMBER_EXPANSIONS.with(|count| count.set(0));
    for i in 0..32 {
        let file = ProjectFile::new(root.clone(), format!("src/m{i}.rs"));
        let (answer, receipt) = capture_query_reads(workspace.analyzer(), || {
            super::super::external_calls::selected_standard_root(
                workspace.analyzer(),
                &*operation,
                &file,
                "std",
                Some(&cancellation),
            )
            .map(|proof| proof.root)
        });
        eprintln!("proof {i} unattributed={}", receipt.unattributed_reads());
        assert_eq!(answer, Some(RustStandardRoot::Std), "{i}");
    }
    assert_eq!(
        scans.publication.load(Ordering::Relaxed),
        1,
        "publication scans per request and fence"
    );
    assert_eq!(
        scans.root_syntax.load(Ordering::Relaxed),
        1,
        "one syntax read per root per fence"
    );
    assert_eq!(
        scans.root_attributes.load(Ordering::Relaxed),
        1,
        "one admitted attribute read per root per fence"
    );
    assert_eq!(
        super::super::configuration_kinds::REACHING_ROOT_INDEX_BUILDS.with(std::cell::Cell::get),
        1,
        "reaching-root index builds per request and fence"
    );
    assert_eq!(
        super::super::configuration_kinds::INVOCATION_MEMBER_EXPANSIONS.with(std::cell::Cell::get),
        1,
        "workspace membership expansions per root and fence"
    );
}

#[test]
#[hardwon("#14438: standard-root certificates must use the resolved canonical crate")]
fn standard_root_owner_rejects_incompatible_crate_aliases() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    for (source, name, expected) in [
        ("extern crate alloc as std; fn subject() {}", "std", None),
        ("extern crate core as std; fn subject() {}", "std", None),
        ("extern crate std as core; fn subject() {}", "core", None),
        ("extern crate std as s; fn subject() {}", "s", None),
        ("fn subject() {}", "alloc", None),
        ("fn subject() {}", "std", Some(RustStandardRoot::Std)),
        ("fn subject() {}", "core", Some(RustStandardRoot::Core)),
        ("#![no_core] fn subject() {}", "core", None),
        ("#![no_core] fn subject() {}", "std", None),
        (
            "#![cfg_attr(feature = \"x\", no_core)] fn subject() {}",
            "core",
            None,
        ),
        (
            "#![cfg_attr(feature = \"x\", no_std)] fn subject() {}",
            "core",
            Some(RustStandardRoot::Core),
        ),
        (
            "#![cfg_attr(feature = \"x\", no_std)] fn subject() {}",
            "std",
            None,
        ),
        ("extern crate self as core; fn subject() {}", "core", None),
        (
            "#[cfg(not(debug_assertions))] extern crate self as r#core; fn subject() {}",
            "core",
            None,
        ),
        (
            "#[cfg(not(debug_assertions))] extern crate self as r#std; fn subject() {}",
            "std",
            None,
        ),
        (
            "#![no_core] extern crate core; fn subject() {}",
            "core",
            None,
        ),
        ("#![no_std] extern crate std; fn subject() {}", "std", None),
    ] {
        let (temp, workspace) = fixture(source);
        let root = temp.path().canonicalize().unwrap().normalize();
        let file = ProjectFile::new(root, "src/lib.rs");
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let omissions = AnalyzerQueryScope::capturing_proof_completion(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("selected operation unavailable")
        };
        let actual = super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &file,
            name,
            Some(&cancellation),
        )
        .map(|proof| proof.root);
        assert_eq!(actual, expected, "{source}");
        if (source.starts_with("extern crate") && !source.starts_with("extern crate self"))
            || source.starts_with("#[cfg(not(debug_assertions))]")
        {
            let reasons = omissions.captured_read_incompleteness();
            assert!(
                format!("{reasons:?}").contains("standard_root_extern_names_unproven"),
                "{source}: {reasons:?}"
            );
            assert!(
                reasons
                    .iter()
                    .all(|reason| reason.execution_cause().is_none())
            );
        }
    }
}

#[test]
#[hardwon("#14438: a standard alias and a dependency could disagree about the canonical root")]
fn ownership_standard_root_rejects_canonical_alias_shadow() {
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfoo={path='foo'}\n",
        ),
        (
            "src/lib.rs",
            "extern crate core as std; fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
        ),
        (
            "foo/Cargo.toml",
            "[package]\nname='foo'\nversion='0.1.0'\n[lib]\nname='core'\n",
        ),
        ("foo/src/lib.rs", ""),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let base = materialize(&workspace);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let outcome = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap();
    assert!(
        outcome
            .available_value()
            .unwrap()
            .handle
            .semantics()
            .pointer_accesses()
            .is_empty()
    );
}

#[test]
#[hardwon("#14438: adding or removing an extern-crate alias must invalidate the ownership memo")]
fn ownership_standard_root_alias_edits_match_fresh_results() {
    use crate::analyzer::semantic::PointerAccessKind;
    let body = "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }";
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        ),
        ("src/lib.rs", body),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (mut warm, _) = certified_analyzer(&root);
    let cancellation = CancellationToken::default();
    let active = Some(snapshot(
        brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
    ));
    let has_write = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer| {
        let _scope =
            crate::analyzer::rust::test_support::model_scope(workspace.analyzer(), active.clone());
        let base = materialize(workspace);
        let mut budget = SemanticBudget::default();
        workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .is_some_and(|selected| {
                selected
                    .handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .any(|access| access.kind == PointerAccessKind::WriteWithoutDrop)
            })
    };
    assert!(has_write(&warm));
    assert!(has_write(&warm));
    for (source, expected) in [
        (format!("extern crate alloc as std; {body}"), false),
        (body.to_string(), true),
    ] {
        std::fs::write(root.join("src/lib.rs"), source).unwrap();
        warm = warm.update(&std::collections::BTreeSet::from([ProjectFile::new(
            root.clone(),
            "src/lib.rs",
        )]));
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
        let (fresh, _) = certified_analyzer(&root);
        assert_eq!(has_write(&warm), expected, "warm after alias edit");
        assert_eq!(has_write(&fresh), expected, "fresh after alias edit");
    }
}

#[test]
#[hardwon("#14438: standard pointer writes had no selected Cargo configuration certificate")]
fn ownership_standard_write_accepts_closed_cargo_inputs() {
    use crate::analyzer::semantic::PointerAccessKind;
    for (manifest, prefix, call) in [
        (
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            "",
            "std::ptr::write",
        ),
        (
            "[package]\nname='app'\nversion='0.1.0'\nedition='2015'\n",
            "",
            "std::ptr::write",
        ),
        (
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nother={path='other'}\n",
            "",
            "std::ptr::write",
        ),
        (
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nother={package='renamed-package',version='1'}\n",
            "",
            "std::ptr::write",
        ),
        (
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            "use std::ptr as raw;",
            "raw::write",
        ),
    ] {
        let source = format!("{prefix} fn subject(p: *mut i32) {{ unsafe {{ {call}(p, 1); }} }}");
        let (temp, _) = project(&[
            ("Cargo.toml", manifest),
            ("src/lib.rs", &source),
            (
                "other/Cargo.toml",
                "[package]\nname='other'\nversion='0.1.0'\n",
            ),
            ("other/src/lib.rs", ""),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(&workspace);
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let selected = outcome.available_value().expect("selected ownership");
        let reasons = omissions.captured_read_incompleteness();
        assert!(
            selected
                .handle
                .semantics()
                .pointer_accesses()
                .iter()
                .any(|access| access.kind == PointerAccessKind::WriteWithoutDrop),
            "{manifest} {prefix}: {reasons:?}"
        );
    }
}

#[test]
#[hardwon("#14438: an unrenamed dependency's library target could shadow std or core")]
fn ownership_standard_write_rejects_mounted_shadow_library() {
    for name in ["std", "core"] {
        let source =
            format!("fn subject(p: *mut i32) {{ unsafe {{ {name}::ptr::write(p, 1); }} }}");
        let library = format!("[package]\nname='foo'\nversion='1.0.0'\n[lib]\nname='{name}'\n");
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfoo={path='foo'}\n",
            ),
            ("src/lib.rs", &source),
            ("foo/Cargo.toml", &library),
            ("foo/src/lib.rs", ""),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert!(
            outcome
                .available_value()
                .unwrap()
                .handle
                .semantics()
                .pointer_accesses()
                .is_empty(),
            "{name}"
        );
    }
}

#[test]
#[hardwon(
    "#14438: a standard-root write ignored acquired Cargo configuration and unknown extern names"
)]
fn ownership_standard_write_refuses_recorded_configuration_gaps() {
    // #19912: configuration gaps stay with the unit's own activation proof,
    // so deterministic gaps are content; only acquisition failure is Provider.
    let manifest = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n";
    let source = "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }";
    for (manifest_suffix, config, included, expected) in [
        (
            "[dependencies]\nmystery='1'\n",
            "",
            "",
            "UnrenamedManifestNotSelected",
        ),
        (
            "",
            "[build]\nrustflags=['--extern=std=shadow']\n",
            "",
            "standard_root_rustflags_extern",
        ),
        (
            "",
            "include='extra.toml'\n",
            "[build]\nrustflags=['--extern=std=shadow']\n",
            "standard_root_rustflags_extern",
        ),
        (
            "",
            "[profile.dev]\nrustflags=['--extern=core=shadow']\n",
            "",
            "ProfileRustflags",
        ),
        (
            "[profile.dev]\nrustflags=['--extern=std=shadow']\n",
            "",
            "",
            "ProfileRustflags",
        ),
        ("", "[build]\nrustc-wrapper='custom'\n", "", "RustcWrapper"),
        ("[replace]\n'foo:1.0.0'={path='foo'}\n", "", "", "Replace"),
    ] {
        let manifest = format!("{manifest}{manifest_suffix}");
        let (temp, _) = project(&[
            ("Cargo.toml", manifest.as_str()),
            ("src/lib.rs", source),
            (".cargo/config.toml", config),
            (".cargo/extra.toml", included),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(&workspace);
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let selected = outcome.available_value().unwrap_or_else(|| panic!("refusal has no body: config={config:?}, manifest={manifest_suffix:?}, expected={expected}, reasons={:?}", omissions.captured_read_incompleteness()));
        assert!(
            selected.handle.semantics().pointer_accesses().is_empty(),
            "{expected}"
        );
        let reasons = omissions.captured_read_incompleteness();
        assert!(
            format!("{reasons:?}").contains(expected),
            "{expected}: {reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .all(|reason| reason.execution_cause().is_none()),
            "recorded configuration gaps are deterministic: {expected}: {reasons:?}"
        );
    }
}

#[test]
#[hardwon("#16133: malformed Cargo configuration may fail the shared acquired-view loader")]
fn ownership_standard_write_malformed_configuration_fails_closed() {
    let (temp, _) = crate::analyzer::rust::test_support::lazy_project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (
            "src/lib.rs",
            "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
        ),
        (".cargo/config.toml", "this is not TOML"),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) =
        crate::analyzer::rust::test_support::certified_analyzer_attempting_resolution(
            &root,
            "invalid recorded Cargo configuration input",
        );
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let base = materialize(&workspace);
    let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let outcome = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap();
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    use crate::analyzer::semantic::PointerAccessKind;

    let reasons = omissions.captured_read_incompleteness();
    let detail = format!("{reasons:?}");
    if let Some(selected) = outcome.available_value() {
        assert!(
            selected
                .handle
                .semantics()
                .pointer_accesses()
                .iter()
                .all(|access| access.kind != PointerAccessKind::WriteWithoutDrop),
            "malformed config admitted a Write: {detail}"
        );
    }
    // #16133: only some acquisition orders cause the shared loader to fail
    // before classification. When it loads, malformed bytes are Content.
    if detail.contains("StoreFailure") {
        assert!(outcome.available_value().is_none(), "{detail}");
        assert!(
            reasons.iter().any(|reason| {
                reason.execution_cause() == Some(DerivationExecutionCause::Provider)
            }),
            "{detail}"
        );
    } else if detail.contains("RustRouteUnavailable") {
        assert!(
            reasons.iter().any(|reason| {
                reason.execution_cause() == Some(DerivationExecutionCause::Provider)
            }),
            "{detail}"
        );
    } else {
        assert!(outcome.available_value().is_some(), "{detail}");
        assert!(
            detail.contains("standard_root_configuration_unmodeled"),
            "{detail}"
        );
        assert!(detail.contains("MalformedConfiguration"), "{detail}");
        // #19912: deterministic malformed configuration stays Content. The
        // StoreFailure branch above remains Provider because acquisition failed.
        assert!(
            reasons
                .iter()
                .all(|reason| reason.execution_cause().is_none()),
            "{detail}"
        );
    }
}

#[test]
#[hardwon(
    "#14334: per-target ownership reconstruction repeated file input preparation N times in one request"
)]
fn ownership_prepared_file_owner_prepares_once_across_n_procedures() {
    use crate::analyzer::semantic::PointerAccessWidth;
    let count = 6usize;
    let mut source = String::from("mod names { pub struct Marker; }\nuse names::*;\n");
    for index in 0..count {
        source.push_str(&format!(
            "fn subject{index}(p: *const u32) -> u32 {{ unsafe {{ *p }} }}\n"
        ));
    }
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='prepared_owner'\nversion='0.1.0'\nedition='2021'\n",
        ),
        ("src/lib.rs", &source),
    ]);
    // Analyzers canonicalize their root (macOS `/private/var`, Windows long names).
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let file = ProjectFile::new(root.clone(), "src/lib.rs");
    let cancellation = CancellationToken::default();
    let bases = {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone();
        let mut handles = (0..count)
            .map(|index| {
                let target_name = format!("subject{index}");
                let id = artifact
                    .procedures()
                    .iter()
                    .find(|procedure| {
                        procedure.locator().declaration().last_segment_name()
                            == Some(target_name.as_str())
                    })
                    .unwrap()
                    .id();
                artifact.procedure_handle(id).unwrap()
            })
            .collect::<Vec<_>>();
        handles.shrink_to_fit();
        handles
    };
    assert_eq!(bases.len(), count);
    assert!(bases.iter().all(|base| {
        base.semantics()
            .pointer_accesses()
            .iter()
            .all(|access| access.width == PointerAccessWidth::Unknown)
    }));

    // Run forward order twice and reverse order once: each request must prepare
    // file inputs once (not 1 + N) and produce identical per-target results and
    // request-level read receipts independent of demand order.
    let mut forward_receipt_digest = None;
    let mut reference_results = None;
    for order in [
        (0..count).collect::<Vec<_>>(),
        (0..count).collect::<Vec<_>>(),
        (0..count).rev().collect::<Vec<_>>(),
    ] {
        RUST_FILE_INPUT_PREPARATIONS.with(|preparations| preparations.set(0));
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let (per_target, reads) = capture_query_reads(workspace.analyzer(), || {
            let mut results = vec![None; count];
            let mut shared_backing = None;
            for index in order.iter().copied() {
                let mut budget = SemanticBudget::default();
                let outcome = workspace
                    .ownership_procedure_handle(
                        &bases[index],
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .unwrap();
                let selected = outcome
                    .available_value()
                    .expect("glob-guarded primitive width recovers");
                let widths = selected
                    .handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .map(|access| access.width)
                    .collect::<Vec<_>>();
                assert_eq!(widths, vec![PointerAccessWidth::Exact(4)]);
                let backing = selected
                    .handle
                    .artifact()
                    .shared_ownership_base()
                    .expect("shared native ownership base");
                if let Some(previous) = &shared_backing {
                    assert!(Arc::ptr_eq(previous, backing));
                } else {
                    shared_backing = Some(backing.clone());
                }
                results[index] = Some((selected.handle.artifact().materialization_id(), widths));
            }
            results
        });
        assert_eq!(
            RUST_FILE_INPUT_PREPARATIONS.with(std::cell::Cell::get),
            1,
            "one file preparation serves all {count} demanded procedures regardless of order"
        );
        if let Some(expected) = &reference_results {
            assert_eq!(&per_target, expected);
        } else {
            reference_results = Some(per_target);
        }
        if let Some(expected_digest) = forward_receipt_digest {
            assert_eq!(
                reads.digest(),
                expected_digest,
                "repeated and reordered requests carry identical read receipts"
            );
        } else {
            forward_receipt_digest = Some(reads.digest());
        }
    }

    // Cancellation stops cleanly and leaves no corrupted file slot for a later
    // normal request.
    {
        RUST_FILE_INPUT_PREPARATIONS.with(|preparations| preparations.set(0));
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let stopped = CancellationToken::default();
        stopped.cancel();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(&bases[0], &mut SemanticRequest::new(&mut budget, &stopped))
            .unwrap();
        assert!(matches!(
            outcome,
            SemanticOutcome::Unknown { partial: None, .. }
        ));
        assert_eq!(RUST_FILE_INPUT_PREPARATIONS.with(std::cell::Cell::get), 0);
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &bases[0],
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert!(outcome.available_value().is_some());
        assert_eq!(RUST_FILE_INPUT_PREPARATIONS.with(std::cell::Cell::get), 1);
    }

    // All-or-nothing retention refusal: under a zero-capacity retention budget
    // the file base retains no partial prepared backing, so every target falls
    // back to cold preparation (1 for base + N for targets) while preserving
    // identical recovered answers.
    {
        let refuse_budget = brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing();
        let uncached =
            crate::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun_with_budget(
                crate::inline_project::certified_project_at(&root),
                brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
                &refuse_budget,
            )
            .expect("zero-retention workspace builds");
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&uncached);
        let outcome = uncached
            .ensure_semantic_ir_for_languages(
                &[brokk_bifrost_core::analyzer::model::Language::Rust],
                &CancellationToken::default(),
                &CancellationToken::default(),
            )
            .expect("ensure zero-retention fixture semantic IR");
        assert!(
            matches!(
                outcome,
                brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
            ),
            "{outcome:?}"
        );
        let _scope = AnalyzerQueryScope::new(uncached.analyzer());
        let mut mat_budget = SemanticBudget::default();
        let artifact = uncached
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut mat_budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone();
        RUST_FILE_INPUT_PREPARATIONS.with(|preparations| preparations.set(0));
        for index in 0..count {
            let target_name = format!("subject{index}");
            let id = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure.locator().declaration().last_segment_name()
                        == Some(target_name.as_str())
                })
                .unwrap()
                .id();
            let base = artifact.procedure_handle(id).unwrap();
            let mut budget = SemanticBudget::default();
            let outcome = uncached
                .ownership_procedure_handle(
                    &base,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            let selected = outcome
                .available_value()
                .expect("cold fallback still recovers primitive widths");
            assert!(
                selected
                    .handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .all(|access| access.width == PointerAccessWidth::Exact(4))
            );
        }
        assert_eq!(
            RUST_FILE_INPUT_PREPARATIONS.with(std::cell::Cell::get),
            1 + count,
            "retention refusal drops the entire backing and recomputes per target"
        );
    }

    // A saved edit invalidates the prepared file base and prepares the edited
    // source once across all N procedures.
    {
        let edited = source.replace("u32", "u16");
        std::fs::write(root.join("src/lib.rs"), &edited).unwrap();
        let overlaid = workspace.update_all();
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&overlaid);
        assert!(matches!(
            overlaid
                .ensure_semantic_ir_for_languages(&[Language::Rust], &cancellation, &cancellation,)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ));
        RUST_FILE_INPUT_PREPARATIONS.with(|preparations| preparations.set(0));
        RUST_NATIVE_LOWERINGS.with(|lowerings| lowerings.set(0));
        let _scope = AnalyzerQueryScope::new(overlaid.analyzer());
        let mut mat_budget = SemanticBudget::default();
        let artifact = overlaid
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut mat_budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone();
        for index in 0..count {
            let target_name = format!("subject{index}");
            let id = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure.locator().declaration().last_segment_name()
                        == Some(target_name.as_str())
                })
                .unwrap()
                .id();
            let base = artifact.procedure_handle(id).unwrap();
            let mut budget = SemanticBudget::default();
            let outcome = overlaid
                .ownership_procedure_handle(
                    &base,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            let selected = outcome
                .available_value()
                .expect("the saved edit preserves the native body");
            assert!(
                selected
                    .handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .all(|access| access.width == PointerAccessWidth::Exact(2)),
                "the narrowed native access keeps its exact width"
            );
        }
        let native_publications = RUST_NATIVE_LOWERINGS.with(std::cell::Cell::get);
        let total_preparations = RUST_FILE_INPUT_PREPARATIONS.with(std::cell::Cell::get);
        let _ = native_publications;
        assert_eq!(
            total_preparations, 1,
            "the edited source prepares ownership inputs once across all {count} procedures"
        );
    }
}

#[test]
#[hardwon(
    "#13502: active query cancellation on selected root or glob proofs must stop as cancelled rather than complete or panic"
)]
fn active_query_cancellation_stops_selected_root_and_glob_proofs() {
    for source in [
        "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
        "mod local { pub struct Other; } use local::*; fn subject(p: *mut u32) { unsafe { *p = 1; } }",
    ] {
        let (_temp, workspace) = fixture(source);
        let base = materialize(&workspace);
        let query_cancelled = CancellationToken::default();
        query_cancelled.cancel();
        let request_live = CancellationToken::default();
        let _scope = AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &query_cancelled);
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &request_live),
            )
            .unwrap();
        assert!(
            matches!(
                outcome,
                SemanticOutcome::Cancelled { .. } | SemanticOutcome::Unknown { partial: None, .. }
            ),
            "active query cancellation must not return Complete: {source}: {outcome:?}"
        );
        assert!(
            omissions
                .captured_read_incompleteness()
                .iter()
                .any(|reason| {
                    reason.execution_cause()
                        == Some(crate::analyzer::read_ledger::DerivationExecutionCause::Cancelled)
                }),
            "active query cancellation must record a Cancelled stop: {source}: {:?}",
            omissions.captured_read_incompleteness()
        );
    }
}

#[test]
#[hardwon(
    "#15503: lower ownership procedure and file-base memos must isolate distinct pinned model snapshots"
)]
fn ownership_procedure_and_file_base_memos_isolate_nested_model_snapshots() {
    use crate::analyzer::i_analyzer::QueryReadReceipt;

    const TWO_PROCS: &str = r#"fn subject_a() {
    println!("{}", { struct X; 1 });
    let p = std::alloc::alloc(layout);
    std::alloc::dealloc(p, layout);
}

fn subject_b() {
    println!("{}", { struct Y; 2 });
    let p = std::alloc::alloc(layout);
    std::alloc::dealloc(p, layout);
}"#;

    let (_temp, workspace) = fixture(TWO_PROCS);
    let file = ProjectFile::new(
        workspace.analyzer().project().root().to_path_buf(),
        "src/lib.rs",
    );
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(&file, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap()
        .available_value()
        .unwrap()
        .clone();
    let handle_named = |name: &str| {
        let id = artifact
            .procedures()
            .iter()
            .find(|procedure| procedure.locator().declaration().last_segment_name() == Some(name))
            .unwrap()
            .id();
        artifact.procedure_handle(id).unwrap()
    };
    let base_a = handle_named("subject_a");
    let base_b = handle_named("subject_b");

    let m1 = snapshot(brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION);
    let m2 = snapshot("0000000000000000000000000000000000000000");
    let m1_key =
        crate::analyzer::ReadKey::Models(workspace.analyzer().model_snapshot_digest(Some(&m1)));
    let m2_key =
        crate::analyzer::ReadKey::Models(workspace.analyzer().model_snapshot_digest(Some(&m2)));
    assert_ne!(m1_key, m2_key);

    let _outer = AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        crate::analyzer::semantic_model::SemanticModelInput::Activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(m1),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        ),
    );
    let mut request = SemanticRequest::new(&mut budget, &cancellation);
    let (warm_a_m1, m1_reads) = capture_query_reads(workspace.analyzer(), || {
        workspace
            .ownership_procedure_handle(&base_a, &mut request)
            .unwrap()
    });
    let warm_a_m1 = warm_a_m1.available_value().unwrap().clone();
    assert_eq!(warm_a_m1.side, CandidateProcedureSide::Alternate);
    assert!(!warm_a_m1.handle.semantics().pointer_origins().is_empty());
    assert!(m1_reads.keys().contains(&m1_key));
    assert!(!m1_reads.keys().contains(&m2_key));

    // Nested distinct snapshot M2 must miss both ownership_files (subject_b,
    // first call under M2!) and ownership_procedures (subject_a), both directly
    // and inside capture_deferred.
    {
        let _inner = AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            crate::analyzer::semantic_model::SemanticModelInput::Activation(
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    Some(m2),
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                ),
            ),
        );

        // File-base memo isolation: subject_b has never been queried under M1
        // or M2, so it misses ownership_procedures and must rebuild its file
        // base under M2 rather than hitting M1's ownership_files slot.
        let preps_before = RUST_FILE_INPUT_PREPARATIONS.with(std::cell::Cell::get);
        let (m2_b, m2_b_reads) = capture_query_reads(workspace.analyzer(), || {
            workspace
                .ownership_procedure_handle(&base_b, &mut request)
                .unwrap()
        });
        let preps_after = RUST_FILE_INPUT_PREPARATIONS.with(std::cell::Cell::get);
        assert!(
            preps_after > preps_before,
            "M2 must construct its own ownership file base instead of reusing M1's file slot"
        );
        assert!(
            matches!(m2_b, SemanticOutcome::Unknown { partial: None, .. }),
            "M2 subject_b must refuse unverified stdlib revision: {m2_b:?}"
        );
        assert!(m2_b_reads.keys().contains(&m2_key));
        assert!(!m2_b_reads.keys().contains(&m1_key));

        let (m2_a, m2_a_reads) = capture_query_reads(workspace.analyzer(), || {
            workspace
                .ownership_procedure_handle(&base_a, &mut request)
                .unwrap()
        });
        assert!(
            matches!(m2_a, SemanticOutcome::Unknown { partial: None, .. }),
            "M2 must not receive M1's admitted Alternate from ownership_procedures: {m2_a:?}"
        );
        assert!(m2_a_reads.keys().contains(&m2_key));
        assert!(!m2_a_reads.keys().contains(&m1_key));

        let (m2_deferred_a, m2_deferred_receipt) =
            QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
                workspace
                    .ownership_procedure_handle(&base_a, &mut request)
                    .unwrap()
            });
        assert!(
            matches!(
                m2_deferred_a,
                SemanticOutcome::Unknown { partial: None, .. }
            ),
            "nested M2 inside capture_deferred must not hit M1's outer memo: {m2_deferred_a:?}"
        );
        let (_, replayed_deferred_reads) = capture_query_reads(workspace.analyzer(), || {
            m2_deferred_receipt.replay(workspace.analyzer());
        });
        assert!(replayed_deferred_reads.keys().contains(&m2_key));
        assert!(!replayed_deferred_reads.keys().contains(&m1_key));

        // Cross-snapshot replay of M1's guarded handle must be refused under M2.
        let (cross_replay, cross_replay_reads) = capture_query_reads(workspace.analyzer(), || {
            workspace
                .replay_ownership_procedure_handle(&warm_a_m1.handle, &mut request)
                .unwrap()
        });
        assert!(
            matches!(cross_replay, SemanticOutcome::Complete { value: None, .. }),
            "M1's guarded handle must not replay under M2"
        );
        assert!(!cross_replay_reads.keys().contains(&m1_key));
    }

    // Returning to outer M1 preserves M1's warm handle and receipt.
    let (rehit_a_m1, rehit_reads) = capture_query_reads(workspace.analyzer(), || {
        workspace
            .ownership_procedure_handle(&base_a, &mut request)
            .unwrap()
    });
    let rehit_a_m1 = rehit_a_m1.available_value().unwrap();
    assert!(Arc::ptr_eq(
        warm_a_m1.handle.artifact(),
        rehit_a_m1.handle.artifact()
    ));
    assert!(rehit_reads.keys().contains(&m1_key));
    assert!(!rehit_reads.keys().contains(&m2_key));

    let (replayed_m1, replayed_m1_reads) = capture_query_reads(workspace.analyzer(), || {
        workspace
            .replay_ownership_procedure_handle(&warm_a_m1.handle, &mut request)
            .unwrap()
    });
    assert_eq!(
        replayed_m1.available_value().unwrap().as_ref().unwrap(),
        &warm_a_m1.handle
    );
    assert!(replayed_m1_reads.keys().contains(&m1_key));
}

#[test]
#[hardwon(
    "#15503: sequential live model publication in an unpinned scope must isolate ownership memos"
)]
fn ownership_memos_isolate_sequential_live_snapshot_swap_in_unpinned_scope() {
    use crate::analyzer::i_analyzer::{PolicyCompletionOwner, QueryReadReceipt};

    let (_temp, workspace) = fixture(SOURCE);
    let base = materialize(&workspace);
    let m1 = snapshot(brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION);
    let m2 = snapshot("0000000000000000000000000000000000000000");
    let m1_key =
        crate::analyzer::ReadKey::Models(workspace.analyzer().model_snapshot_digest(Some(&m1)));
    let m2_key =
        crate::analyzer::ReadKey::Models(workspace.analyzer().model_snapshot_digest(Some(&m2)));
    let caches = workspace
        .analyzer()
        .snapshot_caches()
        .expect("rust analyzer snapshot caches");

    caches.publish_semantic_model_snapshot_for_test(&m1);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let completion_owner = Arc::new(PolicyCompletionOwner::default());
    let _owner = completion_owner.install();
    let _unpinned = AnalyzerQueryScope::new_unpinned_for_test(workspace.analyzer());

    let mut request = SemanticRequest::new(&mut budget, &cancellation);
    let (warm_m1, warm_m1_reads) = capture_query_reads(workspace.analyzer(), || {
        workspace
            .ownership_procedure_handle(&base, &mut request)
            .unwrap()
    });
    let warm_m1 = warm_m1.available_value().unwrap().clone();
    assert_eq!(warm_m1.side, CandidateProcedureSide::Alternate);
    assert!(warm_m1_reads.keys().contains(&m1_key));

    // Unpinned warm hit and replay under capture_deferred do not open a new
    // AnalyzerQueryScope or inject fresh PolicyCompletionOwner errors.
    let errors_before = completion_owner.errors().len();
    let (hit_m1, hit_receipt) = QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
        workspace
            .ownership_procedure_handle(&base, &mut request)
            .unwrap()
    });
    assert!(Arc::ptr_eq(
        warm_m1.handle.artifact(),
        hit_m1.available_value().unwrap().handle.artifact()
    ));
    let (replayed_m1, replay_receipt) =
        QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
            workspace
                .replay_ownership_procedure_handle(&warm_m1.handle, &mut request)
                .unwrap()
        });
    assert_eq!(
        replayed_m1.available_value().unwrap().as_ref().unwrap(),
        &warm_m1.handle
    );
    assert_eq!(hit_receipt.digest(), replay_receipt.digest());
    assert_eq!(completion_owner.errors().len(), errors_before);

    // Publish distinct live snapshot M2 inside the same unpinned outer scope.
    caches.publish_semantic_model_snapshot_for_test(&m2);
    let (after_swap, after_swap_reads) = capture_query_reads(workspace.analyzer(), || {
        workspace
            .ownership_procedure_handle(&base, &mut request)
            .unwrap()
    });
    assert!(
        matches!(after_swap, SemanticOutcome::Unknown { partial: None, .. }),
        "sequential live publication M2 must miss M1's memo entry: {after_swap:?}"
    );
    assert!(after_swap_reads.keys().contains(&m2_key));
    assert!(!after_swap_reads.keys().contains(&m1_key));

    let refused_replay = workspace
        .replay_ownership_procedure_handle(&warm_m1.handle, &mut request)
        .unwrap();
    assert!(matches!(
        refused_replay,
        SemanticOutcome::Complete { value: None, .. }
    ));
}

#[test]
#[hardwon("#14377: nonempty snapshot keys cannot stand in for an absent overlay read")]
fn ownership_nonempty_snapshot_and_absent_overlay_have_distinct_model_keys() {
    use brokk_bifrost_analysis::analyzer::derivation_host::verify_query_receipt_for_test;
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
    let (_temp, workspace) = fixture("fn subject() {}\n");
    let analyzer = workspace.analyzer();
    let selected = snapshot("distinct-model-keys");
    assert!(!selected.active_models().shards().is_empty());
    assert!(selected.semantic_model_overlay().is_none());
    let active_key = analyzer.model_snapshot_digest(Some(&selected));
    assert_ne!(active_key, analyzer.model_set_digest(None));
    let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
        analyzer,
        SemanticModelActivationRead::for_test(Some(selected), SemanticModelOverlayStatus::Ready),
    );
    let (_, snapshot_reads) = QueryReadReceipt::capture_deferred(analyzer, || {
        let _ = analyzer.active_semantic_model_snapshot();
    });
    assert!(verify_query_receipt_for_test(
        Some(&workspace),
        analyzer,
        &snapshot_reads,
        &CancellationToken::default()
    ));
    let (_, overlay_reads) = QueryReadReceipt::capture_deferred(analyzer, || {
        let _ = analyzer.semantic_model_overlay_read().published();
    });
    assert!(!overlay_reads.incomplete_reasons().is_empty());
    assert!(!verify_query_receipt_for_test(
        Some(&workspace),
        analyzer,
        &overlay_reads,
        &CancellationToken::default()
    ));
}

#[test]
fn b0_three_ingredient_executable_hit_and_v7_cost() {
    use crate::analyzer::i_analyzer::QueryReadIncomplete;
    use crate::analyzer::multi_analyzer::resolve_analyzer;
    use crate::analyzer::rust::{RustAnalyzer, TestExecutableHook, with_test_executable_hook};
    use crate::analyzer::semantic::ProcedureInterpretation;
    use crate::analyzer::semantic::service::{
        ExecutableProcedureBuild, ExecutableRuleOutcome, OwnershipFileBase, OwnershipFileBuild,
    };
    use brokk_bifrost_analysis::IAnalyzer;
    use brokk_bifrost_rust::graph_support::{
        RustFactSource, RustGlobNameAbsence, RustGlobNamespace,
    };
    use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKind;
    use std::cell::Cell;
    use std::time::Instant;

    const THREE_INGREDIENT_SOURCE: &str = r#"mod local_types {
    pub struct Marker;
}
use local_types::*;
use std::collections::*;

fn subject(x: u32) -> u32 {
    x + 1
}
"#;

    thread_local! {
        static LOWER_CALLS: Cell<usize> = const { Cell::new(0) };
        static FILE_BASE_CALLS: Cell<usize> = const { Cell::new(0) };
    }
    LOWER_CALLS.with(|c| c.set(0));
    FILE_BASE_CALLS.with(|c| c.set(0));

    let (_temp, workspace) = fixture(THREE_INGREDIENT_SOURCE);
    let _scope = AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        crate::analyzer::semantic_model::SemanticModelInput::Activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(snapshot(
                    brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
                )),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        ),
    );
    let base = materialize(&workspace);
    let rust = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).expect("Rust delegate");
    let derivations = rust.derivations().expect("Rust derivations");

    let hook = TestExecutableHook {
        may_refine: |_| true,
        file_base: |workspace, base, _request| {
            FILE_BASE_CALLS.with(|c| c.set(c.get() + 1));
            let file = ProjectFile::new(
                workspace.analyzer().project().root().to_path_buf(),
                base.artifact().key().path().as_path(),
            );
            let _ = workspace.analyzer().project().read_file_snapshot(&file);
            let count = base.artifact().procedures().len();
            let base_slot = OwnershipFileBase {
                artifact: base.artifact().clone(),
                native_work: vec![SemanticWork::default(); count].into_boxed_slice(),
                native_rows: vec![SemanticWork::default(); count].into_boxed_slice(),
                prepass_work: SemanticWork::default(),
                native_peaks: vec![
                    crate::analyzer::semantic::SemanticAdmissionPeak::default();
                    count
                ]
                .into_boxed_slice(),
                prepared_inputs: None,
                metadata_charge: brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                    workspace.retention_budget(),
                    64,
                ),
            };
            Ok(SemanticOutcome::Complete {
                value: Some(OwnershipFileBuild {
                    base: Arc::new(base_slot),
                    target: None,
                }),
                work: SemanticWork::default(),
            })
        },
        interpret: |workspace, base, _shared, rules, request| {
            LOWER_CALLS.with(|c| c.set(c.get() + 1));
            let file = ProjectFile::new(
                workspace.analyzer().project().root().to_path_buf(),
                base.artifact().key().path().as_path(),
            );
            let source = std::fs::read_to_string(file.abs_path()).expect("read lib.rs");
            let local_start = source.find("use local_types::*;").expect("local glob");
            let ext_start = source.find("use std::collections::*;").expect("ext glob");
            let rust = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).expect("Rust");

            // Rule 1 (Realized): consults BOTH a realized local glob (ClosedAbsent ->
            // Recompute children RustFileUnits + RustUnitInputs) AND an external glob
            // (std::collections::* -> NotReusable RustLocalGlobNameAbsence) + Models.
            let realized = rules.capture(request, |analyzer, _request| {
                let local_answer = rust.local_glob_name_absence(
                    &file,
                    local_start,
                    &["local_types".to_owned()],
                    RustGlobNamespace::Type,
                    "u32",
                );
                assert_eq!(
                    local_answer,
                    RustGlobNameAbsence::ClosedAbsent,
                    "local_types::* must prove ClosedAbsent"
                );
                let ext_answer = rust.local_glob_name_absence(
                    &file,
                    ext_start,
                    &["std".to_owned(), "collections".to_owned()],
                    RustGlobNamespace::Type,
                    "u32",
                );
                assert!(ext_answer.is_inventory_unavailable());
                assert_eq!(ext_answer, RustGlobNameAbsence::SelectedGlobRouteMissing);
                let _models = analyzer.active_semantic_models();
                Ok(SemanticOutcome::Complete {
                    value: ExecutableRuleOutcome::Realized(()),
                    work: SemanticWork::default(),
                })
            })?;
            assert!(matches!(
                realized,
                SemanticOutcome::Complete {
                    value: Some(()),
                    ..
                }
            ));

            // Rule 2 (Pending): optional unserved observation with Provider cause.
            let pending = rules.capture(request, |analyzer, _request| {
                analyzer.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable),
                    scope: QueryReadIncomplete::GLOBAL_STOP,
                });
                Ok(SemanticOutcome::Complete {
                    value: ExecutableRuleOutcome::<()>::Pending,
                    work: SemanticWork::default(),
                })
            })?;
            assert!(matches!(
                pending,
                SemanticOutcome::Complete { value: None, .. }
            ));

            let prepared = super::semantic_lowering_tests::prepare_fixture(&source);
            let SemanticOutcome::Complete { mut value, .. } = lower_rust_file(
                &file,
                &prepared,
                &SemanticBudget::default(),
                request.cancellation,
                workspace.retention_budget(),
                lower_lexical_procedure,
            )
            .expect("lower rust file") else {
                panic!("expected complete lower_rust_file");
            };
            let parts = value.swap_remove(base.id().index());
            Ok(SemanticOutcome::Complete {
                value: Some(ExecutableProcedureBuild { parts }),
                work: SemanticWork::default(),
            })
        },
    };

    with_test_executable_hook(hook, || {
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let file_units_id = crate::analyzer::rust::route_kinds::RustFileUnits::ID;
        let glob_id = crate::analyzer::rust::route_kinds::RustLocalGlobNameAbsence::ID;

        // 1st acquisition (cold): must lower once and capture all 3 ingredients.
        let t_cold = Instant::now();
        let (first, first_receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(workspace.analyzer(), || {
                workspace
                    .executable_procedure_handle(
                        &base,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .unwrap()
            });
        let cold_us = t_cold.elapsed().as_micros();
        let first_selected = first
            .available_value()
            .expect("cold 3-ingredient executable acquisition must complete")
            .clone();
        assert_eq!(
            first_selected.handle.interpretation(),
            ProcedureInterpretation::ExecutableAlternate
        );
        assert_eq!(LOWER_CALLS.with(Cell::get), 1);
        assert!(
            first_receipt.incomplete_reasons().iter().any(|r| matches!(
                r.base_cause(),
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable),
                    ..
                }
            )),
            "cold acquisition must emit pending unserved observation"
        );

        let fu_after_cold = derivations.counters(file_units_id);
        let glob_after_cold = derivations.counters(glob_id);

        // 2nd acquisition (1st warm hit): must verify true and lower 0 additional times.
        let t_hit1 = Instant::now();
        let (second, second_receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(workspace.analyzer(), || {
                workspace
                    .executable_procedure_handle(
                        &base,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .unwrap()
            });
        let hit1_us = t_hit1.elapsed().as_micros();
        let second_selected = second
            .available_value()
            .expect("2nd acquisition must hit verified executable memo")
            .clone();
        assert_eq!(second_selected.handle, first_selected.handle);
        assert_eq!(
            LOWER_CALLS.with(Cell::get),
            1,
            "2nd acquisition must lower 0 times"
        );
        assert_eq!(
            FILE_BASE_CALLS.with(Cell::get),
            1,
            "file_base must not rebuild on hit"
        );
        assert!(
            second_receipt.incomplete_reasons().iter().any(|r| matches!(
                r.base_cause(),
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable),
                    ..
                }
            )),
            "warm hit must replay pending unserved observation"
        );

        let fu_after_hit1 = derivations.counters(file_units_id);
        let glob_after_hit1 = derivations.counters(glob_id);

        // 10 steady warm hits in the same query.
        let mut steady_us = Vec::new();
        for _ in 0..10 {
            let t = Instant::now();
            let hit = workspace
                .executable_procedure_handle(
                    &base,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            steady_us.push(t.elapsed().as_micros());
            assert_eq!(hit.available_value().unwrap().handle, first_selected.handle);
        }
        steady_us.sort_unstable();
        let steady_median_us = steady_us[steady_us.len() / 2];
        assert_eq!(LOWER_CALLS.with(Cell::get), 1);

        let fu_after_steady = derivations.counters(file_units_id);
        let glob_after_steady = derivations.counters(glob_id);

        // Exact replay via executable_procedure_handle(&first_selected.handle).
        let t_replay = Instant::now();
        let (replayed, replay_receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(workspace.analyzer(), || {
                workspace
                    .executable_procedure_handle(
                        &first_selected.handle,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .unwrap()
            });
        let replay_us = t_replay.elapsed().as_micros();
        assert_eq!(
            replayed.available_value().unwrap().handle,
            first_selected.handle
        );
        assert_eq!(LOWER_CALLS.with(Cell::get), 1);
        assert!(
            replay_receipt.incomplete_reasons().iter().any(|r| matches!(
                r.base_cause(),
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable),
                    ..
                }
            )),
            "exact replay must also replay pending unserved observation"
        );

        eprintln!(
            "[V7-COST] cold_us={cold_us} first_warm_hit_us={hit1_us} steady_hit_median_us={steady_median_us} exact_replay_us={replay_us} \
             file_units_recompute(cold={},hit1_delta={},steady10_delta={}) \
             glob_recompute(cold={},hit1_delta={},steady10_delta={})",
            fu_after_cold.recomputed,
            fu_after_hit1
                .recomputed
                .saturating_sub(fu_after_cold.recomputed),
            fu_after_steady
                .recomputed
                .saturating_sub(fu_after_hit1.recomputed),
            glob_after_cold.recomputed,
            glob_after_hit1
                .recomputed
                .saturating_sub(glob_after_cold.recomputed),
            glob_after_steady
                .recomputed
                .saturating_sub(glob_after_hit1.recomputed),
        );
        assert_eq!(
            fu_after_hit1
                .recomputed
                .saturating_sub(fu_after_cold.recomputed),
            1,
            "single verification call must share one ReaderBinding across all derivation keys in the receipt"
        );
        assert_eq!(
            fu_after_steady
                .recomputed
                .saturating_sub(fu_after_hit1.recomputed),
            10,
            "each top-level verification opens a fresh transaction-scoped ReaderBinding (1 RustFileUnits recompute per call, not per key)"
        );
    });
}

#[test]
fn b0_opaque_only_glob_executable_hit() {
    use crate::analyzer::multi_analyzer::resolve_analyzer;
    use crate::analyzer::rust::{RustAnalyzer, TestExecutableHook, with_test_executable_hook};
    use crate::analyzer::semantic::ProcedureInterpretation;
    use crate::analyzer::semantic::service::{
        ExecutableProcedureBuild, ExecutableRuleOutcome, OwnershipFileBase, OwnershipFileBuild,
    };
    use brokk_bifrost_rust::graph_support::{
        RustFactSource, RustGlobNameAbsence, RustGlobNamespace,
    };
    use std::cell::Cell;

    const OPAQUE_ONLY_SOURCE: &str = r#"use std::collections::*;

fn subject(x: u32) -> u32 {
    x + 1
}
"#;

    thread_local! {
        static OPAQUE_LOWER_CALLS: Cell<usize> = const { Cell::new(0) };
    }
    OPAQUE_LOWER_CALLS.with(|c| c.set(0));

    let (_temp, workspace) = fixture(OPAQUE_ONLY_SOURCE);
    let _scope = AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        crate::analyzer::semantic_model::SemanticModelInput::Activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(snapshot(
                    brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
                )),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        ),
    );
    let base = materialize(&workspace);

    let hook = TestExecutableHook {
        may_refine: |_| true,
        file_base: |workspace, base, _request| {
            let count = base.artifact().procedures().len();
            let base_slot = OwnershipFileBase {
                artifact: base.artifact().clone(),
                native_work: vec![SemanticWork::default(); count].into_boxed_slice(),
                native_rows: vec![SemanticWork::default(); count].into_boxed_slice(),
                prepass_work: SemanticWork::default(),
                native_peaks: vec![
                    crate::analyzer::semantic::SemanticAdmissionPeak::default();
                    count
                ]
                .into_boxed_slice(),
                prepared_inputs: None,
                metadata_charge: brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                    workspace.retention_budget(),
                    64,
                ),
            };
            Ok(SemanticOutcome::Complete {
                value: Some(OwnershipFileBuild {
                    base: Arc::new(base_slot),
                    target: None,
                }),
                work: SemanticWork::default(),
            })
        },
        interpret: |workspace, base, _shared, rules, request| {
            OPAQUE_LOWER_CALLS.with(|c| c.set(c.get() + 1));
            let file = ProjectFile::new(
                workspace.analyzer().project().root().to_path_buf(),
                base.artifact().key().path().as_path(),
            );
            let source = std::fs::read_to_string(file.abs_path()).expect("read lib.rs");
            let ext_start = source.find("use std::collections::*;").expect("ext glob");
            let rust = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).expect("Rust");

            let realized = rules.capture(request, |_analyzer, _request| {
                let ext_answer = rust.local_glob_name_absence(
                    &file,
                    ext_start,
                    &["std".to_owned(), "collections".to_owned()],
                    RustGlobNamespace::Type,
                    "u32",
                );
                assert!(ext_answer.is_inventory_unavailable());
                assert_eq!(ext_answer, RustGlobNameAbsence::SelectedGlobRouteMissing);
                Ok(SemanticOutcome::Complete {
                    value: ExecutableRuleOutcome::Realized(()),
                    work: SemanticWork::default(),
                })
            })?;
            assert!(matches!(
                realized,
                SemanticOutcome::Complete {
                    value: Some(()),
                    ..
                }
            ));

            let prepared = super::semantic_lowering_tests::prepare_fixture(&source);
            let SemanticOutcome::Complete { mut value, .. } = lower_rust_file(
                &file,
                &prepared,
                &SemanticBudget::default(),
                request.cancellation,
                workspace.retention_budget(),
                lower_lexical_procedure,
            )
            .expect("lower rust file") else {
                panic!("expected complete lower_rust_file");
            };
            let parts = value.swap_remove(base.id().index());
            Ok(SemanticOutcome::Complete {
                value: Some(ExecutableProcedureBuild { parts }),
                work: SemanticWork::default(),
            })
        },
    };

    with_test_executable_hook(hook, || {
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();

        let first = workspace
            .executable_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .expect("opaque-only glob cold executable acquisition must complete")
            .clone();
        assert_eq!(
            first.handle.interpretation(),
            ProcedureInterpretation::ExecutableAlternate
        );
        assert_eq!(OPAQUE_LOWER_CALLS.with(Cell::get), 1);

        let second = workspace
            .executable_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .expect("opaque-only glob warm hit must succeed")
            .clone();
        assert_eq!(second.handle, first.handle);
        assert_eq!(
            OPAQUE_LOWER_CALLS.with(Cell::get),
            1,
            "opaque-only glob warm hit must lower 0 additional times"
        );

        let replayed = workspace
            .executable_procedure_handle(
                &first.handle,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .expect("opaque-only glob exact replay must succeed")
            .clone();
        assert_eq!(replayed.handle, first.handle);
        assert_eq!(OPAQUE_LOWER_CALLS.with(Cell::get), 1);
    });
}

#[test]
fn b0_declined_optional_candidate_selection_reads_stay_out_of_verified_receipt() {
    use crate::analyzer::i_analyzer::QueryReadIncomplete;
    use crate::analyzer::rust::{TestExecutableHook, with_test_executable_hook};
    use crate::analyzer::semantic::ProcedureInterpretation;
    use crate::analyzer::semantic::service::{
        ExecutableProcedureBuild, ExecutableRuleOutcome, OwnershipFileBase, OwnershipFileBuild,
    };
    use std::cell::Cell;

    const SRC: &str = "fn subject(x: u32) -> u32 {\n    x + 1\n}\n";

    thread_local! {
        static Z2_LOWER_CALLS: Cell<usize> = const { Cell::new(0) };
    }
    Z2_LOWER_CALLS.with(|c| c.set(0));

    let (_temp, workspace) = fixture(SRC);
    let _scope = AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        crate::analyzer::semantic_model::SemanticModelInput::Activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(snapshot(
                    brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
                )),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        ),
    );
    let base = materialize(&workspace);

    let hook = TestExecutableHook {
        may_refine: |_| true,
        file_base: |workspace, base, _request| {
            let count = base.artifact().procedures().len();
            let base_slot = OwnershipFileBase {
                artifact: base.artifact().clone(),
                native_work: vec![SemanticWork::default(); count].into_boxed_slice(),
                native_rows: vec![SemanticWork::default(); count].into_boxed_slice(),
                prepass_work: SemanticWork::default(),
                native_peaks: vec![
                    crate::analyzer::semantic::SemanticAdmissionPeak::default();
                    count
                ]
                .into_boxed_slice(),
                prepared_inputs: None,
                metadata_charge: brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                    workspace.retention_budget(),
                    64,
                ),
            };
            Ok(SemanticOutcome::Complete {
                value: Some(OwnershipFileBuild {
                    base: Arc::new(base_slot),
                    target: None,
                }),
                work: SemanticWork::default(),
            })
        },
        interpret: |workspace, base, _shared, rules, request| {
            Z2_LOWER_CALLS.with(|c| c.set(c.get() + 1));
            let file = ProjectFile::new(
                workspace.analyzer().project().root().to_path_buf(),
                base.artifact().key().path().as_path(),
            );
            let source = std::fs::read_to_string(file.abs_path()).expect("read lib.rs");
            let _ = rules.capture(request, |analyzer, _| {
                let _ = analyzer.active_semantic_models();
                Ok(SemanticOutcome::Complete {
                    value: ExecutableRuleOutcome::Realized(()),
                    work: SemanticWork::default(),
                })
            })?;
            let prepared = super::semantic_lowering_tests::prepare_fixture(&source);
            let SemanticOutcome::Complete { mut value, .. } = lower_rust_file(
                &file,
                &prepared,
                &SemanticBudget::default(),
                request.cancellation,
                workspace.retention_budget(),
                lower_lexical_procedure,
            )
            .expect("lower rust file") else {
                panic!("expected complete lower_rust_file");
            };
            let parts = value.swap_remove(base.id().index());
            Ok(SemanticOutcome::Complete {
                value: Some(ExecutableProcedureBuild { parts }),
                work: SemanticWork::default(),
            })
        },
    };

    with_test_executable_hook(hook, || {
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();

        // Inject an execution-dependent declined optional candidate observation
        // during `workspace.selected_procedure_handle` (`candidate_procedure_present`),
        // which makes `selection_is_required == false`.
        let ws_analyzer = workspace.clone();
        crate::analyzer::semantic::service::on_stored_read_after_observation(move || {
            ws_analyzer
                .analyzer()
                .record_query_incomplete(QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::WorkspaceImplInventoryUnavailable),
                    scope: QueryReadIncomplete::GLOBAL_STOP,
                });
        });

        let (cold, cold_receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(workspace.analyzer(), || {
                workspace
                    .executable_procedure_handle(
                        &base,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .unwrap()
            });
        let cold_selected = cold
            .available_value()
            .expect("declined optional candidate must not fail own-candidate receipt verification")
            .clone();
        assert_eq!(
            cold_selected.handle.interpretation(),
            ProcedureInterpretation::ExecutableAlternate
        );
        assert_eq!(Z2_LOWER_CALLS.with(Cell::get), 1);
        assert!(
            cold_receipt.incomplete_reasons().iter().any(|r| matches!(
                r.base_cause(),
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::WorkspaceImplInventoryUnavailable),
                    ..
                }
            )),
            "cold acquisition must replay declined optional selection_reads"
        );

        // Warm hit verifies strict receipt (without declined optional
        // selection_reads), hits with 0 extra lowerings, and replays the
        // declined optional observation.
        let (warm, warm_receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(workspace.analyzer(), || {
                workspace
                    .executable_procedure_handle(
                        &base,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .unwrap()
            });
        assert_eq!(warm.available_value().unwrap().handle, cold_selected.handle);
        assert_eq!(Z2_LOWER_CALLS.with(Cell::get), 1);
        assert!(
            warm_receipt.incomplete_reasons().iter().any(|r| matches!(
                r.base_cause(),
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::WorkspaceImplInventoryUnavailable),
                    ..
                }
            )),
            "warm hit must replay declined optional selection_reads"
        );

        // Exact replay verifies strict receipt and replays the declined optional observation.
        let (replayed, replay_receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(workspace.analyzer(), || {
                workspace
                    .executable_procedure_handle(
                        &cold_selected.handle,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .unwrap()
            });
        assert_eq!(
            replayed.available_value().unwrap().handle,
            cold_selected.handle
        );
        assert_eq!(Z2_LOWER_CALLS.with(Cell::get), 1);
        assert!(
            replay_receipt.incomplete_reasons().iter().any(|r| matches!(
                r.base_cause(),
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::WorkspaceImplInventoryUnavailable),
                    ..
                }
            )),
            "exact replay must replay declined optional selection_reads"
        );
    });
}

#[test]
fn b0_models_changed_alongside_unchanged_recompute() {
    use crate::analyzer::derivation_host::verify_query_receipt_for_test;
    use crate::analyzer::multi_analyzer::resolve_analyzer;
    use crate::analyzer::rust::RustAnalyzer;
    use brokk_bifrost_rust::graph_support::{
        RustFactSource, RustGlobNameAbsence, RustGlobNamespace,
    };

    const SRC: &str =
        "mod local_types { pub struct Marker; }\nuse local_types::*;\nfn subject() {}\n";
    let (_temp, workspace) = fixture(SRC);
    let file = ProjectFile::new(
        workspace.analyzer().project().root().to_path_buf(),
        "src/lib.rs",
    );
    let rust = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).expect("Rust");
    let local_start = SRC.find("use local_types::*;").unwrap();
    let cancellation = CancellationToken::default();

    let snap_a = snapshot("rev-a");
    let snap_b = snapshot("rev-b");

    let receipt = {
        let _scope_a = AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            crate::analyzer::semantic_model::SemanticModelInput::Activation(
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    Some(snap_a),
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                ),
            ),
        );
        let (_, receipt) = crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
            workspace.analyzer(),
            || {
                let ans = rust.local_glob_name_absence(
                    &file,
                    local_start,
                    &["local_types".to_owned()],
                    RustGlobNamespace::Type,
                    "u32",
                );
                assert_eq!(ans, RustGlobNameAbsence::ClosedAbsent);
                let _ = workspace.analyzer().active_semantic_models();
            },
        );
        assert!(
            verify_query_receipt_for_test(
                Some(&workspace),
                workspace.analyzer(),
                &receipt,
                &cancellation,
            ),
            "receipt must verify true under snap_a"
        );
        receipt
    };

    let _scope_b = AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        crate::analyzer::semantic_model::SemanticModelInput::Activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(snap_b),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        ),
    );
    assert!(
        !verify_query_receipt_for_test(
            Some(&workspace),
            workspace.analyzer(),
            &receipt,
            &cancellation,
        ),
        "ModelsRead changed alongside unchanged Recompute must verify FALSE"
    );
}

#[test]
fn b0_active_read_frame_fails_closed_with_counter_churn_and_unknown_replay() {
    use crate::analyzer::derivation_host::active_frame_verification_refusals_for_test;
    use crate::analyzer::derivation_host::read_frame::{ReadFrameIdentity, with_query_read_frame};
    use crate::analyzer::multi_analyzer::resolve_analyzer;
    use crate::analyzer::rust::{RustAnalyzer, TestExecutableHook, with_test_executable_hook};
    use crate::analyzer::semantic::service::{
        ExecutableProcedureBuild, ExecutableRuleOutcome, OwnershipFileBase, OwnershipFileBuild,
    };
    use brokk_bifrost_analysis::IAnalyzer;
    use brokk_bifrost_rust::graph_support::{
        RustFactSource, RustGlobNameAbsence, RustGlobNamespace,
    };
    use std::cell::Cell;

    const SRC: &str = "mod local_types { pub struct Marker; }\nuse local_types::*;\nfn subject(x: u32) -> u32 { x + 1 }\n";

    thread_local! {
        static Z8_LOWER_CALLS: Cell<usize> = const { Cell::new(0) };
    }
    Z8_LOWER_CALLS.with(|c| c.set(0));

    let (_temp, workspace) = fixture(SRC);
    let _scope = AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        crate::analyzer::semantic_model::SemanticModelInput::Activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(snapshot(
                    brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
                )),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        ),
    );
    let base = materialize(&workspace);
    let rust = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).expect("Rust delegate");

    let hook = TestExecutableHook {
        may_refine: |_| true,
        file_base: |workspace, base, _request| {
            let count = base.artifact().procedures().len();
            let base_slot = OwnershipFileBase {
                artifact: base.artifact().clone(),
                native_work: vec![SemanticWork::default(); count].into_boxed_slice(),
                native_rows: vec![SemanticWork::default(); count].into_boxed_slice(),
                prepass_work: SemanticWork::default(),
                native_peaks: vec![
                    crate::analyzer::semantic::SemanticAdmissionPeak::default();
                    count
                ]
                .into_boxed_slice(),
                prepared_inputs: None,
                metadata_charge: brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                    workspace.retention_budget(),
                    64,
                ),
            };
            Ok(SemanticOutcome::Complete {
                value: Some(OwnershipFileBuild {
                    base: Arc::new(base_slot),
                    target: None,
                }),
                work: SemanticWork::default(),
            })
        },
        interpret: |workspace, base, _shared, rules, request| {
            Z8_LOWER_CALLS.with(|c| c.set(c.get() + 1));
            let file = ProjectFile::new(
                workspace.analyzer().project().root().to_path_buf(),
                base.artifact().key().path().as_path(),
            );
            let source = std::fs::read_to_string(file.abs_path()).expect("read lib.rs");
            let local_start = source.find("use local_types::*;").expect("local glob");
            let rust = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).expect("Rust");
            let _ = rules.capture(request, |_, _| {
                let ans = rust.local_glob_name_absence(
                    &file,
                    local_start,
                    &["local_types".to_owned()],
                    RustGlobNamespace::Type,
                    "u32",
                );
                assert_eq!(ans, RustGlobNameAbsence::ClosedAbsent);
                Ok(SemanticOutcome::Complete {
                    value: ExecutableRuleOutcome::Realized(()),
                    work: SemanticWork::default(),
                })
            })?;
            let prepared = super::semantic_lowering_tests::prepare_fixture(&source);
            let SemanticOutcome::Complete { mut value, .. } = lower_rust_file(
                &file,
                &prepared,
                &SemanticBudget::default(),
                request.cancellation,
                workspace.retention_budget(),
                lower_lexical_procedure,
            )
            .expect("lower rust file") else {
                panic!("expected complete lower_rust_file");
            };
            let parts = value.swap_remove(base.id().index());
            Ok(SemanticOutcome::Complete {
                value: Some(ExecutableProcedureBuild { parts }),
                work: SemanticWork::default(),
            })
        },
    };

    with_test_executable_hook(hook, || {
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();

        // Populate executable memo outside any active read frame.
        let first = workspace
            .executable_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .expect("cold executable acquisition")
            .clone();
        assert_eq!(Z8_LOWER_CALLS.with(Cell::get), 1);

        let snapshots = rust
            .request_workspace_snapshots_for_reads()
            .expect("snapshots");
        let frame_id = ReadFrameIdentity {
            analyzer: rust as *const RustAnalyzer as usize,
            store: 0,
            selection: None,
            query_domain: 0,
            operation: None,
            snapshot: None,
        };
        let open_inventory = || {
            match rust
            .open_selected_rust_inventory_for_snapshots(&snapshots, &cancellation)
        {
            Ok(
                crate::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome::Ready(
                    inv,
                ),
            ) => Ok(inv),
            _ => panic!("unexpected inventory open outcome"),
        }
        };

        // 1. Inside an active read frame, acquired exact replay fails closed
        //    with Unknown and increments the active-frame refusal counter.
        let before_replay_refusals = active_frame_verification_refusals_for_test();
        let replay_in_frame = with_query_read_frame(frame_id.clone(), open_inventory, || {
            workspace
                .executable_procedure_handle(
                    &first.handle,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
        });
        assert!(
            matches!(
                replay_in_frame,
                SemanticOutcome::Unknown { partial: None, .. }
            ),
            "acquired replay inside active read frame must return Unknown: {replay_in_frame:?}"
        );
        assert!(
            active_frame_verification_refusals_for_test() > before_replay_refusals,
            "active-frame refusal counter must increment on replay"
        );

        // 2. Re-populate outside the frame, then attempt an ordinary hit inside
        //    an active read frame: verification refuses, entry churns (re-lowers),
        //    and the refusal counter increments.
        let second = workspace
            .executable_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .expect("re-populated executable acquisition")
            .clone();
        let lowers_before_frame = Z8_LOWER_CALLS.with(Cell::get);
        let before_hit_refusals = active_frame_verification_refusals_for_test();
        let hit_in_frame = with_query_read_frame(frame_id, open_inventory, || {
            workspace
                .executable_procedure_handle(
                    &base,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
        });
        assert!(
            matches!(hit_in_frame, SemanticOutcome::Unknown { partial: None, .. }),
            "ordinary executable hit inside active frame churns and fails closed"
        );
        assert!(
            Z8_LOWER_CALLS.with(Cell::get) > lowers_before_frame,
            "ordinary executable hit inside active frame must churn (miss and re-lower)"
        );
        assert!(
            active_frame_verification_refusals_for_test() > before_hit_refusals,
            "active-frame refusal counter must increment on ordinary hit"
        );
        let _ = second;
    });
}

#[test]
fn b0_stale_ownership_files_selected_procedures_occupied_replay() {
    use crate::analyzer::rust::{TestExecutableHook, with_test_executable_hook};
    use crate::analyzer::semantic::ProcedureInterpretation;
    use crate::analyzer::semantic::service::{
        ExecutableProcedureBuild, ExecutableRuleOutcome, OwnershipFileBase, OwnershipFileBuild,
    };
    use std::cell::{Cell, RefCell};

    // Not `aux`: Windows reserves that name and refuses to read `aux.rs`.
    const SRC: &str = "mod auxiliary;\nfn subject(x: u32) -> u32 {\n    x + 1\n}\n";
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        ),
        ("src/lib.rs", SRC),
        ("src/auxiliary.rs", "pub const VERSION: u32 = 1;\n"),
    ]);
    let (workspace, _) = certified_analyzer(temp.path());
    let aux_file = ProjectFile::new(temp.path().to_path_buf(), "src/auxiliary.rs");
    let cancellation = CancellationToken::default();

    thread_local! {
        static FILE_BASE_BUILDS: Cell<usize> = const { Cell::new(0) };
        static INTERPRET_BUILDS: Cell<usize> = const { Cell::new(0) };
        static RACE_SIM_ACTIVE: Cell<bool> = const { Cell::new(false) };
        static RACE_STALE_WINNER: RefCell<Option<crate::analyzer::semantic::ProcedureHandle>> =
            const { RefCell::new(None) };
    }
    FILE_BASE_BUILDS.with(|c| c.set(0));
    INTERPRET_BUILDS.with(|c| c.set(0));
    RACE_SIM_ACTIVE.with(|c| c.set(false));
    RACE_STALE_WINNER.with(|c| *c.borrow_mut() = None);

    fn record_aux_read(workspace: &crate::analyzer::workspace::WorkspaceAnalyzer) {
        let aux = ProjectFile::new(
            workspace.analyzer().project().root().to_path_buf(),
            "src/auxiliary.rs",
        );
        let snap = workspace
            .analyzer()
            .project()
            .read_file_snapshot(&aux)
            .expect("aux snapshot");
        let variant = workspace
            .analyzer()
            .selected_parse_variant(&aux)
            .expect("aux parse variant");
        workspace
            .analyzer()
            .record_read(crate::analyzer::read_ledger::ReadKey::File {
                language: brokk_bifrost_core::analyzer::model::Language::Rust,
                rel_path: "src/auxiliary.rs".into(),
                blob: snap.oid(),
                parse_variant: variant,
            });
    }

    let hook = TestExecutableHook {
        may_refine: |_| true,
        file_base: |workspace, base, _request| {
            FILE_BASE_BUILDS.with(|c| c.set(c.get() + 1));
            record_aux_read(workspace);
            let count = base.artifact().procedures().len();
            let base_slot = OwnershipFileBase {
                artifact: base.artifact().clone(),
                native_work: vec![SemanticWork::default(); count].into_boxed_slice(),
                native_rows: vec![SemanticWork::default(); count].into_boxed_slice(),
                prepass_work: SemanticWork::default(),
                native_peaks: vec![
                    crate::analyzer::semantic::SemanticAdmissionPeak::default();
                    count
                ]
                .into_boxed_slice(),
                prepared_inputs: None,
                metadata_charge: brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                    workspace.retention_budget(),
                    64,
                ),
            };
            Ok(SemanticOutcome::Complete {
                value: Some(OwnershipFileBuild {
                    base: Arc::new(base_slot),
                    target: None,
                }),
                work: SemanticWork::default(),
            })
        },
        interpret: |workspace, base, _shared, rules, request| {
            INTERPRET_BUILDS.with(|c| c.set(c.get() + 1));
            if RACE_SIM_ACTIVE.with(|c| c.replace(false)) {
                let mut inner_budget = SemanticBudget::default();
                let winner = workspace
                    .executable_procedure_handle(
                        base,
                        &mut SemanticRequest::new(&mut inner_budget, request.cancellation),
                    )
                    .unwrap()
                    .available_value()
                    .expect("racing winner acquisition")
                    .clone();
                RACE_STALE_WINNER.with(|c| *c.borrow_mut() = Some(winner.handle));
                let aux = ProjectFile::new(
                    workspace.analyzer().project().root().to_path_buf(),
                    "src/auxiliary.rs",
                );
                std::fs::write(aux.abs_path(), "pub const VERSION: u32 = 4;\n").unwrap();
            }
            record_aux_read(workspace);
            let file = ProjectFile::new(
                workspace.analyzer().project().root().to_path_buf(),
                base.artifact().key().path().as_path(),
            );
            let source = std::fs::read_to_string(file.abs_path()).unwrap();
            let _ = rules.capture(request, |_, _| {
                Ok(SemanticOutcome::Complete {
                    value: ExecutableRuleOutcome::Realized(()),
                    work: SemanticWork::default(),
                })
            })?;
            let prepared = super::semantic_lowering_tests::prepare_fixture(&source);
            let SemanticOutcome::Complete { mut value, .. } = lower_rust_file(
                &file,
                &prepared,
                &SemanticBudget::default(),
                request.cancellation,
                workspace.retention_budget(),
                lower_lexical_procedure,
            )
            .unwrap() else {
                panic!("lower_rust_file");
            };
            let parts = value.swap_remove(base.id().index());
            Ok(SemanticOutcome::Complete {
                value: Some(ExecutableProcedureBuild { parts }),
                work: SemanticWork::default(),
            })
        },
    };

    with_test_executable_hook(hook, || {
        let _scope = AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            crate::analyzer::semantic_model::SemanticModelInput::Activation(
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    Some(snapshot(
                        brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
                    )),
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                ),
            ),
        );
        let base = materialize(&workspace);
        let mut budget = SemanticBudget::default();

        // 1. Cold acquisition populates BOTH ownership_files and ownership_procedures.
        let first = workspace
            .executable_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .expect("first executable acquisition")
            .clone();
        assert_eq!(
            first.handle.interpretation(),
            ProcedureInterpretation::ExecutableAlternate
        );
        assert_eq!(FILE_BASE_BUILDS.with(Cell::get), 1);
        assert_eq!(INTERPRET_BUILDS.with(Cell::get), 1);

        // 2. Mutate src/auxiliary.rs on disk (keeping src/lib.rs unchanged).
        std::fs::write(aux_file.abs_path(), "pub const VERSION: u32 = 2;\n").unwrap();

        // Sub-case 1: Stale exact replay returns Unknown.
        let stale_replay = workspace
            .executable_procedure_handle(
                &first.handle,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert!(
            matches!(stale_replay, SemanticOutcome::Unknown { partial: None, .. }),
            "stale exact replay of ExecutableAlternate must return Unknown: {stale_replay:?}"
        );

        // Sub-case 2: Subsequent acquisition evicts stale ownership_files and rebuilds.
        let second = workspace
            .executable_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .expect("rebuilt executable acquisition after staleness")
            .clone();
        assert_ne!(second.handle, first.handle);
        assert_eq!(FILE_BASE_BUILDS.with(Cell::get), 2);
        assert_eq!(INTERPRET_BUILDS.with(Cell::get), 2);

        // Sub-case 3: Stale occupied winner during quick check is evicted and replaced.
        std::fs::write(aux_file.abs_path(), "pub const VERSION: u32 = 3;\n").unwrap();
        RACE_SIM_ACTIVE.with(|c| c.set(true));
        let third = workspace
            .executable_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .expect("fresh candidate must replace stale occupied winner")
            .clone();
        let stale_winner = RACE_STALE_WINNER
            .with(|c| c.borrow_mut().take())
            .expect("racing winner should have populated ownership_procedures");
        assert_ne!(third.handle, stale_winner);
        assert!(INTERPRET_BUILDS.with(Cell::get) >= 4);
    });

    // Sub-case 4 (Z1 + selected_procedures):
    // - Non-executable selected_procedure_handle does NOT verify selected_procedures (Z1).
    // - Executable acquisition DOES verify selected_procedures: unchanged warm hit
    //   reuses selected_procedures with 0 re-admissions, and a disk edit evicts it
    //   and re-runs admission.
    let (sel_temp, sel_ws) =
        fixture("fn subject(value: Option<u8>) -> bool {\n    matches!(value, Some(_))\n}\n");
    let sel_file = ProjectFile::new(sel_temp.path().to_path_buf(), "src/lib.rs");
    let _sel_scope = AnalyzerQueryScope::with_semantic_model_input(
        sel_ws.analyzer(),
        crate::analyzer::semantic_model::SemanticModelInput::Activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(snapshot(
                    brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
                )),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        ),
    );
    let sel_base = materialize(&sel_ws);
    let mut sel_budget = SemanticBudget::default();

    let sel_hook = TestExecutableHook {
        may_refine: |_| true,
        file_base: |_, _, _| {
            Ok(SemanticOutcome::Complete {
                value: None,
                work: SemanticWork::default(),
            })
        },
        interpret: |_, _, _, _, _| {
            Ok(SemanticOutcome::Complete {
                value: None,
                work: SemanticWork::default(),
            })
        },
    };
    with_test_executable_hook(sel_hook, || {
        let (sel_first, cold_admissions) =
            crate::analyzer::semantic::service::measure_candidate_admissions(|| {
                sel_ws
                    .executable_procedure_handle(
                        &sel_base,
                        &mut SemanticRequest::new(&mut sel_budget, &cancellation),
                    )
                    .unwrap()
                    .available_value()
                    .expect("cold executable selection")
                    .clone()
            });
        assert_eq!(sel_first.side, CandidateProcedureSide::Alternate);
        assert_eq!(cold_admissions, 1);

        // Unchanged warm executable call hits selected_procedures with 0 re-admissions.
        let (sel_warm, warm_admissions) =
            crate::analyzer::semantic::service::measure_candidate_admissions(|| {
                sel_ws
                    .executable_procedure_handle(
                        &sel_base,
                        &mut SemanticRequest::new(&mut sel_budget, &cancellation),
                    )
                    .unwrap()
                    .available_value()
                    .expect("warm executable selection")
                    .clone()
            });
        assert_eq!(sel_warm.side, CandidateProcedureSide::Alternate);
        assert_eq!(sel_warm.handle, sel_first.handle);
        assert_eq!(warm_admissions, 0);

        // Mutate src/lib.rs on disk:
        // (a) Non-executable selected_procedure_handle stays untouched (Z1: still hits memo).
        std::fs::write(
            sel_file.abs_path(),
            "macro_rules! matches { ($($t:tt)*) => { false }; }\nfn subject(value: Option<u8>) -> bool {\n    matches!(value, Some(_))\n}\n",
        )
        .unwrap();
        let (_non_exec, non_exec_admissions) =
            crate::analyzer::semantic::service::measure_candidate_admissions(|| {
                sel_ws
                    .selected_procedure_handle(
                        &sel_base,
                        &mut SemanticRequest::new(&mut sel_budget, &cancellation),
                    )
                    .unwrap()
                    .available_value()
                    .expect("non-executable selection stays unverified per Z1")
                    .clone()
            });
        assert_eq!(
            non_exec_admissions, 0,
            "Z1: non-executable selected_procedure_handle must not verify selected_procedures"
        );

        // (b) Executable acquisition DOES verify selected_procedures, detects staleness,
        //     evicts, and re-runs candidate_macro_admission!
        let (_sel_after_edit, stale_admissions) =
            crate::analyzer::semantic::service::measure_candidate_admissions(|| {
                sel_ws
                    .executable_procedure_handle(
                        &sel_base,
                        &mut SemanticRequest::new(&mut sel_budget, &cancellation),
                    )
                    .unwrap()
                    .available_value()
                    .expect("re-admitted executable selection after edit")
                    .clone()
            });
        assert_eq!(
            stale_admissions, 1,
            "stale selected_procedures entry feeding an executable acquisition must be evicted and re-admitted"
        );
    });
}

#[test]
#[hardwon("#15557: selected_procedures memo must isolate distinct pinned semantic-model snapshots")]
fn selected_procedures_memo_isolates_nested_model_snapshots() {
    use crate::analyzer::QueryScope;
    use crate::analyzer::i_analyzer::QueryReadReceipt;
    use crate::analyzer::languages::CandidateMacroAdmissionRequest;
    use crate::analyzer::semantic::StoredCandidateMacroArtifact;
    use crate::analyzer::semantic::service::{
        CandidateProcedureOutcome, procedure_semantics_and_partial_flows,
    };

    let (_temp, workspace) = fixture(SOURCE);
    let file = ProjectFile::new(
        workspace.analyzer().project().root().to_path_buf(),
        "src/lib.rs",
    );
    let syntax = super::semantic_lowering_tests::prepare_fixture(SOURCE);
    let base = materialize(&workspace);
    let guarded = StoredCandidateMacroArtifact {
        artifact: forged_ownership_handle(&workspace, &base)
            .artifact()
            .clone(),
    };
    let m1 = snapshot(brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION);
    let m2 = snapshot("0000000000000000000000000000000000000000");
    let m1_key =
        crate::analyzer::ReadKey::Models(workspace.analyzer().model_snapshot_digest(Some(&m1)));
    let m2_key =
        crate::analyzer::ReadKey::Models(workspace.analyzer().model_snapshot_digest(Some(&m2)));
    assert_ne!(m1_key, m2_key);

    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let outer = AnalyzerQueryScope::with_semantic_model_activation_read(
        workspace.analyzer(),
        SemanticModelActivationRead::for_test(Some(m1), SemanticModelOverlayStatus::Ready),
    );
    let mut request = SemanticRequest::new(&mut budget, &cancellation);
    let select = |scope: &AnalyzerQueryScope, request: &mut SemanticRequest<'_>| {
        let solve_alternate = |handle: &crate::analyzer::semantic::ProcedureHandle| {
            use crate::analyzer::semantic::OracleCallContext;
            use crate::analyzer::semantic::partial_flow::{
                file_local_procedure_relations, fixpoint::partial_flows_from_projection,
            };
            let mut alt_budget = SemanticBudget::default();
            let alt_cancel = CancellationToken::default();
            let mut alt_req = SemanticRequest::new(&mut alt_budget, &alt_cancel);
            let projected =
                file_local_procedure_relations(handle, &OracleCallContext::empty(), &mut alt_req);
            partial_flows_from_projection(handle, projected, &mut alt_req)
        };
        let CandidateProcedureOutcome::Selected(selected) = procedure_semantics_and_partial_flows(
            &guarded,
            &base,
            None,
            solve_alternate,
            CandidateMacroAdmissionRequest {
                analyzer: workspace.analyzer(),
                token: scope.token(),
                file: &file,
                head: base.artifact().key(),
                procedure: base.id(),
                candidates: &[],
                syntax: &syntax,
                cancellation: request.cancellation,
            },
            request,
        )
        .unwrap() else {
            panic!("expected selected candidate outcome");
        };
        selected
    };

    let (warm_m1, m1_reads) =
        capture_query_reads(workspace.analyzer(), || select(&outer, &mut request));
    assert_eq!(warm_m1.side, CandidateProcedureSide::Alternate);
    assert!(m1_reads.keys().contains(&m1_key));
    assert!(!m1_reads.keys().contains(&m2_key));

    // Nested distinct snapshot M2 must miss M1's selected_procedures entry and
    // refuse the unverified stdlib revision back to Base, both directly and
    // inside capture_deferred.
    {
        let inner = AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            SemanticModelActivationRead::for_test(Some(m2), SemanticModelOverlayStatus::Ready),
        );
        let (m2_direct, m2_direct_reads) =
            capture_query_reads(workspace.analyzer(), || select(&inner, &mut request));
        assert_eq!(
            m2_direct.side,
            CandidateProcedureSide::Base,
            "M2 must not receive M1's admitted Alternate from selected_procedures"
        );
        assert!(m2_direct_reads.keys().contains(&m2_key));
        assert!(!m2_direct_reads.keys().contains(&m1_key));

        let (m2_deferred, m2_deferred_receipt) =
            QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
                select(&inner, &mut request)
            });
        assert_eq!(m2_deferred.side, CandidateProcedureSide::Base);
        let (_, replayed_reads) = capture_query_reads(workspace.analyzer(), || {
            m2_deferred_receipt.replay(workspace.analyzer());
        });
        assert!(replayed_reads.keys().contains(&m2_key));
        assert!(!replayed_reads.keys().contains(&m1_key));
    }

    // Returning to outer M1 hits M1's warm Alternate and M1-only receipt.
    let (rehit_m1, rehit_reads) =
        capture_query_reads(workspace.analyzer(), || select(&outer, &mut request));
    assert_eq!(rehit_m1.side, CandidateProcedureSide::Alternate);
    assert!(Arc::ptr_eq(
        warm_m1.procedure.artifact(),
        rehit_m1.procedure.artifact()
    ));
    assert!(rehit_reads.keys().contains(&m1_key));
    assert!(!rehit_reads.keys().contains(&m2_key));
}

#[test]
#[hardwon(
    "#15557: sequential live model publication in an unpinned scope must isolate selected_procedures"
)]
fn selected_procedures_memo_isolates_sequential_live_snapshot_swap_in_unpinned_scope() {
    use crate::analyzer::QueryScope;
    use crate::analyzer::i_analyzer::{PolicyCompletionOwner, QueryReadReceipt};
    use crate::analyzer::languages::CandidateMacroAdmissionRequest;
    use crate::analyzer::semantic::StoredCandidateMacroArtifact;
    use crate::analyzer::semantic::service::{
        CandidateProcedureOutcome, procedure_semantics_and_partial_flows,
    };

    let (_temp, workspace) = fixture(SOURCE);
    let file = ProjectFile::new(
        workspace.analyzer().project().root().to_path_buf(),
        "src/lib.rs",
    );
    let syntax = super::semantic_lowering_tests::prepare_fixture(SOURCE);
    let base = materialize(&workspace);
    let guarded = StoredCandidateMacroArtifact {
        artifact: forged_ownership_handle(&workspace, &base)
            .artifact()
            .clone(),
    };
    let m1 = snapshot(brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION);
    let m2 = snapshot("0000000000000000000000000000000000000000");
    let m1_key =
        crate::analyzer::ReadKey::Models(workspace.analyzer().model_snapshot_digest(Some(&m1)));
    let m2_key =
        crate::analyzer::ReadKey::Models(workspace.analyzer().model_snapshot_digest(Some(&m2)));
    let caches = workspace
        .analyzer()
        .snapshot_caches()
        .expect("rust analyzer snapshot caches");

    caches.publish_semantic_model_snapshot_for_test(&m1);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let completion_owner = Arc::new(PolicyCompletionOwner::default());
    let _owner = completion_owner.install();
    let unpinned = AnalyzerQueryScope::new_unpinned_for_test(workspace.analyzer());

    let mut request = SemanticRequest::new(&mut budget, &cancellation);
    let select = |request: &mut SemanticRequest<'_>| {
        let solve_alternate = |handle: &crate::analyzer::semantic::ProcedureHandle| {
            use crate::analyzer::semantic::OracleCallContext;
            use crate::analyzer::semantic::partial_flow::{
                file_local_procedure_relations, fixpoint::partial_flows_from_projection,
            };
            let mut alt_budget = SemanticBudget::default();
            let alt_cancel = CancellationToken::default();
            let mut alt_req = SemanticRequest::new(&mut alt_budget, &alt_cancel);
            let projected =
                file_local_procedure_relations(handle, &OracleCallContext::empty(), &mut alt_req);
            partial_flows_from_projection(handle, projected, &mut alt_req)
        };
        let CandidateProcedureOutcome::Selected(selected) = procedure_semantics_and_partial_flows(
            &guarded,
            &base,
            None,
            solve_alternate,
            CandidateMacroAdmissionRequest {
                analyzer: workspace.analyzer(),
                token: unpinned.token(),
                file: &file,
                head: base.artifact().key(),
                procedure: base.id(),
                candidates: &[],
                syntax: &syntax,
                cancellation: request.cancellation,
            },
            request,
        )
        .unwrap() else {
            panic!("expected selected candidate outcome");
        };
        selected
    };

    let (warm_m1, warm_m1_reads) =
        capture_query_reads(workspace.analyzer(), || select(&mut request));
    assert_eq!(warm_m1.side, CandidateProcedureSide::Alternate);
    assert!(warm_m1_reads.keys().contains(&m1_key));

    let errors_before = completion_owner.errors().len();
    let (hit_m1, _hit_receipt) =
        QueryReadReceipt::capture_deferred(workspace.analyzer(), || select(&mut request));
    assert_eq!(hit_m1.side, CandidateProcedureSide::Alternate);
    assert!(Arc::ptr_eq(
        warm_m1.procedure.artifact(),
        hit_m1.procedure.artifact()
    ));
    assert_eq!(completion_owner.errors().len(), errors_before);

    // Publish distinct live snapshot M2 inside the same unpinned outer scope.
    caches.publish_semantic_model_snapshot_for_test(&m2);
    let (after_swap, after_swap_reads) =
        capture_query_reads(workspace.analyzer(), || select(&mut request));
    assert_eq!(
        after_swap.side,
        CandidateProcedureSide::Base,
        "sequential live publication M2 must miss M1's selected_procedures entry"
    );
    assert!(after_swap_reads.keys().contains(&m2_key));
    assert!(!after_swap_reads.keys().contains(&m1_key));
}

#[test]
#[hardwon("#14438: 2015 core requires an authored active crate-root binder")]
fn ownership_standard_core_requires_2015_root_extern_binder() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    for (edition, root_source, expected) in [
        ("edition='2015'", "mod child;", false),
        ("", "mod child;", false),
        ("edition='2015'", "extern crate core; mod child;", true),
        (
            "edition='2015'",
            "#[cfg(any())] extern crate core; mod child;",
            false,
        ),
        ("edition='2021'", "mod child;", true),
    ] {
        let manifest = format!("[package]\nname='app'\nversion='0.1.0'\n{edition}\n");
        let (temp, _) = project(&[
            ("Cargo.toml", manifest.as_str()),
            ("src/lib.rs", root_source),
            (
                "src/child.rs",
                "fn subject(p: *mut i32) { unsafe { ::core::ptr::write(p, 1); } }",
            ),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let file = ProjectFile::new(root, "src/child.rs");
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("selected operation unavailable");
        };
        let selected = super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &file,
            "core",
            Some(&cancellation),
        )
        .map(|proof| proof.root);
        assert_eq!(
            selected == Some(RustStandardRoot::Core),
            expected,
            "{edition}: {root_source}"
        );
    }
}

#[test]
#[hardwon("#14438: generated lexical shadows cannot gain a standard pointer-write identity")]
fn ownership_standard_roots_refuse_unread_lexical_generators() {
    use crate::analyzer::semantic::PointerAccessKind;
    for (source, expected) in [
        (
            "fn subject(p:*mut i32) { unsafe { core::ptr::write(p, 1); } }",
            true,
        ),
        (
            "macro_rules! m { () => { mod core { pub mod ptr { pub unsafe fn write(_: *mut i32, _: i32) {} } } } } m!(); fn subject(p:*mut i32) { unsafe { core::ptr::write(p, 1); } }",
            false,
        ),
        (
            "fn subject(p:*mut i32) { macro_rules! m { () => { mod std { pub mod ptr { pub unsafe fn write(_: *mut i32, _: i32) {} } } } } m!(); unsafe { std::ptr::write(p, 1); } }",
            false,
        ),
        (
            "#[derive(Custom)] struct Marker; fn subject(p:*mut i32) { unsafe { std::ptr::write(p, 1); } }",
            false,
        ),
        (
            "mod other { pub mod std {} } use other::*; fn subject(p:*mut i32) { unsafe { std::ptr::write(p, 1); } }",
            false,
        ),
    ] {
        let (_temp, workspace) = fixture(source);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let actual = outcome.available_value().is_some_and(|selected| {
            selected
                .handle
                .semantics()
                .pointer_accesses()
                .iter()
                .any(|access| access.kind == PointerAccessKind::WriteWithoutDrop)
        });
        assert_eq!(actual, expected, "{source}: {outcome:?}");
    }
}

#[test]
#[hardwon("#14438: a function-local generator in a non-root module can shadow std")]
fn ownership_standard_root_refuses_nonroot_generated_module() {
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        ),
        ("src/lib.rs", "mod child;"),
        (
            "src/child.rs",
            "fn subject(p:*mut i32) { macro_rules! m { () => { mod std { pub mod ptr { pub unsafe fn write(_: *mut i32, _: i32) {} } } } } m!(); unsafe { std::ptr::write(p, 1); } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let base = materialize_path(&workspace, "src/child.rs");
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let outcome = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap();
    assert!(
        outcome.available_value().is_none_or(|selected| selected
            .handle
            .semantics()
            .pointer_accesses()
            .is_empty())
    );
}

#[test]
#[hardwon("#14438: a standard statement macro needs identity before its lexical scope is cleared")]
fn ownership_standard_root_requires_proven_standard_statement_macro() {
    use crate::analyzer::semantic::PointerAccessKind;
    for (prefix, expected) in [
        ("", true),
        (
            "macro_rules! println { ($($t:tt)*) => { mod std { pub mod ptr { pub unsafe fn write(_: *mut i32, _: i32) {} } } } }",
            false,
        ),
    ] {
        let source = format!(
            "{prefix} fn subject(p:*mut i32) {{ println!(\"hello\"); unsafe {{ std::ptr::write(p, 1); }} }}"
        );
        let (_temp, workspace) = fixture(&source);
        let _scope = crate::analyzer::rust::test_support::model_scope(
            workspace.analyzer(),
            Some(snapshot(
                brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
            )),
        );
        let base = materialize(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let has_write = outcome.available_value().is_some_and(|selected| {
            selected
                .handle
                .semantics()
                .pointer_accesses()
                .iter()
                .any(|access| access.kind == PointerAccessKind::WriteWithoutDrop)
        });
        assert_eq!(has_write, expected, "{prefix}: {outcome:?}");
    }
}

#[test]
#[hardwon("#14438: no_std cannot certify a generated extern crate alias as std")]
fn standard_root_refuses_included_extern_alias_under_no_std() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (
            "src/lib.rs",
            "#![no_std]\ninclude!(\"aliases.rs\"); fn subject() {}",
        ),
        ("src/aliases.rs", "extern crate alloc as std;"),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let file = ProjectFile::new(root, "src/lib.rs");
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let cancellation = CancellationToken::default();
    let factory = super::super::native_points::RustDefinitionOperationFactory::new(
        workspace.analyzer(),
        &cancellation,
    )
    .unwrap();
    let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
    else {
        panic!("selected operation unavailable");
    };
    assert_eq!(
        super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &file,
            "std",
            Some(&cancellation),
        )
        .map(|proof| proof.root),
        None
    );
}

#[test]
#[hardwon("#14438: 2015 core certificates must invalidate when the crate-root binder changes")]
fn standard_root_2015_binder_edits_match_fresh_results() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2015'\n",
        ),
        ("src/lib.rs", "mod child;"),
        (
            "src/child.rs",
            "fn subject(p:*mut i32) { unsafe { ::core::ptr::write(p, 1); } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (mut warm, _) = certified_analyzer(&root);
    let selected = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer| {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("selected operation unavailable");
        };
        super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root.clone(), "src/child.rs"),
            "core",
            Some(&cancellation),
        )
        .map(|proof| proof.root)
            == Some(RustStandardRoot::Core)
    };
    assert!(!selected(&warm));
    for (source, expected) in [
        ("extern crate core; mod child;", true),
        ("mod child;", false),
    ] {
        std::fs::write(root.join("src/lib.rs"), source).unwrap();
        warm = warm.update(&std::collections::BTreeSet::from([ProjectFile::new(
            root.clone(),
            "src/lib.rs",
        )]));
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
        let (fresh, _) = certified_analyzer(&root);
        assert_eq!(selected(&warm), expected, "warm: {source}");
        assert_eq!(selected(&fresh), expected, "fresh: {source}");
    }
}

#[test]
#[hardwon("#14438: edition-only manifest edits invalidate the standard-root certificate")]
fn standard_root_edition_edits_match_fresh_results() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        ),
        ("src/lib.rs", "mod child;"),
        (
            "src/child.rs",
            "fn subject(p:*mut i32) { unsafe { ::core::ptr::write(p, 1); } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (mut warm, _) = certified_analyzer(&root);
    let selected = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer| {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("selected operation unavailable");
        };
        super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root.clone(), "src/child.rs"),
            "core",
            Some(&cancellation),
        )
        .map(|proof| proof.root)
            == Some(RustStandardRoot::Core)
    };
    assert!(selected(&warm));
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'\nedition='2015'\n",
    )
    .unwrap();
    warm = warm.update(&std::collections::BTreeSet::from([ProjectFile::new(
        root.clone(),
        "Cargo.toml",
    )]));
    crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
    let (fresh, _) = certified_analyzer(&root);
    assert!(
        !selected(&warm),
        "warm result must reflect the edition edit"
    );
    assert!(
        !selected(&fresh),
        "fresh result must reflect the edition edit"
    );
}

#[test]
#[hardwon("#14438: legacy-only binder acquisition must not add modern-edition Provider stops")]
fn standard_root_legacy_binder_read_failure_is_edition_scoped() {
    use super::super::external_calls::{CORE_BINDER_SOURCE_READS, FAIL_CORE_BINDER_SOURCE_READ};
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FAIL_CORE_BINDER_SOURCE_READ.with(|flag| flag.set(false));
        }
    }
    for (edition, root_source, expected_reads, expected_provider) in [
        ("2021", "mod child;", 0, false),
        ("2015", "extern crate core; mod child;", 1, true),
    ] {
        let manifest = format!("[package]\nname='app'\nversion='0.1.0'\nedition='{edition}'\n");
        let (temp, _) = project(&[
            ("Cargo.toml", manifest.as_str()),
            ("src/lib.rs", root_source),
            (
                "src/child.rs",
                "fn subject(p:*mut i32) { unsafe { ::core::ptr::write(p, 1); } }",
            ),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let omissions = AnalyzerQueryScope::capturing_proof_completion(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("selected operation unavailable");
        };
        CORE_BINDER_SOURCE_READS.with(|reads| reads.set(0));
        FAIL_CORE_BINDER_SOURCE_READ.with(|flag| flag.set(true));
        let _reset = Reset;
        let answer = super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root, "src/child.rs"),
            "core",
            Some(&cancellation),
        )
        .map(|proof| proof.root);
        assert_eq!(
            CORE_BINDER_SOURCE_READS.with(std::cell::Cell::get),
            expected_reads,
            "{edition}"
        );
        let reasons = omissions.captured_read_incompleteness();
        assert_eq!(
            reasons
                .iter()
                .any(|reason| reason.execution_cause() == Some(DerivationExecutionCause::Provider)),
            expected_provider,
            "{edition}: {reasons:?}"
        );
        assert_eq!(answer.is_none(), expected_provider, "{edition}");
    }
}

#[test]
#[hardwon("#14438: rebuilt or unmodeled target sysroots cannot certify standard roots")]
fn standard_root_target_configuration_refusals() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    for (package_extra, config, has_script, expected, gap) in [
        (
            "",
            "[unstable]\nbuild-std=['core','std']\n",
            true,
            false,
            "BuildStd",
        ),
        (
            "",
            "[build]\ntarget='target.json'\n",
            true,
            false,
            "UnknownTarget",
        ),
        (
            "forced-target='target.json'\n",
            "",
            true,
            false,
            "UnknownTarget",
        ),
        (
            "default-target='target.json'\n",
            "",
            true,
            false,
            "UnknownTarget",
        ),
        (
            "",
            "[build]\ntarget='x86_64-unknown-linux-gnu'\n",
            true,
            true,
            "",
        ),
        (
            "",
            "[build]\ntarget='target.json'\n",
            false,
            false,
            "UnknownTarget",
        ),
        (
            "",
            "[unstable]\nbuild-std=['core']\n",
            false,
            false,
            "BuildStd",
        ),
    ] {
        let manifest =
            format!("[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n{package_extra}");
        let mut files = vec![
            ("Cargo.toml", manifest.as_str()),
            (
                "src/lib.rs",
                "fn subject(p:*mut i32) { unsafe { std::ptr::write(p, 1); } }",
            ),
            (".cargo/config.toml", config),
        ];
        if has_script {
            files.push(("build.rs", "fn main() {}"));
        }
        let (temp, _) = project(&files);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let omissions = AnalyzerQueryScope::capturing_proof_completion(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("selected operation unavailable: {package_extra} {config}");
        };
        let answer = super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root, "src/lib.rs"),
            "std",
            Some(&cancellation),
        )
        .map(|proof| proof.root);
        assert_eq!(
            answer == Some(RustStandardRoot::Std),
            expected,
            "{package_extra} {config}"
        );
        if !expected {
            let reasons = omissions.captured_read_incompleteness();
            assert!(
                format!("{reasons:?}").contains(gap),
                "{package_extra} {config}: {reasons:?}"
            );
            if package_extra.is_empty() {
                assert!(
                    reasons
                        .iter()
                        .all(|reason| reason.execution_cause().is_none()),
                    "{package_extra} {config}: {reasons:?}"
                );
            } else {
                // The pre-existing route and unit-authority stops report Provider
                // for these deterministic manifest target gaps (#16707).
                assert!(
                    reasons.iter().any(|reason| reason.execution_cause()
                        == Some(crate::analyzer::read_ledger::DerivationExecutionCause::Provider)),
                    "{package_extra}: {reasons:?}"
                );
            }
        }
    }
}

#[test]
#[hardwon("#14438: target and build-mode edits must invalidate standard-root certificates")]
fn standard_root_target_configuration_edits_match_fresh_results() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    let builtin = "[build]\ntarget='x86_64-unknown-linux-gnu'\n";
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (
            "src/lib.rs",
            "fn subject(p:*mut i32) { unsafe { std::ptr::write(p, 1); } }",
        ),
        ("build.rs", "fn main() {}"),
        (".cargo/config.toml", builtin),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (mut warm, _) = certified_analyzer(&root);
    let selected = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer| {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("selected operation unavailable");
        };
        super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root.clone(), "src/lib.rs"),
            "std",
            Some(&cancellation),
        )
        .map(|proof| proof.root)
            == Some(RustStandardRoot::Std)
    };
    assert!(selected(&warm));
    for (config, expected) in [
        ("[build]\ntarget='target.json'\n", false),
        ("[unstable]\nbuild-std=['core','std']\n", false),
        ("[build]\nrustflags=['--target=custom.json']\n", false),
        (builtin, true),
    ] {
        std::fs::write(root.join(".cargo/config.toml"), config).unwrap();
        warm = warm.update(&std::collections::BTreeSet::from([ProjectFile::new(
            root.clone(),
            ".cargo/config.toml",
        )]));
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
        let (fresh, _) = certified_analyzer(&root);
        assert_eq!(selected(&warm), expected, "warm: {config}");
        assert_eq!(selected(&fresh), expected, "fresh: {config}");
    }
}

#[test]
#[hardwon(
    "#14438: rustflags target and sysroot overrides cannot certify the selected standard crate"
)]
fn standard_root_refuses_rustflag_target_and_sysroot_overrides() {
    // #19912: configuration gaps stay with the unit's own activation proof,
    // so deterministic gaps are content; only acquisition failure is Provider.
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    for (config, expected) in [
        ("[build]\nrustflags=['--target','custom.json']\n", false),
        ("[build]\nrustflags=['--target=custom.json']\n", false),
        ("[build]\nrustflags=['--sysroot','custom']\n", false),
        ("[build]\nrustflags=['--sysroot=custom']\n", false),
        (
            "[target.x86_64-unknown-linux-gnu]\nrustflags=['--target','custom.json']\n",
            false,
        ),
        (
            "[target.x86_64-unknown-linux-gnu]\nrustflags=['--target=custom.json']\n",
            false,
        ),
        (
            "[target.x86_64-unknown-linux-gnu]\nrustflags=['--sysroot','custom']\n",
            false,
        ),
        (
            "[target.x86_64-unknown-linux-gnu]\nrustflags=['--sysroot=custom']\n",
            false,
        ),
        ("[build]\nrustflags=['--cfg','harmless']\n", true),
        (
            "[target.x86_64-unknown-linux-gnu]\nrustflags=['--cfg','harmless']\n",
            true,
        ),
    ] {
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            ),
            (
                "src/lib.rs",
                "fn subject(p:*mut i32) { unsafe { std::ptr::write(p, 1); } }",
            ),
            (".cargo/config.toml", config),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let omissions = AnalyzerQueryScope::capturing_proof_completion(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("selected operation unavailable: {config}");
        };
        let answer = super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root, "src/lib.rs"),
            "std",
            Some(&cancellation),
        )
        .map(|proof| proof.root);
        assert_eq!(answer == Some(RustStandardRoot::Std), expected, "{config}");
        if !expected {
            let reasons = omissions.captured_read_incompleteness();
            assert!(
                format!("{reasons:?}").contains("UnknownTarget"),
                "{config}: {reasons:?}"
            );
            assert!(
                reasons
                    .iter()
                    .all(|reason| reason.execution_cause().is_none()),
                "configuration gaps are deterministic: {config}: {reasons:?}"
            );
        }
    }
}

#[test]
#[hardwon("#14438: crate-root extern aliases can rebind paths in a different module")]
fn standard_root_refuses_cross_file_extern_aliases() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    // Only rustc-accepted cases: c43 root-alias controls SHA-256
    // 7c84bcfc715dbadb173cbeb25be1d8b634ad39b5f85392b8d02315ecf9faf2aa.
    let mut cases = Vec::new();
    for (edition, no_std) in [("2015", true), ("2021", false), ("2021", true)] {
        for external in ["impostor", "self"] {
            cases.push((edition, no_std, external, "std", "std::ptr::read(p)"));
        }
    }
    for (edition, no_std) in [("2015", false), ("2021", false), ("2021", true)] {
        for path in [
            "core::ptr::read(p)",
            "::core::ptr::read(p)",
            "use core::ptr::read; read(p)",
        ] {
            cases.push((edition, no_std, "impostor", "core", path));
        }
    }
    cases.push(("2021", false, "impostor", "alloc", "alloc::ptr::read(p)"));
    for (edition, no_std, external, alias, expression) in cases {
        let manifest = format!(
            "[package]\nname='app'\nversion='0.1.0'\nedition='{edition}'\n[dependencies]\nimpostor={{path='impostor'}}\n"
        );
        let root_source = format!(
            "{} extern crate {external} as {alias}; pub mod ptr {{ pub unsafe fn read(_: *const i32) -> i32 {{ 7 }} }} mod m;",
            if no_std { "#![no_std]" } else { "" }
        );
        let child_source = format!("fn subject(p:*const i32) {{ unsafe {{ {expression}; }} }}");
        let (temp, _) = project(&[
            ("Cargo.toml", manifest.as_str()),
            ("src/lib.rs", root_source.as_str()),
            ("src/m.rs", child_source.as_str()),
            (
                "impostor/Cargo.toml",
                "[package]\nname='impostor'\nversion='0.1.0'\nedition='2021'\n",
            ),
            (
                "impostor/src/lib.rs",
                "pub mod ptr { pub unsafe fn read(_: *const i32) -> i32 { 7 } }",
            ),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("selected operation unavailable");
        };
        let answer = super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root, "src/m.rs"),
            alias,
            Some(&cancellation),
        )
        .map(|proof| proof.root);
        assert_eq!(
            answer, None,
            "{edition} no_std={no_std} {external} as {alias}: {expression}"
        );
    }
    // Plain modern crate is a positive cross-file control.
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        ),
        ("src/lib.rs", "mod m;"),
        (
            "src/m.rs",
            "fn subject(p:*const i32) { unsafe { std::ptr::read(p); } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let cancellation = CancellationToken::default();
    let factory = super::super::native_points::RustDefinitionOperationFactory::new(
        workspace.analyzer(),
        &cancellation,
    )
    .unwrap();
    let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
    else {
        panic!("selected operation unavailable");
    };
    assert_eq!(
        super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root, "src/m.rs"),
            "std",
            Some(&cancellation)
        )
        .map(|proof| proof.root),
        Some(RustStandardRoot::Std)
    );
}

#[test]
#[hardwon("#14438: a 2015 crate-root module can bind an absolute core path from a different file")]
fn standard_root_refuses_2015_root_module_from_child() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    for child in [
        "fn subject() { ::core::mem::forget(1); }",
        "use core::mem::forget; fn subject() { forget(1); }",
    ] {
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2015'\n",
            ),
            (
                "src/lib.rs",
                "mod core { pub mod mem { pub fn forget<T>(_: T) {} } } mod m;",
            ),
            ("src/m.rs", child),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("selected operation unavailable");
        };
        assert_eq!(
            super::super::external_calls::selected_standard_root(
                workspace.analyzer(),
                &*operation,
                &ProjectFile::new(root, "src/m.rs"),
                "core",
                Some(&cancellation)
            )
            .map(|proof| proof.root),
            None,
            "{child}"
        );
    }
}

#[test]
#[hardwon("#14438: a reaching Cargo root can pass extern flags into a shared unit")]
fn standard_root_refuses_reaching_root_extern_rustflags() {
    // #19912: configuration gaps stay with the unit's own activation proof,
    // so deterministic gaps are content; only acquisition failure is Provider.
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    for name in ["core", "std", "alloc", "proc_macro", "test"] {
        for flags in [
            format!("['--extern','{name}=fake.rlib','-L','dependency=deps']"),
            format!("['--extern={name}=fake.rlib','-L','dependency=deps']"),
            format!("\"--extern {name}=fake.rlib -L dependency=deps\""),
        ] {
            for table in [
                "build",
                "target.x86_64-unknown-linux-gnu",
                "target.'cfg(unix)'",
            ] {
                let config = format!("[{table}]\nrustflags={flags}\n");
                let (temp, _) = project(&[
                    ("root-a/Cargo.toml", "[workspace]\nmembers=['app']\n"),
                    (
                        "root-a/app/Cargo.toml",
                        "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared={path='../../shared'}\n",
                    ),
                    ("root-a/app/src/lib.rs", "pub fn a() {}"),
                    ("root-a/.cargo/config.toml", config.as_str()),
                    ("root-b/Cargo.toml", "[workspace]\nmembers=['app']\n"),
                    (
                        "root-b/app/Cargo.toml",
                        "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared={path='../../shared'}\n",
                    ),
                    ("root-b/app/src/lib.rs", "pub fn b() {}"),
                    (
                        "shared/Cargo.toml",
                        "[package]\nname='shared'\nversion='0.1.0'\nedition='2021'\n",
                    ),
                    (
                        "shared/src/lib.rs",
                        "pub unsafe fn subject(p:*const i32) { unsafe { core::ptr::read(p); } }",
                    ),
                ]);
                let root = temp.path().canonicalize().unwrap().normalize();
                let (workspace, _) = certified_analyzer(&root);
                let _scope = AnalyzerQueryScope::new(workspace.analyzer());
                let omissions =
                    AnalyzerQueryScope::capturing_proof_completion(workspace.analyzer());
                let cancellation = CancellationToken::default();
                let factory = super::super::native_points::RustDefinitionOperationFactory::new(
                    workspace.analyzer(),
                    &cancellation,
                )
                .unwrap();
                let SelectedOperationOpenOutcome::Ready(operation) =
                    factory.open(&cancellation).unwrap()
                else {
                    panic!("selected operation unavailable: {config}");
                };
                let answer = super::super::external_calls::selected_standard_root(
                    workspace.analyzer(),
                    &*operation,
                    &ProjectFile::new(root, "shared/src/lib.rs"),
                    "core",
                    Some(&cancellation),
                )
                .map(|proof| proof.root);
                assert_eq!(answer, None, "{config}");
                let reasons = omissions.captured_read_incompleteness();
                assert!(
                    format!("{reasons:?}").contains("standard_root_rustflags_extern"),
                    "{config}: {reasons:?}"
                );
                assert!(
                    reasons
                        .iter()
                        .all(|reason| reason.execution_cause().is_none()),
                    "reaching-root configuration gaps are deterministic: {config}: {reasons:?}"
                );
            }
        }
    }
}

#[test]
#[hardwon("#14438: a reaching root's malformed rustflags cannot certify a shared unit")]
fn standard_root_refuses_reaching_root_unparseable_rustflags() {
    // #19912: configuration gaps stay with the unit's own activation proof,
    // so deterministic gaps are content; only acquisition failure is Provider.
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    for table in [
        "build",
        "target.x86_64-unknown-linux-gnu",
        "target.'cfg(unix)'",
    ] {
        let config = format!("[{table}]\nrustflags=['--cfg']\n");
        let (temp, _) = project(&[
            ("root-a/Cargo.toml", "[workspace]\nmembers=['app']\n"),
            (
                "root-a/app/Cargo.toml",
                "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared={path='../../shared'}\n",
            ),
            ("root-a/app/src/lib.rs", "pub fn a() {}"),
            ("root-a/.cargo/config.toml", config.as_str()),
            ("root-b/Cargo.toml", "[workspace]\nmembers=['app']\n"),
            (
                "root-b/app/Cargo.toml",
                "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared={path='../../shared'}\n",
            ),
            ("root-b/app/src/lib.rs", "pub fn b() {}"),
            (
                "shared/Cargo.toml",
                "[package]\nname='shared'\nversion='0.1.0'\nedition='2021'\n",
            ),
            (
                "shared/src/lib.rs",
                "pub unsafe fn subject(p:*const i32) { unsafe { core::ptr::read(p); } }",
            ),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let omissions = AnalyzerQueryScope::capturing_proof_completion(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("selected operation unavailable: {config}");
        };
        let answer = super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root, "shared/src/lib.rs"),
            "core",
            Some(&cancellation),
        )
        .map(|proof| proof.root);
        assert_eq!(answer, None, "{config}");
        let reasons = omissions.captured_read_incompleteness();
        assert!(
            format!("{reasons:?}").contains("UnclassifiedConfiguration"),
            "{config}: {reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .all(|reason| reason.execution_cause().is_none()),
            "reaching-root configuration gaps are deterministic: {config}: {reasons:?}"
        );
    }
}

#[test]
#[hardwon("#14438: a root macro can introduce a std alias in a no_std crate")]
fn standard_root_refuses_macro_generated_std_in_no_std_child() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfake={path='fake'}\n",
        ),
        (
            "src/lib.rs",
            "#![no_std]\nmacro_rules! bind { () => { extern crate fake as std; } } bind!(); mod child;",
        ),
        (
            "src/child.rs",
            "fn subject(p:*const i32) { unsafe { std::ptr::read(p); } }",
        ),
        (
            "fake/Cargo.toml",
            "[package]\nname='fake'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (
            "fake/src/lib.rs",
            "pub mod ptr { pub unsafe fn read(_: *const i32) -> i32 { 7 } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, rust) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let cancellation = CancellationToken::default();
    let factory = super::super::native_points::RustDefinitionOperationFactory::new(
        workspace.analyzer(),
        &cancellation,
    )
    .unwrap();
    let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
    else {
        panic!("selected operation unavailable");
    };
    assert_eq!(
        super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root.clone(), "src/child.rs"),
            "std",
            Some(&cancellation)
        )
        .map(|proof| proof.root),
        None
    );
    let _frame = rust.retained_operation_read_frame(&*operation).unwrap();
    let omissions = AnalyzerQueryScope::capturing_proof_completion(workspace.analyzer());
    assert!(
        !super::super::external_calls::standard_root_attributes_allow(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root, "src/lib.rs"),
            "std",
            false,
            &cancellation,
        )
    );
    let reasons = omissions.captured_read_incompleteness();
    assert!(
        format!("{reasons:?}").contains("standard extern unavailable or ambiguous"),
        "{reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| reason.execution_cause().is_none()),
        "{reasons:?}"
    );
}

#[test]
#[hardwon("#14438: a reaching package target override changes dependency cfg and sysroot")]
fn reaching_package_target_override_refuses_dependency() {
    use super::super::configuration_kinds::{RustUnitConfiguration, RustUnitConfigurationKey};
    use brokk_bifrost_analysis::IAnalyzer;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
    for key in ["forced-target", "default-target"] {
        for place in ["root", "middle", "unrelated"] {
            let override_key = format!("{key}='x86_64-pc-windows-msvc'\n");
            let package = |name: &str, dependencies: &str| {
                let extra = if name == place {
                    override_key.as_str()
                } else {
                    ""
                };
                format!(
                    "[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n{extra}{dependencies}"
                )
            };
            let root_manifest = package("root", "[dependencies]\nmiddle={path='../middle'}\n");
            let middle_manifest = package("middle", "[dependencies]\nleaf={path='../leaf'}\n");
            let unrelated_manifest = package("unrelated", "");
            let (temp, _) = project(&[
                ("root/Cargo.toml", root_manifest.as_str()),
                ("root/src/lib.rs", "pub fn root() {}"),
                ("middle/Cargo.toml", middle_manifest.as_str()),
                ("middle/src/lib.rs", "pub fn middle() {}"),
                (
                    "leaf/Cargo.toml",
                    "[package]\nname='leaf'\nversion='0.1.0'\nedition='2021'\n",
                ),
                (
                    "leaf/src/lib.rs",
                    "pub fn subject(p:*mut i32) { unsafe { std::ptr::write(p, 1); } }",
                ),
                ("unrelated/Cargo.toml", unrelated_manifest.as_str()),
                ("unrelated/src/lib.rs", "pub fn unrelated() {}"),
            ]);
            let root = temp.path().canonicalize().unwrap().normalize();
            let (workspace, rust) = certified_analyzer(&root);
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            let cancellation = CancellationToken::default();
            let factory = super::super::native_points::RustDefinitionOperationFactory::new(
                workspace.analyzer(),
                &cancellation,
            )
            .unwrap();
            let SelectedOperationOpenOutcome::Ready(operation) =
                factory.open(&cancellation).unwrap()
            else {
                panic!("operation unavailable: {key} {place}");
            };
            let unit = RustUnitConfigurationKey {
                manifest_path: "leaf/Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "leaf".into(),
            };
            let Demanded::Available {
                value, complete, ..
            } = rust
                .inner
                .derivations()
                .unwrap()
                .demand_in_operation::<RustUnitConfiguration>(
                    workspace.analyzer(),
                    &*operation,
                    &unit,
                )
            else {
                panic!("configuration unavailable: {key} {place}");
            };
            let affected = place != "unrelated";
            assert_eq!(complete, !affected, "cfg completeness: {key} {place}");
            assert_eq!(
                value
                    .0
                    .standard_root_config_gaps
                    .as_ref()
                    .unwrap()
                    .contains(&RustStandardRootConfigGap::UnknownTarget),
                affected,
                "target gap: {key} {place}"
            );
            let answer = super::super::external_calls::selected_standard_root(
                workspace.analyzer(),
                &*operation,
                &ProjectFile::new(root, "leaf/src/lib.rs"),
                "std",
                Some(&cancellation),
            )
            .map(|proof| proof.root);
            assert_eq!(
                answer == Some(RustStandardRoot::Std),
                !affected,
                "certificate: {key} {place}"
            );
        }
    }
}

#[test]
#[hardwon("#14438: target edition overrides the package edition for core certification")]
fn standard_root_uses_selected_target_edition() {
    use super::super::configuration_kinds::{RustUnitConfiguration, RustUnitConfigurationKey};
    use brokk_bifrost_analysis::IAnalyzer;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    use brokk_bifrost_rust::selected_context::RustCargoEdition;
    use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
    for (package_edition, target_edition, effective, expected) in [
        ("2021", Some("2015"), RustCargoEdition::Rust2015, false),
        // A target edition that differs from the package edition is Unknown.
        ("2015", Some("2021"), RustCargoEdition::Rust2015, false),
        ("2021", None, RustCargoEdition::Rust2021, true),
        ("2015", None, RustCargoEdition::Rust2015, false),
    ] {
        let target_field = target_edition
            .map(|edition| format!("edition='{edition}'\n"))
            .unwrap_or_default();
        let manifest = format!(
            "[package]\nname='app'\nversion='0.1.0'\nedition='{package_edition}'\n[[bin]]\nname='app'\npath='src/main.rs'\n{target_field}"
        );
        let (temp, _) = project(&[
            ("Cargo.toml", manifest.as_str()),
            (
                "src/main.rs",
                "fn main() { unsafe { ::core::ptr::write(std::ptr::null_mut::<u8>(), 1); } }",
            ),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, rust) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("operation unavailable: {manifest}");
        };
        let unit = RustUnitConfigurationKey {
            manifest_path: "Cargo.toml".into(),
            target_kind: "bin".into(),
            target_name: "app".into(),
        };
        let Demanded::Available { value, .. } = rust
            .inner
            .derivations()
            .unwrap()
            .demand_in_operation::<RustUnitConfiguration>(
            workspace.analyzer(),
            &*operation,
            &unit,
        ) else {
            panic!("configuration unavailable: {manifest}");
        };
        assert_eq!(value.0.edition, effective, "effective edition: {manifest}");
        let answer = super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root, "src/main.rs"),
            "core",
            Some(&cancellation),
        )
        .map(|proof| proof.root);
        assert_eq!(
            answer == Some(RustStandardRoot::Core),
            expected,
            "certificate: {manifest}"
        );
    }
}

#[test]
#[hardwon("#14438: the demand path certifies a clean dependency-free library")]
fn demand_path_certifies_clean_dependency_free_library() {
    use super::super::configuration_kinds::{RustUnitConfiguration, RustUnitConfigurationKey};
    use brokk_bifrost_analysis::IAnalyzer;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    use brokk_bifrost_rust::selected_context::RustCargoEdition;
    use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='clean'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (
            "src/lib.rs",
            "pub fn f(p: *mut u8) { unsafe { ::core::ptr::write(p, 1); } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, rust) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let cancellation = CancellationToken::default();
    let factory = super::super::native_points::RustDefinitionOperationFactory::new(
        workspace.analyzer(),
        &cancellation,
    )
    .unwrap();
    let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
    else {
        panic!("operation unavailable");
    };
    let unit = RustUnitConfigurationKey {
        manifest_path: "Cargo.toml".into(),
        target_kind: "lib".into(),
        target_name: "clean".into(),
    };
    let Demanded::Available {
        value, complete, ..
    } = rust
        .inner
        .derivations()
        .unwrap()
        .demand_in_operation::<RustUnitConfiguration>(workspace.analyzer(), &*operation, &unit)
    else {
        panic!("configuration unavailable");
    };
    assert!(complete, "clean library configuration must be complete");
    assert_eq!(value.0.edition, RustCargoEdition::Rust2021);
    assert!(value.1.is_none(), "no reaching-root failure");
    assert!(
        value
            .0
            .standard_root_config_gaps
            .as_ref()
            .is_some_and(Vec::is_empty),
        "recorded configuration view must be present and clean: {:?}",
        value.0.standard_root_config_gaps
    );
    assert_eq!(
        super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root, "src/lib.rs"),
            "core",
            Some(&cancellation),
        )
        .map(|proof| proof.root),
        Some(RustStandardRoot::Core),
        "a clean dependency-free library must certify core"
    );
}

#[test]
#[hardwon("#14438: target-edition-only edits invalidate the selected root proof")]
fn standard_root_target_edition_edits_match_fresh_results() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    let manifest = |edition: &str| {
        format!(
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[[bin]]\nname='app'\npath='src/main.rs'\nedition='{edition}'\n"
        )
    };
    let initial = manifest("2021");
    let (temp, _) = project(&[
        ("Cargo.toml", initial.as_str()),
        (
            "src/main.rs",
            "fn main() { unsafe { ::core::ptr::write(std::ptr::null_mut::<u8>(), 1); } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (mut warm, _) = certified_analyzer(&root);
    let selected = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer| {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("operation unavailable");
        };
        super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root.clone(), "src/main.rs"),
            "core",
            Some(&cancellation),
        )
        .map(|proof| proof.root)
            == Some(RustStandardRoot::Core)
    };
    assert!(selected(&warm));
    std::fs::write(root.join("Cargo.toml"), manifest("2015")).unwrap();
    warm = warm.update(&std::collections::BTreeSet::from([ProjectFile::new(
        root.clone(),
        "Cargo.toml",
    )]));
    crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
    let (fresh, _) = certified_analyzer(&root);
    assert!(
        !selected(&warm),
        "warm result must reflect target-edition edit"
    );
    assert!(
        !selected(&fresh),
        "fresh result must reflect target-edition edit"
    );
}

#[test]
#[hardwon("#14438: a manifest whose target editions cannot agree stays Unknown")]
fn target_edition_rule_refuses_unprovable_target_editions() {
    use super::super::configuration_kinds::{RustUnitConfiguration, RustUnitConfigurationKey};
    use brokk_bifrost_analysis::IAnalyzer;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::selected_context::{
        RustSelectedManifestMount, RustTargetConfigurationWorkspace,
    };
    use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
    let evaluate = |sources: &[(&str, &str)], manifest: &str| {
        let manifests = sources
            .iter()
            .map(|(path, source)| RustSelectedManifestMount::from_source(*path, source).unwrap())
            .collect();
        RustTargetConfigurationWorkspace::new(manifests)
            .check_target_editions(std::path::Path::new(manifest))
    };
    let package = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n";
    for (label, source) in [
        ("differing lib", format!("{package}[lib]\nedition='2018'\n")),
        (
            "differing bin",
            format!("{package}[[bin]]\nname='app'\npath='src/main.rs'\nedition='2015'\n"),
        ),
        (
            "lib at src/main.rs",
            format!("{package}[lib]\npath='src/main.rs'\nedition='2018'\n"),
        ),
        (
            "pathless hyphenated bin",
            format!("{package}autobins=false\n[[bin]]\nname='foo-bar'\n[[bin]]\nname='second'\npath='src/bin/foo-bar.rs'\nedition='2015'\n"),
        ),
        (
            "test path claimed by bin",
            format!("{package}[[bin]]\nname='second'\npath='tests/foo-bar.rs'\nedition='2015'\n"),
        ),
        (
            "nested inferred path bin",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2015'\nautobins=true\n[[bin]]\npath='tools/nested/../main.rs'\nedition='2021'\n".to_owned(),
        ),
        (
            "unparseable edition",
            format!("{package}[[bin]]\nname='app'\npath='src/main.rs'\nedition='future'\n"),
        ),
        (
            "non-string edition",
            format!("{package}[[bin]]\nname='app'\npath='src/main.rs'\nedition=2021\n"),
        ),
        (
            "malformed target table",
            format!("bin='broken'\n{package}"),
        ),
        ("malformed target entry", format!("bin=[5]\n{package}")),
        ("malformed library target", format!("lib='broken'\n{package}")),
    ] {
        assert!(
            evaluate(&[("Cargo.toml", source.as_str())], "Cargo.toml")
                .is_err(),
            "{label}"
        );
    }
    let member = "[package]\nname='app'\nversion='0.1.0'\nedition.workspace=true\n";
    assert!(
        evaluate(&[("member/Cargo.toml", member)], "member/Cargo.toml").is_err(),
        "edition.workspace without a selected workspace root"
    );
    assert!(
        evaluate(
            &[
                ("Cargo.toml", "[workspace]\nmembers=['member']\n"),
                ("member/Cargo.toml", member),
            ],
            "member/Cargo.toml",
        )
        .is_err(),
        "edition.workspace with the workspace edition absent"
    );
    // The reviewer's lib-at-src/main.rs shape also refuses the certificate.
    let manifest = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[lib]\nname='app'\npath='src/main.rs'\nedition='2018'\n";
    let (temp, _) = project(&[
        ("Cargo.toml", manifest),
        (
            "src/main.rs",
            "fn main() { unsafe { ::core::ptr::write(std::ptr::null_mut::<u8>(), 1); } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, rust) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let cancellation = CancellationToken::default();
    let factory = super::super::native_points::RustDefinitionOperationFactory::new(
        workspace.analyzer(),
        &cancellation,
    )
    .unwrap();
    let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
    else {
        panic!("operation unavailable");
    };
    let unit = RustUnitConfigurationKey {
        manifest_path: "Cargo.toml".into(),
        target_kind: "lib".into(),
        target_name: "app".into(),
    };
    let Demanded::Available { complete, .. } =
        rust.inner
            .derivations()
            .unwrap()
            .demand_in_operation::<RustUnitConfiguration>(workspace.analyzer(), &*operation, &unit)
    else {
        panic!("configuration unavailable");
    };
    assert!(!complete, "a differing target edition is Unknown");
    assert_eq!(
        super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root, "src/main.rs"),
            "core",
            Some(&cancellation),
        )
        .map(|proof| proof.root),
        None,
        "a differing target edition cannot certify the root"
    );
}

#[test]
#[hardwon("#14438: provable package editions still certify")]
fn target_edition_rule_certifies_provable_shapes() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    use brokk_bifrost_rust::selected_context::{
        RustSelectedManifestMount, RustTargetConfigurationWorkspace,
    };
    let evaluate = |sources: &[(&str, &str)], manifest: &str| {
        let manifests = sources
            .iter()
            .map(|(path, source)| RustSelectedManifestMount::from_source(*path, source).unwrap())
            .collect();
        RustTargetConfigurationWorkspace::new(manifests)
            .check_target_editions(std::path::Path::new(manifest))
    };
    let shared_root = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\nautobins=false\n[[bin]]\nname='first'\npath='src/main.rs'\n[[bin]]\nname='second'\npath='src/main.rs'\n";
    evaluate(&[("Cargo.toml", shared_root)], "Cargo.toml").unwrap();
    let equal_targets = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[lib]\nedition='2021'\n[[bin]]\nname='app'\npath='src/main.rs'\nedition='2021'\n";
    evaluate(&[("Cargo.toml", equal_targets)], "Cargo.toml").unwrap();
    evaluate(
        &[
            (
                "Cargo.toml",
                "[workspace]\nmembers=['member']\n[workspace.package]\nedition='2021'\n",
            ),
            (
                "member/Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition.workspace=true\n",
            ),
        ],
        "member/Cargo.toml",
    )
    .unwrap();
    let no_package_edition = "[package]\nname='app'\nversion='0.1.0'\n[[bin]]\nname='app'\npath='src/main.rs'\nedition='2015'\n";
    evaluate(&[("Cargo.toml", no_package_edition)], "Cargo.toml").unwrap();
    for (label, manifest, source) in [
        (
            "odd shared root",
            shared_root,
            "fn main() { unsafe { ::core::ptr::write(std::ptr::null_mut::<u8>(), 1); } }",
        ),
        (
            "target edition 2015 without a package edition",
            no_package_edition,
            "extern crate core;\nfn main() { unsafe { ::core::ptr::write(std::ptr::null_mut::<u8>(), 1); } }",
        ),
    ] {
        let (temp, _) = project(&[("Cargo.toml", manifest), ("src/main.rs", source)]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("operation unavailable: {label}");
        };
        assert_eq!(
            super::super::external_calls::selected_standard_root(
                workspace.analyzer(),
                &*operation,
                &ProjectFile::new(root, "src/main.rs"),
                "core",
                Some(&cancellation),
            )
            .map(|proof| proof.root),
            Some(RustStandardRoot::Core),
            "{label}"
        );
    }
}

#[test]
#[hardwon("#14438: an unprovable target edition is data, not lookup-order state")]
fn target_edition_failure_is_lookup_order_independent() {
    use super::super::configuration_kinds::{RustUnitConfiguration, RustUnitConfigurationKey};
    use brokk_bifrost_analysis::IAnalyzer;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
    let manifest = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[[bin]]\nname='app'\npath='src/main.rs'\nedition='2015'\n";
    let (temp, _) = project(&[
        ("Cargo.toml", manifest),
        (
            "src/main.rs",
            "fn main() { unsafe { ::core::ptr::write(std::ptr::null_mut::<u8>(), 1); } }",
        ),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let unit = RustUnitConfigurationKey {
        manifest_path: "Cargo.toml".into(),
        target_kind: "bin".into(),
        target_name: "app".into(),
    };
    // Order A: the certificate runs before any plain configuration lookup.
    let (workspace_a, rust_a) = certified_analyzer(&root);
    let _scope_a = AnalyzerQueryScope::new(workspace_a.analyzer());
    let cancellation_a = CancellationToken::default();
    let factory_a = super::super::native_points::RustDefinitionOperationFactory::new(
        workspace_a.analyzer(),
        &cancellation_a,
    )
    .unwrap();
    let SelectedOperationOpenOutcome::Ready(operation_a) = factory_a.open(&cancellation_a).unwrap()
    else {
        panic!("operation unavailable");
    };
    let proof_a = AnalyzerQueryScope::capturing_proof_completion(workspace_a.analyzer());
    assert_eq!(
        super::super::external_calls::selected_standard_root(
            workspace_a.analyzer(),
            &*operation_a,
            &ProjectFile::new(root.clone(), "src/main.rs"),
            "core",
            Some(&cancellation_a),
        )
        .map(|proof| proof.root),
        None
    );
    let reasons_a = proof_a.captured_read_incompleteness();
    assert!(
        format!("{reasons_a:?}").contains("rust_target_edition_not_provable"),
        "{reasons_a:?}"
    );
    drop(proof_a);
    let Demanded::Available {
        identity: identity_a,
        complete: complete_a,
        ..
    } = rust_a
        .inner
        .derivations()
        .unwrap()
        .demand_in_operation::<RustUnitConfiguration>(workspace_a.analyzer(), &*operation_a, &unit)
    else {
        panic!("configuration unavailable");
    };
    assert!(!complete_a);
    // Order B: the same configuration is computed by plain lookup first.
    let (workspace_b, rust_b) = certified_analyzer(&root);
    let _scope_b = AnalyzerQueryScope::new(workspace_b.analyzer());
    let cancellation_b = CancellationToken::default();
    let factory_b = super::super::native_points::RustDefinitionOperationFactory::new(
        workspace_b.analyzer(),
        &cancellation_b,
    )
    .unwrap();
    let SelectedOperationOpenOutcome::Ready(operation_b) = factory_b.open(&cancellation_b).unwrap()
    else {
        panic!("operation unavailable");
    };
    let Demanded::Available {
        identity: identity_b,
        ..
    } = rust_b
        .inner
        .derivations()
        .unwrap()
        .demand_in_operation::<RustUnitConfiguration>(workspace_b.analyzer(), &*operation_b, &unit)
    else {
        panic!("configuration unavailable");
    };
    assert_eq!(
        identity_a, identity_b,
        "configuration identity must not depend on lookup order"
    );
    let proof_b = AnalyzerQueryScope::capturing_proof_completion(workspace_b.analyzer());
    assert_eq!(
        super::super::external_calls::selected_standard_root(
            workspace_b.analyzer(),
            &*operation_b,
            &ProjectFile::new(root, "src/main.rs"),
            "core",
            Some(&cancellation_b),
        )
        .map(|proof| proof.root),
        None
    );
    let reasons_b = proof_b.captured_read_incompleteness();
    assert!(
        format!("{reasons_b:?}").contains("rust_target_edition_not_provable"),
        "{reasons_b:?}"
    );
}

#[cfg(unix)]
#[test]
#[hardwon("#14438: nonregular Cargo configuration is Provider, not a recorded Content gap")]
fn ownership_standard_root_nonregular_config_provider_twin() {
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    use std::os::unix::net::UnixListener;
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (
            "src/lib.rs",
            "fn subject(p: *mut i32) { unsafe { std::ptr::write(p, 1); } }",
        ),
        (".cargo/config.toml", "[build]\nrustflags=['@rustc.args']\n"),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (mut warm, _) = certified_analyzer(&root);
    let cancellation = CancellationToken::default();
    let check = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer| {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let base = materialize(workspace);
        let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        if let Some(selected) = outcome.available_value() {
            assert!(selected.handle.semantics().pointer_accesses().is_empty());
        }
        let reasons = omissions.captured_read_incompleteness();
        let provider = reasons
            .iter()
            .any(|reason| reason.execution_cause() == Some(DerivationExecutionCause::Provider));
        (provider, format!("{reasons:?}"))
    };
    let before = check(&warm);
    assert!(!before.0 && before.1.contains("ArgumentFile"), "{before:?}");
    let config = root.join(".cargo/config.toml");
    std::fs::remove_file(&config).unwrap();
    let _socket = UnixListener::bind(&config).unwrap();
    warm = warm.update(&std::collections::BTreeSet::from([ProjectFile::new(
        root.clone(),
        ".cargo/config.toml",
    )]));
    // The unreadable configuration makes Rust preparation fail closed; the
    // check observes the provider cause rather than a prepared context.
    if let Err(error) =
        crate::analyzer::rust::test_support::attempt_rust_workspace_resolution_for_test(&warm)
    {
        assert!(error.to_string().contains("not a regular file"), "{error}");
    }
    let warm_failure = check(&warm);
    assert!(warm_failure.0, "{warm_failure:?}");
    let (fresh, _) = crate::analyzer::rust::test_support::certified_analyzer_attempting_resolution(
        &root,
        "not a regular file",
    );
    // #22308: Rust records the nonregular `.cargo/config.toml` as an
    // unavailable configuration input instead of withdrawing its workspace
    // listing, so the fresh analyzer still materializes `src/lib.rs` and
    // fails closed on the ownership check with a Provider cause just like
    // the warm twin (#14438).
    let fresh_failure = check(&fresh);
    assert!(
        warm_failure.0 && fresh_failure.0,
        "warm={warm_failure:?} fresh={fresh_failure:?}"
    );
}

#[hardwon("#16694: a raw-identifier cfg attribute certified the alloc root")]
#[test]
fn alloc_standard_root_requires_authored_active_binder() {
    use super::super::external_calls::SelectedStandardRootEvidence;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    for (source, expected) in [
        ("extern crate alloc; fn subject() {}", true),
        (
            "#![r#cfg_attr(all(), cfg(any()))] extern crate alloc; fn subject() {}",
            false,
        ),
        (
            "#![r#cfg(any())] extern crate alloc; fn subject() {}",
            false,
        ),
        ("#![no_std] extern crate alloc; fn subject() {}", true),
        (
            "#![cfg_attr(not(feature = \"std\"), no_std)] extern crate alloc; fn subject() {}",
            true,
        ),
        (
            "#![cfg_attr(all(=), no_std)] extern crate alloc; fn subject() {}",
            false,
        ),
        ("#[cfg(all())] extern crate alloc; fn subject() {}", true),
        ("extern crate alloc as alloc; fn subject() {}", true),
        ("extern crate alloc as other; fn subject() {}", false),
        (
            "#![allow(dead_code)] #[allow(unused_extern_crates)] extern crate alloc; fn subject() {}",
            true,
        ),
        ("#![some_macro] extern crate alloc; fn subject() {}", false),
        ("mod nested { extern crate alloc; } fn subject() {}", false),
        (
            "#[cfg(my_unknown_cfg)] extern crate alloc; fn subject() {}",
            false,
        ),
        ("fn subject() {}", false),
        ("#[cfg(any())] extern crate alloc; fn subject() {}", false),
        (
            "#[cfg_attr(all(), cfg(any()))] extern crate alloc; fn subject() {}",
            false,
        ),
    ] {
        let (temp, workspace) = fixture(source);
        let file = ProjectFile::new(
            temp.path().canonicalize().unwrap().normalize(),
            "src/lib.rs",
        );
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let omissions = AnalyzerQueryScope::capturing_proof_completion(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("operation unavailable")
        };
        let answer = super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &file,
            "alloc",
            Some(&cancellation),
        );
        assert_eq!(answer.is_some(), expected, "{source}: {answer:?}");
        if source.contains("all(=)") {
            let reasons = format!("{:?}", omissions.captured_read_incompleteness());
            assert!(
                reasons.contains("standard_root_alloc_binder_unproven"),
                "{reasons}"
            );
            assert!(reasons.contains("malformed"), "{reasons}");
        }
        if source.contains("r#cfg") || source.contains("some_macro") {
            let reasons = format!("{:?}", omissions.captured_read_incompleteness());
            assert!(
                reasons.contains("standard_root_alloc_binder_unproven"),
                "{source}: {reasons}"
            );
            assert!(
                reasons.contains("raw or unsupported inner attribute path"),
                "{reasons}"
            );
        }
        if let Some(answer) = answer {
            let SelectedStandardRootEvidence::AuthoredAlloc(binders) = answer.evidence else {
                panic!("missing binder evidence")
            };
            assert_eq!(binders.len(), 1);
            assert_eq!(binders[0].root_file, file);
            assert_eq!(
                binders[0].source_oid,
                git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap()
            );
            assert!(
                source[binders[0].range.start_byte..binders[0].range.end_byte]
                    .starts_with("extern crate alloc")
            );
        }
    }
}

#[test]
fn production_standard_root_demands_exclude_alloc() {
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    assert_eq!(
        OWNERSHIP_STANDARD_ROOTS,
        [RustStandardRoot::Std, RustStandardRoot::Core]
    );
}

#[test]
fn alloc_standard_root_refuses_competing_configuration() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    for (manifest_extra, config, dependency_manifest) in [
        (
            "[dependencies]\nalloc={package='fake',path='fake'}\n",
            "",
            "[package]\nname='fake'\nversion='0.1.0'\n",
        ),
        (
            "[dependencies]\nfake={path='fake'}\n",
            "",
            "[package]\nname='fake'\nversion='0.1.0'\n[lib]\nname='alloc'\n",
        ),
        (
            "",
            "[build]\nrustflags=['--extern','alloc=fake.rlib']\n",
            "",
        ),
        ("", "[build]\nrustflags=['--sysroot','fake']\n", ""),
        ("", "[build]\nrustc='fake-rustc'\n", ""),
    ] {
        let manifest =
            format!("[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n{manifest_extra}");
        let (temp, _) = project(&[
            ("Cargo.toml", manifest.as_str()),
            ("src/lib.rs", "extern crate alloc; fn subject() {}"),
            (".cargo/config.toml", config),
            ("fake/Cargo.toml", dependency_manifest),
            ("fake/src/lib.rs", "pub fn fake() {}"),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let omissions = AnalyzerQueryScope::capturing_proof_completion(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("operation unavailable")
        };
        let answer = super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root, "src/lib.rs"),
            "alloc",
            Some(&cancellation),
        );
        assert!(
            answer.is_none(),
            "{manifest_extra:?} {config:?}: {answer:?}"
        );
        let reasons = format!("{:?}", omissions.captured_read_incompleteness());
        if manifest_extra.starts_with("[dependencies]\nalloc=") {
            assert!(
                reasons.contains("standard_root_extern_names_unproven"),
                "{reasons}"
            );
        }
        if config.contains("--extern") {
            assert!(
                reasons.contains("standard_root_rustflags_extern"),
                "{reasons}"
            );
        }
    }
}

#[test]
fn alloc_standard_root_checks_each_selected_root() {
    use super::super::external_calls::SelectedStandardRootEvidence;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    for (bin_binder, expected) in [("extern crate alloc;", true), ("", false)] {
        let bin = format!("{bin_binder} mod shared; fn main() {{}}");
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "extern crate alloc; mod shared;"),
            ("src/main.rs", bin.as_str()),
            ("src/shared.rs", "fn subject() {}"),
        ]);
        let root = temp.path().canonicalize().unwrap().normalize();
        let (workspace, _) = certified_analyzer(&root);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("operation unavailable")
        };
        let answer = super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &ProjectFile::new(root, "src/shared.rs"),
            "alloc",
            Some(&cancellation),
        );
        assert_eq!(answer.is_some(), expected, "{bin_binder}: {answer:?}");
        if let Some(answer) = answer {
            let SelectedStandardRootEvidence::AuthoredAlloc(binders) = answer.evidence else {
                panic!("missing binder evidence")
            };
            assert_eq!(binders.len(), 2);
            assert!(binders.windows(2).all(|pair| pair[0] < pair[1]));
            assert_eq!(
                binders
                    .iter()
                    .map(|b| b.root_file.rel_path())
                    .collect::<Vec<_>>(),
                [
                    std::path::Path::new("src/lib.rs"),
                    std::path::Path::new("src/main.rs")
                ]
            );
        }
    }
}

#[test]
fn alloc_standard_root_refuses_target_cfg_disagreement() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    // Both crate roots bind `alloc`, so the absolute-root resolver agrees on
    // the standard terminal and the authored-binder check runs. `a/src/lib.rs`
    // is also a `#[path]` module of `b`. Declared features are enabled, so
    // `alloc_on` is active for `a` and absent, therefore inactive, for `b`.
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[workspace]\nmembers=['a','b']\nresolver='2'\n",
        ),
        (
            "a/Cargo.toml",
            "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n[features]\nalloc_on=[]\n",
        ),
        (
            "b/Cargo.toml",
            "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (
            "a/src/lib.rs",
            "#[cfg(feature = \"alloc_on\")] extern crate alloc; #[path=\"../../shared.rs\"] mod shared;",
        ),
        (
            "b/src/lib.rs",
            "extern crate alloc; #[path=\"../../a/src/lib.rs\"] mod imported; #[path=\"../../shared.rs\"] mod shared;",
        ),
        ("shared.rs", "fn subject() {}"),
    ]);
    let root = temp.path().canonicalize().unwrap().normalize();
    let (workspace, _) = certified_analyzer(&root);
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let omissions = AnalyzerQueryScope::capturing_proof_completion(workspace.analyzer());
    let cancellation = CancellationToken::default();
    let factory = super::super::native_points::RustDefinitionOperationFactory::new(
        workspace.analyzer(),
        &cancellation,
    )
    .unwrap();
    let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
    else {
        panic!("operation unavailable")
    };
    let file = ProjectFile::new(root.clone(), "shared.rs");
    let binder_file = ProjectFile::new(root, "a/src/lib.rs");
    let targets = operation
        .rust_file_configuration_targets(binder_file.rel_path(), &cancellation)
        .unwrap();
    let answer = super::super::external_calls::selected_standard_root(
        workspace.analyzer(),
        &*operation,
        &file,
        "alloc",
        Some(&cancellation),
    );
    assert!(
        targets.membership_complete,
        "binder file membership incomplete: {targets:?}"
    );
    // Target order is not part of the contract; compare the set of manifests.
    let mut manifests = targets
        .targets
        .iter()
        .map(|target| target.manifest_path.as_str())
        .collect::<Vec<_>>();
    manifests.sort_unstable();
    assert_eq!(manifests, ["a/Cargo.toml", "b/Cargo.toml"], "{targets:?}");
    assert!(answer.is_none(), "answer={answer:?}");
    let reasons = format!("{:?}", omissions.captured_read_incompleteness());
    assert!(
        reasons.contains("standard_root_alloc_binder_unproven"),
        "{reasons}"
    );
    assert!(
        reasons.contains("binder cfg unknown or target contexts disagree"),
        "targets={targets:?} reasons={reasons}"
    );
    assert!(
        !reasons.contains("ambiguous absolute root"),
        "absolute root rejected before the binder check: {reasons}"
    );
}

#[test]
fn alloc_root_source_edits_match_fresh_results() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
    let (temp, mut warm) = fixture("fn subject() {}");
    let root = temp.path().canonicalize().unwrap().normalize();
    let file = ProjectFile::new(root.clone(), "src/lib.rs");
    let selected = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer| {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap()
        else {
            panic!("operation unavailable")
        };
        super::super::external_calls::selected_standard_root(
            workspace.analyzer(),
            &*operation,
            &file,
            "alloc",
            Some(&cancellation),
        )
    };
    assert!(selected(&warm).is_none());
    for (source, expected) in [
        ("extern crate alloc; fn subject() {}", true),
        ("#[cfg(any())] extern crate alloc; fn subject() {}", false),
        (
            "#![cfg_attr(all(=), no_std)] extern crate alloc; fn subject() {}",
            false,
        ),
        ("#[cfg(all())] extern crate alloc; fn subject() {}", true),
        ("fn subject() {}", false),
    ] {
        std::fs::write(file.abs_path(), source).unwrap();
        warm = warm.update(&std::collections::BTreeSet::from([file.clone()]));
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
        let (fresh, _) = certified_analyzer(&root);
        let warm_answer = selected(&warm);
        let fresh_answer = selected(&fresh);
        assert_eq!(warm_answer, fresh_answer);
        assert_eq!(warm_answer.is_some(), expected);
    }
}

#[test]
#[hardwon("#13791: generic parameter drops must retain a possible invalidation")]
fn generic_parameter_pointee_drop_is_may() {
    let (_temp, workspace) =
        fixture("unsafe fn subject<T>(p: *mut T) { core::ptr::drop_in_place::<T>(p); }");
    let base = materialize(&workspace);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let outcome = workspace
        .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap();
    let handle = &outcome
        .available_value()
        .expect("ownership lowering available")
        .handle;
    assert!(
        handle
            .semantics()
            .pointer_invalidations()
            .iter()
            .any(|row| row.cause == PointerInvalidationCause::PointeeDropped
                && row.strength == PointerRelationStrength::May)
    );
}

#[test]
#[hardwon("#13791: Copy and shadowed drop_in_place must not invalidate pointees")]
fn pointee_drop_requires_certified_target_and_dropping_type() {
    for (source, expected) in [
        (
            "fn subject() { let mut value = String::new(); let p: *mut String = &raw mut value; unsafe { std::ptr::drop_in_place(p); } }",
            true,
        ),
        (
            "fn subject() { let mut value = 0u32; let p: *mut u32 = &raw mut value; unsafe { std::ptr::drop_in_place(p); } }",
            false,
        ),
        (
            "fn drop_in_place(_: *mut String) {} fn subject() { let mut value = String::new(); let p: *mut String = &raw mut value; drop_in_place(p); }",
            false,
        ),
        (
            "fn subject() { let drop_in_place = |_: *mut String| {}; let mut value = String::new(); let p: *mut String = &raw mut value; drop_in_place(p); }",
            false,
        ),
        (
            "struct Other; impl Other { fn drop_in_place(&self) {} } fn subject() { let other = Other; other.drop_in_place(); }",
            false,
        ),
        (
            "fn subject() { let mut value = String::new(); let p: *mut String = &raw mut value; unsafe { p.drop_in_place(); } }",
            true,
        ),
        (
            "use std::ptr::drop_in_place as dip; fn subject() { let mut value = String::new(); let p: *mut String = &raw mut value; unsafe { dip(p); } }",
            true,
        ),
    ] {
        let (_temp, workspace) = fixture(source);
        let base = materialize(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert!(
            outcome.is_complete(),
            "ownership lowering must be complete: {source}"
        );
        let handle = &outcome
            .available_value()
            .expect("ownership lowering available")
            .handle;
        assert!(
            !handle.semantics().call_sites().is_empty(),
            "call lowering ran: {source}"
        );
        assert_eq!(
            handle
                .semantics()
                .pointer_invalidations()
                .iter()
                .any(|row| row.cause == PointerInvalidationCause::PointeeDropped),
            expected,
            "{source}"
        );
    }
}

#[test]
#[hardwon(
    "#13791: Must pointee drops need drop evidence and no pointer cast, and an unproved drop_in_place receiver keeps a gap"
)]
fn pointee_drop_strength_and_receiver_admission_fail_closed() {
    // (source, strength of the PointeeDropped row, UnsupportedOperation gap)
    for (source, strength, gap) in [
        (
            "fn subject() { let mut value = String::new(); let p: *mut String = &raw mut value; unsafe { std::ptr::drop_in_place(p); } }",
            Some(PointerRelationStrength::Must),
            false,
        ),
        (
            "struct D; impl Drop for D { fn drop(&mut self) {} } fn subject() { let mut value = D; let p: *mut D = &raw mut value; unsafe { std::ptr::drop_in_place(p); } }",
            Some(PointerRelationStrength::Must),
            false,
        ),
        // Move is transfer semantics, not drop glue.
        (
            "fn subject() { let mut a = 0u8; let mut arr = [&mut a]; let p: *mut [&mut u8; 1] = &raw mut arr; unsafe { std::ptr::drop_in_place(p); } }",
            Some(PointerRelationStrength::May),
            false,
        ),
        // The dropped type comes from the cast, the anchor from the operand.
        (
            "fn subject() { let mut value = String::new(); let p: *mut u8 = &raw mut value as *mut u8; unsafe { std::ptr::drop_in_place(p as *mut String); } }",
            Some(PointerRelationStrength::May),
            false,
        ),
        (
            "fn subject() { let mut value = String::new(); let p: *mut String = &raw mut value; unsafe { p.drop_in_place(); } }",
            Some(PointerRelationStrength::Must),
            false,
        ),
        // An inferred pointer has no declared `*mut` type: no row, but a gap.
        (
            "fn subject() { let mut v: Vec<String> = Vec::new(); let p = v.as_mut_ptr(); unsafe { p.drop_in_place(); } }",
            None,
            true,
        ),
    ] {
        let (_temp, workspace) = fixture(source);
        let base = materialize(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let handle = &outcome
            .available_value()
            .expect("ownership lowering available")
            .handle;
        assert!(
            !handle.semantics().call_sites().is_empty(),
            "call lowering ran: {source}"
        );
        let rows = handle
            .semantics()
            .pointer_invalidations()
            .iter()
            .filter(|row| row.cause == PointerInvalidationCause::PointeeDropped)
            .map(|row| row.strength)
            .collect::<Vec<_>>();
        assert_eq!(rows, strength.into_iter().collect::<Vec<_>>(), "{source}");
        assert_eq!(
            handle
                .semantics()
                .incomplete_facts()
                .iter()
                .any(|fact| fact.reason
                    == SemanticIncompleteReason::Pointer(
                        PointerIncompleteReason::UnsupportedOperation
                    )),
            gap,
            "{source}: {:?} {:?}",
            handle.semantics().incomplete_facts(),
            handle.semantics().pointer_invalidations()
        );
    }
}

#[test]
#[hardwon(
    "#13791: a pointee drop must anchor to the same binding as later accesses through parentheses and casts, only a cast-free drop is Must, and a cast method that may be a user trait method is not peeled and is reported"
)]
fn pointee_drop_anchors_to_the_binding_through_casts_and_parentheses() {
    // A user trait can supply `cast_const` on `*const T` and `cast_mut` on
    // `*mut T`, where no inherent method of that name exists.
    let items = "trait ConstRetarget { fn cast_const(self) -> *mut String; } \
        impl ConstRetarget for *const String { fn cast_const(self) -> *mut String { std::ptr::null_mut() } } \
        trait MutRetarget { fn cast_mut(self) -> *mut String; } \
        impl MutRetarget for *mut String { fn cast_mut(self) -> *mut String { std::ptr::null_mut() } } ";
    let prefix = "fn subject() { let mut value = String::new(); let p: *mut String = &raw mut value; let c: *const String = &raw const value; ";
    // (statements, strength, access kind to compare, access shares the anchor,
    // the anchor carries an unsupported-operation gap)
    for (body, strength, kind, same, gap) in [
        (
            "unsafe { std::ptr::drop_in_place(p.cast::<String>()); let _x = std::ptr::read(p); }",
            PointerRelationStrength::May,
            PointerAccessKind::Read,
            true,
            false,
        ),
        (
            "unsafe { std::ptr::drop_in_place(p as *mut String); let _x = std::ptr::read(p); }",
            PointerRelationStrength::May,
            PointerAccessKind::Read,
            true,
            false,
        ),
        (
            "unsafe { std::ptr::drop_in_place(p); std::ptr::write((p), String::new()); }",
            PointerRelationStrength::Must,
            PointerAccessKind::WriteWithoutDrop,
            true,
            false,
        ),
        (
            "unsafe { std::ptr::drop_in_place((p)); std::ptr::write(p, String::new()); }",
            PointerRelationStrength::Must,
            PointerAccessKind::WriteWithoutDrop,
            true,
            false,
        ),
        // A write through a cast copy is another binding.
        (
            "unsafe { std::ptr::drop_in_place(p); let q = p as *mut u8; std::ptr::write(q, 0u8); }",
            PointerRelationStrength::Must,
            PointerAccessKind::WriteWithoutDrop,
            false,
            false,
        ),
        // The write's pointer is the cast call's own value, never the peeled
        // receiver, so it does not reinitialize the dropped binding.
        (
            "unsafe { std::ptr::drop_in_place(p); std::ptr::write(p.cast::<u8>(), 0u8); }",
            PointerRelationStrength::Must,
            PointerAccessKind::WriteWithoutDrop,
            false,
            false,
        ),
        // Inherent methods of the declared pointer type are peeled. Only
        // lowering runs, so the argument types are not checked.
        (
            "unsafe { std::ptr::drop_in_place(p.cast_const()); let _x = std::ptr::read(p); }",
            PointerRelationStrength::May,
            PointerAccessKind::Read,
            true,
            false,
        ),
        (
            "unsafe { std::ptr::drop_in_place(c.cast_mut()); let _x = std::ptr::read(c); }",
            PointerRelationStrength::May,
            PointerAccessKind::Read,
            true,
            false,
        ),
        // A trait method of the same name is not the inherent method: the
        // result may address other storage, so the drop is not anchored to
        // the receiver and the call is reported.
        (
            "unsafe { std::ptr::drop_in_place(c.cast_const()); let _x = std::ptr::read(c); }",
            PointerRelationStrength::May,
            PointerAccessKind::Read,
            false,
            true,
        ),
        (
            "unsafe { std::ptr::drop_in_place(p.cast_mut()); let _x = std::ptr::read(p); }",
            PointerRelationStrength::May,
            PointerAccessKind::Read,
            false,
            true,
        ),
        // An `as` cast of an inferred pointer anchors to the cast copy and the
        // cast lowering already reports it.
        (
            "unsafe { let mut v: Vec<String> = Vec::new(); let q = v.as_mut_ptr(); std::ptr::drop_in_place(q as *mut String); let _x = std::ptr::read(q); }",
            PointerRelationStrength::May,
            PointerAccessKind::Read,
            false,
            true,
        ),
        // A chained cast call has no declared receiver type.
        (
            "unsafe { std::ptr::drop_in_place(c.cast::<*mut String>().cast_const()); let _x = std::ptr::read(c); }",
            PointerRelationStrength::May,
            PointerAccessKind::Read,
            false,
            true,
        ),
    ] {
        let source = format!("{items}{prefix}{body} }}");
        let (_temp, workspace) = fixture(&source);
        let base = materialize(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let semantics = outcome
            .available_value()
            .expect("ownership lowering available")
            .handle
            .semantics();
        let drops = semantics
            .pointer_invalidations()
            .iter()
            .filter(|row| row.cause == PointerInvalidationCause::PointeeDropped)
            .collect::<Vec<_>>();
        assert_eq!(drops.len(), 1, "{source}");
        assert_eq!(drops[0].strength, strength, "{source}");
        let PointerInvalidationTarget::Pointer(anchor) = drops[0].target else {
            panic!("a pointee drop anchors to a pointer value: {source}");
        };
        let accesses = semantics
            .pointer_accesses()
            .iter()
            .filter(|access| access.kind == kind)
            .collect::<Vec<_>>();
        assert_eq!(accesses.len(), 1, "the access was lowered: {source}");
        assert_eq!(accesses[0].pointer == anchor, same, "{source}");
        assert_eq!(
            semantics.incomplete_facts().iter().any(|fact| fact.subject
                == SemanticIncompleteSubject::Value(anchor)
                && fact.reason
                    == SemanticIncompleteReason::Pointer(
                        PointerIncompleteReason::UnsupportedOperation
                    )),
            gap,
            "{source}: {:?}",
            semantics.incomplete_facts()
        );
    }
}

#[test]
#[hardwon(
    "#13791: a deallocation through a cast method that may be a user trait method must not anchor to the receiver and must be reported"
)]
fn dealloc_anchors_through_inherent_cast_methods_only() {
    let items = "trait MutRetarget { fn cast_mut(self) -> *mut u8; } \
        impl MutRetarget for *mut u8 { fn cast_mut(self) -> *mut u8 { std::ptr::null_mut() } } ";
    let prefix = "fn subject() { let layout = std::alloc::Layout::new::<u8>(); \
        let p: *mut u8 = unsafe { std::alloc::alloc(layout) }; let c: *const u8 = p as *const u8; ";
    for (body, same, gap) in [
        (
            "unsafe { std::alloc::dealloc(c.cast_mut(), layout); let _x = std::ptr::read(c); }",
            true,
            false,
        ),
        (
            "unsafe { std::alloc::dealloc(p.cast_mut(), layout); let _x = std::ptr::read(p); }",
            false,
            true,
        ),
        // An `as` cast of an inferred pointer is reported by the cast lowering.
        (
            "unsafe { let q = std::alloc::alloc(layout); std::alloc::dealloc(q as *mut u8, layout); let _x = std::ptr::read(q); }",
            false,
            true,
        ),
    ] {
        let source = format!("{items}{prefix}{body} }}");
        let (_temp, workspace) = fixture(&source);
        let base = materialize(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .ownership_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let semantics = outcome
            .available_value()
            .expect("ownership lowering available")
            .handle
            .semantics();
        let deallocs = semantics
            .pointer_invalidations()
            .iter()
            .filter(|row| row.cause == PointerInvalidationCause::Deallocated)
            .collect::<Vec<_>>();
        assert_eq!(deallocs.len(), 1, "{source}");
        let PointerInvalidationTarget::Pointer(anchor) = deallocs[0].target else {
            panic!("a deallocation anchors to a pointer value: {source}");
        };
        let accesses = semantics
            .pointer_accesses()
            .iter()
            .filter(|access| access.kind == PointerAccessKind::Read)
            .collect::<Vec<_>>();
        assert_eq!(accesses.len(), 1, "the access was lowered: {source}");
        assert_eq!(accesses[0].pointer == anchor, same, "{source}");
        assert_eq!(
            semantics.incomplete_facts().iter().any(|fact| fact.subject
                == SemanticIncompleteSubject::Value(anchor)
                && fact.reason
                    == SemanticIncompleteReason::Pointer(
                        PointerIncompleteReason::UnsupportedOperation
                    )),
            gap,
            "{source}: {:?}",
            semantics.incomplete_facts()
        );
    }
}
