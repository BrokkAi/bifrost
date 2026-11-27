use super::*;
use crate::analyzer::i_analyzer::{AnalyzerQueryScope, capture_query_reads};
use crate::analyzer::rust::test_support::{certified_analyzer, project};
use crate::analyzer::semantic::service::CandidateProcedureSide;
use crate::analyzer::semantic_model::{
    CatalogCoordinate, CatalogPackSourceKind, CompilerOptions, SemanticModelActivationEvidence,
    SourceFormat, compile_source, test_snapshot_from_compiled_pack,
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
    let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
        workspace.analyzer(),
        Some(snapshot(
            brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
        )),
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
    let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
        workspace.analyzer(),
        Some(snapshot(
            brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
        )),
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
                        cause: Some(crate::analyzer::read_ledger::DerivationExecutionCause::Budget),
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
        let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
            workspace.analyzer(),
            Some(snapshot(revision)),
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
    let active = Some(snapshot(
        brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
    ));
    let bases = {
        let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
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
        let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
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
        let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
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
    let active = Some(snapshot(
        brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
    ));
    let (base, other) = {
        let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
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
            let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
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
            let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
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
    let active = Some(snapshot(
        brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
    ));
    let cancellation = CancellationToken::default();
    for shadow_first in [true, false] {
        let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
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
    let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
        nested_workspace.analyzer(),
        active,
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
    let active = snapshot(brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION);
    let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
        workspace.analyzer(),
        Some(active.clone()),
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
                        let _models = AnalyzerQueryScope::with_active_semantic_model_snapshot(
                            workspace.analyzer(),
                            Some(active),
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
        let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
            workspace.analyzer(),
            Some(snapshot(
                brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
            )),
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
        let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
            workspace.analyzer(),
            Some(snapshot(
                brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
            )),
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
    let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
        workspace.analyzer(),
        Some(snapshot(
            brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
        )),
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
#[hardwon(
    "#11532: ownership reconstruction dropped guarded siblings present in an in-memory native artifact"
)]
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
        let source = format!("{SOURCE}\n{sibling}\n");
        let (_temp, workspace) = fixture(&source);
        let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
            workspace.analyzer(),
            Some(snapshot(
                brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
            )),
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
        for peak in &mut shared.native_peaks {
            peak.replayable = false;
        }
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
        assert_eq!(cold_budget.performed(), warm_budget.performed());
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
    let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
        workspace.analyzer(),
        Some(snapshot(
            brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
        )),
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
        let _scope = AnalyzerQueryScope::with_active_semantic_model_snapshot(
            workspace.analyzer(),
            Some(snapshot(
                brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION,
            )),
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
        let _scope =
            AnalyzerQueryScope::with_active_semantic_model_snapshot(workspace.analyzer(), None);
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
                        | crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped { .. }
                )),
            "the guard refusal must remain typed"
        );
    }
}

#[test]
#[hardwon("#14334: unrelated sibling glob failures polluted unchanged ownership coverage")]
fn ownership_glob_coverage_follows_actual_consultations() {
    use crate::analyzer::OverlayProject;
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
        let overlay = OverlayProject::new(crate::inline_project::certified_project_at(&root));
        assert!(overlay.set(
            root.join("src/exports.rs"),
            "pub mod added {} pub struct Marker;".to_owned(),
        ));
        let workspace = workspace.clone_with_project(Arc::new(overlay.snapshot()));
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
            assert_eq!(
                selected.handle.semantics().parts_materialization_id(),
                base.semantics().parts_materialization_id()
            );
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
                        reason: "RustMembershipOverlaid",
                        ..
                    }
                )
            });
            assert_eq!(overlaid, used, "used={used}, reasons={reasons:?}");
            assert_eq!(
                evaluation.verdict().is_content(),
                !used,
                "unused glob must not prevent durable policy reuse: used={used}, reasons={reasons:?}"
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
#[hardwon(
    "#14334: first proof publication could nest the guarded procedure and lose its read identity"
)]
fn ownership_dirty_overlay_publication_is_once_and_consumer_order_independent() {
    use crate::analyzer::store::StoreLanguageAdapter;
    use crate::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;
    use crate::analyzer::store::{
        BlobKey,
        resolution_publication::{ResolutionContentInput, ResolutionContentPublicationOutcome},
    };
    use crate::analyzer::{IAnalyzer, OverlayProject};
    let source = "mod names { pub struct Marker; } use names::*; fn subject(p: *const u32) { unsafe { let read = *p; } }";
    let (temp, _) = project(&[
        (
            "Cargo.toml",
            "[package]\nname='overlay_publication'\nversion='0.1.0'\nedition='2021'\n",
        ),
        ("src/lib.rs", source),
    ]);
    // Analyzers canonicalize their root (macOS `/private/var`, Windows long names).
    let root = temp.path().canonicalize().unwrap().normalize();
    let overlay_source = format!("{source}\n// unsaved body revision\n");
    let mut expected_order = None;
    for other_first in [false, true] {
        let (workspace, _) = certified_analyzer(&root);
        let overlay = OverlayProject::new(crate::inline_project::certified_project_at(&root));
        assert!(overlay.set(root.join("src/lib.rs"), overlay_source.clone()));
        let workspace = workspace.clone_with_project(Arc::new(overlay.snapshot()));
        let rust = crate::analyzer::multi_analyzer::resolve_analyzer::<super::super::RustAnalyzer>(
            workspace.analyzer(),
        )
        .unwrap();
        let file = ProjectFile::new(root.clone(), "src/lib.rs");
        let (base, key) = {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            let base = materialize(&workspace);
            assert!(
                base.artifact()
                    .key()
                    .revision()
                    .overlay_snapshot()
                    .is_some()
            );
            let variant = rust
                .inner
                .selected_parse_variant(&file)
                .expect("overlay parse variant");
            let key = BlobKey {
                oid: git2::Oid::hash_object(git2::ObjectType::Blob, overlay_source.as_bytes())
                    .unwrap(),
                lang: "rust".to_owned(),
                variant,
            };
            (base, key)
        };
        let snapshots = rust.inner.selected_workspace_snapshots();
        let owner = snapshots.get("rust").unwrap();
        let cancellation = CancellationToken::default();
        let probe = || {
            rust.inner
                .analyzer_store()
                .admit_cached_selected_content_for_epoch(
                    owner,
                    "src/lib.rs",
                    &key,
                    &ResolutionContentInput::Parsed {
                        key: key.clone(),
                        semantic_language: brokk_bifrost_core::analyzer::model::Language::Rust,
                    },
                    rust.inner.adapter().resolution_producer_epoch(),
                    &cancellation,
                )
                .unwrap()
        };
        let initial_publication = probe();
        assert!(
            matches!(
                initial_publication,
                ResolutionContentPublicationOutcome::Unavailable(_)
            ),
            "selected overlay setup: publication={initial_publication:?}, owner={owner:?}, epoch={:?}",
            rust.inner.adapter().resolution_producer_epoch(),
        );
        RUST_NATIVE_LOWERINGS.with(|count| count.set(0));
        // A stopped consumer must not publish or invent an Exact width.
        {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            let cancel_omissions =
                AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
            let stopped = CancellationToken::default();
            stopped.cancel();
            let mut budget = SemanticBudget::default();
            let outcome = workspace
                .ownership_procedure_handle(&base, &mut SemanticRequest::new(&mut budget, &stopped))
                .unwrap();
            assert!(matches!(
                outcome,
                SemanticOutcome::Unknown { partial: None, .. }
            ));
            assert!(
                cancel_omissions
                    .captured_read_incompleteness()
                    .iter()
                    .any(|reason| matches!(
                        reason.base_cause(),
                        crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped {
                            cause: Some(
                                crate::analyzer::read_ledger::DerivationExecutionCause::Cancelled
                            ),
                            ..
                        }
                    ))
            );
            drop(cancel_omissions);
            let budget_omissions =
                AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
            let mut limits = SemanticBudget::default().limits();
            limits.program_points = 1;
            let mut budget = SemanticBudget::new(limits).unwrap();
            let outcome = workspace
                .ownership_procedure_handle(
                    &base,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            assert!(matches!(
                outcome,
                SemanticOutcome::Unknown { partial: None, .. }
            ));
            assert!(
                budget_omissions
                    .captured_read_incompleteness()
                    .iter()
                    .any(|reason| matches!(
                        reason.base_cause(),
                        crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped {
                            cause: Some(
                                crate::analyzer::read_ledger::DerivationExecutionCause::Budget
                            ),
                            ..
                        }
                    ))
            );
        }
        assert_eq!(RUST_NATIVE_LOWERINGS.with(std::cell::Cell::get), 0);
        assert!(matches!(
            probe(),
            ResolutionContentPublicationOutcome::Unavailable(_)
        ));
        let other_consumer = || {
            let factory = super::super::native_points::RustDefinitionOperationFactory::new(
                workspace.analyzer(),
                &cancellation,
            )
            .unwrap();
            assert!(matches!(
                factory.open(&cancellation).unwrap(),
                SelectedResolutionOperationOpenOutcome::Ready(_)
            ));
        };
        let mut repeated = None;
        let mut consumed_overlay_reads = Vec::new();
        for _ in 0..2 {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            if other_first {
                other_consumer();
            }
            let omissions = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
            let mut budget = SemanticBudget::default();
            let (result, reads) = capture_query_reads(workspace.analyzer(), || {
                workspace
                    .ownership_procedure_handle(
                        &base,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .unwrap()
            });
            let selected = result
                .available_value()
                .expect("failed optional proof preserves native ownership");
            assert!(
                selected
                    .handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .all(|access| access.width == PointerAccessWidth::Unknown),
                "an overlaid export closure cannot certify Exact"
            );
            assert!(reads.keys().iter().any(|read| matches!(read, crate::analyzer::read_ledger::ReadKey::File { rel_path, blob, .. } if rel_path.as_ref() == "src/lib.rs" && *blob == key.oid)), "the request receipt must name the consumed overlay content: {:?}", reads.keys());
            consumed_overlay_reads = reads
                .keys()
                .into_iter()
                .filter(|read| {
                    matches!(read,
                crate::analyzer::read_ledger::ReadKey::File { rel_path, blob, .. }
                if rel_path.as_ref() == "src/lib.rs" && *blob == key.oid)
                })
                .collect::<Vec<_>>();
            if !other_first {
                other_consumer();
            }
            assert_eq!(
                RUST_NATIVE_LOWERINGS.with(std::cell::Cell::get),
                1,
                "the selected publication owner lowers missing IR once; no guarded recursion"
            );
            let ResolutionContentPublicationOutcome::Ready(publication) = probe() else {
                panic!("selected overlay content published");
            };
            let ir = rust
                .inner
                .analyzer_store()
                .semantic_ir_publication(&key)
                .unwrap()
                .expect("native IR published");
            let current = (
                reads.digest(),
                omissions.captured_read_incompleteness(),
                ir.content,
                ir.source_bytes,
                ir.outcome,
                publication.witness.key.clone(),
            );
            if let Some(expected) = repeated.as_ref() {
                assert_eq!(expected, &current, "same request twice");
            }
            if let Some(expected) = expected_order.as_ref() {
                assert_eq!(expected, &current, "different initial consumer order");
            }
            repeated = Some(current);
        }
        let next_overlay = OverlayProject::new(crate::inline_project::certified_project_at(&root));
        assert!(next_overlay.set(
            root.join("src/lib.rs"),
            format!("{overlay_source}// another edit\n")
        ));
        let next = workspace.clone_with_project(Arc::new(next_overlay.snapshot()));
        let verdict = crate::analyzer::verify_read_set(
            &next,
            &crate::analyzer::ChangedFacts::between(&workspace, &next),
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            &consumed_overlay_reads,
            crate::analyzer::LookupReplayLimits::default(),
            &crate::analyzer::NoSummaryAnswers,
            &mut crate::analyzer::LookupMemo::new(),
        );
        assert!(
            verdict.changed().is_some(),
            "the consumed publication identity must invalidate after another overlay edit: {verdict:?}"
        );
        expected_order = repeated;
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
        assert!(
            selected.handle.semantics().pointer_accesses().is_empty(),
            "no guessed Write: {source}"
        );
        let reasons = omissions.captured_read_incompleteness();
        assert!(reasons.iter().any(|reason| matches!(reason.base_cause(),
            crate::analyzer::i_analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(detail)
                if detail.as_ref() == "standard root effective extern names incomplete (#14077, #14438)"
        )), "missing effective extern-name authority stays visible: {source}: {reasons:?}");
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
#[hardwon(
    "#14334: per-target ownership reconstruction repeated file input preparation N times in one request"
)]
fn ownership_prepared_file_owner_prepares_once_across_n_procedures() {
    use crate::analyzer::OverlayProject;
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

    // Overlay edit invalidates the prepared file base and prepares the edited
    // source once across all N procedures.
    {
        let overlay = OverlayProject::new(crate::inline_project::certified_project_at(&root));
        let edited = source.replace("u32", "u16");
        assert!(overlay.set(root.join("src/lib.rs"), edited));
        let overlaid = workspace.clone_with_project(Arc::new(overlay.snapshot()));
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
        RUST_FILE_INPUT_PREPARATIONS.with(|preparations| preparations.set(0));
        RUST_NATIVE_LOWERINGS.with(|lowerings| lowerings.set(0));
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
                .expect("overlay preserves native body");
            assert!(
                selected
                    .handle
                    .semantics()
                    .pointer_accesses()
                    .iter()
                    .all(|access| access.width == PointerAccessWidth::Unknown),
                "an overlaid export closure cannot certify Exact"
            );
        }
        let native_publications = RUST_NATIVE_LOWERINGS.with(std::cell::Cell::get);
        let total_preparations = RUST_FILE_INPUT_PREPARATIONS.with(std::cell::Cell::get);
        assert_eq!(
            native_publications, 1,
            "the edited overlay publishes native IR once"
        );
        assert_eq!(
            total_preparations.saturating_sub(native_publications),
            1,
            "the edited overlay prepares ownership inputs once across all {count} procedures"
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
    use crate::analyzer::i_analyzer::{QueryReadReceipt, current_model_set_digest};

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
    let m1_key = crate::analyzer::ReadKey::Models(current_model_set_digest(Some(
        m1.active_models().active_model_set_hash(),
    )));
    let m2_key = crate::analyzer::ReadKey::Models(current_model_set_digest(Some(
        m2.active_models().active_model_set_hash(),
    )));
    assert_ne!(m1_key, m2_key);

    let _outer =
        AnalyzerQueryScope::with_active_semantic_model_snapshot(workspace.analyzer(), Some(m1));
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
        let _inner =
            AnalyzerQueryScope::with_active_semantic_model_snapshot(workspace.analyzer(), Some(m2));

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
    use crate::analyzer::i_analyzer::{
        PolicyCompletionOwner, QueryReadReceipt, current_model_set_digest,
    };

    let (_temp, workspace) = fixture(SOURCE);
    let base = materialize(&workspace);
    let m1 = snapshot(brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION);
    let m2 = snapshot("0000000000000000000000000000000000000000");
    let m1_key = crate::analyzer::ReadKey::Models(current_model_set_digest(Some(
        m1.active_models().active_model_set_hash(),
    )));
    let m2_key = crate::analyzer::ReadKey::Models(current_model_set_digest(Some(
        m2.active_models().active_model_set_hash(),
    )));
    let caches = workspace
        .analyzer()
        .snapshot_caches()
        .expect("rust analyzer snapshot caches");

    caches.publish_semantic_model_snapshot_for_test(&m1);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let completion_owner = Arc::new(PolicyCompletionOwner::default());
    let _owner = completion_owner.install();
    let _unpinned = AnalyzerQueryScope::new(workspace.analyzer());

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
