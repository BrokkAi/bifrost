//! Residency of certified-call bindings and request-local proof rows.

use super::*;
use crate::analyzer::semantic::{
    AdapterSemanticsVersion, AllocationId, ClosedCallSlots, ConfigurationFingerprint,
    ContentIdentity, DeclarationLocator, DeclarationSegment, DeclarationSegmentKind,
    DependencyFingerprint, SemanticArtifact, SemanticArtifactKey, SemanticBudget,
    SemanticIrVersion, SemanticLanguage, SemanticLocator, SemanticRole, SourceAnchor,
    SourcePosition, SourceRevision, SourceSpan, StableDigest, WorkspaceMountId,
    WorkspaceRelativePath,
};
use brokk_bifrost_core::CancellationToken;

/// A minimal, explicitly synthetic location with the constant index selector
/// that the certified-call resolver publishes. It does not claim a Python
/// lowering produced an unavailable binding.
fn slot(index: u32) -> (u32, AbstractLocation) {
    let mount = WorkspaceMountId::hash_bytes(b"closed-call-accounting");
    let path = WorkspaceRelativePath::new("fixture.py").unwrap();
    let language =
        SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Python);
    let key = SemanticArtifactKey::new(
        mount,
        path.clone(),
        language,
        SourceRevision::Disk {
            content: ContentIdentity::hash_bytes(b"closed-call-accounting"),
        },
        AdapterSemanticsVersion::new("fixture", StableDigest::sha256(b"fixture")).unwrap(),
        SemanticIrVersion::from_digest(StableDigest::sha256(b"fixture-schema")),
        ConfigurationFingerprint::hash_bytes(b"fixture"),
        DependencyFingerprint::hash_bytes(b"fixture"),
    );
    let scope = Arc::new(SemanticArtifact::try_new(key, Default::default(), vec![]).unwrap());
    let anchor = SourceAnchor::new(
        SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap(),
        0,
    );
    let declaration = DeclarationLocator::new(vec![
        DeclarationSegment::named(DeclarationSegmentKind::Function, "fixture", anchor, 0).unwrap(),
    ])
    .unwrap();
    let locator = SemanticLocator::new(
        mount,
        path,
        language,
        declaration,
        SemanticRole::Procedure,
        anchor,
    );
    let scoped = ScopedSemanticLocator::new(scope, locator).unwrap();
    let root = AccessPathRoot::External(scoped);
    let object = AbstractObject::new(root.clone(), ObjectCardinality::Unknown).unwrap();
    let path = AccessPath::bounded(
        root,
        vec![AccessSelector::Index(IndexSelector::Constant(u128::from(
            index,
        )))],
        AccessPathTail::Exact,
        OracleLimits::default(),
    )
    .unwrap();
    (index, AbstractLocation::new(object, path).unwrap())
}

#[test]
fn census_counts_available_rows_selectors_and_synthetic_unavailable_row() {
    let locations = [slot(0), slot(1)];
    assert_eq!(closed_call_slot_work(Some(&locations)).nested_entries, 5);
    assert_eq!(closed_call_slot_work(Some(&[])).nested_entries, 1);
    assert_eq!(closed_call_slot_work(None).nested_entries, 1);

    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::uniform(20).unwrap();
    let mut staged = WorkStager::new(&SemanticRequest::new(&mut budget, &cancellation));
    let mut admissions = ClosedCallSlotAdmissions::default();
    admissions.admit(&mut staged, Some(&locations)).unwrap();
    // Simulate a resolver declining the next binding after having constructed
    // a partial candidate; only its Unavailable call row survives.
    let partial_candidate = [slot(2)];
    let resolved: Option<&[(u32, AbstractLocation)]> = None;
    assert_eq!(partial_candidate.len(), 1);
    admissions.admit(&mut staged, resolved).unwrap();
    let row = resolved.map_or(ClosedCallSlots::Unavailable, |bound| {
        ClosedCallSlots::Available(bound.to_vec().into_boxed_slice())
    });
    assert!(matches!(row, ClosedCallSlots::Unavailable));
    assert_eq!(staged.budget.resident().nested_entries, 6);
    assert_eq!(staged.budget.resident_peak().nested_entries, 6);
}

#[test]
fn failed_later_binding_refunds_earlier_rows_without_erasing_work_or_peak() {
    let locations = [slot(0)];
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::uniform(3).unwrap();
    let mut staged = WorkStager::new(&SemanticRequest::new(&mut budget, &cancellation));
    let mut admissions = ClosedCallSlotAdmissions::default();
    admissions.admit(&mut staged, Some(&locations)).unwrap();
    assert_eq!(staged.budget.resident().nested_entries, 3);
    // A later row cannot fit; production clears all previously bound rows.
    assert!(admissions.admit(&mut staged, None).is_err());
    let performed = staged.budget.performed();
    let peak = staged.budget.resident_peak();
    admissions.discard(&mut staged);
    assert_eq!(staged.budget.resident().nested_entries, 0);
    assert_eq!(staged.budget.performed(), performed);
    assert_eq!(staged.budget.resident_peak(), peak);
    assert_eq!(peak.nested_entries, 3);
    assert!(
        staged
            .budget
            .admit(closed_call_slot_work(Some(&locations)))
            .is_ok()
    );
}

#[test]
fn fresh_and_memo_fill_agree_at_the_slot_admission_boundary() {
    let locations = [slot(0)];
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::uniform(4).unwrap();
    let mut cold = WorkStager::new(&SemanticRequest::new(&mut budget, &cancellation));
    let before = cold.budget.replay_snapshot();
    let mut admissions = ClosedCallSlotAdmissions::default();
    admissions.admit(&mut cold, Some(&locations)).unwrap();
    // The second call is a deliberately simulated resolver refusal.
    admissions.admit(&mut cold, None).unwrap();
    let fill = cold.budget.capture_memo_fill(&before);
    assert_eq!(cold.budget.resident().nested_entries, 4);
    for limit in [3, 4] {
        let mut warm = SemanticBudget::uniform(limit).unwrap();
        let warm_ok = warm.replay_memo_fill_with(&fill, None).is_ok();
        let mut budget = SemanticBudget::uniform(limit).unwrap();
        let mut fresh = WorkStager::new(&SemanticRequest::new(&mut budget, &cancellation));
        let mut fresh_admissions = ClosedCallSlotAdmissions::default();
        let first = fresh_admissions.admit(&mut fresh, Some(&locations));
        let fresh_ok = first.is_ok() && fresh_admissions.admit(&mut fresh, None).is_ok();
        assert_eq!(fresh_ok, limit == 4);
        assert_eq!(warm_ok, fresh_ok);
        if fresh_ok {
            assert_eq!(warm.resident(), fresh.budget.resident());
        } else {
            fresh_admissions.discard(&mut fresh);
            assert_eq!(fresh.budget.resident().nested_entries, 0);
            assert_eq!(warm.resident().nested_entries, 0);
        }
    }
}

#[test]
fn singleton_proof_release_refunds_only_the_proof_table() {
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::uniform(20).unwrap();
    let mut staged = WorkStager::new(&SemanticRequest::new(&mut budget, &cancellation));
    let unrelated = SemanticWork {
        nested_entries: 4,
        ..SemanticWork::default()
    };
    let proofs_work = SemanticWork {
        nested_entries: 2,
        ..SemanticWork::default()
    };
    staged.admit(unrelated).unwrap();
    staged.admit(proofs_work).unwrap();
    let mut proofs = CertifiedIndexedWriteProofs::default();
    proofs.singleton.insert(AllocationId::new(0), true);
    proofs.singleton.insert(AllocationId::new(1), false);
    let performed = staged.budget.performed();
    let peak = staged.budget.resident_peak();
    proofs.release(&mut staged);
    assert_eq!(staged.budget.resident().nested_entries, 4);
    assert_eq!(staged.budget.performed(), performed);
    assert_eq!(staged.budget.resident_peak(), peak);
    assert_eq!(peak.nested_entries, 6);
}
