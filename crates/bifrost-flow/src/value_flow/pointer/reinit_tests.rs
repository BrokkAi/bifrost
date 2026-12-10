//! Complete-solver proof that re-initializing a dropped pointee clears only
//! the dropped-pointee invalidation (#13791).

use super::*;
use crate::analyzer::semantic::{
    AllocationId, AllocationKind, AllocationSite, CancellationToken, IcfgSnapshotLimits,
    PointerAccessKind, PointerInvalidationCause, SemanticArtifact, SemanticEvent, SemanticRequest,
};
use crate::analyzer::{AnalyzerConfig, Language};
use crate::dataflow::SolverBudget;
use crate::inline_project::InlineTestProject;
use crate::value_flow::{ClosureLimits, discover_closure};
use brokk_bifrost_test_macros::hardwon;
use std::sync::Arc;

/// Causes reported on the pointer's origins at the access on `point`.
fn causes_at(
    result: &PointerProvenanceResult,
    point: ProgramPointId,
    kind: PointerAccessKind,
    pointer: ValueId,
) -> Vec<PointerInvalidationCause> {
    let access = result
        .accesses()
        .iter()
        .find(|a| a.access.point == point && a.access.kind == kind && a.access.pointer == pointer)
        .unwrap_or_else(|| panic!("{kind:?} access at {point:?} is observed"));
    assert!(
        !access.origins.is_empty(),
        "the access resolves its origin, so an empty witness list is not vacuous: {access:?}"
    );
    let mut causes = Vec::new();
    for witness in access
        .origins
        .iter()
        .flat_map(|origin| &origin.invalidations_before)
    {
        if !causes.contains(&witness.invalidation.cause) {
            causes.push(witness.invalidation.cause);
        }
    }
    causes
}

/// Which pointer value the injected write goes through.
#[derive(Clone, Copy, Debug)]
enum WritePointer {
    /// The dropped pointer's own binding, as in `ptr::write(p, v)`.
    Same,
    /// A different value that copies it after the drop, as the cast copy in
    /// `ptr::write(p as *mut u8, v)`: `binding_value` gives only a plain
    /// identifier its binding, so a cast argument is its own carrier.
    Copy,
}

struct Solved {
    result: PointerProvenanceResult,
    call: ProgramPointId,
    later: ProgramPointId,
    pointer: ValueId,
    copy: ValueId,
}

/// Solves `entry` after injecting one invalidation of `p`'s pointee, an
/// optional write through `p` at the call point, and a later read.
///
/// The write has to sit on a call point: the re-initialization kill is applied
/// on the call-to-return edge only (`ValueFlowEdgeKillSpec::call_to_return`),
/// because `ptr::write` is a call in the Rust lowering. A solve is Complete
/// only when every reached entry has an empty call context
/// (`ValueFlowPlan::execution_discovery_modeled`), so the callee must not be
/// entered, and the call boundary must be fully modeled. The one external call
/// that satisfies both is a zero-argument call whose result is an allocation
/// (`allocation_call_is_dischargeable`), so the fixture gives the unresolved
/// `ext()` such an allocation row. No Rust fixture reaches Complete today for
/// unrelated reasons (std calls stay unresolved boundaries).
fn solve(
    cause: PointerInvalidationCause,
    strength: PointerRelationStrength,
    write: Option<(PointerAccessKind, WritePointer)>,
) -> Solved {
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "pointer.go",
            "package fixture\nfunc entry() { x := 0; p := &x; a := 1; _ = a; q := p; v := ext(); _ = v; r := p; _ = r }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    crate::test_support::ensure_test_semantic_ir(&workspace);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("pointer.go"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .unwrap()
        .clone();
    let is_entry = |locator: &crate::analyzer::semantic::SemanticLocator| {
        locator.declaration().last_segment_name() == Some("entry")
    };
    let mut parts = artifact
        .procedures()
        .iter()
        .map(|procedure| {
            let handle = artifact.procedure_handle(procedure.id()).unwrap();
            workspace
                .stored_semantic_ir_procedure(&handle)
                .unwrap()
                .unwrap()
        })
        .collect::<Vec<_>>();
    let selected = parts.iter_mut().find(|p| is_entry(&p.locator)).unwrap();
    let original_root = artifact
        .procedures()
        .iter()
        .find(|p| is_entry(p.locator()))
        .and_then(|p| artifact.procedure_handle(p.id()))
        .unwrap();
    let alias = selected
        .pointer_aliases
        .first()
        .expect("origin alias")
        .clone();
    let call = selected.call_sites.first().expect("ext() call").clone();
    assert!(call.arguments.is_empty());
    let result_value = call.result.expect("ext() result");
    let allocation = AllocationId::new(selected.allocations.len() as u32);
    selected.allocations.push(AllocationSite {
        id: allocation,
        point: call.point,
        result: result_value,
        kind: AllocationKind::Object,
        source: call.source,
        evidence: call.evidence,
    });
    let call_point = selected
        .points
        .iter_mut()
        .find(|point| point.id == call.point)
        .unwrap();
    let mut events = std::mem::take(&mut call_point.events).into_vec();
    events.insert(
        0,
        SemanticEvent::new(
            SemanticEffect::Allocation { allocation },
            call.source,
            call.evidence,
        ),
    );
    call_point.events = events.into_boxed_slice();
    let assignments = selected
        .points
        .iter()
        .filter(|point| {
            point
                .events
                .iter()
                .any(|event| matches!(event.effect, SemanticEffect::Assignment { .. }))
        })
        .map(|point| point.id)
        .collect::<Vec<_>>();
    // The dropped pointer is the first binding the origin is copied into, so a
    // later copy of that binding receives the dropped-pointee source too.
    let (dropped, dropped_point) = original_root
        .semantics()
        .points()
        .iter()
        .find_map(|point| {
            point.events.iter().find_map(|event| match event.effect {
                SemanticEffect::Assignment { target, value } if value == alias.pointer => {
                    Some((target, point.id))
                }
                _ => None,
            })
        })
        .expect("the origin is copied into a binding");
    let invalidation = assignments
        .iter()
        .copied()
        .find(|&a| {
            a != dropped_point
                && control_reaches(&original_root, dropped_point, a)
                && control_reaches(&original_root, a, call.point)
        })
        .expect("an assignment between the copy and the call");
    let later = assignments
        .iter()
        .copied()
        .find(|&b| {
            control_reaches(&original_root, call.point, b)
                && !control_reaches(&original_root, b, call.point)
        })
        .expect("an assignment after the call");
    let copy = {
        let closure = brokk_bifrost_flow_lib::value_flow::identity_alias_closure(
            original_root.semantics(),
            &std::iter::once(dropped).collect(),
        );
        original_root
            .semantics()
            .points()
            .iter()
            .filter(|point| {
                point.id != invalidation && control_reaches(&original_root, invalidation, point.id)
            })
            .flat_map(|point| point.events.iter())
            .find_map(|event| match event.effect {
                SemanticEffect::Assignment { target, .. }
                    if target != dropped && closure.contains(&target) =>
                {
                    Some(target)
                }
                _ => None,
            })
            .expect("a copy of the dropped pointer is assigned after the invalidation")
    };
    let access_at = |point, kind, pointer| PointerAccess {
        point,
        pointer,
        kind,
        width: PointerAccessWidth::Unknown,
        source: alias.source,
        evidence: alias.evidence,
    };
    selected
        .pointer_accesses
        .push(access_at(later, PointerAccessKind::Read, dropped));
    selected
        .pointer_accesses
        .push(access_at(later, PointerAccessKind::Read, copy));
    if let Some((kind, through)) = write {
        let pointer = match through {
            WritePointer::Same => dropped,
            WritePointer::Copy => copy,
        };
        selected
            .pointer_accesses
            .push(access_at(call.point, kind, pointer));
    }
    selected.pointer_invalidations.push(PointerInvalidation {
        point: invalidation,
        target: PointerInvalidationTarget::Pointer(dropped),
        cause,
        strength,
        source: alias.source,
        evidence: alias.evidence,
    });
    let changed = Arc::new(
        SemanticArtifact::try_new(
            artifact.key().clone(),
            artifact.capabilities().clone(),
            parts,
        )
        .unwrap(),
    );
    let root = changed
        .procedures()
        .iter()
        .find(|p| is_entry(p.locator()))
        .and_then(|p| changed.procedure_handle(p.id()))
        .unwrap();
    let closure = discover_closure(
        &workspace,
        &root,
        ClosureLimits { max_procedures: 16 },
        &mut budget,
        &cancellation,
    )
    .unwrap();
    assert!(closure.snapshots.iter().all(|i| i.status().is_complete()));
    assert!(closure.bindings.iter().all(|i| i.status().is_complete()));
    let plan =
        PointerProvenancePlan::try_new(root.clone(), closure.snapshots, closure.bindings).unwrap();
    let provider = workspace.icfg_provider();
    let icfg = provider
        .snapshot(
            &root,
            IcfgSnapshotLimits::default(),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap();
    let input = IcfgSolveInput::from_outcome(&icfg).unwrap();
    let mut solver_budget = SolverBudget::default();
    let result = solve_pointer_provenance_on_snapshot(
        &provider,
        &plan,
        input,
        OracleLimits::default(),
        &mut budget,
        &mut DataflowRequest::new(&mut solver_budget, &cancellation),
    )
    .unwrap();
    assert!(
        result.value_flow().result().reached().iter().all(|r| r
            .entry()
            .call_context()
            .calls()
            .is_empty())
    );
    assert!(
        result.value_flow().is_complete(),
        "the solve must be Complete for an absent witness to be a proof"
    );
    Solved {
        result,
        call: call.point,
        later,
        pointer: dropped,
        copy,
    }
}

#[test]
#[hardwon(
    "#13791: drop_in_place did not invalidate its pointee, and a re-initializing ptr::write must clear only that invalidation"
)]
fn reinitializing_write_clears_only_the_dropped_pointee_witness_on_a_complete_solve() {
    use PointerAccessKind::{Read, Write, WriteWithoutDrop};
    use PointerInvalidationCause::{Deallocated, PointeeDropped};
    use PointerRelationStrength::{May, Must};
    use WritePointer::{Copy, Same};
    // (cause, strength, write, causes at the write, at a read through the
    // dropped pointer, at a read through its copy; `None` is not asserted)
    type Case = (
        PointerInvalidationCause,
        PointerRelationStrength,
        Option<(PointerAccessKind, WritePointer)>,
        Vec<PointerInvalidationCause>,
        Vec<PointerInvalidationCause>,
        Option<Vec<PointerInvalidationCause>>,
    );
    let cases: [Case; 7] = [
        // Control: no write, so the dropped pointee is read through both the
        // pointer and its copy (the source reaches the copy's carrier).
        (
            PointeeDropped,
            Must,
            None,
            vec![],
            vec![PointeeDropped],
            Some(vec![PointeeDropped]),
        ),
        // `*p = v` drops the old value first, so it neither reinitializes nor
        // is it exempt.
        (
            PointeeDropped,
            Must,
            Some((Write, Same)),
            vec![PointeeDropped],
            vec![PointeeDropped],
            None,
        ),
        // `ptr::write(p, v)` on the dropped binding reinitializes: no witness at
        // the write or after it.
        (
            PointeeDropped,
            Must,
            Some((WriteWithoutDrop, Same)),
            vec![],
            vec![],
            None,
        ),
        // A write through another carrier the fact reaches, such as the copy
        // in `let q = p as *mut u8; ptr::write(q, 0u8)`, does not prove it
        // covers the dropped pointee: neither a read through `p` nor a read
        // through `q` loses the witness.
        (
            PointeeDropped,
            Must,
            Some((WriteWithoutDrop, Copy)),
            vec![],
            vec![PointeeDropped],
            Some(vec![PointeeDropped]),
        ),
        // A May drop (generic or unknown pointee, or a drop through a cast)
        // is never cleared by a reinitializing write.
        (
            PointeeDropped,
            May,
            Some((WriteWithoutDrop, Same)),
            vec![],
            vec![PointeeDropped],
            None,
        ),
        // Freed memory stays invalid however it is written.
        (
            Deallocated,
            Must,
            Some((WriteWithoutDrop, Same)),
            vec![Deallocated],
            vec![Deallocated],
            None,
        ),
        (
            Deallocated,
            Must,
            Some((WriteWithoutDrop, Copy)),
            vec![Deallocated],
            vec![Deallocated],
            Some(vec![Deallocated]),
        ),
    ];
    for (cause, strength, write, at_write, at_read, at_copy) in cases {
        let solved = solve(cause, strength, write);
        let label = format!("{cause:?} {strength:?} {write:?}");
        assert_eq!(
            causes_at(&solved.result, solved.later, Read, solved.pointer),
            at_read,
            "{label}: read through the pointer"
        );
        if let Some(expected) = at_copy {
            assert_eq!(
                causes_at(&solved.result, solved.later, Read, solved.copy),
                expected,
                "{label}: read through the copy"
            );
        }
        if let Some((kind, through)) = write {
            let pointer = match through {
                Same => solved.pointer,
                Copy => solved.copy,
            };
            assert_eq!(
                causes_at(&solved.result, solved.call, kind, pointer),
                at_write,
                "{label}: at the write"
            );
        }
    }
}
