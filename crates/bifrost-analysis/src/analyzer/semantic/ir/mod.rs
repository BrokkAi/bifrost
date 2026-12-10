//! Immutable, language-neutral procedure semantics.
//!
//! The IR deliberately keeps dense IDs in hot rows.  A bare [`ValueId`] (or
//! any other procedure-local ID) is meaningful only together with its owning
//! procedure. Provider and oracle boundaries should therefore use
//! [`ProcedureHandle`] or [`ProcedureLocalHandle`], while validated artifact
//! internals can use the compact IDs directly. Artifact-nonretaining rows that
//! must reacquire their owner use [`ProcedureLocalLocator`], which verifies the
//! exact frozen artifact contents before interpreting a dense ID.

pub use brokk_bifrost_semantic::analyzer::semantic::ir::*;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod tests {
    #[cfg(test)]
    use crate::analyzer::semantic::ir::go_extraction_support_26::*;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::AllocationKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::AllocationSite;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ArgumentDomain;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::AsyncResumeKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::CallArgumentExpansion;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::CallContinuationKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::CallInvocationMode;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::CallableReferenceKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::CallableTarget;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::CallableTargetResolution;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::CallableValue;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::CallerReceiverBinding;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::CaptureBinding;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::CaptureMode;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::CaptureSource;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ControlContinuation;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ControlEdge;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ControlEdgeKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::artifact::ControlFlowGraph;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::Evidence;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::EvidenceCompleteness;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ExecutionTiming;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::FormalMultiplicity;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::FormalParameterPassingMode;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::IndexedLocationIdentity;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::MemoryAccessKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::MemoryLocation;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::MemoryLocationKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::MemoryValueCopy;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::MoveInvalidation;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::artifact::ProcedureLocalLocatorError;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ProcedureSemanticsParts;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ProofStatus;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::artifact::SemanticArtifact;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticCallArgument;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticCallSite;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticEffect;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticEvent;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticGap;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticGapDischarge;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticGapImpact;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticGapImpacts;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticGapKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticGapSubject;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticIrError;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticIrErrorKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticValue;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticValueKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SourceMapping;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SourceMappingKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::TransferKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::TransferOperation;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ValueFlowKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ValueTransfer;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ValueUseKind;

    #[cfg(test)]
    use crate::test_support::source_anchor;

    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;
    #[cfg(test)]
    use std::sync::Arc;

    #[cfg(test)]
    use crate::analyzer::semantic::capabilities::{SemanticCapabilities, SemanticCapability};

    #[cfg(test)]
    use crate::analyzer::semantic::ids::{
        AllocationId, CallSiteId, CaptureId, ContentIdentity, MemoryLocationId, SemanticGapId,
        StructuralNodeIdentity, WorkspaceRelativePath,
    };

    #[cfg(test)]
    use crate::analyzer::semantic::ids::{
        ControlEdgeId, DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, EvidenceId,
        ProcedureId, ProgramPointId, SemanticArtifactKey, SemanticLocator, SemanticRole,
        SourceMappingId, ValueId,
    };

    #[cfg(test)]
    use crate::analyzer::semantic::provider::{SemanticBudget, SemanticWork};

    #[cfg(test)]
    fn partial_index_capabilities() -> SemanticCapabilities {
        let mut builder = SemanticCapabilities::builder();
        for capability in [
            SemanticCapability::Procedures,
            SemanticCapability::EntryBoundary,
            SemanticCapability::NormalExitBoundary,
            SemanticCapability::ExceptionalExitBoundary,
            SemanticCapability::BasicBlocks,
            SemanticCapability::ProgramPoints,
            SemanticCapability::NormalControlFlow,
            SemanticCapability::ExceptionalControlFlow,
            SemanticCapability::Values,
        ] {
            builder = builder.complete(capability);
        }
        builder.partial(SemanticCapability::IndexMemory).build()
    }

    #[cfg(test)]
    fn direct_child_locator(
        key: &SemanticArtifactKey,
        parent: &SemanticLocator,
        kind: DeclarationSegmentKind,
        name: &str,
        offset: u32,
    ) -> SemanticLocator {
        let child_anchor = source_anchor(offset, offset + 1, 0);
        let mut segments = parent.declaration().segments().to_vec();
        segments.push(
            DeclarationSegment::named(kind, name, child_anchor, 0)
                .expect("named child procedure segment"),
        );
        SemanticLocator::new(
            key.mount(),
            key.path().clone(),
            key.language(),
            DeclarationLocator::new(segments).expect("non-empty child declaration path"),
            SemanticRole::Procedure,
            child_anchor,
        )
    }

    #[cfg(test)]
    #[test]
    fn durable_control_edge_locator_releases_and_rematerializes_its_artifact() {
        let key = key();
        let procedures = vec![
            minimal_procedure(&key, ProcedureId::new(0), "first", 1),
            minimal_procedure(&key, ProcedureId::new(1), "second", 10),
        ];
        let first_artifact = Arc::new(
            SemanticArtifact::try_new(key.clone(), capabilities(&[]), procedures.clone())
                .expect("first materialization is valid"),
        );
        let second_artifact = Arc::new(
            SemanticArtifact::try_new(key, capabilities(&[]), procedures)
                .expect("second materialization is valid"),
        );
        let first_procedure = first_artifact
            .procedure_handle(ProcedureId::new(0))
            .expect("first procedure handle");
        let first_edge = first_procedure
            .control_edge_handle(ControlEdgeId::new(1))
            .expect("normal edge handle");
        let locator = first_edge.durable_locator();

        assert_eq!(
            Arc::strong_count(&first_artifact),
            3,
            "the procedure and edge handles retain the first materialization"
        );
        drop(first_edge);
        drop(first_procedure);
        assert_eq!(
            Arc::strong_count(&first_artifact),
            1,
            "the durable locator must not retain the first materialization"
        );

        let rematerialized_procedure = second_artifact
            .procedure_handle(ProcedureId::new(0))
            .expect("rematerialized procedure handle");
        let rematerialized_edge = locator
            .resolve(&rematerialized_procedure)
            .expect("the same durable procedure resolves across Arc identity");
        assert_eq!(rematerialized_edge.id(), ControlEdgeId::new(1));
        assert!(!Arc::ptr_eq(&first_artifact, &second_artifact));
        assert!(Arc::ptr_eq(
            rematerialized_edge.procedure().artifact(),
            &second_artifact
        ));

        let wrong_procedure = second_artifact
            .procedure_handle(ProcedureId::new(1))
            .expect("second procedure handle");
        assert!(
            matches!(
                locator.resolve(&wrong_procedure),
                Err(ProcedureLocalLocatorError::ProcedureLocatorMismatch)
            ),
            "the same dense edge ID in a different durable procedure must be rejected"
        );
    }

    #[cfg(test)]
    #[test]
    fn durable_control_edge_locator_rejects_shifted_or_changed_same_key_rows() {
        let key = key();
        let first_artifact = Arc::new(
            SemanticArtifact::try_new(
                key.clone(),
                capabilities(&[]),
                vec![minimal_procedure(&key, ProcedureId::new(0), "target", 1)],
            )
            .expect("first partial materialization is valid"),
        );
        let first_procedure = first_artifact
            .procedure_handle(ProcedureId::new(0))
            .expect("first target procedure");
        let first_edge = first_procedure
            .control_edge_handle(ControlEdgeId::new(1))
            .expect("first target normal edge");
        let locator = first_edge.durable_locator();
        assert_eq!(
            first_procedure
                .semantics()
                .control_edge(first_edge.id())
                .expect("first edge row")
                .target_point,
            ProgramPointId::new(1),
        );

        let shifted_artifact = Arc::new(
            SemanticArtifact::try_new(
                key.clone(),
                capabilities(&[]),
                vec![
                    minimal_procedure(&key, ProcedureId::new(0), "prefix", 20),
                    minimal_procedure(&key, ProcedureId::new(1), "target", 1),
                ],
            )
            .expect("shifted identical procedure materialization is valid"),
        );
        let shifted_procedure = shifted_artifact
            .procedure_handle(ProcedureId::new(1))
            .expect("shifted target procedure");
        assert!(matches!(
            locator.resolve(&shifted_procedure),
            Err(ProcedureLocalLocatorError::ArtifactMaterializationMismatch)
        ));

        let mut changed_target = minimal_procedure(&key, ProcedureId::new(0), "target", 1);
        changed_target
            .control_edges
            .iter_mut()
            .find(|edge| edge.kind == ControlEdgeKind::Exceptional)
            .expect("minimal procedure has an exceptional edge")
            .kind = ControlEdgeKind::Normal;
        let changed_artifact = Arc::new(
            SemanticArtifact::try_new(key, capabilities(&[]), vec![changed_target])
                .expect("same-key changed procedure materialization is valid"),
        );
        let changed_procedure = changed_artifact
            .procedure_handle(ProcedureId::new(0))
            .expect("changed target procedure");
        let collided_edge = changed_procedure
            .control_edge_handle(locator.id())
            .expect("the old dense edge ID collides with a changed row");
        assert_eq!(
            changed_procedure
                .semantics()
                .control_edge(collided_edge.id())
                .expect("colliding edge row")
                .target_point,
            ProgramPointId::new(2),
            "blind dense-ID lookup would return the wrong edge"
        );
        assert!(matches!(
            locator.resolve(&changed_procedure),
            Err(ProcedureLocalLocatorError::ArtifactMaterializationMismatch)
        ));
    }

    #[cfg(test)]
    #[test]
    fn durable_control_edge_locator_rejects_same_key_capability_change() {
        let key = key();
        let procedures = vec![minimal_procedure(&key, ProcedureId::new(0), "target", 1)];
        let first_artifact = Arc::new(
            SemanticArtifact::try_new(key.clone(), capabilities(&[]), procedures.clone())
                .expect("first materialization is valid"),
        );
        let locator = first_artifact
            .procedure_handle(ProcedureId::new(0))
            .expect("first target procedure")
            .control_edge_handle(ControlEdgeId::new(1))
            .expect("first target normal edge")
            .durable_locator();

        let changed_capabilities = Arc::new(
            SemanticArtifact::try_new(key, capabilities(&[SemanticCapability::Values]), procedures)
                .expect("additional proof capability is valid for the same rows"),
        );
        let changed_procedure = changed_capabilities
            .procedure_handle(ProcedureId::new(0))
            .expect("changed-capability target procedure");
        let original = first_artifact
            .procedure_handle(ProcedureId::new(0))
            .expect("original owner");
        assert_eq!(original.durable_key(), changed_procedure.durable_key());
        assert_ne!(
            original.exact_identity(),
            changed_procedure.exact_identity()
        );
        assert_eq!(
            locator.validate_owner(&changed_procedure),
            Err(ProcedureLocalLocatorError::ArtifactMaterializationMismatch)
        );
        assert!(
            changed_procedure
                .control_edge_handle(locator.id())
                .is_some(),
            "the dense edge still exists, so capability identity must gate reconstruction"
        );
        assert!(matches!(
            locator.resolve(&changed_procedure),
            Err(ProcedureLocalLocatorError::ArtifactMaterializationMismatch)
        ));
    }

    #[cfg(test)]
    #[test]
    fn cfg_freeze_assigns_canonical_edge_ids_and_bidirectional_rows() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        parts.control_edges.reverse();

        let artifact = SemanticArtifact::try_new(key, capabilities(&[]), vec![parts])
            .expect("valid edges should freeze into indexed topology");
        let procedure = &artifact.procedures()[0];

        // Six locator segments, one evidence source, three block members,
        // eight row offsets, and two incoming edge IDs are retained.
        assert_eq!(artifact.work().nested_entries, 20);
        assert_eq!(procedure.control_edges(), procedure.cfg().edges());
        assert_eq!(procedure.control_edges().len(), 2);
        assert_eq!(
            procedure.control_edge(ControlEdgeId::new(0)).unwrap().kind,
            ControlEdgeKind::Exceptional
        );
        assert_eq!(
            procedure.control_edge(ControlEdgeId::new(1)).unwrap().kind,
            ControlEdgeKind::Normal
        );
        assert!(procedure.control_edge(ControlEdgeId::new(2)).is_none());

        let successors = procedure
            .successor_edges(ProgramPointId::new(0))
            .map(|(id, edge)| (id, edge.target_point, edge.kind))
            .collect::<Vec<_>>();
        assert_eq!(
            successors,
            vec![
                (
                    ControlEdgeId::new(0),
                    ProgramPointId::new(2),
                    ControlEdgeKind::Exceptional,
                ),
                (
                    ControlEdgeId::new(1),
                    ProgramPointId::new(1),
                    ControlEdgeKind::Normal,
                ),
            ]
        );
        assert_eq!(
            procedure
                .predecessor_edges(ProgramPointId::new(1))
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            vec![ControlEdgeId::new(1)]
        );
        assert_eq!(
            procedure
                .predecessor_edges(ProgramPointId::new(2))
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            vec![ControlEdgeId::new(0)]
        );
        assert_eq!(procedure.predecessor_edges(ProgramPointId::new(0)).len(), 0);
        assert_eq!(procedure.successor_edges(ProgramPointId::new(1)).len(), 0);

        let invalid = ProgramPointId::new(u32::MAX);
        assert!(
            std::panic::catch_unwind(|| procedure.cfg().successor_edges(invalid).count()).is_err()
        );
        assert!(
            std::panic::catch_unwind(|| procedure.cfg().predecessor_edges(invalid).count())
                .is_err()
        );
        assert!(std::panic::catch_unwind(|| procedure.successor_edges(invalid).count()).is_err());
        assert!(std::panic::catch_unwind(|| procedure.predecessor_edges(invalid).count()).is_err());
    }

    #[cfg(test)]
    #[test]
    fn exact_rich_edges_are_rejected_but_distinct_provenance_is_preserved() {
        let key = key();
        let mut duplicate = minimal_procedure(&key, ProcedureId::new(0), "duplicate", 1);
        duplicate
            .control_edges
            .push(duplicate.control_edges[0].clone());
        let error = SemanticArtifact::try_new(key.clone(), capabilities(&[]), vec![duplicate])
            .expect_err("an exact rich-edge duplicate must fail");
        assert_eq!(error.kind(), SemanticIrErrorKind::DuplicateEdge);

        let mut parallel = minimal_procedure(&key, ProcedureId::new(0), "parallel", 1);
        let second_source = SourceMappingId::new(1);
        let second_evidence = EvidenceId::new(1);
        parallel.source_mappings.push(SourceMapping {
            id: second_source,
            locator: parallel.locator.clone(),
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        });
        parallel.evidence_rows.push(Evidence {
            id: second_evidence,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            sources: Box::new([second_source]),
        });
        let mut second = parallel.control_edges[0].clone();
        second.source = second_source;
        second.evidence = second_evidence;
        parallel.control_edges.push(second);

        let artifact = SemanticArtifact::try_new(key, capabilities(&[]), vec![parallel])
            .expect("parallel rich edges with distinct provenance are valid");
        let procedure = &artifact.procedures()[0];
        let parallel_edges = procedure
            .predecessor_edges(ProgramPointId::new(1))
            .map(|(_, edge)| (edge.source, edge.evidence))
            .collect::<Vec<_>>();
        assert_eq!(
            parallel_edges,
            vec![
                (SourceMappingId::new(0), EvidenceId::new(0)),
                (second_source, second_evidence),
            ]
        );
    }

    #[cfg(test)]
    #[test]
    fn aggregate_initializer_validates_values_selector_scope_and_event_evidence() {
        let key = key();
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let selector = SemanticLocator::new(
            key.mount(),
            key.path().clone(),
            key.language(),
            procedure_locator(&key, "main", 1).declaration().clone(),
            SemanticRole::MemoryLocation,
            source_anchor(3, 4, 0),
        );
        let procedure_with = |aggregate: ValueId,
                              value: ValueId,
                              selector: SemanticLocator,
                              event_evidence: EvidenceId| {
            let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
            parts.values.extend([
                SemanticValue {
                    actual_borrow: Default::default(),
                    static_type_origin: None,
                    static_type_class: Default::default(),
                    id: ValueId::new(0),
                    kind: SemanticValueKind::Temporary,
                    source,
                    evidence,
                },
                SemanticValue {
                    actual_borrow: Default::default(),
                    static_type_origin: None,
                    static_type_class: Default::default(),
                    id: ValueId::new(1),
                    kind: SemanticValueKind::Temporary,
                    source,
                    evidence,
                },
            ]);
            let mut events = parts.points[0].events.to_vec();
            events.push(SemanticEvent::new(
                SemanticEffect::AggregateInitializer {
                    aggregate,
                    selector,
                    value,
                },
                source,
                event_evidence,
            ));
            parts.points[0].events = events.into_boxed_slice();
            parts
        };

        let error = SemanticArtifact::try_new(
            key.clone(),
            capabilities(&[SemanticCapability::Values]),
            vec![procedure_with(
                ValueId::new(2),
                ValueId::new(1),
                selector.clone(),
                evidence,
            )],
        )
        .expect_err("aggregate initializer aggregate must be procedure-local");
        assert_eq!(error.kind(), SemanticIrErrorKind::OutOfBounds);

        let error = SemanticArtifact::try_new(
            key.clone(),
            capabilities(&[SemanticCapability::Values]),
            vec![procedure_with(
                ValueId::new(0),
                ValueId::new(2),
                selector.clone(),
                evidence,
            )],
        )
        .expect_err("aggregate initializer value must be procedure-local");
        assert_eq!(error.kind(), SemanticIrErrorKind::OutOfBounds);

        let foreign_selector = SemanticLocator::new(
            key.mount(),
            WorkspaceRelativePath::new("src/Other.java").expect("valid foreign path"),
            key.language(),
            procedure_locator(&key, "main", 1).declaration().clone(),
            SemanticRole::MemoryLocation,
            source_anchor(3, 4, 0),
        );
        let error = SemanticArtifact::try_new(
            key.clone(),
            capabilities(&[SemanticCapability::Values]),
            vec![procedure_with(
                ValueId::new(0),
                ValueId::new(1),
                foreign_selector,
                evidence,
            )],
        )
        .expect_err("aggregate initializer selector must belong to its artifact");
        assert_eq!(error.kind(), SemanticIrErrorKind::SourceScope);

        let error = SemanticArtifact::try_new(
            key.clone(),
            capabilities(&[SemanticCapability::Values]),
            vec![procedure_with(
                ValueId::new(0),
                ValueId::new(1),
                selector,
                EvidenceId::new(1),
            )],
        )
        .expect_err("aggregate initializer event evidence must be local");
        assert_eq!(error.kind(), SemanticIrErrorKind::OutOfBounds);
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#2662: Go aggregate copies lost identity with the matching assignment")]
    fn aggregate_copy_requires_one_adjacent_matching_assignment() {
        let key = key();
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let assignment = SemanticEvent::new(
            SemanticEffect::Assignment {
                target: ValueId::new(1),
                value: ValueId::new(0),
            },
            source,
            evidence,
        );
        let aggregate_copy = SemanticEvent::new(
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Transfer(ValueTransfer {
                    kind: TransferKind::AggregateCopy,
                    operation: TransferOperation::None,
                }),
                source: ValueId::new(0),
                target: ValueId::new(1),
            },
            source,
            evidence,
        );
        let separator = SemanticEvent::new(
            SemanticEffect::ValueUse {
                kind: ValueUseKind::Dereference,
                value: ValueId::new(0),
            },
            source,
            evidence,
        );
        for invalid in [
            vec![aggregate_copy.clone()],
            vec![assignment.clone(), separator, aggregate_copy.clone()],
            vec![assignment.clone(), aggregate_copy.clone(), aggregate_copy],
        ] {
            let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
            parts.values.extend([
                SemanticValue {
                    actual_borrow: Default::default(),
                    static_type_origin: None,
                    static_type_class: Default::default(),
                    id: ValueId::new(0),
                    kind: SemanticValueKind::Temporary,
                    source,
                    evidence,
                },
                SemanticValue {
                    actual_borrow: Default::default(),
                    static_type_origin: None,
                    static_type_class: Default::default(),
                    id: ValueId::new(1),
                    kind: SemanticValueKind::Local,
                    source,
                    evidence,
                },
            ]);
            let mut events = parts.points[0].events.to_vec();
            events.extend(invalid);
            parts.points[0].events = events.into_boxed_slice();
            let error = SemanticArtifact::try_new(
                key.clone(),
                capabilities(&[
                    SemanticCapability::Assignments,
                    SemanticCapability::Values,
                    SemanticCapability::LocalFlow,
                ]),
                vec![parts],
            )
            .expect_err("malformed aggregate-copy pairing must fail");
            assert_eq!(error.kind(), SemanticIrErrorKind::ValueFlowContract);
        }
    }

    #[cfg(test)]
    /// One procedure whose entry point carries `assignment; transfer` over two
    /// values, with the flow event on its own evidence row so tests can vary the
    /// claimed certainty independently of the fixture's proven-complete row 0.
    fn transfer_pair_procedure(
        key: &SemanticArtifactKey,
        transfer: ValueTransfer,
        flow_proof: ProofStatus,
        flow_completeness: EvidenceCompleteness,
    ) -> ProcedureSemanticsParts {
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let flow_evidence = EvidenceId::new(1);
        let mut parts = minimal_procedure(key, ProcedureId::new(0), "main", 1);
        parts.evidence_rows.push(Evidence {
            id: flow_evidence,
            proof: flow_proof,
            completeness: flow_completeness,
            sources: vec![source].into_boxed_slice(),
        });
        parts.values.extend([
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(0),
                kind: SemanticValueKind::Temporary,
                source,
                evidence,
            },
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(1),
                kind: SemanticValueKind::Local,
                source,
                evidence,
            },
        ]);
        let mut events = parts.points[0].events.to_vec();
        events.push(SemanticEvent::new(
            SemanticEffect::Assignment {
                target: ValueId::new(1),
                value: ValueId::new(0),
            },
            source,
            evidence,
        ));
        events.push(SemanticEvent::new(
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Transfer(transfer),
                source: ValueId::new(0),
                target: ValueId::new(1),
            },
            source,
            flow_evidence,
        ));
        parts.points[0].events = events.into_boxed_slice();
        parts
    }

    #[cfg(test)]
    fn transfer_capabilities() -> SemanticCapabilities {
        capabilities(&[
            SemanticCapability::Assignments,
            SemanticCapability::Values,
            SemanticCapability::LocalFlow,
        ])
    }

    #[cfg(test)]
    #[test]
    fn uncertain_transfer_facts_reject_proven_complete_evidence() {
        let key = key();
        for transfer in [
            ValueTransfer {
                kind: TransferKind::Move {
                    invalidation: MoveInvalidation::Unknown,
                },
                operation: TransferOperation::None,
            },
            ValueTransfer {
                kind: TransferKind::Copy,
                operation: TransferOperation::Unknown,
            },
        ] {
            let contradictory = transfer_pair_procedure(
                &key,
                transfer,
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            );
            let error = SemanticArtifact::try_new(
                key.clone(),
                transfer_capabilities(),
                vec![contradictory],
            )
            .expect_err("unknown transfer fact on proven, complete evidence must fail");
            assert_eq!(error.kind(), SemanticIrErrorKind::ValueFlowContract);

            let honest = transfer_pair_procedure(
                &key,
                transfer,
                ProofStatus::Proven,
                EvidenceCompleteness::Partial("operation not selected".into()),
            );
            SemanticArtifact::try_new(key.clone(), transfer_capabilities(), vec![honest])
                .expect("unknown transfer fact with partial evidence must validate");
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "#2816: semantic source mappings accepted structural identities from a different source revision"
    )]
    fn rejects_structural_identity_from_another_source_revision() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        parts.source_mappings[0].ast_identity = Some(StructuralNodeIdentity::new(
            ContentIdentity::hash_bytes(b"different source revision"),
            7,
        ));

        let error = SemanticArtifact::try_new(key, capabilities(&[]), vec![parts])
            .expect_err("source mappings cannot carry another revision's structural identity");
        assert_eq!(error.kind(), SemanticIrErrorKind::SourceScope);
    }

    #[cfg(test)]
    #[test]
    fn capture_slot_requires_a_subject_specific_binding_gap() {
        let key = key();
        let outer = minimal_procedure(&key, ProcedureId::new(0), "outer", 1);
        let mut child = minimal_procedure(&key, ProcedureId::new(1), "child", 3);
        child.lexical_parent = Some(ProcedureId::new(0));
        child.memory_locations.push(MemoryLocation {
            id: MemoryLocationId::new(0),
            kind: MemoryLocationKind::Capture {
                lexical_parent: ProcedureId::new(0),
                binding: None,
            },
            value_copy: MemoryValueCopy::Unknown,
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        });
        child.gaps.push(SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::Point,
            capability: SemanticCapability::Captures,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::Captures,
                SemanticGapSubject::Point,
            ),
            kind: SemanticGapKind::Unknown,
            budget: None,
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::None,
            detail: "unrelated capture uncertainty".into(),
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        });
        let mut events = child.points[0].events.to_vec();
        events.push(SemanticEvent::new(
            SemanticEffect::Gap {
                gap: SemanticGapId::new(0),
            },
            SourceMappingId::new(0),
            EvidenceId::new(0),
        ));
        child.points[0].events = events.into_boxed_slice();

        let error = SemanticArtifact::try_new(
            key.clone(),
            capabilities(&[SemanticCapability::Captures]),
            vec![outer.clone(), child.clone()],
        )
        .expect_err("a broad point gap cannot legitimize an unbound capture slot");
        assert_eq!(error.kind(), SemanticIrErrorKind::CaptureContract);
        // #13027: artifact-local IDs alone cannot be traced back to source.
        let source = error
            .source_locator()
            .expect("the capture error names its source construct");
        assert_eq!(source.path().as_str(), "src/Test.java");
        assert_eq!(source.declaration().last_segment_name(), Some("child"));
        assert!(
            error.to_string().starts_with(
                "semantic IR capture_contract error in procedure 1 at src/Test.java:1:"
            ),
            "{error}"
        );

        child.gaps[0].subject = SemanticGapSubject::MemoryLocation(MemoryLocationId::new(0));
        SemanticArtifact::try_new(
            key,
            capabilities(&[SemanticCapability::Captures]),
            vec![outer, child],
        )
        .expect("a slot-specific gap explicitly preserves the missing binding");
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#2638: duplicate gaps for one scoped fact were rejected as a semantic failure")]
    fn one_point_publishes_one_gap_per_scoped_fact() {
        let key = key();
        let mut procedure = minimal_procedure(&key, ProcedureId::new(0), "one_fact", 1);
        let point = ProgramPointId::new(0);
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        for (id, capability) in [
            (SemanticGapId::new(0), SemanticCapability::Calls),
            (SemanticGapId::new(1), SemanticCapability::Calls),
        ] {
            procedure.gaps.push(SemanticGap {
                id,
                point,
                subject: SemanticGapSubject::Point,
                capability,
                impacts: SemanticGapImpacts::for_gap(capability, SemanticGapSubject::Point),
                kind: SemanticGapKind::Unknown,
                budget: None,
                dispatch: Default::default(),
                discharge: SemanticGapDischarge::None,
                detail: "implicit runtime behavior is not lowered".into(),
                source,
                evidence,
            });
        }
        let mut events = procedure.points[0].events.to_vec();
        events.extend([
            SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(0),
                },
                source,
                evidence,
            ),
            SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(1),
                },
                source,
                evidence,
            ),
        ]);
        procedure.points[0].events = events.into_boxed_slice();

        let error = SemanticArtifact::try_new(
            key.clone(),
            capabilities(&[
                SemanticCapability::Calls,
                SemanticCapability::ResourceManagement,
            ]),
            vec![procedure.clone()],
        )
        .expect_err(
            "two rows for the same point, subject, and capability are not a coherent report",
        );
        assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
        assert!(
            error.detail().contains("at the same scoped fact"),
            "unexpected duplicate-gap detail: {}",
            error.detail()
        );

        procedure.gaps[1].capability = SemanticCapability::ResourceManagement;
        procedure.gaps[1].impacts = SemanticGapImpacts::for_gap(
            SemanticCapability::ResourceManagement,
            SemanticGapSubject::Point,
        );
        SemanticArtifact::try_new(
            key,
            capabilities(&[
                SemanticCapability::Calls,
                SemanticCapability::ResourceManagement,
            ]),
            vec![procedure],
        )
        .expect("distinct capabilities at one point remain distinct scoped facts");
    }

    #[cfg(test)]
    #[test]
    fn known_capture_mode_rejects_a_contradictory_unknown_gap() {
        let key = key();
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let mut outer = minimal_procedure(&key, ProcedureId::new(0), "outer", 1);
        let mut child = minimal_procedure(&key, ProcedureId::new(1), "child", 3);
        child.lexical_parent = Some(ProcedureId::new(0));
        child.memory_locations.push(MemoryLocation {
            id: MemoryLocationId::new(0),
            kind: MemoryLocationKind::Capture {
                lexical_parent: ProcedureId::new(0),
                binding: None,
            },
            value_copy: MemoryValueCopy::Unknown,
            source,
            evidence,
        });
        outer.values.extend([
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(0),
                kind: SemanticValueKind::Callable,
                source,
                evidence,
            },
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(1),
                kind: SemanticValueKind::Local,
                source,
                evidence,
            },
        ]);
        outer.allocations.push(AllocationSite {
            id: AllocationId::new(0),
            point: ProgramPointId::new(0),
            result: ValueId::new(0),
            kind: AllocationKind::ClosureEnvironment,
            source,
            evidence,
        });
        outer.captures.push(CaptureBinding {
            id: CaptureId::new(0),
            point: ProgramPointId::new(0),
            callable: ValueId::new(0),
            target: ProcedureId::new(1),
            environment: AllocationId::new(0),
            captured: CaptureSource::Value(ValueId::new(1)),
            destination: MemoryLocationId::new(0),
            mode: CaptureMode::Value,
            source,
            evidence,
        });
        let mut events = outer.points[0].events.to_vec();
        events.extend([
            SemanticEvent::new(
                SemanticEffect::Allocation {
                    allocation: AllocationId::new(0),
                },
                source,
                evidence,
            ),
            SemanticEvent::new(
                SemanticEffect::CallableCreation {
                    result: ValueId::new(0),
                    callable: CallableValue {
                        kind: CallableReferenceKind::Lambda,
                        targets: CallableTargetResolution::Proven(CallableTarget::Local(
                            ProcedureId::new(1),
                        )),
                        target_evidence: evidence,
                        bound_receiver: None,
                        environment: Some(AllocationId::new(0)),
                    },
                },
                source,
                evidence,
            ),
            SemanticEvent::new(
                SemanticEffect::CaptureBind {
                    capture: CaptureId::new(0),
                },
                source,
                evidence,
            ),
        ]);
        outer.points[0].events = events.into_boxed_slice();
        let semantic_capabilities = capabilities(&[
            SemanticCapability::Values,
            SemanticCapability::Allocations,
            SemanticCapability::Captures,
            SemanticCapability::CallableReferences,
        ]);

        SemanticArtifact::try_new(
            key.clone(),
            semantic_capabilities.clone(),
            vec![outer.clone(), child.clone()],
        )
        .expect("the known value capture fixture is valid before adding a gap");

        outer.gaps.push(SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::Capture(CaptureId::new(0)),
            capability: SemanticCapability::Captures,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::Captures,
                SemanticGapSubject::Capture(CaptureId::new(0)),
            ),
            kind: SemanticGapKind::Unknown,
            budget: None,
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::None,
            detail: "capture mode is allegedly unknown".into(),
            source,
            evidence,
        });
        let mut events = outer.points[0].events.to_vec();
        events.push(SemanticEvent::new(
            SemanticEffect::Gap {
                gap: SemanticGapId::new(0),
            },
            source,
            evidence,
        ));
        outer.points[0].events = events.into_boxed_slice();

        let error = SemanticArtifact::try_new(key, semantic_capabilities, vec![outer, child])
            .expect_err("a known capture mode cannot also carry an unknown gap");
        assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
    }

    #[cfg(test)]
    #[test]
    fn retained_control_topology_requires_unknown_point_scoped_normal_control() {
        let key = key();
        for kind in [
            SemanticGapKind::Ambiguous,
            SemanticGapKind::Unsupported,
            SemanticGapKind::Unproven,
        ] {
            let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
            parts.gaps.push(SemanticGap {
                id: SemanticGapId::new(0),
                point: ProgramPointId::new(0),
                subject: SemanticGapSubject::Point,
                capability: SemanticCapability::NormalControlFlow,
                impacts: SemanticGapImpacts::for_gap(
                    SemanticCapability::NormalControlFlow,
                    SemanticGapSubject::Point,
                ),
                kind,
                budget: None,
                dispatch: Default::default(),
                discharge: SemanticGapDischarge::RetainedControlTopology,
                detail: "fixture retained topology".into(),
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            });
            let mut events = parts.points[0].events.to_vec();
            events.push(SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(0),
                },
                SourceMappingId::new(0),
                EvidenceId::new(0),
            ));
            parts.points[0].events = events.into_boxed_slice();

            let error = SemanticArtifact::try_new(key.clone(), capabilities(&[]), vec![parts])
                .expect_err("non-unknown topology gaps cannot be dischargeable");
            assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
            assert!(error.detail().contains("retained control topology"));
        }
    }

    #[cfg(test)]
    #[test]
    fn retained_control_topology_accepts_a_point_scoped_concurrent_spawn() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        parts.gaps.push(SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::Point,
            capability: SemanticCapability::ConcurrentSpawn,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::ConcurrentSpawn,
                SemanticGapSubject::Point,
            ),
            kind: SemanticGapKind::Unsupported,
            budget: None,
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::RetainedControlTopology,
            detail: "spawned child execution remains open".into(),
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        });
        let mut events = parts.points[0].events.to_vec();
        events.push(SemanticEvent::new(
            SemanticEffect::Gap {
                gap: SemanticGapId::new(0),
            },
            SourceMappingId::new(0),
            EvidenceId::new(0),
        ));
        parts.points[0].events = events.into_boxed_slice();
        let mut capability_builder = SemanticCapabilities::builder();
        for capability in [
            SemanticCapability::Procedures,
            SemanticCapability::EntryBoundary,
            SemanticCapability::NormalExitBoundary,
            SemanticCapability::ExceptionalExitBoundary,
            SemanticCapability::BasicBlocks,
            SemanticCapability::ProgramPoints,
            SemanticCapability::NormalControlFlow,
            SemanticCapability::ExceptionalControlFlow,
        ] {
            capability_builder = capability_builder.complete(capability);
        }
        let semantic_capabilities = capability_builder
            .partial(SemanticCapability::ConcurrentSpawn)
            .build();

        SemanticArtifact::try_new(key, semantic_capabilities, vec![parts])
            .expect("the adapter may retain parent topology while spawned execution stays open");
    }

    #[cfg(test)]
    #[test]
    fn canonical_index_identity_requires_its_exact_access_at_the_gap_point() {
        let key = key();
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        for accessed in [None, Some(MemoryLocationId::new(1))] {
            let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
            parts.values.extend([
                SemanticValue {
                    actual_borrow: Default::default(),
                    static_type_origin: None,
                    static_type_class: Default::default(),
                    id: ValueId::new(0),
                    kind: SemanticValueKind::Local,
                    source,
                    evidence,
                },
                SemanticValue {
                    actual_borrow: Default::default(),
                    static_type_origin: None,
                    static_type_class: Default::default(),
                    id: ValueId::new(1),
                    kind: SemanticValueKind::Constant,
                    source,
                    evidence,
                },
                SemanticValue {
                    actual_borrow: Default::default(),
                    static_type_origin: None,
                    static_type_class: Default::default(),
                    id: ValueId::new(2),
                    kind: SemanticValueKind::Temporary,
                    source,
                    evidence,
                },
            ]);
            parts.memory_locations.extend([
                MemoryLocation {
                    id: MemoryLocationId::new(0),
                    kind: MemoryLocationKind::Index {
                        base: ValueId::new(0),
                        index: Some(ValueId::new(1)),
                        constant_index: Some(0),
                        identity: IndexedLocationIdentity::Element,
                    },
                    value_copy: MemoryValueCopy::Unknown,
                    source,
                    evidence,
                },
                MemoryLocation {
                    id: MemoryLocationId::new(1),
                    kind: MemoryLocationKind::Index {
                        base: ValueId::new(0),
                        index: Some(ValueId::new(1)),
                        constant_index: Some(0),
                        identity: IndexedLocationIdentity::Element,
                    },
                    value_copy: MemoryValueCopy::Unknown,
                    source,
                    evidence,
                },
            ]);
            parts.gaps.push(SemanticGap {
                id: SemanticGapId::new(0),
                point: ProgramPointId::new(0),
                subject: SemanticGapSubject::MemoryLocation(MemoryLocationId::new(0)),
                capability: SemanticCapability::IndexMemory,
                impacts: SemanticGapImpacts::for_gap(
                    SemanticCapability::IndexMemory,
                    SemanticGapSubject::MemoryLocation(MemoryLocationId::new(0)),
                ),
                kind: SemanticGapKind::Unsupported,
                budget: None,
                dispatch: Default::default(),
                discharge: SemanticGapDischarge::CanonicalIndexIdentity,
                detail: "fixture canonical index identity".into(),
                source,
                evidence,
            });
            let mut events = parts.points[0].events.to_vec();
            if let Some(location) = accessed {
                events.push(SemanticEvent::new(
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Index,
                        location,
                        result: ValueId::new(2),
                    },
                    source,
                    evidence,
                ));
            }
            events.push(SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(0),
                },
                source,
                evidence,
            ));
            parts.points[0].events = events.into_boxed_slice();

            let error =
                SemanticArtifact::try_new(key.clone(), partial_index_capabilities(), vec![parts])
                    .expect_err(
                        "missing or retargeted access cannot certify canonical index identity",
                    );
            assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
            assert!(error.detail().contains("canonical index identity"));
        }
    }

    #[cfg(test)]
    #[test]
    fn callable_creation_preserves_target_uncertainty_without_a_locator() {
        let key = key();
        let mut budget = SemanticBudget::uniform(1).unwrap();
        budget
            .admit(SemanticWork {
                procedures: 1,
                ..SemanticWork::default()
            })
            .unwrap();
        let exceeded = budget
            .admit(SemanticWork {
                procedures: 1,
                ..SemanticWork::default()
            })
            .unwrap_err();
        let cases = [
            (
                CallableTargetResolution::Unknown,
                SemanticGapKind::Unknown,
                None,
            ),
            (
                CallableTargetResolution::Unsupported,
                SemanticGapKind::Unsupported,
                None,
            ),
            (
                CallableTargetResolution::ExceededBudget(Box::new([])),
                SemanticGapKind::ExceededBudget,
                Some(exceeded),
            ),
        ];

        let mut capability_builder = SemanticCapabilities::builder();
        for capability in [
            SemanticCapability::Procedures,
            SemanticCapability::EntryBoundary,
            SemanticCapability::NormalExitBoundary,
            SemanticCapability::ExceptionalExitBoundary,
            SemanticCapability::BasicBlocks,
            SemanticCapability::ProgramPoints,
            SemanticCapability::NormalControlFlow,
            SemanticCapability::ExceptionalControlFlow,
            SemanticCapability::Values,
        ] {
            capability_builder = capability_builder.complete(capability);
        }
        let semantic_capabilities = capability_builder
            .partial(SemanticCapability::CallableReferences)
            .build();

        for (targets, gap_kind, budget) in cases {
            let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
            let source = SourceMappingId::new(0);
            let evidence = EvidenceId::new(0);
            parts.values.push(SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(0),
                kind: SemanticValueKind::Callable,
                source,
                evidence,
            });
            parts.gaps.push(SemanticGap {
                id: SemanticGapId::new(0),
                point: ProgramPointId::new(0),
                subject: SemanticGapSubject::Value(ValueId::new(0)),
                capability: SemanticCapability::CallableReferences,
                impacts: SemanticGapImpacts::for_gap(
                    SemanticCapability::CallableReferences,
                    SemanticGapSubject::Value(ValueId::new(0)),
                ),
                kind: gap_kind,
                budget,
                dispatch: Default::default(),
                discharge: SemanticGapDischarge::None,
                detail: "nested body target is unavailable".into(),
                source,
                evidence,
            });
            let mut events = parts.points[0].events.to_vec();
            events.extend([
                SemanticEvent::new(
                    SemanticEffect::CallableCreation {
                        result: ValueId::new(0),
                        callable: CallableValue {
                            kind: CallableReferenceKind::Lambda,
                            targets,
                            target_evidence: evidence,
                            bound_receiver: None,
                            environment: None,
                        },
                    },
                    source,
                    evidence,
                ),
                SemanticEvent::new(
                    SemanticEffect::Gap {
                        gap: SemanticGapId::new(0),
                    },
                    source,
                    evidence,
                ),
            ]);
            parts.points[0].events = events.into_boxed_slice();

            SemanticArtifact::try_new(key.clone(), semantic_capabilities.clone(), vec![parts])
                .expect("a known creation event may retain typed target uncertainty");
        }
    }

    #[cfg(test)]
    #[test]
    fn unmaterialized_creation_requires_an_unpublished_direct_lexical_child() {
        let key = key();
        let mut outer = minimal_procedure(&key, ProcedureId::new(0), "outer", 1);
        outer.values.push(SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(0),
            kind: SemanticValueKind::Callable,
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        });
        let mut budget = SemanticBudget::uniform(1).unwrap();
        budget
            .admit(SemanticWork {
                procedures: 1,
                ..SemanticWork::default()
            })
            .unwrap();
        let exceeded = budget
            .admit(SemanticWork {
                procedures: 1,
                ..SemanticWork::default()
            })
            .unwrap_err();
        outer.gaps.push(SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::Value(ValueId::new(0)),
            capability: SemanticCapability::CallableReferences,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::CallableReferences,
                SemanticGapSubject::Value(ValueId::new(0)),
            ),
            kind: SemanticGapKind::ExceededBudget,
            budget: Some(exceeded),
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::None,
            detail: "nested body was recognized but not materialized".into(),
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        });
        let top_level = procedure_locator(&key, "not_nested", 7);
        let mut events = outer.points[0].events.to_vec();
        events.extend([
            SemanticEvent::new(
                SemanticEffect::CallableCreation {
                    result: ValueId::new(0),
                    callable: CallableValue {
                        kind: CallableReferenceKind::Lambda,
                        targets: CallableTargetResolution::ExceededBudget(Box::new([
                            CallableTarget::Unmaterialized(top_level),
                        ])),
                        target_evidence: EvidenceId::new(0),
                        bound_receiver: None,
                        environment: None,
                    },
                },
                SourceMappingId::new(0),
                EvidenceId::new(0),
            ),
            SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(0),
                },
                SourceMappingId::new(0),
                EvidenceId::new(0),
            ),
        ]);
        outer.points[0].events = events.into_boxed_slice();
        let semantic_capabilities = capabilities(&[
            SemanticCapability::Values,
            SemanticCapability::CallableReferences,
        ]);

        let error = SemanticArtifact::try_new(
            key.clone(),
            semantic_capabilities.clone(),
            vec![outer.clone()],
        )
        .expect_err("callable creation cannot name a top-level unmaterialized procedure");
        assert_eq!(error.kind(), SemanticIrErrorKind::CallableContract);

        let direct_child = direct_child_locator(
            &key,
            &outer.locator,
            DeclarationSegmentKind::Lambda,
            "lambda",
            9,
        );
        let SemanticEffect::CallableCreation { callable, .. } =
            &mut outer.points[0].events[1].effect
        else {
            panic!("fixture callable creation event moved");
        };
        callable.targets =
            CallableTargetResolution::ExceededBudget(Box::new([CallableTarget::Unmaterialized(
                direct_child.clone(),
            )]));

        SemanticArtifact::try_new(
            key.clone(),
            semantic_capabilities.clone(),
            vec![outer.clone()],
        )
        .expect("an omitted direct lexical child remains a valid incomplete creation target");

        let mut child = minimal_procedure(&key, ProcedureId::new(1), "placeholder", 11);
        child.locator = direct_child.clone();
        child.source_mappings[0].locator = direct_child;
        child.lexical_parent = Some(ProcedureId::new(0));
        let error = SemanticArtifact::try_new(key, semantic_capabilities, vec![outer, child])
            .expect_err("a published procedure must be named by its local ProcedureId");
        assert_eq!(error.kind(), SemanticIrErrorKind::CallableContract);
    }

    #[cfg(test)]
    #[test]
    fn artifact_construction_charges_retained_work_atomically() {
        let key = key();
        let parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        let mut budget = SemanticBudget::uniform(1).unwrap();
        let before = budget.used();

        let error = SemanticArtifact::try_new_with_budget(
            key,
            capabilities(&[]),
            vec![parts],
            &mut budget,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .expect_err("three points exceed a one-point artifact budget");

        let exceeded = error.budget_exceeded().unwrap();
        assert_eq!(
            exceeded.dimension(),
            super::super::provider::SemanticBudgetDimension::ProgramPoints
        );
        assert_eq!(budget.used(), before);
    }

    #[cfg(test)]
    #[test]
    fn callable_environment_allocation_is_at_creation_point() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        let mut child = minimal_procedure(&key, ProcedureId::new(1), "lambda", 3);
        child.lexical_parent = Some(ProcedureId::new(0));
        parts.values.push(SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(0),
            kind: SemanticValueKind::Callable,
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        });
        parts.allocations.push(AllocationSite {
            id: AllocationId::new(0),
            point: ProgramPointId::new(1),
            result: ValueId::new(0),
            kind: AllocationKind::ClosureEnvironment,
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        });
        let mut entry_events = parts.points[0].events.to_vec();
        entry_events.push(SemanticEvent::new(
            SemanticEffect::CallableCreation {
                result: ValueId::new(0),
                callable: CallableValue {
                    kind: CallableReferenceKind::Lambda,
                    targets: CallableTargetResolution::Proven(CallableTarget::Local(
                        ProcedureId::new(1),
                    )),
                    target_evidence: EvidenceId::new(0),
                    bound_receiver: None,
                    environment: Some(AllocationId::new(0)),
                },
            },
            SourceMappingId::new(0),
            EvidenceId::new(0),
        ));
        parts.points[0].events = entry_events.into_boxed_slice();
        let mut exit_events = parts.points[1].events.to_vec();
        exit_events.push(SemanticEvent::new(
            SemanticEffect::Allocation {
                allocation: AllocationId::new(0),
            },
            SourceMappingId::new(0),
            EvidenceId::new(0),
        ));
        parts.points[1].events = exit_events.into_boxed_slice();

        let error = SemanticArtifact::try_new(
            key,
            capabilities(&[
                SemanticCapability::Values,
                SemanticCapability::Allocations,
                SemanticCapability::CallableReferences,
            ]),
            vec![parts, child],
        )
        .expect_err("capture environment must be allocated at callable creation");
        assert_eq!(error.kind(), SemanticIrErrorKind::CallableContract);
    }

    #[cfg(test)]
    #[test]
    fn exit_only_procedure_completion_requires_a_local_completion_gap() {
        let key = key();
        let procedure_with_gap = |capability, subject, kind| {
            let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
            if matches!(subject, SemanticGapSubject::Value(_)) {
                parts.values.push(SemanticValue {
                    actual_borrow: Default::default(),
                    static_type_origin: None,
                    static_type_class: Default::default(),
                    id: ValueId::new(0),
                    kind: SemanticValueKind::Temporary,
                    source: SourceMappingId::new(0),
                    evidence: EvidenceId::new(0),
                });
            }
            parts.gaps.push(SemanticGap {
                id: SemanticGapId::new(0),
                point: ProgramPointId::new(0),
                subject,
                capability,
                impacts: SemanticGapImpacts::for_gap(capability, subject),
                kind,
                budget: None,
                dispatch: Default::default(),
                discharge: SemanticGapDischarge::ExitOnlyProcedureCompletion,
                detail: "fixture exit-only procedure completion".into(),
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            });
            let mut events = parts.points[0].events.to_vec();
            events.push(SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(0),
                },
                SourceMappingId::new(0),
                EvidenceId::new(0),
            ));
            parts.points[0].events = events.into_boxed_slice();
            parts
        };
        let partial_capabilities = |capability| {
            let mut builder = SemanticCapabilities::builder();
            for capability in [
                SemanticCapability::Procedures,
                SemanticCapability::EntryBoundary,
                SemanticCapability::NormalExitBoundary,
                SemanticCapability::ExceptionalExitBoundary,
                SemanticCapability::BasicBlocks,
                SemanticCapability::ProgramPoints,
                SemanticCapability::Values,
                SemanticCapability::NormalControlFlow,
                SemanticCapability::ExceptionalControlFlow,
            ] {
                builder = builder.complete(capability);
            }
            builder.partial(capability).build()
        };

        for (capability, subject, kind) in [
            (
                SemanticCapability::DeferredExecution,
                SemanticGapSubject::Procedure,
                SemanticGapKind::Unsupported,
            ),
            (
                SemanticCapability::Calls,
                SemanticGapSubject::Point,
                SemanticGapKind::Unsupported,
            ),
            (
                SemanticCapability::CleanupControlFlow,
                SemanticGapSubject::Point,
                SemanticGapKind::Ambiguous,
            ),
            (
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapSubject::Procedure,
                SemanticGapKind::Unknown,
            ),
        ] {
            let parts = procedure_with_gap(capability, subject, kind);
            let error = SemanticArtifact::try_new(
                key.clone(),
                partial_capabilities(capability),
                vec![parts],
            )
            .expect_err("invalid exit-only completion markers must be rejected");
            assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
            assert!(error.detail().contains("exit-only procedure completion"));
        }

        for (capability, subject, kind) in [
            (
                SemanticCapability::DeferredExecution,
                SemanticGapSubject::Point,
                SemanticGapKind::Unsupported,
            ),
            (
                SemanticCapability::CleanupControlFlow,
                SemanticGapSubject::Point,
                SemanticGapKind::Unknown,
            ),
            (
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapSubject::Point,
                SemanticGapKind::Unknown,
            ),
            (
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapSubject::Value(ValueId::new(0)),
                SemanticGapKind::Unsupported,
            ),
        ] {
            let parts = procedure_with_gap(capability, subject, kind);
            SemanticArtifact::try_new(key.clone(), partial_capabilities(capability), vec![parts])
                .expect("a local exit-only completion gap is valid");
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#5522: invalid callee diagnostics omitted artifact and source context")]
    fn non_callable_callee_error_includes_available_source_context() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let procedure_anchor = format!("procedure_anchor={:?}", parts.locator.anchor());
        let source_locator = &parts.source_mappings[source.index()].locator;
        let call_site_mapping = format!(
            "call_site_mapping={:?}",
            Some((source_locator.path(), source_locator.anchor()))
        );
        let callee_mapping = format!(
            "callee_mapping={:?}",
            Some((source_locator.path(), source_locator.anchor()))
        );
        parts.values.push(SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(0),
            kind: SemanticValueKind::Temporary,
            source,
            evidence,
        });
        parts.call_sites.push(SemanticCallSite {
            id: CallSiteId::new(0),
            point: ProgramPointId::new(0),
            invocation_mode: CallInvocationMode::Ordinary,
            execution_timing: ExecutionTiming::SameInvocation,
            callee: ValueId::new(0),
            receiver: None,
            member_selection: None,
            arguments: Box::new([]),
            normal_results: Box::new([]),
            result: None,
            thrown: None,
            declared_targets: CallableTargetResolution::Proven(CallableTarget::Local(
                ProcedureId::new(0),
            )),
            target_evidence: evidence,
            normal_continuation: ControlContinuation::Target(ProgramPointId::new(1)),
            exceptional_continuation: ControlContinuation::Target(ProgramPointId::new(2)),
            source,
            evidence,
        });

        let error = SemanticArtifact::try_new(
            key,
            capabilities(&[SemanticCapability::Values, SemanticCapability::Calls]),
            vec![parts],
        )
        .expect_err("the non-callable callee kind remains a strict contract error");

        assert_eq!(error.kind(), SemanticIrErrorKind::CallableContract);
        let diagnostic = error.to_string();
        assert!(diagnostic.contains("procedure 0"));
        let detail = error.detail();
        assert!(detail.contains("call site 0 callee 0 is not a callable value row"));
        assert!(detail.contains("artifact_path=src/Test.java"));
        assert!(detail.contains(&procedure_anchor));
        assert!(detail.contains(&call_site_mapping));
        assert!(detail.contains("callee_kind=temporary"));
        assert!(detail.contains(&callee_mapping));
        // PolicyDiagnostic rejects report prose above its 4096-byte validation boundary.
        assert!(
            diagnostic.len() <= 4096,
            "diagnostic is {} bytes",
            diagnostic.len()
        );
        assert!(!detail.contains("SemanticLocator"));
        assert!(!detail.contains("StructuralNodeIdentity"));
    }

    #[cfg(test)]
    #[test]
    fn valid_ordinary_different_task_call_has_matched_continuations() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        parts.values.push(SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(0),
            kind: SemanticValueKind::Callable,
            source,
            evidence,
        });
        let target = CallableTargetResolution::Proven(CallableTarget::Local(ProcedureId::new(0)));
        parts.call_sites.push(SemanticCallSite {
            id: CallSiteId::new(0),
            point: ProgramPointId::new(0),
            invocation_mode: CallInvocationMode::Ordinary,
            execution_timing: ExecutionTiming::DifferentTask,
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
        let mut entry_events = parts.points[0].events.to_vec();
        entry_events.extend([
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
            SemanticEvent::new(
                SemanticEffect::Invoke {
                    call_site: CallSiteId::new(0),
                },
                source,
                evidence,
            ),
        ]);
        parts.points[0].events = entry_events.into_boxed_slice();
        let mut normal_events = parts.points[1].events.to_vec();
        normal_events.push(SemanticEvent::new(
            SemanticEffect::CallContinuation {
                call_site: CallSiteId::new(0),
                kind: CallContinuationKind::Normal,
            },
            source,
            evidence,
        ));
        parts.points[1].events = normal_events.into_boxed_slice();
        let mut exceptional_events = parts.points[2].events.to_vec();
        exceptional_events.push(SemanticEvent::new(
            SemanticEffect::CallContinuation {
                call_site: CallSiteId::new(0),
                kind: CallContinuationKind::Exceptional,
            },
            source,
            evidence,
        ));
        parts.points[2].events = exceptional_events.into_boxed_slice();

        let semantic_capabilities = capabilities(&[
            SemanticCapability::Values,
            SemanticCapability::CallableReferences,
            SemanticCapability::Calls,
            SemanticCapability::NormalCallContinuation,
            SemanticCapability::ExceptionalCallContinuation,
        ]);
        let mut invalid_keyword = parts.clone();
        invalid_keyword.values.push(SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(1),
            kind: SemanticValueKind::Local,
            source,
            evidence,
        });
        invalid_keyword.call_sites[0].arguments = Box::new([SemanticCallArgument {
            value: ValueId::new(1),
            expansion: CallArgumentExpansion::Direct(ArgumentDomain::Positional),
            keyword: Some("named".into()),
        }]);
        let error = SemanticArtifact::try_new(
            key.clone(),
            semantic_capabilities.clone(),
            vec![invalid_keyword],
        )
        .expect_err("only a direct keyword argument may carry a keyword name");
        assert_eq!(error.kind(), SemanticIrErrorKind::CallContract);

        let mut valid_detached = parts.clone();
        valid_detached.call_sites[0].invocation_mode = CallInvocationMode::Detached;
        valid_detached.call_sites[0].exceptional_continuation = ControlContinuation::Absent;
        valid_detached.points[2].events = valid_detached.points[2]
            .events
            .iter()
            .filter(|event| {
                !matches!(
                    event.effect,
                    SemanticEffect::CallContinuation {
                        kind: CallContinuationKind::Exceptional,
                        ..
                    }
                )
            })
            .cloned()
            .collect::<Vec<_>>()
            .into_boxed_slice();
        valid_detached
            .control_edges
            .retain(|edge| edge.kind != ControlEdgeKind::Exceptional);
        SemanticArtifact::try_new(
            key.clone(),
            semantic_capabilities.clone(),
            vec![valid_detached.clone()],
        )
        .expect("a detached call with one parent-normal continuation is valid");

        let mut missing_normal = valid_detached.clone();
        missing_normal.call_sites[0].normal_continuation = ControlContinuation::Absent;

        let mut singular_result = valid_detached.clone();
        singular_result.values.push(SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(1),
            kind: SemanticValueKind::Temporary,
            source,
            evidence,
        });
        singular_result.call_sites[0].result = Some(ValueId::new(1));

        let mut indexed_results = valid_detached.clone();
        indexed_results.values.extend([
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(1),
                kind: SemanticValueKind::Temporary,
                source,
                evidence,
            },
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(2),
                kind: SemanticValueKind::Temporary,
                source,
                evidence,
            },
        ]);
        indexed_results.call_sites[0].normal_results = Box::new([ValueId::new(1), ValueId::new(2)]);

        let mut thrown = valid_detached.clone();
        thrown.values.push(SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(1),
            kind: SemanticValueKind::Exception,
            source,
            evidence,
        });
        thrown.call_sites[0].thrown = Some(ValueId::new(1));

        let mut exceptional = valid_detached;
        exceptional.call_sites[0].exceptional_continuation =
            ControlContinuation::Target(ProgramPointId::new(2));

        for (name, invalid) in [
            ("missing normal continuation", missing_normal),
            ("singular result", singular_result),
            ("indexed results", indexed_results),
            ("thrown value", thrown),
            ("exceptional continuation", exceptional),
        ] {
            match SemanticArtifact::try_new(
                key.clone(),
                semantic_capabilities.clone(),
                vec![invalid],
            ) {
                Err(error) => {
                    assert_eq!(error.kind(), SemanticIrErrorKind::CallContract, "{name}")
                }
                Ok(_) => panic!("detached call with {name} unexpectedly validated"),
            }
        }

        let mut extra_edge = parts.clone();
        extra_edge.control_edges.push(ControlEdge {
            source_point: ProgramPointId::new(0),
            target_point: ProgramPointId::new(2),
            kind: ControlEdgeKind::Normal,
            source,
            evidence,
        });
        let error =
            SemanticArtifact::try_new(key.clone(), semantic_capabilities.clone(), vec![extra_edge])
                .expect_err("a target continuation must own exactly one matching edge");
        assert_eq!(error.kind(), SemanticIrErrorKind::ControlFlowContract);

        let mut unrelated_edge_kind = parts.clone();
        unrelated_edge_kind.control_edges.push(ControlEdge {
            source_point: ProgramPointId::new(0),
            target_point: ProgramPointId::new(1),
            kind: ControlEdgeKind::ConditionalTrue,
            source,
            evidence,
        });
        let error = SemanticArtifact::try_new(
            key.clone(),
            semantic_capabilities.clone(),
            vec![unrelated_edge_kind],
        )
        .expect_err("an invoke point cannot carry an unrelated outgoing edge kind");
        assert_eq!(error.kind(), SemanticIrErrorKind::ControlFlowContract);

        let mut contradictory_gap = parts.clone();
        contradictory_gap.gaps.push(SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::CallContinuation {
                call_site: CallSiteId::new(0),
                kind: CallContinuationKind::Normal,
            },
            capability: SemanticCapability::NormalCallContinuation,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::NormalCallContinuation,
                SemanticGapSubject::CallContinuation {
                    call_site: CallSiteId::new(0),
                    kind: CallContinuationKind::Normal,
                },
            ),
            kind: SemanticGapKind::Unknown,
            budget: None,
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::None,
            detail: "normal continuation is allegedly unknown".into(),
            source,
            evidence,
        });
        let mut events = contradictory_gap.points[0].events.to_vec();
        events.push(SemanticEvent::new(
            SemanticEffect::Gap {
                gap: SemanticGapId::new(0),
            },
            source,
            evidence,
        ));
        contradictory_gap.points[0].events = events.into_boxed_slice();
        let error = SemanticArtifact::try_new(
            key.clone(),
            semantic_capabilities.clone(),
            vec![contradictory_gap],
        )
        .expect_err("an exact continuation cannot also carry an unknown gap");
        assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);

        let mut contradictory_targets = parts.clone();
        contradictory_targets.gaps.push(SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::CallSite(CallSiteId::new(0)),
            capability: SemanticCapability::Calls,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::Calls,
                SemanticGapSubject::CallSite(CallSiteId::new(0)),
            ),
            kind: SemanticGapKind::Unknown,
            budget: None,
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::None,
            detail: "declared targets are allegedly unknown".into(),
            source,
            evidence,
        });
        let mut events = contradictory_targets.points[0].events.to_vec();
        events.push(SemanticEvent::new(
            SemanticEffect::Gap {
                gap: SemanticGapId::new(0),
            },
            source,
            evidence,
        ));
        contradictory_targets.points[0].events = events.into_boxed_slice();
        let error = SemanticArtifact::try_new(
            key.clone(),
            semantic_capabilities.clone(),
            vec![contradictory_targets],
        )
        .expect_err("proven declared targets cannot also carry an unknown gap");
        assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);

        let mut converged = parts.clone();
        converged.call_sites[0].exceptional_continuation =
            ControlContinuation::Target(ProgramPointId::new(1));
        let exceptional_event = converged.points[2]
            .events
            .iter()
            .find(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::CallContinuation {
                        kind: CallContinuationKind::Exceptional,
                        ..
                    }
                )
            })
            .cloned()
            .expect("fixture has an exceptional continuation event");
        converged.points[2].events = converged.points[2]
            .events
            .iter()
            .filter(|event| {
                !matches!(
                    event.effect,
                    SemanticEffect::CallContinuation {
                        kind: CallContinuationKind::Exceptional,
                        ..
                    }
                )
            })
            .cloned()
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let mut joined_events = converged.points[1].events.to_vec();
        joined_events.push(exceptional_event);
        converged.points[1].events = joined_events.into_boxed_slice();
        converged
            .control_edges
            .iter_mut()
            .filter(|edge| {
                edge.source_point == ProgramPointId::new(0)
                    && edge.kind == ControlEdgeKind::Exceptional
            })
            .for_each(|edge| edge.target_point = ProgramPointId::new(1));
        SemanticArtifact::try_new(key.clone(), semantic_capabilities.clone(), vec![converged])
            .expect("normal and exceptional call arms may converge on one typed join point");

        let mut parallel_provenance = parts.clone();
        let second_source = SourceMappingId::new(1);
        let second_evidence = EvidenceId::new(1);
        parallel_provenance.source_mappings.push(SourceMapping {
            id: second_source,
            locator: parallel_provenance.locator.clone(),
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        });
        parallel_provenance.evidence_rows.push(Evidence {
            id: second_evidence,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            sources: Box::new([second_source]),
        });
        let mut parallel_normal_edge = parallel_provenance
            .control_edges
            .iter()
            .find(|edge| edge.kind == ControlEdgeKind::Normal)
            .cloned()
            .expect("fixture has a normal continuation edge");
        parallel_normal_edge.source = second_source;
        parallel_normal_edge.evidence = second_evidence;
        parallel_provenance.control_edges.push(parallel_normal_edge);
        SemanticArtifact::try_new(
            key.clone(),
            semantic_capabilities.clone(),
            vec![parallel_provenance],
        )
        .expect("parallel provenance must not multiply call-continuation topology");

        let mut partial_reference = parts.clone();
        let partial_evidence = EvidenceId::new(1);
        partial_reference.evidence_rows.push(Evidence {
            id: partial_evidence,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Partial(
                "callable-reference classification is incomplete".into(),
            ),
            sources: Box::new([source]),
        });
        partial_reference.points[0]
            .events
            .iter_mut()
            .find(|event| matches!(event.effect, SemanticEffect::CallableReference { .. }))
            .expect("fixture has a callable-reference event")
            .evidence = partial_evidence;
        let partial_artifact = SemanticArtifact::try_new(
            key.clone(),
            semantic_capabilities.clone(),
            vec![partial_reference],
        )
        .expect("partial callable-reference evidence remains valid IR");
        assert_eq!(
            partial_artifact.procedures()[0].proven_caller_receiver_binding(CallSiteId::new(0)),
            None,
            "partial local evidence must not prove receiver absence"
        );

        // Persisted rows are produced from Parts, while lazy query indexes
        // belong only to the validated artifact (#10742).
        let persisted_parts = format!("{parts:#?}");
        let artifact = SemanticArtifact::try_new(key, semantic_capabilities, vec![parts.clone()])
            .expect("matched call continuations are valid");
        let materialization = artifact.materialization_id();
        let reserved_bytes =
            crate::analyzer::semantic::service::semantic_artifact_retained_bytes(&artifact);

        assert_eq!(artifact.procedures()[0].call_sites().len(), 1);
        assert_eq!(
            artifact.procedures()[0].proven_caller_receiver_binding(CallSiteId::new(0)),
            Some(CallerReceiverBinding::Absent),
        );
        assert_eq!(artifact.materialization_id(), materialization);
        assert_eq!(format!("{parts:#?}"), persisted_parts);
        assert_eq!(
            crate::analyzer::semantic::service::semantic_artifact_retained_bytes(&artifact),
            reserved_bytes
        );
    }

    #[cfg(test)]
    #[test]
    fn unsupported_call_arm_requires_a_gap_and_no_fabricated_edge() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        parts.values.push(SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(0),
            kind: SemanticValueKind::Callable,
            source,
            evidence,
        });
        let target = CallableTargetResolution::Proven(CallableTarget::Local(ProcedureId::new(0)));
        parts.call_sites.push(SemanticCallSite {
            id: CallSiteId::new(0),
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
            exceptional_continuation: ControlContinuation::Unsupported,
            source,
            evidence,
        });
        parts.gaps.push(SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::CallContinuation {
                call_site: CallSiteId::new(0),
                kind: CallContinuationKind::Exceptional,
            },
            capability: SemanticCapability::ExceptionalCallContinuation,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::ExceptionalCallContinuation,
                SemanticGapSubject::CallContinuation {
                    call_site: CallSiteId::new(0),
                    kind: CallContinuationKind::Exceptional,
                },
            ),
            kind: SemanticGapKind::Unsupported,
            budget: None,
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::None,
            detail: "adapter does not model exceptional call continuation".into(),
            source,
            evidence,
        });
        let mut entry_events = parts.points[0].events.to_vec();
        entry_events.extend([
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
            SemanticEvent::new(
                SemanticEffect::Invoke {
                    call_site: CallSiteId::new(0),
                },
                source,
                evidence,
            ),
            SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(0),
                },
                source,
                evidence,
            ),
        ]);
        parts.points[0].events = entry_events.into_boxed_slice();
        let mut normal_events = parts.points[1].events.to_vec();
        normal_events.push(SemanticEvent::new(
            SemanticEffect::CallContinuation {
                call_site: CallSiteId::new(0),
                kind: CallContinuationKind::Normal,
            },
            source,
            evidence,
        ));
        parts.points[1].events = normal_events.into_boxed_slice();
        parts.control_edges.retain(|edge| {
            !(edge.source_point == ProgramPointId::new(0)
                && edge.target_point == ProgramPointId::new(2))
        });

        let semantic_capabilities = capabilities(&[
            SemanticCapability::Values,
            SemanticCapability::CallableReferences,
            SemanticCapability::Calls,
            SemanticCapability::NormalCallContinuation,
        ]);
        let mut fabricated_edge = parts.clone();
        fabricated_edge.control_edges.push(ControlEdge {
            source_point: ProgramPointId::new(0),
            target_point: ProgramPointId::new(2),
            kind: ControlEdgeKind::Exceptional,
            source,
            evidence,
        });
        let error = SemanticArtifact::try_new(
            key.clone(),
            semantic_capabilities.clone(),
            vec![fabricated_edge],
        )
        .expect_err("an unsupported continuation cannot retain a fabricated edge");
        assert_eq!(error.kind(), SemanticIrErrorKind::ControlFlowContract);

        let artifact = SemanticArtifact::try_new(key, semantic_capabilities, vec![parts])
            .expect("an unsupported arm is valid only as a scoped gap");

        assert!(
            artifact.procedures()[0]
                .control_edges()
                .iter()
                .all(|edge| edge.kind != ControlEdgeKind::Exceptional)
        );
    }

    #[cfg(test)]
    #[test]
    fn valid_async_suspend_has_matched_resume_arms() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        parts.properties.is_async = true;
        let (source, evidence) = add_matched_async_suspend(&mut parts);

        let mut extra_edge = parts.clone();
        extra_edge.control_edges.push(ControlEdge {
            source_point: ProgramPointId::new(0),
            target_point: ProgramPointId::new(2),
            kind: ControlEdgeKind::AsyncNormal,
            source,
            evidence,
        });
        let error = SemanticArtifact::try_new(
            key.clone(),
            capabilities(&[SemanticCapability::AsyncSuspendResume]),
            vec![extra_edge],
        )
        .expect_err("an async target arm must own exactly one matching edge");
        assert_eq!(error.kind(), SemanticIrErrorKind::ControlFlowContract);

        let mut unrelated_edge_kind = parts.clone();
        unrelated_edge_kind.control_edges.push(ControlEdge {
            source_point: ProgramPointId::new(0),
            target_point: ProgramPointId::new(1),
            kind: ControlEdgeKind::Normal,
            source,
            evidence,
        });
        let error = SemanticArtifact::try_new(
            key.clone(),
            capabilities(&[SemanticCapability::AsyncSuspendResume]),
            vec![unrelated_edge_kind],
        )
        .expect_err("an async-suspend point cannot carry an unrelated outgoing edge kind");
        assert_eq!(error.kind(), SemanticIrErrorKind::ControlFlowContract);

        let mut converged = parts.clone();
        let SemanticEffect::AsyncSuspend {
            exceptional_resume, ..
        } = &mut converged.points[0].events[1].effect
        else {
            panic!("fixture async suspend event moved");
        };
        *exceptional_resume = ControlContinuation::Target(ProgramPointId::new(1));
        let exceptional_event = converged.points[2]
            .events
            .iter()
            .find(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::AsyncResume {
                        kind: AsyncResumeKind::Exceptional,
                        ..
                    }
                )
            })
            .cloned()
            .expect("fixture has an exceptional resume event");
        converged.points[2].events = converged.points[2]
            .events
            .iter()
            .filter(|event| {
                !matches!(
                    event.effect,
                    SemanticEffect::AsyncResume {
                        kind: AsyncResumeKind::Exceptional,
                        ..
                    }
                )
            })
            .cloned()
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let mut joined_events = converged.points[1].events.to_vec();
        joined_events.push(exceptional_event);
        converged.points[1].events = joined_events.into_boxed_slice();
        converged
            .control_edges
            .iter_mut()
            .filter(|edge| {
                edge.source_point == ProgramPointId::new(0)
                    && edge.kind == ControlEdgeKind::AsyncExceptional
            })
            .for_each(|edge| edge.target_point = ProgramPointId::new(1));
        SemanticArtifact::try_new(
            key.clone(),
            capabilities(&[SemanticCapability::AsyncSuspendResume]),
            vec![converged],
        )
        .expect("normal and exceptional async arms may converge on one typed join point");

        SemanticArtifact::try_new(
            key,
            capabilities(&[SemanticCapability::AsyncSuspendResume]),
            vec![parts],
        )
        .expect("matched async resume arms are valid");
    }

    #[cfg(test)]
    fn artifact_with_values(
        values: Vec<SemanticValue>,
    ) -> Result<SemanticArtifact, SemanticIrError> {
        let key = key();
        let mut procedure = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        procedure.values = values;
        SemanticArtifact::try_new(
            key,
            capabilities(&[SemanticCapability::Values]),
            vec![procedure],
        )
    }

    #[cfg(test)]
    fn parameter_value(id: u32, ordinal: u32, multiplicity: FormalMultiplicity) -> SemanticValue {
        SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(id),
            kind: SemanticValueKind::Parameter {
                ordinal,
                multiplicity,
                name: None,
                passing_mode: FormalParameterPassingMode::PositionalOrNamed,
            },
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        }
    }

    #[cfg(test)]
    fn default_argument_value(id: u32, ordinal: u32) -> SemanticValue {
        SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(id),
            kind: SemanticValueKind::DefaultArgument { ordinal },
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        }
    }

    #[cfg(test)]
    #[test]
    fn default_argument_values_require_one_existing_nonrest_formal() {
        let duplicate = artifact_with_values(vec![
            parameter_value(0, 0, FormalMultiplicity::One),
            default_argument_value(1, 0),
            default_argument_value(2, 0),
        ])
        .expect_err("one formal cannot publish duplicate saved defaults");
        assert_eq!(duplicate.kind(), SemanticIrErrorKind::CallContract);
        assert!(duplicate.detail().contains("published more than once"));

        let absent = artifact_with_values(vec![default_argument_value(0, 4)])
            .expect_err("a saved default must name an existing formal");
        assert_eq!(absent.kind(), SemanticIrErrorKind::CallContract);
        assert!(absent.detail().contains("has no parameter formal"));

        let rest = artifact_with_values(vec![
            parameter_value(0, 0, FormalMultiplicity::Rest(ArgumentDomain::Positional)),
            default_argument_value(1, 0),
        ])
        .expect_err("a rest formal cannot own a saved default");
        assert_eq!(rest.kind(), SemanticIrErrorKind::CallContract);
        assert!(rest.detail().contains("names a rest formal"));

        artifact_with_values(vec![
            parameter_value(0, 0, FormalMultiplicity::One),
            default_argument_value(1, 0),
        ])
        .expect("one saved default for an existing nonrest formal is valid");
    }

    #[cfg(test)]
    fn raw_cfg_parts() -> (Vec<ControlEdge>, Vec<u32>, Vec<u32>, Vec<ControlEdgeId>) {
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        (
            vec![
                ControlEdge {
                    source_point: ProgramPointId::new(0),
                    target_point: ProgramPointId::new(2),
                    kind: ControlEdgeKind::Exceptional,
                    source,
                    evidence,
                },
                ControlEdge {
                    source_point: ProgramPointId::new(0),
                    target_point: ProgramPointId::new(1),
                    kind: ControlEdgeKind::Normal,
                    source,
                    evidence,
                },
            ],
            vec![0, 2, 2, 2],
            vec![0, 0, 1, 2],
            vec![ControlEdgeId::new(1), ControlEdgeId::new(0)],
        )
    }

    #[cfg(test)]
    #[test]
    fn checked_cfg_parts_reject_corrupt_adjacency() {
        let procedure = ProcedureId::new(0);
        let (edges, outgoing, incoming_offsets, incoming_ids) = raw_cfg_parts();
        ControlFlowGraph::try_from_parts(
            procedure,
            3,
            edges,
            outgoing,
            incoming_offsets,
            incoming_ids,
        )
        .expect("valid raw adjacency should pass defensive validation");

        let (edges, _, incoming_offsets, incoming_ids) = raw_cfg_parts();
        let error = ControlFlowGraph::try_from_parts(
            procedure,
            3,
            edges,
            vec![0, 1, 2, 2],
            incoming_offsets,
            incoming_ids,
        )
        .expect_err("an edge in the wrong outgoing row must fail");
        assert_eq!(error.kind(), SemanticIrErrorKind::ControlFlowContract);

        let (edges, outgoing, incoming_offsets, _) = raw_cfg_parts();
        let error = ControlFlowGraph::try_from_parts(
            procedure,
            3,
            edges,
            outgoing,
            incoming_offsets,
            vec![ControlEdgeId::new(1), ControlEdgeId::new(9)],
        )
        .expect_err("an out-of-range incoming edge id must fail");
        assert_eq!(error.kind(), SemanticIrErrorKind::ControlFlowContract);

        let (edges, outgoing, incoming_offsets, _) = raw_cfg_parts();
        let error = ControlFlowGraph::try_from_parts(
            procedure,
            3,
            edges,
            outgoing,
            incoming_offsets,
            vec![ControlEdgeId::new(0), ControlEdgeId::new(1)],
        )
        .expect_err("an edge in the wrong incoming row must fail");
        assert_eq!(error.kind(), SemanticIrErrorKind::ControlFlowContract);

        let (edges, outgoing, incoming_offsets, _) = raw_cfg_parts();
        let error = ControlFlowGraph::try_from_parts(
            procedure,
            3,
            edges,
            outgoing,
            incoming_offsets,
            vec![ControlEdgeId::new(1), ControlEdgeId::new(1)],
        )
        .expect_err("duplicate and missing incoming membership must fail");
        assert_eq!(error.kind(), SemanticIrErrorKind::ControlFlowContract);

        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let (mut edges, _, _, _) = raw_cfg_parts();
        edges.push(ControlEdge {
            source_point: ProgramPointId::new(1),
            target_point: ProgramPointId::new(2),
            kind: ControlEdgeKind::Normal,
            source,
            evidence,
        });
        let error = ControlFlowGraph::try_from_parts(
            procedure,
            3,
            edges,
            vec![0, 2, 3, 3],
            vec![0, 0, 1, 3],
            vec![
                ControlEdgeId::new(1),
                ControlEdgeId::new(2),
                ControlEdgeId::new(0),
            ],
        )
        .expect_err("incoming rows must retain canonical control-edge order");
        assert_eq!(error.kind(), SemanticIrErrorKind::ControlFlowContract);
    }

    #[cfg(test)]
    #[test]
    fn rejects_lexical_parent_cycle_iteratively() {
        let key = key();
        let mut outer = minimal_procedure(&key, ProcedureId::new(0), "outer", 1);
        let mut inner = minimal_procedure(&key, ProcedureId::new(1), "inner", 3);
        outer.lexical_parent = Some(ProcedureId::new(1));
        inner.lexical_parent = Some(ProcedureId::new(0));

        let error = SemanticArtifact::try_new(key, capabilities(&[]), vec![outer, inner])
            .expect_err("lexical cycle must fail");
        assert_eq!(error.kind(), SemanticIrErrorKind::ParentCycle);
    }

    #[cfg(test)]
    #[test]
    fn rejects_unsupported_gap_for_complete_capability() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        parts.gaps.push(SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::Point,
            capability: SemanticCapability::Calls,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::Calls,
                SemanticGapSubject::Point,
            ),
            kind: SemanticGapKind::Unsupported,
            budget: None,
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::None,
            detail: "calls are unsupported here".into(),
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        });
        let mut events = parts.points[0].events.to_vec();
        events.push(SemanticEvent::new(
            SemanticEffect::Gap {
                gap: SemanticGapId::new(0),
            },
            SourceMappingId::new(0),
            EvidenceId::new(0),
        ));
        parts.points[0].events = events.into_boxed_slice();

        let error =
            SemanticArtifact::try_new(key, capabilities(&[SemanticCapability::Calls]), vec![parts])
                .expect_err("unsupported gap contradicts complete support");
        assert_eq!(error.kind(), SemanticIrErrorKind::CapabilityContract);
    }

    #[cfg(test)]
    #[test]
    fn canonical_index_identity_requires_a_constant_indexed_location() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        parts.values.extend([
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(0),
                kind: SemanticValueKind::Local,
                source,
                evidence,
            },
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(1),
                kind: SemanticValueKind::Local,
                source,
                evidence,
            },
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(2),
                kind: SemanticValueKind::Temporary,
                source,
                evidence,
            },
        ]);
        parts.memory_locations.push(MemoryLocation {
            id: MemoryLocationId::new(0),
            kind: MemoryLocationKind::Index {
                base: ValueId::new(0),
                index: Some(ValueId::new(1)),
                constant_index: None,
                identity: IndexedLocationIdentity::Element,
            },
            value_copy: MemoryValueCopy::Unknown,
            source,
            evidence,
        });
        parts.gaps.push(SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::MemoryLocation(MemoryLocationId::new(0)),
            capability: SemanticCapability::IndexMemory,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::IndexMemory,
                SemanticGapSubject::MemoryLocation(MemoryLocationId::new(0)),
            ),
            kind: SemanticGapKind::Unsupported,
            budget: None,
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::CanonicalIndexIdentity,
            detail: "fixture dynamic index identity".into(),
            source,
            evidence,
        });
        let mut events = parts.points[0].events.to_vec();
        events.push(SemanticEvent::new(
            SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Index,
                location: MemoryLocationId::new(0),
                result: ValueId::new(2),
            },
            source,
            evidence,
        ));
        events.push(SemanticEvent::new(
            SemanticEffect::Gap {
                gap: SemanticGapId::new(0),
            },
            source,
            evidence,
        ));
        parts.points[0].events = events.into_boxed_slice();

        let error = SemanticArtifact::try_new(key, partial_index_capabilities(), vec![parts])
            .expect_err("dynamic index values cannot certify canonical literal identity");
        assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
        assert!(error.detail().contains("canonical index identity"));
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "6e0319679345: non-rejoining exceptional-exit discharge must require a local exceptional gap"
    )]
    fn non_rejoining_exceptional_exit_requires_a_local_exceptional_gap() {
        let key = key();
        for (capability, subject, kind) in [
            (
                SemanticCapability::NormalControlFlow,
                SemanticGapSubject::Point,
                SemanticGapKind::Unsupported,
            ),
            (
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapSubject::Procedure,
                SemanticGapKind::Unsupported,
            ),
            (
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapSubject::Point,
                SemanticGapKind::Ambiguous,
            ),
        ] {
            let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
            parts.gaps.push(SemanticGap {
                id: SemanticGapId::new(0),
                point: ProgramPointId::new(0),
                subject,
                capability,
                impacts: SemanticGapImpacts::for_gap(capability, subject),
                kind,
                budget: None,
                dispatch: Default::default(),
                discharge: SemanticGapDischarge::NonRejoiningExceptionalExit,
                detail: "fixture non-rejoining exceptional exit".into(),
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            });
            let mut events = parts.points[0].events.to_vec();
            events.push(SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(0),
                },
                SourceMappingId::new(0),
                EvidenceId::new(0),
            ));
            parts.points[0].events = events.into_boxed_slice();

            let error = SemanticArtifact::try_new(key.clone(), capabilities(&[]), vec![parts])
                .expect_err("invalid non-rejoining exit markers must be rejected");
            assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
            assert!(error.detail().contains("non-rejoining exceptional exit"));
        }
    }

    #[cfg(test)]
    #[test]
    fn modeled_heap_partitions_reject_unpartitioned_effects() {
        for (impacts, valid) in [
            (
                SemanticGapImpacts::single(SemanticGapImpact::HeapRead),
                true,
            ),
            (
                SemanticGapImpacts::single(SemanticGapImpact::HeapWrite),
                true,
            ),
            (
                SemanticGapImpacts::single(SemanticGapImpact::HeapWrite)
                    .with(SemanticGapImpact::ValueFlow),
                false,
            ),
            (SemanticGapImpacts::NONE, false),
        ] {
            let key = key();
            let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
            parts.values.push(SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(0),
                kind: SemanticValueKind::Temporary,
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            });
            parts.gaps.push(SemanticGap {
                id: SemanticGapId::new(0),
                point: ProgramPointId::new(0),
                subject: SemanticGapSubject::Value(ValueId::new(0)),
                capability: SemanticCapability::IndexMemory,
                impacts,
                kind: SemanticGapKind::Unsupported,
                budget: None,
                dispatch: Default::default(),
                discharge: SemanticGapDischarge::ModeledEffectPartition,
                detail: "isolated heap effect".into(),
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            });
            let mut events = parts.points[0].events.to_vec();
            events.push(SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(0),
                },
                SourceMappingId::new(0),
                EvidenceId::new(0),
            ));
            parts.points[0].events = events.into_boxed_slice();
            let mut caps = SemanticCapabilities::builder();
            for capability in [
                SemanticCapability::Procedures,
                SemanticCapability::EntryBoundary,
                SemanticCapability::NormalExitBoundary,
                SemanticCapability::ExceptionalExitBoundary,
                SemanticCapability::BasicBlocks,
                SemanticCapability::ProgramPoints,
                SemanticCapability::Values,
                SemanticCapability::NormalControlFlow,
                SemanticCapability::ExceptionalControlFlow,
            ] {
                caps = caps.complete(capability);
            }
            let result = SemanticArtifact::try_new(
                key,
                caps.partial(SemanticCapability::IndexMemory).build(),
                vec![parts],
            );
            if valid {
                result.expect("one isolated heap partition is valid");
            } else {
                assert_eq!(result.unwrap_err().kind(), SemanticIrErrorKind::GapContract);
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "#5237: exact field partitions require zero impacts and a retained concrete field access"
    )]
    fn exact_field_partition_preserves_the_mandatory_impact_boundary() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        for id in [ValueId::new(0), ValueId::new(1)] {
            parts.values.push(SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id,
                kind: SemanticValueKind::Temporary,
                source,
                evidence,
            });
        }
        parts.memory_locations.push(MemoryLocation {
            id: MemoryLocationId::new(0),
            kind: MemoryLocationKind::Field {
                base: ValueId::new(0),
                member: parts.locator.memory_location_at(source_anchor(1, 2, 0)),
            },
            value_copy: MemoryValueCopy::Unknown,
            source,
            evidence,
        });
        parts.gaps.push(SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::MemoryLocation(MemoryLocationId::new(0)),
            capability: SemanticCapability::FieldMemory,
            impacts: SemanticGapImpacts::NONE,
            kind: SemanticGapKind::Unknown,
            budget: None,
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::ModeledEffectPartition,
            detail: "exact member; declaration/type unresolved".into(),
            source,
            evidence,
        });
        let mut events = parts.points[0].events.to_vec();
        events.extend([
            SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(0),
                },
                source,
                evidence,
            ),
            SemanticEvent::new(
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Field,
                    location: MemoryLocationId::new(0),
                    result: ValueId::new(1),
                },
                source,
                evidence,
            ),
        ]);
        parts.points[0].events = events.into_boxed_slice();
        let capabilities =
            capabilities(&[SemanticCapability::Values, SemanticCapability::FieldMemory]);
        SemanticArtifact::try_new(key.clone(), capabilities.clone(), vec![parts.clone()])
            .expect("an explicitly exact concrete field has no missing memory effects");

        for case in [
            "default contract",
            "partial impacts",
            "missing access",
            "property",
        ] {
            let mut invalid = parts.clone();
            match case {
                "default contract" => invalid.gaps[0].discharge = SemanticGapDischarge::None,
                "partial impacts" => {
                    invalid.gaps[0].impacts =
                        SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                }
                "missing access" => {
                    invalid.points[0].events = invalid.points[0]
                        .events
                        .iter()
                        .filter(|event| !matches!(event.effect, SemanticEffect::MemoryLoad { .. }))
                        .cloned()
                        .collect()
                }
                "property" => {
                    invalid.memory_locations[0].kind = MemoryLocationKind::Property {
                        base: ValueId::new(0),
                        key: "dynamic".into(),
                    };
                    for event in &mut invalid.points[0].events {
                        if let SemanticEffect::MemoryLoad { kind, .. } = &mut event.effect {
                            *kind = MemoryAccessKind::Property;
                        }
                    }
                }
                _ => unreachable!(),
            }
            let error = SemanticArtifact::try_new(key.clone(), capabilities.clone(), vec![invalid])
                .expect_err(case);
            assert_eq!(
                error.kind(),
                SemanticIrErrorKind::GapContract,
                "{case}: {error}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn mandatory_gap_impacts_are_enforced_while_specific_extras_are_allowed() {
        let key = key();
        let procedure_with_gap = |capability, subject, impacts| {
            let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
            parts.gaps.push(SemanticGap {
                id: SemanticGapId::new(0),
                point: ProgramPointId::new(0),
                subject,
                capability,
                impacts,
                kind: SemanticGapKind::Unknown,
                budget: None,
                dispatch: Default::default(),
                discharge: SemanticGapDischarge::None,
                detail: "fixture semantic gap".into(),
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            });
            let mut events = parts.points[0].events.to_vec();
            events.push(SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(0),
                },
                SourceMappingId::new(0),
                EvidenceId::new(0),
            ));
            parts.points[0].events = events.into_boxed_slice();
            parts
        };

        for (capability, missing) in [
            (
                SemanticCapability::DynamicDispatch,
                SemanticGapImpact::DispatchCoverage,
            ),
            (
                SemanticCapability::CleanupControlFlow,
                SemanticGapImpact::ReturnTransfer,
            ),
            (
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapImpact::ReturnTransfer,
            ),
            (
                SemanticCapability::NonLocalControl,
                SemanticGapImpact::ReturnTransfer,
            ),
            (
                SemanticCapability::Assignments,
                SemanticGapImpact::ValueFlow,
            ),
            (SemanticCapability::Captures, SemanticGapImpact::ValueFlow),
            (
                SemanticCapability::NormalCallContinuation,
                SemanticGapImpact::CallEvaluation,
            ),
        ] {
            let error = SemanticArtifact::try_new(
                key.clone(),
                capabilities(&[capability]),
                vec![procedure_with_gap(
                    capability,
                    SemanticGapSubject::Point,
                    SemanticGapImpacts::NONE,
                )],
            )
            .expect_err("a consumer-affecting gap cannot omit its mandatory impact");
            assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
            assert!(error.detail().contains(missing.label()));
        }

        let incomplete_capture = SemanticGapImpacts::single(SemanticGapImpact::ValueFlow);
        let error = SemanticArtifact::try_new(
            key.clone(),
            capabilities(&[SemanticCapability::Captures]),
            vec![procedure_with_gap(
                SemanticCapability::Captures,
                SemanticGapSubject::Point,
                incomplete_capture,
            )],
        )
        .expect_err("a capture gap cannot hide missing heap and alias impacts");
        assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
        assert!(error.detail().contains(SemanticGapImpact::HeapRead.label()));

        let impacts = SemanticGapImpacts::single(SemanticGapImpact::DispatchCoverage)
            .with(SemanticGapImpact::CallEvaluation);
        let procedure = procedure_with_gap(
            SemanticCapability::DynamicDispatch,
            SemanticGapSubject::Point,
            impacts,
        );
        SemanticArtifact::try_new(
            key,
            capabilities(&[SemanticCapability::DynamicDispatch]),
            vec![procedure],
        )
        .expect("adapter-specific impacts may extend the mandatory baseline");
    }

    #[cfg(test)]
    #[test]
    #[hardwon("5aba1d8d47f4: duplicate gap diagnostics must name both facts and the procedure")]
    fn duplicate_gap_diagnostic_names_both_facts_and_the_procedure() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        for (id, detail) in [(0, "first assignment gap"), (1, "second assignment gap")] {
            parts.gaps.push(SemanticGap {
                id: SemanticGapId::new(id),
                point: ProgramPointId::new(0),
                subject: SemanticGapSubject::Point,
                capability: SemanticCapability::Assignments,
                impacts: SemanticGapImpacts::for_gap(
                    SemanticCapability::Assignments,
                    SemanticGapSubject::Point,
                ),
                kind: SemanticGapKind::Unsupported,
                budget: None,
                dispatch: Default::default(),
                discharge: SemanticGapDischarge::None,
                detail: detail.into(),
                source,
                evidence,
            });
        }
        let mut events = parts.points[0].events.to_vec();
        events.extend([0, 1].map(|id| {
            SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(id),
                },
                source,
                evidence,
            )
        }));
        parts.points[0].events = events.into_boxed_slice();

        let mut capability_builder = SemanticCapabilities::builder();
        for capability in [
            SemanticCapability::Procedures,
            SemanticCapability::EntryBoundary,
            SemanticCapability::NormalExitBoundary,
            SemanticCapability::ExceptionalExitBoundary,
            SemanticCapability::BasicBlocks,
            SemanticCapability::ProgramPoints,
            SemanticCapability::NormalControlFlow,
            SemanticCapability::ExceptionalControlFlow,
        ] {
            capability_builder = capability_builder.complete(capability);
        }
        let semantic_capabilities = capability_builder
            .partial(SemanticCapability::Assignments)
            .build();
        let error = SemanticArtifact::try_new(key, semantic_capabilities, vec![parts])
            .expect_err("one scoped fact cannot have two gap rows");
        assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
        assert!(error.to_string().contains(" at src/Test.java:"), "{error}");
        assert!(
            error.detail().contains("gap 1 (second assignment gap)"),
            "{error}"
        );
        assert!(
            error.detail().contains("gap 0 (first assignment gap)"),
            "{error}"
        );
    }

    #[cfg(test)]
    #[test]
    fn budget_limited_same_artifact_target_remains_explicitly_unmaterialized() {
        let key = key();
        let omitted = procedure_locator(&key, "omitted", 7);
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        parts.values.push(SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(0),
            kind: SemanticValueKind::Callable,
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        });
        let mut budget = SemanticBudget::uniform(1).unwrap();
        budget
            .admit(SemanticWork {
                procedures: 1,
                ..SemanticWork::default()
            })
            .unwrap();
        let exceeded = budget
            .admit(SemanticWork {
                procedures: 1,
                ..SemanticWork::default()
            })
            .unwrap_err();
        parts.gaps.push(SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::Value(ValueId::new(0)),
            capability: SemanticCapability::CallableReferences,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::CallableReferences,
                SemanticGapSubject::Value(ValueId::new(0)),
            ),
            kind: SemanticGapKind::ExceededBudget,
            budget: Some(exceeded),
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::None,
            detail: "nested body was recognized but not materialized".into(),
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        });
        let targets =
            CallableTargetResolution::ExceededBudget(Box::new([CallableTarget::Unmaterialized(
                omitted,
            )]));
        let mut events = parts.points[0].events.to_vec();
        events.extend([
            SemanticEvent::new(
                SemanticEffect::CallableReference {
                    result: ValueId::new(0),
                    callable: CallableValue {
                        kind: CallableReferenceKind::Function,
                        targets,
                        target_evidence: EvidenceId::new(0),
                        bound_receiver: None,
                        environment: None,
                    },
                },
                SourceMappingId::new(0),
                EvidenceId::new(0),
            ),
            SemanticEvent::new(
                SemanticEffect::Gap {
                    gap: SemanticGapId::new(0),
                },
                SourceMappingId::new(0),
                EvidenceId::new(0),
            ),
        ]);
        parts.points[0].events = events.into_boxed_slice();

        SemanticArtifact::try_new(
            key,
            capabilities(&[
                SemanticCapability::Values,
                SemanticCapability::CallableReferences,
            ]),
            vec![parts],
        )
        .expect("same-artifact locator is legal only as an incomplete target");
    }

    #[cfg(test)]
    #[test]
    fn async_continuation_gap_requires_a_real_matching_suspend_arm() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        parts.gaps.push(SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::AsyncContinuation {
                suspend: ProgramPointId::new(0),
                kind: AsyncResumeKind::Normal,
            },
            capability: SemanticCapability::AsyncSuspendResume,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::AsyncSuspendResume,
                SemanticGapSubject::AsyncContinuation {
                    suspend: ProgramPointId::new(0),
                    kind: AsyncResumeKind::Normal,
                },
            ),
            kind: SemanticGapKind::Unknown,
            budget: None,
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::None,
            detail: "normal resume is allegedly unknown".into(),
            source,
            evidence,
        });
        let mut events = parts.points[0].events.to_vec();
        events.push(SemanticEvent::new(
            SemanticEffect::Gap {
                gap: SemanticGapId::new(0),
            },
            source,
            evidence,
        ));
        parts.points[0].events = events.into_boxed_slice();

        let error = SemanticArtifact::try_new(
            key,
            capabilities(&[SemanticCapability::AsyncSuspendResume]),
            vec![parts],
        )
        .expect_err("an async-continuation gap must name an actual suspend event");
        assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
    }

    #[cfg(test)]
    fn add_matched_async_suspend(
        parts: &mut ProcedureSemanticsParts,
    ) -> (SourceMappingId, EvidenceId) {
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let mut entry_events = parts.points[0].events.to_vec();
        entry_events.push(SemanticEvent::new(
            SemanticEffect::AsyncSuspend {
                awaited: None,
                normal_resume: ControlContinuation::Target(ProgramPointId::new(1)),
                exceptional_resume: ControlContinuation::Target(ProgramPointId::new(2)),
            },
            source,
            evidence,
        ));
        parts.points[0].events = entry_events.into_boxed_slice();
        let mut normal_events = parts.points[1].events.to_vec();
        normal_events.push(SemanticEvent::new(
            SemanticEffect::AsyncResume {
                suspend: ProgramPointId::new(0),
                kind: AsyncResumeKind::Normal,
                result: None,
            },
            source,
            evidence,
        ));
        parts.points[1].events = normal_events.into_boxed_slice();
        let mut exceptional_events = parts.points[2].events.to_vec();
        exceptional_events.push(SemanticEvent::new(
            SemanticEffect::AsyncResume {
                suspend: ProgramPointId::new(0),
                kind: AsyncResumeKind::Exceptional,
                result: None,
            },
            source,
            evidence,
        ));
        parts.points[2].events = exceptional_events.into_boxed_slice();
        parts
            .control_edges
            .retain(|edge| edge.source_point != ProgramPointId::new(0));
        parts.control_edges.extend([
            ControlEdge {
                source_point: ProgramPointId::new(0),
                target_point: ProgramPointId::new(1),
                kind: ControlEdgeKind::AsyncNormal,
                source,
                evidence,
            },
            ControlEdge {
                source_point: ProgramPointId::new(0),
                target_point: ProgramPointId::new(2),
                kind: ControlEdgeKind::AsyncExceptional,
                source,
                evidence,
            },
        ]);
        (source, evidence)
    }

    #[cfg(test)]
    #[test]
    fn async_events_require_async_procedure_property() {
        let key = key();
        let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        add_matched_async_suspend(&mut parts);

        let error = SemanticArtifact::try_new(
            key,
            capabilities(&[SemanticCapability::AsyncSuspendResume]),
            vec![parts],
        )
        .expect_err("async events in a non-async procedure must fail");
        assert_eq!(error.kind(), SemanticIrErrorKind::AsyncContract);
    }
    #[cfg(test)]
    #[test]
    #[hardwon("#12284: unproven control edges repeatedly scanned every procedure gap")]
    fn control_gap_validation_work_grows_linearly() {
        use brokk_bifrost_semantic::analyzer::semantic::ir::control_edge_validation_work_for_test;
        let key = key();
        let caps = capabilities(&[]);
        for n in [32, 64, 128] {
            let mut parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
            parts.control_edges.clear();
            for i in 0..n {
                let evidence = EvidenceId::new(parts.evidence_rows.len() as u32);
                let detail = format!("route {i}");
                parts.evidence_rows.push(Evidence {
                    id: evidence,
                    proof: ProofStatus::Unproven(detail.clone().into()),
                    completeness: EvidenceCompleteness::Partial(detail.clone().into()),
                    sources: Box::new([SourceMappingId::new(0)]),
                });
                parts.control_edges.push(ControlEdge {
                    source_point: ProgramPointId::new(0),
                    target_point: ProgramPointId::new(1),
                    kind: ControlEdgeKind::Normal,
                    source: SourceMappingId::new(0),
                    evidence,
                });
                parts.gaps.push(SemanticGap {
                    id: SemanticGapId::new(i),
                    point: ProgramPointId::new(1),
                    subject: SemanticGapSubject::Point,
                    capability: SemanticCapability::NormalControlFlow,
                    impacts: SemanticGapImpacts::for_gap(
                        SemanticCapability::NormalControlFlow,
                        SemanticGapSubject::Point,
                    ),
                    kind: SemanticGapKind::Unproven,
                    budget: None,
                    dispatch: Default::default(),
                    discharge: SemanticGapDischarge::None,
                    detail: detail.into(),
                    source: SourceMappingId::new(0),
                    evidence,
                });
            }
            // Reverse the rows so scan order cannot accidentally make the old
            // per-edge predicate cheap. Dense gap IDs are irrelevant to this validator.
            parts.gaps.reverse();
            let (edges, steps) = control_edge_validation_work_for_test(&caps, &parts).unwrap();
            assert_eq!(edges, n as usize);
            assert_eq!(steps, 2 * n as usize);
            eprintln!("#12284 control gaps={n} edges={edges} visits={steps}");
            parts.gaps[0].detail = "different reason".into();
            assert_eq!(
                control_edge_validation_work_for_test(&caps, &parts)
                    .unwrap_err()
                    .kind(),
                SemanticIrErrorKind::ControlFlowContract
            );
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#12284: cancelled artifact publication discarded observed lowering work")]
    fn cancelled_publication_preserves_observed_work() {
        use crate::analyzer::semantic::{
            SemanticBudget, SemanticOutcome, SemanticRequest, SemanticWork,
        };
        let key = key();
        let parts = minimal_procedure(&key, ProcedureId::new(0), "main", 1);
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        cancellation.cancel();
        let observed = SemanticWork {
            events: 123,
            ..SemanticWork::default()
        };
        let source = SemanticWork {
            source_bytes: 456,
            ..SemanticWork::default()
        };
        let mut budget = SemanticBudget::default();
        let staged = budget.clone();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let outcome = brokk_bifrost_semantic::analyzer::semantic::service::publish_lowered(
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(u64::MAX),
            key,
            capabilities(&[]),
            None,
            None,
            SemanticOutcome::Complete {
                value: vec![parts],
                work: observed,
            },
            source,
            SemanticWork::default(),
            staged,
            &mut request,
        )
        .expect("cancelled publication is an outcome");
        assert!(matches!(
            outcome,
            SemanticOutcome::Cancelled { partial: None, .. }
        ));
        assert_eq!(budget.performed(), source.component_max(observed));
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod go_extraction_support_26 {

    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ProcedureKind;

    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ProcedureSemanticsParts;

    use crate::test_support::source_anchor;

    use crate::analyzer::Language;
    use crate::analyzer::semantic::capabilities::{SemanticCapabilities, SemanticCapability};
    use crate::analyzer::semantic::ids::{
        ContentIdentity, ProcedureId, SemanticArtifactKey, SemanticLanguage, SemanticLocator,
        SemanticRole, SourceRevision,
    };

    pub(crate) fn key_with_language(language: SemanticLanguage) -> SemanticArtifactKey {
        crate::test_support::semantic_artifact_key_fixture(
            "test mount",
            "src/Test.java",
            language,
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"class Test {}"),
            },
            "test-java",
            "adapter",
            "semantic-ir-test",
            "configuration",
            "dependencies",
        )
    }
    #[doc(hidden)]
    pub fn key() -> SemanticArtifactKey {
        key_with_language(SemanticLanguage::Standard(Language::Java))
    }
    #[doc(hidden)]
    pub fn capabilities(features: &[SemanticCapability]) -> SemanticCapabilities {
        crate::test_support::complete_semantic_capabilities(features)
    }
    pub(crate) fn procedure_locator(
        key: &SemanticArtifactKey,
        name: &str,
        offset: u32,
    ) -> SemanticLocator {
        crate::test_support::named_file_function_locator(
            key,
            "Test.java",
            name,
            source_anchor(offset, offset + 1, 0),
            SemanticRole::Procedure,
        )
    }
    #[doc(hidden)]
    pub fn minimal_procedure(
        key: &SemanticArtifactKey,
        id: ProcedureId,
        name: &str,
        offset: u32,
    ) -> ProcedureSemanticsParts {
        let locator = procedure_locator(key, name, offset);
        crate::test_support::minimal_semantic_procedure(id, locator, ProcedureKind::Function)
    }
}
#[cfg(test)]
mod unbounded_production_regression {
    use super::go_extraction_support_26::{capabilities, key, minimal_procedure};
    use crate::analyzer::semantic::*;
    use brokk_bifrost_core::budgeted_value_cache::BudgetedValueAcquisition;
    use brokk_bifrost_semantic::analyzer::semantic::partial_flow::fixpoint::{
        PartialFlowOutcome, compute_partial_flows,
    };
    use brokk_bifrost_semantic::analyzer::semantic::service::{
        CompleteSemanticArtifactCache, ProvenancedArtifactKey, publish_lowered,
        semantic_artifact_retained_bytes,
    };
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    #[test]
    #[hardwon("#12284: semantic production stopped at a fixed 32 MiB owned_text_bytes allowance")]
    fn large_complete_artifact_is_transient_when_retention_refuses_it() {
        let key = key();
        let cancellation = CancellationToken::default();
        let cache = CompleteSemanticArtifactCache::new(32 * 1024 * 1024);
        let cache_key = ProvenancedArtifactKey {
            artifact: key.clone(),
            built_from: StableDigest::sha256(b"large-generated-ir"),
        };
        let build = || {
            let mut parts = minimal_procedure(&key, ProcedureId::new(0), "large", 1);
            parts.values.push(SemanticValue {
                actual_borrow: Default::default(),
                id: ValueId::new(0),
                kind: SemanticValueKind::ConstantString(
                    "x".repeat(33 * 1024 * 1024).into_boxed_str(),
                ),
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
                static_type_class: Default::default(),
                static_type_origin: None,
            });
            parts
        };
        let project = |artifact: &Arc<SemanticArtifact>| {
            let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
            let snapshot = ValueFlowSnapshot::new(
                procedure.clone(),
                OracleCallContext::empty(),
                Vec::new(),
                CandidateCoverage::Exhaustive,
                OracleLimits::default(),
            )
            .unwrap();
            // Caller consumption is explicitly granted enough space. Its normal
            // query limits remain independent of content-only production.
            let mut budget = SemanticBudget::new(SemanticWork::uniform(128 * 1024 * 1024)).unwrap();
            compute_partial_flows(
                &procedure,
                &snapshot,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
        };
        let mut previous_work = None;
        for _ in 0..2 {
            let (acquired, _) = cache.acquire(&cache_key, &cancellation);
            let BudgetedValueAcquisition::Leader { permit } = acquired else {
                panic!("refused artifact must be recomputed after its last consumer drops")
            };
            let mut producer = SemanticBudget::producer();
            let staged = producer.clone();
            let outcome = publish_lowered(
                cache.retention_budget(),
                key.clone(),
                capabilities(&[SemanticCapability::Values]),
                None,
                None,
                SemanticOutcome::Complete {
                    value: vec![build()],
                    work: SemanticWork::default(),
                },
                SemanticWork::default(),
                SemanticWork::default(),
                staged,
                &mut SemanticRequest::new(&mut producer, &cancellation),
            )
            .unwrap();
            let SemanticOutcome::Complete {
                value: artifact,
                work,
            } = outcome
            else {
                panic!("large production must be complete")
            };
            let value = &artifact.procedure(ProcedureId::new(0)).unwrap().values()[0];
            let SemanticValueKind::ConstantString(payload) = &value.kind else {
                panic!("the generated constant must survive publication")
            };
            assert_eq!(payload.len(), 33 * 1024 * 1024);
            assert!(payload.as_bytes().iter().all(|byte| *byte == b'x'));
            assert!(artifact.work().owned_text_bytes > 32 * 1024 * 1024);
            assert!(semantic_artifact_retained_bytes(&artifact) > 32 * 1024 * 1024);
            if let Some(previous) = previous_work {
                assert_eq!(work, previous);
            }
            previous_work = Some(work);
            let head = project(&artifact);
            assert_eq!(head.outcome, PartialFlowOutcome::Complete);
            assert!(!head.may_omit_flows());
            let published = cache.publish(permit, &artifact);
            assert!(cache.get_ready(&cache_key, &cancellation).is_none());
            let weak = Arc::downgrade(&artifact);
            drop(published);
            drop(artifact);
            drop(producer);
            assert!(
                weak.upgrade().is_none(),
                "retention refusal must not retain the complete artifact"
            );
        }
        let mut parts = build();
        let gap = SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::Value(ValueId::new(0)),
            capability: SemanticCapability::Values,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::Values,
                SemanticGapSubject::Value(ValueId::new(0)),
            ),
            kind: SemanticGapKind::Unknown,
            budget: None,
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::None,
            detail: "unrelated unresolved value behavior".into(),
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        };
        parts.gaps.push(gap);
        let mut events = parts.points[0].events.to_vec();
        events.push(SemanticEvent::new(
            SemanticEffect::Gap {
                gap: SemanticGapId::new(0),
            },
            SourceMappingId::new(0),
            EvidenceId::new(0),
        ));
        parts.points[0].events = events.into_boxed_slice();
        let artifact = Arc::new(
            SemanticArtifact::try_new(
                key,
                capabilities(&[SemanticCapability::Values]),
                vec![parts],
            )
            .unwrap(),
        );
        let head = project(&artifact);
        assert_eq!(head.outcome, PartialFlowOutcome::Complete);
        assert!(head.has_undischarged_gap());
        assert!(
            head.may_omit_flows(),
            "removing a producer allowance must never discharge a real gap"
        );
    }
}
