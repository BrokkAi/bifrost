//! Round-trip differential: lower real Rust files, store the rows, read them
//! back, and require the rebuilt artifact to be the lowered one.

use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
use brokk_bifrost_test_macros::hardwon;

use crate::analyzer::store::AnalyzerStore;
use crate::analyzer::store::planner_statistics::pinned_plans::{explain_pin, pinned};

/// The head lookup seeks the blob by its identity and the head and the epoch
/// by their keys, with and without representative statistics.
#[test]
fn semantic_ir_publication_lookup_seeks_keys() {
    for state in PlannerStatisticsState::BOTH {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        state.install(&conn);
        let plan = explain_pin(&conn, &pinned("semantic_ir_publication"));
        for (table, access) in [
            ("blobs", "sqlite_autoindex_blobs_1"),
            ("publications", "PRIMARY KEY"),
            ("epochs", "PRIMARY KEY"),
        ] {
            assert!(
                plan.iter().any(|detail| {
                    detail.starts_with(&format!("SEARCH {table} ")) && detail.contains(access)
                }),
                "{state}: {table} is not searched by {access}: {plan:#?}"
            );
        }
        for forbidden in ["SCAN", "AUTOMATIC", "TEMP B-TREE", "CO-ROUTINE"] {
            assert!(
                plan.iter().all(|detail| !detail.contains(forbidden)),
                "{state}: the plan uses {forbidden}: {plan:#?}"
            );
        }
    }
}

#[test]
fn footprint_coverage_changes_sealed_row_digest() {
    use super::SemanticIrHeadObservation;
    use crate::analyzer::semantic::{FootprintClass, FootprintDisposition, FootprintRefusal};
    use brokk_bifrost_core::gitblob::BlobKey;
    use row_fixture::{LANG, fixture, insert, prepare};

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let mut fixture = fixture();
    let original = prepare(&fixture);
    let (oid_a, _) = insert(&store, "coverage original a", &original);
    let (oid_b, _) = insert(&store, "coverage original b", &original);
    let digest = |oid| match store
        .semantic_ir_head_observation(&BlobKey::unvaried(oid, LANG))
        .unwrap()
    {
        SemanticIrHeadObservation::Present { row_digest, .. } => row_digest,
        other => panic!("expected present: {other:?}"),
    };
    assert_eq!(digest(oid_a), digest(oid_b));

    fixture.parts[0].footprint_coverage.classes
        [(FootprintClass::MemoryWrite.code() - 1) as usize] =
        FootprintDisposition::Refused(FootprintRefusal::ContradictoryOwnership);
    let changed = prepare(&fixture);
    let (oid_c, _) = insert(&store, "coverage changed", &changed);
    assert_ne!(digest(oid_a), digest(oid_c));
}

#[test]
fn scoped_call_control_coverage_changes_sealed_row_digest() {
    use super::SemanticIrHeadObservation;
    use brokk_bifrost_core::gitblob::BlobKey;
    use row_fixture::{LANG, fixture, insert, prepare};

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let mut fixture = fixture();
    let original = prepare(&fixture);
    let (oid_a, _) = insert(&store, "scoped original a", &original);
    let (oid_b, _) = insert(&store, "scoped original b", &original);
    let digest = |oid| match store
        .semantic_ir_head_observation(&BlobKey::unvaried(oid, LANG))
        .unwrap()
    {
        SemanticIrHeadObservation::Present { row_digest, .. } => row_digest,
        other => panic!("expected present: {other:?}"),
    };
    assert_eq!(digest(oid_a), digest(oid_b));

    fixture.parts[0].call_control_coverage.source_boundary = Ok(());
    let changed = prepare(&fixture);
    let (oid_c, _) = insert(&store, "scoped changed", &changed);
    assert_ne!(digest(oid_a), digest(oid_c));
}

#[test]
#[hardwon("#9784: stored semantic IR rows changed without invalidating policy units")]
fn sealed_publication_digest_and_unfiltered_observation() {
    use super::SemanticIrHeadObservation;
    use brokk_bifrost_core::gitblob::BlobKey;
    use row_fixture::{LANG, fixture, insert, prepare};

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let fixture = fixture();
    let prepared = prepare(&fixture);
    let (oid_a, id_a) = insert(&store, "digest a", &prepared);
    let (oid_b, id_b) = insert(&store, "digest b", &prepared);
    let key_a = BlobKey::unvaried(oid_a, LANG);
    let key_b = BlobKey::unvaried(oid_b, LANG);
    let digest_a = match store.semantic_ir_head_observation(&key_a).unwrap() {
        SemanticIrHeadObservation::Present { row_digest, .. } => row_digest,
        other => panic!("expected present: {other:?}"),
    };
    let digest_b = match store.semantic_ir_head_observation(&key_b).unwrap() {
        SemanticIrHeadObservation::Present { row_digest, .. } => row_digest,
        other => panic!("expected present: {other:?}"),
    };
    assert_eq!(digest_a, digest_b);
    assert_eq!(digest_a.as_bytes().len(), 32);
    assert_eq!(
        store
            .read_semantic_ir_with_observation(&key_a, &fixture.scope)
            .unwrap()
            .1
            .unwrap()
            .len(),
        fixture.parts.len()
    );
    let mut conn = store.conn.lock().unwrap();
    assert!(
        conn.execute(
            "UPDATE semantic_ir_publications SET row_digest = zeroblob(31) WHERE blob_id = ?1",
            [id_a]
        )
        .is_err()
    );
    conn.execute(
        "UPDATE semantic_ir_publications SET row_digest = NULL WHERE blob_id = ?1",
        [id_a],
    )
    .unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute(
        "UPDATE semantic_ir_publications SET detail = 'changed' WHERE blob_id = ?1",
        [id_b],
    )
    .unwrap();
    assert_ne!(
        super::sealed_publication_digest(&tx, id_b).unwrap(),
        digest_b
    );
    tx.rollback().unwrap();
    let tx = conn.transaction().unwrap();
    assert!(
        tx.execute(
            "UPDATE semantic_ir_call_sites SET normal_results = jsonb('[999]') WHERE blob_id = ?1",
            [id_b]
        )
        .unwrap()
            > 0
    );
    assert_ne!(
        super::sealed_publication_digest(&tx, id_b).unwrap(),
        digest_b
    );
    tx.rollback().unwrap();
    let tx = conn.transaction().unwrap();
    assert!(
        tx.execute(
            "UPDATE semantic_ir_texts SET text = 'changed' WHERE blob_id = ?1",
            [id_b]
        )
        .unwrap()
            > 0
    );
    assert_ne!(
        super::sealed_publication_digest(&tx, id_b).unwrap(),
        digest_b
    );
    tx.rollback().unwrap();
    for sql in [
        "UPDATE semantic_ir_guarded_pattern_projections SET path_len = path_len + 1 WHERE blob_id = ?1",
        "UPDATE semantic_ir_guarded_pattern_steps SET tuple_ordinal = 999 WHERE blob_id = ?1 AND kind = 0",
    ] {
        let tx = conn.transaction().unwrap();
        assert!(tx.execute(sql, [id_b]).unwrap() > 0);
        assert_ne!(
            super::sealed_publication_digest(&tx, id_b).unwrap(),
            digest_b
        );
        tx.rollback().unwrap();
    }
    drop(conn);
    let conn = store.conn.lock().unwrap();
    let legacy_digest: Option<Vec<u8>> = conn
        .query_row(
            "SELECT row_digest FROM semantic_ir_publications WHERE blob_id = ?1",
            [id_a],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(legacy_digest, None);
    drop(conn);
    assert_eq!(
        store.semantic_ir_head_observation(&key_a).unwrap(),
        SemanticIrHeadObservation::LegacyNoDigest
    );
    assert!(matches!(
        store.semantic_ir_head_observation(&key_b).unwrap(),
        SemanticIrHeadObservation::Present { .. }
    ));
    let conn = store.conn.lock().unwrap();
    conn.execute("UPDATE semantic_ir_publications SET publication_state = 'building', row_digest = NULL WHERE blob_id = ?1", [id_b]).unwrap();
    drop(conn);
    assert_eq!(
        store.semantic_ir_head_observation(&key_b).unwrap(),
        SemanticIrHeadObservation::NotComplete
    );
    store
        .ensure_semantic_ir_producer_epoch(LANG, "new epoch")
        .unwrap();
    assert_eq!(
        store.semantic_ir_head_observation(&key_a).unwrap(),
        SemanticIrHeadObservation::StaleEpoch
    );
}

#[test]
#[hardwon("#9784: the funnel decoded rows under a non-Complete head")]
fn incomplete_head_refuses_child_reads() {
    use super::{PreparedSemanticIr, SemanticIrHeadObservation, SemanticIrLoweringOutcome};
    use brokk_bifrost_core::gitblob::BlobKey;
    use row_fixture::{EPOCH, LANG, SOURCE_BYTES, fixture, insert};

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let fixture = fixture();
    let prepared = PreparedSemanticIr::prepare(
        SemanticIrLoweringOutcome::Incomplete { label: "unknown" },
        None,
        EPOCH,
        fixture.scope.content,
        SOURCE_BYTES,
    );
    let (oid, _) = insert(&store, "incomplete head", &prepared);
    let key = BlobKey::unvaried(oid, LANG);
    let (observation, parts) = store
        .read_semantic_ir_with_observation(&key, &fixture.scope)
        .unwrap();
    assert_eq!(observation, SemanticIrHeadObservation::NotComplete);
    assert!(parts.is_none());
    let (observation, parts) = store
        .read_semantic_ir_with_observed_scope(
            &key,
            &super::SemanticIrMountFields {
                mount: fixture.scope.mount,
                path: fixture.scope.path.clone(),
                language: fixture.scope.language,
            },
        )
        .unwrap();
    assert_eq!(observation, SemanticIrHeadObservation::NotComplete);
    assert!(parts.is_none());
}

/// Every table and every row variant of the semantic IR rows: a fixture of
/// five procedures that the encoder writes, the schema checks, and the decoder
/// rebuilds. The parse-time lowerers that write these rows live in other
/// crates and each produces only some variants, so this fixture is built by
/// hand. The ids it names need not form a valid artifact: the rows store them
/// as plain integers and neither side validates references.
mod row_fixture {
    use std::path::Path;

    use git2::Oid;
    use rusqlite::params;

    use super::super::{PreparedSemanticIr, SemanticIrLoweringOutcome, SemanticIrMountScope};
    use crate::CancellationToken;
    use crate::analyzer::model::{Language, LanguageDialect};
    use crate::analyzer::semantic::partial_flow::fixpoint::{
        PartialFlow, PartialFlowOutcome, ProcedurePartialFlows,
    };
    use crate::analyzer::semantic::partial_flow::ports::{HeapSelector, PartialFlowPort, PortId};
    use crate::analyzer::semantic::{
        AccessPathTail, AllocationId, AllocationKind, AllocationSite, ArgumentDomain,
        ArtifactCallableTarget, AsyncResumeKind, BackingStoreOffset, BasicBlock, BlockId,
        CallArgumentExpansion, CallContinuationKind, CallInvocationMode, CallReceiverTypeFact,
        CallSiteId, CallTargetObligation, CallableReferenceKind, CallableTarget,
        CallableTargetResolution, CallableValue, CaptureBinding, CaptureId, CaptureMode,
        CaptureSource, ConstructionReturn, ContentIdentity, ControlContinuation, ControlEdge,
        ControlEdgeKind, DeclarationLocator, DeclarationSegment, DeclarationSegmentKind,
        DeferredMemberSelection, DispatchExtensibility, DropBehavior, DropFact, Evidence,
        EvidenceCompleteness, EvidenceId, ExecutionTiming, FootprintClass, FootprintDisposition,
        FormalMultiplicity, FormalParameterPassingMode, GoPredeclaredBuiltin, GuardArm,
        GuardConditionDigest, GuardFactParts, GuardId, GuardPredicate, GuardedPatternProjection,
        IndexedLocationIdentity, IntegerComparison, LifecycleIncompleteReason, LoopSite,
        MemoryAccessKind, MemoryLocation, MemoryLocationId, MemoryLocationKind, MemoryValueCopy,
        MoveInvalidation, MoveOutFact, MoveOutState, PatternProjectionStatus,
        PatternProjectionStep, PointerAccess, PointerAccessKind, PointerAccessWidth, PointerAlias,
        PointerByteOffset, PointerIncompleteReason, PointerInvalidation, PointerInvalidationCause,
        PointerInvalidationTarget, PointerOrigin, PointerOriginId, PointerOriginKind,
        PointerRelationStrength, ProcedureCallBoundary, ProcedureFootprintCoverage, ProcedureId,
        ProcedureInvocationKind, ProcedureKind, ProcedureProperties, ProcedureReceiverBinding,
        ProcedureSemanticsParts, ProgramPoint, ProgramPointId, ProofStatus, ScopeEndAt,
        ScopeEndFact, SemanticBudgetDimension, SemanticBudgetExceeded, SemanticCallArgument,
        SemanticCallSite, SemanticCapability, SemanticEffect, SemanticEvent, SemanticGap,
        SemanticGapDischarge, SemanticGapId, SemanticGapImpact, SemanticGapImpacts,
        SemanticGapKind, SemanticGapSubject, SemanticIncompleteFact, SemanticIncompleteReason,
        SemanticIncompleteSubject, SemanticLocator, SemanticPlace, SemanticRole, SemanticValue,
        SemanticValueKind, SignedIntegerMagnitude, SourceAnchor, SourceMapping, SourceMappingId,
        SourceMappingKind, SourcePosition, SourceSpan, StableDigest, StatementEntrySite,
        StructuralNodeIdentity, SwitchCaseFactParts, SwitchEdgeParts, SwitchFactId, SwitchFactKind,
        SwitchFactParts, SwitchSelectorDomain, SynchronizationOperation, SynchronizationPayload,
        SynchronizationPayloadCopy, TransferKind, TransferOperation, ValueFlowKind, ValueId,
        ValuePreservation, ValueTransfer, ValueUseKind, WorkspaceMountId, WorkspaceRelativePath,
    };
    use crate::analyzer::semantic_model::{
        AnonymousCallableIdentity, SourceAnchor as ModelSourceAnchor, SourceByteRange,
        SourceCallableShape, SourceDeclarationKind, SourceParameterShape, SourceTypeNode,
    };
    use crate::analyzer::store::AnalyzerStore;

    pub(super) const LANG: &str = "rust";
    pub(super) const EPOCH: &str = "semantic-ir-row-fixture";
    pub(super) const SOURCE_BYTES: usize = 4096;

    pub(super) struct Fixture {
        pub(super) scope: SemanticIrMountScope,
        pub(super) parts: Vec<ProcedureSemanticsParts>,
        pub(super) flows: Vec<ProcedurePartialFlows>,
    }

    fn v(id: u32) -> ValueId {
        ValueId::new(id)
    }

    fn pt(id: u32) -> ProgramPointId {
        ProgramPointId::new(id)
    }

    fn sm(id: u32) -> SourceMappingId {
        SourceMappingId::new(id)
    }

    fn ev(id: u32) -> EvidenceId {
        EvidenceId::new(id)
    }

    fn mem(id: u32) -> MemoryLocationId {
        MemoryLocationId::new(id)
    }

    fn call(id: u32) -> CallSiteId {
        CallSiteId::new(id)
    }

    fn alloc(id: u32) -> AllocationId {
        AllocationId::new(id)
    }

    /// A single-line span.
    fn anchor(start: u32, end: u32, occurrence: u32) -> SourceAnchor {
        let span = SourceSpan::new(
            SourcePosition::new(start, 0, start),
            SourcePosition::new(end, 0, end),
        )
        .unwrap();
        SourceAnchor::new(span, occurrence)
    }

    fn event(effect: SemanticEffect) -> SemanticEvent {
        SemanticEvent::new(effect, sm(1), ev(2))
    }

    fn flow(kind: ValueFlowKind, source: u32, target: u32) -> SemanticEvent {
        event(SemanticEffect::ValueFlow {
            kind,
            source: v(source),
            target: v(target),
        })
    }

    fn transfer(kind: TransferKind, operation: TransferOperation) -> ValueFlowKind {
        ValueFlowKind::Transfer(ValueTransfer { kind, operation })
    }

    fn callable(
        kind: CallableReferenceKind,
        targets: CallableTargetResolution,
        bound_receiver: Option<ValueId>,
        environment: Option<AllocationId>,
    ) -> CallableValue {
        CallableValue {
            kind,
            targets,
            target_evidence: ev(1),
            bound_receiver,
            environment,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn call_site(
        id: u32,
        timing: ExecutionTiming,
        mode: CallInvocationMode,
        declared_targets: CallableTargetResolution,
        normal: ControlContinuation,
        exceptional: ControlContinuation,
        arguments: Vec<SemanticCallArgument>,
        normal_results: Vec<ValueId>,
    ) -> SemanticCallSite {
        SemanticCallSite {
            id: call(id),
            point: pt(3),
            invocation_mode: mode,
            execution_timing: timing,
            callee: v(16),
            receiver: None,
            member_selection: None,
            arguments: arguments.into(),
            normal_results: normal_results.into(),
            result: None,
            thrown: None,
            declared_targets,
            target_evidence: ev(id % 3),
            normal_continuation: normal,
            exceptional_continuation: exceptional,
            source: sm(1),
            evidence: ev(2),
        }
    }

    fn argument(
        value: u32,
        expansion: CallArgumentExpansion,
        keyword: Option<&str>,
    ) -> SemanticCallArgument {
        SemanticCallArgument {
            value: v(value),
            expansion,
            keyword: keyword.map(Into::into),
        }
    }

    fn guard(
        id: u32,
        subject: Option<ValueId>,
        predicate: GuardPredicate,
        true_arm: Option<GuardArm>,
        false_arm: Option<GuardArm>,
    ) -> GuardFactParts {
        GuardFactParts {
            id: GuardId::new(id),
            point: pt(1),
            subject,
            predicate,
            true_arm,
            false_arm,
            source: sm(1),
            evidence: ev(2),
        }
    }

    fn arm(target: u32, kind: ControlEdgeKind) -> GuardArm {
        GuardArm {
            target_point: pt(target),
            kind,
        }
    }

    fn gap(
        id: u32,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        impacts: SemanticGapImpacts,
        kind: SemanticGapKind,
        budget: Option<SemanticBudgetExceeded>,
        discharge: SemanticGapDischarge,
    ) -> SemanticGap {
        SemanticGap {
            id: SemanticGapId::new(id),
            point: pt(id % 5),
            subject,
            capability,
            impacts,
            kind,
            budget,
            discharge,
            dispatch: Default::default(),
            detail: format!("gap detail {id}").into(),
            source: sm(1),
            evidence: ev(2),
        }
    }

    fn artifact_target() -> CallableTarget {
        let file = "src/lib.rs".to_owned();
        let range = |start, end| SourceByteRange { start, end };
        CallableTarget::Artifact(ArtifactCallableTarget::from_bound_identity(
            AnonymousCallableIdentity {
                id: "anonymous-callable-1".to_owned(),
                artifact_sha256: "ab".repeat(32),
                package_identity: "example.com/fixture".to_owned(),
                anchor: ModelSourceAnchor {
                    file: file.clone(),
                    byte_range: range(50, 90),
                    kind: SourceDeclarationKind::FunctionLiteral,
                },
                lexical_owner_chain: vec![ModelSourceAnchor {
                    file: file.clone(),
                    byte_range: range(0, 400),
                    kind: SourceDeclarationKind::Function,
                }],
                signature: SourceCallableShape {
                    function_type: SourceTypeNode {
                        file: file.clone(),
                        byte_range: range(52, 60),
                    },
                    parameters: vec![SourceParameterShape {
                        type_node: SourceTypeNode {
                            file,
                            byte_range: range(53, 56),
                        },
                        variadic: true,
                        arity: 2,
                    }],
                    results: Vec::new(),
                    declaration_chain: Vec::new(),
                },
            },
        ))
    }

    /// The five procedures and their partial flows. Procedure 0 carries every
    /// variant of every row; procedure 1 reuses the event, target-group,
    /// side-table and port keys of procedure 0 under its own procedure id;
    /// procedures 2 to 4 have no child rows except their partial-flow heads.
    pub(super) fn fixture() -> Fixture {
        let mount = WorkspaceMountId::from_root(Path::new("/semantic-ir-row-fixture"));
        let path = WorkspaceRelativePath::new("src/lib.rs").unwrap();
        let other_path = WorkspaceRelativePath::new("src/other.rs").unwrap();
        let language = LanguageDialect::Standard(Language::Rust);
        let content = ContentIdentity::hash_bytes("semantic IR row fixture");
        let scope = SemanticIrMountScope::new(mount, path.clone(), language, content);

        // A span over several lines, so line and column columns differ from
        // the byte columns.
        let multiline = SourceAnchor::new(
            SourceSpan::new(
                SourcePosition::new(12, 1, 2),
                SourcePosition::new(140, 9, 1),
            )
            .unwrap(),
            3,
        );
        let file_segment =
            DeclarationSegment::named(DeclarationSegmentKind::File, "lib.rs", anchor(0, 400, 0), 0)
                .unwrap();
        let outer_segment =
            DeclarationSegment::named(DeclarationSegmentKind::Function, "outer", multiline, 4)
                .unwrap();
        let outer =
            DeclarationLocator::new(vec![file_segment.clone(), outer_segment.clone()]).unwrap();
        let closure = DeclarationLocator::new(vec![
            file_segment,
            outer_segment,
            DeclarationSegment::anonymous(DeclarationSegmentKind::Closure, anchor(50, 90, 1), 2),
        ])
        .unwrap();
        let holder = DeclarationLocator::new(vec![
            DeclarationSegment::named(
                DeclarationSegmentKind::Type,
                "Holder\u{e9}",
                anchor(0, 30, 0),
                0,
            )
            .unwrap(),
        ])
        .unwrap();
        let locator = |path: &WorkspaceRelativePath,
                       declaration: &DeclarationLocator,
                       role: SemanticRole,
                       anchor: SourceAnchor| {
            SemanticLocator::new(
                mount,
                path.clone(),
                language,
                declaration.clone(),
                role,
                anchor,
            )
        };
        let outer_procedure = locator(&path, &outer, SemanticRole::Procedure, multiline);
        let closure_procedure =
            locator(&path, &closure, SemanticRole::Procedure, anchor(50, 90, 1));
        // A locator in another file of the same mount, as the Rust lowerer's
        // field members are.
        let field = locator(
            &other_path,
            &holder,
            SemanticRole::MemoryLocation,
            anchor(4, 8, 0),
        );
        let binding = locator(&path, &outer, SemanticRole::Value, anchor(20, 21, 0));
        let external = locator(
            &other_path,
            &holder,
            SemanticRole::Procedure,
            anchor(10, 30, 2),
        );
        let mapping = locator(
            &path,
            &outer,
            SemanticRole::SourceMapping,
            anchor(30, 34, 0),
        );

        let mut p0 = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            outer_procedure.clone(),
            ProcedureKind::Function,
            sm(0),
            ev(1),
        );
        p0.properties = ProcedureProperties {
            is_async: true,
            is_generator: false,
            is_static: false,
            is_synthetic: true,
            invocation: ProcedureInvocationKind::Deferred,
            dispatch_extensibility: DispatchExtensibility::Closed,
            call_boundary: ProcedureCallBoundary::Unknown,
            receiver_binding: ProcedureReceiverBinding::Class,
            construction_return: ConstructionReturn::PreservesAllocation,
        };
        let value_kinds = vec![
            SemanticValueKind::Local,
            SemanticValueKind::Parameter {
                ordinal: 0,
                multiplicity: FormalMultiplicity::One,
                name: Some("self\u{e9}".into()),
                passing_mode: FormalParameterPassingMode::PositionalOnly,
            },
            SemanticValueKind::Parameter {
                ordinal: 1,
                multiplicity: FormalMultiplicity::Rest(ArgumentDomain::LanguageDefined(
                    "splat".into(),
                )),
                name: None,
                passing_mode: FormalParameterPassingMode::NamedOnly,
            },
            SemanticValueKind::DefaultArgument { ordinal: 2 },
            SemanticValueKind::Receiver {
                dispatch: true,
                mode: crate::analyzer::semantic::ReceiverMode::SharedBorrow,
            },
            SemanticValueKind::Return,
            SemanticValueKind::Temporary,
            SemanticValueKind::Address,
            SemanticValueKind::Null,
            SemanticValueKind::Boolean(false),
            SemanticValueKind::UnsignedInteger(u128::MAX),
            SemanticValueKind::SignedInteger(i128::MIN),
            // The sign bit is set, so the stored INTEGER is negative.
            SemanticValueKind::FloatingPoint {
                bits: (-0.5_f64).to_bits(),
            },
            SemanticValueKind::Constant,
            // The same text as the rest domain above: one interned text row.
            SemanticValueKind::ConstantString("splat".into()),
            SemanticValueKind::Exception,
            SemanticValueKind::Callable,
            SemanticValueKind::AwaitResult,
            SemanticValueKind::LanguageDefined("symbol".into()),
            SemanticValueKind::Parameter {
                ordinal: 3,
                multiplicity: FormalMultiplicity::Rest(ArgumentDomain::Keyword),
                name: Some("kwargs".into()),
                passing_mode: FormalParameterPassingMode::PositionalOrNamed,
            },
            SemanticValueKind::Receiver {
                dispatch: false,
                mode: crate::analyzer::semantic::ReceiverMode::Owned,
            },
            SemanticValueKind::ConstantString("  padded \t".into()),
            SemanticValueKind::ConstantString("   ".into()),
            SemanticValueKind::Address,
            SemanticValueKind::Address,
            SemanticValueKind::Address,
        ];
        p0.values = value_kinds
            .into_iter()
            .enumerate()
            .map(|(index, kind)| SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: v(u32::try_from(index).unwrap()),
                kind,
                source: sm(u32::try_from(index).unwrap() % 3),
                evidence: ev(2),
            })
            .collect();
        for (value, borrow) in p0
            .values
            .iter_mut()
            .filter(|value| value.kind == SemanticValueKind::Address)
            .zip([
                crate::analyzer::semantic::ActualBorrowKind::Unknown,
                crate::analyzer::semantic::ActualBorrowKind::Shared,
                crate::analyzer::semantic::ActualBorrowKind::Mutable,
                crate::analyzer::semantic::ActualBorrowKind::Raw,
            ])
        {
            value.actual_borrow = borrow;
        }
        p0.values[0].source = sm(3);
        p0.allocations = [
            AllocationKind::Object,
            AllocationKind::Array,
            AllocationKind::Slice,
            AllocationKind::Callable,
            AllocationKind::ClosureEnvironment,
            AllocationKind::SharedCell,
            AllocationKind::LanguageDefined("arena".into()),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, kind)| {
            let index = u32::try_from(index).unwrap();
            AllocationSite {
                id: alloc(index),
                point: pt(1),
                result: v(6 + index),
                kind,
                source: sm(1),
                evidence: ev(2),
            }
        })
        .collect();
        p0.memory_locations = [
            (
                MemoryLocationKind::Field {
                    base: v(0),
                    member: field.clone(),
                },
                MemoryValueCopy::Unknown,
            ),
            (
                MemoryLocationKind::Property {
                    base: v(4),
                    key: "key".to_owned(),
                },
                MemoryValueCopy::Value,
            ),
            (
                MemoryLocationKind::Static {
                    member: field.clone(),
                },
                MemoryValueCopy::Reference,
            ),
            (
                MemoryLocationKind::Index {
                    base: v(0),
                    index: Some(v(10)),
                    constant_index: Some(u128::MAX),
                    identity: IndexedLocationIdentity::Element,
                },
                MemoryValueCopy::BackingStore {
                    identity: IndexedLocationIdentity::Aggregate,
                },
            ),
            (
                MemoryLocationKind::Index {
                    base: v(4),
                    index: None,
                    constant_index: None,
                    identity: IndexedLocationIdentity::Aggregate,
                },
                MemoryValueCopy::BackingStore {
                    identity: IndexedLocationIdentity::Element,
                },
            ),
            (
                MemoryLocationKind::Dereference { address: v(7) },
                MemoryValueCopy::Unknown,
            ),
            (
                MemoryLocationKind::LexicalCell { binding: v(0) },
                MemoryValueCopy::Unknown,
            ),
            (
                MemoryLocationKind::Capture {
                    lexical_parent: ProcedureId::new(2),
                    binding: Some(v(1)),
                },
                MemoryValueCopy::Unknown,
            ),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (kind, value_copy))| MemoryLocation {
            id: mem(u32::try_from(index).unwrap()),
            kind,
            value_copy,
            source: sm(1),
            evidence: ev(2),
        })
        .collect();
        p0.captures = [
            (CaptureSource::Value(v(0)), CaptureMode::Value),
            (CaptureSource::Location(mem(6)), CaptureMode::Move),
            (CaptureSource::Value(v(1)), CaptureMode::SharedCell),
            (CaptureSource::Location(mem(5)), CaptureMode::MutableCell),
            (CaptureSource::Value(v(4)), CaptureMode::Receiver),
            (
                CaptureSource::Value(v(0)),
                CaptureMode::LanguageDefined("borrow".into()),
            ),
            (CaptureSource::Value(v(0)), CaptureMode::Unknown),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (captured, mode))| {
            let index = u32::try_from(index).unwrap();
            CaptureBinding {
                id: CaptureId::new(index),
                point: pt(3),
                callable: v(16),
                target: ProcedureId::new(1),
                environment: alloc(4),
                captured,
                destination: mem(7 - index % 2),
                mode,
                source: sm(1),
                evidence: ev(2),
            }
        })
        .collect();
        let mut first_call = call_site(
            0,
            ExecutionTiming::SameEvaluation,
            CallInvocationMode::Ordinary,
            CallableTargetResolution::Proven(CallableTarget::Local(ProcedureId::new(1))),
            ControlContinuation::Target(pt(4)),
            ControlContinuation::Absent,
            vec![
                argument(0, CallArgumentExpansion::Unclassified, None),
                argument(
                    1,
                    CallArgumentExpansion::Direct(ArgumentDomain::Positional),
                    None,
                ),
                argument(
                    2,
                    CallArgumentExpansion::Direct(ArgumentDomain::Keyword),
                    Some("named"),
                ),
                argument(
                    3,
                    CallArgumentExpansion::Spread(ArgumentDomain::PositionalOrKeyword),
                    None,
                ),
                argument(
                    18,
                    CallArgumentExpansion::Spread(ArgumentDomain::LanguageDefined("splat".into())),
                    Some("rest"),
                ),
            ],
            vec![v(5)],
        );
        first_call.receiver = Some(v(4));
        first_call.result = Some(v(6));
        first_call.thrown = Some(v(15));
        p0.call_sites = vec![
            first_call,
            call_site(
                1,
                ExecutionTiming::DifferentThread,
                CallInvocationMode::Detached,
                CallableTargetResolution::Ambiguous(
                    vec![
                        CallableTarget::Unmaterialized(closure_procedure.clone()),
                        CallableTarget::External(external.clone()),
                        artifact_target(),
                    ]
                    .into(),
                ),
                ControlContinuation::Unknown,
                ControlContinuation::Unsupported,
                vec![argument(
                    0,
                    CallArgumentExpansion::Direct(ArgumentDomain::PositionalOrKeyword),
                    None,
                )],
                vec![v(5), v(6)],
            ),
            call_site(
                2,
                ExecutionTiming::Unknown,
                CallInvocationMode::Ordinary,
                CallableTargetResolution::Unknown,
                ControlContinuation::Unproven,
                ControlContinuation::ExceededBudget,
                Vec::new(),
                Vec::new(),
            ),
            call_site(
                3,
                ExecutionTiming::GeneratorResume,
                CallInvocationMode::Ordinary,
                CallableTargetResolution::Unsupported,
                ControlContinuation::Absent,
                ControlContinuation::Target(pt(2)),
                Vec::new(),
                Vec::new(),
            ),
            call_site(
                4,
                ExecutionTiming::LaterSameTurn,
                CallInvocationMode::Detached,
                CallableTargetResolution::Unproven(
                    vec![CallableTarget::Local(ProcedureId::new(0))].into(),
                ),
                ControlContinuation::Target(pt(4)),
                ControlContinuation::Target(pt(2)),
                Vec::new(),
                Vec::new(),
            ),
            call_site(
                5,
                ExecutionTiming::CancellationCleanup,
                CallInvocationMode::Ordinary,
                CallableTargetResolution::ExceededBudget(
                    vec![CallableTarget::External(external.clone())].into(),
                ),
                ControlContinuation::ExceededBudget,
                ControlContinuation::Unknown,
                Vec::new(),
                Vec::new(),
            ),
        ];
        for (index, place, depth) in [
            (
                0,
                Some(SemanticPlace::LocalBinding(binding.clone())),
                Some(0),
            ),
            (1, Some(SemanticPlace::MemoryLocation(mem(0))), Some(1)),
            (2, None, Some(0)),
            (3, None, None),
        ] {
            p0.call_sites[index].receiver = Some(v(4));
            p0.call_sites[index].member_selection = Some(Box::new(DeferredMemberSelection {
                member: "selected_member".into(),
                receiver_place: place,
                receiver_pointer_depth: depth,
            }));
        }
        p0.source_mappings = vec![
            SourceMapping {
                id: sm(0),
                locator: outer_procedure.clone(),
                kind: SourceMappingKind::Exact,
                ast_identity: Some(StructuralNodeIdentity::new(content, 7)),
            },
            SourceMapping {
                id: sm(1),
                locator: mapping,
                kind: SourceMappingKind::Enclosing,
                ast_identity: None,
            },
            SourceMapping {
                id: sm(2),
                locator: binding.clone(),
                kind: SourceMappingKind::Synthetic,
                ast_identity: Some(StructuralNodeIdentity::new(content, u32::MAX)),
            },
            SourceMapping {
                id: sm(3),
                locator: locator(&path, &outer, SemanticRole::ProgramPoint, anchor(20, 21, 0)),
                kind: SourceMappingKind::Exact,
                ast_identity: Some(StructuralNodeIdentity::new(content, 8)),
            },
            SourceMapping {
                id: sm(4),
                locator: locator(&path, &outer, SemanticRole::ProgramPoint, anchor(18, 22, 0)),
                kind: SourceMappingKind::Exact,
                ast_identity: Some(StructuralNodeIdentity::new(content, 9)),
            },
        ];
        p0.statement_entries = vec![
            StatementEntrySite {
                source: sm(1),
                evidence: ev(2),
                point: pt(0),
            },
            StatementEntrySite {
                source: sm(2),
                evidence: ev(0),
                point: pt(3),
            },
        ];
        p0.program_point_sources = vec![
            crate::analyzer::semantic::ProgramPointSourceSite {
                source: sm(3),
                evidence: ev(3),
                point: pt(0),
            },
            crate::analyzer::semantic::ProgramPointSourceSite {
                source: sm(4),
                evidence: ev(3),
                point: pt(3),
            },
        ];
        p0.loop_sites = vec![LoopSite {
            source: sm(1),
            evidence: ev(2),
            header: pt(2),
            body: pt(3),
        }];
        p0.evidence_rows = vec![
            Evidence {
                id: ev(0),
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Complete,
                sources: Box::new([]),
            },
            Evidence {
                id: ev(1),
                proof: ProofStatus::Unproven("unproven reason".into()),
                completeness: EvidenceCompleteness::Partial("partial reason".into()),
                sources: vec![sm(0), sm(2)].into(),
            },
            Evidence {
                id: ev(2),
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Partial("partial reason".into()),
                sources: vec![sm(1)].into(),
            },
            Evidence {
                id: ev(3),
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Complete,
                sources: vec![sm(3), sm(4)].into(),
            },
        ];
        let every_impact = SemanticGapImpact::ALL
            .into_iter()
            .fold(SemanticGapImpacts::NONE, SemanticGapImpacts::with);
        let some_impacts = SemanticGapImpacts::single(SemanticGapImpact::ValueFlow)
            .with(SemanticGapImpact::HeapWrite);
        p0.gaps = vec![
            gap(
                0,
                SemanticGapSubject::Procedure,
                SemanticCapability::Procedures,
                SemanticGapImpacts::NONE,
                SemanticGapKind::Ambiguous,
                None,
                SemanticGapDischarge::None,
            ),
            gap(
                1,
                SemanticGapSubject::Point,
                SemanticCapability::SwitchFacts,
                every_impact,
                SemanticGapKind::ExceededBudget,
                Some(SemanticBudgetExceeded::new(
                    SemanticBudgetDimension::OwnedTextBytes,
                    7,
                    usize::try_from(i64::MAX).unwrap(),
                )),
                SemanticGapDischarge::ResidualConversion,
            ),
            gap(
                2,
                SemanticGapSubject::Value(v(0)),
                SemanticCapability::Values,
                some_impacts,
                SemanticGapKind::Unknown,
                None,
                SemanticGapDischarge::CallResolution,
            ),
            gap(
                3,
                SemanticGapSubject::MemoryLocation(mem(3)),
                SemanticCapability::IndexMemory,
                some_impacts,
                SemanticGapKind::Unsupported,
                None,
                SemanticGapDischarge::CanonicalIndexIdentity,
            ),
            gap(
                4,
                SemanticGapSubject::Capture(CaptureId::new(2)),
                SemanticCapability::Captures,
                every_impact,
                SemanticGapKind::Unproven,
                None,
                SemanticGapDischarge::InertDropGlue,
            ),
            gap(
                5,
                SemanticGapSubject::CallSite(call(1)),
                SemanticCapability::Calls,
                some_impacts,
                SemanticGapKind::Ambiguous,
                None,
                SemanticGapDischarge::None,
            ),
            gap(
                6,
                SemanticGapSubject::CallContinuation {
                    call_site: call(0),
                    kind: CallContinuationKind::Exceptional,
                },
                SemanticCapability::ExceptionalCallContinuation,
                some_impacts,
                SemanticGapKind::Unknown,
                None,
                SemanticGapDischarge::None,
            ),
            gap(
                7,
                SemanticGapSubject::AsyncContinuation {
                    suspend: pt(3),
                    kind: AsyncResumeKind::Exceptional,
                },
                SemanticCapability::AsyncSuspendResume,
                some_impacts,
                SemanticGapKind::Unknown,
                None,
                SemanticGapDischarge::None,
            ),
        ];
        p0.footprint_coverage.classes[(FootprintClass::CallTarget.code() - 1) as usize] =
            FootprintDisposition::Represented;
        p0.footprint_coverage
            .call_target_obligations
            .push(CallTargetObligation {
                call: call(1),
                gap: SemanticGapId::new(5),
                impacts: some_impacts,
            });
        p0.call_control_coverage
            .call_target_obligations
            .push(CallTargetObligation {
                call: call(1),
                gap: SemanticGapId::new(5),
                impacts: some_impacts,
            });
        p0.blocks = vec![
            BasicBlock {
                id: BlockId::new(0),
                points: vec![pt(0), pt(1)].into(),
                source: sm(1),
                evidence: ev(2),
            },
            BasicBlock {
                id: BlockId::new(1),
                points: vec![pt(2), pt(3), pt(4)].into(),
                source: sm(2),
                evidence: ev(0),
            },
            BasicBlock {
                id: BlockId::new(2),
                points: Box::new([]),
                source: sm(1),
                evidence: ev(2),
            },
        ];
        let digest_a = StableDigest::sha256("conversion");
        let digest_b = StableDigest::sha256("adaptation");
        let point_0 = vec![
            event(SemanticEffect::Entry),
            event(SemanticEffect::Assignment {
                target: v(0),
                value: v(1),
            }),
            event(SemanticEffect::AggregateInitializer {
                aggregate: v(0),
                selector: field.clone(),
                value: v(1),
            }),
            flow(transfer(TransferKind::Copy, TransferOperation::None), 1, 0),
            flow(
                transfer(
                    TransferKind::AggregateCopy,
                    TransferOperation::CallSite(call(1)),
                ),
                2,
                0,
            ),
            flow(
                transfer(
                    TransferKind::Move {
                        invalidation: MoveInvalidation::Invalidated,
                    },
                    TransferOperation::CallArgumentConversion(digest_a),
                ),
                3,
                0,
            ),
            flow(
                transfer(
                    TransferKind::Move {
                        invalidation: MoveInvalidation::Unknown,
                    },
                    TransferOperation::ValueCarrierAdaptation(digest_b),
                ),
                4,
                0,
            ),
            flow(
                transfer(
                    TransferKind::Conversion {
                        preservation: ValuePreservation::Identity,
                    },
                    TransferOperation::Unknown,
                ),
                5,
                0,
            ),
            flow(
                transfer(
                    TransferKind::Conversion {
                        preservation: ValuePreservation::Preserving,
                    },
                    TransferOperation::None,
                ),
                6,
                0,
            ),
            flow(
                transfer(
                    TransferKind::Conversion {
                        preservation: ValuePreservation::Changing,
                    },
                    TransferOperation::None,
                ),
                7,
                0,
            ),
            flow(
                transfer(TransferKind::Boxing, TransferOperation::None),
                8,
                0,
            ),
            flow(
                transfer(TransferKind::Unboxing, TransferOperation::None),
                9,
                0,
            ),
            flow(
                ValueFlowKind::BackingStore {
                    offset: BackingStoreOffset::Zero,
                },
                10,
                0,
            ),
            flow(
                ValueFlowKind::BackingStore {
                    offset: BackingStoreOffset::Constant(u128::MAX),
                },
                11,
                0,
            ),
            flow(
                ValueFlowKind::BackingStore {
                    offset: BackingStoreOffset::Value(v(10)),
                },
                12,
                0,
            ),
            flow(
                ValueFlowKind::IntegerOffset {
                    offset: SignedIntegerMagnitude::new(true, 5),
                },
                13,
                0,
            ),
            flow(
                ValueFlowKind::IntegerOffset {
                    offset: SignedIntegerMagnitude::new(false, u128::MAX),
                },
                14,
                0,
            ),
            flow(
                ValueFlowKind::BackingStoreAlternative {
                    offset: BackingStoreOffset::Constant(3),
                    allocation: alloc(1),
                },
                15,
                0,
            ),
            flow(
                ValueFlowKind::BackingStoreAlternative {
                    offset: BackingStoreOffset::Value(v(11)),
                    allocation: alloc(2),
                },
                16,
                0,
            ),
            flow(ValueFlowKind::IndexedReturn { ordinal: 2 }, 17, 5),
            flow(ValueFlowKind::Local, 0, 6),
            flow(ValueFlowKind::AddressOf, 0, 6),
            flow(ValueFlowKind::MemoryLoad { location: mem(5) }, 7, 6),
            flow(ValueFlowKind::Parameter, 1, 6),
            flow(ValueFlowKind::Receiver, 4, 6),
            flow(ValueFlowKind::Return, 6, 5),
            flow(ValueFlowKind::ReferenceBoxing, 6, 7),
            flow(ValueFlowKind::ReferenceUnboxing, 7, 6),
            flow(ValueFlowKind::LanguageDefined, 18, 6),
        ];
        let point_1 = vec![
            event(SemanticEffect::ValueUse {
                kind: ValueUseKind::Dereference,
                value: v(7),
            }),
            event(SemanticEffect::ValueUse {
                kind: ValueUseKind::Unbind,
                value: v(0),
            }),
            event(SemanticEffect::Allocation {
                allocation: alloc(0),
            }),
            event(SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Field,
                location: mem(0),
                result: v(6),
            }),
            event(SemanticEffect::MemoryStore {
                kind: MemoryAccessKind::Property,
                location: mem(1),
                value: v(1),
            }),
            event(SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Static,
                location: mem(2),
                result: v(6),
            }),
            event(SemanticEffect::MemoryStore {
                kind: MemoryAccessKind::Index,
                location: mem(3),
                value: v(2),
            }),
            event(SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Dereference,
                location: mem(5),
                result: v(6),
            }),
            event(SemanticEffect::MemoryStore {
                kind: MemoryAccessKind::LexicalCell,
                location: mem(6),
                value: v(3),
            }),
            event(SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Capture,
                location: mem(7),
                result: v(6),
            }),
            event(SemanticEffect::Synchronization {
                operation: SynchronizationOperation::ChannelSend,
                subject: v(16),
                payload: Some(SynchronizationPayload::Send {
                    value: v(1),
                    copy: SynchronizationPayloadCopy::Unknown,
                }),
            }),
            event(SemanticEffect::Synchronization {
                operation: SynchronizationOperation::ChannelSend,
                subject: v(16),
                payload: Some(SynchronizationPayload::Send {
                    value: v(2),
                    copy: SynchronizationPayloadCopy::Reference,
                }),
            }),
            event(SemanticEffect::Synchronization {
                operation: SynchronizationOperation::ChannelSend,
                subject: v(16),
                payload: Some(SynchronizationPayload::Send {
                    value: v(3),
                    copy: SynchronizationPayloadCopy::BackingStore {
                        identity: IndexedLocationIdentity::Element,
                    },
                }),
            }),
            event(SemanticEffect::Synchronization {
                operation: SynchronizationOperation::ChannelReceive,
                subject: v(16),
                payload: Some(SynchronizationPayload::Receive { result: v(6) }),
            }),
            event(SemanticEffect::Synchronization {
                operation: SynchronizationOperation::ChannelClose,
                subject: v(16),
                payload: None,
            }),
        ];
        let point_2 = vec![
            event(SemanticEffect::CallableCreation {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::Lambda,
                    CallableTargetResolution::Proven(CallableTarget::Local(ProcedureId::new(1))),
                    None,
                    Some(alloc(4)),
                ),
            }),
            event(SemanticEffect::CallableReference {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::Function,
                    CallableTargetResolution::Unknown,
                    None,
                    None,
                ),
            }),
            event(SemanticEffect::CallableReference {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::BoundMethod,
                    CallableTargetResolution::Ambiguous(
                        vec![
                            CallableTarget::External(external.clone()),
                            artifact_target(),
                        ]
                        .into(),
                    ),
                    Some(v(4)),
                    None,
                ),
            }),
            event(SemanticEffect::CallableReference {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::UnboundMethod,
                    CallableTargetResolution::Unsupported,
                    None,
                    None,
                ),
            }),
            event(SemanticEffect::CallableReference {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::ModuleQualified { qualifier: v(13) },
                    CallableTargetResolution::Unproven(
                        vec![CallableTarget::Unmaterialized(closure_procedure.clone())].into(),
                    ),
                    None,
                    None,
                ),
            }),
            event(SemanticEffect::CallableReference {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::TypeQualifiedMethod { qualifier: v(14) },
                    CallableTargetResolution::ExceededBudget(
                        vec![CallableTarget::Local(ProcedureId::new(0))].into(),
                    ),
                    Some(v(0)),
                    Some(alloc(5)),
                ),
            }),
            event(SemanticEffect::CallableCreation {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::StaticMethod,
                    CallableTargetResolution::Unknown,
                    None,
                    None,
                ),
            }),
            event(SemanticEffect::CallableCreation {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::Constructor,
                    CallableTargetResolution::Unknown,
                    None,
                    None,
                ),
            }),
        ];
        let point_3 = vec![
            event(SemanticEffect::CaptureBind {
                capture: CaptureId::new(0),
            }),
            event(SemanticEffect::Invoke { call_site: call(0) }),
            event(SemanticEffect::CallContinuation {
                call_site: call(0),
                kind: CallContinuationKind::Normal,
            }),
            event(SemanticEffect::CallContinuation {
                call_site: call(1),
                kind: CallContinuationKind::Exceptional,
            }),
            event(SemanticEffect::AsyncSuspend {
                awaited: Some(v(17)),
                normal_resume: ControlContinuation::Target(pt(4)),
                exceptional_resume: ControlContinuation::Absent,
            }),
            event(SemanticEffect::AsyncSuspend {
                awaited: None,
                normal_resume: ControlContinuation::Unknown,
                exceptional_resume: ControlContinuation::Unsupported,
            }),
            event(SemanticEffect::AsyncSuspend {
                awaited: None,
                normal_resume: ControlContinuation::Unproven,
                exceptional_resume: ControlContinuation::ExceededBudget,
            }),
            event(SemanticEffect::AsyncResume {
                suspend: pt(3),
                kind: AsyncResumeKind::Normal,
                result: Some(v(17)),
            }),
            event(SemanticEffect::AsyncResume {
                suspend: pt(2),
                kind: AsyncResumeKind::Exceptional,
                result: None,
            }),
            event(SemanticEffect::Gap {
                gap: SemanticGapId::new(3),
            }),
            event(SemanticEffect::ProcedureReturn { value: Some(v(5)) }),
            event(SemanticEffect::ProcedureReturn { value: None }),
            event(SemanticEffect::Throw { value: Some(v(15)) }),
            event(SemanticEffect::Throw { value: None }),
            event(SemanticEffect::NormalExit),
            event(SemanticEffect::ExceptionalExit),
        ];
        p0.points = [point_0, point_1, point_2, point_3, Vec::new()]
            .into_iter()
            .enumerate()
            .map(|(index, events)| {
                let index = u32::try_from(index).unwrap();
                ProgramPoint {
                    id: pt(index),
                    block: BlockId::new(u32::from(index >= 2)),
                    events: events.into(),
                    source: sm(index % 3),
                    evidence: ev(2),
                }
            })
            .collect();
        p0.control_edges = [
            (0, 1, ControlEdgeKind::Normal),
            (1, 2, ControlEdgeKind::ConditionalTrue),
            (1, 3, ControlEdgeKind::ConditionalFalse),
            (1, 4, ControlEdgeKind::SwitchCase),
            (3, 2, ControlEdgeKind::LoopBack),
            (3, 4, ControlEdgeKind::Exceptional),
            (3, 4, ControlEdgeKind::Cleanup),
            (2, 3, ControlEdgeKind::AsyncNormal),
            (2, 4, ControlEdgeKind::AsyncExceptional),
        ]
        .into_iter()
        .map(|(source, target, kind)| ControlEdge {
            source_point: pt(source),
            target_point: pt(target),
            kind,
            source: sm(1),
            evidence: ev(2),
        })
        .collect();
        p0.guard_facts = vec![
            guard(
                0,
                Some(v(0)),
                GuardPredicate::ConstantBoolean { value: true },
                Some(arm(2, ControlEdgeKind::ConditionalTrue)),
                Some(arm(3, ControlEdgeKind::ConditionalFalse)),
            ),
            guard(
                1,
                None,
                GuardPredicate::NullComparison {
                    null_on_true: false,
                },
                None,
                None,
            ),
            guard(
                2,
                Some(v(0)),
                GuardPredicate::ConstantEquality {
                    negated: true,
                    constant: v(8),
                },
                Some(arm(2, ControlEdgeKind::ConditionalTrue)),
                None,
            ),
            guard(
                3,
                Some(v(10)),
                GuardPredicate::OrderedIntegerComparison {
                    relation: IntegerComparison::GreaterThanOrEqual,
                    constant: v(10),
                },
                None,
                Some(arm(3, ControlEdgeKind::ConditionalFalse)),
            ),
            guard(
                4,
                Some(v(12)),
                GuardPredicate::OrderedFloatComparison {
                    relation: IntegerComparison::LessThan,
                    constant: v(12),
                },
                None,
                None,
            ),
            guard(
                5,
                Some(v(12)),
                GuardPredicate::NanComparison { nan_on_true: true },
                None,
                None,
            ),
            guard(
                6,
                Some(v(0)),
                GuardPredicate::InstanceOf {
                    value: v(0),
                    classes: v(13),
                },
                None,
                None,
            ),
            guard(
                7,
                Some(v(0)),
                GuardPredicate::ExactClass {
                    value: v(0),
                    classes: v(13),
                    exact_on_true: false,
                },
                None,
                None,
            ),
            guard(
                8,
                Some(v(0)),
                GuardPredicate::HasMember {
                    value: v(0),
                    member: v(14),
                },
                None,
                None,
            ),
            guard(
                9,
                Some(v(9)),
                GuardPredicate::Truthy { value: v(9) },
                None,
                None,
            ),
            // The high bit is set, so the stored INTEGER is negative.
            guard(
                10,
                None,
                GuardPredicate::Opaque {
                    digest: GuardConditionDigest::from_bits(u64::MAX - 1),
                },
                None,
                None,
            ),
            guard(
                11,
                None,
                GuardPredicate::ValueEquality {
                    left: v(0),
                    right: v(8),
                    negated: true,
                },
                Some(arm(2, ControlEdgeKind::ConditionalTrue)),
                Some(arm(3, ControlEdgeKind::ConditionalFalse)),
            ),
            guard(
                12,
                None,
                GuardPredicate::ValueOrdering {
                    left: v(0),
                    right: v(10),
                    relation: IntegerComparison::GreaterThan,
                },
                Some(arm(2, ControlEdgeKind::ConditionalTrue)),
                Some(arm(3, ControlEdgeKind::ConditionalFalse)),
            ),
        ];
        let switch_edge = |source: u32, target: u32, kind| SwitchEdgeParts {
            source_point: pt(source),
            arm: arm(target, kind),
        };
        p0.switch_facts = vec![
            SwitchFactParts {
                id: SwitchFactId::new(0),
                kind: SwitchFactKind::Expression,
                point: pt(1),
                selector: Some(v(0)),
                selector_domain: SwitchSelectorDomain::Open,
                cases: vec![
                    SwitchCaseFactParts {
                        value: v(10),
                        edge: switch_edge(1, 2, ControlEdgeKind::SwitchCase),
                    },
                    SwitchCaseFactParts {
                        value: v(11),
                        edge: switch_edge(1, 3, ControlEdgeKind::SwitchCase),
                    },
                ],
                default_edge: Some(switch_edge(1, 4, ControlEdgeKind::Normal)),
                default_present: true,
                source: sm(1),
                evidence: ev(2),
            },
            SwitchFactParts {
                id: SwitchFactId::new(1),
                kind: SwitchFactKind::Expressionless,
                point: pt(2),
                selector: None,
                selector_domain: SwitchSelectorDomain::Boolean,
                cases: Vec::new(),
                default_edge: None,
                default_present: false,
                source: sm(1),
                evidence: ev(2),
            },
            SwitchFactParts {
                id: SwitchFactId::new(2),
                kind: SwitchFactKind::Type,
                point: pt(3),
                selector: Some(v(4)),
                selector_domain: SwitchSelectorDomain::Open,
                cases: vec![SwitchCaseFactParts {
                    value: v(13),
                    edge: switch_edge(3, 4, ControlEdgeKind::SwitchCase),
                }],
                default_edge: None,
                default_present: true,
                source: sm(2),
                evidence: ev(0),
            },
        ];
        let local = SemanticPlace::LocalBinding(binding.clone());
        p0.drops = vec![
            DropFact {
                place: local.clone(),
                point: pt(4),
                behavior: DropBehavior::Trivial,
                source: sm(1),
                evidence: ev(2),
            },
            DropFact {
                place: SemanticPlace::MemoryLocation(mem(0)),
                point: pt(4),
                behavior: DropBehavior::Destructor(CallableTargetResolution::Proven(
                    CallableTarget::Local(ProcedureId::new(1)),
                )),
                source: sm(1),
                evidence: ev(2),
            },
            DropFact {
                place: SemanticPlace::MemoryLocation(mem(1)),
                point: pt(3),
                behavior: DropBehavior::Destructor(CallableTargetResolution::Unknown),
                source: sm(1),
                evidence: ev(2),
            },
            DropFact {
                place: local.clone(),
                point: pt(4),
                behavior: DropBehavior::Destructor(CallableTargetResolution::Ambiguous(
                    vec![
                        CallableTarget::External(external.clone()),
                        CallableTarget::Local(ProcedureId::new(0)),
                    ]
                    .into(),
                )),
                source: sm(1),
                evidence: ev(2),
            },
        ];
        p0.move_outs = [
            (local.clone(), MoveOutState::Uninitialized),
            (
                SemanticPlace::MemoryLocation(mem(2)),
                MoveOutState::PartiallyInitialized,
            ),
            (local.clone(), MoveOutState::Unknown),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (place, state_after))| {
            let index = u32::try_from(index).unwrap();
            MoveOutFact {
                place,
                point: pt(index + 1),
                source_value: v(index),
                target_value: v(index + 5),
                state_after,
                source: sm(1),
                evidence: ev(2),
            }
        })
        .collect();
        p0.scope_ends = vec![
            ScopeEndFact {
                place: local.clone(),
                at: ScopeEndAt::Point(pt(4)),
                source: sm(1),
                evidence: ev(2),
            },
            ScopeEndFact {
                place: SemanticPlace::MemoryLocation(mem(6)),
                at: ScopeEndAt::Edge {
                    source_point: pt(3),
                    target_point: pt(4),
                    kind: ControlEdgeKind::Cleanup,
                },
                source: sm(2),
                evidence: ev(0),
            },
        ];
        p0.pointer_origins = vec![
            PointerOrigin {
                id: PointerOriginId::new(0),
                point: pt(1),
                kind: PointerOriginKind::StackPlace {
                    place: local.clone(),
                },
                byte_extent: Some(u128::MAX),
                source: sm(1),
                evidence: ev(2),
            },
            PointerOrigin {
                id: PointerOriginId::new(1),
                point: pt(1),
                kind: PointerOriginKind::StackPlace {
                    place: SemanticPlace::MemoryLocation(mem(3)),
                },
                byte_extent: None,
                source: sm(1),
                evidence: ev(2),
            },
            PointerOrigin {
                id: PointerOriginId::new(2),
                point: pt(2),
                kind: PointerOriginKind::Allocation {
                    allocation: alloc(0),
                },
                byte_extent: Some(16),
                source: sm(1),
                evidence: ev(2),
            },
        ];
        p0.pointer_aliases = [
            (
                0,
                PointerByteOffset::Exact(i128::MIN),
                PointerRelationStrength::Must,
            ),
            (
                1,
                PointerByteOffset::Value(v(10)),
                PointerRelationStrength::May,
            ),
            (
                2,
                PointerByteOffset::Range {
                    minimum: -5,
                    maximum: i128::MAX,
                },
                PointerRelationStrength::Must,
            ),
            (0, PointerByteOffset::Unknown, PointerRelationStrength::May),
        ]
        .into_iter()
        .map(|(origin, byte_offset, strength)| PointerAlias {
            point: pt(2),
            pointer: v(7),
            origin: PointerOriginId::new(origin),
            byte_offset,
            strength,
            source: sm(1),
            evidence: ev(2),
        })
        .collect();
        p0.pointer_accesses = [
            (
                PointerAccessKind::Read,
                PointerAccessWidth::Exact(u128::MAX),
            ),
            (
                PointerAccessKind::Write,
                PointerAccessWidth::ValueTimes {
                    value: v(10),
                    multiplier: 8,
                },
            ),
            (PointerAccessKind::ReadWrite, PointerAccessWidth::Unknown),
        ]
        .into_iter()
        .map(|(kind, width)| PointerAccess {
            point: pt(2),
            pointer: v(7),
            kind,
            width,
            source: sm(1),
            evidence: ev(2),
        })
        .collect();
        p0.pointer_invalidations = [
            (
                PointerInvalidationTarget::Pointer(v(7)),
                PointerInvalidationCause::Deallocated,
                PointerRelationStrength::Must,
            ),
            (
                PointerInvalidationTarget::Origin(PointerOriginId::new(1)),
                PointerInvalidationCause::OwnerDropped,
                PointerRelationStrength::May,
            ),
            (
                PointerInvalidationTarget::Origin(PointerOriginId::new(2)),
                PointerInvalidationCause::OwnershipTransferred,
                PointerRelationStrength::Must,
            ),
            (
                PointerInvalidationTarget::Pointer(v(8)),
                PointerInvalidationCause::PossibleReallocation,
                PointerRelationStrength::May,
            ),
        ]
        .into_iter()
        .map(|(target, cause, strength)| PointerInvalidation {
            point: pt(3),
            target,
            cause,
            strength,
            source: sm(1),
            evidence: ev(2),
        })
        .collect();
        p0.incomplete_facts = [
            (
                SemanticIncompleteSubject::Procedure,
                SemanticIncompleteReason::Lifecycle(
                    LifecycleIncompleteReason::UnsupportedMacroExpansion,
                ),
            ),
            (
                SemanticIncompleteSubject::Place(local.clone()),
                SemanticIncompleteReason::Lifecycle(
                    LifecycleIncompleteReason::AsyncCancellationState,
                ),
            ),
            (
                SemanticIncompleteSubject::Place(SemanticPlace::MemoryLocation(mem(5))),
                SemanticIncompleteReason::Pointer(PointerIncompleteReason::RawPointerType),
            ),
            (
                SemanticIncompleteSubject::Value(v(7)),
                SemanticIncompleteReason::Pointer(PointerIncompleteReason::OffsetOverflow),
            ),
            (
                SemanticIncompleteSubject::PointerOrigin(PointerOriginId::new(2)),
                SemanticIncompleteReason::Pointer(PointerIncompleteReason::AmbiguousAlias),
            ),
        ]
        .into_iter()
        .map(|(subject, reason)| SemanticIncompleteFact {
            point: pt(2),
            subject,
            reason,
            source: sm(1),
            evidence: ev(2),
        })
        .collect();
        p0.receiver_type_facts = vec![
            CallReceiverTypeFact {
                call_site: call(0),
                receiver_type: vec!["std".into(), "vec".into(), "Vec".into()].into(),
                member: "push".into(),
            },
            CallReceiverTypeFact {
                call_site: call(1),
                receiver_type: Box::new([]),
                member: "len".into(),
            },
        ];
        p0.guarded_pattern_projections = vec![GuardedPatternProjection {
            ordinal: 0,
            point: pt(2),
            whole_value: v(1),
            binder: v(0),
            pattern_source: sm(4),
            binder_source: sm(3),
            gap: None,
            declared_path_len: 2,
            path: vec![
                PatternProjectionStep::Tuple(0),
                PatternProjectionStep::Named("payload".into()),
            ]
            .into_boxed_slice(),
            status: PatternProjectionStatus::Unevaluated,
        }];
        p0.go_predeclared_builtin_assumptions = vec![
            GoPredeclaredBuiltin::Len,
            GoPredeclaredBuiltin::Append,
            GoPredeclaredBuiltin::Len,
        ];

        // The closure reuses procedure 0's keys: target group 0, event
        // (point 0, ordinal 3) with a transfer side row, and value ids.
        let mut p1 = ProcedureSemanticsParts::new(
            ProcedureId::new(1),
            closure_procedure.clone(),
            ProcedureKind::Closure,
            sm(0),
            ev(0),
        );
        p1.lexical_parent = Some(ProcedureId::new(0));
        p1.properties = ProcedureProperties {
            is_async: false,
            is_generator: true,
            is_static: false,
            is_synthetic: true,
            ..ProcedureProperties::default()
        };
        p1.values = vec![
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: v(0),
                kind: SemanticValueKind::Local,
                source: sm(0),
                evidence: ev(0),
            },
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: v(1),
                kind: SemanticValueKind::Temporary,
                source: sm(0),
                evidence: ev(0),
            },
        ];
        p1.memory_locations = vec![
            MemoryLocation {
                id: mem(0),
                kind: MemoryLocationKind::Capture {
                    lexical_parent: ProcedureId::new(0),
                    binding: Some(v(0)),
                },
                value_copy: MemoryValueCopy::Value,
                source: sm(0),
                evidence: ev(0),
            },
            MemoryLocation {
                id: mem(1),
                kind: MemoryLocationKind::Capture {
                    lexical_parent: ProcedureId::new(0),
                    binding: None,
                },
                value_copy: MemoryValueCopy::Unknown,
                source: sm(0),
                evidence: ev(0),
            },
        ];
        p1.call_sites = vec![SemanticCallSite {
            id: call(0),
            point: pt(0),
            invocation_mode: CallInvocationMode::Ordinary,
            execution_timing: ExecutionTiming::SameInvocation,
            callee: v(1),
            receiver: None,
            member_selection: None,
            arguments: vec![argument(
                0,
                CallArgumentExpansion::Direct(ArgumentDomain::Positional),
                None,
            )]
            .into(),
            normal_results: Box::new([]),
            result: Some(v(1)),
            thrown: None,
            declared_targets: CallableTargetResolution::Proven(CallableTarget::External(
                external.clone(),
            )),
            target_evidence: ev(0),
            normal_continuation: ControlContinuation::Target(pt(0)),
            exceptional_continuation: ControlContinuation::Absent,
            source: sm(0),
            evidence: ev(0),
        }];
        p1.source_mappings = vec![SourceMapping {
            id: sm(0),
            locator: closure_procedure.clone(),
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        }];
        p1.evidence_rows = vec![Evidence {
            id: ev(0),
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            sources: vec![sm(0)].into(),
        }];
        p1.blocks = vec![BasicBlock {
            id: BlockId::new(0),
            points: vec![pt(0)].into(),
            source: sm(0),
            evidence: ev(0),
        }];
        p1.points = vec![ProgramPoint {
            id: pt(0),
            block: BlockId::new(0),
            events: vec![
                SemanticEvent::new(SemanticEffect::Entry, sm(0), ev(0)),
                SemanticEvent::new(SemanticEffect::Invoke { call_site: call(0) }, sm(0), ev(0)),
                SemanticEvent::new(
                    SemanticEffect::CallableCreation {
                        result: v(1),
                        callable: callable(
                            CallableReferenceKind::Lambda,
                            CallableTargetResolution::Unproven(
                                vec![CallableTarget::Local(ProcedureId::new(0))].into(),
                            ),
                            None,
                            None,
                        ),
                    },
                    sm(0),
                    ev(0),
                ),
                SemanticEvent::new(
                    SemanticEffect::ValueFlow {
                        kind: transfer(TransferKind::Boxing, TransferOperation::CallSite(call(0))),
                        source: v(1),
                        target: v(0),
                    },
                    sm(0),
                    ev(0),
                ),
                SemanticEvent::new(SemanticEffect::NormalExit, sm(0), ev(0)),
            ]
            .into(),
            source: sm(0),
            evidence: ev(0),
        }];
        p1.go_predeclared_builtin_assumptions = vec![GoPredeclaredBuiltin::Cap];

        let mut p2 = ProcedureSemanticsParts::new(
            ProcedureId::new(2),
            locator(&path, &outer, SemanticRole::Procedure, anchor(300, 310, 0)),
            ProcedureKind::Operator,
            sm(3),
            ev(4),
        );
        p2.properties = ProcedureProperties {
            is_static: true,
            invocation: ProcedureInvocationKind::Deferred,
            ..ProcedureProperties::default()
        };
        let mut p3 = ProcedureSemanticsParts::new(
            ProcedureId::new(3),
            locator(
                &path,
                &closure,
                SemanticRole::Procedure,
                anchor(320, 330, 1),
            ),
            ProcedureKind::Accessor,
            sm(0),
            ev(0),
        );
        p3.lexical_parent = Some(ProcedureId::new(2));
        let p4 = ProcedureSemanticsParts::new(
            ProcedureId::new(4),
            locator(&path, &outer, SemanticRole::Procedure, anchor(340, 350, 0)),
            ProcedureKind::Method,
            sm(0),
            ev(0),
        );

        let receiver = PartialFlowPort::Receiver;
        let parameter = PartialFlowPort::Parameter { ordinal: 0 };
        let flows_0 = ProcedurePartialFlows::new(
            PartialFlowOutcome::Complete,
            Some("unknown".to_owned()),
            vec![
                receiver.clone(),
                parameter.clone(),
                PartialFlowPort::NormalReturn,
                PartialFlowPort::IndexedNormalReturn { ordinal: 1 },
                PartialFlowPort::ExceptionalReturn,
                PartialFlowPort::CallReceiver { call: call(0) },
                PartialFlowPort::CallArgument {
                    call: call(0),
                    ordinal: 2,
                },
                PartialFlowPort::CallResult {
                    call: call(0),
                    ordinal: None,
                },
                PartialFlowPort::CallResult {
                    call: call(1),
                    ordinal: Some(1),
                },
                PartialFlowPort::CallThrown { call: call(0) },
                PartialFlowPort::Capture { slot: mem(7) },
                PartialFlowPort::Heap {
                    root: Box::new(receiver),
                    selectors: vec![
                        HeapSelector::Field(field.clone()),
                        HeapSelector::Property("key".into()),
                        HeapSelector::ConstantIndex("3".into()),
                        HeapSelector::ExactIndex(v(10)),
                        HeapSelector::AnyIndex,
                    ]
                    .into(),
                    tail: AccessPathTail::Summary,
                },
                PartialFlowPort::Heap {
                    root: Box::new(parameter),
                    selectors: Box::new([]),
                    tail: AccessPathTail::Exact,
                },
                PartialFlowPort::Heap {
                    root: Box::new(PartialFlowPort::NormalReturn),
                    selectors: vec![HeapSelector::Field(field.clone())].into(),
                    tail: AccessPathTail::Exact,
                },
                PartialFlowPort::Heap {
                    root: Box::new(PartialFlowPort::IndexedNormalReturn { ordinal: 1 }),
                    selectors: vec![HeapSelector::AnyIndex].into(),
                    tail: AccessPathTail::Summary,
                },
                PartialFlowPort::CaptureOut {
                    target: ProcedureId::new(1),
                    destination: mem(0),
                },
            ],
            vec![
                PartialFlow {
                    from: PortId::new(0),
                    to: PortId::new(2),
                    uncertain: false,
                    crossed: vec![Box::<[CallSiteId]>::default()].into(),
                },
                PartialFlow {
                    from: PortId::new(11),
                    to: PortId::new(7),
                    uncertain: true,
                    crossed: vec![
                        vec![call(0)].into_boxed_slice(),
                        vec![call(1), call(2)].into_boxed_slice(),
                    ]
                    .into(),
                },
                PartialFlow {
                    from: PortId::new(12),
                    to: PortId::new(13),
                    uncertain: false,
                    crossed: vec![vec![call(0)].into_boxed_slice()].into(),
                },
            ],
            true,
            true,
            vec![
                crate::analyzer::semantic::GapKey::Gap(SemanticGapId::new(1)),
                crate::analyzer::semantic::GapKey::Gap(SemanticGapId::new(3)),
            ],
        );
        // A second procedure with ports, so a read of one procedure's ports
        // or flows that also took another's would be seen.
        let flows_1 = ProcedurePartialFlows::new(
            PartialFlowOutcome::Complete,
            None,
            vec![
                PartialFlowPort::Parameter { ordinal: 0 },
                PartialFlowPort::CallArgument {
                    call: call(0),
                    ordinal: 0,
                },
            ],
            vec![PartialFlow {
                from: PortId::new(0),
                to: PortId::new(1),
                uncertain: false,
                crossed: vec![Box::<[CallSiteId]>::default()].into(),
            }],
            false,
            true,
            Vec::new(),
        );
        let empty_flows = |outcome, detail: Option<&str>| {
            ProcedurePartialFlows::new(
                outcome,
                detail.map(str::to_owned),
                Vec::new(),
                Vec::new(),
                false,
                false,
                Vec::new(),
            )
        };
        // Compact schema boundary fixture: two nodes, independently evidenced
        // incompleteness, owner invalidation, and an interned action selection.
        {
            use crate::analyzer::semantic::cfg::{
                CleanupRegionId, CompletionKind, ScopeCleanupAction,
            };
            use crate::analyzer::semantic::{
                CleanupActionEntry, CleanupActionIncomplete, CleanupAnchor, CleanupAnchorPurpose,
                CleanupChainBuilder, CleanupChainNode, CleanupOwnerEntry, CleanupOwnerInvalidation,
                CleanupOwnerLifecycle, CleanupSegment, LifecycleIncompleteReason,
                PointerInvalidationCause, PointerInvalidationTarget, PointerRelationStrength,
            };
            let drop = &p0.drops[0];
            let mut chains = CleanupChainBuilder::default();
            let root = chains.intern(CleanupChainNode {
                parent: None,
                region: Some(CleanupRegionId::new(0)),
                actions: vec![CleanupActionEntry {
                    action: ScopeCleanupAction::Drop {
                        place: drop.place.clone(),
                        behavior: drop.behavior.clone(),
                        source: drop.source,
                        evidence: drop.evidence,
                    },
                    incomplete: Some(CleanupActionIncomplete {
                        reason: LifecycleIncompleteReason::MissingType,
                        evidence: p0.evidence_rows[1].id,
                    }),
                }]
                .into_boxed_slice(),
                owners: vec![CleanupOwnerEntry {
                    value: p0.values[0].id,
                    place: drop.place.clone(),
                    lifecycle: CleanupOwnerLifecycle::ScopeEnd,
                    invalidation: Some(CleanupOwnerInvalidation {
                        target: PointerInvalidationTarget::Pointer(p0.values[0].id),
                        cause: PointerInvalidationCause::OwnerDropped,
                        strength: PointerRelationStrength::Must,
                    }),
                    source: drop.source,
                    evidence: drop.evidence,
                }]
                .into_boxed_slice(),
            });
            let head = chains.intern(CleanupChainNode {
                parent: Some(root),
                region: Some(CleanupRegionId::new(1)),
                actions: vec![CleanupActionEntry {
                    action: ScopeCleanupAction::ScopeEnd {
                        place: drop.place.clone(),
                        source: drop.source,
                        evidence: drop.evidence,
                    },
                    incomplete: None,
                }]
                .into_boxed_slice(),
                owners: Box::default(),
            });
            let projection = chains.intern_projection(vec![chains.action_cursor(root, 0)]);
            chains.append_anchor(CleanupAnchor {
                point: drop.point,
                segment: CleanupSegment {
                    head: Some(head),
                    stop: None,
                },
                destination: drop.point,
                destination_kind: CompletionKind::Return,
                edge_kind: ControlEdgeKind::Cleanup,
                purpose: CleanupAnchorPurpose::Completion,
                projection: Some(projection),
                drop_offset: 0,
                scope_end_offset: 0,
                incomplete_offset: 0,
                pointer_invalidation_offset: 0,
            });
            p0.cleanup_chains = chains
                .finish(&brokk_bifrost_core::cancellation::CancellationToken::default())
                .expect("valid cleanup chains");
            for segment in [
                CleanupSegment {
                    head: Some(head),
                    stop: None,
                },
                CleanupSegment {
                    head: Some(head),
                    stop: Some(root),
                },
                CleanupSegment {
                    head: None,
                    stop: None,
                },
            ] {
                let mut gap = p0.gaps[0].clone();
                gap.id = SemanticGapId::new(p0.gaps.len() as u32);
                gap.subject = SemanticGapSubject::CleanupOwners(segment);
                p0.gaps.push(gap);
            }
        }
        // Keep the older discharge variants covered as well as the new one.
        p0.gaps.push(gap(
            u32::try_from(p0.gaps.len()).unwrap(),
            SemanticGapSubject::Procedure,
            SemanticCapability::Captures,
            SemanticGapImpacts::NONE,
            SemanticGapKind::Unknown,
            None,
            SemanticGapDischarge::CreatingRealizationBindsCaptures,
        ));
        Fixture {
            scope,
            parts: vec![p0, p1, p2, p3, p4],
            flows: vec![
                flows_0,
                flows_1,
                empty_flows(PartialFlowOutcome::Error, Some("projection failed")),
                empty_flows(PartialFlowOutcome::Truncated, None),
                empty_flows(PartialFlowOutcome::ExceededBudget, None),
            ],
        }
    }

    /// The fixture's parts as the decoder must return them: every Go builtin
    /// assumption of the blob, sorted and without duplicates, on procedure 0.
    pub(super) fn expected_decoded_parts(fixture: &Fixture) -> Vec<ProcedureSemanticsParts> {
        let mut parts = fixture.parts.clone();
        for procedure in &mut parts {
            procedure.go_predeclared_builtin_assumptions.clear();
            procedure.footprint_coverage = ProcedureFootprintCoverage::unclassified();
            procedure.call_control_coverage = Default::default();
        }
        parts[0].go_predeclared_builtin_assumptions = vec![
            GoPredeclaredBuiltin::Append,
            GoPredeclaredBuiltin::Cap,
            GoPredeclaredBuiltin::Len,
        ];
        parts
    }

    pub(super) fn prepare(fixture: &Fixture) -> PreparedSemanticIr {
        PreparedSemanticIr::prepare(
            SemanticIrLoweringOutcome::Complete {
                parts: fixture.parts.clone(),
            },
            Some(&fixture.flows),
            EPOCH,
            fixture.scope.content,
            SOURCE_BYTES,
        )
    }

    /// Insert one blob named by `seed` and its rows the way the blob writer
    /// does, under the active epoch.
    pub(super) fn insert(
        store: &AnalyzerStore,
        seed: &str,
        prepared: &PreparedSemanticIr,
    ) -> (Oid, i64) {
        store
            .ensure_semantic_ir_producer_epoch(LANG, EPOCH)
            .unwrap();
        let mut conn = store.conn.lock().unwrap();
        insert_rows(&mut conn, seed, prepared)
    }

    pub(super) fn insert_rows(
        conn: &mut rusqlite::Connection,
        seed: &str,
        prepared: &PreparedSemanticIr,
    ) -> (Oid, i64) {
        let oid = Oid::hash_object(git2::ObjectType::Blob, seed.as_bytes()).unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, ?2, 1)",
            params![oid.to_string(), LANG],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        let tx = conn.transaction().unwrap();
        assert!(
            super::super::insert_semantic_ir_tx(
                &tx,
                blob_id,
                LANG,
                prepared,
                &CancellationToken::default()
            )
            .unwrap()
        );
        tx.commit().unwrap();
        (oid, blob_id)
    }
}

#[test]
fn semantic_ir_point_sources_survive_store_reopen() {
    use row_fixture::{EPOCH, LANG, expected_decoded_parts, fixture, insert_rows, prepare};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("point-sources.db");
    let fixture = fixture();
    let blob_id = {
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        store
            .ensure_semantic_ir_producer_epoch(LANG, EPOCH)
            .unwrap();
        let prepared = prepare(&fixture);
        store
            .conn
            .execute_fixture(move |conn| insert_rows(conn, "point sources reopen", &prepared).1)
    };
    let store = AnalyzerStore::open_persistent(&path).unwrap();
    let decoded = store.read_semantic_ir(blob_id, &fixture.scope).unwrap();
    let expected = expected_decoded_parts(&fixture);
    assert_eq!(format!("{decoded:#?}"), format!("{expected:#?}"));
    assert_eq!(decoded[0].program_point_sources.len(), 2);
}

/// The rows of every table and every variant read back as the procedures and
/// partial flows that were written, through the schema's CHECKs and JSONB
/// columns. The expected value is the input itself, except that the blob's Go
/// builtin assumptions come back sorted and deduplicated on procedure 0.
#[test]
#[hardwon("#10879: owner-independent cleanup abort discharges must round-trip as stored IDs")]
fn semantic_ir_rows_round_trip_every_table_and_variant() {
    use super::{SemanticIrPublication, SemanticIrPublicationOutcome};
    use crate::analyzer::semantic::ProcedureId;
    use row_fixture::{SOURCE_BYTES, expected_decoded_parts, fixture, insert, prepare};

    let mut fixture = fixture();
    use crate::analyzer::semantic::StaticTypeClass;
    fixture.parts[0].declared_result_classes = Some(
        vec![
            StaticTypeClass::Interface,
            StaticTypeClass::Unknown,
            StaticTypeClass::Value,
        ]
        .into_boxed_slice(),
    );
    for (value, class) in fixture.parts[0].values.iter_mut().zip(
        [
            StaticTypeClass::Unknown,
            StaticTypeClass::Interface,
            StaticTypeClass::Pointer,
            StaticTypeClass::Reference,
            StaticTypeClass::Value,
        ]
        .into_iter()
        .cycle(),
    ) {
        value.static_type_class = class;
    }
    if let Some(result) = fixture.parts[0].call_sites[0].normal_result(0) {
        fixture.parts[0].values[result.index()].static_type_class = StaticTypeClass::Unknown;
        fixture.parts[0].values[result.index()].static_type_origin =
            Some(crate::analyzer::semantic::StaticTypeOrigin::CallResult {
                call: fixture.parts[0].call_sites[0].id,
                ordinal: 0,
            });
    }
    // A target-bearing candidate must retain its separate evidence through rows.
    fixture.parts[0]
        .control_edges
        .push(crate::analyzer::semantic::ControlEdge {
            source_point: crate::analyzer::semantic::ProgramPointId::new(1),
            target_point: crate::analyzer::semantic::ProgramPointId::new(4),
            kind: crate::analyzer::semantic::ControlEdgeKind::Exceptional,
            source: crate::analyzer::semantic::SourceMappingId::new(0),
            evidence: crate::analyzer::semantic::EvidenceId::new(1),
        });
    let next_gap =
        crate::analyzer::semantic::SemanticGapId::new(fixture.parts[0].gaps.len() as u32);
    fixture.parts[0]
        .gaps
        .push(crate::analyzer::semantic::SemanticGap {
            id: next_gap,
            point: crate::analyzer::semantic::ProgramPointId::new(4),
            subject: crate::analyzer::semantic::SemanticGapSubject::Point,
            capability: crate::analyzer::semantic::SemanticCapability::ExceptionalControlFlow,
            impacts: crate::analyzer::semantic::SemanticGapImpacts::for_gap(
                crate::analyzer::semantic::SemanticCapability::ExceptionalControlFlow,
                crate::analyzer::semantic::SemanticGapSubject::Point,
            ),
            kind: crate::analyzer::semantic::SemanticGapKind::Unproven,
            budget: None,
            dispatch: Default::default(),
            discharge: crate::analyzer::semantic::SemanticGapDischarge::None,
            detail: "unproven reason".into(),
            source: crate::analyzer::semantic::SourceMappingId::new(0),
            evidence: crate::analyzer::semantic::EvidenceId::new(1),
        });
    // A separate obligation on the same binder/point must not be confused
    // with the candidate's exact omitted-projection obligation.
    let mut projection_gap = fixture.parts[0].gaps[2].clone();
    projection_gap.id = crate::analyzer::semantic::SemanticGapId::new(
        u32::try_from(fixture.parts[0].gaps.len()).unwrap(),
    );
    projection_gap.kind = crate::analyzer::semantic::SemanticGapKind::Unsupported;
    projection_gap.discharge = crate::analyzer::semantic::SemanticGapDischarge::None;
    fixture.parts[0].guarded_pattern_projections[0].gap = Some(projection_gap.id);
    let mut events = std::mem::take(&mut fixture.parts[0].points[2].events).into_vec();
    events.push(crate::analyzer::semantic::SemanticEvent::new(
        crate::analyzer::semantic::SemanticEffect::Gap {
            gap: projection_gap.id,
        },
        projection_gap.source,
        projection_gap.evidence,
    ));
    fixture.parts[0].points[2].events = events.into_boxed_slice();
    fixture.parts[0].gaps.push(projection_gap);
    // One uniform abort verdict represents every member without storing a
    // per-owner list. Keep the existing Vec<u32> JSONB format on this boundary.
    use crate::analyzer::semantic::{
        GapKey, SemanticCapability, SemanticGapDischarge, SemanticGapKind, SemanticGapSubject,
    };
    let mut implicit_drop = fixture.parts[0].gaps[0].clone();
    implicit_drop.id =
        crate::analyzer::semantic::SemanticGapId::new(fixture.parts[0].gaps.len() as u32);
    implicit_drop.subject = SemanticGapSubject::Point;
    implicit_drop.capability = SemanticCapability::CleanupControlFlow;
    implicit_drop.kind = SemanticGapKind::Unknown;
    implicit_drop.discharge = SemanticGapDischarge::ImplicitDropExecution;
    implicit_drop.impacts = crate::analyzer::semantic::SemanticGapImpacts::for_gap(
        implicit_drop.capability,
        implicit_drop.subject,
    );
    fixture.parts[0].gaps.push(implicit_drop.clone());
    for (marker, control) in [
        (
            SemanticGapDischarge::InertDropGlue,
            SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops,
        ),
        (
            SemanticGapDischarge::ImplicitDropExecution,
            SemanticGapDischarge::ExitOnlyProcedureCompletion,
        ),
    ] {
        let mut exceptional_drop = implicit_drop.clone();
        exceptional_drop.id =
            crate::analyzer::semantic::SemanticGapId::new(fixture.parts[0].gaps.len() as u32);
        exceptional_drop.subject =
            SemanticGapSubject::Value(crate::analyzer::semantic::ValueId::new(0));
        exceptional_drop.capability = SemanticCapability::ExceptionalControlFlow;
        exceptional_drop.kind = SemanticGapKind::Unsupported;
        exceptional_drop.discharge = marker;
        exceptional_drop.impacts =
            crate::analyzer::semantic::SemanticGapImpacts::for_gap_with_discharge(
                exceptional_drop.capability,
                exceptional_drop.subject,
                marker,
            );
        assert!(exceptional_drop.is_implicit_drop_omission());
        assert_eq!(exceptional_drop.control_flow_discharge(), control);
        fixture.parts[0].gaps.push(exceptional_drop);
    }
    let uniform = fixture.parts[0]
        .gaps
        .iter_mut()
        .find(|gap| {
            matches!(gap.subject, SemanticGapSubject::CleanupOwners(segment)
            if !segment.is_empty())
        })
        .unwrap();
    uniform.capability = SemanticCapability::ExceptionalControlFlow;
    uniform.kind = SemanticGapKind::Unsupported;
    uniform.budget = None;
    uniform.discharge = SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops;
    uniform.impacts =
        crate::analyzer::semantic::SemanticGapImpacts::for_gap(uniform.capability, uniform.subject);
    let uniform_id = uniform.id;
    fixture.flows[0]
        .discharged_gaps
        .push(GapKey::Gap(uniform_id));
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (oid, blob_id) = insert(&store, "round trip", &prepared);

    assert_eq!(
        store
            .semantic_ir_publication(&brokk_bifrost_core::gitblob::BlobKey::unvaried(
                oid,
                row_fixture::LANG
            ))
            .unwrap(),
        Some(SemanticIrPublication {
            blob_id,
            content: fixture.scope.content,
            source_bytes: SOURCE_BYTES,
            outcome: SemanticIrPublicationOutcome::Complete,
        })
    );

    // The census the head's logical_rows is computed from matches what SQL
    // holds, and the fixture writes at least one row to every table.
    {
        let conn = store.conn.lock().unwrap();
        let mut child_rows = 0;
        for (table, rows, _) in prepared.table_census() {
            let stored: i64 = conn
                .query_row(
                    &format!("SELECT count(*) FROM {table} WHERE blob_id = ?1"),
                    [blob_id],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(usize::try_from(stored).unwrap(), rows, "{table}");
            assert!(rows > 0, "the fixture writes no {table} row");
            child_rows += rows;
        }
        let logical_rows: i64 = conn
            .query_row(
                "SELECT logical_rows FROM semantic_ir_publications WHERE blob_id = ?1",
                [blob_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(usize::try_from(logical_rows).unwrap(), 1 + child_rows);
        for statement in [
            "UPDATE semantic_ir_call_sites SET receiver_place_locator = 999 WHERE blob_id = ?1 AND procedure = 0 AND call_site = 0",
            "UPDATE semantic_ir_call_sites SET receiver_place_location = 999 WHERE blob_id = ?1 AND procedure = 0 AND call_site = 1",
        ] {
            assert!(
                conn.execute(statement, [blob_id]).is_err(),
                "receiver places must name stored parents: {statement}"
            );
        }
        let duplicate = conn
            .execute(
                "INSERT INTO semantic_ir_guarded_pattern_projections
             (blob_id, procedure, ordinal, point, whole_value, binder, pattern_source,
              binder_source, gap, path_len, status)
             SELECT blob_id, procedure, 1, point, whole_value, binder, pattern_source,
                    binder_source, gap, path_len, status
             FROM semantic_ir_guarded_pattern_projections
             WHERE blob_id = ?1 AND procedure = 0 AND ordinal = 0",
                [blob_id],
            )
            .expect_err("one exact gap cannot authorize two candidates");
        assert_eq!(
            duplicate
                .sqlite_error()
                .expect("SQLite constraint")
                .extended_code,
            rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            0
        );
    }

    let decoded = store.read_semantic_ir(blob_id, &fixture.scope).unwrap();
    let expected = expected_decoded_parts(&fixture);
    assert_eq!(decoded.len(), expected.len());
    for (index, (decoded, expected)) in decoded.iter().zip(&expected).enumerate() {
        assert_eq!(
            format!("{decoded:#?}"),
            format!("{expected:#?}"),
            "procedure {index}"
        );
    }

    for (index, whole) in decoded.iter().enumerate() {
        let procedure = ProcedureId::new(u32::try_from(index).unwrap());
        let narrow = store
            .read_semantic_ir_procedure(blob_id, &fixture.scope, procedure)
            .unwrap();
        assert_eq!(
            format!("{narrow:#?}"),
            format!("{whole:#?}"),
            "procedure {index}"
        );
    }

    let hydrated_flows = store
        .read_partial_flows(blob_id, ProcedureId::new(0), &fixture.scope)
        .unwrap()
        .unwrap();
    let hydrated_procedure = &decoded[0];
    let uniform = hydrated_procedure
        .gaps
        .iter()
        .find(|gap| gap.id == uniform_id)
        .unwrap();
    let SemanticGapSubject::CleanupOwners(segment) = uniform.subject else {
        unreachable!()
    };
    for owner in hydrated_procedure.cleanup_chains.member_owners(segment) {
        let key = GapKey::Member(crate::analyzer::semantic::GapMemberRef {
            base_gap_id: uniform_id,
            owner,
        });
        assert!(key.is_discharged_by(|key| fixture.flows[0].discharged_gaps.contains(&key)));
        assert!(key.is_discharged_by(|key| hydrated_flows.discharged_gaps.contains(&key)));
    }
    for (index, flows) in fixture.flows.iter().enumerate() {
        let procedure = ProcedureId::new(u32::try_from(index).unwrap());
        assert_eq!(
            store
                .read_partial_flows(blob_id, procedure, &fixture.scope)
                .unwrap()
                .as_ref(),
            Some(flows),
            "procedure {index}"
        );
    }
    assert_eq!(
        store
            .read_partial_flows(blob_id, ProcedureId::new(5), &fixture.scope)
            .unwrap(),
        None
    );

    let missing = store
        .read_semantic_ir(blob_id + 1, &fixture.scope)
        .unwrap_err();
    assert!(
        missing.to_string().contains(&format!(
            "semantic IR rows of blob {} are no longer published",
            blob_id + 1
        )),
        "{missing}"
    );
}

/// Admission reads one complete publication and requires every coverage row.
#[test]
#[hardwon("#9183: review found a relevant semantic gap could leave stored coverage admitted")]
fn footprint_coverage_reader_refuses_missing_old_and_incomplete_rows() {
    use super::{StoredFootprintCoverage, StoredFootprintRefusal};
    use crate::analyzer::semantic::{
        CallSiteId, CallTargetObligation, ProcedureId, SemanticGapId, SemanticGapImpact,
        SemanticGapImpacts,
    };
    use row_fixture::{fixture, insert, prepare};

    let fixture = fixture();
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (oid, blob_id) = insert(&store, "footprint reader", &prepared);
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
    {
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "UPDATE semantic_ir_footprint_coverage
             SET boundary_disposition = 1, boundary_reason = NULL
             WHERE blob_id = ?1 AND procedure BETWEEN 0 AND 3",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE semantic_ir_footprint_coverage_classes
             SET disposition = 1, reason = NULL
             WHERE blob_id = ?1 AND procedure BETWEEN 0 AND 3",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE semantic_ir_footprint_coverage_classes
             SET disposition = 2, reason = 2
             WHERE blob_id = ?1 AND procedure = 0 AND class = 12",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM semantic_ir_footprint_coverage
             WHERE blob_id = ?1 AND procedure = 1",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE semantic_ir_footprint_coverage SET contract_version = 2
             WHERE blob_id = ?1 AND procedure = 2",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM semantic_ir_footprint_coverage_classes
             WHERE blob_id = ?1 AND procedure = 3 AND class = 15",
            [blob_id],
        )
        .unwrap();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            0,
        );
    }
    let read = |procedure| {
        store
            .read_footprint_coverage(&key, fixture.scope.content, ProcedureId::new(procedure))
            .unwrap()
    };
    assert_eq!(
        read(0),
        StoredFootprintCoverage::Admitted {
            call_target_obligations: vec![CallTargetObligation {
                call: CallSiteId::new(1),
                gap: SemanticGapId::new(5),
                impacts: SemanticGapImpacts::single(SemanticGapImpact::ValueFlow)
                    .with(SemanticGapImpact::HeapWrite),
            }]
        }
    );
    assert_eq!(
        read(1),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::CoverageUnavailable)
    );
    assert_eq!(
        read(2),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::OldContract)
    );
    assert_eq!(
        read(3),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::MissingClass)
    );
    // A malformed admitted boundary cannot override an excluded call target
    // class when the publication still contains a target obligation.
    {
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "UPDATE semantic_ir_footprint_coverage_classes
             SET disposition = 2, reason = 1
             WHERE blob_id = ?1 AND procedure = 0 AND class = 9",
            [blob_id],
        )
        .unwrap();
    }
    assert_eq!(
        read(0),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage)
    );
    // A producer that found an unaccounted gap persists a boundary refusal.
    // It must never be admitted because its other coverage rows look complete.
    {
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "UPDATE semantic_ir_footprint_coverage
             SET boundary_disposition = 3, boundary_reason = 5
             WHERE blob_id = ?1 AND procedure = 0",
            [blob_id],
        )
        .unwrap();
    }
    assert_eq!(
        read(0),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage)
    );
}

#[test]
fn footprint_writer_accepts_represented_class_without_instances() {
    use super::StoredFootprintCoverage;
    use crate::analyzer::semantic::{FootprintClass, FootprintDisposition, ProcedureId};
    use row_fixture::{fixture, insert, prepare};

    let mut fixture = fixture();
    let procedure = &mut fixture.parts[1];
    assert!(
        procedure
            .points
            .iter()
            .flat_map(|point| &point.events)
            .all(|event| !matches!(
                event.effect,
                crate::analyzer::semantic::SemanticEffect::MemoryLoad { .. }
            ))
    );
    procedure.footprint_coverage.boundary = Ok(());
    procedure.footprint_coverage.classes = [FootprintDisposition::Represented; 15];
    assert_eq!(
        procedure.footprint_coverage.classes[(FootprintClass::MemoryRead.code() - 1) as usize],
        FootprintDisposition::Represented,
    );
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (oid, _) = insert(&store, "represented empty footprint", &prepared);
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
    assert!(matches!(
        store
            .read_footprint_coverage(&key, fixture.scope.content, ProcedureId::new(1))
            .unwrap(),
        StoredFootprintCoverage::Admitted { .. }
    ));
}

#[test]
fn footprint_writer_refuses_excluded_memory_store() {
    use super::{StoredFootprintCoverage, StoredFootprintRefusal};
    use crate::analyzer::semantic::{
        FootprintClass, FootprintDisposition, FootprintExclusion, FootprintRefusal, ProcedureId,
    };
    use row_fixture::{fixture, insert, prepare};

    let mut fixture = fixture();
    let coverage = &mut fixture.parts[0].footprint_coverage;
    coverage.boundary = Ok(());
    coverage.classes[(FootprintClass::MemoryWrite.code() - 1) as usize] =
        FootprintDisposition::Excluded(FootprintExclusion::NoInstance);
    assert!(
        fixture.parts[0]
            .points
            .iter()
            .any(|point| point.events.iter().any(|event| {
                matches!(
                    event.effect,
                    crate::analyzer::semantic::SemanticEffect::MemoryStore { .. }
                )
            }))
    );
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (oid, blob_id) = insert(&store, "contradictory footprint", &prepared);
    let conn = store.conn.lock().unwrap();
    let boundary: (i64, i64) = conn
        .query_row(
            "SELECT boundary_disposition, boundary_reason
             FROM semantic_ir_footprint_coverage WHERE blob_id = ?1 AND procedure = 0",
            [blob_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        boundary,
        (3, FootprintRefusal::ContradictoryOwnership.code())
    );
    drop(conn);
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
    assert_eq!(
        store
            .read_footprint_coverage(&key, fixture.scope.content, ProcedureId::new(0))
            .unwrap(),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage),
    );
}

/// A Go multi-value return publishes through indexed flows and carries no
/// returned value, and a composite literal initializes through aggregate
/// operands. Each must count as a publication, so a class that excludes the
/// publication is contradictory and a class that represents it is not.
#[test]
fn footprint_writer_counts_return_flows_and_aggregate_operands() {
    use crate::analyzer::semantic::{
        FootprintClass, FootprintDisposition, FootprintExclusion, FootprintRefusal, SemanticEffect,
        ValueFlowKind,
    };
    use row_fixture::{fixture, insert, prepare};

    type Witness = (&'static str, fn(&SemanticEffect) -> bool, FootprintClass);
    let witnesses: [Witness; 4] = [
        (
            "indexed return",
            |effect| {
                matches!(
                    effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::IndexedReturn { .. },
                        ..
                    }
                )
            },
            FootprintClass::PublicationEscape,
        ),
        (
            "return flow",
            |effect| {
                matches!(
                    effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Return,
                        ..
                    }
                )
            },
            FootprintClass::PublicationEscape,
        ),
        (
            "aggregate initializer",
            |effect| matches!(effect, SemanticEffect::AggregateInitializer { .. }),
            FootprintClass::MemoryWrite,
        ),
        (
            "aggregate initializer",
            |effect| matches!(effect, SemanticEffect::AggregateInitializer { .. }),
            FootprintClass::PublicationEscape,
        ),
    ];
    for (name, is_witness, class) in witnesses {
        let boundary = |disposition| {
            let mut fixture = fixture();
            let procedure = fixture
                .parts
                .iter_mut()
                .find(|procedure| {
                    procedure
                        .points
                        .iter()
                        .any(|point| point.events.iter().any(|event| is_witness(&event.effect)))
                })
                .unwrap_or_else(|| panic!("fixture has no {name}"));
            // Keep only the witness: a capture or another event would also
            // witness a publication.
            let witness = procedure
                .points
                .iter()
                .flat_map(|point| &point.events)
                .find(|event| is_witness(&event.effect))
                .unwrap()
                .clone();
            for point in &mut procedure.points {
                point.events = Box::new([]);
            }
            procedure.points[0].events = Box::new([witness]);
            procedure.captures.clear();
            procedure.footprint_coverage.boundary = Ok(());
            procedure.footprint_coverage.classes = [FootprintDisposition::Represented; 15];
            procedure.footprint_coverage.classes[(class.code() - 1) as usize] = disposition;
            let id = procedure.id.index();
            let prepared = prepare(&fixture);
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let (_, blob_id) = insert(&store, name, &prepared);
            let conn = store.conn.lock().unwrap();
            conn.query_row(
                "SELECT boundary_disposition, boundary_reason
                 FROM semantic_ir_footprint_coverage WHERE blob_id = ?1 AND procedure = ?2",
                rusqlite::params![blob_id, id as i64],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
            )
            .unwrap()
        };
        assert_eq!(
            boundary(FootprintDisposition::Excluded(
                FootprintExclusion::NoInstance
            )),
            (3, Some(FootprintRefusal::ContradictoryOwnership.code())),
            "{name} against excluded {class:?}"
        );
        assert_eq!(
            boundary(FootprintDisposition::Represented),
            (1, None),
            "{name} against represented {class:?}"
        );
    }
}

/// A head without child rows carries its outcome in its own columns: the
/// budget triple, the capability label, or the message.
#[test]
fn semantic_ir_publication_round_trips_every_head_only_outcome() {
    use super::{PreparedSemanticIr, SemanticIrLoweringOutcome, SemanticIrPublicationOutcome};
    use crate::analyzer::semantic::{
        ContentIdentity, SemanticBudgetDimension, SemanticBudgetExceeded, SemanticCapability,
    };

    let budget = SemanticBudgetExceeded::new(SemanticBudgetDimension::ControlEdges, 7, 9);
    let cases = [
        (
            SemanticIrLoweringOutcome::ExceededBudget(budget),
            SemanticIrPublicationOutcome::ExceededBudget(budget),
        ),
        (
            SemanticIrLoweringOutcome::Unsupported(SemanticCapability::SwitchFacts),
            SemanticIrPublicationOutcome::Unsupported(SemanticCapability::SwitchFacts),
        ),
        (
            SemanticIrLoweringOutcome::Incomplete { label: "ambiguous" },
            SemanticIrPublicationOutcome::Incomplete("ambiguous".to_owned()),
        ),
        (
            SemanticIrLoweringOutcome::Error("lowering failed: caf\u{e9}".to_owned()),
            SemanticIrPublicationOutcome::Error("lowering failed: caf\u{e9}".to_owned()),
        ),
        (
            SemanticIrLoweringOutcome::Panicked("index out of bounds".to_owned()),
            SemanticIrPublicationOutcome::Panicked("index out of bounds".to_owned()),
        ),
    ];
    let store = AnalyzerStore::open_ephemeral().unwrap();
    for (index, (outcome, expected)) in cases.into_iter().enumerate() {
        let content = ContentIdentity::hash_bytes(format!("head-only outcome {index}"));
        let prepared =
            PreparedSemanticIr::prepare(outcome, None, row_fixture::EPOCH, content, 10 + index);
        assert_eq!(prepared.logical_rows(), 1, "{expected:?}");
        let (oid, blob_id) = row_fixture::insert(&store, &format!("outcome {index}"), &prepared);
        let publication = store
            .semantic_ir_publication(&brokk_bifrost_core::gitblob::BlobKey::unvaried(
                oid,
                row_fixture::LANG,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(publication.blob_id, blob_id);
        assert_eq!(publication.content, content);
        assert_eq!(publication.source_bytes, 10 + index);
        assert_eq!(publication.outcome, expected);
    }
}

/// Which reader a corruption case runs.
#[derive(Debug, Clone, Copy)]
enum CorruptedRead {
    Ir,
    PartialFlows(u32),
}

/// Rows that the schema admits but the encoder never writes do not decode to
/// wrong procedures: the decoder panics and names the table, the blob, the
/// row's key and the column or the broken invariant. `{blob}` in a statement
/// and in an expected message stands for the blob id.
#[test]
fn semantic_ir_decoder_rejects_corrupted_rows_by_naming_the_row() {
    use crate::analyzer::semantic::ProcedureId;
    use row_fixture::{fixture, insert, prepare};

    let cases: &[(&str, CorruptedRead, &str, &[&str])] = &[
        (
            "a guarded candidate with a missing linked gap",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_guarded_pattern_projections SET gap = 999 WHERE blob_id = {blob} AND procedure = 0 AND ordinal = 0",
            &[
                "semantic_ir_guarded_pattern_projections",
                "invalid unevaluated pattern projection 0",
            ],
        ),
        (
            "a guarded candidate with a wrong linked point or binder",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_guarded_pattern_projections SET gap = 0 WHERE blob_id = {blob} AND procedure = 0 AND ordinal = 0",
            &[
                "semantic_ir_guarded_pattern_projections",
                "invalid unevaluated pattern projection 0",
            ],
        ),
        (
            "a guarded candidate with a unrelated co-located linked gap",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_guarded_pattern_projections SET gap = 2 WHERE blob_id = {blob} AND procedure = 0 AND ordinal = 0",
            &[
                "semantic_ir_guarded_pattern_projections",
                "invalid unevaluated pattern projection 0",
            ],
        ),
        (
            "a guarded candidate with a mismatched path length",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_guarded_pattern_projections SET path_len = 3 WHERE blob_id = {blob} AND procedure = 0 AND ordinal = 0",
            &["semantic_ir_guarded_pattern_steps", "is incomplete"],
        ),
        (
            "a guarded path with a non-dense step",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_guarded_pattern_steps SET step = 2 WHERE blob_id = {blob} AND procedure = 0 AND candidate = 0 AND step = 1",
            &[
                "semantic_ir_guarded_pattern_steps",
                "expected the dense id 1",
            ],
        ),
        (
            "a value id that skips one",
            CorruptedRead::Ir,
            "DELETE FROM semantic_ir_values WHERE blob_id = {blob} AND procedure = 0 AND value = 3",
            &[
                "semantic_ir_values row of blob {blob} with key [0, 4] does not decode: column value is 4; expected the dense id 3",
            ],
        ),
        (
            "a locator table that lost a row",
            CorruptedRead::Ir,
            "DELETE FROM semantic_ir_locators WHERE blob_id = {blob} AND locator = 1",
            &[
                "semantic_ir_locators row of blob {blob} with key [2] does not decode: column locator is 2; expected the dense id 1",
            ],
        ),
        (
            "a value whose kind lost its payload",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_values SET kind = 9 WHERE blob_id = {blob} AND procedure = 0 AND value = 9",
            &[
                "semantic_ir_values row of blob {blob} with key [0, 9] does not decode: column magnitude is NULL but the row's variant requires it",
            ],
        ),
        (
            "a malformed decimal magnitude",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_values SET magnitude = '12x' WHERE blob_id = {blob} AND procedure = 0 AND value = 10",
            &[
                "semantic_ir_values row of blob {blob} with key [0, 10] does not decode: column magnitude is not a u128 magnitude",
            ],
        ),
        (
            "an id beyond u32",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_allocations SET point = 4294967296 WHERE blob_id = {blob} AND procedure = 0 AND allocation = 0",
            &[
                "semantic_ir_allocations row of blob {blob} with key [0, 0] does not decode: column point is not a u32",
            ],
        ),
        (
            "a missing text",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_values SET text = 999 WHERE blob_id = {blob} AND procedure = 0 AND value = 18",
            &[
                "semantic_ir_values row of blob {blob} with key [0, 18] does not decode: names missing text 999",
            ],
        ),
        (
            "a member selection whose name text is missing",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_call_sites SET member = 999 WHERE blob_id = {blob} AND procedure = 0 AND call_site = 0",
            &[
                "semantic_ir_call_sites row of blob {blob} with key [0, 0] does not decode: names missing text 999",
            ],
        ),
        (
            "a missing locator",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_procedures SET locator = 999 WHERE blob_id = {blob} AND procedure = 1",
            &[
                "semantic_ir_procedures row of blob {blob} with key [1] does not decode: names missing locator 999",
            ],
        ),
        (
            "a row of a missing procedure",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_values SET procedure = 7 WHERE blob_id = {blob} AND procedure = 1 AND value = 1",
            &[
                "semantic_ir_values row of blob {blob} with key [7, 1] does not decode: names procedure 7 of 5",
            ],
        ),
        (
            "a target group claimed twice",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_call_sites SET targets = 0 WHERE blob_id = {blob} AND procedure = 0 AND call_site = 4",
            &[
                "semantic_ir_call_sites row of blob {blob} with key [0, 4] does not decode: takes target group 0 a second time",
            ],
        ),
        (
            "a target group nobody claims",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_call_sites SET target_resolution = 2, targets = NULL WHERE blob_id = {blob} AND procedure = 0 AND call_site = 5",
            &["semantic IR blob {blob} procedure 0 has unclaimed target groups"],
        ),
        (
            "a proven resolution with three candidates",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_call_sites SET target_resolution = 0 WHERE blob_id = {blob} AND procedure = 0 AND call_site = 1",
            &[
                "semantic_ir_call_sites row of blob {blob} with key [0, 1] does not decode: proves 3 targets",
            ],
        ),
        (
            "a side row for no event",
            CorruptedRead::Ir,
            "INSERT INTO semantic_ir_event_transfers(blob_id, procedure, point, ordinal, transfer_kind, operation) VALUES({blob}, 0, 4, 0, 0, 0)",
            &[
                "semantic IR blob {blob}: semantic_ir_event_transfers has rows for no matching event",
            ],
        ),
        (
            "an event whose side row is gone",
            CorruptedRead::Ir,
            "DELETE FROM semantic_ir_event_offsets WHERE blob_id = {blob} AND negative = 1",
            &[
                "semantic_ir_events row of blob {blob} with key [0, 0, ",
                "] does not decode: has no offset row",
            ],
        ),
        (
            "half of a guard arm",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_guard_facts SET true_kind = NULL WHERE blob_id = {blob} AND procedure = 0 AND guard = 0",
            &[
                "semantic_ir_guard_facts row of blob {blob} with key [0, 0] does not decode: column true_target holds half of a guard arm",
            ],
        ),
        (
            "a code outside its enumeration in a column without a CHECK",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_guard_facts SET false_kind = 99 WHERE blob_id = {blob} AND procedure = 0 AND guard = 0",
            &[
                "semantic_ir_guard_facts row of blob {blob} with key [0, 0] does not decode: column false_kind holds 99, not a ",
            ],
        ),
        (
            "a partial gap budget",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_gaps SET budget_limit = NULL WHERE blob_id = {blob} AND procedure = 0 AND gap = 1",
            &[
                "semantic_ir_gaps row of blob {blob} with key [0, 1] does not decode: column budget_dimension holds a partial budget",
            ],
        ),
        (
            "a head that counts another number of procedures",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_publications SET procedure_count = 6 WHERE blob_id = {blob}",
            &["semantic IR blob {blob} head counts 6 procedures"],
        ),
        (
            "a head of other content",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_publications SET content_digest = zeroblob(32) WHERE blob_id = {blob}",
            &["semantic IR rows of blob {blob} are read for another content"],
        ),
        (
            "a head still building",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_publications SET publication_state = 'building' WHERE blob_id = {blob}",
            &[
                "semantic IR rows of blob {blob} are read but the head has outcome 0 in state building",
            ],
        ),
        (
            "an unknown Go builtin",
            CorruptedRead::Ir,
            "UPDATE semantic_ir_publications SET go_predeclared_builtins = jsonb('[\"append\",\"nope\"]') WHERE blob_id = {blob}",
            &["semantic IR blob {blob} stores unknown Go builtin \"nope\""],
        ),
        (
            "a heap port rooted at itself",
            CorruptedRead::PartialFlows(0),
            "UPDATE semantic_ir_ports SET root = 11 WHERE blob_id = {blob} AND procedure = 0 AND port = 11",
            &[
                "semantic_ir_ports row of blob {blob} with key [0, 11] does not decode: is a heap port whose root is not an earlier port",
            ],
        ),
        (
            "a heap selector token of the wrong shape",
            CorruptedRead::PartialFlows(0),
            "UPDATE semantic_ir_ports SET selectors = jsonb('[[4,1]]') WHERE blob_id = {blob} AND procedure = 0 AND port = 11",
            &[
                "semantic_ir_ports row of blob {blob} with key [0, 11] does not decode: has the selector token (4, Some(1))",
            ],
        ),
        (
            "a partial-flow head that counts another number of ports",
            CorruptedRead::PartialFlows(0),
            "UPDATE semantic_ir_partial_flow_heads SET port_count = 2 WHERE blob_id = {blob} AND procedure = 0",
            &["semantic IR partial-flow head of blob {blob} procedure 0 counts ports"],
        ),
        (
            "an error head without its message",
            CorruptedRead::PartialFlows(2),
            "UPDATE semantic_ir_partial_flow_heads SET detail = NULL WHERE blob_id = {blob} AND procedure = 2",
            &[
                "semantic IR partial-flow head of blob {blob} procedure 2 is an error without a message",
            ],
        ),
        (
            "a truncated head with text",
            CorruptedRead::PartialFlows(3),
            "UPDATE semantic_ir_partial_flow_heads SET detail = 0 WHERE blob_id = {blob} AND procedure = 3",
            &[
                "semantic IR partial-flow head of blob {blob} procedure 3 carries text it cannot have",
            ],
        ),
    ];

    let fixture = fixture();
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let mut accepted = Vec::new();
    for (index, (name, read, statement, expected)) in cases.iter().enumerate() {
        let (_, blob_id) = insert(&store, &format!("corruption {index}"), &prepared);
        let blob = blob_id.to_string();
        let changed = store
            .conn
            .lock()
            .unwrap()
            .execute(&statement.replace("{blob}", &blob), [])
            .unwrap();
        assert_eq!(changed, 1, "{name}: the corruption must change one row");
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match read {
            CorruptedRead::Ir => {
                store.read_semantic_ir(blob_id, &fixture.scope).unwrap();
            }
            CorruptedRead::PartialFlows(procedure) => {
                store
                    .read_partial_flows(blob_id, ProcedureId::new(*procedure), &fixture.scope)
                    .unwrap();
            }
        }));
        let Err(payload) = outcome else {
            accepted.push(*name);
            continue;
        };
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                payload
                    .downcast_ref::<&str>()
                    .map(|text| (*text).to_owned())
            })
            .expect("panic payload is text");
        for fragment in *expected {
            let fragment = fragment.replace("{blob}", &blob);
            assert!(
                message.contains(&fragment),
                "{name}: the panic {message:?} does not contain {fragment:?}"
            );
        }
    }
    assert!(
        accepted.is_empty(),
        "the decoder accepted corrupted rows: {accepted:?}"
    );
}

/// A complete scoped claim is independent of the full-footprint claim; all
/// eight child classes and the separate source boundary must be present.
#[test]
fn call_control_coverage_reader_requires_complete_scoped_publication() {
    use super::{StoredFootprintCoverage, StoredFootprintRefusal};
    use crate::analyzer::semantic::ProcedureId;
    use row_fixture::{fixture, insert, prepare};

    let mut fixture = fixture();
    for procedure in &mut fixture.parts[..4] {
        procedure.call_control_coverage.source_boundary = Ok(());
        procedure.call_control_coverage.admission = Ok(());
    }
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (oid, blob_id) = insert(&store, "scoped call control", &prepared);
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
    {
        let conn = store.conn.lock().unwrap();
        assert!(conn.execute(
            "INSERT INTO semantic_ir_call_control_classes(blob_id, procedure, class, disposition)
             VALUES(?1, 999999, 1, 1)",
            [blob_id],
        ).is_err(), "orphan scoped class must violate its parent FK");
        conn.execute(
            "DELETE FROM semantic_ir_call_control_coverage
                      WHERE blob_id = ?1 AND procedure = 1",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE semantic_ir_call_control_coverage SET contract_version = 2
                      WHERE blob_id = ?1 AND procedure = 2",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM semantic_ir_call_control_classes
                      WHERE blob_id = ?1 AND procedure = 3 AND class = 8",
            [blob_id],
        )
        .unwrap();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            0
        );
    }
    let read = |id| {
        store
            .read_call_control_coverage(&key, fixture.scope.content, ProcedureId::new(id))
            .unwrap()
    };
    assert!(matches!(read(0), StoredFootprintCoverage::Admitted { .. }));
    {
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM semantic_ir_call_control_obligations
             WHERE blob_id = ?1 AND procedure = 0",
            [blob_id],
        )
        .unwrap();
    }
    assert_eq!(
        read(0),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage)
    );
    assert_eq!(
        read(1),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::CoverageUnavailable)
    );
    assert_eq!(
        read(2),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::OldContract)
    );
    assert_eq!(
        read(3),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::MissingClass)
    );
    {
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "UPDATE semantic_ir_call_control_coverage
                      SET source_boundary = 3, source_reason = 5
                      WHERE blob_id = ?1 AND procedure = 0",
            [blob_id],
        )
        .unwrap();
    }
    assert_eq!(
        read(0),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage)
    );
}

/// Exercise the shared typed decoder with a sparse guarded procedure ID and
/// populated child rows, retaining references to ordinary procedures. Guarded
/// alternates store no partial flows (#10379), so none are copied.
#[test]
fn guarded_semantic_ir_sparse_typed_rows_round_trip() {
    use row_fixture::{fixture, insert, prepare};
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let mut fixture = fixture();
    // Retain a non-null omitted-projection obligation in the candidate namespace.
    let mut projection_gap = fixture.parts[0].gaps[2].clone();
    projection_gap.id = crate::analyzer::semantic::SemanticGapId::new(
        u32::try_from(fixture.parts[0].gaps.len()).unwrap(),
    );
    projection_gap.kind = crate::analyzer::semantic::SemanticGapKind::Unsupported;
    projection_gap.discharge = crate::analyzer::semantic::SemanticGapDischarge::None;
    fixture.parts[0].guarded_pattern_projections[0].gap = Some(projection_gap.id);
    let mut events = std::mem::take(&mut fixture.parts[0].points[2].events).into_vec();
    events.push(crate::analyzer::semantic::SemanticEvent::new(
        crate::analyzer::semantic::SemanticEffect::Gap {
            gap: projection_gap.id,
        },
        projection_gap.source,
        projection_gap.evidence,
    ));
    fixture.parts[0].points[2].events = events.into_boxed_slice();
    fixture.parts[0].gaps.push(projection_gap);
    let (_, blob_id) = insert(&store, "guarded sparse rows", &prepare(&fixture));
    let conn = store.conn.lock().unwrap();
    let mut expected = super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
        .unwrap()
        .unwrap()
        .remove(0);
    expected.id = crate::analyzer::semantic::ProcedureId::new(7);
    expected.go_predeclared_builtin_assumptions.clear();
    for &table in super::Table::ALL {
        if matches!(
            table,
            super::Table::PartialPorts
                | super::Table::PartialFlows
                | super::Table::PartialFlowHeads
        ) {
            continue;
        }
        let spec = table.spec();
        let target = table.candidate_spec();
        let columns = spec.columns.join(", ");
        let values = spec
            .columns
            .iter()
            .map(|column| if *column == "procedure" { "7" } else { *column })
            .collect::<Vec<_>>()
            .join(", ");
        let filter = if spec.columns.first() == Some(&"procedure") {
            " AND procedure = 0"
        } else {
            ""
        };
        conn.execute(&format!(
            "INSERT INTO {} (blob_id, {columns}) SELECT blob_id, {values} FROM {} WHERE blob_id = ?1{filter}",
            target.name, spec.name,
        ), [blob_id]).unwrap();
    }
    let record = crate::analyzer::semantic::CandidateRecord::same_call(
        &fixture.parts[0],
        crate::analyzer::semantic::CallSiteId::new(0),
    );
    conn.execute(
        "INSERT INTO candidate_macro_semantic_ir_candidates VALUES (?1, 7, ?2, ?3, 0, 'call', 0)",
        rusqlite::params![blob_id, record.anchor.start_byte, record.anchor.end_byte],
    )
    .unwrap();
    // Exercise the table rebuild with populated base and candidate namespaces,
    // including their four referencing obligation tables and foreign keys ON.
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.execute_batch(include_str!(
        "../../../../../bifrost-core/migrations/cache/0516-creating-realization-captures.sql"
    ))
    .unwrap();
    assert_eq!(
        super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
            .unwrap()
            .unwrap()[0]
            .gaps,
        fixture.parts[0].gaps,
    );
    let mut decoded = super::decode::read_guarded(&conn, blob_id, &fixture.scope).unwrap();
    assert_eq!(decoded.len(), 1);
    let decoded = decoded.remove(0);
    assert_eq!(format!("{:?}", expected), format!("{:?}", decoded.parts));
    assert_eq!(decoded.candidates, vec![record]);
    for table in ["semantic_ir_gaps", "candidate_macro_semantic_ir_gaps"] {
        let count: i64 = conn
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE subject = 8"),
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 3, "{table} retains compact segment rows");
    }
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    conn.pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    for mutation in [
        "subject = 99",
        "subject = 0, segment_head = 0",
        "segment_head = 99",
        "segment_head = 0, segment_stop = 1",
        "segment_head = NULL, segment_stop = 0",
    ] {
        conn.execute_batch("SAVEPOINT damage").unwrap();
        conn.execute(
            &format!("UPDATE candidate_macro_semantic_ir_gaps SET {mutation} WHERE gap = 8"),
            [],
        )
        .unwrap();
        assert!(
            super::decode::read_guarded(&conn, blob_id, &fixture.scope)
                .err()
                .expect("damaged candidate gaps must fail")
                .is_corrupt(),
            "{mutation}"
        );
        conn.execute_batch("ROLLBACK TO damage; RELEASE damage")
            .unwrap();
    }
}

#[test]
fn semantic_ir_base_decoder_rejects_sparse_procedure_heads() {
    use row_fixture::{fixture, insert, prepare};
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let fixture = fixture();
    let (_, blob) = insert(&store, "sparse base head", &prepare(&fixture));
    let conn = store.conn.lock().unwrap();
    // Simulate on-disk corruption without allowing foreign keys to repair it.
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    assert_eq!(
        conn.execute(
            "UPDATE semantic_ir_procedures SET procedure = 99 WHERE blob_id = ?1 AND procedure = 3",
            [blob],
        )
        .unwrap(),
        1
    );
    for selected in [None, Some(0)] {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match selected {
            None => {
                super::decode::read_and_decode(&conn, blob, &fixture.scope).unwrap();
            }
            Some(id) => {
                super::decode::read_one_procedure(&conn, blob, &fixture.scope, id).unwrap();
            }
        }));
        let payload = result.expect_err("base head must be dense");
        let message = payload.downcast_ref::<String>().unwrap();
        assert!(message.contains("expected the dense id 3"), "{message}");
    }
}

/// Guard every Rust source file, including macro arguments and local constants.
/// The allowlist names operations, rather than granting whole codec files access.
#[test]
fn candidate_macro_rows_have_one_guarded_reader() {
    use syn::visit::Visit;
    struct Audit {
        file: String,
        function: String,
        violations: Vec<String>,
    }
    impl Audit {
        fn check(&mut self, reference: &str) {
            if !(reference.contains("candidate_macro_semantic_ir_")
                || reference.contains("candidate_macro_")
                || reference == "candidate_spec"
                || reference == "read_guarded")
            {
                return;
            }
            let codec = self.file.ends_with("/store/semantic_ir/mod.rs");
            // The downgrade replay removes additive tables, indexes and
            // columns and reconstructs the pre-M2 gap relation, preserving
            // its existing candidate rows.
            // It also names the guarded gap table to read its schema from
            // sqlite_master and rebuild it with the older CHECK, which is
            // schema replay rather than a row read.
            let downgrade = self
                .file
                .ends_with("/tests/suite_cross_language/golden_java_fqn_expression_prefix.rs")
                && self.function
                    == "lexical_head_records_survive_persisted_reopen_remount_and_epoch_rotation"
                && (reference == "candidate_macro_semantic_ir_gaps"
                    || (reference.contains("candidate_macro_semantic_ir_")
                        && reference
                            .split(';')
                            .filter(|statement| {
                                statement.contains("candidate_macro_semantic_ir_")
                            })
                            .all(|statement| {
                                let statement = statement.trim_start();
                                statement.starts_with("DROP TABLE candidate_macro_semantic_ir_")
                                    || statement
                                        .starts_with("DROP INDEX candidate_macro_semantic_ir_")
                                    || statement
                                        .starts_with("ALTER TABLE candidate_macro_semantic_ir_")
                                    || statement.starts_with(
                                        "CREATE TABLE candidate_macro_semantic_ir_candidates(",
                                    )
                                    || statement.starts_with(
                                        "CREATE TABLE \"candidate_macro_semantic_ir_gaps_pre_m2\"",
                                    )
                                    || statement.starts_with(
                                        "INSERT INTO candidate_macro_semantic_ir_gaps_pre_m2 SELECT ",
                                    )
                                    || statement.starts_with(
                                        "ALTER TABLE candidate_macro_semantic_ir_gaps_pre_m2 RENAME TO ",
                                    )
                            })));
            // Test-only publication audits enumerate physical tables and
            // compare raw rows; they never decode candidate IR for answers.
            // `derived_rows` is the enumerator over the module-level list.
            let publication_audit = (self
                .file
                .ends_with("/store/derived_publication_test_support.rs")
                && matches!(self.function.as_str(), "" | "derived_rows")
                && reference.starts_with("candidate_macro_semantic_ir_")
                && reference
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_'))
                || (self.file.ends_with("/store/semantic_ir/tests.rs")
                    && self.function == "candidate_macro_rows_cascade_with_publication_deletion"
                    && reference == "candidate_macro_semantic_ir_program_point_sources")
                || (self
                    .file
                    .ends_with("/tests/suite_persistence/source_preserving_producer_upgrade.rs")
                    && self.function == "rust_producer_upgrades_preserve_source"
                    && reference == "candidate_macro_semantic_ir_candidates");
            // GC counts physical rows to estimate the cost of a cascade.
            // cache_blob_cost.rs:120 builds COUNT queries for background_blob_rows
            // (:29). Its only production callers are the active and stale GC
            // admission checks (core/cache_gc.rs:1872 and store/cache_gc.rs:369
            // at 651f8b29b103). It never decodes or selects IR facts.
            // The fixture only seeds rows.
            let gc_sizing = (self.file.ends_with("/bifrost-core/src/cache_blob_cost.rs")
                && self.function == "semantic_ir_fk_probe_rows_sql"
                && reference == "candidate_macro_semantic_ir_")
                || (self.file.ends_with("/bifrost-core/src/cache_gc.rs")
                    && self.function == "background_collection_defers_repeated_semantic_ir_probes"
                    && reference
                        .split(';')
                        .filter(|statement| statement.contains("candidate_macro_semantic_ir_"))
                        .all(|statement| {
                            statement
                                .trim_start()
                                .starts_with("INSERT INTO candidate_macro_semantic_ir_")
                        }));
            let allowed = downgrade
                || publication_audit
                || gc_sizing
                || (codec
                    && matches!(
                        self.function.as_str(),
                        "table_census" | "insert_semantic_ir_tx" | "sealed_publication_digest"
                    ))
                || (self.file.ends_with("/store/semantic_ir/decode.rs")
                    && self.function == "read_guarded")
                || (self.file.ends_with("/store/semantic_ir/tests.rs")
                    && matches!(
                        self.function.as_str(),
                        "guarded_semantic_ir_sparse_typed_rows_round_trip"
                            | "candidate_macro_rows_have_one_guarded_reader"
                    ))
                || (self.file.ends_with("/store/semantic_ir/mod.rs")
                    && matches!(
                        self.function.as_str(),
                        "semantic_ir_candidate_macro_alternate"
                            | "semantic_ir_candidate_macro_presence"
                    ))
                || (self.file.ends_with("/bifrost-core/src/cache_db.rs")
                    // Migration proofs rebuild a pre-upgrade schema and compare
                    // stored rows, so they cannot use the current-format reader.
                    && matches!(
                        self.function.as_str(),
                        "candidate_macro_migration_preserves_rows_and_publication_lifetime"
                            | "cleanup_chains_upgrade_from_real_pre_m1_schema"
                            | "candidate_records_upgrade_from_real_m2_schema"
                            | "implicit_drop_discharge_migration_preserves_populated_gap_tables"
                            | "guarded_pattern_gap_upgrade_preserves_both_namespaces"
                            | "guard_value_comparison_migration_preserves_legacy_rows"
                            | "actual_borrow_migration_upgrades_a_populated_comparison_cache"
                    ))
                || (self.file.ends_with("/bifrost-tools/src/engine_tests/derivation_identity_upgrade.rs")
                    // The populated 405 upgrade proof names every table that a
                    // later migration creates empty.
                    && self.function
                        == "populated_405_upgrade_clears_only_derived_closure_and_rebuilds_identities");
            if !allowed {
                self.violations
                    .push(format!("{}::{}: {reference}", self.file, self.function));
            }
        }
    }
    impl<'ast> Visit<'ast> for Audit {
        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            let previous = std::mem::replace(&mut self.function, item.sig.ident.to_string());
            // The audit's own strings describe its access policy.
            if item.sig.ident != "candidate_macro_rows_have_one_guarded_reader" {
                syn::visit::visit_item_fn(self, item);
            }
            self.function = previous;
        }
        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            let previous = std::mem::replace(&mut self.function, item.sig.ident.to_string());
            syn::visit::visit_impl_item_fn(self, item);
            self.function = previous;
        }
        fn visit_ident(&mut self, ident: &'ast syn::Ident) {
            let name = ident.to_string();
            if name == "candidate_spec" || name == "read_guarded" {
                self.check(&name);
            }
        }
        fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
            if literal.value().contains("candidate_macro_semantic_ir_") {
                self.check(&literal.value());
            }
        }
        fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
            if self.file.ends_with("/store/semantic_ir/mod.rs")
                && item.mac.path.is_ident("macro_rules")
                && item.ident.as_ref().is_some_and(|ident| ident == "tables")
            {
                return;
            }
            syn::visit::visit_item_macro(self, item);
        }
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            use syn::parse::Parser;
            if let Ok(args) =
                syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                    .parse2(mac.tokens.clone())
            {
                for arg in &args {
                    self.visit_expr(arg);
                }
            } else {
                // Non-expression macros cannot conceal a table name or accessor.
                let tokens = mac.tokens.to_string();
                for marker in [
                    "candidate_macro_semantic_ir_",
                    "candidate_spec",
                    "read_guarded",
                ] {
                    if tokens.contains(marker) {
                        self.check(marker);
                    }
                }
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let repository = root.parent().unwrap();
    let mut pending = ["crates", "src", "tests", "examples", "benches", "scripts"]
        .into_iter()
        .map(|directory| repository.join(directory))
        .filter(|directory| directory.is_dir())
        .collect::<Vec<_>>();
    let mut audit = Audit {
        file: String::new(),
        function: String::new(),
        violations: Vec::new(),
    };
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                // Fixture projects are inputs, not linked application/test code.
                if path.file_name().is_none_or(|name| name != "fixtures") {
                    pending.push(path);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                audit.file = path.to_string_lossy().replace('\\', "/");
                audit
                    .visit_file(&syn::parse_file(&std::fs::read_to_string(path).unwrap()).unwrap());
            }
        }
    }
    assert!(
        audit.violations.is_empty(),
        "unauthorized guarded row access: {:?}",
        audit.violations
    );
    audit.file = "crates/bifrost-store/src/analyzer/store/semantic_ir/decode.rs".into();
    for forbidden in [
        "fn second_reader() { let rows = Table::candidate_spec; }",
        "fn second_reader() { let rows = read_guarded; }",
        "fn second_reader() { const SQL: &str = \"SELECT * FROM candidate_macro_semantic_ir_calls\"; }",
    ] {
        audit.violations.clear();
        audit.visit_file(&syn::parse_file(forbidden).unwrap());
        assert!(!audit.violations.is_empty(), "audit missed {forbidden}");
    }
}

#[test]
fn candidate_macro_rows_cascade_with_publication_deletion() {
    use super::SemanticIrLoweringOutcome;
    use crate::analyzer::semantic::CallSiteId;
    use row_fixture::{EPOCH, fixture, insert};

    let mut fixture = fixture();
    let source_sites = fixture.parts[0].program_point_sources.len();
    let alternate = fixture.parts[0].clone();
    let record =
        crate::analyzer::semantic::CandidateRecord::same_call(&alternate, CallSiteId::new(0));
    fixture.parts[0].attach_candidate_macro_alternate(alternate, vec![record].into_boxed_slice());
    let prepared = super::PreparedSemanticIr::prepare(
        SemanticIrLoweringOutcome::Complete {
            parts: fixture.parts,
        },
        Some(&fixture.flows),
        EPOCH,
        fixture.scope.content,
        row_fixture::SOURCE_BYTES,
    );
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (_, blob_id) = insert(&store, "candidate macro publication cascade", &prepared);

    let conn = store.conn.lock().unwrap();
    let tables = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'candidate_macro_%' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    // Includes the producer-attested point-source relation in both namespaces.
    assert_eq!(tables.len(), 57, "all guarded tables are present");
    let counts = tables
        .iter()
        .map(|table| {
            let count = conn
                .query_row(
                    &format!("SELECT count(*) FROM {table} WHERE blob_id=?1"),
                    [blob_id],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap();
            (table, count)
        })
        .collect::<Vec<_>>();
    assert!(counts.iter().any(|(_, count)| *count > 0), "{counts:?}");
    assert_eq!(
        counts
            .iter()
            .find(|(table, _)| table.as_str() == "candidate_macro_semantic_ir_program_point_sources")
            .map(|(_, count)| *count),
        Some(source_sites as i64)
    );

    conn.execute(
        "DELETE FROM semantic_ir_publications WHERE blob_id=?1",
        [blob_id],
    )
    .unwrap();
    for table in &tables {
        let count = conn
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE blob_id=?1"),
                [blob_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        assert_eq!(count, 0, "{table} retains rows after publication deletion");
    }
    drop(conn);
    let (_, blob_id) = insert(&store, "candidate macro blob cascade", &prepared);
    let conn = store.conn.lock().unwrap();
    let _cascade = crate::analyzer::store::sealed_families::CascadeDelete::new(&conn);
    conn.execute("DELETE FROM blobs WHERE id=?1", [blob_id])
        .unwrap();
    for table in super::Table::ALL
        .iter()
        .map(|table| table.spec().name)
        .chain(tables.iter().map(String::as_str))
    {
        let count: i64 = conn
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE blob_id=?1"),
                [blob_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "{table} retains rows after blob deletion");
    }
}

/// Dispatch metadata is a relational scalar; unspecified producers keep NULL.
#[test]
fn call_target_dispatch_rows_preserve_explicit_kinds_and_legacy_null() {
    use crate::analyzer::semantic::CallTargetDispatch;
    use row_fixture::{fixture, insert, prepare};
    for dispatch in [
        CallTargetDispatch::Unspecified,
        CallTargetDispatch::Static,
        CallTargetDispatch::Special,
        CallTargetDispatch::Virtual,
        CallTargetDispatch::Interface,
    ] {
        let mut fixture = fixture();
        fixture.parts[0].gaps[5].dispatch = dispatch;
        let prepared = prepare(&fixture);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let (_, blob_id) = insert(&store, "dispatch round trip", &prepared);
        let stored: Option<i64> = store
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT subject_b FROM semantic_ir_gaps WHERE blob_id = ?1 AND procedure = 0 AND gap = 5",
                [blob_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            stored.is_none(),
            dispatch == CallTargetDispatch::Unspecified
        );
        let decoded = store.read_semantic_ir(blob_id, &fixture.scope).unwrap();
        assert_eq!(decoded[0].gaps[5].dispatch, dispatch);
    }
}

#[test]
fn cleanup_rows_reject_damage_with_typed_corruption() {
    use row_fixture::{fixture, insert, prepare};
    let mutations = [
        "UPDATE semantic_ir_gaps SET subject = 99 WHERE gap = 0",
        "UPDATE semantic_ir_gaps SET segment_head = 0 WHERE gap = 0",
        "UPDATE semantic_ir_gaps SET segment_head = 99 WHERE subject = 8",
        "UPDATE semantic_ir_gaps SET segment_head = 0, segment_stop = 1 WHERE subject = 8",
        "UPDATE semantic_ir_gaps SET segment_head = NULL, segment_stop = 0 WHERE subject = 8",
        "UPDATE semantic_ir_cleanup_nodes SET parent = node WHERE node = 0",
        "UPDATE semantic_ir_cleanup_nodes SET parent = 99 WHERE node = 1",
        "UPDATE semantic_ir_cleanup_actions SET ordinal = 3 WHERE node = 0",
        "UPDATE semantic_ir_cleanup_actions SET kind = 99 WHERE node = 0",
        "UPDATE semantic_ir_cleanup_actions SET incomplete_evidence = 99 WHERE node = 0",
        "UPDATE semantic_ir_cleanup_owners SET target_value = 99",
        "UPDATE semantic_ir_cleanup_owners SET lifecycle = 99",
        "UPDATE semantic_ir_cleanup_anchors SET head = 0, stop = 1",
        "UPDATE semantic_ir_cleanup_anchors SET head = 99",
        "UPDATE semantic_ir_cleanup_anchors SET projection = 99",
        "UPDATE semantic_ir_cleanup_anchors SET drop_offset = 99999",
        "UPDATE semantic_ir_cleanup_projections SET projection = 4",
        "UPDATE semantic_ir_cleanup_projection_members SET ordinal = 4",
        "UPDATE semantic_ir_cleanup_projection_members SET action_ordinal = 99",
        "UPDATE semantic_ir_cleanup_anchors SET stop = 0",
        "UPDATE semantic_ir_cleanup_owners SET procedure = 99",
        "INSERT INTO semantic_ir_cleanup_projection_members SELECT blob_id, procedure, projection, 1, node, action_ordinal FROM semantic_ir_cleanup_projection_members",
        "UPDATE semantic_ir_cleanup_anchors SET purpose = 99",
    ];
    for mutation in mutations {
        let fixture = fixture();
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let (_, blob_id) = insert(&store, mutation, &prepare(&fixture));
        let conn = store.conn.lock().unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.pragma_update(None, "ignore_check_constraints", true)
            .unwrap();
        assert!(conn.execute(mutation, []).unwrap() > 0, "{mutation}");
        let error = super::decode::read_and_decode(&conn, blob_id, &fixture.scope).unwrap_err();
        assert!(error.is_corrupt(), "{mutation}: {error:?}");
    }
}

#[test]
fn cleanup_publication_failure_rolls_back_all_relations() {
    use row_fixture::{EPOCH, LANG, fixture, prepare};
    let store = AnalyzerStore::open_ephemeral().unwrap();
    store
        .ensure_semantic_ir_producer_epoch(LANG, EPOCH)
        .unwrap();
    let fixture = fixture();
    let prepared = prepare(&fixture);
    let mut conn = store.conn.lock().unwrap();
    conn.execute(
        "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, ?2, 1)",
        rusqlite::params!["1111111111111111111111111111111111111111", LANG],
    )
    .unwrap();
    let blob_id = conn.last_insert_rowid();
    conn.execute_batch("CREATE TEMP TRIGGER reject_cleanup_anchor BEFORE INSERT ON semantic_ir_cleanup_anchors BEGIN SELECT RAISE(ABORT, 'injected cleanup publication failure'); END;").unwrap();
    let tx = conn.transaction().unwrap();
    let error = super::insert_semantic_ir_tx(
        &tx,
        blob_id,
        LANG,
        &prepared,
        &crate::CancellationToken::default(),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("injected cleanup publication failure")
    );
    tx.rollback().unwrap();
    for table in std::iter::once("semantic_ir_publications")
        .chain(super::Table::ALL.iter().map(|table| table.spec().name))
    {
        let count: i64 = conn
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE blob_id = ?1"),
                [blob_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
}
