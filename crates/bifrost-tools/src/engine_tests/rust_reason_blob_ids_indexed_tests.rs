// Real parsed-blob publication, crate-context construction and point rendering.
#[test]
#[hardwon(
    "#15816: shifted store-local blob IDs flipped rendered public evidence array order and completion-reason identities across warm and fresh stores"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#15816: fixture inspects store-local allocations and persisted evidence"
)]
fn rust_reason_indexed_fixture_survives_shifted_blob_allocations() {
    use brokk_bifrost_analysis::analyzer::resolution::ResolutionIncompleteReason;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_context::crate_gap_reason;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::public_completion_details;
    const SOURCE: &str = "use engine::target as alias; fn caller() { alias(); }";
    // The undecided macro invocation sits in the provider crate root, which the
    // consumer's import routes through, so its crate gap is consulted there.
    const PROVIDER_ROOT: &str = "pub mod model;\npub use model::*;\nunknown_macro!();\n";
    const OVERLAY: &str = "use engine::model::target as alias; fn caller() { alias(); }";
    let cancellation = CancellationToken::new();
    let mut fresh = RustRootResolutionOperationFixture::new();
    let mut warm = RustRootResolutionOperationFixture::new();
    // Index unrelated real Rust source before either identical target is
    // published. Keep its parsed rows separate from the selected workspace.
    let padding = "pub struct Unrelated15816; pub fn unrelated15816() {}";
    let (state, _) = parsed_operation_state(
        warm._project_root.path(),
        "padding.rs",
        padding,
        &RustAdapter::for_tests(),
    );
    let oid = Oid::hash_object(ObjectType::Blob, padding.as_bytes()).unwrap();
    let prepared = ConcreteAnalyzerStore::prepare_parsed_blob(
        &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
        warm.generation,
        &RustAdapter::for_tests(),
        state,
    )
    .unwrap();
    let (outcomes, _) = warm
        .store
        .persist_prepared_blobs(vec![prepared], PersistBatchTargets::PRODUCTION)
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    assert!(outcomes[0].error.is_none(), "{:?}", outcomes[0].error);
    let padding_declarations: i64 = warm.store.read_conn().unwrap().query_row(
        "SELECT count(*) FROM source_declarations declaration JOIN blobs blob ON blob.id=declaration.blob_id WHERE blob.blob_oid=?1 AND blob.lang='rust'",
        [oid.to_string()], |row| row.get(0)
    ).unwrap();
    assert!(
        padding_declarations > 0,
        "padding must be parsed and indexed, not merely reserve a blob ID"
    );
    let publish = |fixture: &mut RustRootResolutionOperationFixture| {
        fixture
            .replace_persisted_consumer_and_sources(
                SOURCE,
                &[(RUST_ROOT_PROVIDER_ROOT_PATH, PROVIDER_ROOT)],
            )
            .remove(RUST_ROOT_CONSUMER_PATH)
            .unwrap()
    };
    let fresh_facts = publish(&mut fresh);
    let warm_facts = publish(&mut warm);
    let target_oid = Oid::hash_object(ObjectType::Blob, PROVIDER_ROOT.as_bytes())
        .unwrap()
        .to_string();
    let blob = |fixture: &RustRootResolutionOperationFixture| -> i64 {
        fixture
            .store
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust'",
                [&target_oid],
                |r| r.get(0),
            )
            .unwrap()
    };
    let fresh_blob = blob(&fresh);
    let warm_blob = blob(&warm);
    assert_ne!(
        fresh_blob, warm_blob,
        "real target indexing must shift blobs.id"
    );
    // A shared arena compares backing identity keys, avoiding the false
    // equality of sequential numbers minted independently in two requests.
    let identities = SelectedContextIdentities::new();
    // The crate-gap reason is context-owned: the file context discharges it onto
    // the route that consults it, so it is observed on the point answer, not on
    // the file context's own completion.
    let resolve = |label: &str,
                   fixture: &RustRootResolutionOperationFixture,
                   operation: SelectedResolutionOperation<'_, '_>,
                   facts: &FileResolutionFacts| {
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .unwrap()
        else {
            panic!("crate context cancelled")
        };
        let reference = site_for_identifier(
            facts,
            "alias",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let range = facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .unwrap();
        let outcome = operation
            .resolve_rust_reference(
                *context,
                &SelectedSemanticLocator::for_reference_range(
                    "rust",
                    RUST_ROOT_CONSUMER_PATH,
                    range.start_byte,
                    range.end_byte,
                ),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
            )
            .unwrap();
        let located = match outcome {
            SelectedResolutionOperationOutcome::Native(located) => located,
            SelectedResolutionOperationOutcome::Unavailable(unavailable) => {
                panic!("{label}: native point outcome expected, unavailable: {unavailable:?}")
            }
            SelectedResolutionOperationOutcome::Stale(stale) => {
                panic!("{label}: native point outcome expected, stale: {stale:?}")
            }
            SelectedResolutionOperationOutcome::Cancelled(_) => panic!("cancelled"),
        };
        let answers = match located {
            SelectedResolutionLocated::Found(answers) => answers,
            SelectedResolutionLocated::Missing(missing) => {
                panic!("{label}: point answer expected, reference is missing: {missing:?}")
            }
        };
        only_rust_point_answer(answers)
    };
    let observe = |fixture: &RustRootResolutionOperationFixture,
                   target_blob,
                   persisted_facts: &FileResolutionFacts| {
        let mut operation = fixture.open_ready(&cancellation);
        operation.ready.context_identities = identities.clone();
        // The crate context mints its own reason for each persisted crate gap
        // and discharges it onto descriptors, so it is observed by minting it
        // from the real indexed rows, in the one shared identity arena.
        let gaps = {
            let mut statement = operation.ready.inventory.connection().prepare(
                "SELECT gap.gap_kind, gap.subject, json(gap.detail) FROM rust_resolution_unit_summary_gaps gap WHERE gap.gap_kind='open_export_inventory' AND json_extract(gap.detail,'$.evidence[0].reason')='UnsupportedMacroGeneratedModule' AND EXISTS (SELECT 1 FROM json_tree(gap.detail) item WHERE item.key='member_blob' AND item.atom=?1) ORDER BY gap.subject"
            ).unwrap();
            statement.query_map([target_blob], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)))
                .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        assert!(
            !gaps.is_empty(),
            "macro fixture must publish a blob-bearing crate gap that the context hashes"
        );
        let crate_gap_reasons = gaps
            .iter()
            .map(|(kind, subject, detail)| {
                crate_gap_reason(
                    operation.ready.inventory.connection(),
                    &identities,
                    &[7; 32],
                    kind,
                    subject,
                    detail,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let clean_answer = resolve("persisted", fixture, operation, persisted_facts);
        let clean = clean_answer.resolution.completion().clone();
        let (state, facts) = parsed_operation_source_state(
            fixture._project_root.path(),
            RUST_ROOT_CONSUMER_PATH,
            OVERLAY,
            &RustAdapter::for_tests(),
        );
        let replacement = fixture.publish_counterfactual_content(
            RUST_ROOT_CONSUMER_PATH,
            OVERLAY,
            &state,
            &cancellation,
        );
        let masks = [SelectedResolutionOverlayMask::replacement(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
        )];
        let mut operation = fixture.open_content_selected(&masks, vec![replacement], &cancellation);
        operation.ready.context_identities = identities.clone();
        let answer = resolve("overlay", fixture, operation, &facts);
        let dirty = answer.resolution.completion().clone();
        assert!(
            matches!(&dirty, ResolutionCompletion::Incomplete(_)),
            "overlay divergence must remain incomplete"
        );
        let ResolutionCompletion::Incomplete(dirty_reasons) = &dirty else {
            unreachable!()
        };
        let clean_reasons = match &clean {
            ResolutionCompletion::Incomplete(reasons) => reasons.iter().copied().collect(),
            ResolutionCompletion::Complete => Vec::new(),
        };
        assert!(dirty_reasons.iter().any(|reason| matches!(reason, ResolutionIncompleteReason::UnsupportedSemantic(semantic) if identities.named_reason(*semantic).is_none()) && !clean_reasons.contains(reason)), "changed import route must add the unnamed overlay-divergence reason: clean={clean:?}, dirty={dirty:?}");
        let rendered = (
            public_completion_details(&clean, |_| "semantic".into()),
            public_completion_details(&dirty, |_| "semantic".into()),
            answer.named_reasons.into_iter().collect::<Vec<_>>(),
            answer.inventory_details,
            clean_answer.named_reasons.into_iter().collect::<Vec<_>>(),
            clean_answer.inventory_details,
        );
        (crate_gap_reasons, clean, dirty, rendered)
    };
    let left = observe(&fresh, fresh_blob, &fresh_facts);
    let right = observe(&warm, warm_blob, &warm_facts);
    let mut mismatches = Vec::new();
    if left.3 != right.3 {
        mismatches.push(format!(
            "rendered indexed point: fresh={:?}, warm={:?}",
            left.3, right.3
        ));
    }
    if left.0 != right.0 {
        mismatches.push(format!(
            "crate-gap-reason: fresh={:?}, warm={:?}",
            left.0, right.0
        ));
    }
    if left.1 != right.1 || left.2 != right.2 {
        mismatches.push(format!(
            "reasons on the point answers (persisted/overlay-import-divergence): fresh={:?}/{:?}, warm={:?}/{:?}",
            left.1, left.2, right.1, right.2
        ));
    }
    assert!(
        mismatches.is_empty(),
        "indexed fresh-vs-warm mismatch (blobs.id {fresh_blob}/{warm_blob}):\n{}",
        mismatches.join("\n")
    );
}
