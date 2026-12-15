#[cfg(test)]
#[doc(hidden)]
pub mod rust_departing_root_tests {
    use brokk_bifrost_analysis::analyzer::LanguageAdapter;

    use brokk_bifrost_analysis::native_resolution_test_support::BatchResolutionFragmentSource;

    use brokk_bifrost_analysis::native_resolution_test_support::SelectedTypedFactSource;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;

    use brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionIdentifierRole;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
    use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    use brokk_bifrost_rust::cargo_config::RustCargoConfiguration;
    use brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView;
    use brokk_bifrost_rust::selected_context::RustCallerTargetKind;
    use brokk_bifrost_rust::selected_context::RustCallerTargetProfile;
    use brokk_bifrost_rust::selected_context::RustSelectedManifestMount;
    use brokk_bifrost_rust::selected_context::RustSelectedSourceMount;
    use brokk_bifrost_rust::selected_context::RustSelectedTopologySourceMount;
    use brokk_bifrost_test_macros::hardwon;
    use git2::ObjectType;
    use git2::Oid;
    use rusqlite::params;
    use std::collections::BTreeMap;
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Instant;
    use tree_sitter::Parser;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_analysis::analyzer::resolution::fact_source::FactPageVisitor;

    use brokk_bifrost_analysis::analyzer::resolution::LoweredResolutionFactsWithIdentityCatalog;

    use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::LoweredSemanticRole;

    use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::PreloadedFactResolutionService;

    use brokk_bifrost_analysis::analyzer::resolution::batch::ResolutionBatchMetrics;

    use brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionLookupSemanticRecipe;

    use brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedResolutionContextSet;

    use brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedResolutionContextValidationOutcome;

    use brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedResolutionMountContext;

    use brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedSemanticLocator;

    use brokk_bifrost_analysis::analyzer::resolution::selected_context::visit_selected_root_export_half_pages;

    use brokk_bifrost_analysis::analyzer::resolution::selected_context::visit_selected_root_import_half_pages;

    use brokk_bifrost_rust_analysis::analyzer::rust::adapter::RustAdapter;

    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FileState;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::project::Project;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionContentMountRequest;

    use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionLanguage;

    use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionOverlayMask;

    use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionUnavailable;

    use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;

    use brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore;

    use brokk_bifrost_store::analyzer::store::GenerationId;

    use brokk_bifrost_store::analyzer::store::PersistBatchTargets;

    use brokk_bifrost_store::analyzer::store::Result;

    use brokk_bifrost_store::analyzer::store::StoreError;

    use brokk_bifrost_store::analyzer::store::workspace_inputs::WorkspaceConfigurationInput;

    use brokk_bifrost_store::analyzer::store::WorkspaceFileRow;

    use brokk_bifrost_store::analyzer::store::WorkspaceId;

    use brokk_bifrost_store::analyzer::store::WorkspaceSnapshotId;

    use brokk_bifrost_store::analyzer::store::WorkspaceSnapshots;

    /// Write each edited absolute path's bytes into the fixture and return a
    /// fresh certified project over the saved workspace.
    use brokk_bifrost_core::analyzer::model::CodeUnit;

    use brokk_bifrost_core::hash::HashSet;

    use brokk_bifrost_store::analyzer::store::resolution_operation::LocatedSemantic;

    use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionCompletion;

    use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionIncompleteReason;

    use brokk_bifrost_analysis::analyzer::resolution::engine::ResolutionQuery;

    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId;

    use brokk_bifrost_store::analyzer::store::resolution_operation::rust_reverse::RustReverseRequest;

    use brokk_bifrost_store::analyzer::store::resolution_operation::RustRootHalfScope;

    use brokk_bifrost_rust::selected_context::RustSelectedBuildOutcome;

    use brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedContextIdentities;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedReferenceSearchAnswer;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionContextMetrics;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionLocated;

    use brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedResolutionMountOrdinal;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperation;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationInput;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_stage::SelectedResolutionStageOutcome;

    use brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedRootPathHalf;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustBindingDefinitionUnitsOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustCallerReferenceOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustContextOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustDefinitionSemanticOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustFileContextOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustReferenceAnswer;

    use brokk_bifrost_store::analyzer::store::resolution_operation::rust_reverse::SelectedRustReverseBatchOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_operation::rust_reverse::SelectedRustTargetReferences;

    use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;

    use brokk_bifrost_analysis::analyzer::resolution::fact_source::TypedFactRequest;

    use brokk_bifrost_store::analyzer::store::resolution_operation::heap_pin::heap_pin_bytes;

    use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context;

    use brokk_bifrost_store::analyzer::store::resolution_operation::rust_reverse_rows;

    use brokk_bifrost_store::analyzer::store::resolution_operation::selected_macro_capture_digest;

    use brokk_bifrost_store::analyzer::store::resolution_operation::selected_mount_lookup;

    use brokk_bifrost_store::analyzer::store::resolution_operation::selected_path_key;

    use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::ContextPublicationWorkTrace;

    use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::ProductionSelectedSqlCost;

    use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::begin_production_selected_sql_trace;

    use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::checkpoint_production_selected_sql_trace;

    use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::finish_production_selected_sql_trace;

    use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::point_read_freshness_groups;

    use brokk_bifrost_analysis::analyzer::store::resolution_operation::tests::rust_root_test_support::MutableGenerationProject;

    use brokk_bifrost_analysis::analyzer::store::resolution_operation::tests::rust_root_test_support::assert_store_error_contains;

    use brokk_bifrost_analysis::analyzer::store::resolution_operation::tests::rust_root_test_support::content_mount_request;

    use brokk_bifrost_analysis::analyzer::store::resolution_operation::tests::rust_root_test_support::counterfactual_content_mount;

    use brokk_bifrost_analysis::analyzer::store::resolution_operation::tests::rust_root_test_support::open_ready_operation;

    use brokk_bifrost_analysis::analyzer::store::resolution_operation::tests::rust_root_test_support::parsed_operation_source_state;

    use brokk_bifrost_analysis::analyzer::store::resolution_operation::tests::rust_root_test_support::parsed_operation_state;

    use brokk_bifrost_analysis::analyzer::store::resolution_operation::tests::rust_root_test_support::selected_operation_input;

    use brokk_bifrost_analysis::analyzer::store::resolution_operation::tests::rust_root_test_support::semantic_at;

    use brokk_bifrost_analysis::analyzer::store::resolution_operation::tests::rust_root_test_support::site_for_identifier;

    use brokk_bifrost_analysis::analyzer::store::resolution_operation::tests::rust_root_test_support::with_operation_lexical;
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct RustPrivatePointSummary {
        located: bool,
        definition_ids: Vec<String>,
        complete: bool,
    }

    pub(crate) fn rust_private_point_summaries<'store: 'input, 'input>(
        mut open_operation: impl FnMut() -> SelectedResolutionOperation<'store, 'input>,
        profile: RustCallerTargetProfile,
        facts: &FileResolutionFacts,
        path: &str,
        reference_sites: &[ResolutionSiteId],
        cancellation: &CancellationToken,
    ) -> Vec<RustPrivatePointSummary> {
        reference_sites
            .iter()
            .map(|reference_site| {
                let operation = open_operation();
                let range = facts
                    .sites
                    .iter()
                    .find(|site| site.id == *reference_site)
                    .expect("private Rust reference range");
                let SelectedRustFileContextOutcome::Ready { context, .. } = operation
                    .rust_test_crate_context(profile.clone(), cancellation)
                    .expect("build private Rust point context")
                else {
                    panic!("private Rust point context must be ready")
                };
                let outcome = operation
                    .resolve_rust_reference(
                        *context,
                        &SelectedSemanticLocator::for_reference_range(
                            "rust",
                            path,
                            range.start_byte,
                            range.end_byte,
                        ),
                        cancellation,
                        &mut SelectedResolutionContextMetrics,
                    )
                    .expect("resolve private Rust point");
                match outcome {
                    SelectedResolutionOperationOutcome::Native(
                        SelectedResolutionLocated::Found(answer),
                    ) => {
                        let answer = only_rust_point_answer(answer);
                        RustPrivatePointSummary {
                            located: true,
                            definition_ids: answer
                                .definitions
                                .iter()
                                .map(|definition| definition.declaration_id().to_string())
                                .collect(),
                            complete: matches!(
                                answer.resolution.binding().completion(),
                                ResolutionCompletion::Complete
                            ),
                        }
                    }
                    SelectedResolutionOperationOutcome::Native(
                        SelectedResolutionLocated::Missing(_),
                    ) => RustPrivatePointSummary {
                        located: false,
                        definition_ids: Vec::new(),
                        complete: false,
                    },
                    SelectedResolutionOperationOutcome::Unavailable(reason) => {
                        panic!("private Rust point operation unavailable: {reason:?}")
                    }
                    SelectedResolutionOperationOutcome::Stale(reason) => {
                        panic!("private Rust point operation stale: {reason:?}")
                    }
                    SelectedResolutionOperationOutcome::Cancelled(completion) => {
                        panic!("private Rust point operation cancelled: {completion:?}")
                    }
                }
            })
            .collect()
    }

    pub(crate) const RUST_ROOT_WORKSPACE_ID: &str =
        "7474747474747474747474747474747474747474747474747474747474747474";

    pub(crate) const RUST_ROOT_CONSUMER_PATH: &str = "app/src/lib.rs";

    pub(crate) const RUST_ROOT_PROVIDER_ROOT_PATH: &str = "engine/src/lib.rs";

    pub(crate) const RUST_ROOT_PROVIDER_PATH: &str = "engine/src/model.rs";

    pub(crate) const RUST_ROOT_CONSUMER_SOURCE: &str = concat!(
        "use engine::target as alias;\n",
        "use engine::model::target as direct_alias;\n",
        "fn caller() -> usize { alias() + direct_alias() }\n",
    );

    pub(crate) const RUST_ROOT_PROVIDER_ROOT_SOURCE: &str = "pub mod model;\npub use model::*;\n";

    /// A consumer line whose receiver type this crate cannot resolve, so the call
    /// is answered by a deferred member owner lookup on the member's name.
    pub(crate) const RUST_ROOT_SHARED_MEMBER_CALLER: &str =
        "pub fn probe(value: Unresolved) -> usize { value.shared_member() }\n";

    /// A consumer line whose receiver is a primitive, so the member call asks
    /// whether the owner is an intrinsic type before it calls the owner a producer
    /// shortfall.
    pub(crate) const RUST_ROOT_INTRINSIC_OWNER_CALLER: &str =
        "pub fn intrinsic_probe(value: usize) -> usize { value.shared_member() }\n";

    /// The default scale file: one free function named for its index that no other
    /// file in the fixture mentions.
    pub(crate) fn default_scale_source(index: usize) -> String {
        format!("pub fn scale_{index:04}() -> usize {{ {index} }}\n")
    }

    /// A file of the unrelated third crate that resolves completely.
    pub(crate) fn default_unrelated_source(index: usize) -> String {
        format!("pub fn unrelated_{index:04}() -> usize {{ {index} }}\n")
    }

    /// A file of the unrelated third crate whose own resolution cannot complete:
    /// the parameter names a type this workspace does not declare and the body
    /// calls a member on it.
    pub(crate) fn gapped_unrelated_source(index: usize) -> String {
        gapped_source("unrelated", "UnresolvedUnrelated", index)
    }

    /// A scale file of the consumer's own crate whose resolution cannot complete,
    /// in the same shape as `gapped_unrelated_source`: the parameter names a type
    /// this workspace does not declare and the body calls a member on it.
    ///
    /// The scale files are mounted under `app/src`, so their gaps are inside the
    /// consumer's dependency closure and the unrelated crate's gaps are outside it.
    pub(crate) fn gapped_scale_source(index: usize) -> String {
        gapped_source("scale", "UnresolvedInClosure", index)
    }

    pub(crate) fn gapped_source(
        function_stem: &str,
        unresolved_type: &str,
        index: usize,
    ) -> String {
        format!(
            "pub fn {function_stem}_{index:04}(value: {unresolved_type}) -> usize {{ value.unresolved_member() }}\n"
        )
    }

    /// A scale file that mentions one shared member name without declaring it.
    /// File 0 is the single blob that declares a member under that name.
    pub(crate) fn deferred_member_lookup_scale_source(index: usize) -> String {
        if index == 0 {
            "pub struct Holder;\nimpl Holder { pub fn shared_member(&self) -> usize { 0 } }\n"
                .to_owned()
        } else {
            format!(
                "pub fn scale_{index:04}(value: Unresolved) -> usize {{ value.shared_member() }}\n"
            )
        }
    }

    pub(crate) const RUST_ROOT_PROVIDER_SOURCE: &str =
        "pub fn target() -> usize { 1 }\npub fn unrelated() -> usize { 2 }\n";

    /// One reverse answer per target, obtained the way the shipped reverse route
    /// obtains it.
    ///
    /// `with_rust_row_reverse_queries` is what `with_rust_selected_reverse_queries`
    /// runs for every MCP reverse tool, and its `confirm` callback is the forward
    /// point request that turns a candidate site into a proven reference.
    /// Production builds that callback from the analyzer
    /// (`rust/selected_reverse.rs::confirm_rust_reverse_references`); here the
    /// fixture uses the reverse route's selected operation and the same per-site
    /// budget, so these tests exercise the operation reuse that production uses.
    pub(crate) fn rust_row_reverse_answers(
        fixture: &RustRootResolutionOperationFixture,
        targets: &[CodeUnit],
        cancellation: &CancellationToken,
    ) -> Vec<SelectedRustTargetReferences> {
        let operation = fixture.open_ready(cancellation);
        let outcome = operation
            .with_rust_row_reverse_queries(
                None,
                None,
                cancellation,
                |confirming, root, locators| {
                    rust_reverse_rows::confirm_rust_reverse_references(
                        confirming,
                        root,
                        locators,
                        cancellation,
                    )
                },
                |_| Ok(()),
                |queries| {
                    let candidates = queries
                        .candidate_sets(targets)?
                        .expect("the fixture's reverse targets have candidate sets");
                    match queries.references_to(
                        targets,
                        &candidates,
                        RustReverseRequest::References,
                    )? {
                        SelectedRustReverseBatchOutcome::Ready(answers) => Ok(answers),
                        SelectedRustReverseBatchOutcome::Unavailable(reason) => {
                            panic!("the fixture's reverse batch must be available: {reason:?}")
                        }
                        SelectedRustReverseBatchOutcome::Cancelled => {
                            panic!("an uncancelled reverse batch must be ready")
                        }
                    }
                },
            )
            .expect("the row reverse route is an operational result");
        let SelectedResolutionOperationOutcome::Native(answers) = outcome else {
            panic!("an unchanged selected workspace must publish native reverse answers");
        };
        answers
    }

    pub(crate) fn rust_workspace_reverse_with_unresolved_prefix()
    -> (SelectedReferenceSearchAnswer, SelectedReferenceSearchAnswer) {
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture
            .replace_persisted_consumer_source("pub fn caller() -> usize { Missing::target() }\n");
        let callee = site_for_identifier(
            &fixture.consumer_facts,
            "target",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        assert!(
            fixture
                .consumer_facts
                .identifiers
                .iter()
                .any(|identifier| { identifier.site == callee && identifier.qualifier.is_some() })
        );
        assert!(
            fixture
                .consumer_facts
                .binding_projections
                .iter()
                .any(|projection| projection.reference == callee),
            "the qualified callee has the projection required for a typed route obligation"
        );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let (halves, _) = operation
            .rust_root_halves(
                &RustRootHalfScope::new(
                    operation.mounts().unwrap().iter(),
                    operation.mounts().unwrap().iter(),
                ),
                &cancellation,
                None,
            )
            .expect("read selected native root halves")
            .expect("uncancelled root inventory must exhaust");
        let prefixes = halves
            .iter()
            .filter_map(|half| match half {
                SelectedRootPathHalf::Reference {
                    prefix_reference: Some(_),
                    token,
                    demand,
                    ..
                } => Some((*token, *demand)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(prefixes.len(), 1, "fixture prefix halves: {prefixes:?}");
        let (_, demand) = prefixes[0];
        assert_eq!(
            demand,
            ResolutionLookupSemanticRecipe::new(
                Language::Rust,
                ResolutionNamespace::Value,
                "target"
            )
            .semantic(&operation.ready.shared_names()),
            "the unresolved route retains its structured terminal demand"
        );
        assert_ne!(
            demand,
            ResolutionLookupSemanticRecipe::new(
                Language::Rust,
                ResolutionNamespace::Value,
                "unrelated",
            )
            .semantic(&operation.ready.shared_names()),
            "the other declaration has a disjoint terminal demand"
        );
        drop(operation);
        rust_workspace_reverse_provider_targets(&fixture, &cancellation)
    }

    pub(crate) fn rust_workspace_reverse_provider_targets(
        fixture: &RustRootResolutionOperationFixture,
        cancellation: &CancellationToken,
    ) -> (SelectedReferenceSearchAnswer, SelectedReferenceSearchAnswer) {
        let operation = fixture.open_ready(cancellation);
        let SelectedRustBindingDefinitionUnitsOutcome::Ready(units) = operation
            .rust_binding_definition_units(cancellation)
            .expect("read selected declaration inventory")
        else {
            panic!("uncancelled declaration inventory must be ready");
        };
        let targets = ["target", "unrelated"].map(|name| {
            units
                .values()
                .find(|unit| {
                    unit.source().rel_path() == Path::new(RUST_ROOT_PROVIDER_PATH)
                        && unit.short_name() == name
                })
                .cloned()
                .expect("fixture provider declaration")
        });
        drop(operation);
        let answers = rust_row_reverse_answers(fixture, &targets, cancellation);
        let mut answers = answers.into_iter();
        let matching = answers.next().expect("matching-demand target answer");
        let disjoint = answers.next().expect("disjoint-demand target answer");
        assert!(answers.next().is_none());
        assert_eq!(matching.target, targets[0]);
        assert_eq!(disjoint.target, targets[1]);
        (matching.search, disjoint.search)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5671: a failed queue item must retire its reader before another item can panic during cleanup"
    )]
    fn selected_queue_merges_in_item_order_and_keeps_the_first_error() {
        use brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionIdentityTranslation;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::CapturedSelectedResolutionInput;
        use brokk_bifrost_analysis::analyzer::store::worker_transport::{
            WorkerAnswer, schedule_selected_queue,
        };
        use std::sync::{Barrier, Mutex};

        struct Answer(usize);
        impl WorkerAnswer for Answer {
            fn translate(self, _: &impl ResolutionIdentityTranslation) -> Self {
                self
            }
        }
        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let input = SelectedResolutionOperationInput::new(
            &fixture.project,
            &fixture.workspace_id,
            &fixture.snapshots,
            &fixture.languages,
            &[],
        );
        let captured = CapturedSelectedResolutionInput::capture(&input);
        let SelectedResolutionOperationOpenOutcome::Ready(owner) = fixture
            .store
            .open_selected_resolution_operation(input, &cancellation)
            .expect("owner operation")
        else {
            panic!("ready owner");
        };
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        for failure in [None, Some(false), Some(true)] {
            let after_first_result = Barrier::new(2);
            let completed = Mutex::new(Vec::new());
            let (results, provisional) = pool.install(|| {
                let mut provisional = Vec::new();
                let results = schedule_selected_queue(
                    &fixture.store,
                    &captured,
                    &[0, 1, 2, 3],
                    &[3, 0, 2, 1],
                    2,
                    &cancellation,
                    |_, &index| {
                        // On failure, hold both workers at their first item so
                        // neither can drain the lower-index failure's slot.
                        // On success, item 2 proves item 3 has already returned.
                        if index == 0 || (failure.is_some() && index == 3) {
                            after_first_result.wait();
                        }
                        completed.lock().unwrap().push(index);
                        if failure.is_none() && index == 2 {
                            after_first_result.wait();
                        }
                        if let Some(panic) = failure {
                            if panic {
                                panic!("item {index}");
                            }
                            return Err(StoreError::new(format!("item {index}")));
                        }
                        Ok(SelectedResolutionOperationOutcome::Native(Answer(index)))
                    },
                    |index, answer| {
                        assert_eq!(index, provisional.len());
                        provisional.push(answer);
                        Ok(())
                    },
                )
                .expect("queue consumer succeeds");
                (results, provisional)
            });
            let completed = completed.into_inner().unwrap();
            if failure.is_some() {
                assert_eq!(
                    completed.len(),
                    2,
                    "neither failed worker takes another item"
                );
                assert!(completed.contains(&0) && completed.contains(&3));
            } else {
                assert_eq!(completed.len(), 4);
                assert!(
                    completed.iter().position(|&i| i == 3) < completed.iter().position(|&i| i == 0)
                );
            }
            assert!(
                results.iter().all(Option::is_some),
                "failure drains every slot"
            );
            let answers = provisional
                .into_iter()
                .map(|answer| answer.reintern(&owner, [], &cancellation).unwrap().0)
                .collect::<Vec<_>>();
            let mut errors = Vec::new();
            for result in results {
                match result.expect("dispatched item") {
                    Ok(SelectedResolutionOperationOutcome::Native(())) => {}
                    Err(error) => errors.push(error.to_string()),
                    _ => panic!("unexpected selected outcome"),
                }
            }
            if let Some(panic) = failure {
                assert!(answers.is_empty());
                let own_error = |index| {
                    if panic {
                        format!("selected worker panicked for item {index}: item {index}")
                    } else {
                        format!("item {index}")
                    }
                };
                assert_eq!(errors.len(), 4);
                assert_eq!(
                    errors[0],
                    own_error(0),
                    "the lowest-index item's own failure is reported first"
                );
                assert_eq!(errors[3], own_error(3));
                // Whichever worker retires first drains the unclaimed slots
                // with its own item's failure.
                for drained in &errors[1..3] {
                    assert!(
                        *drained == own_error(0) || *drained == own_error(3),
                        "a drained slot carries a retiring item's failure: {errors:?}"
                    );
                }
            } else {
                assert!(errors.is_empty());
                assert_eq!(answers, [0, 1, 2, 3]);
            }
        }
    }

    struct QueueAnswer(usize);

    impl brokk_bifrost_analysis::analyzer::store::worker_transport::WorkerAnswer for QueueAnswer {
        fn translate(
            self,
            _: &impl brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionIdentityTranslation,
        ) -> Self {
            self
        }
    }

    #[test]
    fn selected_queue_delivers_ordered_prefix_before_workers_finish() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::CapturedSelectedResolutionInput;
        use brokk_bifrost_store::analyzer::store::worker_transport::schedule_selected_queue;
        use std::cell::RefCell;
        use std::rc::Rc;
        use std::sync::{Mutex, mpsc};
        use std::time::Duration;

        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let input = SelectedResolutionOperationInput::new(
            &fixture.project,
            &fixture.workspace_id,
            &fixture.snapshots,
            &fixture.languages,
            &[],
        );
        let captured = CapturedSelectedResolutionInput::capture(&input);
        let SelectedResolutionOperationOpenOutcome::Ready(owner) = fixture
            .store
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("ready owner")
        };
        let (first_done, wait_first) = mpsc::channel();
        let wait_first = Mutex::new(wait_first);
        let (release, wait_release) = mpsc::channel();
        let wait_release = Mutex::new(wait_release);
        let completed = Mutex::new(Vec::new());
        let delivered = Rc::new(RefCell::new(Vec::new()));
        let owner_thread = std::thread::current().id();
        {
            let results = schedule_selected_queue(
                &fixture.store,
                &captured,
                &[0, 1, 2, 3],
                &[1, 0, 2, 3],
                2,
                &cancellation,
                |_, &index| {
                    if index == 0 {
                        wait_first
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(30))
                            .unwrap();
                    }
                    if index >= 2 {
                        wait_release
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(30))
                            .unwrap();
                    }
                    completed.lock().unwrap().push(index);
                    if index == 1 {
                        first_done.send(()).unwrap();
                    }
                    Ok(SelectedResolutionOperationOutcome::Native(QueueAnswer(
                        index,
                    )))
                },
                |index, answer| {
                    assert_eq!(std::thread::current().id(), owner_thread);
                    assert_eq!(index, delivered.borrow().len());
                    delivered
                        .borrow_mut()
                        .push(answer.reintern(&owner, [], &cancellation)?.0);
                    if index == 1 {
                        release.send(()).unwrap();
                        release.send(()).unwrap();
                    }
                    Ok(())
                },
            )
            .unwrap();
            assert!(results.iter().all(|slot| matches!(
                slot,
                Some(Ok(SelectedResolutionOperationOutcome::Native(())))
            )));
        }
        assert_eq!(*delivered.borrow(), [0, 1, 2, 3]);
        let completed = completed.into_inner().unwrap();
        assert_eq!(&completed[..2], &[1, 0]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5671: a retiring queue worker turned an Unavailable item into a generic request error at W > 1"
    )]
    fn selected_queue_retirement_keeps_the_failing_items_outcome() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::CapturedSelectedResolutionInput;
        use brokk_bifrost_store::analyzer::store::worker_transport::schedule_selected_queue;

        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let input = SelectedResolutionOperationInput::new(
            &fixture.project,
            &fixture.workspace_id,
            &fixture.snapshots,
            &fixture.languages,
            &[],
        );
        let captured = CapturedSelectedResolutionInput::capture(&input);
        let reason = SelectedResolutionUnavailable::GoContextUnavailable {
            persisted_relative_path: "pkg/a.go".to_owned(),
        };
        let mut delivered = Vec::new();
        // One worker answers item 0, then item 1 is Unavailable. Retirement
        // invalidates the already delivered slot 0 and drains slot 2; every
        // slot must report item 1's own outcome, as the inline path would.
        let results = schedule_selected_queue(
            &fixture.store,
            &captured,
            &[0, 1, 2],
            &[0, 1, 2],
            1,
            &cancellation,
            |_, &index| {
                Ok(if index == 1 {
                    SelectedResolutionOperationOutcome::Unavailable(reason.clone())
                } else {
                    SelectedResolutionOperationOutcome::Native(QueueAnswer(index))
                })
            },
            |index, _| {
                delivered.push(index);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(delivered, [0]);
        assert_eq!(results.len(), 3);
        for slot in &results {
            assert!(
                matches!(
                    slot,
                    Some(Ok(SelectedResolutionOperationOutcome::Unavailable(actual))) if actual == &reason
                ),
                "every slot carries item 1's Unavailable outcome"
            );
        }
    }

    #[test]
    fn selected_queue_finish_failure_invalidates_delivered_slot() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::CapturedSelectedResolutionInput;
        use brokk_bifrost_store::analyzer::store::worker_transport::schedule_selected_queue;
        use std::sync::{Mutex, mpsc};
        use std::time::Duration;

        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let input = SelectedResolutionOperationInput::new(
            &fixture.project,
            &fixture.workspace_id,
            &fixture.snapshots,
            &fixture.languages,
            &[],
        );
        let captured = CapturedSelectedResolutionInput::capture(&input);
        let (entered, wait_entered) = mpsc::channel();
        let (release, wait_release) = mpsc::channel();
        let wait_release = Mutex::new(wait_release);
        let mut delivered = Vec::new();
        let results = schedule_selected_queue(
            &fixture.store,
            &captured,
            &[0, 1],
            &[0, 1],
            1,
            &cancellation,
            |_, &index| {
                if index == 1 {
                    entered.send(()).unwrap();
                    wait_release
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(30))
                        .unwrap();
                }
                Ok(SelectedResolutionOperationOutcome::Native(QueueAnswer(
                    index,
                )))
            },
            |index, _| {
                delivered.push(index);
                if index == 0 {
                    wait_entered.recv_timeout(Duration::from_secs(30)).unwrap();
                    cancellation.cancel();
                    release.send(()).unwrap();
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(delivered.first(), Some(&0));
        assert!(matches!(
            &results[0],
            Some(Ok(SelectedResolutionOperationOutcome::Cancelled(_)))
        ));
    }

    #[test]
    fn selected_queue_inside_single_thread_pool_completes() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::CapturedSelectedResolutionInput;
        use brokk_bifrost_store::analyzer::store::worker_transport::schedule_selected_queue;

        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let input = SelectedResolutionOperationInput::new(
            &fixture.project,
            &fixture.workspace_id,
            &fixture.snapshots,
            &fixture.languages,
            &[],
        );
        let captured = CapturedSelectedResolutionInput::capture(&input);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        pool.install(|| {
            assert!(rayon::current_thread_index().is_some());
            let mut delivered = Vec::new();
            let results = schedule_selected_queue(
                &fixture.store,
                &captured,
                &[0, 1, 2, 3],
                &[3, 0, 2, 1],
                4,
                &cancellation,
                |_, &index| {
                    Ok(SelectedResolutionOperationOutcome::Native(QueueAnswer(
                        index,
                    )))
                },
                |index, _| {
                    delivered.push(index);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(delivered, [0, 1, 2, 3]);
            assert!(results.iter().all(|slot| matches!(
                slot,
                Some(Ok(SelectedResolutionOperationOutcome::Native(())))
            )));
        });
    }

    #[test]
    pub(crate) fn rust_workspace_reverse_retains_matching_unresolved_prefix_gap() {
        let (matching, _) = rust_workspace_reverse_with_unresolved_prefix();
        assert!(matching.references().is_empty(), "{matching:?}");
        assert!(
            matches!(matching.completion(), ResolutionCompletion::Incomplete(_)),
            "an unresolved matching route cannot certify target absence: {matching:?}"
        );
        assert!(
            !matching
                .completion()
                .contains_reason(ResolutionIncompleteReason::Cancelled),
            "the retained uncertainty is semantic, not cancellation: {matching:?}"
        );
    }

    #[test]
    pub(crate) fn rust_workspace_reverse_unrelated_prefix_does_not_taint_absence() {
        let (_, disjoint) = rust_workspace_reverse_with_unresolved_prefix();
        assert!(disjoint.references().is_empty(), "{disjoint:?}");
        assert_eq!(
            disjoint.completion(),
            &ResolutionCompletion::Complete,
            "an unresolved route to another terminal demand cannot hide callers of this declaration"
        );
    }

    #[test]
    pub(crate) fn rust_workspace_reverse_preserves_unresolved_prefix_through_renamed_reexports() {
        for (exports, call) in [
            (
                "pub mod facade { pub use engine::model::target as renamed; }\n",
                "pub fn caller() -> usize { Missing::renamed() }\n",
            ),
            (
                concat!(
                    "pub mod facade { pub use engine::model::target as renamed; }\n",
                    "pub mod outer { pub use crate::facade::renamed as again; }\n",
                ),
                "pub fn caller() -> usize { Missing::again() }\n",
            ),
        ] {
            let mut fixture = RustRootResolutionOperationFixture::new();
            fixture.replace_persisted_consumer_source(exports);
            let cancellation = CancellationToken::new();
            let (baseline, baseline_disjoint) =
                rust_workspace_reverse_provider_targets(&fixture, &cancellation);
            assert!(!baseline.references().is_empty(), "{exports}: {baseline:?}");
            assert_eq!(
                baseline.completion(),
                &ResolutionCompletion::Complete,
                "the reexport chain itself must be complete: {exports}"
            );
            assert_eq!(
                baseline_disjoint.completion(),
                &ResolutionCompletion::Complete,
                "the reexports do not introduce uncertainty for the other declaration: {exports}"
            );

            fixture.replace_persisted_consumer_source(&format!("{exports}{call}"));
            let (matching, disjoint) =
                rust_workspace_reverse_provider_targets(&fixture, &cancellation);
            assert!(!matching.references().is_empty(), "{call}: {matching:?}");
            assert!(
                matches!(matching.completion(), ResolutionCompletion::Incomplete(_)),
                "an unresolved exposed alias must retain uncertainty through the reexport chain: {call}: {matching:?}"
            );
            assert!(
                !matching
                    .completion()
                    .contains_reason(ResolutionIncompleteReason::Cancelled),
                "the alias uncertainty must be semantic: {matching:?}"
            );
            assert!(disjoint.references().is_empty(), "{disjoint:?}");
            assert_eq!(
                disjoint.completion(),
                &ResolutionCompletion::Complete,
                "the alias chain must not spread its route uncertainty to an unrelated declaration: {call}"
            );
        }
    }

    #[test]
    pub(crate) fn rust_workspace_reverse_preserves_unknown_prefix_gap_with_value_projection() {
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_source("pub fn caller() { Missing::target; }\n");
        let reference = site_for_identifier(
            &fixture.consumer_facts,
            "target",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        assert!(
            fixture.consumer_facts.identifiers.iter().any(|identifier| {
                identifier.site == reference && identifier.qualifier.is_some()
            })
        );
        assert!(
            fixture
                .consumer_facts
                .binding_projections
                .iter()
                .any(|projection| projection.reference == reference),
            "a qualified value now has a terminal projection, but that cannot resolve an unknown prefix"
        );
        let cancellation = CancellationToken::new();
        let (matching, _) = rust_workspace_reverse_provider_targets(&fixture, &cancellation);
        assert!(matching.references().is_empty(), "{matching:?}");
        assert!(
            matches!(matching.completion(), ResolutionCompletion::Incomplete(_)),
            "an unknown prefix cannot become complete target absence: {matching:?}"
        );
        assert!(
            !matching
                .completion()
                .contains_reason(ResolutionIncompleteReason::Cancelled),
            "the unknown prefix is semantic uncertainty: {matching:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4460: reverse confirmation must reuse its selected operation"
    )]
    pub(crate) fn selected_rust_associated_and_self_reverse_preserve_coordinate_roles_and_uncertainty()
     {
        for extra_call in ["", "Self::make();", "Missing::make();"] {
            let mut fixture = RustRootResolutionOperationFixture::new();
            let source = format!(
                "pub struct Service;\n\
             impl Service {{\n\
                 pub fn make() {{}}\n\
                 pub fn run(&self) {{}}\n\
                 pub fn caller(&self) {{ Service::make(); self.run(); {extra_call} }}\n\
             }}\n\
             pub fn disjoint() {{}}\n"
            );
            let (state, facts) = fixture.replace_persisted_consumer_source(&source);
            let names = facts
                .names
                .iter()
                .map(|name| (name.id, name.spelling.as_str()))
                .collect::<BTreeMap<_, _>>();
            let mut calls = facts
                .identifiers
                .iter()
                .filter(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Reference
                        && matches!(names[&identifier.name], "make" | "run")
                })
                .collect::<Vec<_>>();
            calls.sort_by_key(|identifier| {
                facts
                    .sites
                    .iter()
                    .find(|site| site.id == identifier.site)
                    .expect("positioned member reference")
                    .start_byte
            });
            assert_eq!(calls.len(), if extra_call.is_empty() { 2 } else { 3 });
            assert_eq!(names[&calls[0].name], "make");
            assert_eq!(calls[0].namespace, ResolutionNamespace::Value);
            assert_eq!(names[&calls[1].name], "run");
            assert_eq!(calls[1].namespace, ResolutionNamespace::Callable);
            assert!(
                calls
                    .iter()
                    .all(|identifier| identifier.qualifier.is_some())
            );
            let call_sites = calls
                .iter()
                .map(|identifier| identifier.site)
                .collect::<Vec<_>>();
            let self_qualified = extra_call == "Self::make();";
            if let Some(unresolved) = calls.get(2) {
                let route = facts
                    .root_references
                    .iter()
                    .find(|root| root.reference == unresolved.site);
                // `Self` in an impl is the implementing type (Rust reference,
                // "implementations"), and it can never name a module or a crate.
                // That is a fact about what the prefix resolves to, not a reason
                // to withhold the route: the root reference is what carries a
                // member demand to the type the prefix resolves to, and it is how
                // `Foo::member` reaches the trait `Foo` implements. `Self::member`
                // therefore publishes the same route an ordinary Type-prefixed
                // path publishes, anchored on its own positioned Type prefix.
                let route = route.unwrap_or_else(|| {
                    panic!("{extra_call}: every Type-prefixed path retains its route")
                });
                let prefix = route
                    .prefix_reference
                    .expect("the route retains a positioned Type prefix");
                let prefix = facts
                    .identifiers
                    .iter()
                    .find(|identifier| identifier.site == prefix)
                    .expect("the prefix is an exact source reference");
                assert_eq!(prefix.namespace, ResolutionNamespace::Type);
                assert!(matches!(names[&prefix.name], "Self" | "Missing"));
                assert!(
                    !facts.identifiers.iter().any(|identifier| {
                        identifier.role == ResolutionIdentifierRole::Declaration
                            && identifier.namespace == ResolutionNamespace::Type
                            && identifier.name == prefix.name
                    }),
                    "the fixture must not invent an implicit Self binder"
                );
            }
            let cancellation = CancellationToken::new();
            let points = rust_private_point_summaries(
                || fixture.open_ready(&cancellation),
                fixture.profile.clone(),
                &facts,
                RUST_ROOT_CONSUMER_PATH,
                &call_sites,
                &cancellation,
            );
            for (point, name) in points.iter().take(2).zip(["make", "run"]) {
                let definition = state
                    .declarations
                    .iter()
                    .find(|definition| definition.identifier() == name)
                    .expect("the fixture declares each selected member once");
                assert!(point.located, "{extra_call}: {point:?}");
                assert_eq!(
                    point.definition_ids,
                    [definition.declaration_id().to_string()]
                );
                assert!(point.complete, "{extra_call}: {point:?}");
            }
            if let Some(point) = points.get(2) {
                assert!(point.located, "{extra_call}: {point:?}");
                if self_qualified {
                    // `Self::make()` resolves through the enclosing owner with no
                    // binder uncertainty: `Self` in an impl is the implementing
                    // type (Rust reference, "implementations").
                    let definition = state
                        .declarations
                        .iter()
                        .find(|definition| definition.identifier() == "make")
                        .expect("the fixture declares each selected member once");
                    assert_eq!(
                        point.definition_ids,
                        [definition.declaration_id().to_string()],
                        "{extra_call}: {point:?}"
                    );
                    assert!(point.complete, "{extra_call}: {point:?}");
                } else {
                    assert!(point.definition_ids.is_empty(), "{extra_call}: {point:?}");
                    assert!(
                        !point.complete,
                        "an unresolved Type prefix must retain binding uncertainty: {extra_call}: {point:?}"
                    );
                }
            }

            let operation = fixture.open_ready(&cancellation);
            let SelectedRustBindingDefinitionUnitsOutcome::Ready(units) = operation
                .rust_binding_definition_units(&cancellation)
                .expect("read exact selected member definitions")
            else {
                panic!("uncancelled definition inventory must be ready")
            };
            let targets = ["make", "run", "disjoint"].map(|name| {
                let declaration = state
                    .declarations
                    .iter()
                    .find(|definition| definition.identifier() == name)
                    .expect("fixture target declaration")
                    .declaration_id();
                units
                    .values()
                    .find(|unit| unit.declaration_id() == declaration)
                    .cloned()
                    .expect("fixture target definition")
            });
            drop(operation);
            let answers = rust_row_reverse_answers(&fixture, &targets, &cancellation);
            assert_eq!(answers.len(), 3);
            for (index, answer) in answers.iter().enumerate() {
                assert_eq!(answer.target, targets[index]);
                let mut expected_sites = if index < 2 {
                    vec![call_sites[index]]
                } else {
                    Vec::new()
                };
                if index == 0 && self_qualified {
                    // `Self::make()` is a real reference to `Service::make`:
                    // `Self` in an impl is the implementing type (Rust reference,
                    // "implementations"). Reverse search publishes both sites.
                    expected_sites.push(call_sites[2]);
                }
                // Publication order across distinct references is not part of this
                // contract; compare the site sets.
                expected_sites.sort_unstable();
                let mut actual_sites = answer
                    .search
                    .source_sites()
                    .iter()
                    .map(|site| {
                        assert_eq!(site.file().rel_path(), Path::new(RUST_ROOT_CONSUMER_PATH));
                        assert!(answer.search.references().contains(&site.reference()));
                        site.metadata()
                            .expect("selected source reference metadata")
                            .site()
                    })
                    .collect::<Vec<_>>();
                actual_sites.sort_unstable();
                assert_eq!(actual_sites, expected_sites, "{extra_call}: {answer:?}");
                assert_eq!(answer.search.references().len(), expected_sites.len());
                if index == 0 && !extra_call.is_empty() && !self_qualified {
                    assert!(
                        matches!(
                            answer.search.completion(),
                            ResolutionCompletion::Incomplete(_)
                        ),
                        "unresolved matching associated route cannot certify complete coverage: {extra_call}: {answer:?}"
                    );
                    assert!(
                        !answer
                            .search
                            .completion()
                            .contains_reason(ResolutionIncompleteReason::Cancelled)
                    );
                } else {
                    assert_eq!(
                        answer.search.completion(),
                        &ResolutionCompletion::Complete,
                        "valid members and disjoint absence retain complete coverage: {extra_call}: {answer:?}"
                    );
                }
            }
        }
    }

    pub(crate) const RUST_PRIVATE_INHERENT_SOURCE: &str = concat!(
        "pub mod model {\n",
        "    pub struct Service;\n",
        "    impl Service {\n",
        "        fn hidden(&self) -> usize { 1 }\n",
        "        pub fn same(&self) -> usize { self.hidden() }\n",
        "    }\n",
        "    pub mod child {\n",
        "        pub fn descendant(value: super::Service) -> usize { value.hidden() }\n",
        "    }\n",
        "}\n",
        "pub mod sibling {\n",
        "    pub fn outside(value: super::model::Service) -> usize { value.hidden() }\n",
        "}\n",
    );

    #[doc(hidden)]
    pub struct RustRootResolutionOperationFixture {
        #[doc(hidden)]
        pub store: ConcreteAnalyzerStore,
        #[doc(hidden)]
        pub _project_root: tempfile::TempDir,
        project: MutableGenerationProject,
        #[doc(hidden)]
        pub generation: GenerationId,
        #[doc(hidden)]
        pub workspace_id: WorkspaceId,
        #[doc(hidden)]
        pub snapshots: WorkspaceSnapshots,
        languages: Vec<SelectedResolutionLanguage>,
        profile: RustCallerTargetProfile,
        #[doc(hidden)]
        pub selected_sources: Box<[RustSelectedTopologySourceMount]>,
        #[doc(hidden)]
        pub selected_manifests: Box<[RustSelectedManifestMount]>,
        #[doc(hidden)]
        pub consumer_facts: FileResolutionFacts,
        provider_root_facts: FileResolutionFacts,
        #[doc(hidden)]
        pub provider_facts: FileResolutionFacts,
    }

    #[test]
    fn selected_rust_import_infos_match_canonical_parser_and_store_rows() {
        let mut fixture = RustRootResolutionOperationFixture::new();
        let source = "use std::fs::File as Renamed;\n\
            use std::fs::{self as fs_alias, File};\n\
            use std::io::*;\n\
            use foo;\n\
            use std::fs::File as AlsoRenamed;\n\
            use other::File as Conflict;\n\
            mod nested { use std::fs::File as Nested; pub fn g() { let _ = Nested::create(\"x\"); } }\n\
            mod sibling { pub fn g() { let _ = 1; } }\n\
            pub fn g() { let _ = Renamed::create(\"x\"); }\n";
        let (state, _) = fixture.replace_persisted_consumer_source(source);
        let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes()).unwrap();
        let canonical = {
            let connection = fixture.store.conn.lock().unwrap();
            brokk_bifrost_store::analyzer::store::read_import_infos(
                &connection,
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
            )
            .unwrap()
        };
        assert_eq!(canonical, state.imports.to_vec());
        let cancellation = CancellationToken::new();
        let input = SelectedResolutionOperationInput::new(
            &fixture.project,
            &fixture.workspace_id,
            &fixture.snapshots,
            &fixture.languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = fixture
            .store
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("ready Rust operation")
        };
        let file = ProjectFile::new(fixture._project_root.path(), RUST_ROOT_CONSUMER_PATH);
        let (selected_oid, selected) = operation
            .selected_rust_import_infos(&file, None, &cancellation)
            .unwrap()
            .expect("selected Rust import facts");
        assert_eq!(selected_oid, oid);
        assert_eq!(selected, canonical);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4460: a crate-anchored `use` of a module left its qualified type route unplaced"
    )]
    pub(crate) fn selected_rust_crate_anchored_module_alias_places_qualified_type_route() {
        let mut fixture = RustRootResolutionOperationFixture::new();
        let (_, facts) = fixture.replace_persisted_consumer_source(
        "pub mod local { pub struct Item; }\nuse crate::local::{self as alias};\npub fn caller(_: alias::Item) {}\n",
    );
        let declaration = site_for_identifier(
            &facts,
            "Item",
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Type,
        );
        let expected = facts
            .definition_units
            .iter()
            .find(|crosswalk| crosswalk.declaration == declaration)
            .expect("the local module's type definition unit")
            .unit
            .clone();
        let reference = site_for_identifier(
            &facts,
            "Item",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Type,
        );
        let range = facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("the aliased module's type reference range");
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .expect("build selected Rust module alias context")
        else {
            panic!("selected Rust module alias context must be ready")
        };
        let result = operation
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
            .expect("resolve type through crate-anchored module alias");
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(result)) =
            result
        else {
            panic!("the aliased module type reference must be found natively")
        };
        let result = only_rust_point_answer(result);
        assert_eq!(result.definitions, [expected]);
        assert_eq!(
            result.resolution.completion(),
            &ResolutionCompletion::Complete
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4460: a nested unaliased `self` import did not place its module route"
    )]
    pub(crate) fn selected_rust_nested_unaliased_self_import_places_qualified_type_route() {
        let mut fixture = RustRootResolutionOperationFixture::new();
        let source = "pub mod local { pub struct Item; }\nmod consumer {\n    use crate::{local::{self}};\n    pub fn caller(_: local::Item) {}\n}\n";
        let (state, facts) = fixture.replace_persisted_consumer_source(source);
        let blob_oid = Oid::hash_object(ObjectType::Blob, source.as_bytes())
            .expect("hash nested self import source")
            .to_string();
        assert_eq!(
            state
                .rust_usage_facts
                .import_targets
                .iter()
                .filter(|target| target.bound_name.as_deref() == Some("local"))
                .map(|target| (
                    target.module_path.join("::"),
                    target.imported_name.as_deref().unwrap_or("").to_owned(),
                ))
                .collect::<Vec<_>>(),
            [("crate::local".to_owned(), "self".to_owned())]
        );
        let declaration = site_for_identifier(
            &facts,
            "Item",
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Type,
        );
        let expected = facts
            .definition_units
            .iter()
            .find(|crosswalk| crosswalk.declaration == declaration)
            .expect("the local module's type definition unit")
            .unit
            .clone();
        let reference = site_for_identifier(
            &facts,
            "Item",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Type,
        );
        let range = facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("the nested module's type reference range");
        let source_blob_oid = blob_oid.clone();
        let source_import = fixture.store.conn.execute(move |conn| {
            conn.query_row(
                "SELECT module_path, imported_name, bound_name FROM source_rust_import_targets
             WHERE blob_id=(SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust')
               AND bound_name='local'",
                [&source_blob_oid],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .expect("the nested `self` import's canonical source target")
        });
        assert_eq!(
            source_import,
            ("crate::local".into(), "self".into(), "local".into())
        );
        let binding_blob_oid = blob_oid.clone();
        let module_binding = fixture.store.conn.execute(move |conn| {
            conn.query_row(
                "SELECT target_module_path, target_name FROM rust_resolution_unit_summary_import_routes
             JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
             JOIN resolution_unit_summary_versions version USING(summary_id)
             WHERE version.lang='rust' AND version.valid_until IS NULL
               AND member.blob_id=(SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust')
               AND module_path='crate::consumer' AND bound_name='local' AND namespace='type'",
                [&binding_blob_oid],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .expect("the nested `self` import's persisted module binding")
        });
        assert_eq!(module_binding, ("crate::local".into(), "self".into()));
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .expect("build selected nested module import context")
        else {
            panic!("selected nested module import context must be ready")
        };
        let result = operation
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
            .expect("resolve type through nested unaliased module import");
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(result)) =
            result
        else {
            panic!("the nested module type reference must be found natively")
        };
        let result = only_rust_point_answer(result);
        assert_eq!(result.definitions, [expected]);
        assert_eq!(
            result.resolution.completion(),
            &ResolutionCompletion::Complete
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4460: an enum value-namespace member route was rejected as an unplaced prefix"
    )]
    pub(crate) fn selected_rust_external_module_enum_variant_value_route_resolves_through_type_prefix()
     {
        let mut fixture = RustRootResolutionOperationFixture::new();
        let variant_source = "#[cfg_attr(feature = \"serde\", derive(Deserialize, Serialize))]\n#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]\n#[non_exhaustive]\npub enum Algorithm { Reserved, Unassigned(u8) }\nunexpanded_items!();\nimpl From<Algorithm> for u8 {\n    fn from(algorithm: Algorithm) -> Self {\n        match algorithm {\n            Algorithm::Unassigned(value) => value,\n            Algorithm::Reserved => 0,\n        }\n    }\n}\n#[cfg(test)]\nmod tests {\n    use crate::rr::rdata::sshfp::Algorithm;\n    pub fn reserved() -> Algorithm { Algorithm::Reserved }\n}\n";
        let facts_by_path = fixture.replace_persisted_consumer_and_sources(
            "pub mod rr;\n",
            &[
                ("app/src/rr.rs", "pub mod rdata;\n"),
                ("app/src/rr/rdata.rs", "pub mod sshfp;\n"),
                ("app/src/rr/rdata/sshfp.rs", variant_source),
            ],
        );
        let facts = facts_by_path
            .get("app/src/rr/rdata/sshfp.rs")
            .expect("the external SSHFP module resolution facts");
        let declaration = site_for_identifier(
            facts,
            "Unassigned",
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Constructor,
        );
        let expected = facts
            .definition_units
            .iter()
            .find(|crosswalk| crosswalk.declaration == declaration)
            .expect("the enum variant definition unit")
            .unit
            .clone();
        let reference = site_for_identifier(
            facts,
            "Unassigned",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let range = facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("the enum variant reference range");
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .expect("build selected Rust enum variant context")
        else {
            panic!("selected Rust enum variant context must be ready")
        };
        let result = operation
            .resolve_rust_reference(
                *context,
                &SelectedSemanticLocator::for_reference_range(
                    "rust",
                    "app/src/rr/rdata/sshfp.rs",
                    range.start_byte,
                    range.end_byte,
                ),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
            )
            .expect("resolve enum variant through its type prefix");
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(result)) =
            result
        else {
            panic!("the enum variant reference must be found natively")
        };
        let result = only_rust_point_answer(result);
        assert_eq!(result.definitions, [expected]);
        // #5375: the unknown item macro cannot shadow the found enum binding.
        assert_eq!(
            result.resolution.completion(),
            &ResolutionCompletion::Complete
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4460: `super::super` grouped `self` imports did not place their module route"
    )]
    pub(crate) fn selected_rust_super_relative_self_import_places_qualified_type_route() {
        let mut fixture = RustRootResolutionOperationFixture::new();
        let source = "pub mod dispatch { pub struct Sender; }\npub mod inner {\n    pub mod leaf {\n        use super::super::dispatch::{self};\n        pub fn caller(_: dispatch::Sender) {}\n    }\n}\n";
        let (_, facts) = fixture.replace_persisted_consumer_source(source);
        let declaration = site_for_identifier(
            &facts,
            "Sender",
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Type,
        );
        let expected = facts
            .definition_units
            .iter()
            .find(|crosswalk| crosswalk.declaration == declaration)
            .expect("the dispatch module type definition unit")
            .unit
            .clone();
        let reference = site_for_identifier(
            &facts,
            "Sender",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Type,
        );
        let range = facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("the super-relative module type reference range");
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .expect("build selected super-relative module import context")
        else {
            panic!("selected super-relative module import context must be ready")
        };
        let result = operation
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
            .expect("resolve type through a super-relative self import");
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(result)) =
            result
        else {
            panic!("the super-relative module type reference must be found natively")
        };
        let result = only_rust_point_answer(result);
        assert_eq!(result.definitions, [expected]);
        assert_eq!(
            result.resolution.completion(),
            &ResolutionCompletion::Complete
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4460: a module-self import in an external module file did not place a receiver type route"
    )]
    pub(crate) fn selected_rust_external_module_self_import_places_receiver_type_route() {
        let mut fixture = RustRootResolutionOperationFixture::new();
        let facts_by_path = fixture.replace_persisted_consumer_and_sources(
        "#[cfg(target_has_atomic = \"ptr\")]\npub mod base;\npub mod comparator;\npub mod map;\n",
        &[
            ("app/src/base.rs", "pub struct SkipList;\nimpl SkipList { pub fn back(&self) {} }\npub fn try_pin_loop() {}\n"),
            ("app/src/comparator.rs", "pub struct BasicComparator;\npub trait Comparator { fn compare(); }\n"),
            ("app/src/map.rs", "use crate::{base::{self, try_pin_loop}, comparator::{self, BasicComparator, Comparator}};\npub struct Map { inner: base::SkipList }\nimpl Map { pub fn back(&self) { self.inner.back(); try_pin_loop(); let _ = comparator::BasicComparator; } }\n"),
        ],
    );
        let map_facts = facts_by_path
            .get("app/src/map.rs")
            .expect("external map module facts");
        let reference = site_for_identifier(
            map_facts,
            "back",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Callable,
        );
        let range = map_facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("receiver method reference range");
        let base_facts = facts_by_path
            .get("app/src/base.rs")
            .expect("external base module facts");
        let declaration = site_for_identifier(
            base_facts,
            "back",
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Value,
        );
        let expected = base_facts
            .definition_units
            .iter()
            .find(|crosswalk| crosswalk.declaration == declaration)
            .expect("the base module's back method definition unit")
            .unit
            .clone();
        let blob_oid = Oid::hash_object(
        ObjectType::Blob,
        "use crate::{base::{self, try_pin_loop}, comparator::{self, BasicComparator, Comparator}};\npub struct Map { inner: base::SkipList }\nimpl Map { pub fn back(&self) { self.inner.back(); try_pin_loop(); let _ = comparator::BasicComparator; } }\n".as_bytes(),
    )
    .expect("hash external map source")
    .to_string();
        let source_binding = fixture.store.conn.execute(move |conn| {
            conn.query_row(
                "SELECT target_module_path, target_name FROM rust_resolution_unit_summary_import_routes
             JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
             JOIN resolution_unit_summary_versions version USING(summary_id)
             WHERE version.lang='rust' AND version.valid_until IS NULL
               AND member.blob_id=(SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust')
               AND module_path='crate::map' AND bound_name='base' AND namespace='type'",
                [&blob_oid],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .expect("external module's persisted self-import route")
        });
        assert_eq!(source_binding, ("crate::base".into(), "self".into()));

        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .expect("build external module import context")
        else {
            panic!("external module import context must be ready")
        };
        let result = operation
            .resolve_rust_reference(
                *context,
                &SelectedSemanticLocator::for_reference_range(
                    "rust",
                    "app/src/map.rs",
                    range.start_byte,
                    range.end_byte,
                ),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
            )
            .expect("resolve receiver method through external module self-import");
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(result)) =
            result
        else {
            panic!("external module receiver method must be found natively")
        };
        let result = only_rust_point_answer(result);
        assert_eq!(result.definitions, [expected]);
        assert_eq!(
            result.resolution.completion(),
            &ResolutionCompletion::Complete
        );
    }

    #[test]
    pub(crate) fn named_root_route_absent_crate_scopes_binding_uncertainty_to_its_name() {
        let mut fixture = RustRootResolutionOperationFixture::new();
        let (_, facts) = fixture.replace_persisted_consumer_source(
        "use unindexed::ExternalStore;\npub fn known() {}\npub fn caller(value: ExternalStore) { known(); }\n",
    );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let SelectedRustContextOutcome::Ready(context) = operation
            .rust_context_for_all_crates(&cancellation)
            .unwrap()
        else {
            panic!("crate-key context must be ready");
        };
        let SelectedResolutionContextValidationOutcome::Ready(inputs) = operation
            .prepare_context(context, &cancellation, &SelectedResolutionContextMetrics)
            .unwrap()
        else {
            panic!("mount context must be ready");
        };
        let (_, completion, _, _, _, packages, imports, _) = inputs.into_parts();
        assert!(packages.is_empty() && imports.is_empty());
        assert_eq!(completion, ResolutionCompletion::Complete);
        let mut checked_unknown = false;
        let mut checked_known = false;
        for identifier in &facts.identifiers {
            if identifier.role != ResolutionIdentifierRole::Reference {
                continue;
            }
            let name = &facts.names[identifier.name.index()].spelling;
            if name != "ExternalStore" && name != "known" {
                continue;
            }
            let site = &facts.sites[identifier.site.index()];
            // Import-source terminals are not uses of the locally bound name.
            if facts.root_imports.iter().any(|import| {
                let declaration = &facts.sites[import.site.index()];
                declaration.start_byte <= site.start_byte && site.end_byte <= declaration.end_byte
            }) {
                continue;
            }
            let operation = fixture.open_ready(&cancellation);
            let SelectedRustFileContextOutcome::Ready { context, .. } = operation
                .rust_test_crate_context(fixture.profile.clone(), &cancellation)
                .unwrap()
            else {
                panic!("point context must be ready");
            };
            let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                answers,
            )) = operation
                .resolve_rust_reference(
                    *context,
                    &SelectedSemanticLocator::for_reference_range(
                        "rust",
                        RUST_ROOT_CONSUMER_PATH,
                        site.start_byte,
                        site.end_byte,
                    ),
                    &cancellation,
                    &mut SelectedResolutionContextMetrics,
                )
                .unwrap()
            else {
                panic!("positioned reference must be found: {name}");
            };
            assert!(!answers.is_empty());
            for answer in answers {
                if name == "ExternalStore" {
                    checked_unknown = true;
                    assert!(
                        answer.definitions.is_empty(),
                        "site={site:?}, completion={:?}, definitions={:?}",
                        answer.resolution.completion(),
                        answer.definitions
                    );
                    assert!(
                        matches!(
                            answer.resolution.completion(),
                            ResolutionCompletion::Incomplete(_)
                        ),
                        "site={site:?}, completion={:?}, definitions={:?}",
                        answer.resolution.completion(),
                        answer.definitions
                    );
                } else {
                    checked_known = true;
                    assert_eq!(
                        answer.definitions.len(),
                        1,
                        "site={site:?}, completion={:?}, definitions={:?}",
                        answer.resolution.completion(),
                        answer.definitions
                    );
                    assert_eq!(
                        answer.resolution.completion(),
                        &ResolutionCompletion::Complete,
                        "site={site:?}, completion={:?}, definitions={:?}",
                        answer.resolution.completion(),
                        answer.definitions
                    );
                }
            }
        }
        assert!(checked_unknown && checked_known);
    }

    #[test]
    pub(crate) fn named_root_route_unknown_activation_does_not_prove_absence() {
        assert_named_root_route_completion("", true);
        assert_named_root_route_completion(
            "#[cfg(unknown_route)] mod service { pub struct Service; }\n",
            false,
        );
        assert_named_root_route_completion("#[cfg(unknown_route)] mod other {}\n", false);
    }

    #[test]
    pub(crate) fn named_root_route_existing_bindings_and_generated_boundaries_stay_incomplete() {
        for prefix in [
            "pub struct service;\n",
            "pub const service: usize = 1;\n",
            "#[macro_export] macro_rules! service { () => {} }\n",
            "pub use engine::model::target as service;\n",
            "include!(\"generated.rs\");\n",
            "make_service!();\n",
        ] {
            assert_named_root_route_completion(prefix, false);
        }
    }

    pub(crate) fn assert_named_root_route_completion(prefix: &str, expected_complete: bool) {
        let mut fixture = RustRootResolutionOperationFixture::new();
        let (_, facts) = fixture.replace_persisted_consumer_source(&format!(
            "{prefix}use crate::service::Service;\npub fn unrelated() {{}}\n"
        ));
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let SelectedRustContextOutcome::Ready(context) = operation
            .rust_context_for_all_crates(&cancellation)
            .expect("build named root route context")
        else {
            panic!("uncancelled named root route context must be ready");
        };
        let demand_completion = ResolutionCompletion::Complete;
        let SelectedResolutionContextValidationOutcome::Ready(inputs) = operation
            .prepare_context(context, &cancellation, &SelectedResolutionContextMetrics)
            .expect("validate named root route mounts")
        else {
            panic!("uncancelled mount validation must be ready");
        };
        let (_, completion, _, _, _, packages, imports, _) = inputs.into_parts();
        assert!(packages.is_empty() && imports.is_empty());
        assert_eq!(
            completion, demand_completion,
            "workspace mounts must retain the demand inventory's exact reasons"
        );
        assert_eq!(
            completion,
            ResolutionCompletion::Complete,
            "row-backed mount preparation does not resolve a demand"
        );
        let import_sites = facts
            .identifiers
            .iter()
            .filter(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && facts
                        .names
                        .iter()
                        .any(|name| name.id == identifier.name && name.spelling == "Service")
            })
            .map(|identifier| identifier.site)
            .collect::<Vec<_>>();
        assert!(!import_sites.is_empty());
        let range = facts
            .sites
            .iter()
            .find(|site| site.id == import_sites[0])
            .unwrap();
        let operation = fixture.open_ready(&cancellation);
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .unwrap()
        else {
            panic!("uncancelled import point context must be ready");
        };
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(answers)) =
            operation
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
                .unwrap()
        else {
            panic!("the named import must have positioned reference answers");
        };
        assert_eq!(
            answers.len(),
            3,
            "a named import queries all three namespaces"
        );
        for answer in answers {
            assert!(answer.definitions.is_empty(), "{:?}", answer.definitions);
            if expected_complete {
                assert_eq!(
                    answer.resolution.completion(),
                    &ResolutionCompletion::Complete
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#14873: a same-name macro re-export lost its selected import route, including through an alias"
    )]
    fn selected_rust_same_name_macro_reexport_keeps_its_import_route() {
        for imports in [
            "pub(crate) use m;\n",
            "use m as renamed;\npub(crate) use self::renamed as m;\n",
        ] {
            assert_same_macro_import_route(imports);
        }
    }

    fn assert_same_macro_import_route(imports: &str) {
        use brokk_bifrost_rust::cfg::RustMacroDefinitionOutcome;

        let mut fixture = RustRootResolutionOperationFixture::new();
        // The call precedes the textual declaration, so it must use the import.
        let source = format!("fn caller() {{ m!(); }}\nmacro_rules! m {{ () => {{}} }}\n{imports}");
        let (state, _) = fixture.replace_persisted_consumer_source(&source);
        let declaration = state.rust_usage_facts.module_routes.item_macros[0].declaration;
        let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes())
            .unwrap()
            .to_string();
        let retained = fixture
            .store
            .conn
            .execute(move |conn| {
                conn.query_row(
                    "SELECT EXISTS(
                    SELECT 1 FROM rust_resolution_unit_summary_import_routes AS import
                    JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
                    JOIN resolution_unit_summary_versions version USING(summary_id)
                    JOIN blobs AS blob ON blob.id=member.blob_id
                    WHERE version.lang='rust' AND version.valid_until IS NULL AND blob.blob_oid=?1 AND import.module_path='crate'
                      AND import.namespace='macro' AND import.bound_name='m'
                      AND import.target_module_path='crate' AND import.target_name='m'
                )",
                    [oid],
                    |row| row.get::<_, bool>(0),
                )
            })
            .unwrap();
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let path = Path::new(RUST_ROOT_CONSUMER_PATH);
        let selected = operation
            .select_textual_macro_definition(path, source.find("m!()").unwrap(), "m", &cancellation)
            .unwrap();
        assert_eq!(
            (retained, selected),
            (
                true,
                RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Resolved((
                    path.to_path_buf(),
                    declaration,
                ))),
            ),
            "{imports}",
        );
    }

    #[test]
    #[hardwon("#14873: dropping ambiguous named macro routes incorrectly selected a glob")]
    fn selected_rust_conflicting_named_macros_block_the_glob() {
        use brokk_bifrost_rust::cfg::RustMacroDefinitionOutcome;

        let mut fixture = RustRootResolutionOperationFixture::new();
        let source = concat!(
            "use engine::first as m;\n",
            "use engine::second as m;\n",
            "use engine::fallback::*;\n",
            "fn caller() { m!(); }\n",
        );
        fixture.replace_persisted_consumer_and_sources(
            source,
            &[(
                RUST_ROOT_PROVIDER_ROOT_PATH,
                concat!(
                    "#[macro_export] macro_rules! first { () => {} }\n",
                    "#[macro_export] macro_rules! second { () => {} }\n",
                    "#[macro_export] macro_rules! m { () => {} }\n",
                    "pub mod fallback { pub use crate::m; }\n",
                ),
            )],
        );
        let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes())
            .unwrap()
            .to_string();
        let routes = fixture
            .store
            .conn
            .execute(move |conn| {
                conn.prepare_cached(
                    "SELECT import.target_name FROM rust_resolution_unit_summary_import_routes AS import
                 JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
                 JOIN resolution_unit_summary_versions version USING(summary_id)
                 JOIN blobs AS blob ON blob.id=member.blob_id
                 WHERE version.lang='rust' AND version.valid_until IS NULL AND blob.blob_oid=?1 AND import.module_path='crate'
                   AND import.namespace='macro' AND import.bound_name='m'
                 ORDER BY import.import_id",
                )?
                .query_map([oid], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap();
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let selected = operation
            .select_textual_macro_definition(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                source.find("m!()").unwrap(),
                "m",
                &cancellation,
            )
            .unwrap();
        // The selected lookup returns no declaration for a tied best rank.
        assert_eq!(
            (routes, selected),
            (
                vec!["first".to_owned(), "second".to_owned()],
                RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Missing {
                    hazard_visible: false
                }),
            ),
        );
    }

    #[test]
    #[hardwon("#14873: an open import lookup discarded a proven macro route and selected a glob")]
    fn selected_rust_open_macro_alias_keeps_the_named_route() {
        use brokk_bifrost_rust::cfg::RustMacroDefinitionOutcome;

        let mut fixture = RustRootResolutionOperationFixture::new();
        let source = concat!(
            "use engine::known as m;\n",
            "#[cfg(unknown_build_flag)] use engine::other as m;\n",
            "use m as renamed;\n",
            "use engine::fallback::*;\n",
            "fn caller() { renamed!(); }\n",
        );
        fixture.replace_persisted_consumer_and_sources(
            source,
            &[(
                RUST_ROOT_PROVIDER_ROOT_PATH,
                concat!(
                    "#[macro_export] macro_rules! known { () => {} }\n",
                    "#[macro_export] macro_rules! other { () => {} }\n",
                    "#[macro_export] macro_rules! renamed { () => {} }\n",
                    "pub mod fallback { pub use crate::renamed; }\n",
                ),
            )],
        );
        let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes())
            .unwrap()
            .to_string();
        let (retained, open) = fixture
            .store
            .conn
            .execute(move |conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM rust_resolution_unit_summary_import_routes AS import
                    JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
                    JOIN resolution_unit_summary_versions version USING(summary_id)
                    JOIN blobs AS blob ON blob.id=member.blob_id
                    WHERE version.lang='rust' AND version.valid_until IS NULL AND blob.blob_oid=?1 AND import.module_path='crate'
                      AND import.namespace='macro' AND import.bound_name='renamed'
                      AND import.target_name='known'),
                    EXISTS(SELECT 1 FROM rust_resolution_unit_summary_gaps AS gap
                    JOIN rust_resolution_unit_summary_contexts AS topology USING(summary_id)
                    JOIN json_each(gap.detail,'$.evidence') AS evidence
                    WHERE topology.crate_name='app' AND gap.subject='crate::renamed'
                      AND gap.gap_kind='open_export_inventory'
                      AND json_extract(evidence.value,'$.reason')='OpenBoundary'
                      AND json_extract(evidence.value,'$.namespace')='macro')",
                    [oid],
                    |row| Ok((row.get::<_, bool>(0)?, row.get::<_, bool>(1)?)),
                )
            })
            .unwrap();
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let selected = operation
            .select_textual_macro_definition(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                source.find("renamed!()").unwrap(),
                "renamed",
                &cancellation,
            )
            .unwrap();
        assert_eq!(
            (retained, open, selected),
            (
                true,
                true,
                RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::UnprovenActivation),
            ),
        );
    }

    #[test]
    #[hardwon(
        "#14873: a local value replaced an ordinary dependency use binding in another namespace"
    )]
    pub(crate) fn selected_rust_use_publishes_only_the_namespaces_it_imports() {
        let mut fixture = RustRootResolutionOperationFixture::new();
        let source = concat!(
            "use engine::Thing as item;\n",
            "fn item() {}\n",
            "use engine::Both as both;\n",
            "use engine::Tuple as tuple;\n",
            "use engine::model::{self as model_alias};\n",
            "fn model_alias() {}\n",
            "use engine::exported as imported_macro;\n",
            "use engine as dependency;\n",
            "use engine::globbed::*;\n",
            "fn Globbed() {}\n",
            "pub fn caller(_: item, _: both, _: tuple, _: model_alias::Nested, _: Globbed) {\n",
            "    let _ = item;\n",
            "}\n",
        );
        let facts = fixture.replace_persisted_consumer_and_sources(
            source,
            &[
                (
                    RUST_ROOT_PROVIDER_ROOT_PATH,
                    concat!(
                        "pub struct Thing {}\n",
                        "pub type Both = u32;\n",
                        "pub fn Both() {}\n",
                        "pub struct Tuple(pub u32);\n",
                        "pub mod model;\n",
                        "pub fn model() {}\n",
                        "pub mod globbed { pub struct Globbed(pub u32); }\n",
                        "#[macro_export] macro_rules! exported { () => {} }\n",
                    ),
                ),
                (RUST_ROOT_PROVIDER_PATH, "pub type Nested = u32;\n"),
            ],
        );
        let consumer_oid = Oid::hash_object(ObjectType::Blob, source.as_bytes())
            .unwrap()
            .to_string();
        let (bindings, resolved_imports, glob) = fixture
            .store
            .conn
            .execute(move |conn| {
                let bindings = conn.prepare_cached(
                "SELECT DISTINCT json_array(bound_name, namespace, target_module_path, target_name)
                 FROM rust_resolution_unit_summary_import_routes AS import
                 JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
                 JOIN resolution_unit_summary_versions version USING(summary_id)
                 JOIN blobs AS blob ON blob.id=member.blob_id
                 WHERE version.lang='rust' AND version.valid_until IS NULL AND blob.blob_oid=?1 ORDER BY 1",
            )?
            .query_map([&consumer_oid], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
                let resolved_imports = conn.query_row(
                    "SELECT COUNT(DISTINCT imports.import_surface_ordinal)
                 FROM resolution_unit_summary_imports AS imports
                 JOIN resolution_unit_summary_members AS member USING(summary_id,member_ordinal)
                 JOIN resolution_unit_summary_versions version USING(summary_id)
                 JOIN blobs AS blob ON blob.id=member.blob_id
                 WHERE version.lang='rust' AND version.valid_until IS NULL AND blob.blob_oid=?1 AND imports.state='resolved'",
                    [&consumer_oid],
                    |row| row.get::<_, usize>(0),
                )?;
                let glob = conn.query_row(
                    "SELECT DISTINCT target_module_path FROM rust_resolution_unit_summary_glob_imports AS import
                 JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
                 JOIN resolution_unit_summary_versions version USING(summary_id)
                 JOIN blobs AS blob ON blob.id=member.blob_id WHERE version.lang='rust' AND version.valid_until IS NULL AND blob.blob_oid=?1",
                    [&consumer_oid],
                    |row| row.get::<_, String>(0),
                )?;
                Ok::<_, rusqlite::Error>((bindings, resolved_imports, glob))
            })
            .unwrap();
        assert_eq!(
            bindings,
            [
                r#"["both","type","crate","Both"]"#,
                r#"["both","value","crate","Both"]"#,
                r#"["dependency","type","crate","self"]"#,
                r#"["imported_macro","macro","crate","exported"]"#,
                r#"["item","type","crate","Thing"]"#,
                r#"["model_alias","type","crate::model","self"]"#,
                r#"["tuple","type","crate","Tuple"]"#,
                r#"["tuple","value","crate","Tuple"]"#,
            ],
        );
        assert_eq!(
            resolved_imports, 7,
            "each dependency use keeps a summary import"
        );
        assert_eq!(glob, "crate::globbed");

        let cancellation = CancellationToken::new();
        let consumer = &facts[RUST_ROOT_CONSUMER_PATH];
        for (name, namespace, path, target) in [
            (
                "item",
                ResolutionNamespace::Type,
                RUST_ROOT_PROVIDER_ROOT_PATH,
                "Thing",
            ),
            (
                "item",
                ResolutionNamespace::Value,
                RUST_ROOT_CONSUMER_PATH,
                "item",
            ),
            (
                "Globbed",
                ResolutionNamespace::Type,
                RUST_ROOT_PROVIDER_ROOT_PATH,
                "Globbed",
            ),
        ] {
            let expected_facts = &facts[path];
            let declaration = site_for_identifier(
                expected_facts,
                target,
                ResolutionIdentifierRole::Declaration,
                namespace,
            );
            let expected = &expected_facts
                .definition_units
                .iter()
                .find(|bridge| bridge.declaration == declaration)
                .unwrap()
                .unit;
            let reference = site_for_identifier(
                consumer,
                name,
                ResolutionIdentifierRole::Reference,
                namespace,
            );
            let range = consumer
                .sites
                .iter()
                .find(|site| site.id == reference)
                .unwrap();
            let operation = fixture.open_ready(&cancellation);
            let SelectedRustFileContextOutcome::Ready { context, .. } = operation
                .rust_test_crate_context(fixture.profile.clone(), &cancellation)
                .unwrap()
            else {
                panic!("the selected Rust crate context must be ready");
            };
            let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                answers,
            )) = operation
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
                .unwrap()
            else {
                panic!("the {name} reference in {namespace:?} must be found natively");
            };
            let answer = only_rust_point_answer(answers);
            assert_eq!(
                answer.definitions.as_slice(),
                std::slice::from_ref(expected),
                "{name} in {namespace:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#14873: imported macro selection filtered self-dependency while preserving independent unexpanded macros"
    )]
    fn selected_rust_imported_macro_self_dependency_excludes_only_current_invocation() {
        use brokk_bifrost_rust::cfg::RustMacroDefinitionOutcome;

        let cancellation = CancellationToken::new();
        let provider = "pub struct Item;\n#[macro_export] macro_rules! take { ($ty:ty) => {}; }\n";

        let mut self_only = RustRootResolutionOperationFixture::new();
        let self_source = "use engine::take;\npub struct Item;\ntake!(crate::Item);\n";
        self_only.replace_persisted_consumer_and_sources(
            self_source,
            &[(RUST_ROOT_PROVIDER_ROOT_PATH, provider)],
        );
        let operation = self_only.open_ready(&cancellation);
        let selected = operation
            .select_textual_macro_definition(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                self_source.find("take!(crate::Item)").unwrap(),
                "take",
                &cancellation,
            )
            .unwrap();
        assert!(
            matches!(
                selected,
                RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Resolved((
                    ref file,
                    _,
                ))) if file == Path::new(RUST_ROOT_PROVIDER_ROOT_PATH)
            ),
            "only the invocation's own pending inventory should be excluded: {selected:?}"
        );

        let mut with_other = RustRootResolutionOperationFixture::new();
        let other_source = "use engine::take;\npub struct Item;\nopaque!();\ntake!(crate::Item);\n";
        with_other.replace_persisted_consumer_and_sources(
            other_source,
            &[(RUST_ROOT_PROVIDER_ROOT_PATH, provider)],
        );
        let operation = with_other.open_ready(&cancellation);
        let selected = operation
            .select_textual_macro_definition(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                other_source.find("take!(crate::Item)").unwrap(),
                "take",
                &cancellation,
            )
            .unwrap();
        assert_eq!(
            selected,
            RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::UnprovenActivation),
            "an independent unexpanded macro in the same module must keep the binding open"
        );

        // A workspace-local OpenBoundary with a null inventory (e.g., an unknown-cfg
        // sibling declaration in a re-exporting module) must not be dropped by SQL
        // three-valued NOT logic.
        let mut null_inventory = RustRootResolutionOperationFixture::new();
        let provider_with_cfg = concat!(
            "pub struct Item;\n",
            "#[macro_export] macro_rules! take { ($ty:ty) => {}; }\n",
            "pub mod re {\n",
            "    pub use crate::take;\n",
            "    #[cfg(unknown_flag)] pub struct take;\n",
            "}\n",
        );
        let null_inv_source = "use engine::re::take;\npub struct Item;\ntake!(crate::Item);\n";
        null_inventory.replace_persisted_consumer_and_sources(
            null_inv_source,
            &[(RUST_ROOT_PROVIDER_ROOT_PATH, provider_with_cfg)],
        );
        let operation = null_inventory.open_ready(&cancellation);
        let selected = operation
            .select_textual_macro_definition(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                null_inv_source.find("take!(crate::Item)").unwrap(),
                "take",
                &cancellation,
            )
            .unwrap();
        assert_eq!(
            selected,
            RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::UnprovenActivation),
            "workspace-local OpenBoundary with null inventory must keep macro activation unproven"
        );

        // An open explicit macro import with no proven macro endpoint yet must
        // stay UnprovenActivation (not Missing, and not shadowed by a same-scope
        // glob that does provide a macro).
        let mut open_named_over_glob = RustRootResolutionOperationFixture::new();
        let open_glob_source =
            "use std::take;\nuse engine::*;\npub struct Item;\ntake!(crate::Item);\n";
        open_named_over_glob.replace_persisted_consumer_and_sources(
            open_glob_source,
            &[(RUST_ROOT_PROVIDER_ROOT_PATH, provider)],
        );
        let operation = open_named_over_glob.open_ready(&cancellation);
        let selected = operation
            .select_textual_macro_definition(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                open_glob_source.find("take!(crate::Item)").unwrap(),
                "take",
                &cancellation,
            )
            .unwrap();
        assert_eq!(
            selected,
            RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::UnprovenActivation),
            "open named macro import without a proven endpoint must block same-scope glob"
        );

        let mut open_named_alone = RustRootResolutionOperationFixture::new();
        let open_alone_source = "use std::take;\npub struct Item;\ntake!(crate::Item);\n";
        open_named_alone.replace_persisted_consumer_and_sources(
            open_alone_source,
            &[(RUST_ROOT_PROVIDER_ROOT_PATH, provider)],
        );
        let operation = open_named_alone.open_ready(&cancellation);
        let selected = operation
            .select_textual_macro_definition(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                open_alone_source.find("take!(crate::Item)").unwrap(),
                "take",
                &cancellation,
            )
            .unwrap();
        assert_eq!(
            selected,
            RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::UnprovenActivation),
            "open named macro import without a proven endpoint must report UnprovenActivation, not Missing"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    #[hardwon(
        "#14873: partial-namespace explicit use preserves external glob boundaries, open type inventories, local scopes, include members, and extern crate isolation"
    )]
    fn selected_rust_partial_namespace_explicit_use_and_glob_shadowing_boundaries() {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, DefinitionLookupStatus,
            trace::resolve_definition_batch_with_trace,
        };
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_store::analyzer::store::language_support::SelectedExternalRouteCoverage as Coverage;
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::RustCrateRows;

        let resolve_at = |files: &[(&str, &str)], path: &str, needle: &str, focus: &str| {
            let mut builder = InlineTestProject::new();
            for (rel, content) in files {
                builder = builder.file(*rel, *content);
            }
            let project = builder.build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
            let file = project.file(path);
            let source = String::from_utf8(
                brokk_bifrost_core::contained_read::read(file.root(), file.rel_path()).unwrap(),
            )
            .unwrap();
            let expr_start = source.rfind(needle).unwrap();
            let focus_start = expr_start + needle.find(focus).unwrap();
            let request = DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(focus_start),
                end_byte: Some(focus_start + focus.len()),
            };
            resolve_definition_batch_with_trace(
                workspace.analyzer(),
                vec![request],
                file,
                Arc::<str>::from(source),
                &CancellationToken::new(),
            )
            .pop()
            .unwrap()
            .0
        };

        let cargo = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";

        // 1. Unindexed external glob beside a value-only local explicit use:
        //    Type stays Incomplete/UnresolvableImportBoundary (not complete NoDefinition);
        //    Value resolves completely to values::Other.
        let ext_glob_src = concat!(
            "mod values { pub fn Other() {} }\n",
            "use ext::*;\n",
            "use self::values::Other;\n",
            "pub fn probe(_: Other) { Other(); }\n",
        );
        let ext_type = resolve_at(
            &[("Cargo.toml", cargo), ("src/lib.rs", ext_glob_src)],
            "src/lib.rs",
            "_: Other",
            "Other",
        );
        assert!(
            matches!(
                ext_type.status,
                DefinitionLookupStatus::Incomplete
                    | DefinitionLookupStatus::UnresolvableImportBoundary
            ),
            "unindexed external glob must keep Type incomplete/boundary: {ext_type:#?}"
        );
        assert!(ext_type.definitions.is_empty(), "{ext_type:#?}");
        let ext_value = resolve_at(
            &[("Cargo.toml", cargo), ("src/lib.rs", ext_glob_src)],
            "src/lib.rs",
            "Other();",
            "Other",
        );
        assert_eq!(
            ext_value.status,
            DefinitionLookupStatus::Resolved,
            "{ext_value:#?}"
        );
        assert_eq!(ext_value.definitions.len(), 1, "{ext_value:#?}");

        // External type import coverage helper must also report Incomplete (not KnownComplete)
        // when a local value-only explicit use sits beside an external glob.
        let cancellation = CancellationToken::new();
        let mut ext_fixture = RustRootResolutionOperationFixture::new();
        ext_fixture.replace_persisted_consumer_source(ext_glob_src);
        let operation = ext_fixture.open_ready(&cancellation);
        let (blob, scope): (i64, u32) = operation
            .ready
            .inventory
            .connection()
            .query_row(
                "SELECT mount.blob_id, route.root_scope
                 FROM selected_resolution_mounts mount
                 JOIN resolution_root_imports route ON route.blob_id=mount.blob_id
                 WHERE mount.persisted_relative_path=?1 AND route.bound_name='Other'
                 ORDER BY route.import_site LIMIT 1",
                [RUST_ROOT_CONSUMER_PATH],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let rows = RustCrateRows::new(&operation.ready);
        let coverage = rows
            .import_route_coverage_for_test(blob, scope, "Other", &cancellation)
            .unwrap()
            .unwrap();
        assert_eq!(
            coverage.coverage,
            Coverage::Incomplete,
            "local value-only explicit use beside external glob must stay Incomplete: {coverage:?}"
        );

        // 2. Indexed glob beside an explicit use with a Value binding AND an open Type inventory:
        //    Type must stay Incomplete and must NOT silently resolve to models::Other.
        let open_type_src = concat!(
            "mod models { pub struct Other; }\n",
            "mod foo {\n",
            "    pub fn Other() {}\n",
            "    #[cfg(unknown_flag)] pub struct Other;\n",
            "}\n",
            "use models::*;\n",
            "use foo::Other;\n",
            "pub fn probe(_: Other) { Other(); }\n",
        );
        let open_type = resolve_at(
            &[("Cargo.toml", cargo), ("src/lib.rs", open_type_src)],
            "src/lib.rs",
            "_: Other",
            "Other",
        );
        assert_eq!(
            open_type.status,
            DefinitionLookupStatus::Incomplete,
            "open type inventory on explicit use must keep Type incomplete: {open_type:#?}"
        );
        assert!(
            open_type.definitions.is_empty(),
            "open type inventory on explicit use must not silently select glob models::Other: {open_type:#?}"
        );
        let open_val = resolve_at(
            &[("Cargo.toml", cargo), ("src/lib.rs", open_type_src)],
            "src/lib.rs",
            "Other();",
            "Other",
        );
        assert_eq!(
            open_val.status,
            DefinitionLookupStatus::Resolved,
            "{open_val:#?}"
        );

        // 3. Function-local explicit + glob pair (partial namespace release AND unresolved shadow).
        let local_src = concat!(
            "mod models { pub struct Other; pub struct Thing; }\n",
            "mod values { pub fn Other() {} }\n",
            "pub fn f() { use crate::models::*; use crate::values::Other; let _: Other; Other(); }\n",
            "pub fn g() { use crate::models::*; use crate::nowhere::Thing; let _ = Thing; }\n",
        );
        let local_type = resolve_at(
            &[("Cargo.toml", cargo), ("src/lib.rs", local_src)],
            "src/lib.rs",
            "let _: Other;",
            "Other",
        );
        assert_eq!(
            local_type.status,
            DefinitionLookupStatus::Resolved,
            "{local_type:#?}"
        );
        assert_eq!(local_type.definitions[0].short_name(), "models.Other");
        let local_val = resolve_at(
            &[("Cargo.toml", cargo), ("src/lib.rs", local_src)],
            "src/lib.rs",
            "Other();",
            "Other",
        );
        assert_eq!(
            local_val.status,
            DefinitionLookupStatus::Resolved,
            "{local_val:#?}"
        );
        let local_missing = resolve_at(
            &[("Cargo.toml", cargo), ("src/lib.rs", local_src)],
            "src/lib.rs",
            "let _ = Thing;",
            "Thing",
        );
        assert!(
            local_missing.definitions.is_empty(),
            "unresolved function-local explicit use must shadow function-local glob: {local_missing:#?}"
        );
        assert_eq!(
            local_missing.status,
            DefinitionLookupStatus::Incomplete,
            "unresolved function-local explicit use must report consulted import gap (#14999): {local_missing:#?}"
        );
        assert!(
            local_missing.incomplete_evidence.as_ref().is_some_and(|ev| {
                ev.reasons.iter().any(|reason| {
                    matches!(
                        reason,
                        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupReason::ConsultedImportGap
                    )
                })
            }),
            "expected ConsultedImportGap reason: {local_missing:#?}"
        );

        // 4. Module-owner shadowing spans include!() files in the same module.
        let include_host = concat!(
            "mod models { pub struct Thing; }\n",
            "use models::*;\n",
            "include!(\"inc.rs\");\n",
            "pub fn probe() { let _ = Thing; }\n",
        );
        let include_inc = "use crate::nowhere::Thing;\n";
        let included_shadow = resolve_at(
            &[
                ("Cargo.toml", cargo),
                ("src/lib.rs", include_host),
                ("src/inc.rs", include_inc),
            ],
            "src/lib.rs",
            "let _ = Thing;",
            "Thing",
        );
        assert!(
            included_shadow.definitions.is_empty(),
            "unresolved explicit use in an include!() member must shadow the host module's glob: {included_shadow:#?}"
        );
        assert_eq!(
            included_shadow.status,
            DefinitionLookupStatus::Incomplete,
            "unresolved explicit use in an include!() member must report consulted import gap (#14999): {included_shadow:#?}"
        );
        assert!(
            included_shadow.incomplete_evidence.as_ref().is_some_and(|ev| {
                ev.reasons.iter().any(|reason| {
                    matches!(
                        reason,
                        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupReason::ConsultedImportGap
                    )
                })
            }),
            "expected ConsultedImportGap reason: {included_shadow:#?}"
        );

        // 5. Same-named local struct must not hijack `extern crate` in rust_crate_imports.
        let mut extern_fixture = RustRootResolutionOperationFixture::new();
        let extern_src = "extern crate engine as item;\npub struct item;\n";
        extern_fixture.replace_persisted_consumer_source(extern_src);
        let extern_oid = Oid::hash_object(ObjectType::Blob, extern_src.as_bytes())
            .unwrap()
            .to_string();
        let hijacked: bool = extern_fixture
            .store
            .conn
            .execute(move |conn| {
                conn.query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM rust_resolution_unit_summary_import_routes AS import
                        JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
                        JOIN resolution_unit_summary_versions version USING(summary_id)
                        JOIN blobs AS blob ON blob.id=member.blob_id
                        WHERE version.lang='rust' AND version.valid_until IS NULL AND blob.blob_oid=?1 AND import.bound_name='item'
                          AND import.target_name='item'
                    )",
                    [extern_oid],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert!(
            !hijacked,
            "same-named local struct must not hijack extern crate import binding"
        );

        // 6. Unresolved grouped `self` import only binds Type, so a same-scope
        //    glob supplying a Value with the same name must still resolve.
        let grouped_self_src = concat!(
            "mod values { pub fn Item() {} }\n",
            "use std::{self as Item};\n",
            "use values::*;\n",
            "pub fn probe() { Item(); }\n",
        );
        let grouped_self_val = resolve_at(
            &[("Cargo.toml", cargo), ("src/lib.rs", grouped_self_src)],
            "src/lib.rs",
            "Item();",
            "Item",
        );
        assert_eq!(
            grouped_self_val.definitions.len(),
            1,
            "unresolved grouped self import must not discard Value glob: {grouped_self_val:#?}"
        );
        assert_eq!(grouped_self_val.definitions[0].short_name(), "values.Item");

        // 7. Name-only overlay alias rename (`as X` -> `as Y`) beside a same-scope
        //    glob supplying `X` must release `X` to the glob rather than consulting
        //    the persisted alias on `module.blob`.
        let persisted_alias_src = concat!(
            "mod models { pub struct X; }\n",
            "mod named { pub struct Item; }\n",
            "use models::*;\n",
            "use named::Item as X;\n",
            "pub fn probe(_: X) {}\n",
        );
        let overlay_alias_src = concat!(
            "mod models { pub struct X; }\n",
            "mod named { pub struct Item; }\n",
            "use models::*;\n",
            "use named::Item as Y;\n",
            "pub fn probe(_: X) {}\n",
        );
        let mut overlay_fixture = RustRootResolutionOperationFixture::new();
        overlay_fixture.replace_persisted_consumer_source(persisted_alias_src);
        let (overlay_state, overlay_facts) = parsed_operation_source_state(
            overlay_fixture._project_root.path(),
            RUST_ROOT_CONSUMER_PATH,
            overlay_alias_src,
            &RustAdapter::for_tests(),
        );
        let overlay_replacement = overlay_fixture.publish_counterfactual_content(
            RUST_ROOT_CONSUMER_PATH,
            overlay_alias_src,
            &overlay_state,
            &cancellation,
        );
        let x_ref = site_for_identifier(
            &overlay_facts,
            "X",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Type,
        );
        let x_range = overlay_facts
            .sites
            .iter()
            .find(|site| site.id == x_ref)
            .unwrap();
        let x_locator = SelectedSemanticLocator::for_reference_range_in_namespace(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            x_range.start_byte,
            x_range.end_byte,
            ResolutionNamespace::Type,
        );
        let masks = [SelectedResolutionOverlayMask::replacement(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
        )];
        let overlay_operation =
            overlay_fixture.open_content_selected(&masks, vec![overlay_replacement], &cancellation);
        let SelectedRustFileContextOutcome::Ready {
            context: overlay_ctx,
            ..
        } = overlay_operation
            .rust_test_crate_context(overlay_fixture.profile.clone(), &cancellation)
            .unwrap()
        else {
            panic!("overlay context must be ready");
        };
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
            overlay_answers,
        )) = overlay_operation
            .resolve_rust_reference(
                *overlay_ctx,
                &x_locator,
                &cancellation,
                &mut SelectedResolutionContextMetrics,
            )
            .unwrap()
        else {
            panic!("renaming alias away in a name-only overlay must let same-scope glob resolve X");
        };
        let overlay_answer = only_rust_point_answer(overlay_answers);
        assert!(
            matches!(
                overlay_answer.resolution.completion(),
                ResolutionCompletion::Complete
            ),
            "name-only overlay rename must complete cleanly via same-scope glob: {:?}",
            overlay_answer.resolution.completion()
        );
        assert_eq!(
            overlay_answer.definitions.len(),
            1,
            "renaming alias away in a name-only overlay must resolve models::X: {:?}",
            overlay_answer.definitions
        );
        assert_eq!(
            overlay_answer.definitions[0].short_name(),
            "models.X",
            "{:?}",
            overlay_answer.definitions
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn named_and_glob_imports_share_executable_routes_without_losing_import_identity() {
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_source(concat!(
            "use engine::model::target;\n",
            "use engine::model::*;\n",
            "pub fn caller() -> usize { target() }\n",
        ));
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let SelectedRustContextOutcome::Ready(context) = operation
            .rust_context_for_all_crates(&cancellation)
            .expect("named and glob imports must compose without duplicate path errors")
        else {
            panic!("uncancelled crate-key context must be ready");
        };
        let source_imports = operation.ready.inventory.connection()
        .prepare_cached("SELECT i.import_id FROM rust_resolution_unit_summary_import_routes i JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal) JOIN temp.selected_resolution_mounts m ON m.blob_id=member.blob_id WHERE m.persisted_relative_path=?1 AND i.bound_name='target' UNION SELECT i.source_import_id FROM rust_resolution_unit_summary_glob_imports i JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal) JOIN temp.selected_resolution_mounts m ON m.blob_id=member.blob_id WHERE m.persisted_relative_path=?1")
        .unwrap().query_map([RUST_ROOT_CONSUMER_PATH], |row| row.get::<_, u32>(0))
        .unwrap().collect::<std::result::Result<BTreeSet<_>, _>>().unwrap();
        assert_eq!(source_imports, BTreeSet::from([0, 1]));
        let SelectedResolutionContextValidationOutcome::Ready(inputs) = operation
            .prepare_context(context, &cancellation, &SelectedResolutionContextMetrics)
            .expect("validate exact named and glob import mounts")
        else {
            panic!("uncancelled mount validation must be ready");
        };
        assert!(matches!(
            operation
                .ready
                .collect_blueprint(inputs, &cancellation)
                .expect("canonical relation union must pass the downstream unique-path guard"),
            brokk_bifrost_store::analyzer::store::resolution_operation::ConcreteFactOperationBlueprintConstruction::Ready(_)
        ));
    }

    pub(crate) fn sync_rust_operation_inputs(
        store: &ConcreteAnalyzerStore,
        workspace_id: &WorkspaceId,
        generation: GenerationId,
        project_root: &Path,
        sources: &[WorkspaceFileRow],
        manifests: &[RustSelectedManifestMount],
    ) -> Result<WorkspaceSnapshotId> {
        sync_rust_operation_inputs_with_extern_open(
            store,
            workspace_id,
            generation,
            project_root,
            sources,
            manifests,
            false,
        )
    }

    fn sync_rust_operation_inputs_with_extern_open(
        store: &ConcreteAnalyzerStore,
        workspace_id: &WorkspaceId,
        generation: GenerationId,
        project_root: &Path,
        sources: &[WorkspaceFileRow],
        manifests: &[RustSelectedManifestMount],
        extern_open: bool,
    ) -> Result<WorkspaceSnapshotId> {
        for source in sources {
            let bytes = std::fs::read(project_root.join(&source.rel_path)).map_err(|error| {
                StoreError::new(format!(
                    "read selected Rust fixture input {:?}: {error}",
                    source.rel_path
                ))
            })?;
            let expected = Oid::hash_object(ObjectType::Blob, &bytes)?;
            if expected == source.blob_oid {
                let oid = source.blob_oid.to_string();
                store.conn.execute(move |connection| {
                connection.execute(
                    "INSERT OR IGNORE INTO workspace_input_sources(content_oid, source_bytes) VALUES(?1, ?2)",
                    params![oid, bytes],
                )
            })?;
            }
        }
        assert!(
            !manifests.is_empty(),
            "the Rust root fixture publishes at least one manifest"
        );
        let mut configuration = manifests
            .iter()
            .map(|manifest| {
                WorkspaceConfigurationInput::new(
                    brokk_bifrost_core::path_utils::rel_path_string(&ProjectFile::new(
                        project_root,
                        &manifest.relative_path,
                    )),
                    manifest.source_bytes().to_vec().into_boxed_slice(),
                )
            })
            .collect::<Vec<_>>();
        // A selected snapshot without an acquired configuration is explicitly
        // partial. Publish the complete, empty acquisition production records
        // when no Cargo configuration file exists, so manifest-controlled cfg
        // and feature activation keep their exact answers.
        let empty =
            RustCargoConfiguration::from_files(std::iter::empty()).with_acquisition_complete(true);
        let mut acquired = RustCargoAcquiredConfigView {
            complete: true,
            ..Default::default()
        };
        let mut owners = BTreeSet::from([PathBuf::new()]);
        owners.extend(manifests.iter().map(|manifest| {
            manifest
                .relative_path
                .parent()
                .unwrap_or(Path::new(""))
                .to_path_buf()
        }));
        for directory in owners {
            let mut facts = empty.acquired_owner_facts(&directory, directory.clone(), Vec::new());
            facts.has_extern_flags = extern_open;
            acquired.owners.insert(directory, facts);
        }
        WorkspaceConfigurationInput::attach_rust_cargo_acquisition(&mut configuration, acquired);
        // Publish the listing actually observed by this fixture. A source
        // outside the selected rows remains a gap, as do walk omissions.
        let listing =
            brokk_bifrost_core::analyzer::project::collect_workspace_files_with_omissions(
                project_root,
            )
            .map_err(|error| StoreError::new(format!("list Rust fixture inputs: {error}")))?;
        let selected_sources = sources
            .iter()
            .map(|source| source.rel_path.as_str())
            .collect::<BTreeSet<_>>();
        let selected_manifests = manifests
            .iter()
            .map(|manifest| {
                brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                    &manifest.relative_path,
                )
            })
            .collect::<BTreeSet<_>>();
        let mut listing_failures = listing
            .omissions
            .iter()
            .map(|omission| {
                (
                    brokk_bifrost_core::path_utils::workspace_relative_slash_path(&omission.path),
                    format!("omission: {:?}", omission.reason),
                )
            })
            .collect::<BTreeMap<_, _>>();
        for file in &listing.files {
            if brokk_bifrost_rust::cargo_routes::is_rust_listing_path(file.rel_path()) {
                let path = brokk_bifrost_core::path_utils::rel_path_string(file);
                if !selected_sources.contains(path.as_str()) && !selected_manifests.contains(&path)
                {
                    listing_failures.insert(path, "missing validated OID".to_string());
                }
            }
        }
        let listing = brokk_bifrost_store::analyzer::store::RustListingInput::new(
            brokk_bifrost_rust::cargo_routes::rust_source_listing_derivation_identity(),
            listing_failures.into_iter().collect(),
        );
        let snapshot = store.sync_workspace_inputs_with_rust_listing(
            workspace_id,
            "rust",
            generation,
            sources,
            &[],
            &[],
            &[],
            &[],
            &[],
            &configuration,
            &[],
            &[],
            &[],
            Some(listing),
        )?;
        store.reconcile_rust_crates(&snapshot)?;
        Ok(snapshot)
    }

    impl RustRootResolutionOperationFixture {
        pub(crate) fn new() -> Self {
            Self::new_with_source_mount_count(3)
        }

        pub(crate) fn source_rows(&self) -> Vec<WorkspaceFileRow> {
            self.selected_sources
                .iter()
                .map(|source| WorkspaceFileRow {
                    decision: None,
                    rel_path: brokk_bifrost_core::path_utils::rel_path_string(&ProjectFile::new(
                        self._project_root.path(),
                        &source.relative_path,
                    )),
                    blob_oid: source.content_oid,
                })
                .collect()
        }

        pub(crate) fn replace_persisted_consumer_source(
            &mut self,
            source: &str,
        ) -> (Arc<FileState>, FileResolutionFacts) {
            let (state, facts) = parsed_operation_state(
                self._project_root.path(),
                RUST_ROOT_CONSUMER_PATH,
                source,
                &RustAdapter::for_tests(),
            );
            let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes())
                .expect("hash private Rust persisted source");
            let prepared = ConcreteAnalyzerStore::prepare_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                self.generation,
                &RustAdapter::for_tests(),
                Arc::clone(&state),
            )
            .expect("prepare private Rust persisted source");
            let (outcomes, _) = self
                .store
                .persist_prepared_blobs(vec![prepared], PersistBatchTargets::PRODUCTION)
                .unwrap();
            assert_eq!(outcomes.len(), 1);
            assert!(outcomes[0].error.is_none(), "{:#?}", outcomes[0].error);

            let mut sources = self.source_rows();
            let consumer = sources
                .iter_mut()
                .find(|source| source.rel_path == RUST_ROOT_CONSUMER_PATH)
                .expect("Rust private persisted consumer source row");
            consumer.blob_oid = oid;
            let snapshot = sync_rust_operation_inputs(
                &self.store,
                &self.workspace_id,
                self.generation,
                self._project_root.path(),
                &sources,
                &self.selected_manifests,
            )
            .expect("publish private Rust persisted source");
            self.snapshots
                .get_mut("rust")
                .expect("Rust private persisted snapshot")
                .revision = snapshot.revision;
            self.consumer_facts = facts.clone();
            (state, facts)
        }

        pub(crate) fn replace_persisted_consumer_and_sources(
            &mut self,
            consumer_source: &str,
            extra_sources: &[(&str, &str)],
        ) -> BTreeMap<String, FileResolutionFacts> {
            let mut sources = self.source_rows();
            let mut topology_sources = self.selected_sources.to_vec();
            let mut prepared = Vec::new();
            let mut facts_by_path = BTreeMap::new();
            for (relative_path, source) in
                std::iter::once((RUST_ROOT_CONSUMER_PATH, consumer_source))
                    .chain(extra_sources.iter().copied())
            {
                ProjectFile::new(self._project_root.path(), relative_path)
                    .write(source)
                    .expect("write private Rust persisted source");
                let (state, facts) = parsed_operation_state(
                    self._project_root.path(),
                    relative_path,
                    source,
                    &RustAdapter::for_tests(),
                );
                let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes())
                    .expect("hash private Rust persisted source");
                prepared.push(
                    ConcreteAnalyzerStore::prepare_parsed_blob(
                        &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                        self.generation,
                        &RustAdapter::for_tests(),
                        Arc::clone(&state),
                    )
                    .expect("prepare private Rust persisted source"),
                );
                let relative_path = PathBuf::from(relative_path);
                let source_row = brokk_bifrost_core::path_utils::rel_path_string(
                    &ProjectFile::new(self._project_root.path(), &relative_path),
                );
                if let Some(existing) = sources
                    .iter_mut()
                    .find(|existing| existing.rel_path == source_row)
                {
                    existing.blob_oid = oid;
                } else {
                    sources.push(WorkspaceFileRow {
                        decision: None,
                        rel_path: source_row.clone(),
                        blob_oid: oid,
                    });
                }
                topology_sources.retain(|existing| existing.relative_path != relative_path);
                topology_sources.push(RustSelectedTopologySourceMount {
                    relative_path,
                    content_oid: oid,
                    facts: state.rust_usage_facts.clone(),
                });
                assert!(facts_by_path.insert(source_row, facts).is_none());
            }
            let (outcomes, _) = self
                .store
                .persist_prepared_blobs(prepared, PersistBatchTargets::PRODUCTION)
                .unwrap();
            assert_eq!(outcomes.len(), extra_sources.len() + 1);
            assert!(
                outcomes.iter().all(|outcome| outcome.error.is_none()),
                "{outcomes:#?}"
            );
            let snapshot = sync_rust_operation_inputs(
                &self.store,
                &self.workspace_id,
                self.generation,
                self._project_root.path(),
                &sources,
                &self.selected_manifests,
            )
            .expect("publish private Rust persisted sources");
            self.snapshots
                .get_mut("rust")
                .expect("Rust private persisted snapshot")
                .revision = snapshot.revision;
            self.selected_sources = topology_sources.into_boxed_slice();
            self.consumer_facts = facts_by_path
                .get(RUST_ROOT_CONSUMER_PATH)
                .expect("replacement Rust consumer facts")
                .clone();
            facts_by_path
        }

        pub(crate) fn new_with_source_mount_count(source_mount_count: usize) -> Self {
            Self::new_with_counts(source_mount_count, 0)
        }

        /// The same two-crate fixture plus `unrelated_crate_source_count` files in
        /// a third crate that neither `app` nor `engine` depends on. They are
        /// selected mounts of the same workspace, so a read that is bounded by the
        /// request's own crate never touches them and a read that scans the
        /// selection always does.
        pub(crate) fn new_with_unrelated_crate_source_count(
            unrelated_crate_source_count: usize,
        ) -> Self {
            Self::new_with_counts(3, unrelated_crate_source_count)
        }

        /// The same fixture whose scale files each call one shared member name on a
        /// receiver this crate cannot resolve, and whose consumer does the same.
        ///
        /// Every scale blob therefore *mentions* that lookup identity while only
        /// one blob *declares* a member under it. That is the shape that tells a
        /// read bounded by the declaring blobs apart from one bounded by the blobs
        /// that mention the name; with the default scale files the two are the
        /// same set and the difference is invisible.
        pub(crate) fn new_with_deferred_member_lookup_scale(source_mount_count: usize) -> Self {
            Self::new_with_scale_sources(
                source_mount_count,
                0,
                RUST_ROOT_SHARED_MEMBER_CALLER,
                deferred_member_lookup_scale_source,
            )
        }

        /// The same scale files, but the consumer calls the shared member on a
        /// `usize` receiver, so the forward evaluation reaches the intrinsic-seed
        /// read with a workspace-shared owner identity.
        pub(crate) fn new_with_intrinsic_owner_scale(source_mount_count: usize) -> Self {
            Self::new_with_scale_sources(
                source_mount_count,
                0,
                RUST_ROOT_INTRINSIC_OWNER_CALLER,
                deferred_member_lookup_scale_source,
            )
        }

        pub(crate) fn new_with_counts(
            source_mount_count: usize,
            unrelated_crate_source_count: usize,
        ) -> Self {
            Self::new_with_scale_sources(
                source_mount_count,
                unrelated_crate_source_count,
                "",
                default_scale_source,
            )
        }

        /// The same unrelated third crate, but every one of its files carries a
        /// resolution gap: an unresolvable parameter type and a member call on it.
        ///
        /// The default unrelated file resolves completely, so it produces no
        /// candidate gap header and a read that walks every gap header in the
        /// workspace measures the same as one that walks the request's own scope.
        /// These files give the workspace gaps that the request's crate closure
        /// excludes, which is what tells the two reads apart.
        pub(crate) fn new_with_unrelated_gapped_crate_source_count(
            unrelated_crate_source_count: usize,
        ) -> Self {
            Self::new_with_sources(
                3,
                unrelated_crate_source_count,
                "",
                default_scale_source,
                gapped_unrelated_source,
            )
        }

        /// The same fixture with `in_closure_gapped_source_count` gapped files in
        /// the consumer's own crate and one gapped file in the unrelated crate.
        ///
        /// The unrelated crate is what makes the two halves distinguishable: it is
        /// in the workspace and out of the request's closure, so a request that
        /// read every gap it can see would move with it too.
        pub(crate) fn new_with_in_closure_gapped_source_count(
            in_closure_gapped_source_count: usize,
        ) -> Self {
            Self::new_with_sources(
                3 + in_closure_gapped_source_count,
                1,
                "",
                gapped_scale_source,
                gapped_unrelated_source,
            )
        }

        pub(crate) fn new_with_scale_sources(
            source_mount_count: usize,
            unrelated_crate_source_count: usize,
            consumer_suffix: &str,
            scale_source: fn(usize) -> String,
        ) -> Self {
            Self::new_with_sources(
                source_mount_count,
                unrelated_crate_source_count,
                consumer_suffix,
                scale_source,
                default_unrelated_source,
            )
        }

        pub(crate) fn new_with_sources(
            source_mount_count: usize,
            unrelated_crate_source_count: usize,
            consumer_suffix: &str,
            scale_source: fn(usize) -> String,
            unrelated_source: fn(usize) -> String,
        ) -> Self {
            Self::new_with_sources_and_budget(
                source_mount_count,
                unrelated_crate_source_count,
                consumer_suffix,
                scale_source,
                unrelated_source,
                None,
            )
        }

        /// As `new_with_sources`, with the store's owner retention budget given
        /// (a budget that refuses admissions exercises every rebuild path).
        pub(crate) fn new_with_sources_and_budget(
            source_mount_count: usize,
            unrelated_crate_source_count: usize,
            consumer_suffix: &str,
            scale_source: fn(usize) -> String,
            unrelated_source: fn(usize) -> String,
            budget: Option<brokk_bifrost_core::retention_budget::RetentionBudget>,
        ) -> Self {
            assert!(
                source_mount_count >= 3,
                "the Rust root fixture needs its consumer and two provider mounts"
            );
            let project_root = tempfile::tempdir().expect("Rust root operation test project root");
            let project = MutableGenerationProject::new(project_root.path(), Language::Rust);
            let adapter = RustAdapter::for_tests();
            let store = match budget {
                None => ConcreteAnalyzerStore::open_ephemeral(),
                Some(budget) => ConcreteAnalyzerStore::open_ephemeral_with_config(
                    &brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
                    &budget,
                ),
            }
            .expect("Rust root operation test store");
            let generation = store
                .ensure_language_epoch_value("rust", "resolution-operation-rust-root-test-v1")
                .expect("Rust root operation test language epoch");
            store
                .ensure_resolution_producer_epoch("rust", Language::Rust)
                .expect("Rust root operation test producer epoch");

            let mut manifest_mounts = vec![
            RustSelectedManifestMount::from_source(
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nengine = { path = \"../engine\" }\n",
            )
            .expect("app manifest facts"),
            RustSelectedManifestMount::from_source(
                "engine/Cargo.toml",
                "[package]\nname = \"engine\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .expect("engine manifest facts"),
        ];
            if unrelated_crate_source_count > 0 {
                manifest_mounts.push(
                RustSelectedManifestMount::from_source(
                    "unrelated/Cargo.toml",
                    "[package]\nname = \"unrelated\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
                )
                .expect("unrelated manifest facts"),
            );
            }
            for manifest in &manifest_mounts {
                let file = ProjectFile::new(project_root.path(), &manifest.relative_path);
                file.write(
                    std::str::from_utf8(manifest.source_bytes()).expect("UTF-8 test Cargo input"),
                )
                .expect("write Cargo input before parsing selected source");
            }

            let mut prepared = Vec::new();
            let mut versions = Vec::new();
            let mut source_mounts = Vec::new();
            let mut facts_by_path = BTreeMap::new();
            let mut consumer_source = RUST_ROOT_CONSUMER_SOURCE.to_owned();
            consumer_source.push_str(consumer_suffix);
            for index in 0..source_mount_count - 3 {
                consumer_source.push_str(&format!("mod scale_{index:04};\n"));
            }
            let mut sources = vec![
                (RUST_ROOT_CONSUMER_PATH.to_owned(), consumer_source),
                (
                    RUST_ROOT_PROVIDER_ROOT_PATH.to_owned(),
                    RUST_ROOT_PROVIDER_ROOT_SOURCE.to_owned(),
                ),
                (
                    RUST_ROOT_PROVIDER_PATH.to_owned(),
                    RUST_ROOT_PROVIDER_SOURCE.to_owned(),
                ),
            ];
            for index in 0..source_mount_count - 3 {
                sources.push((format!("app/src/scale_{index:04}.rs"), scale_source(index)));
            }
            if unrelated_crate_source_count > 0 {
                let mut unrelated_root = String::new();
                for index in 0..unrelated_crate_source_count {
                    unrelated_root.push_str(&format!("pub mod unrelated_{index:04};\n"));
                    sources.push((
                        format!("unrelated/src/unrelated_{index:04}.rs"),
                        unrelated_source(index),
                    ));
                }
                sources.push(("unrelated/src/lib.rs".to_owned(), unrelated_root));
            }
            let expected_mount_count = source_mount_count
                + if unrelated_crate_source_count > 0 {
                    unrelated_crate_source_count + 1
                } else {
                    0
                };
            for (path, source) in sources {
                let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes())
                    .expect("hash Rust root source");
                let (state, facts) =
                    parsed_operation_state(project_root.path(), &path, &source, &adapter);
                source_mounts.push(RustSelectedSourceMount {
                    relative_path: PathBuf::from(&path),
                    content_oid: oid,
                    facts: state.rust_usage_facts.clone(),
                    resolution_facts: facts.clone(),
                });
                prepared.push(
                    ConcreteAnalyzerStore::prepare_parsed_blob(
                        &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                        generation,
                        &adapter,
                        Arc::clone(&state),
                    )
                    .expect("prepare parsed Rust root blob with resolution bundle"),
                );
                versions.push(WorkspaceFileRow {
                    decision: None,
                    rel_path: path.clone(),
                    blob_oid: oid,
                });
                assert!(facts_by_path.insert(path, facts).is_none());
            }
            let (outcomes, _) = store
                .persist_prepared_blobs(prepared, PersistBatchTargets::PRODUCTION)
                .unwrap();
            assert_eq!(source_mounts.len(), expected_mount_count);
            assert_eq!(outcomes.len(), expected_mount_count);
            assert!(
                outcomes.iter().all(|outcome| outcome.error.is_none()),
                "{:#?}",
                outcomes
                    .iter()
                    .map(|outcome| &outcome.error)
                    .collect::<Vec<_>>()
            );

            let selected_sources = source_mounts
                .iter()
                .map(|mount| RustSelectedTopologySourceMount {
                    relative_path: mount.relative_path.clone(),
                    content_oid: mount.content_oid,
                    facts: mount.facts.clone(),
                })
                .collect::<Vec<_>>()
                .into_boxed_slice();
            let profile = RustCallerTargetProfile {
                manifest_path: PathBuf::from("app/Cargo.toml"),
                target_kind: RustCallerTargetKind::Library,
                target_root: PathBuf::from("src/lib.rs"),
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                cfg_atoms: BTreeSet::new(),
                features: BTreeSet::new(),
                test: false,
            };
            let workspace_id = WorkspaceId(RUST_ROOT_WORKSPACE_ID.to_owned());
            let manifest_snapshot = sync_rust_operation_inputs(
                &store,
                &workspace_id,
                generation,
                project_root.path(),
                &versions,
                &manifest_mounts,
            )
            .expect("publish selected Rust source and Cargo inputs");
            assert_eq!(manifest_snapshot.revision, 1);
            let mut snapshots = WorkspaceSnapshots::default();
            snapshots.insert(
                "rust".to_owned(),
                WorkspaceSnapshotId {
                    workspace_id: workspace_id.clone(),
                    lang: "rust".to_owned(),
                    generation,
                    revision: manifest_snapshot.revision,
                },
            );
            Self {
                store,
                _project_root: project_root,
                project,
                generation,
                workspace_id,
                snapshots,
                languages: vec![SelectedResolutionLanguage::new("rust", Language::Rust)],
                profile,
                selected_sources,
                selected_manifests: manifest_mounts.into(),
                consumer_facts: facts_by_path
                    .remove(RUST_ROOT_CONSUMER_PATH)
                    .expect("Rust consumer facts"),
                provider_root_facts: facts_by_path
                    .remove(RUST_ROOT_PROVIDER_ROOT_PATH)
                    .expect("Rust provider root facts"),
                provider_facts: facts_by_path
                    .remove(RUST_ROOT_PROVIDER_PATH)
                    .expect("Rust provider facts"),
            }
        }

        pub(crate) fn open_ready<'a>(
            &'a self,
            cancellation: &CancellationToken,
        ) -> SelectedResolutionOperation<'a, 'a> {
            self.open_selected_with_project(&self.project, &[], cancellation)
        }

        pub(crate) fn publish_content(
            &self,
            path: &str,
            source: &str,
            state: &Arc<FileState>,
            cancellation: &CancellationToken,
        ) -> SelectedResolutionContentMountRequest {
            use brokk_bifrost_store::analyzer::store::resolution_publication::ResolutionContentPublicationOutcome;
            let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes())
                .expect("hash Rust replacement source");
            let prepared = ConcreteAnalyzerStore::prepare_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                self.generation,
                &RustAdapter::for_tests(),
                Arc::clone(state),
            )
            .expect("prepare actual parsed replacement content");
            let ResolutionContentPublicationOutcome::Ready(content) = self
                .store
                .publish_selected_parsed_content(
                    self.snapshots.get("rust").expect("captured Rust owner"),
                    path,
                    prepared,
                    cancellation,
                )
                .expect("publish complete replacement content")
            else {
                panic!("live Rust replacement publication must succeed");
            };
            content_mount_request(content.into_parts().0, path, oid)
        }

        pub(crate) fn publish_counterfactual_content(
            &self,
            path: &str,
            source: &str,
            state: &Arc<FileState>,
            cancellation: &CancellationToken,
        ) -> SelectedResolutionContentMountRequest {
            let original = String::from_utf8(
                brokk_bifrost_core::contained_read::read(
                    self._project_root.path(),
                    std::path::Path::new(path),
                )
                .unwrap(),
            )
            .expect("counterfactual source is UTF-8");
            counterfactual_content_mount(
                self.publish_content(path, source, state, cancellation),
                &original,
            )
        }

        pub(crate) fn open_content_selected<'a>(
            &'a self,
            masks: &'a [SelectedResolutionOverlayMask],
            content_mounts: Vec<SelectedResolutionContentMountRequest>,
            cancellation: &CancellationToken,
        ) -> SelectedResolutionOperation<'a, 'a> {
            open_ready_operation(
                &self.store,
                selected_operation_input(
                    &self.project,
                    &self.workspace_id,
                    &self.snapshots,
                    &self.languages,
                    masks,
                    content_mounts,
                ),
                cancellation,
            )
        }

        pub(crate) fn open_selected_with_project<'a>(
            &'a self,
            project: &'a dyn Project,
            masks: &'a [SelectedResolutionOverlayMask],
            cancellation: &CancellationToken,
        ) -> SelectedResolutionOperation<'a, 'a> {
            open_ready_operation(
                &self.store,
                selected_operation_input(
                    project,
                    &self.workspace_id,
                    &self.snapshots,
                    &self.languages,
                    masks,
                    Vec::new(),
                ),
                cancellation,
            )
        }
    }

    pub(crate) fn measure_production_rust_point_sql(
        fixture: &RustRootResolutionOperationFixture,
    ) -> (
        ProductionSelectedSqlCost,
        ProductionSelectedSqlCost,
        ResolutionBatchMetrics,
    ) {
        let cancellation = CancellationToken::default();
        let reference = site_for_identifier(
            &fixture.consumer_facts,
            "alias",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let reference_range = fixture
            .consumer_facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("Rust point-cost reference range");
        let locator = SelectedSemanticLocator::for_reference_range(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            reference_range.start_byte,
            reference_range.end_byte,
        );

        let _trace_scope = begin_production_selected_sql_trace(&fixture.store);
        let operation = fixture.open_ready(&cancellation);
        let open = checkpoint_production_selected_sql_trace();
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .expect("build production Rust point-cost context")
        else {
            panic!("production Rust point-cost context must be ready")
        };
        let mut point_metrics = ResolutionBatchMetrics::default();
        let result = operation
            .resolve_rust_reference_with_metrics(
                *context,
                &locator,
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut point_metrics,
            )
            .expect("run production Rust point-cost search");
        let search = finish_production_selected_sql_trace(&fixture.store);
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(result)) =
            result
        else {
            panic!("production Rust point-cost search must find its provider")
        };
        let result = only_rust_point_answer(result);
        assert_eq!(result.definitions.len(), 1);
        (open, search, point_metrics)
    }

    /// R8.6. A point request's root inventory is bounded by its endpoint.
    ///
    /// The root half read names the mounts whose halves the request can use: the
    /// files it answers references for, and the modules its own crate graph
    /// mounts. Adding a whole unrelated crate to the workspace therefore changes
    /// neither the statements it issues, the rows it decodes, nor the halves it
    /// returns, and adds no statement to the context request built on it.
    ///
    /// Before the mount scope, the universal-root open-symbol request probed every
    /// selected mount and hydrated every root path it found, so a point in a
    /// three-file crate paid for the workspace. On the Bifrost corpus that
    /// persisted import read alone took 60.7 seconds, followed by 21 minutes of
    /// context construction that aborted at 6 GB under a 16 GB virtual limit.
    /// Measured here on the same fixture with the scope removed: the read grows
    /// from 41 to 401 rows and the context request from 149 to 151 statements and
    /// 221 to 1,121 rows.
    ///
    /// What this does not pin: growth in the request's *own* crate, and the
    /// context build that follows the inventory read. On the merged interior
    /// design that build still opens every selected mount's interior, because
    /// `lazy_candidate_completion` visits the whole selection for any request that
    /// is not one of the two scoped root readers, and the crate context's
    /// qualified-prefix pass issues ordinary forward demands. That term is LI-3's;
    /// both are recorded as open in the lane document.
    #[test]
    pub(crate) fn rust_crate_point_context_work_is_bounded_by_its_endpoint() {
        let measurements = [4_usize, 64].map(|unrelated_crate_sources| {
            let fixture = RustRootResolutionOperationFixture::new_with_unrelated_crate_source_count(
                unrelated_crate_sources,
            );
            let cancellation = CancellationToken::default();
            let _trace_scope = begin_production_selected_sql_trace(&fixture.store);
            let operation = fixture.open_ready(&cancellation);
            let _open = checkpoint_production_selected_sql_trace();
            let mount_count = operation.mount_table().mount_count();
            let endpoint = operation
                .mount_table()
                .mount_for_path("rust", RUST_ROOT_CONSUMER_PATH)
                .unwrap()
                .expect("the consumer file is a selected mount");
            let scope =
                RustRootHalfScope::new(std::iter::once(&endpoint), std::iter::once(&endpoint));
            let (halves, _) = operation
                .rust_root_halves(&scope, &cancellation, None)
                .expect("read the endpoint's root halves")
                .expect("an uncancelled root half read must exhaust");
            let inventory = checkpoint_production_selected_sql_trace();
            let before = heap_pin_bytes();
            let SelectedRustFileContextOutcome::Ready { context, .. } = operation
                .rust_context_for_file(Path::new(RUST_ROOT_CONSUMER_PATH), &cancellation)
                .expect("build the crate point context")
            else {
                panic!("an uncancelled crate point context must be ready")
            };
            let build = checkpoint_production_selected_sql_trace();
            let retained = heap_pin_bytes() - before;
            drop(context);
            // The operation owns the traced reader; the trace can only be removed
            // once it is checked back in.
            drop(operation);
            let _tail = finish_production_selected_sql_trace(&fixture.store);
            (
                unrelated_crate_sources,
                mount_count,
                halves.len(),
                inventory.statement_count(),
                inventory.decoded_rows,
                build.statement_count(),
                retained,
            )
        });
        eprintln!(
            "endpoint root inventory and crate point context (unrelated crate sources, selected mounts, halves, inventory statements, inventory rows, context statements, retained bytes): {measurements:?}"
        );
        assert!(
            measurements[0].2 > 0 && measurements[0].4 > 0,
            "the endpoint must own root halves for this pin to mean anything: {measurements:?}"
        );
        assert_eq!(
            measurements[0].2, measurements[1].2,
            "an unrelated crate must not add root halves: {measurements:?}"
        );
        assert_eq!(
            measurements[0].3, measurements[1].3,
            "an unrelated crate must not add root inventory statements: {measurements:?}"
        );
        // One tier-1 header row per selected mount is what the root inventory
        // still reads for the whole selection: `candidate_mount_positions` asks
        // which blobs carry a boundary-rooted path of the requested shape before
        // it opens anything. That row is the selection's discovery contract, not
        // this endpoint's work; opening one unrelated mount's interior instead
        // would cost many times this rate.
        let added_mounts = measurements[1].1 - measurements[0].1;
        assert!(
            measurements[1].4 - measurements[0].4 <= added_mounts,
            "an unrelated crate must add only tier-1 header rows: {measurements:?}"
        );
        // Retention is printed, not pinned: `SelectedResolutionContextSet` holds
        // only the mounts that carry a relation or inventory evidence, and is a
        // separate query-lived structure with its own owner.
    }

    /// A scoped root-half read costs its scope, not the selection.
    ///
    /// `rust_crate_point_context_work_is_bounded_by_its_endpoint` measures the
    /// same read, but it had to allow one decoded row per added mount: the tier-1
    /// endpoint-header statement carried no scope, so discovering which mounts a
    /// request may open cost one row for every mount in the workspace and the
    /// scope was applied afterwards in Rust. With the scope bound into the
    /// statement the read costs the same statements and the same rows whatever
    /// else the workspace holds, which is the property and not a rate. Measured
    /// on the same fixture before the scope went into SQL: 10 rows at 8 selected
    /// mounts and 70 at 68.
    #[test]
    pub(crate) fn rust_root_half_read_work_is_bounded_by_its_mount_scope() {
        let measurements = [4_usize, 64].map(|unrelated_crate_sources| {
            let fixture = RustRootResolutionOperationFixture::new_with_unrelated_crate_source_count(
                unrelated_crate_sources,
            );
            let cancellation = CancellationToken::default();
            // The trace follows the reader the operation checks out, so it has to
            // be installed before the operation opens.
            let _trace_scope = begin_production_selected_sql_trace(&fixture.store);
            let operation = fixture.open_ready(&cancellation);
            let _open = checkpoint_production_selected_sql_trace();
            let mount_count = operation.mount_table().mount_count();
            let endpoint = operation
                .mount_table()
                .mount_for_path("rust", RUST_ROOT_CONSUMER_PATH)
                .unwrap()
                .expect("the consumer file is a selected mount");
            let scope =
                RustRootHalfScope::new(std::iter::once(&endpoint), std::iter::once(&endpoint));
            let (halves, _) = operation
                .rust_root_halves(&scope, &cancellation, None)
                .expect("read the endpoint's root halves")
                .expect("an uncancelled root half read must exhaust");
            let read = checkpoint_production_selected_sql_trace();
            // The operation owns the traced reader; the trace can only be removed
            // once it is checked back in.
            drop(operation);
            let _tail = finish_production_selected_sql_trace(&fixture.store);
            (
                unrelated_crate_sources,
                mount_count,
                halves.len(),
                read.statement_count(),
                read.decoded_rows,
            )
        });
        eprintln!(
            "scoped root half read (unrelated crate sources, selected mounts, halves, statements, decoded rows): {measurements:?}"
        );
        assert!(
            measurements[1].1 > measurements[0].1,
            "the larger workspace must hold more selected mounts for this pin to mean anything: {measurements:?}"
        );
        assert!(
            measurements[0].2 > 0 && measurements[0].4 > 0,
            "the endpoint must own root halves for this pin to mean anything: {measurements:?}"
        );
        assert_eq!(
            measurements[0].2, measurements[1].2,
            "an unrelated crate must not add root halves: {measurements:?}"
        );
        assert_eq!(
            measurements[0].3, measurements[1].3,
            "an unrelated crate must not add root half statements: {measurements:?}"
        );
        assert_eq!(
            measurements[0].4, measurements[1].4,
            "an unrelated crate must not add root half decoded rows: {measurements:?}"
        );
    }

    /// A candidate gap-header read costs its scope, not the workspace's gaps.
    ///
    /// `CANDIDATE_GAP_HEADER_UNCONDITIONAL_SQL` states one direction's
    /// unconditional completion: the union of every in-scope blob's fragment-wide
    /// gap reasons. It used to drive from the header relation with only
    /// `(direction, coverage_scope)` bound, so one execution walked every gap
    /// header the workspace held for that direction and probed the scope per row.
    /// On the tract corpus that is 122,728 rows and 37 to 97 ms, for a read whose
    /// answer is a property of the request's own crate closure; lane PL measured
    /// it at 20 to 25 percent of a median warm definition request's SQL.
    ///
    /// The read drives from `temp.selected_resolution_scope_mounts`, so it is one
    /// covering index seek per in-scope mount and it visits exactly the rows it
    /// returns. What makes a point request's cost independent of the workspace's
    /// gaps is the other half: the request installs its own crate closure as that
    /// scope before it collects its blueprint, so the box the lexical source
    /// memoizes per direction is its closure's and not the whole selection's. The
    /// production point route installed no scope at all until 2026-09-17, and the
    /// forward query session installed one only after the blueprint was built;
    /// both now install it where the graph stage does. Measured before that: 1
    /// unrelated gapped file gave 1 decoded row and 200 gave 200.
    ///
    /// Known-terminal qualified gaps are endpoint and lookup scoped. Adding more
    /// such gaps outside the requested name must not grow the fragment-wide read.
    #[test]
    pub(crate) fn rust_qualified_endpoint_gaps_are_not_loaded_as_fragment_wide_candidate_gaps() {
        let measurements = [1_usize, 200].map(|unrelated_crate_sources| {
        let fixture =
            RustRootResolutionOperationFixture::new_with_unrelated_gapped_crate_source_count(
                unrelated_crate_sources,
            );
        let qualified_origin =
            brokk_bifrost_store::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
                brokk_bifrost_analysis::analyzer::resolution::fact_lowering::LoweringGapOrigin::QualifiedReference,
            );
        let (workspace_fragment_wide_gaps, keyed_qualified_gaps) = fixture.store.conn.execute(move |conn| {
            conn.query_row(
                "SELECT coalesce(sum(g.covers IN (0, 2, 3)), 0),\n                         coalesce(sum(r.origin = ?1 AND g.covers IN (5, 6)), 0)\n                 FROM resolution_gaps g\n                 JOIN resolution_gap_reasons r ON r.blob_id = g.blob_id AND r.reason = g.reason",
                [qualified_origin],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .expect("count fragment-wide and keyed qualified candidate gap headers")
        });
        let reference = site_for_identifier(
            &fixture.consumer_facts,
            "alias",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let reference_range = fixture
            .consumer_facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("the consumer reference range");
        let locator = SelectedSemanticLocator::for_reference_range(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            reference_range.start_byte,
            reference_range.end_byte,
        );
        let cancellation = CancellationToken::default();
        // The trace follows the reader the operation checks out, so it has to
        // be installed before the operation opens.
        let _trace_scope = begin_production_selected_sql_trace(&fixture.store);
        let mut operation = fixture.open_ready(&cancellation);
        let _open = checkpoint_production_selected_sql_trace();
        let mount_count = operation.mount_table().mount_count();
        // The operation retains its selected reader across point requests.
        let answered = operation
            .resolve_rust_reference_for_caller_bounded(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &locator,
                ReceiverAnalysisBudget::default(),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut ResolutionBatchMetrics::default(),
            )
            .expect("the point request answers");
        assert!(
            matches!(answered, BoundedResolution::Complete { .. }),
            "the point request must answer inside its budget"
        );
        drop(operation);
        let search = finish_production_selected_sql_trace(&fixture.store);
        let gap_header_rows = search
            .rows_by_shape()
            .iter()
            .filter(|(_, _, sql)| sql.contains("resolution_gaps"))
            .map(|(rows, _, _)| *rows)
            .sum::<usize>();
        (
            unrelated_crate_sources,
            mount_count,
            workspace_fragment_wide_gaps,
            keyed_qualified_gaps,
            gap_header_rows,
        )
    });
        eprintln!(
            "qualified gap read (unrelated gapped sources, selected mounts, workspace fragment-wide gaps, keyed qualified gaps, decoded gap rows): {measurements:?}"
        );
        assert!(
            measurements[1].1 > measurements[0].1,
            "the larger workspace must hold more selected mounts for this pin to mean anything: {measurements:?}"
        );
        assert_eq!(
            measurements.map(|measurement| measurement.2),
            [0, 0],
            "known-terminal qualified gaps must not become fragment-wide rows: {measurements:?}"
        );
        assert!(
            measurements[1].3 > measurements[0].3,
            "adding gapped files must add keyed qualified rows: {measurements:?}"
        );
        assert_eq!(
            measurements[0].4, measurements[1].4,
            "unrelated keyed qualified gaps must not add rows to the point request: {measurements:?}"
        );
    }

    #[test]
    #[hardwon(
        "#15855: namespace classification consumed the candidate reader's aggregate allowance"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn placed_terminal_filter_preserves_other_candidates_at_a_tight_work_cap() {
        use brokk_bifrost_analysis::analyzer::resolution::batch::{
            BatchCandidateRequest, CandidatePathIdentity,
        };
        use brokk_bifrost_analysis::analyzer::resolution::model::{
            BindingNodeId, EndpointSignature, PartialPathId, StackPattern,
        };
        use brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::pinned;
        use brokk_bifrost_analysis::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_and_sources(
            "#[cfg(all())] mod support;\n#[cfg(all())] mod other;\npub struct Kept;\nmacro_rules! visible { () => {} }\npub fn caller() { visible!(); }\n",
            &[("app/src/support.rs", "pub struct Support;\n"), ("app/src/other.rs", "pub struct Other;\n")],
        );
        let live = CancellationToken::new();
        let operation = fixture.open_ready(&live);
        operation
            .prepare_selected_macro_frontiers_for_files(
                &[Path::new(RUST_ROOT_CONSUMER_PATH)],
                &live,
            )
            .unwrap();
        let mount = operation
            .ready
            .inventory
            .mount_record_for_path("rust", RUST_ROOT_CONSUMER_PATH)
            .unwrap()
            .unwrap();
        let ordinal = mount.ordinal().get();
        let fragment = mount.fragment_id();
        let conn = operation.ready.inventory.connection();
        let origin = gap_origin_code(
            brokk_bifrost_analysis::analyzer::resolution::LoweringGapOrigin::Extracted(
                ResolutionGapKind::UnsupportedPlacementBoundary,
            ),
        );
        let proof = pinned("rust_point_active_placed_modules");
        let reason: u32 = conn
            .query_row(
                &proof.sql,
                params![origin, format!("[[{ordinal},null]]")],
                |row| row.get(1),
            )
            .expect("the batch fixture must have a real Active+placed terminal proof");
        let rows = conn.prepare("SELECT path,start_node,end_node FROM resolution_paths WHERE blob_id=?1 AND start_node>=0")
            .unwrap().query_map([mount.blob_id()], |row| Ok((
                CandidatePathIdentity::new(fragment, PartialPathId::local(ordinal, row.get(0)?)),
                row.get::<_, u32>(1)?, row.get::<_, i64>(2)?,
            ))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        let source = operation.ready.lexical_source();
        let paths = source
            .hydrate_candidate_paths(&rows.iter().map(|row| row.0).collect::<Vec<_>>(), &live)
            .unwrap();
        let reason =
            ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::local(ordinal, reason));
        let (terminal, _) = paths.iter().find(|(identity, path)| {
            rows.iter().any(|row| row.0 == *identity && row.2 >= 0) &&
            matches!(path.completion(), ResolutionCompletion::Incomplete(reasons) if reasons.contains(&reason))
        }).expect("authored placement terminal path");
        let (_, start, _) = rows.iter().find(|row| row.0 == *terminal).unwrap();
        let macro_start: u32 = conn.query_row(
            "SELECT path.start_node FROM resolution_paths path
             JOIN resolution_identities name ON name.id=path.start_lead_identity
             WHERE path.blob_id=?1 AND path.start_node>=0 AND name.namespace=?2 AND name.spelling='visible'
             ORDER BY path.path LIMIT 1",
            params![mount.blob_id(), brokk_bifrost_analysis::analyzer::store::resolution_prepare::resolution_rows::namespace_code(ResolutionNamespace::Macro)],
            |row| row.get(0),
        ).expect("the visible macro declaration has a native candidate");
        let request = |index, node, namespace, name| {
            BatchCandidateRequest::new(
                index,
                EndpointSignature::new(
                    BindingNodeId::local(ordinal, node),
                    StackPattern::closed([ResolutionLookupSemanticRecipe::new(
                        Language::Rust,
                        namespace,
                        name,
                    )
                    .semantic(&operation.ready.shared_names())]),
                    StackPattern::closed([]),
                ),
            )
        };
        let requests = [
            request(0, *start, ResolutionNamespace::Macro, "visible"),
            request(1, *start, ResolutionNamespace::Type, "Kept"),
            request(2, macro_start, ResolutionNamespace::Macro, "visible"),
        ];
        use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::{
            begin_production_selected_sql_trace_on_connection,
            finish_production_selected_sql_trace_on_connection,
        };
        begin_production_selected_sql_trace_on_connection(conn);
        let baseline = source.match_forward_candidates(&requests, &live).unwrap();
        let trace = finish_production_selected_sql_trace_on_connection(conn);
        let terminal_reads = trace
            .statements
            .iter()
            .zip(&trace.rows_by_statement)
            .filter(|(sql, _)| {
                sql.contains("main.resolution_node_catalog AS node")
                    && sql.contains("json_each(?1) AS requested")
            })
            .collect::<Vec<_>>();
        assert_eq!(
            terminal_reads.len(),
            1,
            "all placements use one terminal lookup: {trace:?}"
        );
        assert_eq!(
            *terminal_reads[0].1, 2,
            "both placements must reach the batched lookup"
        );
        assert!(
            baseline
                .matches()
                .iter()
                .any(|row| row.request_ordinal() == 0 && row.candidate() == *terminal),
            "the Macro request must actually offer the placement terminal"
        );
        assert!(
            !baseline
                .matches()
                .iter()
                .any(|row| row.request_ordinal() == 1 && row.candidate() == *terminal),
            "the Type request must exercise namespace classification and suppress its terminal"
        );
        for index in [1, 2] {
            assert!(
                baseline
                    .matches()
                    .iter()
                    .any(|row| row.request_ordinal() == index && row.candidate() != *terminal),
                "request {index} must offer its real declaration candidate"
            );
        }
        let limited = ResolutionSession::bounded_with_total_work(
            ReceiverAnalysisBudget::default(),
            0,
            Some(&live),
        );
        let mut offered = Vec::new();
        source
            .visit_forward_candidate_match_pages_limited(
                &requests,
                64,
                Some(&limited),
                &live,
                &mut |page| {
                    offered.extend_from_slice(page);
                    Ok(true)
                },
            )
            .unwrap();
        assert_eq!(
            offered,
            baseline.matches(),
            "a filter cannot spend admission work and withhold this batch's other candidates"
        );
        assert!(
            matches!(
                limited.finish(()),
                BoundedResolution::Exceeded {
                    limit: ReceiverBudgetLimit::TotalWork,
                    ..
                }
            ),
            "the tight aggregate cap must still govern the later charged completion work"
        );
    }

    /// The completion reader must retain each decoded reason on cancellation,
    /// and exact lookups must not decode the other buckets at a busy endpoint.
    #[test]
    pub(crate) fn endpoint_gap_reads_select_exact_buckets_and_retain_cancelled_evidence() {
        use brokk_bifrost_analysis::analyzer::resolution::batch::BatchCandidateRequest;

        use brokk_bifrost_analysis::analyzer::resolution::batch::BatchResolutionFragmentSource;

        use brokk_bifrost_analysis::analyzer::resolution::model::BindingNodeId;

        use brokk_bifrost_analysis::analyzer::resolution::model::EndpointSignature;

        use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionCompletion;

        use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionIncompleteReason;

        use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;

        use brokk_bifrost_analysis::analyzer::resolution::model::SharedNameId;

        use brokk_bifrost_analysis::analyzer::resolution::model::StackPattern;

        use brokk_bifrost_analysis::analyzer::resolution::model::StackVariableId;
        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::default();
        let _trace_scope = begin_production_selected_sql_trace(&fixture.store);
        let operation = fixture.open_ready(&cancellation);
        let mount = &operation.ready.inventory.mounts().unwrap()[0];
        let ordinal = mount.ordinal().get();
        let blob = mount.blob_id();
        pub(crate) const NODE: u32 = 900_000;
        pub(crate) const REASON: u32 = 910_000;
        pub(crate) const FANOUT: i64 = 128;
        // These are independent input rows, not the production gap encoder.
        // The schema's shared-name invariant is satisfied even for synthetic names.
        let lookups = fixture.store.conn.execute_fixture(move |conn| {
        let mut lookups = vec![0];
        for index in 1..=FANOUT {
            let mut digest = [0_u8; 32];
            digest[..8].copy_from_slice(&index.to_le_bytes());
            digest[31] = 254;
            conn.execute("INSERT INTO resolution_identities(identity_digest) VALUES (?1)", [digest.as_slice()]).expect("insert independent lookup");
            lookups.push(conn.last_insert_rowid());
        }
        for (index, lookup) in lookups.iter().enumerate() {
            conn.execute(
                "INSERT INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES (?1,5,?2,?3,?4,?4)",
                params![blob, NODE, lookup, REASON + index as u32],
            ).expect("insert independent gap");
        }
        lookups
    });
        let node = BindingNodeId::local(ordinal, NODE);
        let selected = SemanticId::shared_name(SharedNameId::interned(lookups[17]));
        let exact = || StackPattern::closed([selected]);
        let every = || StackPattern::open([], StackVariableId::local(ordinal, 920_000));
        let request = |index, symbols| {
            BatchCandidateRequest::new(
                index,
                EndpointSignature::new(node, symbols, StackPattern::closed([])),
            )
        };
        let expected = |indices: &[u32]| {
            ResolutionCompletion::incomplete(indices.iter().map(|index| {
                ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::local(
                    ordinal,
                    REASON + index,
                ))
            }))
        };
        let source = operation.ready.lexical_source();
        let _open = checkpoint_production_selected_sql_trace();
        let exact_result = source
            .match_forward_candidates(&[request(0, exact()), request(1, exact())], &cancellation)
            .expect("read exact duplicate requests");
        assert_eq!(
            exact_result.branch_completions(),
            &[expected(&[0, 17]), expected(&[0, 17])]
        );
        let trace = checkpoint_production_selected_sql_trace();
        let endpoint_rows = |trace: &ProductionSelectedSqlCost| {
            trace
                .rows_by_shape()
                .iter()
                .filter(|(_, _, sql)| {
                    sql.contains("json_each(?4)") && sql.contains("resolution_gaps")
                })
                .map(|(rows, _, _)| *rows)
                .sum::<usize>()
        };
        assert_eq!(
            endpoint_rows(&trace),
            2,
            "the exact seek decodes only its two buckets: {trace:?}"
        );
        let mixed = source
            .match_forward_candidates(
                &[
                    request(0, exact()),
                    request(1, every()),
                    request(2, exact()),
                    request(3, StackPattern::closed([])),
                ],
                &cancellation,
            )
            .expect("read mixed selectors");
        let all = (0..=FANOUT as u32).collect::<Vec<_>>();
        assert_eq!(
            mixed.branch_completions(),
            &[
                expected(&[0, 17]),
                expected(&all),
                expected(&[0, 17]),
                expected(&[0])
            ]
        );
        let trace = checkpoint_production_selected_sql_trace();
        assert_eq!(
            endpoint_rows(&trace),
            FANOUT as usize + 1,
            "Every subsumes the exact keys without duplicate decoding: {trace:?}"
        );
        let mut saw_partial = false;
        for checks in 1..=160 {
            let token = CancellationToken::cancel_after_checks_for_test(checks);
            let outcome = source
                .match_forward_candidates(&[request(0, every())], &token)
                .expect("cancel endpoint read");
            let branch = &outcome.branch_completions()[0];
            let retained = match branch {
                ResolutionCompletion::Complete => 0,
                ResolutionCompletion::Incomplete(reasons) => reasons.len(),
            };
            if retained > 0 && retained < all.len() {
                saw_partial = true;
                assert!(token.is_cancelled());
                // The all-lookup arm walks this endpoint's PK in lookup order.
                // Its independently inserted evidence prefix must survive intact.
                assert_eq!(*branch, expected(&all[..retained]));
            }
        }
        assert!(
            saw_partial,
            "cancellation must preserve a partially decoded evidence prefix"
        );
        drop(source);
        drop(operation);
        let _trace = finish_production_selected_sql_trace(&fixture.store);
    }

    /// The gap rows a real blob writes hold together.
    ///
    /// The schema draft gave up composite intra-blob foreign keys because they
    /// cost 89.2 MB and half the write rate (lane LD) for invariants the producer
    /// asserts, and it put one validation statement per table in tests in their
    /// place. This is that statement for `resolution_gaps` and
    /// `resolution_gap_reasons`: every gap names a reason that has a provenance
    /// row, and every keyed candidate gap names a `resolution_identities` row
    /// rather than a number.
    ///
    /// It is not a restatement of the writer. The writer emits two independent
    /// row streams from one walk over the lowering, and nothing in it compares
    /// them; what this says is that the two agree after the store has interned
    /// the names, which is where the streams meet.
    #[test]
    pub(crate) fn a_blobs_gap_rows_name_reasons_and_identities_that_exist() {
        let fixture =
            RustRootResolutionOperationFixture::new_with_unrelated_gapped_crate_source_count(4);
        let (gaps, reasons, orphan_reasons, unknown_lookups) = fixture.store.conn.execute(|conn| {
            let count = |sql: &str| {
                conn.query_row(sql, [], |row| row.get::<_, i64>(0))
                    .expect("count the gap rows")
            };
            (
                count("SELECT COUNT(*) FROM resolution_gaps"),
                count("SELECT COUNT(*) FROM resolution_gap_reasons"),
                count(
                    "SELECT COUNT(*) FROM resolution_gaps AS g
                 LEFT JOIN resolution_gap_reasons AS r
                   ON r.blob_id = g.blob_id AND r.reason = g.reason
                 WHERE r.reason IS NULL",
                ),
                count(
                    "SELECT COUNT(*) FROM resolution_gaps AS g
                 LEFT JOIN resolution_identities AS i ON i.id = g.lookup
                 WHERE g.lookup <> 0 AND i.id IS NULL",
                ),
            )
        });
        assert!(
            gaps > 0 && reasons > 0,
            "the validation needs real gap rows: {gaps} gaps over {reasons} reasons"
        );
        assert_eq!(
            orphan_reasons, 0,
            "every gap row names a reason with a provenance row"
        );
        assert_eq!(
            unknown_lookups, 0,
            "every keyed candidate gap names an interned shared name"
        );
    }

    /// Known-terminal qualified gaps in and outside a forward closure have
    /// endpoint keys and do not belong in the fragment-wide reader.
    #[test]
    pub(crate) fn scoped_qualified_gaps_do_not_enter_the_fragment_wide_gap_reader() {
        let measurements = [1_usize, 4].map(|in_closure_gapped_sources| {
        let fixture = RustRootResolutionOperationFixture::new_with_in_closure_gapped_source_count(
            in_closure_gapped_sources,
        );
        let qualified_origin =
            brokk_bifrost_store::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
                brokk_bifrost_analysis::analyzer::resolution::fact_lowering::LoweringGapOrigin::QualifiedReference,
            );
        let keyed_qualified_gaps = fixture.store.conn.execute(move |conn| {
            conn.query_row(
                "SELECT COUNT(*)\n                 FROM resolution_gaps g\n                 JOIN resolution_gap_reasons r ON r.blob_id = g.blob_id AND r.reason = g.reason\n                 WHERE r.origin = ?1 AND g.covers IN (5, 6)",
                [qualified_origin],
                |row| row.get::<_, i64>(0),
            )
            .expect("count keyed qualified gap rows in the fixture")
        });
        let reference = site_for_identifier(
            &fixture.consumer_facts,
            "alias",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let reference_range = fixture
            .consumer_facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("the consumer reference range");
        let locator = SelectedSemanticLocator::for_reference_range(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            reference_range.start_byte,
            reference_range.end_byte,
        );
        let cancellation = CancellationToken::default();
        let _trace_scope = begin_production_selected_sql_trace(&fixture.store);
        let mut operation = fixture.open_ready(&cancellation);
        let _open = checkpoint_production_selected_sql_trace();
        let answered = operation
            .resolve_rust_reference_for_caller_bounded(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &locator,
                ReceiverAnalysisBudget::default(),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut ResolutionBatchMetrics::default(),
            )
            .expect("the point request answers");
        drop(operation);
        let search = finish_production_selected_sql_trace(&fixture.store);
        assert!(
            matches!(answered, BoundedResolution::Complete { .. }),
            "the point request must answer inside its budget"
        );
        let shapes = search.rows_by_shape();
        let gap_header_rows = shapes
            .iter()
            .filter(|(_, _, sql)| {
                sql.trim()
                    == brokk_bifrost_store::analyzer::store::resolution_lexical::CANDIDATE_GAP_UNCONDITIONAL_SQL.trim()
            })
            .map(|(rows, _, _)| *rows)
            .sum::<usize>();
        (in_closure_gapped_sources, keyed_qualified_gaps, gap_header_rows)
    });
        eprintln!(
            "scoped qualified gaps (in-closure gapped sources, keyed qualified rows, fragment-wide rows decoded): {measurements:?}"
        );
        for (in_closure_gapped_sources, keyed_qualified_gaps, gap_header_rows) in measurements {
            assert!(keyed_qualified_gaps > in_closure_gapped_sources as i64);
            assert_eq!(
                gap_header_rows, 0,
                "known-terminal qualified gaps must not enter the fragment-wide reader: {measurements:?}"
            );
        }
    }

    /// The scoped endpoint-header statement answers the unscoped one, intersected
    /// with the scope.
    ///
    /// `SCOPED_PATH_ENDPOINT_HEADER_MOUNTS_SQL` is not the same text with a
    /// predicate added: it drives from the scope instead of from the header
    /// relation, and it splits the header rows by identity nullity so each half
    /// can use its own partial index. That rewrite has to preserve the answer
    /// exactly, and the unscoped statement is the reference implementation that
    /// says what the answer is. This runs both over every probe shape the callers
    /// can send, against a selection that holds real endpoint headers.
    ///
    /// The producer writes no header with zero fixed symbols for this fixture, and
    /// tract has none either, yet both statements give those rows a branch of
    /// their own. So the test adds them: one per real (blob, direction), with an
    /// open or a closed tail by blob parity. Without them the zero-count branches
    /// of both statements would return nothing on every probe and agree
    /// vacuously.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn the_scoped_endpoint_header_read_answers_the_unscoped_read_within_its_scope() {
        use brokk_bifrost_store::analyzer::store::resolution_lexical::PATH_ENDPOINT_HEADER_MOUNTS_SQL;

        use brokk_bifrost_store::analyzer::store::resolution_lexical::SCOPED_PATH_ENDPOINT_HEADER_MOUNTS_SQL;
        use rusqlite::types::Value;

        let fixture = RustRootResolutionOperationFixture::new();
        let zero_count_tails = fixture.store.conn.execute_fixture(|conn| {
            conn.execute(
                "INSERT INTO resolution_path_endpoint_headers
                 (blob_id, direction, identity_id, symbol_fixed_count, open_tail)
             SELECT DISTINCT blob_id, direction, NULL, 0, blob_id % 2
             FROM resolution_path_endpoint_headers",
                [],
            )
            .expect("add headers with no fixed symbol");
            conn.query_row(
                "SELECT COUNT(DISTINCT open_tail) FROM resolution_path_endpoint_headers
             WHERE symbol_fixed_count = 0",
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect("count the tails of the added headers")
        });
        assert_eq!(
            zero_count_tails, 2,
            "the differential needs headers with no fixed symbol, with open and closed tails"
        );
        let cancellation = CancellationToken::default();
        let operation = fixture.open_ready(&cancellation);
        let ordinals = operation
            .mounts()
            .unwrap()
            .iter()
            .map(|mount| i64::from(mount.ordinal().get()))
            .collect::<Vec<_>>();
        assert!(ordinals.len() >= 3, "the differential needs a few mounts");
        let connection = operation.ready.inventory.connection();

        // The reader binds a first symbol as its persisted identity id, which is
        // what `identity_id` holds; a digest would never equal it and would leave
        // the keyed arm of both statements unexercised.
        let identities = connection
            .prepare(
                "SELECT DISTINCT h.identity_id
             FROM resolution_path_endpoint_headers AS h
             WHERE h.identity_id IS NOT NULL
             LIMIT 4",
            )
            .unwrap()
            .query_map([], |row| row.get::<_, i64>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            !identities.is_empty(),
            "the differential needs keyed endpoint headers"
        );

        let scopes = [
            ordinals.clone(),
            Vec::new(),
            ordinals[..1].to_vec(),
            ordinals[1..].to_vec(),
            ordinals.iter().copied().step_by(2).collect(),
        ];
        let mut first_symbols = vec![Value::Null];
        first_symbols.extend(identities.into_iter().map(Value::Integer));

        let mut observed_nonempty = false;
        let mut observed_keyed = false;
        for direction in ["forward", "reverse"] {
            for first_symbol in &first_symbols {
                for fixed_count in [0_i64, 1, 2, 3] {
                    for has_tail in [0_i64, 1] {
                        let unscoped = connection
                            .prepare(PATH_ENDPOINT_HEADER_MOUNTS_SQL)
                            .unwrap()
                            .query_map(
                                rusqlite::params![direction, first_symbol, fixed_count, has_tail],
                                |row| row.get::<_, i64>(0),
                            )
                            .unwrap()
                            .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()
                            .unwrap();
                        observed_nonempty |= !unscoped.is_empty();
                        observed_keyed |= !unscoped.is_empty()
                            && *first_symbol != Value::Null
                            && (fixed_count, has_tail) != (0, 1);
                        for scope in &scopes {
                            let array = format!("{scope:?}");
                            let scoped = connection
                                .prepare(SCOPED_PATH_ENDPOINT_HEADER_MOUNTS_SQL)
                                .unwrap()
                                .query_map(
                                    rusqlite::params![
                                        direction,
                                        first_symbol,
                                        fixed_count,
                                        has_tail,
                                        array
                                    ],
                                    |row| row.get::<_, i64>(0),
                                )
                                .unwrap()
                                .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()
                                .unwrap();
                            let expected = unscoped
                                .iter()
                                .copied()
                                .filter(|ordinal| scope.contains(ordinal))
                                .collect::<std::collections::BTreeSet<_>>();
                            assert_eq!(
                                scoped, expected,
                                "direction={direction} first_symbol={first_symbol:?} \
                             fixed_count={fixed_count} has_tail={has_tail} scope={scope:?}"
                            );
                        }
                    }
                }
            }
        }
        assert!(
            observed_nonempty,
            "the unscoped read must admit some mount for this differential to mean anything"
        );
        assert!(
            observed_keyed,
            "a keyed probe that is not the wildcard must admit some mount, or the keyed arms \
         were never compared"
        );
    }

    /// A panicking forward request leaves the whole selection in scope.
    ///
    /// The forward crate scope narrows `temp.selected_resolution_scope_mounts` for
    /// the length of one request. The selection's temp tables are materialized once
    /// and reused by every later request on the same inventory, and this project
    /// asserts instead of branching, so a panic inside a forward request is a
    /// designed outcome that must not leave the scope narrowed: the next reverse
    /// request would then miss usages in the crates that depend on the
    /// definition's, which is a wrong answer and not a slow one.
    ///
    /// `ForwardCrateScope`'s `Drop` is what makes the restore unwind-safe, and only
    /// a panic distinguishes it from the ordinary restore it replaced. The middle
    /// assertion is what gives the last one meaning: without it a scope that was
    /// never narrowed would pass.
    #[test]
    pub(crate) fn a_panicking_forward_request_restores_the_whole_selection_scope() {
        // The unrelated-crate fixture is the one that makes the narrowing visible:
        // `app` and `engine` are the consumer's closure and the four files of the
        // third crate are outside it. With the default scale files every mount is
        // in the closure and the scope would measure the same either way.
        let fixture = RustRootResolutionOperationFixture::new_with_unrelated_crate_source_count(4);
        let cancellation = CancellationToken::default();
        let operation = fixture.open_ready(&cancellation);
        let keys = operation
            .rust_crate_keys_for_file(Path::new(RUST_ROOT_CONSUMER_PATH), &cancellation)
            .expect("the consumer file's crates");
        assert!(
            !keys.is_empty(),
            "the fixture's consumer file must belong to a crate for this to narrow anything"
        );
        let selected = operation.ready.inventory.persisted_mount_count();
        let narrowed = std::cell::Cell::new(usize::MAX);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // Asks no route question. It only counts mounts and panics, to
            // prove Drop restores the scope on unwind.
            operation.with_rust_forward_crate_scope(
                &keys,
                &cancellation,
                |_| Ok(()),
                || -> Result<()> {
                    narrowed.set(
                        operation
                            .ready
                            .inventory
                            .scope_mount_count()
                            .expect("the narrowed scope's mount count"),
                    );
                    panic!("a forward request panics inside its scope");
                },
            )
        }));
        assert!(
            unwound.is_err(),
            "the closure's panic must reach this caller"
        );
        assert!(
            narrowed.get() < selected,
            "the scope must have been narrowed before the panic: {} of {selected} mounts",
            narrowed.get()
        );
        assert_eq!(
            operation
                .ready
                .inventory
                .scope_mount_count()
                .expect("the restored scope's mount count"),
            selected,
            "an unwind out of a forward request must leave the whole selection in scope"
        );
    }

    #[test]
    pub(crate) fn production_rust_point_statement_and_decoded_row_work_is_repeatable() {
        // Production replacement for the private-harness law
        // `bifrost_rust_selected_sql_point_statement_work_is_repeatable`.
        let fixture = RustRootResolutionOperationFixture::new();
        let cold = measure_production_rust_point_sql(&fixture);
        let first_warm = measure_production_rust_point_sql(&fixture);
        let second_warm = measure_production_rust_point_sql(&fixture);
        eprintln!(
            "B1 cold open SQL shapes: {:#?}\nB1 cold search SQL shapes: {:#?}\nB1 first warm open SQL shapes: {:#?}\nB1 warm search SQL shapes: {:#?}\nB1 second warm open SQL shapes: {:#?}\nB1 second warm search SQL shapes: {:#?}",
            cold.0.rows_by_shape(),
            cold.1.rows_by_shape(),
            first_warm.0.rows_by_shape(),
            first_warm.1.rows_by_shape(),
            second_warm.0.rows_by_shape(),
            second_warm.1.rows_by_shape()
        );
        let observed_costs = [&cold, &first_warm, &second_warm].map(|(open, search, metrics)| {
            (
                open.statement_count(),
                open.decoded_rows,
                search.statement_count(),
                search.decoded_rows,
                metrics,
            )
        });
        eprintln!("production Rust point costs: {observed_costs:?}");
        for (_, search, _) in [&cold, &first_warm, &second_warm] {
            for (label, measurement) in [
                ("cold", &cold),
                ("warm", &first_warm),
                ("repeat", &second_warm),
            ] {
                eprintln!(
                    "Rust point {label}: ({},{},{},{})",
                    measurement.0.statement_count(),
                    measurement.0.decoded_rows,
                    measurement.1.statement_count(),
                    measurement.1.decoded_rows
                );
            }
            // #12370's conditional macro type productions read through the
            // selected typed stage. The point therefore leaves the stage in
            // use, and the selection's drop performs its finish freshness
            // check as a second selected read group before stage cleanup.
            // #19304 retains a parallel copy of each busy resolution
            // selection; every copy revalidates its own freshness, so the
            // point's finish path now carries one group per retained copy.
            // #21098 marks the per-crate `RustImplicitPreludeInputs` read
            // selection-stable. This fixture answers ten prelude keys per
            // point search, and each selection-stable execution reads one
            // freshness triple before its memo lookup, adding ten groups.
            assert_eq!(
                point_read_freshness_groups(search),
                32,
                "selected crate-context read groups changed"
            );
            // The rows-era tables that no writer produces any more. This list is
            // not "tier 2 must not be SQL": milestone 6 is making every reader
            // read rows again, and lane TF's typed tables
            // (`resolution_type_frontiers`, `resolution_binding_projections`,
            // `resolution_definition_property_gaps` and the eleven beside them)
            // and the two tier 1 member families they reuse
            // (`resolution_member_scope_properties`,
            // `resolution_member_owner_properties`) are read by a production point
            // on purpose. What this list still holds is that the *old* design's
            // tables are gone: a statement naming one of them is reading something
            // the writer stopped producing.
            for removed in [
                "resolution_fragment_gaps",
                "resolution_reference_sites",
                "resolution_lookup_semantic_recipes",
                "resolution_nodes AS n",
                "resolution_partial_paths",
                "resolution_root_path_demands",
                "resolution_root_path_segments",
                "resolution_stack_variables",
                "resolution_type_transfer_rules",
                "resolution_intrinsic_type_seeds",
                "resolution_qualified_seeded_routes",
                "resolution_declared_type_relations",
                "resolution_relation_members",
                "resolution_declaration_type_properties",
                "resolution_deferred_member_owner_properties",
                "resolution_call_applicability_obligations",
                "resolution_callable_signature_properties",
            ] {
                assert!(
                    search.statements.iter().all(|sql| !sql.contains(removed)),
                    "tier-2 table {removed} must not serve a production Rust point: {:?}",
                    search.statements
                );
            }
            assert!(
                search.statements.iter().all(|sql| {
                    !sql.contains("resolution_semantic_sites")
                    || sql.contains("source_native_declaration_bridges")
                    // Every unresolved-import continuation is tied to the
                    // exact source occurrence, including the coverage check.
                    || (sql.contains("source_rust_import_targets AS imported")
                        && sql.contains("reference.source_occurrence=imported.target_occurrence_id")
                        && ((sql.contains("route.reference_source_site=bridge.source_site")
                            && sql.contains("bridge.source_site=reference.source_site"))
                        || (sql.contains("bridge.blob_id=member.blob_id")
                            && sql.contains("bridge.source_site=route.reference_source_site"))
                        || (sql.contains("site.blob_id=reference.blob_id")
                            && sql.contains("site.semantic_key=reference.semantic_key")
                            && sql.contains("terminal.reference_source_site=site.source_site"))))
                }),
                "semantic-site SQL must use a source declaration bridge or keyed import occurrence bridge: {:?}",
                search.statements
            );
            assert!(
                !search
                    .statements
                    .iter()
                    .any(|sql| sql.contains("import_statements")
                        || sql.contains("import_path_segments")
                        || sql.contains("import_lexical_scopes")
                        || sql.contains("import_lexical_prefixes")),
                "selected Rust routing must read canonical imports only: {:?}",
                search.statements
            );
        }
        assert_eq!(
            (
                cold.0.statement_count(),
                cold.0.decoded_rows,
                cold.1.statement_count(),
                cold.1.decoded_rows,
            ),
            // M6 cold setup adds 122 fixed schema statements and three stage
            // cleanup statements, and removes one obsolete metadata read. SQLite's
            // schema ROW events are now explicit; aggregate row counts retain them.
            // Materialized module placements replace the TEMP view with a table
            // and three indexes (+3 schema statements/rows). Fill/clear and the
            // ordering assertions add five executions and two decoded rows, for
            // +8/+5 on cold setup only. Returning the selected mount with the export
            // removes one export-source execution/row from every search.
            // The cold search adds six shared-name seeks to the warm search below.
            // Two seed reads now join site/catalog membership: each removes one
            // duplicate authority check and one provenance row/read (-4/-4 total).
            // A call result whose one callee is known reads that callee's
            // signature, which may name the argument deciding a generic result:
            // +4 statements and +3 decoded rows for the fixture's calls.
            // A bare path prefix also looks for a module an item macro declares
            // in the requester's module (`NAMED_MACRO_MODULE`): +1 statement and
            // no row. Unanswered walk steps ask the published root reader whether
            // the name re-exports a crate: +10 statements and no row. The eager
            // start path reads crate roots and module prefixes through one published
            // reader, replacing separate ROOT_REEXPORT and MODULE_PREFIX_ROUTE
            // statements: one fewer search statement, with all row counts and open
            // statements unchanged.
            // A named import can also place a module route: its source binding
            // adds one indexed `IMPORT_MODULE_PREFIX_STARTS` read and no row.
            // The published eager-start reader also covers re-export routes.
            // Sharing prefix classification across the module walk and member
            // decision avoids repeating the type and block-local probes.
            // An unanswered closed module can still re-export an external import:
            // checking the original binding on those eight steps adds +8/0.
            // The single-trait scope probe runs
            // `RESOLUTION_FORWARD_CANDIDATE_MATCH_SQL` so an empty trait scope
            // cannot fall through to an enclosing module item: +1/0.
            // Java/Go context metadata adds three fixed TEMP tables and five
            // indexes, plus one implicit unique index: +8 statements/+9 schema
            // rows at first open only. The reference search and warm costs below
            // remain unchanged (native-import-cold-cost trace, 2026-09-28).
            // Go unsaved placement adds one TEMP index on the overlay masks and
            // one TEMP view: +2 statements/+2 schema rows at first open only.
            // The selected type-component and declared-underlying row families
            // add eight cold-open schema statement/row events; Rust's warm point
            // search and its query work remain unchanged.
            // The selected type-argument and generic-alias-parameter row families
            // (#3828) add their stage TEMP tables and indexes: 4 + 5 cold-open
            // schema statement/row events. The search is unchanged.
            // Java candidate evidence is skipped when the selection has no Java
            // semantics, so it adds no probes to this Rust point search.
            // The declared generic-argument table and its keyed index add four
            // cold-open schema statement/row events; they are not read by Rust
            // point queries.
            // Generic-formal TEMP schema is created only when selected formals
            // are inserted or read. This generic-free point adds no schema events.
            // Request-scoped authority and site rows remove 120 point-search
            // statement executions and 122 decoded rows from the earlier pinned
            // count.
            // Sharing prefix classification removes two more statement executions
            // and one decoded row.
            // Rust reason ownership probes the five mounted blobs in this fixture
            // once each: +5 indexed statements and no decoded rows. On the merged
            // line the reductions above (321 cold) carry the probes: 326.
            // M5 summary views add three cold-open statements and rows.
            // #4995 selected units/closure add +14 statements/+8 rows to shared
            // cold setup: TEMP schema, fill/clear and the input-order assertion.
            // Canonical bridge inputs add eight indexed content reads per query.
            // Full forward-answer transport also retains site-owner and typed
            // projection authority: two indexed identity reads and decoded rows.
            // Reusing path header reads within one query removes one search
            // statement and no decoded rows, for cold and warm queries. Migration
            // 0180's named TypeBody unique index adds one cold schema row/statement.
            // Includes the #5243 type-production read and migration 0181 schema statements.
            // #5172 adds four indexed conditional-import inventory seeks, no rows.
            // Its persistent partial index does not change the TEMP setup work.
            // #5618 decodes persisted lookup recipes with their stored digest/ID,
            // removing six cold identity seeks and six decoded rows in this fixture.
            // Those committed IDs also warm the existing bounded store cache, so
            // first and repeated warm searches keep their existing pins.
            // Shared transient placements replace one table/three indexes with
            // two tables/four indexes/a projection view (+3 schema statements/rows).
            // Clearing and filling the shared row and Rust pairing adds three
            // executions, for +6/+3 cold-open work; warm and search work is unchanged.
            // #5785 moves Rust source discovery and prefix framing onto the shared
            // closer. Removing the redundant second hydration takes two statement
            // executions and two decoded rows from the row-backed search only:
            // the crate-key open stays at 268/237.
            // #5820 closes production Rust candidates through the shared closer.
            // Classifying the point's candidate endpoint definitions so closure
            // policy receives canonical candidates takes two statement executions
            // and one decoded row; the crate-key open stays at 268/237.
            // #5780 binding-inventory and intermediate-step evidence reads add
            // 57 indexed statements and four decoded rows; opening is unchanged.
            // #6102 walks an import's spelled route only when its published
            // routes gave no target, as the point route does. The import already
            // answered by its routes skips that second walk: -19 statements and
            // -4 decoded rows from the search; opening is unchanged.
            // #6242 qualifies import precedence with two batched catalog/cfg
            // existence probes. This unconditional fixture returns no rows;
            // opening and decoded-row work remain unchanged.
            // Operation-wide exact reads remove three empty candidate-gap reads
            // and one empty context hydration per search. Decoded rows and
            // selected opening work are unchanged.
            // #6291: two constant direction-wide emptiness proof rows replace
            // the later whole-scope gap reads; statement work stays at 372.
            // Mount guards add six DDL statements and three schema rows on cold open.
            // #5671: the inherited root-prefix seek adds two cold schema indexes.
            // Master #5664 adds the selected Go source view at every store open:
            // 276/242 -> 277/243 (+1 statement/schema row); search stays 372/210.
            // The bounded scope pin retains this branch's 286 -> 277 reduction:
            // charge site moved to engine admission; delta = rows the seek over-includes.
            // #6594 removes two request-table CREATEs and two clears (-4
            // opening statements and -2 schema rows): 277/243 -> 273/241. Binding
            // the projection's keys directly removes its DELETE, INSERT, SAVEPOINT
            // and RELEASE (-4 search statements): 372 -> 368, preserving every
            // decoded answer row.
            // #6594 empty-stage occupancy skips 31 measured reads; decoded rows stay fixed.
            // The request-owned identity-recipe cache answers three recipe reads
            // that repeat an earlier read in the search: -3 statements and -3
            // decoded rows. Opening is unchanged.
            // #7506: debug builds add three cold-open debug_assert! COUNT checks
            // (resolution_selection.rs) and, per search, four reads that verify
            // reason-owner memo hits against the publication (resolution_typed.rs,
            // cfg(debug_assertions)). Release-code builds such as the measure
            // profile compile them out: 270/238 open, 328 search at that time; the
            // #9231 and packed TEMP notes below move the measure counts to 270/237, 330.
            // #8166: the batch candidate-path memo serves repeated
            // RESOLUTION_PATHS_BY_KEY_SQL hydration within one point operation;
            // only that statement moves: -2 executions/-3 rows per search.
            // #9231: before the typed-round ready queue forwards a call result
            // whose input is newly demanded, it reads that input's competing
            // producers through the selected readers: +2 search statements and
            // no decoded rows in both debug and measure builds after the merge.
            // Packed TEMP admissions remove the count table's unique index:
            // one fewer schema row at cold open, with identical point work.
            // #9060: the semi-naive typed worklist skips clean references and
            // slots, removing four repeated search statements in debug builds.
            // Merged: both changes are independent; both profiles measured after the merge.
            // #9709 (migration 0274) adds the member_type_coverage stage family:
            // its TEMP table and unique and seek indexes add three cold-open
            // schema statements and rows in both profiles; the search is unchanged.
            // #9755 serves the exact-key site-row memo only inside an active stage
            // read, so a cached absence cannot cross a lazy publication. This
            // search repeats one RESOLUTION_SITES_BY_KEY_SQL read outside a stage
            // read that the memo used to answer: +1 statement/+1 decoded row per
            // search in both profiles (the gate is not cfg-dependent); the open
            // is unchanged.
            // #9948 installs three selected-summary TEMP trigger definitions
            // (+3 schema statements/rows at cold open). This Rust fixture also
            // executes four trigger bodies while filling/clearing selection
            // rows (+4 statements, no decoded result rows). Search is unchanged.
            // #11519 (migration 0334) installs three connection-local summary
            // translation TEMP views on every selected connection: selected
            // member blobs, the current surface list, and Rust summary
            // placements. Their CREATE TEMP VIEW definitions add three
            // statements and three schema rows to the first cold open only;
            // search work is unchanged.
            // #11546 adds the selected unplaced-placement TEMP table and its
            // unplaced-gap TEMP view to the same translation setup (+2
            // statements and schema rows), and the selected placement fill
            // clears and fills the table (+4 executions, no decoded rows): +6/+2
            // at cold open only. Without an overlay the table stays empty and
            // the search is unchanged.
            // #11682 adds selected Rust added-edge and overlay-gap TEMP
            // tables and runs fill statements 7-10: +12 cold-open
            // statements/+6 decoded schema rows in both profiles.
            // #11682 C2 adds the partial index on the added-edge target path
            // (`selected_rust_added_edges_target_path`): +1 cold-open
            // statement and +1 decoded schema row in both profiles.
            // #12004 publication-lineage nonce validation adds two cold-open
            // statements and two decoded schema rows in both profiles; search
            // and warm work are unchanged.
            // #11904 (e0d67d829c6, landed in #12139) adds the TEMP index
            // `selected_rust_unit_closure_dependents`: one more cold-open
            // schema statement and decoded row in both profiles.
            // #12365 reads every selected declaration through its exact source
            // bridge to carry the selected site: +1 search statement and +1
            // decoded row per search in both profiles; cold open is unchanged.
            // #12495's binary-operations stage family adds the TEMP table, its
            // unique index and its seek index: +3 cold-open statements and schema
            // rows in both profiles, plus the point's binary-operation pages
            // (+3 search statements, no decoded rows).
            // #12370's conditional macro type productions add one cold-only
            // interior-validation COUNT (+1 statement/+1 row) and two macro type
            // candidate pages (+2 statements/no rows) per search. Their typed
            // stage use also makes the selection's finish freshness check the
            // second read group (+3 statements/+3 rows), a cost the warm searches
            // pay without the cold-only COUNT (+5/+3).
            // Readiness reads the JVM inventory generation in the selected
            // snapshot for every language (+1 statement/+1 row, #12245).
            // #13339 installs the three shared Rust source-scope TEMP views in
            // selected-resolution schema setup: +3 cold-open statements and
            // decoded schema rows in both profiles. Search and warm work are
            // unchanged.
            // #13400: the two derivation kinds RustFileAvailability and
            // RustNameAvailability are read by every path and name question,
            // which adds +6 statements and +6 rows to the cold search.
            // #11187 removes the obsolete rust_crate_exports_reachable TEMP
            // view (-1 cold-open statement and schema row). Its live foreign
            // blocker multiset check shares the inventory read: no separate
            // statement or normal-case row is added per point traversal.
            // #13941 builds Rust import provenance once per blob from
            // RUST_IMPORT_CONTEXTS_SQL, replacing the per-group import probes.
            // The cold search executes it twice and decodes two unconditional
            // context rows: +2 decoded rows with the statement count unchanged.
            // #14060/#13847 records the Rust selection epoch in the staging
            // transaction, the snapshot the unit fill read, so a later Main-only
            // drift rebaseline can prove the retained unit tables are current.
            // That witness is one WORKSPACE_SELECTION_EPOCH_SQL execution and one
            // decoded row on cold open in both profiles; the retained open and
            // the point search are unchanged.
            // #14245 removes the selected-resolution admission count TEMP view
            // from the shared stage schema: -1 cold-open statement and decoded
            // schema row in both profiles.
            // #11173 M6-0 PR #2 checks whether the head Rust snapshot already has
            // a computed manifest-set digest on cold open
            // (`seed_rust_head_manifest_set_digest` fast path): +1 cold-open
            // statement and +1 decoded row in both profiles; warm open and point
            // search are unchanged.
            // #14873 retains same-scope `same_name_glob` demands alongside
            // ordinary `use` leaves until selected namespace precedence runs:
            // +7 decoded rows and 0 SQL statements in the point search; cold
            // open is unchanged.
            // #14928 reads the selected target file's placements and their
            // reconciliation certificate together: +1 search statement and row.
            // #11173 installs the two selected Rust attachment/placement views
            // at cold open. The first point search reads one extra row from one
            // extra statement. The overlay base certificate adds one cold
            // schema row. Both retained reads keep their prior counts.
            // The Rust attachment refusal table adds a schema row and
            // three selection statements at cold open (+4/+1).
            // #14999 checks once per consulted crate summary whether any
            // `unresolved_import` / `unresolved_reexport` gap exists
            // (`SUMMARY_HAS_UNRESOLVED_IMPORT_GAPS`, request-memoized): +2
            // covering-index seeks and 0 decoded rows for the fixture's two clean
            // crates; cold open is unchanged.
            // #16489 batches selected candidate-path staging per publication,
            // removing 5 statements and 9 decoded rows from the search; cold open
            // is unchanged.
            // #14061 PR 2 shares repeated crate-context reads: -18 statements
            // and -7 decoded rows per cold, warm, and repeated warm search.
            // #11173 checks roster receipts, bindings and missing summaries
            // before selecting Rust placements. Those live proof reads add
            // 19 statements and 18 rows to cold and warm searches. The shared
            // selection schema adds five cold rows and the roster fill adds
            // twelve cold statements.
            // The placement reader shares its receipt check with the file-input
            // proof, removing five redundant queries and rows in this fixture.
            // Missing-summary existence probes return no row when empty: -1
            // cold search row and -1 row in each warm search below.
            // P3 removes four obsolete topology selection schema objects
            // (`selected_rust_crates`, `selected_rust_crate_containers`,
            // `selected_rust_unit_summaries_topology`,
            // `selected_rust_unit_closure_topology`): -4/-4 on cold open, and
            // -4 decoded rows on the per-search readonly schema-lease scan of
            // `temp.sqlite_schema` introduced with #19304 (69d60be2e9f: 570 -> 566,
            // 261 -> 257 rows).
            // #21098's selection-stable prelude read adds its freshness triple
            // to each of the ten per-search executions: +30 statements and
            // +30 decoded rows (each PRAGMA decodes one version row).
            // #21581 (in #21595) replaces the quadratic
            // `temp_shadows_main_relation` lower(name) join with separate linear
            // TEMP and MAIN table/view name scans on cold capture. The scans
            // decode 113 TEMP and 485 MAIN names (598 rows) in two statements,
            // replacing one EXISTS statement that decoded one row: +1 cold-search
            // statement and +597 decoded rows. The schema lease caches the result
            // for unchanged TEMP rows and main schema, so warm captures run
            // neither scan and the warm/repeat pins below stay unchanged.
            if cfg!(debug_assertions) {
                (331, 274, 460, 1193)
            } else {
                (328, 271, 460, 1193)
            },
            "production Rust cold point SQL changed; the crate-key open and row-backed point search have exact statement and decoded-row counts"
        );
        assert_eq!(
            (
                first_warm.0.statement_count(),
                first_warm.0.decoded_rows,
                first_warm.1.statement_count(),
                first_warm.1.decoded_rows,
            ),
            // Against the archived B1 warm search: context tokens add 39
            // statements/18 rows; combined stage authority and cleanup add 133/2;
            // publication transactions add six statements; ordinary requested
            // authority removes six statements/one row. The net is +172/+19.
            // Retained open removes one obsolete metadata statement and row.
            // Selected export authority then removes one export-source seek and
            // row. The two joined seed reads remove another four statements/rows.
            // Request-scoped published-row reuse removes 120 additional statement
            // executions and 122 decoded rows from the earlier pinned search.
            // Shared prefix classification removes two more executions and one
            // decoded row.
            // Rust reason ownership probes the five mounted blobs in this fixture
            // once each: +5 indexed statements and no decoded rows.
            // The callee signature read for call results adds +4/+3, as cold.
            // The macro-declared module lookup for a bare prefix adds +1/0, as
            // cold. The published root reader on unanswered walk steps adds
            // +10/0, as cold. The eager start path uses one published reader for
            // crate roots and module prefixes, replacing the separate ROOT_REEXPORT
            // and MODULE_PREFIX_ROUTE statements: one fewer search statement,
            // with open statements and every row count unchanged.
            // The same eight original-external-binding seeks add +8/0, as cold.
            // On the merged line the reductions above (315 warm) carry the probes
            // too: 320.
            // Full forward-answer authority adds the same two identity reads and
            // decoded rows as the cold search.
            // Includes the #5243 type-production read; migration 0181 adds cold schema statements.
            // The same four conditional-import inventory seeks as the cold search.
            // As in the cold search, #5785 removes the redundant second hydration
            // for -2/-2, while the retained open stays at 5/4.
            // The shared closer's candidate classification adds the same +2/+1 as
            // the cold search.
            // #5780 binding-inventory and intermediate-step evidence reads add
            // the same 57 statements/four rows to this warm search.
            // Skipping the spelled-route walk for an import its routes answered
            // (#6102) removes the same 19 statements/four rows as the cold search.
            // The same three gap reads and one context hydration as the cold search.
            // #6291: the same two constant emptiness proof rows as cold.
            // #6594 removes the same four request-buffer writes per search.
            // #6594: independently measured warm/repeated searches also skip 31 empty reads.
            // The same three cached recipe reads as the cold search: -3/-3.
            // #8166: the same candidate-path hydration as the cold search: -2/-3.
            // #9231: the same two sole-producer reads as the cold search: +2/0
            // in both debug and measure builds after the merge.
            // #9755: the same site-row read outside a stage read as the cold
            // search: +1/+1.
            // #12365's selected declaration read adds the same +1/+1.
            // #12495's binary-operation pages add the same +3/0 as the cold
            // search. #12370's two macro type candidate pages (+2/0) and the
            // finish freshness boundary (+3/+3) add +5/+3; the cold-only
            // interior-validation COUNT is absent here.
            // #11187's live foreign-blocker count checks share the inventory
            // read, as in the cold search above.
            // #13941's per-blob import-provenance build adds the same +2
            // decoded rows to this warm search as the cold search.
            // #14873 retains same-scope `same_name_glob` demands alongside
            // ordinary `use` leaves: +7 decoded rows and 0 SQL statements.
            // The same single indexed Rust placement read as the cold search.
            // #14999 adds the same two request-memoized
            // `SUMMARY_HAS_UNRESOLVED_IMPORT_GAPS` seeks (+2/0) as cold.
            // #16489 batches selected candidate-path staging per publication,
            // removing 5 statements and 9 decoded rows from this warm search as
            // in the cold search.
            // P3 removes the same four obsolete `temp.sqlite_schema` topology
            // selection objects from the readonly schema-lease scan (568 -> 564).
            // #21098's selection-stable prelude freshness triple adds the same
            // +30 statements and +30 decoded rows as the cold search.
            (6, 5, 457, 594),
            "production Rust warm point SQL changed; exact relational selection verification and requested opening metadata keep the open at six statements while the row-backed search has exact statement and decoded-row counts"
        );
        assert_eq!(
            (
                second_warm.0.statement_count(),
                second_warm.0.decoded_rows,
                second_warm.1.statement_count(),
                second_warm.1.decoded_rows,
            ),
            // Includes the #5243 type-production read; migration 0181 adds cold schema statements.
            // #5780 binding-inventory and intermediate-step evidence reads add
            // the same 57 statements/four rows to this warm search. The shared
            // published eager-start reader removes one search statement, as above;
            // open statements and all row counts stay unchanged.
            // #6102's skipped spelled-route walk removes 19 statements/four rows,
            // as above.
            // The same three gap reads and one context hydration as the cold search.
            // #6291: the same two constant emptiness proof rows as cold.
            // #6594 removes the same four request-buffer writes per search.
            // #6594: independently measured warm/repeated searches also skip 31 empty reads.
            // The same three cached recipe reads as the cold search: -3/-3.
            // #8166: the same candidate-path hydration as the cold search: -2/-3.
            // #9231: the same two sole-producer reads as the cold search: +2/0
            // in both debug and measure builds after the merge.
            // #9755: the same site-row read outside a stage read: +1/+1.
            // #12365's selected declaration read adds the same +1/+1.
            // #12495's binary-operation pages (+3/0), #12370's two macro type
            // candidate pages (+2/0) and the finish freshness boundary (+3/+3)
            // add the same +8/+3 as the first warm search.
            // #11187's live foreign-blocker count checks share the inventory
            // read, as in the cold search above.
            // #13941's per-blob import-provenance build adds the same +2
            // decoded rows to the repeated warm search.
            // #14873 retains same-scope `same_name_glob` demands alongside
            // ordinary `use` leaves: +7 decoded rows and 0 SQL statements.
            // The same single indexed Rust placement read as the cold search.
            // #14999 adds the same two request-memoized
            // `SUMMARY_HAS_UNRESOLVED_IMPORT_GAPS` seeks (+2/0) as cold.
            // #16489 batches selected candidate-path staging per publication,
            // removing the same 5 statements and 9 decoded rows from the repeated
            // warm search.
            // P3 removes the same four obsolete `temp.sqlite_schema` topology
            // selection objects from the readonly schema-lease scan (568 -> 564).
            // #21098's selection-stable prelude freshness triple adds the same
            // +30 statements and +30 decoded rows as the cold search.
            (6, 5, 457, 594),
            "repeated production Rust warm point SQL changed; the repeated retained selection and row-backed search have identical measured counts"
        );
        assert_eq!(cold.2, first_warm.2);
        assert_eq!(first_warm.2, second_warm.2);
        assert_eq!(cold.2.reference_seeds(), 1);
        assert_eq!(cold.2.distinct_candidate_matches(), 4);
        assert_eq!(cold.2.distinct_path_hydrations(), 4);
        assert_eq!(cold.2.distinct_endpoint_classifications(), 4);
        assert_eq!(cold.2.composition_attempts(), 4);
        assert_eq!(cold.2.successful_stitches(), 4);
        assert_eq!(cold.2.worklist_rounds(), 5);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn selected_scope_owner_reader_preserves_executable_heads_and_type_body_classification()
     {
        use brokk_bifrost_analysis::analyzer::resolution::batch::BatchResolutionFragmentSource;

        use brokk_bifrost_analysis::analyzer::resolution::model::BindingNodeId;

        use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;

        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_source(
            "struct Receiver { field: i64 }\nfn generic<T>(value: T) { let copy = value; }\n",
        );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let expected = {
            let mut statement = operation
                .ready
                .inventory
                .connection()
                .prepare(
                    "SELECT mount.mount_ordinal, owner.scope_head_node_key,
                    owner.definition_semantic_key, owner.scope_kind
             FROM temp.selected_resolution_mounts AS mount
             JOIN resolution_member_scope_properties AS owner ON owner.blob_id = mount.blob_id
             ORDER BY mount.mount_ordinal, owner.scope_head_node_key",
                )
                .unwrap();
            statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, u32>(0)?,
                        row.get::<_, u32>(1)?,
                        row.get::<_, u32>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert!(expected.iter().any(|row| row.3 == "type_body"));
        assert!(expected.iter().any(|row| row.3 == "executable"));
        assert!(
            expected.iter().enumerate().any(|(index, left)| {
                left.3 == "executable"
                    && expected[index + 1..]
                        .iter()
                        .any(|right| left.0 == right.0 && left.2 == right.2 && left.1 != right.1)
            }),
            "generic parameter and body scopes retain the same callable owner: {expected:?}"
        );
        let heads = expected
            .iter()
            .map(|row| BindingNodeId::local(row.0, row.1))
            .collect::<Vec<_>>();
        let source = operation.ready.lexical_source();
        let owners = source
            .scope_owners_for_heads(&heads, &cancellation)
            .unwrap();
        assert_eq!(owners.len(), expected.len());
        for (owner, row) in owners.iter().zip(&expected) {
            assert_eq!(owner.scope_head(), BindingNodeId::local(row.0, row.1));
            assert_eq!(owner.definition(), SemanticId::local(row.0, row.2));
            assert_eq!(owner.scope_kind_label(), row.3);
        }
        let classified = source
            .classify_endpoint_nodes(&heads, &cancellation)
            .unwrap();
        assert_eq!(classified.len(), expected.len());
        for (node, row) in classified.iter().zip(&expected) {
            assert_eq!(node.node(), BindingNodeId::local(row.0, row.1));
            assert_eq!(
                node.member_scope_owner(),
                (row.3 == "type_body").then(|| SemanticId::local(row.0, row.2))
            );
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn selected_lexical_declarations_project_exact_source_identity_with_indexed_reads() {
        use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::explain_pin;

        use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;

        use brokk_bifrost_store::analyzer::store::selected_definition::SelectedDeclarationDefinition;

        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use brokk_bifrost_store::analyzer::store::selected_definition::SelectedLexicalDefinitionReadOutcome;

        let source = "fn first(target: usize) { let target: usize = target; target; }\nfn second(target: usize) { target; }\n";
        for statistics in PlannerStatisticsState::BOTH {
            let mut fixture = RustRootResolutionOperationFixture::new();
            fixture.replace_persisted_consumer_source(source);
            fixture
                .store
                .conn
                .execute(move |connection| statistics.install(connection));
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let inventory = &operation.ready.inventory;
            let requests = {
                let mut statement = inventory.connection().prepare(
                "SELECT mount.mount_ordinal, semantic.semantic_key
                 FROM temp.selected_resolution_mounts AS mount
                 JOIN resolution_semantic_sites AS semantic ON semantic.blob_id = mount.blob_id
                 JOIN source_native_declaration_bridges AS bridge ON bridge.blob_id = semantic.blob_id AND bridge.source_site = semantic.source_site
                 JOIN source_declarations AS declaration ON declaration.blob_id = bridge.blob_id AND declaration.declaration_id = bridge.declaration_id
                 WHERE semantic.semantic_role = 'definition' AND declaration.lexical_kind IS NOT NULL
                 ORDER BY declaration.declaration_id",
            ).unwrap();
                statement
                .query_map([], |row| {
                    Ok((
                        SelectedResolutionMountOrdinal::new(row.get(0)?),
                        brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionLocalKey::new(row.get(1)?),
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
            };
            assert_eq!(requests.len(), 3);
            for requested in [&requests[..1], requests.as_slice()] {
                let SelectedLexicalDefinitionReadOutcome::Ready(rows) = inventory
                    .selected_lexical_definitions(requested, &cancellation)
                    .unwrap()
                else {
                    panic!("live canonical lexical projection must finish");
                };
                assert_eq!(rows.len(), requested.len());
                assert!(rows.iter().all(|(_, _, definition)| matches!(
                definition,
                SelectedDeclarationDefinition::Lexical(definition) if definition.identifier == "target"
            )));
                let plan = explain_pin(
                    inventory.connection(),
                    &pinned("selected_lexical_definitions"),
                );
                for alias in [
                    "mount",
                    "interior",
                    "source",
                    "semantic",
                    "bridge",
                    "declaration",
                ] {
                    assert!(
                        plan.iter()
                            .any(|detail| detail.starts_with(&format!("SEARCH {alias} "))),
                        "canonical projection must seek {alias} with {statistics}: {plan:#?}"
                    );
                }
                assert!(
                    plan.iter().all(|detail| !detail.contains("AUTOMATIC")
                        && !detail.contains("TEMP B-TREE")
                        && !detail.contains("CO-ROUTINE")),
                    "{statistics}: {plan:#?}"
                );
            }
            let SelectedLexicalDefinitionReadOutcome::Ready(rows) = inventory
                .selected_lexical_definitions(&requests, &cancellation)
                .unwrap()
            else {
                panic!("canonical lexical rows")
            };
            let mut actual = rows
                .into_iter()
                .map(|(_, _, definition)| {
                    let SelectedDeclarationDefinition::Lexical(definition) = definition else {
                        panic!("every requested coordinate is a lexical binder: {definition:?}");
                    };
                    (
                        definition.name_range.start_byte,
                        definition.kind,
                        source[definition.declaration_range.start_byte
                            ..definition.declaration_range.end_byte]
                            .to_owned(),
                    )
                })
                .collect::<Vec<_>>();
            actual.sort_unstable();
            let first_parameter = source.find("target: usize").unwrap();
            let local = source.find("let target").unwrap() + "let ".len();
            let second_parameter = source.rfind("target: usize").unwrap();
            assert_eq!(
                actual,
                vec![
                    (
                        first_parameter,
                        brokk_bifrost_core::analyzer::model::DeclarationKind::Parameter,
                        "target: usize".to_owned()
                    ),
                    (
                        local,
                        brokk_bifrost_core::analyzer::model::DeclarationKind::LocalVariable,
                        "let target: usize = target;".to_owned()
                    ),
                    (
                        second_parameter,
                        brokk_bifrost_core::analyzer::model::DeclarationKind::Parameter,
                        "target: usize".to_owned()
                    ),
                ]
            );
            cancellation.cancel();
            assert!(matches!(
                inventory
                    .selected_lexical_definitions(&requests, &cancellation)
                    .unwrap(),
                SelectedLexicalDefinitionReadOutcome::Cancelled
            ));
        }
    }

    #[derive(Debug)]
    #[doc(hidden)]
    pub struct ProductionRustPointScaleMeasurement {
        source_mounts: usize,
        #[doc(hidden)]
        pub open: ProductionSelectedSqlCost,
        /// The workspace-scoped Rust context build, which reads the whole selected
        /// root inventory once for the profile.
        #[doc(hidden)]
        pub context: ProductionSelectedSqlCost,
        /// The request's own search, from the located reference to the projected
        /// definition.
        #[doc(hidden)]
        pub resolve: ProductionSelectedSqlCost,
        /// Both of the above, which is what the campaign pins have always
        /// measured.
        #[doc(hidden)]
        pub search: ProductionSelectedSqlCost,
        #[doc(hidden)]
        pub point_metrics: ResolutionBatchMetrics,
        outcome: ProductionRustPointScaleOutcome,
        #[doc(hidden)]
        pub receiver_work: ReceiverAnalysisWork,
        open_elapsed_ns: u128,
        point_elapsed_ns: u128,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum ProductionRustPointScaleOutcome {
        Complete,
        Exceeded(ReceiverBudgetLimit),
    }

    pub(crate) fn measure_production_rust_point_scale(
        fixture: &RustRootResolutionOperationFixture,
    ) -> ProductionRustPointScaleMeasurement {
        let cancellation = CancellationToken::default();
        let reference = site_for_identifier(
            &fixture.consumer_facts,
            "alias",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let reference_range = fixture
            .consumer_facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("Rust point-scale reference range");
        let locator = SelectedSemanticLocator::for_reference_range(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            reference_range.start_byte,
            reference_range.end_byte,
        );

        let _trace_scope = begin_production_selected_sql_trace(&fixture.store);
        let open_started = Instant::now();
        let mut operation = fixture.open_ready(&cancellation);
        let open_elapsed_ns = open_started.elapsed().as_nanos();
        let open = checkpoint_production_selected_sql_trace();
        let source_mounts = operation.mount_table().mount_count();

        // The eager route is the oracle. It runs on its own operation, it is not
        // part of the measured production cost, and its batch metrics are what the
        // composition pins below assert: a demand answer is composed from
        // per-endpoint relations, so no single batch summarises it.
        let oracle_operation = fixture.open_ready(&cancellation);
        // Expected target construction reads metadata on the separate oracle
        // operation, so it cannot prefill the measured request's row memo.
        let provider_mount = oracle_operation
            .mount_table()
            .mount_for_path("rust", RUST_ROOT_PROVIDER_PATH)
            .unwrap()
            .expect("Rust point-scale provider mount");
        let provider_artifact =
            brokk_bifrost_analysis::analyzer::resolution::lower_resolution_facts_for_selection(
                provider_mount.fragment(),
                brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(),
                Language::Rust,
                &fixture.provider_facts,
            );
        let provider_site = site_for_identifier(
            &fixture.provider_facts,
            "target",
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Value,
        );
        let expected_target = semantic_at(
            &provider_artifact,
            provider_site,
            LoweredSemanticRole::Definition,
        );
        let expected_provider_unit = fixture
            .provider_facts
            .definition_units
            .iter()
            .find(|crosswalk| crosswalk.declaration == provider_site)
            .expect("Rust point-scale provider definition parser unit")
            .unit
            .clone();
        let SelectedRustFileContextOutcome::Ready { context, .. } = oracle_operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .expect("build production Rust point-scale oracle context")
        else {
            panic!("production Rust point-scale oracle context must be ready")
        };
        let mut point_metrics = ResolutionBatchMetrics::default();
        let oracle = oracle_operation
            .resolve_rust_reference_bounded(
                *context,
                &locator,
                ReceiverAnalysisBudget::default(),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut point_metrics,
            )
            .expect("run the production Rust point-scale oracle");
        let _oracle_cost = checkpoint_production_selected_sql_trace();

        // The crate-row point path has no retained profile warmup. Measure its
        // own context queries and native stitching from this fresh operation.
        let point_started = Instant::now();
        let context_cost = checkpoint_production_selected_sql_trace();
        let bounded = operation
            .resolve_rust_reference_for_caller_bounded(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &locator,
                ReceiverAnalysisBudget::default(),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut ResolutionBatchMetrics::default(),
            )
            .expect("run production Rust point-scale search");
        let point_elapsed_ns = point_started.elapsed().as_nanos();
        drop(operation);
        let resolve_cost = finish_production_selected_sql_trace(&fixture.store);
        let search = ProductionSelectedSqlCost {
            statements: [
                context_cost.statements.clone(),
                resolve_cost.statements.clone(),
            ]
            .concat(),
            rows_by_statement: [
                context_cost.rows_by_statement.clone(),
                resolve_cost.rows_by_statement.clone(),
            ]
            .concat(),
            internal_schema_rows: context_cost.internal_schema_rows
                + resolve_cost.internal_schema_rows,
            decoded_rows: context_cost.decoded_rows + resolve_cost.decoded_rows,
        };
        let answer_of = |bounded| match bounded {
            BoundedResolution::Complete { value, work } => {
                let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                    result,
                )) = value
                else {
                    panic!("production Rust point-scale search must return a native found answer")
                };
                let result = only_rust_point_answer(result);
                assert_eq!(
                    result.resolution.binding().completion(),
                    &ResolutionCompletion::Complete
                );
                assert_eq!(
                    result.resolution.binding().targets(),
                    std::slice::from_ref(&expected_target),
                    "production Rust point-scale target changed"
                );
                assert_eq!(
                    result.definitions.as_slice(),
                    std::slice::from_ref(&expected_provider_unit),
                    "production Rust point-scale projected definition changed"
                );
                (
                    ProductionRustPointScaleOutcome::Complete,
                    work,
                    Some(result),
                )
            }
            BoundedResolution::Exceeded { limit, work } => {
                (ProductionRustPointScaleOutcome::Exceeded(limit), work, None)
            }
            BoundedResolution::Cancelled { work } => {
                panic!("uncancelled production Rust point-scale search stopped at {work:?}")
            }
            BoundedResolution::Unavailable { reason, work } => {
                panic!("production Rust point-scale search lost an input ({reason}) at {work:?}")
            }
        };
        let (oracle_outcome, _, oracle_answer) = answer_of(oracle);
        let bounded = match bounded {
            BoundedResolution::Complete {
                value: SelectedRustCallerReferenceOutcome::Operation(value),
                work,
            } => BoundedResolution::Complete { value, work },
            BoundedResolution::Complete { work, .. } => {
                panic!("the point-scale caller owns a selected Cargo target: {work:?}")
            }
            BoundedResolution::Exceeded { limit, work } => {
                BoundedResolution::Exceeded { limit, work }
            }
            BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
            BoundedResolution::Unavailable { reason, work } => {
                BoundedResolution::Unavailable { reason, work }
            }
        };
        let (outcome, receiver_work, answer) = answer_of(bounded);
        assert_eq!(
            outcome, oracle_outcome,
            "the demand and eager routes must agree on the outcome"
        );
        match (&answer, &oracle_answer) {
            (Some(answer), Some(oracle)) => {
                assert_eq!(answer.resolution, oracle.resolution);
                assert_eq!(answer.definitions, oracle.definitions);
                assert_eq!(answer.lexical_definitions, oracle.lexical_definitions);
            }
            (None, None) => {}
            _ => panic!("the demand and eager routes must agree on whether an answer exists"),
        }
        assert!(
            open.statement_count() > 0,
            "point-scale open must execute SQL"
        );
        assert!(
            search.statement_count() > 0,
            "point-scale search must execute SQL"
        );

        ProductionRustPointScaleMeasurement {
            source_mounts,
            open,
            context: context_cost,
            resolve: resolve_cost,
            search,
            point_metrics,
            outcome,
            receiver_work,
            open_elapsed_ns,
            point_elapsed_ns,
        }
    }

    pub(crate) fn run_production_rust_point_scale_campaign(
        source_mount_count: usize,
        expected_outcome: ProductionRustPointScaleOutcome,
    ) -> ProductionRustPointScaleMeasurement {
        let fixture =
            RustRootResolutionOperationFixture::new_with_source_mount_count(source_mount_count);
        let cold = measure_production_rust_point_scale(&fixture);
        let measurement = measure_production_rust_point_scale(&fixture);
        eprintln!(
            "production Rust point-scale cold baseline: mounts={}, open=({},{},{}ns), search=({},{},{}ns)",
            cold.source_mounts,
            cold.open.statement_count(),
            cold.open.decoded_rows,
            cold.open_elapsed_ns,
            cold.search.statement_count(),
            cold.search.decoded_rows,
            cold.point_elapsed_ns,
        );
        let (outcome, budget_limit) = match measurement.outcome {
            ProductionRustPointScaleOutcome::Complete => ("complete", "null"),
            ProductionRustPointScaleOutcome::Exceeded(limit) => ("exceeded", limit.as_str()),
        };
        println!(
            "{{\"campaign\":\"production_rust_point_scale\",\"source_mounts\":{},\"outcome\":\"{}\",\"budget_limit\":{},\"open\":{{\"statements\":{},\"decoded_rows\":{},\"elapsed_ns\":{}}},\"point_search\":{{\"statements\":{},\"decoded_rows\":{},\"elapsed_ns\":{}}},\"resolution_batch_metrics\":{{\"reference_seeds\":{},\"batches\":{},\"distinct_candidate_matches\":{},\"distinct_path_hydrations\":{},\"distinct_endpoint_classifications\":{},\"composition_attempts\":{},\"successful_stitches\":{},\"worklist_rounds\":{},\"peak_frontier_paths\":{},\"peak_candidate_matches\":{},\"peak_hydrated_paths\":{},\"peak_classified_endpoints\":{}}},\"receiver_analysis_work\":{{\"setup_nodes\":{},\"summary_expansions\":{},\"scope_nodes\":{}}}}}",
            measurement.source_mounts,
            outcome,
            if budget_limit == "null" {
                "null".to_owned()
            } else {
                format!("\"{budget_limit}\"")
            },
            measurement.open.statement_count(),
            measurement.open.decoded_rows,
            measurement.open_elapsed_ns,
            measurement.search.statement_count(),
            measurement.search.decoded_rows,
            measurement.point_elapsed_ns,
            measurement.point_metrics.reference_seeds(),
            measurement.point_metrics.batches(),
            measurement.point_metrics.distinct_candidate_matches(),
            measurement.point_metrics.distinct_path_hydrations(),
            measurement
                .point_metrics
                .distinct_endpoint_classifications(),
            measurement.point_metrics.composition_attempts(),
            measurement.point_metrics.successful_stitches(),
            measurement.point_metrics.worklist_rounds(),
            measurement.point_metrics.peak_frontier_paths(),
            measurement.point_metrics.peak_candidate_matches(),
            measurement.point_metrics.peak_hydrated_paths(),
            measurement.point_metrics.peak_classified_endpoints(),
            measurement.receiver_work.setup_nodes,
            measurement.receiver_work.summary_expansions,
            measurement.receiver_work.scope_nodes,
        );
        println!(
            "{{\"attribution\":\"production_rust_point_search_split\",\"source_mounts\":{source_mount_count},\"context_statements\":{},\"context_decoded_rows\":{},\"resolve_statements\":{},\"resolve_decoded_rows\":{}}}",
            measurement.context.statement_count(),
            measurement.context.decoded_rows,
            measurement.resolve.statement_count(),
            measurement.resolve.decoded_rows,
        );
        for (rows, executions, sql) in measurement.search.rows_by_shape() {
            println!(
                "{{\"attribution\":\"production_rust_point_search_rows\",\"source_mounts\":{source_mount_count},\"decoded_rows\":{rows},\"executions\":{executions},\"sql\":{sql:?}}}"
            );
        }
        assert_eq!(measurement.source_mounts, source_mount_count);
        assert_eq!(measurement.outcome, expected_outcome);
        measurement
    }

    pub(crate) fn assert_production_rust_point_scale_measurement(
        measurement: &ProductionRustPointScaleMeasurement,
        expected_sql: (usize, usize, usize, usize),
        expected_scope_nodes: usize,
    ) {
        assert_eq!(
            point_read_freshness_groups(&measurement.search),
            1,
            "selected point read groups changed"
        );
        assert_eq!(
            (
                measurement.open.statement_count(),
                measurement.open.decoded_rows,
                measurement.search.statement_count(),
                measurement.search.decoded_rows,
            ),
            expected_sql,
            "production Rust point-scale SQL cost changed; endpoint, declaration-authority, revalidation and request-keyed typed/gap reads remain exact"
        );
        assert_eq!(
            measurement.receiver_work,
            ReceiverAnalysisWork {
                setup_nodes: 0,
                summary_expansions: 0,
                scope_nodes: expected_scope_nodes,
                resolution_rounds: 10,
                hierarchy_order_steps: 0,
            },
            "production Rust point-scale receiver work changed"
        );
        assert_eq!(measurement.point_metrics.reference_seeds(), 1);
        assert_eq!(measurement.point_metrics.batches(), 1);
        assert_eq!(
            measurement.point_metrics.distinct_candidate_matches(),
            4,
            "the point-scale fixture has the same four exact candidates as its eager oracle"
        );
        assert_eq!(measurement.point_metrics.distinct_path_hydrations(), 4);
        assert_eq!(
            measurement
                .point_metrics
                .distinct_endpoint_classifications(),
            4
        );
        assert_eq!(measurement.point_metrics.composition_attempts(), 4);
        assert_eq!(measurement.point_metrics.successful_stitches(), 4);
        assert_eq!(measurement.point_metrics.worklist_rounds(), 5);
        assert_eq!(measurement.point_metrics.peak_frontier_paths(), 1);
        assert_eq!(measurement.point_metrics.peak_candidate_matches(), 1);
        assert_eq!(measurement.point_metrics.peak_hydrated_paths(), 4);
        assert_eq!(measurement.point_metrics.peak_classified_endpoints(), 5);
    }

    #[test]
    #[ignore = "explicit Milestone 4 production Rust 256-mount point-scale campaign"]
    pub(crate) fn ignored_production_rust_point_scale_256_mounts() {
        let measurement = run_production_rust_point_scale_campaign(
            256,
            ProductionRustPointScaleOutcome::Complete,
        );
        // These measure the production point path, which resolves prefixes through
        // the demand provider and obtains its Rust topology from crate rows. The
        // deleted eager workspace route no longer runs beside the measurement.
        //
        // The retained selection makes the warm open flat: three statements and
        // three decoded rows at every campaign size. Caller preparation is retained
        // per file, so a warm request reads no preparation SQL at all.
        //
        // Measured on the demand route at 256 / 1,024 / 2,048 unrelated mounts:
        //
        //   search statements       34 /    34 /     34
        //   search decoded rows     19 /    19 /     19
        //   interior index lookups  49 /    49 /     49
        //   scope steps            330 /   330 /    330
        //
        // After reconciliation with stage 2, CM's endpoint-only match takes it
        // to 65 search statements, 65 decoded rows, 79 interior dispatches and
        // 326 scope steps. Matches and classifications read rows; hydration is
        // a separate seek again. The four fewer scope steps are charges removed
        // for the empty second fragment source, not fewer admitted candidates.
        // Full root-prefix seeks then remove 24 rejected endpoint rows: search
        // remains 65 statements and now decodes 41 rows at every scale. Reverse
        // candidate reads return four rows in three executions; scope remains 326.
        //
        // The combined GR/ST/TF/CM run measures 86 search statements, 48 rows
        // and 58 interior dispatches at all three sizes; scope remains 326.
        //
        // Search statements were 35 until a boundary-rooted request's branch
        // completion box moved from the blobs' interiors to
        // `resolution_gaps` (then `resolution_candidate_gap_headers`). The boundary query used to run once
        // per candidate read that named the universal root; it now returns the gap
        // rows themselves and is memoized per direction per lexical source.
        //
        // The point search is now constant in workspace size. It was 66 / 120 /
        // 201 statements and 579 / 2,169 / 4,298 rows while the persisted
        // candidate pages still served the match half; with the interior as the
        // only candidate reader, the only SQL a search issues is tier-1 endpoint
        // headers and source and crate authority, and none of it pages per mount.
        //
        // Scope steps were `3 * mounts + 332`, then `2 * mounts + 331` once
        // `SelectedResolutionContextSet::extend_root_bridges` stopped rebuilding a
        // dense mount vector to append a handful of bridges. The last per-mount
        // term was the interior's own candidate index: keyed by the endpoint node
        // alone, a universal-root request walked every root-anchored path that
        // node offered and charged one step for each before
        // `endpoint_admits_candidate` rejected it on its first cell. The index is
        // keyed by that cell now, so the request walks its own bucket and the
        // open-tail bucket only. That removes exactly `2 * mounts + 1` charges at
        // every measured size -- two root halves per selected mount plus the one
        // the request's own fragment contributes -- and what is left is 330 at
        // 256, 1,024 and 2,048 mounts. The count is flat in the inventory.
        //
        // The search went from 36 statements and 21 decoded rows to 42 and 22 when
        // the forward crate scope reached this route. Six statements and one row,
        // none of which grows with the selection: the check that no requested crate
        // is a detached topology (the one decoded row), the three writes that
        // narrow `temp.selected_resolution_scope_mounts` to the closure and add the
        // mounts no crate row can place, and the two the guard's `Drop` spends
        // putting the whole selection back. The graph route and the forward query
        // session have paid the same six since lane CL. What they buy is that the
        // request never opens an interior in a crate that depends on its own, and
        // that its candidate gap box is its closure's rather than the workspace's.
        //
        // It then went from 42 and 22 to 54 and 35 when a shared name became an
        // interned integer (lane ID-2). Twelve statements and thirteen rows: one
        // seek per distinct shared name this request mints from a spelling, asked
        // once and memoized for the request. The figure is the same at 256, 1,024
        // and 2,048 mounts, which is the property this campaign measures: it is a
        // function of the names the request asks for, not of the selection. What
        // it replaces is a join to `resolution_identities` on five reads and a
        // second statement per hydration batch, which is why the warm point pin
        // above moves the other way.
        //
        // It then went from 54 and 35 to 51 and 32 when that seek moved to a
        // bounded cache on the store (stage 2). An interned id is a store fact
        // that is never reused, so the first request in the process pays the seek
        // and the campaign's measured request pays only for the names no earlier
        // request in it asked about. Three of the twelve are left, and they are
        // the same three at 256, 1,024 and 2,048 mounts.
        // The original pin predates the current 79daab1478 point path. That base
        // measured (5, 4, 235, 91); request-scoped published-row reuse now measures
        // (5, 4, 221, 77). The assigned base also measures 258 receiver scope nodes,
        // so the earlier 326 work pin is stale. The eager route preserves the answer.
        assert_production_rust_point_scale_measurement(&measurement, (5, 4, 221, 77), 258);
    }

    #[test]
    #[ignore = "explicit Milestone 4 production Rust 1,024-mount point-scale campaign"]
    pub(crate) fn ignored_production_rust_point_scale_1024_mounts() {
        let measurement = run_production_rust_point_scale_campaign(
            1_024,
            ProductionRustPointScaleOutcome::Complete,
        );
        assert_production_rust_point_scale_measurement(&measurement, (5, 4, 221, 77), 258);
    }

    #[test]
    #[ignore = "explicit Milestone 4 production Rust 2,048-mount point-scale campaign"]
    pub(crate) fn ignored_production_rust_point_scale_2048_mounts() {
        let measurement = run_production_rust_point_scale_campaign(
            2_048,
            ProductionRustPointScaleOutcome::Complete,
        );
        assert_production_rust_point_scale_measurement(&measurement, (5, 4, 221, 77), 258);
    }

    #[test]
    pub(crate) fn persisted_rust_macro_reference_round_trips_through_the_selected_store() {
        pub(crate) const PATH: &str = "app/src/macro_case.rs";
        pub(crate) const SOURCE: &str = concat!(
            "macro_rules! persisted_macro { () => { 7usize }; }\n",
            "fn invoke() -> usize { persisted_macro!() }\n",
        );

        let fixture = RustRootResolutionOperationFixture::new();
        let (state, facts) = parsed_operation_state(
            fixture._project_root.path(),
            PATH,
            SOURCE,
            &RustAdapter::for_tests(),
        );
        let definition = site_for_identifier(
            &facts,
            "persisted_macro",
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Macro,
        );
        let reference = site_for_identifier(
            &facts,
            "persisted_macro",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Macro,
        );
        let expected = facts
            .definition_units
            .iter()
            .find(|crosswalk| crosswalk.declaration == definition)
            .expect("persisted macro definition has a parser-unit crosswalk")
            .unit
            .clone();
        let reference_range = facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("persisted macro reference range");
        let oid =
            Oid::hash_object(ObjectType::Blob, SOURCE.as_bytes()).expect("hash Rust macro source");
        let prepared = ConcreteAnalyzerStore::prepare_parsed_blob(
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
            fixture.generation,
            &RustAdapter::for_tests(),
            state,
        )
        .expect("prepare Rust macro blob with resolution bundle");
        let (outcomes, _) = fixture
            .store
            .persist_prepared_blobs(vec![prepared], PersistBatchTargets::PRODUCTION)
            .unwrap();
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].error.is_none(), "{:#?}", outcomes[0].error);
        let workspace_id = fixture.workspace_id.as_str().to_owned();
        let generation = fixture.generation.get();
        fixture.store.conn.execute(move |conn| {
            conn.execute(
                "INSERT INTO workspace_file_versions(
               workspace_id, lang, generation, rel_path, blob_oid,
               projection_digest, valid_from
             ) VALUES(?1, 'rust', ?2, ?3, ?4, ?5, 1)",
                params![
                    workspace_id,
                    generation,
                    PATH,
                    oid.to_string(),
                    format!("{:064x}", 799),
                ],
            )
            .unwrap();
        });

        fixture
            .store
            .reconcile_rust_crates(&fixture.snapshots["rust"])
            .unwrap();

        let cancellation = CancellationToken::default();
        let operation = fixture.open_ready(&cancellation);
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .expect("build persisted Rust macro context")
        else {
            panic!("persisted Rust macro context must be ready")
        };
        let result = operation
            .resolve_rust_reference(
                *context,
                &SelectedSemanticLocator::for_reference_range(
                    "rust",
                    PATH,
                    reference_range.start_byte,
                    reference_range.end_byte,
                ),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
            )
            .expect("resolve persisted Rust macro reference");
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(result)) =
            result
        else {
            panic!("persisted Rust macro reference must be found natively")
        };
        let result = only_rust_point_answer(result);
        assert_eq!(result.definitions, [expected]);
        assert_eq!(
            result.resolution.completion(),
            &ResolutionCompletion::Complete
        );
    }

    #[test]
    pub(crate) fn published_rust_authority_preserves_exact_bridge_and_rejects_duplicate_rows() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_privacy::read_selected_rust_declaration_authority_with_cancellation;

        use brokk_bifrost_core::analyzer::rust_facts::{RustDeclarationKind, RustVisibility};
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_privacy::rust_selected_declaration_authority;
        let fixture = RustRootResolutionOperationFixture::new();
        let source = "fn hidden() {}\n";
        let (state, _) = parsed_operation_source_state(
            fixture._project_root.path(),
            RUST_ROOT_CONSUMER_PATH,
            source,
            &RustAdapter::for_tests(),
        );
        let facts = state
            .source_facts
            .as_ref()
            .expect("actual parsed source authority");
        let property = facts
            .rust_declaration_properties
            .iter()
            .find(|property| property.kind == RustDeclarationKind::Function)
            .expect("parsed function property");
        let declaration = property.declaration;
        let source_site = facts
            .native_declaration_sources
            .iter()
            .find(|(_, native)| *native == declaration)
            .expect("parsed function source bridge")
            .0;
        let cancellation = CancellationToken::default();
        let content = fixture.publish_counterfactual_content(
            RUST_ROOT_CONSUMER_PATH,
            source,
            &state,
            &cancellation,
        );
        let blob_id = content.publication().blob_id();
        let masks = [SelectedResolutionOverlayMask::replacement(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
        )];
        let operation = fixture.open_content_selected(&masks, vec![content], &cancellation);
        let mount = operation
            .ready
            .inventory
            .mount_record_for_path("rust", RUST_ROOT_CONSUMER_PATH)
            .unwrap()
            .unwrap()
            .ordinal();
        let read = |site| {
            read_selected_rust_declaration_authority_with_cancellation(
                &operation.ready.inventory,
                &[(mount, site)],
                &cancellation,
                None,
            )
        };
        let mut rows = read(source_site).unwrap().unwrap();
        assert_eq!(rows.len(), 1);
        let fact = rows.pop().unwrap();
        assert_eq!(fact.mount, Some(mount));
        assert_eq!(fact.source_site, source_site);
        assert_eq!(fact.declaration, declaration);
        assert_eq!(fact.visibility, RustVisibility::Private);
        let crate_root = fixture._project_root.path().join("app");
        let authority =
            rust_selected_declaration_authority(fact, &crate_root, &["private".to_owned()]);
        assert_eq!(authority.source_site, source_site);
        assert_eq!(authority.declaration, declaration);
        assert_eq!(authority.crate_root, crate_root);
        assert_eq!(authority.declaring_module_segments.as_ref(), ["private"]);
        assert_store_error_contains(
            read(ResolutionSiteId::new(u32::MAX)),
            "incomplete Rust declaration authority",
        );

        // Isolate the primary-key invariant from the broader sealed-row guard.
        fixture.store.conn.execute_fixture(move |connection| {
            for table in [
                "source_native_declaration_bridges",
                "source_rust_declaration_properties",
            ] {
                // The native bridge table has no seal trigger since #15587.
                connection
                    .execute_batch(&format!(
                        "DROP TRIGGER IF EXISTS {table}_no_insert_after_seal"
                    ))
                    .expect("allow insertion to test canonical primary-key uniqueness");
                let error = connection
                    .execute(
                        &format!("INSERT INTO {table} SELECT * FROM {table} WHERE blob_id=?1"),
                        [blob_id],
                    )
                    .expect_err("duplicate exact source authority rows must be rejected");
                let rusqlite::Error::SqliteFailure(error, _) = error else {
                    panic!("duplicate authority failed outside SQLite constraints");
                };
                assert_eq!(
                    error.extended_code,
                    rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
                );
            }
        });
    }

    #[test]
    pub(crate) fn selected_rust_private_inherent_persisted_and_dirty_overlay_have_the_same_authority()
     {
        let mut fixture = RustRootResolutionOperationFixture::new();
        let (persisted_state, persisted_facts) =
            fixture.replace_persisted_consumer_source(RUST_PRIVATE_INHERENT_SOURCE);
        let names = persisted_facts
            .names
            .iter()
            .map(|name| (name.id, name.spelling.as_str()))
            .collect::<BTreeMap<_, _>>();
        let mut reference_sites = persisted_facts
            .identifiers
            .iter()
            .filter(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && names.get(&identifier.name).copied() == Some("hidden")
            })
            .map(|identifier| identifier.site)
            .collect::<Vec<_>>();
        reference_sites.sort_by_key(|site_id| {
            persisted_facts
                .sites
                .iter()
                .find(|site| site.id == *site_id)
                .expect("private Rust reference site")
                .start_byte
        });
        assert_eq!(
            reference_sites.len(),
            3,
            "same, descendant, and sibling calls must have distinct structured reference sites"
        );
        let expected_definition_id = persisted_state
            .declarations
            .iter()
            .find(|definition| definition.identifier() == "hidden")
            .expect("private Rust inherent method declaration")
            .declaration_id()
            .to_string();

        let dirty_source = format!("{RUST_PRIVATE_INHERENT_SOURCE}// dirty overlay\n");
        let (dirty_state, dirty_facts) = parsed_operation_source_state(
            fixture._project_root.path(),
            RUST_ROOT_CONSUMER_PATH,
            &dirty_source,
            &RustAdapter::for_tests(),
        );
        let masks = [SelectedResolutionOverlayMask::replacement(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
        )];
        let cancellation = CancellationToken::default();
        let persisted = rust_private_point_summaries(
            || fixture.open_ready(&cancellation),
            fixture.profile.clone(),
            &persisted_facts,
            RUST_ROOT_CONSUMER_PATH,
            &reference_sites,
            &cancellation,
        );
        let mut dirty_reference_sites = dirty_facts
            .identifiers
            .iter()
            .filter(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && dirty_facts
                        .names
                        .iter()
                        .find(|name| name.id == identifier.name)
                        .map(|name| name.spelling.as_str())
                        == Some("hidden")
            })
            .map(|identifier| identifier.site)
            .collect::<Vec<_>>();
        dirty_reference_sites.sort_by_key(|site_id| {
            dirty_facts
                .sites
                .iter()
                .find(|site| site.id == *site_id)
                .expect("dirty private Rust reference site")
                .start_byte
        });
        let overlay = rust_private_point_summaries(
            || {
                fixture.open_content_selected(
                    &masks,
                    vec![fixture.publish_counterfactual_content(
                        RUST_ROOT_CONSUMER_PATH,
                        &dirty_source,
                        &dirty_state,
                        &cancellation,
                    )],
                    &cancellation,
                )
            },
            fixture.profile.clone(),
            &dirty_facts,
            RUST_ROOT_CONSUMER_PATH,
            &dirty_reference_sites,
            &cancellation,
        );

        assert_eq!(
            persisted, overlay,
            "persisted and dirty Rust authority rows diverged"
        );
        assert_eq!(persisted.len(), 3);
        for allowed in &persisted[..2] {
            assert!(
                allowed.located,
                "same/descendant private calls must resolve"
            );
            assert_eq!(
                allowed.definition_ids,
                std::slice::from_ref(&expected_definition_id)
            );
            assert!(allowed.complete, "allowed private call must be complete");
        }
        assert!(
            persisted[2].located,
            "the denied sibling reference still has an exact source site"
        );
        assert!(
            persisted[2].definition_ids.is_empty(),
            "a sibling module must not resolve the private inherent method"
        );
        assert!(
            !persisted[2].complete,
            "a denied sibling binding is incomplete, not exhaustively empty"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn selected_rust_exports_match_fresh_derivation_after_content_changes() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::Module;

        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::RustCrateRows;

        let query = |operation: &SelectedResolutionOperation<'_, '_>,
                     path: &str,
                     namespace: &str,
                     name: &str| {
            let conn = operation.ready.inventory.connection();
            brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(
                conn,
            )
            .unwrap();
            let (topology, blob, scope, edition): (i64, i64, u32, String) = conn.query_row(
            "SELECT selected.summary_id, source.blob_id, scopes.resolution_scope, owner.edition
             FROM selected_rust_summary_placements AS source
             JOIN selected_rust_unit_summaries AS selected ON selected.summary_id=source.summary_id
             JOIN rust_resolution_unit_summary_contexts AS owner ON owner.summary_id=selected.summary_id
             JOIN source_rust_module_scopes AS scopes ON scopes.blob_id=source.blob_id AND scopes.ordinal=source.scope_ordinal
             WHERE source.rel_path=?1 AND source.module_path='crate'",
            [RUST_ROOT_CONSUMER_PATH],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
        ).unwrap();
            let mount = operation
                .mount_table()
                .mount_for_path("rust", RUST_ROOT_CONSUMER_PATH)
                .unwrap()
                .unwrap();
            let selected_blob = operation
                .ready
                .inventory
                .persisted_mount_record(mount.ordinal())
                .unwrap()
                .unwrap()
                .blob_id();
            let requester = Module::new(
                topology,
                "crate".to_owned(),
                blob,
                RUST_ROOT_CONSUMER_PATH.to_owned(),
                selected_blob,
                mount.fragment(),
                ResolutionScopeId::new(scope),
                edition,
                false,
                true,
                ResolutionCompletion::Complete,
            );
            let exports = RustCrateRows::new(&operation.ready)
                .crate_exports(&requester, topology, path, namespace, name)
                .unwrap();
            for export in &exports {
                assert_eq!(
                    export.blob, selected_blob,
                    "export must carry selected content: {exports:?}"
                );
                assert_eq!(
                    export.mount,
                    mount.ordinal(),
                    "export must carry selected placement: {exports:?}"
                );
            }
            let mut sites = exports
            .into_iter()
            .map(|export| {
                let brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::RustCrateDeclaration::Site(site) = export.declaration
                else {
                    panic!("fixture exports persisted declarations: {export:?}");
                };
                let (_, reverse_sql, _) = brokk_bifrost_store::analyzer::store::resolution_operation::rust_demand::rows::sql_pins()
                    .into_iter()
                    .find(|(name, _, _)| *name == "rust_point_demand_reverse_export_names")
                    .expect("production reverse export query is pinned");
                let mut names = conn
                    .prepare_cached(reverse_sql)
                    .unwrap()
                    .query_map(
                        rusqlite::params![export.blob, site, namespace, export.mount.get()],
                        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                    )
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                names.sort_unstable();
                (site, names)
            })
            .collect::<Vec<_>>();
            sites.sort_unstable();
            sites.dedup();
            sites
        };
        let mut observations = Vec::new();
        for (label, old, new, path, namespace, name, present) in [
            (
                "inline scope shift",
                "pub mod inner { pub fn target() {} }",
                "pub mod before {} pub mod inner { pub fn renamed() {} }",
                "crate::inner",
                "value",
                "renamed",
                true,
            ),
            (
                "enum variant",
                "pub enum Choice { Target }",
                "pub fn before() {} pub enum Choice { Renamed }",
                "crate::Choice",
                "value",
                "Renamed",
                true,
            ),
            (
                "exported nested macro",
                "pub mod inner { #[macro_export] macro_rules! target { () => {} } }",
                "pub fn before() {} pub mod inner { #[macro_export] macro_rules! renamed { () => {} } }",
                "crate",
                "macro",
                "renamed",
                true,
            ),
            (
                "private replacement",
                "pub mod inner { pub fn target() {} }",
                "pub mod inner { fn renamed() {} }",
                "crate::inner",
                "value",
                "renamed",
                false,
            ),
            (
                "parent restricted replacement",
                "pub mod inner { pub fn target() {} }",
                "pub mod inner { pub(super) fn renamed() {} }",
                "crate::inner",
                "value",
                "renamed",
                true,
            ),
            (
                "self restricted replacement",
                "pub mod inner { pub fn target() {} }",
                "pub mod inner { pub(self) fn renamed() {} }",
                "crate::inner",
                "value",
                "renamed",
                false,
            ),
            (
                "inactive replacement",
                "pub fn target() {}",
                "#[cfg(any())] pub fn renamed() {}",
                "crate",
                "value",
                "renamed",
                false,
            ),
            (
                "type replacement",
                "pub struct Target;",
                "pub fn before() {} pub struct Renamed;",
                "crate",
                "type",
                "Renamed",
                true,
            ),
        ] {
            let mut fixture = RustRootResolutionOperationFixture::new();
            fixture.replace_persisted_consumer_source(old);
            let (state, _) = parsed_operation_source_state(
                fixture._project_root.path(),
                RUST_ROOT_CONSUMER_PATH,
                new,
                &RustAdapter::for_tests(),
            );
            let cancellation = CancellationToken::new();
            let content = fixture.publish_counterfactual_content(
                RUST_ROOT_CONSUMER_PATH,
                new,
                &state,
                &cancellation,
            );
            let masks = [SelectedResolutionOverlayMask::replacement(
                "rust",
                RUST_ROOT_CONSUMER_PATH,
            )];
            let selected = {
                let operation = fixture.open_content_selected(&masks, vec![content], &cancellation);
                query(&operation, path, namespace, name)
            };
            fixture.replace_persisted_consumer_source(new);
            let fresh = {
                let operation = fixture.open_ready(&cancellation);
                query(&operation, path, namespace, name)
            };
            for (_, names) in &fresh {
                assert!(
                    names.contains(&(namespace.to_owned(), name.to_owned())),
                    "fresh reverse names must include the declaration itself for {label}: {names:?}"
                );
            }
            observations.push((label, present, selected, fresh));
        }
        eprintln!("selected exports versus fresh crate derivation: {observations:?}");
        for (label, present, selected, fresh) in &observations {
            assert_eq!(
                !fresh.is_empty(),
                *present,
                "fresh fixture expectation: {observations:?}"
            );
            assert_eq!(
                selected, fresh,
                "selected export diverges for {label}: {observations:?}"
            );
        }
    }

    #[test]
    #[hardwon("#11342: flat unknown activation evidence panicked in the crate row reader")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn rust_flat_producer_inventory_evidence_remains_incomplete() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::RustCrateRows;
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_source(
            "#[cfg(unknown_build_flag)] pub mod hidden { pub fn target() {} }\nuse crate::hidden::target;\n"
        );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let conn = operation.ready.inventory.connection();
        let detail: String = conn.query_row(
            "SELECT json_extract(detail,'$.evidence[0]') FROM rust_resolution_unit_summary_gaps WHERE gap_kind='unknown_activation' AND subject='crate::hidden' LIMIT 1",
            [], |row| row.get(0),
        ).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&detail).unwrap();
        assert_eq!(parsed["subject_level"], "binding");
        assert!(parsed.get("evidence").is_none(), "{parsed:?}");
        let rows = RustCrateRows::new(&operation.ready);
        for detail in [
            detail,
            serde_json::json!({"evidence": [parsed]}).to_string(),
        ] {
            let completion = rows.inventory_completion_for_test(vec![detail]).unwrap();
            assert!(
                matches!(completion, ResolutionCompletion::Incomplete { .. }),
                "{completion:?}"
            );
        }
        for evidence in [
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::json!("invalid"),
        ] {
            let detail = serde_json::json!({"evidence": evidence}).to_string();
            assert!(rows.inventory_completion_for_test(vec![detail]).is_err());
        }
        assert!(
            rows.inventory_completion_for_test(vec!["invalid JSON".to_owned()])
                .is_err()
        );
    }

    #[test]
    #[hardwon(
        "#11510: a gap reason the crate relation did not name was reported as the certified unsupported-semantic stop"
    )]
    fn rust_gap_evidence_reasons_remain_uncertified() {
        use brokk_bifrost_analysis::analyzer::resolution::{
            ReasonDeterminism, ResolutionIncompleteReason as Reason,
        };
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::RustCrateRows;
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_source("pub fn target() {}\n");
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let rows = RustCrateRows::new(&operation.ready);
        let reasons = |reason: Option<&str>| {
            let mut evidence = serde_json::json!({"subject_level": "module", "exact_targets": []});
            if let Some(reason) = reason {
                evidence["reason"] = serde_json::Value::from(reason);
            }
            let detail = serde_json::json!({"evidence": [evidence]}).to_string();
            let ResolutionCompletion::Incomplete(reasons) =
                rows.inventory_completion_for_test(vec![detail]).unwrap()
            else {
                panic!("a gap is incomplete")
            };
            reasons.iter().copied().collect::<Vec<_>>()
        };
        let determinism = |reason: Option<&str>| match reasons(reason).as_slice() {
            [Reason::UnsupportedSemantic(semantic)] => operation
                .ready
                .context_identities
                .named_reason_determinism(*semantic),
            // A wire string this build does not know stays reader-local and
            // carries no declaration, so it is never a snapshot stop.
            [Reason::Unclassified(_)] => None,
            other => panic!("{reason:?} is not a single provider reason: {other:?}"),
        };
        // The two named candidates remain uncertified after the 0/42 experiment.
        for named in [
            "UnsupportedMacroGeneratedModule",
            "UnsupportedGlobConflictVisibility",
        ] {
            assert!(
                matches!(
                    determinism(Some(named)),
                    Some(ReasonDeterminism::Unaudited(_))
                ),
                "{named}"
            );
        }
        // Every other reason, known or not, has no declaration, so it is never
        // a snapshot stop and stays a Provider stop at the stop site.
        for undeclared in [
            None,
            Some("GeneratedItemSurface"),
            Some("UnloweredDeclaration"),
            Some("UnsupportedImportTarget"),
            Some("UnresolvedVisibility"),
            Some("public_module_ambiguous"),
            Some("EditedMacroHost"),
            Some("SomethingNew"),
            Some(""),
        ] {
            assert_eq!(determinism(undeclared), None, "{undeclared:?}");
        }
        assert!(
            matches!(reasons(None).as_slice(), [Reason::UnsupportedSemantic(_)]),
            "cfg evidence without a wire reason retains the unsupported-semantic stop"
        );
        assert!(matches!(
            reasons(Some("InconsistentPrecedence")).as_slice(),
            [Reason::InconsistentPrecedence(_)]
        ));
        assert!(matches!(
            reasons(Some("OpenBoundary")).as_slice(),
            [Reason::OpenBoundary { .. }]
        ));
        assert!(matches!(
            reasons(Some("CyclicExpansion")).as_slice(),
            [Reason::CyclicExpansion(_)]
        ));
    }

    /// The crate declares a decided invocation's items against the persisted blob
    /// of the file that invokes it and closes the module's export inventory. A
    /// request that edits that file reads other content, which has no crate rows,
    /// so the export lookup finds nothing there; the point inventory reopens the
    /// module for that request (`EditedMacroHost`), so the lookup answers
    /// incomplete rather than proving the item absent.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn selected_rust_edited_macro_host_reopens_its_module_inventory() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::Module;

        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::RustCrateDeclaration;

        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::RustCrateRows;

        let persisted_source = concat!(
            "macro_rules! cfg_all { ($($item:item)*) => { $( #[cfg(all())] $item )* }; }\n",
            "cfg_all! { pub fn target() {} }\n",
        );
        let edited_source = concat!(
            "macro_rules! cfg_all { ($($item:item)*) => { $( #[cfg(all())] $item )* }; }\n",
            "pub fn before() {}\n",
            "cfg_all! { pub fn target() {} }\n",
        );
        let read = |operation: &SelectedResolutionOperation<'_, '_>| {
            let conn = operation.ready.inventory.connection();
            brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(
                conn,
            )
            .unwrap();
            let (topology, blob, scope, edition): (i64, i64, u32, String) = conn.query_row(
            "SELECT selected.summary_id, source.blob_id, scopes.resolution_scope, owner.edition
             FROM selected_rust_summary_placements AS source
             JOIN selected_rust_unit_summaries AS selected ON selected.summary_id=source.summary_id
             JOIN rust_resolution_unit_summary_contexts AS owner ON owner.summary_id=selected.summary_id
             JOIN source_rust_module_scopes AS scopes ON scopes.blob_id=source.blob_id AND scopes.ordinal=source.scope_ordinal
             WHERE source.rel_path=?1 AND source.module_path='crate'",
            [RUST_ROOT_CONSUMER_PATH],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).unwrap();
            let mount = operation
                .mount_table()
                .mount_for_path("rust", RUST_ROOT_CONSUMER_PATH)
                .unwrap()
                .unwrap();
            let selected_blob = operation
                .ready
                .inventory
                .persisted_mount_record(mount.ordinal())
                .unwrap()
                .unwrap()
                .blob_id();
            let requester = Module::new(
                topology,
                "crate".to_owned(),
                blob,
                RUST_ROOT_CONSUMER_PATH.to_owned(),
                selected_blob,
                mount.fragment(),
                ResolutionScopeId::new(scope),
                edition,
                false,
                true,
                ResolutionCompletion::Complete,
            );
            let rows = RustCrateRows::new(&operation.ready);
            let macro_items = rows
                .crate_exports(&requester, topology, "crate", "value", "target")
                .unwrap()
                .into_iter()
                .filter(|export| matches!(export.declaration, RustCrateDeclaration::MacroItem(_)))
                .count();
            let inventory = rows
                .crate_inventory_completion(&requester, topology, "crate", "value", "target")
                .unwrap();
            (macro_items, inventory)
        };
        let cancellation = CancellationToken::new();
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_source(persisted_source);
        let persisted = {
            let operation = fixture.open_ready(&cancellation);
            read(&operation)
        };
        assert_eq!(
            persisted,
            (1, ResolutionCompletion::Complete),
            "the crate declares the decorated item and closes the inventory"
        );
        let (state, _) = parsed_operation_source_state(
            fixture._project_root.path(),
            RUST_ROOT_CONSUMER_PATH,
            edited_source,
            &RustAdapter::for_tests(),
        );
        let content = fixture.publish_counterfactual_content(
            RUST_ROOT_CONSUMER_PATH,
            edited_source,
            &state,
            &cancellation,
        );
        let masks = [SelectedResolutionOverlayMask::replacement(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
        )];
        let (macro_items, inventory) = {
            let operation = fixture.open_content_selected(&masks, vec![content], &cancellation);
            read(&operation)
        };
        assert_eq!(
            macro_items, 0,
            "the edited file's content has no crate rows"
        );
        assert_ne!(
            inventory,
            ResolutionCompletion::Complete,
            "an edited macro host reopens its module for the request"
        );
    }

    #[test]
    fn unavailable_definition_inventory_is_not_cancellation() {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
            SelectedRustBindingDefinitionOutcome, SelectedRustBindingDefinitionUnitsOutcome,
            SelectedRustDefinitionSemanticMapOutcome, SelectedRustDefinitionSemanticOutcome,
        };
        use brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal;
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Refusals(AtomicUsize);
        impl ReadReuseRefusal for Refusals {
            fn refuse_read_reuse(&self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        for stale in [false, true] {
            let fixture = RustRootResolutionOperationFixture::new();
            let site = site_for_identifier(
                &fixture.provider_facts,
                "target",
                ResolutionIdentifierRole::Declaration,
                ResolutionNamespace::Value,
            );
            let target = fixture
                .provider_facts
                .definition_units
                .iter()
                .find(|item| item.declaration == site)
                .unwrap()
                .unit
                .clone();
            let token = CancellationToken::new();
            let refusals = Refusals(AtomicUsize::new(0));
            let operation = open_ready_operation(
                &fixture.store,
                selected_operation_input(
                    &fixture.project,
                    &fixture.workspace_id,
                    &fixture.snapshots,
                    &fixture.languages,
                    &[],
                    Vec::new(),
                )
                .with_read_reuse(&refusals),
                &token,
            );
            let mount = operation
                .rust_definition_mount_for_target(&target)
                .unwrap()
                .unwrap();
            let oid =
                Oid::hash_object(ObjectType::Blob, RUST_ROOT_PROVIDER_SOURCE.as_bytes()).unwrap();
            fixture.store.conn.execute_fixture(move |conn| {
                let sql = if stale { "UPDATE resolution_fragment_interiors SET producer_epoch='stale' WHERE blob_id=(SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust')" } else { "UPDATE resolution_fragment_interiors SET publication_state='building' WHERE blob_id=(SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust')" };
                assert_eq!(conn.execute(sql, [oid.to_string()])?, 1); Ok::<_, rusqlite::Error>(())
            }).unwrap();
            assert!(matches!(
                operation.locate_rust_definition(&target, &token).unwrap(),
                SelectedRustDefinitionSemanticOutcome::Unavailable
            ));
            assert!(matches!(
                operation
                    .selected_rust_definition_semantics_for_mount(mount, &token)
                    .unwrap(),
                SelectedRustDefinitionSemanticMapOutcome::Unavailable
            ));
            assert!(matches!(
                operation
                    .locate_rust_binding_definition(&target, &token)
                    .unwrap(),
                SelectedRustBindingDefinitionOutcome::Unavailable
            ));
            assert!(matches!(
                operation.rust_binding_definition_units(&token).unwrap(),
                SelectedRustBindingDefinitionUnitsOutcome::Unavailable
            ));
            assert!(matches!(operation.rust_reverse_candidate_reason_for_test(&target, &token).unwrap(), Some(Err(brokk_bifrost_store::analyzer::store::resolution_selection::MissingDefinitionReason::UncertifiedDefinition))));
            assert!(refusals.0.load(Ordering::SeqCst) >= 4);
            assert!(!token.is_cancelled());
            token.cancel();
            assert!(matches!(
                operation.locate_rust_definition(&target, &token).unwrap(),
                SelectedRustDefinitionSemanticOutcome::Cancelled
            ));
            assert!(matches!(
                operation
                    .selected_rust_definition_semantics_for_mount(mount, &token)
                    .unwrap(),
                SelectedRustDefinitionSemanticMapOutcome::Cancelled
            ));
            assert!(matches!(
                operation
                    .locate_rust_binding_definition(&target, &token)
                    .unwrap(),
                SelectedRustBindingDefinitionOutcome::Cancelled
            ));
            assert!(matches!(
                operation.rust_binding_definition_units(&token).unwrap(),
                SelectedRustBindingDefinitionUnitsOutcome::Cancelled
            ));
        }
    }

    #[test]
    fn masked_base_requires_current_complete_interior_for_reverse_candidates() {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustBindingDefinitionOutcome;
        use brokk_bifrost_store::analyzer::store::resolution_selection::MissingDefinitionReason;
        for stale in [false, true] {
            let fixture = RustRootResolutionOperationFixture::new();
            let source = "pub fn target() -> usize { 2 }\npub fn unrelated() -> usize { 2 }\n";
            let (state, facts) = parsed_operation_source_state(
                fixture._project_root.path(),
                RUST_ROOT_PROVIDER_PATH,
                source,
                &RustAdapter::for_tests(),
            );
            let target_site = site_for_identifier(
                &facts,
                "target",
                ResolutionIdentifierRole::Declaration,
                ResolutionNamespace::Value,
            );
            let target = facts
                .definition_units
                .iter()
                .find(|row| row.declaration == target_site)
                .unwrap()
                .unit
                .clone();
            let cancellation = CancellationToken::new();
            let replacement = fixture.publish_counterfactual_content(
                RUST_ROOT_PROVIDER_PATH,
                source,
                &state,
                &cancellation,
            );
            // Exercise cancellation while an overlay target is matched against its
            // persisted base inventory, before making that inventory unavailable.
            let masks = [SelectedResolutionOverlayMask::replacement(
                "rust",
                RUST_ROOT_PROVIDER_PATH,
            )];
            let operation =
                fixture.open_content_selected(&masks, vec![replacement.clone()], &cancellation);
            let SelectedRustBindingDefinitionOutcome::Found(binding) = operation
                .locate_rust_binding_definition(&target, &cancellation)
                .unwrap()
            else {
                panic!("overlay definition must be found")
            };
            let token = CancellationToken::new();
            let cancel = token.clone();
            brokk_bifrost_store::analyzer::store::resolution_operation::rust_reverse_rows::before_masked_inventory_for_test(move || cancel.cancel());
            assert!(matches!(operation.rust_row_binding_candidates(&binding, &[], &[], &token).unwrap(), brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustRowBindingCandidatesOutcome::Cancelled));
            drop(operation);
            let operation =
                fixture.open_content_selected(&masks, vec![replacement.clone()], &cancellation);
            let reverse_token = CancellationToken::new();
            let cancel = reverse_token.clone();
            brokk_bifrost_store::analyzer::store::resolution_operation::rust_reverse_rows::before_masked_inventory_for_test(move || cancel.cancel());
            let outcome = operation
                .with_rust_row_reverse_queries(
                    None,
                    None,
                    &reverse_token,
                    |_, _, _| panic!("cancelled nomination must not confirm"),
                    |_| Ok(()),
                    |queries| {
                        assert!(
                            queries
                                .candidate_sets(std::slice::from_ref(&target))?
                                .is_none()
                        );
                        Ok(())
                    },
                )
                .unwrap();
            assert!(matches!(outcome, brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Cancelled(_)));
            let old_oid =
                Oid::hash_object(ObjectType::Blob, RUST_ROOT_PROVIDER_SOURCE.as_bytes()).unwrap();
            fixture.store.conn.execute_fixture(move |conn| {
                let sql = if stale { "UPDATE resolution_fragment_interiors SET producer_epoch='stale' WHERE blob_id=(SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust')" } else { "UPDATE resolution_fragment_interiors SET publication_state='building' WHERE blob_id=(SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust')" };
                assert_eq!(conn.execute(sql, [old_oid.to_string()])?, 1);
                Ok::<_, rusqlite::Error>(())
            }).unwrap();
            let masks = [SelectedResolutionOverlayMask::replacement(
                "rust",
                RUST_ROOT_PROVIDER_PATH,
            )];
            let operation = fixture.open_content_selected(&masks, vec![replacement], &cancellation);
            let SelectedRustBindingDefinitionOutcome::Found(binding) = operation
                .locate_rust_binding_definition(&target, &cancellation)
                .unwrap()
            else {
                panic!("overlay definition must be found")
            };
            let result = operation
                .rust_row_binding_candidates(&binding, &[], &[], &cancellation)
                .unwrap();
            assert!(
                matches!(
                    result,
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustRowBindingCandidatesOutcome::Unavailable(
                        MissingDefinitionReason::UnplacedDefinition
                    )
                ),
                "stale={stale}"
            );
            assert!(
                matches!(
                    operation
                        .rust_reverse_candidate_reason_for_test(&target, &cancellation)
                        .unwrap(),
                    Some(Err(MissingDefinitionReason::UncertifiedDefinition))
                ),
                "stale={stale}"
            );
        }
    }

    #[test]
    fn definition_semantics_mount_lookup_keeps_availability_and_crosswalk_on_one_snapshot() {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustBindingDefinitionOutcome;

        let fixture = RustRootResolutionOperationFixture::new();
        let db_path = PathBuf::from(
            fixture
                .store
                .conn
                .execute_fixture(|conn| {
                    conn.query_row(
                        "SELECT file FROM pragma_database_list WHERE name='main'",
                        [],
                        |row| row.get::<_, String>(0),
                    )
                })
                .unwrap(),
        );
        assert!(
            !db_path.as_os_str().is_empty(),
            "ephemeral fixture uses a WAL file"
        );
        let site = site_for_identifier(
            &fixture.provider_facts,
            "target",
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Value,
        );
        let target = fixture
            .provider_facts
            .definition_units
            .iter()
            .find(|item| item.declaration == site)
            .unwrap()
            .unit
            .clone();
        let token = CancellationToken::new();
        let operation = fixture.open_ready(&token);
        brokk_bifrost_store::analyzer::store::selected_definition::after_definition_availability_for_test(
            move || {
                let writer = rusqlite::Connection::open(&db_path).unwrap();
                writer
                    .busy_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
                assert_eq!(
                    writer
                        .execute(
                            "UPDATE resolution_producer_epochs SET producer_epoch='rotated' WHERE lang='rust'",
                            [],
                        )
                        .unwrap(),
                    1
                );
            },
        );
        assert!(matches!(
            operation
                .locate_rust_binding_definition(&target, &token)
                .unwrap(),
            SelectedRustBindingDefinitionOutcome::Found(_)
        ));
        assert!(matches!(
            operation
                .locate_rust_binding_definition(&target, &token)
                .unwrap(),
            SelectedRustBindingDefinitionOutcome::Unavailable
        ));
    }

    #[test]
    fn reverse_target_activation_keeps_masked_definition_and_site_on_one_snapshot() {
        let fixture = RustRootResolutionOperationFixture::new();
        let db_path = PathBuf::from(
            fixture
                .store
                .conn
                .execute_fixture(|conn| {
                    conn.query_row(
                        "SELECT file FROM pragma_database_list WHERE name='main'",
                        [],
                        |row| row.get::<_, String>(0),
                    )
                })
                .unwrap(),
        );
        assert!(
            !db_path.as_os_str().is_empty(),
            "ephemeral fixture uses a WAL file"
        );
        let source = "pub fn target() -> usize { 2 }\npub fn unrelated() -> usize { 2 }\n";
        let (state, facts) = parsed_operation_source_state(
            fixture._project_root.path(),
            RUST_ROOT_PROVIDER_PATH,
            source,
            &RustAdapter::for_tests(),
        );
        let target_site = site_for_identifier(
            &facts,
            "target",
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Value,
        );
        let target = facts
            .definition_units
            .iter()
            .find(|row| row.declaration == target_site)
            .unwrap()
            .unit
            .clone();
        let token = CancellationToken::new();
        let replacement =
            fixture.publish_counterfactual_content(RUST_ROOT_PROVIDER_PATH, source, &state, &token);
        let masks = [SelectedResolutionOverlayMask::replacement(
            "rust",
            RUST_ROOT_PROVIDER_PATH,
        )];
        let old_oid =
            Oid::hash_object(ObjectType::Blob, RUST_ROOT_PROVIDER_SOURCE.as_bytes()).unwrap();
        let old_blob: i64 = fixture
            .store
            .conn
            .execute_fixture(move |conn| {
                conn.query_row(
                    "SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust'",
                    [old_oid.to_string()],
                    |row| row.get(0),
                )
            })
            .unwrap();
        let operation = fixture.open_content_selected(&masks, vec![replacement], &token);
        let hook_fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_fired_check = std::sync::Arc::clone(&hook_fired);
        let confirm_reached = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let confirm_reached_check = std::sync::Arc::clone(&confirm_reached);
        let outcome = operation.with_rust_row_reverse_queries(
            None,
            None,
            &token,
            |confirming, root, locators| {
                confirm_reached.store(true, std::sync::atomic::Ordering::SeqCst);
                rust_reverse_rows::confirm_rust_reverse_references(
                    confirming,
                    root,
                    locators,
                    &token,
                )
            },
            |_| Ok(()),
            |queries| {
                let candidates = queries
                    .candidate_sets(std::slice::from_ref(&target))?
                    .expect("overlay target has candidate set");
                let rotate_path = db_path.clone();
                let fired = std::sync::Arc::clone(&hook_fired);
                brokk_bifrost_store::analyzer::store::selected_definition::after_definition_availability_for_blob_for_test(
                    old_blob,
                    move || {
                        let writer = rusqlite::Connection::open(&rotate_path).unwrap();
                        writer
                            .busy_timeout(std::time::Duration::from_secs(5))
                            .unwrap();
                        assert_eq!(
                            writer
                                .execute(
                                    "UPDATE resolution_producer_epochs SET producer_epoch='rotated' WHERE lang='rust'",
                                    [],
                                )
                                .unwrap(),
                            1
                        );
                        fired.store(true, std::sync::atomic::Ordering::SeqCst);
                    },
                );
                let _batch = queries.references_to(
                    std::slice::from_ref(&target),
                    &candidates,
                    RustReverseRequest::References,
                )?;
                Ok(())
            },
        );
        assert!(
            hook_fired_check.load(std::sync::atomic::Ordering::SeqCst),
            "epoch-rotation hook must fire inside persisted_reverse_target on the masked base blob"
        );
        assert!(
            confirm_reached_check.load(std::sync::atomic::Ordering::SeqCst),
            "reverse_target_activation must finish on one snapshot and reach confirmation: {outcome:?}"
        );
        match outcome {
            Ok(
                SelectedResolutionOperationOutcome::Native(())
                | SelectedResolutionOperationOutcome::Stale(_)
                | SelectedResolutionOperationOutcome::Unavailable(_),
            ) => {}
            Err(error)
                if error
                    .to_string()
                    .contains("reverse confirmation stale: ProducerEpoch") => {}
            other => panic!("unexpected reverse outcome after activation snapshot: {other:?}"),
        }
    }

    #[test]
    pub(crate) fn selected_rust_dirty_replacement_preserves_topology_and_definition_projection() {
        let fixture = RustRootResolutionOperationFixture::new();
        let dirty_source = concat!(
            "// unsaved caller revision\n",
            "use engine::target as alias;\n",
            "fn caller() -> usize { alias() }\n",
        );
        let (state, dirty_facts) = parsed_operation_source_state(
            fixture._project_root.path(),
            RUST_ROOT_CONSUMER_PATH,
            dirty_source,
            &RustAdapter::for_tests(),
        );
        let cancellation = CancellationToken::new();
        let replacement = fixture.publish_counterfactual_content(
            RUST_ROOT_CONSUMER_PATH,
            dirty_source,
            &state,
            &cancellation,
        );
        let masks = [SelectedResolutionOverlayMask::replacement(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
        )];
        let operation = fixture.open_content_selected(&masks, vec![replacement], &cancellation);
        let dirty_source_facts = operation
            .selected_rust_usage_facts(Path::new(RUST_ROOT_CONSUMER_PATH), &cancellation)
            .expect("read targeted dirty Rust facts")
            .expect("dirty Rust source is selected");
        assert_eq!(dirty_source_facts, state.rust_usage_facts);

        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .expect("build Rust context with dirty replacement")
        else {
            panic!("live dirty Rust context must be ready")
        };
        let reference = site_for_identifier(
            &dirty_facts,
            "alias",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let range = dirty_facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("dirty Rust reference range");
        let locator = SelectedSemanticLocator::for_reference_range(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            range.start_byte,
            range.end_byte,
        );
        let result = operation
            .resolve_rust_reference(
                *context,
                &locator,
                &cancellation,
                &mut SelectedResolutionContextMetrics,
            )
            .expect("resolve dirty Rust reference");
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(result)) =
            result
        else {
            panic!("dirty Rust point resolution must publish one native answer")
        };
        let result = only_rust_point_answer(result);
        let expected = fixture
            .provider_facts
            .definition_units
            .iter()
            .find(|crosswalk| {
                crosswalk.declaration
                    == site_for_identifier(
                        &fixture.provider_facts,
                        "target",
                        ResolutionIdentifierRole::Declaration,
                        ResolutionNamespace::Value,
                    )
            })
            .expect("provider target parser unit")
            .unit
            .clone();
        assert_eq!(result.definitions, [expected]);
    }

    #[test]
    pub(crate) fn selected_rust_dirty_export_uses_selected_site_after_declaration_insertion() {
        assert_dirty_constant_resolves_through_a_dependency_reexport(
            "pub fn unrelated() {}\npub const target: usize = 7;\n",
        );
    }

    pub(crate) fn assert_dirty_constant_resolves_through_a_dependency_reexport(
        dirty_provider_source: &str,
    ) {
        let fixture = RustRootResolutionOperationFixture::new();
        let dirty_consumer_source = concat!(
            "// unsaved constant consumer\n",
            "use engine::target as alias;\n",
            "fn caller() -> usize { alias }\n",
        );
        let (consumer_state, consumer_facts) = parsed_operation_source_state(
            fixture._project_root.path(),
            RUST_ROOT_CONSUMER_PATH,
            dirty_consumer_source,
            &RustAdapter::for_tests(),
        );
        let (provider_state, provider_facts) = parsed_operation_source_state(
            fixture._project_root.path(),
            RUST_ROOT_PROVIDER_PATH,
            dirty_provider_source,
            &RustAdapter::for_tests(),
        );
        let target = site_for_identifier(
            &provider_facts,
            "target",
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Value,
        );
        assert!(
            provider_facts
                .definition_units
                .iter()
                .any(|crosswalk| crosswalk.declaration == target),
            "dirty provider constant needs a parser-unit crosswalk: {:?}",
            provider_facts.definition_units
        );
        let cancellation = CancellationToken::new();
        let replacement = |path: &str, source: &str, state: &Arc<FileState>| {
            fixture.publish_counterfactual_content(path, source, state, &cancellation)
        };
        let replacements = vec![
            replacement(
                RUST_ROOT_CONSUMER_PATH,
                dirty_consumer_source,
                &consumer_state,
            ),
            replacement(
                RUST_ROOT_PROVIDER_PATH,
                dirty_provider_source,
                &provider_state,
            ),
        ];
        let masks = [
            SelectedResolutionOverlayMask::replacement("rust", RUST_ROOT_CONSUMER_PATH),
            SelectedResolutionOverlayMask::replacement("rust", RUST_ROOT_PROVIDER_PATH),
        ];
        let operation = fixture.open_content_selected(&masks, replacements, &cancellation);
        let expected = provider_facts
            .definition_units
            .iter()
            .find(|crosswalk| crosswalk.declaration == target)
            .expect("dirty provider constant parser unit")
            .unit
            .clone();
        assert_eq!(
            operation
                .locate_rust_definition(&expected, &cancellation)
                .expect("locate dirty Rust constant definition"),
            SelectedRustDefinitionSemanticOutcome::Found(semantic_at(
                &brokk_bifrost_analysis::analyzer::resolution::lower_resolution_facts_for_selection(
                    operation
                        .mounts()
                        .unwrap()
                        .iter()
                        .find(|mount| mount.persisted_relative_path() == RUST_ROOT_PROVIDER_PATH)
                        .expect("dirty provider mount")
                        .fragment(),
                    brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(
                    ),
                    Language::Rust,
                    &provider_facts,
                ),
                target,
                LoweredSemanticRole::Definition,
            ))
        );
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .expect("build Rust context with dirty constant")
        else {
            panic!("live dirty Rust constant context must be ready")
        };
        let reference = site_for_identifier(
            &consumer_facts,
            "alias",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let reference_range = consumer_facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("dirty Rust constant reference range");
        let locator = SelectedSemanticLocator::for_reference_range(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            reference_range.start_byte,
            reference_range.end_byte,
        );
        let result = operation
            .resolve_rust_reference(
                *context,
                &locator,
                &cancellation,
                &mut SelectedResolutionContextMetrics,
            )
            .expect("resolve dirty Rust constant reference");
        let result = match result {
            SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                result,
            )) => only_rust_point_answer(result),
            SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Missing(_)) => {
                panic!("dirty Rust constant reference range is absent")
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                panic!("dirty Rust constant operation is unavailable: {reason:?}")
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                panic!("dirty Rust constant operation is stale: {reason:?}")
            }
            SelectedResolutionOperationOutcome::Cancelled(_) => {
                panic!("dirty Rust constant operation is cancelled")
            }
        };
        assert_eq!(result.definitions, [expected]);
        assert!(
            matches!(
                result.resolution.completion(),
                ResolutionCompletion::Incomplete(_)
            ),
            "an overlay that changes imports retains the persisted binding with uncertainty"
        );
    }

    #[test]
    pub(crate) fn selected_rust_renamed_import_is_independent_of_target_site_ordinal() {
        let mut observations = Vec::new();
        for (old, source) in [
            (
                "pub fn target() {} use crate::target as alias; fn caller() { alias(); }",
                "pub fn renamed() {} use crate::renamed as alias; fn caller() { alias(); }",
            ),
            (
                "pub fn target() {} use crate::target as alias; fn caller() { alias(); }",
                "pub fn unrelated() {} pub fn renamed() {} use crate::renamed as alias; fn caller() { alias(); }",
            ),
            (
                "pub fn target() {} use crate::target as before; fn caller() { before(); }",
                "pub fn unrelated() {} pub fn renamed() {} use crate::renamed as alias; fn caller() { alias(); }",
            ),
            (
                "mod provider { pub fn target() {} } use provider::target as alias; fn caller() { alias(); }",
                "mod provider { pub fn renamed() {} } use provider::renamed as alias; fn caller() { alias(); }",
            ),
            (
                "mod provider { pub fn target() {} } use provider::target as alias; fn caller() { alias(); }",
                "mod provider { pub fn unrelated() {} pub fn renamed() {} } use provider::renamed as alias; fn caller() { alias(); }",
            ),
        ] {
            let mut fixture = RustRootResolutionOperationFixture::new();
            fixture.replace_persisted_consumer_source(old);
            let (state, facts) = parsed_operation_source_state(
                fixture._project_root.path(),
                RUST_ROOT_CONSUMER_PATH,
                source,
                &RustAdapter::for_tests(),
            );
            let cancellation = CancellationToken::new();
            let replacement = fixture.publish_counterfactual_content(
                RUST_ROOT_CONSUMER_PATH,
                source,
                &state,
                &cancellation,
            );
            let reference = site_for_identifier(
                &facts,
                "alias",
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::Value,
            );
            let reference_range = facts
                .sites
                .iter()
                .find(|site| site.id == reference)
                .unwrap();
            let target = site_for_identifier(
                &facts,
                "renamed",
                ResolutionIdentifierRole::Declaration,
                ResolutionNamespace::Value,
            );
            let expected = facts
                .definition_units
                .iter()
                .find(|crosswalk| crosswalk.declaration == target)
                .unwrap()
                .unit
                .clone();
            let profile = fixture.profile.clone();
            let query = |operation: SelectedResolutionOperation<'_, '_>| {
                let SelectedRustFileContextOutcome::Ready { context, .. } = operation
                    .rust_test_crate_context(profile.clone(), &cancellation)
                    .unwrap()
                else {
                    panic!("renamed import context must be ready")
                };
                let result = operation
                    .resolve_rust_reference(
                        *context,
                        &SelectedSemanticLocator::for_reference_range(
                            "rust",
                            RUST_ROOT_CONSUMER_PATH,
                            reference_range.start_byte,
                            reference_range.end_byte,
                        ),
                        &cancellation,
                        &mut SelectedResolutionContextMetrics,
                    )
                    .unwrap();
                let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                    result,
                )) = result
                else {
                    panic!("renamed reference must resolve natively")
                };
                let result = only_rust_point_answer(result);
                (result.definitions, result.resolution.completion().clone())
            };
            let selected = {
                let masks = [SelectedResolutionOverlayMask::replacement(
                    "rust",
                    RUST_ROOT_CONSUMER_PATH,
                )];
                let operation =
                    fixture.open_content_selected(&masks, vec![replacement], &cancellation);
                query(operation)
            };
            fixture.replace_persisted_consumer_source(source);
            let fresh = query(fixture.open_ready(&cancellation));
            assert_eq!(fresh.0, [expected]);
            assert!(matches!(fresh.1, ResolutionCompletion::Complete));
            observations.push((source, selected, fresh));
        }
        assert!(
            observations
                .iter()
                .all(|(_, selected, fresh)| selected == fresh),
            "selected renamed imports must match fresh derivation regardless of inserted declarations: {observations:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14063: an overlay that changed an extern crate's right-hand side reused the old dependency route"
    )]
    pub(crate) fn selected_rust_overlay_extern_crate_rhs_change_is_not_a_name_only_reuse() {
        // `engine` exports `pub mod model`, so the new right-hand side is an
        // item the old route exports, but it names no dependency.
        let old = "extern crate engine as api;\nfn caller() { api::target(); }\n";
        // Padded so both sources share byte offsets for the queried reference.
        let source = "extern crate model  as api;\nfn caller() { api::target(); }\n";
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_source(old);
        let (state, facts) = parsed_operation_source_state(
            fixture._project_root.path(),
            RUST_ROOT_CONSUMER_PATH,
            source,
            &RustAdapter::for_tests(),
        );
        let cancellation = CancellationToken::new();
        let replacement = fixture.publish_counterfactual_content(
            RUST_ROOT_CONSUMER_PATH,
            source,
            &state,
            &cancellation,
        );
        let reference = site_for_identifier(
            &facts,
            "target",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let range = facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .unwrap();
        let locator = SelectedSemanticLocator::for_reference_range_in_namespace(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            range.start_byte,
            range.end_byte,
            ResolutionNamespace::Value,
        );
        let profile = fixture.profile.clone();
        let query = |operation: SelectedResolutionOperation<'_, '_>| {
            let SelectedRustFileContextOutcome::Ready { context, .. } = operation
                .rust_test_crate_context(profile.clone(), &cancellation)
                .unwrap()
            else {
                panic!("extern crate context must be ready")
            };
            match operation
                .resolve_rust_reference(
                    *context,
                    &locator,
                    &cancellation,
                    &mut SelectedResolutionContextMetrics,
                )
                .unwrap()
            {
                SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                    answers,
                )) => {
                    let answer = only_rust_point_answer(answers);
                    Ok((answer.definitions, answer.resolution.completion().clone()))
                }
                SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Missing(
                    completeness,
                )) => Err(format!("missing: {completeness:?}")),
                SelectedResolutionOperationOutcome::Unavailable(_) => Err("unavailable".into()),
                SelectedResolutionOperationOutcome::Stale(_) => Err("stale".into()),
                SelectedResolutionOperationOutcome::Cancelled(_) => Err("cancelled".into()),
            }
        };
        // Control: the persisted declaration resolves through `engine`.
        let persisted = query(fixture.open_ready(&cancellation)).expect("persisted route");
        assert!(
            !persisted.0.is_empty() && matches!(persisted.1, ResolutionCompletion::Complete),
            "control: {persisted:?}"
        );
        let masks = [SelectedResolutionOverlayMask::replacement(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
        )];
        let selected =
            query(fixture.open_content_selected(&masks, vec![replacement], &cancellation));
        assert!(
            !selected
                .as_ref()
                .is_ok_and(|(definitions, completion)| !definitions.is_empty()
                    && matches!(completion, ResolutionCompletion::Complete)),
            "a changed extern crate right-hand side cannot complete through the old dependency: {selected:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14063: a plain extern crate published a same-named local fn as its value import"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn plain_extern_crate_publishes_only_its_type_import() {
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_source(
            "extern crate engine as item;\nfn item() {}\nfn caller() { item(); item::target(); }\n",
        );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let SelectedRustContextOutcome::Ready(_) = operation
            .rust_context_for_all_crates(&cancellation)
            .expect("extern crate context")
        else {
            panic!("uncancelled crate-key context must be ready");
        };
        let rows = operation
            .ready
            .inventory
            .connection()
            .prepare_cached(
                "SELECT i.namespace, i.target_module_path, i.target_name FROM rust_resolution_unit_summary_import_routes i
                 JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
                 JOIN temp.selected_resolution_mounts m ON m.blob_id=member.blob_id
                 WHERE m.persisted_relative_path=?1 AND i.bound_name='item' ORDER BY 1",
            )
            .unwrap()
            .query_map([RUST_ROOT_CONSUMER_PATH], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            rows,
            [("type".to_owned(), "crate".to_owned(), "self".to_owned())],
            "the extern crate binds only its dependency's crate root in the type namespace"
        );
    }

    #[test]
    pub(crate) fn selected_rust_renamed_dependency_import_uses_selected_target() {
        let mut observations = Vec::new();
        for provider_source in [
            "pub fn renamed() -> usize { 1 }\n",
            "pub fn unrelated() {}\npub fn renamed() -> usize { 1 }\n",
        ] {
            let fixture = RustRootResolutionOperationFixture::new();
            let consumer_source = concat!(
                "use engine::renamed as alias;\n",
                "use engine::model::renamed as direct_alias;\n",
                "fn caller() -> usize { alias() + direct_alias() }\n",
            );
            let (consumer_state, consumer_facts) = parsed_operation_source_state(
                fixture._project_root.path(),
                RUST_ROOT_CONSUMER_PATH,
                consumer_source,
                &RustAdapter::for_tests(),
            );
            let (provider_state, provider_facts) = parsed_operation_source_state(
                fixture._project_root.path(),
                RUST_ROOT_PROVIDER_PATH,
                provider_source,
                &RustAdapter::for_tests(),
            );
            let cancellation = CancellationToken::new();
            let replacements = vec![
                fixture.publish_counterfactual_content(
                    RUST_ROOT_CONSUMER_PATH,
                    consumer_source,
                    &consumer_state,
                    &cancellation,
                ),
                fixture.publish_counterfactual_content(
                    RUST_ROOT_PROVIDER_PATH,
                    provider_source,
                    &provider_state,
                    &cancellation,
                ),
            ];
            let masks = [
                SelectedResolutionOverlayMask::replacement("rust", RUST_ROOT_CONSUMER_PATH),
                SelectedResolutionOverlayMask::replacement("rust", RUST_ROOT_PROVIDER_PATH),
            ];
            let operation = fixture.open_content_selected(&masks, replacements, &cancellation);
            let SelectedRustFileContextOutcome::Ready { context, .. } = operation
                .rust_test_crate_context(fixture.profile.clone(), &cancellation)
                .expect("renamed import crate context")
            else {
                panic!("renamed import context must be ready")
            };
            let target = site_for_identifier(
                &provider_facts,
                "renamed",
                ResolutionIdentifierRole::Declaration,
                ResolutionNamespace::Value,
            );
            let expected = provider_facts
                .definition_units
                .iter()
                .find(|crosswalk| crosswalk.declaration == target)
                .expect("selected renamed definition")
                .unit
                .clone();
            let reference = site_for_identifier(
                &consumer_facts,
                "alias",
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::Value,
            );
            let reference_range = consumer_facts
                .sites
                .iter()
                .find(|site| site.id == reference)
                .unwrap();
            let result = operation
                .resolve_rust_reference(
                    *context,
                    &SelectedSemanticLocator::for_reference_range(
                        "rust",
                        RUST_ROOT_CONSUMER_PATH,
                        reference_range.start_byte,
                        reference_range.end_byte,
                    ),
                    &cancellation,
                    &mut SelectedResolutionContextMetrics,
                )
                .expect("resolve renamed imported reference");
            let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                result,
            )) = result
            else {
                panic!("renamed reference must resolve natively")
            };
            let result = only_rust_point_answer(result);
            observations.push((
                provider_source,
                result.definitions,
                expected,
                result.resolution.completion().clone(),
            ));
        }
        assert!(
            observations
                .iter()
                .all(
                    |(_, definitions, expected, completion)| definitions.as_slice()
                        == std::slice::from_ref(expected)
                        && matches!(completion, ResolutionCompletion::Complete)
                ),
            "inserting an unrelated declaration cannot change renamed import resolution: {observations:#?}"
        );
    }

    #[test]
    pub(crate) fn selected_rust_2015_unsaved_extern_alias_keeps_persisted_route_incomplete() {
        let mut fixture = RustRootResolutionOperationFixture::new();
        let manifests = [
        RustSelectedManifestMount::from_source(
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2015\"\n[dependencies]\nengine = { path = \"../engine\" }\n",
        )
        .expect("Rust 2015 app manifest facts"),
        RustSelectedManifestMount::from_source(
            "engine/Cargo.toml",
            "[package]\nname = \"engine\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("engine manifest facts"),
    ];
        let manifest_snapshot = sync_rust_operation_inputs(
            &fixture.store,
            &fixture.workspace_id,
            fixture.generation,
            fixture._project_root.path(),
            &fixture.source_rows(),
            &manifests,
        )
        .expect("persist Rust 2015 selected manifests");
        fixture.snapshots.insert(
            "rust".to_owned(),
            WorkspaceSnapshotId {
                workspace_id: fixture.workspace_id.clone(),
                lang: "rust".to_owned(),
                generation: fixture.generation,
                revision: manifest_snapshot.revision,
            },
        );

        let dirty_source = concat!(
            "extern crate engine as dependency;\n",
            "use dependency::model::target as alias;\n",
            "fn caller() -> usize { alias() }\n",
        );
        let (state, facts) = parsed_operation_source_state(
            fixture._project_root.path(),
            RUST_ROOT_CONSUMER_PATH,
            dirty_source,
            &RustAdapter::for_tests(),
        );
        // Former transient limitation: retain expected evidence until native review.
        let cancellation = CancellationToken::new();
        let replacement = fixture.publish_counterfactual_content(
            RUST_ROOT_CONSUMER_PATH,
            dirty_source,
            &state,
            &cancellation,
        );
        let masks = [SelectedResolutionOverlayMask::replacement(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
        )];
        let operation = fixture.open_content_selected(&masks, vec![replacement], &cancellation);
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), &cancellation)
            .expect("build Rust 2015 context with extern-crate alias")
        else {
            panic!("Rust 2015 extern-crate context must be ready")
        };
        let reference = site_for_identifier(
            &facts,
            "alias",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let reference_range = facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("Rust 2015 alias reference range");
        let result = operation
            .resolve_rust_reference(
                *context,
                &SelectedSemanticLocator::for_reference_range(
                    "rust",
                    RUST_ROOT_CONSUMER_PATH,
                    reference_range.start_byte,
                    reference_range.end_byte,
                ),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
            )
            .expect("resolve Rust 2015 extern-crate alias");
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(result)) =
            result
        else {
            panic!("Rust 2015 extern-crate alias must resolve natively")
        };
        let result = only_rust_point_answer(result);
        assert!(
            matches!(
                result.resolution.completion(),
                ResolutionCompletion::Incomplete(_)
            ),
            "an overlay that changes imports retains the persisted binding with uncertainty"
        );
        assert_eq!(
            result.definitions,
            [fixture.provider_facts.definition_units[0].unit.clone()]
        );
    }

    #[test]
    pub(crate) fn selected_rust_caller_bounded_entry_charges_the_point_request_not_its_context() {
        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let reference = site_for_identifier(
            &fixture.consumer_facts,
            "alias",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let range = fixture
            .consumer_facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .expect("selected Rust caller reference range");
        let locator = SelectedSemanticLocator::for_reference_range(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            range.start_byte,
            range.end_byte,
        );
        let run_with_metrics = |budget, metrics: &mut ResolutionBatchMetrics| {
            fixture
                .open_ready(&cancellation)
                .resolve_rust_reference_for_caller_bounded(
                    Path::new(RUST_ROOT_CONSUMER_PATH),
                    &locator,
                    budget,
                    &cancellation,
                    &mut SelectedResolutionContextMetrics,
                    metrics,
                )
                .expect("resolve bounded Rust caller and point")
        };
        let run = |budget| run_with_metrics(budget, &mut ResolutionBatchMetrics::default());
        let mut bounded_metrics = ResolutionBatchMetrics::default();
        let context_work_trace = ContextPublicationWorkTrace::begin();
        let complete = run_with_metrics(ReceiverAnalysisBudget::default(), &mut bounded_metrics);
        drop(context_work_trace);
        let BoundedResolution::Complete {
            value:
                SelectedRustCallerReferenceOutcome::Operation(
                    SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                        answer,
                    )),
                ),
            work,
        } = complete
        else {
            panic!("default budget must complete the combined Rust caller operation")
        };
        let answer = only_rust_point_answer(answer);
        assert_eq!(answer.definitions.len(), 1);
        // The caller preparation spans the whole Cargo target and does not depend
        // on which reference is asked about, so it is retained with the operation
        // and charged to no request. What remains is the point request: its located
        // reference, its composition, its projection, the boundary checks around
        // them, and -- since the point path was routed through the demand provider
        // -- the prefix resolution this exact reference needs.
        //
        // Four numbers, in order. It charged (15, 1,180) when the caller context
        // was built inside the request. Making that context preparation brought it
        // to (10, 326), where the prefix answers behind the request were already
        // compiled by the context build and cost the request nothing. Routing the
        // request through the demand provider took it to (10, 648): the request now
        // pays for its own prefixes, which is the trade the demand engine makes.
        // Moving the Export-half index out of the demand closure and into the
        // retained preparation brings it to (10, 632). The whole-workspace prefix
        // evaluation the route replaced was 408 s of a 479 s first request on the
        // #2767 corpus.
        //
        // It is (10, 638) since `selected_rust_module_prefix_bridges` stopped
        // asking every profile the same two questions once per reference. The six
        // extra steps are the one-time index it builds instead: one per profile,
        // one per file in which that profile declares a module edge, one per
        // declaration in those files while it folds the incomplete-module set, and
        // one per file it roots. The trade is invisible on this two-file fixture
        // and it removes a term that was workspace references times profiles on a
        // real workspace, where the profile count is one per Cargo target plus one
        // per Rust source no Cargo target reaches.
        // The eight decided default cfg atoms are part of selected identity.
        // Enumerated module prefixes add 25 source-inventory traversal steps.
        // Endpoint-local source admission replaces the retained-tail bucket walk.
        // Lazy candidate completion avoids eight SQL gap-decoding scope charges;
        // tier-1 candidate discovery and declaration access remain unchanged.
        // The interior then became the only candidate reader, so each admitted
        // mount's own paging charges the request where one SQL page did before:
        // 18 more steps on this two-file fixture, bounded by the request's
        // candidates and not by the workspace. The root inventory's mount scope
        // then removes the mounts a root request's caller cannot use, which moves
        // seven steps off the root reads and onto the demands that follow them.
        // It is 341 since the candidate index began deciding the whole shared
        // fixed prefix of a request and a stored path endpoint rather than only
        // their first cell. The 159 steps it removes are hydrations and
        // alpha-renaming unifications of paths whose first cell agreed and whose
        // second did not, and the count is the same 159 at every campaign size
        // because it is this request's own endpoint work, not the workspace's.
        //
        // It is 337 since the selected context set became sparse. The demand close
        // on this fixture extends a set over three selected mounts with one bridge,
        // and the extension used to charge that bridge, once per carried mount, and
        // once more for appending. The four steps it charged over the mounts that
        // earned nothing are the whole difference; no candidate, declaration, or
        // prefix work moved.
        //
        // It is 330 since the interior's candidate index began keying its stored
        // paths by the first fixed symbol admission checks, not by the endpoint
        // node alone. The seven steps are `2 * mounts + 1` over this fixture's
        // three selected mounts: the paging walk charged a step for each
        // root-anchored path the node offered before rejecting it on its first
        // cell, and it no longer visits those paths at all. The same arithmetic
        // takes the point-scale campaigns from `2 * mounts + 331` to a flat 330.
        //
        // CM's row-backed match removes four charges for the empty second
        // fragment source, producing 326 scope steps; it does not admit fewer
        // candidates. This fixture pins one definition and exact agreement of
        // bounded and unbounded responses with the same request budget contract.
        // This is not corpus parity evidence: the frozen corpus comparison has
        // 1,199 of 1,200 equal full replies and preserves one freshness diagnostic
        // difference. See the CM lane report for that acceptance limitation.
        //
        // Stage-backed readers now use 294 = 326 - 9 - 13 - 3 - 7 steps:
        // context representation walks cost 9, repeated demand publication cost
        // 13, and the removed composite visitor charged each fresh typed row
        // twice (3 preliminary rows and 7 final rows). Matched diagnostics retain
        // identical candidate requests and completion-copy charges. Summary work,
        // semantic answers and the exhaustion checks below remain exact.
        assert_eq!(
            work,
            ReceiverAnalysisWork {
                setup_nodes: 0,
                summary_expansions: 0,
                // 294, plus 10 steps for the callee signature reads that ask
                // whether an argument decides a generic call's result, is 304.
                // A round whose demanded slots are unchanged reuses the slot
                // structure its evaluation read (`SlotPrep`) and no longer
                // repeats those reads, whose request and row steps were 51 here.
                // Shared reference refinement retains transfer-owned type
                // identities before call projections. Java implicit-receiver
                // provenance is skipped for this Rust-only selection.
                // Includes the #5243 type-production read and migration 0181 schema statements.
                // #5785 removes the redundant second hydration, so one scope step
                // is no longer charged for this request.
                // #5820 routes production closure through the shared closer, which
                // charges each cooperative step to the request session. The new
                // candidate, bridge, authority, proof, descriptor and inventory
                // steps add twenty charges here; candidate classification alone
                // accounts for four of them.
                // #5780 binding-inventory and intermediate-step evidence reads
                // add SQL work without changing these scope charges.
                // #5671: charge site moved to engine admission; delta = rows the seek over-includes.
                // #6844 adds 30 charged steps for selected-language capability
                // reads and positional callable-result slots. Nongeneric callees
                // skip five empty generic-formal reader charges (312 -> 307).
                // #9231 charges the typed-round ready queue's sole-producer
                // reads for newly demanded call-result inputs and the in-round
                // DeclaredType steps they admit: 15 more steps, the same rounds
                // and the same answer (307 -> 322).
                // #9301 reads the binding projections of the evaluated
                // references to find Scala bare-term bindings before the
                // extension and term-family passes. Those reads run for every
                // language, so this Rust request pays 24 more steps with the
                // same rounds and the same answer (322 -> 346).
                // #9300's semi-naive typed rounds skip unchanged reference and
                // slot evaluations: 346 on #9301's master becomes 261 here
                // after the exact-round self-answer dependency is restored.
                // #9324 (30406a83b1) reads the answer's target member owners
                // before discharging an inapplicable external access gap. This
                // incomplete call answer pays two more scope steps for that
                // read even though the fixture has no external sibling to
                // discharge, with the same rounds and answer: 261 -> 263.
                // #12715's complete Cargo acquisition fixture combined with
                // #12370's selected resolution facts adds six deterministic
                // scope charges; rounds, answer and bounded/unbounded agreement
                // are unchanged (263 -> 269).
                // #21003 (de6128774f1, #20928) caches only request-local keyed
                // fact evidence. A warm request now charges its own evidence box
                // instead of the whole installing read's aggregate, removing five
                // deterministic scope charges; rounds, answer and bounded/unbounded
                // agreement are unchanged (269 -> 264).
                scope_nodes: 264,
                resolution_rounds: 10,
                hierarchy_order_steps: 0,
            },
            "engine admission charges the point request; tier-1 candidate and declaration work must remain exact"
        );

        let mut unbounded_metrics = ResolutionBatchMetrics::default();
        let SelectedRustCallerReferenceOutcome::Operation(
            SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(unbounded)),
        ) = fixture
            .open_ready(&cancellation)
            .resolve_rust_reference_for_caller(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &locator,
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut unbounded_metrics,
            )
            .expect("resolve the same caller without budget limits")
        else {
            panic!("the unbounded caller operation must publish its native answer");
        };
        let unbounded = only_rust_point_answer(unbounded);
        assert_eq!(unbounded.resolution, answer.resolution);
        assert_eq!(unbounded.definitions, answer.definitions);
        assert_eq!(unbounded.lexical_definitions, answer.lexical_definitions);
        assert_eq!(unbounded_metrics, bounded_metrics);

        // Scope work never refuses (#13216); a zero round allowance is the stop.
        let zero_rounds = run(ReceiverAnalysisBudget {
            max_resolution_rounds: 0,
            ..ReceiverAnalysisBudget::default()
        });
        assert!(matches!(
            zero_rounds,
            BoundedResolution::Exceeded {
                limit: ReceiverBudgetLimit::ResolutionRounds,
                ..
            }
        ));
        assert!(!cancellation.is_cancelled());

        // The first operation used to charge more than every later one, because
        // it paid for the context build and the cold typed-frontier reads. Now
        // that both are preparation, the first request charges exactly what the
        // steady-state request does, which is the property the exact-budget and
        // one-unit-under checks below depend on.
        let BoundedResolution::Complete { work: warm, .. } = run(ReceiverAnalysisBudget::default())
        else {
            panic!("default budget must complete the warm Rust caller operation")
        };
        assert_eq!(
            warm, work,
            "the caller context is preparation, so the first request charges what every later one does"
        );
        let under_rounds = run(ReceiverAnalysisBudget {
            max_resolution_rounds: warm.resolution_rounds - 1,
            ..ReceiverAnalysisBudget::default()
        });
        assert!(matches!(
            under_rounds,
            BoundedResolution::Exceeded {
                limit: ReceiverBudgetLimit::ResolutionRounds,
                ..
            }
        ));
        assert!(!cancellation.is_cancelled());

        let exact = run(ReceiverAnalysisBudget {
            max_summary_expansions: warm.summary_expansions,
            max_resolution_rounds: warm.resolution_rounds,
            ..ReceiverAnalysisBudget::default()
        });
        assert!(matches!(
            exact,
            BoundedResolution::Complete {
                work: exact_work,
                ..
            } if exact_work == warm
        ));
        assert!(!cancellation.is_cancelled());

        let unsupported = fixture
            .open_ready(&cancellation)
            .resolve_rust_reference_for_caller_bounded(
                Path::new("standalone.rs"),
                &locator,
                ReceiverAnalysisBudget::default(),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut ResolutionBatchMetrics::default(),
            )
            .expect("classify unsupported Rust caller profile");
        assert!(matches!(
            unsupported,
            BoundedResolution::Complete {
                value: SelectedRustCallerReferenceOutcome::UnsupportedCallerProfile,
                ..
            }
        ));
    }

    #[test]
    pub(crate) fn persisted_rust_root_half_inventory_matches_preloaded_canonical_paths() {
        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let mounts = operation.mounts().unwrap().to_vec();
        let every_mount = mounts
            .iter()
            .map(|mount| mount.ordinal())
            .collect::<Vec<_>>();

        let mut actual = with_operation_lexical(&operation, |composite, anchors| {
            let mut halves = Vec::new();
            let imports = visit_selected_root_import_half_pages(
                &SelectedContextIdentities::new(),
                anchors,
                composite,
                Some(&every_mount),
                &cancellation,
                &mut FactPageVisitor::new(&mut |page| {
                    halves.extend_from_slice(page);
                    Ok(true)
                }),
            )
            .expect("persisted Rust root import inventory");
            let exports = visit_selected_root_export_half_pages(
                &SelectedContextIdentities::new(),
                anchors,
                composite,
                Some(&every_mount),
                &cancellation,
                &mut FactPageVisitor::new(&mut |page| {
                    halves.extend_from_slice(page);
                    Ok(true)
                }),
            )
            .expect("persisted Rust root export inventory");
            assert!(imports.is_exhausted());
            assert!(exports.is_exhausted());
            halves
        });

        let artifact_for = |path: &str, facts: &FileResolutionFacts| {
            let mount = mounts
                .iter()
                .find(|mount| mount.persisted_relative_path() == path)
                .unwrap_or_else(|| panic!("missing selected Rust mount {path:?}"));
            // Mounted at the mount it stands for, and recorded, because the
            // fixture anchors answer from the catalog that numbered the blob: a
            // lowering mints unmounted, and an unmounted artifact would hand the
            // import half identities no mount owns.
            let lowered =
                brokk_bifrost_analysis::analyzer::resolution::lower_resolution_facts_for_selection(
                    mount.fragment(),
                    &operation.ready.shared_names(),
                    Language::Rust,
                    facts,
                )
                .remount(mount.fragment(), &cancellation)
                .expect("an uncancelled fixture remount finishes");
            brokk_bifrost_analysis::analyzer::resolution::fact_lowering::fixture_names::record(
                lowered.identities(),
            );
            lowered
        };
        let consumer = artifact_for(RUST_ROOT_CONSUMER_PATH, &fixture.consumer_facts);
        let provider_root =
            artifact_for(RUST_ROOT_PROVIDER_ROOT_PATH, &fixture.provider_root_facts);
        let provider = artifact_for(RUST_ROOT_PROVIDER_PATH, &fixture.provider_facts);
        let preload = PreloadedFactResolutionService::from_lowered_fragments(
            [
                consumer.lexical().clone(),
                provider_root.lexical().clone(),
                provider.lexical().clone(),
            ],
            [
                consumer.typed().clone(),
                provider_root.typed().clone(),
                provider.typed().clone(),
            ],
        );
        let mut expected = Vec::new();
        visit_selected_root_import_half_pages(
        &SelectedContextIdentities::new(),
        &brokk_bifrost_analysis::analyzer::resolution::fact_lowering::fixture_names::FixtureRootImportAnchors,
        &preload,
        Some(&every_mount),
        &cancellation,
        &mut FactPageVisitor::new(&mut |page| {
            expected.extend_from_slice(page);
            Ok(true)
        }),
    )
    .expect("preloaded Rust root import inventory");
        visit_selected_root_export_half_pages(
        &SelectedContextIdentities::new(),
        &brokk_bifrost_analysis::analyzer::resolution::fact_lowering::fixture_names::FixtureRootImportAnchors,
        &preload,
        Some(&every_mount),
        &cancellation,
        &mut FactPageVisitor::new(&mut |page| {
            expected.extend_from_slice(page);
            Ok(true)
        }),
    )
    .expect("preloaded Rust root export inventory");

        actual.sort_unstable();
        expected.sort_unstable();
        assert!(!actual.is_empty());
        assert_eq!(actual, expected);
    }

    pub(crate) fn only_rust_point_answer<T>(
        mut answers: Vec<SelectedRustReferenceAnswer<T>>,
    ) -> SelectedRustReferenceAnswer<T> {
        assert_eq!(
            answers.len(),
            1,
            "this fixture names one semantic reference"
        );
        answers.pop().expect("one semantic reference")
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn active_macro_capsules(
        operation: &SelectedResolutionOperation<'_, '_>,
    ) -> Vec<(u32, u32)> {
        operation.ready.inventory.connection()
        .prepare("SELECT p.host_ordinal,a.invocation FROM temp.selected_resolution_stage_producers p JOIN temp.selected_resolution_admissions a USING(admission_id) WHERE a.input_kind=1 ORDER BY p.host_ordinal,a.invocation")
        .unwrap().query_map([], |row| Ok((row.get(0)?,row.get(1)?))).unwrap()
        .collect::<rusqlite::Result<Vec<_>>>().unwrap()
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn actual_macro_frontier_closures_preserve_unrelated_gap_reasons() {
        pub(crate) fn definition_source(index: usize) -> String {
            if index == 0 {
                "macro_rules! unmatched { (yes) => {} }\nmacro_rules! empty { ($value:expr) => {} }\n"
                .to_owned()
            } else {
                default_scale_source(index)
            }
        }
        // Expression invocations retain the closable argument frontier. Item
        // invocations now carry separate additive generated-surface obligations
        // (#5375), which are not argument guesses for these APIs to close.
        for (closed_name, source) in [
            (
                "unmatched",
                "#[macro_use] mod scale_0000;\nfn caller() { unmatched!(no); unknown!(Missing); }\n",
            ),
            (
                "empty",
                "#[macro_use] mod scale_0000;\nfn caller() { empty!(7); unknown!(Missing); }\n",
            ),
            (
                "include",
                "include!(\"scale_0000.rs\");\nfn caller() { unknown!(Missing); }\n",
            ),
        ] {
            let mut fixture = RustRootResolutionOperationFixture::new_with_scale_sources(
                4,
                0,
                "",
                definition_source,
            );
            fixture.replace_persisted_consumer_source(source);
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            assert!(
                operation
                    .ensure_selected_rust_inputs(&cancellation)
                    .unwrap()
            );
            let host = operation
                .ready
                .inventory
                .mount_record_for_path("rust", RUST_ROOT_CONSUMER_PATH)
                .unwrap()
                .unwrap();
            let inputs =
                brokk_bifrost_rust_analysis::analyzer::rust::source_storage::read_rust_macro_input_rows(
                    operation.ready.inventory.connection(),
                    host.blob_id(),
                    &|| true,
                )
                .unwrap()
                .unwrap();
            let lexical = operation.ready.lexical_source();
            let mut expected = BTreeMap::new();
            for input in inputs {
                let (start,name): (usize,String) = operation.ready.inventory.connection().query_row(
                "SELECT start_byte,macro_name FROM source_rust_macro_invocations WHERE blob_id=?1 AND occurrence_id=?2",
                params![host.blob_id(),input.invocation.get()],|row|Ok((row.get(0)?,row.get(1)?))).unwrap();
                if name != closed_name && name != "unknown" {
                    continue;
                }
                let (site, _) = input
                    .native_frontier
                    .expect("real invocation has a structured native gap");
                let reasons = lexical
                    .unsupported_gap_reasons(host.ordinal(), site, &cancellation)
                    .unwrap()
                    .unwrap();
                assert!(
                    !reasons.is_empty(),
                    "{name} must have actual native gap evidence"
                );
                expected.insert(
                    name.clone(),
                    ResolutionCompletion::incomplete(
                        reasons
                            .into_iter()
                            .map(ResolutionIncompleteReason::UnsupportedSemantic),
                    ),
                );
                if name == "unmatched" {
                    assert_eq!(
                        operation
                            .match_selected_textual_macro(
                                Path::new(RUST_ROOT_CONSUMER_PATH),
                                start,
                                input.tree.start_byte,
                                &name,
                                &cancellation
                            )
                            .unwrap(),
                        Some(Err(
                            brokk_bifrost_rust::macro_matcher::MacroMatchError::NoArmMatched
                        ))
                    );
                } else if name == "empty" {
                    let Some(Ok(arm)) = operation
                        .match_selected_textual_macro(
                            Path::new(RUST_ROOT_CONSUMER_PATH),
                            start,
                            input.tree.start_byte,
                            &name,
                            &cancellation,
                        )
                        .unwrap()
                    else {
                        panic!("actual structured empty arm matches");
                    };
                    let facts = brokk_bifrost_rust::macro_matcher::lower_selected_macro_input(
                        &input.tree,
                        &arm,
                        brokk_bifrost_rust::macro_matcher::RustMacroItemContainer::Lexical,
                    );
                    assert!(
                        facts.identifiers.is_empty()
                            && facts.gaps.is_empty()
                            && facts.reference_enumeration_gaps.is_empty()
                    );
                    let artifact = brokk_bifrost_analysis::analyzer::resolution::lower_resolution_facts_for_selection(
                    host.fragment_id(),
                    &operation.ready.shared_names(),
                    Language::Rust,
                    &facts,
                );
                    eprintln!("literal input complete lowered artifact census: {artifact:#?}");
                } else if name == "include" {
                    let included: String = operation
                        .ready
                        .inventory
                        .connection()
                        .query_row(
                            rust_crate_context::MACRO_INCLUDE_STARTS,
                            [RUST_ROOT_CONSUMER_PATH],
                            |row| row.get(1),
                        )
                        .expect("actual selected include edge is placed");
                    assert_eq!(included, "app/src/scale_0000.rs");
                }
            }
            assert_eq!(
                expected.len(),
                2,
                "both real invocations have exact evidence: {expected:?}"
            );
            assert!(matches!(
                operation
                    .prepare_selected_macro_frontiers(
                        Path::new(RUST_ROOT_CONSUMER_PATH),
                        &cancellation
                    )
                    .unwrap(),
                SelectedResolutionStageOutcome::Ready
            ));
            assert_eq!(
                active_macro_capsules(&operation).len(),
                usize::from(closed_name == "empty"),
                "matched literal input preserves normal capsule publication; no-arm/include use source closure"
            );
            assert_eq!(
                lexical
                    .close_completion(&expected[closed_name], &cancellation)
                    .unwrap()
                    .unwrap(),
                ResolutionCompletion::Complete,
                "{closed_name} closes its exact frontier"
            );
            assert_eq!(
                lexical
                    .close_completion(&expected["unknown"], &cancellation)
                    .unwrap()
                    .unwrap(),
                expected["unknown"],
                "unresolved invocation evidence remains unchanged"
            );
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn generated_head_pair_preserves_actual_ordinary_definition_authority() {
        let fixture = RustRootResolutionOperationFixture::new();
        let live = CancellationToken::new();
        let operation = fixture.open_ready(&live);
        let host = operation
            .ready
            .inventory
            .mount_record_for_path("rust", RUST_ROOT_CONSUMER_PATH)
            .unwrap()
            .unwrap();
        let connection = operation.ready.inventory.connection();
        let semantic = |role: &str| {
            let key: u32 = connection.query_row("SELECT site.semantic_key FROM resolution_semantic_sites site JOIN resolution_semantic_catalog catalog ON catalog.blob_id=site.blob_id AND catalog.local_key=site.semantic_key WHERE site.blob_id=?1 AND site.semantic_role=?2 AND catalog.shared_identity IS NULL ORDER BY site.semantic_key LIMIT 1",params![host.blob_id(),role],|row|row.get(0)).unwrap();
            SemanticId::local(host.ordinal().get(), key)
        };
        let reference = semantic("reference");
        let definition = semantic("definition");
        let source = operation.ready.lexical_source();
        let seeds = source
            .lookup_reference_seeds(&[ResolutionQuery::new(reference)], &live)
            .unwrap();
        let reference_node = seeds.rows()[0].seed().unwrap().node();
        let definition_node = source
            .lookup_definition_node(definition, &live)
            .unwrap()
            .unwrap();
        let before = source
            .classify_endpoint_nodes(&[definition_node], &live)
            .unwrap();
        let stage =
            brokk_bifrost_store::analyzer::store::resolution_stage::SelectedResolutionStage::new(
                &operation.ready.inventory,
            );
        assert_eq!(
            stage
                .admit_macro_head_pair(
                    &host,
                    reference,
                    reference_node,
                    &host,
                    definition,
                    definition_node,
                    operation
                        .ready
                        .identity_content_digest(reference.into(), &live)
                        .unwrap(),
                    operation
                        .ready
                        .identity_content_digest(definition.into(), &live)
                        .unwrap(),
                    &live,
                )
                .unwrap(),
            Some(())
        );
        assert_eq!(
            source.lookup_definition_node(definition, &live).unwrap(),
            Some(definition_node)
        );
        assert_eq!(
            source
                .classify_endpoint_nodes(&[definition_node], &live)
                .unwrap(),
            before
        );
    }

    #[test]
    pub(crate) fn rust_macro_frontiers_only_prepare_the_demanded_file() {
        let mut fixture = RustRootResolutionOperationFixture::new_with_scale_sources(
            4,
            0,
            "",
            macro_definition_scale_source,
        );
        fixture.replace_persisted_consumer_source(RUST_MACRO_CONSUMER_SOURCE);
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        assert!(matches!(
        operation
            .prepare_selected_macro_frontiers(Path::new(RUST_ROOT_PROVIDER_PATH), &cancellation,)
            .unwrap(),
        SelectedResolutionStageOutcome::Ready
    ));
        assert!(
            !operation
                .ready
                .macro_overlay
                .borrow()
                .prepared_files
                .contains(&brokk_bifrost_core::path_utils::normalize_pattern(
                    RUST_ROOT_PROVIDER_PATH
                )),
            "the provider path has no prepared macro overlay"
        );
        assert!(operation.ready.prepared_macro_files.borrow().is_empty());
        assert!(matches!(
        operation
            .prepare_selected_macro_frontiers(Path::new(RUST_ROOT_CONSUMER_PATH), &cancellation,)
            .unwrap(),
        SelectedResolutionStageOutcome::Ready
    ));
        let consumer = operation
            .mounts()
            .unwrap()
            .iter()
            .find(|mount| mount.persisted_relative_path() == RUST_ROOT_CONSUMER_PATH)
            .unwrap()
            .fragment();
        assert!(
            operation
                .ready
                .macro_overlay
                .borrow()
                .prepared_files
                .contains(&brokk_bifrost_core::path_utils::normalize_pattern(
                    RUST_ROOT_CONSUMER_PATH
                )),
            "demanded caller path was prepared"
        );
        let admitted = active_macro_capsules(&operation);
        assert!(
            !admitted.is_empty(),
            "the demanded input has an active capsule"
        );
        assert!(admitted.iter().all(|(host, _)| *host == consumer.ordinal()));
        assert_eq!(
            *operation.ready.prepared_macro_files.borrow(),
            [PathBuf::from(RUST_ROOT_CONSUMER_PATH)]
                .into_iter()
                .collect::<HashSet<_>>()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4457: expression-fragment reparsing split one canonical 0.0 token into two tuple selectors"
    )]
    pub(crate) fn selected_macro_tuple_index_chain_publishes_only_canonical_host_references() {
        pub(crate) fn scale_source(index: usize) -> String {
            if index == 0 {
                "macro_rules! checked_as { ($value:expr, $target:ty) => { $value }; }\n".to_owned()
            } else {
                default_scale_source(index)
            }
        }

        let mut fixture =
            RustRootResolutionOperationFixture::new_with_scale_sources(4, 0, "", scale_source);
        fixture.replace_persisted_consumer_source(
            "#[macro_use]\nmod scale_0000;\n\
         pub struct Pair(pub ((u8,),));\n\
         pub fn caller(pair: Pair) { let _value = checked_as!(pair.0.0, u8); }\n",
        );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        assert!(matches!(
            operation
                .prepare_selected_macro_frontiers(Path::new(RUST_ROOT_CONSUMER_PATH), &cancellation)
                .unwrap(),
            SelectedResolutionStageOutcome::Ready
        ));
        assert_eq!(
            active_macro_capsules(&operation).len(),
            1,
            "the expression capsule keeps its internal positional-field lookups"
        );
    }

    pub(crate) const RUST_FIELD_OWNER_SOURCE: &str = concat!(
        "pub struct Config {\n",
        "    pub font: FontConfig,\n",
        "}\n",
        "pub struct FontConfig {\n",
        "    pub mono_family: String,\n",
        "}\n",
    );

    /// The receiver type is written as a bare module prefix, so the route needs
    /// the name the prefix is spelled with.
    pub(crate) const RUST_FIELD_CALLER_BARE_PREFIX: &str = concat!(
        "pub fn mono_family(cfg: &scale_0000::Config) -> String {\n",
        "    cfg.font.mono_family.clone()\n",
        "}\n",
    );

    /// The same access with a `crate`-anchored receiver type, which needs no
    /// prefix name. It is the control for the bare-prefix case.
    pub(crate) const RUST_FIELD_CALLER_CRATE_ANCHORED: &str = concat!(
        "pub fn mono_family(cfg: &crate::scale_0000::Config) -> String {\n",
        "    cfg.font.mono_family.clone()\n",
        "}\n",
    );

    pub(crate) fn field_owner_scale_source(index: usize) -> String {
        if index == 0 {
            RUST_FIELD_OWNER_SOURCE.to_owned()
        } else {
            default_scale_source(index)
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct RustFieldPointAnswer {
        definitions: Vec<String>,
        completion: String,
    }

    /// One answer's completion, named so that two selections' answers compare.
    ///
    /// A local reason is its mount's ordinal and the position it occupies in that
    /// mount's catalog. The ordinal is the selection's own -- a selection that
    /// mounts a replacement gives the same blob a different one -- so a rendering
    /// that carries it says two identical answers differ. The blob is what the
    /// two selections agree on, so a local reason is named by its mount's
    /// persisted path and its catalog position, and every other reason by itself.
    pub(crate) fn describe_completion(
        mount_paths: &[(u32, String)],
        completion: &ResolutionCompletion,
    ) -> String {
        let path_of = |semantic: SemanticId| {
            let ordinal = semantic.ordinal()?;
            mount_paths
                .iter()
                .find(|(mount, _)| *mount == ordinal)
                .map(|(_, path)| path.clone())
        };
        match completion {
            ResolutionCompletion::Complete => "complete".to_owned(),
            ResolutionCompletion::Incomplete(reasons) => reasons
                .iter()
                .map(|reason| match reason {
                    ResolutionIncompleteReason::UnsupportedSemantic(semantic) => {
                        match (path_of(*semantic), semantic.local_key()) {
                            (Some(path), Some(key)) => {
                                format!("UnsupportedSemantic({path}#{key})")
                            }
                            _ => format!("{reason:?}"),
                        }
                    }
                    _ => format!("{reason:?}"),
                })
                .collect::<Vec<_>>()
                .join(", "),
        }
    }

    /// Resolve one field reference in `reference_path` with every path in
    /// `replaced` published and mounted as a replacement of its own byte-identical
    /// disk content.
    pub(crate) fn rust_field_point_answer(
        fixture: &RustRootResolutionOperationFixture,
        replaced: &[&str],
        reference_path: &str,
        field: &str,
        cancellation: &CancellationToken,
    ) -> RustFieldPointAnswer {
        let read = |path: &str| {
            String::from_utf8(
                brokk_bifrost_core::contained_read::read(
                    fixture._project_root.path(),
                    std::path::Path::new(path),
                )
                .unwrap(),
            )
            .expect("selected Rust fixture source is UTF-8")
        };
        let states = replaced
            .iter()
            .map(|path| {
                let source = read(path);
                let (state, _) = parsed_operation_source_state(
                    fixture._project_root.path(),
                    path,
                    &source,
                    &RustAdapter::for_tests(),
                );
                ((*path).to_owned(), source, state)
            })
            .collect::<Vec<_>>();
        let masks = replaced
            .iter()
            .map(|path| SelectedResolutionOverlayMask::replacement("rust", *path))
            .collect::<Vec<_>>();
        let content_mounts = states
            .iter()
            .map(|(path, source, state)| {
                fixture
                    .publish_content(path, source, state, cancellation)
                    .with_counterfactual_base_content_digest(
                        brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(
                            source.as_bytes(),
                        ),
                    )
            })
            .collect::<Vec<_>>();
        let reference_source = read(reference_path);
        let (_, reference_facts) = parsed_operation_source_state(
            fixture._project_root.path(),
            reference_path,
            &reference_source,
            &RustAdapter::for_tests(),
        );
        let site = site_for_identifier(
            &reference_facts,
            field,
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let range = reference_facts
            .sites
            .iter()
            .find(|candidate| candidate.id == site)
            .expect("selected Rust field reference range");
        let operation = fixture.open_content_selected(&masks, content_mounts, cancellation);
        // Captured before the operation is consumed: a local reason names its
        // mount by ordinal and this selection's ordinals are its own.
        let mount_paths = operation
            .mounts()
            .unwrap()
            .iter()
            .map(|mount| {
                (
                    mount.ordinal().get(),
                    mount.persisted_relative_path().to_owned(),
                )
            })
            .collect::<Vec<_>>();
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), cancellation)
            .expect("build selected Rust field point context")
        else {
            panic!("an uncancelled field point context must be ready")
        };
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(answers)) =
            operation
                .resolve_rust_reference(
                    *context,
                    &SelectedSemanticLocator::for_reference_range(
                        "rust",
                        reference_path,
                        range.start_byte,
                        range.end_byte,
                    ),
                    cancellation,
                    &mut SelectedResolutionContextMetrics,
                )
                .expect("resolve the selected Rust field reference")
        else {
            panic!("a positioned field reference must publish one native answer")
        };
        let answer = only_rust_point_answer(answers);
        RustFieldPointAnswer {
            definitions: answer
                .definitions
                .iter()
                .map(|unit| unit.fq_name())
                .collect(),
            completion: describe_completion(&mount_paths, answer.resolution.completion()),
        }
    }

    /// An open document lowered as a transient mount answers a field access
    /// exactly as the same bytes on disk answer it.
    ///
    /// The discriminator is the bare route prefix. A replacement has no persisted
    /// interior, so the persisted lexical source could not name any of its
    /// references; every bare prefix in an open buffer was therefore unnamed and
    /// never reached its crate row, and `cfg.font` resolved to nothing that the
    /// same bytes on disk resolved exactly. The `crate`-anchored spelling needs no
    /// prefix name and is the control: it answered correctly on both sides before
    /// the fix and must keep doing so.
    #[test]
    pub(crate) fn selected_rust_dirty_buffer_answers_a_field_as_the_persisted_file_does() {
        let cancellation = CancellationToken::default();
        for (spelling, caller) in [
            ("bare prefix", RUST_FIELD_CALLER_BARE_PREFIX),
            ("crate anchored", RUST_FIELD_CALLER_CRATE_ANCHORED),
        ] {
            let fixture = RustRootResolutionOperationFixture::new_with_scale_sources(
                4,
                0,
                caller,
                field_owner_scale_source,
            );
            let persisted = rust_field_point_answer(
                &fixture,
                &[],
                RUST_ROOT_CONSUMER_PATH,
                "font",
                &cancellation,
            );
            assert_eq!(
                persisted.definitions,
                ["app.scale_0000.Config.font"],
                "{spelling}: the persisted file resolves the field: {persisted:#?}"
            );
            let dirty = rust_field_point_answer(
                &fixture,
                &[RUST_ROOT_CONSUMER_PATH],
                RUST_ROOT_CONSUMER_PATH,
                "font",
                &cancellation,
            );
            assert_eq!(
                persisted, dirty,
                "{spelling}: a byte-identical replacement must answer as its persisted file does"
            );
            // The second hop, `cfg.font.mono_family`. Its receiver type is
            // `FontConfig`, the declared type of a field in the persisted owner
            // file, so no part of it is the open buffer's. Whatever the route
            // answers, the replacement must answer the same: this is what says
            // `issue_693_profile`'s remaining hover failure is not a transient
            // mount's blindness.
            let persisted_second = rust_field_point_answer(
                &fixture,
                &[],
                RUST_ROOT_CONSUMER_PATH,
                "mono_family",
                &cancellation,
            );
            let dirty_second = rust_field_point_answer(
                &fixture,
                &[RUST_ROOT_CONSUMER_PATH],
                RUST_ROOT_CONSUMER_PATH,
                "mono_family",
                &cancellation,
            );
            assert_eq!(
                persisted_second, dirty_second,
                "{spelling}: the second field hop must answer alike on both sides"
            );
        }
    }

    pub(crate) const RUST_MACRO_DEFINITION_SOURCE: &str = concat!(
        "macro_rules! dispatch {\n",
        "    ($($path:ident)::* ($dt:expr) ($($args:expr),*)) => {{\n",
        "        match $dt {\n",
        "            0 => $($path)::*::<i8>($($args),*),\n",
        "            _ => $($path)::*::<i16>($($args),*),\n",
        "        }\n",
        "    }};\n",
        "}\n",
    );

    /// Lane IV's fixture shape: the macro is declared in one file and invoked in
    /// expression position in another, with the invocation's arguments naming
    /// declarations of the invoking file.
    pub(crate) const RUST_MACRO_CONSUMER_SOURCE: &str = concat!(
        "#[macro_use]\n",
        "mod scale_0000;\n",
        "pub struct Tensor;\n",
        "impl Tensor {\n",
        "    pub fn datum_type(&self) -> u8 { 0 }\n",
        "}\n",
        "pub fn permute<T>(_dt: u8, _t: &Tensor) {}\n",
        "pub fn caller(t: &Tensor) {\n",
        "    let _x = dispatch!(permute(t.datum_type())(t));\n",
        "}\n",
    );

    pub(crate) fn macro_definition_scale_source(index: usize) -> String {
        if index == 0 {
            RUST_MACRO_DEFINITION_SOURCE.to_owned()
        } else {
            default_scale_source(index)
        }
    }

    /// Resolve `permute` inside the macro invocation, with `replacement` mounted
    /// as published counterfactual content of the consumer when it is `Some`.
    pub(crate) fn rust_macro_point_answer(
        fixture: &RustRootResolutionOperationFixture,
        replacement: Option<&str>,
        cancellation: &CancellationToken,
    ) -> RustFieldPointAnswer {
        let disk = String::from_utf8(
            brokk_bifrost_core::contained_read::read(
                fixture._project_root.path(),
                std::path::Path::new(RUST_ROOT_CONSUMER_PATH),
            )
            .unwrap(),
        )
        .expect("macro consumer source is UTF-8");
        let source = replacement.unwrap_or(&disk);
        let (state, facts) = parsed_operation_source_state(
            fixture._project_root.path(),
            RUST_ROOT_CONSUMER_PATH,
            source,
            &RustAdapter::for_tests(),
        );
        let masks = replacement
            .map(|_| {
                vec![SelectedResolutionOverlayMask::replacement(
                    "rust",
                    RUST_ROOT_CONSUMER_PATH,
                )]
            })
            .unwrap_or_default();
        let replacements = replacement
            .map(|source| {
                vec![fixture.publish_counterfactual_content(
                    RUST_ROOT_CONSUMER_PATH,
                    source,
                    &state,
                    cancellation,
                )]
            })
            .unwrap_or_default();
        let site = site_for_identifier(
            &facts,
            "permute",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let range = facts
            .sites
            .iter()
            .find(|candidate| candidate.id == site)
            .expect("macro argument reference range");
        let operation = fixture.open_content_selected(&masks, replacements, cancellation);
        // Captured before the operation is consumed: a local reason names its
        // mount by ordinal and this selection's ordinals are its own.
        let mount_paths = operation
            .mounts()
            .unwrap()
            .iter()
            .map(|mount| {
                (
                    mount.ordinal().get(),
                    mount.persisted_relative_path().to_owned(),
                )
            })
            .collect::<Vec<_>>();
        let SelectedRustFileContextOutcome::Ready { context, .. } = operation
            .rust_test_crate_context(fixture.profile.clone(), cancellation)
            .expect("build the macro point context")
        else {
            panic!("an uncancelled macro point context must be ready")
        };
        match operation
            .resolve_rust_reference(
                *context,
                &SelectedSemanticLocator::for_reference_range(
                    "rust",
                    RUST_ROOT_CONSUMER_PATH,
                    range.start_byte,
                    range.end_byte,
                ),
                cancellation,
                &mut SelectedResolutionContextMetrics,
            )
            .expect("resolve the macro argument reference")
        {
            SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                answers,
            )) => {
                let answer = only_rust_point_answer(answers);
                RustFieldPointAnswer {
                    definitions: answer
                        .definitions
                        .iter()
                        .map(|unit| unit.fq_name())
                        .collect(),
                    completion: describe_completion(&mount_paths, answer.resolution.completion()),
                }
            }
            _ => RustFieldPointAnswer {
                definitions: Vec::new(),
                completion: "not located".to_owned(),
            },
        }
    }

    #[hardwon(
        "#11281+#5658: macro readers hydrated unused fact families and file-wide token inputs"
    )]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn selected_macro_source_rows_preserve_invocation_snapshots() {
        let mut fixture = RustRootResolutionOperationFixture::new_with_scale_sources(
            4,
            0,
            "",
            macro_definition_scale_source,
        );
        fixture.replace_persisted_consumer_source(
            r#"
#[macro_use] mod scale_0000;
pub fn caller(t: &Tensor) {
    let _first = dispatch!(permute(t.datum_type())(t));
    let _second = dispatch!(permute(t.datum_type())(t));
}
#[cfg(any())]
pub fn inactive() { unknown!({ nested(tokens) }); }
"#,
        );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        let mount = operation
            .rust_macro_capsule(&selected_path_key(Path::new(RUST_ROOT_CONSUMER_PATH)))
            .unwrap()
            .unwrap();
        let connection = operation.ready.inventory.connection();
        let reader = mount.macro_rows().unwrap();
        let inputs = reader
            .input_rows(connection, mount.blob_id(), &|| true)
            .unwrap()
            .unwrap();
        assert!(inputs.len() >= 2, "{inputs:?}");
        assert_eq!(
            reader.has_inputs(connection, mount.blob_id()).unwrap(),
            !inputs.is_empty()
        );
        assert!(!reader.has_inputs(connection, i64::MAX).unwrap());
        for input in &inputs {
            let selected = reader
                .invocation_input_rows(connection, mount.blob_id(), input.tree.start_byte, &|| true)
                .unwrap()
                .unwrap();
            assert_eq!(selected.as_slice(), std::slice::from_ref(input));
            assert!(
                reader
                    .invocation_input_rows(
                        connection,
                        mount.blob_id(),
                        input.tree.start_byte,
                        &|| { false }
                    )
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            reader
                .invocation_input_rows(connection, mount.blob_id(), usize::MAX / 2, &|| true)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        // #11281: the module walk retains exactly its route/include inputs,
        // while the full reader keeps the identifier and import families.
        struct WalkReads(std::sync::Mutex<Vec<String>>);
        impl brokk_bifrost_core::attribution::StatementObserver for WalkReads {
            fn statement(&self, sql: &str) {
                self.0.lock().unwrap().push(sql.to_owned());
            }
        }
        let full = operation
            .selected_rust_usage_facts(Path::new(RUST_ROOT_CONSUMER_PATH), &cancellation)
            .unwrap()
            .unwrap();
        assert!(!full.identifier_occurrences.is_empty());
        let walk_reads = std::sync::Arc::new(WalkReads(std::sync::Mutex::new(Vec::new())));
        let narrow = {
            let _observe = brokk_bifrost_core::attribution::observe_statements(walk_reads.clone());
            operation
                .selected_rust_module_walk_facts_for_test(
                    Path::new(RUST_ROOT_CONSUMER_PATH),
                    &cancellation,
                )
                .unwrap()
                .unwrap()
        };
        assert_eq!(narrow.module_routes, full.module_routes);
        assert_eq!(narrow.include_edges, full.include_edges);
        let sql = walk_reads.0.lock().unwrap();
        assert!(
            sql.iter().any(|s| s.contains("rust_published_fact_blobs")),
            "publication validation: {sql:?}"
        );
        assert!(
            !sql.iter().any(|s| s.contains("rust_identifier_occurrences")
                || s.contains("source_rust_exports")
                || s.contains("source_rust_import_targets")),
            "unused families: {sql:?}"
        );
    }

    #[hardwon("#11281+#4501: macro consumers repeated token and occurrence arena reads")]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn selected_macro_overlay_scans_occurrence_arena_once_for_many_inputs() {
        let mut fixture = RustRootResolutionOperationFixture::new_with_scale_sources(
            4,
            0,
            "",
            macro_definition_scale_source,
        );
        fixture.replace_persisted_consumer_source(
            r#"
#[macro_use]
mod scale_0000;
pub struct Tensor;
impl Tensor {
    pub fn datum_type(&self) -> u8 { 0 }
}
pub fn permute<T>(_dt: u8, _t: &Tensor) {}
pub fn caller(t: &Tensor) {
    let _first = dispatch!(permute(t.datum_type())(t));
    let _second = dispatch!(permute(t.datum_type())(t));
}
"#,
        );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        let host = operation
            .ready
            .inventory
            .mount_record_for_path("rust", RUST_ROOT_CONSUMER_PATH)
            .unwrap()
            .unwrap();
        let input_count: usize = operation
            .ready
            .inventory
            .connection()
            .query_row(
                "SELECT count(*) FROM source_rust_macro_inputs WHERE blob_id=?1",
                [host.blob_id()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            input_count >= 2,
            "expected multiple macro inputs: {input_count}"
        );

        // #11281: overlay and frontier consumers must share the same decoded
        // immutable input rows without skipping either consumer's work.
        struct TokenReads(std::sync::atomic::AtomicUsize);
        impl brokk_bifrost_core::attribution::StatementObserver for TokenReads {
            fn statement(&self, sql: &str) {
                if sql.contains("FROM source_rust_macro_input_tokens WHERE blob_id = ?1 ORDER BY") {
                    self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        let token_reads = std::sync::Arc::new(TokenReads(std::sync::atomic::AtomicUsize::new(0)));
        let _observe = brokk_bifrost_core::attribution::observe_statements(token_reads.clone());
        brokk_bifrost_store::analyzer::store::resolution_operation::reset_selected_macro_occurrence_line_query_count_for_test();
        assert!(matches!(
            operation
                .prepare_selected_macro_frontiers(Path::new(RUST_ROOT_CONSUMER_PATH), &cancellation)
                .unwrap(),
            SelectedResolutionStageOutcome::Ready
        ));
        assert_eq!(
        brokk_bifrost_store::analyzer::store::resolution_operation::selected_macro_occurrence_line_query_count_for_test(),
        1,
        "one JSONB arena scan supplies every selected macro input line"
    );
        assert!(matches!(
            operation
                .prepare_selected_macro_frontiers(Path::new(RUST_ROOT_CONSUMER_PATH), &cancellation)
                .unwrap(),
            SelectedResolutionStageOutcome::Ready
        ));
        assert_eq!(
        brokk_bifrost_store::analyzer::store::resolution_operation::selected_macro_occurrence_line_query_count_for_test(),
        1,
        "a repeated same-file request reuses the prepared overlay"
    );
        assert_eq!(
            token_reads.0.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "overlay and frontier share one file-wide token load in the operation"
        );
    }

    #[hardwon("#4501: identical macro include plans were rebuilt across caller operations")]
    #[test]
    pub(crate) fn selected_macro_include_overlay_reuses_plan_across_operations() {
        let mut fixture = RustRootResolutionOperationFixture::new_with_scale_sources(
            4,
            0,
            "",
            macro_definition_scale_source,
        );
        fixture.replace_persisted_consumer_source(RUST_MACRO_CONSUMER_SOURCE);
        let cancellation = CancellationToken::new();
        let cache = &fixture.store.cache_budget;
        let initial_hits = cache.hit_count_for_test();
        let initial_inserts = cache.insert_count_for_test();

        let prepare = || {
            let operation = fixture.open_ready(&cancellation);
            assert!(matches!(
                operation
                    .prepare_selected_macro_frontiers(
                        Path::new(RUST_ROOT_CONSUMER_PATH),
                        &cancellation
                    )
                    .unwrap(),
                SelectedResolutionStageOutcome::Ready
            ));
            active_macro_capsules(&operation)
        };

        let first = prepare();
        assert!(
            !first.is_empty(),
            "the first operation publishes macro capsules"
        );
        assert_eq!(cache.insert_count_for_test(), initial_inserts + 1);
        let second = prepare();
        assert_eq!(second, first, "each request stages the same macro overlay");
        assert_eq!(cache.hit_count_for_test(), initial_hits + 1);
        assert_eq!(
            cache.insert_count_for_test(),
            initial_inserts + 1,
            "the repeated operation reuses the prepared include plan"
        );
        eprintln!("STORE_CACHE_WEIGHTS {:?}", cache.region_stats());
    }

    /// A byte-identical replacement uses the persisted macro capsule; an edited
    /// one does not.
    ///
    /// The capsule -- the parsed macro definitions, invocations and inputs a blob
    /// publishes -- is a pure function of the blob's bytes, so a replacement whose
    /// content OID equals the persisted blob's may use it and answers exactly as
    /// the file on disk does. An edited replacement's bytes are different bytes:
    /// it keeps skipping the capsule, so the invocation's gap stays open. The
    /// third assertion is what stops this pin going vacuous if the capsule ever
    /// stops mattering here.
    /// A crate stage's macro overlay is dropped with the stage, registrations and
    /// all, and the next stage builds its own.
    ///
    /// This is the mechanism behind the `OnceLock` removal. The overlay used to be
    /// prepared once per operation, so only the first crate stage with a macro host
    /// ever got capsules (lane MD, lane MW); dropping it per stage without dropping
    /// what it registered is what failed tract's warm `usage_graph` after 17 crate
    /// stages with "cannot classify unknown preloaded endpoint" (lane MW), because
    /// only the overlay's own service can answer for those identities.
    ///
    /// The property is both halves at once: after the drop the operation's
    /// identity inventory holds exactly what it held before the overlay existed,
    /// and a second preparation builds the same overlay again rather than finding
    /// the slot taken.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn a_crate_stage_s_macro_overlay_is_dropped_with_everything_it_registered() {
        let mut fixture = RustRootResolutionOperationFixture::new_with_scale_sources(
            4,
            0,
            "",
            macro_definition_scale_source,
        );
        fixture.replace_persisted_consumer_source(RUST_MACRO_CONSUMER_SOURCE);
        let cancellation = CancellationToken::default();
        let operation = fixture.open_ready(&cancellation);
        let connection = operation.ready.inventory.connection();
        let active_rows = || {
            connection.query_row(
        "SELECT (SELECT count(*) FROM temp.selected_resolution_stage_producers),(SELECT count(*) FROM temp.selected_resolution_stage_nodes),(SELECT count(*) FROM temp.selected_resolution_stage_paths),(SELECT count(*) FROM temp.selected_resolution_stage_semantic_coordinates),(SELECT count(*) FROM temp.selected_resolution_stage_node_coordinates),(SELECT count(*) FROM temp.selected_resolution_stage_path_coordinates),(SELECT count(*) FROM temp.selected_resolution_stage_variable_coordinates),(SELECT count(*) FROM temp.selected_resolution_stage_closed_reasons)", [],
        |row| Ok([row.get::<_,i64>(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?,row.get(7)?])).unwrap()
        };
        let counters = || {
            connection.prepare("SELECT host_ordinal,domain,next_key FROM temp.selected_resolution_stage_allocation_counters ORDER BY host_ordinal,domain").unwrap()
        .query_map([],|row| Ok((row.get::<_,u32>(0)?,row.get::<_,i64>(1)?,row.get::<_,i64>(2)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        assert_eq!(active_rows(), [0; 8]);
        let prepare = || {
            assert!(matches!(
                operation
                    .prepare_selected_macro_frontiers(
                        Path::new(RUST_ROOT_CONSUMER_PATH),
                        &cancellation
                    )
                    .unwrap(),
                SelectedResolutionStageOutcome::Ready
            ));
            active_macro_capsules(&operation)
        };
        let first = prepare();
        assert!(!first.is_empty(), "the capsule is admitted");
        let populated = active_rows();
        assert!(
            populated[0] > 0 && populated[1] > 0 && populated[2] > 0 && populated[3] > 0,
            "actual producer facts and identity coordinates exist: {populated:?}"
        );
        let allocated = counters();
        assert!(!allocated.is_empty());
        let admitted: i64 = connection
            .query_row(
                "SELECT count(*) FROM temp.selected_resolution_admissions",
                [],
                |row| row.get(0),
            )
            .unwrap();
        operation.clear_selected_macro_overlay().unwrap();
        assert!(
            !operation
                .ready
                .macro_overlay
                .borrow()
                .prepared_files
                .contains(&brokk_bifrost_core::path_utils::normalize_pattern(
                    RUST_ROOT_CONSUMER_PATH
                )),
            "clearing the overlay removes the caller path from prepared coverage"
        );
        assert_eq!(
            active_rows(),
            [0; 8],
            "stage teardown removes facts and every producer-owned coordinate"
        );
        assert_eq!(
            counters(),
            allocated,
            "committed coordinate counters never rewind"
        );
        assert_eq!(
            connection
                .query_row(
                    "SELECT count(*) FROM temp.selected_resolution_admissions",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            admitted,
            "earlier-stage witnesses survive for final validation"
        );
        assert_eq!(
            prepare(),
            first,
            "the next stage republishes its own input facts"
        );
        let next = counters();
        for (host, domain, key) in allocated {
            assert!(
                next.iter()
                    .any(|&(h, d, k)| h == host && d == domain && k >= key),
                "republication preserves monotonic counters: {next:?}"
            );
        }
    }

    #[test]
    pub(crate) fn selected_rust_byte_identical_replacement_uses_the_persisted_macro_capsule() {
        let mut fixture = RustRootResolutionOperationFixture::new_with_scale_sources(
            4,
            0,
            "",
            macro_definition_scale_source,
        );
        fixture.replace_persisted_consumer_source(RUST_MACRO_CONSUMER_SOURCE);
        let cancellation = CancellationToken::default();

        let persisted = rust_macro_point_answer(&fixture, None, &cancellation);
        let identical =
            rust_macro_point_answer(&fixture, Some(RUST_MACRO_CONSUMER_SOURCE), &cancellation);
        let edited_source = format!("{RUST_MACRO_CONSUMER_SOURCE}// an unsaved edit\n");
        let edited = rust_macro_point_answer(&fixture, Some(&edited_source), &cancellation);

        assert_eq!(
            persisted, identical,
            "a byte-identical replacement must answer as its persisted file does:\n\
         persisted={persisted:#?}\nidentical={identical:#?}\nedited={edited:#?}"
        );
        // The edited replacement's answer used to differ here, and it differed in
        // one thing only: the eight bytes of mount identity every semantic id
        // carried. The three answers' reason recipes were identical on both
        // sides, which is why the pin below this one exists and says so in its
        // own words -- "two answers can agree for reasons that have nothing to do
        // with the capsule". A local id is its mount's ordinal and its catalog
        // position now and carries no content key, so the difference the
        // comparison was reading is not in an answer any more; the capsule
        // observation that replaced it is
        // `selected_rust_byte_identical_replacement_admits_the_persisted_macro_inputs`.
        //
        // The edited answer's two remaining reasons were the call's applicability
        // gaps, not a macro gap: `permute` declared no parameter rows and its call
        // wrote no argument rows. Both inventories are exact now, so an edit that
        // only appends a comment answers exactly as the persisted file does.
        assert_eq!(
            edited, persisted,
            "an edit outside the invocation answers as the persisted file does"
        );
    }

    /// The capsule itself: a byte-identical replacement admits the same macro
    /// inputs the persisted file does; an edited one binds its capsule to the
    /// edited content witness.
    ///
    /// This is the direct observation the point pin above cannot make. That pin
    /// compares two answers, and two answers can agree for reasons that have
    /// nothing to do with the capsule. Here the measurement is the capsule: for
    /// each of the three mountings, whether `rust_macro_capsule` answers for the
    /// consumer at all, and how many macro inputs the reference overlay admits
    /// once the frontiers are prepared.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn selected_rust_byte_identical_replacement_admits_the_persisted_macro_inputs() {
        let mut fixture = RustRootResolutionOperationFixture::new_with_scale_sources(
            4,
            0,
            "",
            macro_definition_scale_source,
        );
        fixture.replace_persisted_consumer_source(RUST_MACRO_CONSUMER_SOURCE);
        let cancellation = CancellationToken::default();
        let edited_source = format!("{RUST_MACRO_CONSUMER_SOURCE}// an unsaved edit\n");
        let measure = |replacement: Option<&str>| {
            let (state, _) = parsed_operation_source_state(
                fixture._project_root.path(),
                RUST_ROOT_CONSUMER_PATH,
                replacement.unwrap_or(RUST_MACRO_CONSUMER_SOURCE),
                &RustAdapter::for_tests(),
            );
            let masks = replacement
                .map(|_| {
                    vec![SelectedResolutionOverlayMask::replacement(
                        "rust",
                        RUST_ROOT_CONSUMER_PATH,
                    )]
                })
                .unwrap_or_default();
            let replacements = replacement
                .map(|source| {
                    vec![fixture.publish_counterfactual_content(
                        RUST_ROOT_CONSUMER_PATH,
                        source,
                        &state,
                        &cancellation,
                    )]
                })
                .unwrap_or_default();
            let operation = fixture.open_content_selected(&masks, replacements, &cancellation);
            let capsule = operation
                .rust_macro_capsule(RUST_ROOT_CONSUMER_PATH)
                .expect("query the consumer's macro capsule")
                .is_some();
            assert!(
                matches!(
                    operation
                        .prepare_selected_macro_frontiers(
                            Path::new(RUST_ROOT_CONSUMER_PATH),
                            &cancellation
                        )
                        .expect("prepare the consumer's macro frontiers"),
                    SelectedResolutionStageOutcome::Ready
                ),
                "an uncancelled frontier preparation completes"
            );
            let admitted = active_macro_capsules(&operation).len();
            let expected_host_oid = Oid::hash_object(
                ObjectType::Blob,
                replacement.unwrap_or(RUST_MACRO_CONSUMER_SOURCE).as_bytes(),
            )
            .unwrap();
            let host = operation
                .ready
                .inventory
                .mount_record_for_path("rust", RUST_ROOT_CONSUMER_PATH)
                .unwrap()
                .unwrap();
            assert_eq!(host.blob_oid(), expected_host_oid);
            let admitted_rows = operation.ready.inventory.connection().prepare(
            "SELECT a.host_content_oid,a.invocation,a.blob_oid FROM temp.selected_resolution_stage_producers p JOIN temp.selected_resolution_admissions a USING(admission_id) WHERE p.host_ordinal=?1 AND a.input_kind=1"
        ).unwrap().query_map([host.ordinal().get()], |row| Ok((row.get::<_, String>(0)?,row.get::<_,u32>(1)?,row.get::<_,String>(2)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            assert_eq!(admitted_rows.len(), 1);
            assert_eq!(admitted_rows[0].0, expected_host_oid.to_string());
            let host_invocation: bool = operation.ready.inventory.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM source_rust_macro_inputs WHERE blob_id=?1 AND invocation_occurrence_id=?2 AND native_gap_site IS NOT NULL)",
            params![host.blob_id(), admitted_rows[0].1], |row| row.get(0),
        ).unwrap();
            assert!(
                host_invocation,
                "admitted input belongs to the actual selected host"
            );
            ((capsule, admitted), admitted_rows[0].2.clone())
        };

        let persisted = measure(None);
        let identical = measure(Some(RUST_MACRO_CONSUMER_SOURCE));
        let edited = measure(Some(edited_source.as_str()));
        assert_eq!(persisted.0, (true, 1));
        assert_eq!(identical.0, (true, 1));
        assert_eq!(edited.0, (true, 1));
        assert_eq!(
            persisted.1, identical.1,
            "identical content reuses the exact capsule"
        );
        assert_ne!(
            persisted.1, edited.1,
            "edited host content requires a distinct authenticated capsule"
        );
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn macro_activation_closure_flags(
        operation: &SelectedResolutionOperation<'_, '_>,
    ) -> Vec<bool> {
        let host = operation
            .ready
            .inventory
            .mount_record_for_path("rust", RUST_ROOT_CONSUMER_PATH)
            .unwrap()
            .unwrap();
        let conn = operation.ready.inventory.connection();
        conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_stage_closed_reasons AS closed WHERE closed.semantic_key=(?2+gap.reason)) FROM resolution_gap_reasons AS gap JOIN source_rust_macro_inputs AS input ON input.blob_id=gap.blob_id AND input.native_gap_site=gap.site WHERE gap.blob_id=?1 AND gap.origin=?3 ORDER BY gap.reason").unwrap().query_map(params![host.blob_id(), i64::from(host.ordinal().get()) << 32, brokk_bifrost_store::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(brokk_bifrost_analysis::analyzer::resolution::LoweringGapOrigin::Extracted(brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnprovenActivation))], |row| row.get(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
    }

    #[test]
    #[hardwon(
        "#15863: extern_prelude_open std replacement let a generated println stay complete no_definition"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (selected resolution operation inventory test reads pinned rows)"
    )]
    fn open_extern_prelude_does_not_prove_a_std_macro_binding() {
        let source = "macro_rules! mk { () => { macro_rules! println { () => {} } } }\nmk!();\nfn f() { println!(\"x\"); }\n";
        let position = source.find("println!").unwrap();
        let mut answers = Vec::new();
        for open in [false, true] {
            let mut fixture = RustRootResolutionOperationFixture::new();
            fixture.replace_persisted_consumer_and_sources(source, &[]);
            let snapshot = sync_rust_operation_inputs_with_extern_open(
                &fixture.store,
                &fixture.workspace_id,
                fixture.generation,
                fixture._project_root.path(),
                &fixture.source_rows(),
                &fixture.selected_manifests,
                open,
            )
            .unwrap();
            fixture.snapshots.get_mut("rust").unwrap().revision = snapshot.revision;
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let (count, matching): (i64, i64) = operation.ready.inventory.connection().query_row(
                "SELECT count(*), sum(context.extern_prelude_open=?1) FROM temp.selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context ON context.summary_id=unit.summary_id",
                [open], |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            assert!(
                count > 0 && matching == count,
                "selected summaries must reflect the acquired extern state"
            );
            let answer = operation
                .select_textual_macro_definition(
                    Path::new(RUST_ROOT_CONSUMER_PATH),
                    position,
                    "println",
                    &cancellation,
                )
                .unwrap();
            answers.push(format!("{answer:?}"));
        }
        assert!(
            answers[0].contains("Missing { hazard_visible: false }"),
            "closed extern prelude keeps the prelude proof: {answers:?}"
        );
        assert!(
            answers[1].contains("Missing { hazard_visible: true }"),
            "an open extern prelude must leave the hazard unresolved: {answers:?}"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer SQL trace of the selected inventory connection"
    )]
    fn textual_macro_prelude_proof_is_shared_across_invocations() {
        let source = "macro_rules! mk { () => { macro_rules! other { () => {} } } }\nmk!();\nfn first() { println!(\"one\"); }\nfn second() { println!(\"two\"); }\n";
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_and_sources(source, &[]);
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let path = Path::new(RUST_ROOT_CONSUMER_PATH);
        let positions: Vec<_> = source.match_indices("println!").map(|(p, _)| p).collect();
        let mut proofs = Vec::new();
        for position in positions {
            brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::begin_production_selected_sql_trace_on_connection(operation.ready.inventory.connection());
            let answer = operation
                .select_textual_macro_definition(path, position, "println", &cancellation)
                .unwrap();
            let trace = brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::finish_production_selected_sql_trace_on_connection(operation.ready.inventory.connection());
            let root_reads = trace
                .statements
                .iter()
                .filter(|sql| sql.contains("SELECT member.rel_path,mount.blob_oid"))
                .count();
            proofs.push((answer, root_reads));
        }
        assert_eq!(proofs[0].0, proofs[1].0);
        assert!(
            proofs[0].1 > 0,
            "first invocation must prove the prelude: {proofs:?}"
        );
        assert_eq!(
            proofs[1].1, 0,
            "later invocation must reuse the proof: {proofs:?}"
        );
    }

    #[test]
    #[hardwon("#12239: an inactive later macro_rules! shadowed the active definition")]
    fn selected_textual_macro_respects_definition_cfg() {
        use brokk_bifrost_rust::cfg::RustMacroDefinitionOutcome;
        // A possible local shadow never authorizes builtin replay, and closing
        // activation must leave the independent generated-item frontier open.
        for (name, body, input, generated) in [
            ("m", "() => { struct Generated; }", "()", "Generated"),
            (
                "cfg_if",
                "($($t:tt)*) => {}",
                "{ if #[cfg(all())] { struct Phantom; } }",
                "Phantom",
            ),
        ] {
            for guard in ["feature = \"custom\"", "any()"] {
                let source =
                    format!("#[cfg({guard})] macro_rules! {name} {{ {body}; }}\n{name}!{input};\n");
                let mut fixture = RustRootResolutionOperationFixture::new();
                let (_, native) = fixture.replace_persisted_consumer_source(&source);
                let builtin = name == "cfg_if" && guard == "any()";
                assert_eq!(
                    native.identifiers.iter().any(|identifier| identifier.role
                        == ResolutionIdentifierRole::Declaration
                        && native.names[identifier.name.index()].spelling == generated),
                    builtin,
                    "{source}: {native:#?}"
                );
                if !builtin {
                    assert!(native.gaps.iter().any(|gap| matches!(gap.kind,
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::GeneratedItemSurface
                        | brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnexpandedItemMacro)),
                        "{source}: {native:#?}");
                }
            }
        }
        for (first, second, expected) in [
            ("", "#[cfg(any())]", Some(0)),
            ("#[cfg(any())]", "", Some(1)),
            ("", "#[cfg(custom_build_cfg)]", None),
            ("", "", Some(1)),
        ] {
            let source = format!(
                "{first} macro_rules! m {{ () => {{}}; }}\n{second} macro_rules! m {{ () => {{}}; }}\nfn run() {{ m!(); }}\n"
            );
            let mut fixture = RustRootResolutionOperationFixture::new();
            let (_, native) = fixture.replace_persisted_consumer_source(&source);
            if expected.is_none() {
                assert!(native.gaps.iter().any(|gap| gap.kind == brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnprovenActivation), "{native:#?}");
            }
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let path = Path::new(RUST_ROOT_CONSUMER_PATH);
            let facts = operation
                .selected_rust_module_walk_facts_for_test(path, &cancellation)
                .unwrap()
                .unwrap();
            let selected = operation
                .select_textual_macro_definition(
                    path,
                    source.rfind("m!()").unwrap(),
                    "m",
                    &cancellation,
                )
                .unwrap();
            let RustSelectedBuildOutcome::Ready(selected) = selected else {
                panic!("selection stopped");
            };
            match (expected, selected) {
                (Some(index), RustMacroDefinitionOutcome::Resolved((file, declaration))) => {
                    assert_eq!(file, path);
                    assert_eq!(
                        declaration,
                        facts.module_routes.item_macros[index].declaration
                    );
                }
                (None, RustMacroDefinitionOutcome::UnprovenActivation) => {}
                (expected, selected) => {
                    panic!("expected {expected:?}, got {selected:?} for {source}")
                }
            }
            assert!(matches!(
                operation
                    .prepare_selected_macro_frontiers(path, &cancellation)
                    .unwrap(),
                SelectedResolutionStageOutcome::Ready
            ));
            let closed = macro_activation_closure_flags(&operation);
            assert_eq!(
                closed,
                if expected.is_none() {
                    vec![false]
                } else {
                    vec![]
                }
            );
        }
    }

    #[test]
    #[hardwon("#12239: an inactive later macro_rules! shadowed the active definition")]
    fn textual_macro_activation_closure_tracks_manifest_warm_and_fresh() {
        use brokk_bifrost_rust::cfg::RustMacroDefinitionOutcome;
        const SOURCE: &str =
            "#[cfg(feature = \"later\")] macro_rules! m { () => { struct Generated; }; }\nm!();\n";
        let mut warm = RustRootResolutionOperationFixture::new();
        warm.replace_persisted_consumer_source(SOURCE);
        for enabled in [false, true, false] {
            let mut fresh = RustRootResolutionOperationFixture::new();
            fresh.replace_persisted_consumer_source(SOURCE);
            let mut answers = Vec::new();
            for fixture in [&mut warm, &mut fresh] {
                // Members activate every declared feature (#12164), so later is undeclared when inactive.
                let features = if enabled { "later=[]" } else { "" };
                let manifest = RustSelectedManifestMount::from_source("app/Cargo.toml", &format!("[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nengine={{path='../engine'}}\n[features]\n{features}\n")).unwrap();
                ProjectFile::new(fixture._project_root.path(), "app/Cargo.toml")
                    .write(std::str::from_utf8(manifest.source_bytes()).unwrap())
                    .unwrap();
                fixture.selected_manifests[0] = manifest;
                let mut rows = fixture.source_rows();
                rows.iter_mut()
                    .find(|row| row.rel_path == RUST_ROOT_CONSUMER_PATH)
                    .unwrap()
                    .blob_oid = Oid::hash_object(ObjectType::Blob, SOURCE.as_bytes()).unwrap();
                let snapshot = sync_rust_operation_inputs(
                    &fixture.store,
                    &fixture.workspace_id,
                    fixture.generation,
                    fixture._project_root.path(),
                    &rows,
                    &fixture.selected_manifests,
                )
                .unwrap();
                fixture.snapshots.get_mut("rust").unwrap().revision = snapshot.revision;
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let path = Path::new(RUST_ROOT_CONSUMER_PATH);
                let facts = operation
                    .selected_rust_module_walk_facts_for_test(path, &cancellation)
                    .unwrap()
                    .unwrap();
                let selected = operation
                    .select_textual_macro_definition(
                        path,
                        SOURCE.rfind("m!()").unwrap(),
                        "m",
                        &cancellation,
                    )
                    .unwrap();
                let index = match selected {
                    RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Resolved((
                        _,
                        declaration,
                    ))) => Some(
                        facts
                            .module_routes
                            .item_macros
                            .iter()
                            .position(|candidate| candidate.declaration == declaration)
                            .unwrap(),
                    ),
                    RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Missing {
                        ..
                    }) => None,
                    other => panic!("{other:?}"),
                };
                assert_eq!(index, enabled.then_some(0));
                assert!(matches!(
                    operation
                        .prepare_selected_macro_frontiers(path, &cancellation)
                        .unwrap(),
                    SelectedResolutionStageOutcome::Ready
                ));
                let closed = macro_activation_closure_flags(&operation);
                assert_eq!(closed, vec![enabled]);
                answers.push((index, closed));
            }
            assert_eq!(answers[0], answers[1]);
        }
    }

    /// The module file `scale_0000.rs` of this test's consumer; the other mounts
    /// keep their default sources.
    fn child_without_macro_use(index: usize) -> String {
        match index {
            0 => "macro_rules! foo { () => {}; }\n".to_owned(),
            _ => default_scale_source(index),
        }
    }
    fn child_with_inner_macro_use(index: usize) -> String {
        match index {
            0 => "#![macro_use]\nmacro_rules! foo { () => {}; }\n".to_owned(),
            _ => default_scale_source(index),
        }
    }
    fn child_with_inner_cfg_attr_macro_use(index: usize) -> String {
        match index {
            0 => "#![cfg_attr(feature = \"x\", macro_use)]\nmacro_rules! foo { () => {}; }\n"
                .to_owned(),
            _ => default_scale_source(index),
        }
    }

    fn child_with_possible_unrelated_macro(index: usize) -> String {
        match index {
            0 => "#![cfg_attr(feature = \"x\", macro_use)]\nmacro_rules! other { () => {}; }\n"
                .to_owned(),
            _ => default_scale_source(index),
        }
    }

    fn child_with_possible_nested_macro(index: usize) -> String {
        match index {
            0 => "#![cfg_attr(feature = \"x\", macro_use)]\n#[macro_use] mod nested { macro_rules! foo { () => {}; } }\n".to_owned(),
            _ => default_scale_source(index),
        }
    }

    fn child_with_possible_opaque_macro(index: usize) -> String {
        match index {
            0 => "#![cfg_attr(feature = \"x\", macro_use)]\nmystery!();\n".to_owned(),
            _ => default_scale_source(index),
        }
    }

    #[test]
    #[hardwon(
        "#15837: a module file's own #![macro_use] was ignored, so its macro was reported absent"
    )]
    fn module_root_inner_macro_use_selects_or_defers_the_textual_macro() {
        use brokk_bifrost_rust::cfg::RustMacroDefinitionOutcome;
        const CONSUMER: &str = "mod scale_0000;\nfn caller() { foo!(); }\n";
        for (child, expected) in [
            // The control: a plain `mod x;` exports nothing.
            (child_without_macro_use as fn(usize) -> String, "missing"),
            (child_with_inner_macro_use, "resolved"),
            // A `cfg_attr` that may add `macro_use` is never assumed.
            (child_with_inner_cfg_attr_macro_use, "unproven"),
        ] {
            let mut fixture =
                RustRootResolutionOperationFixture::new_with_scale_sources(4, 0, "", child);
            fixture.replace_persisted_consumer_source(CONSUMER);
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let selected = operation
                .select_textual_macro_definition(
                    Path::new(RUST_ROOT_CONSUMER_PATH),
                    CONSUMER.find("foo!()").unwrap(),
                    "foo",
                    &cancellation,
                )
                .unwrap();
            let actual = match selected {
                RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Missing { .. }) => {
                    "missing"
                }
                RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Resolved(_)) => {
                    "resolved"
                }
                RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::UnprovenActivation) => {
                    "unproven"
                }
                other => panic!("{other:?}"),
            };
            assert_eq!(actual, expected, "{}", child(0));
        }
    }

    #[test]
    #[hardwon("#15837: a possible unrelated macro-use child hid an earlier textual macro")]
    fn possible_macro_use_without_the_name_keeps_earlier_textual_macro() {
        use brokk_bifrost_rust::cfg::RustMacroDefinitionOutcome;
        const CONSUMER: &str =
            "macro_rules! foo { () => {}; }\nmod scale_0000;\nfn caller() { foo!(); }\n";
        for (child, should_resolve) in [
            (
                child_with_possible_unrelated_macro as fn(usize) -> String,
                true,
            ),
            (child_with_possible_nested_macro, false),
            (child_with_possible_opaque_macro, false),
        ] {
            let mut fixture =
                RustRootResolutionOperationFixture::new_with_scale_sources(4, 0, "", child);
            fixture.replace_persisted_consumer_source(CONSUMER);
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let selected = operation
                .select_textual_macro_definition(
                    Path::new(RUST_ROOT_CONSUMER_PATH),
                    CONSUMER.find("foo!()").unwrap(),
                    "foo",
                    &cancellation,
                )
                .unwrap();
            assert!(
                if should_resolve {
                    matches!(
                        selected,
                        RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Resolved(_))
                    )
                } else {
                    matches!(
                        selected,
                        RustSelectedBuildOutcome::Ready(
                            RustMacroDefinitionOutcome::UnprovenActivation
                        )
                    )
                },
                "{}: {selected:?}",
                child(0)
            );
        }
    }

    pub(crate) struct DenseSelectedMacroFixture {
    pub(crate) key: brokk_bifrost_store::analyzer::store::resolution_publication::ResolutionCapsuleKey,
    pub(crate) checkpoint: brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionNodeIdentity,
    pub(crate) module_scope:
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId,
    pub(crate) dense: LoweredResolutionFactsWithIdentityCatalog,
    pub(crate) reordered: LoweredResolutionFactsWithIdentityCatalog,
    pub(crate) lowering:
        brokk_bifrost_rust::macro_matcher::SelectedMacroInputLowering,
    pub(crate) references:
        Vec<brokk_bifrost_store::analyzer::store::resolution_publication::ResolutionCapsuleReferenceContext>,
    pub(crate) host_input_start_line: usize,
    pub(crate) host_path: String,
    pub(crate) expected_declaration_ranges: Option<(
        brokk_bifrost_core::analyzer::Range,
        brokk_bifrost_core::analyzer::Range,
    )>,
}

    #[test]
    pub(crate) fn selected_macro_derivation_distinguishes_same_blob_definition_declarations() {
        with_dense_selected_macro_fixture(|_, _, _| ());
    }

    pub(crate) fn with_dense_selected_macro_fixture<T>(
        visit: impl FnOnce(
            &ConcreteAnalyzerStore,
            &WorkspaceSnapshotId,
            Vec<DenseSelectedMacroFixture>,
        ) -> T,
    ) -> T {
        with_dense_selected_macro_sources(dense_macro_child_source, visit)
    }

    impl DenseSelectedMacroFixture {
        pub(crate) fn with_expression_inputs<T>(
            visit: impl FnOnce(&ConcreteAnalyzerStore, &WorkspaceSnapshotId, Vec<Self>) -> T,
        ) -> T {
            pub(crate) fn expression_source(index: usize) -> String {
                format!("fn caller() {{\n{}\n}}\n", dense_macro_child_source(index))
            }
            with_dense_selected_macro_sources(expression_source, visit)
        }
    }

    pub(crate) fn dense_macro_child_source(index: usize) -> String {
        if index == 2 {
            "// host line offset\n\n            take!({\n    let local = Item;\n    local\n});\n"
                .to_owned()
        } else {
            "take!(Item);\n".to_owned()
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn with_dense_selected_macro_sources<T>(
        child_source: fn(usize) -> String,
        visit: impl FnOnce(
            &ConcreteAnalyzerStore,
            &WorkspaceSnapshotId,
            Vec<DenseSelectedMacroFixture>,
        ) -> T,
    ) -> T {
        use brokk_bifrost_analysis::analyzer::resolution::local_identity::{
            ResolutionSemanticIdentity, SelectedNodeProvenance,
        };
        use brokk_bifrost_analysis::analyzer::resolution::{
            BatchCandidateRequest, BatchResolutionFragmentSource, BindingNodeId, EndpointSignature,
            PerRequestSharedNames, ResolutionQuery, SharedNameInterner, StackPattern,
        };
        let mut fixture =
            RustRootResolutionOperationFixture::new_with_scale_sources(6, 0, "", child_source);
        fixture.replace_persisted_consumer_source(concat!(
            "macro_rules! take { ($t:ty) => {}; }\n",
            "mod scale_0000;\n",
            "macro_rules! take { ($e:expr) => {}; }\n",
            "mod scale_0001;\n",
            "macro_rules! take { ($b:expr) => {}; }\n",
            "mod scale_0002;\n",
        ));
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let mut derivations = Vec::new();
        let mut host_inputs = Vec::new();
        let mut prepared_digests = Vec::new();
        let mut publications = Vec::new();
        for (index, (path, expected_namespace)) in [
            ("app/src/scale_0000.rs", ResolutionNamespace::Type),
            ("app/src/scale_0001.rs", ResolutionNamespace::Value),
            ("app/src/scale_0002.rs", ResolutionNamespace::Value),
        ]
        .into_iter()
        .enumerate()
        {
            let mount = operation.rust_macro_capsule(path).unwrap().unwrap();
            let inputs = brokk_bifrost_rust_analysis::analyzer::rust::source_storage::read_rust_macro_input_rows(
            operation.ready.inventory.connection(),
            mount.blob_id(),
            &|| true,
        )
        .unwrap()
        .unwrap();
            assert_eq!(inputs.len(), 1);
            let input = &inputs[0];
            let host_source = child_source(index);
            let mut parser = Parser::new();
            let host_file = ProjectFile::new(fixture._project_root.path().to_path_buf(), path);
            parser
                .set_language(&RustAdapter::for_tests().parser_language_for_file(&host_file))
                .unwrap();
            let host_tree = parser.parse(&host_source, None).unwrap();
            let mut pending = vec![host_tree.root_node()];
            let mut macro_head = None;
            while let Some(node) = pending.pop() {
                if node.kind() == "macro_invocation" {
                    assert!(macro_head.is_none());
                    macro_head = node.child_by_field_name("macro");
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
            let macro_head = macro_head.unwrap();
            let RustSelectedBuildOutcome::Ready(
                brokk_bifrost_rust::cfg::RustMacroDefinitionOutcome::Resolved((
                    definition_path,
                    declaration,
                )),
            ) = operation
                .select_textual_macro_definition(
                    Path::new(path),
                    macro_head.start_byte(),
                    "take",
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("selected macro definition for {path}");
            };
            assert_eq!(definition_path, Path::new(RUST_ROOT_CONSUMER_PATH));
            let definition_mount = operation
                .rust_macro_capsule(&selected_path_key(&definition_path))
                .unwrap()
                .unwrap();
            let arm = operation
                .match_selected_textual_macro(
                    Path::new(path),
                    macro_head.start_byte(),
                    input.tree.start_byte,
                    "take",
                    &cancellation,
                )
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(arm.arm_index, 0);
            // Parse the actual captured block under a normal function grammar. The
            // AST oracle retains host newlines and byte positions independently of
            // the capsule producer's source-occurrence and line-offset arithmetic.
            let expected_declaration_ranges = if index == 2 {
                let binding = &arm.bindings[0];
                let mut oracle_source = host_source[..binding.start_byte]
                    .chars()
                    .map(|ch| if ch == '\n' { '\n' } else { ' ' })
                    .collect::<String>();
                const WRAPPER: &str = "fn oracle() ";
                let insertion = binding.start_byte - WRAPPER.len();
                assert!(!oracle_source[insertion..].contains('\n'));
                oracle_source.replace_range(insertion.., WRAPPER);
                oracle_source.push_str(&host_source[binding.start_byte..binding.end_byte]);
                let oracle_tree = parser.parse(&oracle_source, None).unwrap();
                assert!(!oracle_tree.root_node().has_error());
                let mut pending = vec![oracle_tree.root_node()];
                let mut expected = None;
                while let Some(node) = pending.pop() {
                    if node.kind() == "let_declaration" {
                        assert!(expected.is_none());
                        let name = node.child_by_field_name("pattern").unwrap();
                        let range =
                            |node: tree_sitter::Node<'_>| brokk_bifrost_core::analyzer::Range {
                                start_byte: node.start_byte(),
                                end_byte: node.end_byte(),
                                start_line: node.start_position().row + 1,
                                end_line: node.end_position().row + 1,
                            };
                        expected = Some((range(name), range(node)));
                    }
                    let mut cursor = node.walk();
                    pending.extend(node.named_children(&mut cursor));
                }
                assert!(expected.is_some());
                expected
            } else {
                None
            };
            let lowered =
                brokk_bifrost_rust::macro_matcher::lower_selected_macro_input_with_sources(
                    &input.tree,
                    &arm,
                    brokk_bifrost_rust::macro_matcher::RustMacroItemContainer::Lexical,
                );
            let references = lowered
                .facts
                .identifiers
                .iter()
                .filter(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Reference
                        && lowered.facts.names[identifier.name.index()].spelling == "Item"
                })
                .collect::<Vec<_>>();
            assert_eq!(references.len(), 1, "{path}: {references:?}");
            assert_eq!(references[0].namespace, expected_namespace);
            let site = lowered
                .facts
                .sites
                .iter()
                .find(|site| site.id == references[0].site)
                .unwrap();
            assert_eq!(&child_source(index)[site.start_byte..site.end_byte], "Item");

            // These are the actual host inputs used by macro preparation: the
            // unique macro-head seed endpoint and nearest structural module scope.
            let source = operation
                .selected_rust_usage_facts(Path::new(path), &cancellation)
                .unwrap()
                .unwrap();
            let module_scope = source
                .module_routes
                .scopes
                .iter()
                .filter(|scope| scope.body_start == 0 && 0 < scope.body_end)
                .min_by_key(|scope| scope.body_end - scope.body_start)
                .and_then(|scope| scope.resolution_scope)
                .unwrap();
            let lexical = operation.ready.lexical_source();
            let locator = SelectedSemanticLocator::for_reference_range(
                "rust",
                path,
                macro_head.start_byte(),
                macro_head.end_byte(),
            );
            let LocatedSemantic::Found(head) = operation
                .ready
                .lookup_locator(&lexical, &locator, &cancellation)
                .unwrap()
            else {
                panic!("actual selected macro head");
            };
            let seeds = lexical
                .lookup_reference_seeds(&[ResolutionQuery::new(head)], &cancellation)
                .unwrap();
            let seed = seeds.rows()[0].seed().unwrap();
            let candidates = lexical
                .match_forward_candidates(
                    &[BatchCandidateRequest::new(
                        0,
                        EndpointSignature::new(
                            seed.node(),
                            StackPattern::closed([]),
                            StackPattern::closed([]),
                        ),
                    )],
                    &cancellation,
                )
                .unwrap();
            let paths = lexical
                .hydrate_candidate_paths(
                    &candidates
                        .matches()
                        .iter()
                        .map(|row| row.candidate())
                        .collect::<Vec<_>>(),
                    &cancellation,
                )
                .unwrap();
            let checkpoints = paths
                .iter()
                .filter(|(_, path)| path.start().node() == seed.node())
                .map(|(_, path)| path.end().node())
                .collect::<BTreeSet<_>>();
            assert_eq!(checkpoints.len(), 1);
            let checkpoint_node = *checkpoints.first().unwrap();
            let Some(SelectedNodeProvenance::FragmentLocal(checkpoint)) = lexical
                .node_provenance(checkpoint_node, &cancellation)
                .unwrap()
                .unwrap()
            else {
                panic!("actual host checkpoint has producer identity");
            };
            let checkpoint = checkpoint.identity();
            let checkpoint_scope = lexical
                .node_scope_ordinals(std::iter::once(checkpoint_node), &cancellation)
                .unwrap()
                .unwrap()[&checkpoint_node]
                .map(|(_, scope)| scope);
            host_inputs.push((checkpoint, checkpoint_scope, module_scope));
            let capsule_key = brokk_bifrost_store::analyzer::store::resolution_publication::ResolutionCapsuleKey::new(mount.content_oid(), input.invocation, definition_mount.content_oid(), declaration, arm.arm_index, brokk_bifrost_store::analyzer::store::resolution::resolution_bundle_epoch(Language::Rust)
                .to_owned());
            let key = selected_macro_capture_digest(input.invocation, &input.tree, &arm);
            let names = PerRequestSharedNames::new();
            let other_names = PerRequestSharedNames::new();
            let artifact =
                brokk_bifrost_analysis::analyzer::resolution::lower_resolution_facts_for_selection(
                    mount.mount().fragment(),
                    &names,
                    Language::Rust,
                    &lowered.facts,
                )
                .instantiate_macro_input(
                    key,
                    checkpoint,
                    checkpoint_scope,
                    module_scope,
                    &cancellation,
                )
                .unwrap();
            // Reverse all actual names, plus a foreign name, to force distinct
            // request IDs while retaining exactly the same producer content.
            other_names.intern([0xa7; 32]);
            for digest in artifact.identities().shared_names().into_iter().rev() {
                other_names.intern(digest);
            }
            let reordered =
                brokk_bifrost_analysis::analyzer::resolution::lower_resolution_facts_for_selection(
                    mount.mount().fragment(),
                    &other_names,
                    Language::Rust,
                    &lowered.facts,
                )
                .instantiate_macro_input(
                    key,
                    checkpoint,
                    checkpoint_scope,
                    module_scope,
                    &cancellation,
                )
                .unwrap();
            for dense in [&artifact, &reordered] {
                let catalog = dense.identities();
                let shared_members = catalog
                    .semantics()
                    .iter()
                    .filter_map(|(_, identity)| match identity {
                        ResolutionSemanticIdentity::Shared(name) => {
                            Some(catalog.shared_name_digest(*name))
                        }
                        ResolutionSemanticIdentity::FragmentLocal(_)
                        | ResolutionSemanticIdentity::GapReason(_) => None,
                    })
                    .collect::<BTreeSet<_>>();
                assert_eq!(shared_members, catalog.shared_names().into_iter().collect());
                for site in dense.lexical().semantics() {
                    assert_eq!(site.semantic().local_key(), Some(site.site().get()));
                    assert_eq!(site.node().local_key(), Some(site.site().get()));
                }
                assert!(
                    catalog
                        .nodes()
                        .iter()
                        .all(|(node, _)| *node != BindingNodeId::universal_root())
                );
            }
            // No host retargeting or fabricated ParsedSourceFacts/PreparedParsedBlob:
            // the real generic resolution preparer must accept the dense artifact.
            let prepare = |dense: &LoweredResolutionFactsWithIdentityCatalog| {
                let brokk_bifrost_store::analyzer::store::resolution_prepare::ResolutionInteriorPreparation::Prepared(bundle) =
                brokk_bifrost_store::analyzer::store::resolution_prepare::prepare_resolution_bundle_with_unit_keys(
                    dense,
                    None,
                    &cancellation,
                )
            else {
                panic!("live dense capsule preparation");
            };
                bundle
            };
            let prepared = prepare(&artifact);
            let reordered_prepared = prepare(&reordered);
            assert_eq!(
                prepared, reordered_prepared,
                "all prepared rows, membership and canonical digest ignore request interning order"
            );
            prepared_digests.push(prepared.interior_digest());
            eprintln!(
                "FR dense capsule key={key:?} checkpoint={checkpoint:?} module_scope={module_scope:?} digest={:?}",
                prepared.interior_digest()
            );
            derivations.push((
                mount.blob_id(),
                input.invocation,
                definition_mount.blob_id(),
                arm.arm_index,
                declaration,
            ));
            let mut host_context = Vec::new();
            let context_outcome = operation
                .ready
                .typed_source()
                .visit_rust_reference_context_pages(
                    TypedFactRequest::new(&[head]),
                    &cancellation,
                    &mut FactPageVisitor::new(&mut |rows| {
                        host_context.extend_from_slice(rows);
                        Ok(true)
                    }),
                )
                .unwrap();
            assert!(!context_outcome.is_cancelled());
            assert_eq!(host_context.len(), 1);
            let host_context = host_context[0].row();
            use brokk_bifrost_store::analyzer::store::resolution_publication::{
                ResolutionCapsuleReferenceContext, ResolutionCapsuleReferenceOwner,
            };
            let reference_owner = match seed.reference_owner() {
                None => ResolutionCapsuleReferenceOwner::Unknown,
                Some(None) => ResolutionCapsuleReferenceOwner::Root,
                Some(Some(owner)) => ResolutionCapsuleReferenceOwner::HostLocal(
                    brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionLocalKey::new(
                        i64::from(owner.local_key().expect("host-local reference owner")),
                    ),
                ),
            };
            let contexts = artifact
                .lexical()
                .semantics()
                .iter()
                .filter(|site| site.role() == LoweredSemanticRole::Reference)
                .map(|site| {
                    let metadata = site.site_metadata().expect("dense reference range");
                    let token = input
                        .tree
                        .tokens
                        .iter()
                        .position(|token| {
                            token.start_byte == metadata.start_byte()
                                && token.end_byte == metadata.end_byte()
                        })
                        .expect("actual host token occurrence");
                    ResolutionCapsuleReferenceContext {
                        semantic_key:
                            brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionLocalKey::new(
                                i64::from(site.semantic().local_key().unwrap()),
                            ),
                        source_site: site.site(),
                        host_occurrence: input.occurrences[token],
                        module_context: host_context.module_context(),
                        module_declaration: host_context.module_declaration(),
                        reference_owner,
                    }
                })
                .collect();
            let host_input_start_line = operation.ready.inventory.connection().query_row(
            "SELECT json_extract(spans, '$[' || ?2 || '][2]') FROM source_occurrence_arenas WHERE blob_id=?1",
            params![mount.blob_id(),input.occurrences[0].get()], |row|row.get(0)).unwrap();
            publications.push(DenseSelectedMacroFixture {
                key: capsule_key,
                checkpoint,
                module_scope,
                dense: artifact,
                reordered,
                lowering: lowered,
                references: contexts,
                host_input_start_line,
                host_path: path.to_owned(),
                expected_declaration_ranges,
            });
        }
        eprintln!(
            "FR macro selected derivations (host blob, occurrence, definition blob, arm, declaration): {derivations:?}; namespaces=[Type, Value]"
        );
        let left = derivations[0];
        let right = derivations[1];
        assert_eq!(
            (left.0, left.1, left.2, left.3),
            (right.0, right.1, right.2, right.3)
        );
        assert_ne!(
            left.4, right.4,
            "the selected declaration is a necessary derivation input"
        );
        assert_eq!(
            host_inputs[0], host_inputs[1],
            "identical host content and invocation retain the checkpoint and structural module scope"
        );
        assert_ne!(
            prepared_digests[0], prepared_digests[1],
            "distinct selected declaration semantics produce distinct prepared capsules"
        );
        drop(operation);
        visit(
            &fixture.store,
            fixture.snapshots.get("rust").unwrap(),
            publications,
        )
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn persisted_catalog_does_not_treat_a_shared_slot_as_a_local_semantic() {
        use brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedSemanticProvenance;

        use brokk_bifrost_analysis::analyzer::resolution::model::SharedNameId;

        use brokk_bifrost_analysis::analyzer::resolution::local_identity::SharedNameInterner;
        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let mount = operation.ready.inventory.mounts().unwrap().first().unwrap();
        let (slot, shared) = operation.ready.inventory.connection().query_row(
        "SELECT local_key, shared_identity FROM resolution_semantic_catalog WHERE blob_id=?1 AND shared_identity IS NOT NULL LIMIT 1",
        [mount.blob_id()], |row| Ok((row.get::<_, u32>(0)?, row.get::<_, i64>(1)?)),
    ).unwrap();
        let lexical = operation.ready.lexical_source();
        let actual_shared = SemanticId::shared_name(
            operation
                .ready
                .shared_names()
                .from_persisted(SharedNameId::interned(shared)),
        );
        let Some(SelectedSemanticProvenance::Shared(identity)) = lexical
            .semantic_provenance(actual_shared, &cancellation)
            .unwrap()
        else {
            panic!("shared runtime identity retains shared provenance");
        };
        assert_eq!(identity.shared_name(), actual_shared.shared_name_id());
        let impostor = SemanticId::local(mount.ordinal().get(), slot);
        assert!(
            lexical
                .semantic_provenance(impostor, &cancellation)
                .is_err(),
            "a local runtime cannot impersonate a shared catalog position"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn persisted_lexical_type_transfer_retains_unknown_placement_without_rules_and_on_stop()
     {
        use brokk_bifrost_analysis::analyzer::resolution::batch::BatchResolutionFragmentSource;

        use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionCompletion;

        use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionIncompleteReason;

        use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let (ordinal,blob,slot)=operation.ready.inventory.connection().query_row("SELECT m.mount_ordinal,m.blob_id,t.source_slot FROM temp.selected_resolution_mounts m JOIN resolution_type_transfers t ON t.blob_id=m.blob_id ORDER BY m.mount_ordinal,t.source_slot LIMIT 1",[],|row| Ok((row.get::<_,u32>(0)?,row.get::<_,i64>(1)?,row.get::<_,u32>(2)?))).expect("fixture has type transfer");
        let reason = SemanticId::local(ordinal, 930_001);
        // Class (c), unknown package placement, still qualifies every lexical
        // transfer read even when the requested slot has no typed frontier/rule.
        // Reference omissions and JVM alias gaps cannot create this covers=0 row.
        fixture.store.conn.execute_fixture(move |conn| {
        conn.execute("INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin) VALUES(?1,930001,0,2)",[blob]).unwrap();
        conn.execute("INSERT INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES(?1,0,0,0,930001,930001)",[blob]).unwrap();
    });
        let expected =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                reason,
            )]);
        let source = operation.ready.lexical_source();
        let no_rule_slot: u32 = operation.ready.inventory.connection().query_row(
        "SELECT catalog.local_key FROM resolution_semantic_catalog catalog WHERE catalog.blob_id=?1 AND catalog.shared_identity IS NULL AND NOT EXISTS(SELECT 1 FROM resolution_type_transfers transfer WHERE transfer.blob_id=catalog.blob_id AND transfer.source_slot=catalog.local_key) ORDER BY catalog.local_key LIMIT 1",
        [blob], |row| row.get(0),
    ).expect("actual local catalog identity without a transfer rule");
        let absent = source
            .visit_type_transfer_rules(
                SemanticId::local(ordinal, no_rule_slot),
                &cancellation,
                &mut |_| panic!("absent slot has no rules"),
            )
            .unwrap();
        assert_eq!(absent, expected);
        let mut seen = 0;
        let stopped = source
            .visit_type_transfer_rules(SemanticId::local(ordinal, slot), &cancellation, &mut |_| {
                seen += 1;
                Ok(false)
            })
            .unwrap();
        assert_eq!(seen, 1);
        assert_eq!(stopped, expected);
        let token = CancellationToken::new();
        let cancelled = source
            .visit_type_transfer_rules(SemanticId::local(ordinal, slot), &token, &mut |rule| {
                assert_eq!(rule.completion(), &ResolutionCompletion::Complete);
                token.cancel();
                Ok(false)
            })
            .unwrap();
        assert_eq!(
            cancelled,
            expected.combine(&ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::Cancelled
            ]))
        );
    }

    #[test]
    pub(crate) fn persisted_reverse_exclusions_keep_multiplicity_and_reuse_complete_authority_across_scopes()
     {
        use brokk_bifrost_analysis::analyzer::resolution::batch::BatchCandidateRequest;

        use brokk_bifrost_analysis::analyzer::resolution::model::BindingNodeId;

        use brokk_bifrost_analysis::analyzer::resolution::model::EndpointSignature;

        use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionCompletion;

        use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionIncompleteReason;

        use brokk_bifrost_analysis::analyzer::resolution::batch::ReverseCandidateGapExclusionPlan;

        use brokk_bifrost_analysis::analyzer::resolution::batch::ReverseCandidateGapIdentity;

        use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;

        use brokk_bifrost_analysis::analyzer::resolution::model::StackPattern;

        use brokk_bifrost_analysis::analyzer::resolution::model::StackVariableId;
        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let mounts = operation.ready.inventory.mounts().unwrap();
        let first = &mounts[0];
        let second = mounts
            .iter()
            .find(|mount| mount.blob_id() != first.blob_id())
            .expect("different content mount");
        let coordinates = [
            (first.ordinal(), first.blob_id()),
            (second.ordinal(), second.blob_id()),
        ];
        fixture.store.conn.execute_fixture(move |conn| {
        for (_,blob) in coordinates {
            conn.execute("INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin) VALUES(?1,960001,0,0)", [blob]).unwrap();
            for gap in [950_001,950_002] {
                conn.execute("INSERT INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES(?1,6,-1,0,?2,960001)",params![blob,gap]).unwrap();
            }
        }
    });
        let gap = |key| {
            ReverseCandidateGapIdentity::new(
                first.fragment_id(),
                SemanticId::local(first.ordinal().get(), key),
            )
        };
        let mut plan = ReverseCandidateGapExclusionPlan::new([gap(950_001)]);
        let request = BatchCandidateRequest::new(
            0,
            EndpointSignature::new(
                BindingNodeId::universal_root(),
                StackPattern::open([], StackVariableId::local(first.ordinal().get(), 970_001)),
                StackPattern::closed([]),
            ),
        );
        let source = operation.ready.lexical_source();
        for mount in [first, second, first] {
            let (result, cancelled) = source
                .reverse_completion_with_exclusions(
                    std::slice::from_ref(&request),
                    Some(&[mount.ordinal()]),
                    &mut plan,
                    &cancellation,
                )
                .unwrap();
            assert!(!cancelled);
            assert!(result.branch_completions()[0].contains_reason(
                ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::local(
                    mount.ordinal().get(),
                    960_001
                ))
            ));
            let other = if mount.ordinal() == first.ordinal() {
                second
            } else {
                first
            };
            assert!(!result.branch_completions()[0].contains_reason(
                ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::local(
                    other.ordinal().get(),
                    960_001
                ))
            ));
        }
        let mut both = ReverseCandidateGapExclusionPlan::new([gap(950_001), gap(950_002)]);
        let (result, _) = source
            .reverse_completion_with_exclusions(
                std::slice::from_ref(&request),
                Some(&[first.ordinal()]),
                &mut both,
                &cancellation,
            )
            .unwrap();
        assert!(!result.branch_completions()[0].contains_reason(
            ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::local(
                first.ordinal().get(),
                960_001
            ))
        ));
        let mut missing = ReverseCandidateGapExclusionPlan::new([gap(950_003)]);
        assert!(
            source
                .reverse_completion_with_exclusions(&[request], None, &mut missing, &cancellation)
                .is_err()
        );
        assert_ne!(
            ResolutionCompletion::Complete,
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                SemanticId::local(first.ordinal().get(), 960_001)
            )])
        );
    }

    #[test]
    pub(crate) fn persisted_b1_authority_family_accounting_and_optional_node_classification() {
        let fixture = RustRootResolutionOperationFixture::new();
        fixture.store.conn.execute(|conn| {
        let counts=conn.query_row("SELECT (SELECT count(*) FROM resolution_semantic_catalog),(SELECT count(*) FROM resolution_node_catalog),(SELECT count(*) FROM resolution_contract_references),(SELECT count(*) FROM resolution_rust_reference_contexts),(SELECT count(*) FROM resolution_rust_declaration_authorities)",[],|row| Ok([row.get::<_,i64>(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?])).unwrap();
        let payload=conn.query_row("SELECT (SELECT count(*)*32 FROM resolution_semantic_catalog),(SELECT count(*)*32 FROM resolution_node_catalog),0,(SELECT coalesce(sum(length(CAST(json(cfg_condition) AS BLOB))),0) FROM resolution_rust_reference_contexts),(SELECT coalesce(sum(length(CAST(json(cfg_condition) AS BLOB))+coalesce(length(CAST(json(visibility) AS BLOB)),0)),0) FROM resolution_rust_declaration_authorities)",[],|row| Ok([row.get::<_,i64>(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?])).unwrap();
        let manifest=conn.query_row("SELECT sum(logical_rows),sum(payload_bytes) FROM resolution_fragment_interiors",[],|row| Ok((row.get::<_,i64>(0)?,row.get::<_,i64>(1)?))).unwrap();
        eprintln!("B1 authority family counts semantic/node/contract/reference/declaration={counts:?}; logical payload bytes={payload:?}; complete bundle rows/bytes={manifest:?}");
        assert!(counts[0]>0 && counts[1]>0 && counts[3]>0 && counts[4]>0);
        let classes=conn.query_row("SELECT sum(kind IS NULL),sum(kind IS NOT NULL) FROM resolution_node_catalog",[],|row| Ok((row.get::<_,i64>(0)?,row.get::<_,i64>(1)?))).unwrap();
        assert!(classes.0>0 && classes.1>0,"identity membership and producer classification are distinct: {classes:?}");
        let missing=conn.query_row("SELECT count(*) FROM resolution_fragment_interiors m WHERE m.expected_semantic_catalog_count<>(SELECT count(*) FROM resolution_semantic_catalog c WHERE c.blob_id=m.blob_id) OR m.expected_node_catalog_count<>(SELECT count(*) FROM resolution_node_catalog c WHERE c.blob_id=m.blob_id) OR m.expected_contract_reference_count<>(SELECT count(*) FROM resolution_contract_references c WHERE c.blob_id=m.blob_id) OR m.expected_rust_reference_context_count<>(SELECT count(*) FROM resolution_rust_reference_contexts c WHERE c.blob_id=m.blob_id) OR m.expected_rust_declaration_authority_count<>(SELECT count(*) FROM resolution_rust_declaration_authorities c WHERE c.blob_id=m.blob_id)",[],|row| row.get::<_,i64>(0)).unwrap();
        assert_eq!(missing,0);
    });
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn persisted_reverse_exclusion_rejects_a_qualified_gap_owned_by_the_typed_route() {
        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::LoweringGapOrigin;

        use brokk_bifrost_analysis::analyzer::resolution::batch::ReverseCandidateGapExclusionPlan;

        use brokk_bifrost_analysis::analyzer::resolution::batch::ReverseCandidateGapIdentity;

        use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_source(
            "pub fn caller() -> usize { engine::model::target() }",
        );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let origin = brokk_bifrost_store::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
        LoweringGapOrigin::QualifiedReference,
    );
        let (ordinal,key)=operation.ready.inventory.connection().query_row("SELECT m.mount_ordinal,g.gap FROM temp.selected_resolution_mounts m JOIN resolution_gaps g ON g.blob_id=m.blob_id AND g.covers=6 AND g.subject=-1 AND g.lookup<>0 JOIN resolution_gap_reasons r ON r.blob_id=g.blob_id AND r.reason=g.reason JOIN resolution_qualified_routes q ON q.blob_id=r.blob_id AND q.reference=r.site AND q.coarse_gap_reason=r.reason WHERE r.origin=?1 ORDER BY m.mount_ordinal,g.gap LIMIT 1",[origin],|row| Ok((row.get::<_,u32>(0)?,row.get::<_,u32>(1)?))).expect("fixture has an exact typed-owned qualified route gap");
        let fragment =
            brokk_bifrost_analysis::analyzer::resolution::model::BindingFragmentId::at_ordinal(
                ordinal,
            );
        let mut plan = ReverseCandidateGapExclusionPlan::new([ReverseCandidateGapIdentity::new(
            fragment,
            SemanticId::local(ordinal, key),
        )]);
        let error = operation
            .ready
            .lexical_source()
            .reverse_completion_with_exclusions(&[], None, &mut plan, &cancellation)
            .expect_err("typed-owned reason is absent from raw exclusion authority");
        assert!(error.to_string().contains("no exact gap"), "{error}");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn persisted_reference_seed_cancellation_retains_decoded_gap_prefix() {
        use brokk_bifrost_analysis::analyzer::resolution::batch::BatchResolutionFragmentSource;

        use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionCompletion;

        use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionIncompleteReason;

        use brokk_bifrost_analysis::analyzer::resolution::engine::ResolutionQuery;

        use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture
            .replace_persisted_consumer_source("pub fn target() {} pub fn caller() { target(); }");
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let mount = operation
            .ready
            .inventory
            .mount_record_for_path("rust", RUST_ROOT_CONSUMER_PATH)
            .unwrap()
            .unwrap();
        let conn = operation.ready.inventory.connection();
        let site: u32 = conn
        .query_row(
            "SELECT site FROM resolution_sites WHERE blob_id=?1 AND role=0 ORDER BY site LIMIT 1",
            [mount.blob_id()],
            |row| row.get(0),
        )
        .unwrap();
        let source = operation.ready.lexical_source();
        let query = ResolutionQuery::new(SemanticId::local(mount.ordinal().get(), site));
        let baseline = source
            .lookup_reference_seeds(&[query], &cancellation)
            .unwrap();
        let baseline_reasons = match baseline.rows()[0].seed().unwrap().completion() {
            ResolutionCompletion::Complete => Vec::new(),
            ResolutionCompletion::Incomplete(reasons) => {
                reasons.iter().copied().collect::<Vec<_>>()
            }
        };
        pub(crate) const FIRST: u32 = 980_000;
        let blob_id = mount.blob_id();
        fixture.store.conn.execute_fixture(move |conn| {
    for offset in 0..64_u32 {
        conn.execute(
            "INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin) VALUES(?1,?2,?3,0)",
            params![blob_id, FIRST + offset, site],
        )
        .unwrap();
        conn.execute("INSERT INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES(?1,4,?2,0,?3,?3)",params![blob_id,site,FIRST+offset]).unwrap();
    }
    });
        let expected = |count: u32| {
            ResolutionCompletion::incomplete(baseline_reasons.iter().copied().chain(
                (0..count).map(|offset| {
                    ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::local(
                        mount.ordinal().get(),
                        FIRST + offset,
                    ))
                }),
            ))
        };
        let full = source
            .lookup_reference_seeds(&[query], &cancellation)
            .unwrap();
        assert_eq!(full.rows()[0].seed().unwrap().completion(), &expected(64));
        let mut partial = false;
        for checks in 1..=120 {
            let token = CancellationToken::cancel_after_checks_for_test(checks);
            let result = source.lookup_reference_seeds(&[query], &token).unwrap();
            if result.is_cancelled() {
                let count = match result.evidence() {
                    ResolutionCompletion::Complete => 0,
                    ResolutionCompletion::Incomplete(reasons) => reasons.len(),
                };
                if count > baseline_reasons.len() && count < baseline_reasons.len() + 64 {
                    partial = true;
                    assert_eq!(
                        result.evidence(),
                        &expected((count - baseline_reasons.len()) as u32)
                    );
                    assert!(result.rows().is_empty());
                }
            }
        }
        assert!(
            partial,
            "an interrupted batch must retain its decoded evidence prefix"
        );
        let retry = source
            .lookup_reference_seeds(&[query], &cancellation)
            .unwrap();
        assert_eq!(retry.rows()[0].seed().unwrap().completion(), &expected(64));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn sql_context_adapter_descriptor_conflict_rolls_back_after_full_derivation_charge()
    {
        let fixture = RustRootResolutionOperationFixture::new();
        let live = CancellationToken::new();
        let operation = fixture.open_ready(&live);
        let SelectedRustContextOutcome::Ready(context) =
            operation.rust_context_for_all_crates(&live).unwrap()
        else {
            panic!("live Rust fixture context must be ready")
        };
        let SelectedResolutionContextValidationOutcome::Ready(inputs) = operation
            .prepare_context(context, &live, &SelectedResolutionContextMetrics)
            .unwrap()
        else {
            panic!("live Rust fixture context must validate")
        };
        let (bridges, _, _, _, _, packages, imports, _) = inputs.into_parts();
        assert!(packages.is_empty() && imports.is_empty());
        let template = bridges
            .iter()
            .find(|bridge| bridge.prefix_reference().is_none())
            .expect("fixture has a structured root bridge");
        let build = |completion| {
            brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedRootBridgeDescriptor::from_selected_path_tokens(
            template.source_fragment(),
            template.source_language(),
            template.source_import_token(),
            template.anchor(),
            template.source_import_anchor(),
            template.target_fragment(),
            template.target_language(),
            template.target_export_token(),
            template.route().to_vec(),
            template.source_demand().clone(),
            template.target_demand().clone(),
            completion,
        )
        };
        let first = build(ResolutionCompletion::Complete);
        let conflict = build(ResolutionCompletion::incomplete([
            ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::context_local(808)),
        ]));
        let mounts = operation.mount_table();
        let owner = mounts
            .mount_for_fragment(first.source_fragment())
            .unwrap()
            .unwrap();
        let inputs_for = |bridges: Vec<brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedRootBridgeDescriptor>| {
        let context = SelectedResolutionContextSet::new(
            operation.ready.context_identities.clone(),
            vec![
                SelectedResolutionMountContext::new(
                    owner.ordinal(),
                    owner.fragment(),
                    owner.semantic_language(),
                    bridges,
                    ResolutionCompletion::Complete,
                )
                .unwrap(),
            ],
            mounts.mount_count(),
            &selected_mount_lookup(mounts),
        )
        .unwrap();
        let SelectedResolutionContextValidationOutcome::Ready(inputs) = context
            .validate_exact_mounts(mounts.mount_count(), &selected_mount_lookup(mounts), &live)
            .unwrap()
        else {
            panic!("live fixture context must validate")
        };
        inputs
    };
        let count = || {
            operation.ready.inventory.connection().query_row(
        "SELECT (SELECT count(*) FROM temp.selected_resolution_contexts), (SELECT count(*) FROM temp.selected_resolution_context_paths)", [],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
    ).unwrap()
        };
        let first_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedContextPathPublicationOutcome::Ready(
        first_publication,
    ) = operation
        .ready
        .publish_context_paths(inputs_for(vec![first.clone()]), &live, &first_session)
        .unwrap()
    else {
        panic!("live context publication must complete")
    };
        let duplicate_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedContextPathPublicationOutcome::Ready(
        duplicate_publication,
    ) = operation
        .ready
        .publish_context_paths(
            inputs_for(vec![first.clone(), first.clone()]),
            &live,
            &duplicate_session,
        )
        .unwrap()
    else {
        panic!("identical derivations must deduplicate")
    };
        assert_ne!(first_publication.token, duplicate_publication.token);
        assert_eq!(
            duplicate_session.finish(()).work().scope_nodes,
            2 * first_session.finish(()).work().scope_nodes
        );
        let before = count();
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let error = match operation.ready.publish_context_paths(
            inputs_for(vec![first, conflict]),
            &live,
            &session,
        ) {
            Err(error) => error,
            Ok(_) => panic!("conflicting descriptor completion must reject publication"),
        };
        assert!(error.to_string().contains("conflicting derivations"));
        assert_eq!(count(), before);
        assert_eq!(
            session.finish(()).work().scope_nodes,
            duplicate_session.finish(()).work().scope_nodes
        );
    }

    // TEMPORARY G1 prototype: delete in G3.
    #[test]
    fn g1_impl_header_trait_locator_prototype() {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind;
        let source = "pub trait G1Contract {} pub struct G1Item; impl G1Contract for G1Item {}";
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_source(source);
        let facts = &fixture.consumer_facts;
        let site = site_for_identifier(
            facts,
            "G1Contract",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Type,
        );
        let site = &facts.sites[site.index()];
        assert_eq!(site.kind, ResolutionSiteKind::TypeReference);
        let locator = SelectedSemanticLocator::for_reference_range_in_namespace(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            site.start_byte,
            site.end_byte,
            ResolutionNamespace::Type,
        );
        let cancellation = CancellationToken::new();
        let mut operation = fixture.open_ready(&cancellation);
        let answers = operation
            .resolve_rust_references_for_caller_bounded_per_locator(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &[&locator],
                ReceiverAnalysisBudget::default(),
                &cancellation,
            )
            .unwrap();
        let [
            BoundedResolution::Complete {
                value:
                    SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Native(
                            SelectedResolutionLocated::Found(answers),
                        ),
                    ),
                ..
            },
        ] = <[_; 1]>::try_from(answers).unwrap_or_else(|_| panic!("expected one answer"))
        else {
            panic!("impl header must resolve")
        };
        let answer = only_rust_point_answer(answers);
        assert_eq!(
            answer.resolution.completion(),
            &ResolutionCompletion::Complete
        );
        assert_eq!(answer.definitions.len(), 1);
        assert_eq!(answer.definitions[0].identifier(), "G1Contract");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14063: prefix ownership rejected supported aliases and admitted known route subsets"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "verify persisted Rust route ownership in the selected test fixture"
    )]
    pub(crate) fn external_alias_coverage_is_stable_child_first_parent_first_and_real_memo_reuse() {
        use brokk_bifrost_analysis::analyzer::resolution::FactResolutionAnswer;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind;
        let suffix = "
use std::boxed::Box as Heap;
pub struct Service; impl Service { pub fn route_run(&self) {} }
fn first(value: Heap<Service>) { value.route_run(); }
fn second(value: Heap<Service>) { value.route_run(); }
type DeepFirst = std::boxed::Box<Service>;
type DeepSecond = std::boxed::Box<Service>;
use std::boxed as boxed_alias;
type Direct = boxed_alias::Box<Service>;
use std as standard;
type RootAlias = standard::boxed::Box<Service>;
use standard::collections as hidden;
type Composed = hidden::boxed::Box<Service>;
pub mod tree { pub mod inner { pub struct Item; } }
use crate::tree as branch;
type LocalFirst = branch::inner::Item;
type LocalSecond = branch::inner::Item;
";
        let mut fixture = RustRootResolutionOperationFixture::new();
        // The base fixture checks its indexed bridge inventory. Publish the
        // external imports through the same update path used for edited source.
        fixture.replace_persisted_consumer_source(&format!("{RUST_ROOT_CONSUMER_SOURCE}{suffix}"));
        let facts = &fixture.consumer_facts;
        let mut parents = Vec::new();
        let mut children = Vec::new();
        for identifier in &facts.identifiers {
            if identifier.role != ResolutionIdentifierRole::Reference {
                continue;
            }
            let spelling = &facts.names[identifier.name.index()].spelling;
            let site = &facts.sites[identifier.site.index()];
            let locator = SelectedSemanticLocator::for_reference_range(
                "rust",
                RUST_ROOT_CONSUMER_PATH,
                site.start_byte,
                site.end_byte,
            );
            if spelling == "Heap"
                && identifier.namespace == ResolutionNamespace::Type
                && site.kind == ResolutionSiteKind::TypeReference
            {
                parents.push(locator);
            } else if spelling == "route_run"
                && identifier.namespace == ResolutionNamespace::Callable
            {
                children.push(locator);
            }
        }
        assert_eq!(parents.len(), 2, "two actual alias type references");
        assert_eq!(
            children.len(),
            2,
            "two actual member references share the import"
        );
        let service = site_for_identifier(
            facts,
            "route_run",
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Value,
        );
        let expected_service = facts
            .definition_units
            .iter()
            .find(|unit| unit.declaration == service)
            .unwrap()
            .unit
            .clone();
        let cancellation = CancellationToken::new();
        let take = |answer| -> FactResolutionAnswer {
            let BoundedResolution::Complete {
                value:
                    SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Native(
                            SelectedResolutionLocated::Found(answers),
                        ),
                    ),
                ..
            } = answer
            else {
                panic!("actual alias batch must complete");
            };
            let answer = only_rust_point_answer(answers);
            if answer
                .resolution
                .site_metadata()
                .is_some_and(|site| site.namespace() == ResolutionNamespace::Callable)
            {
                assert_eq!(
                    answer.definitions.as_slice(),
                    std::slice::from_ref(&expected_service),
                    "exact Service.route_run target"
                );
            }
            answer.resolution
        };
        use brokk_bifrost_store::analyzer::store::language_support::{
            SelectedExternalRouteCoverage as Coverage, SelectedTypeHeadSource,
        };
        let committed_routes = |ready: &dyn SelectedTypeHeadSource,
                                answer: &FactResolutionAnswer| {
            let mut rows = Vec::new();
            if let ResolutionCompletion::Incomplete(reasons) = answer.binding().completion() {
                for reason in reasons {
                    if let ResolutionIncompleteReason::OpenBoundary { semantic, .. } = reason {
                        let row = ready.external_type_import_routes(*semantic);
                        if row.coverage != Coverage::Unrecorded {
                            rows.push((*semantic, row));
                        }
                    }
                }
            }
            rows
        };
        let mut child_first = fixture.open_ready(&cancellation);
        // Stop a real alias request with no funded resolution round, then use
        // the same owner below. Preliminary metadata must not poison it.
        let suspended = child_first
            .resolve_rust_reference_for_caller_bounded(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &parents[0],
                ReceiverAnalysisBudget {
                    max_resolution_rounds: 0,
                    ..ReceiverAnalysisBudget::default()
                },
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut ResolutionBatchMetrics::default(),
            )
            .unwrap();
        assert!(matches!(
            suspended,
            BoundedResolution::Exceeded {
                limit: ReceiverBudgetLimit::ResolutionRounds,
                ..
            }
        ));
        assert_eq!(child_first.ready.operation_demand_state.hits_for_test(), 0);
        // Shared batch, with both dependents admitted ahead of their alias.
        let values = child_first
            .resolve_rust_references_for_caller_bounded_per_locator(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &[&children[0], &children[1], &parents[0]],
                ReceiverAnalysisBudget::default(),
                &cancellation,
            )
            .unwrap();
        assert_eq!(values.len(), 3);
        let mut values = values;
        let parent_answer = take(values.pop().unwrap());
        let child_routes = committed_routes(&child_first.ready, &parent_answer);
        assert!(
            !child_routes.is_empty(),
            "the actual import association was committed"
        );
        let child_answers = values.into_iter().map(&take).collect::<Vec<_>>();
        for answer in &child_answers {
            assert_eq!(answer.completion(), &ResolutionCompletion::Complete);
            assert_eq!(
                answer.binding().targets().len(),
                1,
                "positive payload target retained"
            );
        }
        let before = child_first.ready.operation_demand_state.hits_for_test();
        let warm = child_first
            .resolve_rust_reference_for_caller_bounded(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &children[0],
                ReceiverAnalysisBudget::default(),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut ResolutionBatchMetrics::default(),
            )
            .unwrap();
        assert_eq!(take(warm), child_answers[0]);
        assert!(
            child_first.ready.operation_demand_state.hits_for_test() > before,
            "real completed-root hit"
        );
        let mut parent_first = fixture.open_ready(&cancellation);
        assert_eq!(parent_first.ready.operation_demand_state.hits_for_test(), 0);
        let values = parent_first
            .resolve_rust_references_for_caller_bounded_per_locator(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &[&parents[0], &children[0], &children[1]],
                ReceiverAnalysisBudget::default(),
                &cancellation,
            )
            .unwrap();
        let mut values = values.into_iter();
        let cold_parent = take(values.next().unwrap());
        assert_eq!(cold_parent, parent_answer);
        assert_eq!(
            committed_routes(&parent_first.ready, &cold_parent),
            child_routes
        );
        let cold_answers = values.map(&take).collect::<Vec<_>>();
        assert_eq!(
            cold_answers, child_answers,
            "all identities, projections and typed causes agree"
        );
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let before = parent_first.ready.operation_demand_state.hits_for_test();
        assert!(matches!(
            parent_first
                .resolve_rust_reference_for_caller_bounded(
                    Path::new(RUST_ROOT_CONSUMER_PATH),
                    &children[0],
                    ReceiverAnalysisBudget::default(),
                    &cancelled,
                    &mut SelectedResolutionContextMetrics,
                    &mut ResolutionBatchMetrics::default()
                )
                .unwrap(),
            BoundedResolution::Cancelled { .. }
        ));
        assert_eq!(
            parent_first.ready.operation_demand_state.hits_for_test(),
            before,
            "cancelled work cannot publish or consume a completed-root answer"
        );
        // Select the authored Type routes by the declarations that own them.
        // Interior prefix occurrences and import target tokens cannot stand
        // in for the terminal of a different declaration.
        let locate_type = |site: ResolutionSiteId| {
            let site = &facts.sites[site.index()];
            assert_eq!(site.kind, ResolutionSiteKind::TypeReference);
            SelectedSemanticLocator::for_reference_range_in_namespace(
                "rust",
                RUST_ROOT_CONSUMER_PATH,
                site.start_byte,
                site.end_byte,
                ResolutionNamespace::Type,
            )
        };
        let type_name = |site| {
            let names = facts
                .identifiers
                .iter()
                .filter(|id| {
                    id.site == site
                        && id.role == ResolutionIdentifierRole::Reference
                        && id.namespace == ResolutionNamespace::Type
                        && facts.sites[id.site.index()].kind == ResolutionSiteKind::TypeReference
                })
                .collect::<Vec<_>>();
            let [name] = names.as_slice() else {
                panic!("expected one positioned Type identifier at {site:?}: {names:?}");
            };
            facts.names[name.name.index()].spelling.as_str()
        };
        let reference_segments = |site| {
            let mut segments = facts
                .root_reference_segments
                .iter()
                .filter(|segment| segment.reference == site)
                .collect::<Vec<_>>();
            segments.sort_unstable_by_key(|segment| segment.position);
            segments
                .into_iter()
                .map(|segment| facts.names[segment.name.index()].spelling.as_str())
                .collect::<Vec<_>>()
        };
        let cases = [
            (
                "DeepFirst",
                "Box",
                "boxed",
                Some("std"),
                Some(Coverage::KnownComplete),
            ),
            (
                "DeepSecond",
                "Box",
                "boxed",
                Some("std"),
                Some(Coverage::KnownComplete),
            ),
            (
                "Direct",
                "Box",
                "boxed_alias",
                None,
                Some(Coverage::KnownComplete),
            ),
            (
                "RootAlias",
                "Box",
                "boxed",
                Some("standard"),
                Some(Coverage::Incomplete),
            ),
            (
                "Composed",
                "Box",
                "boxed",
                Some("hidden"),
                Some(Coverage::Incomplete),
            ),
            ("LocalFirst", "Item", "inner", Some("branch"), None),
            ("LocalSecond", "Item", "inner", Some("branch"), None),
        ];
        struct QualifiedCase {
            owner: &'static str,
            child_site: ResolutionSiteId,
            parent_site: ResolutionSiteId,
            child: SelectedSemanticLocator,
            parent: SelectedSemanticLocator,
            inline_parent: bool,
            coverage: Option<Coverage>,
        }
        let mut qualified = Vec::new();
        for (owner, terminal, prefix, head, coverage) in cases {
            let owners = facts
                .identifiers
                .iter()
                .filter(|id| {
                    id.role == ResolutionIdentifierRole::Declaration
                        && id.namespace == ResolutionNamespace::Type
                        && facts.names[id.name.index()].spelling == owner
                })
                .collect::<Vec<_>>();
            let [declaration] = owners.as_slice() else {
                panic!("{owner}: expected one Type declaration, got {owners:?}");
            };
            let terminals = facts
                .root_references
                .iter()
                .filter(|root| {
                    facts.sites[root.reference.index()].kind == ResolutionSiteKind::TypeReference
                        && facts.reference_owners.iter().any(|association| {
                            association.reference == root.reference
                                && association.owner == Some(declaration.site)
                        })
                        && type_name(root.reference) == terminal
                })
                .collect::<Vec<_>>();
            let [root] = terminals.as_slice() else {
                panic!("{owner}: expected one authored {terminal} root, got {terminals:?}");
            };
            let parent = root
                .prefix_reference
                .expect("qualified Type root has a positioned parent");
            assert!(
                facts.reference_owners.iter().any(|association| {
                    association.reference == parent && association.owner == Some(declaration.site)
                }),
                "{owner}: the prefix belongs to the same declaration"
            );
            assert_eq!(type_name(parent), prefix, "{owner}");
            assert_eq!(reference_segments(root.reference), [prefix], "{owner}");
            let parent_roots = facts
                .root_references
                .iter()
                .filter(|row| row.reference == parent)
                .collect::<Vec<_>>();
            if let Some(head) = head {
                let [inline] = parent_roots.as_slice() else {
                    panic!("{owner}: expected one inline parent root, got {parent_roots:?}");
                };
                assert!(inline.prefix_reference.is_none(), "{owner}");
                assert_eq!(reference_segments(parent), [head], "{owner}");
            } else {
                assert!(
                    parent_roots.is_empty(),
                    "{owner}: the direct alias parent is lexical"
                );
            }
            qualified.push(QualifiedCase {
                owner,
                child_site: root.reference,
                parent_site: parent,
                child: locate_type(root.reference),
                parent: locate_type(parent),
                inline_parent: head.is_some(),
                coverage,
            });
        }

        // The direct two-segment reference continues from the named import.
        // Select the actual Type import token using its source-owned demand
        // and target, then read its mounted identity from the selected catalog.
        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::root_import_token_identity;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportDemandTarget;
        let named_type_import = |alias, route: &[&str], target| {
            let imports = facts
                .root_import_demand_targets
                .iter()
                .filter(|row| {
                    row.namespace == ResolutionNamespace::Type
                        && facts.names[row.name.index()].spelling == alias
                })
                .collect::<Vec<_>>();
            let [import] = imports.as_slice() else {
                panic!("{alias}: expected one named Type import, got {imports:?}");
            };
            let ResolutionRootImportDemandTarget::NamedReference(imported) = import.target else {
                panic!("{alias}: expected a structured named import target");
            };
            let targets = facts
                .identifiers
                .iter()
                .filter(|id| {
                    id.site == imported
                        && id.role == ResolutionIdentifierRole::Reference
                        && id.namespace == ResolutionNamespace::Type
                })
                .collect::<Vec<_>>();
            let [identifier] = targets.as_slice() else {
                panic!("{alias}: expected one authored Type target, got {targets:?}");
            };
            assert_eq!(
                facts.sites[imported.index()].kind,
                ResolutionSiteKind::ImportDeclaration
            );
            assert_eq!(facts.names[identifier.name.index()].spelling, target);
            assert_eq!(reference_segments(imported).as_slice(), route, "{alias}");
            import.import_site
        };
        let direct_import = named_type_import("boxed_alias", &["std"], "boxed");
        named_type_import("standard", &[], "std");
        named_type_import("hidden", &["standard"], "collections");
        let direct_import_identity =
            root_import_token_identity(direct_import, ResolutionNamespace::Type)
                .fragment_local_digest();
        let declaration = site_for_identifier(
            facts,
            "Item",
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Type,
        );
        let expected_item = facts
            .definition_units
            .iter()
            .find(|unit| unit.declaration == declaration)
            .unwrap()
            .unit
            .clone();
        let mut deep_child = fixture.open_ready(&cancellation);
        let mut deep_parent = fixture.open_ready(&cancellation);
        let mut child_order = qualified
            .iter()
            .flat_map(|case| [&case.child, &case.parent])
            .collect::<Vec<_>>();
        let mut parent_order = qualified
            .iter()
            .flat_map(|case| [&case.parent, &case.child])
            .collect::<Vec<_>>();
        // Query the same source parent explicitly twice while it is also a
        // dependency of the first child.
        child_order.push(&qualified[0].parent);
        parent_order.push(&qualified[0].parent);
        let first = deep_child
            .resolve_rust_references_for_caller_bounded_per_locator(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &child_order,
                ReceiverAnalysisBudget::default(),
                &cancellation,
            )
            .unwrap();
        let second = deep_parent
            .resolve_rust_references_for_caller_bounded_per_locator(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &parent_order,
                ReceiverAnalysisBudget::default(),
                &cancellation,
            )
            .unwrap();
        let native = |answer| {
            let BoundedResolution::Complete {
                value:
                    SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Native(
                            SelectedResolutionLocated::Found(answers),
                        ),
                    ),
                ..
            } = answer
            else {
                panic!("qualified Type batch completes natively")
            };
            let answer = only_rust_point_answer(answers);
            (answer.resolution, answer.definitions)
        };
        let first = first.into_iter().map(&native).collect::<Vec<_>>();
        let second = second.into_iter().map(&native).collect::<Vec<_>>();
        assert_eq!(first.len(), child_order.len());
        assert_eq!(second.len(), parent_order.len());
        assert_eq!(
            first.last(),
            second.last(),
            "shared parent outcome is order independent"
        );
        assert_eq!(
            first.last(),
            Some(&first[1]),
            "duplicate of the actual first parent"
        );
        for (index, case) in qualified.iter().enumerate() {
            let name = case.owner;
            assert_eq!(first[2 * index], second[2 * index + 1], "{name} child");
            assert_eq!(first[2 * index + 1], second[2 * index], "{name} parent");
        }

        use brokk_bifrost_analysis::analyzer::resolution::batch::CandidatePathIdentity;
        use brokk_bifrost_analysis::analyzer::resolution::selected_context::{
            SelectedRootPathHalf, classify_selected_root_path_half,
        };
        use brokk_bifrost_analysis::analyzer::resolution::{BindingFragmentId, PartialPathId};
        use brokk_bifrost_analysis::analyzer::structural::BoundaryStatus;
        use brokk_bifrost_store::analyzer::store::resolution_prepare::resolution_rows::namespace_code;

        for (answers, operation, parent_first) in
            [(&first, &deep_child, false), (&second, &deep_parent, true)]
        {
            let ready = &operation.ready;
            let lexical = ready.lexical_source();
            let conn = ready.inventory.connection();
            let (ordinal, blob): (u32, i64) = conn.query_row(
                "SELECT mount_ordinal,blob_id FROM selected_resolution_mounts WHERE persisted_relative_path=?1",
                [RUST_ROOT_CONSUMER_PATH], |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            let fragment = BindingFragmentId::at_ordinal(ordinal);
            // Positioned continuations carry a reference semantic in the
            // stack. Their raw candidate paths are authoritative even when
            // the spelling-only route index has no row for the continuation.
            let mut root_path = conn.prepare_cached(
                "SELECT path.path FROM resolution_paths path
                 JOIN resolution_identities demand ON demand.id=path.root_terminal
                 WHERE path.blob_id=?1 AND path.start_node=?2 AND path.end_node=-1 AND demand.namespace=?3",
            ).unwrap();
            let mut root_token = |site: ResolutionSiteId| {
                let keys = root_path
                    .query_map(
                        rusqlite::params![
                            blob,
                            site.get(),
                            namespace_code(ResolutionNamespace::Type)
                        ],
                        |row| row.get::<_, u32>(0),
                    )
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                let [key] = keys.as_slice() else {
                    panic!("expected one persisted Type root path at {site:?}, got {keys:?}");
                };
                let candidate =
                    CandidatePathIdentity::new(fragment, PartialPathId::local(ordinal, *key));
                let paths = lexical
                    .hydrate_candidate_paths(&[candidate], &cancellation)
                    .unwrap();
                let [(identity, path)] = paths.as_slice() else {
                    panic!("expected one hydrated Type root at {site:?}, got {paths:?}");
                };
                let Some(SelectedRootPathHalf::Reference { token, .. }) =
                    classify_selected_root_path_half(&lexical, *identity, path, &cancellation)
                        .unwrap()
                else {
                    panic!("selected Type route at {site:?} has no reference owner");
                };
                token
            };
            let import_key: u32 = conn.query_row(
                "SELECT local_key FROM resolution_semantic_catalog WHERE blob_id=?1 AND identity_digest=?2 AND import_source_site=?3",
                rusqlite::params![blob, direct_import_identity.as_slice(), direct_import.get()],
                |row| row.get(0),
            ).unwrap();
            let import_token = SemanticId::local(ordinal, import_key);
            for (index, case) in qualified.iter().enumerate() {
                let name = case.owner;
                let pair = &answers[2 * index..2 * index + 2];
                let (child, parent) = if parent_first {
                    (&pair[1], &pair[0])
                } else {
                    (&pair[0], &pair[1])
                };
                for ((answer, _), site) in [(child, case.child_site), (parent, case.parent_site)] {
                    let metadata = answer.site_metadata().expect("native selected Type site");
                    assert_eq!(metadata.site(), site, "{name}");
                    assert_eq!(metadata.namespace(), ResolutionNamespace::Type, "{name}");
                }
                let Some(coverage) = case.coverage else {
                    assert_eq!(
                        child.0.completion(),
                        &ResolutionCompletion::Complete,
                        "{name}"
                    );
                    assert_eq!(
                        child.1.as_slice(),
                        std::slice::from_ref(&expected_item),
                        "{name}"
                    );
                    continue;
                };
                let child_token = root_token(case.child_site);
                let parent_token = if case.inline_parent {
                    root_token(case.parent_site)
                } else {
                    import_token
                };
                for ((answer, definitions), token, expected) in [
                    (child, child_token, &["std", "boxed", "Box"][..]),
                    (parent, parent_token, &["std", "boxed"][..]),
                ] {
                    assert!(
                        definitions.is_empty(),
                        "{name}: external Type has no native definition"
                    );
                    assert!(
                        answer.binding().targets().is_empty(),
                        "{name}: no invented binding"
                    );
                    let ResolutionCompletion::Incomplete(reasons) = answer.binding().completion()
                    else {
                        panic!("{name}: expected an external Type boundary, got {answer:?}");
                    };
                    assert!(
                        reasons.iter().any(|reason| matches!(
                            reason,
                            ResolutionIncompleteReason::OpenBoundary {
                                status: BoundaryStatus::ExternalDeclaredUnindexed,
                                ..
                            }
                        )),
                        "{name}: actual native typed external boundary, got {reasons:?}"
                    );
                    let route = ready.external_type_import_routes(token);
                    assert_eq!(
                        route.coverage, coverage,
                        "{name}: exact owner {token:?}: {route:?}"
                    );
                    if coverage == Coverage::KnownComplete {
                        let exact = expected
                            .iter()
                            .map(|segment| (*segment).to_owned())
                            .collect::<Vec<_>>();
                        assert_eq!(route.paths, [exact], "{name}: exact canonical owner path");
                    } else {
                        assert!(
                            matches!(answer.completion(), ResolutionCompletion::Incomplete(reasons)
                                if reasons.iter().any(|reason| matches!(reason,
                                    ResolutionIncompleteReason::OpenBoundary { status: BoundaryStatus::ExternalDeclaredUnindexed, .. }
                                ))
                            ),
                            "{name}: native projected answer retains the typed boundary"
                        );
                        assert!(
                            route.paths.is_empty(),
                            "{name}: no manufactured direct path: {route:?}"
                        );
                    }
                }
            }
        }
        let before = deep_child.ready.operation_demand_state.hits_for_test();
        let warm = deep_child
            .resolve_rust_reference_for_caller_bounded(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &qualified[0].child,
                ReceiverAnalysisBudget::default(),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut ResolutionBatchMetrics::default(),
            )
            .unwrap();
        assert_eq!(native(warm), first[0]);
        assert!(deep_child.ready.operation_demand_state.hits_for_test() > before);

        // Use the actual import token-to-site mapping for a positive typed
        // fallback. No assumed local key or source range stands in for provenance.
        use brokk_bifrost_analysis::analyzer::resolution::{SemanticId, SharedNameId};
        use brokk_bifrost_store::analyzer::store::language_support::SelectedTypeOwner;
        use brokk_bifrost_store::analyzer::store::resolution_operation::demand_closure::ContextAssociation;
        let proof = fixture.open_ready(&cancellation);
        assert!(matches!(
            proof
                .rust_test_crate_context(fixture.profile.clone(), &cancellation)
                .unwrap(),
            SelectedRustFileContextOutcome::Ready { .. }
        ));
        let (ordinal, blob): (u32, i64) = proof.ready.inventory.connection().query_row(
            "SELECT mount_ordinal,blob_id FROM selected_resolution_mounts WHERE persisted_relative_path=?1",
            [RUST_ROOT_CONSUMER_PATH], |row| Ok((row.get(0)?,row.get(1)?))).unwrap();
        let heap_import = named_type_import("Heap", &["std", "boxed"], "Box");
        let heap_identity = root_import_token_identity(heap_import, ResolutionNamespace::Type)
            .fragment_local_digest();
        let (scope, local): (u32, u32) = proof.ready.inventory.connection().query_row(
            "SELECT route.root_scope,catalog.local_key FROM resolution_root_imports route
             JOIN resolution_semantic_catalog catalog ON catalog.blob_id=route.blob_id AND catalog.import_source_site=route.import_site
             WHERE route.blob_id=?1 AND route.import_site=?2 AND catalog.identity_digest=?3",
            rusqlite::params![blob, heap_import.get(), heap_identity.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        let boundary = SemanticId::local(ordinal, local);
        let path = vec!["std".to_owned(), "boxed".to_owned(), "Box".to_owned()];
        assert_eq!(
            proof
                .ready
                .typed_source()
                .rust_external_type_import_path(boundary, &cancellation)
                .unwrap(),
            Some(path.clone())
        );
        assert!(
            matches!(SelectedTypeHeadSource::selected_owner(&proof.ready,boundary,&cancellation).unwrap(), Some(SelectedTypeOwner::ExternalPath(p)) if p == path)
        );
        let associate = |coverage, paths| {
            ContextAssociation::ExternalTypeImport {
                lookup: SemanticId::shared_name(SharedNameId::interned(1)),
                boundary,
                coverage,
                paths,
            }
            .record_rust_for_test(&proof.ready.context_identities)
        };
        associate(Coverage::KnownComplete, vec![path.clone()]);
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::wrapper_head_coverage_for_test;
        let supported = wrapper_head_coverage_for_test(&proof.ready, boundary, &cancellation)
            .unwrap()
            .unwrap();
        assert!(!supported.0.is_empty());
        assert_eq!(supported.2, ResolutionCompletion::Complete);
        ContextAssociation::ExternalTypeImport {
            lookup: SemanticId::shared_name(SharedNameId::interned(1)),
            boundary,
            coverage: Coverage::Incomplete,
            paths: Vec::new(),
        }
        .record_rust_for_test(&proof.ready.context_identities);
        // The underlying immutable typed read remains positive, so None below
        // really is the coverage veto rather than an absent fallback fixture.
        assert_eq!(
            proof
                .ready
                .typed_source()
                .rust_external_type_import_path(boundary, &cancellation)
                .unwrap(),
            Some(path.clone())
        );
        assert!(
            SelectedTypeHeadSource::selected_owner(&proof.ready, boundary, &cancellation)
                .unwrap()
                .is_none()
        );
        let partial = wrapper_head_coverage_for_test(&proof.ready, boundary, &cancellation)
            .unwrap()
            .unwrap();
        assert_eq!(
            partial.0, supported.0,
            "retain the independently known payload"
        );
        assert!(partial.1);
        assert!(partial.2.contains_reason(ResolutionIncompleteReason::OpenBoundary {
            semantic: boundary,
            status: brokk_bifrost_analysis::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
         provenance: None,}));

        // Real producer details cross the decoder into the same metadata
        // predicate used before empty_target's lexical replacement.
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::RustCrateRows;
        let rows = RustCrateRows::new(&proof.ready);
        let details: Vec<String> = proof.ready.inventory.connection().prepare_cached(
            "SELECT json(gap.detail) FROM rust_resolution_unit_summary_gaps gap JOIN selected_rust_unit_summaries selected ON selected.summary_id=gap.summary_id WHERE gap.subject='crate::Heap' AND gap.gap_kind='open_export_inventory'").unwrap().query_map([],|row|row.get(0)).unwrap().collect::<std::result::Result<_,_>>().unwrap();
        assert!(!details.is_empty());
        let (decoded, coverage) = rows.inventory_route_coverage_for_test(details).unwrap();
        assert!(
            matches!(decoded, ResolutionCompletion::Incomplete(_)),
            "the honest external boundary is NOT lexical Complete"
        );
        assert_eq!(coverage, Coverage::KnownComplete);
        let routes = rows
            .import_route_coverage_for_test(blob, scope, "Heap", &cancellation)
            .unwrap()
            .unwrap();
        assert_eq!(routes.coverage, Coverage::KnownComplete);
        assert!(routes.paths.contains(&path));

        for (label, extra) in [
            (
                "cfg",
                "#[cfg(unknown_build_flag)] use std::sync::Arc as Heap;",
            ),
            ("unplaced", "mod absent; use crate::absent::Other as Heap;"),
            (
                "ambiguity",
                "mod left { pub type Candidate = u8; } mod right { pub type Candidate = u16; } use crate::left::Candidate as Heap; use crate::right::Candidate as Heap;",
            ),
            ("unrelated-glob", "use engine::model::*;"),
            ("empty-glob", "mod empty {} use crate::empty::*;"),
        ] {
            let mut negative = RustRootResolutionOperationFixture::new();
            negative.replace_persisted_consumer_source(&format!(
                "use std::boxed::Box as Heap;\n{extra}\npub fn guard(_: Heap<u8>) {{}}\n"
            ));
            let operation = negative.open_ready(&cancellation);
            assert!(matches!(
                operation
                    .rust_test_crate_context(negative.profile.clone(), &cancellation)
                    .unwrap(),
                SelectedRustFileContextOutcome::Ready { .. }
            ));
            let (blob,scope): (i64,u32) = operation.ready.inventory.connection().query_row(
                "SELECT mount.blob_id,route.root_scope FROM selected_resolution_mounts mount JOIN resolution_root_imports route ON route.blob_id=mount.blob_id WHERE mount.persisted_relative_path=?1 AND route.bound_name='Heap' ORDER BY route.import_site LIMIT 1",
                [RUST_ROOT_CONSUMER_PATH], |row|Ok((row.get(0)?,row.get(1)?))).unwrap();
            let rows = RustCrateRows::new(&operation.ready);
            let route = rows
                .import_route_coverage_for_test(blob, scope, "Heap", &cancellation)
                .unwrap()
                .unwrap();
            assert!(
                route.paths.contains(&path),
                "{label}: known alternative must survive"
            );
            if matches!(label, "unrelated-glob" | "empty-glob") {
                let actual = brokk_bifrost_store::analyzer::store::resolution_operation::imports::named_routes(
                    operation.ready.inventory.connection(),blob,scope,"Heap",&cancellation).unwrap().unwrap();
                assert!(
                    actual.iter().any(|row| row.kind == "glob"),
                    "{label}: scope must include a same-scope glob"
                );
                assert_eq!(
                    route.coverage,
                    Coverage::KnownComplete,
                    "{label}: explicit named Type import shadows same-scope globs"
                );
                assert_eq!(route.paths, vec![path.clone()]);
                // A glob-only scope with no named binding for the name stays Incomplete.
                let glob_only = rows
                    .import_route_coverage_for_test(blob, scope, "UnboundByName", &cancellation)
                    .unwrap()
                    .unwrap();
                assert_eq!(glob_only.coverage, Coverage::Incomplete);
                assert!(glob_only.paths.is_empty());
            } else {
                let details = operation.ready.inventory.connection().prepare_cached(
                    "SELECT json(gap.detail) FROM rust_resolution_unit_summary_gaps gap JOIN selected_rust_unit_summaries selected ON selected.summary_id=gap.summary_id WHERE gap.subject IN ('crate','crate::Heap','crate::absent') AND gap.gap_kind IN ('open_export_inventory','unknown_activation','unplaced_module','duplicate_placement')").unwrap().query_map([],|row|row.get::<_,String>(0)).unwrap().collect::<std::result::Result<Vec<_>,_>>().unwrap();
                assert!(
                    !details.is_empty(),
                    "{label}: actual producer evidence required"
                );
                let (completion, covered) =
                    rows.inventory_route_coverage_for_test(details).unwrap();
                assert_eq!(
                    covered,
                    Coverage::Incomplete,
                    "{label}: mixed obligations cannot disappear: {completion:?}"
                );
                assert!(matches!(completion, ResolutionCompletion::Incomplete(_)));
            }
            let stop = CancellationToken::new();
            stop.cancel();
            assert!(
                rows.import_route_coverage_for_test(blob, scope, "Heap", &stop)
                    .unwrap()
                    .is_none()
            );
        }

        // A cfg-gated named import beside a same-scope glob does not shadow the
        // glob in every cfg context; the competing glob demand keeps coverage Incomplete.
        let mut cfg_with_glob = RustRootResolutionOperationFixture::new();
        cfg_with_glob.replace_persisted_consumer_source(
            "#[cfg(not(test))] use std::boxed::Box as Heap;\nuse engine::model::*;\npub fn guard(_: Heap<u8>) {}\n",
        );
        let operation = cfg_with_glob.open_ready(&cancellation);
        assert!(matches!(
            operation
                .rust_test_crate_context(cfg_with_glob.profile.clone(), &cancellation)
                .unwrap(),
            SelectedRustFileContextOutcome::Ready { .. }
        ));
        let (blob, scope): (i64, u32) = operation
            .ready
            .inventory
            .connection()
            .query_row(
                "SELECT mount.blob_id, route.root_scope FROM selected_resolution_mounts mount JOIN resolution_root_imports route ON route.blob_id=mount.blob_id WHERE mount.persisted_relative_path=?1 AND route.bound_name='Heap' ORDER BY route.import_site LIMIT 1",
                [RUST_ROOT_CONSUMER_PATH],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let rows = RustCrateRows::new(&operation.ready);
        let route = rows
            .import_route_coverage_for_test(blob, scope, "Heap", &cancellation)
            .unwrap()
            .unwrap();
        assert!(route.paths.contains(&path));
        assert_eq!(
            route.coverage,
            Coverage::Incomplete,
            "cfg-gated named import beside competing glob must stay Incomplete: {route:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14063: an undecided crate-root extern alias of std published the spelled root route as KnownComplete"
    )]
    pub(crate) fn undecided_absolute_std_root_keeps_route_coverage_incomplete() {
        use brokk_bifrost_analysis::analyzer::resolution::FactResolutionAnswer;
        use brokk_bifrost_store::analyzer::store::language_support::{
            SelectedExternalRouteCoverage as Coverage, SelectedTypeHeadSource,
        };
        let cancellation = CancellationToken::new();
        // `::std::boxed` is the positioned prefix of the Box terminal; its own
        // root is the route-less spelling `[std]` under the Absolute anchor.
        let routes_of_prefix = |extra: &str| {
            let mut fixture = RustRootResolutionOperationFixture::new();
            fixture.replace_persisted_consumer_source(&format!(
                "{RUST_ROOT_CONSUMER_SOURCE}{extra}\ntype Probe = ::std::boxed::Box<u8>;\n"
            ));
            let facts = &fixture.consumer_facts;
            let prefixes = facts
                .identifiers
                .iter()
                .filter(|id| {
                    id.role == ResolutionIdentifierRole::Reference
                        && id.namespace == ResolutionNamespace::Type
                        && facts.names[id.name.index()].spelling == "boxed"
                })
                .collect::<Vec<_>>();
            let [prefix] = prefixes.as_slice() else {
                panic!("expected one positioned boxed prefix: {prefixes:?}");
            };
            let site = &facts.sites[prefix.site.index()];
            let locator = SelectedSemanticLocator::for_reference_range_in_namespace(
                "rust",
                RUST_ROOT_CONSUMER_PATH,
                site.start_byte,
                site.end_byte,
                ResolutionNamespace::Type,
            );
            let mut operation = fixture.open_ready(&cancellation);
            let answer = operation
                .resolve_rust_reference_for_caller_bounded(
                    Path::new(RUST_ROOT_CONSUMER_PATH),
                    &locator,
                    ReceiverAnalysisBudget::default(),
                    &cancellation,
                    &mut SelectedResolutionContextMetrics,
                    &mut ResolutionBatchMetrics::default(),
                )
                .unwrap();
            let BoundedResolution::Complete {
                value:
                    SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Native(
                            SelectedResolutionLocated::Found(answers),
                        ),
                    ),
                ..
            } = answer
            else {
                panic!("{extra}: the prefix request must complete");
            };
            let resolution: FactResolutionAnswer = only_rust_point_answer(answers).resolution;
            let ready: &dyn SelectedTypeHeadSource = &operation.ready;
            let mut rows = Vec::new();
            if let ResolutionCompletion::Incomplete(reasons) = resolution.binding().completion() {
                for reason in reasons {
                    if let ResolutionIncompleteReason::OpenBoundary { semantic, .. } = reason {
                        let row = ready.external_type_import_routes(*semantic);
                        if row.coverage != Coverage::Unrecorded {
                            rows.push((row.coverage, row.paths));
                        }
                    }
                }
            }
            rows
        };
        let std_boxed = vec!["std".to_owned(), "boxed".to_owned()];
        let decided = routes_of_prefix("");
        assert!(
            decided.contains(&(Coverage::KnownComplete, vec![std_boxed.clone()])),
            "control: the decided standard root publishes its spelled route: {decided:?}"
        );
        let undecided = routes_of_prefix("#[cfg(unknown_build_flag)] extern crate engine as std;");
        assert!(
            undecided
                .iter()
                .all(|(coverage, _)| *coverage != Coverage::KnownComplete),
            "an undecided std root cannot certify std::boxed: {undecided:?}"
        );
    }

    #[test]
    pub(crate) fn selected_resolution_operation_reuses_typed_roots_with_budget_and_cancellation_boundaries()
     {
        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::default();
        let reference = site_for_identifier(
            &fixture.consumer_facts,
            "alias",
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let range = fixture
            .consumer_facts
            .sites
            .iter()
            .find(|site| site.id == reference)
            .unwrap();
        let locator = SelectedSemanticLocator::for_reference_range(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            range.start_byte,
            range.end_byte,
        );
        let mut operation = fixture.open_ready(&cancellation);
        let mut answers = Vec::new();
        for _ in 0..3 {
            let BoundedResolution::Complete {
                value:
                    SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Native(
                            SelectedResolutionLocated::Found(answer),
                        ),
                    ),
                ..
            } = operation
                .resolve_rust_reference_for_caller_bounded(
                    Path::new(RUST_ROOT_CONSUMER_PATH),
                    &locator,
                    ReceiverAnalysisBudget::default(),
                    &cancellation,
                    &mut SelectedResolutionContextMetrics,
                    &mut ResolutionBatchMetrics::default(),
                )
                .unwrap()
            else {
                panic!("the repeated demand must complete");
            };
            answers.push(only_rust_point_answer(answer));
        }
        assert_eq!(answers[0].resolution, answers[1].resolution);
        assert_eq!(answers[1].resolution, answers[2].resolution);
        assert!(operation.ready.operation_demand_state.hits_for_test() > 0);
        let before = operation.ready.operation_demand_state.hits_for_test();
        // The completed-root memo key carries no work allowance (#13216), so a
        // request with none left still finds the completed root and answers
        // exactly as the funded ones did.
        let starved = operation
            .resolve_rust_reference_for_caller_bounded(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &locator,
                ReceiverAnalysisBudget {
                    max_resolution_rounds: 0,
                    ..ReceiverAnalysisBudget::default()
                },
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut ResolutionBatchMetrics::default(),
            )
            .unwrap();
        let BoundedResolution::Complete {
            value:
                SelectedRustCallerReferenceOutcome::Operation(
                    SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                        starved,
                    )),
                ),
            ..
        } = starved
        else {
            panic!("a memoized root completes without spending allowance");
        };
        assert_eq!(
            only_rust_point_answer(starved).resolution,
            answers[0].resolution
        );
        assert!(operation.ready.operation_demand_state.hits_for_test() > before);
        let before = operation.ready.operation_demand_state.hits_for_test();
        let fresh = fixture.open_ready(&cancellation);
        assert_eq!(fresh.ready.operation_demand_state.hits_for_test(), 0);
        drop(fresh);
        cancellation.cancel();
        let cancelled = operation
            .resolve_rust_reference_for_caller_bounded(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &locator,
                ReceiverAnalysisBudget::default(),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut ResolutionBatchMetrics::default(),
            )
            .unwrap();
        assert!(matches!(cancelled, BoundedResolution::Cancelled { .. }));
        assert_eq!(
            operation.ready.operation_demand_state.hits_for_test(),
            before
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn rust_blob_placement_activity_reads_selected_cfg_routes() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_access::RustBlobActivity::Active as Active;

        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_access::RustBlobActivity::Inactive as Inactive;

        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_access::RustBlobActivity::Unknown as Unknown;

        use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::explain_pin;

        use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;

        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context;
        use rusqlite::types::Value;

        let mut fixture = RustRootResolutionOperationFixture::new();
        let manifest = RustSelectedManifestMount::from_source(
        "app/Cargo.toml",
        "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[[test]]\nname='unit'\npath='src/lib.rs'\n",
    ).unwrap();
        ProjectFile::new(fixture._project_root.path(), "app/Cargo.toml")
            .write(std::str::from_utf8(manifest.source_bytes()).unwrap())
            .unwrap();
        fixture.selected_manifests = vec![manifest, fixture.selected_manifests[1].clone()].into();
        fixture.replace_persisted_consumer_and_sources(
        "mod normal;\n#[cfg(windows)] mod win;\n#[cfg(all(test, windows))] mod wintests;\n#[cfg(test)] mod tests;\n#[cfg(placement_reader_build_script)] mod undecided;\n",
        &[
            ("app/src/normal.rs", "pub fn normal() {}\n"),
            ("app/src/win.rs", "pub fn win() {}\n"),
            ("app/src/wintests.rs", "pub fn wintests() {}\n"),
            ("app/src/tests.rs", "pub fn tests() {}\n"),
            ("app/src/undecided.rs", "pub fn undecided() {}\n"),
            ("app/src/stray.rs", "pub fn stray() {}\n"),
        ],
    );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let conn = operation.ready.inventory.connection();
        assert!(
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM selected_rust_unit_summaries AS unit
         JOIN rust_resolution_unit_summary_contexts AS context USING(summary_id)
         JOIN resolution_unit_summary_members AS member USING(summary_id)
         WHERE context.target_kind='test' AND member.rel_path='app/src/tests.rs')",
                [],
                |row| row.get::<_, bool>(0),
            )
            .unwrap()
        );
        let windows = if cfg!(windows) { Active } else { Inactive };
        let expected = [
            ("app/src/normal.rs", Active),
            ("app/src/win.rs", windows),
            ("app/src/wintests.rs", windows),
            ("app/src/tests.rs", Active),
            ("app/src/undecided.rs", Unknown),
            ("app/src/stray.rs", Unknown),
        ];
        let expected = expected.map(|(path, activity)| {
            let blob = conn.query_row(
            "SELECT blob_id FROM selected_resolution_mounts WHERE persisted_relative_path=?1",
            [path], |row| row.get::<_, i64>(0),
        ).unwrap();
            (blob, activity)
        });
        let blobs = expected.map(|(blob, _)| blob);
        assert_eq!(
            operation.rust_blob_placement_activity(&blobs).unwrap(),
            expected
        );
        assert!(
            operation
                .rust_blob_placement_activity(&[])
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            operation
                .rust_blob_placement_activity(&[blobs[0], blobs[0], -1])
                .unwrap(),
            vec![(blobs[0], Active), (blobs[0], Active), (-1, Unknown)]
        );
        drop(operation);
        // Statistics installation writes sqlite_stat1, so plan against the
        // fixture writer with the same selected files rather than its reader.
        let conn = fixture.store.conn.lock().unwrap();
        fixture
            .store
            .select_writer_workspace_snapshots(&conn, &fixture.snapshots)
            .unwrap();
        prepare_pin_context(&conn);
        conn.execute(
            "INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,workspace_id,generation,
         storage_language,semantic_language,persisted_relative_path)
         SELECT row_number() OVER ()-1,blob.id,files.workspace_id,files.generation,
                'rust','rust',files.rel_path
         FROM selected_workspace_file_versions AS files
         JOIN blobs AS blob ON blob.blob_oid=files.blob_oid AND blob.lang=files.lang
          AND blob.generation=files.generation
         WHERE files.lang='rust'",
            [],
        )
        .unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL)
        .unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let mut query = pinned("rust_blob_placement_activity");
            query.params = vec![Value::Text(
                serde_json::to_string(&blobs.repeat(17)).unwrap(),
            )];
            let plan = explain_pin(&conn, &query);
            // The requested blob drives selected file versions; the member is
            // then reached by rel_path through the path index or by the
            // summary/member primary key. Both are bounded membership seeks.
            assert!(
                plan.iter().any(|row| {
                    row.contains("resolution_unit_summary_members_path (rel_path=?")
                        || row.contains(
                            "SEARCH members USING PRIMARY KEY (summary_id=? AND member_ordinal=?)",
                        )
                }),
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter()
                    .all(|row| !row.contains("SCAN placement") && !row.contains("SCAN gap")),
                "{state}: {plan:?}"
            );
        }
    }

    /// The reverse-reference gate (by blob) and the route index (by unit) read
    /// one definition of file activity, so they cannot disagree. The fixture
    /// holds the cases the gate's own SQL and a fold over the placement rows
    /// had answered differently: a file placed by two competing declarations of
    /// one module (an undecided `#[path]` twin), and the descendants of an
    /// inactive or undecided module, which have no `inactive_placement` gap.
    #[test]
    #[hardwon(
        "#11639: readers disagreed on activity for a descendant of an inactive module and for a module with an undecided twin; an overlay that re-activates a cfg-inactive module kept its callers dropped"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn rust_file_activity_has_one_definition_for_gate_and_route_index() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_access::RustBlobActivity::{
            Active, Inactive, Unknown,
        };
        use brokk_bifrost_store::analyzer::store::rust_unit_summaries::rust_unit_file_activity;

        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_and_sources(
            "mod normal;\n#[cfg(windows)] mod win;\n#[cfg(placement_reader_build_script)] mod undecided;\nmod dup;\n#[cfg(placement_reader_build_script)] #[path = \"dup_alt.rs\"] mod dup;\n#[cfg(placement_reader_build_script)] mod inl { mod inl_child; }\n#[cfg(any())] mod gone;\n",
            &[
                ("app/src/normal.rs", "pub fn normal() {}\n"),
                ("app/src/win.rs", "pub fn win() {}\n"),
                ("app/src/undecided.rs", "mod deep;\n#[cfg(any())] mod dead;\n"),
                ("app/src/undecided/deep.rs", "pub fn deep() {}\n"),
                ("app/src/undecided/dead.rs", "pub fn dead() {}\n"),
                ("app/src/dup.rs", "mod dup_child;\n"),
                ("app/src/dup/dup_child.rs", "pub fn dup_child() {}\n"),
                ("app/src/dup_alt.rs", "pub fn alt() {}\n"),
                ("app/src/inl/inl_child.rs", "pub fn inl_child() {}\n"),
                ("app/src/gone.rs", "mod gone_child;\n"),
                ("app/src/gone/gone_child.rs", "pub fn gone_child() {}\n"),
                ("app/src/stray.rs", "pub fn stray() {}\n"),
            ],
        );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let conn = operation.ready.inventory.connection();
        let windows = if cfg!(windows) { Active } else { Inactive };
        let expected = [
            ("app/src/lib.rs", Active),
            ("app/src/normal.rs", Active),
            ("app/src/win.rs", windows),
            ("app/src/undecided.rs", Unknown),
            ("app/src/undecided/deep.rs", Unknown),
            // Its own cfg is false whatever the undecided parent decides.
            ("app/src/undecided/dead.rs", Inactive),
            ("app/src/dup.rs", Unknown),
            ("app/src/dup/dup_child.rs", Unknown),
            ("app/src/dup_alt.rs", Unknown),
            ("app/src/inl/inl_child.rs", Unknown),
            ("app/src/gone.rs", Inactive),
            ("app/src/gone/gone_child.rs", Inactive),
            ("app/src/stray.rs", Unknown),
        ];
        let blobs = expected.map(|(path, _)| {
            conn.query_row(
                "SELECT blob_id FROM selected_resolution_mounts WHERE persisted_relative_path=?1",
                [path],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        });
        let by_blob = operation.rust_blob_placement_activity(&blobs).unwrap();
        assert_eq!(
            by_blob
                .iter()
                .map(|(_, activity)| *activity)
                .collect::<Vec<_>>(),
            expected
                .iter()
                .map(|(_, activity)| *activity)
                .collect::<Vec<_>>(),
            "{:?}",
            expected.map(|(path, _)| path)
        );

        // The route index asks the unit; every file the unit stores a placement
        // of gets the verdict the gate gives it.
        let unit: Vec<u8> = conn
            .query_row(
                "SELECT unit.unit_key FROM selected_rust_unit_summaries AS unit
                 JOIN rust_resolution_unit_summary_contexts AS context USING(summary_id)
                 JOIN resolution_unit_summary_members AS member USING(summary_id)
                 WHERE context.target_kind<>'detached' AND member.rel_path='app/src/lib.rs'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let unit: [u8; 32] = unit.try_into().unwrap();
        let snapshot = fixture.snapshots.get("rust").unwrap();
        let by_unit = rust_unit_file_activity(conn, snapshot, &unit).unwrap();
        let mut compared = 0;
        for (path, activity) in &by_unit {
            let (_, gate) = expected.iter().find(|(p, _)| p == path).unwrap();
            assert_eq!(activity, gate, "{path}");
            compared += 1;
        }
        assert_eq!(
            compared,
            expected.len() - 1,
            "stray.rs is in no real unit: {by_unit:?}"
        );
        drop(operation);

        // An overlay that re-activates the inactive modules edits their
        // declaring file, so the stored inactive rows are stale for the whole
        // unit: the gate must not drop the callers of those files.
        let edited = "mod normal;\nmod win;\n#[cfg(placement_reader_build_script)] mod undecided;\nmod dup;\n#[cfg(placement_reader_build_script)] #[path = \"dup_alt.rs\"] mod dup;\n#[cfg(placement_reader_build_script)] mod inl { mod inl_child; }\nmod gone;\n";
        let (state, _) = parsed_operation_source_state(
            fixture._project_root.path(),
            RUST_ROOT_CONSUMER_PATH,
            edited,
            &RustAdapter::for_tests(),
        );
        let content = fixture.publish_counterfactual_content(
            RUST_ROOT_CONSUMER_PATH,
            edited,
            &state,
            &cancellation,
        );
        let masks = [SelectedResolutionOverlayMask::replacement(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
        )];
        let overlaid = fixture.open_content_selected(&masks, vec![content], &cancellation);
        let conn = overlaid.ready.inventory.connection();
        let blobs = expected.map(|(path, _)| {
            conn.query_row(
                "SELECT blob_id FROM selected_resolution_mounts WHERE persisted_relative_path=?1",
                [path],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        });
        assert_eq!(
            overlaid
                .rust_blob_placement_activity(&blobs)
                .unwrap()
                .iter()
                .map(|(_, activity)| *activity)
                .collect::<Vec<_>>(),
            expected
                .iter()
                .map(|(_, activity)| if *activity == Inactive {
                    Unknown
                } else {
                    *activity
                })
                .collect::<Vec<_>>(),
            "{:?}",
            expected.map(|(path, _)| path)
        );
    }

    /// A file inactive in one target and a duplicate-placement candidate in
    /// another has no proved inactivity: the other target's placement is
    /// unresolved, so its callers must be kept. The producer stores each
    /// duplicate candidate as an inactive placement of activation -1, which is
    /// what keeps the verdict unknown.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn a_duplicate_placement_in_another_target_keeps_the_gate_unknown() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_access::RustBlobActivity::{
            Inactive, Unknown,
        };

        let mut fixture = RustRootResolutionOperationFixture::new();
        let manifest = RustSelectedManifestMount::from_source(
            "app/Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[[bin]]\nname='twice'\npath='src/twice.rs'\n",
        )
        .unwrap();
        ProjectFile::new(fixture._project_root.path(), "app/Cargo.toml")
            .write(std::str::from_utf8(manifest.source_bytes()).unwrap())
            .unwrap();
        fixture.selected_manifests = vec![manifest, fixture.selected_manifests[1].clone()].into();
        fixture.replace_persisted_consumer_and_sources(
            "#[cfg(any())] mod once;\n",
            &[
                ("app/src/once.rs", "pub fn once() {}\n"),
                (
                    "app/src/twice.rs",
                    "mod once;\n#[path = \"once.rs\"]\nmod once;\n",
                ),
            ],
        );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let conn = operation.ready.inventory.connection();
        let kinds: Vec<(String, String)> = conn
            .prepare(
                "SELECT context.target_kind, gap.gap_kind
                 FROM selected_rust_unit_summaries AS unit
                 JOIN rust_resolution_unit_summary_contexts AS context USING(summary_id)
                 JOIN rust_resolution_unit_summary_gaps AS gap USING(summary_id)
                 WHERE context.target_kind<>'detached' ORDER BY 1,2",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            kinds.contains(&("bin".to_owned(), "duplicate_placement".to_owned()))
                && kinds.contains(&("lib".to_owned(), "inactive_placement".to_owned())),
            "{kinds:?}"
        );
        let blob = conn
            .query_row(
                "SELECT blob_id FROM selected_resolution_mounts WHERE persisted_relative_path='app/src/once.rs'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        let verdict = operation.rust_blob_placement_activity(&[blob]).unwrap()[0].1;
        assert_ne!(
            verdict, Inactive,
            "the bin target's duplicate is unresolved"
        );
        assert_eq!(verdict, Unknown);
    }

    #[doc(hidden)]
    pub(crate) fn rust_reference_locator(
        facts: &FileResolutionFacts,
        spelling: &str,
    ) -> SelectedSemanticLocator {
        let site = site_for_identifier(
            facts,
            spelling,
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        );
        let range = facts
            .sites
            .iter()
            .find(|candidate| candidate.id == site)
            .expect("Rust forward reference range");
        SelectedSemanticLocator::for_reference_range(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            range.start_byte,
            range.end_byte,
        )
    }

    /// The consumer file's context and the crates that compile it, which is what a
    /// forward session takes: the context answers its references and the crate keys
    /// are the scope it binds inside.
    #[doc(hidden)]
    pub(crate) fn rust_crate_resolution_context(
        operation: &SelectedResolutionOperation<'_, '_>,
        cancellation: &CancellationToken,
    ) -> (SelectedResolutionContextSet, Vec<[u8; 32]>) {
        let SelectedRustFileContextOutcome::Ready {
            context,
            crate_keys,
        } = operation
            .rust_context_for_file(Path::new(RUST_ROOT_CONSUMER_PATH), cancellation)
            .expect("build selected Rust consumer-crate context")
        else {
            panic!("selected Rust consumer-crate context must be ready")
        };
        (*context, crate_keys)
    }
    #[test]
    #[hardwon("#9060: a forty-call Rust builder chain exhausted the bounded scope-node lookup")]
    fn long_builder_chain_finishes_within_scope_node_budget() {
        let length = 40;
        let mut source = String::from("struct Builder; impl Builder { fn new() -> Self { Self }\n");
        for n in 0..length {
            source.push_str(&format!("fn a{n:02}(self, _: usize) -> Self {{ self }}\n"));
        }
        source.push_str(
            "fn trim_ascii(self, _: usize) -> Self { self } }\nfn probe() { let _ = Builder::new()",
        );
        for n in 0..length {
            source.push_str(&format!(".a{n:02}(1)"));
        }
        source.push_str(".trim_ascii(1); }\n");
        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_source(&source);
        let start = source.rfind(".trim_ascii(").unwrap() + 1;
        let locator = SelectedSemanticLocator::for_reference_range(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
            start,
            start + "trim_ascii".len(),
        );
        let cancellation = CancellationToken::new();
        let outcome = fixture
            .open_ready(&cancellation)
            .resolve_rust_reference_for_caller_bounded(
                Path::new(RUST_ROOT_CONSUMER_PATH),
                &locator,
                ReceiverAnalysisBudget {
                    max_summary_expansions: 10_000,
                    max_resolution_rounds: 10_000,
                    ..ReceiverAnalysisBudget::default()
                },
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut ResolutionBatchMetrics::default(),
            )
            .unwrap();
        match outcome {
            BoundedResolution::Complete {
                value:
                    SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Native(
                            SelectedResolutionLocated::Found(answers),
                        ),
                    ),
                work,
            } => {
                let answer = only_rust_point_answer(answers);
                assert!(work.scope_nodes < 200_000, "{work:?}");
                assert!(
                    answer
                        .definition_names
                        .iter()
                        .any(|(_, name)| name.ends_with("Builder.trim_ascii")),
                    "{:?}",
                    answer.definition_names
                );
            }
            BoundedResolution::Complete { .. } => {
                panic!("growth probe did not locate the Rust call")
            }
            BoundedResolution::Exceeded { limit, work } => {
                panic!("builder lookup exceeded {limit:?}: {work:?}")
            }
            BoundedResolution::Cancelled { work } => panic!("builder lookup cancelled: {work:?}"),
            BoundedResolution::Unavailable { reason, work } => {
                panic!("builder lookup lost an input ({reason}): {work:?}")
            }
        }
    }

    #[test]
    #[hardwon(
        "#16578: direct `for x in items` over a named `[u8; 2]` in a glob-imported file must type `x` as `u8` in every edition while `items.into_iter()` stays edition- and glob-gated"
    )]
    fn direct_named_array_for_loop_ignores_method_edition_and_glob_gates() {
        let cancellation = CancellationToken::new();

        let resolve_values = |edition: &str, source: &str, name: &str| {
            let mut fixture = RustRootResolutionOperationFixture::new();
            fixture.selected_manifests = vec![
                RustSelectedManifestMount::from_source(
                    "app/Cargo.toml",
                    &format!(
                        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"{edition}\"\n[dependencies]\nengine = {{ path = \"../engine\" }}\n"
                    ),
                )
                .expect("app manifest"),
                RustSelectedManifestMount::from_source(
                    "engine/Cargo.toml",
                    "[package]\nname = \"engine\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
                )
                .expect("engine manifest"),
            ]
            .into();
            let (_, facts) = fixture.replace_persisted_consumer_source(source);
            let operation = fixture.open_ready(&cancellation);
            let SelectedRustFileContextOutcome::Ready { context, .. } = operation
                .rust_test_crate_context(fixture.profile.clone(), &cancellation)
                .expect("crate context")
            else {
                panic!("crate context must be ready");
            };
            let reference = site_for_identifier(
                &facts,
                name,
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::Value,
            );
            let range = facts
                .sites
                .iter()
                .find(|site| site.id == reference)
                .expect("reference site");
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
                .expect("resolve reference");
            let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                answers,
            )) = outcome
            else {
                panic!("expected native answer for {name} (edition {edition})");
            };
            let answer = only_rust_point_answer(answers);
            let frontier = answer
                .resolution
                .projected_frontiers()
                .first()
                .expect("projected value frontier");
            frontier.possible_values().to_vec()
        };

        // 2021 with a glob importing a shadowing `IntoIterator`: direct `for`
        // uses lang-item `IntoIterator` and still types `direct_x` as owned
        // `u8`, while `items.into_iter()` fails closed.
        let source_2021 = concat!(
            "pub mod shadow { pub trait IntoIterator { fn into_iter(self) -> u8; } }\n",
            "use shadow::*;\n",
            "pub fn control_u8(u8_val: u8) { let _ = u8_val; }\n",
            "pub fn direct_for(items: [u8; 2]) { for direct_x in items { let _ = direct_x; } }\n",
            "pub fn method_for(items: [u8; 2]) { for method_x in items.into_iter() { let _ = method_x; } }\n",
        );
        let u8_2021 = resolve_values("2021", source_2021, "u8_val");
        assert_eq!(u8_2021.len(), 1, "control 2021 u8: {u8_2021:?}");
        let direct_2021 = resolve_values("2021", source_2021, "direct_x");
        assert_eq!(direct_2021.len(), 1, "direct 2021 [u8; 2]: {direct_2021:?}");
        assert_eq!(direct_2021[0].ty().identity(), u8_2021[0].ty().identity());
        assert_eq!(direct_2021[0].ty().indirection(), 0);
        assert_eq!(direct_2021[0].ty().reference_indirection(), 0);

        let method_2021 = resolve_values("2021", source_2021, "method_x");
        assert!(
            method_2021.is_empty(),
            "glob-shadowed 2021 [u8; 2].into_iter() must fail closed: {method_2021:?}"
        );

        // 2018 with a clean glob: direct `for` uses lang-item `IntoIterator`
        // and types `direct_x` as owned `u8`, while `items.into_iter()` fails
        // closed rather than mis-projecting owned `u8` over Rust 2018's `&u8`.
        // A double-referenced `&&[u8; 2].into_iter()` autoderefs to `&[u8; 2]`
        // and must also fail closed rather than yielding `&&u8`.
        let source_2018 = concat!(
            "pub mod clean { pub struct Helper; }\n",
            "use clean::*;\n",
            "pub fn control_u8(u8_val: u8) { let _ = u8_val; }\n",
            "pub fn direct_for(items: [u8; 2]) { for direct_x in items { let _ = direct_x; } }\n",
            "pub fn method_for(items: [u8; 2]) { for method_x in items.into_iter() { let _ = method_x; } }\n",
            "pub fn double_ref_for(items: &&[u8; 2]) { for double_x in items.into_iter() { let _ = double_x; } }\n",
        );
        let u8_2018 = resolve_values("2018", source_2018, "u8_val");
        assert_eq!(u8_2018.len(), 1, "control 2018 u8: {u8_2018:?}");
        let direct_2018 = resolve_values("2018", source_2018, "direct_x");
        assert_eq!(direct_2018.len(), 1, "direct 2018 [u8; 2]: {direct_2018:?}");
        assert_eq!(direct_2018[0].ty().identity(), u8_2018[0].ty().identity());
        assert_eq!(direct_2018[0].ty().indirection(), 0);
        assert_eq!(direct_2018[0].ty().reference_indirection(), 0);

        let method_2018 = resolve_values("2018", source_2018, "method_x");
        assert!(
            method_2018.is_empty(),
            "Rust 2018 [u8; 2].into_iter() must fail closed: {method_2018:?}"
        );

        let double_ref_2021 = resolve_values("2021", source_2018, "double_x");
        assert!(
            double_ref_2021.is_empty(),
            "double-referenced &&[u8; 2].into_iter() must fail closed rather than projecting &&u8: {double_ref_2021:?}"
        );

        // Raw pointers do not implement `IntoIterator`, and invalid standard
        // paths (`core::vec::Vec`, `alloc::collections::HashMap`) must not
        // supply certified element types.
        let invalid_sources = concat!(
            "pub struct Item;\n",
            "pub fn raw_vec(ptr: *const Vec<Item>) { for raw_vec_x in ptr { let _ = raw_vec_x; } }\n",
            "pub fn raw_arr(ptr: *const [u8; 2]) { for raw_arr_x in ptr { let _ = raw_arr_x; } }\n",
            "pub fn core_vec(xs: core::vec::Vec<Item>) { for core_vec_x in xs { let _ = core_vec_x; } }\n",
            "pub fn alloc_map(xs: alloc::collections::HashMap<Item, Item>) { for alloc_map_x in xs { let _ = alloc_map_x; } }\n",
        );
        for name in ["raw_vec_x", "raw_arr_x", "core_vec_x", "alloc_map_x"] {
            let values = resolve_values("2021", invalid_sources, name);
            assert!(
                values.is_empty(),
                "{name} must fail closed instead of certifying an invalid source: {values:?}"
            );
        }
    }

    include!("rust_reason_blob_ids_indexed_tests.rs");
}
