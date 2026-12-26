#[cfg(test)]
#[path = "resolution_operation_cargo_reads_tests.rs"]
mod cargo_reads_tests;

#[cfg(any(test, feature = "test-support"))]
#[path = "native_query_plan_tests.rs"]
#[doc(hidden)]
pub mod native_query_plan_tests;

#[cfg(test)]
#[path = "resolution_operation_go_member_tests.rs"]
mod go_member_tests;
#[cfg(test)]
#[path = "resolution_operation_go_spelling_tests.rs"]
mod go_spelling_tests;

#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts;

#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind;

#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;

#[cfg(any(test, feature = "test-support"))]
use git2::ObjectType;

#[cfg(any(test, feature = "test-support"))]
use git2::Oid;

#[cfg(any(test, feature = "test-support"))]
use std::cell::RefCell;

use std::path::Path;

#[cfg(any(test, feature = "test-support"))]
use std::path::PathBuf;

#[cfg(any(test, feature = "test-support"))]
use std::rc::Rc;

#[cfg(any(test, feature = "test-support"))]
use crate::CancellationToken;

#[cfg(any(test, feature = "test-support"))]
use crate::analyzer::resolution::FactReferenceBatchAnswer;

#[cfg(any(test, feature = "test-support"))]
use crate::analyzer::resolution::FactResolutionBatchSummary;

#[cfg(any(test, feature = "test-support"))]
use super::super::Result;

use super::*;

#[cfg(test)]
#[path = "resolution_operation_reverse_tests.rs"]
mod reverse_query_tests;

#[cfg(test)]
#[path = "resolution_operation_privacy_tests.rs"]
mod privacy_tests;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const WORKSPACE_ID: &str = "7171717171717171717171717171717171717171717171717171717171717171";
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const SOURCE_PATH: &str = "src/A_Source.java";
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const PROVIDER_PATH: &str = "src/B_Provider.java";
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const REMOVED_PATH: &str = "src/C_Removed.java";
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const SECOND_REPLACEMENT_PATH: &str = "src/D_Replacement.java";

#[cfg(any(test, feature = "test-support"))]
/// The git blob oid of `RICH_JAVA_SOURCE`, which every persisted Java mount in
/// these fixtures carries.
///
/// A persisted mount's blob oid is the oid of the bytes on disk, and the lazy
/// interior rehashes the file it reads to prove it still has the selected
/// revision's source. A synthetic oid therefore reads as a changed file.
#[doc(hidden)]
pub fn persisted_oid() -> Oid {
    Oid::hash_object(ObjectType::Blob, RICH_JAVA_SOURCE.as_bytes())
        .expect("hash the operation fixture source")
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const RICH_JAVA_SOURCE: &str = r#"
package com.acme;
import dep.A;
import dep.*;
import static dep.Owner.FIELD;
import static dep.Owner.*;

public class Outer extends HierarchyBase {
    public class Nested {}
    public static int FIELD;
    public int qualifiedField;

    public static int method(int parameter) {
        return parameter;
    }

    public int use(A value) {
        int sourceOrderLocal = FIELD;
        this.qualifiedField = sourceOrderLocal;
        return method(value.hashCode());
    }
}
"#;

// Actual provider text replaces the former package/binder fact mutation.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const PROVIDER_JAVA_SOURCE: &str = r#"
package dep;
import dep.A;
import dep.*;
import static dep.Owner.FIELD;
import static dep.Owner.*;

public class Owner extends HierarchyBase {
    public class Nested {}
    public static int FIELD;
    public int qualifiedField;

    public static int method(int parameter) {
        return parameter;
    }

    public int use(A value) {
        int sourceOrderLocal = FIELD;
        this.qualifiedField = sourceOrderLocal;
        return method(value.hashCode());
    }
}
"#;

#[cfg(test)]
fn test_oid(ordinal: u64) -> Oid {
    Oid::from_str(&format!("{ordinal:040x}")).expect("test OID")
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn provider_method_site(facts: &FileResolutionFacts) -> ResolutionSiteId {
    facts
        .member_owners
        .iter()
        .find(|member| member.kind == ResolutionMemberKind::Method)
        .expect("rich provider static method")
        .member
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct PublishedBatches {
    #[doc(hidden)]
    pub batches: Vec<FactReferenceBatchAnswer>,
    #[doc(hidden)]
    pub summary: FactResolutionBatchSummary,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
#[doc(hidden)]
pub struct StagerState {
    #[doc(hidden)]
    pub staged: Vec<FactReferenceBatchAnswer>,
    #[doc(hidden)]
    pub rollback_count: usize,
    #[doc(hidden)]
    pub publish_count: usize,
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub type StageHook = Box<dyn FnOnce() -> Result<()>>;

#[cfg(any(test, feature = "test-support"))]
fn stage_test_batch(
    state: &Rc<RefCell<StagerState>>,
    first_stage_hook: &mut Option<StageHook>,
    batch: &FactReferenceBatchAnswer,
) -> Result<()> {
    state.borrow_mut().staged.push(batch.clone());
    if let Some(hook) = first_stage_hook.take() {
        hook()?;
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
fn rollback_test_batches(state: &Rc<RefCell<StagerState>>) {
    let mut state = state.borrow_mut();
    state.staged.clear();
    state.rollback_count += 1;
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct RollbackStager {
    state: Rc<RefCell<StagerState>>,
    first_stage_hook: Option<StageHook>,
    published: bool,
}

#[cfg(any(test, feature = "test-support"))]
impl RollbackStager {
    #[doc(hidden)]
    pub fn new() -> (Self, Rc<RefCell<StagerState>>) {
        Self::with_first_stage_hook(Box::new(|| Ok(())))
    }

    #[doc(hidden)]
    pub fn with_first_stage_hook(first_stage_hook: StageHook) -> (Self, Rc<RefCell<StagerState>>) {
        let state = Rc::new(RefCell::new(StagerState::default()));
        (
            Self {
                state: Rc::clone(&state),
                first_stage_hook: Some(first_stage_hook),
                published: false,
            },
            state,
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl SelectedResolutionBroadStager for RollbackStager {
    type Published = PublishedBatches;

    fn stage(&mut self, batch: &FactReferenceBatchAnswer) -> Result<()> {
        stage_test_batch(&self.state, &mut self.first_stage_hook, batch)
    }

    fn publish(mut self, summary: FactResolutionBatchSummary) -> Result<Self::Published> {
        let batches = {
            let mut state = self.state.borrow_mut();
            state.publish_count += 1;
            std::mem::take(&mut state.staged)
        };
        self.published = true;
        Ok(PublishedBatches { batches, summary })
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for RollbackStager {
    fn drop(&mut self) {
        if !self.published {
            rollback_test_batches(&self.state);
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct CountRollbackStager {
    state: Rc<RefCell<StagerState>>,
    first_stage_hook: Option<StageHook>,
    published: bool,
}

#[cfg(any(test, feature = "test-support"))]
impl CountRollbackStager {
    #[doc(hidden)]
    pub fn with_first_stage_hook(first_stage_hook: StageHook) -> (Self, Rc<RefCell<StagerState>>) {
        let state = Rc::new(RefCell::new(StagerState::default()));
        (
            Self {
                state: Rc::clone(&state),
                first_stage_hook: Some(first_stage_hook),
                published: false,
            },
            state,
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl SelectedResolutionBroadStager for CountRollbackStager {
    type Published = usize;

    fn stage(&mut self, batch: &FactReferenceBatchAnswer) -> Result<()> {
        stage_test_batch(&self.state, &mut self.first_stage_hook, batch)
    }

    fn publish(mut self, _summary: FactResolutionBatchSummary) -> Result<Self::Published> {
        let reference_count = {
            let mut state = self.state.borrow_mut();
            state.publish_count += 1;
            let reference_count = state.staged.iter().map(|batch| batch.answers().len()).sum();
            state.staged.clear();
            reference_count
        };
        self.published = true;
        Ok(reference_count)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for CountRollbackStager {
    fn drop(&mut self) {
        if !self.published {
            rollback_test_batches(&self.state);
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn dispatch_usize(
    native: Result<SelectedResolutionOperationOutcome<usize>>,
    cancellation: &CancellationToken,
    legacy: impl FnOnce() -> Result<usize>,
) -> Result<SelectedResolutionOperationResult<usize>> {
    native?.with_legacy(cancellation, legacy)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn canonical_broad_rows(
    batches: &[FactReferenceBatchAnswer],
) -> Vec<(
    crate::analyzer::resolution::BindingFragmentId,
    crate::analyzer::resolution::SemanticId,
    crate::analyzer::resolution::FactResolutionAnswer,
)> {
    let mut rows = batches
        .iter()
        .flat_map(|batch| {
            batch.answers().iter().map(|answer| {
                (
                    batch.fragment(),
                    answer.reference(),
                    answer.answer().clone(),
                )
            })
        })
        .collect::<Vec<_>>();
    rows.sort_unstable_by_key(|(fragment, reference, _)| (*fragment, *reference));
    rows
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn assert_semantic_summary_eq(
    actual: &FactResolutionBatchSummary,
    expected: &FactResolutionBatchSummary,
) {
    assert_eq!(actual.completion(), expected.completion());
    assert_eq!(
        actual.reference_enumeration_completion(),
        expected.reference_enumeration_completion()
    );
    assert_eq!(actual.reference_count(), expected.reference_count());
    assert_eq!(actual.batch_count(), expected.batch_count());
}

// A completed answer must remain valid across fresh solve arenas while a
// smaller budget or cancelled request cannot borrow its completion.

#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_rust::selected_context::{RustCallerTargetKind, RustCallerTargetProfile};
#[cfg(any(test, feature = "test-support"))]
impl SelectedResolutionOperation<'_, '_> {
    #[doc(hidden)]
    pub fn rust_test_crate_context(
        &self,
        profile: RustCallerTargetProfile,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustFileContextOutcome> {
        let root = if profile.target_kind == RustCallerTargetKind::Detached {
            profile.target_root.clone()
        } else {
            profile
                .manifest_path
                .parent()
                .expect("manifest directory")
                .join(&profile.target_root)
        };
        self.rust_context_for_file(&root, cancellation)
    }
}

#[cfg(test)]
mod native_demand_installer_tests {
    use super::*;
    use crate::analyzer::resolution::{
        DemandReferenceKey, DemandRelationKey, DemandRootDiscovery, DemandRootProvider, RootClosure,
    };
    use crate::analyzer::store::language_support::{StoreLanguageSupport, neutral_fixture};
    use std::cell::Cell;

    thread_local! {
        static BUILDS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static RUNS: Cell<usize> = const { Cell::new(0) };
        static CANCEL: Cell<bool> = const { Cell::new(false) };
        static UNAVAILABLE: Cell<bool> = const { Cell::new(false) };
    }
    struct FakeInstaller;

    impl StoreLanguageSupport for FakeInstaller {
        fn demand_installer(&self) -> Option<NativeDemandInstaller> {
            Some(NativeDemandInstaller::new_opaque(
                &crate::analyzer::store::resolution_operation::StoreDemandInstaller(&FakeInstaller),
            ))
        }
    }
    impl DemandInstall for FakeInstaller {
        fn prepare_caller(
            &self,
            _: &SelectedResolutionOperation<'_, '_>,
            caller: &Path,
            _: &CancellationToken,
            _: Option<&ResolutionSession>,
        ) -> Result<NativeDemandPreparationOutcome> {
            BUILDS.with(|builds| builds.borrow_mut().push(caller.to_path_buf()));
            Ok(if CANCEL.get() {
                NativeDemandPreparationOutcome::Cancelled
            } else if UNAVAILABLE.get() {
                NativeDemandPreparationOutcome::Unavailable
            } else {
                NativeDemandPreparationOutcome::Ready(Arc::new(()))
            })
        }
        fn run_point(
            &self,
            preparation: &dyn std::any::Any,
            request: NativeDemandPointRequest<'_, '_, '_>,
            run: &mut NativeDemandCallback<'_>,
        ) -> Result<()> {
            assert!(preparation.is::<()>());
            RUNS.set(RUNS.get() + 1);
            request.blueprint.with_forward_operation_in_session(
                request.lexical,
                request.paths,
                request.typed,
                &crate::analyzer::resolution::fact_resolution::NOOP_LEXICAL_ANSWER_FINALIZER,
                request.cancellation,
                request.session,
                |operation| run(operation, &mut FakeInstaller),
            )
        }
    }
    impl DemandRootProvider for FakeInstaller {
        fn discover(
            &mut self,
            _: &DemandRelationKey,
            _reads: &mut dyn crate::analyzer::resolution::DemandFactReads,
        ) -> Result<DemandRootDiscovery> {
            Ok(DemandRootDiscovery::AlreadyReady {
                completion: ResolutionCompletion::Complete,
            })
        }
        fn close(
            &mut self,
            _: &DemandRelationKey,
            _: &[(DemandReferenceKey, &FactResolutionAnswer)],

            _reads: &mut dyn crate::analyzer::resolution::DemandFactReads,
        ) -> Result<RootClosure> {
            Ok(RootClosure::Published(ResolutionCompletion::Complete))
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20473: a cancelled Go import projection must retain a latched stale operation"
    )]
    fn go_unindexed_import_projection_stale_precedes_cancellation() {
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let cancellation = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "go",
                Language::Go,
            ),
        ];
        let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = store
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
            .unwrap()
        else {
            panic!("fixture opens")
        };
        let prepared = GoPreparedImportContext {
            stage: crate::analyzer::resolution::go_external_authority::GoPreparationStage::Full,
            context: operation
                .empty_contexts(&ResolutionCompletion::Complete)
                .unwrap(),
            demand: brokk_bifrost_resolution::operation::stage::GoDemandContext {
                context_id: 1,
                world: None,
                caller_package_id: None,
                import_packages: Default::default(),
                context_completions: Default::default(),
                import_name_completions: Default::default(),
                modeled_imports: Default::default(),
            },
            source_import_refusals: Vec::new(),
            package_inventory: Default::default(),
            blueprint: None,
            diagnostic_view: None,
        };
        operation
            .ready
            .latch_stale(SelectedResolutionStale::MountInventoryChanged);
        cancellation.cancel();
        let locator = SelectedSemanticLocator::for_reference_range("go", "fixture.go", 0, 1);
        let outcome = operation
            .resolve_go_unindexed_import_bounded(
                prepared,
                &locator,
                ReceiverAnalysisBudget::default(),
                &cancellation,
            )
            .unwrap();
        assert!(
            matches!(
                outcome,
                BoundedResolution::Complete {
                    value: SelectedResolutionOperationOutcome::Stale(
                        SelectedResolutionStale::MountInventoryChanged
                    ),
                    ..
                }
            ),
            "latched stale must outrank cancellation: {outcome:?}"
        );
    }

    #[test]
    fn native_demand_installer_runs_generic_points_and_retains_only_one_caller() {
        let _rules = neutral_fixture::demand_installer_fixture(Language::Go, &FakeInstaller);
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let cancellation = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "go",
                Language::Go,
            ),
        ];
        let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = store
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
            .unwrap()
        else {
            panic!("fixture opens");
        };
        // One test-only reference over the real selected store; no language parser is registered.
        operation.ready.inventory.with_owned_temp_write(|connection| {
            connection.execute("INSERT INTO temp.selected_resolution_stage_producers(host_ordinal,bridge_identity,content_digest) VALUES(0,zeroblob(32),zeroblob(32))", [])?;
            let producer = connection.last_insert_rowid();
            connection.execute("INSERT INTO temp.selected_resolution_stage_nodes(node,kind,kind_semantic_key) VALUES(0,8,0)", [])?;
            connection.execute("INSERT INTO temp.selected_resolution_stage_node_owners(producer_id,node) VALUES(?1,0)", [producer])?;
            connection.execute("INSERT INTO temp.selected_resolution_stage_semantics(host_ordinal,producer_id,sequence,semantic_key,node,source_site,role,namespace,start_byte,end_byte,owner_kind) VALUES(0,?1,0,0,0,0,0,0,0,1,0)", [producer])?;
            Ok(())
        }).unwrap();
        let session = ResolutionSession::unbounded();
        let locator = SelectedSemanticLocator::for_reference_range("go", "fixture.go", 0, 1);
        let callbacks = Cell::new(0);
        for _ in 0..2 {
            let context = operation
                .empty_contexts(&ResolutionCompletion::Complete)
                .unwrap();
            let result = operation
                .resolve_reference_with_projection(
                    NativeReferenceQuery {
                        context,
                        locator: &locator,
                        cancellation: &cancellation,
                        context_metrics: &mut SelectedResolutionContextMetrics,
                        session: &session,
                        artifacts: None,
                        language_demand: NativeLanguageDemand::None,
                        selected_import_gap: None,
                        query_result_slot: None,
                        point_metrics: None,
                    },
                    |_, _, _, _| {
                        callbacks.set(callbacks.get() + 1);
                        Ok(())
                    },
                )
                .unwrap();
            assert!(matches!(
                result,
                SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(()))
            ));
        }
        assert_eq!((RUNS.get(), callbacks.get()), (2, 2));
        let installer = crate::analyzer::store::store_language_support(Language::Go)
            .unwrap()
            .demand_installer()
            .unwrap();
        for caller in ["other.go", "fixture.go"] {
            assert!(matches!(
                operation
                    .native_demand_preparation(
                        installer,
                        Language::Go,
                        Path::new(caller),
                        &cancellation,
                        &session
                    )
                    .unwrap(),
                NativeDemandPreparationOutcome::Ready(_)
            ));
        }
        CANCEL.set(true);
        for _ in 0..2 {
            assert!(matches!(
                operation
                    .native_demand_preparation(
                        installer,
                        Language::Go,
                        Path::new("cancel.go"),
                        &cancellation,
                        &session
                    )
                    .unwrap(),
                NativeDemandPreparationOutcome::Cancelled
            ));
        }
        CANCEL.set(false);
        assert!(matches!(
            operation
                .native_demand_preparation(
                    installer,
                    Language::Go,
                    Path::new("cancel.go"),
                    &cancellation,
                    &session
                )
                .unwrap(),
            NativeDemandPreparationOutcome::Ready(_)
        ));
        BUILDS.with(|builds| {
            assert_eq!(
                *builds.borrow(),
                [
                    "fixture.go",
                    "other.go",
                    "fixture.go",
                    "cancel.go",
                    "cancel.go",
                    "cancel.go"
                ]
                .map(PathBuf::from)
            )
        });
        UNAVAILABLE.set(true);
        let context = operation
            .empty_contexts(&ResolutionCompletion::Complete)
            .unwrap();
        let outcome = operation
            .resolve_reference_with_projection(
                NativeReferenceQuery {
                    context,
                    locator: &locator,
                    cancellation: &cancellation,
                    context_metrics: &mut SelectedResolutionContextMetrics,
                    session: &session,
                    artifacts: None,
                    language_demand: NativeLanguageDemand::None,
                    selected_import_gap: None,
                    query_result_slot: None,
                    point_metrics: None,
                },
                |_, _, _, _| -> Result<()> { panic!("unavailable preparation must not resolve") },
            )
            .unwrap();
        assert!(matches!(outcome,
            SelectedResolutionOperationOutcome::Unavailable(
                SelectedResolutionUnavailable::NativeDemandUnavailable { storage_language, persisted_relative_path }
            ) if storage_language == "go" && persisted_relative_path == "fixture.go"
        ));
        assert_eq!(
            RUNS.get(),
            2,
            "unavailable preparation must not run the installer"
        );
        UNAVAILABLE.set(false);
        // Source references ordinarily have local identities. Exercise the generic
        // arm's missing-ordinal contract with an operation-local staged reference.
        let reference = SemanticId::for_test("reference without an ordinal");
        assert!(reference.ordinal().is_none());
        let key = crate::analyzer::store::resolution_stage::codec::encode_semantic(reference);
        operation
            .ready
            .inventory
            .with_owned_temp_write(|connection| {
                connection.execute(
                    "UPDATE temp.selected_resolution_stage_semantics SET semantic_key=?1",
                    [key],
                )?;
                connection.execute(
                    "UPDATE temp.selected_resolution_stage_nodes SET kind_semantic_key=?1",
                    [key],
                )?;
                Ok(())
            })
            .unwrap();
        let builds_before = BUILDS.with(|builds| builds.borrow().clone());
        for has_installer in [true, false] {
            let _plain_rules =
                (!has_installer).then(|| neutral_fixture::neutral_rules_fixture(&[Language::Go]));
            let context = operation
                .empty_contexts(&ResolutionCompletion::Complete)
                .unwrap();
            let outcome = operation
                .resolve_reference_with_projection(
                    NativeReferenceQuery {
                        context,
                        locator: &locator,
                        cancellation: &cancellation,
                        context_metrics: &mut SelectedResolutionContextMetrics,
                        session: &session,
                        artifacts: None,
                        language_demand: NativeLanguageDemand::None,
                        selected_import_gap: None,
                        query_result_slot: None,
                        point_metrics: None,
                    },
                    |_, _, _, _| {
                        callbacks.set(callbacks.get() + 1);
                        Ok(())
                    },
                )
                .unwrap();
            if has_installer {
                assert!(matches!(outcome,
                    SelectedResolutionOperationOutcome::Unavailable(
                        SelectedResolutionUnavailable::NativeDemandUnavailable { storage_language, persisted_relative_path }
                    ) if storage_language == "go" && persisted_relative_path == "fixture.go"
                ));
                assert_eq!(
                    callbacks.get(),
                    2,
                    "ordinal-free installer references must refuse before projection"
                );
            } else {
                assert!(matches!(
                    outcome,
                    SelectedResolutionOperationOutcome::Native(
                        SelectedResolutionLocated::Found(())
                    )
                ));
                assert_eq!(
                    callbacks.get(),
                    3,
                    "without an installer the plain projection must run"
                );
            }
            assert_eq!(RUNS.get(), 2);
            BUILDS.with(|builds| {
                assert_eq!(
                    *builds.borrow(),
                    builds_before,
                    "ordinal-free references must not prepare an installer"
                )
            });
        }
    }
}

#[cfg(test)]
mod jvm_model_services_tests {
    use super::*;
    use crate::analyzer::resolution::registry_vocabulary::ModeledExternalPackageIdentity;
    use crate::analyzer::semantic_model::{
        ActivationExclusions, ActiveSemanticModelShard, ActiveSemanticModelShardMetadata,
        CatalogPackSourceKind, CompilerOptions, EvidenceRank, FamilyOpen, MatcherIndexes,
        PayloadKind, ResolvedActiveSemanticModels, SemanticModelActivationEvidence,
        SemanticModelActivationReport, SourceFormat, TypeRef, compile_source,
        overlay::{
            ModelOwnerAnswer, ModelProviderSelection, ModelSymbolRef, ModelTypeOwnerAnswer,
            ModelTypeOwnerUnknown, SemanticModelOverlayBuildError, SemanticModelSymbol,
        },
    };
    use crate::analyzer::store::model_catalog::{RequestRowReader, RequestRowReaderSource};
    use crate::analyzer::store::resolution_operation::services::SelectedModelAuthority;
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct CountingRefusingJvmRowSource {
        calls: Arc<AtomicUsize>,
        reason: FamilyOpen,
    }

    impl RequestRowReaderSource for CountingRefusingJvmRowSource {
        fn jvm_reader(
            &self,
            _activation: &ResolvedActiveSemanticModels,
        ) -> std::result::Result<RequestRowReader, FamilyOpen> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(self.reason)
        }
    }

    struct StubModelAuthority {
        active: Arc<ResolvedActiveSemanticModels>,
    }

    impl SelectedModelAuthority for StubModelAuthority {
        fn model_declared_types_named(
            &self,
            _language: &str,
            _names: &[&str],
        ) -> std::result::Result<Arc<HashSet<(String, String)>>, SemanticModelOverlayBuildError>
        {
            Ok(Arc::default())
        }

        fn active_models(&self) -> Option<Arc<ResolvedActiveSemanticModels>> {
            Some(Arc::clone(&self.active))
        }

        fn model_selected_groups(
            &self,
            _language: &str,
            _reference: &TypeRef,
            _selection: &ModelProviderSelection,
            _cancellation: &CancellationToken,
        ) -> std::result::Result<Vec<Vec<SemanticModelSymbol>>, SemanticModelOverlayBuildError>
        {
            Ok(Vec::new())
        }

        fn model_type_owner(
            &self,
            _language: &str,
            _nominal: &TypeRef,
            _selection: &ModelProviderSelection,
            _cancellation: &CancellationToken,
        ) -> std::result::Result<
            ModelTypeOwnerAnswer<SemanticModelSymbol>,
            SemanticModelOverlayBuildError,
        > {
            Ok(ModelTypeOwnerAnswer::Unknown {
                reason: ModelTypeOwnerUnknown::NoDeclaringProvider,
            })
        }

        fn model_member_declarations(
            &self,
            _owner: &ModelSymbolRef,
            _selection: &ModelProviderSelection,
            _cancellation: &CancellationToken,
        ) -> std::result::Result<Option<ModelOwnerAnswer>, SemanticModelOverlayBuildError> {
            Ok(None)
        }

        fn model_callable_results(
            &self,
            _callable: &ModelSymbolRef,
            _selection: &ModelProviderSelection,
            _cancellation: &CancellationToken,
        ) -> std::result::Result<Option<Vec<Option<TypeRef>>>, SemanticModelOverlayBuildError>
        {
            Ok(None)
        }

        fn modeled_external_package_identity(
            &self,
            _language: Language,
            _import_path: &str,
        ) -> Option<ModeledExternalPackageIdentity> {
            None
        }

        fn declares_jvm_type(&self, _fqn: &str) -> bool {
            false
        }

        fn declared_jvm_owner(
            &self,
            _fqn: &str,
        ) -> Option<crate::analyzer::resolution::ExternalOwnerIdentity> {
            None
        }

        fn active_model_set_hash(&self) -> &str {
            self.active.active_model_set_hash()
        }
    }

    fn request_owned_jvm_models_with_refusing_source(
        decoded_only: bool,
    ) -> (Arc<ResolvedActiveSemanticModels>, Arc<AtomicUsize>, String) {
        let pack_json = serde_json::json!({
            "schema_version": 8,
            "pack_id": "test.java.request-owned",
            "version": "0.1.0",
            "producer": {"name": "bifrost-engine-test", "version": "0.1.0"},
            "language": "java",
            "ecosystem": "maven",
            "compatibility": {"toolchains": []},
            "provenance": {"source": "test", "revision": "1"},
            "license": "Apache-2.0",
            "completeness": "partial",
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{
                "id": "test.java.request-owned.shard",
                "activation": [{"configurations": ["test.java-request-owned"]}],
                "payload": {
                    "kind": "declaration_facts",
                    "types": [{
                        "id": "test.java.box",
                        "name": "example.Box",
                        "type_kind": "class",
                        "visibility": "public",
                        "locator": {"kind": "artifact", "path": "example/Box.class", "symbol": "example.Box"}
                    }]
                }
            }]
        });
        let compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&pack_json).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let decoded = decoded_only.then(|| {
            let artifact = &compiled.shards[0];
            crate::analyzer::semantic_model::decode_shard(
                &artifact.descriptor,
                &artifact.bytes,
                &crate::analyzer::semantic_model::DecodeLimits::default(),
            )
            .unwrap()
        });
        let manifest = Arc::new(compiled.manifest);
        let descriptor = manifest.shards[0].clone();
        assert_eq!(descriptor.payload_kind, PayloadKind::DeclarationFacts);
        let evidence = SemanticModelActivationEvidence {
            authored_block: None,
            language: "java".to_owned(),
            ecosystem: "maven".to_owned(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        };
        let shard = Arc::new(ActiveSemanticModelShard {
            metadata: Arc::new(ActiveSemanticModelShardMetadata {
                hidden_ids: None,
                standard_library_selection: None,
                approximation: None,
                assumed_rust_toolchain: false,
                manifest,
                descriptor,
                selectors: Vec::new(),
                row_store: None,
                has_callable_values: false,
                source_kind: CatalogPackSourceKind::Embedded,
                source_id: "test:java-request-owned".to_owned(),
                matched_evidence: evidence.clone(),
                matching_evidence: vec![evidence],
                evidence_rank: EvidenceRank::Language,
                source_rank: 0,
                extraction_deferred: false,
            }),
            decoded,
        });
        assert!(
            shard.request_owned(),
            "embedded Java declaration_facts shard must be request-owned"
        );
        let provider_id = shard.inventory_provider_id();
        let mut active = ResolvedActiveSemanticModels::new(
            "test:request-owned-jvm".to_owned(),
            None,
            vec![shard],
            MatcherIndexes::default(),
            Vec::new(),
            Default::default(),
            ActivationExclusions::default(),
            SemanticModelActivationReport::default(),
        );
        let calls = Arc::new(AtomicUsize::new(0));
        if !decoded_only {
            active
                .install_request_source(Some(Arc::new(CountingRefusingJvmRowSource {
                    calls: Arc::clone(&calls),
                    reason: FamilyOpen::jvm("several JVM selection configurations"),
                })))
                .unwrap();
        }
        (Arc::new(active), calls, provider_id)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21342: equivalent profiled selected readers must share typed authority"
    )]
    fn completed_root_selected_typed_authority_is_shared() {
        use crate::analyzer::resolution::SelectedTypedFactSource;
        let (store, workspace, snapshots) = crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(), Language::Go,
        );
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let cancellation = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "go",
                Language::Go,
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
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = outcome else {
            panic!("Go selected operation unavailable: {outcome:?}");
        };
        let first = operation.ready.typed_source();
        let second = operation.ready.typed_source();
        let first_profiled = SeamProfiled::observing(&first);
        let second_profiled = SeamProfiled::observing(&second);
        let expected = first_profiled
            .typed_selection_authority()
            .expect("selected source is attested");
        assert_eq!(second_profiled.typed_selection_authority(), Some(expected));
    }

    #[test]
    fn go_selected_operation_without_analyzer_skips_jvm_publication_clock_and_gating() {
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture_in_language(
                AnalyzerStore::open_ephemeral().unwrap(),
                Language::Go,
            );
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let cancellation = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "go",
                Language::Go,
            ),
        ];
        let (active, calls, jvm_provider_id) = request_owned_jvm_models_with_refusing_source(false);
        let authority: Arc<dyn SelectedModelAuthority + Send + Sync> =
            Arc::new(StubModelAuthority {
                active: Arc::clone(&active),
            });
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_model_authority(Some(authority)),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("Go selected operation opens");
        };
        let typed = operation.ready.typed_source();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "Go-only operation must not open JVM inventory reader"
        );
        assert!(
            !typed.is_jvm_external_provider(&jvm_provider_id),
            "Go-only operation must not admit JVM external providers"
        );
        assert!(
            !typed.is_jvm_external_provider("jvm-intrinsic"),
            "Go-only operation must not admit jvm-intrinsic"
        );
    }

    #[test]
    fn jvm_selected_operation_without_analyzer_fails_closed_on_request_owned_models() {
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture_in_language(
                AnalyzerStore::open_ephemeral().unwrap(),
                Language::Java,
            );
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Java);
        let cancellation = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "java",
                Language::Java,
            ),
        ];
        let (active, _calls, jvm_provider_id) =
            request_owned_jvm_models_with_refusing_source(false);
        let authority: Arc<dyn SelectedModelAuthority + Send + Sync> =
            Arc::new(StubModelAuthority {
                active: Arc::clone(&active),
            });
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_model_authority(Some(authority)),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("Java selected operation opens");
        };
        let typed = operation.ready.typed_source();
        assert!(
            !typed.is_jvm_external_provider(&jvm_provider_id),
            "JVM operation without analyzer services must not admit request-owned providers"
        );
        let typed_gen_err = typed
            .external_inventory_generation()
            .expect_err("typed JVM inventory read must fail closed without analyzer services");
        assert!(
            typed_gen_err.to_string().contains("analyzer services"),
            "unexpected error: {typed_gen_err}"
        );
        let providers_err = operation
            .ready
            .selected_jvm_external_providers()
            .expect_err(
                "selected_jvm_external_providers must fail closed without analyzer services",
            );
        assert!(
            providers_err.to_string().contains("analyzer services"),
            "unexpected error: {providers_err}"
        );
        let gen_err = operation
            .ready
            .jvm_inventory_generation()
            .expect_err("jvm_inventory_generation must fail closed without analyzer services");
        assert!(
            gen_err.to_string().contains("analyzer services"),
            "unexpected error: {gen_err}"
        );
        let mut providers = vec![jvm_provider_id.clone(), "other-provider".to_owned()];
        let gate_err = operation
            .ready
            .gate_jvm_inventory_providers(&active, &mut providers)
            .expect_err("gate_jvm_inventory_providers must fail closed without analyzer services");
        assert!(
            gate_err.to_string().contains("analyzer services"),
            "unexpected error: {gate_err}"
        );
        assert!(
            !providers.contains(&jvm_provider_id),
            "request-owned provider must be stripped even on error"
        );
    }

    struct JarInventoryOnlyAnalyzerServices {
        providers: Vec<String>,
        stopped: std::sync::atomic::AtomicBool,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal
        for JarInventoryOnlyAnalyzerServices
    {
        fn refuse_read_reuse(&self) {}
    }

    impl crate::analyzer::store::resolution_operation::services::SelectedAnalyzerServices
        for JarInventoryOnlyAnalyzerServices
    {
        fn selected_read_recorder(
            &self,
        ) -> Option<crate::analyzer::store::selected_read::SelectedReadRecorder<'_>> {
            None
        }

        fn record_selected_dependency(
            &self,
            _dependency: &crate::analyzer::store::selected_read::SelectedDependency,
        ) -> crate::analyzer::store::Result<()> {
            Ok(())
        }

        fn declarations_named(
            &self,
            _file: &crate::analyzer::ProjectFile,
            _name: &str,
        ) -> Vec<crate::analyzer::CodeUnit> {
            Vec::new()
        }

        fn verified_declaration(
            &self,
            _expected: &crate::analyzer::CodeUnit,
        ) -> Option<crate::analyzer::CodeUnit> {
            None
        }

        fn external_inventory_providers(
            &self,
            _models: &ResolvedActiveSemanticModels,
        ) -> std::result::Result<
            Vec<String>,
            brokk_bifrost_resolution::operation::services::ExternalInventoryStop,
        > {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if self.stopped.load(std::sync::atomic::Ordering::Relaxed) {
                Err(brokk_bifrost_resolution::operation::services::ExternalInventoryStop::NotPrepared)
            } else {
                Ok(self.providers.clone())
            }
        }

        fn active_models(&self) -> Option<Arc<ResolvedActiveSemanticModels>> {
            None
        }

        fn model_authority(&self) -> Option<Arc<dyn SelectedModelAuthority + Send + Sync>> {
            None
        }
    }

    #[test]
    fn unprepared_jvm_provider_selection_is_incomplete_and_never_memoized() {
        use std::sync::atomic::Ordering;
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture_in_language(
                AnalyzerStore::open_ephemeral().unwrap(), Language::Java,
            );
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Java);
        let cancellation = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "java",
                Language::Java,
            ),
        ];
        let services = JarInventoryOnlyAnalyzerServices {
            providers: vec!["jar:healthy.jar".into()],
            stopped: true.into(),
            calls: 0.into(),
        };
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_analyzer(&services),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("Java selected operation opens");
        };
        let typed = operation.ready.typed_source();
        assert!(
            typed.external_inventory_generation().is_err(),
            "unavailable provider is not a missing inventory"
        );
        let before = services.calls.load(Ordering::Relaxed);
        for _ in 0..2 {
            assert_eq!(
                operation.jvm_import_context_snapshot_key(Language::Java, "Use.java").unwrap(),
                Err(brokk_bifrost_resolution::operation::services::ExternalInventoryStop::NotPrepared),
            );
            assert!(operation.jvm_external_provider_ids.get().is_none());
        }
        assert_eq!(
            services.calls.load(Ordering::Relaxed) - before,
            2,
            "each lookup retries provider selection"
        );
        services.stopped.store(false, Ordering::Relaxed);
        assert!(
            operation
                .jvm_import_context_snapshot_key(Language::Java, "Use.java")
                .unwrap()
                .is_ok()
        );
        assert_eq!(
            operation.jvm_external_provider_ids().unwrap(),
            ["jar:healthy.jar"]
        );
        let after = services.calls.load(Ordering::Relaxed);
        assert_eq!(
            operation.jvm_external_provider_ids().unwrap(),
            ["jar:healthy.jar"]
        );
        assert_eq!(
            services.calls.load(Ordering::Relaxed),
            after,
            "successful selection is memoized"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "7affc83ee4ae: decoded JVM activations have no row reader to bind"
    )]
    fn jvm_selected_operation_with_analyzer_and_no_active_models_preserves_external_inventory_providers()
     {
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture_in_language(
                AnalyzerStore::open_ephemeral().unwrap(),
                Language::Java,
            );
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Java);
        let cancellation = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "java",
                Language::Java,
            ),
        ];
        let services = JarInventoryOnlyAnalyzerServices {
            providers: vec!["jar:example-1.0.jar".to_owned()],
            stopped: false.into(),
            calls: 0.into(),
        };
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_analyzer(&services),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("Java selected operation opens");
        };
        let typed = operation.ready.typed_source();
        assert!(
            typed.is_jvm_external_provider("jar:example-1.0.jar"),
            "analyzer-provided JAR/JMOD inventory must remain admitted when no semantic-model pack is active"
        );
        assert!(typed.is_jvm_external_provider("jvm-intrinsic"));
        // #16723: a decoded activation has no row reader to bind during a
        // declared-type lookup, even when its shard is request-owned.
        let (active, _, _) = request_owned_jvm_models_with_refusing_source(true);
        let authority: Arc<dyn SelectedModelAuthority + Send + Sync> =
            Arc::new(StubModelAuthority { active });
        let SelectedResolutionOperationOpenOutcome::Ready(decoded_operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_analyzer(&services)
                .with_model_authority(Some(authority)),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("decoded operation opens")
        };
        assert!(
            decoded_operation
                .jvm_declared_type(Language::Java, "java.lang.Object")
                .unwrap()
                .is_some()
        );
        assert_eq!(
            operation
                .ready
                .selected_jvm_external_providers()
                .unwrap()
                .unwrap(),
            vec!["jar:example-1.0.jar".to_owned()]
        );
    }
}

#[cfg(test)]
mod rust_activity_equivalence {
    const OLD: &str = r###"-- The one definition of whether a Rust file, or one placement of it, is
-- compiled (#11639). It has two grains and one rule. A reader appends this text
-- after a CTE it defines itself, and reads the CTE of the grain it asks about:
--   `probe(summary_id, rel_path)`                       -> `file_activity`
--   `placement_probe(summary_id, rel_path, module_path)` -> `placement_activity`
-- Only the CTE a reader reads needs its probe; SQLite never resolves an unused CTE.
--
-- activation, per unit summary and file (or file and module path), from the
-- stored rows of that summary:
--   1   some placement of the file is active and not on or under the subject
--       of an `unknown_activation` gap (a module another file may also place,
--       or one whose cfg is undecided);
--   0   the file has no active placement, every inactive placement row of it
--       has activation 0, and no gap of the summary names it as undecided,
--       unplaced or duplicated: no configuration compiles it, so it is inactive
--       through every route (`#[cfg(any())] mod caller;` and every module it
--       declares);
--   -1  any other mix, and a file only such a gap names: nothing is proved.
-- No row is produced for a pair the summary stores no placement or gap of.
--
-- At placement grain the same rule reads the rows at one module path. A module
-- path with both an active and an inactive row is -1: two declarations create
-- that placement and the rows do not say which is which, so neither the active
-- nor the inactive verdict is attributable to a declaration.
--
-- The rows are the persisted ones. A selection that overlays a file of the unit
-- can make an inactive row stale (the overlay may re-activate the module). The
-- reverse-reference gate (BLOB_PLACEMENT_ACTIVITY) therefore downgrades 0 to -1
-- for such a unit. The route index stays on persisted rows: for a file placed
-- only inactively it already fails closed (the file is routed incompletely,
-- `file_is_test_only` is an error and `package_contains` is incomplete).
--
-- Active placements are `resolution_unit_summary_placements`. Inactive ones
-- are `rust_resolution_unit_summary_inactive_placements`, which holds a row for
-- every module the walk reached through a non-active route, including the
-- descendants of an inactive or undecided module and every duplicate
-- placement. The `inactive_placement` gaps hold only the first inactive route
-- of each chain, so they cannot say that such a descendant is inactive. A gap
-- names its file in `$.path` and its module path in `subject`.
file_activity(summary_id, rel_path, activation) AS MATERIALIZED (
 SELECT summary_id, rel_path, activation FROM (
  SELECT probe.summary_id, probe.rel_path,
   CASE
    WHEN EXISTS (
     SELECT 1 FROM main.resolution_unit_summary_members AS member
     CROSS JOIN main.resolution_unit_summary_placements AS placement
      ON placement.summary_id=member.summary_id AND placement.member_ordinal=member.member_ordinal
     WHERE member.summary_id=probe.summary_id AND member.rel_path=probe.rel_path
      AND NOT EXISTS (
       SELECT 1 FROM main.rust_resolution_unit_summary_gaps AS gap
       WHERE gap.summary_id=placement.summary_id AND gap.gap_kind='unknown_activation'
        AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_type(gap.detail,'$.evidence') IS 'array' AND json_array_length(gap.detail,'$.evidence')>0
          THEN json_extract(gap.detail,'$.evidence') ELSE json_array(json(gap.detail)) END) evidence
         WHERE CASE WHEN evidence.type IS 'object' THEN json_extract(evidence.value,'$.binder_scope') IS NULL ELSE 1 END)
        AND (gap.subject=placement.container_path
         OR substr(placement.container_path,1,length(gap.subject)+2)=gap.subject || '::')
      )
    ) THEN 1
    WHEN NOT EXISTS (
     SELECT 1 FROM main.resolution_unit_summary_members AS member
     CROSS JOIN main.resolution_unit_summary_placements AS placement
      ON placement.summary_id=member.summary_id AND placement.member_ordinal=member.member_ordinal
     WHERE member.summary_id=probe.summary_id AND member.rel_path=probe.rel_path
    ) AND EXISTS (
     SELECT 1 FROM main.resolution_unit_summary_input_files AS input
     CROSS JOIN main.rust_resolution_unit_summary_inactive_placements AS inactive
      ON inactive.summary_id=input.summary_id AND inactive.input_file_ordinal=input.input_ordinal
     WHERE input.summary_id=probe.summary_id AND input.rel_path=probe.rel_path
    ) AND NOT EXISTS (
     SELECT 1 FROM main.resolution_unit_summary_input_files AS input
     CROSS JOIN main.rust_resolution_unit_summary_inactive_placements AS inactive
      ON inactive.summary_id=input.summary_id AND inactive.input_file_ordinal=input.input_ordinal
     WHERE input.summary_id=probe.summary_id AND input.rel_path=probe.rel_path
      AND inactive.activation<>0
    ) AND NOT EXISTS (
     SELECT 1 FROM main.rust_resolution_unit_summary_gaps AS gap
     WHERE gap.summary_id=probe.summary_id
      AND gap.gap_kind IN ('unknown_activation','unplaced_module','duplicate_placement')
      AND json_extract(gap.detail, '$.path')=probe.rel_path
    ) THEN 0
    WHEN EXISTS (
     SELECT 1 FROM main.resolution_unit_summary_members AS member
     CROSS JOIN main.resolution_unit_summary_placements AS placement
      ON placement.summary_id=member.summary_id AND placement.member_ordinal=member.member_ordinal
     WHERE member.summary_id=probe.summary_id AND member.rel_path=probe.rel_path
    ) OR EXISTS (
     SELECT 1 FROM main.resolution_unit_summary_input_files AS input
     CROSS JOIN main.rust_resolution_unit_summary_inactive_placements AS inactive
      ON inactive.summary_id=input.summary_id AND inactive.input_file_ordinal=input.input_ordinal
     WHERE input.summary_id=probe.summary_id AND input.rel_path=probe.rel_path
    ) OR EXISTS (
     SELECT 1 FROM main.rust_resolution_unit_summary_gaps AS gap
     WHERE gap.summary_id=probe.summary_id
      AND gap.gap_kind IN ('unknown_activation','unplaced_module','duplicate_placement')
      AND json_extract(gap.detail, '$.path')=probe.rel_path
    ) THEN -1
   END AS activation
  FROM probe
 ) WHERE activation IS NOT NULL
),
placement_activity(summary_id, rel_path, module_path, activation) AS MATERIALIZED (
 SELECT summary_id, rel_path, module_path, activation FROM (
  SELECT probe.summary_id, probe.rel_path, probe.module_path,
   CASE
    WHEN EXISTS (
     SELECT 1 FROM main.resolution_unit_summary_members AS member
     CROSS JOIN main.resolution_unit_summary_placements AS placement
      ON placement.summary_id=member.summary_id AND placement.member_ordinal=member.member_ordinal
     WHERE member.summary_id=probe.summary_id AND member.rel_path=probe.rel_path
      AND CASE placement.container_path WHEN '' THEN 'crate' ELSE placement.container_path END=probe.module_path
      AND NOT EXISTS (
       SELECT 1 FROM main.rust_resolution_unit_summary_gaps AS gap
       WHERE gap.summary_id=placement.summary_id AND gap.gap_kind='unknown_activation'
        AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_type(gap.detail,'$.evidence') IS 'array' AND json_array_length(gap.detail,'$.evidence')>0
          THEN json_extract(gap.detail,'$.evidence') ELSE json_array(json(gap.detail)) END) evidence
         WHERE CASE WHEN evidence.type IS 'object' THEN json_extract(evidence.value,'$.binder_scope') IS NULL ELSE 1 END)
        AND (gap.subject=probe.module_path
         OR substr(probe.module_path,1,length(gap.subject)+2)=gap.subject || '::')
      )
    ) AND NOT EXISTS (
     SELECT 1 FROM main.resolution_unit_summary_input_files AS input
     CROSS JOIN main.rust_resolution_unit_summary_inactive_placements AS inactive
      ON inactive.summary_id=input.summary_id AND inactive.input_file_ordinal=input.input_ordinal
     WHERE input.summary_id=probe.summary_id AND input.rel_path=probe.rel_path
      AND inactive.module_path=probe.module_path
    ) THEN 1
    WHEN NOT EXISTS (
     SELECT 1 FROM main.resolution_unit_summary_members AS member
     CROSS JOIN main.resolution_unit_summary_placements AS placement
      ON placement.summary_id=member.summary_id AND placement.member_ordinal=member.member_ordinal
     WHERE member.summary_id=probe.summary_id AND member.rel_path=probe.rel_path
      AND CASE placement.container_path WHEN '' THEN 'crate' ELSE placement.container_path END=probe.module_path
    ) AND EXISTS (
     SELECT 1 FROM main.resolution_unit_summary_input_files AS input
     CROSS JOIN main.rust_resolution_unit_summary_inactive_placements AS inactive
      ON inactive.summary_id=input.summary_id AND inactive.input_file_ordinal=input.input_ordinal
     WHERE input.summary_id=probe.summary_id AND input.rel_path=probe.rel_path
      AND inactive.module_path=probe.module_path
    ) AND NOT EXISTS (
     SELECT 1 FROM main.resolution_unit_summary_input_files AS input
     CROSS JOIN main.rust_resolution_unit_summary_inactive_placements AS inactive
      ON inactive.summary_id=input.summary_id AND inactive.input_file_ordinal=input.input_ordinal
     WHERE input.summary_id=probe.summary_id AND input.rel_path=probe.rel_path
      AND inactive.module_path=probe.module_path AND inactive.activation<>0
    ) AND NOT EXISTS (
     SELECT 1 FROM main.rust_resolution_unit_summary_gaps AS gap
     WHERE gap.summary_id=probe.summary_id
      AND gap.gap_kind IN ('unknown_activation','unplaced_module','duplicate_placement')
      AND gap.subject=probe.module_path
      AND json_extract(gap.detail, '$.path')=probe.rel_path
    ) THEN 0
    ELSE -1
   END AS activation
  FROM placement_probe AS probe
 )
)
"###;
    use crate::analyzer::store::AnalyzerStore;
    use crate::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context;
    use crate::analyzer::store::resolution_operation::rust_crate_access::BLOB_PLACEMENT_ACTIVITY;
    use rusqlite::{Connection, types::Value};

    const NEW: &str = include_str!("resolution_operation/rust_file_activity.sql");

    fn rows(
        conn: &Connection,
        sql: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<Vec<Value>>, String> {
        let mut statement = conn.prepare_cached(sql).map_err(|e| e.to_string())?;
        let count = statement.column_count();
        let rows = statement
            .query_map(args, |row| (0..count).map(|i| row.get(i)).collect())
            .map_err(|e| e.to_string())?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| e.to_string())
    }

    #[test]
    fn placement_activity_api_matches_old_fragment_with_selected_units() {
        use crate::analyzer::store::resolution_operation::rust_crate_access::RustBlobActivity;
        use crate::analyzer::store::rust_unit_summaries::route_questions::rust_unit_placement_activity_sql;
        use crate::analyzer::store::rust_unit_summaries::{
            rust_unit_placement_activity, rust_unit_summary_derivation_identity,
        };
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_pin_context(&conn);
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        crate::analyzer::store::selected_summary_write(
            crate::analyzer::store::SelectedSummaryWriteTarget::Now(&conn),
            crate::analyzer::store::SelectedSummaryWrite::InsertPlacementFixture,
            None,
            false,
        )
        .unwrap();
        let workspace = "0".repeat(64);
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId(workspace.clone()),
            lang: "rust".into(),
            generation: GenerationId(0),
            revision: 1,
        };
        let identity = rust_unit_summary_derivation_identity();
        let unit = [0u8; 32];
        let unselected = [1u8; 32];
        conn.execute_batch("PRAGMA foreign_keys=OFF;
            INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('rust','epoch',0);
            INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust','epoch');
            INSERT INTO temp.selected_workspace_revisions VALUES(printf('%064d',0),'rust',0,1);
            INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path,source_role) VALUES
              (1,0,'src/lib.rs','declared'),(1,1,'src/child.rs','declared'),(2,0,'src/unselected.rs','declared');
            INSERT INTO resolution_unit_summary_containers(summary_id,container_path,parent_container_path) VALUES
              (1,'',NULL),(1,'crate::child',''),(2,'',NULL);
            INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal) VALUES
              (1,'',0),(1,'crate::child',1),(2,'',0);
            INSERT INTO rust_resolution_unit_summary_placement_attributes_surface(summary_id,container_path,member_ordinal,placement,source_kind) VALUES
              (1,'',0,'root','declared'),(1,'crate::child',1,'mod_declaration','declared'),(2,'',0,'root','declared');
            INSERT INTO resolution_unit_summary_input_files(summary_id,input_ordinal,rel_path,source_role) VALUES(1,0,'src/inactive.rs','declared');
            INSERT INTO rust_resolution_unit_summary_inactive_placements(summary_id,placement_ordinal,module_path,input_file_ordinal,placement,activation) VALUES(1,0,'crate::inactive',0,'p',0);
            INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,workspace_id,generation,storage_language,persisted_relative_path) VALUES
              (1,1,printf('%064d',0),0,'rust','src/lib.rs'),(2,2,printf('%064d',0),0,'rust','src/child.rs');
            INSERT INTO temp.selected_rust_unplaced_placements(summary_id,container_path,member_ordinal,module_path,rel_path) VALUES(1,'crate::child',1,'crate::child','src/child.rs');").unwrap();
        for (summary, key) in [(1, &unit), (2, &unselected)] {
            conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(?1,'rust','rust_crate',?2,?2,'epoch',?3,1,zeroblob(32),'complete')", rusqlite::params![summary,key.as_slice(),identity.as_slice()]).unwrap();
            for table in [
                "resolution_unit_summary_versions",
                "rust_resolution_unit_summary_versions",
            ] {
                conn.execute(&format!("INSERT INTO {table}(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'rust',0,?2,1,?3)"), rusqlite::params![workspace,key.as_slice(),summary]).unwrap();
            }
        }
        let current = rust_unit_placement_activity_sql();
        assert!(current.contains(NEW));
        let old = current.replacen(NEW, OLD, 1);
        let expected = conn
            .prepare(&old)
            .unwrap()
            .query_map(
                rusqlite::params![identity.as_slice(), unit.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        RustBlobActivity::from_activation(r.get(2)?),
                        r.get::<_, bool>(3)?,
                        r.get::<_, bool>(4)?,
                    ))
                },
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let actual = rust_unit_placement_activity(&conn, &snapshot, &unit).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            actual,
            vec![
                (
                    "src/child.rs".into(),
                    "crate::child".into(),
                    RustBlobActivity::Active,
                    false,
                    false
                ),
                (
                    "src/inactive.rs".into(),
                    "crate::inactive".into(),
                    RustBlobActivity::Inactive,
                    false,
                    false
                ),
                (
                    "src/lib.rs".into(),
                    "crate".into(),
                    RustBlobActivity::Active,
                    true,
                    true
                ),
            ]
        );
        let old_unselected =
            rows(&conn, &old, &[&identity.as_slice(), &unselected.as_slice()]).unwrap();
        assert!(old_unselected.is_empty());
        assert!(
            rust_unit_placement_activity(&conn, &snapshot, &unselected)
                .unwrap()
                .is_empty()
        );
        crate::analyzer::store::insert_selected_rust_copy_fixture(&conn, 2).unwrap();
        let admitted = rust_unit_placement_activity(&conn, &snapshot, &unselected).unwrap();
        let admitted_old =
            rows(&conn, &old, &[&identity.as_slice(), &unselected.as_slice()]).unwrap();
        assert_eq!(admitted.len(), 1);
        assert_eq!(
            admitted_old,
            vec![vec![
                Value::Text("src/unselected.rs".into()),
                Value::Text("crate".into()),
                Value::Integer(1),
                Value::Integer(0),
                Value::Integer(1)
            ]]
        );
        assert_eq!(
            admitted[0],
            (
                "src/unselected.rs".into(),
                "crate".into(),
                RustBlobActivity::Active,
                false,
                true
            )
        );
    }

    #[test]
    fn activity_matches_old_predicate_on_stored_paths() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_pin_context(&conn);
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        crate::analyzer::store::selected_summary_write(
            crate::analyzer::store::SelectedSummaryWriteTarget::Now(&conn),
            crate::analyzer::store::SelectedSummaryWrite::InsertPlacementFixture,
            None,
            false,
        )
        .unwrap();
        crate::analyzer::store::selected_summary_write(
            crate::analyzer::store::SelectedSummaryWriteTarget::Now(&conn),
            crate::analyzer::store::SelectedSummaryWrite::InsertGapFixture,
            None,
            false,
        )
        .unwrap();
        conn.execute_batch("PRAGMA foreign_keys=OFF;
          INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path,source_role) VALUES(1,0,'src/a.rs','declared'),(999999,0,'src/a.rs','declared');
          INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal) VALUES(1,'',0),(999999,'',0);
          INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable) VALUES(1,'lib','a','2021','std',jsonb('[]'),1,0),(999999,'lib','b','2021','std',jsonb('[]'),1,0);
          INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,workspace_id,generation,storage_language,persisted_relative_path) VALUES(1,7,printf('%064d',0),0,'rust','src/a.rs'),(2,8,'fixture',1,'other','src/a.rs');").unwrap();
        let file_prefix = "WITH probe(summary_id,rel_path) AS MATERIALIZED (SELECT summary_id,rel_path FROM resolution_unit_summary_members), ";
        let place_prefix = "WITH placement_probe(summary_id,rel_path,module_path) AS MATERIALIZED (SELECT m.summary_id,m.rel_path,CASE p.container_path WHEN '' THEN 'crate' ELSE p.container_path END FROM resolution_unit_summary_members m JOIN resolution_unit_summary_placements p USING(summary_id,member_ordinal)), ";
        let file = |fragment: &str| {
            format!("{file_prefix}{fragment} SELECT * FROM file_activity ORDER BY 1,2,3")
        };
        let place = |fragment: &str| {
            format!("{place_prefix}{fragment} SELECT * FROM placement_activity ORDER BY 1,2,3,4")
        };
        let gate_old = BLOB_PLACEMENT_ACTIVITY.replace(NEW, OLD);
        assert!(BLOB_PLACEMENT_ACTIVITY.contains(NEW));
        let (file_old, file_new, place_old, place_new) =
            (file(OLD), file(NEW), place(OLD), place(NEW));
        let mut strings = vec![String::new()];
        for _ in 0..3 {
            let extend: Vec<_> = strings
                .iter()
                .flat_map(|s| ['a', 'b', ':'].map(|c| format!("{s}{c}")))
                .collect();
            strings.extend(extend);
            strings.sort();
            strings.dedup();
        }
        strings.extend(["crate", "crate::", "é::β", "a\0::", "a::\0b"].map(str::to_owned));
        for path in &strings {
            conn.execute("UPDATE resolution_unit_summary_placements SET container_path=?1 WHERE summary_id=1", [path]).unwrap();
            for subject in &strings {
                conn.execute("DELETE FROM rust_resolution_unit_summary_gaps", [])
                    .unwrap();
                conn.execute("INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'unknown_activation',?1,jsonb('{}'))", [subject]).unwrap();
                for extra_count in [0, 3, 4] {
                    for extra in 0..extra_count {
                        conn.execute("INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'unknown_activation',?1,jsonb('{}'))", [format!("__extra{extra}")]).unwrap();
                    }
                    let file_rows = rows(&conn, &file_old, &[]).expect("file activity executes");
                    let expected_gate = file_rows
                        .iter()
                        .find(|row| row[0] == Value::Integer(1))
                        .expect("affected file")[2]
                        .clone();
                    for (grain, (before, after, args)) in [
                        (&file_old, &file_new, &[][..]),
                        (&place_old, &place_new, &[][..]),
                        (
                            &gate_old,
                            &BLOB_PLACEMENT_ACTIVITY.to_owned(),
                            &[&"[7,8]" as &dyn rusqlite::ToSql][..],
                        ),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        let original = rows(&conn, before, args);
                        let rewritten = rows(&conn, after, args);
                        assert_eq!(original, rewritten, "path={path:?} subject={subject:?}");
                        let affected = if grain == 2 { 7 } else { 1 };
                        for result in [original, rewritten] {
                            let result = result.expect("valid stored rows must execute");
                            assert_eq!(
                                result
                                    .iter()
                                    .filter(|row| row[0] == Value::Integer(affected))
                                    .count(),
                                1,
                                "grain={grain} path={path:?} subject={subject:?}"
                            );
                            if grain == 2 {
                                assert_eq!(
                                    result
                                        .iter()
                                        .find(|row| row[0] == Value::Integer(7))
                                        .unwrap()[1],
                                    expected_gate,
                                    "path={path:?} subject={subject:?}"
                                );
                            }
                        }
                    }
                    conn.execute("DELETE FROM rust_resolution_unit_summary_gaps WHERE summary_id=1 AND subject GLOB '__extra*'", []).unwrap();
                }
            }
        }
        conn.execute_batch("DELETE FROM resolution_unit_summary_placements; INSERT INTO resolution_unit_summary_input_files(summary_id,input_ordinal,rel_path,source_role) VALUES(1,0,'src/a.rs','declared'); INSERT INTO rust_resolution_unit_summary_inactive_placements(summary_id,placement_ordinal,module_path,input_file_ordinal,placement,activation) VALUES(1,0,'crate',0,'p',0);").unwrap();
        let fixed_file = |fragment: &str| {
            format!(
                "WITH probe(summary_id,rel_path) AS MATERIALIZED (VALUES(1,'src/a.rs'),(999999,'src/a.rs'),(3,'absent.rs')), {fragment} SELECT * FROM file_activity ORDER BY 1,2,3"
            )
        };
        let fixed_place = |fragment: &str| {
            format!(
                "WITH placement_probe(summary_id,rel_path,module_path) AS MATERIALIZED (VALUES(1,'src/a.rs','crate'),(999999,'src/a.rs','crate'),(3,'absent.rs','crate')), {fragment} SELECT * FROM placement_activity ORDER BY 1,2,3,4"
            )
        };
        let (fo, fn_, po, pn) = (
            fixed_file(OLD),
            fixed_file(NEW),
            fixed_place(OLD),
            fixed_place(NEW),
        );
        assert!(conn.execute("INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'unknown_activation','invalid',x'ff')", []).is_err());
        let mut seen_activations = std::collections::HashSet::new();
        for kind in [
            "unknown_activation",
            "unplaced_module",
            "duplicate_placement",
        ] {
            for detail in [
                r#"{}"#,
                r#"{"path":null}"#,
                r#"{"path":"src/a.rs"}"#,
                r#"{"path":1}"#,
                r#"{"path":true}"#,
                r#"{"path":[]}"#,
                r#"{"evidence":[]}"#,
                r#"{"evidence":[{"binder_scope":"local"}]}"#,
                r#"{"evidence":[{"binder_scope":"local"},{}]}"#,
            ] {
                for active in [false, true] {
                    for overlay in [false, true] {
                        conn.execute_batch("DELETE FROM rust_resolution_unit_summary_gaps; DELETE FROM resolution_unit_summary_placements; DELETE FROM temp.selected_resolution_overlay_masks;").unwrap();
                        conn.execute("INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,?1,'crate',jsonb(?2))", rusqlite::params![kind,detail]).unwrap();
                        if active {
                            conn.execute("INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal) VALUES(1,'crate',0)",[]).unwrap();
                        }
                        if overlay {
                            conn.execute("INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust','src/a.rs','replacement')",[]).unwrap();
                        }
                        let observed = rows(&conn, &fn_, &[]).expect("file activity executes");
                        assert!(
                            observed.iter().all(|row| row[0] != Value::Integer(3)),
                            "absent file must stay absent"
                        );
                        let file_activation = observed
                            .iter()
                            .find(|row| row[0] == Value::Integer(1))
                            .expect("affected file")[2]
                            .clone();
                        let expected_gate = if overlay && file_activation == Value::Integer(0) {
                            Value::Integer(-1)
                        } else {
                            file_activation
                        };
                        seen_activations.extend(observed.iter().filter_map(|row| match &row[2] {
                            Value::Integer(value) => Some(*value),
                            _ => None,
                        }));
                        for (grain, (before, after, args)) in [
                            (&fo, &fn_, &[][..]),
                            (&po, &pn, &[][..]),
                            (
                                &gate_old,
                                &BLOB_PLACEMENT_ACTIVITY.to_owned(),
                                &[&"[7,8]" as &dyn rusqlite::ToSql][..],
                            ),
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            let original = rows(&conn, before, args);
                            let rewritten = rows(&conn, after, args);
                            assert_eq!(
                                original, rewritten,
                                "kind={kind} detail={detail} active={active} overlay={overlay}"
                            );
                            let affected = if grain == 2 { 7 } else { 1 };
                            for result in [original, rewritten] {
                                let result = result.expect("valid stored rows must execute");
                                assert_eq!(
                                    result
                                        .iter()
                                        .filter(|row| row[0] == Value::Integer(affected))
                                        .count(),
                                    1,
                                    "grain={grain} kind={kind} detail={detail} active={active} overlay={overlay}"
                                );
                                if grain == 2 {
                                    assert_eq!(
                                        result
                                            .iter()
                                            .find(|row| row[0] == Value::Integer(7))
                                            .unwrap()[1],
                                        expected_gate,
                                        "kind={kind} detail={detail} active={active} overlay={overlay}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(seen_activations, [-1, 0, 1].into_iter().collect());
        conn.execute_batch("DELETE FROM rust_resolution_unit_summary_gaps; DELETE FROM resolution_unit_summary_placements; DELETE FROM temp.selected_resolution_overlay_masks; INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal) VALUES(1,'crate::a',0),(1,'crate::a::b::c::d',0); INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'unknown_activation','crate::a::b',jsonb('{}')),(1,'unknown_activation','other0',jsonb('{}')),(1,'unknown_activation','other1',jsonb('{}')),(1,'unknown_activation','other2',jsonb('{}')),(1,'unknown_activation','other3',jsonb('{}'));").unwrap();
        for (old, new, args) in [
            (&file_old, &file_new, &[][..]),
            (&place_old, &place_new, &[][..]),
            (
                &gate_old,
                &BLOB_PLACEMENT_ACTIVITY.to_owned(),
                &[&"[7,8]" as &dyn rusqlite::ToSql][..],
            ),
        ] {
            let expected = rows(&conn, old, args).expect("old mixed activity executes");
            let actual = rows(&conn, new, args).expect("new mixed activity executes");
            assert_eq!(expected, actual);
            assert!(!actual.is_empty());
        }
    }
}
