//! One selected Java/Kotlin/Scala source recipe for JVM consumers and replay.

#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
    FullSelectedOperation, SelectedOperationOpenOutcome, SelectedResolutionOperationInput,
};
use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
    SelectedResolutionLanguage, SelectedResolutionStale, SelectedResolutionUnavailable,
};
use brokk_bifrost_analysis::analyzer::store::{Result, WorkspaceSnapshots};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore;
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::cancellation::CancellationToken;
#[cfg(any(test, feature = "test-support"))]
use std::sync::Arc;

pub(crate) enum SelectedJvmOperationOutcome<'project> {
    Ready(Box<dyn FullSelectedOperation<'project> + 'project>),
    Cancelled,
    // Only the test-support reverse path reads the reason; the graph provider
    // reports staleness without it.
    #[allow(dead_code)]
    Stale(SelectedResolutionStale),
    Unavailable(SelectedResolutionUnavailable),
}

pub(crate) struct SelectedJvmRecipe<'a> {
    inner: &'a TreeSitterAnalyzerCore,
    snapshots: WorkspaceSnapshots,
}

impl<'a> SelectedJvmRecipe<'a> {
    pub(crate) fn new(inner: &'a TreeSitterAnalyzerCore) -> Result<Self> {
        let snapshots = match inner.pinned_jvm_workspace_snapshots() {
            Some(pinned) => WorkspaceSnapshots::clone(pinned.as_ref()),
            None => {
                // Standalone non-composite analyzer fallback: select current
                // JVM heads once and retain that map for this operation.
                let selected = ["java", "kotlin", "scala"].map(str::to_owned);
                inner.selected_workspace_snapshots_for_current_languages(&selected)?
            }
        };
        Ok(Self { inner, snapshots })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn from_snapshots(
        inner: &'a TreeSitterAnalyzerCore,
        snapshots: WorkspaceSnapshots,
    ) -> Self {
        Self { inner, snapshots }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn into_snapshots(self) -> WorkspaceSnapshots {
        self.snapshots
    }

    pub(crate) fn memo_snapshots(
        &self,
    ) -> Vec<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId> {
        let mut snapshots: Vec<_> = self.snapshots.values().cloned().collect();
        snapshots.sort_by(|a, b| a.lang.cmp(&b.lang));
        snapshots
    }

    pub(crate) fn has_language(&self, language: &str) -> bool {
        self.snapshots.contains_key(language)
    }

    pub(crate) fn open(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<SelectedJvmOperationOutcome<'a>> {
        let inner = self.inner;
        let snapshots = &self.snapshots;
        let (masks, content_mounts) =
            match inner.selected_resolution_overlay_inputs(snapshots, cancellation)? {
                SelectedResolutionOverlayInputsOutcome::Ready {
                    masks,
                    content_mounts,
                } => (masks, content_mounts),
                SelectedResolutionOverlayInputsOutcome::Cancelled => {
                    return Ok(SelectedJvmOperationOutcome::Cancelled);
                }
                SelectedResolutionOverlayInputsOutcome::Stale(reason) => {
                    return Ok(SelectedJvmOperationOutcome::Stale(reason));
                }
                SelectedResolutionOverlayInputsOutcome::Unavailable(reason) => {
                    return Ok(SelectedJvmOperationOutcome::Unavailable(reason));
                }
            };
        let languages = [
            ("java", Language::Java),
            ("kotlin", Language::Kotlin),
            ("scala", Language::Scala),
        ]
        .into_iter()
        .filter(|(storage, _)| snapshots.contains_key(*storage))
        .map(|(storage, language)| SelectedResolutionLanguage::new(storage, language))
        .collect::<Vec<_>>();
        let input =
            brokk_bifrost_analysis::analyzer::native_points::with_request_hierarchy_crosswalks(
                inner,
                SelectedResolutionOperationInput::new(
                    inner.project(),
                    inner.workspace_id(),
                    snapshots,
                    &languages,
                    &masks,
                )
                .with_content_mounts(content_mounts),
            );
        let input = brokk_bifrost_analysis::analyzer::native_points::with_selected_binary_operation_provider(input, &languages);
        let input = match brokk_bifrost_analysis::analyzer::native_points::request_point_reads(
            inner, inner,
        ) {
            Some(share) => input.with_point_reads(share),
            None => input,
        };
        Ok(
            match inner
                .analyzer_store()
                .open_selected_operation(input, cancellation)?
            {
                SelectedOperationOpenOutcome::Ready(operation) => {
                    SelectedJvmOperationOutcome::Ready(operation)
                }
                SelectedOperationOpenOutcome::Cancelled => SelectedJvmOperationOutcome::Cancelled,
                SelectedOperationOpenOutcome::Stale(reason) => {
                    SelectedJvmOperationOutcome::Stale(reason)
                }
                SelectedOperationOpenOutcome::Unavailable(reason) => {
                    SelectedJvmOperationOutcome::Unavailable(reason)
                }
            },
        )
    }
    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    pub(crate) fn open_with_inherited_tier_knowledge_for_test(
        &self,
        cancellation: &CancellationToken,
        knowledge: Arc<
            brokk_bifrost_resolution::resolution::tier_evaluator::InheritedTierKnowledge,
        >,
    ) -> Result<SelectedJvmOperationOutcome<'a>> {
        let inner = self.inner;
        let snapshots = &self.snapshots;
        let (masks, content_mounts) =
            match inner.selected_resolution_overlay_inputs(snapshots, cancellation)? {
                SelectedResolutionOverlayInputsOutcome::Ready {
                    masks,
                    content_mounts,
                } => (masks, content_mounts),
                SelectedResolutionOverlayInputsOutcome::Cancelled => {
                    return Ok(SelectedJvmOperationOutcome::Cancelled);
                }
                SelectedResolutionOverlayInputsOutcome::Stale(reason) => {
                    return Ok(SelectedJvmOperationOutcome::Stale(reason));
                }
                SelectedResolutionOverlayInputsOutcome::Unavailable(reason) => {
                    return Ok(SelectedJvmOperationOutcome::Unavailable(reason));
                }
            };
        let languages = [
            ("java", Language::Java),
            ("kotlin", Language::Kotlin),
            ("scala", Language::Scala),
        ]
        .into_iter()
        .filter(|(storage, _)| snapshots.contains_key(*storage))
        .map(|(storage, language)| SelectedResolutionLanguage::new(storage, language))
        .collect::<Vec<_>>();
        let input = SelectedResolutionOperationInput::new(
            inner.project(),
            inner.workspace_id(),
            snapshots,
            &languages,
            &masks,
        )
        .with_content_mounts(content_mounts);
        let input = brokk_bifrost_analysis::analyzer::native_points::with_selected_binary_operation_provider(input, &languages);
        Ok(
            match brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                inner.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation_with_inherited_tier_knowledge_for_test(
                input,
                cancellation,
                knowledge,
            )? {
                SelectedResolutionOperationOpenOutcome::Ready(operation) => {
                    SelectedJvmOperationOutcome::Ready(operation)
                }
                SelectedResolutionOperationOpenOutcome::Cancelled => {
                    SelectedJvmOperationOutcome::Cancelled
                }
                SelectedResolutionOperationOpenOutcome::Stale(reason) => {
                    SelectedJvmOperationOutcome::Stale(reason)
                }
                SelectedResolutionOperationOpenOutcome::Unavailable(reason) => {
                    SelectedJvmOperationOutcome::Unavailable(reason)
                }
            },
        )
    }
}

pub(crate) fn replay_root_presence(
    inner: &TreeSitterAnalyzerCore,
    root: &str,
) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperation;
    if ![Language::Java, Language::Kotlin, Language::Scala]
        .into_iter()
        .filter_map(brokk_bifrost_jvm::intrinsics::implicit_superclass_root)
        .any(|known| known == root)
    {
        return None;
    }
    let cancellation = CancellationToken::new();
    let recipe = SelectedJvmRecipe::new(inner).ok()?;
    let SelectedJvmOperationOutcome::Ready(operation) = recipe.open(&cancellation).ok()? else {
        return None;
    };
    let operation: &dyn SelectedOperation<'_> = &*operation;
    operation
        .lexical_source()
        .jvm_selected_root_presence(root, &cancellation)
        .ok()
        .map(|presence| presence.read_digest())
}

pub(crate) struct HierarchyReadCapture<'a>(
    pub(crate) &'a TreeSitterAnalyzerCore,
    pub(crate) &'a dyn Fn(),
);

impl
    brokk_bifrost_analysis::analyzer::store::resolution_operation::jvm_direct_supertypes::JvmHierarchyReadReceipts
    for HierarchyReadCapture<'_>
{
    type Receipt = brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;

    fn capture<T>(&mut self, read: impl FnOnce() -> T) -> (T, Self::Receipt) {
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(self.0, || {
            let result = read();
            (self.1)();
            result
        })
    }

    fn replay(&mut self, receipt: &Self::Receipt) {
        receipt.replay(self.0);
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<'a> SelectedJvmRecipe<'a> {
    pub(crate) fn open_for_test(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome<'a, 'a>>{
        let inner = self.inner;
        let snapshots = &self.snapshots;
        let (masks, content_mounts) = match inner
            .selected_resolution_overlay_inputs(snapshots, cancellation)?
        {
            SelectedResolutionOverlayInputsOutcome::Ready {
                masks,
                content_mounts,
            } => (masks, content_mounts),
            SelectedResolutionOverlayInputsOutcome::Cancelled => {
                return Ok(brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Cancelled);
            }
            SelectedResolutionOverlayInputsOutcome::Stale(reason) => {
                return Ok(brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Stale(reason));
            }
            SelectedResolutionOverlayInputsOutcome::Unavailable(reason) => {
                return Ok(brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Unavailable(reason));
            }
        };
        let languages = [
            ("java", Language::Java),
            ("kotlin", Language::Kotlin),
            ("scala", Language::Scala),
        ]
        .into_iter()
        .filter(|(storage, _)| snapshots.contains_key(*storage))
        .map(|(storage, language)| SelectedResolutionLanguage::new(storage, language))
        .collect::<Vec<_>>();
        let input =
            brokk_bifrost_analysis::analyzer::native_points::with_request_hierarchy_crosswalks(
                inner,
                SelectedResolutionOperationInput::new(
                    inner.project(),
                    inner.workspace_id(),
                    snapshots,
                    &languages,
                    &masks,
                )
                .with_content_mounts(content_mounts),
            );
        let input = brokk_bifrost_analysis::analyzer::native_points::with_selected_binary_operation_provider(input, &languages);
        Ok(
            match brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(inner
                .analyzer_store().as_ref())
                .open_selected_resolution_operation(input, cancellation)?
            {
                SelectedResolutionOperationOpenOutcome::Ready(operation) => {
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Ready(operation)
                }
                SelectedResolutionOperationOpenOutcome::Cancelled => {
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Cancelled
                }
                SelectedResolutionOperationOpenOutcome::Stale(reason) => {
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Stale(reason)
                }
                SelectedResolutionOperationOpenOutcome::Unavailable(reason) => {
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Unavailable(reason)
                }
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::java::JavaAnalyzer;
    use crate::analyzer::kotlin::KotlinAnalyzer;
    use brokk_bifrost_analysis::analyzer::IAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::{AnalyzerDelegate, MultiAnalyzer};
    use brokk_bifrost_analysis::analyzer::native_points::native_point_operation_inputs;
    use brokk_bifrost_analysis::analyzer::store::liveness::LivePathMap;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
    use brokk_bifrost_core::analyzer::ProjectFile;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    use brokk_bifrost_core::analyzer::project::{Project, TestProject};
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18146: Kotlin hierarchy reopened a native JVM query per ancestor call"
    )]
    fn warm_kotlin_ancestor_memo_tracks_java_only_update_and_old_pin() {
        use brokk_bifrost_core::analyzer::CodeUnitIndex;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Base.java"), "public class Base {}\n").unwrap();
        std::fs::write(dir.path().join("Child.kt"), "class Child : Base()\n").unwrap();
        let project = Arc::new(TestProject::with_languages(
            dir.path().to_path_buf(),
            BTreeSet::from([Language::Java, Language::Kotlin]),
        ));
        let build = || {
            let store = Arc::new(AnalyzerStore::open_ephemeral().unwrap());
            let ctx = store_context_from_shared_store(project.as_ref(), store, false);
            // Like the workspace builder, give each delegate its own live-path
            // map. A shared map lets Kotlin construction replace Java's paths,
            // so Java resolution would then miss `Base.java`.
            let delegate_ctx = || {
                let mut delegate = ctx.clone();
                delegate.live_paths = Arc::new(LivePathMap::trust_filesystem_generation());
                delegate
            };
            let java = JavaAnalyzer::new_with_config_store_context(
                Arc::clone(&project) as Arc<dyn Project>,
                AnalyzerConfig::default(),
                delegate_ctx(),
                None,
            )
            .unwrap();
            let kotlin = KotlinAnalyzer::new_with_config_store_context(
                Arc::clone(&project) as Arc<dyn Project>,
                AnalyzerConfig::default(),
                delegate_ctx(),
                None,
            )
            .unwrap();
            brokk_bifrost_analysis::test_support::ensure_analyzer_resolution(&java);
            brokk_bifrost_analysis::test_support::ensure_analyzer_resolution(&kotlin);
            MultiAnalyzer::new(BTreeMap::from([
                (Language::Java, AnalyzerDelegate::new(java)),
                (Language::Kotlin, AnalyzerDelegate::new(kotlin)),
            ]))
        };
        let old = build();
        let child = old
            .all_declarations()
            .into_iter()
            .find(|u| u.fq_name() == "Child")
            .unwrap();
        let query = |analyzer: &MultiAnalyzer| {
            analyzer
                .type_hierarchy_provider()
                .unwrap()
                .get_direct_ancestors(&child)
        };
        let old_answer = query(&old);
        assert!(
            old_answer.edges.iter().any(|u| u.fq_name() == "Base"),
            "{old_answer:?}"
        );
        assert_eq!(query(&old), old_answer);
        std::fs::write(dir.path().join("Base.java"), "class Renamed {}\n").unwrap();
        let updated = old.update(&BTreeSet::from([ProjectFile::new(dir.path(), "Base.java")]));
        brokk_bifrost_analysis::test_support::ensure_analyzer_resolution(&updated);
        let updated_answer = query(&updated);
        let cold = build();
        assert_eq!(updated_answer, query(&cold));
        assert!(!updated_answer.edges.iter().any(|u| u.fq_name() == "Base"));
        assert_eq!(query(&old), old_answer);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18146: selected JVM operations repeated request point reads and lost receipt parity"
    )]
    fn selected_operations_share_request_reads_and_replay_receipts() {
        // Like tests/common::run_in_isolated_process, isolate the real edit's
        // process-wide analyzer input epoch from concurrent test requests.
        const CHILD: &str = "BIFROST_18146_POINT_SHARE_CHILD";
        const TEST: &str = "analyzer::jvm::selected_operation::tests::selected_operations_share_request_reads_and_replay_receipts";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .expect("run isolated request share test");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed"),
                "isolated test failed; stdout:\n{stdout}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, capture_query_reads,
        };
        use brokk_bifrost_analysis::analyzer::native_points::{
            request_point_read_counts_for_test, request_point_reads,
        };
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("A.java"),
            "import java.util.List; class A { List x; }\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("B.kt"), "class B\n").unwrap();
        let project = Arc::new(TestProject::with_languages(
            dir.path().to_path_buf(),
            BTreeSet::from([Language::Java, Language::Kotlin]),
        ));
        let store = Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let ctx = store_context_from_shared_store(project.as_ref(), store, false);
        let delegate_ctx = || {
            let mut ctx = ctx.clone();
            ctx.live_paths = Arc::new(LivePathMap::trust_filesystem_generation());
            ctx
        };
        let java = JavaAnalyzer::new_with_config_store_context(
            Arc::clone(&project) as Arc<dyn Project>,
            brokk_bifrost_analysis::test_support::hermetic_jvm_config(),
            delegate_ctx(),
            None,
        )
        .unwrap();
        let kotlin = KotlinAnalyzer::new_with_config_store_context(
            Arc::clone(&project) as Arc<dyn Project>,
            brokk_bifrost_analysis::test_support::hermetic_jvm_config(),
            delegate_ctx(),
            None,
        )
        .unwrap();
        brokk_bifrost_analysis::test_support::ensure_analyzer_resolution(&java);
        brokk_bifrost_analysis::test_support::ensure_analyzer_resolution(&kotlin);
        let analyzer = MultiAnalyzer::new(BTreeMap::from([
            (Language::Java, AnalyzerDelegate::new(java)),
            (Language::Kotlin, AnalyzerDelegate::new(kotlin)),
        ]));
        let java = analyzer
            .delegates()
            .get(&Language::Java)
            .unwrap()
            .as_any()
            .downcast_ref::<JavaAnalyzer>()
            .unwrap();
        let inner = java.inner();
        assert!(request_point_reads(inner, inner).is_none());
        let summarize = |result| {
            let brokk_bifrost_resolution::operation::jvm::JvmImportContext::Ready {
                context,
                scoped_gaps,
                external_static_imports,
                open_jvm_alias_imports,
                ..
            } = result
            else {
                panic!("import context unavailable");
            };
            (
                context.root_bridges().to_vec(),
                scoped_gaps.len(),
                external_static_imports.len(),
                open_jvm_alias_imports,
            )
        };
        let query = || {
            let recipe = SelectedJvmRecipe::new(inner).unwrap();
            let cancellation = CancellationToken::new();
            let SelectedJvmOperationOutcome::Ready(operation) = recipe.open(&cancellation).unwrap()
            else {
                panic!("selected operation unavailable");
            };
            summarize(
                operation
                    .jvm_import_context_for_name(Language::Java, "A.java", "List", &cancellation)
                    .unwrap(),
            )
        };
        let unshared = || {
            let recipe = SelectedJvmRecipe::new(inner).unwrap();
            let cancellation = CancellationToken::new();
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                recipe.open_for_test(&cancellation).unwrap()
            else {
                panic!("unshared operation unavailable");
            };
            summarize(
                operation
                    .jvm_import_context_for_name(Language::Java, "A.java", "List", &cancellation)
                    .unwrap(),
            )
        };
        let (_, hits_outside) = request_point_read_counts_for_test(inner);
        let outside_first = query();
        let outside_second = query();
        assert!(outside_first == outside_second);
        assert_eq!(request_point_read_counts_for_test(inner), (0, hits_outside));
        let scope = AnalyzerQueryScope::new(&analyzer);
        let (baseline, baseline_reads) = capture_query_reads(&analyzer, unshared);
        let (cold, cold_reads) = capture_query_reads(&analyzer, query);
        assert!(baseline == cold);
        assert_eq!(baseline_reads.keys(), cold_reads.keys());
        let (published, hits_first) = request_point_read_counts_for_test(inner);
        assert!(
            published > 0,
            "first selected operation must publish point reads"
        );
        let (warm, warm_reads) = capture_query_reads(&analyzer, query);
        let (published_again, hits_second) = request_point_read_counts_for_test(inner);
        assert!(cold == warm);
        assert_eq!(cold_reads.keys(), warm_reads.keys());
        assert_eq!(
            cold_reads.unattributed_reads(),
            warm_reads.unattributed_reads()
        );
        assert_eq!(published, published_again);
        assert!(
            hits_second > hits_first,
            "second operation must hit the share"
        );
        // Exercise a nonempty receipt through the same delegate-owned share
        // under the composite attribution frame. Raw import rows above can
        // legitimately record an empty receipt.
        use brokk_bifrost_analysis::analyzer::read_ledger::{IndexFamily, ReadKey};
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
            PointReadKey, PointReadRows,
        };
        let share = request_point_reads(inner, inner).unwrap();
        let key = PointReadKey::reference_sites([42; 32], 1, git2::Oid::zero(), vec![1]);
        let read = || {
            analyzer.record_read(ReadKey::index(
                IndexFamily::DefinitionIdentifier,
                b"receipt".as_slice(),
            ));
            Ok(Some(PointReadRows::new(Arc::new(7_u32), 4)))
        };
        let (value, first_reads) = capture_query_reads(&analyzer, || {
            share.rows(key.clone(), &mut { read }).unwrap().unwrap()
        });
        assert_eq!(value.downcast_ref::<u32>(), Some(&7));
        assert!(!first_reads.keys().is_empty());
        let (value, replayed) = capture_query_reads(&analyzer, || {
            share
                .rows(key.clone(), &mut || panic!("expected shared hit"))
                .unwrap()
                .unwrap()
        });
        assert_eq!(value.downcast_ref::<u32>(), Some(&7));
        assert_eq!(first_reads.keys(), replayed.keys());
        assert_eq!(
            first_reads.unattributed_reads(),
            replayed.unattributed_reads()
        );
        let outer_id = brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request()
            .unwrap()
            .id();
        std::thread::scope(|threads| {
            let task = threads.spawn(|| {
                let _other = AnalyzerQueryScope::new(&analyzer);
                let other_id =
                    brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request()
                        .unwrap()
                        .id();
                let other_share = request_point_reads(inner, inner).unwrap();
                let value = other_share
                    .rows(key, &mut || {
                        Ok(Some(PointReadRows::new(Arc::new(9_u32), 4)))
                    })
                    .unwrap()
                    .unwrap();
                (other_id, *value.downcast_ref::<u32>().unwrap())
            });
            let (other_id, value) = task.join().unwrap();
            assert_ne!(outer_id, other_id);
            assert_eq!(
                value, 9,
                "overlapping requests cannot reuse each other's entries"
            );
        });
        drop(share);
        drop(scope);
        assert!(request_point_reads(inner, inner).is_none());
        assert_eq!(request_point_read_counts_for_test(inner).0, 0);
        std::fs::write(
            dir.path().join("A.java"),
            "import java.util.Set; class A { Set x; }\n",
        )
        .unwrap();
        let updated = analyzer.update(&BTreeSet::from([ProjectFile::new(dir.path(), "A.java")]));
        brokk_bifrost_analysis::test_support::ensure_analyzer_resolution(&updated);
        let updated_java = updated
            .delegates()
            .get(&Language::Java)
            .unwrap()
            .as_any()
            .downcast_ref::<JavaAnalyzer>()
            .unwrap();
        let _next = AnalyzerQueryScope::new(&updated);
        let next_id = brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request()
            .unwrap()
            .id();
        assert_ne!(outer_id, next_id);
        assert_eq!(
            request_point_read_counts_for_test(updated_java.inner()).0,
            0
        );
    }

    #[test]
    fn pinned_jvm_selection_survives_candidate_head_advance() {
        let dir = tempfile::tempdir().unwrap();
        let java_path = dir.path().join("A.java");
        let kotlin_path = dir.path().join("B.kt");
        std::fs::write(
            &java_path,
            "public class A { public int f() { return 1; } }\n",
        )
        .unwrap();
        std::fs::write(&kotlin_path, "class B { fun g(): Int = 1 }\n").unwrap();

        let project = Arc::new(TestProject::with_languages(
            dir.path().to_path_buf(),
            BTreeSet::from([Language::Java, Language::Kotlin]),
        ));
        let store = Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let ctx = store_context_from_shared_store(project.as_ref(), store.clone(), false);

        let java = JavaAnalyzer::new_with_config_store_context(
            Arc::clone(&project) as Arc<dyn Project>,
            AnalyzerConfig::default(),
            ctx.clone(),
            None,
        )
        .unwrap();
        let kotlin = KotlinAnalyzer::new_with_config_store_context(
            Arc::clone(&project) as Arc<dyn Project>,
            AnalyzerConfig::default(),
            ctx.clone(),
            None,
        )
        .unwrap();

        let old_composite = MultiAnalyzer::new(BTreeMap::from([
            (Language::Java, AnalyzerDelegate::new(java)),
            (Language::Kotlin, AnalyzerDelegate::new(kotlin)),
        ]));
        let old_java = old_composite
            .delegates()
            .get(&Language::Java)
            .unwrap()
            .as_any()
            .downcast_ref::<JavaAnalyzer>()
            .unwrap();
        let old_recipe = SelectedJvmRecipe::new(old_java.inner())
            .unwrap()
            .into_snapshots();
        let (old_native, _) = native_point_operation_inputs(old_java.inner()).unwrap();
        assert_eq!(old_recipe.len(), 2);
        assert_eq!(*old_native, old_recipe);

        // Advance both Java and Kotlin heads in the shared store via a new
        // composite candidate.
        std::fs::write(
            &java_path,
            "public class A { public int f() { return 2; } }\n",
        )
        .unwrap();
        std::fs::write(&kotlin_path, "class B { fun g(): Int = 2 }\n").unwrap();
        let changed = BTreeSet::from([
            ProjectFile::new(dir.path(), "A.java"),
            ProjectFile::new(dir.path(), "B.kt"),
        ]);
        let new_composite = old_composite.update(&changed);
        let new_java = new_composite
            .delegates()
            .get(&Language::Java)
            .unwrap()
            .as_any()
            .downcast_ref::<JavaAnalyzer>()
            .unwrap();
        let new_recipe = SelectedJvmRecipe::new(new_java.inner())
            .unwrap()
            .into_snapshots();
        let (new_native, _) = native_point_operation_inputs(new_java.inner()).unwrap();
        assert_eq!(*new_native, new_recipe);
        assert_ne!(
            new_recipe.get("java").unwrap().revision,
            old_recipe.get("java").unwrap().revision
        );
        assert_ne!(
            new_recipe.get("kotlin").unwrap().revision,
            old_recipe.get("kotlin").unwrap().revision
        );

        // An in-flight JVM query holding `old_composite` must still read the
        // old pinned JVM snapshot map, NOT the advanced candidate heads.
        let still_old_recipe = SelectedJvmRecipe::new(old_java.inner())
            .unwrap()
            .into_snapshots();
        let (still_old_native, _) = native_point_operation_inputs(old_java.inner()).unwrap();
        assert_eq!(still_old_recipe, old_recipe);
        assert_eq!(*still_old_native, old_recipe);
    }
}
