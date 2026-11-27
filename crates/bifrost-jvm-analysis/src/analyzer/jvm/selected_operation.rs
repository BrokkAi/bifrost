//! One selected Java/Kotlin/Scala source recipe for JVM consumers and replay.

use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
    SelectedResolutionOperation, SelectedResolutionOperationInput,
    SelectedResolutionOperationOpenOutcome,
};
use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
    SelectedResolutionLanguage, SelectedResolutionStale, SelectedResolutionUnavailable,
};
use brokk_bifrost_analysis::analyzer::store::{Result, WorkspaceSnapshots};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{LanguageAdapter, TreeSitterAnalyzer};
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::cancellation::CancellationToken;
#[cfg(any(test, feature = "test-support"))]
use std::sync::Arc;

pub(crate) enum SelectedJvmOperationOutcome<'store, 'project> {
    Ready(Box<SelectedResolutionOperation<'store, 'project>>),
    Cancelled,
    // Only the test-support reverse path reads the reason; the graph provider
    // reports staleness without it.
    #[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
    Stale(SelectedResolutionStale),
    Unavailable(SelectedResolutionUnavailable),
}

pub(crate) struct SelectedJvmRecipe<'a, A: LanguageAdapter> {
    inner: &'a TreeSitterAnalyzer<A>,
    snapshots: WorkspaceSnapshots,
}

impl<'a, A: LanguageAdapter> SelectedJvmRecipe<'a, A> {
    pub(crate) fn new(inner: &'a TreeSitterAnalyzer<A>) -> Result<Self> {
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
        inner: &'a TreeSitterAnalyzer<A>,
        snapshots: WorkspaceSnapshots,
    ) -> Self {
        Self { inner, snapshots }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn into_snapshots(self) -> WorkspaceSnapshots {
        self.snapshots
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn has_language(&self, language: &str) -> bool {
        self.snapshots.contains_key(language)
    }

    pub(crate) fn open(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<SelectedJvmOperationOutcome<'a, 'a>> {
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
        Ok(
            match inner
                .analyzer_store()
                .open_selected_resolution_operation(input, cancellation)?
            {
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
    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    pub(crate) fn open_with_inherited_tier_knowledge_for_test(
        &self,
        cancellation: &CancellationToken,
        knowledge: Arc<
            brokk_bifrost_analysis::analyzer::resolution::tier_evaluator::InheritedTierKnowledge,
        >,
    ) -> Result<SelectedJvmOperationOutcome<'a, 'a>> {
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
        Ok(
            match inner
                .analyzer_store()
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

pub(crate) fn replay_root_presence<A: LanguageAdapter>(
    inner: &TreeSitterAnalyzer<A>,
    root: &str,
) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
    use brokk_bifrost_analysis::analyzer::resolution::BatchResolutionFragmentSource;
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
    operation
        .ready()
        .lexical_source()
        .jvm_selected_root_presence(root, &cancellation)
        .ok()
        .map(|presence| presence.read_digest())
}

pub(crate) struct HierarchyReadCapture<'a, A: LanguageAdapter>(
    pub(crate) &'a TreeSitterAnalyzer<A>,
    pub(crate) &'a dyn Fn(),
);

impl<A: LanguageAdapter>
    brokk_bifrost_analysis::analyzer::store::resolution_operation::jvm_direct_supertypes::JvmHierarchyReadReceipts
    for HierarchyReadCapture<'_, A>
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::java::JavaAnalyzer;
    use crate::analyzer::kotlin::KotlinAnalyzer;
    use brokk_bifrost_analysis::analyzer::IAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::{AnalyzerDelegate, MultiAnalyzer};
    use brokk_bifrost_analysis::analyzer::native_points::native_point_operation_inputs;
    use brokk_bifrost_analysis::analyzer::store::AnalyzerStore;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
    use brokk_bifrost_core::analyzer::ProjectFile;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    use brokk_bifrost_core::analyzer::project::{Project, TestProject};
    use std::collections::{BTreeMap, BTreeSet};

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
        let ctx = store_context_from_shared_store(project.as_ref(), Arc::clone(&store), false);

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
