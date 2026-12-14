//! Query-local selected JVM hierarchy session.
use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::native_hierarchy::{
    HierarchyConversionOutcome, HierarchyConversionRules, convert_with_outcome,
};
pub(crate) use brokk_bifrost_analysis::analyzer::native_hierarchy::{MappedParent, stopped};
use brokk_bifrost_analysis::analyzer::store::resolution_operation::jvm_demand::JvmForwardOperationContext;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::*;
use brokk_bifrost_analysis::analyzer::store::{Result, StoreError};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore;
use brokk_bifrost_core::analyzer::capabilities::{
    HierarchyAnswer, HierarchyOpenReason, HierarchyQuery, MemberFamilyAncestors,
};
use brokk_bifrost_core::analyzer::model::{CodeUnit, Language};
use brokk_bifrost_core::analyzer::reuse_verdict::CarriesReuseVerdict;
use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_resolution::resolution::{
    ResolutionCompletion, SelectedFactOperationBlueprintConstruction,
    SelectedResolutionContextValidationOutcome,
};
use std::collections::HashMap;

use super::selected_operation::HierarchyReadCapture;

fn unavailable() -> HierarchyAnswer {
    let mut answer = stopped();
    answer
        .open
        .push(HierarchyOpenReason::DescendantIndexUnavailable);
    answer
}

fn hierarchy_with_provider_stop(
    mut answer: HierarchyAnswer,
    provider_stopped: bool,
) -> HierarchyAnswer {
    if provider_stopped {
        answer.edges.clear();
        answer.ambiguous.clear();
        for reason in &mut answer.open {
            if let HierarchyOpenReason::OpenAncestorCandidates(candidates) = reason {
                candidates.clear();
            }
        }
        if answer.open.is_empty() {
            answer.open = stopped().open;
        }
    }
    answer
}

struct NativeQuery<'a> {
    direct_ancestors: &'a mut dyn FnMut(&CodeUnit) -> (HierarchyAnswer, HierarchyConversionOutcome),
    member_family_ancestors: &'a mut dyn FnMut(&CodeUnit) -> HierarchyAnswer,
    descendants: &'a mut dyn FnMut(
        &CodeUnit,
        &brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope<'_>,
    ) -> HierarchyAnswer,
    cancellation: &'a CancellationToken,
}
impl HierarchyQuery for NativeQuery<'_> {
    fn direct_ancestors(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        (self.direct_ancestors)(unit).0
    }
    fn direct_descendants(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        (self.descendants)(
            unit,
            &brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope::whole_workspace(
                self.cancellation,
            ),
        )
    }
    fn direct_descendants_within(
        &mut self,
        unit: &CodeUnit,
        scope: &brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope<'_>,
    ) -> std::result::Result<HierarchyAnswer, brokk_bifrost_core::analyzer::capabilities::Cancelled>
    {
        if scope.cancellation().is_cancelled() {
            return Err(brokk_bifrost_core::analyzer::capabilities::Cancelled);
        }
        let answer = (self.descendants)(unit, scope);
        brokk_bifrost_analysis::analyzer::i_analyzer::scope_filter_descendant_answer(answer, scope)
    }
    fn member_family_ancestors(&mut self, unit: &CodeUnit) -> MemberFamilyAncestors {
        let answer = (self.member_family_ancestors)(unit);
        project_member_family(answer)
    }
}

pub(crate) fn project_member_family(answer: HierarchyAnswer) -> MemberFamilyAncestors {
    MemberFamilyAncestors {
        resolved: answer.edges,
        ambiguous: answer.ambiguous,
        unread: answer
            .open
            .into_iter()
            .filter_map(|reason| match reason {
                HierarchyOpenReason::UnreadAncestor(ancestor) => Some(ancestor),
                _ => None,
            })
            .collect(),
    }
}

brokk_bifrost_core::domain_memo_set! {
    pub(crate) struct RequestNativeAncestors {
        pub(crate) entries: brokk_bifrost_core::domain_memo::ReplayingRegion<AncestorKey, PublishedAncestor>,
        ; test_only { pub(crate) hits: std::sync::atomic::AtomicUsize, pub(crate) misses: std::sync::atomic::AtomicUsize }
    }
}

// A provider publication moves the input epoch, so a later lookup misses.
// A bound reader then revalidates its pinned view and refuses foreign writes.
// Entries live only for this request; unbound hits replay the native receipt.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct AncestorKey {
    request: u64,
    unit: CodeUnit,
    snapshots: Vec<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId>,
    generation: u64,
    input_epoch: u64,
    view_stamp: Option<brokk_bifrost_core::analyzer::project::ProjectViewStamp>,
    models: Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest>,
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for AncestorKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + self.unit.allocated_bytes()
            + self.snapshots.capacity()
                * std::mem::size_of::<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId>(
                )
            + self
                .snapshots
                .iter()
                .map(|s| s.lang.capacity() + s.workspace_id.as_str().len())
                .sum::<usize>()
    }
}
pub(crate) struct PublishedAncestor {
    answer: HierarchyAnswer,
    receipt: brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
}
impl brokk_bifrost_core::domain_memo::ReplayEntry for PublishedAncestor {}
impl brokk_bifrost_core::retention_budget::RetainedBytes for PublishedAncestor {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + super::hierarchy::retained_hierarchy_answer_bytes(&self.answer)
            + self.receipt.allocated_bytes()
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static IMPORT_TEST_HOOK: std::cell::RefCell<Option<ImportTestHook>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(crate) struct ImportTestHook {
    pub disabled: bool,
    pub fail_once: bool,
    pub phase: Box<dyn Fn(&str)>,
}
#[cfg(test)]
fn import_test_phase(phase: &str) {
    IMPORT_TEST_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow().as_ref() {
            (hook.phase)(phase);
        }
    });
}

#[cfg(test)]
thread_local! {
    pub(crate) static HIERARCHY_TEST_REASONS: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) };
}

// Bound this request-only memo so it cannot crowd cross-request caches out of the shared budget.
pub(crate) const IMPORT_SNAPSHOT_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const IMPORT_SNAPSHOT_BUDGET_DIVISOR: u64 = 16;
brokk_bifrost_core::domain_memo_set! {
    pub(crate) struct RequestHierarchyImports {
        pub(crate) entries: brokk_bifrost_core::domain_memo::CappedReplayingRegion<FileImportKey, PublishedHierarchyImports, IMPORT_SNAPSHOT_MAX_BYTES, IMPORT_SNAPSHOT_BUDGET_DIVISOR>,
        ; test_only { pub(crate) hits: std::sync::atomic::AtomicUsize }
    }
}

// A bound reader inherits #18464's consistent snapshot: after a provider write,
// another class either needs no new reads or those reads refuse as incomplete.
// Unbound reuse widens master's mixed-state window to one file for one request,
// only if a selected unsealed provider is recreated in-process during it. Such
// providers retire in #12428; advancing the input epoch is tracked in #18452.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct FileImportKey {
    request: u64,
    path: String,
    snapshots: Vec<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId>,
    generation: u64,
    input_epoch: u64,
    view_stamp: Option<brokk_bifrost_core::analyzer::project::ProjectViewStamp>,
    models: Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest>,
    trace: bool,
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for FileImportKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + self.path.capacity()
            + self.snapshots.capacity()
                * std::mem::size_of::<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId>(
                )
            + self
                .snapshots
                .iter()
                .map(|s| s.lang.capacity() + s.workspace_id.as_str().len())
                .sum::<usize>()
    }
}
pub(crate) struct PublishedHierarchyImports {
    snapshot: jvm_context::JvmImportContextSnapshot,
    receipt: brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
}
impl brokk_bifrost_core::domain_memo::ReplayEntry for PublishedHierarchyImports {}
impl brokk_bifrost_core::retention_budget::RetainedBytes for PublishedHierarchyImports {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + self.snapshot.retained_bytes()
            + self.receipt.allocated_bytes()
    }
}

/// Single-shot direct lookup, retained only for the enclosing request.
pub(crate) fn request_direct_ancestors(
    inner: &TreeSitterAnalyzerCore,
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
) -> HierarchyAnswer {
    let cancelled_answer = || {
        let mut answer = None;
        with_native_query(
            inner,
            Some(unit),
            &[Language::Java, Language::Kotlin, Language::Scala],
            &mut |_, _| {},
            &mut |_, _| {},
            &mut |query| answer = Some(query.direct_ancestors(unit)),
        );
        answer.expect("hierarchy query runs once")
    };
    if inner
        .active_query_cancellation()
        .is_some_and(|token| token.is_cancelled())
    {
        return cancelled_answer();
    }
    if !unit.is_class() {
        return HierarchyAnswer::complete(Vec::new());
    }
    let _scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
    let build = |recipe: &super::selected_operation::SelectedJvmRecipe<'_>| {
        let mut answer = None;
        let result = open_native_query(
            inner,
            recipe,
            Some(analyzer),
            Some(unit),
            &[Language::Java, Language::Kotlin, Language::Scala],
            &mut |_, _| {},
            &mut |_, _| {},
            &mut |query| answer = Some((query.direct_ancestors)(unit)),
        );
        if let Err(error) = result {
            inner.record_query_failure(error);
            if let Some((_, outcome)) = &mut answer {
                outcome.content_only = false;
            }
        }
        answer.unwrap_or_else(|| (stopped(), HierarchyConversionOutcome::default()))
    };
    let recipe = match super::selected_operation::SelectedJvmRecipe::new(inner) {
        Ok(recipe) => recipe,
        Err(error) => {
            inner.record_query_failure(error);
            return stopped();
        }
    };
    let (Some(memo), Some(request)) = (
        inner.active_query_request_memo::<RequestNativeAncestors>(),
        brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request(),
    ) else {
        return build(&recipe).0;
    };
    if inner.selected_membership_needs_live_source()
        || inner
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
    {
        return build(&recipe).0;
    }
    let key = match ancestor_key(inner, analyzer, unit, &recipe, request.id()) {
        Ok(key) => key,
        Err(_) => return build(&recipe).0,
    };
    if inner
        .active_query_cancellation()
        .is_some_and(|token| token.is_cancelled())
    {
        return cancelled_answer();
    }
    if let Some(published) = memo.entries.peek(&key) {
        #[cfg(test)]
        memo.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        brokk_bifrost_core::profiling::note_with(|| "jvm_native_ancestor_memo hit".to_owned());
        published.receipt.replay();
        return published.answer.clone();
    }
    #[cfg(test)]
    memo.misses
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ((answer, outcome), receipt) =
        brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(analyzer, || {
            build(&recipe)
        });
    let truncated = answer.open.iter().any(|reason| {
        matches!(
            reason,
            HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated)
        )
    });
    if receipt.request_memo_admissible()
        && (!truncated || outcome.content_only)
        && !inner
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
        && key.generation == inner.project().analysis_generation()
        && key.input_epoch == brokk_bifrost_core::analyzer::project::analyzer_input_epoch()
        && key.view_stamp == inner.project().view_stamp()
    {
        drop(memo.entries.insert(
            key,
            PublishedAncestor {
                answer: answer.clone(),
                receipt,
            },
        ));
    }
    answer
}

pub(crate) fn ancestor_key(
    inner: &TreeSitterAnalyzerCore,
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
    recipe: &super::selected_operation::SelectedJvmRecipe<'_>,
    request: u64,
) -> Result<AncestorKey> {
    Ok(AncestorKey {
        request,
        unit: unit.clone(),
        snapshots: recipe.memo_snapshots(),
        generation: inner.project().analysis_generation(),
        input_epoch: brokk_bifrost_core::analyzer::project::analyzer_input_epoch(),
        view_stamp: inner.project().view_stamp(),
        models: analyzer
            .peek_active_semantic_model_snapshot()
            .as_ref()
            .map(|snapshot| snapshot.input_identity()),
    })
}

/// One forward operation per native delegate per walk, including MultiAnalyzer walks.
pub(crate) fn with_native_query(
    inner: &TreeSitterAnalyzerCore,
    root: Option<&CodeUnit>,
    candidate_languages: &[Language],
    normalize_direct: &mut dyn FnMut(&CodeUnit, &mut Vec<MappedParent>),
    normalize_member_family: &mut dyn FnMut(&CodeUnit, &mut Vec<MappedParent>),
    run: &mut dyn FnMut(&mut dyn HierarchyQuery),
) {
    let result = super::selected_operation::SelectedJvmRecipe::new(inner).and_then(|recipe| {
        open_native_query(
            inner,
            &recipe,
            None,
            root,
            candidate_languages,
            normalize_direct,
            normalize_member_family,
            &mut |query| run(query),
        )
    });
    if let Err(error) = result {
        inner.record_query_failure(error);
        run(&mut NativeQuery {
            direct_ancestors: &mut |_| (stopped(), HierarchyConversionOutcome::default()),
            member_family_ancestors: &mut |_| stopped(),
            descendants: &mut |_, _| unavailable(),
            cancellation: &CancellationToken::default(),
        });
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "independent hierarchy query inputs"
)]
fn open_native_query(
    inner: &TreeSitterAnalyzerCore,
    recipe: &super::selected_operation::SelectedJvmRecipe<'_>,
    memo_analyzer: Option<&dyn IAnalyzer>,
    root: Option<&CodeUnit>,
    candidate_languages: &[Language],
    normalize_direct: &mut dyn FnMut(&CodeUnit, &mut Vec<MappedParent>),
    normalize_member_family: &mut dyn FnMut(&CodeUnit, &mut Vec<MappedParent>),
    run: &mut dyn FnMut(&mut NativeQuery<'_>),
) -> Result<()> {
    let cancellation = inner.active_query_cancellation().unwrap_or_default();
    // Reverse queries select the current Java/Kotlin/Scala workspace
    // snapshots, including dependents. An unselected root or coverage missing
    // from those snapshots is DescendantIndexUnavailable, never a closed
    // negative answer. Unindexed overlay replacements are reported likewise.
    let operation = match recipe.open(&cancellation)? {
        super::selected_operation::SelectedJvmOperationOutcome::Ready(operation) => operation,
        super::selected_operation::SelectedJvmOperationOutcome::Cancelled => {
            return Err(StoreError::new(
                "JVM hierarchy selected operation cancelled",
            ));
        }
        super::selected_operation::SelectedJvmOperationOutcome::Stale(reason) => {
            return Err(StoreError::new(format!(
                "JVM hierarchy selected operation stale: {reason:?}"
            )));
        }
        super::selected_operation::SelectedJvmOperationOutcome::Unavailable(reason) => {
            return Err(StoreError::new(format!(
                "JVM hierarchy selected operation unavailable: {reason:?}"
            )));
        }
    };
    // A positioned hierarchy request reads its selected mount directly.
    // Enumerate mounts only for a rootless caller, which has no file anchor.
    let operation: &dyn JvmSelectedOperation<'_> = &*operation;
    let (storage_language, caller_path, caller_language) = if let Some(root) = root {
        let language = brokk_bifrost_core::analyzer::common::language_for_file(root.source());
        (
            language.config_label().to_owned(),
            brokk_bifrost_core::path_utils::rel_path_string(root.source()),
            language,
        )
    } else {
        let mounts = operation.mount_table().mounts()?;
        let Some(caller) = mounts.first() else {
            run(&mut NativeQuery {
                direct_ancestors: &mut |_| (stopped(), HierarchyConversionOutcome::default()),
                member_family_ancestors: &mut |_| stopped(),
                descendants: &mut |_, _| unavailable(),
                cancellation: &CancellationToken::default(),
            });
            return Ok(());
        };
        (
            caller.storage_language().to_owned(),
            caller.persisted_relative_path().to_owned(),
            caller.semantic_language(),
        )
    };
    let (context, provider_stopped) =
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(
            inner,
            || -> Result<jvm_context::JvmImportContext> {
                let cold =
                    || operation.jvm_import_context(caller_language, &caller_path, &cancellation);
                #[cfg(test)]
                let memo_disabled = IMPORT_TEST_HOOK
                    .with(|hook| hook.borrow().as_ref().is_some_and(|h| h.disabled));
                #[cfg(not(test))]
                let memo_disabled = false;
                #[cfg(test)]
                import_test_phase("start");
                let context = if let (Some(analyzer), Some(unit), Some(memo), Some(request)) = (
                    memo_analyzer,
                    root,
                    inner.active_query_request_memo::<RequestHierarchyImports>(),
                    brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request(),
                ) {
                    if memo_disabled
                        || inner.selected_membership_needs_live_source()
                        || cancellation.is_cancelled()
                    {
                        cold()?
                    } else if let Ok(base) =
                        ancestor_key(inner, analyzer, unit, recipe, request.id())
                    {
                        let key = FileImportKey {
                        request: base.request,
                        path: caller_path.clone(),
                        snapshots: base.snapshots,
                        generation: base.generation,
                        input_epoch: base.input_epoch,
                        view_stamp: base.view_stamp,
                        models: base.models,
                        trace: brokk_bifrost_analysis::analyzer::store::resolution::resolution_diagnostics(
                        )
                        .native_rejection_projection_active(),
                    };
                        let restored = if cancellation.is_cancelled() {
                            None
                        } else if let Some(entry) = memo.entries.peek(&key) {
                            #[cfg(test)]
                            import_test_phase("restore_start");
                            // Restore checks the interned-name maximum with one SQL query on the
                            // operation's pinned inventory reader; no pooled checkout.
                            let restored =
                                operation.restore_jvm_import_context_snapshot(&entry.snapshot)?;
                            #[cfg(test)]
                            import_test_phase("restore_end");
                            match restored {
                                Ok(context) if !cancellation.is_cancelled() => {
                                    #[cfg(test)]
                                    memo.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    entry.receipt.replay();
                                    Some(context)
                                }
                                _ => None,
                            }
                        } else {
                            None
                        };
                        if let Some(context) = restored {
                            context
                        } else {
                            let (built, receipt) =
                                brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(
                                    analyzer,
                                    || {
                                        let result = operation.jvm_import_context_with_snapshot(
                                            caller_language,
                                            &caller_path,
                                            &cancellation,
                                        );
                                        #[cfg(test)]
                                        IMPORT_TEST_HOOK.with(|hook| {
                                            if let Some(hook) = hook.borrow_mut().as_mut()
                                                && std::mem::take(&mut hook.fail_once)
                                            {
                                                analyzer.record_query_failure(StoreError::new(
                                                    "injected import store failure",
                                                ));
                                            }
                                        });
                                        result
                                    },
                                );
                            let (context, snapshot) = built?;
                            let complete =
                                matches!(&context, jvm_context::JvmImportContext::Ready { .. });
                            if let Ok(snapshot) = snapshot
                            && complete
                            && receipt.request_memo_admissible()
                            && receipt.reuse_verdict().is_content()
                            && receipt.unattributed_reads() == 0
                            && !cancellation.is_cancelled()
                            && !brokk_bifrost_analysis::analyzer::i_analyzer::provider_stop_recorded()
                            && key.generation == inner.project().analysis_generation()
                            && key.input_epoch
                                == brokk_bifrost_core::analyzer::project::analyzer_input_epoch()
                            && key.view_stamp == inner.project().view_stamp()
                        {
                            drop(
                                memo.entries
                                    .insert(key, PublishedHierarchyImports { snapshot, receipt }),
                            );
                        }
                            context
                        }
                    } else {
                        cold()?
                    }
                } else {
                    cold()?
                };
                #[cfg(test)]
                import_test_phase("end");
                Ok(context)
            },
        );
    if provider_stopped {
        run(&mut NativeQuery {
            direct_ancestors: &mut |_| (stopped(), HierarchyConversionOutcome::default()),
            member_family_ancestors: &mut |_| stopped(),
            descendants: &mut |_, _| unavailable(),
            cancellation: &cancellation,
        });
        return Ok(());
    }
    let context = context?;
    let jvm_context::JvmImportContext::Ready {
        context,
        scoped_gaps,
        ..
    } = context
    else {
        return Err(StoreError::new("JVM hierarchy import context unavailable"));
    };
    let SelectedResolutionContextValidationOutcome::Ready(context) =
        operation.prepare_context(*context, &cancellation, &SelectedResolutionContextMetrics)?
    else {
        return Err(StoreError::new("JVM hierarchy context cancelled"));
    };
    let SelectedFactOperationBlueprintConstruction::Ready(blueprint) =
        operation.collect_blueprint(context, &cancellation)?
    else {
        return Err(StoreError::new("JVM hierarchy blueprint cancelled"));
    };
    let lexical = operation.lexical_source();
    let typed = operation.typed_source();
    let session = ResolutionSession::unbounded();
    let export_root_reads = || {
        brokk_bifrost_analysis::analyzer::root_presence::record_consumed_root_presence(
            inner, operation,
        )
    };
    operation.with_jvm_hierarchy_query_receipts(
        JvmForwardOperationContext {
            storage_language: &storage_language,
            blueprint: blueprint.as_ref(),
            caller_path: &caller_path,
            import_gaps: &scoped_gaps,
            lexical: &*lexical,
            typed: &*typed,
            cancellation: &cancellation,
            session: &session,
        },
        &mut HierarchyReadCapture(inner, &export_root_reads),
        |query| {
            let query = std::cell::RefCell::new(query);
            let resolve_ancestors = |
                unit: &CodeUnit,
                normalize: &mut dyn FnMut(&CodeUnit, &mut Vec<MappedParent>),
            | {
                let resolve = || -> Result<(HierarchyAnswer, HierarchyConversionOutcome)> {
                    if !unit.is_class() {
                        return Ok((HierarchyAnswer::complete(Vec::new()), HierarchyConversionOutcome::default()));
                    }
                    // Selected fact lookups can depend on any declaration in the
                    // JVM snapshots, including a newly added competing candidate. A single
                    // combined scope also attests currently absent peer languages.
                    inner.record_read(inner.workspace_scope_read_key(&[
                        Language::Java, Language::Kotlin, Language::Scala,
                    ]));
                    // The caller may supply a previously hydrated owner. Name
                    // its source inside this query's read attribution frame.
                    brokk_bifrost_analysis::CodeUnitIndex::get_declarations(inner, unit.source());
                    let LocatedSemantic::Found(definition) =
                        operation.selected_hierarchy_definition(unit, &cancellation, &session)?
                    else {
                        return Err(StoreError::new(format!(
                            "selected JVM hierarchy unit has no definition identity: {unit:?}"
                        )));
                    };
                    let raw = query.borrow_mut().jvm_direct_supertype_answer(definition)?;
                    #[cfg(test)]
                    HIERARCHY_TEST_REASONS.with(|captured| {
                        let completions = std::iter::once(&raw.completion).chain(raw.parents.iter().map(|parent| &parent.completion));
                        for completion in completions {
                            if let ResolutionCompletion::Incomplete(reasons) = completion {
                                for reason in reasons.iter() {
                                    if let brokk_bifrost_resolution::resolution::ResolutionIncompleteReason::UnsupportedSemantic(id) = reason
                                        && let Some((name, _)) = operation.context_identities().named_reason(*id)
                                    {
                                        captured.borrow_mut().push(name);
                                    }
                                }
                            }
                        }
                    });
                    let (answer, outcome) = convert_with_outcome(operation, raw, &cancellation, &session, &HierarchyConversionRules { intrinsic_provider: "jvm-intrinsic", intrinsic_root: brokk_bifrost_jvm::intrinsics::intrinsic_root_owner, unread_inventory: brokk_bifrost_jvm::intrinsics::overridable_method_inventory }, |parents| {
                        normalize(unit, parents)
                    })?;
                    for parent in answer.edges.iter().chain(answer.ambiguous.iter().flatten()) {
                        if brokk_bifrost_core::analyzer::common::language_for_file(parent.source()) == inner.adapter().language() {
                            brokk_bifrost_analysis::CodeUnitIndex::get_declarations(inner, parent.source());
                        }
                    }
                    Ok((answer, outcome))
                };
                let (result, provider_stopped) =
                    brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(inner, resolve);
                match result {
                    Ok((answer, outcome)) => {
                        (hierarchy_with_provider_stop(answer, provider_stopped), outcome)
                    }
                    Err(_) if provider_stopped => (stopped(), HierarchyConversionOutcome::default()),
                    Err(error) => {
                        inner.record_query_failure(error);
                        (stopped(), HierarchyConversionOutcome::default())
                    }
                }
            };
            let mut direct_ancestors = |unit: &CodeUnit| {
                resolve_ancestors(unit, normalize_direct)
            };
            let mut member_family_ancestors = |unit: &CodeUnit| {
                resolve_ancestors(unit, normalize_member_family).0
            };
            let descendant_session = ResolutionSession::bounded(
                brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget::default(),
                Some(&cancellation),
            );
            let mut descendants = |unit: &CodeUnit, scope: &brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope<'_>| {
                let token = scope.cancellation();
                let resolve = || -> Result<HierarchyAnswer> {
                    if !unit.is_class() {
                        return Ok(HierarchyAnswer::complete(Vec::new()));
                    }
                    // Reverse membership enumerates every selected source realm. Name
                    // those authorities in the caller's receipt, including empty
                    // membership answers and files not yet nominated as candidates.
                    inner.record_read(inner.workspace_scope_read_key(&[
                        Language::Java, Language::Kotlin, Language::Scala,
                    ]));
                    let mut answer = HierarchyAnswer::complete(Vec::new());
                    if brokk_bifrost_jvm::intrinsics::intrinsic_root_owner(unit.fq_name().as_str()).is_some() {
                        answer.open.extend(operation.jvm_intrinsic_descendant_cut().answer.open_reasons);
                        return Ok(answer);
                    }
                    let LocatedSemantic::Found(target) = operation.selected_hierarchy_definition(unit, token, &descendant_session)? else {
                        answer.open.push(HierarchyOpenReason::DescendantIndexUnavailable);
                        return Ok(answer);
                    };
                    for &language in candidate_languages {
                        if !recipe.has_language(language.config_label()) { continue; }
                        let walk = operation.jvm_descendant_walk(&mut query.borrow_mut(), (target,
                            unit.identifier()), language, token, &descendant_session, &mut |candidate| scope.admits(candidate))?;
                        let raw = walk.answer;
                        answer.open.extend(raw.open_reasons);
                        if !raw.open.is_empty() || raw.completion != ResolutionCompletion::Complete {
                            answer.open.extend(stopped().open);
                        }
                        let SelectedNativeDefinitions::Ready(definitions) = walk.definitions else {
                            answer.open.extend(stopped().open);
                            continue;
                        };
                        let units = definitions.into_iter().filter_map(|(id, definition)| match definition {
                            SelectedNativeDefinition::Unit(unit) => Some((id, unit)), _ => None,
                        }).collect::<HashMap<_, _>>();
                        for id in raw.edges {
                            if let Some(unit) = units.get(&id) { answer.edges.push(unit.clone()); }
                            else { answer.open.push(HierarchyOpenReason::DescendantIndexUnavailable); }
                        }
                        for id in raw.ambiguous {
                            if let Some(unit) = units.get(&id) { answer.ambiguous.push(vec![unit.clone()]); }
                            else { answer.open.push(HierarchyOpenReason::DescendantIndexUnavailable); }
                        }
                    }
                    if !answer.ambiguous.is_empty() {
                        answer.open.push(HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyAmbiguous));
                    }
                    if !descendant_session.observe_cancellation() { answer.open.extend(stopped().open); }
                    Ok(answer)
                };
                let (result, provider_stopped) =
                    brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(inner, resolve);
                match result {
                    Ok(answer) => hierarchy_with_provider_stop(answer, provider_stopped),
                    Err(_) if provider_stopped => stopped(),
                    Err(error) => { inner.record_query_failure(error); stopped() }
                }
            };
            run(&mut NativeQuery { direct_ancestors: &mut direct_ancestors, member_family_ancestors: &mut member_family_ancestors, descendants: &mut descendants, cancellation: &cancellation });
            Ok(())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_stop_preserves_existing_hierarchy_open_reason() {
        let answer = hierarchy_with_provider_stop(
            HierarchyAnswer::incomplete(HierarchyOpenReason::ForwardSatisfactionIncomplete),
            true,
        );
        assert_eq!(
            answer.open,
            [HierarchyOpenReason::ForwardSatisfactionIncomplete]
        );
        assert!(answer.edges.is_empty());
        assert!(answer.ambiguous.is_empty());
    }

    #[test]
    fn provider_stop_drops_candidates_embedded_in_hierarchy_gaps() {
        use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("App.java", "class App {}")
            .build();
        let java = crate::analyzer::JavaAnalyzer::new(project.project_dyn());
        let unit = java
            .get_declarations(&project.file("App.java"))
            .into_iter()
            .next()
            .unwrap();
        let answer = hierarchy_with_provider_stop(
            HierarchyAnswer {
                edges: vec![unit.clone()],
                ambiguous: vec![vec![unit.clone()]],
                open: vec![HierarchyOpenReason::OpenAncestorCandidates(vec![unit])],
            },
            true,
        );
        assert!(answer.edges.is_empty());
        assert!(answer.ambiguous.is_empty());
        assert!(
            matches!(answer.open.as_slice(), [HierarchyOpenReason::OpenAncestorCandidates(candidates)] if candidates.is_empty())
        );
    }
}
