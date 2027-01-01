//! Selected Go reverse references. Candidate names come from the sealed
//! reference-lookup identity index and Go package rows; summary rows confirm
//! name candidates, keyed receiver anchors confirm member accesses, the native
//! forward demand batches handle unknown receivers and the remaining fallback
//! causes with one selected context per caller file.

use brokk_bifrost_analysis::analyzer::operation::SelectedOperationExt;
use brokk_bifrost_analysis::analyzer::operation::go::{
    GoSelectedOperation, GoSelectedOperationExt,
};

use crate::analyzer::go::GoAnalyzer;
use brokk_bifrost_analysis::analyzer::operation::go::GoReverseConfirmationMemoHandle as GoReverseConfirmationMemo;
use brokk_bifrost_analysis::analyzer::store_bridge::{SelectedStop, open_selected};
use brokk_bifrost_analysis::analyzer::structural::reference_edges::{
    SelectedInverseIndexOutcome, SelectedInverseReferenceProvider, SelectedReferenceFileState,
};
use brokk_bifrost_analysis::analyzer::structural::selected_inverse::{
    LazySelectedInverse, SelectedInverseAdapter, SelectedInverseFailure,
};

use brokk_bifrost_core::cancellation::CancellationToken;

use crate::analyzer::go::native_points::GoPointBindingInitializer;

use crate::analyzer::go::source_storage::CanonicalGoSourceFacts;

use brokk_bifrost_resolution::resolution::seam_profile::GoRenamePhase;

use brokk_bifrost_resolution::resolution::seam_profile::go_rename_phase;

use brokk_bifrost_resolution::resolution::batch::FactReferenceSiteMetadata;

use brokk_bifrost_resolution::resolution::model::ResolutionCompletion;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_receiver_anchor::GoReceiverAnchorMember;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_receiver_anchor::GoReceiverTypeAnchor;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_reverse_rows::GoReverseBindingTarget;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_reverse_rows::GoReverseCandidate;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_reverse_rows::GoReverseCandidateOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_reverse_rows::GoReverseConfirmed;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_reverse_rows::GoReverseMemberConfirmation;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionContextMetrics;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;

use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionUnavailable;

use brokk_bifrost_analysis::analyzer::store::Result;

use brokk_bifrost_analysis::analyzer::store::StoreError;

use brokk_bifrost_core::analyzer::structural::edges::EdgeProvenance;

use brokk_bifrost_core::analyzer::structural::edges::SiteClass;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeDerivationResult;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeIncompleteReason;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeSite;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceEdgeRow;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::classify_owner_relation;

use brokk_bifrost_core::analyzer::usages::model::UsageHitKind;

#[cfg(test)]
use brokk_bifrost_core::analyzer::usages::model::UsageProof;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::Range;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

use brokk_bifrost_core::text_utils::compute_line_starts;
use brokk_bifrost_core::text_utils::find_line_index_for_offset;

use brokk_bifrost_core::analyzer::go_facts::GoSourceTypeShape;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionCallableReceiverOrigin, ResolutionNamespace, ResolutionSiteKind,
};
use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;
use std::sync::Arc;

#[derive(Debug)]
pub enum GoSelectedReverseOutcome<T> {
    Ready(T),
    /// The target is outside selected coverage; other consumers retain its detail.
    TargetUncovered(String),
    Unavailable(String),
    Stale(String),
    Cancelled,
    StoreError(String),
}

impl<T> GoSelectedReverseOutcome<T> {
    fn map<U>(self, project: impl FnOnce(T) -> U) -> GoSelectedReverseOutcome<U> {
        match self {
            Self::Ready(answer) => GoSelectedReverseOutcome::Ready(project(answer)),
            Self::TargetUncovered(reason) => GoSelectedReverseOutcome::TargetUncovered(reason),
            Self::Unavailable(reason) => GoSelectedReverseOutcome::Unavailable(reason),
            Self::Stale(reason) => GoSelectedReverseOutcome::Stale(reason),
            Self::Cancelled => GoSelectedReverseOutcome::Cancelled,
            Self::StoreError(reason) => GoSelectedReverseOutcome::StoreError(reason),
        }
    }
}

/// One target's references, and whether they include every site that could
/// call it.
#[derive(Debug)]
pub(crate) struct GoSelectedInverse {
    pub(crate) references: EdgeDerivationResult,
    /// The target is an unexported method that no interface can require, so
    /// no code outside its package can call it in any way.
    pub(crate) callable_only_in_package: bool,
}

/// Resolve one target against the selected Go package/import inventory.
pub fn go_selected_inverse_for(
    go: &GoAnalyzer,
    target: &CodeUnit,
    cancellation: &CancellationToken,
) -> GoSelectedReverseOutcome<EdgeDerivationResult> {
    go_selected_inverse_with_dispatch(go, target, cancellation).map(|answer| answer.references)
}

pub(crate) fn go_selected_inverse_with_dispatch(
    go: &GoAnalyzer,
    target: &CodeUnit,
    cancellation: &CancellationToken,
) -> GoSelectedReverseOutcome<GoSelectedInverse> {
    match go_selected_inverse_for_inner(
        go,
        target,
        true,
        None,
        cancellation,
        false,
        None,
        &mut GoReverseConfirmationMemo::default(),
    ) {
        Ok(outcome) => outcome,
        Err(error) => {
            use brokk_bifrost_analysis::analyzer::structural::selected_inverse::{
                SelectedReverseStoreFailure, record_selected_reverse_store_error,
            };
            match record_selected_reverse_store_error(&error, cancellation) {
                SelectedReverseStoreFailure::Cancelled => GoSelectedReverseOutcome::Cancelled,
                SelectedReverseStoreFailure::StoreError(detail) => {
                    GoSelectedReverseOutcome::StoreError(detail)
                }
            }
        }
    }
}

pub(crate) struct GoUsageInverse {
    pub(crate) references: EdgeDerivationResult,
    pub(crate) paths: Vec<String>,
    pub(crate) build: brokk_bifrost_go::package_discovery::GoBuildConfiguration,
}

pub(crate) fn go_selected_inverse_for_usage_scope(
    go: &GoAnalyzer,
    target: &CodeUnit,
    scope: &UsageScanScope<'_>,
    cancellation: &CancellationToken,
    memo: &mut GoReverseConfirmationMemo,
) -> GoSelectedReverseOutcome<GoUsageInverse> {
    go_selected_inverse_for_usage(
        go,
        target,
        scope.includes_tests(),
        scope.explicit_candidate_files(),
        cancellation,
        memo,
    )
}

pub(crate) fn go_selected_inverse_for_usage(
    go: &GoAnalyzer,
    target: &CodeUnit,
    include_tests: bool,
    explicit: Option<&HashSet<ProjectFile>>,
    cancellation: &CancellationToken,
    memo: &mut GoReverseConfirmationMemo,
) -> GoSelectedReverseOutcome<GoUsageInverse> {
    let mut paths = Vec::new();
    let build = go.selected_build_configuration();
    match go_selected_inverse_collecting(
        go,
        target,
        include_tests,
        explicit,
        cancellation,
        false,
        None,
        memo,
        Some(&mut paths),
    ) {
        Ok(outcome) => outcome.map(|answer| GoUsageInverse {
            references: answer.references,
            paths,
            build,
        }),
        Err(error) => {
            use brokk_bifrost_analysis::analyzer::structural::selected_inverse::{
                SelectedReverseStoreFailure, record_selected_reverse_store_error,
            };
            match record_selected_reverse_store_error(&error, cancellation) {
                SelectedReverseStoreFailure::Cancelled => GoSelectedReverseOutcome::Cancelled,
                SelectedReverseStoreFailure::StoreError(detail) => {
                    GoSelectedReverseOutcome::StoreError(detail)
                }
            }
        }
    }
}

pub(crate) fn go_selected_inverse_for_rename_original(
    go: &GoAnalyzer,
    target: &CodeUnit,
    new_name: &str,
    cancellation: &CancellationToken,
) -> (
    GoSelectedReverseOutcome<EdgeDerivationResult>,
    Option<brokk_bifrost_analysis::analyzer::rename::RenameFailure>,
) {
    let mut conflict = None;
    let outcome = match go_selected_inverse_for_inner(
        go,
        target,
        true,
        None,
        cancellation,
        true,
        Some((new_name, &mut conflict)),
        &mut GoReverseConfirmationMemo::default(),
    ) {
        Ok(outcome) => outcome.map(|answer| answer.references),
        Err(error) => {
            use brokk_bifrost_analysis::analyzer::structural::selected_inverse::{
                SelectedReverseStoreFailure, record_selected_reverse_store_error,
            };
            match record_selected_reverse_store_error(&error, cancellation) {
                SelectedReverseStoreFailure::Cancelled => GoSelectedReverseOutcome::Cancelled,
                SelectedReverseStoreFailure::StoreError(detail) => {
                    GoSelectedReverseOutcome::StoreError(detail)
                }
            }
        }
    };
    (outcome, conflict)
}

#[cfg(test)]
thread_local! {
    static REVERSE_AFTER_FIRST_CONTEXT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

#[allow(clippy::too_many_arguments)]
fn go_selected_inverse_for_inner(
    go: &GoAnalyzer,
    target: &CodeUnit,
    include_tests: bool,
    explicit_candidates: Option<&HashSet<ProjectFile>>,
    cancellation: &CancellationToken,
    record_initial_rename_phases: bool,
    rename_check: Option<(
        &str,
        &mut Option<brokk_bifrost_analysis::analyzer::rename::RenameFailure>,
    )>,
    memo: &mut GoReverseConfirmationMemo,
) -> Result<GoSelectedReverseOutcome<GoSelectedInverse>> {
    go_selected_inverse_collecting(
        go,
        target,
        include_tests,
        explicit_candidates,
        cancellation,
        record_initial_rename_phases,
        rename_check,
        memo,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn go_selected_inverse_collecting(
    go: &GoAnalyzer,
    target: &CodeUnit,
    include_tests: bool,
    explicit_candidates: Option<&HashSet<ProjectFile>>,
    cancellation: &CancellationToken,
    record_initial_rename_phases: bool,
    mut rename_check: Option<(
        &str,
        &mut Option<brokk_bifrost_analysis::analyzer::rename::RenameFailure>,
    )>,
    memo: &mut GoReverseConfirmationMemo,
    mut outside_build: Option<&mut Vec<String>>,
) -> Result<GoSelectedReverseOutcome<GoSelectedInverse>> {
    if cancellation.is_cancelled() {
        return Ok(GoSelectedReverseOutcome::Cancelled);
    }
    let snapshots = go.inner.selected_workspace_snapshots();
    let Some(snapshot) = snapshots.get("go") else {
        return Ok(GoSelectedReverseOutcome::Unavailable(
            "the workspace has no selected Go snapshot".into(),
        ));
    };
    let Some(base) = go.native_context_base_profile() else {
        return Ok(GoSelectedReverseOutcome::Unavailable(
            "the Go base profile is unavailable".into(),
        ));
    };
    let path = brokk_bifrost_core::path_utils::rel_path_string(target.source());
    // Normalize the declaration in its owner context before searching every
    // context whose build list holds the source-bearing provider.
    let Some(own_profile) = go.context_profile_for_file(&path) else {
        if cancellation.is_cancelled() {
            return Ok(GoSelectedReverseOutcome::Cancelled);
        }
        return Ok(GoSelectedReverseOutcome::TargetUncovered(format!(
            "the target has no Go context: {path}"
        )));
    };
    let mut contexts = go
        .inner
        .analyzer_store()
        .go_contexts_for_file(snapshot, &base, &path)?;
    if contexts.is_empty() {
        if cancellation.is_cancelled() {
            return Ok(GoSelectedReverseOutcome::Cancelled);
        }
        return Ok(GoSelectedReverseOutcome::Unavailable(format!(
            "Go target placement changed during context selection: {path}"
        )));
    }
    contexts.sort_by_key(|(_, profile)| *profile != own_profile);
    // Each completed operation contributes at least its own bound context.
    let mut bound_publications = std::collections::BTreeMap::new();
    let mut answer = EdgeDerivationResult {
        edges: Vec::new(),
        completeness: EdgeCompleteness::Complete,
        advisory_inactive_cfg_sites: Vec::new(),
        provenance: EdgeProvenance::Inverse,
        generation: go.inner.project().analysis_generation(),
    };
    let mut callable_only_in_package = true;
    for (context_index, (context, profile)) in contexts.iter().enumerate() {
        #[cfg(not(test))]
        let _ = context_index;
        let mut context_conflict = None;
        let check = rename_check
            .as_ref()
            .map(|(name, _)| (*name, &mut context_conflict));
        match go_selected_inverse_in_context(
            go,
            target,
            context.clone(),
            *profile,
            include_tests,
            explicit_candidates,
            cancellation,
            record_initial_rename_phases,
            check,
            memo,
            &mut bound_publications,
            outside_build.as_deref_mut(),
        )? {
            GoSelectedReverseOutcome::Ready(part) => {
                if let Some((_, existing)) = rename_check.as_mut()
                    && existing.is_none()
                {
                    **existing = context_conflict;
                }
                callable_only_in_package &= part.callable_only_in_package;
                answer.edges.extend(part.references.edges);
                if let EdgeCompleteness::Incomplete { reasons } = part.references.completeness {
                    match &mut answer.completeness {
                        EdgeCompleteness::Complete => {
                            answer.completeness = EdgeCompleteness::Incomplete { reasons }
                        }
                        EdgeCompleteness::Incomplete { reasons: existing } => {
                            existing.extend(reasons)
                        }
                    }
                }
            }
            other => return Ok(other),
        }
        #[cfg(test)]
        if context_index == 0
            && let Some(hook) = REVERSE_AFTER_FIRST_CONTEXT.with(|slot| slot.borrow_mut().take())
        {
            hook();
        }
    }
    // Earlier contexts may have been superseded while later ones ran.
    for context in bound_publications.values() {
        use brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextHeadStatus;
        match go
            .inner
            .analyzer_store()
            .go_context_head_status(context, cancellation)?
        {
            GoContextHeadStatus::Current => {}
            GoContextHeadStatus::Withdrawn => {
                return Ok(GoSelectedReverseOutcome::Stale(
                    "Go publication changed during reverse query".into(),
                ));
            }
            GoContextHeadStatus::Cancelled => return Ok(GoSelectedReverseOutcome::Cancelled),
        }
    }
    answer.edges = dedup_go_reverse_edges(answer.edges);
    Ok(GoSelectedReverseOutcome::Ready(GoSelectedInverse {
        references: answer,
        callable_only_in_package,
    }))
}

fn dedup_go_reverse_edges(edges: Vec<ReferenceEdgeRow>) -> Vec<ReferenceEdgeRow> {
    use brokk_bifrost_core::analyzer::usages::model::UsageProof;
    let mut sites: HashMap<_, usize> = HashMap::default();
    let mut distinct: Vec<ReferenceEdgeRow> = Vec::new();
    for edge in edges {
        let key = (
            edge.site.file.clone(),
            edge.site.range.start_byte,
            edge.site.range.end_byte,
        );
        if let Some(&index) = sites.get(&key) {
            if distinct[index].proof == UsageProof::Unproven && edge.proof == UsageProof::Proven {
                distinct[index] = edge;
            }
        } else {
            sites.insert(key, distinct.len());
            distinct.push(edge);
        }
    }
    distinct
}

#[allow(clippy::too_many_arguments)]
fn go_selected_inverse_in_context(
    go: &GoAnalyzer,
    target: &CodeUnit,
    context: brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextIdentity,
    profile: [u8; 32],
    include_tests: bool,
    explicit_candidates: Option<&HashSet<ProjectFile>>,
    cancellation: &CancellationToken,
    record_initial_rename_phases: bool,
    mut rename_check: Option<(
        &str,
        &mut Option<brokk_bifrost_analysis::analyzer::rename::RenameFailure>,
    )>,
    memo: &mut GoReverseConfirmationMemo,
    bound_publications: &mut std::collections::BTreeMap<
        i64,
        brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextIdentity,
    >,
    outside_build: Option<&mut Vec<String>>,
) -> Result<GoSelectedReverseOutcome<GoSelectedInverse>> {
    if cancellation.is_cancelled() {
        return Ok(GoSelectedReverseOutcome::Cancelled);
    }
    let snapshots = go.inner.selected_workspace_snapshots();
    let Some(_snapshot) = snapshots.get("go") else {
        return Ok(GoSelectedReverseOutcome::Unavailable(
            "the workspace has no selected Go snapshot".into(),
        ));
    };
    let epoch = brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(go);
    if !go.summary_context_ready(go.inner.analyzer_store(), epoch, cancellation)? {
        if cancellation.is_cancelled() {
            return Ok(GoSelectedReverseOutcome::Cancelled);
        }
        return Ok(GoSelectedReverseOutcome::Unavailable(
            "Go resolution is not prepared".into(),
        ));
    }
    let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
    let selection_cancellation = cancellation.child();
    let mut owned_operation = match open_selected(
        &go.inner,
        snapshots.as_ref(),
        &languages,
        &selection_cancellation,
        |input| {
            input
                .with_go_summaries_ready()
                .with_model_authority(super::selected_go_model_overlay(go).map(|overlay| overlay as std::sync::Arc<dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedModelAuthority + Send + Sync>))
        },
    )? {
        Ok(operation) => operation,
        Err(SelectedStop::Unavailable(reason)) => {
            return Ok(GoSelectedReverseOutcome::Unavailable(format!("{reason:?}")));
        }
        Err(SelectedStop::Stale(reason)) => {
            return Ok(GoSelectedReverseOutcome::Stale(format!("{reason:?}")));
        }
        Err(SelectedStop::Cancelled) => {
            return Ok(GoSelectedReverseOutcome::Cancelled);
        }
    };
    let operation: &mut dyn GoSelectedOperation<'_> = &mut *owned_operation;
    operation.initialize_go_base_profile(
        &go.native_context_base_profile()
            .expect("reverse query captured an active base profile"),
    );
    operation.bind_go_context_publication(context.clone());
    // Explicit candidates must be admitted even when the inverse index has no
    // sites for them. Enumerated candidates retain the inverse inventory contract.
    for file in explicit_candidates.into_iter().flatten() {
        if cancellation.is_cancelled() {
            return Ok(GoSelectedReverseOutcome::Cancelled);
        }
        let path =
            brokk_bifrost_core::path_utils::normalize_pattern(&file.rel_path().to_string_lossy());
        let Some(mount) = operation.mount_table().mount_for_path("go", &path)? else {
            #[cfg(test)]
            super::cancel_at("reverse_mount");
            if cancellation.is_cancelled() {
                return Ok(GoSelectedReverseOutcome::Cancelled);
            }
            return Ok(GoSelectedReverseOutcome::Unavailable(format!(
                "{:?}",
                SelectedResolutionUnavailable::MissingBlob {
                    storage_language: "go".into(),
                    persisted_relative_path: path,
                }
            )));
        };
        assert_eq!(mount.semantic_language(), Language::Go);
        let unit =
            match operation.go_package_stage_unit_for_path(context.context_id, &path, cancellation)
            {
                Ok(unit) => unit,
                Err(error) if error.is_cancelled() => {
                    return Ok(GoSelectedReverseOutcome::Cancelled);
                }
                Err(error) => return Err(error),
            };
        if unit.is_none() {
            let base = go
                .native_context_base_profile()
                .expect("reverse query captured an active base profile");
            if let Some(owner) = operation.go_context_for_file(&base, &path)?
                && owner.context_id != context.context_id
            {
                // An explicit whole-workspace scope includes unrelated domains.
                continue;
            }
            if cancellation.is_cancelled() {
                return Ok(GoSelectedReverseOutcome::Cancelled);
            }
            return Ok(GoSelectedReverseOutcome::Unavailable(format!(
                "{:?}",
                SelectedResolutionUnavailable::GoContextUnavailable {
                    persisted_relative_path: path,
                }
            )));
        }
    }
    let generation = go.inner.project().analysis_generation();
    let candidate_phase =
        record_initial_rename_phases.then(|| go_rename_phase(GoRenamePhase::CandidateEnumeration));
    let candidates = match operation.go_reverse_candidate_sites(
        target,
        context.context_id,
        include_tests,
        &profile,
        cancellation,
    )? {
        GoReverseCandidateOutcome::Ready(candidates) => candidates,
        GoReverseCandidateOutcome::TargetUncovered(reason) => {
            return Ok(GoSelectedReverseOutcome::TargetUncovered(reason));
        }
        GoReverseCandidateOutcome::Unavailable(reason) => {
            return Ok(GoSelectedReverseOutcome::Unavailable(reason));
        }
        GoReverseCandidateOutcome::Cancelled => {
            return Ok(GoSelectedReverseOutcome::Cancelled);
        }
    };
    drop(candidate_phase);
    if let Some((_, conflict)) = rename_check.as_mut()
        && let Some((kind, message)) = candidates.family.rename_refusal()
    {
        **conflict =
            Some(brokk_bifrost_analysis::analyzer::rename::RenameFailure { kind, message });
        let bound_contexts = operation.bound_go_context_publications();
        let outcome = finish_go_reverse(
            operation,
            EdgeDerivationResult {
                edges: Vec::new(),
                completeness: EdgeCompleteness::Complete,
                advisory_inactive_cfg_sites: Vec::new(),
                provenance: EdgeProvenance::Inverse,
                generation,
            },
            cancellation,
        )?;
        if matches!(outcome, GoSelectedReverseOutcome::Ready(_)) {
            bound_publications.extend(bound_contexts.into_iter().map(|p| (p.context_id, p)));
        }
        return Ok(outcome.map(|references| GoSelectedInverse {
            references,
            callable_only_in_package: false,
        }));
    }
    let rename_context = rename_check.is_some().then(|| candidates.rename_context());
    let mut context_metrics = SelectedResolutionContextMetrics;
    let confirmation_phase =
        record_initial_rename_phases.then(|| go_rename_phase(GoRenamePhase::Confirmation));
    let confirmed = match operation.confirm_go_reverse_candidates_with_memo(
        context.context_id,
        candidates,
        cancellation,
        &mut context_metrics,
        memo,
        |operation, candidate, metadata| {
            confirm_go_reverse_member_access(
                go,
                operation,
                context.context_id,
                candidate,
                metadata,
                cancellation,
            )
        },
    )? {
        SelectedResolutionOperationOutcome::Native(confirmed) => confirmed,
        SelectedResolutionOperationOutcome::Unavailable(reason) => {
            return Ok(GoSelectedReverseOutcome::Unavailable(format!("{reason:?}")));
        }
        SelectedResolutionOperationOutcome::Stale(reason) => {
            return Ok(GoSelectedReverseOutcome::Stale(format!("{reason:?}")));
        }
        SelectedResolutionOperationOutcome::Cancelled(_) => {
            return Ok(GoSelectedReverseOutcome::Cancelled);
        }
    };
    drop(confirmation_phase);
    if let Some((new_name, conflict)) = rename_check {
        let capture_phase = go_rename_phase(GoRenamePhase::CaptureCheck);
        // Every edited site is Direct. Shadowed occurrences keep their binding.
        let mut direct = confirmed
            .references
            .iter()
            .filter(|reference| {
                reference.dispatch
                    == brokk_bifrost_resolution::operation::go::GoReverseDispatchDecision::Direct
            })
            .collect::<Vec<_>>();
        direct.sort_by(|left, right| {
            left.locator
                .relative_path()
                .cmp(right.locator.relative_path())
        });
        let mut references = Vec::new();
        let mut edited_files = Vec::new();
        let mut refusal = None;
        // One file at a time: read and parse it once, and release it before
        // the next file.
        'files: for file_references in direct
            .chunk_by(|left, right| left.locator.relative_path() == right.locator.relative_path())
        {
            if cancellation.is_cancelled() {
                return Ok(GoSelectedReverseOutcome::Cancelled);
            }
            let relative_path = file_references[0].locator.relative_path();
            let Some(source) =
                go.indexed_source(&ProjectFile::new(go.inner.project().root(), relative_path))
            else {
                refusal = Some(format!(
                    "Go rename cannot certify source in {relative_path}"
                ));
                break;
            };
            let mut tree = None;
            let mut mount_ordinal = None;
            for reference in file_references {
                let Some(metadata) = reference.answer.site_metadata() else {
                    refusal = Some(format!(
                        "Go rename cannot certify reference in {relative_path}"
                    ));
                    break 'files;
                };
                let start = metadata.start_byte();
                let end = metadata.end_byte();
                let Some(spelling) = source.get(start..end) else {
                    refusal = Some(format!("Go rename cannot certify range in {relative_path}"));
                    break 'files;
                };
                if spelling != target.identifier() {
                    continue;
                }
                if target.is_class() {
                    if tree.is_none() && cancellation.is_cancelled() {
                        return Ok(GoSelectedReverseOutcome::Cancelled);
                    }
                    // An embedded field also declares a selector. A lexical proof
                    // cannot establish that the selector's uses remain bound.
                    let Some(node) = tree
                        .get_or_insert_with(|| go.memo_caches.tree_cache.parse(&source))
                        .as_ref()
                        .and_then(|tree| {
                            tree.root_node().named_descendant_for_byte_range(start, end)
                        })
                    else {
                        refusal = Some(format!(
                            "Go rename cannot certify type reference in {relative_path}"
                        ));
                        break 'files;
                    };
                    if std::iter::successors(Some(node), |node| node.parent())
                        .take_while(|node| node.kind() != "type_arguments")
                        .find(|node| node.kind() == "field_declaration")
                        .is_some_and(|field| field.child_by_field_name("name").is_none())
                    {
                        refusal = Some(format!(
                            "Go rename cannot certify embedded field selectors in {relative_path}"
                        ));
                        break 'files;
                    }
                }
                let ordinal = match mount_ordinal {
                    Some(ordinal) => ordinal,
                    None => {
                        let mount = operation
                            .mount_table()
                            .mount_for_path("go", relative_path)?
                            .ok_or_else(|| {
                                if cancellation.is_cancelled() {
                                    return StoreError::cancelled(
                                        "Go rename reference lookup cancelled",
                                    );
                                }
                                StoreError::new(format!(
                                    "selected Go rename reference has no mount: {relative_path}"
                                ))
                            })?;
                        edited_files.push((mount.ordinal().get(), relative_path));
                        *mount_ordinal.insert(mount.ordinal().get())
                    }
                };
                if !metadata.unqualified() {
                    continue;
                }
                let Some(site) = reference.locator.source_site() else {
                    refusal = Some(format!(
                        "Go rename cannot certify lexical site in {relative_path}"
                    ));
                    break 'files;
                };
                references.push((ordinal, site.get()));
            }
        }
        if cancellation.is_cancelled() {
            return Ok(GoSelectedReverseOutcome::Cancelled);
        }
        *conflict = if refusal.is_some() {
            refusal
        } else {
            operation.go_rename_conflict(
                rename_context.as_ref().expect("rename context"),
                target,
                &references,
                &edited_files,
                new_name,
                cancellation,
            )?
        }
        .map(
            |message| brokk_bifrost_analysis::analyzer::rename::RenameFailure {
                kind: "capture_or_rebinding",
                message,
            },
        );
        // The first context checks the shared build profile and binds the
        // publications behind file membership for the final recheck.
        if conflict.is_none() && bound_publications.is_empty() {
            let files = operation.go_outside_build_files(target, Some(new_name), cancellation)?;
            if let Some(first) = files.first() {
                let more = match files.len() - 1 {
                    0 => String::new(),
                    count => format!(" (and {count} more)"),
                };
                *conflict = Some(brokk_bifrost_analysis::analyzer::rename::RenameFailure {
                    kind: "incomplete_analysis",
                    message: format!(
                        "Go file outside the selected build may reference `{}` or bind `{new_name}`: {first}{more}",
                        target.identifier()
                    ),
                });
            }
        }
        drop(capture_phase);
    }
    if let Some(paths) = outside_build
        && bound_publications.is_empty()
    {
        *paths = operation.go_outside_build_files(target, None, cancellation)?;
    }
    if go.inner.project().analysis_generation() != generation {
        return Ok(GoSelectedReverseOutcome::Stale(
            "Go selected reverse query crossed an analyzer generation".into(),
        ));
    }
    // Publication authority of every bound context is rechecked after projection.
    let bound_contexts = operation.bound_go_context_publications();
    drop(owned_operation);

    let callable_only_in_package = confirmed.callable_only_in_package;
    let references = project_confirmed_references(go, target, generation, confirmed, cancellation)?;
    for bound_context in &bound_contexts {
        match go.inner.analyzer_store().go_context_head_status(bound_context, cancellation)? {
        brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextHeadStatus::Current => {},
        brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextHeadStatus::Withdrawn => {
            return Ok(GoSelectedReverseOutcome::Stale("Go publication changed during reference projection".into()));
        }
        brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextHeadStatus::Cancelled => {
            return Ok(GoSelectedReverseOutcome::Cancelled);
        }
    }
    }
    if go.inner.project().analysis_generation() != generation {
        return Ok(GoSelectedReverseOutcome::Stale(
            "Go selected reverse projection crossed an analyzer generation".into(),
        ));
    }
    bound_publications.extend(bound_contexts.into_iter().map(|p| (p.context_id, p)));
    Ok(GoSelectedReverseOutcome::Ready(GoSelectedInverse {
        references,
        callable_only_in_package,
    }))
}

fn finish_go_reverse(
    operation: &mut dyn GoSelectedOperation<'_>,
    answer: EdgeDerivationResult,
    cancellation: &CancellationToken,
) -> Result<GoSelectedReverseOutcome<EdgeDerivationResult>> {
    Ok(
        match operation.finish_native(answer, &ResolutionCompletion::Complete, cancellation)? {
            SelectedResolutionOperationOutcome::Native(answer) => {
                GoSelectedReverseOutcome::Ready(answer)
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                GoSelectedReverseOutcome::Stale(format!("{reason:?}"))
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                GoSelectedReverseOutcome::Unavailable(format!("{reason:?}"))
            }
            SelectedResolutionOperationOutcome::Cancelled(_) => GoSelectedReverseOutcome::Cancelled,
        },
    )
}

fn confirm_go_reverse_member_access(
    go: &GoAnalyzer,
    operation: &dyn brokk_bifrost_analysis::analyzer::operation::go::GoSelectedOperation<'_>,
    context_id: i64,
    candidate: &GoReverseCandidate,
    metadata: FactReferenceSiteMetadata,
    cancellation: &CancellationToken,
) -> Result<
    brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<
        GoReverseMemberConfirmation,
    >,
> {
    use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork;
    use brokk_bifrost_resolution::operation::go::GoWorldCandidate;
    use brokk_bifrost_resolution::resolution::go_external_authority::GoBuildWorld;

    if cancellation.is_cancelled() {
        return Ok(BoundedResolution::Cancelled {
            work: ReceiverAnalysisWork::default(),
        });
    }

    let file = ProjectFile::new(go.inner.project().root(), candidate.locator.relative_path());
    let source = go.indexed_source(&file).ok_or_else(|| {
        StoreError::new(format!(
            "selected Go member reference has no indexed source: {file}"
        ))
    })?;
    if !go
        .inner
        .source_matches_selected_native_content(&file, &source)
    {
        return Err(StoreError::new(format!(
            "selected Go member reference source changed before point confirmation: {file}"
        )));
    }
    let start_byte = metadata.start_byte();
    let end_byte = metadata.end_byte();
    let text = source.get(start_byte..end_byte).ok_or_else(|| {
        StoreError::new(format!(
            "selected Go member reference range is outside indexed source: {file} {start_byte}..{end_byte}"
        ))
    })?;
    let line_starts = compute_line_starts(&source);
    let site = brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
        path: candidate.locator.relative_path().to_owned(),
        text: text.to_owned(),
        range: Range {
            start_byte,
            end_byte,
            start_line: find_line_index_for_offset(&line_starts, start_byte) + 1,
            end_line: find_line_index_for_offset(&line_starts, end_byte.saturating_sub(1)) + 1,
        },
        focus_start_byte: start_byte,
        focus_end_byte: end_byte,
    };
    let tree = go.memo_caches.tree_cache.parse(&source);
    let in_test_world = matches!(
        &candidate.world,
        GoWorldCandidate::Attested(key) if matches!(key.world.world, GoBuildWorld::Test { .. })
    );
    let receiver_member = match tree.as_ref() {
        // The receiver helper reads production member sets, which can differ
        // in a test world. Only the selector's syntax can answer there.
        Some(tree) if !in_test_world => match resolve_go_reverse_receiver_anchor_member(
            operation,
            context_id,
            candidate,
            &site,
            tree,
            &source,
            cancellation,
        ) {
            Ok(member) => member,
            Err(error) if error.is_cancelled() => {
                return Ok(BoundedResolution::Cancelled {
                    work: ReceiverAnalysisWork::default(),
                });
            }
            Err(error) => return Err(error),
        },
        _ => GoReceiverAnchorMember::Unknown,
    };
    if cancellation.is_cancelled() {
        return Ok(BoundedResolution::Cancelled {
            work: ReceiverAnalysisWork::default(),
        });
    }
    let member = match receiver_member {
        GoReceiverAnchorMember::Known { member, .. } => Some(member),
        GoReceiverAnchorMember::Unknown => {
            brokk_bifrost_resolution::resolution::seam_profile::record_go_reverse_member_access_unknown();
            None
        }
    };
    let selects_from_value = tree.as_ref().is_some_and(|tree| {
        crate::analyzer::go::native_points::go_point_selects_from_value(&site, tree)
    });
    Ok(BoundedResolution::Complete {
        value: match member {
            member if selects_from_value => GoReverseMemberConfirmation::ValueSelector(member),
            Some(member) => GoReverseMemberConfirmation::ReceiverAnchor(member),
            None => GoReverseMemberConfirmation::Unknown,
        },
        work: ReceiverAnalysisWork::default(),
    })
}

fn resolve_go_reverse_receiver_anchor_member(
    operation: &dyn brokk_bifrost_analysis::analyzer::operation::go::GoSelectedOperation<'_>,
    context_id: i64,
    candidate: &GoReverseCandidate,
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    tree: &tree_sitter::Tree,
    source: &str,
    cancellation: &CancellationToken,
) -> Result<GoReceiverAnchorMember> {
    if cancellation.is_cancelled() {
        return Ok(GoReceiverAnchorMember::Unknown);
    }
    let Some(anchor) =
        crate::analyzer::go::native_points::go_point_receiver_anchor(site, tree, source)
    else {
        return Ok(GoReceiverAnchorMember::Unknown);
    };
    let path = candidate.locator.relative_path();
    if let Some(binding) = anchor.binding.as_ref() {
        // Both binding routes resolve the binding's first member; a selector
        // chain such as `x.f.M` then still needs its follow-up member `M`.
        let first_member = if let Some(initializer) = binding.initializer.as_ref() {
            resolve_go_reverse_binding_initializer_member(
                operation,
                context_id,
                candidate,
                path,
                initializer,
                &binding.member_name,
                cancellation,
            )?
        } else {
            let Some((package_id, source_role, binding_anchor)) = operation
                .go_point_binding_type_anchor(
                    context_id,
                    path,
                    binding.declaration_start_byte,
                    binding.declaration_end_byte,
                    &binding.member_name,
                    cancellation,
                )?
            else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            if package_id != candidate.package_id || source_role != candidate.source_role {
                return Ok(GoReceiverAnchorMember::Unknown);
            }
            operation.resolve_go_receiver_anchor_member(
                context_id,
                package_id,
                &source_role,
                &binding_anchor,
                cancellation,
            )?
        };
        let Some(followup_member_name) = binding.followup_member_name.as_ref() else {
            return Ok(first_member);
        };
        debug_assert_eq!(followup_member_name, &anchor.member_name);
        let GoReceiverAnchorMember::Known { member, .. } = first_member else {
            return Ok(GoReceiverAnchorMember::Unknown);
        };
        let field_anchor = GoReceiverTypeAnchor::field_type(member, anchor.member_name.clone());
        return operation.resolve_go_receiver_anchor_member(
            context_id,
            candidate.package_id,
            &candidate.source_role,
            &field_anchor,
            cancellation,
        );
    }
    let (package_id, source_role, selected_anchor): (i64, String, GoReceiverTypeAnchor) =
        if let Some(owner_type_name) = anchor.owner_type_name.as_deref() {
            let (type_start_byte, type_end_byte) = anchor
                .owner_type_reference
                .expect("a spelled Go owner type has its source range");
            let Some((package_id, source_role, selected_anchor)) = operation
                .go_point_spelled_receiver_type_anchor(
                    context_id,
                    path,
                    anchor.kind,
                    owner_type_name,
                    type_start_byte,
                    type_end_byte,
                    &anchor.name,
                    &anchor.member_name,
                    cancellation,
                )?
            else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            (package_id, source_role, selected_anchor)
        } else {
            let Some((call_start, call_end)) = anchor.owner_call_reference else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            let Some(call_reference) =
                operation.go_point_call_reference_at(path, call_start, call_end, cancellation)?
            else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            let Some((package_id, source_role, call_anchor)) = operation
                .go_point_callable_result_anchor(context_id, path, call_reference, cancellation)?
            else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            let Some(call_types) = operation.go_receiver_anchor_types(
                context_id,
                package_id,
                &source_role,
                &call_anchor,
                cancellation,
            )?
            else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            let Some(owner_type_name) =
                operation.go_point_type_name(call_types.receiver_type.identity(), cancellation)?
            else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            let Some((member_package_id, member_source_role, selected_anchor)) = operation
                .go_point_receiver_type_anchor(
                    context_id,
                    path,
                    anchor.kind,
                    &owner_type_name,
                    &anchor.name,
                    &anchor.member_name,
                    cancellation,
                )?
            else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            if package_id != member_package_id || source_role != member_source_role {
                return Ok(GoReceiverAnchorMember::Unknown);
            }
            (member_package_id, member_source_role, selected_anchor)
        };
    if package_id != candidate.package_id || source_role != candidate.source_role {
        return Ok(GoReceiverAnchorMember::Unknown);
    }
    operation.resolve_go_receiver_anchor_member(
        context_id,
        package_id,
        &source_role,
        &selected_anchor,
        cancellation,
    )
}

fn resolve_go_reverse_binding_initializer_member(
    operation: &dyn brokk_bifrost_analysis::analyzer::operation::go::GoSelectedOperation<'_>,
    context_id: i64,
    candidate: &GoReverseCandidate,
    path: &str,
    initializer: &GoPointBindingInitializer,
    target_member: &str,
    cancellation: &CancellationToken,
) -> Result<GoReceiverAnchorMember> {
    match initializer {
        GoPointBindingInitializer::CallResult {
            function_start_byte,
            function_end_byte,
        } => {
            let Some(call_reference) = operation.go_point_call_reference_at(
                path,
                *function_start_byte,
                *function_end_byte,
                cancellation,
            )?
            else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            let Some((package_id, source_role, call_anchor)) = operation
                .go_point_callable_result_anchor(context_id, path, call_reference, cancellation)?
            else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            if package_id != candidate.package_id || source_role != candidate.source_role {
                return Ok(GoReceiverAnchorMember::Unknown);
            }
            let selected_anchor = GoReceiverTypeAnchor {
                member_name: target_member.to_owned(),
                ..call_anchor
            };
            operation.resolve_go_receiver_anchor_member(
                context_id,
                package_id,
                &source_role,
                &selected_anchor,
                cancellation,
            )
        }
        GoPointBindingInitializer::FieldChain {
            root_declaration_start_byte,
            root_declaration_end_byte,
            member_names,
        } => {
            let Some(first_member) = member_names.first() else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            let Some((package_id, source_role, root_anchor)) = operation
                .go_point_binding_type_anchor(
                    context_id,
                    path,
                    *root_declaration_start_byte,
                    *root_declaration_end_byte,
                    first_member,
                    cancellation,
                )?
            else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            if package_id != candidate.package_id || source_role != candidate.source_role {
                return Ok(GoReceiverAnchorMember::Unknown);
            }
            let mut resolved = operation.resolve_go_receiver_anchor_member(
                context_id,
                package_id,
                &source_role,
                &root_anchor,
                cancellation,
            )?;
            for member_name in member_names.iter().skip(1) {
                let GoReceiverAnchorMember::Known { member, .. } = resolved else {
                    return Ok(GoReceiverAnchorMember::Unknown);
                };
                let field_anchor = GoReceiverTypeAnchor::field_type(member, member_name.clone());
                resolved = operation.resolve_go_receiver_anchor_member(
                    context_id,
                    package_id,
                    &source_role,
                    &field_anchor,
                    cancellation,
                )?;
            }
            let GoReceiverAnchorMember::Known { member, .. } = resolved else {
                return Ok(GoReceiverAnchorMember::Unknown);
            };
            let field_anchor = GoReceiverTypeAnchor::field_type(member, target_member.to_owned());
            operation.resolve_go_receiver_anchor_member(
                context_id,
                package_id,
                &source_role,
                &field_anchor,
                cancellation,
            )
        }
    }
}

fn project_confirmed_references(
    go: &GoAnalyzer,
    target: &CodeUnit,
    generation: u64,
    confirmed: GoReverseConfirmed,
    cancellation: &CancellationToken,
) -> Result<EdgeDerivationResult> {
    let target_definition_spans = go
        .ranges_of(target)
        .into_iter()
        .map(|range| (target.source().clone(), range))
        .collect::<Vec<_>>();
    let mut reasons = Vec::new();
    if confirmed.linkname {
        reasons.push(EdgeIncompleteReason::UsageAnalysisFailed {
            reason_kind: "go_linkname".to_owned(),
            reason:
                "A //go:linkname directive may reference this declaration through a linker alias"
                    .to_owned(),
        });
    }
    if confirmed.family.family_incomplete {
        reasons.push(EdgeIncompleteReason::InverseIndexResolutionIncomplete);
    }
    for interface in &confirmed.family.interfaces {
        if let brokk_bifrost_resolution::resolution::fact_resolution::go_methods::GoMethodSatisfaction::Inconclusive(reason) =
            interface.outcome
        {
            // The family's embedding clause admits every interface with any
            // embedding for every target name. When such an interface does
            // not itself declare the target, and no resolved embedding
            // promoted it, the target cannot be invoked through it; an open
            // unprovided endpoint leaves no known route to the target and
            // must not turn an otherwise exact answer into uncertainty.
            if !interface.has_known_target_route() {
                continue;
            }
            reasons.push(EdgeIncompleteReason::UsageAnalysisFailed {
                reason_kind: "interface_method_satisfaction_inconclusive".to_owned(),
                reason: format!("{}: {reason}", interface.name),
            });
        }
    }
    if !confirmed.candidate_inventory_complete {
        reasons.push(EdgeIncompleteReason::InverseIndexReferenceEnumerationIncomplete);
    }
    if confirmed.completion != ResolutionCompletion::Complete {
        reasons.push(EdgeIncompleteReason::InverseIndexResolutionIncomplete);
    }
    let mut selected_aliases = Vec::new();
    for reference in &confirmed.references {
        let Some(metadata) = reference.answer.site_metadata() else {
            continue;
        };
        if metadata.site_kind() != ResolutionSiteKind::TypeReference
            || metadata.namespace() != ResolutionNamespace::Type
            || !matches!(
                reference.world,
                brokk_bifrost_resolution::operation::go::GoWorldCandidate::Attested(_)
            )
            || reference.dispatch
                != brokk_bifrost_resolution::operation::go::GoReverseDispatchDecision::Direct
        {
            continue;
        }
        selected_aliases.extend(qualified_alias_owners_for_reference(go, reference, target)?);
    }
    let mut files = HashMap::<ProjectFile, GoSelectedReferenceFile<'_>>::default();
    let mut edges = Vec::new();
    use brokk_bifrost_resolution::operation::go::GoReverseDispatchDecision;
    let target_is_interface = confirmed.family.interfaces.iter().any(|interface| {
        interface.outcome == brokk_bifrost_resolution::resolution::fact_resolution::go_methods::GoMethodSatisfaction::Satisfies
            && interface.methods.contains(&confirmed.target)
    });
    for reference in confirmed.references {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "Go selected reverse query was cancelled",
            ));
        }
        let answer = &reference.answer;
        let Some(metadata) = answer.site_metadata() else {
            push_reason(
                &mut reasons,
                EdgeIncompleteReason::InverseIndexMetadataIncomplete,
            );
            continue;
        };
        let (directly_bound, interface_dispatch) = match reference.dispatch {
            GoReverseDispatchDecision::Direct => (true, false),
            GoReverseDispatchDecision::WitnessedInterfaceDispatch { evidence_complete } => {
                if !evidence_complete {
                    push_reason(
                        &mut reasons,
                        EdgeIncompleteReason::InverseIndexResolutionIncomplete,
                    );
                }
                (false, true)
            }
            GoReverseDispatchDecision::NoInterfaceDispatch => (false, false),
            GoReverseDispatchDecision::Unresolved => {
                push_reason(
                    &mut reasons,
                    EdgeIncompleteReason::InverseIndexResolutionIncomplete,
                );
                (false, false)
            }
        };
        debug_assert!(
            !matches!(
                reference.world,
                brokk_bifrost_resolution::operation::go::GoWorldCandidate::SourceInventory { .. }
            ) || directly_bound,
            "confirmation prunes non-direct source-inventory references"
        );
        // Go aliases bind to their declaration spelling, while their selected
        // type frontier carries the aliased named type identity. Count that
        // only for a structured type-reference site; a value whose receiver
        // happens to have this type is not a reference to the type name.
        let transparent_type_alias = metadata.site_kind() == ResolutionSiteKind::TypeReference
            && metadata.namespace() == ResolutionNamespace::Type
            && (answer
                .projected_frontiers()
                .iter()
                .flat_map(|frontier| frontier.possible_values())
                .any(|value| value.ty().identity() == confirmed.target)
                || reference
                    .binding_targets
                    .iter()
                    .any(|alias| selected_aliases.contains(alias)));
        // An unresolved literal owner cannot disprove a same-named field use.
        // Keep that structured candidate as unproven instead of losing its site.
        let incomplete_literal_key = metadata.site_kind()
            == ResolutionSiteKind::CompositeLiteralKeyReference
            && answer.binding().completion() != &ResolutionCompletion::Complete;
        // Name nomination is still a possible usage when forward resolution
        // could not decide the callable receiver. A closed binding to another
        // member, or a closed empty member set, disproves this candidate.
        if !directly_bound
            && !interface_dispatch
            && !transparent_type_alias
            && !incomplete_literal_key
            && !brokk_bifrost_resolution::resolution::undecided_callable_receiver(answer)
        {
            continue;
        }
        let file = ProjectFile::new(go.inner.project().root(), reference.locator.relative_path());
        if !files.contains_key(&file) {
            let source = go.indexed_source(&file).ok_or_else(|| {
                StoreError::new(format!(
                    "selected Go reference has no indexed source: {file}"
                ))
            })?;
            if !go
                .inner
                .source_matches_selected_native_content(&file, &source)
            {
                return Err(StoreError::new(format!(
                    "selected Go reference source changed before projection: {file}"
                )));
            }
            files.insert(
                file.clone(),
                GoSelectedReferenceFile::new(go, &file, &source),
            );
        }
        let projected_file = files.get(&file).expect("selected Go source was projected");
        let owner = reference.owner;
        if answer
            .reference_owner()
            .is_some_and(|owner| owner.is_some())
            && owner.is_none()
        {
            push_reason(
                &mut reasons,
                EdgeIncompleteReason::InverseIndexMetadataIncomplete,
            );
        }
        let owner_relation = classify_owner_relation(go, owner.as_ref(), target);
        let reference_kind = projected_file.state.classifier.as_ref().map(|classifier| {
            classifier.classify_reference_facets(metadata.start_byte(), metadata.end_byte(), target)
        });
        let ast_id = projected_file
            .state
            .classifier
            .as_ref()
            .and_then(|classifier| classifier.ast_id(metadata.start_byte(), metadata.end_byte()));
        if projected_file.state.classifier.is_none() {
            push_reason(
                &mut reasons,
                EdgeIncompleteReason::InverseIndexMetadataIncomplete,
            );
        }
        let (proof, obligations_block_proof) = brokk_bifrost_analysis::analyzer::store::resolution_operation::reverse::selected_reverse_proof(
            directly_bound
                && answer.binding().targets().len() == 1
                && answer.binding().completion() == &ResolutionCompletion::Complete,
            !answer.query_obligations.is_empty(),
        );
        if obligations_block_proof {
            push_reason(
                &mut reasons,
                EdgeIncompleteReason::InverseIndexQueryObligationsOutstanding,
            );
        }
        let mut edge = ReferenceEdgeRow {
            // The site binds an interface method, so it may run any
            // implementation. That open family is a fact about this enumerated
            // site, not a gap in the inventory.
            dispatch_extensibility: (interface_dispatch && !target_is_interface)
                .then_some(brokk_bifrost_core::analyzer::model::DispatchExtensibility::Open),
            site: EdgeSite {
                site_kind: Some(metadata.site_kind()),
                file,
                range: projected_file
                    .state
                    .range(metadata.start_byte(), metadata.end_byte()),
                ast_id,
                enclosing: owner,
            },
            target: target.clone(),
            reference_kind: reference_kind.unwrap_or_else(|| {
                brokk_bifrost_core::analyzer::usages::model::facets_from_classified(None)
            }),
            proof,
            ambiguous_candidate: false,
            usage_kind: if interface_dispatch {
                // A compatible family member is a possible runtime usage,
                // not a declared-contract navigation edge. Its binding to a
                // different declaration cannot prove execution of this target.
                UsageHitKind::Reference
            } else {
                go_selected_usage_kind(
                    metadata,
                    owner_relation,
                    target,
                    projected_file
                        .is_receiver_type_reference(metadata.start_byte(), metadata.end_byte()),
                )
            },
            site_class: SiteClass::UseSite,
            owner_relation,
            provenance: EdgeProvenance::Inverse,
            generation,
        };
        // A dispatch inside the target's own body may run on another value, so
        // it stays a possible external use instead of a self reference.
        if !interface_dispatch {
            edge.classify_target_self_reference(&target_definition_spans);
        }
        edges.push(edge);
    }
    Ok(EdgeDerivationResult {
        edges,
        completeness: if reasons.is_empty() {
            EdgeCompleteness::Complete
        } else {
            EdgeCompleteness::Incomplete { reasons }
        },
        advisory_inactive_cfg_sites: Vec::new(),
        provenance: EdgeProvenance::Inverse,
        generation,
    })
}

/// A direct `type Alias = pkg.Target` reference can be forward-confirmed at
/// the alias declaration even when the importing package's selected context
/// cannot project the alias type frontier. Keep that structured proof local to
/// this reverse query, then admit references that the selected forward pass
/// binds to that exact alias declaration.
fn qualified_alias_owners_for_reference(
    go: &GoAnalyzer,
    reference: &brokk_bifrost_analysis::analyzer::store::resolution_operation::go_reverse_rows::GoReverseConfirmedReference,
    target: &CodeUnit,
) -> Result<Vec<GoReverseBindingTarget>> {
    let Some(metadata) = reference.answer.site_metadata() else {
        return Ok(Vec::new());
    };
    let file = ProjectFile::new(go.inner.project().root(), reference.locator.relative_path());
    let Some(source) = go.indexed_source(&file) else {
        return Ok(Vec::new());
    };
    if !go
        .inner
        .source_matches_selected_native_content(&file, &source)
    {
        return Err(StoreError::new(format!(
            "selected Go alias source changed before reverse projection: {file}"
        )));
    }
    let Some(facts) = go
        .inner
        .canonical_go_source_facts(&file, &go.memo_caches.source_facts)
    else {
        return Ok(Vec::new());
    };
    let mut owners = Vec::new();
    for alias in &facts.facts.aliases {
        let Some(target_type) = alias.target else {
            continue;
        };
        let target_type = &facts.facts.types[target_type.index()];
        let GoSourceTypeShape::Named(name) = &target_type.shape else {
            continue;
        };
        if name.path().len() != 2
            || name.path().get(1).map(String::as_str) != Some(target.identifier())
        {
            continue;
        }
        let target_range = facts.source.occurrence(target_type.occurrence).range;
        if metadata.start_byte() < target_range.start_byte
            || metadata.end_byte() > target_range.end_byte
        {
            continue;
        }
        let declaration = facts.source.declaration(alias.declaration);
        let name = declaration
            .name
            .expect("a Go type alias declaration has a source name");
        owners.push(GoReverseBindingTarget::Lexical {
            source_file: file.clone(),
            name_range: facts.source.occurrence(name).range,
        });
        if let Some(units) = facts.declaration_units.get(&alias.declaration) {
            owners.extend(units.iter().cloned().map(GoReverseBindingTarget::Unit));
        }
    }
    Ok(owners)
}

fn push_reason(reasons: &mut Vec<EdgeIncompleteReason>, reason: EdgeIncompleteReason) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

struct GoSelectedReferenceFile<'analyzer> {
    state: SelectedReferenceFileState<'analyzer>,
    receiver_type_references: Box<[(usize, usize)]>,
}

impl<'analyzer> GoSelectedReferenceFile<'analyzer> {
    fn new(go: &'analyzer GoAnalyzer, file: &ProjectFile, source: &str) -> Self {
        Self {
            state: SelectedReferenceFileState::new(go, file, source),
            receiver_type_references: go_receiver_type_reference_ranges(go, source),
        }
    }

    fn is_receiver_type_reference(&self, start_byte: usize, end_byte: usize) -> bool {
        self.receiver_type_references
            .binary_search(&(start_byte, end_byte))
            .is_ok()
    }
}

pub(crate) fn go_receiver_type_reference_ranges(
    go: &GoAnalyzer,
    source: &str,
) -> Box<[(usize, usize)]> {
    // The same contributing files are projected on every reverse request, so
    // reuse the analyzer's budgeted Go tree cache instead of re-parsing each
    // file each time.
    let Some(tree) = go.memo_caches.tree_cache.parse(source) else {
        return Box::new([]);
    };
    let mut pending = vec![tree.root_node()];
    let mut ranges = Vec::new();
    while let Some(node) = pending.pop() {
        if node.kind() == "method_declaration"
            && let Some(receiver) = node.child_by_field_name("receiver")
        {
            let mut receiver_cursor = receiver.walk();
            for parameter in receiver.named_children(&mut receiver_cursor) {
                if parameter.kind() != "parameter_declaration" {
                    continue;
                }
                let Some(type_node) = parameter.child_by_field_name("type") else {
                    continue;
                };
                let mut type_nodes = vec![type_node];
                while let Some(type_node) = type_nodes.pop() {
                    if matches!(type_node.kind(), "identifier" | "type_identifier") {
                        ranges.push((type_node.start_byte(), type_node.end_byte()));
                    }
                    let mut type_cursor = type_node.walk();
                    type_nodes.extend(type_node.named_children(&mut type_cursor));
                }
            }
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    ranges.sort_unstable();
    ranges.dedup();
    ranges.into_boxed_slice()
}

fn go_selected_usage_kind(
    metadata: brokk_bifrost_resolution::resolution::batch::FactReferenceSiteMetadata,
    owner_relation: brokk_bifrost_core::analyzer::structural::edges::OwnerRelation,
    target: &CodeUnit,
    receiver_type_reference: bool,
) -> UsageHitKind {
    if metadata.site_kind() == ResolutionSiteKind::ImportDeclaration {
        UsageHitKind::Import
    } else if (receiver_type_reference
        && metadata.site_kind() == ResolutionSiteKind::TypeReference
        && metadata.namespace() == ResolutionNamespace::Type)
        || metadata.receiver_origin() == Some(ResolutionCallableReceiverOrigin::CurrentInstance)
        || (owner_relation
            == brokk_bifrost_core::analyzer::structural::edges::OwnerRelation::SelfReference
            && target.is_function())
        || (metadata.namespace() == ResolutionNamespace::Value
            && matches!(
                metadata.site_kind(),
                ResolutionSiteKind::ValueReference | ResolutionSiteKind::MemberReference
            )
            && owner_relation
                == brokk_bifrost_core::analyzer::structural::edges::OwnerRelation::SelfReference)
    {
        UsageHitKind::SelfReceiver
    } else {
        UsageHitKind::Reference
    }
}

struct GoInverseAdapter {
    go: Box<GoAnalyzer>,
}

impl SelectedInverseAdapter for GoInverseAdapter {
    fn admit(
        analyzer: &dyn IAnalyzer,
        cancellation: &CancellationToken,
    ) -> std::result::Result<(u64, Self), SelectedInverseFailure> {
        let Some(go) = resolve_analyzer::<GoAnalyzer>(analyzer) else {
            return Err(SelectedInverseFailure::Unavailable(
                "the workspace has no Go analyzer".into(),
            ));
        };
        if cancellation.is_cancelled() {
            return Err(SelectedInverseFailure::Cancelled);
        }
        if go.native_context_base_profile().is_none()
            || !go.inner.selected_workspace_snapshots().contains_key("go")
        {
            return Err(SelectedInverseFailure::Unavailable(
                "the selected Go package/import base profile is unavailable".into(),
            ));
        }
        Ok((
            go.inner.project().analysis_generation(),
            Self {
                go: Box::new(go.clone()),
            },
        ))
    }

    fn current_generation(&self) -> u64 {
        self.go.inner.project().analysis_generation()
    }

    fn query(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<EdgeDerivationResult>, SelectedInverseFailure> {
        match go_selected_inverse_for(&self.go, target, cancellation) {
            GoSelectedReverseOutcome::Ready(answer) => Ok(Some(answer)),
            GoSelectedReverseOutcome::TargetUncovered(_) => Ok(None),
            GoSelectedReverseOutcome::Unavailable(detail) => {
                Err(SelectedInverseFailure::Unavailable(detail))
            }
            GoSelectedReverseOutcome::Stale(detail) => Err(SelectedInverseFailure::Stale(detail)),
            GoSelectedReverseOutcome::Cancelled => Err(SelectedInverseFailure::Cancelled),
            GoSelectedReverseOutcome::StoreError(detail) => {
                Err(SelectedInverseFailure::StoreError(detail))
            }
        }
    }
}

pub struct GoNativeSelectedInverseProvider;

impl SelectedInverseReferenceProvider for GoNativeSelectedInverseProvider {
    fn build_selected_inverse_index(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: Option<&CancellationToken>,
    ) -> SelectedInverseIndexOutcome {
        let token = cancellation.cloned().unwrap_or_default();
        match LazySelectedInverse::<GoInverseAdapter>::build(analyzer, &token) {
            Ok(index) => SelectedInverseIndexOutcome::Ready(Arc::new(index)),
            Err(failure) => failure.into(),
        }
    }
}

#[cfg(test)]
fn selected_go_context_id(go: &GoAnalyzer) -> Result<Option<i64>> {
    let snapshots = go.inner.selected_workspace_snapshots();
    let Some(snapshot) = snapshots.get("go") else {
        return Ok(None);
    };
    let Some(profile) = go.context_profile_for_test() else {
        return Ok(None);
    };
    Ok(go
        .inner
        .analyzer_store()
        .selected_go_context(snapshot, &profile)?
        .map(|context| context.context_id))
}

#[cfg(test)]
mod tests {

    use crate::analyzer::go::selected_reverse::*;
    use crate::analyzer::go::{
        activate_go_tool_context_for_test as activate_go_tool_context,
        reconcile_go_summaries_for_test as reconcile_go_summaries,
    };

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use crate::analyzer::go::native_points::GoNativePointRequest;

    use crate::analyzer::go::native_points::GoNativePointRequestOpen;

    use crate::analyzer::go::native_usages::GoNativeUsageStrategy;

    use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
    use brokk_bifrost_core::hash::HashSet;

    use brokk_bifrost_core::path_utils::rel_path_string;
    use std::collections::BTreeSet;

    const MODEL: &str = "model/model.go";
    const CLIENT: &str = "client/client.go";
    const NAMED: &str = "named/use.go";
    const DOT: &str = "dot/use.go";
    const EXTERNAL: &str = "model/external_test.go";

    const MODEL_SOURCE: &str = r#"package model

type Widget struct { Name string }

func (w Widget) Run() {}

func NewWidget() Widget { return Widget{} }

func NeverUsed() {}
func privateHelper() {}

func samePackage(w Widget) {
	_ = w.Name
	w.Run()
	_ = NewWidget()
	privateHelper()
}
"#;

    const CLIENT_SOURCE: &str = r#"package client

import alias "example.test/native/model"

func useAlias(w alias.Widget) {
	_ = w.Name
	w.Run()
	_ = alias.NewWidget()
}

func shadow() {
	NewWidget := func() int { return 1 }
	_ = NewWidget()
}
"#;

    const DOT_SOURCE: &str = r#"package dot

import . "example.test/native/model"

func useDot(w Widget) {
	_ = w.Name
	w.Run()
	_ = NewWidget()
}
"#;

    const NAMED_SOURCE: &str = r#"package named

import "example.test/native/model"

func useNamed(w model.Widget) {
	_ = w.Name
	w.Run()
	_ = model.NewWidget()
}
"#;

    const EXTERNAL_SOURCE: &str = r#"package model_test

import model "example.test/native/model"

func externalTest() {
	_ = model.Widget{}
	_ = model.NewWidget()
}
"#;

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21386: rename refusal lost across Go contexts")]
    fn selected_go_rename_refusal_survives_later_clean_context() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("owner/go.mod", "module example.test/owner\n\ngo 1.22\n")
            .file("owner/lib.go", "package owner\ntype T struct{}\nfunc (T) Run() {}\n")
            .file("owner/ext_test.go", "package owner_test\nimport \"example.test/owner\"\ntype I interface { Run() }\nfunc use() { var i I = owner.T{}; i.Run() }\n")
            .file("consumer/go.mod", "module example.test/consumer\n\ngo 1.22\n\nrequire example.test/owner v0.0.0\nreplace example.test/owner => ../owner\n")
            .file("consumer/main.go", "package main\nimport \"example.test/owner\"\nfunc main() { owner.T{}.Run() }\n")
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        persist_selected_go_sources(&analyzer);
        let token = CancellationToken::new();
        let snapshot = analyzer.selected_snapshot_for_test().unwrap();
        let store = analyzer.inner.analyzer_store();
        let concrete_store =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let inputs = [("owner/go.mod", "module example.test/owner\n\ngo 1.22\n"), ("consumer/go.mod", "module example.test/consumer\n\ngo 1.22\n\nrequire example.test/owner v0.0.0\nreplace example.test/owner => ../owner\n")]
            .into_iter().map(|(path, source)| (std::path::PathBuf::from(path), source.to_owned())).collect::<Vec<_>>();
        let domains =
            brokk_bifrost_go::package_discovery::go_discovery_domains(fixture.root(), &inputs)
                .unwrap();
        assert_eq!(domains.len(), 2, "{domains:?}");
        for domain in domains {
            use brokk_bifrost_analysis::analyzer::store::go_package_context::{
                GoInputObservationOutcome, profile_digest,
            };
            let GoInputObservationOutcome::Ready(before) = concrete_store
                .observe_go_context_inputs(&snapshot, analyzer.project(), &token)
                .unwrap()
            else {
                panic!("inputs unavailable")
            };
            let config = &analyzer.inner.analyzer_config().go;
            let env = super::super::dependency_discovery::domain_environment(
                config,
                analyzer.project(),
                &domain,
                &token,
            )
            .expect("Go environment");
            let discovery = super::super::dependency_discovery::discover_domain(
                config,
                analyzer.project(),
                &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(),
                &token,
                &domain,
                env,
                None,
                None,
            )
            .canonical
            .expect("Go discovery");
            let profile = profile_digest(&discovery);
            let context = crate::test_support::publish_go_discovery_tail_for_test(
                &analyzer,
                concrete_store,
                analyzer.project(),
                fixture.root(),
                &snapshot,
                &before,
                profile,
                discovery,
                &token,
                "inputs unavailable",
                "publication unavailable",
            );
            let report = crate::test_support::reconcile_go_summaries_for_test(
                concrete_store,
                &snapshot,
                profile,
                context,
                &token,
            )
            .expect("summary reconciliation");
            assert!(report.failed.is_empty(), "{:?}", report.failed);
        }
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("go").expect("Go snapshot");
        let base = analyzer
            .native_context_base_profile()
            .expect("base profile");
        let contexts = analyzer
            .inner
            .analyzer_store()
            .go_contexts_for_file(snapshot, &base, "owner/lib.go")
            .expect("contexts");
        assert!(
            contexts.len() >= 2,
            "expected owner and consumer contexts: {contexts:?}"
        );
        let target = target_at(&analyzer, &fixture, "owner/lib.go", "Run");
        let (_, refusal) =
            go_selected_inverse_for_rename_original(&analyzer, &target, "Changed", &token);
        assert!(
            refusal.is_some(),
            "earlier context refusal must survive later context"
        );
        let public = super::super::native_rename::go_native_rename(
            &analyzer,
            fixture.project_dyn().as_ref(),
            &target,
            "Changed",
            &token,
        );
        assert!(public.is_err(), "public rename must refuse: {public:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: sibling publication withdrawal is rechecked after later contexts"
    )]
    fn go_reverse_rechecks_sibling_publications_across_contexts() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("owner/go.mod", "module example.test/owner\n\ngo 1.22\n")
            .file("owner/lib.go", "package owner\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\nfunc call(i I) { i.Run() }\n")
            .file("owner/ext_test.go", "package owner_test\nimport \"example.test/owner\"\ntype I interface { Run() }\nfunc use() { var i I = owner.T{}; i.Run() }\n")
            .file("third/go.mod", "module example.test/third\n\ngo 1.22\n")
            .file("third/c.go", "package third\nfunc C() {}\n")
            .file("consumer/go.mod", "module example.test/consumer\n\ngo 1.22\n\nrequire example.test/owner v0.0.0\nreplace example.test/owner => ../owner\n")
            .file("consumer/main.go", "package main\nimport \"example.test/owner\"\nfunc main() { owner.T{}.Run() }\n")
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        persist_selected_go_sources(&analyzer);
        let token = CancellationToken::new();
        let snapshot = analyzer.selected_snapshot_for_test().unwrap();
        let store = analyzer.inner.analyzer_store();
        let concrete_store =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let inputs = [("third/go.mod", "module example.test/third\n\ngo 1.22\n"), ("owner/go.mod", "module example.test/owner\n\ngo 1.22\n"), ("consumer/go.mod", "module example.test/consumer\n\ngo 1.22\n\nrequire example.test/owner v0.0.0\nreplace example.test/owner => ../owner\n")]
            .into_iter().map(|(path, source)| (std::path::PathBuf::from(path), source.to_owned())).collect::<Vec<_>>();
        let domains =
            brokk_bifrost_go::package_discovery::go_discovery_domains(fixture.root(), &inputs)
                .unwrap();
        assert_eq!(domains.len(), 3, "{domains:?}");
        for domain in domains {
            use brokk_bifrost_analysis::analyzer::store::go_package_context::{
                GoInputObservationOutcome, profile_digest,
            };
            let GoInputObservationOutcome::Ready(before) = concrete_store
                .observe_go_context_inputs(&snapshot, analyzer.project(), &token)
                .unwrap()
            else {
                panic!("inputs unavailable")
            };
            let config = &analyzer.inner.analyzer_config().go;
            let env = super::super::dependency_discovery::domain_environment(
                config,
                analyzer.project(),
                &domain,
                &token,
            )
            .expect("Go environment");
            let discovery = super::super::dependency_discovery::discover_domain(
                config,
                analyzer.project(),
                &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(),
                &token,
                &domain,
                env,
                None,
                None,
            )
            .canonical
            .expect("Go discovery");
            let profile = profile_digest(&discovery);
            let context = crate::test_support::publish_go_discovery_tail_for_test(
                &analyzer,
                concrete_store,
                analyzer.project(),
                fixture.root(),
                &snapshot,
                &before,
                profile,
                discovery,
                &token,
                "inputs unavailable",
                "publication unavailable",
            );
            let report = crate::test_support::reconcile_go_summaries_for_test(
                concrete_store,
                &snapshot,
                profile,
                context,
                &token,
            )
            .expect("summary reconciliation");
            assert!(report.failed.is_empty(), "{:?}", report.failed);
        }
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("go").expect("Go snapshot");
        let base = analyzer
            .native_context_base_profile()
            .expect("base profile");
        let contexts = analyzer
            .inner
            .analyzer_store()
            .go_contexts_for_file(snapshot, &base, "owner/lib.go")
            .expect("contexts");
        assert!(
            contexts.len() >= 2,
            "expected owner and consumer contexts: {contexts:?}"
        );
        let target = analyzer
            .declarations(&fixture.file("owner/lib.go"))
            .into_iter()
            .find(|u| u.short_name() == "I.Run")
            .unwrap();
        let third = analyzer
            .inner
            .analyzer_store()
            .go_contexts_for_file(snapshot, &base, "third/c.go")
            .unwrap()
            .into_iter()
            .find(|(id, _)| {
                !contexts
                    .iter()
                    .any(|(ctx, _)| ctx.context_id == id.context_id)
            })
            .expect("independent sibling")
            .0;
        assert!(matches!(
            inverse_no_tests(&analyzer, &target).completeness,
            EdgeCompleteness::Complete
        ));
        struct ResetHook;
        impl Drop for ResetHook {
            fn drop(&mut self) {
                REVERSE_AFTER_FIRST_CONTEXT.with(|slot| {
                    slot.borrow_mut().take();
                });
            }
        }
        let _reset = ResetHook;
        let store = analyzer.inner.analyzer_store().clone();
        let sibling_id = third.context_id;
        let revision = third.revision;
        REVERSE_AFTER_FIRST_CONTEXT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    store.as_ref(),
                );
                concrete.conn.execute(move |conn| {
                    assert_eq!(
                        conn.execute(
                            "UPDATE go_context_publications SET valid_until=?1 WHERE context_id=?2",
                            rusqlite::params![revision, sibling_id]
                        )
                        .unwrap(),
                        1
                    );
                });
            }))
        });
        let outcome = go_selected_inverse_for_inner(
            &analyzer,
            &target,
            false,
            None,
            &token,
            false,
            None,
            &mut GoReverseConfirmationMemo::default(),
        )
        .unwrap();
        assert!(
            matches!(outcome, GoSelectedReverseOutcome::Stale(_)),
            "{outcome:?}"
        );
        for (context, _) in &contexts {
            assert_eq!(analyzer.inner.analyzer_store().go_context_head_status(context, &token).unwrap(), brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextHeadStatus::Current);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21386: ForTest-only method family returned Complete with no edges"
    )]
    fn selected_go_test_method_families_fail_closed() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "prod.go",
                "package p\ntype Runner interface { Run() }\ntype prodImpl struct{}\nfunc (prodImpl) Exec() {}\nfunc prodHelper() {}\n",
            ),
            (
                "methods_test.go",
                "package p\ntype testImpl struct{}\nfunc (testImpl) Run() {}\ntype testIface interface { Exec() }\nfunc callProd() { var r testIface = prodImpl{}; r.Exec() }\nfunc helper() {}\nfunc directTest() { testImpl{}.Run() }\n",
            ),
            (
                "caller_test.go",
                "package p\nfunc callTest() { var r Runner = testImpl{}; r.Run() }\n",
            ),
            (
                "ext_test.go",
                "package p_test\nimport p \"example.test/transitive\"\ntype extImpl struct{}\nfunc (extImpl) Run() {}\nfunc callExt() { var r p.Runner = extImpl{}; r.Run(); extImpl{}.Run() }\n",
            ),
            (
                "clean/clean.go",
                "package clean\ntype CleanRunner interface { CleanRun() }\ntype cleanImpl struct{}\nfunc (cleanImpl) CleanRun() {}\nfunc (cleanImpl) DirectOnly() {}\nfunc callClean() { var r CleanRunner = cleanImpl{}; r.CleanRun(); cleanImpl{}.CleanRun(); cleanImpl{}.DirectOnly() }\n",
            ),
            (
                "clean/clean_test.go",
                "package clean\nimport \"testing\"\nfunc TestClean(t *testing.T) {}\n",
            ),
            (
                "oracle/p/p.go",
                "package p\ntype I interface { Run(); Seal() }\ntype T struct{}\nfunc (T) Run() {}\nfunc direct() { T{}.Run() }\n",
            ),
            ("oracle/p/p_test.go", "package p\nfunc (T) Seal() {}\n"),
            (
                "oracle/q/q_test.go",
                "package q_test\nimport p \"example.test/transitive/oracle/p\"\nfunc call(x p.I) { x.Run() }\n",
            ),
            ("oracle/q/q.go", "package q\n"),
            ("dependency/dep/dep.go", "package dep\ntype U struct{}\n"),
            (
                "dependency/dep/dep_test.go",
                "package dep\nfunc (U) Seal() {}\n",
            ),
            (
                "dependency/dep/dep_ext_test.go",
                "package dep_test\nimport p \"example.test/transitive/dependency/p\"\nfunc call() { var i p.I = p.T{}; i.Run() }\n",
            ),
            (
                "dependency/p/p.go",
                "package p\nimport \"example.test/transitive/dependency/dep\"\ntype I interface { Run(); Seal() }\ntype T struct { dep.U }\nfunc (T) Run() {}\n",
            ),
            ("dependency/dep2/dep.go", "package dep2\ntype U struct{}\n"),
            (
                "dependency/dep2/dep_test.go",
                "package dep2\ntype TestType struct{}\nfunc (TestType) Marker() {}\n",
            ),
            (
                "dependency/app/app.go",
                "package app\nimport \"example.test/transitive/dependency/dep2\"\ntype T struct { dep2.U }\nfunc (T) Direct() {}\nfunc call() { T{}.Direct() }\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let token = CancellationToken::new();
        let find = |path: &str, owner: &str, name: &str| {
            analyzer
                .declarations(&fixture.file(path))
                .into_iter()
                .find(|unit| unit.identifier() == name && unit.fq_name().contains(owner))
                .expect("fixture declaration")
        };
        // An interface call in a test file is found, and its own row says that
        // it may run another implementation (#7392).
        let has_open_dispatch = |result: &EdgeDerivationResult| {
            result.edges.iter().any(|edge| {
                edge.proof == UsageProof::Unproven
                    && edge.dispatch_extensibility
                        == Some(brokk_bifrost_core::analyzer::model::DispatchExtensibility::Open)
            })
        };
        let a = find("methods_test.go", "testImpl", "Run");
        let b = find("ext_test.go", "extImpl", "Run");
        let c = find("prod.go", "prodImpl", "Exec");
        for target in [&a, &b, &c] {
            let result = inverse(&analyzer, target);
            assert!(has_open_dispatch(&result), "{target:?}: {result:?}");
            let (_, refusal) =
                go_selected_inverse_for_rename_original(&analyzer, target, "Changed", &token);
            assert!(refusal.is_some(), "rename must refuse {target:?}");
        }
        for (target, path) in [(&a, "methods_test.go"), (&b, "ext_test.go")] {
            let result = inverse(&analyzer, target);
            assert!(
                result
                    .edges
                    .iter()
                    .any(|edge| edge.site.file == fixture.file(path)
                        && edge.proof == UsageProof::Proven),
                "{result:?}"
            );
        }
        let runner = find("prod.go", "Runner", "Run");
        let result = inverse(&analyzer, &runner);
        assert_eq!(
            result.completeness,
            EdgeCompleteness::Complete,
            "{result:?}"
        );
        for path in ["caller_test.go", "ext_test.go"] {
            assert!(
                result
                    .edges
                    .iter()
                    .any(|edge| edge.site.file == fixture.file(path)
                        && edge.proof == UsageProof::Proven),
                "{result:?}"
            );
        }
        let interface = find("clean/clean.go", "CleanRunner", "CleanRun");
        let concrete = find("clean/clean.go", "cleanImpl", "CleanRun");
        let direct_only = find("clean/clean.go", "cleanImpl", "DirectOnly");
        for target in [&interface, &direct_only] {
            let result = inverse_no_tests(&analyzer, target);
            assert!(
                matches!(result.completeness, EdgeCompleteness::Complete),
                "{result:?}"
            );
            assert!(
                result
                    .edges
                    .iter()
                    .any(|edge| edge.proof == UsageProof::Proven),
                "{result:?}"
            );
        }
        let result = inverse(&analyzer, &concrete);
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.proof == UsageProof::Proven),
            "{result:?}"
        );
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.proof == UsageProof::Unproven),
            "{result:?}"
        );
        let request = match GoNativePointRequest::open(&analyzer, None, &token).expect("open") {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request must be ready"),
        };
        let clean_family = request
            .method_family_for_test(&concrete, &token)
            .expect("family");
        assert!(!clean_family.family_incomplete, "{clean_family:?}");
        use brokk_bifrost_resolution::resolution::go_external_authority::GoBuildWorld;
        assert!(
            clean_family.interfaces.iter().any(|interface| matches!(
                interface.world.world,
                GoBuildWorld::Production
            ) && !interface
                .selection_witnesses
                .is_empty()),
            "{clean_family:?}"
        );
        assert!(
            clean_family.interfaces.iter().any(|interface| matches!(
                interface.world.world,
                GoBuildWorld::Test { .. }
            ) && !interface
                .selection_witnesses
                .is_empty()),
            "{clean_family:?}"
        );
        for (path, name) in [("prod.go", "prodHelper"), ("methods_test.go", "helper")] {
            let target = target_at(&analyzer, &fixture, path, name);
            let family = request
                .method_family_for_test(&target, &token)
                .expect("free family");
            assert!(
                !family.family_incomplete && family.interfaces.is_empty(),
                "{family:?}"
            );
            let (_, refusal) = go_selected_inverse_for_rename_original(
                &analyzer,
                &target,
                "renamedHelper",
                &token,
            );
            assert!(
                refusal.is_none(),
                "free function rename refused: {refusal:?}"
            );
        }
        drop(request);
        let dependency = find("dependency/p/p.go", "T", "Run");
        let result = inverse(&analyzer, &dependency);
        assert!(has_open_dispatch(&result), "{result:?}");
        let (_, refusal) =
            go_selected_inverse_for_rename_original(&analyzer, &dependency, "Changed", &token);
        assert!(
            refusal.is_some(),
            "dependency test-world rename must refuse"
        );
        let app = find("dependency/app/app.go", "T", "Direct");
        let result = inverse_no_tests(&analyzer, &app);
        assert!(
            matches!(result.completeness, EdgeCompleteness::Complete),
            "{result:?}"
        );
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.proof == UsageProof::Proven),
            "{result:?}"
        );
        let oracle = find("oracle/p/p.go", "T", "Run");
        let result = inverse(&analyzer, &oracle);
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("oracle/p/p.go")
                    && edge.proof == UsageProof::Proven),
            "{result:?}"
        );
        assert_eq!(
            result.completeness,
            EdgeCompleteness::Complete,
            "{result:?}"
        );
        assert!(
            !result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("oracle/q/q_test.go")),
            "{result:?}"
        );
        for target in [&c, &oracle, &dependency] {
            let result = go_selected_inverse_for_inner(
                &analyzer,
                target,
                false,
                None,
                &token,
                false,
                None,
                &mut GoReverseConfirmationMemo::default(),
            )
            .expect("no tests");
            let GoSelectedReverseOutcome::Ready(GoSelectedInverse {
                references: result, ..
            }) = result
            else {
                panic!("no-test result: {result:?}")
            };
            assert!(
                matches!(result.completeness, EdgeCompleteness::Complete),
                "{target:?}: {result:?}"
            );
        }

        let (embedded_fixture, embedded_analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\n",
            ),
            (
                "p/ext_test.go",
                "package p_test\nimport p \"example.test/transitive/p\"\ntype J interface { p.I }\nfunc call() { var j J = p.T{}; j.Run() }\n",
            ),
        ]);
        activate_go_tool_context(&embedded_fixture, &embedded_analyzer);
        let embedded = embedded_analyzer
            .declarations(&embedded_fixture.file("p/p.go"))
            .into_iter()
            .find(|unit| unit.identifier() == "Run" && unit.fq_name().contains("T"))
            .expect("concrete method");
        let embedded_request =
            match GoNativePointRequest::open(&embedded_analyzer, None, &token).expect("open") {
                GoNativePointRequestOpen::Ready(request) => request,
                _ => panic!("request must be ready"),
            };
        let family = embedded_request
            .method_family_for_test(&embedded, &token)
            .expect("family");
        assert!(!family.family_incomplete, "{family:?}");
        assert!(
            family.interfaces.iter().any(|interface| {
                interface.name.ends_with(".J.Run")
                    && matches!(interface.world.world, GoBuildWorld::Test { .. })
                    && interface.selection_witnesses.iter().any(|witness| {
                        witness.contract == interface.owner
                            && interface.methods.contains(&witness.required_method)
                            && family.contains_in(
                                interface.world,
                                witness.contract,
                                witness.required_method,
                                witness.selected_method,
                            )
                    })
            }),
            "{family:?}"
        );
        drop(embedded_request);
        let result = inverse(&embedded_analyzer, &embedded);
        // The selected contract is witnessed. The call may still run another
        // implementation, and its own row says so.
        assert!(has_open_dispatch(&result), "{result:?}");
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.site.file == embedded_fixture.file("p/ext_test.go")),
            "{result:?}"
        );
        let (_, refusal) = go_selected_inverse_for_rename_original(
            &embedded_analyzer,
            &embedded,
            "Changed",
            &token,
        );
        assert!(
            refusal.is_some(),
            "embedded test interface must refuse rename"
        );
        let no_tests = go_selected_inverse_for_inner(
            &embedded_analyzer,
            &embedded,
            false,
            None,
            &token,
            false,
            None,
            &mut GoReverseConfirmationMemo::default(),
        )
        .expect("no tests");
        let GoSelectedReverseOutcome::Ready(GoSelectedInverse {
            references: no_tests,
            ..
        }) = no_tests
        else {
            panic!("{no_tests:?}")
        };
        assert!(
            matches!(no_tests.completeness, EdgeCompleteness::Complete),
            "{no_tests:?}"
        );

        let (review_fixture, review_analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype I interface { Run(); Seal() }\nfunc Call(i I) { i.Run() }\n",
            ),
            ("q/q.go", "package q\ntype T struct{}\nfunc (T) Run() {}\n"),
            (
                "q/q_test.go",
                "package q\nimport \"example.test/transitive/p\"\nfunc (T) Seal() {}\nfunc use() { var i p.I = T{}; i.Run() }\n",
            ),
        ]);
        activate_go_tool_context(&review_fixture, &review_analyzer);
        let review_target = target_at(&review_analyzer, &review_fixture, "p/p.go", "Run");
        let request =
            match GoNativePointRequest::open(&review_analyzer, None, &token).expect("open") {
                GoNativePointRequestOpen::Ready(request) => request,
                _ => panic!("request must be ready"),
            };
        let review_family = request
            .method_family_for_test(&review_target, &token)
            .expect("family");
        assert!(!review_family.family_incomplete, "{review_family:?}");
        assert!(
            review_family
                .interfaces
                .iter()
                .any(|interface| interface.declares_target
                    && matches!(interface.world.world, GoBuildWorld::Test { .. })),
            "{review_family:?}"
        );
        drop(request);
        let result = inverse(&review_analyzer, &review_target);
        assert!(
            matches!(result.completeness, EdgeCompleteness::Complete),
            "{result:?}"
        );
        for path in ["p/p.go", "q/q_test.go"] {
            assert!(
                result
                    .edges
                    .iter()
                    .any(|edge| edge.site.file == review_fixture.file(path)
                        && edge.proof == UsageProof::Proven),
                "{result:?}"
            );
        }
        let result = inverse_no_tests(&review_analyzer, &review_target);
        assert!(
            matches!(result.completeness, EdgeCompleteness::Complete),
            "{result:?}"
        );
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.site.file == review_fixture.file("p/p.go")
                    && edge.proof == UsageProof::Proven),
            "{result:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21386: source_inventory test-role methods must not resolve as complete production families"
    )]
    fn selected_go_source_inventory_test_families_fail_closed() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("prod.go", "package p\ntype prodImpl struct{}\nfunc (prodImpl) Exec() {}\n")
            .file("internal_test.go", "package p\ntype testImpl struct{}\nfunc (testImpl) Run() {}\ntype testIface interface { Exec() }\nfunc call() { var x testIface = prodImpl{}; x.Exec() }\n")
            .file("external_test.go", "package p_test\ntype extImpl struct{}\nfunc (extImpl) Run() {}\n")
            .file("clean/clean.go", "package clean\ntype C struct{}\nfunc (C) DirectOnly() {}\nfunc call() { C{}.DirectOnly() }\n")
            .file("clean/clean_test.go", "package clean\nimport \"testing\"\nfunc TestClean(t *testing.T) {}\n")
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        persist_selected_go_sources(&analyzer);
        let token = CancellationToken::new();
        let find = |path: &str, owner: &str, name: &str| {
            analyzer
                .declarations(&fixture.file(path))
                .into_iter()
                .find(|unit| unit.identifier() == name && unit.fq_name().contains(owner))
                .expect("fixture method")
        };
        for (path, owner) in [
            ("internal_test.go", "testImpl"),
            ("external_test.go", "extImpl"),
        ] {
            let target = find(path, owner, "Run");
            let answer = inverse(&analyzer, &target);
            assert!(
                matches!(answer.completeness, EdgeCompleteness::Incomplete { .. }),
                "{target:?}: {answer:?}"
            );
            let (_, refusal) =
                go_selected_inverse_for_rename_original(&analyzer, &target, "Changed", &token);
            assert!(refusal.is_some(), "rename must refuse {target:?}");
        }
        let production = find("prod.go", "prodImpl", "Exec");
        let answer = inverse(&analyzer, &production);
        assert!(
            matches!(answer.completeness, EdgeCompleteness::Incomplete { .. }),
            "{answer:?}"
        );
        let no_tests = go_selected_inverse_for_inner(
            &analyzer,
            &production,
            false,
            None,
            &token,
            false,
            None,
            &mut GoReverseConfirmationMemo::default(),
        )
        .expect("no tests");
        let GoSelectedReverseOutcome::Ready(GoSelectedInverse {
            references: no_tests,
            ..
        }) = no_tests
        else {
            panic!("{no_tests:?}")
        };
        assert!(
            matches!(no_tests.completeness, EdgeCompleteness::Complete),
            "{no_tests:?}"
        );
        let clean = find("clean/clean.go", "C", "DirectOnly");
        let answer = inverse_no_tests(&analyzer, &clean);
        assert!(
            matches!(answer.completeness, EdgeCompleteness::Complete),
            "{answer:?}"
        );
        assert!(
            answer
                .edges
                .iter()
                .any(|edge| edge.proof == UsageProof::Proven),
            "{answer:?}"
        );

        let root_fixture = InlineTestProject::with_language(Language::Go)
            .file("root.go", "package root\ntype Root struct{}\nfunc (Root) Direct() {}\nfunc call() { Root{}.Direct() }\n")
            .file("other/other.go", "package other\n")
            .file("other/other_test.go", "package other\ntype otherTest struct{}\nfunc (otherTest) Other() {}\n")
            .build();
        let root_analyzer = GoAnalyzer::new(root_fixture.project_dyn());
        persist_selected_go_sources(&root_analyzer);
        let root_target = root_analyzer
            .declarations(&root_fixture.file("root.go"))
            .into_iter()
            .find(|unit| unit.identifier() == "Direct")
            .expect("root method");
        let root_answer = inverse_no_tests(&root_analyzer, &root_target);
        assert!(
            matches!(root_answer.completeness, EdgeCompleteness::Complete),
            "{root_answer:?}"
        );
        assert!(
            root_answer
                .edges
                .iter()
                .any(|edge| edge.proof == UsageProof::Proven),
            "{root_answer:?}"
        );
    }

    #[track_caller]
    fn fixture() -> (BuiltInlineTestProject, GoAnalyzer) {
        go_fixture(
            "example.test/native",
            &[
                (MODEL, MODEL_SOURCE),
                (CLIENT, CLIENT_SOURCE),
                (NAMED, NAMED_SOURCE),
                (DOT, DOT_SOURCE),
                (EXTERNAL, EXTERNAL_SOURCE),
            ],
        )
    }

    #[track_caller]
    fn go_fixture(
        module_path: &str,
        files: &[(&str, &str)],
    ) -> (BuiltInlineTestProject, GoAnalyzer) {
        let mut builder = InlineTestProject::with_language(Language::Go)
            .file("go.mod", format!("module {module_path}\n\ngo 1.22\n"));
        for (path, source) in files {
            builder = builder.file(*path, *source);
        }
        let fixture = builder.build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        persist_selected_go_sources(&analyzer);
        (fixture, analyzer)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6582: keyed composite-literal field keys were dropped from find-usages"
    )]
    fn selected_go_native_keyed_literal_fields_use_resolved_owners() {
        use brokk_bifrost_analysis::analyzer::usages::traits::UsageAnalyzer;
        use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

        let source = r#"package sample
 type T struct { Key int }
 type G[K comparable, V any] struct { Key K; Value V }
 func use(Key string) {
     _ = T{Key: 1}
     _ = G[int, string]{Key: 1}
     _ = map[string]int{Key: 1}
 }
"#;
        let (fixture, analyzer) = transitive_fixture(&[("main.go", source)]);
        let admitted = analyzer.get_analyzed_files().into_iter().collect();
        for (name, line) in [("T.Key", 5), ("G.Key", 6)] {
            let target = analyzer
                .get_all_declarations()
                .into_iter()
                .find(|unit| unit.fq_name() == format!("example.test/transitive.{name}"))
                .expect("literal field declaration");
            let result = GoNativeUsageStrategy::new().find_usages(
                &analyzer,
                std::slice::from_ref(&target),
                &admitted,
                100,
            );
            let FuzzyResult::Success {
                hits_by_overload,
                unproven_by_overload,
                ..
            } = result
            else {
                panic!("literal fields must have complete usage evidence: {result:?}");
            };
            assert!(unproven_by_overload.values().all(BTreeSet::is_empty));
            let hits = hits_by_overload.values().flatten().collect::<Vec<_>>();
            assert_eq!(hits.len(), 1, "{name}: {hits:?}");
            let hit = hits[0];
            assert_eq!(hit.file, fixture.file("main.go"));
            assert_eq!(hit.line, line);
            assert_eq!(&source[hit.start_offset..hit.end_offset], "Key");
            assert_eq!(hit.proof, UsageProof::Proven);
        }

        // A missing owner must keep a candidate visible as uncertain evidence.
        let (fixture, analyzer) = transitive_fixture(&[(
            "main.go",
            "package sample\ntype T struct { Key int }\nfunc use() { _ = Missing{Key: 1} }\n",
        )]);
        let target = target_at(&analyzer, &fixture, "main.go", "Key");
        let admitted = analyzer.get_analyzed_files().into_iter().collect();
        let result = GoNativeUsageStrategy::new().find_usages(
            &analyzer,
            std::slice::from_ref(&target),
            &admitted,
            100,
        );
        let FuzzyResult::Incomplete {
            hits_by_overload,
            unproven_by_overload,
            ..
        } = result
        else {
            panic!("an unresolved literal owner must be incomplete: {result:?}");
        };
        assert!(hits_by_overload.values().all(BTreeSet::is_empty));
        let hits = unproven_by_overload.values().flatten().collect::<Vec<_>>();
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].file, fixture.file("main.go"));
        assert_eq!(hits[0].line, 3);
        assert_eq!(hits[0].proof, UsageProof::Unproven);
    }

    #[track_caller]
    fn persist_selected_go_sources(analyzer: &GoAnalyzer) {
        crate::analyzer::go::persist_analyzed_go_files_for_test(
            analyzer,
            "persist Go resolution facts for",
        );
        analyzer
            .refresh_source_inventory()
            .expect("publish and reconcile the Go fixture's final source-inventory generation");
        let context_id = selected_go_context_id(analyzer)
            .expect("read selected Go package context")
            .expect("selected Go package context");
        reconcile_go_summaries(analyzer, context_id);
        super::super::prepare_go_for_test(analyzer);
    }

    fn target(analyzer: &GoAnalyzer, fixture: &BuiltInlineTestProject, name: &str) -> CodeUnit {
        target_at(analyzer, fixture, MODEL, name)
    }

    fn target_at(
        analyzer: &GoAnalyzer,
        fixture: &BuiltInlineTestProject,
        path: &str,
        name: &str,
    ) -> CodeUnit {
        analyzer
            .declarations(&fixture.file(path))
            .into_iter()
            .find(|unit| unit.identifier() == name)
            .unwrap_or_else(|| panic!("missing Go declaration {name} in {path}"))
    }

    #[track_caller]
    fn transitive_fixture(files: &[(&str, &str)]) -> (BuiltInlineTestProject, GoAnalyzer) {
        go_fixture("example.test/transitive", files)
    }

    fn inverse(analyzer: &GoAnalyzer, target: &CodeUnit) -> EdgeDerivationResult {
        match go_selected_inverse_for(analyzer, target, &CancellationToken::new()) {
            GoSelectedReverseOutcome::Ready(answer) => answer,
            outcome => panic!("selected Go inverse query failed: {outcome:?}"),
        }
    }

    fn inverse_no_tests(analyzer: &GoAnalyzer, target: &CodeUnit) -> EdgeDerivationResult {
        let outcome = go_selected_inverse_for_inner(
            analyzer,
            target,
            false,
            None,
            &CancellationToken::new(),
            false,
            None,
            &mut GoReverseConfirmationMemo::default(),
        )
        .expect("no tests");
        let GoSelectedReverseOutcome::Ready(result) = outcome else {
            panic!("{outcome:?}")
        };
        result.references
    }

    fn edge_paths(answer: &EdgeDerivationResult) -> HashSet<String> {
        answer
            .edges
            .iter()
            .map(|edge| rel_path_string(&edge.site.file))
            .collect()
    }

    fn usage_hits(
        result: brokk_bifrost_core::analyzer::usages::model::FuzzyResult,
    ) -> (
        BTreeSet<brokk_bifrost_core::analyzer::usages::model::UsageHit>,
        bool,
    ) {
        use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

        let (hits_by_overload, unproven_by_overload, incomplete) = match result {
            FuzzyResult::Success {
                hits_by_overload,
                unproven_by_overload,
                ..
            } => (hits_by_overload, unproven_by_overload, false),
            FuzzyResult::Incomplete {
                hits_by_overload,
                unproven_by_overload,
                ..
            } => (hits_by_overload, unproven_by_overload, true),
            outcome => panic!("Go usage query produced no hit inventory: {outcome:?}"),
        };
        (
            hits_by_overload
                .into_values()
                .chain(unproven_by_overload.into_values())
                .flatten()
                .collect(),
            incomplete,
        )
    }

    fn assert_transitive_member_is_point_confirmed(
        answer: &EdgeDerivationResult,
        target: &CodeUnit,
        expected_path: &str,
        scenario: &str,
    ) {
        let candidates = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_candidate_paths_for_test();
        assert!(
            candidates.iter().any(|path| path == expected_path),
            "{scenario} must reach the recursive candidate set for {expected_path}: {candidates:?}"
        );
        let qualified_imports = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_qualified_imports_for_test();
        assert!(
            qualified_imports.is_empty(),
            "{scenario} is a receiver member path, not a package import route: {qualified_imports:?}"
        );
        let edge = answer
            .edges
            .iter()
            .find(|edge| edge.site.file.rel_path() == expected_path)
            .unwrap_or_else(|| panic!("point resolution must confirm {scenario}: {answer:#?}"));
        assert!(
            edge.target == *target && edge.proof == UsageProof::Proven,
            "point resolution must prove the requested declaration for {scenario}: {edge:#?}"
        );
        assert_eq!(answer.completeness, EdgeCompleteness::Complete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: ordinary dependency references must be attested in selecting test worlds"
    )]
    fn go_multiworld_ordinary_dependency_site_matches_test_interface() {
        let (fixture, analyzer) = transitive_fixture(&[
            ("p/p.go", "package p\n"),
            (
                "p/p_test.go",
                "package p\nimport \"example.test/transitive/q\"\ntype Runner interface { Run() }\nvar _ = q.T{}\n",
            ),
            (
                "q/q.go",
                "package q\ntype T struct{}\nfunc (T) Run() {}\nfunc call(t T) { t.Run() }\n",
            ),
            (
                "r/r.go",
                "package r\nimport \"example.test/transitive/q\"\nfunc call() { q.T{}.Run() }\n",
            ),
            ("s/s.go", "package s\n"),
            ("s/s_test.go", "package s\ntype Other interface { Run() }\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "p/p_test.go", "Run");
        let result = inverse(&analyzer, &target);
        assert!(
            matches!(result.completeness, EdgeCompleteness::Complete),
            "{result:?}"
        );
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("q/q.go")
                    && edge.site.range.start_line == 4),
            "{result:?}"
        );
        assert!(
            !result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("r/r.go")),
            "{result:?}"
        );
        let other = target_at(&analyzer, &fixture, "s/s_test.go", "Run");
        let result = inverse(&analyzer, &other);
        assert!(
            matches!(result.completeness, EdgeCompleteness::Complete),
            "{result:?}"
        );
        assert!(
            !result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("q/q.go")
                    || edge.site.file == fixture.file("r/r.go")),
            "{result:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: interface census is reused across test worlds and concrete implementers"
    )]
    fn go_multiworld_interface_census_reused_across_worlds_and_implementers() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::{
            go_reverse_world_interfaces_reads_for_test as reads,
            reset_go_reverse_world_interfaces_reads_for_test as reset,
        };
        for extra in [false, true] {
            let q = if extra {
                "package q\ntype A struct{}; type B struct{}; type C struct{}\nfunc (A) Run() {}; func (B) Run() {}; func (C) Run() {}\nfunc call(a A, b B, c C) { a.Run(); b.Run(); c.Run() }\n"
            } else {
                "package q\ntype A struct{}; type B struct{}\nfunc (A) Run() {}; func (B) Run() {}\nfunc call(a A, b B) { a.Run(); b.Run() }\n"
            };
            let mut files = vec![
                ("q/q.go", q),
                ("p1/p1.go", "package p1\n"),
                (
                    "p1/p1_test.go",
                    "package p1\nimport \"example.test/transitive/q\"\ntype Runner interface { Run() }\nvar _ = q.A{}\n",
                ),
                ("p2/p2.go", "package p2\n"),
                (
                    "p2/p2_test.go",
                    "package p2\nimport \"example.test/transitive/q\"\nvar _ = q.B{}\n",
                ),
            ];
            if extra {
                files.extend([
                    ("p3/p3.go", "package p3\n"),
                    (
                        "p3/p3_test.go",
                        "package p3\nimport \"example.test/transitive/q\"\nvar _ = q.C{}\n",
                    ),
                ]);
            }
            let (fixture, analyzer) = transitive_fixture(&files);
            activate_go_tool_context(&fixture, &analyzer);
            let token = CancellationToken::new();
            let a = analyzer
                .declarations(&fixture.file("q/q.go"))
                .into_iter()
                .find(|unit| unit.short_name() == "A.Run")
                .expect("A.Run");
            let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
                GoNativePointRequestOpen::Ready(request) => request,
                _ => panic!("request"),
            };
            reset();
            let family = request.method_family_for_test(&a, &token).unwrap();
            assert!(!family.family_incomplete, "{family:?}");
            assert_eq!(reads(), 1, "standalone census, extra={extra}");
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            assert!(request.method_family_for_test(&a, &cancelled).is_err());
            assert_eq!(reads(), 1, "cancelled query must not read");
            drop(request);
            let iface = target_at(&analyzer, &fixture, "p1/p1_test.go", "Run");
            reset();
            let result = inverse(&analyzer, &iface);
            assert!(
                matches!(result.completeness, EdgeCompleteness::Complete),
                "{result:?}"
            );
            assert_eq!(
                result
                    .edges
                    .iter()
                    .filter(|edge| edge.site.file == fixture.file("q/q.go")
                        && edge.site.range.start_line == 4)
                    .count(),
                if extra { 3 } else { 2 },
                "{result:?}"
            );
            assert_eq!(reads(), 1, "full census, extra={extra}");
        }
    }

    fn inverse_with_open_request(
        analyzer: &GoAnalyzer,
        request: &mut GoNativePointRequest<'_>,
        target: &CodeUnit,
    ) -> (EdgeDerivationResult, bool) {
        let token = CancellationToken::new();
        let (operation, context_id, profile) = request.reverse_operation_for_test(target);
        let GoReverseCandidateOutcome::Ready(candidates) = operation
            .go_reverse_candidate_sites(target, context_id, true, &profile, &token)
            .unwrap()
        else {
            panic!("candidate inventory")
        };
        let complete = candidates.candidate_inventory_complete;
        let SelectedResolutionOperationOutcome::Native(confirmed) = operation
            .confirm_go_reverse_candidates_with_memo(
                context_id,
                candidates,
                &token,
                &mut SelectedResolutionContextMetrics,
                &mut GoReverseConfirmationMemo::default(),
                |operation, candidate, metadata| {
                    confirm_go_reverse_member_access(
                        analyzer, operation, context_id, candidate, metadata, &token,
                    )
                },
            )
            .unwrap()
        else {
            panic!("confirmation")
        };
        (
            project_confirmed_references(
                analyzer,
                target,
                analyzer.inner.project().analysis_generation(),
                confirmed,
                &token,
            )
            .unwrap(),
            complete,
        )
    }

    fn remove_go_summary_for_test(analyzer: &GoAnalyzer, path: &str) {
        let store = analyzer.inner.analyzer_store();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let path = path.to_owned();
        let removed = concrete.conn.execute(move |conn| {
            let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute("DELETE FROM resolution_unit_summary_versions WHERE lang='go' AND summary_id IN (SELECT summary_id FROM resolution_unit_summary_members WHERE rel_path=?1)", [&path])
        }).unwrap();
        assert!(removed > 0, "fixture must retire the requested summary");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: private free-function inventory excludes irrelevant test worlds"
    )]
    fn go_multiworld_private_free_function_ignores_unrelated_and_xtest_test_failures() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\nfunc helper() {}\nfunc Work() {}\nfunc call() { helper() }\n",
            ),
            ("p/p_test.go", "package p\nfunc callTest() { helper() }\n"),
            ("p/ext_test.go", "package p_test\nfunc broken( {\n"),
            ("q/q.go", "package q\n"),
            ("q/q_test.go", "package q\nfunc testQ() {}\n"),
            ("r/r.go", "package r\n"),
            ("r/r_test.go", "package r\nfunc broken( {\n"),
            (
                "d/d.go",
                "package d\nimport p \"example.test/transitive/p\"\nvar _ = p.Work\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "p/p.go", "helper");
        let token = CancellationToken::new();
        let mut request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        remove_go_summary_for_test(&analyzer, "q/q_test.go");
        remove_go_summary_for_test(&analyzer, "d/d.go");
        let (result, inventory_complete) =
            inverse_with_open_request(&analyzer, &mut request, &target);
        assert!(inventory_complete, "{result:?}");
        assert!(
            matches!(result.completeness, EdgeCompleteness::Complete),
            "{result:?}"
        );
        for path in ["p/p.go", "p/p_test.go"] {
            assert!(
                result
                    .edges
                    .iter()
                    .any(|edge| edge.site.file == fixture.file(path)
                        && edge.proof == UsageProof::Proven),
                "{path}: {result:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: pre-name summary obligations include exactly visible test packages"
    )]
    fn go_multiworld_missing_summary_with_zero_matching_sites_is_scoped() {
        for (exported, importing, removed_path, expected_complete) in [
            (false, false, "p/p_test.go", false),
            (true, false, "q/q_test.go", true),
            (true, true, "d/d_test.go", false),
        ] {
            let d_test = if importing {
                "package d\nimport p \"example.test/transitive/p\"\nvar _ = p.T{}\n"
            } else {
                "package d\nfunc testD() {}\n"
            };
            let (fixture, analyzer) = transitive_fixture(&[
                (
                    "p/p.go",
                    "package p\ntype T struct{}\nfunc helper() {}\nfunc Work() {}\n",
                ),
                ("p/p_test.go", "package p\nfunc testP() {}\n"),
                ("q/q.go", "package q\n"),
                ("q/q_test.go", "package q\nfunc testQ() {}\n"),
                ("d/d.go", "package d\n"),
                ("d/d_test.go", d_test),
            ]);
            activate_go_tool_context(&fixture, &analyzer);
            let target = target_at(
                &analyzer,
                &fixture,
                "p/p.go",
                if exported { "Work" } else { "helper" },
            );
            let token = CancellationToken::new();
            let mut request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
                GoNativePointRequestOpen::Ready(request) => request,
                _ => panic!("request"),
            };
            remove_go_summary_for_test(&analyzer, removed_path);
            let (result, inventory_complete) =
                inverse_with_open_request(&analyzer, &mut request, &target);
            assert!(
                result.edges.is_empty(),
                "fixture must have zero matches: {result:?}"
            );
            assert_eq!(
                inventory_complete, expected_complete,
                "{removed_path}: {result:?}"
            );
            assert_eq!(
                matches!(result.completeness, EdgeCompleteness::Complete),
                expected_complete,
                "{removed_path}: {result:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: retained test worlds and expansion attempts must be bounded"
    )]
    fn go_multiworld_bounded_world_inventory_enforces_weight_and_attempt_caps() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::GoReverseBudgetProbe;
        let mut owned = vec![("q/q.go".to_owned(), "package q\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\nfunc call(t T) { t.Run(); t.Run() }\n".to_owned())];
        for i in 1..=10 {
            owned.push((format!("p{i}/p.go"), format!("package p{i}\n")));
            owned.push((
                format!("p{i}/p_test.go"),
                format!(
                    "package p{i}\nimport q \"example.test/transitive/q\"\nvar _ q.I = q.T{{}}\n"
                ),
            ));
        }
        let refs = owned
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect::<Vec<_>>();
        let (fixture, analyzer) = transitive_fixture(&refs);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("q/q.go"))
            .into_iter()
            .find(|unit| unit.short_name() == "T.Run")
            .unwrap();
        let token = CancellationToken::new();
        let mut request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let baseline = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        let GoReverseCandidateOutcome::Ready(candidates) = request
            .reverse_candidates_for_test(&target, &token)
            .unwrap()
        else {
            panic!("candidate baseline")
        };
        let measured = baseline.observation();
        eprintln!("world budget baseline: {measured:?}");
        assert!(
            !candidates.family.family_incomplete,
            "{:?}",
            candidates.family
        );
        assert!(
            measured.attempted_worlds > 8 && measured.high_water_weight > 1,
            "{measured:?}"
        );
        let ordinary: Vec<_> = candidates
            .candidates
            .iter()
            .filter(|candidate| {
                !candidate.additional_worlds.is_empty()
                    && candidate.locator.relative_path() == "q/q.go"
            })
            .collect();
        assert!(ordinary.len() >= 2, "{:?}", candidates.candidates);
        assert!(std::sync::Arc::ptr_eq(
            &ordinary[0].additional_worlds,
            &ordinary[1].additional_worlds
        ));
        drop(baseline);
        for (weight, attempts, complete) in [
            (measured.high_water_weight, measured.attempted_worlds, true),
            (
                measured.high_water_weight - 1,
                measured.attempted_worlds,
                false,
            ),
            (
                measured.high_water_weight,
                measured.attempted_worlds - 1,
                false,
            ),
        ] {
            let probe = GoReverseBudgetProbe::new(weight, attempts, 65_536);
            let family = request.method_family_for_test(&target, &token).unwrap();
            let observed = probe.observation();
            eprintln!("world budget weight={weight} attempts={attempts}: {observed:?}");
            assert_eq!(
                !family.family_incomplete, complete,
                "{observed:?} {family:?}"
            );
            assert!(
                observed.high_water_weight <= weight && observed.attempted_worlds <= attempts,
                "{observed:?}"
            );
            if complete {
                let answer = inverse(&analyzer, &target);
                assert!(
                    matches!(answer.completeness, EdgeCompleteness::Complete),
                    "exact limits must retain a complete result: {answer:?}"
                );
                assert!(
                    answer
                        .edges
                        .iter()
                        .any(|edge| edge.site.file == fixture.file("q/q.go")
                            && edge.proof == UsageProof::Proven),
                    "{answer:?}"
                );
            }
            if !complete {
                assert!(
                    !family.interfaces.is_empty(),
                    "positive production witness was lost"
                );
                assert!(
                    family.rename_refusal().is_some(),
                    "budget exhaustion must refuse rename"
                );
            }
        }
        let capped = GoReverseBudgetProbe::new(
            measured.high_water_weight,
            measured.attempted_worlds - 1,
            65_536,
        );
        let partial = inverse(&analyzer, &target);
        assert!(
            !matches!(partial.completeness, EdgeCompleteness::Complete),
            "{partial:?}"
        );
        assert!(
            partial
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("q/q.go")
                    && edge.proof == UsageProof::Proven),
            "{partial:?}"
        );
        let (_, refusal) = go_selected_inverse_for_rename_original(
            &analyzer,
            &target,
            "Changed",
            &CancellationToken::new(),
        );
        assert_eq!(
            refusal.expect("exhausted family must refuse rename").kind,
            "incomplete_interface_method_family"
        );
        drop(capped);
        let test_worlds = ordinary[0].additional_worlds.to_vec();
        {
            let (operation, context_id) = request.oracle_for_test("q/q.go");
            let p1_world = test_worlds
                .iter()
                .find(|world| {
                    operation
                        .go_world_package_sources_for_test(
                            context_id,
                            world.world,
                            "p1/p_test.go",
                            &token,
                        )
                        .unwrap()
                        == Some(true)
                })
                .expect("p1 selected test world")
                .world;
            operation
                .go_exclude_scope_mount_for_test("p1/p.go")
                .unwrap();
            assert_eq!(
                operation
                    .go_world_package_sources_for_test(context_id, p1_world, "p1/p_test.go", &token)
                    .unwrap(),
                Some(false),
                "fixture must contain an incomplete member list"
            );
            let probe = GoReverseBudgetProbe::new(
                measured.high_water_weight,
                measured.attempted_worlds,
                65_536,
            );
            let family = operation
                .go_method_family_for_test(context_id, &target, candidates.target, true, &token)
                .unwrap();
            assert!(
                family.family_incomplete,
                "incomplete members cannot close the family"
            );
            assert!(probe.observation().high_water_weight <= measured.high_water_weight);
        }
        let exhausted = GoReverseBudgetProbe::new(1, 0, 65_536);
        let family = request.method_family_for_test(&target, &token).unwrap();
        assert!(family.family_incomplete);
        let (operation, context_id) = request.oracle_for_test("q/q.go");
        operation.go_selected_read_cancellation_for_test().cancel();
        let caller = CancellationToken::new();
        let error = operation
            .go_method_family_for_test(context_id, &target, candidates.target, true, &caller)
            .expect_err("cancelled read must override exhausted budget");
        assert!(error.is_cancelled() && !caller.is_cancelled());
        drop(exhausted);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: exported non-method import frontier must be bounded before candidate reads"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: inspect test SQL statements"
    )]
    fn go_multiworld_nonmethod_frontier_walk_bounds_ordinary_only_importers() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::GoReverseBudgetProbe;
        let mut owned = vec![(
            "p/p.go".to_owned(),
            "package p\nfunc Work() {}\nfunc local() { Work() }\n".to_owned(),
        )];
        for i in 1..=10 {
            let previous = if i > 1 {
                format!(
                    "import prev \"example.test/transitive/q{}\"\nvar _ = prev.Export\n",
                    i - 1
                )
            } else {
                String::new()
            };
            owned.push((format!("q{i}/q.go"), format!("package q{i}\nimport p \"example.test/transitive/p\"\n{previous}func Export() {{}}\nfunc call() {{ p.Work() }}\n")));
        }
        owned.push((
            "z/z.go".to_owned(),
            "package z\nimport p \"example.test/transitive/p\"\nvar _ = p.Work\n".to_owned(),
        ));
        owned.push((
            "z/z_test.go".to_owned(),
            "package z\nimport p \"example.test/transitive/p\"\nfunc testCall() { p.Work() }\n"
                .to_owned(),
        ));
        let refs = owned
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect::<Vec<_>>();
        let (fixture, analyzer) = transitive_fixture(&refs);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "p/p.go", "Work");
        let token = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let store = analyzer.inner.analyzer_store();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let conn = concrete.read_conn().unwrap();
        let statements = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured = statements.clone();
        let _guard = brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
            &conn,
            std::sync::Arc::new(move |sql| captured.lock().unwrap().push(sql.to_owned())),
        );
        let baseline = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        let GoReverseCandidateOutcome::Ready(full) = request
            .reverse_candidates_for_test(&target, &token)
            .unwrap()
        else {
            panic!("baseline")
        };
        let work = baseline.observation().frontier_work;
        eprintln!("frontier baseline work: {work}");
        assert!(full.candidate_inventory_complete && work > 3, "work={work}");
        assert!(
            full.candidates
                .iter()
                .any(|candidate| candidate.locator.relative_path() == "z/z_test.go")
        );
        let observed_sql = statements.lock().unwrap().clone();
        assert!(
            observed_sql
                .iter()
                .any(|sql| sql.contains("FROM json_each(?2) AS p")
                    && sql.contains("main.go_package_files AS f")),
            "healthy budget must execute the unattested probe"
        );
        let candidates: Vec<_> = observed_sql
            .iter()
            .filter(|sql| {
                sql.trim_start().starts_with("WITH")
                    && sql.contains("candidate_mounts(mount_ordinal")
            })
            .collect();
        assert!(!candidates.is_empty(), "candidate SQL did not execute");
        assert!(
            candidates.iter().all(|sql| sql
                .contains("visible_packages(package_id) AS (SELECT value FROM json_each(?6))")
                && !sql.contains("WITH RECURSIVE target_package")),
            "{candidates:?}"
        );
        drop(baseline);
        let exact = GoReverseBudgetProbe::new(262_144, 4096, work);
        let GoReverseCandidateOutcome::Ready(full) = request
            .reverse_candidates_for_test(&target, &token)
            .unwrap()
        else {
            panic!("exact")
        };
        assert!(full.candidate_inventory_complete);
        let answer = inverse(&analyzer, &target);
        assert!(
            matches!(answer.completeness, EdgeCompleteness::Complete),
            "{answer:?}"
        );
        assert!(
            answer
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("z/z_test.go")
                    && edge.proof == UsageProof::Proven),
            "{answer:?}"
        );
        drop(exact);
        let at_work = GoReverseBudgetProbe::new(262_144, 4096, work - 1);
        statements.lock().unwrap().clear();
        let GoReverseCandidateOutcome::Ready(partial) = request
            .reverse_candidates_for_test(&target, &token)
            .unwrap()
        else {
            panic!("exact raw work")
        };
        assert!(!partial.candidate_inventory_complete);
        assert!(at_work.observation().frontier_work <= work + 1);
        assert!(
            !statements
                .lock()
                .unwrap()
                .iter()
                .any(|sql| sql.contains("FROM json_each(?2) AS p")
                    && sql.contains("main.go_package_files AS f")),
            "exhaustion must skip unattested probe"
        );
        let refused = crate::analyzer::go::native_rename::go_native_rename(
            &analyzer,
            fixture.project(),
            &target,
            "Changed",
            &CancellationToken::new(),
        );
        assert!(
            refused.is_err(),
            "bounded incomplete inventory must refuse rename"
        );
        drop(at_work);
        statements.lock().unwrap().clear();
        let zero = GoReverseBudgetProbe::new(262_144, 4096, 0);
        let GoReverseCandidateOutcome::Ready(partial) = request
            .reverse_candidates_for_test(&target, &token)
            .unwrap()
        else {
            panic!("zero budget")
        };
        assert!(!partial.candidate_inventory_complete);
        assert_eq!(zero.observation().frontier_work, 0);
        assert!(
            !statements.lock().unwrap().iter().any(|sql| sql.contains(
                "package.provider_kind\nFROM temp.selected_workspace_revisions AS probe"
            ) || (sql
                .contains("FROM json_each(?2) AS p")
                && sql.contains("main.go_package_files AS f"))),
            "zero budget must issue no frontier or unattested read"
        );
        drop(zero);
        let limited = GoReverseBudgetProbe::new(262_144, 4096, 2);
        let GoReverseCandidateOutcome::Ready(partial) = request
            .reverse_candidates_for_test(&target, &token)
            .unwrap()
        else {
            panic!("limited")
        };
        assert!(!partial.candidate_inventory_complete);
        assert!(
            limited.observation().frontier_work <= 3,
            "{:?}",
            limited.observation()
        );
        eprintln!("frontier limit 2: {:?}", limited.observation());
        assert!(
            !partial
                .candidates
                .iter()
                .any(|candidate| candidate.locator.relative_path() == "z/z_test.go"),
            "the relevant test is beyond the bounded frontier"
        );
        drop(limited);
        let ordinary_refs = &refs[..refs.len() - 2];
        let (ordinary_fixture, ordinary_analyzer) = transitive_fixture(ordinary_refs);
        activate_go_tool_context(&ordinary_fixture, &ordinary_analyzer);
        let ordinary_target = target_at(&ordinary_analyzer, &ordinary_fixture, "p/p.go", "Work");
        let ordinary_token = CancellationToken::new();
        let ordinary_request =
            match GoNativePointRequest::open(&ordinary_analyzer, None, &ordinary_token).unwrap() {
                GoNativePointRequestOpen::Ready(request) => request,
                _ => panic!("request"),
            };
        let ordinary_probe = GoReverseBudgetProbe::new(262_144, 4096, 2);
        let GoReverseCandidateOutcome::Ready(ordinary_partial) = ordinary_request
            .reverse_candidates_for_test(&ordinary_target, &ordinary_token)
            .unwrap()
        else {
            panic!("ordinary-only inventory")
        };
        assert!(!ordinary_partial.candidate_inventory_complete);
        assert!(ordinary_probe.observation().frontier_work <= 3);
        drop(ordinary_probe);
        let cancel = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        cancel.cancel_frontier_after(1);
        statements.lock().unwrap().clear();
        let caller = CancellationToken::new();
        assert!(matches!(
            request
                .reverse_candidates_for_test(&target, &caller)
                .unwrap(),
            GoReverseCandidateOutcome::Cancelled
        ));
        assert!(!caller.is_cancelled());
        assert!(
            !statements
                .lock()
                .unwrap()
                .iter()
                .any(|sql| sql.contains("FROM json_each(?2) AS p")
                    && sql.contains("main.go_package_files AS f")),
            "cancelled frontier must skip unattested probe"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: direct sites must not multiply work by attested worlds"
    )]
    fn go_multiworld_direct_sites_do_not_visit_worlds_and_candidate_hash_is_bounded() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::{
            go_bound_world_visits_for_test, reset_go_bound_world_visits_for_test,
        };
        use std::hash::{Hash, Hasher};
        #[derive(Default)]
        struct CountHasher(usize);
        impl Hasher for CountHasher {
            fn finish(&self) -> u64 {
                self.0 as u64
            }
            fn write(&mut self, bytes: &[u8]) {
                self.0 += bytes.len();
            }
        }
        let mut q = String::from(
            "package q\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\nfunc call(t T) {\n",
        );
        for _ in 0..40 {
            q.push_str("t.Run()\n");
        }
        q.push_str("}\n");
        let mut owned = vec![("q/q.go".to_owned(), q)];
        for i in 1..=10 {
            owned.push((format!("p{i}/p.go"), format!("package p{i}\n")));
            owned.push((
                format!("p{i}/p_test.go"),
                format!(
                    "package p{i}\nimport q \"example.test/transitive/q\"\nvar _ q.I = q.T{{}}\n"
                ),
            ));
        }
        let refs = owned
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect::<Vec<_>>();
        let (fixture, analyzer) = transitive_fixture(&refs);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("q/q.go"))
            .into_iter()
            .find(|unit| unit.short_name() == "T.Run")
            .unwrap();
        let iface = analyzer
            .declarations(&fixture.file("q/q.go"))
            .into_iter()
            .find(|unit| unit.short_name() == "I.Run")
            .unwrap();
        let token = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let GoReverseCandidateOutcome::Ready(candidates) = request
            .reverse_candidates_for_test(&target, &token)
            .unwrap()
        else {
            panic!("candidate inventory")
        };
        let candidate = candidates
            .candidates
            .iter()
            .find(|candidate| candidate.additional_worlds.len() > 8)
            .expect("ordinary candidate shared by test worlds")
            .clone();
        let mut copied = candidate.clone();
        assert!(std::sync::Arc::ptr_eq(
            &candidate.additional_worlds,
            &copied.additional_worlds
        ));
        assert_eq!(candidate, copied);
        copied.additional_worlds = std::sync::Arc::from(candidate.additional_worlds.to_vec());
        assert!(!std::sync::Arc::ptr_eq(
            &candidate.additional_worlds,
            &copied.additional_worlds
        ));
        assert_eq!(candidate, copied);
        let mut short = candidate.clone();
        let mut long = candidate.clone();
        short.additional_worlds = std::sync::Arc::from(vec![candidate.additional_worlds[0]]);
        long.additional_worlds = std::sync::Arc::from(vec![candidate.additional_worlds[0]; 10_000]);
        let (mut small_hash, mut large_hash) = (CountHasher::default(), CountHasher::default());
        short.hash(&mut small_hash);
        long.hash(&mut large_hash);
        assert_eq!(
            small_hash.0, large_hash.0,
            "hash bytes must not depend on world count"
        );

        reset_go_bound_world_visits_for_test();
        let answer = inverse(&analyzer, &target);
        let visits = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::go_reverse_dispatch_world_visits();
        assert!(
            matches!(answer.completeness, EdgeCompleteness::Complete),
            "{answer:?}"
        );
        assert!(
            answer
                .edges
                .iter()
                .filter(|edge| edge.site.file == fixture.file("q/q.go")
                    && edge.proof == UsageProof::Proven)
                .count()
                >= 40,
            "{answer:?}"
        );
        assert_eq!(visits.0, 0, "direct projection must not visit any world");
        assert_eq!(
            visits.1, 0,
            "direct-only query must not visit witnessed worlds"
        );
        assert_eq!(
            go_bound_world_visits_for_test(),
            0,
            "direct concrete query has no bound-family world fanout"
        );
        reset_go_bound_world_visits_for_test();
        let interface_answer = inverse(&analyzer, &iface);
        assert!(
            matches!(interface_answer.completeness, EdgeCompleteness::Complete),
            "{interface_answer:?}"
        );
        let interface_visits = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::go_reverse_dispatch_world_visits();
        assert_eq!(interface_visits.0, 0, "direct calls do not visit worlds");
        assert!(
            go_bound_world_visits_for_test() > 0,
            "interface control must prove concrete bindings"
        );
        eprintln!(
            "projection world visits direct-only={visits:?}, with-interface={interface_visits:?}; hash bytes={}",
            small_hash.0
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: indirect call sites share world intersection work"
    )]
    fn go_multiworld_indirect_dispatch_world_visits_are_flat() {
        let mut observations = Vec::new();
        for count in [1, 40] {
            let mut q = String::from(
                "package q\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\nfunc calls() {\n",
            );
            for _ in 0..count {
                q.push_str("T{}.Run()\n");
            }
            q.push_str("}\nfunc invokes(i I) {\n");
            for _ in 0..count {
                q.push_str("i.Run()\n");
            }
            q.push_str("}\ntype U struct{}\nfunc (U) Run(int) {}\nfunc absent() {\n");
            let absent_start = q.len();
            for _ in 0..count {
                q.push_str("U{}.Run(1)\n");
            }
            q.push_str("}\n");
            let mut files = vec![("q/q.go".to_owned(), q)];
            for i in 1..=10 {
                files.push((format!("p{i}/p.go"), format!("package p{i}\n")));
                let decl = if i == 10 {
                    "type Runner interface { Run() }\nvar _ Runner = q.T{}\n"
                } else {
                    "var _ = q.T{}\n"
                };
                files.push((
                    format!("p{i}/p_test.go"),
                    format!("package p{i}\nimport q \"example.test/transitive/q\"\n{decl}"),
                ));
            }
            let refs = files
                .iter()
                .map(|(a, b)| (a.as_str(), b.as_str()))
                .collect::<Vec<_>>();
            let (fixture, analyzer) = transitive_fixture(&refs);
            activate_go_tool_context(&fixture, &analyzer);
            let iface = analyzer
                .declarations(&fixture.file("p10/p_test.go"))
                .into_iter()
                .find(|u| u.short_name() == "Runner.Run")
                .unwrap();
            let concrete = analyzer
                .declarations(&fixture.file("q/q.go"))
                .into_iter()
                .find(|u| u.short_name() == "T.Run")
                .unwrap();
            let mut visits = Vec::new();
            for (index, target) in [&iface, &concrete].into_iter().enumerate() {
                let answer = inverse(&analyzer, target);
                assert!(
                    matches!(answer.completeness, EdgeCompleteness::Complete),
                    "{answer:?}"
                );
                // #8484: the concrete method's caller family stays open. Each
                // interface call says so on its own row (#7392).
                assert_eq!(
                    answer
                        .edges
                        .iter()
                        .filter(|edge| edge.dispatch_extensibility
                            == Some(
                                brokk_bifrost_core::analyzer::model::DispatchExtensibility::Open
                            ))
                        .count(),
                    if index == 0 { 0 } else { count },
                    "{answer:?}"
                );
                assert!(
                    answer
                        .edges
                        .iter()
                        .filter(|e| e.site.file == fixture.file("q/q.go")
                            && e.proof == UsageProof::Unproven)
                        .count()
                        >= count,
                    "{answer:?}"
                );
                if index == 1 {
                    assert!(
                        answer
                            .edges
                            .iter()
                            .filter(|e| e.site.file == fixture.file("q/q.go")
                                && e.proof == UsageProof::Proven)
                            .count()
                            >= count,
                        "{answer:?}"
                    );
                }
                assert!(
                    answer
                        .edges
                        .iter()
                        .all(|edge| edge.site.file != fixture.file("q/q.go")
                            || edge.site.range.start_byte < absent_start),
                    "an incompatible Run(int) has no witness: {answer:?}"
                );
                let value = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::go_reverse_dispatch_world_visits();
                assert_eq!(value.0, 0);
                visits.push(value.1);
            }
            observations.push(visits);
        }
        eprintln!("indirect world visits 1 vs 40: {observations:?}");
        assert_eq!(observations[0], observations[1]);
        assert!(
            observations[0][0] > 0,
            "test-only interface must visit additional worlds"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: repeated references reuse interface owner classification"
    )]
    fn go_reverse_contract_classification_reuses_reads_and_skips_direct_calls() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_contract_classification_reads_for_test as reads;
        let mut counts = Vec::new();
        for calls in [1, 40] {
            let mut source = String::from(
                "package q\ntype I interface { Run() }\ntype T struct{ A, B, C int }\nfunc (T) Run() {}\nfunc direct(t T) {\n",
            );
            for _ in 0..calls {
                source.push_str("t.Run()\n");
            }
            source.push_str("}\nfunc indirect(i I) {\n");
            for _ in 0..calls {
                source.push_str("i.Run()\n");
            }
            source.push_str("}\n");
            let (fixture, analyzer) = transitive_fixture(&[("q/q.go", &source)]);
            activate_go_tool_context(&fixture, &analyzer);
            let target = analyzer
                .declarations(&fixture.file("q/q.go"))
                .into_iter()
                .find(|u| u.short_name() == "T.Run")
                .unwrap();
            let answer = inverse(&analyzer, &target);
            assert!(
                answer
                    .edges
                    .iter()
                    .filter(|edge| edge.proof == UsageProof::Proven)
                    .count()
                    >= calls,
                "{answer:?}"
            );
            assert!(
                answer
                    .edges
                    .iter()
                    .filter(|edge| edge.proof == UsageProof::Unproven)
                    .count()
                    >= calls,
                "{answer:?}"
            );
            counts.push(reads());
        }
        eprintln!("contract classification reads 1 vs 40: {counts:?}");
        assert_eq!(counts, [1, 1]);
        let mut direct = String::from(
            "package q\ntype I interface { Run() }\ntype T struct{ A, B, C int }\nfunc (T) Run() {}\nfunc direct(t T) {\n",
        );
        for _ in 0..40 {
            direct.push_str("t.Run()\n");
        }
        direct.push_str("}\n");
        let (fixture, analyzer) = transitive_fixture(&[("q/q.go", &direct)]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("q/q.go"))
            .into_iter()
            .find(|u| u.short_name() == "T.Run")
            .unwrap();
        let answer = inverse(&analyzer, &target);
        assert!(
            answer
                .edges
                .iter()
                .filter(|edge| edge.proof == UsageProof::Proven)
                .count()
                >= 40,
            "{answer:?}"
        );
        assert_eq!(reads(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: implementation proof work is capped by method and world pairs"
    )]
    fn go_reverse_implementation_proof_pairs_are_bounded() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::GoReverseBudgetProbe;
        let files = [
            (
                "q/q.go",
                "package q\ntype I interface { Run() }\ntype A struct{}\ntype B struct{}\ntype C struct{}\nfunc (A) Run() {}\nfunc (B) Run() {}\nfunc (C) Run() {}\nfunc call() { A{}.Run(); B{}.Run(); C{}.Run() }\n",
            ),
            ("p1/p.go", "package p1\n"),
            (
                "p1/p_test.go",
                "package p1\nimport q \"example.test/transitive/q\"\nvar _ = q.A{}\n",
            ),
            ("p2/p.go", "package p2\n"),
            (
                "p2/p_test.go",
                "package p2\nimport q \"example.test/transitive/q\"\nvar _ = q.B{}\n",
            ),
        ];
        let (fixture, analyzer) = transitive_fixture(&files);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("q/q.go"))
            .into_iter()
            .find(|u| u.short_name() == "I.Run")
            .unwrap();
        let baseline = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        let answer = inverse(&analyzer, &target);
        let pairs = baseline.observation().impl_proof_pairs;
        assert!(pairs >= 4, "{pairs} {answer:?}");
        assert!(
            matches!(answer.completeness, EdgeCompleteness::Complete),
            "{answer:?}"
        );
        assert!(
            answer
                .edges
                .iter()
                .filter(|edge| edge.site.file == fixture.file("q/q.go"))
                .count()
                >= 3,
            "{answer:?}"
        );
        drop(baseline);
        for limit in [pairs, pairs - 1, 0] {
            let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            probe.set_impl_proof_pairs(limit);
            let answer = inverse(&analyzer, &target);
            assert_eq!(probe.observation().impl_proof_pairs, limit);
            assert_eq!(
                matches!(answer.completeness, EdgeCompleteness::Complete),
                limit == pairs,
                "{answer:?}"
            );
            if limit == pairs - 1 {
                assert!(
                    !answer.edges.is_empty(),
                    "admitted proofs must survive: {answer:?}"
                );
                let sites = answer
                    .edges
                    .iter()
                    .map(|edge| (edge.site.file.clone(), edge.site.range.start_byte))
                    .collect::<Vec<_>>();
                let repeat_probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
                repeat_probe.set_impl_proof_pairs(limit);
                let repeated = inverse(&analyzer, &target);
                let repeat_sites = repeated
                    .edges
                    .iter()
                    .map(|edge| (edge.site.file.clone(), edge.site.range.start_byte))
                    .collect::<Vec<_>>();
                assert_eq!(
                    sites, repeat_sites,
                    "partial admissions must be deterministic"
                );
                assert_eq!(repeat_probe.observation().impl_proof_pairs, limit);
                drop(repeat_probe);
                let refused = crate::analyzer::go::native_rename::go_native_rename(
                    &analyzer,
                    fixture.project(),
                    &target,
                    "Changed",
                    &CancellationToken::new(),
                );
                assert!(
                    refused.is_err(),
                    "incomplete proof budget must refuse rename"
                );
            }
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            assert!(matches!(
                go_selected_inverse_for(&analyzer, &target, &cancelled),
                GoSelectedReverseOutcome::Cancelled
            ));
        }
        eprintln!(
            "implementation proof pairs: baseline={pairs}; exact={pairs}; capped={}; zero=0",
            pairs - 1
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: intersect shared world bundles once regardless of concrete methods"
    )]
    fn go_reverse_proof_bundle_intersection_is_flat() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::{
            GoReverseBudgetProbe, GoReverseProofCancelTarget,
        };
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::{
            go_bound_world_visits_for_test, reset_go_bound_world_visits_for_test,
        };
        let mut observations = Vec::new();
        for linked in [false, true] {
            for k in [2, 20] {
                let mut q = String::from("package q\n");
                for i in 0..k {
                    q.push_str(&format!("type T{i} struct{{}}\nfunc (T{i}) Run() {{}}\n"));
                }
                q.push_str("func call() {\n");
                for i in 0..k {
                    q.push_str(&format!("T{i}{{}}.Run()\n"));
                }
                q.push_str("}\n");
                let mut r = String::from(
                    "package r\nimport q \"example.test/transitive/q\"\nvar V = 1\nfunc call() {\n",
                );
                for i in 0..k {
                    r.push_str(&format!("q.T{i}{{}}.Run()\n"));
                }
                r.push_str("}\n");
                let mut files = vec![
                    ("r/r.go".to_owned(), r),
                    ("q/q.go".to_owned(), q),
                    ("z/z.go".to_owned(), "package z\n".to_owned()),
                ];
                let import = if linked {
                    "import q \"example.test/transitive/q\"\nimport r \"example.test/transitive/r\"\nvar _ = q.T0{}\nvar _ = r.V\n"
                } else {
                    ""
                };
                files.push((
                    "z/z_test.go".to_owned(),
                    format!("package z\n{import}type Runner interface {{ Run() }}\nfunc direct(r Runner) {{ r.Run() }}\n"),
                ));
                for i in 1..=10 {
                    files.push((format!("p{i}/p.go"), format!("package p{i}\n")));
                    let extra = if i <= 5 {
                        "import r \"example.test/transitive/r\"\nvar _ = r.V\n"
                    } else {
                        ""
                    };
                    files.push((format!("p{i}/p_test.go"),format!("package p{i}\nimport q \"example.test/transitive/q\"\n{extra}var _ = q.T0{{}}\n")));
                }
                let refs = files
                    .iter()
                    .map(|(a, b)| (a.as_str(), b.as_str()))
                    .collect::<Vec<_>>();
                let (fixture, analyzer) = transitive_fixture(&refs);
                activate_go_tool_context(&fixture, &analyzer);
                let target = target_at(&analyzer, &fixture, "z/z_test.go", "Run");
                let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
                reset_go_bound_world_visits_for_test();
                let answer = inverse(&analyzer, &target);
                assert!(
                    matches!(answer.completeness, EdgeCompleteness::Complete),
                    "{answer:?}"
                );
                let pairs = probe.observation().impl_proof_pairs;
                if linked {
                    assert_eq!(pairs, k);
                } else {
                    assert_eq!(pairs, 0);
                    assert!(
                        answer
                            .edges
                            .iter()
                            .all(|edge| edge.site.file != fixture.file("q/q.go")
                                && edge.site.file != fixture.file("r/r.go")),
                        "{answer:?}"
                    );
                }
                observations.push((linked, k, go_bound_world_visits_for_test(), pairs));
                if linked && k == 20 {
                    drop(probe);
                    let token = CancellationToken::new();
                    let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap()
                    {
                        GoNativePointRequestOpen::Ready(request) => request,
                        _ => panic!("request"),
                    };
                    let GoReverseCandidateOutcome::Ready(planned) = request
                        .reverse_candidates_for_test(&target, &token)
                        .unwrap()
                    else {
                        panic!("candidate inventory");
                    };
                    let planning_steps = planned.proof_budget.unwrap().enumeration_steps;
                    let capped = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
                    capped.set_proof_limits(planning_steps + 1, 65_536, 262_144);
                    let partial = inverse(&analyzer, &target);
                    let EdgeCompleteness::Incomplete { reasons } = &partial.completeness else {
                        panic!("confirmation cap must be incomplete: {partial:?}");
                    };
                    assert!(
                        reasons.iter().any(|r| matches!(
                            r,
                            EdgeIncompleteReason::InverseIndexResolutionIncomplete
                        )),
                        "{reasons:?}"
                    );
                    assert!(
                        !reasons.iter().any(|r| matches!(
                            r,
                            EdgeIncompleteReason::InverseIndexReferenceEnumerationIncomplete
                        )),
                        "{reasons:?}"
                    );
                    assert!(
                        partial
                            .edges
                            .iter()
                            .any(|edge| edge.site.file == fixture.file("z/z_test.go")
                                && edge.proof == UsageProof::Proven),
                        "direct hit must survive: {partial:?}"
                    );
                    let repeat = inverse(&analyzer, &target);
                    let sites = |result: &EdgeDerivationResult| {
                        result
                            .edges
                            .iter()
                            .map(|e| (e.site.file.clone(), e.site.range.start_byte))
                            .collect::<Vec<_>>()
                    };
                    assert_eq!(sites(&partial), sites(&repeat));
                    drop(capped);
                    let cancel = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
                    cancel.set_proof_limits(planning_steps + 1, 65_536, 262_144);
                    cancel.cancel_proof_after(
                        GoReverseProofCancelTarget::Enumeration,
                        planning_steps + 2,
                    );
                    let caller = CancellationToken::new();
                    assert!(matches!(
                        go_selected_inverse_for(&analyzer, &target, &caller),
                        GoSelectedReverseOutcome::Cancelled
                    ));
                    assert!(!caller.is_cancelled());
                    drop(cancel);
                    assert!(matches!(
                        inverse(&analyzer, &target).completeness,
                        EdgeCompleteness::Complete
                    ));
                }
            }
        }
        eprintln!("shared bundle intersection: {observations:?}");
        assert_eq!(observations[0].2, observations[1].2, "{observations:?}");
        assert_eq!(observations[2].2, observations[3].2, "{observations:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: rejected test worlds cannot forward recompiled tool files without authority"
    )]
    fn go_reverse_rejected_tool_world_drops_unattested_direct_sites() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::GoReverseBudgetProbe;
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype T struct{}\nfunc (T) Run() {}\nfunc direct(t T) { t.Run() }\n",
            ),
            ("p/p_test.go", "package p\nfunc test(t T) { t.Run() }\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("p/p.go"))
            .into_iter()
            .find(|u| u.short_name() == "T.Run")
            .unwrap();
        let token = CancellationToken::new();
        let probe = GoReverseBudgetProbe::new(262_144, 0, 65_536);
        let answer = inverse(&analyzer, &target);
        assert!(
            matches!(answer.completeness, EdgeCompleteness::Incomplete { .. }),
            "{answer:?}"
        );
        assert!(
            answer
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("p/p.go")
                    && edge.proof == UsageProof::Proven),
            "{answer:?}"
        );
        assert!(
            !answer
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("p/p_test.go")
                    && edge.proof == UsageProof::Proven),
            "{answer:?}"
        );
        assert!(
            crate::analyzer::go::native_rename::go_native_rename(
                &analyzer,
                fixture.project(),
                &target,
                "Changed",
                &token
            )
            .is_err()
        );
        eprintln!("rejected tool world: {:?}", probe.observation());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: dispatch fast paths charge shared enumeration budget"
    )]
    fn go_reverse_fast_dispatch_is_bounded_and_cancellable() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::{
            GoReverseBudgetProbe, GoReverseProofCancelTarget,
        };
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::go_reverse_dispatch_world_visits;
        let (fixture, analyzer) = transitive_fixture(&[(
            "p/p.go",
            "package p\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\nfunc direct(i I) { i.Run() }\nfunc concrete(t T) { t.Run(); t.Run() }\n",
        )]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("p/p.go"))
            .into_iter()
            .find(|u| u.short_name() == "I.Run")
            .unwrap();
        let token = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let GoReverseCandidateOutcome::Ready(planned) = request
            .reverse_candidates_for_test(&target, &token)
            .unwrap()
        else {
            panic!("inventory")
        };
        let planning = planned.proof_budget.unwrap().enumeration_steps;
        let baseline = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        let full = inverse(&analyzer, &target);
        assert!(
            matches!(full.completeness, EdgeCompleteness::Complete),
            "{full:?}"
        );
        let steps = baseline.observation().proof_enumeration_steps;
        assert!(steps > planning, "planning={planning} total={steps}");
        assert_eq!(go_reverse_dispatch_world_visits(), (0, 0));
        drop(baseline);
        let cap = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        cap.set_proof_limits(steps - 1, 16_384, 262_144);
        let partial = inverse(&analyzer, &target);
        assert!(
            matches!(partial.completeness, EdgeCompleteness::Incomplete { .. }),
            "{partial:?}"
        );
        assert!(
            partial.edges.iter().any(|e| e.proof == UsageProof::Proven),
            "{partial:?}"
        );
        assert!(
            crate::analyzer::go::native_rename::go_native_rename(
                &analyzer,
                fixture.project(),
                &target,
                "Changed",
                &token
            )
            .is_err()
        );
        drop(cap);
        let cancel = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        cancel.set_proof_limits(steps - 1, 16_384, 262_144);
        cancel.cancel_proof_after(GoReverseProofCancelTarget::Enumeration, steps);
        let caller = CancellationToken::new();
        assert!(matches!(
            go_selected_inverse_for(&analyzer, &target, &caller),
            GoSelectedReverseOutcome::Cancelled
        ));
        assert!(!caller.is_cancelled());
        drop(cancel);
        assert!(matches!(
            inverse(&analyzer, &target).completeness,
            EdgeCompleteness::Complete
        ));
        eprintln!("fast dispatch planning={planning} total={steps} visits=(0,0)");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: owner path classification charges enumeration and retained weight"
    )]
    fn go_reverse_owner_path_work_is_bounded_and_cancellable() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::{
            GoReverseBudgetProbe, GoReverseProofCancelTarget,
        };
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_contract_classification_reads_for_test as reads;
        let (fixture, analyzer) = transitive_fixture(&[(
            "p/p.go",
            "package p\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\ntype S struct { I }\ntype U struct { I }\nfunc calls(s S, u U, t T) { s.Run(); u.Run(); t.Run() }\n",
        )]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("p/p.go"))
            .into_iter()
            .find(|u| u.short_name() == "T.Run")
            .unwrap();
        let token = CancellationToken::new();
        let baseline = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        let full = inverse(&analyzer, &target);
        let obs = baseline.observation();
        let full_reads = reads();
        assert!(
            full_reads >= 2 && full.edges.iter().any(|e| e.proof == UsageProof::Proven),
            "{obs:?} reads={full_reads} {full:?}"
        );
        drop(baseline);
        for axis in 0..2 {
            let exact = if axis == 0 {
                obs.proof_enumeration_steps
            } else {
                obs.high_water_proof_weight
            };
            let cap = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            if axis == 0 {
                cap.set_proof_limits(exact - 1, 16_384, 262_144);
            } else {
                cap.set_proof_limits(65_536, 16_384, exact - 1);
            }
            let partial = inverse(&analyzer, &target);
            let partial_reads = reads();
            assert!(matches!(
                partial.completeness,
                EdgeCompleteness::Incomplete { .. }
            ));
            assert!(
                partial.edges.iter().any(|e| e.proof == UsageProof::Proven),
                "{partial:?}"
            );
            if axis == 0 {
                assert!(
                    partial
                        .edges
                        .iter()
                        .filter(|e| e.proof == UsageProof::Unproven)
                        .count()
                        < full
                            .edges
                            .iter()
                            .filter(|e| e.proof == UsageProof::Unproven)
                            .count(),
                    "enumeration must stop before finishing owner dispatch: {partial:?}"
                );
            }
            if axis == 1 {
                assert!(
                    partial_reads < full_reads,
                    "exact={exact} baseline={full_reads} partial={partial_reads}"
                );
            }
            assert!(
                crate::analyzer::go::native_rename::go_native_rename(
                    &analyzer,
                    fixture.project(),
                    &target,
                    "Changed",
                    &token
                )
                .is_err()
            );
            drop(cap);
            let cancel = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            if axis == 0 {
                cancel.set_proof_limits(exact - 1, 16_384, 262_144);
                cancel.cancel_proof_after(GoReverseProofCancelTarget::Enumeration, exact);
            } else {
                cancel.set_proof_limits(65_536, 16_384, exact - 1);
                cancel.cancel_proof_after(GoReverseProofCancelTarget::RetainedWeight, 3);
            }
            let caller = CancellationToken::new();
            assert!(
                matches!(
                    go_selected_inverse_for(&analyzer, &target, &caller),
                    GoSelectedReverseOutcome::Cancelled
                ),
                "axis={axis}"
            );
            assert!(!caller.is_cancelled());
            drop(cancel);
            assert!(
                inverse(&analyzer, &target)
                    .edges
                    .iter()
                    .any(|e| e.proof == UsageProof::Unproven)
            );
            eprintln!("owner path axis={axis} exact={exact} reads={full_reads}->{partial_reads}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: production interface coverage uses one context-scoped read"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "test-only SQL statement observation"
    )]
    fn go_reverse_context_coverage_is_batched_and_memoized() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::{
            go_reverse_context_coverage_reads_for_test as reads,
            go_reverse_sibling_membership_reads_for_test as sibling_reads,
            reset_go_reverse_context_coverage_reads_for_test as reset,
            reset_go_reverse_sibling_membership_reads_for_test as reset_sibling,
        };
        for count in [2, 24] {
            let mut files = vec![("p/p.go".to_owned(), "package p\ntype I interface { Run() }\ntype Empty interface { Missing() }\ntype T struct{}\nfunc (T) Run() {}\nfunc call(i I, t T) { i.Run(); t.Run() }\n".to_owned()), ("p/p_test.go".to_owned(), "package p\nfunc test() {}\n".to_owned())];
            for i in 1..count {
                files.push((format!("p/f{i}.go"), format!("package p\nvar V{i} = {i}\n")));
            }
            let refs: Vec<_> = files
                .iter()
                .map(|(p, s)| (p.as_str(), s.as_str()))
                .collect();
            let (fixture, analyzer) = transitive_fixture(&refs);
            activate_go_tool_context(&fixture, &analyzer);
            let declarations = analyzer.declarations(&fixture.file("p/p.go"));
            let target = declarations
                .iter()
                .find(|u| u.short_name() == "I.Run")
                .unwrap();
            let empty = declarations
                .iter()
                .find(|u| u.short_name() == "Empty.Missing")
                .unwrap();
            let store = analyzer.inner.analyzer_store();
            let concrete =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
            let conn = concrete.read_conn().unwrap();
            let statements = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let captured = statements.clone();
            let _subscription =
                brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
                    &conn,
                    std::sync::Arc::new(move |sql| captured.lock().unwrap().push(sql.to_owned())),
                );
            for unit in [target, empty] {
                statements.lock().unwrap().clear();
                reset();
                reset_sibling();
                let answer = inverse_no_tests(&analyzer, unit);
                assert_eq!(sibling_reads(), 0, "single domain needs no sibling stream");
                assert!(
                    matches!(answer.completeness, EdgeCompleteness::Complete),
                    "{answer:?}"
                );
                assert_eq!(reads(), 1, "count={count} target={unit:?}");
                let observed = statements.lock().unwrap();
                let coverage_position = observed
                    .iter()
                    .position(|sql| sql.contains("SELECT NULL, 2, NULL WHERE NOT EXISTS"))
                    .expect("coverage query must execute");
                let mount_reads = observed[..coverage_position].iter().filter(|sql| sql.contains("SELECT versions.file_version_id,source.source_role,package.package_id,package.for_test,package.complete FROM temp.selected_resolution_mounts mount")).count();
                let total_mount_reads = observed.iter().filter(|sql| sql.contains("SELECT versions.file_version_id,source.source_role,package.package_id,package.for_test,package.complete FROM temp.selected_resolution_mounts mount")).count();
                assert!(
                    mount_reads <= 2,
                    "count={count} before coverage production probes={mount_reads}"
                );
                eprintln!(
                    "mount probes files={count} before_coverage={mount_reads} total={total_mount_reads}"
                );
            }
            let ledger = std::sync::Arc::new(brokk_bifrost_analysis::analyzer::ReadLedger::new());
            let _ledger_scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_read_ledger(
                    &analyzer, ledger,
                );
            let token = CancellationToken::new();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome::Ready { masks, content_mounts } = analyzer.inner.selected_resolution_overlay_inputs(&snapshots, &token).unwrap() else { panic!("overlay inputs") };
            let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
            let services =
                brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(
                    &analyzer,
                );
            let input = brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationInput::new(analyzer.inner.project(),analyzer.inner.workspace_id(),&snapshots,&languages,&masks).with_content_mounts(content_mounts).with_analyzer(&services).with_go_summaries_ready();
            let store = analyzer.inner.analyzer_store();
            let concrete =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
            let brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Ready(operation) = concrete.open_selected_resolution_operation(input,&token).unwrap() else { panic!("selected operation") };
            let base = analyzer.native_context_base_profile().unwrap();
            let (context, profile) = operation
                .go_contexts_for_file(&base, "p/p.go")
                .unwrap()
                .pop()
                .expect("target context");
            reset();
            assert!(matches!(
                operation
                    .go_reverse_candidate_sites(empty, context.context_id, false, &profile, &token)
                    .unwrap(),
                GoReverseCandidateOutcome::Ready(_)
            ));
            assert_eq!(reads(), 1);
            assert!(matches!(
                operation
                    .go_reverse_candidate_sites(empty, context.context_id, false, &profile, &token)
                    .unwrap(),
                GoReverseCandidateOutcome::Ready(_)
            ));
            assert_eq!(reads(), 1, "second call must hit the operation-local memo");
            eprintln!("coverage reads files={count}: public=1/1 operation=1/0");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: production interface coverage excludes independent Go domains"
    )]
    fn go_reverse_production_coverage_separates_go_domains() {
        for mode in 0..3 {
            let mut builder = InlineTestProject::with_language(Language::Go)
                .file("mod_a/go.mod", "module example.test/a\n\ngo 1.22\n")
                .file("mod_a/a.go", "package a\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\nfunc f(i I, t T) { i.Run(); t.Run() }\n")
                .file("mod_a/a_test.go", "package a\nfunc test() {}\n")
                .file("mod_a/ignored.go", "//go:build ignore\n\npackage a\n")
                .file("mod_b/go.mod", "module example.test/b\n\ngo 1.22\n")
                .file("mod_b/b.go", "package b\nfunc B() {}\n")
                .file("mod_b/b_test.go", "package b\nfunc test() {}\n")
                .file("mod_b/ignored.go", "//go:build ignore\n\npackage b\n");
            if mode == 1 {
                builder = builder.file("stray/stray.go", "package stray\nfunc Stray() {}\n");
            }
            let fixture = builder.build();
            let analyzer = GoAnalyzer::new(fixture.project_dyn());
            persist_selected_go_sources(&analyzer);
            let token = CancellationToken::new();
            let snapshot = analyzer.selected_snapshot_for_test().unwrap();
            let store = analyzer.inner.analyzer_store();
            let concrete =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
            let inputs = [
                ("mod_a/go.mod", "module example.test/a\n\ngo 1.22\n"),
                ("mod_b/go.mod", "module example.test/b\n\ngo 1.22\n"),
            ]
            .into_iter()
            .map(|(path, source)| (std::path::PathBuf::from(path), source.to_owned()))
            .collect::<Vec<_>>();
            let domains =
                brokk_bifrost_go::package_discovery::go_discovery_domains(fixture.root(), &inputs)
                    .unwrap();
            assert_eq!(domains.len(), 2);
            let mut published_contexts = Vec::new();
            for domain in domains {
                use brokk_bifrost_analysis::analyzer::store::go_package_context::{
                    GoInputObservationOutcome, profile_digest,
                };
                let GoInputObservationOutcome::Ready(before) = concrete
                    .observe_go_context_inputs(&snapshot, analyzer.project(), &token)
                    .unwrap()
                else {
                    panic!("inputs")
                };
                let config = &analyzer.inner.analyzer_config().go;
                let env = super::super::dependency_discovery::domain_environment(
                    config,
                    analyzer.project(),
                    &domain,
                    &token,
                )
                .expect("environment");
                let discovery = super::super::dependency_discovery::discover_domain(config, analyzer.project(), &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(), &token, &domain, env, None, None).canonical.expect("discovery");
                let profile = profile_digest(&discovery);
                let context = crate::test_support::publish_go_discovery_tail_for_test(
                    &analyzer,
                    concrete,
                    analyzer.project(),
                    fixture.root(),
                    &snapshot,
                    &before,
                    profile,
                    discovery,
                    &token,
                    "inputs",
                    "publication",
                );
                published_contexts.push(context);
                let report = crate::test_support::reconcile_go_summaries_for_test(
                    concrete, &snapshot, profile, context, &token,
                )
                .unwrap();
                assert!(report.failed.is_empty(), "{:?}", report.failed);
            }
            let target = analyzer
                .declarations(&fixture.file("mod_a/a.go"))
                .into_iter()
                .find(|u| u.short_name() == "I.Run")
                .unwrap();
            if mode == 2 {
                let mut request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap()
                {
                    GoNativePointRequestOpen::Ready(request) => request,
                    _ => panic!("request"),
                };
                let (operation, context, profile) = request.reverse_operation_for_test(&target);
                concrete.conn.execute(move |conn| { assert_eq!(conn.execute("UPDATE go_package_instances SET complete=0 WHERE context_id=?1 AND tool_import_path='example.test/a' AND for_test=''", [context]).unwrap(),1); });
                let GoReverseCandidateOutcome::Ready(candidates) = operation
                    .go_reverse_candidate_sites(&target, context, false, &profile, &token)
                    .unwrap()
                else {
                    panic!("candidate inventory")
                };
                let SelectedResolutionOperationOutcome::Native(confirmed) = operation
                    .confirm_go_reverse_candidates_with_memo(
                        context,
                        candidates,
                        &token,
                        &mut SelectedResolutionContextMetrics,
                        &mut GoReverseConfirmationMemo::default(),
                        |operation, candidate, metadata| {
                            confirm_go_reverse_member_access(
                                &analyzer, operation, context, candidate, metadata, &token,
                            )
                        },
                    )
                    .unwrap()
                else {
                    panic!("confirmation")
                };
                let answer = project_confirmed_references(
                    &analyzer,
                    &target,
                    analyzer.inner.project().analysis_generation(),
                    confirmed,
                    &token,
                )
                .unwrap();
                assert!(
                    matches!(answer.completeness, EdgeCompleteness::Incomplete { .. }),
                    "mode={mode} {answer:?}"
                );
            } else {
                let answer = inverse_no_tests(&analyzer, &target);
                if mode == 1 {
                    assert!(
                        matches!(answer.completeness, EdgeCompleteness::Incomplete { .. }),
                        "mode={mode} {answer:?}"
                    );
                } else {
                    assert!(
                        matches!(answer.completeness, EdgeCompleteness::Complete),
                        "{answer:?}"
                    );
                    assert!(answer.edges.iter().any(|e| e.proof == UsageProof::Proven));
                    assert!(answer.edges.iter().any(|e| e.proof == UsageProof::Unproven));
                    use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::{
                        go_reverse_sibling_membership_reads_for_test as sibling_reads,
                        reset_go_reverse_sibling_membership_reads_for_test as reset_sibling,
                        set_go_reverse_sibling_row_limit_for_test,
                    };
                    concrete.conn.execute(|conn| {
                        let sibling_id: i64 = conn.query_row("SELECT p.context_id FROM go_package_instances p JOIN go_package_files f ON f.package_id=p.package_id WHERE f.rel_path='mod_b/b.go' AND p.provider_kind='workspace' LIMIT 1", [], |row| row.get(0)).unwrap();
                        for id in 1..=20_i64 {
                            conn.execute("INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key,provider_kind) VALUES(?1,?2,?3,'dep','',?3,?4,1,jsonb('[]'),?4,'module')", rusqlite::params![-id, sibling_id, format!("dep/{id}"), [7_u8;32]]).unwrap();
                        }
                    });
                    let guard = set_go_reverse_sibling_row_limit_for_test(5);
                    reset_sibling();
                    let limited = inverse_no_tests(&analyzer, &target);
                    assert_eq!(sibling_reads(), 1, "the bounded sibling stream must run");
                    assert!(
                        matches!(limited.completeness, EdgeCompleteness::Incomplete { .. }),
                        "{limited:?}"
                    );
                    let failure = crate::analyzer::go::native_rename::go_native_rename(
                        &analyzer,
                        fixture.project(),
                        &target,
                        "Changed",
                        &token,
                    )
                    .expect_err("bounded sibling scan must refuse rename");
                    assert_eq!(failure.kind, "incomplete_interface_method_family");
                    drop(guard);
                    assert!(matches!(
                        inverse_no_tests(&analyzer, &target).completeness,
                        EdgeCompleteness::Complete
                    ));
                    let cancelled = CancellationToken::new();
                    cancelled.cancel();
                    assert!(matches!(
                        go_selected_inverse_for(&analyzer, &target, &cancelled),
                        GoSelectedReverseOutcome::Cancelled
                    ));

                    let ledger =
                        std::sync::Arc::new(brokk_bifrost_analysis::analyzer::ReadLedger::new());
                    let _ledger_scope =
                        brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_read_ledger(
                            &analyzer, ledger,
                        );
                    let snapshots = analyzer.inner.selected_workspace_snapshots();
                    let brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome::Ready { masks, content_mounts } = analyzer.inner.selected_resolution_overlay_inputs(&snapshots, &token).unwrap() else { panic!("overlay inputs") };
                    let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
                    let services = brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(&analyzer);
                    let input = brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationInput::new(analyzer.inner.project(), analyzer.inner.workspace_id(), &snapshots, &languages, &masks).with_content_mounts(content_mounts).with_analyzer(&services).with_go_summaries_ready();
                    let brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Ready(operation) = concrete.open_selected_resolution_operation(input, &token).unwrap() else { panic!("selected operation") };
                    let base = analyzer.native_context_base_profile().unwrap();
                    let (context, profile) = operation
                        .go_contexts_for_file(&base, "mod_a/a.go")
                        .unwrap()
                        .pop()
                        .expect("target context");
                    let sibling_id = *published_contexts
                        .iter()
                        .find(|id| **id != context.context_id)
                        .expect("sibling domain");
                    reset_sibling();
                    let GoReverseCandidateOutcome::Ready(first) = operation
                        .go_reverse_candidate_sites(
                            &target,
                            context.context_id,
                            false,
                            &profile,
                            &token,
                        )
                        .unwrap()
                    else {
                        panic!("candidates")
                    };
                    assert!(first.candidate_inventory_complete);
                    assert_eq!(sibling_reads(), 1);
                    let sibling = operation
                        .bound_go_context_publications()
                        .into_iter()
                        .find(|v| v.context_id == sibling_id)
                        .expect("sibling publication bound on fresh read");
                    operation.clear_go_context_publication_for_test(sibling_id);
                    let GoReverseCandidateOutcome::Ready(second) = operation
                        .go_reverse_candidate_sites(
                            &target,
                            context.context_id,
                            false,
                            &profile,
                            &token,
                        )
                        .unwrap()
                    else {
                        panic!("memo candidates")
                    };
                    assert!(second.candidate_inventory_complete);
                    assert_eq!(
                        sibling_reads(),
                        1,
                        "second call uses the selected-read memo"
                    );
                    assert!(
                        operation.bound_go_context_publications().contains(&sibling),
                        "memo replay binds sibling publication"
                    );
                    drop(operation);
                    let revision = sibling.revision;
                    concrete.conn.execute(move |conn| { assert_eq!(conn.execute("UPDATE go_context_publications SET valid_until=?1 WHERE context_id=?2", rusqlite::params![revision, sibling_id]).unwrap(), 1); });
                    assert_eq!(concrete.go_context_head_status(&sibling, &token).unwrap(), brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextHeadStatus::Withdrawn);
                    eprintln!(
                        "sibling reads fresh=1 replay=0; row cap=5 fails closed; withdrawal detected"
                    );
                }
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: non-direct source-inventory bindings do not trigger spurious rename capture"
    )]
    fn go_reverse_source_inventory_shadowing_does_not_create_rename_capture() {
        use brokk_bifrost_resolution::operation::go::{
            GoReverseDispatchDecision, GoWorldCandidate,
        };
        for (source, direct) in [
            (
                "package p\nfunc shadow() { Changed := 1; Original := func() {}; Original(); _ = Changed }\n",
                false,
            ),
            (
                "package p\nfunc realCapture() { Changed := 1; Original(); _ = Changed }\n",
                true,
            ),
        ] {
            let fixture = InlineTestProject::with_language(Language::Go)
                .file("p.go", "package p\nfunc Original() {}\n")
                .file("p_test.go", source)
                .build();
            let analyzer = GoAnalyzer::new(fixture.project_dyn());
            persist_selected_go_sources(&analyzer);
            let target = analyzer
                .declarations(&fixture.file("p.go"))
                .into_iter()
                .find(|u| u.identifier() == "Original")
                .unwrap();
            let confirmed = confirmed_for_test(&analyzer, &target);
            let refs: Vec<_> = confirmed
                .references
                .iter()
                .filter(|r| r.locator.relative_path() == "p_test.go")
                .collect();
            if direct {
                assert!(refs.iter().any(|r| matches!(
                    r.world,
                    GoWorldCandidate::SourceInventory { .. }
                ) && r.dispatch == GoReverseDispatchDecision::Direct));
            } else {
                assert!(refs.is_empty(), "shadowed references: {}", refs.len());
            }
            let result = inverse(&analyzer, &target);
            let test_edges: Vec<_> = result
                .edges
                .iter()
                .filter(|e| e.site.file == fixture.file("p_test.go"))
                .collect();
            if direct {
                assert!(
                    test_edges
                        .iter()
                        .any(|edge| edge.proof == UsageProof::Proven),
                    "{result:?}"
                );
            } else {
                assert!(test_edges.is_empty(), "{result:?}");
                let EdgeCompleteness::Incomplete { reasons } = &result.completeness else {
                    panic!("{result:?}")
                };
                assert!(
                    reasons.iter().any(|r| matches!(
                        r,
                        EdgeIncompleteReason::InverseIndexResolutionIncomplete
                    )),
                    "{reasons:?}"
                );
                assert!(
                    reasons.iter().any(|r| matches!(
                        r,
                        EdgeIncompleteReason::InverseIndexReferenceEnumerationIncomplete
                    )),
                    "{reasons:?}"
                );
            }
            let failure = crate::analyzer::go::native_rename::go_native_rename(
                &analyzer,
                fixture.project(),
                &target,
                "Changed",
                &CancellationToken::new(),
            )
            .expect_err("incomplete or captured");
            assert_eq!(
                failure.kind,
                if direct {
                    "capture_or_rebinding"
                } else {
                    "incomplete_analysis"
                },
                "{failure:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: source inventory sites project direct bindings only"
    )]
    fn go_reverse_source_inventory_projects_only_direct_bindings() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("p.go", "package p\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\n")
            .file("p_test.go", "package p\ntype LocalAlias = T\nvar _ LocalAlias\nvar _ T\nfunc direct(t T) { t.Run() }\nfunc unknownCall() { unknown().Run() }\nfunc indirect(i I) { i.Run() }\n")
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        persist_selected_go_sources(&analyzer);
        let units = analyzer.declarations(&fixture.file("p.go"));
        let ty = units
            .iter()
            .find(|u| u.is_class() && u.identifier() == "T")
            .unwrap();
        let method = units.iter().find(|u| u.short_name() == "T.Run").unwrap();
        let types = inverse(&analyzer, ty);
        let methods = inverse(&analyzer, method);
        assert!(matches!(
            types.completeness,
            EdgeCompleteness::Incomplete { .. }
        ));
        assert!(matches!(
            methods.completeness,
            EdgeCompleteness::Incomplete { .. }
        ));
        assert!(
            types
                .edges
                .iter()
                .any(|e| e.site.file == fixture.file("p_test.go")
                    && e.site.range.start_line == 4
                    && e.proof == UsageProof::Proven),
            "{types:?}"
        );
        assert!(
            !types
                .edges
                .iter()
                .any(|e| e.site.file == fixture.file("p_test.go") && e.site.range.start_line == 3),
            "{types:?}"
        );
        assert!(
            methods
                .edges
                .iter()
                .any(|e| e.site.file == fixture.file("p_test.go")
                    && e.site.range.start_line == 5
                    && e.proof == UsageProof::Proven),
            "{methods:?}"
        );
        assert!(
            !methods
                .edges
                .iter()
                .any(|e| e.site.file == fixture.file("p_test.go")
                    && matches!(e.site.range.start_line, 6 | 7)),
            "{methods:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: dispatch proof probes share the confirmation budget and cancellation"
    )]
    fn go_reverse_dispatch_shares_proof_budget_and_cancels() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::{
            GoReverseBudgetProbe, GoReverseProofCancelTarget,
        };
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::go_reverse_dispatch_world_visits;
        let mut files = vec![
            ("q/q.go".to_owned(), "package q\ntype A struct{}\ntype B struct{}\nfunc (A) Run() {}\nfunc (B) Run() {}\nfunc calls() { A{}.Run(); B{}.Run() }\n".to_owned()),
            ("r/r.go".to_owned(), "package r\nimport q \"example.test/transitive/q\"\nvar V = 1\nfunc calls() { q.A{}.Run(); q.B{}.Run() }\n".to_owned()),
        ];
        for i in 1..=10 {
            files.push((format!("p{i}/p.go"), format!("package p{i}\n")));
            let import = if i <= 5 || i == 10 {
                "import r \"example.test/transitive/r\"\nvar _ = r.V\n"
            } else {
                ""
            };
            let declaration = if i == 10 {
                "type Runner interface { Run() }\nfunc direct(r Runner) { r.Run() }\n"
            } else {
                ""
            };
            files.push((format!("p{i}/p_test.go"), format!("package p{i}\nimport q \"example.test/transitive/q\"\n{import}var _ = q.A{{}}\n{declaration}")));
        }
        let refs: Vec<_> = files
            .iter()
            .map(|(path, source)| (path.as_str(), source.as_str()))
            .collect();
        let (fixture, analyzer) = transitive_fixture(&refs);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "p10/p_test.go", "Run");
        let baseline = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        let full = inverse(&analyzer, &target);
        assert!(
            matches!(full.completeness, EdgeCompleteness::Complete),
            "{full:?}"
        );
        let visits = go_reverse_dispatch_world_visits();
        let steps = baseline.observation().proof_enumeration_steps;
        assert_eq!(visits.0, 0);
        assert!(visits.1 > 0 && steps > 1, "{visits:?} {steps}");
        let sites = |result: &EdgeDerivationResult| {
            result
                .edges
                .iter()
                .map(|e| (e.site.file.clone(), e.site.range.start_byte, e.proof))
                .collect::<Vec<_>>()
        };
        assert!(
            full.edges
                .iter()
                .any(|e| e.site.file == fixture.file("p10/p_test.go")
                    && e.proof == UsageProof::Proven)
        );
        drop(baseline);
        let exact = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        exact.set_proof_limits(steps, 16_384, 262_144);
        let result = inverse(&analyzer, &target);
        assert!(
            matches!(result.completeness, EdgeCompleteness::Complete),
            "{result:?}"
        );
        assert_eq!(sites(&result), sites(&full));
        drop(exact);
        let cap = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        cap.set_proof_limits(steps - 1, 16_384, 262_144);
        let partial = inverse(&analyzer, &target);
        assert!(
            matches!(partial.completeness, EdgeCompleteness::Incomplete { .. }),
            "{partial:?}"
        );
        assert!(
            partial
                .edges
                .iter()
                .any(|e| e.site.file == fixture.file("p10/p_test.go")
                    && e.proof == UsageProof::Proven),
            "{partial:?}"
        );
        assert!(
            partial
                .edges
                .iter()
                .any(|e| e.proof == UsageProof::Unproven),
            "prior witnessed dispatch must survive: {partial:?}"
        );
        assert_eq!(sites(&partial), sites(&inverse(&analyzer, &target)));
        assert!(
            crate::analyzer::go::native_rename::go_native_rename(
                &analyzer,
                fixture.project(),
                &target,
                "Changed",
                &CancellationToken::new()
            )
            .is_err()
        );
        drop(cap);
        let cancel = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        cancel.set_proof_limits(steps - 1, 16_384, 262_144);
        cancel.cancel_proof_after(GoReverseProofCancelTarget::Enumeration, steps);
        let caller = CancellationToken::new();
        assert!(matches!(
            go_selected_inverse_for(&analyzer, &target, &caller),
            GoSelectedReverseOutcome::Cancelled
        ));
        assert!(!caller.is_cancelled());
        drop(cancel);
        let retry = inverse(&analyzer, &target);
        assert!(matches!(retry.completeness, EdgeCompleteness::Complete));
        assert_eq!(sites(&retry), sites(&full));
        eprintln!("combined dispatch: enumeration={steps} visits={visits:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: Go family package misses charge enumeration budget and observe cancellation"
    )]
    fn go_family_package_misses_are_bounded_and_cancellable() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::{
            GoReverseBudgetProbe, GoReverseProofCancelTarget,
        };
        let mut observed = Vec::new();
        for (interfaces, dependencies) in [(1, 2), (1, 7), (8, 0)] {
            let mut files = vec![(
                "p/p.go".to_owned(),
                "package p\ntype T struct{}\nfunc (T) Run() {}\nfunc direct(t T) { t.Run() }\n"
                    .to_owned(),
            )];
            let mut test = String::from("package p\n");
            for i in 0..dependencies {
                let path = format!("d{i}/d.go");
                files.push((path, format!("package d{i}\n")));
                test.push_str(&format!("import _ \"example.test/transitive/d{i}\"\n"));
            }
            files.push(("p/p_test.go".to_owned(), test));
            for i in 0..interfaces {
                files.push((
                    format!("q{i}/q.go"),
                    format!("package q{i}\ntype I interface {{ Run() }}\n"),
                ));
            }
            let borrowed: Vec<_> = files
                .iter()
                .map(|(p, s)| (p.as_str(), s.as_str()))
                .collect();
            let (fixture, analyzer) = transitive_fixture(&borrowed);
            activate_go_tool_context(&fixture, &analyzer);
            let target = analyzer
                .declarations(&fixture.file("p/p.go"))
                .into_iter()
                .find(|u| u.short_name() == "T.Run")
                .unwrap();
            let token = CancellationToken::new();
            let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
                GoNativePointRequestOpen::Ready(request) => request,
                _ => panic!("request"),
            };
            let baseline = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            let GoReverseCandidateOutcome::Ready(candidates) = request
                .reverse_candidates_for_test(&target, &token)
                .unwrap()
            else {
                panic!("inventory")
            };
            assert!(
                candidates.candidate_inventory_complete && !candidates.family.family_incomplete,
                "{:?}",
                candidates.family
            );
            let steps = baseline.observation().proof_enumeration_steps;
            assert!(steps > 0);
            drop(baseline);
            observed.push(steps);
            let capped = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            capped.set_proof_limits(steps - 1, 16_384, 262_144);
            let GoReverseCandidateOutcome::Ready(candidates) = request
                .reverse_candidates_for_test(&target, &token)
                .unwrap()
            else {
                panic!("capped inventory")
            };
            assert!(
                !candidates.candidate_inventory_complete && candidates.family.family_incomplete
            );
            let first = inverse(&analyzer, &target);
            let second = inverse(&analyzer, &target);
            assert!(matches!(
                first.completeness,
                EdgeCompleteness::Incomplete { .. }
            ));
            assert!(
                first
                    .edges
                    .iter()
                    .any(|edge| edge.proof == UsageProof::Proven)
            );
            assert_eq!(format!("{first:?}"), format!("{second:?}"));
            drop(capped);
            let cancel = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            cancel.cancel_proof_after(GoReverseProofCancelTarget::Enumeration, steps);
            let caller = CancellationToken::new();
            assert!(matches!(
                go_selected_inverse_for(&analyzer, &target, &caller),
                GoSelectedReverseOutcome::Cancelled
            ));
            assert!(!caller.is_cancelled());
        }
        eprintln!("package miss enumeration: {observed:?}");
        assert_eq!(
            observed[0], observed[1],
            "extra irrelevant dependency packages must not expand the smaller census scan"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: family proofs bound owner attempts and retained witnesses"
    )]
    fn go_reverse_family_proof_budget_fails_closed_and_cancels() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::{
            GoReverseBudgetProbe, GoReverseProofCancelTarget,
        };
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype T struct{}\nfunc (T) Run() {}\nfunc (T) E1() {}\nfunc (T) E2() {}\nfunc (T) E3() {}\nfunc direct(t T) { t.Run() }\n",
            ),
            (
                "p/i.go",
                "package p\ntype I interface { Run() }\ntype J interface { I }\ntype Wide interface { J; E1(); E2(); E3() }\ntype Wrong interface { Run(int) }\n",
            ),
            ("p/p_test.go", "package p\nfunc test(t T) { t.Run() }\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("p/p.go"))
            .into_iter()
            .find(|u| u.short_name() == "T.Run")
            .unwrap();
        let token = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let baseline = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        let family = request.method_family_for_test(&target, &token).unwrap();
        let observed = baseline.observation();
        assert!(
            !family.family_incomplete
                && observed.owner_proof_attempts > 0
                && observed.high_water_proof_weight > 0,
            "{observed:?} {family:?}"
        );
        let baseline_family = format!("{family:?}");
        drop(baseline);
        for (owner_limit, weight_limit, expected) in [
            (
                observed.owner_proof_attempts,
                observed.high_water_proof_weight,
                true,
            ),
            (
                observed.owner_proof_attempts - 1,
                observed.high_water_proof_weight,
                false,
            ),
            (0, observed.high_water_proof_weight, false),
            (
                observed.owner_proof_attempts,
                observed.high_water_proof_weight - 1,
                false,
            ),
            (observed.owner_proof_attempts, 0, false),
        ] {
            let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            probe.set_proof_limits(65_536, owner_limit, weight_limit);
            let family = request.method_family_for_test(&target, &token).unwrap();
            assert_eq!(
                !family.family_incomplete, expected,
                "{owner_limit} {weight_limit} {family:?}"
            );
            if expected {
                assert_eq!(format!("{family:?}"), baseline_family);
            } else {
                let repeat = request.method_family_for_test(&target, &token).unwrap();
                assert_eq!(
                    format!("{family:?}"),
                    format!("{repeat:?}"),
                    "deterministic partial family"
                );
            }
            let GoReverseCandidateOutcome::Ready(candidates) = request
                .reverse_candidates_for_test(&target, &token)
                .unwrap()
            else {
                panic!("inventory");
            };
            assert_eq!(
                candidates.candidate_inventory_complete, expected,
                "{owner_limit} {weight_limit} {:?}",
                candidates.family
            );
            let answer = inverse(&analyzer, &target);
            assert_eq!(
                matches!(answer.completeness, EdgeCompleteness::Complete),
                expected,
                "{answer:?}"
            );
            assert!(
                answer
                    .edges
                    .iter()
                    .any(|edge| edge.proof == UsageProof::Proven),
                "direct hits survive: {answer:?}"
            );
            if !expected {
                assert_eq!(
                    family.rename_refusal().unwrap().0,
                    "incomplete_interface_method_family"
                );
            }
        }
        for target_kind in [
            GoReverseProofCancelTarget::OwnerAttempt,
            GoReverseProofCancelTarget::RetainedWeight,
            GoReverseProofCancelTarget::Enumeration,
        ] {
            let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            probe.set_proof_limits(0, 0, 0);
            // Let earlier stages run until the requested boundary.
            match target_kind {
                GoReverseProofCancelTarget::Enumeration => {
                    probe.set_proof_limits(0, 65_536, 262_144)
                }
                GoReverseProofCancelTarget::OwnerAttempt => {
                    probe.set_proof_limits(65_536, observed.owner_proof_attempts - 1, 262_144)
                }
                GoReverseProofCancelTarget::RetainedWeight => {
                    probe.set_proof_limits(65_536, 65_536, 0)
                }
            }
            let boundary = if target_kind == GoReverseProofCancelTarget::OwnerAttempt {
                observed.owner_proof_attempts
            } else {
                1
            };
            probe.cancel_proof_after(target_kind, boundary);
            let caller = CancellationToken::new();
            assert!(
                matches!(
                    go_selected_inverse_for(&analyzer, &target, &caller),
                    GoSelectedReverseOutcome::Cancelled
                ),
                "{target_kind:?}"
            );
            assert!(!caller.is_cancelled());
        }
        eprintln!("family proof budget baseline: {observed:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: planning proof exhaustion refuses uncoupled method rename"
    )]
    fn go_reverse_uncoupled_rename_proof_budget_fails_closed() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::GoReverseBudgetProbe;
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype T struct{}\nfunc (T) Run() {}\nfunc call(t T) { t.Run() }\n",
            ),
            ("p/i.go", "package p\ntype Wrong interface { Run(int) }\n"),
            ("p/p_test.go", "package p\nfunc test(t T) { t.Run() }\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("p/p.go"))
            .into_iter()
            .find(|u| u.short_name() == "T.Run")
            .unwrap();
        let token = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let GoReverseCandidateOutcome::Ready(full) = request
            .reverse_candidates_for_test(&target, &token)
            .unwrap()
        else {
            panic!("candidate inventory");
        };
        assert!(
            full.candidate_inventory_complete && full.family.rename_refusal().is_none(),
            "{:?}",
            full.family
        );
        let error = crate::analyzer::go::native_rename::go_native_rename(
            &analyzer,
            fixture.project(),
            &target,
            "Changed",
            &token,
        )
        .expect_err("method selector guard");
        assert_eq!(error.kind, "capture_or_rebinding", "{error:?}");
        assert!(
            error.message.contains("cannot certify selector rebinding"),
            "{error:?}"
        );
        let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        probe.set_proof_limits(65_536, 0, 262_144);
        let GoReverseCandidateOutcome::Ready(capped) = request
            .reverse_candidates_for_test(&target, &token)
            .unwrap()
        else {
            panic!("capped inventory");
        };
        assert!(!capped.candidate_inventory_complete, "{:?}", capped.family);
        assert_eq!(
            capped.family.rename_refusal().unwrap().0,
            "incomplete_interface_method_family"
        );
        let error = crate::analyzer::go::native_rename::go_native_rename(
            &analyzer,
            fixture.project(),
            &target,
            "Changed",
            &token,
        )
        .expect_err("proof budget refusal");
        assert_eq!(
            error.kind, "incomplete_interface_method_family",
            "{error:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: Go hierarchy method satisfaction stops after first satisfying receiver"
    )]
    fn go_hierarchy_stops_after_first_satisfying_receiver() {
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
        use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
        use brokk_bifrost_resolution::operation::go::GoHierarchyDefinitionMatch;
        use brokk_bifrost_resolution::resolution::fact_resolution::go_methods::{
            go_receiver_checks_after_success_for_test as checks,
            go_witnesses_built_for_test as witnesses,
            reset_go_receiver_checks_after_success_for_test as reset_checks,
            reset_go_witnesses_built_for_test as reset_witnesses,
        };
        let (fixture, analyzer) = transitive_fixture(&[(
            "p/p.go",
            "package p\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\ntype J interface { Run(); Seal() }\ntype M struct{}\nfunc (M) Run() {}\nfunc (*M) Seal() {}\n",
        )]);
        activate_go_tool_context(&fixture, &analyzer);
        let units = analyzer.declarations(&fixture.file("p/p.go"));
        let token = CancellationToken::new();
        let mut request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        for (method, required) in [("T.Run", "I.Run"), ("M.Run", "J.Run")] {
            let target = units.iter().find(|u| u.short_name() == method).unwrap();
            let contract = units.iter().find(|u| u.short_name() == required).unwrap();
            let (operation, context, _) = request.reverse_operation_for_test(target);
            let identity = |unit: &CodeUnit| match operation
                .go_hierarchy_definition_match(unit, &token, &ResolutionSession::unbounded())
                .unwrap()
            {
                GoHierarchyDefinitionMatch::Found(id) => id,
                other => panic!("definition: {other:?}"),
            };
            let target_id = identity(target);
            let contract_id = identity(contract);
            let run = |limit| {
                let session = ResolutionSession::bounded_with_total_work(
                    ReceiverAnalysisBudget::default(),
                    limit,
                    Some(&token),
                );
                reset_checks();
                reset_witnesses();
                let result = operation
                    .visit_go_native_method_family(
                        context,
                        "go",
                        target_id,
                        &token,
                        &session,
                        |_, _| Ok(()),
                    )
                    .unwrap();
                let good = !session.is_stopped()
                    && result.implements.is_complete()
                    && result.implements.methods.contains(&contract_id);
                (good, checks(), witnesses(), result)
            };
            let (good, checks_count, witness_count, answer) = run(100_000);
            assert!(good, "{method}: {answer:?}");
            assert_eq!((checks_count, witness_count), (0, 0));
            let (mut low, mut high) = (0, 100_000);
            while low < high {
                let mid = low + (high - low) / 2;
                if run(mid).0 {
                    high = mid;
                } else {
                    low = mid + 1;
                }
            }
            let (good, checks_count, witness_count, answer) = run(high);
            assert!(good, "{method} tight={high}: {answer:?}");
            assert_eq!((checks_count, witness_count), (0, 0));
            eprintln!(
                "{method}: tight_total_work={high} checks_after_success={checks_count} witnesses={witness_count}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: failed receivers allocate no method witnesses and staging is bounded"
    )]
    fn go_reverse_solver_witness_staging_is_bounded() {
        use brokk_bifrost_resolution::resolution::fact_resolution::go_methods::{
            go_witnesses_built_for_test as witnesses, reset_go_witnesses_built_for_test as reset,
        };
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::GoReverseBudgetProbe;
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/impl.go",
                "package p\ntype Failed struct{}\ntype Good struct{}\nfunc (Failed) Run() {}\nfunc (Failed) E1() {}\nfunc (Failed) E2() {}\nfunc (Failed) E3() {}\nfunc (Failed) hidden() {}\nfunc (Good) Run() {}\nfunc (Good) E1() {}\nfunc (Good) E2() {}\nfunc (Good) E3(int) {}\nfunc (Good) hidden() {}\nfunc direct(g Good) { g.Run() }\n",
            ),
            (
                "p/i.go",
                "package p\ntype A interface { E1() }\ntype B interface { A; E2() }\ntype Root interface { B; Run(); hidden(); E3(int) }\n",
            ),
            ("p/p_test.go", "package p\nfunc test(g Good) { g.Run() }\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let units = analyzer.declarations(&fixture.file("p/impl.go"));
        let failed = units
            .iter()
            .find(|u| u.short_name() == "Failed.Run")
            .unwrap();
        let good = units.iter().find(|u| u.short_name() == "Good.Run").unwrap();
        let token = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        reset();
        let failed_family = request.method_family_for_test(failed, &token).unwrap();
        assert!(!failed_family.family_incomplete, "{failed_family:?}");
        assert_eq!(witnesses(), 0, "a late mismatch must construct no witness");
        let mut observations = Vec::new();
        let mut families = Vec::new();
        let mut constructed = Vec::new();
        for _ in 0..2 {
            let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            reset();
            let family = request.method_family_for_test(good, &token).unwrap();
            assert!(!family.family_incomplete, "{family:?}");
            constructed.push(witnesses());
            observations.push(probe.observation());
            families.push(format!("{family:?}"));
        }
        assert!(
            constructed[0] > 0,
            "satisfying receiver must build witnesses"
        );
        assert_eq!(constructed[0], constructed[1], "cold and warm proof counts");
        assert_eq!(families[0], families[1], "cold and warm families");
        assert_eq!(
            observations[0].high_water_proof_weight,
            observations[1].high_water_proof_weight
        );
        let peak = observations[0].high_water_proof_weight;
        assert!(peak > 1);
        for cap in [peak - 1, 0] {
            let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            probe.set_proof_limits(65_536, 16_384, cap);
            reset();
            let family = request.method_family_for_test(good, &token).unwrap();
            assert!(family.family_incomplete, "cap={cap} {family:?}");
            assert!(
                probe.observation().high_water_proof_weight <= cap,
                "{:?}",
                probe.observation()
            );
            let answer = inverse(&analyzer, good);
            assert!(matches!(
                answer.completeness,
                EdgeCompleteness::Incomplete { .. }
            ));
            assert!(
                answer
                    .edges
                    .iter()
                    .any(|edge| edge.proof == UsageProof::Proven),
                "{answer:?}"
            );
        }
        eprintln!("witness staging: failed=0 cold/warm={constructed:?} peak={peak}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: family and confirmation share one proof allowance"
    )]
    fn go_reverse_proof_budget_carries_between_phases() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::{
            GoReverseBudgetProbe, GoReverseProofCancelTarget,
        };
        let files = [
            (
                "q/q.go",
                "package q\ntype I interface { Run() }\ntype J interface { Other() }\ntype T struct{}\nfunc (T) Run() {}\nfunc direct(i I) { i.Run() }\nfunc directOther(j J) { j.Other() }\nfunc call(t T) { t.Run() }\n",
            ),
            ("p1/p.go", "package p1\n"),
            (
                "p1/p_test.go",
                "package p1\nimport q \"example.test/transitive/q\"\nvar _ q.I = q.T{}\n",
            ),
            ("p2/p.go", "package p2\n"),
            (
                "p2/p_test.go",
                "package p2\nimport q \"example.test/transitive/q\"\nvar _ q.I = q.T{}\n",
            ),
        ];
        let (fixture, analyzer) = transitive_fixture(&files);
        activate_go_tool_context(&fixture, &analyzer);
        let units = analyzer.declarations(&fixture.file("q/q.go"));
        let target = units.iter().find(|u| u.short_name() == "I.Run").unwrap();
        let other = units.iter().find(|u| u.short_name() == "J.Other").unwrap();
        let token = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let planning_probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        let GoReverseCandidateOutcome::Ready(candidates) =
            request.reverse_candidates_for_test(target, &token).unwrap()
        else {
            panic!("planning");
        };
        assert!(candidates.candidate_inventory_complete && !candidates.family.family_incomplete);
        let planned = candidates.proof_budget.expect("planning budget");
        let planning_rows = candidates.family.interfaces.len();
        drop(planning_probe);
        let full_probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        let baseline = inverse(&analyzer, target);
        assert!(
            matches!(baseline.completeness, EdgeCompleteness::Complete),
            "{baseline:?}"
        );
        let full = full_probe.observation();
        drop(full_probe);
        let starts = [
            planned.enumeration_steps,
            planned.owner_proof_attempts,
            planned.retained_weight,
        ];
        let totals = [
            full.proof_enumeration_steps,
            full.owner_proof_attempts,
            full.high_water_proof_weight,
        ];
        for axis in 0..3 {
            assert!(
                totals[axis] > starts[axis],
                "planning={planned:?} full={full:?}"
            );
        }
        eprintln!(
            "carried budget planning={planned:?} full={full:?} planning_rows={planning_rows}"
        );
        let sites = |result: &EdgeDerivationResult| {
            result
                .edges
                .iter()
                .map(|e| (e.site.file.clone(), e.site.range.start_byte, e.proof))
                .collect::<Vec<_>>()
        };
        for axis in 0..3 {
            let intermediate = starts[axis].max(totals[axis] - starts[axis]);
            assert!(intermediate < totals[axis]);
            for limit in [totals[axis], totals[axis] - 1, intermediate] {
                let mut limits = [65_536, 16_384, 262_144];
                limits[axis] = limit;
                let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
                probe.set_proof_limits(limits[0], limits[1], limits[2]);
                let answer = inverse(&analyzer, target);
                if limit == totals[axis] {
                    assert!(
                        matches!(answer.completeness, EdgeCompleteness::Complete),
                        "axis={axis} {answer:?}"
                    );
                    assert_eq!(sites(&answer), sites(&baseline));
                } else {
                    let EdgeCompleteness::Incomplete { reasons } = &answer.completeness else {
                        panic!("axis={axis} limit={limit}: {answer:?}");
                    };
                    assert!(
                        reasons.iter().any(|r| matches!(
                            r,
                            EdgeIncompleteReason::InverseIndexResolutionIncomplete
                        )),
                        "{reasons:?}"
                    );
                    assert!(
                        !reasons.iter().any(|r| matches!(
                            r,
                            EdgeIncompleteReason::InverseIndexReferenceEnumerationIncomplete
                        )),
                        "{reasons:?}"
                    );
                    assert!(
                        answer.edges.iter().any(|e| e.proof == UsageProof::Proven),
                        "direct target hit: {answer:?}"
                    );
                    let repeated = inverse(&analyzer, target);
                    assert_eq!(sites(&answer), sites(&repeated));
                    let mut memo = GoReverseConfirmationMemo::default();
                    let first = go_selected_inverse_for_inner(
                        &analyzer, target, true, None, &token, false, None, &mut memo,
                    )
                    .unwrap();
                    assert!(matches!(first, GoSelectedReverseOutcome::Ready(_)));
                    let second = go_selected_inverse_for_inner(
                        &analyzer, other, true, None, &token, false, None, &mut memo,
                    )
                    .unwrap();
                    let GoSelectedReverseOutcome::Ready(GoSelectedInverse {
                        references: second,
                        ..
                    }) = second
                    else {
                        panic!("fresh target: {second:?}");
                    };
                    assert!(
                        matches!(second.completeness, EdgeCompleteness::Complete),
                        "fresh allowance: {second:?}"
                    );
                }
            }
            let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            let mut limits = [65_536, 16_384, 262_144];
            limits[axis] = totals[axis] - 1;
            probe.set_proof_limits(limits[0], limits[1], limits[2]);
            let kind = [
                GoReverseProofCancelTarget::Enumeration,
                GoReverseProofCancelTarget::OwnerAttempt,
                GoReverseProofCancelTarget::RetainedWeight,
            ][axis];
            let step = if axis == 2 {
                planning_rows + 1
            } else {
                totals[axis]
            };
            probe.cancel_proof_after(kind, step);
            let caller = CancellationToken::new();
            assert!(
                matches!(
                    go_selected_inverse_for(&analyzer, target, &caller),
                    GoSelectedReverseOutcome::Cancelled
                ),
                "axis={axis} step={step}"
            );
            assert!(!caller.is_cancelled());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: world traversals remain flat as concrete implementers multiply"
    )]
    fn go_multiworld_ten_worlds_flat_traversal_across_implementers() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::{
            go_reverse_world_interfaces_reads_for_test as reads,
            reset_go_reverse_world_interfaces_reads_for_test as reset,
        };
        let mut observed = Vec::new();
        for count in [2, 6] {
            let mut q = String::from("package q\n");
            for ch in ['A', 'B', 'C', 'D', 'E', 'F'].into_iter().take(count) {
                q.push_str(&format!("type {ch} struct{{}}\nfunc ({ch}) Run() {{}}\n"));
            }
            q.push_str("func call() {\n");
            for ch in ['A', 'B', 'C', 'D', 'E', 'F'].into_iter().take(count) {
                q.push_str(&format!("{ch}{{}}.Run()\n"));
            }
            q.push_str("A{}.Run()\n}\n");
            let mut owned = vec![
                ("q/q.go".to_owned(), q),
                (
                    "iface/iface.go".to_owned(),
                    "package iface\ntype Runner interface { Run() }\n".to_owned(),
                ),
            ];
            for i in 1..=10 {
                owned.push((format!("p{i}/p.go"), format!("package p{i}\n")));
                owned.push((format!("p{i}/p_test.go"), format!("package p{i}\nimport (q \"example.test/transitive/q\"; iface \"example.test/transitive/iface\")\nvar _ iface.Runner = q.A{{}}\n{}", if i == 1 { "type Runner interface { Run() }\n" } else { "" })));
            }
            let refs = owned
                .iter()
                .map(|(a, b)| (a.as_str(), b.as_str()))
                .collect::<Vec<_>>();
            let (fixture, analyzer) = transitive_fixture(&refs);
            activate_go_tool_context(&fixture, &analyzer);
            let token = CancellationToken::new();
            let mut request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
                GoNativePointRequestOpen::Ready(request) => request,
                _ => panic!("request"),
            };
            for (path, label) in [("p1/p_test.go", "test"), ("iface/iface.go", "production")] {
                let target = target_at(&analyzer, &fixture, path, "Run");
                let (observer, _) = request.oracle_for_test(path);
                observer.reset_go_world_traversal_reads_for_test();
                reset();
                let result = inverse(&analyzer, &target);
                let traversal = request
                    .oracle_for_test(path)
                    .0
                    .go_world_traversal_reads_for_test();
                assert_eq!(reads(), 1, "{label} K={count} traversal={traversal:?}");
                assert!(
                    matches!(result.completeness, EdgeCompleteness::Complete),
                    "{label} K={count}: {result:?}"
                );
                assert_eq!(
                    result
                        .edges
                        .iter()
                        .filter(|edge| edge.site.file == fixture.file("q/q.go"))
                        .count(),
                    count + 1,
                    "{label} K={count}: {result:?}"
                );
                observed.push((label, count, traversal, reads()));
            }
        }
        eprintln!("R3 traversal counts: {observed:?}");
        assert_eq!(
            observed[0].2, observed[2].2,
            "test-only traversals: {observed:?}"
        );
        assert_eq!(
            observed[1].2, observed[3].2,
            "production traversals: {observed:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: rename must refuse uncoupled selector rebinding and preserve interface coupling priority"
    )]
    fn go_multiworld_method_rename_refuses_and_coupling_takes_priority() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\ntype U struct{}\nfunc (U) Single() {}\n",
            ),
            ("p/p_test.go", "package p\nfunc testWorld() {}\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let token = CancellationToken::new();
        let coupled = target_at(&analyzer, &fixture, "p/p.go", "Run");
        let (_, refusal) =
            go_selected_inverse_for_rename_original(&analyzer, &coupled, "Changed", &token);
        assert_eq!(
            refusal.expect("interface coupling").kind,
            "interface_method_coupling"
        );
        let single = target_at(&analyzer, &fixture, "p/p.go", "Single");
        let (_, refusal) =
            go_selected_inverse_for_rename_original(&analyzer, &single, "Changed", &token);
        assert_eq!(
            refusal.expect("unproved selector rebinding").kind,
            "capture_or_rebinding"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: missing relevant summaries remain open with zero reverse candidates"
    )]
    fn go_multiworld_missing_test_summary_with_no_candidates_stays_open() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype T struct{}\nfunc (T) Lonely() {}\n",
            ),
            ("p/p_test.go", "package p\nfunc testWorld() {}\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "p/p.go", "Lonely");
        let token = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let store = analyzer.inner.analyzer_store();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let removed = concrete.conn.execute(|conn| {
            let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute("DELETE FROM resolution_unit_summary_versions WHERE lang='go' AND summary_id IN (SELECT summary_id FROM resolution_unit_summary_members WHERE rel_path='p/p_test.go')", [])
        }).unwrap();
        assert!(removed > 0, "fixture must remove an actual test summary");
        let outcome = request
            .reverse_candidates_for_test(&target, &token)
            .unwrap();
        let GoReverseCandidateOutcome::Ready(candidates) = outcome else {
            panic!("candidate inventory")
        };
        assert!(
            candidates.candidates.is_empty(),
            "candidate fixture must remain empty: {:?}",
            candidates.candidates
        );
        assert!(
            !candidates.candidate_inventory_complete,
            "missing test summary cannot close inventory"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: no-test reverse must not execute test-world census SQL"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: test-only statement observation uses the connection for diagnostics"
    )]
    fn go_multiworld_no_tests_executes_no_test_world_census() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\nfunc call(i I) { i.Run() }\n",
            ),
            ("p/p_test.go", "package p\nfunc testWorld() {}\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("p/p.go"))
            .into_iter()
            .find(|unit| unit.short_name() == "T.Run")
            .expect("T.Run");
        let store = analyzer.inner.analyzer_store();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let conn = concrete.read_conn().unwrap();
        let statements = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured = statements.clone();
        let guard = brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
            &conn,
            std::sync::Arc::new(move |sql| captured.lock().unwrap().push(sql.to_owned())),
        );
        let answer = inverse_no_tests(&analyzer, &target);
        assert!(
            !answer.edges.is_empty(),
            "production path must run: {answer:?}"
        );
        let no_tests = statements.lock().unwrap().clone();
        let is_test_census = |sql: &str| {
            sql.contains("SELECT DISTINCT for_test FROM main.go_package_instances INDEXED BY go_package_instances_for_test") || sql.contains("SELECT package.package_id,package.tool_import_path,package.package_name,package.for_test,package.provider_kind") || sql.contains("SELECT test_package.package_id,test_package.for_test,test_package.package_name") || sql.contains("SELECT imports.importer_package_id,importer.for_test FROM main.go_package_imports") || sql.contains("FROM json_each(?2) AS p") || (sql.contains("CROSS JOIN main.source_go_types ty") && sql.contains("ty.kind=13"))
        };
        assert!(
            !no_tests.iter().any(|sql| is_test_census(sql)),
            "no-test SQL: {no_tests:?}"
        );
        statements.lock().unwrap().clear();
        let _ = inverse(&analyzer, &target);
        let with_tests = statements.lock().unwrap().clone();
        assert!(
            with_tests.iter().any(|sql| is_test_census(sql)),
            "test-world control must execute census: {with_tests:?}"
        );
        drop(guard);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: unrelated broken files must not poison free-function inventory"
    )]
    fn go_multiworld_free_function_ignores_unrelated_broken_mount() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\nfunc Work() {}\nfunc call() { Work() }\n",
            ),
            ("p/p_test.go", "package p\nfunc testWorld() {}\n"),
            ("q/q.go", "package q\nfunc broken( {\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "p/p.go", "Work");
        let result = inverse(&analyzer, &target);
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("p/p.go")
                    && edge.proof == UsageProof::Proven),
            "{result:?}"
        );
        assert!(
            matches!(result.completeness, EdgeCompleteness::Complete),
            "{result:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: method-family selected reads must stop when their own token is cancelled"
    )]
    fn go_multiworld_family_honors_independent_selected_token() {
        let (fixture, analyzer) = transitive_fixture(&[
            ("p/p.go", "package p\ntype T struct{}\nfunc (T) Run() {}\n"),
            ("p/p_test.go", "package p\nfunc testWorld() {}\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "p/p.go", "Run");
        let opening = CancellationToken::new();
        let caller = CancellationToken::new();
        let mut request = match GoNativePointRequest::open(&analyzer, None, &opening).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let GoReverseCandidateOutcome::Ready(candidates) = request
            .reverse_candidates_for_test(&target, &caller)
            .unwrap()
        else {
            panic!("candidate control")
        };
        let (operation, context_id) = request.oracle_for_test("p/p.go");
        let selected = operation.go_selected_read_cancellation_for_test();
        selected.cancel();
        let error = operation
            .go_method_family_for_test(context_id, &target, candidates.target, true, &caller)
            .expect_err("selected cancellation must stop family");
        assert!(error.is_cancelled(), "{error}");
        assert!(!caller.is_cancelled() && !opening.is_cancelled());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: selected-read cancellation must stop reverse operations with a live caller token"
    )]
    fn go_multiworld_reverse_honors_independent_selected_token() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype T struct{}\nfunc (T) Run() {}\nfunc call(t T) { t.Run() }\n",
            ),
            ("p/p_test.go", "package p\nfunc testWorld() {}\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "p/p.go", "Run");
        let selected = CancellationToken::new();
        let caller = CancellationToken::new();
        let mut request = match GoNativePointRequest::open(&analyzer, None, &selected).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        assert_eq!(
            request.reverse_cancellation_for_test(&target, &caller),
            (true, true, true)
        );
        assert!(selected.is_cancelled());
        assert!(!caller.is_cancelled());
    }

    fn confirmed_for_test(analyzer: &GoAnalyzer, target: &CodeUnit) -> GoReverseConfirmed {
        let token = CancellationToken::new();
        let mut request = match GoNativePointRequest::open(analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let (operation, context_id, profile) = request.reverse_operation_for_test(target);
        let GoReverseCandidateOutcome::Ready(candidates) = operation
            .go_reverse_candidate_sites(target, context_id, true, &profile, &token)
            .unwrap()
        else {
            panic!("candidates")
        };
        match operation
            .confirm_go_reverse_candidates_with_memo(
                context_id,
                candidates,
                &token,
                &mut SelectedResolutionContextMetrics,
                &mut GoReverseConfirmationMemo::default(),
                |operation, candidate, metadata| {
                    confirm_go_reverse_member_access(
                        analyzer, operation, context_id, candidate, metadata, &token,
                    )
                },
            )
            .unwrap()
        {
            SelectedResolutionOperationOutcome::Native(confirmed) => confirmed,
            _ => panic!("confirmation"),
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: go-only test recompilations need world-specific candidates and cannot use production summaries"
    )]
    fn go_multiworld_go_only_recompilation_has_no_fabricated_summary() {
        use brokk_bifrost_resolution::operation::go::{
            GoCandidateMode, GoReverseCandidateOutcome, GoWorldCandidate,
        };
        let (fixture, analyzer) = transitive_fixture(&[
            ("dep/dep.go", "package dep\ntype U struct{}\n"),
            ("dep/dep_test.go", "package dep\nfunc (U) Seal() {}\n"),
            (
                "dep/ext_test.go",
                "package dep_test\nimport p \"example.test/transitive/p\"\nfunc use() { p.T{}.Run() }\n",
            ),
            (
                "p/p.go",
                "package p\nimport \"example.test/transitive/dep\"\ntype T struct { dep.U }\nfunc (T) Run() {}\nfunc use(t T) { t.Run() }\nfunc Helper() {}\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "p/p.go", "Run");
        let token = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let GoReverseCandidateOutcome::Ready(candidates) = request
            .reverse_candidates_for_test(&target, &token)
            .unwrap()
        else {
            panic!("candidate inventory")
        };
        assert!(candidates.candidates.iter().any(|candidate| matches!(&candidate.world, GoWorldCandidate::Attested(key) if key.mode == GoCandidateMode::RecompiledGoOnly) && candidate.unit_key.is_none()), "{:?}", candidates.candidates);
        drop(request);
        let confirmed = confirmed_for_test(&analyzer, &target);
        assert!(confirmed.references.iter().any(|reference| matches!(&reference.world, GoWorldCandidate::Attested(key) if key.mode == GoCandidateMode::RecompiledGoOnly) && reference.answer.binding().targets().contains(&confirmed.target)), "go-only world must forward-confirm its own reference");
        let result = inverse(&analyzer, &target);
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("p/p.go")
                    && edge.site.range.start_line == 5
                    && edge.proof == UsageProof::Proven),
            "{result:?}"
        );
        let (_, refusal) =
            go_selected_inverse_for_rename_original(&analyzer, &target, "Changed", &token);
        assert!(refusal.is_some(), "go-only method rename must refuse");
        let helper = target_at(&analyzer, &fixture, "p/p.go", "Helper");
        let (outcome, _) =
            go_selected_inverse_for_rename_original(&analyzer, &helper, "Changed", &token);
        assert!(
            matches!(outcome, GoSelectedReverseOutcome::StoreError(ref message) if message.contains("recompiled go-only")),
            "{outcome:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: an unrelated broken xtest must not erase internal-world witnesses"
    )]
    fn go_multiworld_broken_external_test_keeps_internal_witness() {
        let (fixture, analyzer) = transitive_fixture(&[
            ("p/p.go", "package p\ntype I interface { Run() }\n"),
            (
                "p/p_test.go",
                "package p\ntype T struct{}\nfunc (T) Run() {}\nfunc call(i I) { i.Run() }\n",
            ),
            ("p/ext_test.go", "package p_test\nfunc broken( {\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "p/p_test.go", "Run");
        let result = inverse(&analyzer, &target);
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("p/p_test.go")
                    && edge.site.range.start_line == 4),
            "internal proof must survive: {result:?}"
        );
        assert!(
            matches!(result.completeness, EdgeCompleteness::Incomplete { .. }),
            "broken external world must stay open: {result:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: production interface proofs must be revalidated in downstream test worlds"
    )]
    fn go_multiworld_revalidates_production_methods_in_downstream_tests() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\n",
            ),
            (
                "p/p_test.go",
                "package p_test\nimport (p \"example.test/transitive/p\"; r \"example.test/transitive/r\")\nfunc testUse() { r.Invoke(p.T{}) }\n",
            ),
            (
                "r/r.go",
                "package r\nimport p \"example.test/transitive/p\"\nfunc Invoke(i p.I) { i.Run() }\n",
            ),
            (
                "d/d.go",
                "package d\nimport p \"example.test/transitive/p\"\nvar _ p.I = p.T{}\n",
            ),
            (
                "d/d_test.go",
                "package d_test\nimport p \"example.test/transitive/p\"\nfunc testUse(i p.I) { i.Run() }\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("p/p.go"))
            .into_iter()
            .find(|unit| unit.short_name() == "T.Run")
            .expect("p.T.Run");
        let token = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let family = request
            .method_family_for_test(&target, &token)
            .expect("family");
        let test_worlds = family.interfaces.iter().filter(|interface| matches!(interface.world.world, brokk_bifrost_resolution::resolution::go_external_authority::GoBuildWorld::Test { .. }) && interface.selection_witnesses.iter().any(|witness| witness.selected_method != witness.required_method)).map(|interface| interface.world).collect::<BTreeSet<_>>();
        assert!(
            test_worlds.len() >= 2,
            "p and downstream worlds need separate proofs: {family:?}"
        );
        drop(request);
        let result = inverse(&analyzer, &target);
        for path in ["r/r.go", "d/d_test.go"] {
            assert!(
                result
                    .edges
                    .iter()
                    .any(|edge| edge.site.file == fixture.file(path)),
                "{path}: {result:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: non-importing concrete implementers must be nominated in the same world"
    )]
    fn go_multiworld_interface_finds_non_importing_implementer() {
        let (fixture, analyzer) = transitive_fixture(&[
            ("p/p.go", "package p\ntype I interface { Run() }\n"),
            (
                "q/q.go",
                "package q\ntype T struct{}\nfunc (T) Run() {}\nfunc call(t T) { t.Run() }\n",
            ),
            ("q/q_test.go", "package q\nfunc testCall(t T) { t.Run() }\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "p/p.go", "Run");
        let result = inverse(&analyzer, &target);
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("q/q.go")
                    && edge.site.range.start_line == 4),
            "{result:?}"
        );
        assert!(
            !result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("q/q_test.go")
                    && edge.site.range.start_line == 2),
            "q's test world excludes p: {result:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: unexported Go interface methods retain declaring package identity"
    )]
    fn go_multiworld_unexported_methods_do_not_cross_packages() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype I interface { run() }\ntype T struct{}\nfunc (T) run() {}\n",
            ),
            (
                "q/q.go",
                "package q\ntype T struct{}\nfunc (T) run() {}\nfunc call(t T) { t.run() }\n",
            ),
            ("q/q_test.go", "package q\nfunc testWorld() {}\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("p/p.go"))
            .into_iter()
            .find(|unit| unit.short_name() == "T.run")
            .expect("p.T.run");
        let result = inverse(&analyzer, &target);
        assert!(
            !result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("q/q.go")
                    && edge.site.range.start_line == 4),
            "{result:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: unattested direct test references survive without proving interface dispatch"
    )]
    fn go_multiworld_unattested_direct_binding_survives() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file(
                "p.go",
                "package p\ntype I interface { Run() }\ntype T struct{}\nfunc (T) Run() {}\n",
            )
            .file(
                "p_test.go",
                "package p\nfunc direct(t T) { t.Run() }\nfunc indirect(i I) { i.Run() }\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        persist_selected_go_sources(&analyzer);
        let target = analyzer
            .declarations(&fixture.file("p.go"))
            .into_iter()
            .find(|unit| unit.short_name() == "T.Run")
            .expect("T.Run");
        let confirmed = confirmed_for_test(&analyzer, &target);
        assert!(confirmed.references.iter().any(|reference| {
            matches!(
                reference.world,
                brokk_bifrost_resolution::operation::go::GoWorldCandidate::SourceInventory { .. }
            ) && reference
                .answer
                .binding()
                .targets()
                .contains(&confirmed.target)
                && reference.dispatch
                    == brokk_bifrost_resolution::operation::go::GoReverseDispatchDecision::Direct
        }));
        let result = inverse(&analyzer, &target);
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("p_test.go")
                    && edge.site.range.start_line == 2
                    && edge.proof == UsageProof::Proven),
            "{result:?}"
        );
        assert!(
            !result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("p_test.go")
                    && edge.site.range.start_line == 3
                    && edge.proof == UsageProof::Proven),
            "{result:?}"
        );
        assert!(
            matches!(result.completeness, EdgeCompleteness::Incomplete { .. }),
            "{result:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: embedded interface dispatch must use its effective contract"
    )]
    fn go_multiworld_embedded_contract_does_not_leak_implementers() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype I interface { Run() }\ntype J interface { I; Extra() }\ntype T struct{}\nfunc (T) Run() {}\ntype SI struct { I }\ntype SJ struct { J }\nfunc ci(s SI) { s.Run() }\nfunc cj(s SJ) { s.Run() }\nfunc jcall(j J) { j.Run() }\nfunc concrete(t T) { t.Run() }\n",
            ),
            ("p/p_test.go", "package p\nfunc testWorld() {}\n"),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = analyzer
            .declarations(&fixture.file("p/p.go"))
            .into_iter()
            .find(|unit| unit.identifier() == "Run" && unit.short_name() == "T.Run")
            .expect("T.Run");
        let result = inverse(&analyzer, &target);
        let lines: BTreeSet<_> = result
            .edges
            .iter()
            .filter(|edge| edge.site.file == fixture.file("p/p.go"))
            .map(|edge| edge.site.range.start_line)
            .collect();
        assert!(
            lines.contains(&8),
            "SI.Run must be a dynamic I dispatch: {result:?}"
        );
        assert!(
            !lines.contains(&9) && !lines.contains(&10),
            "J dispatch requires Extra: {result:?}"
        );
        let iface = analyzer
            .declarations(&fixture.file("p/p.go"))
            .into_iter()
            .find(|unit| unit.short_name() == "I.Run")
            .expect("I.Run");
        let confirmed = confirmed_for_test(&analyzer, &iface);
        assert!(
            !confirmed.implementations.is_empty(),
            "the concrete control must be inspected"
        );
        assert!(
            confirmed
                .implementations
                .iter()
                .flat_map(|interface| &interface.selection_witnesses)
                .all(|witness| witness.selected_method != confirmed.target),
            "embedded interface method must not nominate S as a concrete implementation"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: selector confirmation memo must distinguish shadowing test worlds"
    )]
    fn go_multiworld_promoted_selector_shadow_is_confirmed_per_world() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype E struct{}\nfunc (E) Run() {}\ntype T struct { E }\nfunc prod(t T) { t.Run() }\n",
            ),
            (
                "p/p_test.go",
                "package p\nfunc (T) Run() {}\nfunc testCall(t T) { t.Run() }\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let promoted = target_at(&analyzer, &fixture, "p/p.go", "Run");
        let shadow = target_at(&analyzer, &fixture, "p/p_test.go", "Run");
        let prod = inverse(&analyzer, &promoted);
        assert!(
            prod.edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("p/p.go")
                    && edge.site.range.start_line == 5
                    && edge.proof == UsageProof::Proven),
            "{prod:?}"
        );
        assert!(
            !prod
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("p/p_test.go")
                    && edge.site.range.start_line == 3
                    && edge.proof == UsageProof::Proven),
            "{prod:?}"
        );
        let test = inverse(&analyzer, &shadow);
        assert!(
            test.edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("p/p_test.go")
                    && edge.site.range.start_line == 3
                    && edge.proof == UsageProof::Proven),
            "{test:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5074: follow-up: family check read EndpointSignature before closure"
    )]
    fn selected_go_method_family_closes_foreign_method_endpoints() {
        use brokk_bifrost_resolution::resolution::fact_resolution::go_methods::GoMethodSatisfaction;
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "api/api.go",
                "package api\ntype tokenGetter interface { ActiveToken() string }\ntype unusedConstraint interface { ~int | ~string }\n",
            ),
            (
                "api/use.go",
                "package api\nfunc Read(x tokenGetter) string { return x.ActiveToken() }\n",
            ),
            (
                "concrete/type.go",
                "package concrete\ntype Config struct{}\n",
            ),
            (
                "concrete/token.go",
                "package concrete\nfunc (*Config) ActiveToken() string { return \"\" }\n",
            ),
            (
                "client/use.go",
                "package client\nimport \"example.test/transitive/concrete\"\nfunc Read(x *concrete.Config) string { return x.ActiveToken() }\n",
            ),
        ]);
        let target = target_at(&analyzer, &fixture, "concrete/token.go", "ActiveToken");
        let cancellation = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &cancellation)
            .expect("open selected request")
        {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("fixture request must be available"),
        };
        let family = request
            .method_family_for_test(&target, &cancellation)
            .expect("close foreign endpoints before reading signatures");
        assert_eq!(family.interfaces.len(), 1, "{family:?}");
        assert_eq!(
            family.interfaces[0].outcome,
            GoMethodSatisfaction::Satisfies,
            "{family:?}"
        );
        drop(request);
        let references = inverse(&analyzer, &target);
        let mut sites = references
            .edges
            .iter()
            .map(|edge| {
                (
                    brokk_bifrost_core::path_utils::rel_path_string(&edge.site.file),
                    edge.site.range.start_line,
                    edge.usage_kind,
                )
            })
            .collect::<Vec<_>>();
        sites.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            sites,
            vec![
                ("api/use.go".to_owned(), 2, UsageHitKind::Reference),
                ("client/use.go".to_owned(), 3, UsageHitKind::Reference),
            ],
            "{references:?}"
        );
    }

    #[test]
    fn selected_go_method_family_admits_interface_only_importers_and_promoted_methods() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "iface/api.go",
                "package iface\ntype Parent interface { Required() }\ntype Embedded interface { ViaInterface() }\ntype Contract interface { Parent; Embedded; Common() }\n",
            ),
            (
                "concrete/api.go",
                "package concrete\nimport \"example.test/transitive/iface\"\ntype Delegate struct{}\nfunc (Delegate) Required() {}\ntype Concrete struct { Delegate; iface.Embedded }\nfunc (*Concrete) Common() {}\n",
            ),
            (
                "client/use.go",
                "package client\nimport \"example.test/transitive/iface\"\nfunc Call(x iface.Contract) { x.Common() }\n",
            ),
        ]);
        let target = target_at(&analyzer, &fixture, "concrete/api.go", "Common");
        let references = inverse(&analyzer, &target);
        // Imported interface dispatch retains the shared resolver's open
        // runtime boundary. A compatible concrete target is a runtime
        // candidate, without proof of a particular implementation.
        let hits = references
            .edges
            .iter()
            .filter(|edge| edge.site.file.rel_path() == "client/use.go")
            .collect::<Vec<_>>();
        assert_eq!(hits.len(), 1, "{references:?}");
        assert_eq!(
            hits[0].usage_kind,
            UsageHitKind::Reference,
            "{references:?}"
        );
    }

    #[test]
    fn selected_go_method_family_known_signature_mismatch_decides_despite_an_unknown_part() {
        let (fixture, analyzer) = transitive_fixture(&[(
            "a.go",
            r#"package example

type Contract interface { Common(); Required(struct { X int `json:"x"` }, int) }
type Concrete struct{}
func (*Concrete) Common() {}
func (*Concrete) Required(struct { X int `json:"x"` }, string) {}
"#,
        )]);
        let target = target_at(&analyzer, &fixture, "a.go", "Common");
        let cancellation = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &cancellation)
            .expect("open selected request")
        {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("fixture request must be available"),
        };
        let family = request
            .method_family_for_test(&target, &cancellation)
            .expect("compute family");
        assert!(
            family.interfaces.is_empty(),
            "a comparable mismatch disproves coupling: {family:?}"
        );
        drop(request);
        let references = inverse(&analyzer, &target);
        assert_eq!(
            references.completeness,
            EdgeCompleteness::Complete,
            "{references:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6436: a declared target must not gate when the receiver already mismatches another declared method of an unprovided embedding"
    )]
    fn selected_go_method_family_unprovided_embedded_interface_decides_a_known_mismatch() {
        let (fixture, analyzer) = transitive_fixture(&[(
            "a.go",
            r#"package example

import "net/http"

type ResponseWriter interface {
	http.ResponseWriter
	BindWith(string)
	Status() int
}

type Context struct{}
func (*Context) BindWith(string) {}
"#,
        )]);
        let target = target_at(&analyzer, &fixture, "a.go", "BindWith");
        let references = inverse(&analyzer, &target);
        assert_eq!(
            references.completeness,
            EdgeCompleteness::Complete,
            "{references:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10106: an unprovided embedded interface keeps a declared target's compatible receiver open"
    )]
    fn selected_go_method_family_unprovided_embedded_interface_keeps_a_compatible_receiver_open() {
        let (fixture, analyzer) = transitive_fixture(&[(
            "a.go",
            r#"package example

import "net/http"

type ResponseWriter interface {
	http.ResponseWriter
	BindWith(string)
	Status() int
}

type Context struct{}
func (*Context) BindWith(string) {}
func (*Context) Status() int { return 0 }
"#,
        )]);
        let target = target_at(&analyzer, &fixture, "a.go", "BindWith");
        let references = inverse(&analyzer, &target);
        assert!(
            matches!(references.completeness, EdgeCompleteness::Incomplete { .. }),
            "{references:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6436: an interface admitted only by an unprovided embedding cannot route the target and does not gate the reverse answer"
    )]
    fn selected_go_method_family_unprovided_embedding_only_interface_does_not_gate() {
        let (fixture, analyzer) = transitive_fixture(&[(
            "a.go",
            r#"package example

import "net/http"

type ResponseWriter interface {
	http.ResponseWriter
}

type Context struct{}
func (*Context) BindWith(string) {}
"#,
        )]);
        let target = target_at(&analyzer, &fixture, "a.go", "BindWith");
        let references = inverse(&analyzer, &target);
        assert_eq!(
            references.completeness,
            EdgeCompleteness::Complete,
            "{references:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5074: anonymous occurrence identities must not disprove native signature coupling"
    )]
    fn selected_go_method_family_reports_unsupported_structural_signatures() {
        use brokk_bifrost_resolution::resolution::fact_resolution::go_methods::GoMethodSatisfaction;
        for parameter in [
            "struct { X int `json:\"x\"` }",
            "struct{X   int `json:\"x\"`}",
            "struct { X int `json:\"y\"` }",
        ] {
            let source = format!(
                "package example\n\ntype Tagged interface {{ Common(); Required(struct {{ X int `json:\"x\"` }}) }}\ntype Concrete struct{{}}\nfunc (*Concrete) Common() {{}}\nfunc (*Concrete) Required({parameter}) {{}}\n"
            );
            let fixture = InlineTestProject::with_language(Language::Go)
                .file("a.go", &source)
                .build();
            let analyzer = GoAnalyzer::new(fixture.project_dyn());
            persist_selected_go_sources(&analyzer);
            let target = target_at(&analyzer, &fixture, "a.go", "Common");
            let cancellation = CancellationToken::new();
            let request = match GoNativePointRequest::open(&analyzer, None, &cancellation)
                .expect("open selected request")
            {
                GoNativePointRequestOpen::Ready(request) => request,
                _ => panic!("fixture request must be available"),
            };
            let family = request
                .method_family_for_test(&target, &cancellation)
                .expect("compute family");
            assert_eq!(family.interfaces.len(), 1, "{parameter}: {family:?}");
            assert_eq!(
                family.interfaces[0].outcome,
                GoMethodSatisfaction::Inconclusive(
                    "unsupported structural type in the required signature"
                ),
                "{parameter}: {family:?}"
            );
            drop(request);
            let references = inverse(&analyzer, &target);
            assert!(
                matches!(references.completeness, EdgeCompleteness::Incomplete { .. }),
                "{references:?}"
            );
            let refusal = crate::analyzer::go::native_rename::go_native_rename(
                &analyzer,
                fixture.project(),
                &target,
                "Changed",
                &cancellation,
            )
            .expect_err("unknown coupling refuses rename");
            assert_eq!(
                refusal.kind, "unknown_interface_method_coupling",
                "{refusal:?}"
            );
            assert!(
                refusal.message.contains("Tagged.Common")
                    && refusal.message.contains("unsupported structural type"),
                "{refusal:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6811: Go reverse search and outgoing calls read participation without a base profile"
    )]
    fn selected_go_usages_exclude_build_ignored_sibling_method() {
        use brokk_bifrost_analysis::analyzer::usages::traits::UsageAnalyzer;
        use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

        let Some((fixture, analyzer)) =
            crate::analyzer::go::build_constrained_sibling_fixture_for_test(
                "package workerprofile\n\nfunc Invoke(values []*Service) { for _, s := range values { s.Run() } }\n",
            )
        else {
            return;
        };
        let target = target_at(&analyzer, &fixture, "service_linux.go", "Run");
        // A caller-scoped query must initialize participation itself, without
        // incidental context lookups for out-of-build caller files.
        let admitted = [fixture.file("service.go")].into_iter().collect();
        let result = GoNativeUsageStrategy::new().find_usages(
            &analyzer,
            std::slice::from_ref(&target),
            &admitted,
            100,
        );
        let FuzzyResult::Success {
            hits_by_overload,
            unproven_by_overload,
            ..
        } = result
        else {
            panic!("selected method usages must be complete: {result:?}");
        };
        assert!(
            unproven_by_overload.values().all(BTreeSet::is_empty),
            "{unproven_by_overload:?}"
        );
        let hits = hits_by_overload.values().flatten().collect::<Vec<_>>();
        assert_eq!(
            hits.len(),
            1,
            "one caller of the participating method: {hits:?}"
        );
        assert_eq!(hits[0].file, fixture.file("service.go"));
        assert_eq!(hits[0].line, 3);
        assert_eq!(hits[0].enclosing.identifier(), "Invoke");
        assert_eq!(hits[0].proof, UsageProof::Proven);
    }

    #[test]
    fn selected_go_inverse_composes_package_peers_aliases_dot_imports_and_external_tests() {
        let (fixture, analyzer) = fixture();
        for (name, expected_paths) in [
            ("Widget", &[MODEL, CLIENT, NAMED, DOT, EXTERNAL][..]),
            ("Name", &[MODEL, CLIENT, NAMED, DOT][..]),
            ("Run", &[MODEL, CLIENT, NAMED, DOT][..]),
            ("NewWidget", &[MODEL, CLIENT, NAMED, DOT, EXTERNAL][..]),
        ] {
            let target = target(&analyzer, &fixture, name);
            let answer = inverse(&analyzer, &target);
            let paths = edge_paths(&answer);
            for expected in expected_paths {
                if *expected == EXTERNAL && !paths.contains(*expected) {
                    assert!(
                        matches!(
                            &answer.completeness,
                            EdgeCompleteness::Incomplete { reasons }
                                if reasons.contains(&EdgeIncompleteReason::InverseIndexResolutionIncomplete)
                        ),
                        "an unavailable external test package context must be reported as incomplete: {answer:#?}"
                    );
                    continue;
                }
                assert!(
                    paths.contains(*expected),
                    "{name} should have a confirmed edge from {expected}; answer={answer:#?}"
                );
            }
            assert!(
                answer.edges.iter().all(|edge| edge.target == target),
                "forward confirmation must publish only the exact target: {answer:#?}"
            );
            assert!(
                !answer.edges.iter().any(|edge| {
                    edge.site.file == fixture.file(CLIENT)
                        && edge.site.range.start_byte == CLIENT_SOURCE.find("NewWidget :=").unwrap()
                }),
                "the local NewWidget shadow must not bind to the package function: {answer:#?}"
            );
        }

        let private_target = target(&analyzer, &fixture, "privateHelper");
        let private_answer = inverse(&analyzer, &private_target);
        assert!(
            private_answer
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file(MODEL)),
            "an unexported Go declaration remains visible in its package: {private_answer:#?}"
        );
        assert!(
            private_answer
                .edges
                .iter()
                .all(|edge| edge.site.file == fixture.file(MODEL)),
            "an unexported Go declaration is invisible outside its package: {private_answer:#?}"
        );
    }

    #[test]
    fn selected_go_inverse_includes_internal_test_package_variants() {
        const PROVIDER: &str = "package pkg\n\nfunc New() int { return 1 }\n";
        const INTERNAL_TEST: &str = r#"package pkg

import "testing"

func TestNew(t *testing.T) { _ = New() }
"#;
        let (fixture, analyzer) =
            transitive_fixture(&[("pkg/pkg.go", PROVIDER), ("pkg/pkg_test.go", INTERNAL_TEST)]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "pkg/pkg.go", "New");
        let answer = inverse(&analyzer, &target);
        let candidates = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_candidate_paths_for_test();
        assert!(
            candidates.iter().any(|path| path == "pkg/pkg_test.go"),
            "internal Go test package must be seeded as a same-package candidate: {candidates:?}"
        );
        assert!(
            answer
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("pkg/pkg_test.go")),
            "internal test call must resolve to its package declaration: {answer:#?}"
        );
        assert_eq!(
            answer.completeness,
            EdgeCompleteness::Complete,
            "the named testing import cannot hide another workspace reference: {answer:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12904: the Go reverse readers must match the producer's conflicting_names subject"
    )]
    fn selected_go_reverse_reader_recognizes_published_name_conflict() {
        // Both files are selected, so the unit publishes two declarations of
        // `F` and its summary carries a `conflicting_names` gap. The reverse
        // reader matches that gap by subject; a subject spelled differently
        // from the producer's would silently drop the fallback.
        const FIRST: &str = "package api\n\nfunc F() {}\n";
        // Different content: identical files would share one content-addressed
        // blob and publish one declaration.
        const SECOND: &str = "package api\n\nfunc F() { _ = 0 }\n";
        const CALLER: &str =
            "package caller\n\nimport \"example.test/transitive/api\"\n\nfunc Use() { api.F() }\n";
        let (fixture, analyzer) = transitive_fixture(&[
            ("api/f1.go", FIRST),
            ("api/f2.go", SECOND),
            ("caller/caller.go", CALLER),
        ]);
        let target = target_at(&analyzer, &fixture, "api/f1.go", "F");
        brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::take_go_reverse_conflicting_names_fallbacks_for_test();
        let answer = inverse(&analyzer, &target);
        assert!(
            brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::take_go_reverse_conflicting_names_fallbacks_for_test()
                > 0,
            "the reverse reader must see the summary's conflicting_names gap for F: {answer:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5212: a standard-library import sent every qualified site to forward resolution"
    )]
    fn selected_go_reverse_excludes_source_less_standard_imports() {
        use brokk_bifrost_resolution::resolution::seam_profile::PROFILE_PATH_ENV;

        use brokk_bifrost_resolution::resolution::seam_profile::request_scope;
        use std::process::Command;

        // The standard-library providers come from host Go discovery; macOS runners
        // do not put `go` on PATH (#4953).
        if Command::new("go").arg("version").output().is_err() {
            return;
        }

        // Profiling is selected once at process start. Keep it out of the
        // library suite, which verifies that the instrument is normally off.
        if std::env::var_os(PROFILE_PATH_ENV).is_none() {
            let scratch = tempfile::tempdir().unwrap();
            let profile = scratch.path().join("seam.jsonl");
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "analyzer::go::selected_reverse::tests::selected_go_reverse_excludes_source_less_standard_imports",
                    "--nocapture",
                ])
                .env(PROFILE_PATH_ENV, &profile)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "profiled regression failed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let profile = std::fs::read_to_string(profile).unwrap();
            let request = profile
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .find(|row| row["kind"] == "request" && row["tool"] == "standard_import_reverse")
                .expect("the usage request writes its seam counters");
            assert_eq!(
                request["native_go_reverse"]["fallbacks"]["crossed_summary_unavailable"], 0,
                "standard packages cannot name the module's Client: {request:#?}"
            );
            return;
        }

        const NAMED: &str = r#"package client
import (
 "example.test/transitive/api"
 "net/http"
)
func Use(value api.Client, httpClient *http.Client) {
 _ = api.Client{}
 _ = http.Client{}
}
"#;
        const DOT: &str = r#"package dot
import api "example.test/transitive/api"
import . "net/http"
func Use(value api.Client, httpClient *Client) {}
"#;
        let (fixture, analyzer) = transitive_fixture(&[
            ("api/api.go", "package api\ntype Client struct{}\n"),
            ("client/use.go", NAMED),
            ("dot/use.go", DOT),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = target_at(&analyzer, &fixture, "api/api.go", "Client");
        let request = request_scope("standard_import_reverse");
        let answer = inverse(&analyzer, &target);
        drop(request);
        let mut sites = answer
            .edges
            .iter()
            .map(|edge| {
                assert_eq!(edge.target, target);
                (
                    rel_path_string(&edge.site.file),
                    edge.site.range.start_byte,
                    edge.site.range.end_byte,
                )
            })
            .collect::<Vec<_>>();
        sites.sort();
        assert_eq!(
            sites,
            vec![
                ("client/use.go".to_owned(), 88, 94),
                ("client/use.go".to_owned(), 132, 138),
                ("dot/use.go".to_owned(), 92, 98),
            ],
            "only api.Client sites belong to the module's declaration: {answer:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5197: a file in both a package unit and its test variant sent one demand root twice"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn selected_go_reverse_shares_forward_answers_with_test_variants() {
        use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

        use brokk_bifrost_analysis::analyzer::usages::traits::UsageAnalyzer;

        // The package test variant comes from host Go discovery; macOS runners
        // do not put `go` on PATH (#4953).
        if std::process::Command::new("go")
            .arg("version")
            .output()
            .is_err()
        {
            return;
        }
        let (fixture, analyzer) = transitive_fixture(&[
            ("lib/lib.go", "package lib\ntype Client struct{}\n"),
            (
                "pkg/use.go",
                "package pkg\nimport \"example.test/transitive/lib\"\nimport \"net/http\"\nfunc Use(value lib.Client, httpClient *http.Client) {}\n",
            ),
            ("pkg/use_test.go", "package pkg\nfunc testUse() {}\n"),
        ]);
        let context_id = activate_go_tool_context(&fixture, &analyzer);
        let store = analyzer.inner.analyzer_store();
        let variants: i64 =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                .read_conn()
                .unwrap()
                .query_row(
                    "SELECT COUNT(*) FROM go_context_source_files members
             JOIN go_package_instances package USING(package_id)
             JOIN workspace_file_versions file USING(file_version_id)
             WHERE package.context_id=?1 AND file.rel_path='pkg/use.go'",
                    [context_id],
                    |row| row.get(0),
                )
                .unwrap();
        assert_eq!(
            variants, 2,
            "the non-test file belongs to both package variants"
        );
        let target = target_at(&analyzer, &fixture, "lib/lib.go", "Client");
        let admitted = analyzer.get_analyzed_files().into_iter().collect();
        let result = GoNativeUsageStrategy::new().find_usages(
            &analyzer,
            std::slice::from_ref(&target),
            &admitted,
            100,
        );
        let hits = match result {
            FuzzyResult::Success {
                hits_by_overload,
                unproven_by_overload,
                ..
            }
            | FuzzyResult::Incomplete {
                hits_by_overload,
                unproven_by_overload,
                ..
            } => hits_by_overload
                .into_values()
                .chain(unproven_by_overload.into_values())
                .flatten()
                .collect::<Vec<_>>(),
            outcome => panic!("native Go usages must return sites: {outcome:?}"),
        };
        let mut sites = hits
            .iter()
            .map(|hit| (rel_path_string(&hit.file), hit.start_offset, hit.end_offset))
            .collect::<Vec<_>>();
        sites.sort();
        assert_eq!(sites, vec![("pkg/use.go".to_owned(), 86, 92)]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "75d62428435a: method usages repeated point confirmation for package test variants"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn selected_go_reverse_batches_unknown_members_per_package_variant() {
        use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

        use brokk_bifrost_analysis::analyzer::usages::traits::UsageAnalyzer;

        if std::process::Command::new("go")
            .arg("version")
            .output()
            .is_err()
        {
            return;
        }
        let caller = "package pkg\nfunc Use(values []Person, one Person) { _ = one.DisplayName(); for _, value := range values { _ = value.DisplayName(); _ = value.DisplayName() } }\n";
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "pkg/person.go",
                "package pkg\ntype Person struct{}\nfunc (p Person) DisplayName() string { return \"\" }\n",
            ),
            ("pkg/use.go", caller),
            ("pkg/use_test.go", "package pkg\nfunc testUse() {}\n"),
        ]);
        let context_id = activate_go_tool_context(&fixture, &analyzer);
        let variants: i64 = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.analyzer_store().as_ref(),
        )
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM go_context_source_files members
             JOIN go_package_instances package USING(package_id)
             JOIN workspace_file_versions file USING(file_version_id)
             WHERE package.context_id=?1 AND file.rel_path='pkg/use.go'",
            [context_id],
            |row| row.get(0),
        )
        .unwrap();
        assert_eq!(
            variants, 2,
            "exercise the ordinary and test package variants"
        );
        let target = target_at(&analyzer, &fixture, "pkg/person.go", "DisplayName");
        let admitted = analyzer.get_analyzed_files().into_iter().collect();
        let result = GoNativeUsageStrategy::new().find_usages(
            &analyzer,
            std::slice::from_ref(&target),
            &admitted,
            100,
        );
        assert!(
            matches!(
                &result,
                FuzzyResult::Success { .. } | FuzzyResult::Incomplete { .. }
            ),
            "native Go usages must evaluate the candidate batch: {result:?}"
        );
        assert_eq!(
            brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_confirmation_work_for_test(),
            (3, 2, 5),
            "production receiver helpers and distinct per-world forward batches"
        );

        let (single_fixture, single_analyzer) = transitive_fixture(&[
            (
                "pkg/person.go",
                "package pkg\ntype Person struct{}\nfunc (p Person) DisplayName() string { return \"\" }\n",
            ),
            ("pkg/use.go", caller),
        ]);
        activate_go_tool_context(&single_fixture, &single_analyzer);
        let single_target = target_at(
            &single_analyzer,
            &single_fixture,
            "pkg/person.go",
            "DisplayName",
        );
        let admitted = single_analyzer.get_analyzed_files().into_iter().collect();
        let result = GoNativeUsageStrategy::new().find_usages(
            &single_analyzer,
            &[single_target],
            &admitted,
            100,
        );
        assert!(
            matches!(
                result,
                FuzzyResult::Success { .. } | FuzzyResult::Incomplete { .. }
            ),
            "{result:?}"
        );
        assert_eq!(
            brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_confirmation_work_for_test(),
            (3, 1, 2),
            "a single production world retains the original sharing control"
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "46bd3b03ff7f: reverse summary skipped a cross-file name ending at package scope"
    )]
    #[test]
    fn selected_go_inverse_confirms_cross_file_package_scope_names() {
        const PROVIDER: &str = "package pkg\n\nfunc Target() {}\n";
        const CALLER: &str = "package pkg\n\nfunc use() { Target() }\n";
        let (fixture, analyzer) =
            transitive_fixture(&[("pkg/provider.go", PROVIDER), ("pkg/caller.go", CALLER)]);
        let target = target_at(&analyzer, &fixture, "pkg/provider.go", "Target");

        let answer = inverse(&analyzer, &target);

        assert!(
            answer.edges.iter().any(
                |edge| edge.site.file == fixture.file("pkg/caller.go") && edge.target == target
            ),
            "a same-package name reaches the caller file's package Scope: {answer:#?}"
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "22f2f70ef463: unresolved default imports hid their selected file-scope binder"
    )]
    #[test]
    fn selected_go_inverse_uses_default_import_binder_without_provider() {
        const APP: &str = r#"package app

import "example.test/transitive/missing"

type Widget struct { Widget int }

func use() {
	_ = Widget{Widget: 1}
	_ = missing.Widget{}
}
"#;

        let (fixture, analyzer) = transitive_fixture(&[("app/app.go", APP)]);
        let target = target_at(&analyzer, &fixture, "app/app.go", "Widget");
        brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::reset_go_reverse_qualified_imports_for_test();

        let answer = inverse(&analyzer, &target);
        let imports = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_qualified_imports_for_test();

        assert!(
            imports
                .iter()
                .any(|(_, _, import_id)| *import_id == Some(0)),
            "the unresolved default import still has a selected binder row: {imports:?}"
        );
        let type_start = APP.find("Widget{").expect("composite literal type");
        assert!(
            answer.edges.iter().any(|edge| {
                edge.site.file == fixture.file("app/app.go")
                    && edge.site.range.start_byte == type_start
            }),
            "the composite-literal type remains a reference to Widget: {answer:#?}"
        );
        let key_start = APP.find("Widget:").expect("composite key");
        assert!(
            !answer.edges.iter().any(|edge| {
                edge.site.file == fixture.file("app/app.go")
                    && edge.site.range.start_byte == key_start
            }),
            "a composite-literal key is not a name reference to the package type: {answer:#?}"
        );
        let imported_start =
            APP.find("missing.Widget").expect("qualified missing name") + "missing.".len();
        assert!(
            !answer.edges.iter().any(|edge| {
                edge.site.file == fixture.file("app/app.go")
                    && edge.site.range.start_byte == imported_start
            }),
            "an unresolved external package does not bind to the local Widget: {answer:#?}"
        );
    }

    #[test]
    fn selected_go_inverse_confirms_generic_imported_function_calls() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::CallSyntaxKind;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::call_site_syntax_for_reference;

        const LIB: &str = "package lib\n\nfunc New[T any]() *T { return new(T) }\n";
        const APP: &str = "package app\n\nimport \"example.test/transitive/lib\"\n\nfunc use() { _ = lib.New[int]() }\n";
        let (fixture, analyzer) = transitive_fixture(&[("lib/lib.go", LIB), ("app/app.go", APP)]);
        let target = target_at(&analyzer, &fixture, "lib/lib.go", "New");

        let answer = inverse(&analyzer, &target);
        let candidate_paths =
            brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_candidate_paths_for_test();
        assert!(
            candidate_paths.iter().any(|path| path == "app/app.go"),
            "the structured imported call must enter forward confirmation: {candidate_paths:?}"
        );

        let edge = answer
            .edges
            .iter()
            .find(|edge| edge.site.file == fixture.file("app/app.go") && edge.target == target)
            .expect("the generic imported call must be forward-confirmed");
        assert!(
            edge.reference_kind
                .known()
                .contains(brokk_bifrost_core::analyzer::usages::model::ReferenceKind::MethodCall),
            "generic selector calls retain their call classification: {edge:#?}"
        );
        let facts = analyzer
            .structural_fact_providers()
            .into_iter()
            .find_map(|provider| provider.structural_facts(&edge.site.file))
            .expect("imported generic call has structural facts");
        let syntax = call_site_syntax_for_reference(
            &facts,
            edge.site.range.start_byte,
            edge.site.range.end_byte,
        )
        .expect("imported generic reference maps to its call syntax");
        assert_eq!(syntax.kind, CallSyntaxKind::Method);
        assert_eq!(
            answer.completeness,
            EdgeCompleteness::Complete,
            "the fixture has a complete package inventory with no build constraints, and the generic imported function binding is exact: {answer:#?}"
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "c9cfd997855a: member point confirmation proves methods reached through imported results"
    )]
    #[test]
    fn selected_go_inverse_follows_intermediate_package_for_methods() {
        const A: &str = r#"package a

type T struct{}

func (T) Method() {}
"#;
        const B: &str = r#"package b

import "example.test/transitive/a"

func Get() a.T { return a.T{} }
"#;
        const C: &str = r#"package c

import "example.test/transitive/b"

func use() {
	x := b.Get()
	x.Method()
}
"#;

        let (fixture, analyzer) =
            transitive_fixture(&[("a/a.go", A), ("b/b.go", B), ("c/c.go", C)]);
        let target = target_at(&analyzer, &fixture, "a/a.go", "Method");
        brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::reset_go_reverse_qualified_imports_for_test();
        let answer = inverse(&analyzer, &target);
        assert_transitive_member_is_point_confirmed(
            &answer,
            &target,
            "c/c.go",
            "a method reached through b.Get",
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "c9cfd997855a: member point confirmation proves methods reached through imported types"
    )]
    #[test]
    fn selected_go_inverse_follows_intermediate_package_for_promoted_members() {
        const A: &str = r#"package a

type T struct{}

func (T) Method() {}
"#;
        const B: &str = r#"package b

import "example.test/transitive/a"

type S struct { a.T }
"#;
        const C: &str = r#"package c

import "example.test/transitive/b"

func use(s b.S) {
	s.Method()
}
"#;

        let (fixture, analyzer) =
            transitive_fixture(&[("a/a.go", A), ("b/b.go", B), ("c/c.go", C)]);
        let target = target_at(&analyzer, &fixture, "a/a.go", "Method");
        brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::reset_go_reverse_qualified_imports_for_test();
        let answer = inverse(&analyzer, &target);
        assert_transitive_member_is_point_confirmed(
            &answer,
            &target,
            "c/c.go",
            "a promoted method reached through b.S",
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "800772caaffe: a qualified Go type alias needs summary evidence for its target"
    )]
    #[test]
    fn selected_go_inverse_follows_intermediate_package_for_type_aliases() {
        const A: &str = r#"package a

type T struct { Value int }
"#;
        const B: &str = r#"package b

import "example.test/transitive/a"

type T = a.T
"#;
        const C: &str = r#"package c

import "example.test/transitive/b"

var value b.T
"#;

        let (fixture, analyzer) =
            transitive_fixture(&[("a/a.go", A), ("b/b.go", B), ("c/c.go", C)]);
        let target = target_at(&analyzer, &fixture, "a/a.go", "T");
        brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::reset_go_reverse_alias_fallbacks_for_test();
        let answer = inverse(&analyzer, &target);
        let definition_plan = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_definition_plan_for_test();
        eprintln!("selected Go alias-definition EXPLAIN QUERY PLAN: {definition_plan:#?}");
        assert!(
            definition_plan.is_empty(),
            "the alias Field unit should use its selected bridge without a lexical fallback: {definition_plan:#?}"
        );
        let candidates = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_candidate_paths_for_test();
        assert!(
            candidates.iter().any(|path| path == "c/c.go"),
            "the transitive importer C must supply the type-alias candidate: {candidates:?}"
        );
        assert!(
            edge_paths(&answer).contains("c/c.go"),
            "the b.T type alias reference must be confirmed against a.T: {answer:#?}"
        );
        assert!(
            answer
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("c/c.go") && edge.target == target)
        );
        assert_eq!(
            brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_alias_fallbacks_for_test(),
            0,
            "the live alias summaries must resolve this chain without forward fallback"
        );
        assert!(
            answer.edges.iter().all(|edge| edge.target == target),
            "publish only the selected a.T declaration: {answer:#?}"
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#23855: Go reverse summary alias traversal skipped target_declaration on alias exports"
    )]
    #[test]
    fn selected_go_inverse_matches_alias_target_declaration_without_fallback() {
        const A: &str = r#"package a

type T struct { Value int }
type Alias = T
"#;
        const B: &str = r#"package b

import "example.test/transitive/a"

type Alias = a.Alias
"#;
        const C: &str = r#"package c

import (
	"example.test/transitive/a"
	"example.test/transitive/b"
)

var direct a.Alias
var chained b.Alias
"#;

        let (fixture, analyzer) =
            transitive_fixture(&[("a/a.go", A), ("b/b.go", B), ("c/c.go", C)]);
        let target = target_at(&analyzer, &fixture, "a/a.go", "Alias");
        brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::reset_go_reverse_alias_fallbacks_for_test();
        let answer = inverse(&analyzer, &target);
        assert_eq!(
            answer.completeness,
            EdgeCompleteness::Complete,
            "{answer:#?}"
        );
        let paths = edge_paths(&answer);
        assert!(
            paths.contains("b/b.go"),
            "direct alias target reference in b.Alias must be confirmed: {answer:#?}"
        );
        assert!(
            paths.contains("c/c.go"),
            "direct and chained references to a.Alias in c must be confirmed: {answer:#?}"
        );
        assert_eq!(
            answer
                .edges
                .iter()
                .filter(|edge| edge.site.file == fixture.file("c/c.go"))
                .count(),
            2,
            "both direct a.Alias and chained b.Alias sites in c must resolve to a.Alias: {answer:#?}"
        );
        assert_eq!(
            brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_alias_fallbacks_for_test(),
            0,
            "summary confirmation must match alias target_declaration without alias fallback"
        );
        assert!(
            answer.edges.iter().all(|edge| edge.target == target),
            "publish only the selected a.Alias declaration: {answer:#?}"
        );
    }

    #[test]
    fn incomplete_go_package_inventory_never_publishes_complete_absence() {
        let (fixture, analyzer) = fixture();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("go").expect("selected Go snapshot");
        let profile = analyzer.context_profile_for_test().expect("Go profile");
        let context = analyzer
            .inner
            .analyzer_store()
            .selected_go_context(snapshot, &profile)
            .unwrap()
            .expect("selected Go package context");
        let store = analyzer.inner.analyzer_store();
        brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::mark_go_context_incomplete_for_test(brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref()), context.context_id)
            .unwrap();

        let unused = target(&analyzer, &fixture, "NeverUsed");
        let answer = inverse(&analyzer, &unused);
        assert!(
            answer.edges.is_empty(),
            "the target has no reference sites: {answer:#?}"
        );
        assert!(
            matches!(answer.completeness, EdgeCompleteness::Incomplete { .. }),
            "an incomplete Go package publication cannot authorize an empty result: {answer:#?}"
        );
    }

    #[test]
    fn selected_go_reverse_inventory_ignores_unrelated_incomplete_imports() {
        const MODEL_SOURCE: &str = "package model\ntype Widget struct{}\nfunc NeverUsed() {}\n";
        const CLIENT_SOURCE: &str = r#"package client

import (
	. "fmt"
	. "example.test/transitive/model"
)

func use() {
	_ = Widget{}
	_ = Sprintf(1)
}
"#;
        let (fixture, analyzer) = transitive_fixture(&[
            ("model/model.go", MODEL_SOURCE),
            ("client/client.go", CLIENT_SOURCE),
        ]);
        let unused = target_at(&analyzer, &fixture, "model/model.go", "NeverUsed");
        let answer = inverse(&analyzer, &unused);
        assert!(
            answer.edges.iter().all(|edge| edge.target == unused),
            "reverse results remain target-specific: {answer:#?}"
        );
        assert_eq!(
            answer.completeness,
            EdgeCompleteness::Complete,
            "an unavailable fmt provider cannot hide references to the selected workspace package: {answer:#?}"
        );

        let context_id = selected_go_context_id(&analyzer)
            .unwrap()
            .expect("selected Go package context");
        let updated = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::mark_go_import_incomplete_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.inner.analyzer_store().as_ref()),
            context_id,
            "fmt",
        )
        .unwrap();
        assert_eq!(
            updated, 1,
            "the external dot import is present in inventory"
        );
        reconcile_go_summaries(&analyzer, context_id);
        super::super::prepare_go_for_test(&analyzer);
        let answer = inverse(&analyzer, &unused);
        assert_eq!(
            answer.completeness,
            EdgeCompleteness::Complete,
            "an unavailable external dot provider cannot hide references to the selected workspace package: {answer:#?}"
        );

        let updated = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::mark_go_import_incomplete_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.inner.analyzer_store().as_ref()),
            context_id,
            "example.test/transitive/model",
        )
        .unwrap();
        assert_eq!(updated, 1, "the target dot import is present in inventory");
        reconcile_go_summaries(&analyzer, context_id);
        super::super::prepare_go_for_test(&analyzer);
        let removed = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::mark_go_unit_summary_unavailable_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.inner.analyzer_store().as_ref()),
            context_id,
            brokk_bifrost_store::analyzer::store::go_unit_summaries::go_unit_key(
                "example.test/transitive/model",
                "",
                "go",
            ),
        )
        .unwrap();
        assert_eq!(removed, 1, "the selected target summary was withdrawn");
        let answer = go_selected_inverse_for(&analyzer, &unused, &CancellationToken::new());
        assert!(
            matches!(answer, GoSelectedReverseOutcome::Unavailable(_)),
            "a withdrawn, unattempted summary must fail closed: {answer:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20283: the Go selected reverse operation was opened without the published model authority"
    )]
    fn selected_go_inverse_uses_published_models_for_model_owned_receivers() {
        let (fixture, analyzer) = go_fixture(
            "example.com/lifecycle",
            &[
                (
                    "local.go",
                    "package lifecycle\ntype Local struct{}\nfunc (Local) Close() {}\n",
                ),
                (
                    "app.go",
                    "package lifecycle\nimport \"example.com/resfs\"\nfunc Param(f *resfs.File) { f.Close() }\n",
                ),
            ],
        );
        let close = target_at(&analyzer, &fixture, "local.go", "Close");
        let inverse = |analyzer: &GoAnalyzer| match go_selected_inverse_for(
            analyzer,
            &close,
            &CancellationToken::new(),
        ) {
            GoSelectedReverseOutcome::Ready(result) => result,
            other => panic!("the selected inverse must resolve: {other:?}"),
        };
        let without_models = inverse(&analyzer);
        assert!(
            matches!(
                without_models.completeness,
                EdgeCompleteness::Incomplete { .. }
            ) && !without_models.edges.is_empty(),
            "without models the unknown receiver may reach Local.Close: {without_models:#?}"
        );
        crate::analyzer::go::resfs_model_fixture::activate_resfs_model_packs(&analyzer);
        let with_models = inverse(&analyzer);
        assert_eq!(
            with_models.completeness,
            EdgeCompleteness::Complete,
            "{with_models:#?}"
        );
        assert!(
            with_models.edges.is_empty(),
            "the model-owned receiver cannot reach Local.Close: {with_models:#?}"
        );
    }

    #[test]
    fn selected_go_strategy_uses_confirmed_inverse_sites_for_forward_usages() {
        use brokk_bifrost_analysis::analyzer::usages::traits::UsageAnalyzer;

        let (fixture, analyzer) = fixture();
        let target = target(&analyzer, &fixture, "NewWidget");
        let admitted = analyzer
            .get_analyzed_files()
            .into_iter()
            .collect::<HashSet<_>>();
        let result = GoNativeUsageStrategy::new().find_usages(
            &analyzer,
            std::slice::from_ref(&target),
            &admitted,
            100,
        );
        let (hits, incomplete) = usage_hits(result);
        let hit_paths = hits
            .iter()
            .map(|hit| rel_path_string(&hit.file))
            .collect::<HashSet<_>>();
        assert!(hit_paths.contains(CLIENT), "{hits:#?}");
        assert!(hit_paths.contains(NAMED), "{hits:#?}");
        assert!(hit_paths.contains(DOT), "{hits:#?}");
        if !hit_paths.contains(EXTERNAL) {
            assert!(
                incomplete,
                "an unavailable external test package must not produce a complete absence: {hits:#?}"
            );
        }
        assert!(!hits.iter().any(|hit| {
            hit.file == fixture.file(CLIENT)
                && hit.start_offset == CLIENT_SOURCE.find("NewWidget :=").unwrap()
        }));
    }

    #[test]
    fn selected_go_inverse_provider_is_available_through_test_support_only() {
        use brokk_bifrost_analysis::analyzer::structural::reference_edges::SelectedInverseIndexOutcome;

        use brokk_bifrost_analysis::analyzer::structural::reference_edges::SelectedInverseReferenceProvider;

        let (fixture, analyzer) = fixture();
        let target = target(&analyzer, &fixture, "NewWidget");
        let index =
            match GoNativeSelectedInverseProvider.build_selected_inverse_index(&analyzer, None) {
                SelectedInverseIndexOutcome::Ready(index) => index,
                SelectedInverseIndexOutcome::Unavailable(reason) => {
                    panic!("Go test-support inverse provider unavailable: {reason}")
                }
                SelectedInverseIndexOutcome::Stale(reason) => {
                    panic!("Go test-support inverse provider stale: {reason}")
                }
                SelectedInverseIndexOutcome::Cancelled => {
                    panic!("Go test-support inverse provider cancelled")
                }
                SelectedInverseIndexOutcome::StoreError(reason) => {
                    panic!("Go test-support inverse provider failed: {reason}")
                }
            };
        assert_eq!(
            index.generation(),
            analyzer.inner.project().analysis_generation()
        );
        let answer = index.inverse_for(&target);
        assert!(
            answer
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file(CLIENT)),
            "the lazy selected inverse index must answer from real-store rows: {answer:#?}"
        );
    }

    #[test]
    fn selected_go_reverse_reader_seeks_shared_identity_and_recursive_import_indexes() {
        let (fixture, analyzer) = fixture();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("go").expect("selected Go snapshot");
        let profile = analyzer.context_profile_for_test().expect("Go profile");
        let context = analyzer
            .inner
            .analyzer_store()
            .selected_go_context(snapshot, &profile)
            .unwrap()
            .expect("selected Go package context");
        let store = analyzer.inner.analyzer_store();
        brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::seed_go_reverse_plan_decoys_for_test(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref()),
                context.context_id,
                CLIENT,
                512,
            )
            .unwrap();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .refresh_planner_statistics()
            .unwrap();

        // The synthetic imports change the selected unit's dependencies.
        super::super::prepare_go_for_test(&analyzer);

        let target = target(&analyzer, &fixture, "NewWidget");
        let answer = inverse(&analyzer, &target);
        assert!(!answer.edges.is_empty(), "{answer:#?}");
        let plan = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_candidate_plan_for_test();
        eprintln!("selected Go reverse candidate EXPLAIN QUERY PLAN: {plan:#?}");
        assert!(
            plan.iter()
                .any(|detail| detail.contains("resolution_reference_lookup_identities_identity")),
            "candidate sites must seek the shared reference identity index: {plan:#?}"
        );
        assert!(
            plan.iter()
                .all(|detail| !detail.contains("TEMP B-TREE") && !detail.contains("AUTOMATIC")),
            "admitted plan: {plan:#?}"
        );
        assert!(
            plan.iter()
                .any(|detail| detail.contains("resolution_qualified_routes_source_lookup")),
            "qualified terminal names must seek the selected route index: {plan:#?}"
        );
        assert!(
            plan.iter()
                .any(|detail| detail.contains("resolution_paths_root_terminal")),
            "prefixed root names must seek the selected root-terminal index: {plan:#?}"
        );
        assert!(
            plan.iter().all(|detail| !detail.contains("SCAN versions")),
            "candidate discovery must avoid workspace-wide version scans: {plan:#?}"
        );
        assert!(
            plan.iter()
                .all(|detail| !detail.contains("SCAN path_members")),
            "candidate discovery must seek package files from visible packages: {plan:#?}"
        );
        let production = inverse_no_tests(&analyzer, &target);
        assert!(!production.edges.is_empty(), "{production:#?}");
        let plan = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_candidate_plan_for_test();
        assert!(
            plan.iter().any(|detail| detail.contains("RECURSIVE STEP"))
                && plan
                    .iter()
                    .any(|detail| detail.contains("idx_go_package_imports_target")),
            "legacy production plan: {plan:#?}"
        );
    }

    #[test]
    fn caller_inventory_function_value_escape() {
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationLimits, CallerInventoryCoverage,
        };
        let (fixture, analyzer) = go_fixture(
            "example.test/escape",
            &[(
                "main.go",
                concat!(
                    "package escape\n",
                    "func Target() {}\nfunc Direct() {}\n",
                    "func Invoke(f func()) { f() }\n",
                    "func Caller() { f := Target; f(); Invoke(Target); Direct() }\n",
                    "type Box struct{}\n",
                    "func (Box) Method() {}\nfunc (Box) Expression() {}\n",
                    "func Methods() { m := Box{}.Method; m(); e := Box.Expression; e(Box{}) }\n",
                ),
            )],
        );
        // A method value and a method expression escape the same way.
        for (name, expected) in [
            ("Target", CallerInventoryCoverage::Incomplete),
            ("Method", CallerInventoryCoverage::Incomplete),
            ("Expression", CallerInventoryCoverage::Incomplete),
            ("Direct", CallerInventoryCoverage::Complete),
        ] {
            let target = target_at(&analyzer, &fixture, "main.go", name);
            let result = crate::analyzer::go::native_call_relations::go_native_incoming_calls(
                &analyzer,
                &target,
                CallRelationLimits {
                    receiver_budget: Default::default(),
                    max_files: 64,
                    max_source_bytes: 1024 * 1024,
                    max_candidates: 256,
                },
                None,
            );
            assert_eq!(result.caller_inventory, expected, "{name}: {result:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: concrete incoming caller inventory remains open across interface dispatch"
    )]
    fn caller_inventory_method_reached_through_interface() {
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationLimits, CallerInventoryCoverage,
        };
        let (fixture, analyzer) = go_fixture(
            "example.test/dispatch",
            &[
                (
                    "handler/handler.go",
                    concat!(
                        "package handler\n",
                        "import \"net/http\"\n",
                        "type H struct{}\n",
                        "func (H) ServeHTTP(w http.ResponseWriter, r *http.Request) {}\n",
                        "func Register() { http.Handle(\"/\", H{}) }\n",
                    ),
                ),
                (
                    "runner/runner.go",
                    "package runner\ntype Runner interface{ Run() }\nfunc Do(r Runner) { r.Run() }\n",
                ),
                (
                    "main.go",
                    concat!(
                        "package dispatch\n",
                        "import \"example.test/dispatch/runner\"\n",
                        "type T struct{}\n",
                        "func (T) Run() {}\n",
                        "func helper() {}\n",
                        "func Main() { runner.Do(T{}); helper() }\n",
                    ),
                ),
            ],
        );
        for (path, name, expected) in [
            (
                "handler/handler.go",
                "ServeHTTP",
                CallerInventoryCoverage::Incomplete,
            ),
            ("main.go", "Run", CallerInventoryCoverage::Incomplete),
            ("main.go", "helper", CallerInventoryCoverage::Complete),
            // The interface's own declaration is named by `r.Run()`.
            ("runner/runner.go", "Run", CallerInventoryCoverage::Complete),
        ] {
            let target = target_at(&analyzer, &fixture, path, name);
            let result = crate::analyzer::go::native_call_relations::go_native_incoming_calls(
                &analyzer,
                &target,
                CallRelationLimits {
                    receiver_budget: Default::default(),
                    max_files: 64,
                    max_source_bytes: 1024 * 1024,
                    max_candidates: 256,
                },
                None,
            );
            assert_eq!(result.caller_inventory, expected, "{name}: {result:?}");
        }
    }

    #[test]
    fn caller_inventory_empty_cancelled_and_truncated() {
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationLimits, CallerInventoryCoverage,
        };
        let (fixture, analyzer) = go_fixture(
            "example.test/inventory",
            &[(
                "main.go",
                "package inventory\nfunc Unused() {}\nfunc Target() {}\nfunc Caller() { Target() }\n",
            )],
        );
        let unused = target_at(&analyzer, &fixture, "main.go", "Unused");
        let target = target_at(&analyzer, &fixture, "main.go", "Target");
        let limits = CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: 64,
            max_source_bytes: 1024 * 1024,
            max_candidates: 256,
        };
        let query = |target, limits, token| {
            crate::analyzer::go::native_call_relations::go_native_incoming_calls(
                &analyzer, target, limits, token,
            )
        };
        let empty = query(&unused, limits, None);
        assert!(empty.sites.is_empty(), "{empty:?}");
        assert_eq!(
            empty.caller_inventory,
            CallerInventoryCoverage::Complete,
            "{empty:?}"
        );
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert_eq!(
            query(&target, limits, Some(&cancelled)).caller_inventory,
            CallerInventoryCoverage::Incomplete
        );
        assert_eq!(
            query(
                &target,
                CallRelationLimits {
                    receiver_budget: Default::default(),
                    max_candidates: 0,
                    ..limits
                },
                None
            )
            .caller_inventory,
            CallerInventoryCoverage::Incomplete
        );
    }

    #[test]
    fn selected_go_native_incoming_calls_are_exactly_inverse_call_sites() {
        use brokk_bifrost_core::analyzer::query_token::QueryScope;

        use brokk_bifrost_core::analyzer::usages::model::UsageProofAuthority;

        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits;

        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationService;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::call_site_syntax_for_reference;

        let (fixture, analyzer) = fixture();
        activate_go_tool_context(&fixture, &analyzer);
        let target = target(&analyzer, &fixture, "NewWidget");
        let selected = inverse(&analyzer, &target);
        let selected_complete = selected.completeness == EdgeCompleteness::Complete;

        let mut expected = BTreeSet::new();
        for edge in &selected.edges {
            let facts = analyzer
                .structural_fact_providers()
                .into_iter()
                .find_map(|provider| provider.structural_facts(&edge.site.file))
                .expect("real Go source has structural facts");
            if let Some(syntax) = call_site_syntax_for_reference(
                &facts,
                edge.site.range.start_byte,
                edge.site.range.end_byte,
            ) {
                expected.insert((
                    edge.site.file.clone(),
                    syntax.range.start_byte,
                    syntax.range.end_byte,
                ));
            }
        }

        let limits = CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: 64,
            max_source_bytes: 4 * 1024 * 1024,
            max_candidates: 256,
        };
        let native = crate::analyzer::go::native_call_relations::go_native_incoming_calls(
            &analyzer, &target, limits, None,
        );
        assert_eq!(native.caller_inventory,
            brokk_bifrost_analysis::analyzer::usages::call_relations::CallerInventoryCoverage::Complete,
            "{native:#?}");
        // Membership proof does not weaken an exhaustive candidate inventory.
        let mut ambiguous = selected.clone();
        ambiguous.completeness = EdgeCompleteness::Complete;
        for edge in &mut ambiguous.edges {
            edge.proof = brokk_bifrost_core::analyzer::usages::model::UsageProof::Unproven;
        }
        let ambiguous = crate::analyzer::go::native_call_relations::project_incoming_calls(
            &analyzer,
            &target,
            GoSelectedInverse {
                references: ambiguous,
                callable_only_in_package: false,
            },
            limits,
            &CancellationToken::new(),
        );
        assert_eq!(ambiguous.caller_inventory, brokk_bifrost_analysis::analyzer::usages::call_relations::CallerInventoryCoverage::Complete);
        assert!(!ambiguous.sites.is_empty());
        let mut stale = selected.clone();
        stale.completeness = EdgeCompleteness::Incomplete {
            reasons: vec![EdgeIncompleteReason::InverseIndexResolutionIncomplete],
        };
        let stale = crate::analyzer::go::native_call_relations::project_incoming_calls(
            &analyzer,
            &target,
            GoSelectedInverse {
                references: stale,
                callable_only_in_package: false,
            },
            limits,
            &CancellationToken::new(),
        );
        assert_eq!(stale.caller_inventory, brokk_bifrost_analysis::analyzer::usages::call_relations::CallerInventoryCoverage::Incomplete);
        assert_eq!(native.proof_authority, UsageProofAuthority::Native);
        assert!(!native.cancelled && !native.truncated, "{native:#?}");
        assert_eq!(
            native.diagnostics.len(),
            if selected_complete { 0 } else { 2 },
            "the call projection carries the selected inverse inventory status: {native:#?}"
        );
        assert!(
            native.diagnostics.iter().all(|diagnostic| {
                diagnostic.reason_kind.as_deref() == Some("native_call_inventory_incomplete")
            }),
            "{native:#?}"
        );
        let actual = native
            .sites
            .iter()
            .map(|site| {
                (
                    site.file.clone(),
                    site.range.start_byte,
                    site.range.end_byte,
                )
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(
            actual, expected,
            "native projection must preserve exactly the confirmed call rows"
        );

        let scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let incumbent =
            CallRelationService::incoming_bounded(&analyzer, scope.token(), &target, limits, None);
        let incumbent_sites = incumbent
            .sites
            .iter()
            .map(|site| {
                (
                    site.file.clone(),
                    site.range.start_byte,
                    site.range.end_byte,
                )
            })
            .collect::<BTreeSet<_>>();
        let legacy_only = incumbent_sites
            .difference(&actual)
            .cloned()
            .collect::<BTreeSet<_>>();
        let native_only = actual
            .difference(&incumbent_sites)
            .cloned()
            .collect::<BTreeSet<_>>();
        let external_call = EXTERNAL_SOURCE
            .find("model.NewWidget()")
            .expect("external-test qualified call");
        let external_call_site = (
            fixture.file(EXTERNAL),
            external_call,
            external_call + "model.NewWidget()".len(),
        );
        assert!(
            incumbent_sites.contains(&external_call_site),
            "the incumbent recognizes the external-test package's qualified call"
        );
        assert!(
            actual.contains(&external_call_site),
            "the selected inverse projection confirms the external-test package's qualified call"
        );
        assert!(
            legacy_only.is_empty(),
            "incumbent-only calls: {legacy_only:?}"
        );
        assert!(
            native_only.is_empty(),
            "unexpected native-only calls: {native_only:?}"
        );
        assert!(
            selected_complete,
            "the live unit summaries include the external test package and confirm the same complete call-site set as the incumbent: {selected:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2771: qualified Go type-prefix candidates skipped the file import binder lookup"
    )]
    fn selected_go_inverse_reads_import_binders_for_type_prefix_candidates() {
        const LIB: &str = "package lib\ntype Widget struct{}\n";
        const APP: &str =
            "package app\nimport library \"example.test/transitive/lib\"\nvar _ library.Widget\n";
        let (fixture, analyzer) = transitive_fixture(&[("lib/lib.go", LIB), ("app/app.go", APP)]);
        let target = target_at(&analyzer, &fixture, "lib/lib.go", "Widget");
        brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::reset_go_reverse_qualified_imports_for_test();

        let answer = inverse(&analyzer, &target);
        let imports = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_qualified_imports_for_test();

        assert_eq!(
            answer.completeness,
            EdgeCompleteness::Complete,
            "{answer:#?}"
        );
        assert!(
            answer
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("app/app.go")),
            "the imported type reference is confirmed: {answer:#?}"
        );
        assert_eq!(
            imports.len(),
            1,
            "the type-prefix candidate uses one import binder: {imports:?}"
        );
        assert!(
            imports[0].2.is_some(),
            "the type-prefix path reaches its source import row: {imports:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "f389fce9693d: qualified reverse binding must select the binder named at the file Scope endpoint"
    )]
    fn selected_go_inverse_selects_the_qualified_import_by_spelling() {
        const LIB: &str = "package lib\ntype Widget struct{}\n";
        const AUX: &str = "package auxiliary\nvar Marker int\n";
        const APP: &str = "package app\nimport (\n library \"example.test/transitive/lib\"\n support \"example.test/transitive/auxiliary\"\n)\ntype Container struct { library *library.Widget }\ntype localLibrary struct { Widget int }\nvar _ = support.Marker\nfunc use() { var item *library.Widget; var library localLibrary; _ = item; _ = library.Widget }\n";
        let (fixture, analyzer) = transitive_fixture(&[
            ("lib/lib.go", LIB),
            ("auxiliary/auxiliary.go", AUX),
            ("app/app.go", APP),
        ]);
        let target = target_at(&analyzer, &fixture, "lib/lib.go", "Widget");
        brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::reset_go_reverse_qualified_imports_for_test();

        let answer = inverse(&analyzer, &target);
        let imports = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_qualified_imports_for_test();

        assert_eq!(
            answer.completeness,
            EdgeCompleteness::Complete,
            "{answer:#?}"
        );
        let qualified_widget_starts = APP
            .match_indices("library.Widget")
            .map(|(start, _)| start + "library.".len())
            .collect::<Vec<_>>();
        assert_eq!(qualified_widget_starts.len(), 3);
        for &imported_type_start in &qualified_widget_starts[..2] {
            assert!(
                answer.edges.iter().any(|edge| {
                    edge.site.file == fixture.file("app/app.go")
                        && edge.site.range.start_byte == imported_type_start
                }),
                "the import remains visible before a later local declaration: {answer:#?}"
            );
        }
        assert!(
            !answer.edges.iter().any(|edge| {
                edge.site.file == fixture.file("app/app.go")
                    && edge.site.range.start_byte == qualified_widget_starts[2]
            }),
            "a local value shadow keeps its member out of package import confirmation: {answer:#?}"
        );
        assert_eq!(
            imports.len(),
            2,
            "only qualified package type sites may select the named import: {imports:?}"
        );
        assert!(
            imports.iter().all(|import| import.2 == Some(0)),
            "the qualifier spelling selects the first source import row: {imports:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "22f2f70ef463: complete conditional-file summaries must not make Go rename incomplete"
    )]
    fn selected_go_native_rename_confirms_qualified_multifile_inventory() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/rename\n\ngo 1.22\n")
            .file("provider/api.go", "package provider\nfunc Helper() {}\n")
            .file("provider/other.go", "package provider\nfunc SamePackage() { Helper() }\n")
            .file(
                "client/one.go",
                "package client\nimport pkg \"example.test/rename/provider\"\nfunc One() { pkg.Helper() }\n",
            )
            .file(
                "client/two.go",
                "package client\nimport pkg \"example.test/rename/provider\"\nfunc Two() { pkg.Helper() }\n",
            )
            .file(
                "client/build_constrained.go",
                "//go:build bifrost_unselected\n\npackage client\n\nimport pkg \"example.test/rename/provider\"\n\nfunc Unselected() { pkg.Helper() }\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        persist_selected_go_sources(&analyzer);
        brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::reset_go_reverse_qualified_imports_for_test();
        let target = target_at(&analyzer, &fixture, "provider/api.go", "Helper");
        let (original, conflict) = go_selected_inverse_for_rename_original(
            &analyzer,
            &target,
            "Assist",
            &CancellationToken::new(),
        );
        let GoSelectedReverseOutcome::Ready(original) = original else {
            panic!("the rename inverse is answered from selected rows: {original:?}");
        };
        assert_eq!(
            original.completeness,
            EdgeCompleteness::Complete,
            "build-selection-only provider gaps keep the rename inverse complete: {original:#?}"
        );
        let qualified_imports = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_qualified_imports_for_test();
        assert_eq!(
            qualified_imports.len(),
            3,
            "each qualified fixture site reaches its source import binder: {qualified_imports:?}"
        );
        assert!(
            qualified_imports
                .iter()
                .all(|(_, _, import_id)| import_id.is_some()),
            "the stored qualifier path selects exact source import IDs: {qualified_imports:?}"
        );
        let call_files = original
            .edges
            .iter()
            .map(|edge| edge.site.file.clone())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            call_files,
            [
                "provider/other.go",
                "client/one.go",
                "client/two.go",
                "client/build_constrained.go"
            ]
            .into_iter()
            .map(|path| fixture.file(path))
            .collect::<BTreeSet<_>>(),
            "every candidate call site is confirmed: {original:#?}"
        );
        // A source-inventory context does not prove selected-build membership,
        // so the build-constrained caller still blocks the rename itself.
        let conflict = conflict.expect("an unproven build membership refuses the rename");
        assert_eq!(conflict.kind, "incomplete_analysis", "{conflict:?}");
        assert!(
            conflict.message.contains("outside the selected build")
                && conflict
                    .message
                    .contains("may reference `Helper` or bind `Assist`")
                && conflict.message.contains("client/build_constrained.go"),
            "{conflict:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "9df40beaa3e1: counterfactual Go rename publication missed a local capture"
    )]
    fn selected_go_native_rename_checks_capture_after_build_selection_gaps() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/capture\n\ngo 1.22\n")
            .file(
                "main.go",
                "package capture\nfunc Original() {}\nfunc caller() { taken := 1; Original(); _ = taken }\n",
            )
            .file(
                "build_constrained.go",
                "//go:build bifrost_unselected\n\npackage capture\n\nfunc unselectedCaller() { Original() }\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        persist_selected_go_sources(&analyzer);
        let target = target_at(&analyzer, &fixture, "main.go", "Original");
        let selected = inverse(&analyzer, &target);
        assert!(matches!(selected.completeness, EdgeCompleteness::Complete));
        let error = crate::analyzer::go::native_rename::go_native_rename(
            &analyzer,
            fixture.project(),
            &target,
            "taken",
            &CancellationToken::new(),
        )
        .expect_err("the local variable would capture the renamed call");
        assert_eq!(error.kind, "capture_or_rebinding", "{error:?}");
        assert!(
            error.message.contains("captured") && error.message.contains("taken"),
            "the saved scope rows identify the capturing local declaration: {error:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "9df40beaa3e1: counterfactual Go rename publication missed a root-name rebinding"
    )]
    fn selected_go_native_rename_detects_rebinding_of_an_existing_builtin_reference() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/rename\n\ngo 1.22\n")
            .file(
                "main.go",
                "package rename\nfunc Original() {}\nfunc useOriginal() { Original() }\nfunc useBuiltin() { _ = len([]int{1}) }\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        persist_selected_go_sources(&analyzer);
        let target = target_at(&analyzer, &fixture, "main.go", "Original");

        let error = crate::analyzer::go::native_rename::go_native_rename(
            &analyzer,
            fixture.project(),
            &target,
            "len",
            &CancellationToken::new(),
        )
        .expect_err("renaming to len would rebind the existing builtin call");
        assert_eq!(error.kind, "capture_or_rebinding", "{error:?}");
        assert!(
            error.message.contains("rebinds") && error.message.contains("len"),
            "the saved root-terminal path names the rebound builtin use: {error:?}"
        );
    }

    #[test]
    fn selected_go_signature_identity_matrix() {
        use std::fmt::Write as _;

        // Sources and expected output are inline: crate lib tests run in the
        // projected public tree, which does not carry root test fixtures.
        const SIGNATURE_GO: &str = r###"package sigid

type Item struct{}
type OtherItem struct{}
type NamedSlice []Item
type OtherNamedSlice []Item
type NamedMap map[string]Item
type OtherNamedMap map[string]Item
type Box[T any] struct{}
type Alias = Item
type ErrorAlias = error
type ErrorAlias2 = ErrorAlias

type SliceNeed interface { Take([]Item) }
type MapNeed interface { Put(map[string]Item) }
type NestedNeed interface { Deep([]map[string]Item) }
type DefinedSliceNeed interface { Named(NamedSlice) }
type DefinedMapNeed interface { NamedMap(NamedMap) }
type PointerNeed interface { Ptr(**Item) }
type GenericNeed interface { Gen(Box[string]) }
type AliasNeed interface { AliasTake([]Alias) }
type ErrorNeed interface { Err(error) }
type ErrorAliasNeed interface { AliasErr(error) }
type ErrorSliceAliasNeed interface { AliasErrSlice([]error) }
type ErrorMapAliasNeed interface { AliasErrMap(map[string]error) }

type Good struct{}
func (Good) Take([]Item) {}
func (Good) Put(map[string]Item) {}
func (Good) Deep([]map[string]Item) {}
func (Good) Named(NamedSlice) {}
func (Good) NamedMap(NamedMap) {}
func (Good) Ptr(**Item) {}
func (Good) Gen(Box[string]) {}
func (Good) AliasTake([]Alias) {}
func (Good) Err(error) {}
func (Good) AliasErr(ErrorAlias) {}
func (Good) AliasErrSlice([]ErrorAlias) {}
func (Good) AliasErrMap(map[string]ErrorAlias2) {}

type WrongElement struct{}
func (WrongElement) Take([]OtherItem) {}
func (WrongElement) Put(map[string]OtherItem) {}
func (WrongElement) Deep([]map[string]OtherItem) {}

type WrongDefined struct{}
func (WrongDefined) Named(OtherNamedSlice) {}
func (WrongDefined) NamedMap(OtherNamedMap) {}

type WrongPointer struct{}
func (WrongPointer) Ptr(*Item) {}

type WrongGeneric struct{}
func (WrongGeneric) Gen(Box[int]) {}
"###;
        const SHADOW_GO: &str = r###"package shadow

type error interface { Shadow() }
type Need interface { Err(error) }
type Candidate struct{}
func (Candidate) Err(error) {}
"###;
        const EXPECTED: &str = r###"Good.Take: example.test/transitive.SliceNeed.Take: Satisfies
WrongElement.Take:
Good.Put: example.test/transitive.MapNeed.Put: Satisfies
WrongElement.Put:
Good.Deep: example.test/transitive.NestedNeed.Deep: Satisfies
WrongElement.Deep:
Good.Named: example.test/transitive.DefinedSliceNeed.Named: Satisfies
WrongDefined.Named:
Good.NamedMap: example.test/transitive.DefinedMapNeed.NamedMap: Satisfies
WrongDefined.NamedMap:
Good.Ptr: example.test/transitive.PointerNeed.Ptr: Satisfies
WrongPointer.Ptr:
Good.Gen: example.test/transitive.GenericNeed.Gen: Inconclusive("unsupported structural type in the required signature")
WrongGeneric.Gen: example.test/transitive.GenericNeed.Gen: Inconclusive("unsupported structural type in the required signature")
Good.AliasTake: example.test/transitive.AliasNeed.AliasTake: Satisfies
Good.Err: example.test/transitive.ErrorNeed.Err: Satisfies
Good.AliasErr: example.test/transitive.ErrorAliasNeed.AliasErr: Satisfies
Good.AliasErrSlice: example.test/transitive.ErrorSliceAliasNeed.AliasErrSlice: Satisfies
Good.AliasErrMap: example.test/transitive.ErrorMapAliasNeed.AliasErrMap: Satisfies
Candidate.Err: example.test/transitive/shadow.Need.Err: Satisfies
"###;
        let (_fixture, analyzer) = transitive_fixture(&[
            ("signature.go", SIGNATURE_GO),
            ("shadow/shadow.go", SHADOW_GO),
        ]);
        let cancellation = CancellationToken::new();
        let request = match GoNativePointRequest::open(&analyzer, None, &cancellation)
            .expect("open selected Go request")
        {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("selected Go request unavailable"),
        };
        let declarations = analyzer.get_all_declarations();
        let mut output = String::new();
        for (owner, method) in [
            ("Good", "Take"),
            ("WrongElement", "Take"),
            ("Good", "Put"),
            ("WrongElement", "Put"),
            ("Good", "Deep"),
            ("WrongElement", "Deep"),
            ("Good", "Named"),
            ("WrongDefined", "Named"),
            ("Good", "NamedMap"),
            ("WrongDefined", "NamedMap"),
            ("Good", "Ptr"),
            ("WrongPointer", "Ptr"),
            ("Good", "Gen"),
            ("WrongGeneric", "Gen"),
            ("Good", "AliasTake"),
            ("Good", "Err"),
            ("Good", "AliasErr"),
            ("Good", "AliasErrSlice"),
            ("Good", "AliasErrMap"),
            ("Candidate", "Err"),
        ] {
            let suffix = format!(".{owner}.{method}");
            let target = declarations
                .iter()
                .find(|unit| unit.fq_name().to_string().ends_with(&suffix))
                .unwrap_or_else(|| panic!("missing selected method {suffix}"));
            let family = request
                .method_family_for_test(target, &cancellation)
                .expect("selected method family");
            let mut interfaces = family
                .interfaces
                .iter()
                .map(|interface| format!("{}: {:?}", interface.name, interface.outcome))
                .collect::<Vec<_>>();
            interfaces.sort_unstable();
            // An empty family renders as "Owner.Method:" with no trailing space.
            let listed = if interfaces.is_empty() {
                String::new()
            } else {
                format!(" {}", interfaces.join(", "))
            };
            writeln!(output, "{owner}.{method}:{listed}").expect("write golden line");
        }
        assert_eq!(EXPECTED, output);
    }

    const PROMOTED_TARGET: &str = "package p\ntype T struct{}\nfunc (T) Run() {}\n";
    const PROMOTED_CONTRACT: &str =
        "package i\ntype I interface { Run(); Stop() }\nfunc Call(v I) { v.Run() }\n";

    /// What a promoting type does to the coupling between `T.Run` and `I`.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Promotion {
        Coupled,
        Uncoupled,
        Open,
    }

    fn promoted_fixture(files: &[(&str, &str)]) -> (BuiltInlineTestProject, GoAnalyzer) {
        let mut all = vec![("p/p.go", PROMOTED_TARGET), ("i/i.go", PROMOTED_CONTRACT)];
        all.extend_from_slice(files);
        let (fixture, analyzer) = transitive_fixture(&all);
        activate_go_tool_context(&fixture, &analyzer);
        (fixture, analyzer)
    }

    fn unit_named(
        analyzer: &GoAnalyzer,
        fixture: &BuiltInlineTestProject,
        path: &str,
        short_name: &str,
    ) -> CodeUnit {
        analyzer
            .declarations(&fixture.file(path))
            .into_iter()
            .find(|unit| unit.short_name() == short_name)
            .unwrap_or_else(|| panic!("missing Go declaration {short_name} in {path}"))
    }

    fn promoted_candidates(
        analyzer: &GoAnalyzer,
        target: &CodeUnit,
        include_tests: bool,
    ) -> brokk_bifrost_resolution::operation::go::GoReverseCandidateSet {
        let token = CancellationToken::new();
        let mut request = match GoNativePointRequest::open(analyzer, None, &token).unwrap() {
            GoNativePointRequestOpen::Ready(request) => request,
            _ => panic!("request"),
        };
        let (operation, context_id, profile) = request.reverse_operation_for_test(target);
        let GoReverseCandidateOutcome::Ready(candidates) = operation
            .go_reverse_candidate_sites(target, context_id, include_tests, &profile, &token)
            .unwrap()
        else {
            panic!("candidate inventory")
        };
        assert!(
            !token.is_cancelled(),
            "a query never cancels its caller's token"
        );
        candidates
    }

    fn rename_refusal_kind(
        analyzer: &GoAnalyzer,
        fixture: &BuiltInlineTestProject,
        target: &CodeUnit,
    ) -> String {
        let token = CancellationToken::new();
        let error = crate::analyzer::go::native_rename::go_native_rename(
            analyzer,
            fixture.project(),
            target,
            "Changed",
            &token,
        )
        .expect_err("Go method rename is never certified");
        assert!(!token.is_cancelled());
        error.kind.to_string()
    }

    /// Check `T.Run` through usages and, for the default worlds, rename.
    #[track_caller]
    fn assert_promotion(
        scenario: &str,
        fixture: &BuiltInlineTestProject,
        analyzer: &GoAnalyzer,
        include_tests: bool,
        expected: Promotion,
    ) {
        let target = unit_named(analyzer, fixture, "p/p.go", "T.Run");
        let candidates = promoted_candidates(analyzer, &target, include_tests);
        let family = &candidates.family;
        let answer = if include_tests {
            inverse(analyzer, &target)
        } else {
            inverse_no_tests(analyzer, &target)
        };
        let dispatches = edge_paths(&answer).contains("i/i.go");
        match expected {
            Promotion::Coupled => {
                assert!(
                    family.interfaces.iter().any(|interface| {
                        interface.outcome
                            == brokk_bifrost_resolution::resolution::GoMethodSatisfaction::Satisfies
                    }),
                    "{scenario}: {family:?}"
                );
                assert!(dispatches, "{scenario}: {answer:?}");
            }
            Promotion::Uncoupled => {
                assert!(
                    !family.family_incomplete && family.interfaces.is_empty(),
                    "{scenario}: {family:?}"
                );
                assert!(!dispatches, "{scenario}: {answer:?}");
                assert_eq!(
                    answer.completeness,
                    EdgeCompleteness::Complete,
                    "{scenario}: {answer:?}"
                );
            }
            Promotion::Open => {
                assert!(
                    family
                        .rename_refusal()
                        .is_some_and(|(kind, _)| kind == "incomplete_interface_method_family"
                            || kind == "unknown_interface_method_coupling"),
                    "{scenario}: {family:?}"
                );
                assert!(
                    matches!(answer.completeness, EdgeCompleteness::Incomplete { .. }),
                    "{scenario}: {answer:?}"
                );
            }
        }
        if include_tests {
            let kind = rename_refusal_kind(analyzer, fixture, &target);
            match expected {
                Promotion::Coupled if !family.family_incomplete => {
                    assert_eq!(kind, "interface_method_coupling", "{scenario}")
                }
                Promotion::Uncoupled => assert_eq!(kind, "capture_or_rebinding", "{scenario}"),
                _ => assert_eq!(kind, family.rename_refusal().unwrap().0, "{scenario}"),
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21422: an embedding type in another package couples the promoted method to an interface"
    )]
    fn go_reverse_promoted_method_couples_through_an_embedding_type() {
        let (fixture, analyzer) = promoted_fixture(&[(
            "q/q.go",
            "package q\nimport (\"example.test/transitive/i\"; \"example.test/transitive/p\")\ntype W struct { p.T }\nfunc (W) Stop() {}\nfunc use() { i.Call(W{}) }\nfunc direct(t p.T) { t.Run() }\n",
        )]);
        assert_promotion("embedding", &fixture, &analyzer, true, Promotion::Coupled);
        let target = unit_named(&analyzer, &fixture, "p/p.go", "T.Run");
        let family = promoted_candidates(&analyzer, &target, true).family;
        assert!(!family.family_incomplete, "{family:?}");
        assert_eq!(
            rename_refusal_kind(&analyzer, &fixture, &target),
            "interface_method_coupling"
        );
        let contract = unit_named(&analyzer, &fixture, "i/i.go", "I.Run");
        let answer = inverse(&analyzer, &contract);
        assert!(
            answer
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("q/q.go")
                    && edge.site.range.start_line == 6),
            "the contract reaches direct calls of its promoted implementation: {answer:?}"
        );
    }

    #[test]
    fn go_reverse_promotion_shapes_couple_only_the_selected_method() {
        use Promotion::{Coupled, Uncoupled};
        for (scenario, body, expected) in [
            (
                "value embedding",
                "type W struct { p.T }\nfunc (W) Stop() {}\n",
                Coupled,
            ),
            (
                "pointer embedding",
                "type W struct { *p.T }\nfunc (*W) Stop() {}\n",
                Coupled,
            ),
            (
                "anonymous struct",
                "type S struct{}\nfunc (S) Stop() {}\nvar V = struct { p.T; S }{}\n",
                Coupled,
            ),
            (
                "two hops",
                "type M struct { p.T }\ntype W struct { M }\nfunc (W) Stop() {}\n",
                Coupled,
            ),
            (
                "pointer cycle",
                "type A struct { *B; p.T }\ntype B struct { *A }\nfunc (B) Stop() {}\n",
                Coupled,
            ),
            (
                "own method shadows",
                "type W struct { p.T }\nfunc (W) Run() {}\nfunc (W) Stop() {}\n",
                Uncoupled,
            ),
            (
                "equal depth is ambiguous",
                "type S struct{}\nfunc (S) Run() {}\ntype W struct { p.T; S }\nfunc (W) Stop() {}\n",
                Uncoupled,
            ),
            (
                "defined copy drops methods",
                "type Alias p.T\ntype W struct { *Alias; Extra int }\nfunc (W) Stop() {}\n",
                Uncoupled,
            ),
            (
                "function-local defined copy",
                "type S struct{}\nfunc (S) Stop() {}\nfunc encode() { type Alias p.T; _ = struct { *Alias; S; Extra int }{} }\n",
                Uncoupled,
            ),
        ] {
            let source = format!("package q\nimport \"example.test/transitive/p\"\n{body}");
            let (fixture, analyzer) = promoted_fixture(&[("q/q.go", &source)]);
            assert_promotion(scenario, &fixture, &analyzer, true, expected);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21422: a defined copy of a shadowing wrapper drops its methods and promotes the target"
    )]
    fn go_reverse_defined_copy_restores_a_shadowed_promotion() {
        let (fixture, analyzer) = promoted_fixture(&[(
            "q/q.go",
            "package q\nimport \"example.test/transitive/p\"\ntype W struct { p.T }\nfunc (W) Run() {}\nfunc (W) Stop() {}\ntype D W\nfunc (D) Stop() {}\nfunc direct(t p.T, w W) { t.Run(); w.Run() }\n",
        )]);
        assert_promotion(
            "defined copy",
            &fixture,
            &analyzer,
            true,
            Promotion::Coupled,
        );
        let promoted = unit_named(&analyzer, &fixture, "p/p.go", "T.Run");
        let shadowing = unit_named(&analyzer, &fixture, "q/q.go", "W.Run");
        let contract = unit_named(&analyzer, &fixture, "i/i.go", "I.Run");
        let implementations = confirmed_for_test(&analyzer, &contract).implementations;
        let receivers = |method: &CodeUnit| {
            let method = confirmed_for_test(&analyzer, method).target;
            implementations
                .iter()
                .flat_map(|interface| &interface.selection_witnesses)
                .filter(|witness| witness.selected_method == method)
                .map(|witness| witness.receiver.identity())
                .collect::<HashSet<_>>()
        };
        let (copy, wrapper) = (receivers(&promoted), receivers(&shadowing));
        assert!(
            copy.len() == 1 && wrapper.len() == 1 && copy.is_disjoint(&wrapper),
            "D promotes T.Run and W selects its own Run: {implementations:?}"
        );
    }

    #[test]
    fn go_reverse_promotion_separates_unexported_methods_by_package() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "q/q.go",
                "package q\ntype I interface { run() }\ntype S struct{}\nfunc (S) run() {}\nfunc Call(v I) { v.run() }\n",
            ),
            (
                "p/p.go",
                "package p\nimport \"example.test/transitive/q\"\ntype T struct{}\nfunc (T) run() {}\ntype Both interface { run(); q.I }\ntype W struct { T; q.S }\nfunc call(v Both) { v.run() }\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        for (path, name, reached, unreached) in [
            ("p/p.go", "T.run", ("p/p.go", 7), ("q/q.go", 5)),
            ("q/q.go", "S.run", ("q/q.go", 5), ("p/p.go", 7)),
        ] {
            let target = unit_named(&analyzer, &fixture, path, name);
            let answer = inverse(&analyzer, &target);
            let sites = answer
                .edges
                .iter()
                .map(|edge| (rel_path_string(&edge.site.file), edge.site.range.start_line))
                .collect::<HashSet<_>>();
            let has = |(path, line): (&str, usize)| sites.contains(&(path.to_owned(), line));
            assert!(has(reached) && !has(unreached), "{name}: {answer:?}");
        }
    }

    #[test]
    fn go_reverse_undecided_promotion_is_never_silently_absent() {
        const GENERIC: &str = "package p\ntype T[X any] struct{}\nfunc (T[X]) Run(X) {}\n";
        const GENERIC_CONTRACT: &str = "package i\ntype I interface { Run(int); Stop() }\n";
        const STOP: &str = "type S struct{}\nfunc (S) Stop() {}\n";
        for (scenario, target, contract, body) in [
            (
                "function-local alias",
                PROMOTED_TARGET,
                PROMOTED_CONTRACT,
                "func local() any { type A = p.T; type W struct { A; S }; return W{} }\n",
            ),
            (
                "generic wrapper",
                PROMOTED_TARGET,
                PROMOTED_CONTRACT,
                "type W[X any] struct { p.T; S; x X }\n",
            ),
            (
                "instantiated receiver",
                GENERIC,
                GENERIC_CONTRACT,
                "type W struct { p.T[int]; S }\n",
            ),
            (
                "standard library sibling",
                PROMOTED_TARGET,
                PROMOTED_CONTRACT,
                "type W struct { sync.Mutex; p.T; S }\n",
            ),
        ] {
            let source = format!(
                "package q\nimport (\"sync\"; \"example.test/transitive/p\")\nvar _ sync.Mutex\n{STOP}{body}"
            );
            let (fixture, analyzer) = transitive_fixture(&[
                ("p/p.go", target),
                ("i/i.go", contract),
                ("q/q.go", &source),
            ]);
            activate_go_tool_context(&fixture, &analyzer);
            let target = target_at(&analyzer, &fixture, "p/p.go", "Run");
            let family = promoted_candidates(&analyzer, &target, true).family;
            assert!(
                family.family_incomplete || !family.interfaces.is_empty(),
                "{scenario}: {family:?}"
            );
        }
    }

    #[test]
    fn go_reverse_promotion_follows_build_worlds() {
        use Promotion::{Coupled, Open, Uncoupled};
        const WRAPPER: &str = "import \"example.test/transitive/p\"\ntype W struct { p.T }\n";
        let in_package = |package: &str, stop: &str| format!("package {package}\n{WRAPPER}{stop}");
        const STOP: &str = "func (W) Stop() {}\n";
        // The contract is reachable from the test worlds of `q`.
        const CONTRACT_USE: &str = "package q\nimport \"example.test/transitive/i\"\nvar _ i.I\n";
        for (scenario, files, production, tests) in [
            (
                "wrapper in _test.go",
                vec![
                    ("q/q.go", CONTRACT_USE.to_owned()),
                    ("q/w_test.go", in_package("q", STOP)),
                ],
                Uncoupled,
                Coupled,
            ),
            (
                "Stop in _test.go",
                vec![
                    ("q/q.go", CONTRACT_USE.to_owned()),
                    ("q/w.go", in_package("q", "")),
                    ("q/w_test.go", format!("package q\n{STOP}")),
                ],
                Uncoupled,
                Coupled,
            ),
            (
                "wrapper in an external test package",
                vec![
                    ("q/q.go", CONTRACT_USE.to_owned()),
                    (
                        "q/w_test.go",
                        in_package("q_test", STOP).replace(
                            "import \"example.test/transitive/p\"",
                            "import (\"example.test/transitive/p\"; _ \"example.test/transitive/q\")",
                        ),
                    ),
                ],
                Uncoupled,
                Coupled,
            ),
            (
                "wrapper in a cgo file",
                vec![(
                    "q/w.go",
                    in_package("q", STOP).replacen("import", "import \"C\"\nimport", 1),
                )],
                Open,
                Open,
            ),
            (
                "unrelated ignored file",
                vec![
                    ("q/q.go", "package q\n".to_owned()),
                    (
                        "q/ignored.go",
                        "//go:build ignore\n\npackage main\nfunc main() {}\n".to_owned(),
                    ),
                ],
                Uncoupled,
                Uncoupled,
            ),
        ] {
            let files = files
                .iter()
                .map(|(path, source)| (*path, source.as_str()))
                .collect::<Vec<_>>();
            let (fixture, analyzer) = promoted_fixture(&files);
            assert_promotion(
                &format!("{scenario}, production"),
                &fixture,
                &analyzer,
                false,
                production,
            );
            assert_promotion(
                &format!("{scenario}, tests"),
                &fixture,
                &analyzer,
                true,
                tests,
            );
        }
    }

    #[test]
    fn go_reverse_promotion_through_an_unread_type_stays_open() {
        let (fixture, analyzer) = promoted_fixture(&[(
            "q/q.go",
            "package q\nimport (\"example.test/transitive/p\"; \"unknown.test/ext\")\ntype W struct { p.T; ext.Stopper }\n",
        )]);
        assert_promotion(
            "unresolved embedding",
            &fixture,
            &analyzer,
            true,
            Promotion::Open,
        );
    }

    #[test]
    fn go_reverse_promotion_limits_fail_closed_and_cancel() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::{
            GoReverseBudgetProbe, GoReverseProofCancelTarget,
        };
        let (fixture, analyzer) = promoted_fixture(&[(
            "q/q.go",
            "package q\nimport \"example.test/transitive/p\"\ntype V struct { p.T }\ntype W struct { p.T }\nfunc (W) Stop() {}\n",
        )]);
        let target = unit_named(&analyzer, &fixture, "p/p.go", "T.Run");
        let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        let family = promoted_candidates(&analyzer, &target, true).family;
        let observed = probe.observation();
        drop(probe);
        assert!(
            !family.family_incomplete && !family.interfaces.is_empty(),
            "{family:?}"
        );
        assert_eq!(observed.promotion_walks, 1, "{observed:?}");
        // The direct proof takes the first attempt, and the walk the rest.
        assert_eq!(observed.owner_proof_attempts, 3, "{observed:?}");
        for (axis, limits) in [
            ("enumeration", (1, 65_536, 262_144)),
            ("owner", (65_536, 1, 262_144)),
            (
                "weight",
                (65_536, 65_536, observed.high_water_proof_weight - 1),
            ),
        ] {
            let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            probe.set_proof_limits(limits.0, limits.1, limits.2);
            let family = promoted_candidates(&analyzer, &target, true).family;
            assert!(family.family_incomplete, "{axis}: {family:?}");
            assert_eq!(
                rename_refusal_kind(&analyzer, &fixture, &target),
                "incomplete_interface_method_family",
                "{axis}"
            );
        }
        // Find the smallest limit that still starts the walk, so the walk
        // has nothing left to spend.
        let (mut low, mut high) = (0, observed.proof_enumeration_steps);
        while low < high {
            let limit = low + (high - low) / 2;
            let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            probe.set_proof_limits(limit, 65_536, 262_144);
            let family = promoted_candidates(&analyzer, &target, true).family;
            assert!(family.family_incomplete, "{limit}: {family:?}");
            let stopped = probe.observation();
            if stopped.promotion_walks == 0 {
                low = limit + 1;
            } else {
                high = limit;
            }
        }
        let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
        probe.set_proof_limits(low, 65_536, 262_144);
        let family = promoted_candidates(&analyzer, &target, true).family;
        let stopped = probe.observation();
        assert!(
            low < observed.proof_enumeration_steps
                && (stopped.promotion_walks, stopped.promotion_proofs) == (1, 0)
                && family.family_incomplete,
            "{low}: {stopped:?} {family:?}"
        );
        drop(probe);
        // The world census reaches the same boundary before the walk does.
        let within_walk = (1..64).find(|&step| {
            let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            probe.cancel_proof_after(GoReverseProofCancelTarget::Enumeration, step);
            let caller = CancellationToken::new();
            let outcome = go_selected_inverse_for(&analyzer, &target, &caller);
            assert!(
                matches!(outcome, GoSelectedReverseOutcome::Cancelled),
                "{step}: {outcome:?}"
            );
            assert!(!caller.is_cancelled(), "{step}");
            let observed = probe.observation();
            observed.promotion_walks == 1 && observed.promotion_proofs == 0
        });
        assert!(within_walk.is_some(), "no boundary inside the walk");
        for (scenario, boundary, step, limits) in [
            (
                "with an owner limit",
                GoReverseProofCancelTarget::OwnerAttempt,
                2,
                (65_536, 1, 262_144),
            ),
            (
                "with a weight limit",
                GoReverseProofCancelTarget::RetainedWeight,
                1,
                (65_536, 65_536, observed.high_water_proof_weight - 1),
            ),
        ] {
            let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            probe.set_proof_limits(limits.0, limits.1, limits.2);
            probe.cancel_proof_after(boundary, step);
            let caller = CancellationToken::new();
            let outcome = go_selected_inverse_for(&analyzer, &target, &caller);
            assert!(
                matches!(outcome, GoSelectedReverseOutcome::Cancelled),
                "{scenario}: {outcome:?}"
            );
            assert!(!caller.is_cancelled(), "{scenario}");
            assert!(probe.observation().promotion_walks > 0, "{scenario}");
        }
    }

    #[test]
    fn go_reverse_promotion_counts_unproved_owners_against_the_weight_limit() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::GoReverseBudgetProbe;
        const UNPROVED: usize = 8;
        let satisfied = "Satisfied".repeat(8);
        let unproved = (0..UNPROVED)
            .map(|index| format!("type I{index} interface {{ Run(); Stop{index}() }}\n"))
            .collect::<String>();
        let contracts = format!("package i\n{unproved}type {satisfied} interface {{ Run() }}\n");
        let (fixture, analyzer) =
            transitive_fixture(&[("p/p.go", PROMOTED_TARGET), ("i/i.go", &contracts)]);
        activate_go_tool_context(&fixture, &analyzer);
        let target = unit_named(&analyzer, &fixture, "p/p.go", "T.Run");
        let observe = |weight: usize| {
            let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            probe.set_proof_limits(65_536, 65_536, weight);
            let family = promoted_candidates(&analyzer, &target, false).family;
            (family, probe.observation().high_water_proof_weight)
        };
        let (family, live) = observe(262_144);
        assert!(
            !family.family_incomplete && family.interfaces.len() == 1,
            "{family:?}"
        );
        let admitted = &family.interfaces[0];
        let admitted_weight =
            1 + admitted.name.len() + admitted.methods.len() + admitted.selection_witnesses.len();
        assert_eq!(live, UNPROVED + admitted_weight, "{family:?}");
        let (family, high_water) = observe(live);
        assert!(
            !family.family_incomplete && high_water == live,
            "{family:?}"
        );
        let (family, high_water) = observe(live - 1);
        assert!(family.family_incomplete && high_water < live, "{family:?}");
    }

    #[test]
    fn go_reverse_promotion_walks_once_for_every_interface_file() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::GoReverseBudgetProbe;
        const INTERFACES: usize = 5;
        const WRAPPERS: usize = 3;
        let observe = |signature: &str| {
            let mut files = (0..INTERFACES)
                .map(|index| {
                    (
                        format!("i/i{index}.go"),
                        format!("package i\ntype I{index} interface {{ Run({signature}); Stop{index}() }}\n"),
                    )
                })
                .collect::<Vec<_>>();
            files.push(("p/p.go".to_owned(), PROMOTED_TARGET.to_owned()));
            let wrappers = (0..WRAPPERS)
                .map(|index| format!("type W{index} struct {{ p.T }}\n"))
                .collect::<String>();
            files.push((
                "q/q.go".to_owned(),
                format!("package q\nimport \"example.test/transitive/p\"\n{wrappers}"),
            ));
            let files = files
                .iter()
                .map(|(path, source)| (path.as_str(), source.as_str()))
                .collect::<Vec<_>>();
            let (fixture, analyzer) = transitive_fixture(&files);
            activate_go_tool_context(&fixture, &analyzer);
            let target = unit_named(&analyzer, &fixture, "p/p.go", "T.Run");
            let probe = GoReverseBudgetProbe::new(262_144, 4096, 65_536);
            let family = promoted_candidates(&analyzer, &target, false).family;
            assert!(
                !family.family_incomplete && family.interfaces.is_empty(),
                "{family:?}"
            );
            probe.observation()
        };
        let compatible = observe("");
        assert_eq!(
            (compatible.promotion_walks, compatible.promotion_proofs),
            (1, WRAPPERS),
            "{compatible:?}"
        );
        let mismatched = observe("int");
        assert!(mismatched.owner_proof_attempts > 0, "{mismatched:?}");
        assert_eq!(
            (mismatched.promotion_walks, mismatched.promotion_proofs),
            (0, 0),
            "{mismatched:?}"
        );
    }

    /// Every edge as `path:line`, and the confirmation work that proved them:
    /// (member confirmations, forward batches, forward answers).
    fn test_world_sites(
        fixture: &BuiltInlineTestProject,
        analyzer: &GoAnalyzer,
        target: &CodeUnit,
    ) -> (Vec<String>, (usize, usize, usize)) {
        let result = inverse(analyzer, target);
        assert!(
            matches!(result.completeness, EdgeCompleteness::Complete),
            "{result:?}"
        );
        assert!(
            result
                .edges
                .iter()
                .all(|edge| edge.proof == UsageProof::Proven),
            "{result:?}"
        );
        let mut sites = result
            .edges
            .iter()
            .map(|edge| {
                let path = edge
                    .site
                    .file
                    .abs_path()
                    .strip_prefix(fixture.root())
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                format!("{path}:{}", edge.site.range.start_line)
            })
            .collect::<Vec<_>>();
        sites.sort_unstable();
        let work = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_confirmation_work_for_test();
        (sites, work)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22632: forward-resolving every test-world site made gin.New usages 4x slower"
    )]
    fn go_test_world_sites_use_their_own_unit_summary() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype T struct{}\nfunc (T) Run() {}\nfunc New() T { return T{} }\nfunc Default() T { return New() }\n",
            ),
            (
                "p/p_test.go",
                "package p\nfunc internal() { New() }\nfunc member(t T) { t.Run() }\n",
            ),
            (
                "p/ext_test.go",
                "package p_test\nimport \"example.test/transitive/p\"\nfunc external() { p.New() }\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);

        let new = target_at(&analyzer, &fixture, "p/p.go", "New");
        assert_eq!(
            test_world_sites(&fixture, &analyzer, &new),
            (
                ["p/ext_test.go:3", "p/p.go:5", "p/p_test.go:2"]
                    .map(str::to_owned)
                    .to_vec(),
                (0, 0, 0)
            )
        );

        // A receiver's member set can differ in the test world.
        let run = target_at(&analyzer, &fixture, "p/p.go", "Run");
        let (sites, work) = test_world_sites(&fixture, &analyzer, &run);
        assert_eq!(sites, ["p/p_test.go:3"]);
        assert_eq!(work, (0, 1, 1));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22632: test-world references to a same-named standard declaration made complete answers incomplete"
    )]
    fn go_test_world_standard_namesake_is_disproved() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\nimport \"net/http\"\ntype Handler func()\nfunc Wrap(h http.Handler) {}\n",
            ),
            (
                "p/p_test.go",
                "package p\nimport \"net/http\"\nfunc serve(h http.Handler) {}\nvar local Handler\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let handler = target_at(&analyzer, &fixture, "p/p.go", "Handler");
        // Line 4 proves the test file was searched; neither http.Handler is a hit.
        assert_eq!(
            test_world_sites(&fixture, &analyzer, &handler),
            (vec!["p/p_test.go:4".to_owned()], (0, 0, 0))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22651: a field or method selected from a value was resolved forward for a package function of the same name, which made gin.New usages slow and incomplete"
    )]
    fn go_value_selectors_never_name_a_package_function() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\nimport \"sync\"\ntype Engine struct{ Pool sync.Pool }\nfunc (*Engine) New() {}\nfunc New() *Engine { return &Engine{} }\nfunc use(e *Engine, all []*Engine) {\ne.Pool.New = nil\nNew().New()\nall[0].New()\n}\n",
            ),
            (
                "p/p_test.go",
                "package p\nfunc internal(e *Engine) {\ne.Pool.New = nil\nNew().New()\n}\n",
            ),
            (
                "p/ext_test.go",
                "package p_test\nimport \"example.test/transitive/p\"\nfunc external(e *p.Engine) {\ne.Pool.New = nil\np.New().New()\n}\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let new = unit_named(&analyzer, &fixture, "p/p.go", "New");
        assert!(new.is_function() && new.short_name() == "New", "{new:?}");
        // Each hit is the bare or package-qualified call, never the value
        // selector on the same or a neighboring line.
        assert_eq!(
            test_world_sites(&fixture, &analyzer, &new),
            (
                ["p/ext_test.go:5", "p/p.go:8", "p/p_test.go:4"]
                    .map(str::to_owned)
                    .to_vec(),
                (10, 0, 0)
            )
        );

        // The same syntax does name a method.
        let method = unit_named(&analyzer, &fixture, "p/p.go", "Engine.New");
        let result = inverse(&analyzer, &method);
        let mut lines = result
            .edges
            .iter()
            .map(|edge| (rel_path_string(&edge.site.file), edge.site.range.start_line))
            .collect::<Vec<_>>();
        lines.sort_unstable();
        assert_eq!(
            lines,
            [
                ("p/ext_test.go".to_owned(), 5),
                ("p/p.go".to_owned(), 8),
                ("p/p.go".to_owned(), 9),
                ("p/p_test.go".to_owned(), 4),
            ],
            "{result:?}"
        );
    }

    #[test]
    fn go_identifier_selectors_still_resolve_against_a_package_function() {
        // The import path does not spell the package name `lib`.
        let (fixture, analyzer) = transitive_fixture(&[
            ("go-lib/lib.go", "package lib\nfunc New() {}\n"),
            (
                "q/q.go",
                "package q\nimport \"example.test/transitive/go-lib\"\nfunc use() { lib.New() }\n",
            ),
            (
                "q/dot.go",
                "package q\nimport . \"example.test/transitive/go-lib\"\nfunc dot() { New() }\n",
            ),
            (
                "q/shadow.go",
                "package q\nimport \"example.test/transitive/go-lib\"\ntype local struct{ New func() }\nfunc shadow() {\nlib.New()\n{\nlib := local{}\nlib.New()\n}\n}\n",
            ),
            (
                "q/q_test.go",
                "package q\nimport \"example.test/transitive/go-lib\"\nfunc inTest() {\nlib.New()\n{\nlib := local{}\nlib.New()\n}\n}\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let new = target_at(&analyzer, &fixture, "go-lib/lib.go", "New");
        assert_eq!(
            test_world_sites(&fixture, &analyzer, &new),
            (
                ["q/dot.go:3", "q/q.go:3", "q/q_test.go:4", "q/shadow.go:5"]
                    .map(str::to_owned)
                    .to_vec(),
                // Only the shadowing local's `lib.New` needs forward proof.
                (3, 3, 3)
            )
        );
    }

    #[test]
    fn go_function_field_calls_do_not_name_a_package_function() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype T struct{ Fn func() }\ntype Outer struct{ T T }\nfunc Fn() {}\nfunc use(obj T, outer Outer) {\nobj.Fn()\nouter.T.Fn()\nFn()\n}\n",
            ),
            (
                "p/p_test.go",
                "package p\nfunc internal(obj T, outer Outer) {\nobj.Fn()\nouter.T.Fn()\nFn()\n}\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let function = target_at(&analyzer, &fixture, "p/p.go", "Fn");
        assert!(function.is_function(), "{function:?}");
        assert_eq!(
            test_world_sites(&fixture, &analyzer, &function),
            (
                ["p/p.go:8", "p/p_test.go:5"].map(str::to_owned).to_vec(),
                // `obj.Fn` resolves forward; `outer.T.Fn` is closed by syntax.
                (6, 3, 3)
            )
        );
    }

    #[test]
    fn go_value_selector_with_a_syntax_error_resolves_forward() {
        // The well-formed selector is closed; the malformed ones are not.
        for (selector, forward) in [
            ("e.Pool.New()", 0),
            ("e.Pool..New()", 1),
            ("get(1 2).New()", 1),
        ] {
            let source = format!(
                "package p\ntype Pool struct{{ New func() }}\ntype Engine struct{{ Pool Pool }}\nfunc New() {{}}\nfunc use(e Engine) {{\n{selector}\nNew()\n}}\n"
            );
            let (fixture, analyzer) = transitive_fixture(&[("p/p.go", &source)]);
            activate_go_tool_context(&fixture, &analyzer);
            let result = inverse(&analyzer, &target_at(&analyzer, &fixture, "p/p.go", "New"));
            assert_eq!(
                matches!(result.completeness, EdgeCompleteness::Complete),
                forward == 0,
                "{selector}: {result:?}"
            );
            let (_, batches, answers) = brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::last_go_reverse_confirmation_work_for_test();
            assert_eq!((batches, answers), (forward, forward), "{selector}");
        }
    }

    #[test]
    fn go_test_world_import_of_go_only_recompilation_resolves_forward() {
        use brokk_bifrost_resolution::operation::go::{GoCandidateMode, GoWorldCandidate};
        // dep's internal test makes the tool rebuild p and q as go-only
        // packages of dep's test world, so neither has a summary there.
        let (fixture, analyzer) = transitive_fixture(&[
            ("dep/dep.go", "package dep\ntype U struct{}\n"),
            ("dep/dep_test.go", "package dep\nfunc (U) Seal() {}\n"),
            (
                "dep/ext_test.go",
                "package dep_test\nimport (\n\"example.test/transitive/p\"\n\"example.test/transitive/q\"\n)\nfunc hit() { p.Helper() }\nfunc miss() { q.Helper() }\nfunc local() { Helper() }\nfunc Helper() {}\n",
            ),
            (
                "p/p.go",
                "package p\nimport \"example.test/transitive/dep\"\ntype T struct { dep.U }\nfunc Helper() {}\nfunc use() { Helper() }\n",
            ),
            (
                "q/q.go",
                "package q\nimport \"example.test/transitive/dep\"\ntype T struct { dep.U }\nfunc Helper() {}\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        let helper = target_at(&analyzer, &fixture, "p/p.go", "Helper");
        let confirmed = confirmed_for_test(&analyzer, &helper);
        assert!(
            confirmed.references.iter().any(|reference| {
                matches!(&reference.world, GoWorldCandidate::Attested(key)
                    if key.mode == GoCandidateMode::RecompiledGoOnly)
                    && reference
                        .answer
                        .binding()
                        .targets()
                        .contains(&confirmed.target)
            }),
            "go-only world must confirm p.go's own reference"
        );
        let (sites, work) = test_world_sites(&fixture, &analyzer, &helper);
        assert_eq!(sites, ["dep/ext_test.go:6", "p/p.go:5"]);
        // p.Helper and q.Helper cross into packages without summaries, and p.go
        // is itself recompiled. The caller's own summary answers bare Helper.
        assert_eq!(work, (0, 2, 3));
    }

    #[test]
    fn go_test_world_missing_import_stays_incomplete() {
        for (import, call) in [
            ("missing \"example.test/missing\"", "missing.New()"),
            (". \"example.test/missing\"", "New()"),
        ] {
            let test = format!(
                "package p_test\nimport (\n{import}\n\"example.test/transitive/p\"\n)\nfunc use() {{ {call} }}\nfunc known() {{ p.New() }}\n"
            );
            let (fixture, analyzer) = transitive_fixture(&[
                ("p/p.go", "package p\nfunc New() {}\n"),
                ("p/ext_test.go", &test),
            ]);
            activate_go_tool_context(&fixture, &analyzer);
            let result = inverse(&analyzer, &target_at(&analyzer, &fixture, "p/p.go", "New"));
            assert!(
                matches!(result.completeness, EdgeCompleteness::Incomplete { .. }),
                "{import}: {result:?}"
            );
            let lines = result
                .edges
                .iter()
                .map(|edge| edge.site.range.start_line)
                .collect::<Vec<_>>();
            assert_eq!(lines, [7], "{import}: {result:?}");
        }
    }

    /// Call lines of the only declaration named `name` in `path`, and whether
    /// the caller inventory is complete.
    fn callers_of(
        fixture: &BuiltInlineTestProject,
        analyzer: &GoAnalyzer,
        path: &str,
        name: &str,
    ) -> (Vec<String>, bool) {
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationLimits, CallerInventoryCoverage,
        };
        let result = crate::analyzer::go::native_call_relations::go_native_incoming_calls(
            analyzer,
            &target_at(analyzer, fixture, path, name),
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: 64,
                max_source_bytes: 1024 * 1024,
                max_candidates: 256,
            },
            None,
        );
        assert!(!result.cancelled && !result.truncated, "{result:?}");
        let mut sites = result
            .sites
            .iter()
            .map(|site| format!("{}:{}", rel_path_string(&site.file), site.range.start_line))
            .collect::<Vec<_>>();
        sites.sort_unstable();
        let complete = result.caller_inventory == CallerInventoryCoverage::Complete;
        assert!(!complete || result.diagnostics.is_empty(), "{result:?}");
        (sites, complete)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22680: a Go directory holding only tests was published without its source"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "test-only inspection of the published package rows"
    )]
    fn go_test_only_packages_publish_complete_base_packages() {
        let (fixture, analyzer) = transitive_fixture(&[
            (
                "p/p.go",
                "package p\ntype T struct{}\nfunc (T) run() {}\nfunc use(t T) { t.run() }\n",
            ),
            (
                "internal_only/a_test.go",
                "package only\nimport \"example.test/transitive/p\"\nvar V p.T\n",
            ),
            (
                "external_only/a_test.go",
                "package only_test\nimport \"example.test/transitive/p\"\nvar V p.T\n",
            ),
            (
                "ignored_and_tests/a_test.go",
                "package mixed\nfunc helper() {}\n",
            ),
            (
                "ignored_and_tests/gen.go",
                "//go:build tools\n\npackage mixed\n",
            ),
            // The tool rejects a directory with two package names.
            ("broken/a_test.go", "package broken\n"),
            ("broken/b_test.go", "package other\n"),
        ]);
        let context = activate_go_tool_context(&fixture, &analyzer);
        let store = analyzer.inner.analyzer_store();
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .read_conn()
            .unwrap();
        let rows = conn
            .prepare("SELECT replace(tool_import_path,'example.test/transitive/',''),complete,instr(json(gaps),'missing_selected_package_source')>0 FROM go_package_instances WHERE context_id=?1 AND for_test='' AND provider_kind='workspace' ORDER BY 1")
            .unwrap()
            .query_map([context], |row| {
                Ok((row.get::<_, String>(0)?, row.get(1)?, row.get(2)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<(String, bool, bool)>>>()
            .unwrap();
        assert_eq!(
            rows,
            [
                ("broken", false, true),
                ("external_only", true, false),
                ("ignored_and_tests", true, false),
                ("internal_only", true, false),
                ("p", true, false),
            ]
            .map(|(path, complete, missing)| (path.to_owned(), complete, missing))
        );
        drop(conn);
        assert_eq!(
            callers_of(&fixture, &analyzer, "p/p.go", "run"),
            (vec!["p/p.go:4".to_owned()], true)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22680: every concrete Go method was reported as callable from outside the workspace"
    )]
    fn go_unexported_method_callers_close_without_an_interface() {
        const TARGET: &str =
            "package p\ntype T struct{}\nfunc (T) run() {}\nfunc use(t T) { t.run() }\n";
        let direct = || vec!["p/p.go:4".to_owned()];
        for (scenario, files, sites, complete) in [
            ("direct call", vec![], direct(), true),
            (
                "promoted, deferred and in-package test calls",
                vec![
                    (
                        "p/more.go",
                        "package p\ntype W struct{ T }\nfunc more(w *W) {\nw.run()\ndefer w.T.run()\n}\n",
                    ),
                    ("p/p_test.go", "package p\nfunc check(t T) { t.run() }\n"),
                    (
                        "p/ext_test.go",
                        "package p_test\nimport \"example.test/transitive/p\"\nvar V p.T\n",
                    ),
                ],
                ["p/more.go:4", "p/more.go:5", "p/p.go:4", "p/p_test.go:2"]
                    .map(str::to_owned)
                    .to_vec(),
                true,
            ),
            // Another package's `run` is a different method.
            (
                "same name in another package's interface",
                vec![(
                    "q/q.go",
                    "package q\nimport \"example.test/transitive/p\"\ntype I interface { run(); Stop() }\ntype W struct { p.T }\nfunc (W) Stop() {}\nfunc call(i I) { i.run() }\n",
                )],
                direct(),
                true,
            ),
            (
                "interfaces that do not name the method",
                vec![(
                    "p/i.go",
                    "package p\nimport \"io\"\ntype A interface { io.Reader; Stop() }\nfunc empty(v interface{}, a any) {}\n",
                )],
                direct(),
                true,
            ),
            (
                "method value",
                vec![(
                    "p/value.go",
                    "package p\nfunc value(t T) { f := t.run; f() }\n",
                )],
                direct(),
                false,
            ),
            // #21422: a type outside the workspace can embed T, add Stop and
            // pass itself to Call.
            (
                "interface the receiver does not satisfy",
                vec![(
                    "p/i.go",
                    "package p\ntype I interface { run(); Stop() }\nfunc Call(i I) { i.run() }\n",
                )],
                direct(),
                false,
            ),
            (
                "anonymous interface",
                vec![(
                    "p/i.go",
                    "package p\nfunc Call(v any) { v.(interface { run(); Stop() }).run() }\n",
                )],
                direct(),
                false,
            ),
            (
                "constraint interface",
                vec![(
                    "p/i.go",
                    "package p\nfunc Call[X interface { run(); Stop() }](x X) { x.run() }\n",
                )],
                direct(),
                false,
            ),
            (
                "interface in a test",
                vec![(
                    "p/p_test.go",
                    "package p\nfunc check(v any) { v.(interface { run() }).run() }\n",
                )],
                direct(),
                false,
            ),
        ] {
            let mut files = files;
            files.push(("p/p.go", TARGET));
            let (fixture, analyzer) = transitive_fixture(&files);
            activate_go_tool_context(&fixture, &analyzer);
            let (found, closed) = callers_of(&fixture, &analyzer, "p/p.go", "run");
            assert_eq!(closed, complete, "{scenario}: {found:?}");
            for site in &sites {
                assert!(found.contains(site), "{scenario}: {found:?}");
            }
            assert!(!complete || found == sites, "{scenario}: {found:?}");
        }
        // `io.Closer` in std can call an exported method.
        let (fixture, analyzer) = transitive_fixture(&[(
            "p/p.go",
            "package p\ntype T struct{}\nfunc (T) Close() error { return nil }\nfunc use(t T) { t.Close() }\n",
        )]);
        activate_go_tool_context(&fixture, &analyzer);
        assert_eq!(
            callers_of(&fixture, &analyzer, "p/p.go", "Close"),
            (vec!["p/p.go:4".to_owned()], false)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22680: Go files outside every build and third-party imports kept unexported method callers open"
    )]
    fn go_unexported_method_callers_ignore_unrelated_directories() {
        // A module outside the workspace is source-less, so a test world that
        // imports it never closes.
        let dependency = tempfile::tempdir().unwrap();
        std::fs::write(
            dependency.path().join("go.mod"),
            "module example.test/dependency\n\ngo 1.22\n",
        )
        .unwrap();
        std::fs::write(
            dependency.path().join("dependency.go"),
            "package dependency\nfunc F() {}\n",
        )
        .unwrap();
        for (scenario, own_file, complete) in [
            ("closed", "package p\n", true),
            (
                "open interface",
                "package p\ntype I interface { run(); Stop() }\nfunc Call(i I) { i.run() }\n",
                false,
            ),
            // The other build could declare the interface.
            (
                "ignored interface",
                "//go:build tools\n\npackage p\ntype I interface { run(); Stop() }\n",
                false,
            ),
        ] {
            let fixture = InlineTestProject::with_language(Language::Go)
                .file(
                    "go.mod",
                    format!(
                        "module example.test/transitive\n\ngo 1.22\n\nrequire example.test/dependency v0.0.0\nreplace example.test/dependency => {}\n",
                        dependency.path().display()
                    ),
                )
                .file("p/p.go", "package p\ntype T struct{}\nfunc (T) run() {}\nfunc use(t T) { t.run() }\n")
                .file("p/own.go", own_file)
                .file("p/p_test.go", "package p\nimport \"example.test/dependency\"\nfunc check(t T) { dependency.F(); t.run() }\n")
                .file("p/testdata/data.go", "package main\nfunc main() {}\n")
                .file("scripts/tools.go", "//go:build tools\n\npackage scripts\n")
                .file("nested/go.mod", "module example.test/nested\n\ngo 1.22\n")
                .file("nested/nested.go", "package nested\nfunc N() {}\n")
                .build();
            let analyzer = GoAnalyzer::new(fixture.project_dyn());
            persist_selected_go_sources(&analyzer);
            activate_go_tool_context(&fixture, &analyzer);
            assert_eq!(
                callers_of(&fixture, &analyzer, "p/p.go", "run"),
                (
                    vec!["p/p.go:4".to_owned(), "p/p_test.go:3".to_owned()],
                    complete
                ),
                "{scenario}"
            );
        }
    }

    #[test]
    fn go_only_recompilation_keeps_unexported_method_callers_complete() {
        // dep's internal test makes the tool rebuild p inside dep's test world.
        let (fixture, analyzer) = transitive_fixture(&[
            ("dep/dep.go", "package dep\ntype U struct{}\n"),
            ("dep/dep_test.go", "package dep\nfunc (U) Seal() {}\n"),
            (
                "dep/ext_test.go",
                "package dep_test\nimport \"example.test/transitive/p\"\nfunc hit() { p.Helper() }\n",
            ),
            (
                "p/p.go",
                "package p\nimport \"example.test/transitive/dep\"\ntype T struct { dep.U }\nfunc (T) run() {}\nfunc Helper() { T{}.run() }\n",
            ),
        ]);
        activate_go_tool_context(&fixture, &analyzer);
        assert_eq!(
            callers_of(&fixture, &analyzer, "p/p.go", "run"),
            (vec!["p/p.go:5".to_owned()], true)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22680: calls inside an increment operand and `new(x.m)` values were missing from complete Go inventories"
    )]
    fn go_unexported_callers_never_close_over_a_missed_site() {
        const TARGET: &str = "package p\ntype T struct{}\nfunc (T) run() {}\nfunc use(t T) { t.run() }\nfunc free() {}\n";
        for (scenario, name, site, files) in [
            (
                "increment operand",
                "run",
                Some("p/x.go:2"),
                vec![(
                    "p/x.go",
                    "package p\nfunc f(t T, a []int) { a[func() int { t.run(); return 0 }()]++ }\n",
                )],
            ),
            (
                "function in a decrement operand",
                "free",
                Some("p/x.go:2"),
                vec![(
                    "p/x.go",
                    "package p\nfunc f(a []int) { a[func() int { free(); return 0 }()]-- }\n",
                )],
            ),
            (
                "test shadows a promoted method",
                "run",
                Some("p/x.go:3"),
                vec![
                    (
                        "p/x.go",
                        "package p\ntype V struct { T }\nfunc g() { V{}.run() }\n",
                    ),
                    ("p/p_test.go", "package p\nfunc (V) run() {}\n"),
                ],
            ),
            // The rest let a call happen where no selector names the method.
            (
                "method value the grammar reads as a type",
                "run",
                None,
                vec![(
                    "p/x.go",
                    "package p\nfunc Leak(t T) func() { return *new(t.run) }\n",
                )],
            ),
            (
                "method expression",
                "run",
                None,
                vec![("p/x.go", "package p\nvar F = (*T).run\n")],
            ),
            (
                "struct that embeds an interface",
                "run",
                None,
                vec![(
                    "p/x.go",
                    "package p\ntype a interface { run() }\ntype b interface { run(); n() }\ntype u struct { a }\nfunc (u) n() {}\nfunc call(x b) { x.run() }\nfunc F() { call(u{T{}}) }\n",
                )],
            ),
            (
                "aliased and local interfaces",
                "run",
                None,
                vec![(
                    "p/x.go",
                    "package p\ntype A = interface { run() }\nfunc f(v any) { type I interface { run() }; v.(I).run() }\n",
                )],
            ),
            (
                "package initializer",
                "run",
                None,
                vec![(
                    "p/x.go",
                    "package p\nvar V = func() int { T{}.run(); return 0 }()\n",
                )],
            ),
        ] {
            let mut files = files;
            files.push(("p/p.go", TARGET));
            let (fixture, analyzer) = transitive_fixture(&files);
            activate_go_tool_context(&fixture, &analyzer);
            let (found, closed) = callers_of(&fixture, &analyzer, "p/p.go", name);
            assert_eq!(closed, site.is_some(), "{scenario}: {found:?}");
            if let Some(site) = site {
                assert!(
                    found.iter().any(|found| found == site),
                    "{scenario}: {found:?}"
                );
            }
        }
    }

    #[test]
    fn go_unexported_method_callers_cover_every_expression_position() {
        let lines = [
            "func s(t T, a []int) { a[t.val()]++ }",
            "func s(t T, a []int) { a[t.val()]-- }",
            "func s(t T, a []int) { a[t.val()] += 1 }",
            "func s(t T, c chan int) { c <- t.val() }",
            "func s(t T, c chan int) { select { case c <- t.val(): default: } }",
            "func s(t T, c []chan int) { select { case v := <-c[t.val()]: _ = v; default: } }",
            "func s(t T) { for i := 0; i < t.val(); i++ { } }",
            "func s(t T) { for range t.val() { } }",
            "func s(t T) { switch t.val() { case 1: } }",
            "func s(t T) { switch { case t.val() > 1: } }",
            "func s(t T, v any) { switch x := v.(type) { case int: _ = x + t.val() } }",
            "func s(t T) { _ = map[int]int{t.val(): 1} }",
            "func s(t T) { _ = [][]int{{t.val()}} }",
            "func s(t T) { _ = struct{ a int }{a: t.val()} }",
            "func s(t T) (r int) { defer func() { r = t.val() }(); return }",
            "func s(t T) { go func() { _ = t.val() }() }",
            "func s(t T, a []int) { _ = a[t.val():] }",
            "func s(t T) { if v := t.val(); v > 0 { } }",
            "func s(t T) { _ = -t.val() }",
            "func s(t T) { _ = float64(t.val()) }",
            "func s(t T) { _ = new(t.val()) }",
            "func s(t T) { print(t.val()) }",
            "func s(t T, v any) { _ = v == any(t.val()) }",
            "func s(p *T) { _ = (*p).val() }",
            "func s(p *T) { _ = (p).val() }",
            "func s(t T) { L: for { _ = t.val(); break L } }",
            "func s(t T, a []int) { (a[t.val()])++ }",
            "func s(t T) { _ = make([]int, t.val()) }",
            "func s(t T) { _ = func() int { return t.val() }() }",
            "func s(t T, a [3]int) { for a[t.val()] = range 3 { } }",
            "func s(t T, a []func()) { a[t.val()]() }",
            "func s(t T, m map[string]int) { m[string(rune(t.val()))]++ }",
            "func s(t T, a []int) { a[func() int { return t.val() }()]-- }",
            "func s(t T, f func(...int)) { f([]int{t.val()}...) }",
            "func s(t T) { var x, y = 1, t.val(); _, _ = x, y }",
            "func s(t T, v any) { switch any(t.val()).(type) { } }",
            "func s(t T, a []int) { a[0], a[t.val()] = 1, 2 }",
            "func s(t T, c chan int) { select { case t.slot()[t.val()] = <-c: } }",
        ];
        let mut source = "package p\ntype T struct{}\nfunc (T) val() int { return 1 }\nfunc (T) slot() []int { return nil }\n".to_owned();
        for (index, line) in lines.iter().enumerate() {
            source.push_str(&line.replacen(" s", &format!(" s{index}"), 1));
            source.push('\n');
        }
        let (fixture, analyzer) = transitive_fixture(&[("p/p.go", &source)]);
        activate_go_tool_context(&fixture, &analyzer);
        let (found, closed) = callers_of(&fixture, &analyzer, "p/p.go", "val");
        let missing = lines
            .iter()
            .enumerate()
            .filter(|(index, _)| !found.contains(&format!("p/p.go:{}", index + 5)))
            .collect::<Vec<_>>();
        assert!(closed && missing.is_empty(), "{closed} {missing:#?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: explicit Go reverse candidate reported MissingBlob after cancellation"
    )]
    fn go_late_stop_reverse_missing_mount() {
        let (project, go) = go_fixture(
            "example.test/native",
            &[("main.go", "package app\nfunc Run() {}\n")],
        );
        let target = target_at(&go, &project, "main.go", "Run");
        let files = [project.file("missing.go")].into_iter().collect();
        let run = |token: &CancellationToken| {
            go_selected_inverse_for_inner(
                &go,
                &target,
                true,
                Some(&files),
                token,
                false,
                None,
                &mut GoReverseConfirmationMemo::default(),
            )
            .unwrap()
        };
        let token = CancellationToken::new();
        assert!(
            matches!(run(&token),GoSelectedReverseOutcome::Unavailable(message) if message.contains("MissingBlob"))
        );
        let guard = super::super::arm_cancel_at("reverse_mount", &token);
        let outcome = run(&token);
        guard.assert_fired();
        assert!(
            matches!(outcome, GoSelectedReverseOutcome::Cancelled),
            "{outcome:?}"
        );
    }
}
