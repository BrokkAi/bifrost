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

/// Resolve one target against the selected Go package/import inventory.
pub fn go_selected_inverse_for(
    go: &GoAnalyzer,
    target: &CodeUnit,
    cancellation: &CancellationToken,
) -> GoSelectedReverseOutcome<EdgeDerivationResult> {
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
        Err(_) if cancellation.is_cancelled() => GoSelectedReverseOutcome::Cancelled,
        Err(error) => GoSelectedReverseOutcome::StoreError(error.to_string()),
    }
}

pub(crate) fn go_selected_inverse_for_usage_scope(
    go: &GoAnalyzer,
    target: &CodeUnit,
    scope: &UsageScanScope<'_>,
    cancellation: &CancellationToken,
    memo: &mut GoReverseConfirmationMemo,
) -> GoSelectedReverseOutcome<EdgeDerivationResult> {
    match go_selected_inverse_for_inner(
        go,
        target,
        scope.includes_tests(),
        scope.explicit_candidate_files(),
        cancellation,
        false,
        None,
        memo,
    ) {
        Ok(outcome) => outcome,
        Err(_) if cancellation.is_cancelled() => GoSelectedReverseOutcome::Cancelled,
        Err(error) => GoSelectedReverseOutcome::StoreError(error.to_string()),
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
        Ok(outcome) => outcome,
        Err(_) if cancellation.is_cancelled() => GoSelectedReverseOutcome::Cancelled,
        Err(error) => GoSelectedReverseOutcome::StoreError(error.to_string()),
    };
    (outcome, conflict)
}

#[allow(clippy::too_many_arguments)]
fn go_selected_inverse_for_inner(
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
) -> Result<GoSelectedReverseOutcome<EdgeDerivationResult>> {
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
        return Ok(GoSelectedReverseOutcome::TargetUncovered(format!(
            "the target has no Go context: {path}"
        )));
    };
    let mut contexts = go
        .inner
        .analyzer_store()
        .go_contexts_for_file(snapshot, &base, &path)?;
    if contexts.is_empty() {
        return Ok(GoSelectedReverseOutcome::Unavailable(format!(
            "Go target placement changed during context selection: {path}"
        )));
    }
    contexts.sort_by_key(|(_, profile)| *profile != own_profile);
    let mut answer = EdgeDerivationResult {
        edges: Vec::new(),
        completeness: EdgeCompleteness::Complete,
        advisory_inactive_cfg_sites: Vec::new(),
        provenance: EdgeProvenance::Inverse,
        generation: go.inner.project().analysis_generation(),
    };
    for (context, profile) in &contexts {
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
        )? {
            GoSelectedReverseOutcome::Ready(part) => {
                if let Some((_, existing)) = rename_check.as_mut()
                    && existing.is_none()
                {
                    **existing = context_conflict;
                }
                answer.edges.extend(part.edges);
                if let EdgeCompleteness::Incomplete { reasons } = part.completeness {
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
    }
    // Earlier contexts may have been superseded while later ones ran.
    for (context, _) in &contexts {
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
    Ok(GoSelectedReverseOutcome::Ready(answer))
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
) -> Result<GoSelectedReverseOutcome<EdgeDerivationResult>> {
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
    let mut owned_operation = match open_selected(
        &go.inner,
        snapshots.as_ref(),
        &languages,
        cancellation,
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
            return Ok(GoSelectedReverseOutcome::Unavailable(format!(
                "{:?}",
                SelectedResolutionUnavailable::MissingBlob {
                    storage_language: "go".into(),
                    persisted_relative_path: path,
                }
            )));
        };
        assert_eq!(mount.semantic_language(), Language::Go);
        if operation
            .go_package_stage_unit_for_path(context.context_id, &path, cancellation)?
            .is_none()
        {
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
    let rename_context = candidates.rename_context();
    drop(candidate_phase);
    if let Some((_, conflict)) = rename_check.as_mut()
        && let Some((kind, message)) = rename_context.family.rename_refusal()
    {
        **conflict =
            Some(brokk_bifrost_analysis::analyzer::rename::RenameFailure { kind, message });
        return finish_go_reverse(
            operation,
            EdgeDerivationResult {
                edges: Vec::new(),
                completeness: EdgeCompleteness::Complete,
                advisory_inactive_cfg_sites: Vec::new(),
                provenance: EdgeProvenance::Inverse,
                generation,
            },
            cancellation,
        );
    }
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
        let references = confirmed
            .references
            .iter()
            .filter_map(|reference| {
                let metadata = reference.answer.site_metadata()?;
                if !metadata.unqualified() {
                    return None;
                }
                let site = reference.locator.source_site()?;
                let source = go.indexed_source(&ProjectFile::new(
                    go.inner.project().root(),
                    reference.locator.relative_path(),
                ))?;
                (source.get(metadata.start_byte()..metadata.end_byte())
                    == Some(target.identifier()))
                .then_some((reference.locator.relative_path(), site))
            })
            .map(|(relative_path, site)| {
                let mount = operation
                    .mount_table()
                    .mount_for_path("go", relative_path)?
                    .ok_or_else(|| {
                        StoreError::new(format!(
                            "selected Go rename reference has no mount: {relative_path}"
                        ))
                    })?;
                Ok((mount.ordinal().get(), site.get()))
            })
            .collect::<Result<Vec<_>>>()?;
        let capture_phase = go_rename_phase(GoRenamePhase::CaptureCheck);
        *conflict = operation
            .go_rename_conflict(&rename_context, target, &references, new_name, cancellation)?
            .map(
                |message| brokk_bifrost_analysis::analyzer::rename::RenameFailure {
                    kind: "capture_or_rebinding",
                    message,
                },
            );
        drop(capture_phase);
    }
    if go.inner.project().analysis_generation() != generation {
        return Ok(GoSelectedReverseOutcome::Stale(
            "Go selected reverse query crossed an analyzer generation".into(),
        ));
    }
    // Publication authority of every bound context is rechecked after projection.
    let bound_contexts = operation.bound_go_context_publications();
    drop(owned_operation);

    let answer = project_confirmed_references(go, target, generation, confirmed, cancellation)?;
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
    Ok(GoSelectedReverseOutcome::Ready(answer))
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
    let receiver_member = match tree.as_ref() {
        Some(tree) => resolve_go_reverse_receiver_anchor_member(
            operation,
            context_id,
            candidate,
            &site,
            tree,
            &source,
            cancellation,
        )?,
        None => GoReceiverAnchorMember::Unknown,
    };
    if cancellation.is_cancelled() {
        return Ok(BoundedResolution::Cancelled {
            work: ReceiverAnalysisWork::default(),
        });
    }
    match receiver_member {
        GoReceiverAnchorMember::Known { member, .. } => {
            return Ok(BoundedResolution::Complete {
                value: GoReverseMemberConfirmation::ReceiverAnchor(member),
                work: ReceiverAnalysisWork::default(),
            });
        }
        GoReceiverAnchorMember::Unknown => {
            brokk_bifrost_resolution::resolution::seam_profile::record_go_reverse_member_access_unknown();
        }
    }
    Ok(BoundedResolution::Complete {
        value: GoReverseMemberConfirmation::Unknown,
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
        if let Some(initializer) = binding.initializer.as_ref() {
            return resolve_go_reverse_binding_initializer_member(
                operation,
                context_id,
                candidate,
                path,
                initializer,
                &binding.member_name,
                cancellation,
            );
        }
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
        let first_member = operation.resolve_go_receiver_anchor_member(
            context_id,
            package_id,
            &source_role,
            &binding_anchor,
            cancellation,
        )?;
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
            package_id,
            &source_role,
            &field_anchor,
            cancellation,
        );
    }
    let (package_id, source_role, selected_anchor): (i64, String, GoReceiverTypeAnchor) =
        if let Some(owner_type_name) = anchor.owner_type_name.as_deref() {
            let Some((package_id, source_role, selected_anchor)) = operation
                .go_point_receiver_type_anchor(
                    context_id,
                    path,
                    anchor.kind,
                    owner_type_name,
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
            || !reference
                .answer
                .binding()
                .targets()
                .contains(&confirmed.target)
        {
            continue;
        }
        selected_aliases.extend(qualified_alias_owners_for_reference(go, reference, target)?);
    }
    let mut files = HashMap::<ProjectFile, GoSelectedReferenceFile<'_>>::default();
    let mut edges = Vec::new();
    for reference in confirmed.references {
        if cancellation.is_cancelled() {
            return Err(StoreError::new("Go selected reverse query was cancelled"));
        }
        let answer = reference.answer;
        let Some(metadata) = answer.site_metadata() else {
            push_reason(
                &mut reasons,
                EdgeIncompleteReason::InverseIndexMetadataIncomplete,
            );
            continue;
        };
        let directly_bound = answer.binding().targets().contains(&confirmed.target);
        let interface_dispatch = !directly_bound
            && answer.binding().targets().iter().any(|method| {
                confirmed.family.contains(*method) || confirmed.implementations.contains(method)
            });
        if interface_dispatch
            && !confirmed.family.contains(confirmed.target)
            && answer.call_target_completion() != ResolutionCompletion::Complete
        {
            push_reason(
                &mut reasons,
                EdgeIncompleteReason::InverseIndexResolutionIncomplete,
            );
        }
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
            && !brokk_bifrost_resolution::resolution::undecided_callable_receiver(&answer)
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
            dispatch_extensibility: None,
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
        edge.classify_target_self_reference(&target_definition_spans);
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
        let a = find("methods_test.go", "testImpl", "Run");
        let b = find("ext_test.go", "extImpl", "Run");
        let c = find("prod.go", "prodImpl", "Exec");
        for target in [&a, &b, &c] {
            let result = inverse(&analyzer, target);
            assert!(
                matches!(result.completeness, EdgeCompleteness::Incomplete { .. }),
                "{target:?}: {result:?}"
            );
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
        assert!(
            matches!(result.completeness, EdgeCompleteness::Incomplete { .. }),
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
        assert!(
            request
                .method_family_for_test(&concrete, &token)
                .expect("family")
                .family_incomplete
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
        assert!(
            matches!(result.completeness, EdgeCompleteness::Incomplete { .. }),
            "{result:?}"
        );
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
        assert!(
            matches!(result.completeness, EdgeCompleteness::Incomplete { .. }),
            "{result:?}"
        );
        assert!(
            !result
                .edges
                .iter()
                .any(|edge| edge.site.file == fixture.file("oracle/q/q_test.go")
                    && edge.proof == UsageProof::Proven),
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
            let GoSelectedReverseOutcome::Ready(result) = result else {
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
        assert!(
            family.family_incomplete,
            "embedded test interface must make the family incomplete: {family:?}"
        );
        drop(embedded_request);
        let result = inverse(&embedded_analyzer, &embedded);
        assert!(
            matches!(result.completeness, EdgeCompleteness::Incomplete { .. }),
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
        let GoSelectedReverseOutcome::Ready(no_tests) = no_tests else {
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
        assert!(
            request
                .method_family_for_test(&review_target, &token)
                .expect("family")
                .family_incomplete
        );
        drop(request);
        let result = inverse(&review_analyzer, &review_target);
        assert!(
            matches!(result.completeness, EdgeCompleteness::Incomplete { .. }),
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
        let GoSelectedReverseOutcome::Ready(no_tests) = no_tests else {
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
        result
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
    fn selected_go_reverse_batches_unknown_members_once_per_physical_file() {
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
            (3, 1, 2),
            "three physical receiver helpers, one known anchor, and one two-root batch despite package variants"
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
            plan.iter().any(|detail| detail.contains("RECURSIVE STEP")),
            "exported-name discovery must execute a recursive importer closure: {plan:#?}"
        );
        assert!(
            plan.iter()
                .any(|detail| detail.contains("idx_go_package_imports_target")),
            "recursive importer discovery must seek the selected target-package index: {plan:#?}"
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
            ambiguous,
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
            stale,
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
        let renamed = crate::analyzer::go::native_rename::go_native_rename(
            &analyzer,
            fixture.project(),
            &target,
            "Assist",
            &CancellationToken::new(),
        )
        .expect("complete qualified summary rows confirm every candidate site");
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
        assert_eq!(renamed.files.len(), 5, "{renamed:#?}");
        assert!(
            renamed.files.iter().all(|file| !file.edits.is_empty()),
            "every selected declaration and confirmed use has an edit: {renamed:#?}"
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
}
