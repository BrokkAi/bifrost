use super::super::facts::RecoveredRegion;
use super::*;
use crate::analyzer::content_identity::WorkspaceContentIdentity;
use crate::query::{LanguageRule, QueryPathScope};
#[cfg(debug_assertions)]
use brokk_bifrost_analysis::analyzer::i_analyzer::record_read_with_ledger_snapshot;
use brokk_bifrost_analysis::analyzer::selected_source_gaps::bounded_path_text;
pub(super) use brokk_bifrost_analysis::analyzer::selected_source_gaps::{
    RefusalCoverage, RefusedSource, record_refused_source_read, refused_source_coverage,
    refused_source_covers_scope,
};
use brokk_bifrost_analysis::analyzer::structural::provider::StructuralRecoveredInventoryOutcome;
use brokk_bifrost_analysis::analyzer::structural::provider::StructuralUnreadItemPoint;
use brokk_bifrost_core::analyzer::structural::facts::operator_name;
use brokk_bifrost_core::analyzer::structural::spec::ComparisonOperator;

pub(super) enum SeedFileScanStatus {
    Scanned,
    BudgetExhausted,
    Cancelled,
}

pub(super) fn desired_seed_rows(
    terminal_cap: Option<usize>,
    state: &QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Option<usize> {
    let budget_cap = limits
        .max_pipeline_rows
        .saturating_sub(state.budget.pipeline_rows);
    let desired_rows = terminal_cap.unwrap_or(budget_cap).min(budget_cap);
    if desired_rows == 0 {
        push_pipeline_budget_diagnostic(diagnostics, &state.budget);
        None
    } else {
        Some(desired_rows)
    }
}

pub(super) fn scan_seed_file(
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> SeedFileScanStatus {
    if state
        .cancellation
        .is_some_and(CancellationToken::is_cancelled)
    {
        return SeedFileScanStatus::Cancelled;
    }
    let mut projected = state.budget;
    projected.scanned_files = projected.scanned_files.saturating_add(1);
    if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
        projected.scanned_files,
        limits.max_scanned_files,
    )
    .try_allow(0)
    .is_err()
    {
        push_budget_diagnostic(
            diagnostics,
            &projected,
            limits,
            Some(&state.budget),
            "structural_candidate_scan",
        );
        return SeedFileScanStatus::BudgetExhausted;
    }
    state.budget.scanned_files = projected.scanned_files;
    SeedFileScanStatus::Scanned
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_seed_row(
    rows: &mut Vec<PipelineRow>,
    indexes: &mut HashMap<PipelineKey, usize>,
    visited_rows: &mut usize,
    reservations: &mut (MemoryReservation, MemoryReservation),
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    state: &mut QueryExecutionState<'_>,
    desired_rows: usize,
    value: impl FnOnce() -> Option<PipelineValue>,
) -> bool {
    if *visited_rows >= desired_rows {
        return false;
    }
    *visited_rows = (*visited_rows).saturating_add(1);
    state.budget.pipeline_rows = state.budget.pipeline_rows.saturating_add(1);
    if let Some(value) = value()
        && let Err(exceeded) = insert_pipeline_row_budgeted(
            rows,
            indexes,
            value,
            Vec::new(),
            false,
            &mut reservations.0,
            &mut reservations.1,
            &mut state.seed_cache,
        )
    {
        push_memory_budget_diagnostic(diagnostics, exceeded, "seed_scan");
        state.mark_execution_dependent();
        return false;
    }
    true
}

pub(super) type RecoveredInventories =
    HashMap<(Language, WorkspaceContentIdentity), Arc<StructuralRecoveredInventoryOutcome>>;

#[derive(Clone)]
pub(super) enum SeedStructuralAccess {
    Scan,
    Indexed {
        index: Arc<SnapshotStructuralIndex>,
        recovered: Option<Arc<StructuralRecoveredInventoryOutcome>>,
        candidates: Arc<StructuralCandidateSet>,
        workspace_content: WorkspaceContentIdentity,
    },
}

impl SeedStructuralAccess {
    fn index_file(&self, file: &ProjectFile) -> Option<&super::super::index::StructuralIndexFile> {
        match self {
            Self::Scan => None,
            Self::Indexed { index, .. } => index.file(file),
        }
    }

    fn unread_item_regions(&self, file: &ProjectFile) -> Option<&[Range]> {
        match self {
            Self::Scan => None,
            Self::Indexed { index, .. } => {
                index.file(file).map(|_| index.unread_item_regions(file))
            }
        }
    }

    fn candidate_facts(&self, file: &ProjectFile) -> Option<&[u32]> {
        match self {
            Self::Scan => None,
            Self::Indexed { candidates, .. } => Some(candidates.facts_for(file)),
        }
    }

    fn source_may_contain(
        &self,
        file: &ProjectFile,
        required_anchors: &[SourceAnchorGroup],
    ) -> Option<bool> {
        match self {
            Self::Scan => None,
            Self::Indexed { index, .. } => index.source_may_contain(file, required_anchors),
        }
    }

    fn workspace_content_guard(&self) -> Option<WorkspaceContentIdentity> {
        match self {
            Self::Scan => None,
            Self::Indexed {
                workspace_content, ..
            } => Some(*workspace_content),
        }
    }
}

pub(super) fn record_index_build_facts(
    profile: Option<&mut QueryCacheProfile>,
    build: StructuralIndexBuildMetrics,
) {
    let Some(profile) = profile else {
        return;
    };
    let facts = &mut profile.seed_structural_facts;
    facts.lookups = facts
        .lookups
        .saturating_add(build.memory_hits)
        .saturating_add(build.persisted_hydrations)
        .saturating_add(build.extractions)
        .saturating_add(build.unavailable)
        .saturating_add(build.unknown_outcomes);
    facts.memory_hits = facts.memory_hits.saturating_add(build.memory_hits);
    facts.persisted_hydrations = facts
        .persisted_hydrations
        .saturating_add(build.persisted_hydrations);
    facts.extractions = facts.extractions.saturating_add(build.extractions);
    facts.unavailable = facts.unavailable.saturating_add(build.unavailable);
    facts.unknown_outcomes = facts
        .unknown_outcomes
        .saturating_add(build.unknown_outcomes);
    facts.replayed_files = facts.replayed_files.saturating_add(build.memory_hits);
}

pub(super) fn record_index_build_access(
    profile: Option<&mut QueryExecutionProfile>,
    build: StructuralIndexBuildMetrics,
) {
    let Some(profile) = profile else {
        return;
    };
    let access = &mut profile.access_path;
    access.index_build_files = access.index_build_files.saturating_add(build.files);
    access.index_build_source_bytes = access
        .index_build_source_bytes
        .saturating_add(build.source_bytes);
    access.index_build_fact_nodes = access
        .index_build_fact_nodes
        .saturating_add(build.fact_nodes);
    access.index_build_facts_bytes = access
        .index_build_facts_bytes
        .saturating_add(build.facts_bytes);
    access.index_build_ns = access.index_build_ns.saturating_add(build.elapsed_ns);
}

pub(super) fn load_seed_facts(
    provider: &dyn StructuralFactProvider,
    file: &ProjectFile,
    cache_profile: Option<&mut QueryCacheProfile>,
) -> Option<Arc<FileFacts>> {
    let Some(profile) = cache_profile else {
        return provider.structural_facts(file);
    };
    let (facts, outcome) = provider.structural_facts_with_outcome(file);
    record_structural_facts_cache_outcome(profile, outcome, facts.is_some());
    facts
}

pub(super) fn record_structural_facts_cache_outcome(
    profile: &mut QueryCacheProfile,
    outcome: StructuralFactsCacheOutcome,
    available: bool,
) {
    match outcome {
        StructuralFactsCacheOutcome::MemoryHit => {
            profile.seed_structural_facts.record_memory_hit(available)
        }
        StructuralFactsCacheOutcome::PersistedHydration => {
            profile.seed_structural_facts.record_persisted_hydration()
        }
        StructuralFactsCacheOutcome::Extracted => {
            profile.seed_structural_facts.record_extraction();
        }
        StructuralFactsCacheOutcome::Unavailable => {
            profile.seed_structural_facts.record_unavailable();
        }
        StructuralFactsCacheOutcome::Unknown => {
            profile.seed_structural_facts.record_unknown();
        }
    }
}

pub(super) fn scan_access(
    state: &mut QueryExecutionState<'_>,
    scoped_files: usize,
    fallback_reason: Option<&str>,
) -> SeedStructuralAccess {
    if let Some(profile) = &mut state.profile {
        profile
            .access_path
            .record_selected(super::super::index_query::StructuralAccessPathKind::ScanOnly.label());
        profile.access_path.scoped_files = profile
            .access_path
            .scoped_files
            .saturating_add(u64::try_from(scoped_files).unwrap_or(u64::MAX));
        if fallback_reason.is_some() {
            profile.access_path.scan_fallbacks =
                profile.access_path.scan_fallbacks.saturating_add(1);
        }
    }
    if state.access_mode == StructuralAccessMode::IndexedRequired && state.access_failure.is_none()
    {
        state.access_failure = fallback_reason
            .map(str::to_string)
            .or_else(|| Some("query has no sound structural posting requirements".to_string()));
    }
    SeedStructuralAccess::Scan
}

pub(super) fn ready_seed_index(
    provider: &dyn StructuralFactProvider,
    state: &QueryExecutionState<'_>,
) -> Option<Arc<SnapshotStructuralIndex>> {
    if state.access_mode == StructuralAccessMode::ScanOnly {
        return None;
    }
    let cache = provider
        .snapshot_structural_index_cache()
        .map(super::super::provider::StructuralFactSnapshotCache::inner)?;
    let content_identity = provider.structural_content_identity()?;
    let uncancelled = CancellationToken::default();
    let cancellation = state.cancellation.unwrap_or(&uncancelled);
    cache.get_ready(content_identity, cancellation)
}

fn certified_name_term(
    plan: &QueryPlan,
) -> Option<&brokk_bifrost_analysis::analyzer::structural::index_query::StructuralPostingTerm> {
    use brokk_bifrost_analysis::analyzer::structural::index_query::StructuralPostingTerm;
    let terms = plan.structural_access().terms();
    terms
        .iter()
        .find(|term| matches!(term, StructuralPostingTerm::ExactName(_)))
        .or_else(|| {
            terms
                .iter()
                .find(|term| matches!(term, StructuralPostingTerm::RoleName { .. }))
        })
}

#[expect(
    clippy::too_many_arguments,
    reason = "selection inputs and caller hydration limits are independent"
)]
pub(super) fn prepare_seed_access(
    provider: &dyn StructuralFactProvider,
    provider_file_count: usize,
    files: Option<&[ProjectFile]>,
    plan: &QueryPlan,
    include_inside_decl_anchors: bool,
    state: &mut QueryExecutionState<'_>,
    ready_index: Option<Arc<SnapshotStructuralIndex>>,
    limits: CodeQueryExecutionLimits,
) -> SeedStructuralAccess {
    let scoped_file_count = files.map_or(provider_file_count, <[ProjectFile]>::len);
    if state.access_mode == StructuralAccessMode::ScanOnly {
        return scan_access(state, scoped_file_count, None);
    }
    if plan.structural_access().terms().is_empty() {
        return scan_access(state, scoped_file_count, None);
    }
    let Some(cache) = provider
        .snapshot_structural_index_cache()
        .map(super::super::provider::StructuralFactSnapshotCache::inner)
    else {
        return scan_access(
            state,
            scoped_file_count,
            Some("structural provider has no snapshot index cache"),
        );
    };

    let uncancelled = CancellationToken::default();
    let cancellation = state.cancellation.unwrap_or(&uncancelled);
    let Some(content_identity) = provider.structural_content_identity() else {
        return scan_access(
            state,
            scoped_file_count,
            Some("structural provider states no content identity for its analyzed files"),
        );
    };
    let ready_index = ready_index.or_else(|| cache.get_ready(content_identity, cancellation));
    let cache_ready_before_lookup = ready_index.is_some();
    let auto_build_is_viable = files.map_or_else(
        || {
            provider_file_count == 0
                && certified_name_term(plan).is_some()
                && provider.structural_inventory_complete()
                && provider.structural_selection_authority().is_some()
        },
        |files| {
            files.len() >= MIN_AUTO_STRUCTURAL_INDEX_FILES
                && files.len().saturating_mul(4) >= provider_file_count
        },
    );
    // Policy results are stored and replayed, and a scan can report a gap in a
    // file the postings skip. The access path of a policy query must therefore
    // follow from its own scope, never from whether another query has already
    // built the index or is building it now (#22837).
    let eager = state.access_mode == StructuralAccessMode::EagerAuto;
    if state.access_mode.uses_auto_index_admission() && (eager || ready_index.is_none()) {
        if !auto_build_is_viable {
            return scan_access(state, scoped_file_count, None);
        }
        if state.access_mode.defers_first_snapshot_build()
            && !cache.auto_reuse_observed(content_identity)
        {
            state
                .structural_index_session
                .defer_auto_build(cache, content_identity);
            return scan_access(state, scoped_file_count, None);
        }
        if !eager && cache.build_in_flight(content_identity) {
            if let Some(profile) = &mut state.profile {
                profile.access_path.index_build_in_flight_fallbacks = profile
                    .access_path
                    .index_build_in_flight_fallbacks
                    .saturating_add(1);
            }
            // Somebody else is already building this snapshot's postings --
            // normally the host's background warm. Following it would bill
            // this request for a whole-snapshot build it did not start, and
            // the scan the index accelerates is available right now, so take
            // the scan and record the fallback (#2879).
            return scan_access(
                state,
                scoped_file_count,
                Some("structural index build already in flight"),
            );
        }
    }
    let acquisition = ready_index.map_or_else(
        || cache.acquire(provider, cancellation),
        |index| StructuralIndexAcquisition::Ready {
            index,
            lifecycle: StructuralIndexLifecycle::Hit,
            wait: Default::default(),
            build: StructuralIndexBuildMetrics::default(),
        },
    );
    let wait = match &acquisition {
        StructuralIndexAcquisition::Ready { wait, .. }
        | StructuralIndexAcquisition::Unavailable { wait, .. }
        | StructuralIndexAcquisition::Cancelled { wait, .. } => *wait,
    };
    if wait.wait_ns > 0 {
        crate::profiling::note_with(|| {
            format!(
                "structural.complete_cache_wait waits={} wait_ns={}",
                wait.waits, wait.wait_ns
            )
        });
    }
    if let Some(profile) = &mut state.profile {
        let access = &mut profile.access_path;
        access.representation_version = STRUCTURAL_INDEX_REPRESENTATION_VERSION;
        access.index_lookups = access.index_lookups.saturating_add(1);
        access.index_waits = access.index_waits.saturating_add(wait.waits);
        access.index_wait_ns = access.index_wait_ns.saturating_add(wait.wait_ns);
    }

    match acquisition {
        StructuralIndexAcquisition::Ready {
            index,
            lifecycle,
            build,
            ..
        } => {
            if Some(index.content_identity()) != provider.structural_content_identity() {
                return scan_access(
                    state,
                    scoped_file_count,
                    Some("structural analyzed content changed before index selection"),
                );
            }
            record_index_build_facts(state.cache_profile.as_mut(), build);
            record_index_build_access(state.profile.as_mut(), build);
            if crate::profiling::enabled() {
                let (retained, invalidated) = cache.verdicts().totals();
                crate::profiling::note(format!(
                    "structural-index cache={lifecycle:?} retained={retained} rebuilt={invalidated}"
                ));
            }
            if let Some(profile) = &mut state.profile {
                let access = &mut profile.access_path;
                match lifecycle {
                    StructuralIndexLifecycle::Hit => {
                        access.index_hits = access.index_hits.saturating_add(1)
                    }
                    StructuralIndexLifecycle::Built => {
                        access.index_misses = access.index_misses.saturating_add(1);
                        access.index_builds = access.index_builds.saturating_add(1);
                    }
                }
                let first_observation =
                    state.retained_value_census.as_ref().is_some_and(|census| {
                        census.first_observation(QueryRetainedValueKind::StructuralIndex, &index)
                    });
                if first_observation {
                    access.retained_bytes =
                        access.retained_bytes.saturating_add(index.retained_bytes());
                }
            }
            if state.scope.seed_files().is_some()
                && let Some(selected_files) = files
                && !selected_files.iter().all(|file| {
                    index.file(file).is_some()
                        && matches!(
                            provider.structural_file_read_key(file),
                            Some(brokk_bifrost_analysis::analyzer::ReadKey::File { .. })
                        )
                })
            {
                return scan_access(
                    state,
                    scoped_file_count,
                    Some("snapshot index does not contain every selected provider file"),
                );
            }
            let selection = index.select(
                plan.structural_access(),
                files,
                plan.has_source_anchors_for(include_inside_decl_anchors),
                cache_ready_before_lookup,
                cancellation,
            );
            if Some(index.content_identity()) != provider.structural_content_identity() {
                return scan_access(
                    state,
                    scoped_file_count,
                    Some("structural analyzed content changed during index selection"),
                );
            }
            match selection {
                Ok(Some(candidates)) => {
                    let Some(workspace_content) = state.analyzer.workspace_content_identity()
                    else {
                        return scan_access(
                            state,
                            scoped_file_count,
                            Some("analyzer states no workspace content identity"),
                        );
                    };
                    if Some(index.content_identity()) != provider.structural_content_identity()
                        || !state.analyzer.workspace_content_matches(workspace_content)
                    {
                        return scan_access(
                            state,
                            scoped_file_count,
                            Some("structural analyzed content changed after index selection"),
                        );
                    }
                    // Observe C# branch obligations at selection, including when
                    // this request has no read ledger. Read dependencies remain
                    // owned by record_index_selection_reads below.
                    if let Some(seed_files) = state.scope.seed_files() {
                        for file in files.unwrap_or(seed_files) {
                            if let Some(key) = provider.structural_file_read_key(file) {
                                state.analyzer.record_read_obligation(&key);
                            }
                        }
                    } else {
                        let key = state
                            .analyzer
                            .workspace_scope_read_key(&[provider.structural_language()]);
                        state.analyzer.record_read_obligation(&key);
                    }
                    let recovered = if state.scope.seed_files().is_none() {
                        let recovered = {
                            let mut inventories = state
                                .structural_recovered_inventories
                                .lock()
                                .expect("recovered inventories mutex poisoned");
                            inventories.get(&(provider.structural_language(), index.content_identity()))
                        .cloned().unwrap_or_else(|| {
                            let outcome = Arc::new(provider.structural_recovered_inventory(
                                Some(&index),
                                brokk_bifrost_analysis::analyzer::structural::provider::StructuralRecoveredInventoryLimits {
                                    max_source_bytes: limits.max_scanned_source_bytes,
                                    max_fact_nodes: limits.max_fact_nodes,
                                }, cancellation));
                            inventories.insert((provider.structural_language(), index.content_identity()), Arc::clone(&outcome));
                            outcome
                        })
                        };
                        brokk_bifrost_analysis::analyzer::structural::provider::record_structural_recovered_inventory(state.analyzer, provider, &recovered);
                        if recovered.paths().is_none() {
                            return scan_access(
                                state,
                                scoped_file_count,
                                Some("recovered inventory unavailable for held index"),
                            );
                        }
                        Some(recovered)
                    } else {
                        // A selected seed scan visits only its selected files;
                        // recovery outside that set is not a dependency.
                        None
                    };
                    record_index_selection_reads(state, provider, &index, files, plan);
                    state
                        .structural_index_session
                        .record_selection(workspace_content);
                    if let Some(profile) = &mut state.profile {
                        let access = &mut profile.access_path;
                        access.record_selected(&format!(
                            "{}:{}",
                            candidates.estimate.kind.label(),
                            candidates.selected
                        ));
                        access.scoped_files = access
                            .scoped_files
                            .saturating_add(candidates.estimate.scoped_files);
                        access.estimated_provider_files = access
                            .estimated_provider_files
                            .saturating_add(candidates.estimate.provider_files);
                        access.scoped_fact_nodes = access
                            .scoped_fact_nodes
                            .saturating_add(candidates.estimate.scoped_fact_nodes);
                        access.candidate_files = access
                            .candidate_files
                            .saturating_add(candidates.estimate.candidate_files);
                        access.candidate_facts = access
                            .candidate_facts
                            .saturating_add(candidates.estimate.candidate_facts);
                        access.selected_terms.extend(
                            candidates.estimate.selected_terms.iter().map(|term| {
                                QueryAccessPathTermProfile {
                                    label: term.label.to_string(),
                                    candidate_facts: term.candidate_facts,
                                }
                            }),
                        );
                        access.source_verification_required |=
                            candidates.estimate.source_verification_required;
                        access.cache_ready_lookups = access.cache_ready_lookups.saturating_add(
                            u64::from(candidates.estimate.cache_ready_before_lookup),
                        );
                    }
                    SeedStructuralAccess::Indexed {
                        recovered,
                        index,
                        candidates: Arc::new(candidates),
                        workspace_content,
                    }
                }
                Ok(None) => {
                    if state.scope.seed_files().is_none() {
                        record_whole_index_scope(state, provider);
                    }
                    scan_access(state, scoped_file_count, None)
                }
                Err(reason) => {
                    if state.scope.seed_files().is_none() {
                        record_whole_index_scope(state, provider);
                    }
                    if reason.contains("cancelled")
                        && let Some(profile) = &mut state.profile
                    {
                        profile.access_path.index_cancelled =
                            profile.access_path.index_cancelled.saturating_add(1);
                    }
                    scan_access(state, scoped_file_count, Some(reason))
                }
            }
        }
        StructuralIndexAcquisition::Unavailable { reason, build, .. } => {
            record_index_build_facts(state.cache_profile.as_mut(), build);
            record_index_build_access(state.profile.as_mut(), build);
            if let Some(profile) = &mut state.profile {
                let access = &mut profile.access_path;
                access.index_misses = access.index_misses.saturating_add(1);
                access.index_builds = access
                    .index_builds
                    .saturating_add(u64::from(build.elapsed_ns > 0));
                access.index_unavailable = access.index_unavailable.saturating_add(1);
                if reason.contains("limit") || reason.contains("retained-byte") {
                    access.index_over_budget = access.index_over_budget.saturating_add(1);
                }
            }
            scan_access(state, scoped_file_count, Some(&reason))
        }
        StructuralIndexAcquisition::Cancelled { build, .. } => {
            record_index_build_facts(state.cache_profile.as_mut(), build);
            record_index_build_access(state.profile.as_mut(), build);
            if let Some(profile) = &mut state.profile {
                let access = &mut profile.access_path;
                access.index_misses = access.index_misses.saturating_add(1);
                access.index_cancelled = access.index_cancelled.saturating_add(1);
                if build.elapsed_ns > 0 {
                    access.index_builds = access.index_builds.saturating_add(1);
                }
            }
            scan_access(
                state,
                scoped_file_count,
                Some("structural index acquisition cancelled"),
            )
        }
    }
}

fn record_whole_index_scope(
    state: &QueryExecutionState<'_>,
    provider: &dyn StructuralFactProvider,
) {
    if brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
        state.analyzer.read_ledger_attached()
    }) {
        brokk_bifrost_analysis::analyzer::workspace_authority::record_workspace_authority_read(
            state.analyzer,
            brokk_bifrost_analysis::analyzer::read_ledger::WorkspaceFactFamily::StructuralPostingIndex,
            brokk_bifrost_analysis::analyzer::workspace_authority::AuthorityInputs::SourceOf(
                &[provider.structural_language()],
            ),
        );
    }
}

fn record_index_selection_reads(
    state: &QueryExecutionState<'_>,
    provider: &dyn StructuralFactProvider,
    index: &SnapshotStructuralIndex,
    files: Option<&[ProjectFile]>,
    plan: &QueryPlan,
) {
    use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
    if !brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
        state.analyzer.read_ledger_attached()
    }) {
        return;
    }
    let Some(workspace_before) = state.analyzer.workspace_content_identity() else {
        state.analyzer.record_unattributed_read();
        return;
    };
    let mut reads = Vec::new();
    if let Some(seed_files) = state.scope.seed_files() {
        for file in files.unwrap_or(seed_files) {
            let Some(key) = provider.structural_file_read_key(file) else {
                state.analyzer.record_unattributed_read();
                return;
            };
            reads.push(key);
        }
    } else {
        use brokk_bifrost_analysis::analyzer::structural::index_query::StructuralPostingTerm;
        let term = certified_name_term(plan);
        let Some((term, authority)) = term
            .zip(provider.structural_selection_authority())
            .filter(|_| provider.structural_inventory_complete())
        else {
            record_whole_index_scope(state, provider);
            return;
        };
        let (names, role) = match term {
            StructuralPostingTerm::ExactName(names) => (names, None),
            StructuralPostingTerm::RoleName { role, names } => (names, Some(*role)),
            _ => unreachable!("selected term is a name posting"),
        };
        for name in names {
            let (digest, paths, kind, question) = if let Some(role) = role {
                let keyword = false;
                let (digest, paths) = index.role_name_inventory(role, name, keyword);
                (
                    digest,
                    paths,
                    LookupKind::StructuralRoleNameInventory,
                    LookupQuestion::StructuralRoleName {
                        language: provider.structural_language(),
                        role,
                        name: name.as_str().into(),
                        keyword,
                        authority,
                    },
                )
            } else {
                let (digest, paths) = index.exact_name_inventory(name);
                (
                    digest,
                    paths,
                    LookupKind::StructuralNameInventory,
                    LookupQuestion::StructuralName {
                        language: provider.structural_language(),
                        name: name.as_str().into(),
                        authority,
                    },
                )
            };
            reads.push(ReadKey::lookup(kind, question, digest));
            for file in paths {
                let Some(key) = provider.structural_file_read_key(&file) else {
                    state.analyzer.record_unattributed_read();
                    return;
                };
                reads.push(key);
            }
        }
        let (digest, paths) = index.unread_item_inventory();
        reads.push(ReadKey::lookup(
            LookupKind::StructuralUnreadItemInventory,
            LookupQuestion::StructuralUnreadItem {
                language: provider.structural_language(),
                authority,
            },
            digest,
        ));
        for file in paths {
            let Some(key) = provider.structural_file_read_key(&file) else {
                state.analyzer.record_unattributed_read();
                return;
            };
            reads.push(key);
        }
    }
    if Some(index.content_identity()) != provider.structural_content_identity()
        || !state.analyzer.workspace_content_matches(workspace_before)
    {
        state.analyzer.record_unattributed_read();
        return;
    }
    for key in reads {
        #[cfg(debug_assertions)]
        {
            let snapshot = record_read_with_ledger_snapshot(state.analyzer, key.clone());
            debug_assert!(snapshot.is_recorded());
        }
        #[cfg(not(debug_assertions))]
        state.analyzer.record_read(key);
    }
}

/// The analyzed files of the languages one seed names.
///
/// An empty `languages` is the whole-workspace inventory. Otherwise the
/// listing comes from the named languages' analyzed sets, so a seed never
/// enumerates a language it did not ask for. The all-language fan-out costs one
/// store scan per delegate (#1738) and records unrelated languages' membership
/// scopes, which used to carry a conditional-gap obligation into the answer
/// (#16598). The batch entry point answers the whole requested set from one
/// fenced listing read, so a warm multi-language seed keeps one store
/// transaction instead of one per language (#16598 review). Sorting and
/// deduplicating the languages keeps the read set canonical; the batch answer
/// is already in the multi-analyzer's whole-listing path order.
pub(super) fn analyzed_files_for_seed_languages(
    analyzer: &dyn IAnalyzer,
    languages: &[Language],
) -> Vec<ProjectFile> {
    let mut languages = languages.to_vec();
    languages.sort_unstable();
    languages.dedup();
    analyzer.analyzed_files_for_languages(&languages)
}

/// The files one seed family enumerates, in the family's own `ProjectFile`
/// order.
///
/// The whole-workspace enumeration filters the analyzer's analyzed file set;
/// a narrowed execution scope filters exactly the files it was handed.
///
/// Neither records a whole-language scope key. The enumeration's dependency is
/// the files it opens, and every one of those records a `File` key when its
/// facts are hydrated. Charging a unit the language scope would make an edit
/// anywhere invalidate every unit of the workspace, which is exactly the reuse
/// the plan exists to keep; and which files a unit is seeded from is the
/// coordinator's enumeration over the head's analyzed files, not an input the
/// unit itself read.
pub(super) fn seed_scan_files(
    state: &QueryExecutionState<'_>,
    languages: &[Language],
    where_globs: &QueryPathScope,
) -> Vec<ProjectFile> {
    let mut files: Vec<ProjectFile> = match state.scope.seed_files() {
        Some(seed_files) => seed_files
            .iter()
            .filter(|file| seed_file_in_scope(file, languages, where_globs))
            .cloned()
            .collect(),
        None => analyzed_files_for_seed_languages(state.analyzer, languages)
            .into_iter()
            .filter(|file| seed_file_in_scope(file, languages, where_globs))
            .collect(),
    };
    files.sort();
    files
}

/// Report every workspace file in the seed's path scope that embeds a requested
/// language in a template format no adapter reads (#11370).
///
/// A Rails view (`.erb`), a Vue or Svelte component, or a Razor page holds
/// code of an analyzed language, but no analyzer reads it. A query over that
/// language would otherwise answer complete without those files. Each one
/// gets its own diagnostic whose withheld rows lie in that file.
///
/// Only a whole-workspace execution reports these. The file listing is an
/// inventory read, and a unit charged with it would be invalidated by any file
/// added anywhere in the workspace, which is the reuse units exist to keep
/// (see [`seed_scan_files`]). A coordinator that runs units owns this report.
pub(super) fn push_unanalyzed_embedding_diagnostics(
    state: &mut QueryExecutionState<'_>,
    languages: &[Language],
    where_globs: &QueryPathScope,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    // A scope-document evaluation names the templates its document admits;
    // any other restricted execution leaves the report to its coordinator.
    let scoped_templates = state.scope.scoped_template_files();
    if (state.scope.seed_files().is_some() || state.scope.workspace_files().is_some())
        && scoped_templates.is_none()
    {
        return;
    }
    let embedded = reference_only_embeddings(languages);
    if embedded.is_empty() {
        return;
    }
    let embedded_extension = |path: &std::path::Path| {
        path.extension().is_some_and(|extension| {
            embedded
                .iter()
                .any(|(embedding, _)| extension.eq_ignore_ascii_case(embedding))
        })
    };
    let gap = |file: &ProjectFile| {
        let extension = file.rel_path().extension()?.to_str()?.to_ascii_lowercase();
        let (_, language) = embedded
            .iter()
            .find(|(embedding, _)| *embedding == extension)?;
        let path = rel_path_string(file);
        if !where_globs.matches(&path) {
            return None;
        }
        Some(unanalyzed_embedding_diagnostic(
            &path,
            &extension,
            *language,
            attributed_rows_path(file),
        ))
    };
    // A scope-document evaluation reports the templates its document admitted
    // when the scope was prepared, not a second live listing.
    if let Some(admitted) = scoped_templates {
        diagnostics.extend(admitted.iter().filter_map(gap));
        return;
    }
    let files = match workspace_template_listing(state.workspace, state.analyzer) {
        Ok(files) => files,
        Err(error) => {
            state.mark_execution_dependent();
            diagnostics.push(QueryExecutionState::diagnostic(
                state.analyzer,
                CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::PathDerivationIncomplete,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "workspace",
                    message: brokk_bifrost_core::bounded_prose!(
                        "could not list workspace files to find unanalyzed embedded templates: {error}"
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
                }),
                Some(DerivationExecutionCause::Provider),
            ));
            return;
        }
    };
    diagnostics.extend(
        files
            .iter()
            .filter(|file| embedded_extension(file.rel_path()))
            .filter_map(gap),
    );
}

/// Coherent workspace file listing for embedded-template discovery.
/// Prefers the workspace generation's immutable membership listing when
/// available (keeping unsliced whole runs, sliced unit merges, PolicyScopeDocument,
/// and Option III resident runs on the exact same snapshot without triggering
/// a live worktree scan on warm hosts), and falls back to
/// `analyzer.project().all_files_shared()`.
pub fn workspace_template_listing(
    workspace: Option<&crate::analyzer::WorkspaceAnalyzer>,
    analyzer: &dyn IAnalyzer,
) -> std::io::Result<Arc<std::collections::BTreeSet<ProjectFile>>> {
    if let Some(project) =
        workspace.and_then(|workspace| workspace.dependency_discovery_project().ok())
    {
        return project.all_files_shared();
    }
    analyzer.project().all_files_shared()
}

pub(super) fn reference_only_embeddings(languages: &[Language]) -> Vec<(&'static str, Language)> {
    Language::ANALYZABLE
        .into_iter()
        .filter(|language| languages.is_empty() || languages.contains(language))
        .flat_map(|language| {
            language
                .reference_only_sibling_extensions()
                .iter()
                .map(move |extension| (*extension, language))
        })
        .collect()
}

pub(super) fn unanalyzed_embedding_diagnostic(
    path: &str,
    extension: &str,
    language: Language,
    withheld_rows_path: Option<String>,
) -> CodeQueryDiagnostic {
    GapCapture::record_gap_site(
        CodeQueryDiagnosticCode::MissingStructuralAdapter,
        unanalyzed_embedding_site(path, extension, language),
    );
    // A supplied path comes from a leaf that proves the omitted embedded
    // source can change rows only in that file.
    let path_proof = withheld_rows_path
        .as_deref()
        .and_then(|path| WorkspaceRelativePath::new(path).ok());
    let local = withheld_rows_path.is_some();
    let diagnostic = CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::for_language(language),
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::MissingStructuralAdapter,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: language.config_label(),
        message: brokk_bifrost_core::bounded_prose!(
            "no adapter reads {} code embedded in .{extension} files; {} was not searched",
            language.config_label(),
            bounded_path_text(path)
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    };
    if local {
        CodeQueryDiagnostic::new_file_gap(diagnostic, path_proof)
    } else {
        CodeQueryDiagnostic::new(diagnostic)
    }
}

pub(super) fn unanalyzed_embedding_site(
    path: &str,
    extension: &str,
    language: Language,
) -> Option<GapSite> {
    WorkspaceRelativePath::new(path).ok().and_then(|path| {
        GapSite::site(
            path,
            None,
            &format!(
                "no adapter reads {} code embedded in .{extension} files",
                language.config_label()
            ),
        )
    })
}

/// Whether a seed's language and path scope covers `source`, selecting the
/// file by `selected_as`: the language the seed family would have selected it
/// by. The structural seed enumerates each provider's owned files, including
/// adopted include fragments, so it selects by the owner's language; the
/// other families select analyzed files by extension (`seed_scan_files`).
///
/// A known-path listing omission is scoped by the language rule that owns the
/// omitted path (`omission_hides_source`), and a language-less seed asks the
/// workspace-level rule. An omission that may hide source anywhere is never
/// narrowed by a language or a `where` scope.
pub(super) fn seed_covers_refused_source(
    source: &RefusedSource,
    selected_as: Language,
    languages: &[Language],
    where_globs: &QueryPathScope,
    present_languages: &std::collections::BTreeSet<Language>,
) -> bool {
    refused_source_covers_scope(source, selected_as, languages, present_languages, |path| {
        where_globs.matches(path)
    })
}

/// The `source_admission_refused` gap naming `source`, attributed to its file.
pub(super) fn refused_source_gap(source: &RefusedSource, attributed: bool) -> CodeQueryDiagnostic {
    GapCapture::record_gap_site(
        CodeQueryDiagnosticCode::SourceAdmissionRefused,
        WorkspaceRelativePath::try_from_path(source.file.rel_path())
            .ok()
            .and_then(|path| {
                GapSite::site(
                    path,
                    None,
                    &format!("source admission refused: {}", source.refusal()),
                )
            }),
    );
    // A root omission changed rows for every file, so it is never attributed
    // even when the seed is value-local. A path-bearing hiding omission only
    // adds rows of files under its path, so it keeps file attribution.
    let attributed = attributed && !source.is_unattributable();
    let path = attributed
        .then(|| WorkspaceRelativePath::try_from_path(source.file.rel_path()).ok())
        .flatten();
    let diagnostic = CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::SourceAdmissionRefused,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: source
            .owner
            .map(Language::config_label)
            .unwrap_or("workspace"),
        message: brokk_bifrost_core::bounded_prose!("{}", source.message()),
        exhausted_roots: Vec::new(),
        // The seed could only gain or change rows in this refused file.
        withheld_rows_path: path.as_ref().map(|path| path.as_str().to_owned()),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    };
    if attributed {
        CodeQueryDiagnostic::new_file_gap(diagnostic, path)
    } else {
        CodeQueryDiagnostic::new(diagnostic)
    }
}

/// Whether one file is inside a seed's declared language and path scope.
fn seed_file_in_scope(
    file: &ProjectFile,
    languages: &[Language],
    where_globs: &QueryPathScope,
) -> bool {
    let language = crate::analyzer::common::language_for_file(file);
    (languages.is_empty() || languages.contains(&language))
        && where_globs.matches(&rel_path_string(file))
}

/// The whole-workspace enumeration the structural seed still needs for its
/// diagnostic-only language walk and its per-provider file counts.
///
/// A unit must see every file here even though it seeds from one: narrowing
/// this walk would change which `MissingStructuralAdapter` diagnostics a unit
/// reports, and diagnostics decide the result's completion.
///
/// When the seed names languages, the walk lists only those languages' files:
/// only a requested language can produce a `MissingStructuralAdapter`
/// diagnostic below, and an all-language listing records unrelated delegates'
/// membership scopes (#16598).
pub(super) fn workspace_files_for_scope<'scope, 'owned>(
    state: &QueryExecutionState<'scope>,
    languages: &[Language],
    owned: &'owned mut Vec<ProjectFile>,
) -> &'owned [ProjectFile]
where
    'scope: 'owned,
{
    match state.scope.workspace_files() {
        Some(files) => files,
        None => {
            *owned = analyzed_files_for_seed_languages(state.analyzer, languages);
            owned
        }
    }
}

/// One structural provider's seed candidates, with the provider's whole file
/// count for the index-admission rule.
///
/// The count stays whole under a narrowed scope: a unit over one seed file
/// must reach the same admission verdict the survey states it reaches (a slice
/// is never viable for an auto index build), so it takes the scan path rather
/// than building an index over its own slice.
pub(super) fn provider_scope_files(
    state: &QueryExecutionState<'_>,
    provider: &dyn StructuralFactProvider,
    language: Language,
    workspace_files: &[ProjectFile],
) -> (Vec<ProjectFile>, usize) {
    let Some(seed_files) = state.scope.seed_files() else {
        let files = provider.structural_files();
        let count = files.len();
        return (files, count);
    };
    // Owned files, as `structural_files` gives the whole execution: an adopted
    // include fragment belongs to the provider that adopted it (#14695). A
    // file no extension claims is the provider's only when the provider or
    // analyzer adopted it (an O(1) ownership lookup in its indexed snapshot);
    // an explicitly scoped fragment nothing includes was never adopted, and
    // the whole scan skips it too.
    let belongs_to_provider = |file: &&ProjectFile| {
        brokk_bifrost_analysis::analyzer::structural::selected_host_languages::provider_accepts_selected_file(
            state.analyzer,
            provider,
            file,
        )
    };
    let files = seed_files
        .iter()
        .filter(belongs_to_provider)
        .cloned()
        .collect();
    let count = workspace_files
        .iter()
        .filter(|file| {
            crate::analyzer::languages::analyzed_file_language(file) == language
                || provider.structural_claims_file(file)
        })
        .count();
    (files, count)
}

/// Derive occurrence rows straight from workspace facts.
///
/// Unlike the structural seed there is no pattern to prune with, so the scope
/// is exactly `where` plus `languages` and the per-file derivation itself is
/// the work. Files are charged against the scanned-file budget so an
/// unconstrained occurrence query degrades the same way an unconstrained
/// structural one does, and every file whose adapter cannot classify a role the
/// filter names contributes a capability diagnostic rather than silence.
pub(super) fn execute_occurrence_seed(
    seed: &OccurrenceSeed,
    terminal_cap: Option<usize>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> PlanExecution {
    let Some(desired_rows) = desired_seed_rows(terminal_cap, state, limits, diagnostics) else {
        return PlanExecution::truncated();
    };

    push_unanalyzed_embedding_diagnostics(state, &seed.languages, &seed.where_globs, diagnostics);
    let files = seed_scan_files(state, &seed.languages, &seed.where_globs);

    let mut rows: Vec<PipelineRow> = Vec::new();
    let mut indexes: HashMap<PipelineKey, usize> = HashMap::default();
    let mut truncated = false;
    let mut reservations = (
        MemoryReservation::new(state.memory_budget.clone()),
        MemoryReservation::new(state.memory_budget.clone()),
    );
    let mut visited_rows = 0;
    for file in files {
        match scan_seed_file(state, limits, diagnostics) {
            SeedFileScanStatus::Scanned => {}
            SeedFileScanStatus::BudgetExhausted => {
                truncated = true;
                break;
            }
            SeedFileScanStatus::Cancelled => return PlanExecution::cancelled(),
        }

        let Some(result) = state.occurrence_cache.rows_for_file(
            state.analyzer,
            &file,
            &seed.filter,
            state.cancellation,
        ) else {
            return PlanExecution::cancelled();
        };
        state
            .occurrence_cache
            .report_local_completeness(&file, &result, &seed.filter, diagnostics);
        for row in occurrences::select_rows(&result, &seed.filter) {
            if !record_seed_row(
                &mut rows,
                &mut indexes,
                &mut visited_rows,
                &mut reservations,
                diagnostics,
                state,
                desired_rows,
                || {
                    Some(PipelineValue::Occurrence(OccurrenceValue {
                        row: Arc::new(row.clone()),
                    }))
                },
            ) {
                truncated = true;
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget),
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::OccurrenceRowBudgetExhausted,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "workspace",
                    message: brokk_bifrost_core::bounded_prose!(
                        "occurrence seed reached its {desired_rows}-row cap; narrow the filter, languages, or where globs"
                    ),
                exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
                }));
                break;
            }
        }
        if truncated {
            break;
        }
    }

    PlanExecution::new(rows, truncated, reservations.0)
}

/// Which lexical-environment row family a seed scan produces.
pub(super) enum EnvironmentSeedKind<'a> {
    Scopes(&'a ScopeFilter),
    Bindings(&'a BindingFilter),
}

/// Scan the workspace for lexical scope or binding rows (#1474).
///
/// Structurally identical to the occurrence seed scan: file selection, the
/// per-file scanned-file charge, the row cap, and per-file capability
/// diagnostics. The two families share it because they share one producer, one
/// budget and one honesty rule; only which rows are selected differs.
pub(super) fn execute_environment_seed(
    kind: EnvironmentSeedKind<'_>,
    where_globs: &QueryPathScope,
    languages: &[Language],
    terminal_cap: Option<usize>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> PlanExecution {
    let Some(desired_rows) = desired_seed_rows(terminal_cap, state, limits, diagnostics) else {
        return PlanExecution::truncated();
    };

    push_unanalyzed_embedding_diagnostics(state, languages, where_globs, diagnostics);
    let files = seed_scan_files(state, languages, where_globs);

    let required_axes = match kind {
        EnvironmentSeedKind::Scopes(_) => environment::SCOPE_QUERY_AXES,
        EnvironmentSeedKind::Bindings(_) => environment::BINDING_QUERY_AXES,
    };
    let mut rows: Vec<PipelineRow> = Vec::new();
    let mut indexes: HashMap<PipelineKey, usize> = HashMap::default();
    let mut truncated = false;
    let mut reservations = (
        MemoryReservation::new(state.memory_budget.clone()),
        MemoryReservation::new(state.memory_budget.clone()),
    );
    let mut visited_rows = 0_usize;
    for file in files {
        match scan_seed_file(state, limits, diagnostics) {
            SeedFileScanStatus::Scanned => {}
            SeedFileScanStatus::BudgetExhausted => {
                truncated = true;
                break;
            }
            SeedFileScanStatus::Cancelled => return PlanExecution::cancelled(),
        }

        let result = state
            .environment_cache
            .environment_for(state.analyzer, &file);
        let diagnostic_start = diagnostics.len();
        state.environment_cache.report_local_completeness(
            &file,
            &result,
            required_axes,
            diagnostics,
        );
        if matches!(kind, EnvironmentSeedKind::Bindings(_)) {
            state.environment_cache.record_binding_seed_gap(
                &file,
                &result,
                &diagnostics[diagnostic_start..],
            );
        }
        let joined_scopes = state.environment_cache.joined_scopes(state.analyzer, &file);
        let values: Box<dyn Iterator<Item = (PipelineValue, bool)> + '_> = match kind {
            EnvironmentSeedKind::Scopes(filter) => {
                Box::new(environment::select_scopes(&result, filter).map(|index| {
                    (
                        PipelineValue::LexicalScope(ScopeValue {
                            file: file.clone(),
                            result: Arc::clone(&result),
                            index,
                        }),
                        joined_scopes
                            .as_ref()
                            .is_none_or(|joined| joined.contains(&index)),
                    )
                }))
            }
            EnvironmentSeedKind::Bindings(filter) => {
                Box::new(environment::select_bindings(&result, filter).map(|index| {
                    (
                        PipelineValue::Binding(BindingValue {
                            file: file.clone(),
                            result: Arc::clone(&result),
                            index,
                            shadowed: false,
                            reached_from: None,
                        }),
                        true,
                    )
                }))
            }
        };
        for (value, retain) in values {
            if !record_seed_row(
                &mut rows,
                &mut indexes,
                &mut visited_rows,
                &mut reservations,
                diagnostics,
                state,
                desired_rows,
                || retain.then_some(value),
            ) {
                truncated = true;
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget),
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::EnvironmentRowBudgetExhausted,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "workspace",
                    message: brokk_bifrost_core::bounded_prose!(
                        "lexical environment seed reached its {desired_rows}-row cap; narrow the filter, languages, or where globs"
                    ),
                exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
                }));
                break;
            }
        }
        if truncated {
            break;
        }
    }

    PlanExecution::new(rows, truncated, reservations.0)
}

pub(super) enum MaterializationSeedKind<'a> {
    GenerationSites(&'a brokk_bifrost_rql::GenerationSiteFilter),
    Exports(&'a brokk_bifrost_rql::ExportFilter),
}

/// Scan the workspace for generation-site or export rows (#1476).
///
/// Structurally identical to the environment seed scan: file selection, the
/// per-file scanned-file charge, the row cap, and per-file capability
/// diagnostics.
pub(super) fn execute_materialization_seed(
    kind: MaterializationSeedKind<'_>,
    where_globs: &QueryPathScope,
    languages: &[Language],
    terminal_cap: Option<usize>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> PlanExecution {
    let Some(desired_rows) = desired_seed_rows(terminal_cap, state, limits, diagnostics) else {
        return PlanExecution::truncated();
    };

    push_unanalyzed_embedding_diagnostics(state, languages, where_globs, diagnostics);
    let files = seed_scan_files(state, languages, where_globs);

    let required_axes = match kind {
        MaterializationSeedKind::GenerationSites(_) => materialization::GENERATION_SITE_QUERY_AXES,
        MaterializationSeedKind::Exports(_) => materialization::EXPORT_QUERY_AXES,
    };
    let mut rows: Vec<PipelineRow> = Vec::new();
    let mut indexes: HashMap<PipelineKey, usize> = HashMap::default();
    let mut truncated = false;
    let mut reservations = (
        MemoryReservation::new(state.memory_budget.clone()),
        MemoryReservation::new(state.memory_budget.clone()),
    );
    let mut visited_rows = 0;
    for file in files {
        match scan_seed_file(state, limits, diagnostics) {
            SeedFileScanStatus::Scanned => {}
            SeedFileScanStatus::BudgetExhausted => {
                truncated = true;
                break;
            }
            SeedFileScanStatus::Cancelled => return PlanExecution::cancelled(),
        }

        let result = state
            .materialization_cache
            .materialization_for(state.analyzer, &file);
        state
            .materialization_cache
            .report_completeness(&file, &result, required_axes, diagnostics);
        let values: Box<dyn Iterator<Item = PipelineValue> + '_> = match kind {
            MaterializationSeedKind::GenerationSites(filter) => Box::new(
                materialization::select_generation_sites(&result, filter).map(|index| {
                    PipelineValue::GenerationSite(materialization::GenerationSiteValue {
                        file: file.clone(),
                        result: Arc::clone(&result),
                        index,
                    })
                }),
            ),
            MaterializationSeedKind::Exports(filter) => Box::new(
                materialization::select_exports(&result, filter).map(|index| {
                    PipelineValue::Export(materialization::ExportValue {
                        file: file.clone(),
                        result: Arc::clone(&result),
                        index,
                    })
                }),
            ),
        };
        for value in values {
            if !record_seed_row(
                &mut rows,
                &mut indexes,
                &mut visited_rows,
                &mut reservations,
                diagnostics,
                state,
                desired_rows,
                || Some(value),
            ) {
                truncated = true;
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget),
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::MaterializationRowBudgetExhausted,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "workspace",
                    message: brokk_bifrost_core::bounded_prose!(
                        "materialization seed reached its {desired_rows}-row cap; narrow the filter, languages, or where globs"
                    ),
                exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
                }));
                break;
            }
        }
        if truncated {
            break;
        }
    }

    PlanExecution::new(rows, truncated, reservations.0)
}

pub(super) fn execute_path_seed(
    filter: &PathFilter,
    where_globs: &QueryPathScope,
    languages: &[Language],
    terminal_cap: Option<usize>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> PlanExecution {
    let Some(desired_rows) = desired_seed_rows(terminal_cap, state, limits, diagnostics) else {
        return PlanExecution::truncated();
    };

    push_unanalyzed_embedding_diagnostics(state, languages, where_globs, diagnostics);
    let files = seed_scan_files(state, languages, where_globs);

    let mut rows: Vec<PipelineRow> = Vec::new();
    let mut indexes: HashMap<PipelineKey, usize> = HashMap::default();
    let mut truncated = false;
    let mut reservations = (
        MemoryReservation::new(state.memory_budget.clone()),
        MemoryReservation::new(state.memory_budget.clone()),
    );
    let mut visited_rows = 0;
    for file in files {
        match scan_seed_file(state, limits, diagnostics) {
            SeedFileScanStatus::Scanned => {}
            SeedFileScanStatus::BudgetExhausted => {
                truncated = true;
                break;
            }
            SeedFileScanStatus::Cancelled => return PlanExecution::cancelled(),
        }

        let Some(result) =
            state
                .path_cache
                .paths_for(state.analyzer, &file, false, state.cancellation)
        else {
            return PlanExecution::cancelled();
        };
        state.path_cache.report_completeness(
            state.analyzer,
            &file,
            &result,
            PATH_QUERY_AXES,
            diagnostics,
        );
        let values = result
            .paths
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                filter
                    .min_segments
                    .is_none_or(|minimum| row.segment_count >= minimum)
            })
            .map(|(index, _)| {
                PipelineValue::QualifiedPath(PathValue {
                    file: file.clone(),
                    result: Arc::clone(&result),
                    index,
                })
            });
        for value in values {
            if !record_seed_row(
                &mut rows,
                &mut indexes,
                &mut visited_rows,
                &mut reservations,
                diagnostics,
                state,
                desired_rows,
                || Some(value),
            ) {
                truncated = true;
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget),
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::EnvironmentRowBudgetExhausted,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "workspace",
                    message: brokk_bifrost_core::bounded_prose!(
                        "qualified path seed reached its {desired_rows}-row cap; narrow the filter, languages, or where globs"
                    ),
                exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
                }));
                break;
            }
        }
        if truncated {
            break;
        }
    }

    PlanExecution::new(rows, truncated, reservations.0)
}
/// Report a file whose recovered syntax could hide a node `seed` selects
/// (#3777). The file is still searched: a row found in it is real, but no row
/// is not a complete answer for it. Which regions count is
/// [`RecoveredRegion::may_hide`]'s rule for the seed's selected kinds.
fn push_recovered_syntax_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    seed: &CodeQuerySeed,
    language: Language,
    file: &ProjectFile,
    regions: &[RecoveredRegion],
) {
    let hiding = regions
        .iter()
        .filter(|region| region.may_hide(&seed.root.kinds, language))
        .collect::<Vec<_>>();
    if hiding.is_empty() {
        return;
    }
    // The stored recovery range has no end column. Its start line is an
    // exact origin on both index-only and source-loaded paths, without an
    // extra read or an unprovable claim about the exclusive end.
    for region in &hiding {
        let location = u32::try_from(region.range.start_line)
            .ok()
            .and_then(|line| GapSiteLocation::new(None, Some((line, line))));
        GapCapture::record_gap_site(
            CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete,
            WorkspaceRelativePath::try_from_path(file.rel_path())
                .ok()
                .and_then(|path| {
                    GapSite::site(
                        path,
                        location,
                        "parser recovery may hide selected structural facts",
                    )
                }),
        );
    }
    let selected = if seed.root.kinds.is_empty() {
        "node of any kind".to_string()
    } else {
        let kinds = seed
            .root
            .kinds
            .iter()
            .map(|kind| format!("`{}`", kind.label()))
            .collect::<Vec<_>>();
        format!("{} node", kinds.join(" or "))
    };
    let reason = format!(
        "parser error recovery may have left a selected {selected} without a structural fact, so the structural selection is incomplete for {}",
        rel_path_string(file)
    );
    // One line per region, bounded so a policy report keeps the prose; the
    // complete set is the file's recovered-region rows in the store.
    let noun = if hiding.len() == 1 {
        "recovered region"
    } else {
        "recovered regions"
    };
    let mut original = format!("{reason}: {} {noun}", hiding.len());
    for (index, region) in hiding.iter().enumerate() {
        let containment = match region.inside_callable {
            Some(true) => "inside a callable",
            Some(false) => "outside every callable",
            None => "callable containment unanswered",
        };
        let line = format!(
            "\n- lines {}-{}, bytes {}..{}, {containment}",
            region.range.start_line,
            region.range.end_line,
            region.range.start_byte,
            region.range.end_byte
        );
        let elision = format!("\n- [{} more]", hiding.len() - index);
        if original.len() + line.len() + elision.len() > MAX_DIAGNOSTIC_LIST_MESSAGE_BYTES {
            original.push_str(&elision);
            break;
        }
        original.push_str(&line);
    }
    let message = brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
        format_args!("{original}"),
        format_args!("{reason}: {} {noun}", hiding.len()),
        hiding.iter(),
    );
    diagnostics.push(CodeQueryDiagnostic::new_file_gap(
        CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: language.config_label(),
            message,
            exhausted_roots: Vec::new(),
            // Recovery can only change the presence or value of seed rows
            // in this file (#11673).
            withheld_rows_path: attributed_rows_path(file),
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        },
        WorkspaceRelativePath::try_from_path(file.rel_path()).ok(),
    ));
}

/// These domains never outlive one query. No persisted structural field or
/// singular role is synthesized by this negative proof (#5964).
pub(super) struct ComparisonChainOperators {
    source: crate::analyzer::semantic::ContentIdentity,
    domains: Option<HashMap<(usize, usize), Vec<ComparisonOperator>>>,
}

pub(super) fn collect_comparison_chain_operators(
    facts: &FileFacts,
    prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    spec: &dyn brokk_bifrost_core::analyzer::structural::spec::StructuralSpec,
    step: &mut dyn FnMut() -> bool,
) -> Option<HashMap<(usize, usize), Vec<ComparisonOperator>>> {
    use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, try_walk_named_tree_preorder};

    if !step() || prepared.source() != facts.source() || prepared.tree().root_node().has_error() {
        return None;
    }
    let mut wanted = HashMap::default();
    for fact in facts.nodes() {
        if !step() {
            return None;
        }
        if fact.kind == NormalizedKind::ComparisonChain {
            wanted.insert((fact.range.start_byte, fact.range.end_byte), fact.range);
        }
    }
    let mut domains = HashMap::default();
    try_walk_named_tree_preorder(prepared.tree().root_node(), true, |node| {
        if !step() {
            return Err(());
        }
        let range = (node.start_byte(), node.end_byte());
        if let Some(expected) = wanted.get(&range) {
            if *expected
                != brokk_bifrost_core::analyzer::structural::adapter_helpers::node_range(node)
            {
                return Err(());
            }
            let operators = spec.comparison_operator_spans(node, step).ok_or(())?;
            if operators.len() < 2 {
                return Err(());
            }
            let mut previous_end = range.0;
            for operator in &operators {
                let operator = &operator.span;
                if !step()
                    || operator.start_byte < previous_end
                    || operator.start_byte >= operator.end_byte
                    || operator.end_byte > range.1
                    || facts
                        .source()
                        .get(operator.start_byte..operator.end_byte)
                        .is_none()
                {
                    return Err(());
                }
                previous_end = operator.end_byte;
            }
            if !step() {
                return Err(());
            }
            domains.insert(range, operators);
        }
        Ok(WalkControl::Continue)
    })
    .ok()?;
    (step() && !wanted.is_empty() && domains.len() == wanted.len()).then_some(domains)
}

#[allow(clippy::too_many_arguments)]
fn push_comparison_chain_roles_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    seed: &CodeQuerySeed,
    seed_value_local: bool,
    file: &ProjectFile,
    facts: &FileFacts,
    provider: &dyn StructuralFactProvider,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
) -> SeedFileScanStatus {
    let language = provider.structural_language();
    if language != Language::Python {
        return SeedFileScanStatus::Scanned;
    }
    let mut stop = SeedFileScanStatus::Scanned;
    let Some(demands) = ({
        // The demand inventory walks the compiled query pattern, never
        // source facts, so it must not charge fact_nodes: charging it would
        // tax every comparison-free Python query with pattern-compilation
        // overhead. Cancellation stays responsive through the walk.
        let mut inventory_step = || {
            if !matches!(stop, SeedFileScanStatus::Scanned) {
                return false;
            }
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                stop = SeedFileScanStatus::Cancelled;
                return false;
            }
            true
        };
        super::super::planner::comparison_chain_role_demands(seed, &mut inventory_step)
    }) else {
        return stop;
    };
    if demands.is_empty() {
        return SeedFileScanStatus::Scanned;
    }
    let mut step = || {
        if !matches!(stop, SeedFileScanStatus::Scanned) {
            return false;
        }
        if state
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            stop = SeedFileScanStatus::Cancelled;
            return false;
        }
        let mut projected = state.budget;
        projected.fact_nodes = projected.fact_nodes.saturating_add(1);
        if let Some(lease) = &state.parallel_seed_budget {
            match lease.admit(projected) {
                FairSeedBudgetAdmission::Admitted => {}
                FairSeedBudgetAdmission::Rejected(global) => {
                    push_budget_diagnostic(
                        diagnostics,
                        &global,
                        limits,
                        Some(&state.budget),
                        "structural_candidate_scan",
                    );
                    stop = SeedFileScanStatus::BudgetExhausted;
                    return false;
                }
                FairSeedBudgetAdmission::Cancelled => {
                    stop = SeedFileScanStatus::Cancelled;
                    return false;
                }
            }
        } else if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            projected
                .fact_nodes
                .saturating_add(projected.examined_references),
            limits.max_fact_nodes,
        )
        .try_allow(0)
        .is_err()
        {
            push_budget_diagnostic(
                diagnostics,
                &projected,
                limits,
                Some(&state.budget),
                "structural_candidate_scan",
            );
            stop = SeedFileScanStatus::BudgetExhausted;
            return false;
        }
        state.budget.fact_nodes = projected.fact_nodes;
        true
    };
    // Demand collection is a necessary-condition analysis only. An opaque
    // occurrence prevents discharge, including Boolean and negative contexts.
    let domains = if demands.iter().all(Option::is_some) {
        if !step() {
            return stop;
        }
        let cached = state
            .comparison_chain_operators
            .get(file)
            .filter(|cached| cached.source == facts.source_identity())
            .cloned();
        match cached {
            Some(cached) => Some(cached),
            None => {
                let (domains, cacheable) = match provider.structural_syntax_limited(
                    file,
                    facts.source().len(),
                    state.cancellation,
                ) {
                    super::super::provider::StructuralSyntaxLimitedOutcome::Available(syntax) => (
                        brokk_bifrost_analysis::analyzer::structural_spec_for(language).and_then(
                            |spec| {
                                collect_comparison_chain_operators(
                                    facts,
                                    syntax.prepared(),
                                    spec,
                                    &mut step,
                                )
                            },
                        ),
                        true,
                    ),
                    super::super::provider::StructuralSyntaxLimitedOutcome::Exceeded { .. }
                    | super::super::provider::StructuralSyntaxLimitedOutcome::Unavailable => {
                        (None, true)
                    }
                    super::super::provider::StructuralSyntaxLimitedOutcome::Stopped(_) => {
                        (None, false)
                    }
                    super::super::provider::StructuralSyntaxLimitedOutcome::Cancelled => {
                        return SeedFileScanStatus::Cancelled;
                    }
                };
                if !step() {
                    return stop;
                }
                let cached = Arc::new(ComparisonChainOperators {
                    source: facts.source_identity(),
                    domains,
                });
                if cacheable {
                    state
                        .comparison_chain_operators
                        .insert(file.clone(), Arc::clone(&cached));
                }
                Some(cached)
            }
        }
    } else {
        None
    };
    let mut ranges = Vec::new();
    for fact in facts.nodes() {
        if !step() {
            return stop;
        }
        if fact.kind != NormalizedKind::ComparisonChain {
            continue;
        }
        let range = (fact.range.start_byte, fact.range.end_byte);
        let operators = domains
            .as_ref()
            .and_then(|cached| cached.domains.as_ref())
            .and_then(|domains| domains.get(&range));
        let mut impossible = operators.is_some();
        for demand in &demands {
            let Some(demand) = demand else {
                impossible = false;
                break;
            };
            let Some(operators) = operators else {
                impossible = false;
                break;
            };
            for operator in operators {
                if !step() {
                    return stop;
                }
                let text = operator.span.text(facts.source());
                let name = operator_name(operator.canonical_name, text);
                if demand.name_text_matches(Some(name), text) {
                    impossible = false;
                    break;
                }
            }
            if !impossible {
                break;
            }
        }
        if !impossible {
            ranges.push(range);
        }
    }
    if !step() {
        return stop;
    }
    if ranges.is_empty() {
        return SeedFileScanStatus::Scanned;
    }
    for range in &ranges {
        let start = facts.line_column_of_byte(range.0).0;
        let end_byte = if range.1 > range.0 {
            range.1 - 1
        } else {
            range.0
        };
        let end = facts.line_column_of_byte(end_byte).0;
        let location = u32::try_from(start)
            .ok()
            .zip(u32::try_from(end).ok())
            .and_then(|lines| GapSiteLocation::new(None, Some(lines)));
        GapCapture::record_gap_site(
            CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
            WorkspaceRelativePath::try_from_path(file.rel_path())
                .ok()
                .and_then(|path| {
                    GapSite::site(
                        path,
                        location,
                        "Python comparison chains do not expose the requested structural roles",
                    )
                }),
        );
    }
    // No matcher or capture state was evaluated by this negative proof.
    let _proof = seed_value_local.then(|| {
        GapCapture::local_diagnostic_proof(
            CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
            WorkspaceRelativePath::try_from_path(file.rel_path()).ok(),
        )
    });
    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: language.config_label(),
        message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
            format_args!(
                "Python comparison chains do not expose singular left/right/operator roles required by this query in {} at byte ranges {ranges:?}",
                rel_path_string(file)
            ),
            format_args!(
                "Python comparison chains do not expose singular left/right/operator roles required by this query in {}",
                rel_path_string(file)
            ),
            ranges.iter(),
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: seed_value_local.then(|| attributed_rows_path(file)).flatten(),
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
    }));
    SeedFileScanStatus::Scanned
}

pub(super) fn execute_seed(
    seed: &CodeQuerySeed,
    terminal_cap: Option<usize>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> PlanExecution {
    let mut seed_diagnostics = Vec::new();
    let result = {
        let mut scoped = state.enter_isolated_reporting_scope();
        execute_seed_in_scope(
            seed,
            terminal_cap,
            &mut scoped,
            limits,
            &mut seed_diagnostics,
        )
    };
    for diagnostic in seed_diagnostics {
        if diagnostic.code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted {
            render::merge_budget_diagnostic(diagnostics, diagnostic);
        } else {
            diagnostics.push(diagnostic);
        }
    }
    result
}

fn execute_seed_in_scope(
    seed: &CodeQuerySeed,
    terminal_cap: Option<usize>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> PlanExecution {
    let seed_key = if state.scope.sink_sites.is_some() {
        format!("reached-sink:{}", seed.canonical_cache_key())
    } else {
        seed.canonical_cache_key()
    };
    let seed_identity = seed_key.clone();
    let cache_key = state.seed_memo_enabled.then_some(seed_key);
    let parallel_budget = state.parallel_seed_budget.clone();
    if parallel_budget.is_some() {
        debug_assert!(
            state
                .seed_cache
                .read(&memo_attribution(state.analyzer), |cache| cache.is_empty()),
            "parallel seed branches start with disjoint empty request caches"
        );
    }
    let pipeline_limit = parallel_budget
        .as_ref()
        .map_or(limits.max_pipeline_rows, |lease| {
            lease.coordinator.maximum_pipeline_rows()
        });
    let budget_cap = pipeline_limit.saturating_sub(state.budget.pipeline_rows);
    let desired_rows = terminal_cap.unwrap_or(budget_cap).min(budget_cap);
    let capped_by_budget = terminal_cap.is_none_or(|cap| budget_cap <= cap);
    let mut replay_reservation = MemoryReservation::new(state.memory_budget.clone());
    let cached = cache_key.as_ref().and_then(|cache_key| {
        state
            .seed_cache
            .read(&memo_attribution(state.analyzer), |cache| {
                let cached = cache.get(cache_key)?;
                let mut rows = Vec::new();
                let mut refusal = None;
                for row in cached.rows.iter().take(desired_rows) {
                    if let Err(exceeded) = replay_reservation.reserve(row.tracked_bytes) {
                        refusal = Some(exceeded);
                        break;
                    }
                    rows.push(row.clone());
                }
                Some((
                    rows,
                    cached.rows.len(),
                    cached.complete,
                    cached.truncated,
                    cached.diagnostics.clone(),
                    cached.gap_receipt.clone(),
                    cached.gap_evidence.clone(),
                    cached.gap_sites.clone(),
                    cached.seed_identity.clone(),
                    refusal,
                ))
            })
    });
    if let Some((
        rows,
        cached_len,
        complete,
        cached_truncated,
        cached_diagnostics,
        receipt,
        evidence,
        gap_sites,
        cached_identity,
        None,
    )) = cached
    {
        if let Some(profile) = &mut state.cache_profile {
            profile.seed_result.record_hit(complete, cached_len);
        }
        GapCapture::absorb_current(evidence.clone());
        GapCapture::absorb_gap_sites(Arc::unwrap_or_clone(gap_sites));
        diagnostics.extend(cached_diagnostics);
        let locally_capped = capped_by_budget && cached_len > desired_rows;
        let truncated = cached_truncated || locally_capped;
        state.budget.pipeline_rows = state.budget.pipeline_rows.saturating_add(rows.len());
        if locally_capped {
            push_pipeline_budget_diagnostic(diagnostics, &state.budget);
        }
        let mut execution = PlanExecution::new(rows, truncated, replay_reservation);
        execution.gap_receipt = execution.gap_receipt.union(receipt);
        execution.gap_evidence = evidence;
        execution.seed_identity = Some(cached_identity);
        return execution;
    } else if cached.is_some() {
        // Replay itself needs a second copy. Release the partial replay and
        // rebuild from the seed with the memo's charge returned to the grant.
        drop(cached);
        replay_reservation.release_all();
        state.evict_seed_cache();
    }
    if cache_key.is_some()
        && let Some(profile) = &mut state.cache_profile
    {
        profile.seed_result.record_miss();
    }
    if desired_rows == 0 {
        push_pipeline_budget_diagnostic(diagnostics, &state.budget);
        return PlanExecution::truncated();
    }

    let diagnostic_start = diagnostics.len();
    // Typed source relations are constraints on the root seed. The ordinary
    // matcher still verifies the root kind and all other pattern fields,
    // while the relation evaluator supplies exact AST spans. Clear the fields
    // in the private matcher copy so they cannot affect generic structural
    // planning or be silently treated as ordinary predicates.
    let language_rule = seed.root.language_rule;
    let body_state = seed.root.body_state;
    let body_owner = seed.root.body_owner;
    let body_relation = body_state.is_some() || body_owner.is_some();
    let has_custom_rule = language_rule.is_some() || body_relation;
    let mut matcher_seed = seed.clone();
    matcher_seed.root.language_rule = None;
    matcher_seed.root.body_state = None;
    matcher_seed.root.body_owner = None;
    let plan = QueryPlan::for_query(&matcher_seed);
    let analyzer = state.analyzer;
    let mut providers = analyzer.structural_fact_providers();
    providers.sort_by_key(|provider| provider.structural_language());
    providers.retain(|provider| {
        seed.languages.is_empty() || seed.languages.contains(&provider.structural_language())
    });

    let unrestricted_explicit_scope = !seed.languages.is_empty()
        && seed.where_globs.is_empty()
        && state.scope.seed_files().is_none();
    let mut owned_workspace_files = Vec::new();
    let workspace_files = if unrestricted_explicit_scope {
        &[]
    } else {
        workspace_files_for_scope(state, &seed.languages, &mut owned_workspace_files)
    };
    let mut scoped_languages = BTreeSet::new();
    for file in workspace_files {
        if state
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            return PlanExecution::cancelled();
        }
        let language = crate::analyzer::languages::analyzed_file_language(file);
        let requested = seed.languages.is_empty() || seed.languages.contains(&language);
        if requested && file_matches_globs(file, seed) {
            scoped_languages.insert(language);
        }
    }

    let mut supported = BTreeSet::new();
    let mut provider_scopes = Vec::new();
    let needs_legacy_kwarg = plan.features().constrains_role(Role::Kwarg);
    for provider in providers {
        let language = provider.structural_language();
        supported.insert(language);
        let explicitly_requested = seed.languages.contains(&language);
        let certified_selection = state.scope.seed_files().is_none()
            && seed.where_globs.is_empty()
            && provider.structural_inventory_complete()
            && provider.structural_selection_authority().is_some()
            && certified_name_term(&plan).is_some();
        let provider_caps = super::super::matcher::MatcherProviderCapabilities::from_provider(
            provider,
            needs_legacy_kwarg,
        );
        let cached_unsupported = std::cell::OnceCell::new();
        let unsupported = || {
            cached_unsupported.get_or_init(|| {
                render::provider_unsupported_features_with_kwarg(
                    provider,
                    plan.features(),
                    needs_legacy_kwarg.then_some(provider_caps.legacy_kwarg_supported),
                )
            })
        };
        let unsupported_features = || {
            unsupported()
                .clone()
                .into_diagnostics(language)
                .into_iter()
                .map(|diagnostic| {
                    GapCapture::record_gap_site(
                        CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
                        Some(GapSite::run(&diagnostic.message())),
                    );
                    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                        origin_paths: DiagnosticOriginPaths::Global,
                        ambiguity_sites: Vec::new(),
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        undecided_call_sites: Default::default(),
                        call_relation_facts: None,
                        uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                        related: Vec::new(),
                        source: None,
                        code: CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: diagnostic.language().config_label(),
                        message: brokk_bifrost_core::bounded_prose!("{}", diagnostic.message()),
                        exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                    })
                })
        };
        // A policy query does not take this shortcut, because it exists only once
        // some query has built the index (#22837).
        if unrestricted_explicit_scope
            && state.access_mode != StructuralAccessMode::EagerAuto
            && !certified_selection
            && !plan.structural_access().terms().is_empty()
            && let Some(index) = ready_seed_index(provider, state)
        {
            // Each provider reports its unsupported features once: here for
            // the indexed path, or below for the scoped path.
            if explicitly_requested {
                diagnostics.extend(unsupported_features());
            }
            let access = prepare_seed_access(
                provider,
                index.file_count(),
                None,
                &plan,
                !super::relations::declaration_owner_may_be_non_lexical(language),
                state,
                Some(index),
                limits,
            );
            let mut files: Vec<ProjectFile> = match &access {
                // A node that syntax recovery removed has no posting, so the
                // candidate files cannot name a file whose recovered regions
                // may hide the selection. The loop below reports such a file
                // before it skips it for having no candidates (#3777). The
                // recovered set reuses the already-held index (#15246).
                SeedStructuralAccess::Indexed {
                    candidates,
                    recovered,
                    index,
                    ..
                } => candidates
                    .files()
                    .chain(
                        recovered
                            .as_ref()
                            .expect("unrestricted indexed scan has an inventory")
                            .paths()
                            .expect("complete indexed inventory")
                            .iter(),
                    )
                    .chain(index.files_with_unread_item_regions())
                    .cloned()
                    .collect(),
                SeedStructuralAccess::Scan => {
                    let (mut files, _) =
                        provider_scope_files(state, provider, language, workspace_files);
                    files.retain(|file| file_matches_globs(file, seed));
                    files
                }
            };
            files.sort();
            files.dedup();
            provider_scopes.push((language, provider, files, access, provider_caps));
            continue;
        }
        // Select from a complete posting before enumerating the provider's whole
        // scope; enumeration itself records a Scope read for a scan. A language
        // that cannot express part of the query stays on the scan path unless it
        // was requested explicitly: whether it reports the unsupported feature
        // depends on whether it has scoped files, which only the scan can tell,
        // and the posting cannot hold matches its adapter cannot represent.
        if certified_selection && (explicitly_requested || unsupported().is_empty()) {
            let access = prepare_seed_access(
                provider,
                0,
                None,
                &plan,
                !super::relations::declaration_owner_may_be_non_lexical(language),
                state,
                None,
                limits,
            );
            if let SeedStructuralAccess::Indexed {
                candidates,
                recovered,
                index,
                ..
            } = &access
            {
                if explicitly_requested {
                    diagnostics.extend(unsupported_features());
                }
                let mut files: Vec<ProjectFile> = candidates
                    .files()
                    .chain(
                        recovered
                            .as_ref()
                            .expect("unrestricted indexed scan has an inventory")
                            .paths()
                            .expect("complete indexed inventory")
                            .iter(),
                    )
                    .chain(index.files_with_unread_item_regions())
                    .cloned()
                    .collect();
                files.sort();
                files.dedup();
                provider_scopes.push((language, provider, files, access, provider_caps));
                continue;
            }
        }
        let (mut files, provider_file_count) =
            provider_scope_files(state, provider, language, workspace_files);
        files.retain(|file| file_matches_globs(file, seed));
        files.sort();
        let had_files = !files.is_empty();
        let mut force_scan = false;
        if state.scope.seed_files().is_some() {
            let domain_proof = provider.structural_selected_seed_domain_proof(&files);
            force_scan = domain_proof.requires_scan;
            if !domain_proof.excluded_selected_files.is_empty() {
                let ledger_attached =
                    brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
                        state.analyzer.read_ledger_attached()
                    });
                for file in &domain_proof.excluded_selected_files {
                    if let Some(key) = provider.structural_file_read_key(file) {
                        state.analyzer.record_read_obligation(&key);
                        if ledger_attached {
                            state.analyzer.record_read(key);
                        }
                    } else if ledger_attached {
                        state.analyzer.record_unattributed_read();
                    }
                }
                files.retain(|file| !domain_proof.excluded_selected_files.contains(file));
            }
            if domain_proof
                .gaps
                .iter()
                .any(|gap| gap.execution_cause().is_some())
            {
                state.analyzer.mark_execution_dependent();
            }
            fold_query_read_incompleteness(diagnostics, domain_proof.gaps);
        }
        if had_files || explicitly_requested {
            diagnostics.extend(unsupported_features());
        }
        let access = if files.is_empty() || force_scan {
            SeedStructuralAccess::Scan
        } else {
            prepare_seed_access(
                provider,
                provider_file_count,
                Some(&files),
                &plan,
                !super::relations::declaration_owner_may_be_non_lexical(language),
                state,
                None,
                limits,
            )
        };
        provider_scopes.push((language, provider, files, access, provider_caps));
    }
    for language in state.analyzer.languages() {
        let explicitly_requested = seed.languages.contains(&language);
        let requested = seed.languages.is_empty() || explicitly_requested;
        if requested
            && !supported.contains(&language)
            && (explicitly_requested || scoped_languages.contains(&language))
        {
            // Missing adapter capability is language-wide. A run observation is
            // idempotent across units and does not require an inventory read.
            GapCapture::record_gap_site(
                CodeQueryDiagnosticCode::MissingStructuralAdapter,
                Some(GapSite::run(&format!(
                    "no structural adapter for {}",
                    language.config_label()
                ))),
            );
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::MissingStructuralAdapter,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: language.config_label(),
                message: brokk_bifrost_core::bounded_prose!(
                    "no structural adapter for {} yet; its files were not searched",
                    language.config_label()
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }));
        }
    }

    push_unanalyzed_embedding_diagnostics(state, &seed.languages, &seed.where_globs, diagnostics);

    let selected_index_content = provider_scopes
        .iter()
        .filter_map(|(_, _, _, access, _)| access.workspace_content_guard())
        .collect::<Vec<_>>();
    let mut candidates = Vec::new();
    for (language, provider, files, access, provider_caps) in provider_scopes {
        candidates.extend(files.into_iter().map(|file| {
            (
                rel_path_string(&file),
                language,
                provider,
                file,
                access.clone(),
                provider_caps,
            )
        }));
    }
    candidates.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));

    let probing_budget = capped_by_budget;
    let match_cap = desired_rows.saturating_add(usize::from(probing_budget));
    let mut pending: Vec<(PendingMatch, usize)> = Vec::new();
    let mut seed_reservation = MemoryReservation::new(state.memory_budget.clone());
    let mut truncated = false;
    let mut cache_complete = (cache_key.is_some() && state.cache_profile.is_some()).then_some(true);
    let seed_value_local = super::execution::seed_is_value_local(seed);
    let signature_incomplete = super::super::matcher::CallableSignatureIncomplete::default();
    let mut unresolved_local_value_languages = (false, false);
    'candidates: for (_path, language, provider, file, access, provider_caps) in candidates {
        if signature_incomplete.stop_state() == super::super::matcher::MatcherStop::ExaminedFacts {
            truncated = true;
            cache_complete = cache_complete.map(|_| false);
            break;
        }
        let _candidate_gap_sites = signature_incomplete.candidate_gap_sites(&file);
        signature_incomplete.set_provider_capabilities(provider_caps);
        if state
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            return PlanExecution::cancelled();
        }
        // A Rust impl member or an out-of-line C++ member can be owned by a
        // type declaration in another file, so the owner's `inside_decl` name
        // is not a sound source anchor for the member file. Other adapters
        // retain lexical declaration containment and keep the stronger
        // prefilter.
        let source_index = plan.build_source_index(
            !super::relations::declaration_owner_may_be_non_lexical(language),
        );
        let indexed_file = access.index_file(&file);
        let source_definitely_absent = source_index.requires_source()
            && access.source_may_contain(&file, source_index.required_anchors()) == Some(false);
        let source = if indexed_file.is_none()
            || (source_index.requires_source() && !source_definitely_absent)
        {
            let source = provider.structural_source(&file);
            if let (Some(source), Some(profile)) = (&source, &mut state.profile) {
                profile.access_path.inspected_source_bytes = profile
                    .access_path
                    .inspected_source_bytes
                    .saturating_add(u64::try_from(source.len()).unwrap_or(u64::MAX));
            }
            source
        } else {
            None
        };
        let custom_source = if has_custom_rule && source.is_none() {
            provider
                .structural_source(&file)
                .or_else(|| analyzer.indexed_source(&file))
        } else {
            None
        };
        if source_index.requires_source() && !source_definitely_absent && source.is_none() {
            push_seed_provider_omission(
                state.analyzer,
                diagnostics,
                language,
                &file,
                "indexed source snapshot",
            );
            truncated = true;
            cache_complete = cache_complete.map(|_| false);
            continue;
        }
        let source_bytes = match (indexed_file, source.as_ref()) {
            (Some(indexed), _) => usize::try_from(indexed.source_bytes).unwrap_or(usize::MAX),
            (None, Some(source)) => source.len(),
            (None, None) => {
                push_seed_provider_omission(
                    state.analyzer,
                    diagnostics,
                    language,
                    &file,
                    "indexed source snapshot",
                );
                truncated = true;
                cache_complete = cache_complete.map(|_| false);
                continue;
            }
        };
        let ledger_key = (language, file.clone());
        let mut projected = state.budget;
        projected.scanned_files = projected.scanned_files.saturating_add(1);
        projected.scanned_source_bytes =
            projected.scanned_source_bytes.saturating_add(source_bytes);
        if let Some(lease) = &parallel_budget {
            match lease.admit_shared(
                SeedChargeLane::Scanned,
                &ledger_key,
                projected,
                source_bytes,
            ) {
                FairSeedBudgetSharedAdmission::AlreadyCharged => {}
                FairSeedBudgetSharedAdmission::Admitted => {
                    state.budget.scanned_files = projected.scanned_files;
                    state.budget.scanned_source_bytes = projected.scanned_source_bytes;
                }
                FairSeedBudgetSharedAdmission::Rejected(global_projected) => {
                    push_budget_diagnostic(
                        diagnostics,
                        &global_projected,
                        limits,
                        Some(&state.budget),
                        "structural_candidate_scan",
                    );
                    truncated = true;
                    cache_complete = cache_complete.map(|_| false);
                    break;
                }
                FairSeedBudgetSharedAdmission::Cancelled => {
                    return PlanExecution::cancelled();
                }
            }
        } else if !state
            .seed_scan_ledger
            .scanned
            .get(&ledger_key)
            .is_some_and(|entry| entry.seed_visible)
        {
            if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                projected.scanned_files,
                limits.max_scanned_files,
            )
            .try_allow(0)
            .is_err()
                || brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                    projected.scanned_source_bytes,
                    limits.max_scanned_source_bytes,
                )
                .try_allow(0)
                .is_err()
            {
                push_budget_diagnostic(
                    diagnostics,
                    &projected,
                    limits,
                    Some(&state.budget),
                    "structural_candidate_scan",
                );
                truncated = true;
                cache_complete = cache_complete.map(|_| false);
                break;
            }
            state.budget.scanned_files = projected.scanned_files;
            state.budget.scanned_source_bytes = projected.scanned_source_bytes;
            state.seed_scan_ledger.scanned.insert(
                ledger_key.clone(),
                ScannedFile {
                    seed_visible: true,
                    source_bound: source_bytes.saturating_mul(4),
                },
            );
        }
        let source_matches = !source_definitely_absent
            && !source
                .as_deref()
                .is_some_and(|source| !source_index.may_match(source));
        // Admit the scan and evaluate its source anchors before asking for
        // coverage. An opaque emitter can generate the missing name, so an
        // anchor-negative file still needs a point census, but must not
        // hydrate its full structural facts merely to obtain one.
        if file_matches_globs(&file, seed) {
            let regions = if let Some(regions) = access.unread_item_regions(&file) {
                StructuralUnreadItemPoint::Regions(regions.to_vec())
            } else if source_matches {
                provider.structural_unread_item_regions(&file).map_or(
                    StructuralUnreadItemPoint::Unavailable,
                    StructuralUnreadItemPoint::Regions,
                )
            } else {
                source
                    .as_deref()
                    .map(|source| provider.structural_unread_item_regions_point(&file, source))
                    .unwrap_or(StructuralUnreadItemPoint::Unavailable)
            };
            if let StructuralUnreadItemPoint::Regions(regions) = regions {
                let source = (!regions.is_empty())
                    .then(|| provider.structural_source(&file))
                    .flatten();
                let line_starts = source.as_deref().map(compute_line_starts);
                let source_path = attributed_rows_path(&file);
                for region in regions {
                    let mut diagnostic = unsupported_structural_feature_diagnostic(
                        language.config_label(),
                        brokk_bifrost_core::bounded_prose!(
                            "unread item macro region in {} at line {}, bytes {}..{}: item emission and structural coverage are unproven",
                            rel_path_string(&file),
                            region.start_line,
                            region.start_byte,
                            region.end_byte
                        ),
                        seed_value_local.then(|| source_path.clone()).flatten(),
                    );
                    if let (Some(source), Some(line_starts), Some(path)) =
                        (&source, &line_starts, &source_path)
                    {
                        diagnostic.source = Some(CodeQuerySourceSpan {
                            path: path.clone(),
                            range: super::render::range_for_offsets(
                                source,
                                line_starts,
                                region.start_byte,
                                region.end_byte,
                            ),
                            start_byte: region.start_byte,
                            end_byte: region.end_byte,
                        });
                    }
                    let location = diagnostic.source.as_ref().and_then(|source| {
                        let end = if source.end_byte > source.start_byte
                            && source.range.end_column == 1
                        {
                            source
                                .range
                                .end_line
                                .saturating_sub(1)
                                .max(source.range.start_line)
                        } else {
                            source.range.end_line
                        };
                        u32::try_from(source.range.start_line)
                            .ok()
                            .zip(u32::try_from(end).ok())
                            .and_then(|lines| GapSiteLocation::new(None, Some(lines)))
                    });
                    GapCapture::record_gap_site(
                        CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
                        WorkspaceRelativePath::try_from_path(file.rel_path())
                            .ok()
                            .and_then(|path| {
                                GapSite::site(
                                    path,
                                    location,
                                    "Unread item macro region may hide structural facts",
                                )
                            }),
                    );
                    diagnostics.push(diagnostic);
                }
            } else if matches!(regions, StructuralUnreadItemPoint::Unpublished) {
                GapCapture::record_gap_site(
                    CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
                    WorkspaceRelativePath::try_from_path(file.rel_path())
                        .ok()
                        .and_then(|path| {
                            GapSite::site(path, None, "Canonical item-region census is unpublished")
                        }),
                );
                diagnostics.push(unsupported_structural_feature_diagnostic(
                    language.config_label(),
                    brokk_bifrost_core::bounded_prose!(
                        "unpublished canonical item-region census in {}",
                        rel_path_string(&file)
                    ),
                    seed_value_local
                        .then(|| attributed_rows_path(&file))
                        .flatten(),
                ));
            } else {
                push_seed_provider_omission(
                    state.analyzer,
                    diagnostics,
                    language,
                    &file,
                    "canonical item-region census",
                );
            }
        }
        if !source_matches {
            continue;
        }
        let candidate_ids = access.candidate_facts(&file);
        // A node that syntax recovery removed has no posting, so the index
        // cannot say the file holds none; report before skipping it.
        if let Some(indexed) = indexed_file {
            push_recovered_syntax_diagnostic(
                diagnostics,
                seed,
                language,
                &file,
                &indexed.recovered_regions,
            );
        }
        // A sound candidate relation with no facts in this file means the
        // matcher will examine nothing here: skip before charging fact-node
        // budget for work that will not happen.
        if indexed_file.is_some()
            && candidate_ids.is_some_and(|ids| ids.is_empty())
            && !has_custom_rule
        {
            continue;
        }
        let mut facts = None;
        let fact_nodes = if let Some(indexed) = indexed_file {
            usize::try_from(indexed.fact_nodes).unwrap_or(usize::MAX)
        } else {
            let loaded = load_seed_facts(provider, &file, state.cache_profile.as_mut());
            let Some(loaded) = loaded else {
                push_seed_provider_omission(
                    state.analyzer,
                    diagnostics,
                    language,
                    &file,
                    "normalized structural facts",
                );
                truncated = true;
                cache_complete = cache_complete.map(|_| false);
                continue;
            };
            push_recovered_syntax_diagnostic(
                diagnostics,
                seed,
                language,
                &file,
                loaded.recovered_regions(),
            );
            let count = loaded.work_item_count();
            if let Some(profile) = &mut state.profile {
                profile.access_path.materialized_files =
                    profile.access_path.materialized_files.saturating_add(1);
                profile.access_path.materialized_fact_nodes = profile
                    .access_path
                    .materialized_fact_nodes
                    .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
            }
            facts = Some(loaded);
            if let Some(profile) = &mut state.profile {
                let access_profile = &mut profile.access_path;
                access_profile.candidate_files = access_profile.candidate_files.saturating_add(1);
                access_profile.candidate_facts = access_profile
                    .candidate_facts
                    .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
            }
            count
        };
        let custom_candidate_ids = has_custom_rule.then(|| {
            let node_count = facts.as_ref().map_or_else(
                || {
                    indexed_file
                        .expect("unloaded seed facts must have indexed metadata")
                        .node_count as usize
                },
                |facts| facts.nodes().len(),
            );
            (0..u32::try_from(node_count).expect("FileFacts node ids fit in u32"))
                .collect::<Vec<_>>()
        });
        let selected_facts = custom_candidate_ids
            .as_deref()
            .unwrap_or_else(|| candidate_ids.unwrap_or(&[]));
        // Posting-based access examines only the selected candidates plus the
        // facts the verifier actually walks, so charge that work instead of
        // the whole file: the candidates now, the verifier walk after
        // matching. Scan access materializes and examines every fact, but one
        // execution charges each file's full extraction only once across
        // compatible seed scans; later scans replay the memory-cached facts.
        let charged_fact_nodes = if indexed_file.is_some() {
            selected_facts.len()
        } else if parallel_budget.is_none()
            && state.seed_scan_ledger.fully_charged.contains(&ledger_key)
        {
            0
        } else {
            fact_nodes
        };
        projected = state.budget;
        projected.fact_nodes = projected.fact_nodes.saturating_add(charged_fact_nodes);
        let mut admitted_fact_nodes = charged_fact_nodes;
        if let Some(lease) = &parallel_budget {
            if indexed_file.is_some() {
                match lease.admit(projected) {
                    FairSeedBudgetAdmission::Admitted => {}
                    FairSeedBudgetAdmission::Rejected(global_projected) => {
                        push_budget_diagnostic(
                            diagnostics,
                            &global_projected,
                            limits,
                            Some(&state.budget),
                            "structural_candidate_scan",
                        );
                        truncated = true;
                        cache_complete = cache_complete.map(|_| false);
                        break;
                    }
                    FairSeedBudgetAdmission::Cancelled => {
                        return PlanExecution::cancelled();
                    }
                }
            } else {
                match lease.admit_shared(SeedChargeLane::FullFacts, &ledger_key, projected, 0) {
                    FairSeedBudgetSharedAdmission::AlreadyCharged => {
                        admitted_fact_nodes = 0;
                        projected.fact_nodes = state.budget.fact_nodes;
                    }
                    FairSeedBudgetSharedAdmission::Admitted => {}
                    FairSeedBudgetSharedAdmission::Rejected(global_projected) => {
                        push_budget_diagnostic(
                            diagnostics,
                            &global_projected,
                            limits,
                            Some(&state.budget),
                            "structural_candidate_scan",
                        );
                        truncated = true;
                        cache_complete = cache_complete.map(|_| false);
                        break;
                    }
                    FairSeedBudgetSharedAdmission::Cancelled => {
                        return PlanExecution::cancelled();
                    }
                }
            }
        } else if charged_fact_nodes > 0 {
            if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                projected
                    .fact_nodes
                    .saturating_add(projected.examined_references),
                limits.max_fact_nodes,
            )
            .try_allow(0)
            .is_err()
            {
                push_budget_diagnostic(
                    diagnostics,
                    &projected,
                    limits,
                    Some(&state.budget),
                    "structural_candidate_scan",
                );
                truncated = true;
                cache_complete = cache_complete.map(|_| false);
                break;
            }
            if indexed_file.is_none() {
                state
                    .seed_scan_ledger
                    .fully_charged
                    .insert(ledger_key.clone());
            }
        }
        state.budget.fact_nodes = projected.fact_nodes;
        if let Some(profile) = &mut state.profile {
            profile.access_path.admitted_fact_nodes = profile
                .access_path
                .admitted_fact_nodes
                .saturating_add(u64::try_from(admitted_fact_nodes).unwrap_or(u64::MAX));
        }
        let facts = match facts {
            Some(facts) => facts,
            None => {
                let loaded = load_seed_facts(provider, &file, state.cache_profile.as_mut());
                let Some(loaded) = loaded else {
                    push_seed_provider_omission(
                        state.analyzer,
                        diagnostics,
                        language,
                        &file,
                        "normalized structural facts",
                    );
                    truncated = true;
                    cache_complete = cache_complete.map(|_| false);
                    continue;
                };
                if loaded.work_item_count() != fact_nodes
                    || indexed_file
                        .is_some_and(|indexed| loaded.nodes().len() != indexed.node_count as usize)
                    || selected_facts
                        .last()
                        .is_some_and(|id| (*id as usize) >= loaded.nodes().len())
                {
                    state.access_failure.get_or_insert_with(|| {
                        format!(
                            "snapshot structural index metadata changed for {}",
                            rel_path_string(&file)
                        )
                    });
                    push_seed_provider_omission(
                        state.analyzer,
                        diagnostics,
                        language,
                        &file,
                        "fresh snapshot structural index metadata",
                    );
                    truncated = true;
                    cache_complete = cache_complete.map(|_| false);
                    continue;
                }
                if let Some(profile) = &mut state.profile {
                    profile.access_path.materialized_files =
                        profile.access_path.materialized_files.saturating_add(1);
                    profile.access_path.materialized_fact_nodes =
                        profile.access_path.materialized_fact_nodes.saturating_add(
                            u64::try_from(loaded.work_item_count()).unwrap_or(u64::MAX),
                        );
                }
                loaded
            }
        };
        match push_comparison_chain_roles_diagnostic(
            diagnostics,
            seed,
            seed_value_local,
            &file,
            &facts,
            provider,
            state,
            limits,
        ) {
            SeedFileScanStatus::Scanned => {}
            SeedFileScanStatus::Cancelled => return PlanExecution::cancelled(),
            SeedFileScanStatus::BudgetExhausted => {
                truncated = true;
                cache_complete = cache_complete.map(|_| false);
                break;
            }
        }
        let remaining = if has_custom_rule {
            facts.nodes().len()
        } else {
            match_cap.saturating_sub(pending.len())
        };
        let custom_ranges = if let Some(rule) = language_rule {
            source
                .as_deref()
                .or(custom_source.as_deref())
                .map(|relation_source| {
                    let result = match (language, rule) {
                        (Language::Cpp, LanguageRule::Cpp(rule)) => {
                            cpp_language_rules::matches_for_file(
                                analyzer,
                                &file,
                                relation_source,
                                rule,
                            )
                        }
                        (Language::CSharp, LanguageRule::CSharp(rule)) => {
                            csharp_language_rules::matches_for_file(
                                analyzer,
                                &file,
                                relation_source,
                                rule,
                            )
                        }
                        (Language::Java, LanguageRule::Java(rule)) => {
                            let mut scans = super::language_rules::RuleReferenceScans {
                                budget: &mut state.budget,
                                lease: state.parallel_seed_budget.as_ref(),
                                limits,
                                diagnostics,
                                cancellation: state.cancellation,
                            };
                            java_language_rules::matches_for_file(
                                analyzer,
                                &file,
                                relation_source,
                                rule,
                                &mut scans,
                                &mut state.java_write_sites,
                            )
                        }
                        (Language::JavaScript | Language::TypeScript, LanguageRule::Js(rule)) => {
                            js_language_rules::matches_for_file(
                                analyzer,
                                &file,
                                relation_source,
                                rule,
                                state.scope.identifier_dictionary(),
                                state.scope.identifier_typos(),
                            )
                        }
                        (Language::Rust, LanguageRule::Rust(rule)) => {
                            rust_language_rules::matches_for_file(
                                analyzer,
                                state.semantic.as_mut(),
                                state.cancellation,
                                &file,
                                relation_source,
                                rule,
                            )
                        }
                        _ => super::language_rules::LanguageRuleMatches::default(),
                    };
                    diagnostics.extend(result.diagnostics);
                    result.matches
                })
        } else if let Some(state) = body_state {
            source
                .as_deref()
                .or(custom_source.as_deref())
                .map(|relation_source| {
                    let result = body_relations::matches_for_file(
                        analyzer,
                        &file,
                        relation_source,
                        language,
                        state,
                        body_owner,
                    );
                    diagnostics.extend(result.diagnostics);
                    result.matches
                })
        } else {
            None
        };
        let signature_oracle = seed.constrains_callable_signature().then(|| {
            super::relations::FileCallableSignatureOracle::for_file(state.analyzer, &file)
        });
        let oracle = signature_oracle
            .as_ref()
            .map(|oracle| oracle as &dyn super::super::matcher::CallableSignatureOracle);
        let owner_oracle = (super::relations::declaration_owner_may_be_non_lexical(language)
            && seed.inside_decl.is_some())
        .then(|| {
            super::relations::NonLexicalDeclarationOwnerOracle::for_file(state.analyzer, &file)
        });
        let owner_oracle = owner_oracle
            .as_ref()
            .map(|oracle| oracle as &dyn super::super::matcher::DeclarationOwnerOracle);
        let mut oracle_refusal = None;
        let mut oracle_cancelled = false;
        let local_value_oracle = if seed.constrains_local_value() {
            let budget = &mut state.budget;
            // The seed scan already admitted this file's source bytes.
            let mut admit_work = |work: usize, _source_bytes: usize| {
                let projected = super::local_value::project_work(*budget, work, 0);
                if let Some(lease) = &parallel_budget {
                    match lease.admit(projected) {
                        FairSeedBudgetAdmission::Admitted => {}
                        FairSeedBudgetAdmission::Rejected(global) => {
                            oracle_refusal = Some(global);
                            return false;
                        }
                        FairSeedBudgetAdmission::Cancelled => {
                            oracle_cancelled = true;
                            return false;
                        }
                    }
                } else if !super::local_value::work_fits(&projected, limits) {
                    oracle_refusal = Some(projected);
                    return false;
                }
                budget.fact_nodes = projected.fact_nodes;
                true
            };
            super::local_value::file_local_value_oracle(
                state.analyzer,
                &mut state.environment_cache,
                &file,
                &facts,
                language,
                seed_value_local,
                super::local_value::OracleWork {
                    diagnostics,
                    admit: &mut admit_work,
                },
            )
        } else {
            None
        };
        if oracle_cancelled {
            return PlanExecution::cancelled();
        }
        if let Some(refused) = oracle_refusal {
            push_budget_diagnostic(
                diagnostics,
                &refused,
                limits,
                Some(&state.budget),
                "php_local_value",
            );
            truncated = true;
            cache_complete = cache_complete.map(|_| false);
            break;
        }
        let local_value_oracle = local_value_oracle
            .as_deref()
            .map(|oracle| oracle as &dyn super::super::matcher::LocalValueOracle);
        // A selection whose call-ness resolution decides (#9479) is a
        // `field_access` fact, so `call` postings never select it: add the
        // file's candidates to the verified set and let the matcher decide.
        let owned_calls = state.scope.owned_call_anchors().cloned();
        #[cfg(any(test, feature = "test-support"))]
        let candidate_probe = state.scope.binding_candidate_probe();
        let selection_applications = matcher_seed
            .mentions_kind(NormalizedKind::Call)
            .then(|| {
                let analyzer = state.analyzer;
                let cancellation = state.cancellation;
                state
                    .call_cache
                    .bindings
                    .read_mut(&memo_attribution(analyzer), |bindings| {
                        super::relations::selection_applications_for_file(
                            analyzer,
                            &file,
                            &facts,
                            bindings,
                            owned_calls.as_deref(),
                            #[cfg(any(test, feature = "test-support"))]
                            candidate_probe.as_ref(),
                            cancellation,
                        )
                    })
            })
            .filter(|applications| !applications.is_empty());
        let selected_facts = match &selection_applications {
            Some(applications) => {
                let mut selected = selected_facts
                    .iter()
                    .copied()
                    .chain(applications.keys().copied())
                    .collect::<Vec<_>>();
                selected.sort_unstable();
                selected.dedup();
                std::borrow::Cow::Owned(selected)
            }
            None => std::borrow::Cow::Borrowed(selected_facts),
        };
        // File-level recovery/provider diagnostics have already been emitted.
        // Prune roots before matcher and pipeline row caps, not after binding
        // prefetch has resolved every same-named call in the file.
        let scoped_candidates = state.scope.owned_call_anchors().map(|owned| {
            if indexed_file.is_some() {
                selected_facts
                    .iter()
                    .copied()
                    .filter(|&node| owned.contains(&file, facts.node(node).range))
                    .collect::<Vec<_>>()
            } else {
                (0..u32::try_from(facts.nodes().len()).expect("FileFacts node ids fit in u32"))
                    .filter(|&node| owned.contains(&file, facts.node(node).range))
                    .collect::<Vec<_>>()
            }
        });
        let selected_facts = scoped_candidates
            .as_deref()
            .unwrap_or(selected_facts.as_ref());
        // A sink demand constrains exact terminal anchors. Nested pattern
        // predicates still see the full file facts and quantified domains.
        let demanded_candidates = state.scope.sink_sites.as_ref().map(|sites| {
            let candidates: Box<dyn Iterator<Item = u32>> = if indexed_file.is_some()
                || scoped_candidates.is_some()
            {
                Box::new(selected_facts.iter().copied())
            } else {
                Box::new(
                    0..u32::try_from(facts.nodes().len()).expect("FileFacts node ids fit in u32"),
                )
            };
            candidates
                .filter(|&node| sites.contains_range(&file, facts.node(node).range))
                .collect::<Vec<_>>()
        });
        let selected_facts = demanded_candidates.as_deref().unwrap_or(selected_facts);
        // Charge the verifier walk beyond the facts already charged: the
        // selected candidates on the indexed path, the file's whole fact
        // count on the scan path. One execution charges a file's full walk
        // once across compatible seed scans, serially and in parallel alike
        // (`parallel_seed_union_matches_serial_shared_scan_charges`), so a
        // replayed scan pays only its work beyond that walk. The admission
        // overshoot is bounded by one file's matcher work.
        let already_charged = if indexed_file.is_some() {
            charged_fact_nodes
        } else {
            fact_nodes
        };
        // Walks under `each` and `argument-mode` stop where the walk beyond
        // `already_charged` would spend more than the query's remaining fact
        // budget, not only after this file is charged.
        let max_examined_facts = u64::try_from(
            already_charged.saturating_add(
                limits.max_fact_nodes.saturating_sub(
                    state
                        .budget
                        .fact_nodes
                        .saturating_add(state.budget.examined_references),
                ),
            ),
        )
        .unwrap_or(u64::MAX);
        let mut examined = 0u64;
        let mut file_reservation = MemoryReservation::new(state.memory_budget.clone());
        let mut byte_refusal = None;
        let mut admit = |matched: &FactMatch| {
            let bytes = memory_accounting::seed_row_bytes(&file, matched);
            let bytes = bytes.saturating_add(std::mem::size_of::<(PendingMatch, usize)>());
            if let Err(exceeded) =
                reserve_query_bytes(&mut state.seed_cache, &mut file_reservation, bytes)
            {
                byte_refusal = Some(exceeded);
                return false;
            }
            true
        };
        let matches = if indexed_file.is_some()
            || scoped_candidates.is_some()
            || demanded_candidates.is_some()
        {
            let matches = super::super::matcher::match_query_candidates(
                &matcher_seed,
                &facts,
                selected_facts.iter().copied(),
                remaining,
                &mut examined,
                oracle,
                selection_applications.as_ref(),
                local_value_oracle,
                owner_oracle,
                &signature_incomplete,
                provider.structural_recorded_argument_modes(),
                state.cancellation,
                max_examined_facts,
                &mut admit,
            );
            if let Some(profile) = &mut state.profile {
                profile.access_path.examined_fact_nodes = profile
                    .access_path
                    .examined_fact_nodes
                    .saturating_add(examined);
            }
            matches
        } else {
            if let Some(profile) = &mut state.profile {
                profile.access_path.examined_fact_nodes = profile
                    .access_path
                    .examined_fact_nodes
                    .saturating_add(u64::try_from(facts.nodes().len()).unwrap_or(u64::MAX));
            }
            super::super::matcher::match_query_candidates(
                &matcher_seed,
                &facts,
                0..u32::try_from(facts.nodes().len()).expect("FileFacts node ids fit in u32"),
                remaining,
                &mut examined,
                oracle,
                selection_applications.as_ref(),
                local_value_oracle,
                owner_oracle,
                &signature_incomplete,
                provider.structural_recorded_argument_modes(),
                state.cancellation,
                max_examined_facts,
                &mut admit,
            )
        };
        if signature_incomplete.stop_state() == super::super::matcher::MatcherStop::Cancelled {
            return PlanExecution::cancelled();
        }
        let extra = usize::try_from(
            examined.saturating_sub(u64::try_from(already_charged).unwrap_or(u64::MAX)),
        )
        .unwrap_or(usize::MAX);
        if extra > 0 {
            projected = state.budget;
            projected.fact_nodes = projected.fact_nodes.saturating_add(extra);
            if let Some(lease) = &parallel_budget {
                match lease.admit(projected) {
                    FairSeedBudgetAdmission::Admitted => {}
                    FairSeedBudgetAdmission::Rejected(global_projected) => {
                        push_budget_diagnostic(
                            diagnostics,
                            &global_projected,
                            limits,
                            Some(&state.budget),
                            "structural_verification",
                        );
                        truncated = true;
                        cache_complete = cache_complete.map(|_| false);
                        break;
                    }
                    FairSeedBudgetAdmission::Cancelled => {
                        return PlanExecution::cancelled();
                    }
                }
            } else if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                projected
                    .fact_nodes
                    .saturating_add(projected.examined_references),
                limits.max_fact_nodes,
            )
            .try_allow(0)
            .is_err()
            {
                push_budget_diagnostic(
                    diagnostics,
                    &projected,
                    limits,
                    Some(&state.budget),
                    "structural_verification",
                );
                truncated = true;
                cache_complete = cache_complete.map(|_| false);
                break;
            }
            state.budget.fact_nodes = projected.fact_nodes;
        }
        let unknown_sites = signature_incomplete
            .qualifying_type_sites
            .borrow_mut()
            .drain(..)
            .collect();
        let unknown_sites = if let Some(ranges) = &custom_ranges {
            language_rule_matches(&facts, unknown_sites, ranges)
        } else {
            unknown_sites
        };
        for site in unknown_sites {
            let owner = site
                .reported_range
                .unwrap_or_else(|| facts.node(site.node).range);
            let _proof = (site.reported_range.is_none()
                && seed.positive_capture_names().is_empty())
            .then(|| {
                GapCapture::local_diagnostic_proof(
                    CodeQueryDiagnosticCode::QualifyingTypeUnresolved,
                    WorkspaceRelativePath::try_from_path(file.rel_path()).ok(),
                )
            });
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                related: Vec::new(),
                source: Some(CodeQuerySourceSpan {
                    path: crate::path_utils::workspace_relative_slash_path(file.rel_path()),
                    range: super::render::public_range(&facts, owner),
                    start_byte: owner.start_byte, end_byte: owner.end_byte,
                }),
                code: CodeQueryDiagnosticCode::QualifyingTypeUnresolved,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(), language: language.config_label(),
                message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("qualifying-type could not prove this site's associated qualifier and every deciding type component"),
                exhausted_roots: Vec::new(),
                // Only local, unprojected sites can guarantee that all affected
                // row presence and values are confined to this file. Keep the
                // workspace-relative slash spelling so same-site union
                // discharge still matches native Unix filenames; Except
                // withholding re-validates portability via WorkspaceRelativePath.
                withheld_rows_path: (site.reported_range.is_none()
                    && seed.positive_capture_names().is_empty())
                .then(|| crate::path_utils::workspace_relative_slash_path(file.rel_path())),
                step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
            }));
        }
        for (owner, role, coverage) in signature_incomplete
            .role_coverage_gaps
            .borrow_mut()
            .drain(..)
        {
            let gap = match coverage {
                Some(
                    brokk_bifrost_core::analyzer::structural::kinds::RoleCoverage::Incomplete(gaps),
                ) => format!("{:?}", gaps.iter().collect::<Vec<_>>()),
                _ => "unknown".to_string(),
            };
            // The affected ordered-role matches are rows of this file.
            let _proof = GapCapture::local_diagnostic_proof(
                CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete,
                WorkspaceRelativePath::try_from_path(file.rel_path()).ok(),
            );
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: "workspace",
                message: brokk_bifrost_core::bounded_prose!(
                    "{}:{} (bytes {}..{}): {} role coverage is {gap}; ordered role matching is incomplete",
                    crate::path_utils::workspace_relative_slash_path(file.rel_path()),
                    owner.start_line,
                    owner.start_byte,
                    owner.end_byte,
                    role.label(),
                ),
                exhausted_roots: Vec::new(),
                // Ordered-role matching can affect only seed rows in this file.
                withheld_rows_path: attributed_rows_path(&file),
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
            }));
        }
        for count_gap in signature_incomplete.count_gaps.borrow_mut().drain(..) {
            let super::super::matcher::CountGap {
                owner,
                role,
                lower,
                upper,
                min,
                max,
                coverage,
            } = count_gap;
            let gap = match coverage {
                Some(
                    brokk_bifrost_core::analyzer::structural::kinds::RoleCoverage::Incomplete(gaps),
                ) => format!("{:?}", gaps.iter().collect::<Vec<_>>()),
                _ => "unknown".to_string(),
            };
            // The count can only change seed rows in this file.
            let _proof = GapCapture::local_diagnostic_proof(
                CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete,
                WorkspaceRelativePath::try_from_path(file.rel_path()).ok(),
            );
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: "workspace",
                message: brokk_bifrost_core::bounded_prose!(
                    "{}:{} (bytes {}..{}): {} count interval [{lower}, {}] versus [{min}, {}] is incomplete; coverage gaps: {gap}",
                    crate::path_utils::workspace_relative_slash_path(file.rel_path()),
                    owner.start_line,
                    owner.start_byte,
                    owner.end_byte,
                    role.label(),
                    upper.map_or_else(|| "unbounded".to_string(), |upper| upper.to_string()),
                    max.map_or_else(|| "unbounded".to_string(), |max| max.to_string()),
                ),
                exhausted_roots: Vec::new(),
                // The role count can affect only seed rows in this file.
                withheld_rows_path: attributed_rows_path(&file),
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
            }));
        }
        if seed_value_local {
            // A value-local seed inspects only this file's facts, so these
            // content gaps can affect only its rows. A nonportable native path
            // still yields `None` and fails closed globally.
            if signature_incomplete
                .duplicate_dictionary_key_unrecorded
                .replace(false)
            {
                diagnostics.push(duplicate_dictionary_key_unrecorded_diagnostic(
                    attributed_rows_path(&file),
                ));
            }
            if signature_incomplete
                .string_literal_value_unrecorded
                .replace(false)
            {
                diagnostics.push(string_literal_value_unrecorded_diagnostic(
                    attributed_rows_path(&file),
                ));
            }
            if signature_incomplete
                .loop_frequency_unrecorded
                .replace(false)
            {
                diagnostics.push(loop_frequency_unrecorded_diagnostic(attributed_rows_path(
                    &file,
                )));
            }
            if signature_incomplete.role_target_unrecorded.replace(false) {
                diagnostics.push(role_target_unrecorded_diagnostic(attributed_rows_path(
                    &file,
                )));
            }
            if signature_incomplete.role_absence_uncertified.replace(false) {
                diagnostics.push(role_absence_uncertified_diagnostic(
                    signature_incomplete
                        .uncertified_role_absences
                        .borrow_mut()
                        .drain(..),
                    attributed_rows_path(&file),
                ));
            }
            if signature_incomplete.each_incomplete.replace(false) {
                diagnostics.push(each_incomplete_diagnostic(attributed_rows_path(&file)));
            }
            if signature_incomplete.argument_mode_unrecorded.replace(false) {
                diagnostics.push(argument_mode_unrecorded_diagnostic(attributed_rows_path(
                    &file,
                )));
            }
            if signature_incomplete.local_value_unresolved.replace(false) {
                diagnostics.push(local_value_unresolved_diagnostic(
                    language,
                    attributed_rows_path(&file),
                ));
            }
        }
        if !seed_value_local && signature_incomplete.local_value_unresolved.replace(false) {
            if language == Language::Php {
                unresolved_local_value_languages.1 = true;
            } else {
                unresolved_local_value_languages.0 = true;
            }
        }
        let file_match_bytes = file_reservation.bytes();
        let custom = custom_ranges.is_some();
        let admitted: Box<dyn Iterator<Item = FactMatch> + '_> = match &custom_ranges {
            Some(ranges) => Box::new(iter_language_rule_matches(&facts, &matches, ranges)),
            None => {
                file_reservation.take_into(&mut seed_reservation);
                Box::new(matches.into_iter())
            }
        };
        if let Some(exceeded) = byte_refusal {
            push_memory_budget_diagnostic(diagnostics, exceeded, "seed_scan");
            state.mark_execution_dependent();
            truncated = true;
            cache_complete = cache_complete.map(|_| false);
        }
        let mut retained_bytes = 0usize;
        for fact_match in admitted {
            if let super::SelectedPatternSourceEvidence::Admitted(proof) =
                &fact_match.selected_pattern_source
                && !state
                    .semantic
                    .as_mut()
                    .expect("selected source proof has a workspace context")
                    .retain_selected_pattern_source(&file, proof)
            {
                continue;
            }
            if let Some(lease) = &parallel_budget {
                let mut projected = state.budget;
                projected.pipeline_rows = projected.pipeline_rows.saturating_add(1);
                match lease.admit(projected) {
                    FairSeedBudgetAdmission::Admitted => {
                        state.budget.pipeline_rows = projected.pipeline_rows
                    }
                    FairSeedBudgetAdmission::Rejected(_) => {
                        push_pipeline_budget_diagnostic(diagnostics, &lease.budget_before_branch());
                        truncated = true;
                        cache_complete = cache_complete.map(|_| false);
                        break 'candidates;
                    }
                    FairSeedBudgetAdmission::Cancelled => return PlanExecution::cancelled(),
                }
            }
            let bytes = memory_accounting::seed_row_bytes(&file, &fact_match);
            let pending_bytes = bytes.saturating_add(std::mem::size_of::<(PendingMatch, usize)>());
            if custom
                && let Err(exceeded) =
                    reserve_query_bytes(&mut state.seed_cache, &mut seed_reservation, pending_bytes)
            {
                push_memory_budget_diagnostic(diagnostics, exceeded, "seed_scan");
                state.mark_execution_dependent();
                truncated = true;
                cache_complete = cache_complete.map(|_| false);
                break 'candidates;
            }
            retained_bytes = retained_bytes.saturating_add(pending_bytes);
            pending.push((
                (language, file.clone(), Arc::clone(&facts), fact_match),
                bytes,
            ));
        }
        if !custom {
            seed_reservation.release(file_match_bytes - retained_bytes);
        }
        if signature_incomplete.stop_state() == super::super::matcher::MatcherStop::ExaminedFacts {
            truncated = true;
            cache_complete = cache_complete.map(|_| false);
            break;
        }
        if byte_refusal.is_some() {
            break;
        }
        if parallel_budget.is_none() && pending.len() >= match_cap {
            // The cap stopped the scan before the remaining candidates were
            // examined. This can be enough for a root limit probe while still
            // being unsafe to advertise as a complete reusable seed layer.
            cache_complete = cache_complete.map(|_| false);
            break;
        }
    }
    if signature_incomplete.visibility_unrecorded.get() {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("callable visibility is unrecorded or recorded as unknown for at least one declaration; results that depend on it are incomplete rather than a clean miss"),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }));
    }
    if signature_incomplete.parameter_types_unrecorded.get() {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("callable parameter types are unrecorded for at least one declaration; results that depend on them are incomplete rather than a clean miss"),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }));
    }
    if signature_incomplete
        .duplicate_dictionary_key_unrecorded
        .get()
    {
        diagnostics.push(duplicate_dictionary_key_unrecorded_diagnostic(None));
    }
    if signature_incomplete.string_literal_value_unrecorded.get() {
        diagnostics.push(string_literal_value_unrecorded_diagnostic(None));
    }
    if signature_incomplete.selection_application_undecided.get() {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("call matching is incomplete because resolution did not decide whether at least one member selection applies a parameterless method or reads a field"),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }));
    }
    if signature_incomplete.declaration_owner_ambiguous.get() {
        // The owner lives in another file, so the gap has no file-local rows.
        diagnostics.push(structural_gap_diagnostic(
            CodeQueryDiagnosticCode::SemanticResultsOmitted,
            "workspace",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("declaration containment is incomplete because several declarations share a member's range and their owners are not proven to be one declaration"),
            None,
        ));
    }
    if signature_incomplete.loop_frequency_unrecorded.get() {
        diagnostics.push(loop_frequency_unrecorded_diagnostic(None));
    }
    if signature_incomplete.role_target_unrecorded.get() {
        diagnostics.push(role_target_unrecorded_diagnostic(None));
    }
    if signature_incomplete.role_absence_uncertified.get() {
        diagnostics.push(role_absence_uncertified_diagnostic(
            signature_incomplete
                .uncertified_role_absences
                .borrow_mut()
                .drain(..),
            None,
        ));
    }
    if signature_incomplete.each_incomplete.get() {
        diagnostics.push(each_incomplete_diagnostic(None));
    }
    if signature_incomplete.argument_mode_unrecorded.get() {
        diagnostics.push(argument_mode_unrecorded_diagnostic(None));
    }
    if signature_incomplete.fact_budget_exhausted.get()
        || signature_incomplete.stop_state() == super::super::matcher::MatcherStop::ExaminedFacts
    {
        truncated = true;
        cache_complete = cache_complete.map(|_| false);
        push_matcher_budget_diagnostic(diagnostics, &state.budget, &signature_incomplete);
    }
    if unresolved_local_value_languages.0 {
        diagnostics.push(local_value_unresolved_diagnostic(Language::Python, None));
    }
    if unresolved_local_value_languages.1 {
        diagnostics.push(local_value_unresolved_diagnostic(Language::Php, None));
    }
    if selected_index_content
        .iter()
        .any(|content| !state.analyzer.workspace_content_matches(*content))
    {
        pending.clear();
        truncated = true;
        cache_complete = cache_complete.map(|_| false);
        state.access_failure.get_or_insert_with(|| {
            "workspace content changed during structural posting replay".to_string()
        });
        diagnostics.push(super::QueryExecutionState::diagnostic(analyzer, CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("workspace content changed during structural posting replay; retry the query for a coherent snapshot"),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }), Some(DerivationExecutionCause::Snapshot)));
    }
    if pending.len() > desired_rows {
        pending.truncate(desired_rows);
        cache_complete = cache_complete.map(|_| false);
        if capped_by_budget {
            truncated = true;
            push_pipeline_budget_diagnostic(diagnostics, &state.budget);
        }
    }
    let mut rows = Vec::with_capacity(pending.len());
    for ((language, file, facts, fact_match), _) in pending {
        let mut seed = SeedMatch {
            language,
            native_producer: Some(language),
            file,
            facts,
            fact_match,
            python_import: None,
            memory: Default::default(),
        };
        seed.take_charge(&mut seed_reservation);
        let seed = Arc::new(seed);
        let value = PipelineValue::StructuralMatch(Arc::clone(&seed));
        let traces = vec![PipelineTrace {
            window_order: None,
            branch: Vec::new(),
            seed,
            steps: None,
            tracked_bytes: std::mem::size_of::<PipelineTrace>(),
        }];
        rows.push(PipelineRow {
            call_path_evidence: None,
            value,
            traces,
            provenance_truncated: false,
            row_projection: Vec::new(),
            tracked_bytes: std::mem::size_of::<PipelineRow>()
                + std::mem::size_of::<PipelineTrace>(),
        });
    }
    let cache_complete = cache_complete.map(|complete| {
        complete
            && !truncated
            && !diagnostics[diagnostic_start..]
                .iter()
                .any(|diagnostic| diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete)
    });
    if parallel_budget.is_none() {
        state.budget.pipeline_rows = state.budget.pipeline_rows.saturating_add(rows.len());
    }
    let mut execution = PlanExecution::new(rows, truncated, seed_reservation);
    let seed_diagnostics = &diagnostics[diagnostic_start..];
    execution.gap_receipt = execution.gap_receipt.union(GapCapture::preview_current(
        &code_query_completion(false, seed_diagnostics),
        truncated,
        seed_diagnostics,
    ));
    execution.gap_evidence = GapCapture::current_evidence();
    let gap_sites = GapCapture::current_gap_sites();
    execution.seed_identity = Some(seed_identity.clone());
    execution.release_discarded_rows();
    // Parallel branches share the parent grant and cannot evict each other's memos.
    if let Some(cache_key) = cache_key
        && parallel_budget.is_none()
        && let Ok(cache_reservation) = state
            .memory_budget
            .try_reserve(execution.reservation.bytes())
    {
        state
            .seed_cache
            .read_mut(&memo_attribution(state.analyzer), |cache| {
                cache.insert(
                    cache_key,
                    CachedSeedExecution {
                        rows: execution.rows.clone(),
                        _reservation: cache_reservation,
                        diagnostics: diagnostics[diagnostic_start..].to_vec(),
                        gap_receipt: execution.gap_receipt.clone(),
                        gap_evidence: execution.gap_evidence.clone(),
                        gap_sites: Arc::new(gap_sites),
                        seed_identity,
                        truncated,
                        complete: cache_complete,
                    },
                )
            });
        if let Some(profile) = &mut state.cache_profile {
            profile.seed_result.record_build(cache_complete);
        }
    }
    execution
}

/// Retain the normalized roots selected by a language relation and carry its
/// exact source span into rendering. Most relations select the root fact
/// itself; declaration/type-shape relations may select a nested AST node that
/// the language-neutral vocabulary does not represent as a fact.
pub(super) fn language_rule_matches(
    facts: &FileFacts,
    matches: Vec<FactMatch>,
    ranges: &[super::language_rules::LanguageRuleMatch],
) -> Vec<FactMatch> {
    iter_language_rule_matches(facts, &matches, ranges).collect()
}

fn iter_language_rule_matches<'a>(
    facts: &'a FileFacts,
    matches: &'a [FactMatch],
    ranges: &'a [super::language_rules::LanguageRuleMatch],
) -> impl Iterator<Item = FactMatch> + 'a {
    ranges.iter().filter_map(move |range| {
        let mut fact_match = matches
            .iter()
            .filter(|fact_match| range_contains(facts.node(fact_match.node).range, range.select))
            .min_by_key(|fact_match| {
                let fact = facts.node(fact_match.node).range;
                fact.end_byte.saturating_sub(fact.start_byte)
            })
            .cloned()?;
        fact_match.reported_range = Some(range.report);
        fact_match.heuristic = range.heuristic;
        fact_match.selected_pattern_source = range.selected_pattern_source.clone();
        Some(fact_match)
    })
}

fn range_contains(outer: Range, inner: Range) -> bool {
    outer.start_byte <= inner.start_byte && inner.end_byte <= outer.end_byte
}

fn unsupported_structural_feature_diagnostic(
    language: &'static str,
    message: brokk_bifrost_core::bounded_output::BoundedProse,
    withheld_rows_path: Option<String>,
) -> CodeQueryDiagnostic {
    structural_gap_diagnostic(
        CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
        language,
        message,
        withheld_rows_path,
    )
}

fn structural_gap_diagnostic(
    code: CodeQueryDiagnosticCode,
    language: &'static str,
    message: brokk_bifrost_core::bounded_output::BoundedProse,
    withheld_rows_path: Option<String>,
) -> CodeQueryDiagnostic {
    // Callers supply a path only after proving that the value-local seed's
    // missed matches belong to that file. A nonlocal seed supplies None.
    let path = withheld_rows_path
        .as_deref()
        .and_then(|path| WorkspaceRelativePath::new(path).ok());
    let diagnostic = CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language,
        message,
        exhausted_roots: Vec::new(),
        withheld_rows_path,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    };
    if diagnostic.withheld_rows_path.is_some() {
        CodeQueryDiagnostic::new_file_gap(diagnostic, path)
    } else {
        CodeQueryDiagnostic::new(diagnostic)
    }
}

fn duplicate_dictionary_key_unrecorded_diagnostic(
    withheld_rows_path: Option<String>,
) -> CodeQueryDiagnostic {
    unsupported_structural_feature_diagnostic(
        "workspace",
        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "duplicate dictionary-key equality is incomplete because at least one Python key form is unsupported",
        ),
        withheld_rows_path,
    )
}

fn string_literal_value_unrecorded_diagnostic(
    withheld_rows_path: Option<String>,
) -> CodeQueryDiagnostic {
    unsupported_structural_feature_diagnostic(
        "workspace",
        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "decoded string-value comparison is incomplete because at least one selected value is non-literal or uses an unsupported literal form",
        ),
        withheld_rows_path,
    )
}

fn loop_frequency_unrecorded_diagnostic(withheld_rows_path: Option<String>) -> CodeQueryDiagnostic {
    unsupported_structural_feature_diagnostic(
        "workspace",
        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "iteration containment is incomplete because a loop child evaluation frequency is unrecorded",
        ),
        withheld_rows_path,
    )
}

fn role_target_unrecorded_diagnostic(withheld_rows_path: Option<String>) -> CodeQueryDiagnostic {
    unsupported_structural_feature_diagnostic(
        "workspace",
        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "structural role-target matching is incomplete because a selected target has no normalized fact for the requested predicate",
        ),
        withheld_rows_path,
    )
}

fn role_absence_uncertified_diagnostic(
    roles: impl Iterator<Item = Role>,
    withheld_rows_path: Option<String>,
) -> CodeQueryDiagnostic {
    let roles = roles.map(Role::label).collect::<Vec<_>>();
    unsupported_structural_feature_diagnostic(
        "workspace",
        brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
            format_args!(
                "structural role absence is incomplete because the language adapter does not certify that it records every {roles:?} edge, so a fact without the edge may still have it"
            ),
            format_args!(
                "structural role absence is incomplete because the language adapter does not certify every requested edge"
            ),
            roles.iter(),
        ),
        withheld_rows_path,
    )
}

fn each_incomplete_diagnostic(withheld_rows_path: Option<String>) -> CodeQueryDiagnostic {
    unsupported_structural_feature_diagnostic(
        "workspace",
        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "each pattern is incomplete because its subtree contains recovered syntax",
        ),
        withheld_rows_path,
    )
}

fn argument_mode_unrecorded_diagnostic(withheld_rows_path: Option<String>) -> CodeQueryDiagnostic {
    unsupported_structural_feature_diagnostic(
        "workspace",
        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "argument-mode is incomplete because the adapter does not record a requested mode",
        ),
        withheld_rows_path,
    )
}

fn local_value_unresolved_diagnostic(
    language: Language,
    withheld_rows_path: Option<String>,
) -> CodeQueryDiagnostic {
    let (label, message) = if language == Language::Php {
        (
            "php",
            "PHP local-value matching could not prove a unique direct assignment guaranteed before the read and exact normalized RHS for at least one selected variable read",
        )
    } else {
        (
            "python",
            "Python local-value matching could not prove a unique direct assignment guaranteed before the read and exact normalized RHS for at least one selected variable read",
        )
    };
    unsupported_structural_feature_diagnostic(
        label,
        brokk_bifrost_core::bounded_output::BoundedProse::fixed(message),
        withheld_rows_path,
    )
}
