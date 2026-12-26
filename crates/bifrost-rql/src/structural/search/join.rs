//! Query-local keyed joins and their coverage boundaries.
use super::*;
use brokk_bifrost_rql_api::structural::results::GapAttribution;

#[cfg(test)]
thread_local! {
    static TEST_LEFT_READ_GAP: std::cell::RefCell<Option<crate::analyzer::QueryReadIncomplete>> = const { std::cell::RefCell::new(None) };
    static TEST_CANCEL_PHASE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static TEST_RIGHT_ROW: std::cell::RefCell<Option<PipelineRow>> = const { std::cell::RefCell::new(None) };
    static TEST_APPEND_RIGHT_ROW: std::cell::RefCell<Option<PipelineRow>> = const { std::cell::RefCell::new(None) };
    static TEST_TIGHT_RIGHT_SITE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) fn replace_right_row_for_test(row: PipelineRow) {
    TEST_RIGHT_ROW.with(|slot| *slot.borrow_mut() = Some(row));
}

#[cfg(test)]
pub(super) fn append_right_row_for_test(row: PipelineRow, extra_files: usize) {
    TEST_APPEND_RIGHT_ROW.with(|slot| *slot.borrow_mut() = Some(row));
    TEST_TIGHT_RIGHT_SITE.with(|slot| slot.set(Some(extra_files)));
}

#[cfg(test)]
pub(super) fn inject_left_read_gap_for_test(gap: crate::analyzer::QueryReadIncomplete) {
    TEST_LEFT_READ_GAP.with(|slot| *slot.borrow_mut() = Some(gap));
}

#[cfg(test)]
pub(super) fn cancel_at_join_phase_for_test(phase: usize) {
    TEST_CANCEL_PHASE.with(|slot| slot.set(Some(phase)));
}

#[cfg(test)]
fn cancel_at_test_phase(phase: usize, cancellation: Option<&CancellationToken>) {
    TEST_CANCEL_PHASE.with(|slot| {
        if slot.get() == Some(phase) {
            slot.set(None);
            cancellation.expect("test cancellation token").cancel();
        }
    });
}

/// Follow a visible, possibly projected pair path to the actual native row.
pub(super) fn key_leaf<'a>(
    mut row: &'a PipelineRow,
    mut field: &'a str,
) -> Option<(&'a PipelineRow, &'a str)> {
    loop {
        if !row.row_projection.is_empty() {
            field = row
                .row_projection
                .iter()
                .find(|column| column.name == field)?
                .source
                .as_str();
        }
        match &row.value {
            PipelineValue::Pair(pair) => {
                let (side, rest) = field.split_once('.')?;
                row = match side {
                    "left" => &pair.left,
                    "right" => &pair.right,
                    _ => return None,
                };
                field = rest;
            }
            _ => return Some((row, field)),
        }
    }
}

/// Follow projected pair paths to an explicitly requested call-site verdict.
pub(super) fn recursion_leaf_mut<'a>(
    row: &'a mut PipelineRow,
    field: &str,
    memory: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
) -> Result<Option<&'a mut CallSiteValue>, MemoryBudgetExceeded> {
    let source = row
        .row_projection
        .iter()
        .find(|column| column.name == field)
        .map_or_else(|| field.to_owned(), |column| column.source.clone());
    match &mut row.value {
        PipelineValue::Pair(pair) => {
            let Some((side, rest)) = source.split_once('.') else {
                return Ok(None);
            };
            if pair.get_mut().is_none() {
                let cloned = pair.as_ref().clone();
                let heap = cloned.heap_bytes();
                *pair = BudgetedArc::try_new(memory, seed_cache, cloned, heap)?;
            }
            let pair = pair.get_mut().expect("fresh or unique pair");
            match side {
                "left" => recursion_leaf_mut(&mut pair.left, rest, memory, seed_cache),
                "right" => recursion_leaf_mut(&mut pair.right, rest, memory, seed_cache),
                _ => Ok(None),
            }
        }
        PipelineValue::CallSite(site) if source == "self_recursion_bound" => Ok(Some(site)),
        _ => Ok(None),
    }
}

/// Return only an established named CodeUnit identity; all other cases are
/// unknown. The enclosing operand capture supplies source/read coverage.
fn code_unit_key<'a>(
    row: &'a PipelineRow,
    field: &'a str,
) -> Option<(&'a CodeUnit, &'a ProjectFile)> {
    let (leaf, field) = key_leaf(row, field)?;
    let (unit, source) = match (&leaf.value, field) {
        (PipelineValue::Declaration(declaration), "id") => {
            (&declaration.unit, declaration.unit.source())
        }
        (PipelineValue::CallSite(site), "caller_id") => (&site.0.caller, &site.0.file),
        (PipelineValue::CallSite(site), "callee_id")
            if site.0.proof == UsageProof::Proven
                && site.6.as_ref().is_none_or(|target| {
                    target.boundary_kind.is_none()
                        && target.reason.is_none()
                        && !target.is_unsettled()
                }) =>
        {
            (&site.0.callee, &site.0.file)
        }
        _ => return None,
    };
    stable_identity_candidate_for_unit(unit)?;
    Some((unit, source))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum JoinKey<'a> {
    CodeUnit(&'a str),
    SiteValue(results::SiteConstantRef<'a>),
}

#[derive(Debug)]
enum OwnedJoinKey {
    CodeUnit(String),
    SiteValue(results::SiteConstant),
}

impl OwnedJoinKey {
    fn borrowed(&self) -> JoinKey<'_> {
        match self {
            Self::CodeUnit(value) => JoinKey::CodeUnit(value),
            Self::SiteValue(value) => JoinKey::SiteValue(value.borrowed()),
        }
    }
}

fn key_sources<'a>(
    row: &'a PipelineRow,
    field: &'a str,
) -> Option<(&'a ProjectFile, &'a ProjectFile)> {
    if let Some((unit, source)) = code_unit_key(row, field) {
        return Some((source, unit.source()));
    }
    let (leaf, field) = key_leaf(row, field)?;
    if field != "site.value" {
        return None;
    }
    let file = terminal_source_file(&leaf.value)?;
    Some((file, file))
}

impl keyed_matcher::MatcherKey for JoinKey<'_> {
    fn heap_bytes(&self) -> usize {
        0
    }
}

struct SourceProofs {
    files: HashMap<ProjectFile, bool>,
    reservation: MemoryReservation,
}

impl SourceProofs {
    fn new(budget: Arc<ExecutionMemoryBudget>) -> Self {
        Self {
            files: HashMap::default(),
            reservation: MemoryReservation::new(budget),
        }
    }

    fn complete(
        &mut self,
        file: &ProjectFile,
        capture: &AnalyzerQueryScope<'_>,
        state: &mut QueryExecutionState<'_>,
    ) -> Result<bool, MemoryBudgetExceeded> {
        if let Some(complete) = self.files.get(file) {
            return Ok(*complete);
        }
        let before = capture.captured_read_incompleteness_count();
        let language = crate::analyzer::common::language_for_file(file);
        let complete = state
            .analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == language)
            .and_then(|provider| provider.structural_facts(file))
            .is_some_and(|facts| facts.recovered_regions().is_empty())
            && capture.captured_read_incompleteness_count() == before;
        reserve_query_bytes(
            &mut state.seed_cache,
            &mut self.reservation,
            std::mem::size_of::<(ProjectFile, bool)>().saturating_add(rel_path_string(file).len()),
        )?;
        self.files.insert(file.clone(), complete);
        Ok(complete)
    }
}

/// Refusal paths use the same lossy slash-normalized spelling as rows. Cache
/// that conversion by file so repeated rows do no path allocation or scan.
struct RefusedSources<'a> {
    paths: HashSet<&'a str>,
    files: HashMap<ProjectFile, bool>,
    reservation: MemoryReservation,
}

impl<'a> RefusedSources<'a> {
    fn new(
        paths: &'a [String],
        budget: Arc<ExecutionMemoryBudget>,
        seed_cache: &mut SeedMemo,
    ) -> Result<Self, MemoryBudgetExceeded> {
        let mut reservation = MemoryReservation::new(budget);
        let slots = if paths.is_empty() {
            0
        } else {
            paths.len().saturating_mul(2).saturating_add(4)
        };
        reserve_query_bytes(
            seed_cache,
            &mut reservation,
            slots.saturating_mul(std::mem::size_of::<&str>() + 1),
        )?;
        Ok(Self {
            paths: paths.iter().map(String::as_str).collect(),
            files: HashMap::default(),
            reservation,
        })
    }

    fn contains(
        &mut self,
        file: &ProjectFile,
        seed_cache: &mut SeedMemo,
    ) -> Result<bool, MemoryBudgetExceeded> {
        if self.paths.is_empty() {
            return Ok(false);
        }
        if let Some(refused) = self.files.get(file) {
            return Ok(*refused);
        }
        let refused = self.paths.contains(
            brokk_bifrost_analysis::analyzer::selected_source_gaps::refused_source_scope_path(file)
                .as_str(),
        );
        let slots = if self.files.is_empty() { 6 } else { 2 };
        reserve_query_bytes(
            seed_cache,
            &mut self.reservation,
            slots * (std::mem::size_of::<(ProjectFile, bool)>() + 1),
        )?;
        self.files.insert(file.clone(), refused);
        Ok(refused)
    }
}

struct OperandKeys {
    values: Vec<Option<OwnedJoinKey>>,
    unknown: bool,
    site_field: bool,
    _reservation: MemoryReservation,
}

#[derive(Debug)]
enum KeyReadError {
    Cancelled,
    Halted,
    Memory(MemoryBudgetExceeded),
}

impl From<MemoryBudgetExceeded> for KeyReadError {
    fn from(error: MemoryBudgetExceeded) -> Self {
        Self::Memory(error)
    }
}

impl OperandKeys {
    fn read(
        rows: &[PipelineRow],
        field: &str,
        refused: &[String],
        capture: &AnalyzerQueryScope<'_>,
        state: &mut QueryExecutionState<'_>,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        limits: CodeQueryExecutionLimits,
    ) -> Result<(Self, Vec<crate::analyzer::QueryReadIncomplete>), KeyReadError> {
        if state
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(KeyReadError::Cancelled);
        }
        let mut reservation = MemoryReservation::new(state.memory_budget.clone());
        reserve_query_bytes(
            &mut state.seed_cache,
            &mut reservation,
            rows.len()
                .saturating_mul(std::mem::size_of::<Option<OwnedJoinKey>>()),
        )?;
        let mut values = Vec::with_capacity(rows.len());
        values.resize_with(rows.len(), || None);
        let mut unknown = false;
        let mut site_field = false;
        let mut reported_missing_site = false;
        let mut reported_unknown_site = false;
        let mut proofs = SourceProofs::new(state.memory_budget.clone());
        let mut sites = scalar_projection::SiteValueCache::new(state.memory_budget.clone());
        let mut refused =
            RefusedSources::new(refused, state.memory_budget.clone(), &mut state.seed_cache)?;
        let site_key = rows
            .iter()
            .find_map(|row| key_leaf(row, field))
            .is_some_and(|(_, field)| field == "site.value");
        let order = if site_key {
            Some(
                scalar_projection::group_site_items(
                    rows,
                    |row| {
                        key_leaf(row, field).and_then(|(leaf, _)| terminal_source_file(&leaf.value))
                    },
                    state.memory_budget.clone(),
                    &mut state.seed_cache,
                    state.cancellation,
                )
                .map_err(|error| match error {
                    scalar_projection::SiteReadError::Cancelled => KeyReadError::Cancelled,
                    scalar_projection::SiteReadError::Halted => KeyReadError::Halted,
                    scalar_projection::SiteReadError::Memory(error) => KeyReadError::Memory(error),
                })?,
            )
        } else {
            None
        };
        for (position, original) in rows.iter().enumerate() {
            let index = order
                .as_ref()
                .map_or(position, |order| order.indices[position]);
            let row = if site_key { &rows[index] } else { original };
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                return Err(KeyReadError::Cancelled);
            }
            let value = if let Some((leaf, "site.value")) = key_leaf(row, field) {
                site_field = true;
                let file = terminal_source_file(&leaf.value).expect("site row has a source file");
                sites.close_previous_file(file);
                if refused.contains(file, &mut state.seed_cache)? {
                    // A refused source is already an unknown key. Do not open
                    // its site window or spend acquisition budget on it.
                    unknown = true;
                    values[index] = None;
                    continue;
                }
                let mut acquisition = scalar_projection::SiteAcquisition {
                    budget: &mut state.budget,
                    scan_ledger: Some(&mut state.seed_scan_ledger),
                    limits,
                    diagnostics,
                    cache_profile: &mut state.cache_profile,
                };
                let mut source_complete = false;
                match sites
                    .field_with_acquisition(
                        state.analyzer,
                        leaf,
                        &mut state.seed_cache,
                        state.cancellation,
                        Some(&mut acquisition),
                        Some(&mut source_complete),
                    )
                    .map_err(|error| match error {
                        scalar_projection::SiteReadError::Cancelled => KeyReadError::Cancelled,
                        scalar_projection::SiteReadError::Halted => KeyReadError::Halted,
                        scalar_projection::SiteReadError::Memory(error) => {
                            KeyReadError::Memory(error)
                        }
                    })? {
                    Ok(Some(CodeQueryRowScalarRef::SiteValue(constant))) => {
                        // This is the exact admitted facts window that yielded
                        // the key. The final read-gap pass handles gaps found
                        // during or after acquisition, without another read.
                        if !source_complete {
                            None
                        } else {
                            let length = match constant {
                                results::SiteConstantRef::Str(value) => value.len(),
                                results::SiteConstantRef::Int { magnitude, .. } => magnitude.len(),
                                results::SiteConstantRef::Bool(_)
                                | results::SiteConstantRef::Null => 0,
                            };
                            reserve_query_bytes(&mut state.seed_cache, &mut reservation, length)?;
                            Some(OwnedJoinKey::SiteValue(constant.to_owned()))
                        }
                    }
                    Ok(None) => {
                        if !reported_missing_site {
                            diagnostics.push(incomplete_diagnostic(CodeQueryDiagnosticCode::SemanticAnalysisPartial, Incompleteness::Content, "workspace", brokk_bifrost_core::bounded_output::BoundedProse::fixed("join site.value has no written site; a defaulted or unwritten argument is not proven different (Ref #13942)"), Vec::new()));
                            reported_missing_site = true;
                        }
                        None
                    }
                    Err(error) => {
                        if !reported_unknown_site {
                            diagnostics.push(incomplete_diagnostic(
                                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                                Incompleteness::Content,
                                "workspace",
                                brokk_bifrost_core::bounded_prose!(
                                    "join site.value is unknown: {:?} (Ref #13942)",
                                    Some(error)
                                ),
                                Vec::new(),
                            ));
                            reported_unknown_site = true;
                        }
                        None
                    }
                    Ok(Some(_)) => {
                        unreachable!("site.value has the registered constant scalar type")
                    }
                }
            } else {
                match code_unit_key(row, field) {
                    Some((unit, source))
                        if !refused.contains(source, &mut state.seed_cache)?
                            && !refused.contains(unit.source(), &mut state.seed_cache)?
                            && proofs.complete(source, capture, state)?
                            && (unit.source() == source
                                || proofs.complete(unit.source(), capture, state)?) =>
                    {
                        let id = unit.declaration_id().to_string();
                        reserve_query_bytes(
                            &mut state.seed_cache,
                            &mut reservation,
                            id.capacity(),
                        )?;
                        Some(OwnedJoinKey::CodeUnit(id))
                    }
                    _ => None,
                }
            };
            unknown |= value.is_none();
            values[index] = value;
        }
        drop(sites);
        drop(order);
        // A later key read can discover a gap already recorded by the child,
        // or a global gap that also affects earlier keys. Revisit the native
        // file owners after the capture is complete; this does no new reads.
        if state
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(KeyReadError::Cancelled);
        }
        let reads = capture.captured_read_incompleteness();
        // Borrow the files from the one snapshot so lookup construction does
        // not clone paths. Reserve an upper bound for the hash table first.
        let mut gap_reservation = MemoryReservation::new(state.memory_budget.clone());
        let slots = if reads.is_empty() {
            0
        } else {
            reads.len().saturating_mul(4).saturating_add(4)
        };
        reserve_query_bytes(
            &mut state.seed_cache,
            &mut gap_reservation,
            slots.saturating_mul(std::mem::size_of::<&ProjectFile>() + 1),
        )?;
        let mut gap_files =
            HashSet::with_capacity_and_hasher(reads.len().saturating_mul(2), Default::default());
        let mut global_gap = false;
        for reason in &reads {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                return Err(KeyReadError::Cancelled);
            }
            use crate::analyzer::{ProofStopScope, QueryReadIncomplete};
            match reason.base_cause() {
                QueryReadIncomplete::StructureUnavailable(file) => {
                    gap_files.insert(file);
                    if let Some(lookup) = reason.lookup_provenance() {
                        gap_files.insert(&lookup.file);
                    }
                }
                QueryReadIncomplete::ProofStopped {
                    scope: ProofStopScope::PerSiteResolutionLimit,
                    ..
                } => {
                    if let Some(lookup) = reason.lookup_provenance() {
                        gap_files.insert(&lookup.file);
                    } else {
                        global_gap = true;
                    }
                }
                // Provenance identifies a lookup, not the reach of a global
                // stop or another cause without an explicit file scope.
                _ => global_gap = true,
            }
        }
        for (row, value) in rows.iter().zip(&mut values) {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                return Err(KeyReadError::Cancelled);
            }
            if value.is_none() {
                continue;
            }
            let Some((source, owner)) = key_sources(row, field) else {
                *value = None;
                unknown = true;
                continue;
            };
            let affected = global_gap || gap_files.contains(source) || gap_files.contains(owner);
            if affected {
                *value = None;
                unknown = true;
            }
        }
        drop(gap_files);
        Ok((
            Self {
                values,
                unknown,
                site_field,
                _reservation: reservation,
            },
            reads,
        ))
    }
}

#[cfg(test)]
pub(super) fn read_keys_for_test(
    rows: &[PipelineRow],
    field: &str,
    capture: &AnalyzerQueryScope<'_>,
    state: &mut QueryExecutionState<'_>,
) -> (Vec<Option<String>>, bool) {
    let (keys, _) = OperandKeys::read(
        rows,
        field,
        &[],
        capture,
        state,
        &mut Vec::new(),
        CodeQueryExecutionLimits::default(),
    )
    .expect("test budget fits");
    (
        keys.values
            .into_iter()
            .map(|value| {
                value.map(|value| match value {
                    OwnedJoinKey::CodeUnit(value) => value,
                    OwnedJoinKey::SiteValue(_) => panic!("test reads identity keys"),
                })
            })
            .collect(),
        keys.unknown,
    )
}

/// Temporary refused-source gate. #17864 tracks the incoming-relation audit
/// that can replace this list with `step_workspace_discovery_domain`.
fn unaudited_workspace_incoming_step(step: &QueryStep) -> bool {
    matches!(
        step,
        // Reverse call sites/callers enumerate caller sources.
        QueryStep::CallSitesTo(_) | QueryStep::Callers(_)
            // References and used-by enumerate referencing sources.
            | QueryStep::ReferencesOf(_) | QueryStep::UsedBy(_)
            // Inverse semantic edges enumerate source occurrences.
            | QueryStep::EdgesOf(_)
            // Descendants and importers enumerate reverse workspace relations.
            | QueryStep::Subtypes(_) | QueryStep::ImportersOf
    )
}

fn plan_uses_unaudited_incoming(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(node) = pending.pop() {
        if node.steps.iter().any(unaudited_workspace_incoming_step) {
            return true;
        }
        pending.extend(node.source.child_plans());
    }
    false
}

#[derive(Default)]
pub(super) struct JoinProfile {
    pub(super) input_rows: usize,
    pub(super) dependency_execution_ns: u64,
    pub(super) work_started: Option<QueryOperatorWorkProfile>,
    pub(super) cache_started: Option<QueryCacheProfile>,
}

/// Evaluate both inputs once with separate read captures. In particular, the
/// right capture stays open until every key and its source proof has been read.
#[allow(clippy::too_many_arguments)]
pub(super) fn execute(
    plan: &PhysicalQueryPlan,
    token: QueryToken<'_>,
    dependencies: &[PhysicalQueryNodeId],
    kind: brokk_bifrost_rql::JoinKind,
    on: &[String; 2],
    authored: [&CodeQueryPlan; 2],
    terminal_cap: Option<usize>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    profile_branch: &mut Option<Vec<usize>>,
    profile: &mut JoinProfile,
) -> PlanExecution {
    let narrowed = state.initially_seed_sliced || state.scope.seed_files().is_some();
    let gated = authored.map(plan_uses_unaudited_incoming);
    if narrowed {
        diagnostics.push(incomplete_diagnostic(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial, Incompleteness::Content, "workspace",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("join cannot establish whole-input coverage under a per-seed execution scope (Ref #13942)"), Vec::new(),
        ));
    }
    if gated[0] || gated[1] {
        diagnostics.push(incomplete_diagnostic(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial, Incompleteness::Content, "workspace",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("join input uses an incoming relation whose refused-source coverage is not yet established (Ref #17864)"), Vec::new(),
        ));
    }
    let mut operands = Vec::with_capacity(2);
    for index in 0..2 {
        let analyzer = state.analyzer;
        let capture = capturing_read_scope(analyzer, state.cancellation);
        let mut branch_diagnostics = Vec::new();
        // Seed-sliced anti joins already fail closed; their coordinator owns
        // workspace refusal reporting unless an explicit scoped list is set.
        let refused = scoped_plan_refused_source_gaps(
            analyzer,
            authored[index],
            &state.scope,
            state.cancellation,
        );
        if refused.cancelled {
            push_cancelled_diagnostic(diagnostics);
            return PlanExecution::cancelled();
        }
        let branch_limits = pipeline::fair_branch_limits(&state.budget, limits, 2 - index);
        if let Some(branch) = profile_branch.as_mut() {
            branch.push(index);
        }
        let old_collect_coverage = std::mem::replace(&mut state.collect_consumed_coverage, true);
        let dependency_started = state.profile.is_some().then(Instant::now);
        let mut child = {
            let mut scoped = state.enter_isolated_reporting_scope();
            execution::execute_plan(
                plan,
                token,
                dependencies[index],
                &mut scoped,
                branch_limits,
                None,
                &mut branch_diagnostics,
                profile_branch,
            )
        };
        if let Some(started) = dependency_started {
            profile.dependency_execution_ns = profile
                .dependency_execution_ns
                .saturating_add(elapsed_ns(started));
            profile.work_started = Some(state_execution_work_snapshot(state));
            profile.cache_started = state.cache_profile;
        }
        profile.input_rows = profile.input_rows.saturating_add(child.rows.len());
        state.collect_consumed_coverage = old_collect_coverage;
        if let Some(branch) = profile_branch.as_mut() {
            branch.pop();
        }
        if child.is_cancelled() {
            pipeline::prefix_branch_diagnostics(&mut branch_diagnostics, index);
            diagnostics.append(&mut branch_diagnostics);
            return PlanExecution::cancelled();
        }
        #[cfg(test)]
        if index == 1 {
            TEST_RIGHT_ROW.with(|slot| {
                if let Some(row) = slot.borrow_mut().take() {
                    assert_eq!(child.rows.len(), 1, "test replaces one right row");
                    child.rows[0] = row;
                }
            });
            TEST_APPEND_RIGHT_ROW.with(|slot| {
                if let Some(row) = slot.borrow_mut().take() {
                    child.rows.push(row);
                }
            });
        }
        #[cfg(test)]
        if index == 0 {
            TEST_LEFT_READ_GAP.with(|slot| {
                if let Some(gap) = slot.borrow_mut().take() {
                    analyzer.record_query_incomplete(gap);
                }
            });
        }
        #[cfg(test)]
        cancel_at_test_phase(index, state.cancellation);
        #[cfg(test)]
        let branch_limits = if let Some(extra_files) = (index == 1)
            .then(|| TEST_TIGHT_RIGHT_SITE.with(|slot| slot.replace(None)))
            .flatten()
        {
            // The injected rows model facts from a different budget scope.
            state.seed_scan_ledger = SeedScanLedger::default();
            CodeQueryExecutionLimits {
                max_scanned_files: state
                    .budget
                    .scanned_files
                    .saturating_add(state.budget.call_scanned_files)
                    .saturating_add(extra_files)
                    .min(branch_limits.max_scanned_files),
                ..branch_limits
            }
        } else {
            branch_limits
        };
        let (mut keys, reads) = match OperandKeys::read(
            &child.rows,
            &on[index],
            &refused.paths,
            &capture,
            state,
            &mut branch_diagnostics,
            branch_limits,
        ) {
            Ok(keys) => keys,
            Err(KeyReadError::Halted) => {
                // dual-write: state
                state.mark_execution_dependent();
                pipeline::prefix_branch_diagnostics(&mut branch_diagnostics, index);
                diagnostics.append(&mut branch_diagnostics);
                return PlanExecution::truncated();
            }
            Err(KeyReadError::Cancelled) => {
                push_cancelled_diagnostic(&mut branch_diagnostics);
                pipeline::prefix_branch_diagnostics(&mut branch_diagnostics, index);
                diagnostics.append(&mut branch_diagnostics);
                return PlanExecution::cancelled();
            }
            Err(KeyReadError::Memory(exceeded)) => {
                push_memory_budget_diagnostic(&mut branch_diagnostics, exceeded, "join_keys");
                // dual-write: state
                state.mark_execution_dependent();
                pipeline::prefix_branch_diagnostics(&mut branch_diagnostics, index);
                diagnostics.append(&mut branch_diagnostics);
                return PlanExecution::truncated();
            }
        };
        let has_read_gap = !reads.is_empty();
        fold_query_read_incompleteness(&mut branch_diagnostics, reads);
        branch_diagnostics.extend(refused.diagnostics);
        child.gap_receipt = child.gap_receipt.union(refused.gap_receipt);
        if has_read_gap {
            child.gap_receipt = child
                .gap_receipt
                .union(GapReceipt::Gap(GapAttribution::Unknown));
        }
        if !child.withholding.is_empty() {
            branch_diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                "workspace",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "join input withheld rows whose membership is not established (Ref #13942)",
                ),
                Vec::new(),
            ));
        }
        pipeline::prefix_branch_rows(&mut child, index, state, &mut branch_diagnostics);
        // Prefixing provenance can itself exhaust memory and truncate rows.
        // Keep the index aligned and decide absence only after that work.
        keys.values.truncate(child.rows.len());
        let complete = !child.is_truncated()
            && !has_read_gap
            && child.withholding.is_empty()
            && child.consumed_coverage.is_complete()
            && matches!(child.gap_receipt, GapReceipt::NoGap)
            && code_query_completion(false, &branch_diagnostics) == CodeQueryCompletion::Complete;
        pipeline::prefix_branch_diagnostics(&mut branch_diagnostics, index);
        diagnostics.append(&mut branch_diagnostics);
        state.pin_rows_if_retaining(&child.rows);
        operands.push((child, keys, complete));
    }
    if state.profile.is_some() {
        profile.work_started = Some(state_execution_work_snapshot(state));
        profile.cache_started = state.cache_profile;
    }
    let (mut right, right_keys, right_complete) = operands.pop().expect("right input ran");
    let (mut left, left_keys, _) = operands.pop().expect("left input ran");
    #[cfg(test)]
    cancel_at_test_phase(2, state.cancellation);
    if state
        .cancellation
        .is_some_and(CancellationToken::is_cancelled)
    {
        push_cancelled_diagnostic(diagnostics);
        return PlanExecution::cancelled();
    }
    let mut matcher = keyed_matcher::KeyedMatcher::new(state.memory_budget.clone());
    for (index, key) in right_keys.values.iter().enumerate() {
        if state
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            push_cancelled_diagnostic(diagnostics);
            return PlanExecution::cancelled();
        }
        if let Some(key) = key
            && let Err(exceeded) = matcher.insert(key.borrowed(), index, &mut state.seed_cache)
        {
            // dual-write: state
            state.mark_execution_dependent();
            push_memory_budget_diagnostic(diagnostics, exceeded, "join_index");
            return PlanExecution::truncated();
        }
    }
    if left_keys.unknown || right_keys.unknown {
        let message = if left_keys.site_field || right_keys.site_field {
            "join could not establish one or more audited keys (Ref #13942)"
        } else {
            "join could not establish one or more CodeUnit identity keys (Ref #13942)"
        };
        diagnostics.push(incomplete_diagnostic(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            Incompleteness::Content,
            "workspace",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed(message),
            Vec::new(),
        ));
    }
    let mut receipt = std::mem::replace(&mut left.gap_receipt, GapReceipt::NoGap)
        .union(std::mem::replace(&mut right.gap_receipt, GapReceipt::NoGap));
    let evidence =
        std::mem::take(&mut left.gap_evidence).union(std::mem::take(&mut right.gap_evidence));
    let mut consumed_coverage = std::mem::take(&mut left.consumed_coverage);
    consumed_coverage.merge(std::mem::take(&mut right.consumed_coverage));
    if (left_keys.unknown && left_keys.site_field) || (right_keys.unknown && right_keys.site_field)
    {
        consumed_coverage.mark_unknown();
        receipt = receipt.union(GapReceipt::Gap(GapAttribution::Unknown));
    }
    if !consumed_coverage.is_complete() {
        diagnostics.push(incomplete_diagnostic(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            Incompleteness::Content,
            "workspace",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "join consumed a partial or unsupported analysis partition (Ref #13942)",
            ),
            Vec::new(),
        ));
    }
    let mut output = Vec::new();
    let mut indexes = HashMap::default();
    let mut reservation = MemoryReservation::new(state.memory_budget.clone());
    let mut index_reservation = MemoryReservation::new(state.memory_budget.clone());
    let mut stopped = left.is_truncated() || right.is_truncated();
    let mut configured_cap = false;
    'left: for (index, row) in left.rows.iter().enumerate() {
        if state
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            push_cancelled_diagnostic(diagnostics);
            stopped = true;
            break;
        }
        let Some(key) = &left_keys.values[index] else {
            continue;
        };
        let matches = matcher.probe(&key.borrowed());
        if kind == brokk_bifrost_rql::JoinKind::Anti
            && (!matches.is_empty()
                || !right_complete
                || right_keys.unknown
                || gated[1]
                || narrowed)
        {
            continue;
        }
        let choices: &[usize] = if kind == brokk_bifrost_rql::JoinKind::Inner {
            matches
        } else {
            &[usize::MAX]
        };
        for &right_index in choices {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                push_cancelled_diagnostic(diagnostics);
                stopped = true;
                break 'left;
            }
            let at_cap = terminal_cap.is_some_and(|cap| output.len() >= cap);
            let already_present = at_cap && {
                let key = if kind == brokk_bifrost_rql::JoinKind::Anti {
                    row.value.key()
                } else {
                    PipelineKey::Pair(Box::new([
                        row.value.key(),
                        right.rows[right_index].value.key(),
                    ]))
                };
                indexes.contains_key(&key)
            };
            if at_cap && !already_present {
                configured_cap = true;
                push_truncation_diagnostic(diagnostics, &state.budget, terminal_cap.unwrap());
                break 'left;
            }
            if state.budget.pipeline_rows >= limits.max_pipeline_rows {
                stopped = true;
                // dual-write: state
                state.mark_execution_dependent();
                render::push_pipeline_budget_diagnostic(diagnostics, &state.budget);
                break 'left;
            }
            let incoming = if kind == brokk_bifrost_rql::JoinKind::Anti {
                row.clone()
            } else {
                let right_row = &right.rows[right_index];
                let mut pair = PipelinePair {
                    left: row.clone(),
                    right: right_row.clone(),
                };
                refresh_pipeline_row_bytes(&mut pair.left);
                refresh_pipeline_row_bytes(&mut pair.right);
                let bytes = pair.heap_bytes();
                let pair = match BudgetedArc::try_new(
                    &state.memory_budget,
                    &mut state.seed_cache,
                    pair,
                    bytes,
                ) {
                    Ok(pair) => pair,
                    Err(exceeded) => {
                        stopped = true;
                        // dual-write: state
                        state.mark_execution_dependent();
                        push_memory_budget_diagnostic(diagnostics, exceeded, "join_pair");
                        break 'left;
                    }
                };
                let mut result = PipelineRow {
                    value: PipelineValue::Pair(pair),
                    traces: Vec::new(),
                    provenance_truncated: false,
                    call_path_evidence: None,
                    row_projection: Vec::new(),
                    tracked_bytes: 0,
                };
                render::merge_pipeline_provenance(
                    &mut result,
                    row.traces.clone(),
                    row.provenance_truncated,
                );
                render::merge_pipeline_provenance(
                    &mut result,
                    right_row.traces.clone(),
                    right_row.provenance_truncated,
                );
                refresh_pipeline_row_bytes(&mut result);
                result
            };
            if let Err(exceeded) = render::merge_pipeline_row_budgeted(
                &mut output,
                &mut indexes,
                incoming,
                &mut reservation,
                &mut index_reservation,
                &mut state.seed_cache,
            ) {
                stopped = true;
                // dual-write: state
                state.mark_execution_dependent();
                push_memory_budget_diagnostic(diagnostics, exceeded, "join_output");
                break 'left;
            }
            state.budget.pipeline_rows = state.budget.pipeline_rows.saturating_add(1);
        }
    }
    let mut result = PlanExecution::new(output, stopped, reservation);
    result.withholding.has_unmapped_withheld_rows =
        !left.withholding.is_empty() || !right.withholding.is_empty();
    result.consumed_coverage = consumed_coverage;
    result.gap_receipt = result.gap_receipt.union(receipt);
    result.gap_evidence = evidence;
    if configured_cap {
        result.mark_configured_cap();
    }
    if state
        .cancellation
        .is_some_and(CancellationToken::is_cancelled)
    {
        result.mark_cancelled();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_source_lookup_caches_normalized_files_and_releases_budget() {
        let paths = vec!["src/refused.py".to_string()];
        let budget = ExecutionMemoryBudget::new(4096, None);
        let mut cache = SeedMemo::default();
        let mut lookup = RefusedSources::new(&paths, budget.clone(), &mut cache).unwrap();
        let file = ProjectFile::new(std::env::temp_dir(), "src/refused.py");
        let other = ProjectFile::new(std::env::temp_dir(), "src/other.py");
        let backslash = ProjectFile::new(std::env::temp_dir(), r"src\refused.py");
        assert!(lookup.contains(&file, &mut cache).unwrap());
        assert!(lookup.contains(&file, &mut cache).unwrap());
        assert!(!lookup.contains(&other, &mut cache).unwrap());
        #[cfg(unix)]
        assert!(!lookup.contains(&backslash, &mut cache).unwrap());
        #[cfg(not(unix))]
        assert!(lookup.contains(&backslash, &mut cache).unwrap());
        assert!(lookup.files.len() >= 2);
        assert!(budget.local_live_bytes() > 0);
        drop(lookup);
        assert_eq!(budget.local_live_bytes(), 0);
        #[cfg(unix)]
        {
            let non_exact_paths = vec![r"src\refused.py".to_string()];
            let mut non_exact =
                RefusedSources::new(&non_exact_paths, budget.clone(), &mut cache).unwrap();
            assert!(non_exact.contains(&backslash, &mut cache).unwrap());
            assert!(!non_exact.contains(&file, &mut cache).unwrap());
            drop(non_exact);
            assert_eq!(budget.local_live_bytes(), 0);
        }
    }

    #[test]
    fn callee_identity_requires_a_proven_unbounded_target() {
        let file = ProjectFile::new(std::env::temp_dir(), "join-identity.py");
        let range = Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            end_line: 1,
        };
        let caller = CodeUnit::new(
            file.clone(),
            crate::analyzer::CodeUnitType::Function,
            "",
            "caller",
        );
        let callee = CodeUnit::new(
            file.clone(),
            crate::analyzer::CodeUnitType::Function,
            "",
            "callee",
        );
        let mut site = CallSiteValue::new(
            CallSite {
                file,
                range,
                callee_range: range,
                caller,
                callee,
                kind: CallSyntaxKind::Function,
                proof: UsageProof::Proven,
                receiver: None,
                arguments: Vec::new(),
            },
            CallBindingStatus::Unavailable,
            None,
            CallSiteIdentityFacts::default(),
        );
        let row = |site| PipelineRow {
            value: PipelineValue::CallSite(Box::new(site)),
            traces: Vec::new(),
            provenance_truncated: false,
            call_path_evidence: None,
            row_projection: Vec::new(),
            tracked_bytes: 0,
        };
        assert!(code_unit_key(&row(site.clone()), "callee_id").is_some());
        site.0.proof = UsageProof::Unproven;
        assert!(code_unit_key(&row(site.clone()), "callee_id").is_none());
        assert!(code_unit_key(&row(site.clone()), "caller_id").is_some());
        site.0.proof = UsageProof::Proven;
        site.6 = Some(CallSiteTargetEvidence {
            static_proof: None,
            target_id: None,
            target_fq_name: None,
            boundary_kind: Some("external"),
            proof: "proven",
            completeness: "complete",
            coverage: "exhaustive",
            reason: None,
        });
        assert!(code_unit_key(&row(site.clone()), "callee_id").is_none());
        let target = site.6.as_mut().unwrap();
        target.boundary_kind = None;
        target.reason = Some("unresolved".into());
        assert!(code_unit_key(&row(site), "callee_id").is_none());
    }

    #[test]
    fn incoming_gate_checks_nested_plans_and_keeps_outgoing_control() {
        for step in [
            "callers",
            "call-sites-to",
            "references-of",
            "used-by",
            "edges-of",
            "subtypes",
            "importers-of",
        ] {
            let seed = if step == "importers-of" {
                "(file-of (call))"
            } else {
                "(enclosing-decl (method))"
            };
            let query = CodeQuery::from_sexp(&format!("({step} {seed})")).unwrap();
            assert!(plan_uses_unaudited_incoming(&query.plan), "{step}");
        }
        let outgoing = CodeQuery::from_sexp("(call-sites-from (enclosing-decl (method)))").unwrap();
        assert!(!plan_uses_unaudited_incoming(&outgoing.plan));
    }
}
