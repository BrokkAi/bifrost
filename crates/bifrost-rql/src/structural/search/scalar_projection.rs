//! Semantic projections of call rows. No site presentation is constructed here.

use std::cell::OnceCell;

use super::call_binding::{semantic_model_origin_label, semantic_model_proof_label};
use super::dispatch::{DispatchCompleteness, DispatchProof};
use super::results::{
    SelectorCallArgumentFacts, SelectorCallBindingFacts, SelectorCallSiteFacts,
    SelectorExpressionSiteFacts, SelectorResultItem, SelectorResultValue, checked_row_scalar,
};
use super::*;

type SiteSpanIndex = HashMap<(usize, usize), usize>;

#[cfg(test)]
thread_local! {
    static SCALAR_ROW_RENDERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SITE_INDEX_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SITE_FILE_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SITE_SOURCE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static REFUSE_NEXT_SITE_SOURCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static UNAVAILABLE_NEXT_SITE_SOURCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static OVERRIDE_ACQUIRED_SITE_FACTS: std::cell::RefCell<Option<(Arc<FileFacts>, git2::Oid)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn override_acquired_site_facts(facts: Arc<FileFacts>, oid: git2::Oid) {
    OVERRIDE_ACQUIRED_SITE_FACTS.with(|slot| *slot.borrow_mut() = Some((facts, oid)));
}

#[cfg(test)]
pub(super) fn take_site_index_builds() -> usize {
    SITE_INDEX_BUILDS.with(|count| count.replace(0))
}

#[cfg(test)]
pub(super) fn site_window_overhead(file: &ProjectFile) -> usize {
    std::mem::size_of::<(ProjectFile, SiteWindow)>() + rel_path_string(file).len()
}

#[cfg(test)]
pub(super) fn refuse_next_site_source() {
    REFUSE_NEXT_SITE_SOURCE.with(|flag| flag.set(true));
}

#[cfg(test)]
pub(super) fn unavailable_next_site_source() {
    UNAVAILABLE_NEXT_SITE_SOURCE.with(|flag| flag.set(true));
}

#[cfg(test)]
pub(super) fn take_site_source_reads() -> usize {
    SITE_SOURCE_READS.with(|count| count.replace(0))
}

#[cfg(test)]
pub(super) fn observe_site_source_read() {
    SITE_SOURCE_READS.with(|count| count.set(count.get() + 1));
}

#[cfg(test)]
pub(super) fn take_site_file_loads() -> usize {
    SITE_FILE_LOADS.with(|count| count.replace(0))
}

pub(super) fn unavailable_site_value() -> CodeQueryRowFieldUnknownReason {
    CodeQueryRowFieldUnknownReason::SiteValue(Box::new(
        results::SiteValueUnknownReason::NotAnalyzed {
            cause: results::SiteValueNotAnalyzedReason::Unknown,
        },
    ))
}

/// The held facts and every same-file seed must agree with the facts used to
/// read the site. A row without either has no selected source revision.
fn selected_site_revision_matches(
    row: &PipelineRow,
    file: &ProjectFile,
    held: Option<&FileFacts>,
    current: &FileFacts,
) -> bool {
    let mut revisions = presentation::site_revisions(row, file, held);
    let matches = |selected: &FileFacts| selected.source_identity() == current.source_identity();
    match revisions.next() {
        Some(first) => matches(first) && revisions.all(matches),
        None => matches!(presentation::caller_revision(row), CallerRevision::Known(_)),
    }
}

/// Resolve the same native selection for both scalar projection and joins.
/// The optional index retains the presentation walk's last-node tie-break.
fn site_constant<'a>(
    facts: &'a FileFacts,
    file: &ProjectFile,
    range: Range,
    selection: presentation::NodeSelection,
    spans: Option<&SiteSpanIndex>,
) -> Result<CodeQueryRowScalarRef<'a>, CodeQueryRowFieldUnknownReason> {
    use brokk_bifrost_analysis::site_context::{SiteValueRef, UnknownValueCauseRef};
    use results::{SiteConstantRef, SiteValueUnknownReason};
    let unknown = |reason| CodeQueryRowFieldUnknownReason::SiteValue(Box::new(reason));
    let node = match selection {
        presentation::NodeSelection::Recorded(None) => None,
        presentation::NodeSelection::Recorded(Some(id)) => Some(
            facts
                .nodes()
                .get(id as usize)
                .ok_or_else(unavailable_site_value)?,
        ),
        presentation::NodeSelection::MissingRevision
        | presentation::NodeSelection::ConflictingRevisions => {
            unreachable!("native selections carry no presentation refusal")
        }
        presentation::NodeSelection::Span => match spans {
            Some(spans) => spans
                .get(&(range.start_byte, range.end_byte))
                .map(|index| &facts.nodes()[*index]),
            None => facts.nodes().iter().rev().find(|node| {
                node.span().start_byte == range.start_byte && node.span().end_byte == range.end_byte
            }),
        },
    };
    let value = node.map_or(
        SiteValueRef::Unknown(UnknownValueCauseRef::NotConstant),
        |node| brokk_bifrost_analysis::program_point_selection::node_site_value_ref(node, file),
    );
    let constant = match value {
        SiteValueRef::Str(value) => SiteConstantRef::Str(value),
        SiteValueRef::Int { decimal, negative } => SiteConstantRef::integer(decimal, negative)
            .ok_or_else(|| unknown(SiteValueUnknownReason::ConstantPayloadUnavailable))?,
        SiteValueRef::Bool(value) => SiteConstantRef::Bool(value),
        SiteValueRef::Null => SiteConstantRef::Null,
        SiteValueRef::Unknown(cause) => return Err(unknown(cause.into())),
    };
    Ok(CodeQueryRowScalarRef::SiteValue(constant))
}

struct SiteFile {
    facts: Arc<FileFacts>,
    caller_revision: CallerRevision,
    spans: Option<SiteSpanIndex>,
    span_reservation: MemoryReservation,
    _facts_reservation: MemoryReservation,
}

struct SiteWindow {
    entry: Option<SiteFile>,
    failed: HashSet<ContentIdentity>,
    failed_callers: HashSet<ContentIdentity>,
}

#[derive(Debug)]
pub(super) enum SiteReadError {
    Cancelled,
    Memory(MemoryBudgetExceeded),
    Halted,
}

pub(super) struct SiteAcquisition<'a> {
    pub budget: &'a mut CodeQueryExecutionBudget,
    pub scan_ledger: Option<&'a mut SeedScanLedger>,
    pub limits: CodeQueryExecutionLimits,
    pub diagnostics: &'a mut Vec<CodeQueryDiagnostic>,
    pub cache_profile: &'a mut Option<QueryCacheProfile>,
}

impl From<MemoryBudgetExceeded> for SiteReadError {
    fn from(error: MemoryBudgetExceeded) -> Self {
        Self::Memory(error)
    }
}

pub(super) struct SiteRowOrder {
    pub(super) indices: Vec<usize>,
    _reservation: MemoryReservation,
}

/// Group rows in linear work per file, retaining their original positions.
/// Sorting only the distinct file groups keeps traversal deterministic.
pub(super) fn group_site_items<'a, T>(
    rows: &'a [T],
    file_of: impl Fn(&'a T) -> Option<&'a ProjectFile>,
    budget: Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    cancellation: Option<&CancellationToken>,
) -> Result<SiteRowOrder, SiteReadError> {
    struct Group<'a> {
        file: Option<&'a ProjectFile>,
        count: usize,
        next: usize,
    }
    let mut scratch = MemoryReservation::new(budget.clone());
    let mut groups = Vec::<Group<'a>>::new();
    let mut lookup = HashMap::<Option<&'a ProjectFile>, usize>::default();
    for row in rows {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(SiteReadError::Cancelled);
        }
        let file = file_of(row);
        let index = if let Some(index) = lookup.get(&file) {
            *index
        } else {
            // Allow for hash-table and vector growth before allocating a group.
            reserve_query_bytes(
                seed_cache,
                &mut scratch,
                8 * (std::mem::size_of::<Group<'_>>()
                    + std::mem::size_of::<(Option<&ProjectFile>, usize)>()
                    + 1),
            )?;
            let index = groups.len();
            groups.push(Group {
                file,
                count: 0,
                next: 0,
            });
            lookup.insert(file, index);
            index
        };
        groups[index].count += 1;
    }
    groups.sort_unstable_by(|a, b| a.file.cmp(&b.file));
    lookup.clear();
    let mut offset = 0usize;
    for (index, group) in groups.iter_mut().enumerate() {
        group.next = offset;
        offset += group.count;
        lookup.insert(group.file, index);
    }
    let mut reservation = MemoryReservation::new(budget);
    reserve_query_bytes(
        seed_cache,
        &mut reservation,
        rows.len().saturating_mul(std::mem::size_of::<usize>()),
    )?;
    let mut indices = vec![0; rows.len()];
    for (position, row) in rows.iter().enumerate() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(SiteReadError::Cancelled);
        }
        let group = &mut groups[lookup[&file_of(row)]];
        indices[group.next] = position;
        group.next += 1;
    }
    drop(groups);
    drop(lookup);
    drop(scratch);
    Ok(SiteRowOrder {
        indices,
        _reservation: reservation,
    })
}

/// One file window shared by join-key extraction and unit projection.
pub(super) struct SiteValueCache {
    file: Option<(ProjectFile, SiteWindow)>,
    reservation: MemoryReservation,
    budget: Arc<ExecutionMemoryBudget>,
}

impl SiteValueCache {
    pub(super) fn new(budget: Arc<ExecutionMemoryBudget>) -> Self {
        Self {
            file: None,
            reservation: MemoryReservation::new(budget.clone()),
            budget,
        }
    }

    pub(super) fn close_previous_file(&mut self, file: &ProjectFile) {
        if self
            .file
            .as_ref()
            .is_some_and(|(current, _)| current != file)
        {
            self.file = None;
            self.reservation.release_all();
        }
    }

    fn open_window(
        &mut self,
        file: &ProjectFile,
        seed_cache: &mut SeedMemo,
    ) -> Result<(), SiteReadError> {
        if self
            .file
            .as_ref()
            .is_some_and(|(current, _)| current == file)
        {
            return Ok(());
        }
        #[cfg(test)]
        SITE_FILE_LOADS.with(|count| count.set(count.get() + 1));
        self.file = None;
        self.reservation.release_all();
        reserve_query_bytes(
            seed_cache,
            &mut self.reservation,
            std::mem::size_of::<(ProjectFile, SiteWindow)>() + rel_path_string(file).len(),
        )?;
        self.file = Some((
            file.clone(),
            SiteWindow {
                entry: None,
                failed: HashSet::default(),
                failed_callers: HashSet::default(),
            },
        ));
        Ok(())
    }

    fn remember_failed_caller(
        &mut self,
        file: &ProjectFile,
        revision: ContentIdentity,
        seed_cache: &mut SeedMemo,
    ) -> Result<(), SiteReadError> {
        self.open_window(file, seed_cache)?;
        let window = &mut self.file.as_mut().expect("file window opened").1;
        if !window.failed_callers.contains(&revision) {
            reserve_query_bytes(
                seed_cache,
                &mut self.reservation,
                8 * (std::mem::size_of::<ContentIdentity>() + 1),
            )?;
            window.failed_callers.insert(revision);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn field<'a>(
        &'a mut self,
        analyzer: &dyn IAnalyzer,
        row: &'a PipelineRow,
        seed_cache: &mut SeedMemo,
        cancellation: Option<&CancellationToken>,
    ) -> Result<
        Result<Option<CodeQueryRowScalarRef<'a>>, CodeQueryRowFieldUnknownReason>,
        SiteReadError,
    > {
        let mut budget = CodeQueryExecutionBudget::default();
        let mut diagnostics = Vec::new();
        let mut profile = None;
        let mut acquisition = SiteAcquisition {
            budget: &mut budget,
            scan_ledger: None,
            limits: CodeQueryExecutionLimits::default(),
            diagnostics: &mut diagnostics,
            cache_profile: &mut profile,
        };
        self.field_with_acquisition(
            analyzer,
            row,
            seed_cache,
            cancellation,
            Some(&mut acquisition),
            None,
        )
    }

    pub(super) fn field_with_acquisition<'a>(
        &'a mut self,
        analyzer: &dyn IAnalyzer,
        row: &'a PipelineRow,
        seed_cache: &mut SeedMemo,
        cancellation: Option<&CancellationToken>,
        mut acquisition: Option<&mut SiteAcquisition<'_>>,
        source_complete: Option<&mut bool>,
    ) -> Result<
        Result<Option<CodeQueryRowScalarRef<'a>>, CodeQueryRowFieldUnknownReason>,
        SiteReadError,
    > {
        let Some((file, range, selection, held)) = presentation::selected_site(row) else {
            return Ok(Ok(None));
        };
        // Close the previous file even when this row lacks revision evidence.
        self.close_previous_file(file);
        if source_admission_refused(analyzer, file) {
            return Ok(Err(unavailable_site_value()));
        }
        let caller_revision = presentation::caller_revision(row);
        if matches!(caller_revision, CallerRevision::Conflict)
            || (matches!(caller_revision, CallerRevision::Known(_))
                && !presentation::caller_revision_matches(analyzer, file, caller_revision))
        {
            return Ok(Err(unavailable_site_value()));
        }
        // Missing revision evidence cannot identify a source snapshot.
        let facts = match &row.value {
            PipelineValue::CallArgument(value) => value.shape.facts.clone().or_else(|| {
                value
                    .shape
                    .seed
                    .as_ref()
                    .filter(|seed| &seed.file == file)
                    .map(|seed| Arc::clone(&seed.facts))
            }),
            PipelineValue::CallBinding(value) => value.site.shape.facts.clone().or_else(|| {
                value
                    .site
                    .shape
                    .seed
                    .as_ref()
                    .filter(|seed| &seed.file == file)
                    .map(|seed| Arc::clone(&seed.facts))
            }),
            _ => None,
        }
        .or_else(|| {
            row.traces
                .iter()
                .find(|trace| &trace.seed.file == file)
                .map(|trace| Arc::clone(&trace.seed.facts))
        });
        let acquired_caller_facts = facts.is_none();
        let mut facts_reservation = MemoryReservation::new(self.budget.clone());
        let mut acquired_snapshot = None;
        // Held facts produced the row and its value, so their decoded identity is sufficient.
        let facts = if let Some(facts) = facts {
            facts
        } else {
            if !matches!(caller_revision, CallerRevision::Known(_)) {
                return Ok(Err(unavailable_site_value()));
            }
            if let CallerRevision::Known(revision) = caller_revision
                && self
                    .file
                    .as_ref()
                    .is_some_and(|(_, window)| window.failed_callers.contains(&revision))
            {
                return Ok(Err(unavailable_site_value()));
            }
            // Reuse an already admitted window when this caller was resolved earlier.
            if let Some(entry) = self
                .file
                .as_ref()
                .and_then(|(_, window)| window.entry.as_ref())
                .filter(|entry| entry.caller_revision == caller_revision)
            {
                Arc::clone(&entry.facts)
            } else {
                let Some(acquisition) = acquisition.as_deref_mut() else {
                    return Ok(Err(unavailable_site_value()));
                };
                let mut memo = HashMap::default();
                let result = receiver::receiver_facts_for_pipeline_row_with_ledger(
                    analyzer,
                    &[],
                    file,
                    &mut memo,
                    acquisition.budget,
                    acquisition.limits,
                    cancellation,
                    acquisition.diagnostics,
                    acquisition.cache_profile,
                    acquisition.scan_ledger.as_deref_mut(),
                );
                let (facts, snapshot) = match result {
                    receiver::PipelineReceiverFacts::Available(facts, snapshot) => {
                        (facts, snapshot)
                    }
                    receiver::PipelineReceiverFacts::Unavailable => {
                        if let CallerRevision::Known(revision) = caller_revision {
                            self.remember_failed_caller(file, revision, seed_cache)?;
                        }
                        return Ok(Err(unavailable_site_value()));
                    }
                    receiver::PipelineReceiverFacts::Halted
                        if cancellation.is_some_and(CancellationToken::is_cancelled) =>
                    {
                        return Err(SiteReadError::Cancelled);
                    }
                    receiver::PipelineReceiverFacts::Halted => return Err(SiteReadError::Halted),
                };
                let source_oid = snapshot.as_ref().map(|source| source.oid());
                #[cfg(test)]
                let (facts, source_oid) = OVERRIDE_ACQUIRED_SITE_FACTS.with(|slot| {
                    slot.borrow_mut()
                        .take()
                        .map_or((facts, source_oid), |(facts, oid)| (facts, Some(oid)))
                });
                drop(memo);
                reserve_query_bytes(
                    seed_cache,
                    &mut facts_reservation,
                    usize::try_from(facts.estimated_bytes()).unwrap_or(usize::MAX),
                )?;
                if !presentation::caller_revision_matches(analyzer, file, caller_revision)
                    || source_oid.is_none()
                    || source_oid != analyzer.indexed_blob_oid(file)
                    || snapshot
                        .as_ref()
                        .is_none_or(|source| source.source() != facts.source())
                {
                    if let CallerRevision::Known(revision) = caller_revision {
                        self.remember_failed_caller(file, revision, seed_cache)?;
                    }
                    return Ok(Err(unavailable_site_value()));
                }
                acquired_snapshot = snapshot;
                facts
            }
        };
        if !selected_site_revision_matches(row, file, held, &facts) {
            return Ok(Err(unavailable_site_value()));
        }
        self.open_window(file, seed_cache)?;
        let window = &mut self.file.as_mut().expect("file window opened").1;
        let revision = facts.source_identity();
        if window.failed.contains(&revision) {
            return Ok(Err(unavailable_site_value()));
        }
        if acquired_caller_facts
            && let Some(entry) = window.entry.as_mut()
            && entry.facts.source_identity() == revision
            && entry.caller_revision != caller_revision
        {
            // The held row opened this window without a caller witness. Keep
            // the newly validated acquisition as the witness for later sites.
            if !Arc::ptr_eq(&entry.facts, &facts) {
                entry.facts = Arc::clone(&facts);
                entry._facts_reservation = std::mem::replace(
                    &mut facts_reservation,
                    MemoryReservation::new(self.budget.clone()),
                );
                entry.spans = None;
                entry.span_reservation.release_all();
            }
            entry.caller_revision = caller_revision;
        }
        if window
            .entry
            .as_ref()
            .is_none_or(|entry| entry.facts.source_identity() != revision)
        {
            // Receiver acquisition already bounded and verified its source,
            // facts, and raw OID. Only held facts need a separate check.
            if acquired_snapshot.is_none() {
                // Admit the bounded source snapshot before hydrating it. A larger
                // current source is necessarily a different revision. A request
                // memory refusal is operational, never a content field value.
                let mut source_reservation = MemoryReservation::new(self.budget.clone());
                #[cfg(test)]
                let source_bytes = if REFUSE_NEXT_SITE_SOURCE.with(|flag| flag.replace(false)) {
                    self.budget.local_capacity_bytes().saturating_add(1)
                } else {
                    facts.source().len()
                };
                #[cfg(not(test))]
                let source_bytes = facts.source().len();
                reserve_query_bytes(seed_cache, &mut source_reservation, source_bytes)?;
                let language = crate::analyzer::common::language_for_file(file);
                let Some(acquisition) = acquisition else {
                    return Ok(Err(unavailable_site_value()));
                };
                // The scope ledger shares this charge with seed and caller reads.
                let source = analyzer
                    .structural_fact_providers()
                    .into_iter()
                    .find(|provider| provider.structural_language() == language)
                    .map(|provider| {
                        #[cfg(test)]
                        if UNAVAILABLE_NEXT_SITE_SOURCE.with(|flag| flag.replace(false)) {
                            observe_site_source_read();
                            return receiver::PipelineReceiverSource::Unavailable;
                        }
                        receiver::receiver_source_for_pipeline_row(
                            provider,
                            file,
                            acquisition.budget,
                            acquisition.limits,
                            facts.source().len(),
                            cancellation,
                            acquisition.diagnostics,
                            acquisition.scan_ledger.as_deref_mut(),
                            #[cfg(test)]
                            true,
                        )
                    });
                match source {
                    Some(receiver::PipelineReceiverSource::Available(source))
                        if source.source() == facts.source()
                            && (!matches!(caller_revision, CallerRevision::Known(_))
                                || Some(source.oid()) == analyzer.indexed_blob_oid(file)) => {}
                    Some(receiver::PipelineReceiverSource::Halted)
                        if cancellation.is_some_and(CancellationToken::is_cancelled) =>
                    {
                        return Err(SiteReadError::Cancelled);
                    }
                    Some(receiver::PipelineReceiverSource::Halted) => {
                        return Err(SiteReadError::Halted);
                    }
                    _ => {
                        // Reserve table growth before retaining the failed revision.
                        reserve_query_bytes(
                            seed_cache,
                            &mut self.reservation,
                            8 * (std::mem::size_of::<ContentIdentity>() + 1),
                        )?;
                        window.failed.insert(revision);
                        if acquired_caller_facts
                            && let CallerRevision::Known(caller_revision) = caller_revision
                        {
                            reserve_query_bytes(
                                seed_cache,
                                &mut self.reservation,
                                8 * (std::mem::size_of::<ContentIdentity>() + 1),
                            )?;
                            window.failed_callers.insert(caller_revision);
                        }
                        return Ok(Err(unavailable_site_value()));
                    }
                }
            }
            // FileFacts own their source, so the temporary snapshot can drop.
            window.entry = Some(SiteFile {
                facts,
                caller_revision,
                spans: None,
                span_reservation: MemoryReservation::new(self.budget.clone()),
                _facts_reservation: facts_reservation,
            });
        }
        let entry = window.entry.as_mut().expect("checked revision has facts");
        if matches!(selection, presentation::NodeSelection::Span) && entry.spans.is_none() {
            let count = entry.facts.nodes().len();
            let slots = count.saturating_mul(4).saturating_add(4);
            reserve_query_bytes(
                seed_cache,
                &mut entry.span_reservation,
                slots.saturating_mul(std::mem::size_of::<((usize, usize), usize)>() + 1),
            )?;
            let mut spans = SiteSpanIndex::with_capacity_and_hasher(count, Default::default());
            for (index, node) in entry.facts.nodes().iter().enumerate() {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return Err(SiteReadError::Cancelled);
                }
                let span = node.span();
                spans.insert((span.start_byte, span.end_byte), index);
            }
            #[cfg(test)]
            SITE_INDEX_BUILDS.with(|count| count.set(count.get() + 1));
            entry.spans = Some(spans);
        }
        let facts = if matches!(selection, presentation::NodeSelection::Recorded(_)) {
            presentation::site_revisions(row, file, held)
                .next()
                .expect("revision checked above")
        } else {
            &entry.facts
        };
        if let Some(source_complete) = source_complete {
            *source_complete = facts.recovered_regions().is_empty();
        }
        Ok(site_constant(facts, file, range, selection, entry.spans.as_ref()).map(Some))
    }
}

#[derive(Clone)]
pub(super) enum PreparedSiteValue {
    Missing,
    Known(results::SiteConstant),
    Unknown(CodeQueryRowFieldUnknownReason),
}

impl PreparedSiteValue {
    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Self::Missing => 0,
            Self::Known(results::SiteConstant::Str(value))
            | Self::Known(results::SiteConstant::Int {
                magnitude: value, ..
            }) => value.len(),
            Self::Known(results::SiteConstant::Bool(_) | results::SiteConstant::Null) => 0,
            Self::Unknown(reason) => memory_accounting::row_field_unknown_reason_bytes(reason),
        }
    }
}

pub(super) struct PreparedUnitSites {
    values: Vec<Option<PreparedSiteValue>>,
    reservation: MemoryReservation,
}

impl PreparedUnitSites {
    pub(super) fn take(&mut self, index: usize) -> (Option<PreparedSiteValue>, usize) {
        let value = self.values[index].take();
        let bytes = value.as_ref().map_or(0, PreparedSiteValue::heap_bytes);
        (value, bytes)
    }

    pub(super) fn transfer(&mut self, bytes: usize, output: &mut MemoryReservation) {
        self.reservation.transfer_to(bytes, output);
    }
}

fn has_site_field(row: &PipelineRow) -> bool {
    matches!(
        row.value,
        PipelineValue::ExpressionSite(_)
            | PipelineValue::CallArgument(_)
            | PipelineValue::CallBinding(_)
    ) && (row.row_projection.is_empty()
        || row
            .row_projection
            .iter()
            .any(|column| column.source == "site.value"))
}

#[cfg(test)]
fn unit_site_for_test(analyzer: &dyn IAnalyzer, row: &PipelineRow) -> Option<PreparedSiteValue> {
    if !has_site_field(row) {
        return None;
    }
    cached_site_for_test(analyzer, row)
}

#[cfg(test)]
fn cached_site_for_test(analyzer: &dyn IAnalyzer, row: &PipelineRow) -> Option<PreparedSiteValue> {
    let mut cache = SiteValueCache::new(ExecutionMemoryBudget::new(usize::MAX, None));
    Some(
        match cache
            .field(analyzer, row, &mut SeedMemo::default(), None)
            .ok()?
        {
            Ok(None) => PreparedSiteValue::Missing,
            Ok(Some(CodeQueryRowScalarRef::SiteValue(value))) => {
                PreparedSiteValue::Known(value.to_owned())
            }
            Ok(Some(_)) => unreachable!(),
            Err(error) => PreparedSiteValue::Unknown(error),
        },
    )
}

/// Materialize only requested site scalars, closing each file window before
/// the next. The positions let finalization keep its original output order.
pub(super) fn prepare_unit_sites(
    rows: &[PipelineRow],
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Result<Option<PreparedUnitSites>, SiteReadError> {
    if !rows.iter().any(has_site_field) {
        return Ok(None);
    }
    let order = group_site_items(
        rows,
        |row| {
            has_site_field(row)
                .then(|| terminal_source_file(&row.value))
                .flatten()
        },
        state.memory_budget.clone(),
        &mut state.seed_cache,
        state.cancellation,
    )?;
    let mut reservation = MemoryReservation::new(state.memory_budget.clone());
    reserve_query_bytes(
        &mut state.seed_cache,
        &mut reservation,
        rows.len()
            .saturating_mul(std::mem::size_of::<Option<PreparedSiteValue>>()),
    )?;
    let mut values = Vec::with_capacity(rows.len());
    values.resize_with(rows.len(), || None);
    let mut cache = SiteValueCache::new(state.memory_budget.clone());
    for &index in &order.indices {
        if state
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(SiteReadError::Cancelled);
        }
        let row = &rows[index];
        if !has_site_field(row) {
            continue;
        }
        let mut acquisition = SiteAcquisition {
            budget: &mut state.budget,
            scan_ledger: Some(&mut state.seed_scan_ledger),
            limits,
            diagnostics,
            cache_profile: &mut state.cache_profile,
        };
        let value = match cache.field_with_acquisition(
            state.analyzer,
            row,
            &mut state.seed_cache,
            state.cancellation,
            Some(&mut acquisition),
            None,
        )? {
            Ok(None) => PreparedSiteValue::Missing,
            Ok(Some(CodeQueryRowScalarRef::SiteValue(value))) => {
                let bytes = match value {
                    results::SiteConstantRef::Str(value) => value.len(),
                    results::SiteConstantRef::Int { magnitude, .. } => magnitude.len(),
                    results::SiteConstantRef::Bool(_) | results::SiteConstantRef::Null => 0,
                };
                reserve_query_bytes(&mut state.seed_cache, &mut reservation, bytes)?;
                PreparedSiteValue::Known(value.to_owned())
            }
            Ok(Some(_)) => unreachable!("site.value has the registered constant scalar type"),
            Err(reason) => {
                reserve_query_bytes(
                    &mut state.seed_cache,
                    &mut reservation,
                    memory_accounting::row_field_unknown_reason_bytes(&reason),
                )?;
                PreparedSiteValue::Unknown(reason)
            }
        };
        values[index] = Some(value);
    }
    Ok(Some(PreparedUnitSites {
        values,
        reservation,
    }))
}

// Retained source text and its line index consume the query's retained-byte
// budget. Refusing this optional cache only makes later rendering reload it.
pub(super) struct ScalarSourceCache {
    source: Option<(ProjectFile, RetainedSource)>,
    budget: Arc<ExecutionMemoryBudget>,
    reservation: Option<MemoryReservation>,
}

impl ScalarSourceCache {
    pub(super) fn new(budget: Arc<ExecutionMemoryBudget>) -> Self {
        Self {
            source: None,
            budget,
            reservation: None,
        }
    }

    pub(super) fn clear(&mut self) {
        self.source = None;
        self.reservation = None;
    }

    fn take(&mut self) -> Option<(ProjectFile, RetainedSource)> {
        let source = self.source.take();
        self.reservation = None;
        source
    }

    fn retain(&mut self, file: &ProjectFile, coordinates: CachedSourceCoordinates) {
        self.clear();
        let bytes = std::mem::size_of::<(ProjectFile, RetainedSource)>()
            .saturating_add(rel_path_string(file).len())
            .saturating_add(coordinates.source.capacity())
            .saturating_add(
                coordinates
                    .line_starts
                    .capacity()
                    .saturating_mul(std::mem::size_of::<usize>()),
            );
        if let Ok(reservation) = self.budget.try_reserve_optional(bytes) {
            self.source = Some((file.clone(), RetainedSource::Retained(coordinates)));
            self.reservation = Some(reservation);
        }
    }
}

/// Borrows the native scalar surface of one row. A demanded literal can keep
/// one file's facts alive until this view drops, never a whole-pass facts memo.
pub(super) struct PipelineScalarRow<'a> {
    analyzer: &'a dyn IAnalyzer,
    row: &'a PipelineRow,
    other: OnceCell<CodeQueryResultItem>,
    render_sources: Option<&'a std::cell::RefCell<ScalarSourceCache>>,
    native_id: OnceCell<String>,
    row_path: OnceCell<String>,
    facts: OnceCell<Option<Arc<FileFacts>>>,
    declaration_ids: OnceCell<(String, Option<String>)>,
    target_id: OnceCell<Option<String>>,
    left: OnceCell<Box<PipelineScalarRow<'a>>>,
    right: OnceCell<Box<PipelineScalarRow<'a>>>,
}

impl<'a> PipelineScalarRow<'a> {
    pub(super) fn new(analyzer: &'a dyn IAnalyzer, row: &'a PipelineRow) -> Self {
        Self {
            analyzer,
            row,
            other: OnceCell::new(),
            render_sources: None,
            native_id: OnceCell::new(),
            row_path: OnceCell::new(),
            facts: OnceCell::new(),
            declaration_ids: OnceCell::new(),
            target_id: OnceCell::new(),
            left: OnceCell::new(),
            right: OnceCell::new(),
        }
    }

    pub(super) fn with_sources(
        analyzer: &'a dyn IAnalyzer,
        row: &'a PipelineRow,
        sources: &'a std::cell::RefCell<ScalarSourceCache>,
    ) -> Self {
        let mut result = Self::new(analyzer, row);
        result.render_sources = Some(sources);
        result
    }

    fn other(&self) -> &CodeQueryResultItem {
        self.other.get_or_init(|| {
            #[cfg(test)]
            SCALAR_ROW_RENDERS.with(|count| count.set(count.get() + 1));
            let mut terminal = self.row.clone();
            terminal.traces.clear();
            let mut cache = PipelineRenderCache::default();
            let row_file = code_row_file(&self.row.value);
            if let Some(sources) = self.render_sources
                && let Some((file, RetainedSource::Retained(coordinates))) =
                    sources.borrow_mut().take()
                && &file == row_file
                && self.analyzer.indexed_blob_oid(&file) == Some(coordinates.blob)
            {
                cache
                    .sources
                    .insert(file, RetainedSource::Retained(coordinates));
            }
            let item = render_pipeline_item(
                self.analyzer,
                terminal,
                CodeQueryResultDetail::Full,
                &mut cache,
            )
            .expect("non-site scalar projection has no site admission");
            if let Some(sources) = self.render_sources
                && let Some(RetainedSource::Retained(coordinates)) = cache.sources.remove(row_file)
                && self.analyzer.indexed_blob_oid(row_file) == Some(coordinates.blob)
            {
                sources.borrow_mut().retain(row_file, coordinates);
            }
            item
        })
    }

    pub(super) fn domain(&self) -> DetailedCodeQueryDomain {
        match &self.row.value {
            PipelineValue::CallSite(_) => DetailedCodeQueryDomain::CallSite,
            PipelineValue::ExpressionSite(_) => DetailedCodeQueryDomain::ExpressionSite,
            PipelineValue::CallArgument(_) => DetailedCodeQueryDomain::CallArgument,
            PipelineValue::CallBinding(_) => DetailedCodeQueryDomain::CallBinding,
            PipelineValue::Binding(_) => DetailedCodeQueryDomain::Binding,
            PipelineValue::Occurrence(_) => DetailedCodeQueryDomain::Occurrence,
            _ => self
                .other()
                .value
                .detailed_domain()
                .expect("native scalar projection has a native domain"),
        }
    }

    pub(super) fn fields(&self) -> &'static [CodeQueryRowField] {
        self.domain().row_fields()
    }

    fn pair_field<'b, 'c>(&'b self, name: &'c str) -> Option<(&'b PipelineScalarRow<'a>, &'c str)>
    where
        'b: 'c,
    {
        let PipelineValue::Pair(pair) = &self.row.value else {
            return None;
        };
        let (side, field) = name.split_once('.')?;
        let (row, cache) = match side {
            "left" => (&pair.left, &self.left),
            "right" => (&pair.right, &self.right),
            _ => return None,
        };
        let field = if row.row_projection.is_empty() {
            field
        } else {
            row.row_projection
                .iter()
                .find(|column| column.name == field)?
                .source
                .as_str()
        };
        Some((
            cache.get_or_init(|| {
                Box::new(match self.render_sources {
                    Some(sources) => Self::with_sources(self.analyzer, row, sources),
                    None => Self::new(self.analyzer, row),
                })
            }),
            field,
        ))
    }

    pub(super) fn field(
        &self,
        name: &str,
    ) -> Result<Option<CodeQueryRowScalarRef<'_>>, CodeQueryRowFieldError> {
        if matches!(self.row.value, PipelineValue::Pair(_)) {
            let (side, field) = self
                .pair_field(name)
                .ok_or_else(|| CodeQueryRowFieldError::unregistered_pair(name))?;
            return side.field(field);
        }
        match &self.row.value {
            PipelineValue::Binding(value)
                if matches!(
                    name,
                    "name"
                        | "immediate_parent_kind"
                        | "whole_let_initializer"
                        | "whole_match_arm_identifier"
                ) =>
            {
                return checked_row_scalar(self.domain(), name, || {
                    let row = value.row();
                    Ok(match name {
                        "name" => Some(CodeQueryRowScalarRef::String(&row.name)),
                        "immediate_parent_kind" => row
                            .syntax
                            .as_ref()
                            .map(|s| CodeQueryRowScalarRef::String(&s.immediate_parent_kind)),
                        "whole_let_initializer" => Some(CodeQueryRowScalarRef::Boolean(
                            row.syntax.as_ref().is_some_and(|s| s.whole_let_initializer),
                        )),
                        "whole_match_arm_identifier" => Some(CodeQueryRowScalarRef::Boolean(
                            row.syntax
                                .as_ref()
                                .is_some_and(|s| s.whole_match_arm_identifier),
                        )),
                        _ => unreachable!(),
                    })
                });
            }
            PipelineValue::Occurrence(value) if name == "id" => {
                return checked_row_scalar(self.domain(), name, || {
                    Ok(Some(CodeQueryRowScalarRef::StableId(
                        self.native_id.get_or_init(|| value.row.id()),
                    )))
                });
            }
            PipelineValue::CallSite(_)
            | PipelineValue::ExpressionSite(_)
            | PipelineValue::CallArgument(_)
            | PipelineValue::CallBinding(_) => {}
            _ => return self.other().value.row().field(name),
        }
        checked_row_scalar(self.domain(), name, || {
            if name == "site.value" {
                // Callers that demand site values must use the admitted
                // per-file SiteValueCache, never an unbudgeted scalar read.
                return Err(unavailable_site_value());
            }
            if name == "self_recursion_bound"
                && let PipelineValue::CallSite(site) = &self.row.value
                && site.10.is_none()
            {
                return Err(CodeQueryRowFieldUnknownReason::SelfRecursionBoundUnavailable);
            }
            if let PipelineValue::CallBinding(value) = &self.row.value
                && name == "conversion"
                && let Some(reason) = value.row().conversion_reason
            {
                return Err(CodeQueryRowFieldUnknownReason::CallConversion(reason));
            }
            Ok(self.project(name))
        })
    }

    pub(super) fn field_metadata(&self, name: &str) -> Option<CodeQueryRowField> {
        if matches!(self.row.value, PipelineValue::Pair(_)) {
            let (side, field) = self.pair_field(name)?;
            return side.field_metadata(field);
        }
        self.fields()
            .iter()
            .find(|field| field.name == name)
            .copied()
    }

    fn source_range(&self) -> Option<(&ProjectFile, &Range)> {
        match &self.row.value {
            PipelineValue::CallSite(site) => Some((&site.0.file, &site.0.range)),
            PipelineValue::ExpressionSite(site) => Some((&site.call_site.0.file, &site.range)),
            PipelineValue::CallArgument(value) => Some((
                &value.shape.report.outcome.file,
                &value.shape.report.arguments[value.argument_index].range,
            )),
            PipelineValue::CallBinding(value) => Some((value.file(), &value.row().range)),
            _ => None,
        }
    }

    /// Final projection uses exactly the sources admitted by preparation.
    pub(super) fn display_range(&self, cache: &mut PipelineRenderCache) -> Option<CodeQueryRange> {
        match self.source_range() {
            Some((file, range)) => Some(render_source_range(self.analyzer, file, range, cache)),
            None => self.other().value.display_range(),
        }
    }

    /// Predicates precede source preparation. Their diagnostic identity borrows
    /// selected facts when available and never hydrates text just for columns.
    pub(super) fn predicate_range(&self) -> Option<CodeQueryRange> {
        let Some((file, range)) = self.source_range() else {
            return self.other().value.display_range();
        };
        let held = match &self.row.value {
            PipelineValue::CallArgument(value) => value.shape.facts.as_deref(),
            PipelineValue::CallBinding(value) => value.site.shape.facts.as_deref(),
            _ => None,
        }
        .or_else(|| {
            self.row
                .traces
                .iter()
                .find(|trace| &trace.seed.file == file)
                .map(|trace| trace.seed.facts.as_ref())
        });
        Some(held.map_or(
            CodeQueryRange {
                start_line: range.start_line,
                start_column: 1,
                end_line: range.end_line,
                end_column: 1,
            },
            |facts| {
                range_for_span(
                    facts,
                    Span {
                        start_byte: range.start_byte,
                        end_byte: range.end_byte,
                    },
                )
            },
        ))
    }

    /// Attribute a predicate to the native side that owns its resolved field.
    pub(super) fn predicate_location(
        &self,
        name: &str,
    ) -> Option<(&ProjectFile, Option<CodeQueryRange>)> {
        if matches!(self.row.value, PipelineValue::Pair(_)) {
            let (side, field) = self.pair_field(name)?;
            return side.predicate_location(field);
        }
        Some((code_row_file(&self.row.value), self.predicate_range()))
    }

    fn file_facts(&self, file: &ProjectFile, held: Option<&Arc<FileFacts>>) -> Option<&FileFacts> {
        self.facts
            .get_or_init(|| {
                held.cloned().or_else(|| {
                    let language = crate::analyzer::common::language_for_file(file);
                    self.analyzer
                        .structural_fact_providers()
                        .into_iter()
                        .find(|provider| provider.structural_language() == language)
                        .and_then(|provider| provider.structural_facts(file))
                })
            })
            .as_deref()
    }

    fn argument_literal(&self, shape: &CallShapeValue, argument_index: usize) -> Option<&str> {
        let argument = &shape.report.arguments[argument_index];
        let node = argument.node?;
        self.file_facts(&shape.report.outcome.file, shape.facts.as_ref())?
            .node(node)
            .string_value
            .as_deref()
    }

    fn binding_literal(&self, value: &CallBindingValue) -> Option<&str> {
        let row = value.row();
        if let Some(argument_id) = &row.argument_id {
            let index = value
                .site
                .shape
                .report
                .arguments
                .iter()
                .position(|argument| &argument.id == argument_id)
                .expect("binding names an argument of its own shape");
            return self.argument_literal(&value.site.shape, index);
        }
        if row.terminal
            || row.binding_kind
                != Some(crate::analyzer::usages::call_binding::CallBindingKind::Receiver)
        {
            return None;
        }
        self.file_facts(value.file(), value.site.shape.facts.as_ref())?
            .nodes()
            .iter()
            .rev()
            .find(|node| {
                node.span().start_byte == row.range.start_byte
                    && node.span().end_byte == row.range.end_byte
            })?
            .string_value
            .as_deref()
    }

    fn project(&self, name: &str) -> Option<CodeQueryRowScalarRef<'_>> {
        use CodeQueryRowScalarRef as Scalar;
        match &self.row.value {
            PipelineValue::CallSite(site) => match name {
                "path" => Some(Scalar::String(
                    self.row_path.get_or_init(|| rel_path_string(&site.0.file)),
                )),
                "caller_id" | "callee_id" => {
                    let (caller, callee) = self.declaration_ids.get_or_init(|| {
                        let caller =
                            declaration_value_for_unit(self.analyzer, &site.0.caller, site.0.range)
                                .declaration_id();
                        let callee = site
                            .6
                            .as_ref()
                            .filter(|target| {
                                target.boundary_kind.is_some() || target.reason.is_some()
                            })
                            .is_none()
                            .then(|| {
                                declaration_value_for_unit(
                                    self.analyzer,
                                    &site.0.callee,
                                    site.0.callee_range,
                                )
                                .declaration_id()
                            });
                        (caller, callee)
                    });
                    if name == "caller_id" {
                        Some(Scalar::DeclarationIdentity(caller))
                    } else {
                        callee.as_deref().map(Scalar::DeclarationIdentity)
                    }
                }
                "self_recursion_bound" => site
                    .10
                    .map(|(verdict, _)| Scalar::ConstrainedEnum(verdict.label())),
                "site_id" => site.4.as_deref().map(Scalar::StableId),
                "program_point_id" => site.3.as_deref().map(Scalar::StableId),
                "target_id" => site
                    .6
                    .as_ref()
                    .and_then(|target| target.target_id.as_deref())
                    .map(Scalar::StableId),
                "target_fq_name" => site
                    .6
                    .as_ref()
                    .and_then(|target| target.target_fq_name.as_deref())
                    .map(Scalar::String),
                "boundary_kind" => site
                    .6
                    .as_ref()
                    .and_then(|target| target.boundary_kind)
                    .map(Scalar::ConstrainedEnum),
                "target_reason" => site
                    .6
                    .as_ref()
                    .and_then(|target| target.reason.as_deref())
                    .map(Scalar::String),
                "completeness" => Some(Scalar::ConstrainedEnum(
                    site.6
                        .as_ref()
                        .map_or("complete", |target| target.completeness),
                )),
                "coverage" => Some(Scalar::ConstrainedEnum(
                    site.6
                        .as_ref()
                        .map_or("exhaustive", |target| target.coverage),
                )),
                "call_kind" => Some(Scalar::ConstrainedEnum(call_syntax_kind_label(site.0.kind))),
                "proof" => Some(Scalar::ConstrainedEnum(usage_proof_label(site.0.proof))),
                "receiver_kind" => Some(Scalar::ConstrainedEnum(site.5.receiver_kind)),
                "argument_identity" => site
                    .5
                    .argument_identities
                    .first()
                    .and_then(Option::as_deref)
                    .map(Scalar::StableId),
                "caller_parameter_identity" => site
                    .5
                    .caller_parameter_identities
                    .first()
                    .and_then(Option::as_deref)
                    .map(Scalar::StableId),
                _ => unreachable!("registered call-site scalar {name}"),
            },
            PipelineValue::ExpressionSite(site) => match (&site.input, name) {
                (ExpressionInput::Receiver, "input_kind") => {
                    Some(Scalar::ConstrainedEnum("receiver"))
                }
                (ExpressionInput::Parameter { .. }, "input_kind") => {
                    Some(Scalar::ConstrainedEnum("parameter"))
                }
                (ExpressionInput::Parameter { index, .. }, "parameter_index") => {
                    Some(Scalar::Integer(*index as u64))
                }
                (ExpressionInput::Parameter { name, .. }, "parameter_name") => {
                    name.as_deref().map(Scalar::String)
                }
                (ExpressionInput::Receiver, "parameter_index" | "parameter_name") => None,
                _ => unreachable!("registered expression-site scalar {name}"),
            },
            PipelineValue::CallArgument(value) => {
                let argument = &value.shape.report.arguments[value.argument_index];
                match name {
                    "id" => Some(Scalar::StableId(&argument.id)),
                    "group_id" => Some(Scalar::StableId(&argument.group_id)),
                    "site_id" => Some(Scalar::StableId(&value.shape.report.outcome.site_id)),
                    "argument_index" => Some(Scalar::Integer(argument.argument_index as u64)),
                    "name" => argument.name.as_deref().map(Scalar::String),
                    "literal_value" => self
                        .argument_literal(&value.shape, value.argument_index)
                        .map(Scalar::String),
                    "spread" => Some(Scalar::Boolean(argument.spread)),
                    _ => unreachable!("registered call-argument scalar {name}"),
                }
            }
            PipelineValue::CallBinding(value) if name == "path" => Some(Scalar::String(
                self.row_path.get_or_init(|| rel_path_string(value.file())),
            )),
            PipelineValue::CallBinding(value) => self.binding_field(value, name),
            _ => unreachable!("other scalar rows use their existing projector"),
        }
    }

    fn binding_field<'b>(
        &'b self,
        value: &'b CallBindingValue,
        name: &str,
    ) -> Option<CodeQueryRowScalarRef<'b>> {
        use CodeQueryRowScalarRef as Scalar;
        let site = &value.site;
        let row = value.row();
        match name {
            "id" => Some(Scalar::StableId(&row.id)),
            "site_id" => Some(Scalar::StableId(&row.site_id)),
            "site_ast_id" => Some(Scalar::StableId(&site.report.site_ast_id)),
            "program_point_id" => site.program_point_id.as_deref().map(Scalar::StableId),
            "group_id" => row.group_id.as_deref().map(Scalar::StableId),
            "argument_id" => row.argument_id.as_deref().map(Scalar::StableId),
            "binding_id" => site
                .binding_ids
                .get(value.index)
                .and_then(Option::as_deref)
                .map(Scalar::StableId),
            "literal_value" => self.binding_literal(value).map(Scalar::String),
            "path_identity" => site
                .path_identities
                .get(value.index)
                .and_then(Option::as_deref)
                .map(Scalar::String),
            "target_id" => self
                .target_id
                .get_or_init(|| site.target.as_ref().map(DeclarationValue::declaration_id))
                .as_deref()
                .map(Scalar::DeclarationIdentity),
            "declared_target_id" => site.declared_target_id.as_deref().map(Scalar::StableId),
            "semantic_target_id" => site.semantic_target_id.as_deref().map(Scalar::StableId),
            "model_callable_id" => site.model_callable_id.as_deref().map(Scalar::StableId),
            "formal_layout_id" => site.formal_layout_id.as_deref().map(Scalar::StableId),
            "target_origin" => site.target_origin.map(Scalar::ConstrainedEnum),
            "dispatch_outcome" => Some(Scalar::ConstrainedEnum(site.dispatch.status.label())),
            "dispatch_coverage" => Some(Scalar::ConstrainedEnum(
                site.dispatch.coverage_status.label(),
            )),
            "dispatch_proof" => site
                .dispatch
                .proof
                .map(DispatchProof::label)
                .map(Scalar::ConstrainedEnum),
            "dispatch_completeness" => site
                .dispatch
                .completeness
                .map(DispatchCompleteness::label)
                .map(Scalar::ConstrainedEnum),
            "dispatch_target_count" => Some(Scalar::Integer(site.dispatch.target_count as u64)),
            "dispatch_targets_truncated" => Some(Scalar::Boolean(site.dispatch.targets_truncated)),
            "selector_exact" => Some(Scalar::Boolean(site.selector.exact)),
            "selector_proof" => site.selector.tier.map(Scalar::ConstrainedEnum),
            "selector_summary_id" => site.selector.summary_id.as_deref().map(Scalar::String),
            "selector_summary_model_id" => site
                .selector
                .summary_model_id
                .as_deref()
                .map(Scalar::String),
            "signature_id" => site.signature_id.as_deref().map(Scalar::StableId),
            "model_id" => site.model_id.as_deref().map(Scalar::String),
            "receiver_type_id" => site.receiver_type_id.as_deref().map(Scalar::StableId),
            "pack_id" => site.pack_id.as_deref().map(Scalar::String),
            "actual_index" => row.actual_index.map(|index| Scalar::Integer(index as u64)),
            "actual_name" => row.actual_name.as_deref().map(Scalar::String),
            "formal_index" => row.formal_index.map(|index| Scalar::Integer(index as u64)),
            "formal_name" => row.formal_name.as_deref().map(Scalar::String),
            "binding_kind" => row
                .binding_kind
                .map(|kind| Scalar::ConstrainedEnum(kind.label())),
            "conversion" => row.conversion.as_deref().map(Scalar::ConstrainedEnum),
            "conversion_reason" => row
                .conversion_reason
                .map(|reason| Scalar::ConstrainedEnum(reason.label())),
            "conversion_status" => Some(Scalar::ConstrainedEnum(
                if row.argument_id.is_none()
                    || matches!(
                        row.binding_kind,
                        Some(
                            crate::analyzer::usages::call_binding::CallBindingKind::Receiver
                                | crate::analyzer::usages::call_binding::CallBindingKind::Implicit
                        )
                    )
                {
                    "not_applicable"
                } else if row.conversion_reason.is_some() {
                    "unknown"
                } else {
                    "proven"
                },
            )),
            "mapping" => Some(Scalar::ConstrainedEnum(row.mapping.label())),
            "reason" => row
                .reason
                .map(|reason| Scalar::ConstrainedEnum(reason.label())),
            "coverage" => Some(Scalar::ConstrainedEnum(site.report.coverage.label())),
            "actual_count" => Some(Scalar::Integer(site.report.actual_count as u64)),
            "bound_count" => Some(Scalar::Integer(site.report.bound_count as u64)),
            "terminal" => Some(Scalar::Boolean(row.terminal)),
            _ => {
                let (provenance, field) =
                    if let Some(field) = name.strip_prefix("selector_summary_") {
                        (site.selector.summary_provenance.as_deref(), field)
                    } else {
                        (
                            site.semantic_model_provenance.as_deref(),
                            name.strip_prefix("model_")
                                .expect("registered binding provenance field"),
                        )
                    };
                provenance_field(provenance, field)
            }
        }
    }
}

fn provenance_field<'a>(
    provenance: Option<&'a crate::analyzer::semantic_model::SemanticModelProvenance>,
    field: &str,
) -> Option<CodeQueryRowScalarRef<'a>> {
    use CodeQueryRowScalarRef as Scalar;
    match field {
        "pack_id" => provenance.map(|value| Scalar::String(&value.pack_id)),
        "active_set_hash" => provenance.map(|value| Scalar::String(&value.active_model_set_hash)),
        "pack_digest" => provenance.map(|value| Scalar::String(&value.pack_digest)),
        "pack_version" => provenance.map(|value| Scalar::String(&value.pack_version)),
        "record_id" => provenance.map(|value| Scalar::String(&value.record_id)),
        "activation_status" => provenance.map(|value| Scalar::String(&value.activation.status)),
        "activation_reason" => provenance.map(|value| Scalar::String(&value.activation.reason)),
        "activation_source_kind" => {
            provenance.map(|value| Scalar::String(&value.activation.source_kind))
        }
        "activation_source_id" => {
            provenance.map(|value| Scalar::String(&value.activation.source_id))
        }
        "origin" => provenance
            .map(|value| Scalar::ConstrainedEnum(semantic_model_origin_label(value.origin))),
        "proof" | "model_proof" => {
            provenance.map(|value| Scalar::ConstrainedEnum(semantic_model_proof_label(value.proof)))
        }
        "completeness" => {
            provenance.map(|value| Scalar::ConstrainedEnum(value.completeness.label()))
        }
        "ambiguous" => provenance.map(|value| Scalar::Boolean(value.ambiguous)),
        "producer" => provenance.map(|value| Scalar::String(&value.producer)),
        "producer_version" => provenance.map(|value| Scalar::String(&value.producer_version)),
        _ => unreachable!("registered binding provenance field {field}"),
    }
}

/// Identity-only provenance for call rows, without constructing a site payload.
pub(super) fn project_call_argument_ref(
    analyzer: &dyn IAnalyzer,
    value: &CallArgumentValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let argument = &value.shape.report.arguments[value.argument_index];
    let file = &value.shape.report.outcome.file;
    CodeQueryResultRef::CallArgument {
        id: argument.id.clone(),
        group_id: argument.group_id.clone(),
        path: rel_path_string(file),
        range: render_source_range(analyzer, file, &argument.range, cache),
        argument_index: argument.argument_index,
    }
}

pub(super) fn project_call_binding_ref(
    analyzer: &dyn IAnalyzer,
    value: &CallBindingValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let row = value.row();
    let site = &value.site;
    let provenance = site.semantic_model_provenance.as_deref();
    CodeQueryResultRef::CallBinding {
        id: row.id.clone(),
        site_id: row.site_id.clone(),
        path: rel_path_string(value.file()),
        range: render_source_range(analyzer, value.file(), &row.range, cache),
        semantic_target_id: site.semantic_target_id.clone(),
        target_origin: site.target_origin,
        model_id: site.model_id.clone(),
        receiver_type_id: site.receiver_type_id.clone(),
        pack_id: site.pack_id.clone(),
        model_record_id: provenance.map(|value| value.record_id.clone()),
        model_activation_status: provenance.map(|value| value.activation.status.clone()),
        model_activation_source_kind: provenance.map(|value| value.activation.source_kind.clone()),
        model_activation_source_id: provenance.map(|value| value.activation.source_id.clone()),
        model_origin: provenance.map(|value| semantic_model_origin_label(value.origin)),
        model_proof: provenance.map(|value| semantic_model_proof_label(value.proof)),
        model_completeness: provenance.map(|value| value.completeness.label()),
        binding_kind: row.binding_kind.map(|kind| kind.label()),
        mapping: row.mapping.label(),
        coverage: site.report.coverage.label(),
    }
}

pub(super) fn project_selector_row(
    analyzer: &dyn IAnalyzer,
    row: &PipelineRow,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
    completion: &CodeQueryCompletion,
    provenance: Vec<CodeQueryProvenance>,
    site_value: Option<PreparedSiteValue>,
) -> (UnitRowItem, SelectorResultItem) {
    if matches!(
        &row.value,
        PipelineValue::CallSite(_)
            | PipelineValue::ExpressionSite(_)
            | PipelineValue::CallArgument(_)
            | PipelineValue::CallBinding(_)
    ) {
        let item = super::units::project_native_unit_row_item(
            analyzer,
            row,
            detail,
            &provenance,
            cache,
            site_value,
        );
        let value = project_selector_value(analyzer, row, cache);
        return (
            item,
            SelectorResultItem {
                value,
                provenance,
                provenance_truncated: row.provenance_truncated,
                row_projection: row.row_projection.clone(),
            },
        );
    }
    let mut terminal = row.clone();
    terminal.traces.clear();
    let mut presented = render_pipeline_item(analyzer, terminal, detail, cache)
        .expect("non-site row projection has no site admission");
    presented.provenance = provenance;
    if let CodeQueryResultValue::FlowEndpoint { value } = &mut presented.value {
        results::cap_flow_status_for_completion(value, completion);
    }
    let item = UnitRowItem::project(&presented);
    (
        item,
        SelectorResultItem {
            value: presented
                .value
                .try_into_selector_value()
                .expect("site rows project directly from native facts"),
            provenance: presented.provenance,
            provenance_truncated: presented.provenance_truncated,
            row_projection: presented.row_projection,
        },
    )
}

fn project_selector_value(
    analyzer: &dyn IAnalyzer,
    row: &PipelineRow,
    cache: &mut PipelineRenderCache,
) -> SelectorResultValue {
    match &row.value {
        PipelineValue::CallSite(site) => SelectorResultValue::CallSite {
            value: Box::new(SelectorCallSiteFacts {
                proof: usage_proof_label(site.0.proof),
                completeness: site
                    .6
                    .as_ref()
                    .map_or("complete", |target| target.completeness),
                coverage: site
                    .6
                    .as_ref()
                    .map_or("exhaustive", |target| target.coverage),
            }),
        },
        PipelineValue::ExpressionSite(site) => {
            let (input_kind, parameter_index, parameter_name) = expression_input_parts(&site.input);
            let call_range = site.call_site.0.range;
            SelectorResultValue::ExpressionSite {
                value: Box::new(SelectorExpressionSiteFacts {
                    call_byte_range: call_range.start_byte..call_range.end_byte,
                    input_kind,
                    parameter_index,
                    parameter_name,
                }),
            }
        }
        PipelineValue::CallArgument(value) => {
            let call_range = value.shape.report.outcome.range;
            let argument = &value.shape.report.arguments[value.argument_index];
            SelectorResultValue::CallArgument {
                value: Box::new(SelectorCallArgumentFacts {
                    id: argument.id.clone(),
                    group_id: argument.group_id.clone(),
                    site_id: value.shape.report.outcome.site_id.clone(),
                    call_byte_range: call_range.start_byte..call_range.end_byte,
                    argument_index: argument.argument_index,
                }),
            }
        }
        PipelineValue::CallBinding(value) => SelectorResultValue::CallBinding {
            value: Box::new(project_selector_binding(analyzer, value, cache)),
        },
        _ => unreachable!("only site-bearing payloads need native selection facts"),
    }
}

fn project_selector_binding(
    analyzer: &dyn IAnalyzer,
    value: &CallBindingValue,
    cache: &mut PipelineRenderCache,
) -> SelectorCallBindingFacts {
    let report = &value.site.report;
    let row = value.row();
    let provenance = value.site.semantic_model_provenance.as_deref();
    let summary = value.site.selector.summary_provenance.as_deref();
    let binding_id = value.site.binding_ids.get(value.index).cloned().flatten();
    let conversion_applicable = row.argument_id.is_some()
        && !matches!(
            row.binding_kind,
            Some(
                crate::analyzer::usages::call_binding::CallBindingKind::Receiver
                    | crate::analyzer::usages::call_binding::CallBindingKind::Implicit
            )
        );
    let conversion_reason = row.conversion_reason;
    assert!(
        !conversion_applicable || row.conversion.is_some() != conversion_reason.is_some(),
        "each ordinary actual has either a conversion proof or typed unknown"
    );
    SelectorCallBindingFacts {
        possible_runtime_target: value.site.possible_runtime_target,
        has_source_target: value.site.target.is_some(),
        workspace_declaration_proven: value.site.workspace_declaration_proven,
        id: row.id.clone(),
        site_id: row.site_id.clone(),
        site_ast_id: report.site_ast_id.clone(),
        program_point_id: value.site.program_point_id.clone(),
        path: rel_path_string(&report.file),
        language: crate::analyzer::common::language_for_file(&report.file).config_label(),
        range: render_source_range(analyzer, &report.file, &row.range, cache),
        call_byte_range: report.range.start_byte..report.range.end_byte,
        group_id: row.group_id.clone(),
        argument_id: row.argument_id.clone(),
        binding_id,
        path_identity: value
            .site
            .path_identities
            .get(value.index)
            .cloned()
            .flatten(),
        declared_target_id: value.site.declared_target_id.clone(),
        semantic_target_id: value.site.semantic_target_id.clone(),
        target_origin: value.site.target_origin,
        dispatch_outcome: value.site.dispatch.status.label(),
        dispatch_coverage: value.site.dispatch.coverage_status.label(),
        dispatch_proof: value.site.dispatch.proof.map(DispatchProof::label),
        dispatch_completeness: value
            .site
            .dispatch
            .completeness
            .map(DispatchCompleteness::label),
        dispatch_target_count: value.site.dispatch.target_count,
        dispatch_targets_truncated: value.site.dispatch.targets_truncated,
        selector_exact: value.site.selector.exact,
        selector_proof: value.site.selector.tier,
        selector_summary_id: value.site.selector.summary_id.clone(),
        selector_summary_model_id: value.site.selector.summary_model_id.clone(),
        selector_summary_pack_id: summary.map(|value| value.pack_id.clone()),
        selector_summary_active_set_hash: summary.map(|value| value.active_model_set_hash.clone()),
        selector_summary_pack_digest: summary.map(|value| value.pack_digest.clone()),
        selector_summary_pack_version: summary.map(|value| value.pack_version.clone()),
        selector_summary_record_id: summary.map(|value| value.record_id.clone()),
        selector_summary_origin: summary.map(|value| semantic_model_origin_label(value.origin)),
        selector_summary_model_proof: summary.map(|value| semantic_model_proof_label(value.proof)),
        selector_summary_completeness: summary.map(|value| value.completeness.label()),
        selector_summary_producer: summary.map(|value| value.producer.clone()),
        selector_summary_producer_version: summary.map(|value| value.producer_version.clone()),
        signature_id: value.site.signature_id.clone(),
        model_callable_id: value.site.model_callable_id.clone(),
        formal_layout_id: value.site.formal_layout_id.clone(),
        model_id: value.site.model_id.clone(),
        receiver_type_id: value.site.receiver_type_id.clone(),
        pack_id: value.site.pack_id.clone(),
        model_active_set_hash: provenance.map(|value| value.active_model_set_hash.clone()),
        model_pack_digest: provenance.map(|value| value.pack_digest.clone()),
        model_pack_version: provenance.map(|value| value.pack_version.clone()),
        model_record_id: provenance.map(|value| value.record_id.clone()),
        model_activation_status: provenance.map(|value| value.activation.status.clone()),
        model_activation_reason: provenance.map(|value| value.activation.reason.clone()),
        model_activation_source_kind: provenance.map(|value| value.activation.source_kind.clone()),
        model_activation_source_id: provenance.map(|value| value.activation.source_id.clone()),
        model_origin: provenance.map(|value| semantic_model_origin_label(value.origin)),
        model_proof: provenance.map(|value| semantic_model_proof_label(value.proof)),
        model_completeness: provenance.map(|value| value.completeness.label()),
        model_ambiguous: provenance.map(|value| value.ambiguous),
        model_producer: provenance.map(|value| value.producer.clone()),
        model_producer_version: provenance.map(|value| value.producer_version.clone()),
        actual_index: row.actual_index,
        actual_name: row.actual_name.clone(),
        formal_index: row.formal_index,
        formal_name: row.formal_name.clone(),
        binding_kind: row.binding_kind.map(|kind| kind.label()),
        conversion: row.conversion.clone(),
        conversion_status: if !conversion_applicable {
            "not_applicable"
        } else if conversion_reason.is_some() {
            "unknown"
        } else {
            "proven"
        },
        conversion_reason,
        mapping: row.mapping.label(),
        reason: row.reason.map(|reason| reason.label()),
        coverage: report.coverage.label(),
        actual_count: report.actual_count,
        bound_count: report.bound_count,
        terminal: row.terminal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::AnalyzerConfig;
    use crate::structural::search::tests::inline_project::InlineTestProject;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17663: scalar filters rendered and reloaded source for every row"
    )]
    fn filter_only_renders_fields_that_need_presentation() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "def use(first, second):\n    third = first\n    fourth = second\n    return third + fourth\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        for (field, expect_render) in [("name", false), ("id", true)] {
            SCALAR_ROW_RENDERS.with(|count| count.set(0));
            SCALAR_SOURCE_LOADS.with(|count| count.set(0));
            let source = format!(
                "(filter :where (({field} eq \"never-matches\")) (language python (bindings :kind [local parameter])))"
            );
            let query = CodeQuery::from_sexp(&source).expect("query");
            let result = execute_code_query_detailed_eager_index_workspace(
                &workspace,
                &flow,
                &query,
                CodeQueryExecutionLimits::default(),
                None,
            );
            assert!(result.result.results.is_empty());
            let renders = SCALAR_ROW_RENDERS.with(|count| count.get());
            let loads = SCALAR_SOURCE_LOADS.with(|count| count.get());
            if expect_render {
                assert!(renders >= 2, "filter must evaluate multiple binding rows");
                assert!(loads <= 1, "one source load per file, got {loads}");
            } else {
                assert_eq!(renders, 0);
                assert_eq!(loads, 0);
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17663: retained scalar sources must respect and release the query memory budget"
    )]
    fn scalar_source_retention_is_charged_and_discarded_when_refused() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("first.py", "first = 1\n")
            .file("second.py", "second = 2\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let files = workspace.analyzer().analyzed_files();
        assert_eq!(files.len(), 2);
        #[derive(Debug, Default)]
        struct EvictionProbe(std::sync::atomic::AtomicUsize);
        impl brokk_bifrost_core::execution_memory_budget::MemoryPressureEvictor for EvictionProbe {
            fn evict(&self) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let budget = ExecutionMemoryBudget::new(512, None);
        let probe = Arc::new(EvictionProbe::default());
        let evictor: Arc<dyn brokk_bifrost_core::execution_memory_budget::MemoryPressureEvictor> =
            probe.clone();
        budget.register_evictor(Arc::downgrade(&evictor));
        let mut cache = ScalarSourceCache::new(budget.clone());
        let coordinates = |source: String| match RetainedSource::loaded(Some(source)) {
            RetainedSource::Retained(coordinates) => coordinates,
            _ => unreachable!(),
        };
        cache.retain(&files[0], coordinates("first\n".repeat(8)));
        assert!(cache.source.is_some());
        assert!(budget.local_live_bytes() >= 48);
        cache.retain(&files[1], coordinates("second\n".repeat(4)));
        assert_eq!(cache.source.as_ref().unwrap().0, files[1]);
        assert!(budget.local_live_bytes() > 0);
        cache.retain(&files[0], coordinates("large\n".repeat(512)));
        assert!(cache.source.is_none());
        assert_eq!(budget.local_live_bytes(), 0);
        assert_eq!(
            probe.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "optional cache refusal must not evict other owners"
        );
        cache.retain(&files[0], coordinates("again\n".to_string()));
        assert!(cache.take().is_some());
        assert_eq!(budget.local_live_bytes(), 0);
    }

    struct CompareNativeScalarSurface;

    impl QueryRowsFinalizer for CompareNativeScalarSurface {
        type Output = Vec<UnitRowKey>;

        fn unexecuted(self, result: DetailedCodeQueryResult) -> Self::Output {
            panic!("fixture did not execute: {result:?}")
        }

        fn finish(
            self,
            rows: ExecutedQueryRows<'_>,
            mut context: QueryFinalizationContext<'_, '_>,
        ) -> Self::Output {
            let analyzer = context.analyzer;
            let mut prepared = prepare_native_rows(rows, &mut context);
            let native_rows = std::mem::take(&mut prepared.native);
            assert!(native_rows.len() >= 2, "both actual calls must execute");
            if matches!(native_rows[0].value, PipelineValue::CallArgument(_)) {
                assert!(native_rows.iter().any(|row| matches!(&row.value,
                    PipelineValue::CallArgument(value) if value.shape.report.arguments[value.argument_index].name.is_none())),
                    "a positional argument must exercise genuine optional absence");
                assert!(native_rows.iter().any(|row| matches!(&row.value,
                    PipelineValue::CallArgument(value) if value.shape.report.arguments[value.argument_index].name.is_some())),
                    "a named argument must exercise the known optional value");
            }
            for detail in CodeQueryResultDetail::ALL {
                // Every window.take() consumes one demanded projection. A
                // second detail must acquire its own real demanded window.
                prepared.render_cache.presentation = None;
                prepared.render_cache.presentation = Some(
                    presentation::PresentationWindow::prepare(
                        analyzer,
                        &native_rows,
                        prepared._owner.clone(),
                        &prepared.render_cache,
                        context.cancellation,
                    )
                    .expect("ordinary fixture admission"),
                );
                for native in &native_rows {
                    let scalars = PipelineScalarRow::new(analyzer, native);
                    let presented = render_pipeline_item(
                        analyzer,
                        native.clone(),
                        detail,
                        &mut prepared.render_cache,
                    )
                    .expect("ordinary fixture presentation");
                    assert_eq!(Some(scalars.domain()), presented.value.detailed_domain());
                    if detail == CodeQueryResultDetail::Full {
                        // The semantic scalar API deliberately stays complete.
                        for field in scalars.fields() {
                            let site = (field.name == "site.value")
                                .then(|| cached_site_for_test(analyzer, native))
                                .flatten();
                            let projected = match &site {
                                Some(PreparedSiteValue::Missing) => Ok(None),
                                Some(PreparedSiteValue::Known(value)) => {
                                    Ok(Some(CodeQueryRowScalarRef::SiteValue(value.borrowed())))
                                }
                                Some(PreparedSiteValue::Unknown(reason)) => {
                                    Err(CodeQueryRowFieldError::unknown(
                                        scalars.domain(),
                                        field.name,
                                        reason.clone(),
                                    ))
                                }
                                None => scalars.field(field.name),
                            };
                            assert_eq!(
                                projected,
                                presented.value.row().field(field.name),
                                "{}.{}",
                                scalars.domain().label(),
                                field.name
                            );
                        }
                        assert_eq!(
                            scalars.field("unregistered_field"),
                            presented.value.row().field("unregistered_field")
                        );
                    }
                    let native_item = super::units::project_native_unit_row_item(
                        analyzer,
                        native,
                        detail,
                        &presented.provenance,
                        &mut prepared.render_cache,
                        unit_site_for_test(analyzer, native),
                    );
                    assert_eq!(
                        native_item,
                        UnitRowItem::project(&presented),
                        "persisted unit surface: {} {detail:?}",
                        scalars.domain().label()
                    );
                    let output_name = |source: &'static str| {
                        native
                            .row_projection
                            .iter()
                            .find(|column| column.source == source)
                            .map_or(source, |column| column.name.as_str())
                    };
                    let optional_id_sources: &[&str] = match &native.value {
                        PipelineValue::CallSite(_) => &["caller_id", "callee_id"],
                        PipelineValue::CallBinding(_) => &["target_id"],
                        _ => &[],
                    };
                    for &source in optional_id_sources {
                        assert!(
                            matches!(scalars.field(source), Ok(Some(CodeQueryRowScalarRef::DeclarationIdentity(id))) if !id.is_empty()),
                            "Full source identity must be positive, not absent parity: {source}"
                        );
                        let value = native_item
                            .field(output_name(source))
                            .expect("selected optional alias stays registered");
                        assert_eq!(value.is_some(), detail == CodeQueryResultDetail::Full);
                    }
                    if let PipelineValue::CallArgument(value) = &native.value {
                        let argument = &value.shape.report.arguments[value.argument_index];
                        let actual = native_item
                            .field(output_name("name"))
                            .expect("selected optional argument-name alias stays registered");
                        assert_eq!(
                            actual,
                            argument.name.as_deref().map(CodeQueryRowScalarRef::String)
                        );
                    }
                    if matches!(native.value, PipelineValue::CallSite(_)) {
                        assert!(
                            native_item.field(output_name("proof")).unwrap().is_some(),
                            "known proof aliased callee_id must survive Compact"
                        );
                    }
                    if matches!(native.value, PipelineValue::CallBinding(_)) {
                        assert!(
                            native_item.field(output_name("id")).unwrap().is_some(),
                            "stable row id aliased target_id must survive Compact"
                        );
                        assert!(
                            native_item
                                .field(output_name("conversion"))
                                .unwrap_err()
                                .unknown_reason()
                                .is_some(),
                            "unavailable conversion stays typed under aliases and both details"
                        );
                    }
                    let (file, _) = scalars.source_range().expect("site row");
                    for entry in [
                        Some(RetainedSource::BudgetRefused),
                        Some(RetainedSource::Conflicting),
                        Some(RetainedSource::Unavailable),
                        None,
                    ] {
                        let mut refused = PipelineRenderCache::default();
                        if let Some(entry) = entry {
                            refused.retain_loaded_source(file, entry);
                        }
                        refused.seal_source_loads();
                        let projected = super::units::project_native_unit_row_item(
                            analyzer,
                            native,
                            detail,
                            &presented.provenance,
                            &mut refused,
                            unit_site_for_test(analyzer, native),
                        );
                        let range = projected.range.expect("site range");
                        assert_eq!(
                            (range.start_column, range.end_column),
                            (1, 1),
                            "prepared source refusal controls unit coordinates"
                        );
                        assert!(
                            !matches!(refused.sources.get(file), Some(RetainedSource::Retained(_))),
                            "unit projection must not hydrate a refused or sealed source"
                        );
                    }
                }
            }
            native_rows
                .iter()
                .map(|row| unit_row_key(&row.value.key()))
                .collect()
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14068: native units bypassed sealed sources and Compact identity/provenance metadata"
    )]
    fn native_call_scalars_preserve_registered_fields_and_unit_projection() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "def sink(value):\n    return value\ndef use():\n    sink(\"h\\u00e9llo\\nworld\")\n    sink(value=\"named\")\n")
            .file("unrelated.py", "def unrelated():\n    return 0\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        let mut files = workspace.analyzer().analyzed_files();
        files.sort_by(seed_file_order);
        assert_eq!(
            files.len(),
            2,
            "the real API comparison partitions seed files"
        );
        for (domain, source) in [
            (
                DetailedCodeQueryDomain::CallSite,
                "(call-sites-from (enclosing-decl (function (name \"use\"))))",
            ),
            (
                DetailedCodeQueryDomain::ExpressionSite,
                "(call-input :parameter-index 0 (call-sites-from (enclosing-decl (function (name \"use\")))))",
            ),
            (
                DetailedCodeQueryDomain::CallArgument,
                "(call-arguments (call-argument-groups (call-shape (call :callee (name \"sink\")))))",
            ),
            (
                DetailedCodeQueryDomain::CallBinding,
                "(call-bindings (call-shape (call :callee (name \"sink\"))))",
            ),
        ] {
            let columns = domain
                .row_fields()
                .iter()
                .map(|field| {
                    // Swap both identity names; also place known evidence under an
                    // identity-looking output name to reject output-name filtering.
                    let name = match (domain, field.name) {
                        (DetailedCodeQueryDomain::CallSite, "caller_id") => "target_id".to_string(),
                        (DetailedCodeQueryDomain::CallSite, "target_id") => "caller_id".to_string(),
                        (DetailedCodeQueryDomain::CallSite, "proof") => "callee_id".to_string(),
                        (DetailedCodeQueryDomain::CallBinding, "target_id") => "id".to_string(),
                        (DetailedCodeQueryDomain::CallBinding, "id") => "target_id".to_string(),
                        _ => format!("selected_{}", field.name),
                    };
                    (field.name, format!("({} {name})", field.name))
                })
                .collect::<Vec<_>>();
            // Honor the existing 32-column query-authoring bound. Every
            // registered source is still aliased across these batches; keep
            // the non-vacuous identity/unknown oracles present in every batch.
            let (required, remaining): (Vec<_>, Vec<_>) =
                columns.into_iter().partition(|(field, _)| {
                    matches!(
                        (domain, *field),
                        (
                            DetailedCodeQueryDomain::CallSite,
                            "caller_id" | "callee_id" | "target_id" | "proof"
                        ) | (DetailedCodeQueryDomain::CallArgument, "name")
                            | (
                                DetailedCodeQueryDomain::CallBinding,
                                "id" | "target_id" | "conversion"
                            )
                    )
                });
            let projected = remaining.chunks(32 - required.len()).map(|chunk| {
                let columns = required
                    .iter()
                    .chain(chunk)
                    .map(|(_, column)| column.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                format!("(project :columns ({columns}) {source})")
            });
            for source in std::iter::once(source.to_string()).chain(projected) {
                let mut query = CodeQuery::from_sexp(&source).expect("query");
                let expected_keys = {
                    let read_scope = AnalyzerQueryScope::new(workspace.analyzer());
                    execute_query_rows_with_finalizer(
                        workspace.analyzer(),
                        read_scope.token(),
                        None,
                        Some(&workspace),
                        Some((&flow).into()),
                        None,
                        0,
                        &query,
                        CodeQueryExecutionLimits::default(),
                        None,
                        None,
                        false,
                        UnionExecutionStrategy::Auto,
                        CODE_QUERY_SCHEDULER_WORKERS,
                        eager_structural_access_mode(),
                        OccurrenceDerivationOptions::IDENTITY_ONLY,
                        None,
                        None,
                        None,
                        CodeQueryExecutionScope::whole_workspace(),
                        None,
                        None,
                        EdgeTraversalCache::default(),
                        OwnerProofEligibility::QueryResult,
                        CompareNativeScalarSurface,
                    )
                };
                let mut expected_keys = expected_keys
                    .iter()
                    .map(|key| serde_json::to_string(key).unwrap())
                    .collect::<Vec<_>>();
                expected_keys.sort();
                for detail in CodeQueryResultDetail::ALL {
                    query.result_detail = detail;
                    let whole = execute_code_query_detailed_eager_index_workspace(
                        &workspace,
                        &flow,
                        &query,
                        CodeQueryExecutionLimits::default(),
                        None,
                    );
                    assert!(
                        whole.result.results.len() >= 2,
                        "nonempty whole: {source}: {:?}",
                        whole.result
                    );
                    assert!(
                        whole
                            .result
                            .results
                            .iter()
                            .all(|row| row.value.detailed_domain() == Some(domain)),
                        "each authored family must execute its actual domain"
                    );
                    assert_eq!(
                        whole.result.completion(),
                        CodeQueryCompletion::Complete,
                        "whole must be complete: {:?}",
                        whole.result.diagnostics
                    );
                    let units = files
                        .iter()
                        .map(|file| {
                            let unit = execute_code_query_unit(
                                workspace.analyzer(),
                                &flow,
                                Some(&workspace),
                                &query,
                                CodeQueryExecutionLimits::default(),
                                None,
                                CodeQueryExecutionScope::for_seed_files(
                                    std::slice::from_ref(file),
                                    &files,
                                ),
                            );
                            assert_eq!(
                                unit.completion,
                                CodeQueryCompletion::Complete,
                                "unit must be complete: {:?}",
                                unit.diagnostics
                            );
                            assert!(!unit.truncated);
                            unit
                        })
                        .collect::<Vec<_>>();
                    let mut actual_keys = units
                        .iter()
                        .flat_map(|unit| &unit.rows)
                        .map(|row| serde_json::to_string(&row.key).unwrap())
                        .collect::<Vec<_>>();
                    actual_keys.sort();
                    assert_eq!(
                        actual_keys, expected_keys,
                        "native dedup identity: {source} {detail:?}"
                    );
                    let merged = merge_unit_rows(&query, units);
                    for item in &merged.items {
                        if item.projected_field_names.is_empty()
                            && domain.is_row_envelope_path_field("path")
                        {
                            assert!(
                                !item
                                    .fields
                                    .iter()
                                    .any(|field| field.name.as_ref() == "path")
                            );
                            assert!(matches!(
                                item.field("path"),
                                Ok(Some(CodeQueryRowScalarRef::String(path))) if path == item.path.as_ref()
                            ));
                        }
                    }
                    assert_eq!(merged.completion(), whole.result.completion());
                    assert_eq!(merged.truncated, whole.result.truncated);
                    assert_eq!(
                        merged.items,
                        whole
                            .result
                            .results
                            .iter()
                            .map(UnitRowItem::project)
                            .collect::<Vec<_>>(),
                        "generic unit API vs whole: {source} {detail:?}"
                    );
                    assert_eq!(
                        merged.detailed_evidence(project.root()),
                        whole.evidence,
                        "exact aligned provenance/evidence: {source} {detail:?}"
                    );
                }
            }
        }
    }
}
