//! Query-private, demanded site projection. Raw file facts never leave a window.

use super::*;
use brokk_bifrost_analysis::program_point_selection::node_site_value_ref;
use brokk_bifrost_analysis::site_context::{
    self, SiteAdmission, SiteAdmissionRefusal, SiteRoleRef, SiteRoleView, SiteValueRef,
    SiteValueView, UnknownValueCauseRef,
};
use brokk_bifrost_core::admitted_text::AdmittedText;
use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::retention_budget::{
    ENTRY_OVERHEAD_BYTES, RetentionBudget, SharedBackingLease,
};

pub(super) type PresentationRefusal = SiteAdmissionRefusal;

/// Source validity failures are semantic, not optional output admission.
#[derive(Debug)]
pub(super) enum PreparationError {
    Admission(PresentationRefusal),
    Snapshot(ProjectFile),
    Cancelled,
    /// Source hydration already reported its real execution-budget refusal.
    SourceBudget(ProjectFile),
    ProviderBudget {
        file: ProjectFile,
        minimum_fact_nodes: usize,
    },
}

impl From<PresentationRefusal> for PreparationError {
    fn from(refusal: PresentationRefusal) -> Self {
        Self::Admission(refusal)
    }
}

pub(super) struct SiteProjection {
    pub path: AdmittedText,
    pub role: SiteRoleView,
    pub value: SiteValueView,
}

pub(super) struct PresentationWindow {
    owner: Option<RetentionBudget>,
    slots: Vec<Option<Result<SiteProjection, PresentationRefusal>>>,
    next: usize,
    pub source_refused: bool,
    _slots_lease: Option<SharedBackingLease>,
}

#[derive(Clone, Copy)]
pub(super) enum NodeSelection {
    Span,
    Recorded(Option<u32>),
    MissingRevision,
    ConflictingRevisions,
}

struct Demand<'a> {
    ordinal: usize,
    file: &'a ProjectFile,
    range: Range,
    role: SiteRoleRef<'a>,
    node: NodeSelection,
    facts: Option<&'a FileFacts>,
    caller_revision: CallerRevision,
    matched: Option<u32>,
    // Hash of decoded bytes, never compared with an indexed raw blob OID.
    observed_source: Option<git2::Oid>,
}

/// The same written site used by presentation, without rendering its text.
pub(super) fn selected_site(
    row: &PipelineRow,
) -> Option<(&ProjectFile, Range, NodeSelection, Option<&FileFacts>)> {
    if !matches!(
        row.value,
        PipelineValue::ExpressionSite(_)
            | PipelineValue::CallArgument(_)
            | PipelineValue::CallBinding(_)
    ) {
        return None;
    }
    let mut selected = None;
    native_demands(row, |demand| {
        assert!(
            selected.is_none(),
            "a scalar site row has at most one written site"
        );
        selected = Some((demand.file, demand.range, demand.node, demand.facts));
    });
    selected
}

/// Compare the raw indexed caller revision captured when the site was produced.
pub(super) fn caller_revision(row: &PipelineRow) -> CallerRevision {
    match &row.value {
        PipelineValue::ExpressionSite(site) => site.call_site.8,
        _ => CallerRevision::Missing,
    }
}

pub(super) fn indexed_caller_revision(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> CallerRevision {
    let Some(oid) = analyzer.indexed_blob_oid(file) else {
        return CallerRevision::Missing;
    };
    let Some(variant) = analyzer.selected_parse_variant(file) else {
        return CallerRevision::Missing;
    };
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.caller_revision.v1");
    digest.push(oid.as_bytes());
    digest.push(variant.as_bytes());
    CallerRevision::Known(ContentIdentity::from_digest(digest.finish()))
}

pub(super) fn caller_revision_matches(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    revision: CallerRevision,
) -> bool {
    matches!(revision, CallerRevision::Known(_))
        && indexed_caller_revision(analyzer, file) == revision
}

/// Check the source used by rendering against its raw indexed blob. The
/// ordinary UTF-8 case needs no additional source acquisition.
fn caller_source_matches_index(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    owner: Option<&RetentionBudget>,
    cancellation: Option<&CancellationToken>,
) -> Result<bool, PreparationError> {
    let Some(indexed) = analyzer.indexed_blob_oid(file) else {
        return Ok(false);
    };
    if git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).ok() == Some(indexed) {
        return Ok(true);
    }
    // Lossy decoding does not preserve the original blob bytes. Retain a
    // bounded snapshot only for that case, and compare its text and raw OID.
    let maximum = source.len().saturating_mul(4);
    let _lease = admit_vec::<u8>(owner, maximum)?;
    let language = crate::analyzer::common::language_for_file(file);
    match analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == language)
        .map(|provider| provider.structural_source_limited(file, maximum, cancellation))
    {
        Some(StructuralSourceLimitedOutcome::Available(snapshot)) => {
            Ok(snapshot.oid() == indexed && snapshot.source() == source)
        }
        // This is a verification of already selected source, not hydration:
        // exceeding its bound proves the current snapshot is different.
        Some(StructuralSourceLimitedOutcome::Exceeded { .. }) => Ok(false),
        Some(StructuralSourceLimitedOutcome::Cancelled) => Err(PreparationError::Cancelled),
        Some(StructuralSourceLimitedOutcome::Unavailable) | None => Ok(false),
    }
}

/// Facts retained by the row itself or by same-file seed traces are the only
/// evidence of the revision that produced its written site.
pub(super) fn site_revisions<'a>(
    row: &'a PipelineRow,
    file: &'a ProjectFile,
    held: Option<&'a FileFacts>,
) -> impl Iterator<Item = &'a FileFacts> + 'a {
    let seed = match &row.value {
        PipelineValue::CallArgument(value) => value.shape.seed.as_deref(),
        PipelineValue::CallBinding(value) => value.site.shape.seed.as_deref(),
        _ => None,
    };
    held.into_iter()
        .chain(
            seed.filter(|seed| &seed.file == file)
                .map(|seed| seed.facts.as_ref()),
        )
        .chain(
            row.traces
                .iter()
                .filter(move |trace| &trace.seed.file == file)
                .map(|trace| trace.seed.facts.as_ref()),
        )
}

// References only: native rows retain the already-accounted facts backing.
// Ordinal preserves the old first-held-trace selection within a file.
struct HeldTraceFacts<'a> {
    file: &'a ProjectFile,
    facts: &'a FileFacts,
    ordinal: usize,
}

fn argument_role(position: Option<usize>, name: Option<&str>) -> SiteRoleRef<'_> {
    position.map_or(SiteRoleRef::Value, |index| SiteRoleRef::Argument {
        index,
        name,
    })
}

fn demands<'a>(row: &'a PipelineRow, mut visit: impl FnMut(Demand<'a>)) {
    if !matches!(row.value, PipelineValue::Pair(_)) {
        presentation_native_demands(row, &mut visit);
        return;
    }
    // Rendering visits each nested side in left-to-right order, including
    // repeated shared pairs. Each visit consumes its own presentation slot.
    let mut pending = vec![row];
    while let Some(row) = pending.pop() {
        if let PipelineValue::Pair(pair) = &row.value {
            pending.push(&pair.right);
            pending.push(&pair.left);
        } else {
            presentation_native_demands(row, &mut visit);
        }
    }
}

fn presentation_native_demands<'a>(row: &'a PipelineRow, mut visit: impl FnMut(Demand<'a>)) {
    native_demands(row, |mut demand| {
        if matches!(
            row.value,
            PipelineValue::ExpressionSite(_)
                | PipelineValue::CallArgument(_)
                | PipelineValue::CallBinding(_)
        ) {
            demand.caller_revision = caller_revision(row);
            let mut revisions = site_revisions(row, demand.file, demand.facts);
            if matches!(demand.caller_revision, CallerRevision::Conflict) {
                demand.node = NodeSelection::ConflictingRevisions;
            } else if let Some(first) = revisions.next() {
                if revisions.any(|other| first.source_identity() != other.source_identity()) {
                    demand.node = NodeSelection::ConflictingRevisions;
                }
                demand.facts = Some(first);
            } else if matches!(demand.caller_revision, CallerRevision::Missing) {
                demand.node = NodeSelection::MissingRevision;
            }
        }
        visit(demand);
    });
}

fn native_demands<'a>(row: &'a PipelineRow, mut visit: impl FnMut(Demand<'a>)) {
    let mut push = |file, range, role, node, facts: Option<&'a FileFacts>| {
        visit(Demand {
            ordinal: 0,
            file,
            range,
            role,
            node,
            facts,
            caller_revision: CallerRevision::Missing,
            matched: None,
            observed_source: None,
        })
    };
    match &row.value {
        PipelineValue::CallSite(site) => {
            if let Some(range) = site.0.receiver {
                push(
                    &site.0.file,
                    range,
                    SiteRoleRef::Receiver,
                    NodeSelection::Span,
                    None,
                );
            }
            for argument in &site.0.arguments {
                push(
                    &site.0.file,
                    argument.range,
                    argument_role(argument.written_position, argument.name.as_deref()),
                    NodeSelection::Span,
                    None,
                );
            }
        }
        PipelineValue::ExpressionSite(site) => {
            let role = match &site.input {
                ExpressionInput::Receiver => SiteRoleRef::Receiver,
                ExpressionInput::Parameter {
                    actual_written_position,
                    actual_name,
                    ..
                } => argument_role(*actual_written_position, actual_name.as_deref()),
            };
            push(
                &site.call_site.0.file,
                site.range,
                role,
                NodeSelection::Span,
                None,
            );
        }
        PipelineValue::CallArgument(value) => {
            let argument = &value.shape.report.arguments[value.argument_index];
            push(
                &value.shape.report.outcome.file,
                argument.range,
                argument_role(argument.position, argument.name.as_deref()),
                NodeSelection::Recorded(argument.node),
                value.shape.facts.as_deref(),
            );
        }
        PipelineValue::CallBinding(value) => {
            let row = value.row();
            debug_assert_eq!(row.argument_id.is_some(), value.argument_index.is_some());
            if let Some(index) = value.argument_index {
                let argument = &value.site.shape.report.arguments[index as usize];
                debug_assert_eq!(row.argument_id.as_deref(), Some(argument.id.as_str()));
                push(
                    &value.site.report.file,
                    argument.range,
                    argument_role(argument.position, argument.name.as_deref()),
                    NodeSelection::Recorded(argument.node),
                    value.site.shape.facts.as_deref(),
                );
            } else if row.binding_kind
                == Some(crate::analyzer::usages::call_binding::CallBindingKind::Receiver)
                && !row.terminal
            {
                push(
                    &value.site.report.file,
                    row.range,
                    SiteRoleRef::Receiver,
                    NodeSelection::Span,
                    None,
                );
            }
        }
        _ => {}
    }
}

fn admit_vec<T>(
    owner: Option<&RetentionBudget>,
    count: usize,
) -> Result<Option<SharedBackingLease>, PresentationRefusal> {
    if count == 0 {
        return Ok(None);
    }
    let owner = owner.ok_or(PresentationRefusal::OwnerUnavailable)?;
    let bytes = count
        .checked_mul(std::mem::size_of::<T>())
        .map(allocation_size)
        .and_then(|bytes| bytes.checked_add(ENTRY_OVERHEAD_BYTES))
        .ok_or(PresentationRefusal::RetainedBytes)?;
    owner
        .shared_backing(u64::try_from(bytes).map_err(|_| PresentationRefusal::RetainedBytes)?)
        .map(Some)
        .ok_or(PresentationRefusal::RetainedBytes)
}

pub(super) struct PreparePresentationSources;

impl NativeSourcePreparation for PreparePresentationSources {
    type Output = Result<PresentationWindow, PreparationError>;

    fn prepare(
        self,
        analyzer: &dyn IAnalyzer,
        rows: &[PipelineRow],
        owner: Option<RetentionBudget>,
        cancellation: Option<&CancellationToken>,
        prepare: impl FnOnce(&mut dyn FnMut(&ProjectFile, &str)) -> NativeRowMetadata,
    ) -> (NativeRowMetadata, Self::Output) {
        let mut builder = PresentationWindowBuilder::new(rows, owner);
        let metadata = prepare(&mut |file, source| {
            if let Ok(window) = &mut builder
                && let Err(error) =
                    window.observe_selected_source(analyzer, file, source, cancellation)
            {
                builder = Err(error);
            }
        });
        // Even an admission failure must leave ordinary source/evidence work
        // and its receipt intact. No failed window can publish a positive row.
        let window = builder
            .and_then(|builder| builder.finish(analyzer, &metadata.render_cache, cancellation));
        (metadata, window)
    }
}

pub(super) struct PresentationWindowBuilder<'a> {
    requested: Vec<Demand<'a>>,
    trace_facts: Vec<HeldTraceFacts<'a>>,
    window: PresentationWindow,
    _demands_lease: Option<SharedBackingLease>,
    _traces_lease: Option<SharedBackingLease>,
}

impl<'a> PresentationWindowBuilder<'a> {
    pub fn new(
        rows: &'a [PipelineRow],
        owner: Option<RetentionBudget>,
    ) -> Result<Self, PreparationError> {
        let mut count = 0usize;
        for row in rows {
            #[cfg(test)]
            super::admission_acceptance::observe_candidate_row();
            demands(row, |_| {
                count = count.checked_add(1).expect("site demand count fits usize")
            });
        }
        let demands_lease = admit_vec::<Demand<'_>>(owner.as_ref(), count)?;
        let mut requested = Vec::with_capacity(count);
        for row in rows {
            #[cfg(test)]
            super::admission_acceptance::observe_candidate_row();
            demands(row, |mut demand| {
                demand.ordinal = requested.len();
                requested.push(demand);
            });
        }
        let slots_lease = admit_vec::<Option<Result<SiteProjection, PresentationRefusal>>>(
            owner.as_ref(),
            count,
        )?;
        let mut slots = Vec::with_capacity(count);
        slots.resize_with(count, || None);
        // Unstable sorting needs no temporary heap allocation. Ordinal makes
        // duplicate demands totally ordered and restores authored output order.
        requested.sort_unstable_by(|a, b| {
            (a.file, a.range.start_byte, a.range.end_byte, a.ordinal).cmp(&(
                b.file,
                b.range.start_byte,
                b.range.end_byte,
                b.ordinal,
            ))
        });
        // Count and fill borrowed trace references in two global passes. Only
        // demanded files enter the vector; reserve its concrete storage before
        // allocation. No facts backing is cloned or charged a second time.
        let demanded = |file: &ProjectFile| {
            requested
                .binary_search_by(|demand| demand.file.cmp(file))
                .is_ok()
        };
        let mut trace_count = 0usize;
        for row in rows {
            #[cfg(test)]
            super::admission_acceptance::observe_candidate_row();
            for trace in &row.traces {
                #[cfg(test)]
                super::admission_acceptance::observe_candidate_trace();
                if demanded(&trace.seed.file) {
                    trace_count = trace_count.checked_add(1).expect("trace count fits usize");
                }
            }
        }
        let traces_lease = admit_vec::<HeldTraceFacts<'_>>(owner.as_ref(), trace_count)?;
        let mut trace_facts = Vec::with_capacity(trace_count);
        for row in rows {
            #[cfg(test)]
            super::admission_acceptance::observe_candidate_row();
            for trace in &row.traces {
                #[cfg(test)]
                super::admission_acceptance::observe_candidate_trace();
                if demanded(&trace.seed.file) {
                    trace_facts.push(HeldTraceFacts {
                        file: &trace.seed.file,
                        facts: trace.seed.facts.as_ref(),
                        ordinal: trace_facts.len(),
                    });
                }
            }
        }
        trace_facts.sort_unstable_by(|a, b| (a.file, a.ordinal).cmp(&(b.file, b.ordinal)));
        Ok(Self {
            requested,
            trace_facts,
            window: PresentationWindow {
                owner,
                slots,
                next: 0,
                source_refused: false,
                _slots_lease: slots_lease,
            },
            _demands_lease: demands_lease,
            _traces_lease: traces_lease,
        })
    }

    /// Observe only bytes already obtained by the ordinary source preparation.
    /// A rejected render-text grant still leaves this exact borrow alive.
    pub fn observe_selected_source(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        cancellation: Option<&CancellationToken>,
    ) -> Result<(), PreparationError> {
        self.project_file(analyzer, file, Some(source), cancellation)
    }

    fn project_file(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: Option<&str>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<(), PreparationError> {
        let start = self.requested.partition_point(|demand| demand.file < file);
        let end = start + self.requested[start..].partition_point(|demand| demand.file == file);
        if start == end {
            return Ok(());
        }
        let window = &mut self.requested[start..end];
        if source_admission_refused(analyzer, file) {
            let admission = SiteAdmission::new(self.window.owner.as_ref());
            let path = admission.path(file);
            for demand in window.iter() {
                self.window.slots[demand.ordinal] = Some((|| {
                    Ok(SiteProjection {
                        path: path.clone()?,
                        role: site_context::role_view(demand.role, &admission)?,
                        value: site_context::value_view(
                            SiteValueRef::Unknown(UnknownValueCauseRef::NotAnalyzed(
                                &site_context::NotAnalyzedCause::Unknown,
                            )),
                            &admission,
                        )?,
                    })
                })());
            }
            return Ok(());
        }
        let observed_source = source.map(|source| {
            git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                .expect("hash selected decoded source")
        });
        if self.window.slots[window[0].ordinal].is_some() {
            if observed_source.is_some() && observed_source != window[0].observed_source {
                return Err(PreparationError::Snapshot(file.clone()));
            }
            return Ok(());
        }
        #[cfg(test)]
        let _observed_window = super::admission_acceptance::observe_file_window(file);
        let trace_start = self.trace_facts.partition_point(|trace| trace.file < file);
        let trace_end = trace_start
            + self.trace_facts[trace_start..].partition_point(|trace| trace.file == file);
        if window.iter().any(|demand| {
            matches!(demand.caller_revision, CallerRevision::Known(_))
                && !caller_revision_matches(analyzer, file, demand.caller_revision)
        }) {
            return Err(PreparationError::Snapshot(file.clone()));
        }
        if window
            .iter()
            .any(|demand| matches!(demand.node, NodeSelection::ConflictingRevisions))
        {
            return Err(PreparationError::Snapshot(file.clone()));
        }
        let held = window.iter().filter_map(|demand| demand.facts).chain(
            self.trace_facts[trace_start..trace_end]
                .iter()
                .map(|trace| trace.facts),
        );
        let provided = held.clone().next();
        let selected_source = source.or_else(|| provided.map(FileFacts::source));
        if window
            .iter()
            .any(|demand| matches!(demand.caller_revision, CallerRevision::Known(_)))
            && let Some(source) = selected_source
            && !caller_source_matches_index(
                analyzer,
                file,
                source,
                self.window.owner.as_ref(),
                cancellation,
            )?
        {
            return Err(PreparationError::Snapshot(file.clone()));
        }
        for facts in held {
            #[cfg(test)]
            super::admission_acceptance::observe_held_fact();
            if selected_source.is_some_and(|source| facts.source() != source) {
                return Err(PreparationError::Snapshot(file.clone()));
            }
        }
        window[0].observed_source = selected_source.map(|source| {
            git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                .expect("hash selected decoded source")
        });
        let acquired = if provided.is_none()
            && window.iter().any(|demand| {
                !matches!(
                    demand.node,
                    NodeSelection::Recorded(None) | NodeSelection::MissingRevision
                )
            })
            && let Some(source) = source
        {
            let language = crate::analyzer::common::language_for_file(file);
            match analyzer
                .structural_fact_providers()
                .into_iter()
                .find(|provider| provider.structural_language() == language)
                .map(|provider| {
                    provider.structural_facts_limited(file, source, usize::MAX, cancellation)
                }) {
                Some(StructuralFactsLimitedOutcome::Available { facts, .. }) => Some(facts),
                Some(StructuralFactsLimitedOutcome::Exceeded { minimum_fact_nodes }) => {
                    return Err(PreparationError::ProviderBudget {
                        file: file.clone(),
                        minimum_fact_nodes,
                    });
                }
                Some(StructuralFactsLimitedOutcome::Cancelled) => {
                    return Err(PreparationError::Cancelled);
                }
                Some(StructuralFactsLimitedOutcome::Unavailable) | None => None,
            }
        } else {
            None
        };
        #[cfg(test)]
        super::admission_acceptance::observe_acquired(file, acquired.as_ref());
        let facts = provided.or(acquired.as_deref());
        if window.iter().any(|demand| {
            matches!(demand.caller_revision, CallerRevision::Known(_))
                && !caller_revision_matches(analyzer, file, demand.caller_revision)
        }) {
            return Err(PreparationError::Snapshot(file.clone()));
        }
        if let Some(facts) = facts {
            if source.is_some_and(|source| facts.source() != source) {
                return Err(PreparationError::Snapshot(file.clone()));
            }
            // Keep only demanded spans; repeated equal spans choose the
            // last arena node, the existing innermost-node convention.
            if window
                .iter()
                .any(|demand| matches!(demand.node, NodeSelection::Span))
            {
                for (node_id, node) in facts.nodes().iter().enumerate() {
                    let span = node.span();
                    let key = (span.start_byte, span.end_byte);
                    let first = window.partition_point(|demand| {
                        (demand.range.start_byte, demand.range.end_byte) < key
                    });
                    for demand in window[first..].iter_mut().take_while(|demand| {
                        (demand.range.start_byte, demand.range.end_byte) == key
                    }) {
                        if matches!(demand.node, NodeSelection::Span) {
                            demand.matched = Some(node_id as u32);
                        }
                    }
                }
            }
        }
        let admission = SiteAdmission::new(self.window.owner.as_ref());
        let path = admission.path(file);
        for demand in window.iter() {
            let value = match demand.node {
                NodeSelection::MissingRevision => SiteValueRef::Unknown(
                    UnknownValueCauseRef::NotAnalyzed(&site_context::NotAnalyzedCause::Unknown),
                ),
                NodeSelection::ConflictingRevisions => unreachable!("conflicts rejected above"),
                NodeSelection::Recorded(None) => {
                    SiteValueRef::Unknown(UnknownValueCauseRef::NotConstant)
                }
                _ => match facts {
                    Some(facts) => match demand.node {
                        NodeSelection::Recorded(Some(node)) => demand
                            .facts
                            .unwrap_or(facts)
                            .nodes()
                            .get(node as usize)
                            .map_or(
                                SiteValueRef::Unknown(UnknownValueCauseRef::NotAnalyzed(
                                    &site_context::NotAnalyzedCause::Unknown,
                                )),
                                |node| node_site_value_ref(node, file),
                            ),
                        NodeSelection::Span => demand.matched.map_or(
                            SiteValueRef::Unknown(UnknownValueCauseRef::NotConstant),
                            |node| node_site_value_ref(facts.node(node), file),
                        ),
                        NodeSelection::Recorded(None)
                        | NodeSelection::MissingRevision
                        | NodeSelection::ConflictingRevisions => unreachable!(),
                    },
                    None => SiteValueRef::Unknown(UnknownValueCauseRef::NotAnalyzed(
                        &site_context::NotAnalyzedCause::Unknown,
                    )),
                },
            };
            self.window.slots[demand.ordinal] = Some((|| {
                Ok(SiteProjection {
                    path: path.clone()?,
                    role: site_context::role_view(demand.role, &admission)?,
                    value: site_context::value_view(value, &admission)?,
                })
            })());
        }
        // The acquired facts are dropped before another file is observed.
        Ok(())
    }

    pub fn finish(
        mut self,
        analyzer: &dyn IAnalyzer,
        cache: &PipelineRenderCache,
        cancellation: Option<&CancellationToken>,
    ) -> Result<PresentationWindow, PreparationError> {
        let mut start = 0;
        while start < self.requested.len() {
            let file = self.requested[start].file;
            let end = start + self.requested[start..].partition_point(|demand| demand.file == file);
            if cache.conflicting_sources.contains(file)
                || matches!(cache.sources.get(file), Some(RetainedSource::Conflicting))
            {
                return Err(PreparationError::Snapshot(file.clone()));
            }
            let source = cache.source_snapshot(analyzer, file);
            if self.window.slots[self.requested[start].ordinal].is_none()
                && source.is_none()
                && matches!(cache.sources.get(file), Some(RetainedSource::BudgetRefused))
            {
                let has_held = self.requested[start..end]
                    .iter()
                    .any(|demand| demand.facts.is_some())
                    || self
                        .trace_facts
                        .binary_search_by(|trace| trace.file.cmp(file))
                        .is_ok();
                let needs_facts = self.requested[start..end].iter().any(|demand| {
                    !matches!(
                        demand.node,
                        NodeSelection::Recorded(None) | NodeSelection::MissingRevision
                    )
                });
                if !has_held && needs_facts {
                    return Err(PreparationError::SourceBudget(file.clone()));
                }
            }
            self.project_file(analyzer, file, source, cancellation)?;
            start = end;
        }
        Ok(self.window)
    }
}

impl PresentationWindow {
    #[cfg(test)]
    pub fn prepare(
        analyzer: &dyn IAnalyzer,
        rows: &[PipelineRow],
        owner: Option<RetentionBudget>,
        cache: &PipelineRenderCache,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Self, PreparationError> {
        PresentationWindowBuilder::new(rows, owner)?.finish(analyzer, cache, cancellation)
    }

    pub fn take(&mut self) -> Result<SiteProjection, PresentationRefusal> {
        let slot = self
            .slots
            .get_mut(self.next)
            .expect("every rendered site was demanded")
            .take()
            .expect("a projected site is consumed once");
        self.next += 1;
        slot
    }

    #[cfg(test)]
    pub fn from_test_projection(owner: RetentionBudget, projection: SiteProjection) -> Self {
        let lease =
            admit_vec::<Option<Result<SiteProjection, PresentationRefusal>>>(Some(&owner), 1)
                .unwrap();
        Self {
            owner: Some(owner),
            slots: vec![Some(Ok(projection))],
            next: 0,
            source_refused: false,
            _slots_lease: lease,
        }
    }

    #[cfg(test)]
    pub fn from_test_refusal(owner: RetentionBudget, refusal: PresentationRefusal) -> Self {
        let lease =
            admit_vec::<Option<Result<SiteProjection, PresentationRefusal>>>(Some(&owner), 1)
                .unwrap();
        Self {
            owner: Some(owner),
            slots: vec![Some(Err(refusal))],
            next: 0,
            source_refused: false,
            _slots_lease: lease,
        }
    }

    pub fn owner(&self) -> Option<&RetentionBudget> {
        self.owner.as_ref()
    }
}

/// Presentation diagnostics affect only the presented response. In particular,
/// this does not mark the semantic collector or its reuse receipt dependent.
pub(super) fn presentation_diagnostic(refusal: PresentationRefusal) -> PresentationDiagnostic {
    match refusal {
        PresentationRefusal::RetainedBytes => PresentationDiagnostic::RowsRefused,
        PresentationRefusal::OwnerUnavailable => PresentationDiagnostic::OwnerUnavailable,
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use crate::analyzer::AnalyzerConfig;
    use crate::plan::StepOutputCap;
    use crate::structural::search::tests::inline_project::InlineTestProject;
    use crate::{QueryRowPredicate, QueryRowPredicateOp, QueryRowPredicateOperand};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn revision_refusals_do_not_enlarge_a_site_demand() {
        #[allow(dead_code)]
        enum OriginalSelection {
            Span,
            Recorded(Option<u32>),
        }
        assert_eq!(
            std::mem::size_of::<NodeSelection>(),
            std::mem::size_of::<OriginalSelection>()
        );
    }

    struct CaptureSiteRow;

    impl QueryRowsFinalizer for CaptureSiteRow {
        type Output = PipelineRow;

        fn unexecuted(self, result: DetailedCodeQueryResult) -> Self::Output {
            panic!("fixture did not execute: {result:?}")
        }

        fn finish(
            self,
            mut rows: ExecutedQueryRows<'_>,
            _context: QueryFinalizationContext<'_, '_>,
        ) -> Self::Output {
            assert_eq!(rows.execution.rows.len(), 1);
            rows.execution.rows.pop().unwrap()
        }
    }

    struct CaptureSiteRows;

    impl QueryRowsFinalizer for CaptureSiteRows {
        type Output = Vec<PipelineRow>;
        fn unexecuted(self, result: DetailedCodeQueryResult) -> Self::Output {
            panic!("fixture did not execute: {result:?}")
        }
        fn finish(
            self,
            rows: ExecutedQueryRows<'_>,
            _context: QueryFinalizationContext<'_, '_>,
        ) -> Self::Output {
            rows.execution.rows
        }
    }

    #[derive(Clone, Copy)]
    enum ScanLimitCase {
        HeldFiles,
        AlreadyScanned,
        CallFiles,
        CallBytes,
    }

    struct ScanLimitedSiteFilter(ScanLimitCase);

    impl QueryRowsFinalizer for ScanLimitedSiteFilter {
        type Output = (
            PlanExecution,
            Vec<CodeQueryDiagnostic>,
            CodeQueryExecutionBudget,
            ReuseVerdict,
        );

        fn unexecuted(self, result: DetailedCodeQueryResult) -> Self::Output {
            panic!("fixture did not execute: {result:?}")
        }

        fn finish(
            self,
            mut rows: ExecutedQueryRows<'_>,
            context: QueryFinalizationContext<'_, '_>,
        ) -> Self::Output {
            assert_eq!(rows.execution.rows.len(), 4);
            let limits = match self.0 {
                ScanLimitCase::HeldFiles => {
                    rows.state.budget = CodeQueryExecutionBudget::default();
                    // These retained rows came from a different budget scope.
                    rows.state.seed_scan_ledger = SeedScanLedger::default();
                    CodeQueryExecutionLimits {
                        max_scanned_files: 1,
                        ..Default::default()
                    }
                }
                ScanLimitCase::AlreadyScanned => {
                    assert_eq!(rows.state.seed_scan_ledger.scanned.len(), 2);
                    CodeQueryExecutionLimits {
                        max_scanned_files: rows.state.budget.scanned_files
                            + rows.state.budget.call_scanned_files,
                        max_scanned_source_bytes: rows.state.budget.scanned_source_bytes
                            + rows.state.budget.call_scanned_source_bytes,
                        ..Default::default()
                    }
                }
                ScanLimitCase::CallFiles | ScanLimitCase::CallBytes => {
                    assert!(
                        rows.state.budget.call_scanned_files > 0,
                        "the call relation must spend its scan grant"
                    );
                    assert!(rows.state.budget.call_scanned_source_bytes > 0);
                    // Isolate the prior call work from the seed scan in this step test.
                    rows.state.budget.scanned_files = 0;
                    rows.state.budget.scanned_source_bytes = 0;
                    rows.state.seed_scan_ledger = SeedScanLedger::default();
                    match self.0 {
                        ScanLimitCase::CallFiles => CodeQueryExecutionLimits {
                            max_scanned_files: rows.state.budget.call_scanned_files,
                            ..Default::default()
                        },
                        ScanLimitCase::CallBytes => CodeQueryExecutionLimits {
                            max_scanned_source_bytes: rows.state.budget.call_scanned_source_bytes,
                            ..Default::default()
                        },
                        ScanLimitCase::HeldFiles | ScanLimitCase::AlreadyScanned => unreachable!(),
                    }
                }
            };
            let before = rows.state.budget;
            rows.diagnostics.clear();
            let step = QueryStep::Filter(vec![QueryRowPredicate {
                field: "site.value".into(),
                op: QueryRowPredicateOp::IsNotNull,
                operand: QueryRowPredicateOperand::None,
            }]);
            let output = pipeline::apply_plan_step(
                &step,
                true,
                false,
                PythonReceiverDemand::Full,
                None,
                context.read_scope.token(),
                None,
                &[],
                true,
                rows.execution.rows,
                false,
                rows.execution.reservation,
                &mut rows.state,
                limits,
                StepOutputCap::PipelineRows,
                &mut rows.diagnostics,
                None,
                None,
            );
            if matches!(self.0, ScanLimitCase::AlreadyScanned) {
                assert_eq!(rows.state.budget.scanned_files, before.scanned_files);
                assert_eq!(
                    rows.state.budget.scanned_source_bytes,
                    before.scanned_source_bytes
                );
            }
            (
                output,
                rows.diagnostics,
                rows.state.budget,
                rows.state.reuse,
            )
        }
    }

    #[test]
    fn held_site_verification_obeys_file_scan_limit() {
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "a.ts",
                "function targetA(x: number) {}\ntargetA(1); targetA(2);\n",
            )
            .file(
                "b.ts",
                "function targetB(x: number) {}\ntargetB(3); targetB(4);\n",
            )
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        let query =
            CodeQuery::from_sexp("(call-arguments (call-argument-groups (call-shape (call))))")
                .unwrap();
        let scope = AnalyzerQueryScope::new(workspace.analyzer());
        scalar_projection::take_site_source_reads();
        let run = |case| {
            execute_query_rows_with_finalizer(
                workspace.analyzer(),
                scope.token(),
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
                ScanLimitedSiteFilter(case),
            )
        };
        let (output, diagnostics, budget, reuse) = run(ScanLimitCase::HeldFiles);
        assert_eq!(budget.scanned_files, 1);
        assert_eq!(scalar_projection::take_site_source_reads(), 1);
        assert!(output.is_truncated(), "{diagnostics:?}");
        assert_ne!(
            code_query_completion(output.is_truncated(), &diagnostics),
            CodeQueryCompletion::Complete
        );
        assert_eq!(reuse, EXECUTION_DEPENDENT);
        assert!(format!("{diagnostics:?}").contains("query/scanned_files"));
        let (output, diagnostics, _, _) = run(ScanLimitCase::AlreadyScanned);
        assert_eq!(output.rows.len(), 4, "{diagnostics:?}");
        assert!(!output.is_truncated(), "{diagnostics:?}");
        assert_eq!(
            code_query_completion(false, &diagnostics),
            CodeQueryCompletion::Complete
        );
    }

    #[test]
    fn site_verification_counts_prior_call_relation_scans() {
        for (case, lane) in [
            (ScanLimitCase::CallFiles, "query/scanned_files"),
            (ScanLimitCase::CallBytes, "query/scanned_source_bytes"),
        ] {
            let project = InlineTestProject::with_language(Language::TypeScript)
                .file(
                    "a.ts",
                    "function targetA(x: number) {}\nfunction runA() { targetA(1); targetA(2); }\n",
                )
                .file(
                    "b.ts",
                    "function targetB(x: number) {}\nfunction runB() { targetB(3); targetB(4); }\n",
                )
                .build();
            let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
            let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
            let query = CodeQuery::from_sexp("(call-input :parameter-index 0 (call-sites-from (union (enclosing-decl (function :name \"runA\")) (enclosing-decl (function :name \"runB\")))))").unwrap();
            let scope = AnalyzerQueryScope::new(workspace.analyzer());
            scalar_projection::take_site_source_reads();
            let (output, diagnostics, budget, reuse) = execute_query_rows_with_finalizer(
                workspace.analyzer(),
                scope.token(),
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
                ScanLimitedSiteFilter(case),
            );
            assert_eq!(budget.scanned_source_bytes, 0);
            assert!(output.is_truncated(), "{diagnostics:?}");
            assert_ne!(
                code_query_completion(output.is_truncated(), &diagnostics),
                CodeQueryCompletion::Complete
            );
            assert_eq!(reuse, EXECUTION_DEPENDENT);
            assert!(format!("{diagnostics:?}").contains(lane), "{diagnostics:?}");
        }
    }

    #[test]
    fn incoming_call_input_keeps_caller_revision_across_files() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='caller_revision'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "pub mod caller;\npub fn target(value: &str) { let _ = value; }\n",
            )
            .file(
                "src/caller.rs",
                "pub fn run() { crate::target(\"old\"); }\n",
            )
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        let query = CodeQuery::from_sexp("(call-input :parameter-index 0 (call-sites-to (enclosing-decl (function :name \"target\"))))").unwrap();
        let rendered = execute_workspace(&workspace, &flow, &query);
        assert_eq!(rendered.results.len(), 1, "{rendered:#?}");
        assert!(matches!(
            rendered.results[0].value.row().field("site.value"),
            Ok(Some(CodeQueryRowScalarRef::SiteValue(
                results::SiteConstantRef::Str("old")
            )))
        ));
        let unit = execute_code_query_unit_only_in_scope(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace(),
        );
        assert_eq!(unit.rows.len(), 1, "{unit:#?}");
        assert!(matches!(
            unit.rows[0].item.field("site.value"),
            Ok(Some(CodeQueryRowScalarRef::SiteValue(
                results::SiteConstantRef::Str("old")
            )))
        ));
        let scope = AnalyzerQueryScope::new(workspace.analyzer());
        let stale = execute_query_rows_with_finalizer(
            workspace.analyzer(),
            scope.token(),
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
            CaptureSiteRow,
        );
        assert!(matches!(caller_revision(&stale), CallerRevision::Known(_)));
        let pair = PipelineRow {
            value: PipelineValue::Pair(BudgetedArc::new_untracked(PipelinePair {
                left: stale.clone(),
                right: stale.clone(),
            })),
            call_path_evidence: None,
            traces: Vec::new(),
            provenance_truncated: false,
            row_projection: Vec::new(),
            tracked_bytes: 0,
        };
        let mut pair_builder = PresentationWindowBuilder::new(
            std::slice::from_ref(&pair),
            Some(RetentionBudget::for_test_capacity(1_000_000)),
        )
        .unwrap();
        let caller_file = project.file("src/caller.rs");
        pair_builder
            .observe_selected_source(
                workspace.analyzer(),
                &caller_file,
                "pub fn run() { crate::target(\"old\"); }\n",
                None,
            )
            .unwrap();
        assert_eq!(pair_builder.window.slots.len(), 2);
        assert!(pair_builder.window.slots.iter().all(|slot| matches!(
            &slot.as_ref().unwrap().as_ref().unwrap().value,
            SiteValueView::Known { .. }
        )));
        // Incoming call sites have no caller seed. Exercise both bounded
        // acquisition refusal and request-memory refusal before retention.
        let mut query_budget = CodeQueryExecutionBudget::default();
        let mut diagnostics = Vec::new();
        let mut profile = None;
        let mut acquisition = scalar_projection::SiteAcquisition {
            budget: &mut query_budget,
            scan_ledger: None,
            limits: CodeQueryExecutionLimits {
                max_scanned_files: 0,
                ..Default::default()
            },
            diagnostics: &mut diagnostics,
            cache_profile: &mut profile,
        };
        let mut bounded =
            scalar_projection::SiteValueCache::new(ExecutionMemoryBudget::new(1_000_000, None));
        assert!(matches!(
            bounded.field_with_acquisition(
                workspace.analyzer(),
                &stale,
                &mut SeedMemo::default(),
                None,
                Some(&mut acquisition),
                None,
            ),
            Err(scalar_projection::SiteReadError::Halted)
        ));
        assert!(!diagnostics.is_empty());
        let memory = ExecutionMemoryBudget::new(1, None);
        let mut tiny = scalar_projection::SiteValueCache::new(memory.clone());
        let mut query_budget = CodeQueryExecutionBudget::default();
        let mut diagnostics = Vec::new();
        let mut profile = None;
        let mut acquisition = scalar_projection::SiteAcquisition {
            budget: &mut query_budget,
            scan_ledger: None,
            limits: CodeQueryExecutionLimits::default(),
            diagnostics: &mut diagnostics,
            cache_profile: &mut profile,
        };
        assert!(matches!(
            tiny.field_with_acquisition(
                workspace.analyzer(),
                &stale,
                &mut SeedMemo::default(),
                None,
                Some(&mut acquisition),
                None,
            ),
            Err(scalar_projection::SiteReadError::Memory(_))
        ));
        assert_eq!(memory.local_live_bytes(), 0);
        let file = project.file("src/caller.rs");
        file.write("pub fn run() { crate::target(\"new\"); }\n")
            .unwrap();
        // The selected index still names the old blob, while the bounded
        // receiver path can obtain the newly written bytes from the live file.
        // This fixture's provider pins the old blob, so supply facts parsed
        // from the edited disk bytes at the receiver acquisition boundary.
        let live = std::fs::read_to_string(project.root().join("src/caller.rs")).unwrap();
        let live_project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='live_caller'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/caller.rs", &live)
            .build();
        let live_workspace = live_project.workspace_analyzer(AnalyzerConfig::default());
        let provider = live_workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Rust)
            .unwrap();
        let facts = provider
            .structural_facts(&live_project.file("src/caller.rs"))
            .expect("edited caller facts");
        assert_eq!(facts.source(), live);
        let live_oid = git2::Oid::hash_object(git2::ObjectType::Blob, live.as_bytes()).unwrap();
        scalar_projection::override_acquired_site_facts(facts, live_oid);
        scalar_projection::take_site_source_reads();
        let mut query_budget = CodeQueryExecutionBudget::default();
        let mut diagnostics = Vec::new();
        let mut profile = None;
        let mut acquisition = scalar_projection::SiteAcquisition {
            budget: &mut query_budget,
            scan_ledger: None,
            limits: CodeQueryExecutionLimits::default(),
            diagnostics: &mut diagnostics,
            cache_profile: &mut profile,
        };
        let mut cache =
            scalar_projection::SiteValueCache::new(ExecutionMemoryBudget::new(1_000_000, None));
        let live_result = cache.field_with_acquisition(
            workspace.analyzer(),
            &stale,
            &mut SeedMemo::default(),
            None,
            Some(&mut acquisition),
            None,
        );
        assert!(
            matches!(
                live_result,
                Ok(Err(CodeQueryRowFieldUnknownReason::SiteValue(_)))
            ),
            "{live_result:?}"
        );
        assert_eq!(scalar_projection::take_site_source_reads(), 0);
        let scanned = query_budget.scanned_files;
        let mut acquisition = scalar_projection::SiteAcquisition {
            budget: &mut query_budget,
            scan_ledger: None,
            limits: CodeQueryExecutionLimits::default(),
            diagnostics: &mut diagnostics,
            cache_profile: &mut profile,
        };
        assert!(matches!(
            cache.field_with_acquisition(
                workspace.analyzer(),
                &stale,
                &mut SeedMemo::default(),
                None,
                Some(&mut acquisition),
                None,
            ),
            Ok(Err(CodeQueryRowFieldUnknownReason::SiteValue(_)))
        ));
        assert_eq!(query_budget.scanned_files, scanned);
        let mut builder = PresentationWindowBuilder::new(
            std::slice::from_ref(&stale),
            Some(RetentionBudget::for_test_capacity(1_000_000)),
        )
        .unwrap();
        assert!(matches!(
            builder.observe_selected_source(
                workspace.analyzer(),
                &file,
                "pub fn run() { crate::target(\"new\"); }\n",
                None
            ),
            Err(PreparationError::Snapshot(_))
        ));
        let updated = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        let mut cache =
            scalar_projection::SiteValueCache::new(ExecutionMemoryBudget::new(1_000_000, None));
        assert!(matches!(
            cache.field(updated.analyzer(), &stale, &mut SeedMemo::default(), None),
            Ok(Err(CodeQueryRowFieldUnknownReason::SiteValue(_)))
        ));
        let mut builder = PresentationWindowBuilder::new(
            std::slice::from_ref(&stale),
            Some(RetentionBudget::for_test_capacity(1_000_000)),
        )
        .unwrap();
        assert!(matches!(
            builder.observe_selected_source(
                updated.analyzer(),
                &file,
                "pub fn run() { crate::target(\"new\"); }\n",
                None
            ),
            Err(PreparationError::Snapshot(_))
        ));
    }

    #[test]
    fn non_utf8_caller_uses_original_blob_identity_for_site_values() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='raw_caller'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "pub mod caller;\npub fn target(value: &str) {}\n",
            )
            .file("src/caller.rs", "placeholder")
            .build();
        let original = b"// legacy byte: \xff\npub fn run() { crate::target(\"old\"); }\n";
        std::fs::write(project.root().join("src/caller.rs"), original).unwrap();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        let query = CodeQuery::from_sexp("(call-input :parameter-index 0 (call-sites-to (enclosing-decl (function :name \"target\"))))").unwrap();
        let rendered = execute_workspace(&workspace, &flow, &query);
        assert_eq!(rendered.results.len(), 1, "{rendered:#?}");
        assert!(
            matches!(
                rendered.results[0].value.row().field("site.value"),
                Ok(Some(CodeQueryRowScalarRef::SiteValue(
                    results::SiteConstantRef::Str("old")
                )))
            ),
            "{rendered:#?}"
        );
        let unit = execute_code_query_unit_only_in_scope(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace(),
        );
        assert_eq!(unit.rows.len(), 1, "{unit:#?}");
        assert!(
            matches!(
                unit.rows[0].item.field("site.value"),
                Ok(Some(CodeQueryRowScalarRef::SiteValue(
                    results::SiteConstantRef::Str("old")
                )))
            ),
            "{unit:#?}"
        );
        let scope = AnalyzerQueryScope::new(workspace.analyzer());
        let stale = execute_query_rows_with_finalizer(
            workspace.analyzer(),
            scope.token(),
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
            CaptureSiteRow,
        );
        drop(scope);
        let mut grown = original.to_vec();
        grown.extend(std::iter::repeat_n(b' ', original.len() * 5));
        std::fs::write(project.root().join("src/caller.rs"), grown).unwrap();
        let mut builder = PresentationWindowBuilder::new(
            std::slice::from_ref(&stale),
            Some(RetentionBudget::for_test_capacity(1_000_000)),
        )
        .unwrap();
        assert!(matches!(
            builder.observe_selected_source(
                workspace.analyzer(),
                &project.file("src/caller.rs"),
                &String::from_utf8_lossy(original),
                None,
            ),
            Err(PreparationError::Snapshot(_))
        ));
        let changed = b"// legacy byte: \xff\npub fn run() { crate::target(\"new\"); }\n";
        std::fs::write(project.root().join("src/caller.rs"), changed).unwrap();
        let live_project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='raw_live'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/caller.rs", "placeholder")
            .build();
        std::fs::write(live_project.root().join("src/caller.rs"), changed).unwrap();
        let live_workspace = live_project.workspace_analyzer(AnalyzerConfig::default());
        let provider = live_workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Rust)
            .unwrap();
        let facts = provider
            .structural_facts(&live_project.file("src/caller.rs"))
            .unwrap();
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, changed).unwrap();
        scalar_projection::override_acquired_site_facts(facts, oid);
        let mut query_budget = CodeQueryExecutionBudget::default();
        let mut diagnostics = Vec::new();
        let mut profile = None;
        let mut acquisition = scalar_projection::SiteAcquisition {
            budget: &mut query_budget,
            scan_ledger: None,
            limits: CodeQueryExecutionLimits::default(),
            diagnostics: &mut diagnostics,
            cache_profile: &mut profile,
        };
        let mut cache =
            scalar_projection::SiteValueCache::new(ExecutionMemoryBudget::new(1_000_000, None));
        assert!(matches!(
            cache.field_with_acquisition(
                workspace.analyzer(),
                &stale,
                &mut SeedMemo::default(),
                None,
                Some(&mut acquisition),
                None
            ),
            Ok(Err(CodeQueryRowFieldUnknownReason::SiteValue(_)))
        ));
    }

    #[test]
    fn refused_caller_site_does_not_spend_join_acquisition_budget() {
        let source = "def target(value):\n    return value\ndef run():\n    target(\"same\")\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("a.py", source)
            .file("z.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        let site = "(call-input :parameter-index 0 (call-sites-from (enclosing-decl (function :name \"run\"))))";
        let rejected = format!("(where \"a.py\" {site})");
        let admitted = format!("(where \"z.py\" {site})");
        let query = CodeQuery::from_sexp(&rejected).unwrap();
        let scope = AnalyzerQueryScope::new(workspace.analyzer());
        let mut stale = execute_query_rows_with_finalizer(
            workspace.analyzer(),
            scope.token(),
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
            CaptureSiteRow,
        );
        let file = project.file("a.py");
        file.write(format!("def run():\n    {} = 1\n", "x".repeat(20_000)))
            .unwrap();
        let updated = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        assert!(source_admission_refused(updated.analyzer(), &file));
        // Simulate a retained incoming site with no caller facts. Its selected
        // revision is still represented, so acquisition would hit the limit.
        stale.traces.clear();
        let PipelineValue::ExpressionSite(site) = &mut stale.value else {
            panic!("site")
        };
        site.call_site.8 = indexed_caller_revision(updated.analyzer(), &file);
        assert!(matches!(site.call_site.8, CallerRevision::Known(_)));
        let mut query_budget = CodeQueryExecutionBudget::default();
        let mut diagnostics = Vec::new();
        let mut profile = None;
        let mut acquisition = scalar_projection::SiteAcquisition {
            budget: &mut query_budget,
            scan_ledger: None,
            limits: CodeQueryExecutionLimits {
                max_scanned_files: 0,
                ..Default::default()
            },
            diagnostics: &mut diagnostics,
            cache_profile: &mut profile,
        };
        scalar_projection::take_site_file_loads();
        scalar_projection::take_site_source_reads();
        let mut cache =
            scalar_projection::SiteValueCache::new(ExecutionMemoryBudget::new(1_000_000, None));
        assert!(matches!(
            cache.field_with_acquisition(
                updated.analyzer(),
                &stale,
                &mut SeedMemo::default(),
                None,
                Some(&mut acquisition),
                None,
            ),
            Ok(Err(CodeQueryRowFieldUnknownReason::SiteValue(_)))
        ));
        assert_eq!(scalar_projection::take_site_file_loads(), 0);
        assert_eq!(scalar_projection::take_site_source_reads(), 0);
        assert_eq!(query_budget.scanned_files, 0);
        assert!(diagnostics.is_empty());

        let mut builder = PresentationWindowBuilder::new(
            std::slice::from_ref(&stale),
            Some(RetentionBudget::for_test_capacity(1_000_000)),
        )
        .unwrap();
        builder
            .observe_selected_source(updated.analyzer(), &file, source, None)
            .unwrap();
        assert!(matches!(
            &builder.window.slots[0]
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .value,
            SiteValueView::Unknown { .. }
        ));
        drop(builder);

        super::super::join::append_right_row_for_test(stale.clone(), 1);
        let joined = CodeQuery::from_sexp(&format!(
            "(join :kind inner :on (site.value site.value) :left {admitted} :right (union {rejected} {admitted}))"
        )).unwrap();
        let result = execute_workspace(&updated, &flow, &joined);
        assert_eq!(result.results.len(), 1, "{result:#?}");
        assert!(
            matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
            "{result:#?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code()
                    == CodeQueryDiagnosticCode::SourceAdmissionRefused),
            "{result:#?}"
        );
        assert!(!result.truncated, "{result:#?}");
        super::super::join::append_right_row_for_test(stale, 0);
        let without_admitted_scan = execute_workspace(&updated, &flow, &joined);
        assert!(
            without_admitted_scan.truncated,
            "{without_admitted_scan:#?}"
        );
    }

    #[test]
    fn held_argument_then_caller_sites_acquire_once_per_file_revision() {
        const CALLER: &str = "use crate::target;\npub fn run() { target(\"old\"); target(\"old\"); target(\"old\"); }\n";
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='mixed_sites'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "pub mod caller;\npub fn target(value: &str) {}\n",
            )
            .file("src/caller.rs", CALLER)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        let capture = |source: &str| {
            let query = CodeQuery::from_sexp(source).unwrap();
            let scope = AnalyzerQueryScope::new(workspace.analyzer());
            execute_query_rows_with_finalizer(
                workspace.analyzer(),
                scope.token(),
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
                CaptureSiteRows,
            )
        };
        let arguments = capture(
            "(call-arguments (call-argument-groups (call-shape (call :callee (name \"target\")))))",
        );
        let sites = capture(
            "(call-input :parameter-index 0 (call-sites-to (enclosing-decl (function :name \"target\"))))",
        );
        assert_eq!(arguments.len(), 3);
        assert_eq!(sites.len(), 3);
        let file = project.file("src/caller.rs");
        assert!(sites.iter().all(|row| {
            matches!(caller_revision(row), CallerRevision::Known(_))
                && site_revisions(row, &file, selected_site(row).unwrap().3)
                    .next()
                    .is_none()
        }));
        let memory = ExecutionMemoryBudget::new(8 * 1024 * 1024, None);
        let mut cache = scalar_projection::SiteValueCache::new(memory.clone());
        let mut query_budget = CodeQueryExecutionBudget::default();
        let mut scan_ledger = SeedScanLedger::default();
        let mut diagnostics = Vec::new();
        let mut profile = None;
        scalar_projection::take_site_file_loads();
        scalar_projection::take_site_source_reads();
        for row in &arguments {
            let mut acquisition = scalar_projection::SiteAcquisition {
                budget: &mut query_budget,
                scan_ledger: Some(&mut scan_ledger),
                limits: CodeQueryExecutionLimits::default(),
                diagnostics: &mut diagnostics,
                cache_profile: &mut profile,
            };
            assert!(matches!(
                cache.field_with_acquisition(
                    workspace.analyzer(),
                    row,
                    &mut SeedMemo::default(),
                    None,
                    Some(&mut acquisition),
                    None
                ),
                Ok(Ok(Some(CodeQueryRowScalarRef::SiteValue(
                    results::SiteConstantRef::Str("old")
                ))))
            ));
        }
        let held_bytes = memory.local_live_bytes();
        // Exercise the independently allocated acquisition too: it must be
        // charged once and released with this file window.
        let other_project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='mixed_sites_other'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/caller.rs", CALLER)
            .build();
        let other = other_project.workspace_analyzer(AnalyzerConfig::default());
        let facts = other
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Rust)
            .and_then(|provider| provider.structural_facts(&other_project.file("src/caller.rs")))
            .unwrap();
        let held = site_revisions(
            &arguments[0],
            &file,
            selected_site(&arguments[0]).unwrap().3,
        )
        .next()
        .unwrap();
        assert!(!std::ptr::eq(held, facts.as_ref()));
        scalar_projection::override_acquired_site_facts(
            facts,
            workspace.analyzer().indexed_blob_oid(&file).unwrap(),
        );
        let mut retained = None;
        for row in &sites {
            let mut acquisition = scalar_projection::SiteAcquisition {
                budget: &mut query_budget,
                scan_ledger: Some(&mut scan_ledger),
                limits: CodeQueryExecutionLimits::default(),
                diagnostics: &mut diagnostics,
                cache_profile: &mut profile,
            };
            assert!(matches!(
                cache.field_with_acquisition(
                    workspace.analyzer(),
                    row,
                    &mut SeedMemo::default(),
                    None,
                    Some(&mut acquisition),
                    None
                ),
                Ok(Ok(Some(CodeQueryRowScalarRef::SiteValue(
                    results::SiteConstantRef::Str("old")
                ))))
            ));
            let bytes = memory.local_live_bytes();
            assert!(bytes > held_bytes);
            if let Some(previous) = retained {
                assert_eq!(bytes, previous);
            }
            retained = Some(bytes);
        }
        assert_eq!(
            query_budget.scanned_files, 1,
            "held verification and caller acquisition share the scan grant"
        );
        assert_eq!(scalar_projection::take_site_file_loads(), 1);
        assert_eq!(scalar_projection::take_site_source_reads(), 1);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        drop(cache);
        assert_eq!(memory.local_live_bytes(), 0);

        // Starting from a no-held expression must not read the source again
        // after the bounded receiver acquisition has already verified it.
        let mut cache = scalar_projection::SiteValueCache::new(memory.clone());
        let mut budget = CodeQueryExecutionBudget::default();
        let mut diagnostics = Vec::new();
        let mut profile = None;
        scalar_projection::take_site_source_reads();
        for row in &sites {
            let mut acquisition = scalar_projection::SiteAcquisition {
                budget: &mut budget,
                scan_ledger: None,
                limits: CodeQueryExecutionLimits {
                    max_scanned_files: 1,
                    ..Default::default()
                },
                diagnostics: &mut diagnostics,
                cache_profile: &mut profile,
            };
            assert!(matches!(
                cache.field_with_acquisition(
                    workspace.analyzer(),
                    row,
                    &mut SeedMemo::default(),
                    None,
                    Some(&mut acquisition),
                    None
                ),
                Ok(Ok(Some(CodeQueryRowScalarRef::SiteValue(
                    results::SiteConstantRef::Str("old")
                ))))
            ));
        }
        let extra_reads = scalar_projection::take_site_source_reads();
        assert_eq!(
            budget.scanned_files + extra_reads,
            1,
            "one total source acquisition"
        );
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        drop(cache);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn stale_site_checks_are_cached_per_file_and_revision() {
        const OLD: &str = "def sink(value):\n    return value\ndef run():\n    sink(\"old\")\n    sink(\"old\")\n    sink(\"old\")\n";
        const NEW: &str = "def sink(value):\n    return value\ndef run():\n    sink(\"new\")\n    sink(\"new\")\n    sink(\"new\")\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("a.py", OLD)
            .file("b.py", OLD)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let files = [project.file("a.py"), project.file("b.py")];
        let query = CodeQuery::from_sexp(
            "(call-arguments (call-argument-groups (call-shape (call :callee (name \"sink\")))))",
        )
        .unwrap();
        let scope = AnalyzerQueryScope::new(workspace.analyzer());
        let rows = execute_query_rows_with_finalizer(
            workspace.analyzer(),
            scope.token(),
            None,
            Some(&workspace),
            Some((&brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new()).into()),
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
            CaptureSiteRows,
        );
        assert_eq!(rows.len(), 6);
        for file in &files {
            file.write(NEW).unwrap();
        }
        let updated = workspace.update(&files.iter().cloned().collect());
        let budget = ExecutionMemoryBudget::new(1_000_000, None);
        let order = scalar_projection::group_site_items(
            &rows,
            |row| selected_site(row).map(|(file, _, _, _)| file),
            budget.clone(),
            &mut SeedMemo::default(),
            None,
        )
        .unwrap();
        scalar_projection::take_site_source_reads();
        scalar_projection::take_site_file_loads();
        let mut cache = scalar_projection::SiteValueCache::new(budget);
        for &index in &order.indices {
            assert!(matches!(
                cache.field(
                    updated.analyzer(),
                    &rows[index],
                    &mut SeedMemo::default(),
                    None
                ),
                Ok(Err(CodeQueryRowFieldUnknownReason::SiteValue(_)))
            ));
        }
        assert_eq!(scalar_projection::take_site_file_loads(), 2);
        assert_eq!(scalar_projection::take_site_source_reads(), 2);
        let mut current = rows[*order.indices.last().unwrap()].clone();
        let file = selected_site(&current).unwrap().0.clone();
        let facts = updated
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Python)
            .and_then(|provider| provider.structural_facts(&file))
            .unwrap();
        let PipelineValue::CallArgument(argument) = &mut current.value else {
            panic!("argument")
        };
        argument.shape.facts = Some(facts);
        argument.shape.seed = None;
        current.traces.clear();
        assert!(matches!(
            cache.field(updated.analyzer(), &current, &mut SeedMemo::default(), None),
            Ok(Ok(Some(CodeQueryRowScalarRef::SiteValue(
                results::SiteConstantRef::Str("new")
            ))))
        ));
        assert_eq!(
            scalar_projection::take_site_source_reads(),
            1,
            "a different revision is checked"
        );
        let stale = &rows[*order.indices.last().unwrap()];
        assert!(matches!(
            cache.field(updated.analyzer(), stale, &mut SeedMemo::default(), None),
            Ok(Err(CodeQueryRowFieldUnknownReason::SiteValue(_)))
        ));
        assert_eq!(
            scalar_projection::take_site_source_reads(),
            0,
            "the earlier failed revision stays cached"
        );
    }

    #[test]
    fn same_width_edit_withholds_stale_site_key_and_anti_absence() {
        const OLD: &str = "def sink(value):\n    return value\ndef run():\n    sink(\"old\")\n";
        const NEW: &str = "def sink(value):\n    return value\ndef run():\n    sink(\"new\")\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", OLD)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("app.py");
        let query_text =
            "(call-arguments (call-argument-groups (call-shape (call :callee (name \"sink\")))))";
        let query = CodeQuery::from_sexp(query_text).unwrap();
        let scope = AnalyzerQueryScope::new(workspace.analyzer());
        let mut stale = execute_query_rows_with_finalizer(
            workspace.analyzer(),
            scope.token(),
            None,
            Some(&workspace),
            Some((&brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new()).into()),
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
            CaptureSiteRow,
        );
        // Refuse the source snapshot before calling the provider, even with
        // the row's selected facts already held.
        scalar_projection::take_site_source_reads();
        let mut cache = scalar_projection::SiteValueCache::new(ExecutionMemoryBudget::new(
            scalar_projection::site_window_overhead(&file) + OLD.len() - 1,
            None,
        ));
        assert!(matches!(
            cache.field(workspace.analyzer(), &stale, &mut SeedMemo::default(), None),
            Err(scalar_projection::SiteReadError::Memory(_))
        ));
        assert_eq!(scalar_projection::take_site_source_reads(), 0);
        let error = super::super::pipeline::predicate_with_site_budget_for_test(
            workspace.analyzer(),
            &stale,
            ExecutionMemoryBudget::new(
                scalar_projection::site_window_overhead(&file) + OLD.len() - 1,
                None,
            ),
        )
        .unwrap_err();
        assert!(matches!(error, scalar_projection::SiteReadError::Memory(_)));
        assert_eq!(scalar_projection::take_site_source_reads(), 0);
        let PipelineValue::CallArgument(argument) = &mut stale.value else {
            panic!("argument")
        };
        argument.shape.facts = None;
        let mut cache =
            scalar_projection::SiteValueCache::new(ExecutionMemoryBudget::new(1_000_000, None));
        assert!(matches!(
            cache.field(workspace.analyzer(), &stale, &mut SeedMemo::default(), None),
            Ok(Ok(Some(CodeQueryRowScalarRef::SiteValue(
                results::SiteConstantRef::Str("old")
            ))))
        ));
        let mut unanchored = stale.clone();
        if let PipelineValue::CallArgument(argument) = &mut unanchored.value {
            argument.shape.seed = None;
        }
        unanchored.traces.clear();
        let mut cache =
            scalar_projection::SiteValueCache::new(ExecutionMemoryBudget::new(1_000_000, None));
        assert!(matches!(
            cache.field(
                workspace.analyzer(),
                &unanchored,
                &mut SeedMemo::default(),
                None
            ),
            Ok(Err(CodeQueryRowFieldUnknownReason::SiteValue(_)))
        ));
        let mut missing = PresentationWindowBuilder::new(
            std::slice::from_ref(&unanchored),
            Some(RetentionBudget::for_test_capacity(1024 * 1024)),
        )
        .unwrap();
        missing
            .observe_selected_source(workspace.analyzer(), &file, OLD, None)
            .unwrap();
        assert!(matches!(
            &missing.window.slots[0]
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .value,
            SiteValueView::Unknown {
                cause: site_context::UnknownValueCauseView::NotAnalyzed { .. }
            }
        ));
        file.write(NEW).unwrap();
        let updated = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        let mut cache =
            scalar_projection::SiteValueCache::new(ExecutionMemoryBudget::new(1_000_000, None));
        assert!(matches!(
            cache.field(updated.analyzer(), &stale, &mut SeedMemo::default(), None),
            Ok(Err(CodeQueryRowFieldUnknownReason::SiteValue(_)))
        ));

        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut builder =
            PresentationWindowBuilder::new(std::slice::from_ref(&stale), Some(owner)).unwrap();
        assert!(matches!(
            builder.observe_selected_source(updated.analyzer(), &file, NEW, None),
            Err(PreparationError::Snapshot(_))
        ));
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        for kind in ["inner", "anti"] {
            super::super::join::replace_right_row_for_test(stale.clone());
            let joined = CodeQuery::from_sexp(&format!(
                "(join :kind {kind} :on (site.value site.value) :left {query_text} :right {query_text})"
            )).unwrap();
            let result = execute_workspace(&updated, &flow, &joined);
            assert!(result.results.is_empty(), "{kind}: {result:#?}");
            assert!(
                matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
                "{kind}: {result:#?}"
            );
        }
    }

    struct MixedSelectedFacts(Arc<FileFacts>);

    impl QueryRowsFinalizer for MixedSelectedFacts {
        type Output = DetailedCodeQueryResult;

        fn unexecuted(self, result: DetailedCodeQueryResult) -> Self::Output {
            panic!("fixture did not execute: {result:?}")
        }

        fn finish(
            self,
            mut rows: ExecutedQueryRows<'_>,
            context: QueryFinalizationContext<'_, '_>,
        ) -> Self::Output {
            assert_eq!(rows.execution.rows.len(), 2, "two files reach presentation");
            let mut replaced = 0;
            for row in &mut rows.execution.rows {
                if let PipelineValue::CallArgument(argument) = &mut row.value
                    && argument.shape.report.outcome.file.rel_path()
                        == std::path::Path::new("app.py")
                {
                    // Real normalized facts from source B emulate a provider
                    // returning a different snapshot for a selected source A.
                    argument.shape.facts = Some(Arc::clone(&self.0));
                    replaced += 1;
                }
            }
            assert!(replaced > 0, "exercise a selected written argument");
            present_query_rows(rows, context)
        }
    }

    struct OtherRowTraceFacts(Arc<FileFacts>);

    impl QueryRowsFinalizer for OtherRowTraceFacts {
        type Output = DetailedCodeQueryResult;

        fn unexecuted(self, result: DetailedCodeQueryResult) -> Self::Output {
            panic!("fixture did not execute: {result:?}")
        }

        fn finish(
            self,
            mut rows: ExecutedQueryRows<'_>,
            context: QueryFinalizationContext<'_, '_>,
        ) -> Self::Output {
            assert_eq!(rows.execution.rows.len(), 2, "two files reach presentation");
            let selected = rows
                .execution
                .rows
                .iter()
                .find(|row| {
                    matches!(&row.value, PipelineValue::CallArgument(argument)
                    if argument.shape.report.outcome.file.rel_path()
                        == std::path::Path::new("app.py"))
                })
                .expect("selected app.py demand");
            let mut seed = selected
                .traces
                .first()
                .expect("real query trace")
                .seed
                .as_ref()
                .clone();
            assert_eq!(seed.file.rel_path(), std::path::Path::new("app.py"));
            assert_ne!(seed.facts.source(), self.0.source());
            seed.facts = self.0;
            let other = rows
                .execution
                .rows
                .iter_mut()
                .find(|row| {
                    matches!(&row.value, PipelineValue::CallArgument(argument)
                    if argument.shape.report.outcome.file.rel_path()
                        == std::path::Path::new("other.py"))
                })
                .expect("other.py row with its own unaffected demand");
            // Keep app.py's selected demand facts intact. Its contradictory
            // snapshot exists only on another row's trace for the same file.
            other.traces.first_mut().expect("other row trace").seed = Arc::new(seed);
            present_query_rows(rows, context)
        }
    }

    #[test]
    #[hardwon("#14068: site preparation mixed selected facts with another retained source")]
    fn snapshot_mismatch_omits_unpublished_site_batch_before_finalizing() {
        assert_snapshot_mismatch(MixedSelectedFacts);
    }

    #[test]
    fn other_row_trace_snapshot_mismatch_omits_unpublished_site_batch() {
        assert_snapshot_mismatch(OtherRowTraceFacts);
    }

    fn assert_snapshot_mismatch<F>(make_finalizer: impl FnOnce(Arc<FileFacts>) -> F)
    where
        F: QueryRowsFinalizer<Output = DetailedCodeQueryResult>,
    {
        const SOURCE_A: &str =
            "def sink(value):\n    return value\ndef use():\n    sink(\"old\")\n";
        const SOURCE_B: &str =
            "def sink(value):\n    return value\ndef use():\n    sink(\"new\")\n";
        let selected = InlineTestProject::with_language(Language::Python)
            .file("app.py", SOURCE_A)
            .file("other.py", "def other_use():\n    sink(\"kept\")\n")
            .build();
        let changed = InlineTestProject::with_language(Language::Python)
            .file("app.py", SOURCE_B)
            .build();
        let workspace = selected.workspace_analyzer(AnalyzerConfig::default());
        let changed_workspace = changed.workspace_analyzer(AnalyzerConfig::default());
        let changed_file = changed_workspace
            .analyzer()
            .analyzed_files()
            .into_iter()
            .find(|file| file.rel_path().to_string_lossy() == "app.py")
            .expect("changed file");
        let facts = changed_workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Python)
            .and_then(|provider| provider.structural_facts(&changed_file))
            .expect("real normalized source B");
        assert_eq!(facts.source(), SOURCE_B);
        let query = CodeQuery::from_sexp(
            "(call-arguments (call-argument-groups (call-shape (call :callee (name \"sink\")))))",
        )
        .expect("query");
        let scope = AnalyzerQueryScope::new(workspace.analyzer());
        let mut keys = Vec::new();
        let result = execute_query_rows_with_finalizer(
            workspace.analyzer(),
            scope.token(),
            None,
            Some(&workspace),
            Some((&brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new()).into()),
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
            Some(&mut keys),
            None,
            EdgeTraversalCache::default(),
            OwnerProofEligibility::QueryResult,
            make_finalizer(facts),
        );
        assert!(
            result.result.results.is_empty(),
            "no contradictory positive row: {result:?}"
        );
        assert!(result.evidence.is_empty());
        assert!(keys.is_empty());
        assert!(result.result.truncated);
        assert_ne!(result.reuse, ReuseVerdict::Content);
        let refusal = result
            .result
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::SemanticResultsOmitted)
            .expect("typed source refusal");
        assert_eq!(
            refusal.incompleteness(),
            Incompleteness::Operational(DerivationExecutionCause::Snapshot)
        );
        assert!(
            refusal.withheld_rows_path().is_none(),
            "whole-batch omission cannot certify absence in other.py"
        );
        assert!(result.result.diagnostics.iter().all(|diagnostic| !matches!(
            diagnostic.code(),
            CodeQueryDiagnosticCode::PresentationRowsRefused
                | CodeQueryDiagnosticCode::PresentationOwnerUnavailable
        )));
    }
}
