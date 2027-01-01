use super::*;
use crate::analyzer::CodeUnitType;
use brokk_bifrost_rql_api::structural::results::{UndecidedCallSite, UndecidedCallSites};
use std::ops::ControlFlow;

use crate::structural::execution::plan::StepOutputCap;

use crate::analyzer::semantic::workspace_oracle::runtime_values::RuntimeReadCause;
use crate::analyzer::semantic::{
    RuntimeKeyedReadEndpoint, RuntimeKeyedReadFilter, RuntimeKeyedReadKeyKind,
    RuntimeKeyedReadResult, SemanticOutcome,
};
use crate::query::QueryStepOp;
use crate::query::ResolvedCallReceiverType;
use crate::query::{
    AbsentMemberProofFilter, QueryRowLiteral, QueryRowPredicate, QueryRowPredicateOp,
    QueryRowPredicateOperand,
};

const MAX_OCCURRENCE_SPELLING_BYTES: usize = 256;
const CERTIFIED_SPAN_BYTES: usize =
    std::mem::size_of::<(usize, usize, Box<str>)>() + 4 * std::mem::size_of::<usize>();

pub(super) struct OccurrenceTargetSummary {
    certified_spans: Option<BTreeSet<(usize, usize, Box<str>)>>,
    certified_reservation: MemoryReservation,
    primary: Option<(usize, usize, CodeQueryRange)>,
    spelling: String,
    label: Option<&'static str>,
    observations: usize,
    unplaced_observations: usize,
    retained_charge: Option<(MemoryReservation, Arc<ExecutionMemoryBudget>)>,
}

fn write_bounded_spelling(out: &mut String, spelling: &str) {
    out.clear();
    brokk_bifrost_core::bounded_output::write_bounded_single_line(
        out,
        spelling,
        MAX_OCCURRENCE_SPELLING_BYTES,
    )
    .expect("String fmt::Write is infallible");
    debug_assert!(out.len() <= MAX_OCCURRENCE_SPELLING_BYTES);
}

fn bounded_spelling(spelling: &str) -> String {
    let mut out = String::with_capacity(MAX_OCCURRENCE_SPELLING_BYTES);
    write_bounded_spelling(&mut out, spelling);
    out
}

impl OccurrenceTargetSummary {
    fn clear_certified_spans(&mut self) {
        self.certified_spans = None;
        self.certified_reservation.release_all();
    }

    // Returns true only when optional memory pressure declined the certificate.
    fn certify_span(&mut self, span: (usize, usize), spelling: &str) -> bool {
        let Some(spans) = &self.certified_spans else {
            return false;
        };
        if spans
            .iter()
            .any(|(start, end, raw)| (*start, *end) == span && raw.as_ref() == spelling)
        {
            return false;
        }
        if spans.len() >= 256 {
            self.clear_certified_spans();
            return false;
        }
        if let Some((_, budget)) = &self.retained_charge {
            match budget.try_reserve_optional(CERTIFIED_SPAN_BYTES.saturating_add(spelling.len())) {
                Ok(mut reservation) => {
                    reservation.take_into(&mut self.certified_reservation);
                    self.certified_spans
                        .as_mut()
                        .expect("certificate exists")
                        .insert((span.0, span.1, spelling.into()));
                }
                Err(_) => {
                    self.clear_certified_spans();
                    return true;
                }
            }
        } else {
            self.certified_spans
                .as_mut()
                .expect("certificate exists")
                .insert((span.0, span.1, spelling.into()));
        }
        false
    }

    #[cfg(test)]
    pub(super) fn with_capacity() -> Self {
        Self {
            certified_spans: Some(BTreeSet::new()),
            certified_reservation: MemoryReservation::empty(),
            primary: None,
            spelling: String::with_capacity(MAX_OCCURRENCE_SPELLING_BYTES),
            label: None,
            observations: 0,
            unplaced_observations: 0,
            retained_charge: None,
        }
    }

    fn with_reservation(
        reservation: MemoryReservation,
        memory_budget: Arc<ExecutionMemoryBudget>,
    ) -> Self {
        Self {
            certified_spans: Some(BTreeSet::new()),
            certified_reservation: MemoryReservation::empty(),
            primary: None,
            spelling: String::with_capacity(MAX_OCCURRENCE_SPELLING_BYTES),
            label: None,
            observations: 0,
            unplaced_observations: 0,
            retained_charge: Some((reservation, memory_budget)),
        }
    }

    #[cfg(test)]
    pub(super) fn record(&mut self, span: Option<(usize, usize, CodeQueryRange)>, spelling: &str) {
        self.record_with_label(span, spelling, None);
    }

    pub(super) fn record_with_label(
        &mut self,
        span: Option<(usize, usize, CodeQueryRange)>,
        spelling: &str,
        label: Option<&'static str>,
    ) {
        self.observations = self.observations.saturating_add(1);
        if let Some((start, end, range)) = span {
            match self.primary {
                None => {
                    self.primary = Some((start, end, range));
                    write_bounded_spelling(&mut self.spelling, spelling);
                    self.label = label;
                }
                Some((current_start, current_end, _))
                    if (start, end) < (current_start, current_end) =>
                {
                    self.primary = Some((start, end, range));
                    write_bounded_spelling(&mut self.spelling, spelling);
                    self.label = label;
                }
                Some((current_start, current_end, _))
                    if (start, end) == (current_start, current_end) =>
                {
                    let candidate = bounded_spelling(spelling);
                    if (&candidate, label) < (&self.spelling, self.label) {
                        self.spelling = candidate;
                        self.label = label;
                    }
                }
                Some(_) => {}
            }
        } else {
            self.unplaced_observations = self.unplaced_observations.saturating_add(1);
            if self.primary.is_none() {
                if self.unplaced_observations == 1 {
                    write_bounded_spelling(&mut self.spelling, spelling);
                    self.label = label;
                } else {
                    let candidate = bounded_spelling(spelling);
                    if (&candidate, label) < (&self.spelling, self.label) {
                        self.spelling = candidate;
                        self.label = label;
                    }
                }
            }
        }
    }
}

// The execution cause alone cannot distinguish two failed reads (including
// two deterministic content gaps). Keep exactly the bounded diagnostic text
// that result assembly would have distinguished before grouping.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum OccurrenceGap {
    Target(&'static str),
    Selection,
    TraceUnavailable,
    TraceRead(brokk_bifrost_core::bounded_output::BoundedProse),
}

impl OccurrenceGap {
    fn code(&self) -> CodeQueryDiagnosticCode {
        match self {
            Self::Target(_) => CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            _ => CodeQueryDiagnosticCode::ResolutionTraceIncomplete,
        }
    }

    fn status(&self) -> &str {
        match self {
            Self::Target(status) => status,
            Self::Selection => "candidate selection incomplete",
            Self::TraceUnavailable => "candidate trace unavailable",
            Self::TraceRead(_) => "incomplete after a failed read",
        }
    }
}

pub(super) type OccurrenceTargetGroups = BTreeMap<
    (ProjectFile, OccurrenceGap, Option<DerivationExecutionCause>),
    OccurrenceTargetSummary,
>;

pub(super) fn occurrence_target_gap_site(
    file: &ProjectFile,
    gap: &OccurrenceGap,
    start_byte: usize,
    end_byte: usize,
    spelling: &str,
    range: &CodeQueryRange,
) -> Option<GapSite> {
    let path = WorkspaceRelativePath::try_from_path(file.rel_path()).ok()?;
    let location = brokk_bifrost_rql_api::structural::results::gap_site_location(
        None, range, start_byte, end_byte,
    );
    // The display site retains lines, not columns. Keep the column before
    // the bounded failure text so long reasons cannot merge same-line sites.
    let cause = if let OccurrenceGap::TraceRead(message) = gap {
        brokk_bifrost_core::bounded_prose!("{}:{}: {message}", range.start_line, range.start_column)
    } else {
        let status = gap.status();
        brokk_bifrost_core::bounded_prose!(
            "occurrence target resolution is {status} at {}:{} for `{spelling}` ({})",
            range.start_line,
            range.start_column,
            path.as_str()
        )
    };
    GapSite::site(path, location, cause.as_str())
}

pub(super) fn occurrence_target_group_bytes(
    groups: &OccurrenceTargetGroups,
    file: &ProjectFile,
) -> usize {
    occurrence_target_group_bytes_with_prose(
        groups,
        file,
        brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES.saturating_mul(2),
    )
}

fn occurrence_target_group_bytes_with_prose(
    groups: &OccurrenceTargetGroups,
    file: &ProjectFile,
    prose_bytes: usize,
) -> usize {
    let path_bytes = rel_path_string(file).len();
    let group_bytes = btree_node_charge(groups)
        .saturating_add(file.retained_parts().2)
        .saturating_add(MAX_OCCURRENCE_SPELLING_BYTES);
    let retained_bytes = std::mem::size_of::<CodeQueryDiagnostic>()
        .saturating_add(prose_bytes)
        .saturating_add(path_bytes.saturating_mul(2))
        .saturating_add(std::mem::size_of::<String>() + std::mem::size_of::<usize>())
        .saturating_add(UndecidedCallSites::allocation_overhead());
    group_bytes.saturating_add(retained_bytes)
}

pub(super) fn record_occurrence_target_undecided(
    groups: &mut OccurrenceTargetGroups,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    row: &brokk_bifrost_analysis::analyzer::structural::occurrence_rows::OccurrenceRow,
    analyzer: &dyn IAnalyzer,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    reuse: &mut ReuseVerdict,
) -> bool {
    record_occurrence_gap(
        groups,
        memory_budget,
        seed_cache,
        row,
        analyzer,
        diagnostics,
        reuse,
        OccurrenceGap::Target(occurrences::target_status_label(&row.target)),
        occurrence_target_execution_cause(row),
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_occurrence_gap(
    groups: &mut OccurrenceTargetGroups,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    row: &OccurrenceRow,
    analyzer: &dyn IAnalyzer,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    reuse: &mut ReuseVerdict,
    gap: OccurrenceGap,
    cause: Option<DerivationExecutionCause>,
    label: Option<&'static str>,
) -> bool {
    let file = &row.file;
    let range = &row.range;
    let spelling = row.effective_spelling();
    let path = WorkspaceRelativePath::try_from_path(file.rel_path()).ok();
    let valid_span = range.start_byte < range.end_byte
        && path.is_some()
        && range.start_line > 0
        && range.end_line > 0
        && row.start_column > 0
        && row.end_column > 0
        && (range.start_line, row.start_column) < (range.end_line, row.end_column);
    let exact_range = valid_span.then_some(CodeQueryRange {
        start_line: range.start_line,
        start_column: row.start_column,
        end_line: range.end_line,
        end_column: row.end_column,
    });
    GapCapture::record_gap_site(
        gap.code(),
        exact_range.as_ref().and_then(|exact| {
            occurrence_target_gap_site(
                file,
                &gap,
                range.start_byte,
                range.end_byte,
                spelling,
                exact,
            )
        }),
    );
    let key = (file.clone(), gap, cause);
    let group = if let Some(group) = groups.get_mut(&key) {
        group
    } else {
        // The read reason moves from the key into the diagnostic at flush.
        // Only late-formatted groups need the worst-case prose allowance.
        let bytes = match &key.1 {
            OccurrenceGap::TraceRead(message) => {
                occurrence_target_group_bytes_with_prose(groups, file, message.capacity())
            }
            _ => occurrence_target_group_bytes(groups, file),
        };
        let mut reservation = MemoryReservation::new(memory_budget.clone());
        if let Err(exceeded) = reserve_query_bytes(seed_cache, &mut reservation, bytes) {
            push_memory_budget_diagnostic(
                diagnostics,
                exceeded,
                "pipeline_occurrence_target_sites",
            );
            flush_occurrence_target_sites(groups, analyzer, diagnostics, reuse);
            // dual-write: reuse
            analyzer.mark_execution_dependent();
            reuse.join_in(EXECUTION_DEPENDENT);
            return false;
        }
        groups.entry(key).or_insert_with(|| {
            OccurrenceTargetSummary::with_reservation(reservation, memory_budget.clone())
        })
    };
    group.clear_certified_spans();
    group.record_with_label(
        exact_range.map(|exact| (range.start_byte, range.end_byte, exact)),
        spelling,
        label,
    );
    true
}

#[expect(
    clippy::too_many_arguments,
    reason = "shares the occurrence-gap recording context"
)]
pub(super) fn record_certified_python_selection_gap(
    groups: &mut OccurrenceTargetGroups,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    row: &OccurrenceRow,
    analyzer: &dyn IAnalyzer,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    reuse: &mut ReuseVerdict,
    cause: Option<DerivationExecutionCause>,
    label: Option<&'static str>,
) -> bool {
    let key = (row.file.clone(), OccurrenceGap::Selection, cause);
    let (previous, previous_reservations) = groups.get_mut(&key).map_or_else(
        || (Some(BTreeSet::new()), MemoryReservation::empty()),
        |g| {
            (
                g.certified_spans.take(),
                std::mem::replace(&mut g.certified_reservation, MemoryReservation::empty()),
            )
        },
    );
    if !record_occurrence_gap(
        groups,
        memory_budget,
        seed_cache,
        row,
        analyzer,
        diagnostics,
        reuse,
        OccurrenceGap::Selection,
        cause,
        label,
    ) {
        return false;
    }
    if let Some(group) = groups.get_mut(&key) {
        let range = &row.range;
        let valid = !row.raw_spelling.is_empty()
            && row.raw_spelling.len() <= MAX_OCCURRENCE_SPELLING_BYTES
            && range.start_byte < range.end_byte
            && range.start_line > 0
            && range.end_line > 0
            && row.start_column > 0
            && row.end_column > 0
            && (range.start_line, row.start_column) < (range.end_line, row.end_column)
            && WorkspaceRelativePath::try_from_path(row.file.rel_path()).is_ok();
        group.certified_spans = previous;
        group.certified_reservation = previous_reservations;
        let span = (range.start_byte, range.end_byte);
        if !valid {
            group.clear_certified_spans();
        } else {
            if group.certify_span(span, &row.raw_spelling) {
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
            }
        }
    }
    true
}

pub(super) fn flush_occurrence_target_sites(
    groups: &mut OccurrenceTargetGroups,
    analyzer: &dyn IAnalyzer,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    reuse: &mut ReuseVerdict,
) {
    while let Some(((file, gap, cause), group)) = groups.pop_first() {
        let status = gap.status();
        let code = gap.code();
        let selection = matches!(gap, OccurrenceGap::Selection);
        let read_gap = matches!(gap, OccurrenceGap::TraceRead(_));
        let file_language = matches!(
            gap,
            OccurrenceGap::Selection | OccurrenceGap::TraceUnavailable
        );
        if cause.is_some() {
            // dual-write: reuse
            analyzer.mark_execution_dependent();
            reuse.join_in(EXECUTION_DEPENDENT);
        }
        let path = rel_path_string(&file);
        let source = group.primary.and_then(|(start, end, range)| {
            let path = WorkspaceRelativePath::try_from_path(file.rel_path()).ok()?;
            (start < end
                && range.start_line > 0
                && range.start_column > 0
                && range.end_line > 0
                && range.end_column > 0
                && (range.start_line, range.start_column) < (range.end_line, range.end_column))
                .then(|| CodeQuerySourceSpan {
                    path: path.as_str().to_owned(),
                    range,
                    start_byte: start,
                    end_byte: end,
                })
        });
        let target_message = || match group.primary {
            Some((_, _, range)) if group.observations == 1 && group.unplaced_observations == 0 => {
                brokk_bifrost_core::bounded_prose!(
                    "occurrence target resolution is {status} at {}:{} for `{}` ({path})",
                    range.start_line,
                    range.start_column,
                    group.spelling
                )
            }
            Some((_, _, range)) if group.unplaced_observations == 0 => {
                brokk_bifrost_core::bounded_prose!(
                    "occurrence target resolution is {status} ({} observations; first at {}:{} for `{}` in {path})",
                    group.observations,
                    range.start_line,
                    range.start_column,
                    group.spelling
                )
            }
            Some((_, _, range)) => brokk_bifrost_core::bounded_prose!(
                "occurrence target resolution is {status} ({} observations, {} unplaced; first at {}:{} for `{}` in {path})",
                group.observations,
                group.unplaced_observations,
                range.start_line,
                range.start_column,
                group.spelling
            ),
            None => {
                let fallback = if group.spelling.is_empty() {
                    "unknown"
                } else {
                    group.spelling.as_str()
                };
                if group.observations == 1 {
                    brokk_bifrost_core::bounded_prose!(
                        "occurrence target resolution is {status} for `{fallback}` ({path})"
                    )
                } else {
                    brokk_bifrost_core::bounded_prose!(
                        "occurrence target resolution is {status} ({} unplaced observations; first for `{fallback}` in {path})",
                        group.observations
                    )
                }
            }
        };
        let message = if let OccurrenceGap::TraceRead(reason) = gap {
            reason
        } else if selection {
            let class = match cause {
                None => "content",
                Some(DerivationExecutionCause::Cancelled) => "operational:cancelled",
                Some(DerivationExecutionCause::Budget) => "operational:budget",
                Some(DerivationExecutionCause::Snapshot) => "operational:snapshot",
                Some(DerivationExecutionCause::Provider) => "operational:provider",
            };
            // Only bounded labels, class and counts enter the message. The
            // primary location is retained in the diagnostic's source span.
            if let Some(label) = group.label {
                let counts = if group.observations == 1 {
                    String::new()
                } else if group.unplaced_observations == 0 {
                    format!("; {} observations", group.observations)
                } else {
                    format!(
                        "; {} observations, {} unplaced",
                        group.observations, group.unplaced_observations
                    )
                };
                brokk_bifrost_core::bounded_prose!(
                    "candidate selection is incomplete: {label} ({class}{counts})"
                )
            } else if group.observations == 1 {
                brokk_bifrost_core::bounded_prose!("candidate selection is incomplete ({class})")
            } else if group.unplaced_observations == 0 {
                brokk_bifrost_core::bounded_prose!(
                    "candidate selection is incomplete ({class}; {} observations)",
                    group.observations
                )
            } else {
                brokk_bifrost_core::bounded_prose!(
                    "candidate selection is incomplete ({class}; {} observations, {} unplaced)",
                    group.observations,
                    group.unplaced_observations
                )
            }
        } else if matches!(gap, OccurrenceGap::TraceUnavailable) {
            brokk_bifrost_core::bounded_prose!(
                "resolution candidate trace unavailable for occurrence; {}",
                target_message()
            )
        } else {
            target_message()
        };
        let proof = group
            .certified_spans
            .filter(|spans| {
                !spans.is_empty()
                    && selection
                    && matches!(cause, None | Some(DerivationExecutionCause::Provider))
                    && crate::analyzer::common::language_for_file(&file) == Language::Python
            })
            .and_then(|spans| {
                WorkspaceRelativePath::try_from_path(file.rel_path())
                    .ok()
                    .map(|path| {
                        GapCapture::open_candidate_selection_proof(
                            path,
                            spans.into_iter().collect(),
                        )
                    })
            });
        // Individual occurrence sites were already recorded as rows arrived;
        // discard the grouped diagnostic's duplicate display observation.
        let display_capture = brokk_bifrost_rql_api::structural::results::GapSiteCapture::enter();
        let diagnostic = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: if cause.is_none() && !read_gap {
                DiagnosticOriginPaths::single_file(&file)
            } else {
                DiagnosticOriginPaths::Global
            },
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            call_relation_facts: None,
            undecided_call_sites: Default::default(),
            uses_omissions: Vec::new(),
            incompleteness: cause.map_or(Incompleteness::Content, Incompleteness::Operational),
            related: Vec::new(),
            source,
            code,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: if file_language {
                crate::analyzer::common::language_for_file(&file).config_label()
            } else {
                "workspace"
            },
            message,
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        });
        drop(display_capture);
        let mut diagnostic = super::QueryExecutionState::diagnostic(analyzer, diagnostic, cause);
        drop(proof);
        if let Some((mut reservation, memory_budget)) = group.retained_charge {
            let actual_retained = retained_diagnostic_bytes(&diagnostic)
                .saturating_add(UndecidedCallSites::allocation_overhead());
            debug_assert!(
                actual_retained <= reservation.bytes(),
                "occurrence diagnostic retained bytes ({actual_retained}) exceeded admission reservation ({})",
                reservation.bytes()
            );
            reservation.release(reservation.bytes().saturating_sub(actual_retained));
            diagnostic.undecided_call_sites = UndecidedCallSites::freeze_charged(
                BTreeMap::new(),
                false,
                reservation,
                memory_budget,
            );
        }
        diagnostics.push(diagnostic);
    }
}

// A completed write footprint is backed by the recorded RuntimeRootWrite
// authority, reverified against workspace membership and parsed files. Dynamic
// keys and accessor hazards are syntax facts of the recorded artifact; an
// incomplete syntax pass contributes an operational gap. The policy
// substrate epoch covers producer semantics.
fn runtime_read_requires_interruption(result: &RuntimeKeyedReadResult) -> bool {
    result.causes.is_empty()
        || !result.causes.iter().all(|cause| {
            matches!(
                cause,
                RuntimeReadCause::CompletedWriteFootprint
                    | RuntimeReadCause::DynamicKey
                    | RuntimeReadCause::AccessorOrProxy
            )
        })
}

#[cfg(test)]
mod runtime_read_interruption_tests {
    use super::*;
    use crate::analyzer::semantic::workspace_oracle::runtime_values::{
        RuntimeReadGap, RuntimeReadLimitation,
    };

    #[test]
    fn stale_enumeration_dominates_a_completed_footprint() {
        let stale = RuntimeReadGap::Enumeration(
            RuntimeReadCause::StaleEvidence,
            RuntimeReadLimitation::StaleEvidence,
        );
        let result = RuntimeKeyedReadResult {
            limitations: vec![
                RuntimeReadLimitation::StaleEvidence,
                RuntimeReadLimitation::MutationIncomplete,
            ],
            causes: vec![
                RuntimeReadCause::StaleEvidence,
                RuntimeReadCause::CompletedWriteFootprint,
            ],
            gaps: vec![stale, RuntimeReadGap::Footprint],
            ..Default::default()
        };
        assert!(runtime_read_requires_interruption(&result));
    }
}

fn method_names_proven_different(written: &str, target: &str) -> bool {
    use brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix;
    let written = strip_raw_identifier_prefix(written);
    let target = strip_raw_identifier_prefix(target);
    written.is_ascii() && target.is_ascii() && written != target
}

pub(super) struct AttestedCallableName(String);

// A decoded name is only a lookup hint. Only a declaration/model record
// whose identity matches the target can supply exclusion authority. These
// reads run in the selector's execution capture and must be replayed on reuse.
pub(super) fn attested_callable_name(
    analyzer: &dyn IAnalyzer,
    identity: &crate::query::CallIdentity,
) -> Option<AttestedCallableName> {
    use crate::query::{CallIdentity, ResolvedCallIdentityKind};
    let CallIdentity::Qualified {
        resolved: Some(resolved),
        ..
    } = identity
    else {
        return None;
    };
    // Missing hints retain the original candidate set, including all non-Rust
    // identities. A hint only seeds lookups; records still supply the proof.
    let hint = resolved.callable_name.as_deref()?;
    match resolved.kind {
        ResolvedCallIdentityKind::WorkspaceDeclaration => {
            let candidates = analyzer.lookup_candidates_by_identifier(hint);
            let mut matched = candidates.iter().filter(|unit| {
                unit.source().language() == Language::Rust
                    && unit.kind() == CodeUnitType::Function
                    && unit.declaration_id().as_str() == resolved.identity
            });
            let first = matched.next()?;
            let name = first.identifier();
            (!name.is_empty() && matched.all(|unit| unit.identifier() == name))
                .then(|| AttestedCallableName(name.to_owned()))
        }
        ResolvedCallIdentityKind::ActiveSemanticModel
        | ResolvedCallIdentityKind::PossibleSemanticModel => {
            // Stop at the first attested member: each family check inspects
            // the whole group, and resolved-call needs only one name.
            let mut first = None;
            visit_attested_model_callables(analyzer, resolved, "rust", |name, _| {
                first = Some(AttestedCallableName(name.to_owned()));
                ControlFlow::Break(())
            });
            first
        }
    }
}

/// Every attested family member's (name, qualified name), for selectors that
/// must match any member of the family.
pub(super) fn attested_model_callable_names(
    analyzer: &dyn IAnalyzer,
    resolved: &crate::query::ResolvedCallIdentity,
    language: &str,
) -> Vec<(String, String)> {
    let mut names = Vec::new();
    visit_attested_model_callables(analyzer, resolved, language, |name, qualified| {
        names.push((name.to_owned(), qualified.to_owned()));
        ControlFlow::Continue(())
    });
    names
}

/// Visit family members by identity until `visit` breaks; the name hint is
/// only a lookup seed. Both family functions inspect the whole group and
/// require one owner/name/call shape, so callers that need one member stop
/// early.
fn visit_attested_model_callables(
    analyzer: &dyn IAnalyzer,
    resolved: &crate::query::ResolvedCallIdentity,
    language: &str,
    mut visit: impl FnMut(&str, &str) -> ControlFlow<()>,
) {
    use crate::analyzer::semantic_model::overlay::member_is_callable;
    use crate::query::ResolvedCallIdentityKind;
    let Some(overlay) = analyzer.semantic_model_overlay() else {
        return;
    };
    let mut candidates = overlay
        .symbols_with_id_for(&resolved.identity, language)
        .records;
    if let Some(hint) = resolved.callable_name.as_deref() {
        candidates.extend(overlay.symbols_named_for(hint, language).records);
    }
    let mut seen = HashSet::default();
    for record in candidates {
        if !seen.insert(record.id.clone())
            || record.language != language
            || record.name.is_empty()
            || !member_is_callable(&record)
        {
            continue;
        }
        let family = match resolved.kind {
            ResolvedCallIdentityKind::ActiveSemanticModel => {
                overlay.callable_family_id_for_symbol(&record)
            }
            ResolvedCallIdentityKind::PossibleSemanticModel => {
                overlay.callable_possible_family_id_for_symbol(&record)
            }
            ResolvedCallIdentityKind::WorkspaceDeclaration => continue,
        };
        if family.as_deref() == Some(resolved.identity.as_str())
            && visit(&record.name, &record.qualified_name).is_break()
        {
            return;
        }
    }
}

fn method_call_proven_different(
    outcome: &crate::analyzer::usages::call_shape::CallShapeOutcome,
    target: Option<&AttestedCallableName>,
) -> bool {
    outcome.callee_name_fixed_by_method_syntax
        && outcome
            .callee_name
            .as_deref()
            .zip(target)
            .is_some_and(|(written, target)| method_names_proven_different(written, &target.0))
}

fn report_call_target_prefetch_failure(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    error: &dyn std::fmt::Display,
) {
    push_diagnostic_with(diagnostics, || {
        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            call_relation_facts: None,
            undecided_call_sites: Default::default(),
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
            ),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticProviderFailed,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_prose!("call-target prefetch failed: {error}"),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        })
    });
}

pub(super) fn capture_anchor_matches(
    fact_match: &FactMatch,
    facts: &FileFacts,
    capture: &str,
) -> Vec<FactMatch> {
    let mut seen = HashSet::default();
    fact_match
        .captures
        .iter()
        .filter(|binding| binding.name == capture)
        .filter_map(|binding| {
            let range = Range {
                start_byte: binding.span.start_byte,
                end_byte: binding.span.end_byte,
                start_line: binding.start_line,
                end_line: binding.end_line,
            };
            if !seen.insert((range.start_byte, range.end_byte)) {
                return None;
            }
            let mut anchored = fact_match.clone();
            if anchored.effective_range(facts) != range {
                anchored.selected_pattern_source = Default::default();
            }
            anchored.reported_range = Some(range);
            Some(anchored)
        })
        .collect()
}

/// One pipeline step's diagnostic sites, discarded when that step returns.
/// Seed once from earlier diagnostics so repeated inputs preserve exact-site
/// deduplication without scanning a growing vector for every source site.
struct PythonFactDiagnostics {
    sites: HashSet<(
        CodeQueryDiagnosticCode,
        &'static str,
        String,
        CodeQuerySourceSpan,
        Option<String>,
    )>,
    source_cache: PipelineRenderCache,
}

impl PythonFactDiagnostics {
    fn new(diagnostics: &[CodeQueryDiagnostic]) -> Self {
        Self {
            sites: diagnostics
                .iter()
                .filter_map(|diagnostic| {
                    if !matches!(
                        diagnostic.code,
                        CodeQueryDiagnosticCode::SemanticAnalysisPartial
                            | CodeQueryDiagnosticCode::PythonHierarchyDerivationIncomplete
                    ) {
                        return None;
                    }
                    diagnostic.source.as_ref().map(|source| {
                        (
                            diagnostic.code,
                            diagnostic.language,
                            diagnostic.message.as_str().to_owned(),
                            source.clone(),
                            diagnostic.withheld_rows_path.clone(),
                        )
                    })
                })
                .collect(),
            source_cache: PipelineRenderCache::default(),
        }
    }

    fn record_rule_fact(
        &mut self,
        analyzer: &dyn IAnalyzer,
        expansion: &PipelineExpansion,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        let PipelineValue::PythonRuleFact(value) = &expansion.value else {
            return;
        };
        if value.row.completeness == "complete" {
            return;
        }
        let source = CodeQuerySourceSpan {
            path: value.row.path.clone(),
            range: value.row.range,
            start_byte: value.anchor.start_byte,
            end_byte: value.anchor.end_byte,
        };
        let message = brokk_bifrost_core::bounded_prose!(
            "{}: {}",
            value.row.relation,
            value
                .row
                .reason
                .as_deref()
                .unwrap_or("Python rule fact is incomplete")
        );
        self.record_site(
            analyzer,
            (
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                value.incompleteness,
            ),
            value.row.language,
            message,
            (
                source,
                value
                    .file_local_completeness
                    .then(|| super::attributed_rows_path(&value.file))
                    .flatten(),
            ),
            diagnostics,
        );
    }

    fn record_hierarchy_fact(
        &mut self,
        analyzer: &dyn IAnalyzer,
        value: &python_class_hierarchy::PythonHierarchyFactValue,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        if value.coverage != "open" {
            return;
        }
        // Locate the affected root, not an inferred unavailable dependency.
        // Base/member expansions of the same root and reason share this site.
        let range = value.root.range;
        let source = CodeQuerySourceSpan {
            path: rel_path_string(value.file()),
            range: render::render_source_range(
                analyzer,
                value.file(),
                &range,
                &mut self.source_cache,
            ),
            start_byte: range.start_byte,
            end_byte: range.end_byte,
        };
        self.record_site(
            analyzer,
            (
                CodeQueryDiagnosticCode::PythonHierarchyDerivationIncomplete,
                value.incompleteness,
            ),
            "python",
            brokk_bifrost_core::bounded_prose!(
                "Python class hierarchy is open: {}",
                value.reason.unwrap_or("unspecified reason")
            ),
            (source, None),
            diagnostics,
        );
    }

    fn record_site(
        &mut self,
        analyzer: &dyn IAnalyzer,
        (code, incompleteness): (CodeQueryDiagnosticCode, Incompleteness),
        language: &'static str,
        message: brokk_bifrost_core::bounded_output::BoundedProse,
        (source, withheld_rows_path): (CodeQuerySourceSpan, Option<String>),
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        let site = (
            code,
            language,
            message.as_str().to_owned(),
            source.clone(),
            withheld_rows_path.clone(),
        );
        if !self.sites.insert(site) {
            return;
        }
        // A Python rule fact opts into this path only when its missing row
        // remains anchored to the source file. Hierarchy facts stay global.
        let _proof = (code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
            && incompleteness == Incompleteness::Content)
            .then_some(withheld_rows_path.as_deref())
            .flatten()
            .map(|path| {
                GapCapture::local_diagnostic_proof(code, WorkspaceRelativePath::new(path).ok())
            });
        let diagnostic = super::QueryExecutionState::diagnostic(
            analyzer,
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::single_portable_path(&source.path),
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                undecided_call_sites: Default::default(),
                uses_omissions: Vec::new(),
                incompleteness,
                related: Vec::new(),
                source: Some(source),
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
            }),
            incompleteness.execution_cause(),
        );
        diagnostics.push(diagnostic);
    }
}

use brokk_bifrost_core::analyzer::query_token::QueryToken;

fn result_contract_artifact_file(value: &PipelineValue) -> Option<&ProjectFile> {
    match value {
        PipelineValue::CallShape(shape) => Some(&shape.report.outcome.file),
        PipelineValue::CallResultContract(contract) => Some(contract.file()),
        PipelineValue::CallResultObligation(obligation) => Some(obligation.file()),
        PipelineValue::ResultContractUse(result_use) => Some(result_use.file()),
        PipelineValue::ResultContractFailureUse(result_use) => Some(result_use.file()),
        _ => None,
    }
}

fn procedure_reference_expansions(
    semantic: &mut SemanticQueryContext<'_>,
    inventory: &mut HashMap<ProjectFile, Vec<semantic::SemanticProcedureReferenceValue>>,
    file: &ProjectFile,
    range: Range,
    name: Option<&str>,
) -> Vec<PipelineExpansion> {
    let references = inventory
        .entry(file.clone())
        .or_insert_with(|| semantic.procedure_references(file));
    let mut selected = references
        .iter()
        .filter(|reference| {
            let span = &reference.byte_span;
            let name_matches = name.is_none_or(|name| {
                reference
                    .locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some(name)
            });
            // Inventory must preserve the same ownership exclusions as lowered
            // procedure lookup, without materializing executable artifacts.
            let excluded = reference.source_range_holes.iter().any(|hole| {
                hole.start_byte() as usize <= range.start_byte
                    && range.end_byte <= hole.end_byte() as usize
            });
            name_matches
                && !excluded
                && ((span.start <= range.start_byte && span.end >= range.end_byte)
                    || (range.start_byte <= span.start && range.end_byte >= span.end))
        })
        .collect::<Vec<_>>();
    let rank = |reference: &semantic::SemanticProcedureReferenceValue| {
        let span = &reference.byte_span;
        let alignment = if span.start == range.start_byte && span.end == range.end_byte {
            0
        } else if span.start == range.start_byte || span.end == range.end_byte {
            1
        } else if span.start <= range.start_byte && span.end >= range.end_byte {
            2
        } else {
            3
        };
        (alignment, span.len())
    };
    let best = selected.iter().map(|reference| rank(reference)).min();
    selected.retain(|reference| Some(rank(reference)) == best);
    if selected.is_empty() && !references.is_empty() {
        semantic.report_no_enclosing_procedure(file, false);
    }
    selected
        .into_iter()
        .cloned()
        .map(|reference| SemanticPipelineValue::ProcedureReference(Box::new(reference)))
        .map(PipelineValue::Semantic)
        .map(pipeline_expansion)
        .collect()
}

fn semantic_artifact_window_file<'a>(
    value: &'a PipelineValue,
    step: &QueryStep,
) -> Option<&'a ProjectFile> {
    if matches!(
        step,
        QueryStep::DecoratorBindings(_)
            | QueryStep::LambdaForwarding
            | QueryStep::PythonAssertionContext
            | QueryStep::TupleReturnAssignment
            | QueryStep::PythonImplicitStringConcatenation
            | QueryStep::PythonSpecialMethodRaise
    ) {
        return match value {
            PipelineValue::StructuralMatch(seed) => Some(&seed.file),
            _ => None,
        };
    }
    if matches!(step, QueryStep::ResultSubjectUses) {
        return match value {
            PipelineValue::Semantic(SemanticPipelineValue::CallResult(result)) => {
                Some(result.file())
            }
            _ => None,
        };
    }
    if matches!(step, QueryStep::LocksHeldAt) {
        return match value {
            PipelineValue::CallSite(site) => Some(&site.0.file),
            _ => None,
        };
    }
    match value {
        PipelineValue::Semantic(SemanticPipelineValue::ProcedureReference(reference)) => {
            return Some(&reference.file);
        }
        PipelineValue::Semantic(SemanticPipelineValue::ProgramPointReference(reference)) => {
            return Some(&reference.procedure.file);
        }
        PipelineValue::Semantic(SemanticPipelineValue::ControlEdgeReference(reference)) => {
            return Some(&reference.procedure.file);
        }
        _ => {}
    }
    match value {
        PipelineValue::Declaration(_) | PipelineValue::StructuralMatch(_) => {
            terminal_source_file(value)
        }
        _ => result_contract_artifact_file(value),
    }
}

/// Join a semantic runtime endpoint back to the exact structural seed that
/// requested it. Runtime model evidence is never accepted on equal byte
/// ranges alone: the endpoint must carry the same source-content identity and
/// its normalized node identity must be the exact candidate seed. The
/// executable expression can extend beyond that seed for indexed reads.
fn keyed_endpoint_matches_seed(seed: &SeedMatch, endpoint: &RuntimeKeyedReadEndpoint) -> bool {
    if endpoint.structural_identity.content() != seed.facts.source_identity()
        || endpoint.file != seed.file
        || !same_range(
            &endpoint.candidate_anchor,
            &seed.facts.node(seed.fact_match.node).range,
        )
    {
        return false;
    }

    endpoint.structural_identity.node_id() == seed.fact_match.node
}

fn project_result_subject_assignment(
    result: &SemanticCallResultValue,
    evidence: &crate::analyzer::JavaLocalAssignmentEvidence,
) -> Option<CodeQueryResultSubjectAssignment> {
    if !evidence.preserves_reference_identity() {
        return None;
    }
    Some(CodeQueryResultSubjectAssignment {
        source_digest: evidence.source_digest.to_string(),
        assignment: result.public_range_for_source_range(evidence.assignment),
        target_binding: result.public_range_for_source_range(evidence.target_binding),
        source_type_id: evidence.source_reference_type_id()?,
        target_type_id: evidence.target_reference_type_id()?,
        conversion: evidence.conversion.kind.label(),
    })
}

fn resolved_call_identity_matches(value: &CallBindingValue, identity: &CallIdentity) -> bool {
    let Some(expected) = identity.effective_identity() else {
        return false;
    };
    match identity {
        CallIdentity::Stable(_) => stable_model_identity_matches(
            value.site.model_id.as_deref(),
            &value.site.model_aliases,
            expected,
        ),
        CallIdentity::Qualified { resolved, .. } => match resolved
            .as_ref()
            .expect("effective qualified identity is resolved")
            .kind
        {
            ResolvedCallIdentityKind::WorkspaceDeclaration => value
                .site
                .target
                .as_ref()
                .is_some_and(|target| target.unit.declaration_id().as_str() == expected),
            // A possible family identity lives in its own digest domain, so
            // only a site bound through the same possible family carries it.
            ResolvedCallIdentityKind::ActiveSemanticModel
            | ResolvedCallIdentityKind::PossibleSemanticModel => {
                value.site.model_callable_id.as_deref() == Some(expected)
            }
        },
    }
}

/// Every call a possible family identity selects is a possible match: the
/// model may omit the overload the code calls (#10761).
fn possible_family_match_diagnostic(
    file: &ProjectFile,
    identity: &CallIdentity,
    operation: &str,
) -> CodeQueryDiagnostic {
    let path = rel_path_string(file);
    GapCapture::record_gap_site(
        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        WorkspaceRelativePath::try_from_path(file.rel_path())
            .ok()
            .and_then(|path| {
                GapSite::site(
                    path,
                    None,
                    "Call selected through an uncertified possible overload family",
                )
            }),
    );
    let CallIdentity::Qualified { value: locator, .. } = identity else {
        unreachable!("a possible family identity is a resolved qualified locator")
    };
    // This omitted overload selection concerns the call site itself.
    let _proof = GapCapture::local_diagnostic_proof(
        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        WorkspaceRelativePath::try_from_path(file.rel_path()).ok(),
    );
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::single_file(file),
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        call_relation_facts: None,
        undecided_call_sites: Default::default(),
        uses_omissions: Vec::new(),
        incompleteness: Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: crate::analyzer::common::language_for_file(file).config_label(),
        message: brokk_bifrost_core::bounded_prose!(
            "{operation} {locator:?} selected a call in {path} through a possible overload family: no active model certifies the family complete"
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: attributed_rows_path(file),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

fn stable_model_identity_matches(
    model_id: Option<&str>,
    model_aliases: &[String],
    expected: &str,
) -> bool {
    model_id == Some(expected) || model_aliases.iter().any(|alias| alias == expected)
}

fn resolved_call_receiver_matches(
    value: &CallBindingValue,
    receiver: &ResolvedCallReceiverType,
) -> bool {
    let Some(actual) = value.site.receiver_type_id.as_deref() else {
        return false;
    };
    match receiver {
        ResolvedCallReceiverType::Exact(identity) => identity.effective_identity() == Some(actual),
        ResolvedCallReceiverType::AssignableTo {
            resolved_identities,
            ..
        } => resolved_identities
            .binary_search_by(|identity| identity.as_str().cmp(actual))
            .is_ok(),
    }
}

/// Whether the call binds exactly, with exhaustive coverage, to a unique
/// target or receiver whose identity differs from the filter: a proven
/// non-match rather than an unresolved candidate.
fn resolved_call_proven_different(value: &CallBindingValue, filter: &ResolvedCallFilter) -> bool {
    filter.resolves_to.effective_identity().is_some()
        && (!resolved_call_identity_matches(value, &filter.resolves_to)
            || (value.site.receiver_type_id.is_some()
                && filter
                    .receiver_type
                    .as_ref()
                    .is_some_and(|receiver| !resolved_call_receiver_matches(value, receiver))))
        && value.site.selector.exact
        && value.site.semantic_target_id.is_some()
        && value.site.report.coverage
            == crate::analyzer::usages::call_binding::CallBindingCoverage::Exhaustive
}

fn resolved_call_filter_matches(value: &CallBindingValue, filter: &ResolvedCallFilter) -> bool {
    let row = value.row();
    let workspace_declaration = filter.resolves_to.is_resolved_workspace_declaration();
    let exact_empty_call = row.terminal
        && row.mapping == crate::analyzer::usages::call_binding::CallBindingMapping::Exact
        && value.site.report.coverage
            == crate::analyzer::usages::call_binding::CallBindingCoverage::Exhaustive
        && value.site.report.actual_count == 0
        && value.site.report.bound_count == 0;
    if !resolved_call_identity_matches(value, &filter.resolves_to)
        || (!workspace_declaration && value.site.semantic_target_id.is_none())
        || value.site.formal_layout_id.is_none()
        || filter
            .receiver_type
            .as_ref()
            .is_some_and(|receiver| !resolved_call_receiver_matches(value, receiver))
    {
        return false;
    }
    match filter.proof {
        ResolvedCallProof::Exact => workspace_declaration || value.site.selector.exact,
        ResolvedCallProof::Declared => value.site.model_id.is_some()
            && value.site.signature_id.is_some()
            && value.site.pack_id.is_some()
            && value
                .site
                .semantic_model_provenance
                .as_ref()
                .is_some_and(|provenance| !provenance.ambiguous)
            && matches!(
                row.mapping,
                crate::analyzer::usages::call_binding::CallBindingMapping::Exact
            )
            && matches!(
                value.site.report.coverage,
                crate::analyzer::usages::call_binding::CallBindingCoverage::Exhaustive
            )
            && (exact_empty_call
                || (!row.terminal
                    && (row.argument_id.is_some()
                        || row.binding_kind
                            == Some(
                                crate::analyzer::usages::call_binding::CallBindingKind::Receiver,
                            )))),
    }
}

// Borrowed identity of one exact binding alternative. It joins equivalent
// reports produced by separate union arms without joining unresolved or
// differently selected targets at the same native call. File, range and
// site_id name the call; the remaining IDs distinguish target, model, formal
// layout and receiver alternatives. Counts and coverage fence distinct shape
// realizations. Alias and provenance gates are checked on each default row.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct DeclaredPositiveKey<'a> {
    file: &'a ProjectFile,
    source_identity: Option<crate::analyzer::semantic::ContentIdentity>,
    range: (usize, usize),
    site_id: &'a str,
    target: Option<&'a str>,
    declared_target: Option<&'a str>,
    model: Option<&'a str>,
    model_callable: Option<&'a str>,
    layout: Option<&'a str>,
    signature: Option<&'a str>,
    pack: Option<&'a str>,
    receiver: Option<&'a str>,
    actual_count: usize,
    bound_count: usize,
    coverage: crate::analyzer::usages::call_binding::CallBindingCoverage,
}

impl<'a> DeclaredPositiveKey<'a> {
    fn of(value: &'a CallBindingValue) -> Self {
        let site = &value.site;
        Self {
            file: value.file(),
            source_identity: site
                .shape
                .facts
                .as_ref()
                .map(|facts| facts.source_identity()),
            range: (site.report.range.start_byte, site.report.range.end_byte),
            site_id: &site.report.site_id,
            target: site.semantic_target_id.as_deref(),
            declared_target: site.declared_target_id.as_deref(),
            model: site.model_id.as_deref(),
            model_callable: site.model_callable_id.as_deref(),
            layout: site.formal_layout_id.as_deref(),
            signature: site.signature_id.as_deref(),
            pack: site.pack_id.as_deref(),
            receiver: site.receiver_type_id.as_deref(),
            actual_count: site.report.actual_count,
            bound_count: site.report.bound_count,
            coverage: site.report.coverage,
        }
    }
}

// Deferred defaults own only the call and alternative identity. The grant is
// held per entry and released before either dropping or publishing the gap.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct OwnedDeclaredPositiveKey {
    file: ProjectFile,
    source_identity: Option<crate::analyzer::semantic::ContentIdentity>,
    range: (usize, usize),
    site_id: String,
    target: Option<String>,
    declared_target: Option<String>,
    model: Option<String>,
    model_callable: Option<String>,
    layout: Option<String>,
    signature: Option<String>,
    pack: Option<String>,
    receiver: Option<String>,
    actual_count: usize,
    bound_count: usize,
    coverage: crate::analyzer::usages::call_binding::CallBindingCoverage,
}

impl OwnedDeclaredPositiveKey {
    fn bytes(key: DeclaredPositiveKey<'_>) -> usize {
        let strings = [
            Some(key.site_id),
            key.target,
            key.declared_target,
            key.model,
            key.model_callable,
            key.layout,
            key.signature,
            key.pack,
            key.receiver,
        ];
        std::mem::size_of::<Self>()
            .saturating_add(std::mem::size_of::<MemoryReservation>())
            .saturating_add(std::mem::size_of::<usize>())
            .saturating_add(key.file.rel_path().as_os_str().len())
            .saturating_add(key.file.root().as_os_str().len())
            .saturating_add(strings.into_iter().flatten().map(str::len).sum::<usize>())
    }
    fn of(key: DeclaredPositiveKey<'_>) -> Self {
        Self {
            file: key.file.clone(),
            source_identity: key.source_identity,
            range: key.range,
            site_id: key.site_id.to_owned(),
            target: key.target.map(str::to_owned),
            declared_target: key.declared_target.map(str::to_owned),
            model: key.model.map(str::to_owned),
            model_callable: key.model_callable.map(str::to_owned),
            layout: key.layout.map(str::to_owned),
            signature: key.signature.map(str::to_owned),
            pack: key.pack.map(str::to_owned),
            receiver: key.receiver.map(str::to_owned),
            actual_count: key.actual_count,
            bound_count: key.bound_count,
            coverage: key.coverage,
        }
    }
}

// BTreeMap can compare its owned alternatives to a borrowed output key
// without allocating or admitting a second copy of the strings.
trait DeclaredKeyView {
    fn view(&self) -> DeclaredPositiveKey<'_>;
}
impl DeclaredKeyView for DeclaredPositiveKey<'_> {
    fn view(&self) -> DeclaredPositiveKey<'_> {
        *self
    }
}
impl DeclaredKeyView for OwnedDeclaredPositiveKey {
    fn view(&self) -> DeclaredPositiveKey<'_> {
        DeclaredPositiveKey {
            file: &self.file,
            source_identity: self.source_identity,
            range: self.range,
            site_id: &self.site_id,
            target: self.target.as_deref(),
            declared_target: self.declared_target.as_deref(),
            model: self.model.as_deref(),
            model_callable: self.model_callable.as_deref(),
            layout: self.layout.as_deref(),
            signature: self.signature.as_deref(),
            pack: self.pack.as_deref(),
            receiver: self.receiver.as_deref(),
            actual_count: self.actual_count,
            bound_count: self.bound_count,
            coverage: self.coverage,
        }
    }
}
impl PartialEq for dyn DeclaredKeyView + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.view() == other.view()
    }
}
impl Eq for dyn DeclaredKeyView + '_ {}
impl PartialOrd for dyn DeclaredKeyView + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for dyn DeclaredKeyView + '_ {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.view().cmp(&other.view())
    }
}
impl<'a> std::borrow::Borrow<dyn DeclaredKeyView + 'a> for OwnedDeclaredPositiveKey {
    fn borrow(&self) -> &(dyn DeclaredKeyView + 'a) {
        self
    }
}

#[derive(Debug, Default)]
struct GapDisplay {
    location: Option<GapSiteLocation>,
    conflict: bool,
}
impl GapDisplay {
    /// Order-independent: known pieces win over absent ones, and two different
    /// known callables leave the callable absent for good.
    fn merge(&mut self, other: Option<GapSiteLocation>) {
        let Some(other) = other else { return };
        let current = self.location.get_or_insert(GapSiteLocation {
            start_line: None,
            end_line: None,
            callable: None,
        });
        if current.start_line.is_none() {
            current.start_line = other.start_line;
            current.end_line = other.end_line;
        }
        if let Some(name) = other.callable {
            match &current.callable {
                Some(existing) if existing != &name => self.conflict = true,
                Some(_) => {}
                None => current.callable = Some(name),
            }
        }
        if self.conflict {
            current.callable = None;
        }
    }
}
// The registration owns the sole pool reference. Mandatory reservations can
// evict it between these short pins, and a removed registration is never
// recreated during this step. Optional reservations never call evictors.
#[derive(Default)]
struct GapDisplayPool {
    attempted: bool,
    registration: Option<
        brokk_bifrost_core::execution_memory_budget::ReclaimableRegistration<GapDisplayOwner>,
    >,
}

#[derive(Debug, Default)]
struct GapDisplayOwner {
    entries: std::sync::Mutex<BTreeMap<UndecidedCallSite, GapDisplayEntry>>,
}

#[derive(Debug)]
struct GapDisplayEntry {
    display: GapDisplay,
    refused: bool,
    _entry: brokk_bifrost_core::execution_memory_budget::ReclaimableMemoryReservation,
    extra: Option<brokk_bifrost_core::execution_memory_budget::ReclaimableMemoryReservation>,
}

impl brokk_bifrost_core::execution_memory_budget::ReclaimableMemoryOwner for GapDisplayOwner {
    fn evict(&self) -> bool {
        // The registry drops the unpinned owner and its entry leases after
        // this callback, leaving the step's registration permanently gone.
        true
    }
}

impl GapDisplayPool {
    fn record(
        &mut self,
        budget: &Arc<ExecutionMemoryBudget>,
        site: UndecidedCallSite,
        location: Option<GapSiteLocation>,
    ) {
        let Some(location) = location else { return };
        if !self.attempted {
            self.attempted = true;
            self.registration = budget
                .try_register_reclaimable_owner(GapDisplayOwner::default)
                .ok();
        }
        let Some(owner) = self
            .registration
            .as_ref()
            .and_then(|registration| registration.pin())
        else {
            return;
        };
        let mut entries = owner
            .entries
            .lock()
            .expect("gap display pool lock poisoned");
        if let Some(entry) = entries.get_mut(&site) {
            if entry.refused {
                return;
            }
            if entry
                .display
                .location
                .as_ref()
                .and_then(|value| value.callable.as_ref())
                .is_none()
                && !entry.display.conflict
                && let Some(name) = &location.callable
            {
                match budget.try_reserve_reclaimable_optional(
                    brokk_bifrost_core::allocation_size::allocation_size(name.capacity()),
                ) {
                    Ok(reservation) => entry.extra = Some(reservation),
                    Err(_) => {
                        entry.refused = true;
                        entry.display.location = None;
                        return;
                    }
                }
            }
            entry.display.merge(Some(location));
            return;
        }
        // Charge a conservative full B-tree node per entry, including the
        // first node's unused slots and internal-node child pointers.
        let node_bytes = 12 * std::mem::size_of::<(UndecidedCallSite, GapDisplayEntry)>()
            + 16 * std::mem::size_of::<usize>();
        let bytes = UndecidedCallSites::site_bytes(&site)
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                node_bytes,
            ))
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                location.callable.as_ref().map_or(0, String::capacity),
            ));
        let Ok(reservation) = budget.try_reserve_reclaimable_optional(bytes) else {
            return;
        };
        let mut display = GapDisplay::default();
        display.merge(Some(location));
        entries.insert(
            site,
            GapDisplayEntry {
                display,
                refused: false,
                _entry: reservation,
                extra: None,
            },
        );
    }

    fn location_for(&self, site: &UndecidedCallSite) -> Option<GapSiteLocation> {
        let owner = self.registration.as_ref()?.pin()?;
        let entries = owner
            .entries
            .lock()
            .expect("gap display pool lock poisoned");
        entries
            .get(site)
            .and_then(|entry| entry.display.location.clone())
    }
}

type DeferredDeclaredDefaults = BTreeMap<OwnedDeclaredPositiveKey, MemoryReservation>;

fn defer_declared_default(
    deferred: &mut DeferredDeclaredDefaults,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    key: DeclaredPositiveKey<'_>,
) -> Result<(), MemoryBudgetExceeded> {
    if deferred.contains_key(&key as &dyn DeclaredKeyView) {
        return Ok(());
    }
    // Only charge the owned key and map entry. Normal witness admission
    // charges a file diagnostic once, if this default remains undecided.
    let bytes = OwnedDeclaredPositiveKey::bytes(key);
    let mut grant = MemoryReservation::new(memory_budget.clone());
    reserve_query_bytes(seed_cache, &mut grant, bytes)?;
    deferred
        .entry(OwnedDeclaredPositiveKey::of(key))
        .or_insert(grant);
    Ok(())
}

fn remove_deferred_positive(deferred: &mut DeferredDeclaredDefaults, key: &dyn DeclaredKeyView) {
    // Removing drops both the key and its grant as soon as a row is admitted.
    if key.view().source_identity.is_some() {
        deferred.remove(key);
    }
}

fn flush_deferred_defaults(
    deferred: &mut DeferredDeclaredDefaults,
    witnesses: &mut BTreeMap<ProjectFile, UndecidedWitnessBuilder>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    lost: &mut Option<MemoryBudgetExceeded>,
    step: &QueryStep,
) {
    while let Some((key, grant)) = deferred.pop_first() {
        let site = UndecidedCallSite {
            file: key.file.clone(),
            source_identity: key.source_identity,
            call_range: key.range,
            actual_range: None,
            actual_id: None,
        };
        drop(key);
        drop(grant);
        retain_undecided_site(witnesses, memory_budget, seed_cache, lost, site, step);
    }
}

/// A closed defaulted formal adds no written actual to a declared call with
/// an eligible positive input. Without that positive, withholding the default
/// would erase the call entirely.
fn declared_defaulted_row_is_excluded(
    proof: ResolvedCallProof,
    row: &crate::analyzer::usages::call_binding::CallBindingRow,
    coverage: crate::analyzer::usages::call_binding::CallBindingCoverage,
    has_positive_row: bool,
) -> bool {
    use crate::analyzer::usages::call_binding::{
        CallBindingCoverage, CallBindingKind, CallBindingMapping,
    };
    proof == ResolvedCallProof::Declared
        && has_positive_row
        && !row.terminal
        && row.argument_id.is_none()
        && row.binding_kind == Some(CallBindingKind::Defaulted)
        && row.mapping == CallBindingMapping::Exact
        && coverage == CallBindingCoverage::Exhaustive
}

// A positive from another input can only represent this row when this row's
// own locator, receiver and model provenance satisfy the declared proof.
fn declared_defaulted_context_is_eligible(
    value: &CallBindingValue,
    filter: &ResolvedCallFilter,
) -> bool {
    resolved_call_identity_matches(value, &filter.resolves_to)
        && (filter.resolves_to.is_resolved_workspace_declaration()
            || value.site.semantic_target_id.is_some())
        && value.site.formal_layout_id.is_some()
        && filter
            .receiver_type
            .as_ref()
            .is_none_or(|receiver| resolved_call_receiver_matches(value, receiver))
        && value.site.model_id.is_some()
        && value.site.signature_id.is_some()
        && value.site.pack_id.is_some()
        && value
            .site
            .semantic_model_provenance
            .as_ref()
            .is_some_and(|p| !p.ambiguous)
}

fn declared_default_candidate(value: &CallBindingValue, filter: &ResolvedCallFilter) -> bool {
    value.site.shape.facts.is_some()
        && declared_defaulted_row_is_excluded(
            filter.proof,
            value.row(),
            value.site.report.coverage,
            true,
        )
        && declared_defaulted_context_is_eligible(value, filter)
}

/// Whether the actual/formal mapping and its call-site coverage are closed.
fn call_argument_mapping_is_exhaustive(value: &CallBindingValue) -> bool {
    value.row().mapping == crate::analyzer::usages::call_binding::CallBindingMapping::Exact
        && value.site.report.coverage
            == crate::analyzer::usages::call_binding::CallBindingCoverage::Exhaustive
}

/// Whether this row binds one written actual exactly at a site whose bindings
/// are exhaustive, which is what `call-argument` selects among.
fn call_argument_row_bound(value: &CallBindingValue) -> bool {
    let row = value.row();
    call_argument_mapping_is_exhaustive(value)
        && !row.terminal
        && row.argument_id.is_some()
        && row.formal_index.is_some()
        && row.binding_kind
            != Some(crate::analyzer::usages::call_binding::CallBindingKind::Receiver)
}

#[cfg(test)]
thread_local! {
    static SIBLING_ARGUMENT_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn take_sibling_argument_scans() -> usize {
    SIBLING_ARGUMENT_SCANS.with(|count| count.replace(0))
}

#[derive(Clone)]
enum SiblingArgumentDecision {
    Match,
    NoMatch,
    ContentUnknown,
    ReadUnknown(Arc<CodeQueryRowFieldUnknownReason>),
}

fn sibling_site_read_cause(
    reason: &CodeQueryRowFieldUnknownReason,
) -> Option<DerivationExecutionCause> {
    use results::{SiteValueNotAnalyzedReason as N, SiteValueUnknownReason as U};
    match reason {
        CodeQueryRowFieldUnknownReason::SiteValue(value) => match value.as_ref() {
            // Structural site facts also use this typed content gap when a
            // literal spelling is shadowable or its payload was not retained.
            U::NotConstant
            | U::ConstantPayloadUnavailable
            | U::NotAnalyzed {
                cause: N::Unsupported { .. },
            } => None,
            U::NotAnalyzed {
                cause: N::Cancelled,
            } => Some(DerivationExecutionCause::Cancelled),
            U::NotAnalyzed {
                cause: N::ExceededBudget { .. },
            } => Some(DerivationExecutionCause::Budget),
            U::NotAnalyzed {
                cause: N::ProviderFailed { .. } | N::Unknown,
            }
            | U::NoSourceNode => Some(DerivationExecutionCause::Provider),
        },
        _ => Some(DerivationExecutionCause::Provider),
    }
}

fn sibling_argument_decision(
    analyzer: &dyn IAnalyzer,
    input: &PipelineRow,
    value: &CallBindingValue,
    selector: &CallArgumentSelector,
    predicates: &[QueryRowPredicate],
    access: &mut PredicateSiteAccess<'_>,
    reservation: &mut MemoryReservation,
) -> Result<SiblingArgumentDecision, scalar_projection::SiteReadError> {
    use crate::analyzer::usages::call_binding::{CallBindingCoverage, CallBindingMapping};
    if value.site.report.coverage != CallBindingCoverage::Exhaustive {
        return Ok(SiblingArgumentDecision::ContentUnknown);
    }
    #[cfg(test)]
    SIBLING_ARGUMENT_SCANS.with(|count| count.set(count.get() + 1));
    let mut matches = value
        .site
        .report
        .rows
        .iter()
        .enumerate()
        .filter(|(_, row)| match selector {
            CallArgumentSelector::FormalName(name) => row.formal_name.as_ref() == Some(name),
            CallArgumentSelector::FormalIndex(index) => row.formal_index == Some(*index),
            CallArgumentSelector::FormalAnnotationType(_) => false,
        });
    let Some((index, sibling)) = matches.next() else {
        return Ok(SiblingArgumentDecision::ContentUnknown);
    };
    if matches.next().is_some() || sibling.terminal || sibling.mapping != CallBindingMapping::Exact
    {
        return Ok(SiblingArgumentDecision::ContentUnknown);
    }
    let Some(id) = sibling.argument_id.as_deref() else {
        return Ok(SiblingArgumentDecision::ContentUnknown);
    };
    let Some(argument_index) = value
        .site
        .shape
        .report
        .arguments
        .iter()
        .position(|argument| argument.id == id)
    else {
        return Ok(SiblingArgumentDecision::ContentUnknown);
    };
    let mut sibling_value = value.clone();
    sibling_value.index = index;
    sibling_value.argument_index =
        Some(u32::try_from(argument_index).expect("shape argument ordinals fit in u32"));
    let sibling_row = PipelineRow {
        call_path_evidence: None,
        value: PipelineValue::CallBinding(Box::new(sibling_value)),
        traces: Vec::new(),
        provenance_truncated: false,
        row_projection: Vec::new(),
        tracked_bytes: input.tracked_bytes,
    };
    let site = predicate_site_value(analyzer, &sibling_row, "site.value", access, reservation)?;
    if let Some(Err(error)) = &site {
        let reason = error
            .unknown_reason()
            .expect("site.value failures carry typed reasons");
        return if sibling_site_read_cause(&reason).is_some() {
            Ok(SiblingArgumentDecision::ReadUnknown(Arc::new(reason)))
        } else {
            Ok(SiblingArgumentDecision::ContentUnknown)
        };
    }
    if !matches!(site, Some(Ok(Some(_)))) {
        return Ok(SiblingArgumentDecision::ContentUnknown);
    }
    let values = [site];
    let prepared = PreparedPredicateSites {
        fields: &["site.value"],
        values: &values,
    };
    Ok(
        match row_predicates_match_with_sites(
            analyzer,
            &sibling_row,
            predicates,
            Some(&prepared),
            None,
        ) {
            Ok(RowPredicateMatch::Match) => SiblingArgumentDecision::Match,
            Ok(RowPredicateMatch::NoMatch) => SiblingArgumentDecision::NoMatch,
            Ok(RowPredicateMatch::Undecided(_)) | Err(_) => SiblingArgumentDecision::ContentUnknown,
        },
    )
}

fn call_argument_filter_matches(value: &CallBindingValue, selector: &CallArgumentSelector) -> bool {
    let row = value.row();
    call_argument_row_bound(value)
        && match selector {
            CallArgumentSelector::FormalName(name) => row.formal_name.as_ref() == Some(name),
            CallArgumentSelector::FormalIndex(index) => row.formal_index == Some(*index),
            CallArgumentSelector::FormalAnnotationType(_) => {
                unreachable!("a formal annotation type is matched against the callee declaration")
            }
        }
}

/// The diagnostic for a bound actual whose formal's annotations could not be
/// read or resolved, so `:formal-annotation-type` can neither select nor
/// reject it. Dropping the row silently would read as "no actual reaches an
/// annotated formal".
fn formal_annotation_undecided_diagnostic(
    value: &CallBindingValue,
    annotation_type: &str,
    reason: &str,
) -> CodeQueryDiagnostic {
    let report = &value.site.report;
    let path = rel_path_string(&report.file);
    GapCapture::record_gap_site(
        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        WorkspaceRelativePath::try_from_path(report.file.rel_path())
            .ok()
            .and_then(|path| {
                GapSite::site(
                    path,
                    None,
                    "Formal parameter annotation could not be resolved",
                )
            }),
    );
    // The undecided actual is anchored at this call site.
    let _proof = GapCapture::local_diagnostic_proof(
        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        WorkspaceRelativePath::try_from_path(report.file.rel_path()).ok(),
    );
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::single_file(&report.file),
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        call_relation_facts: None,
        undecided_call_sites: Default::default(),
        uses_omissions: Vec::new(),
        incompleteness: Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: crate::analyzer::common::language_for_file(&report.file).config_label(),
        message: brokk_bifrost_core::bounded_prose!(
            "call_argument :formal-annotation-type {annotation_type:?} is undecided at a call in {path}: formal {} of {}: {reason}",
            value
                .row()
                .formal_index
                .expect("an exactly bound actual has a formal index"),
            value.site.target.as_ref().map_or_else(
                || "the resolved callee".to_string(),
                |target| target.unit.fq_name()
            ),
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: attributed_rows_path(&report.file),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

/// The diagnostic for a bound actual whose formal has no recorded name, so a
/// `:formal-name` selector can neither select nor reject it (#7473). A class
/// jar without a sources jar or `MethodParameters` records no parameter names,
/// and silently dropping the row would read as "this call is not the source".
fn formal_name_unrecorded_diagnostic(value: &CallBindingValue, name: &str) -> CodeQueryDiagnostic {
    let report = &value.site.report;
    let path = rel_path_string(&report.file);
    GapCapture::record_gap_site(
        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        WorkspaceRelativePath::try_from_path(report.file.rel_path())
            .ok()
            .and_then(|path| GapSite::site(path, None, "Formal parameter name was not recorded")),
    );
    // The unknown formal name can withhold only this call-site row.
    let _proof = GapCapture::local_diagnostic_proof(
        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        WorkspaceRelativePath::try_from_path(report.file.rel_path()).ok(),
    );
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::single_file(&report.file),
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        call_relation_facts: None,
        undecided_call_sites: Default::default(),
        uses_omissions: Vec::new(),
        incompleteness: Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: crate::analyzer::common::language_for_file(&report.file).config_label(),
        message: brokk_bifrost_core::bounded_prose!(
            "call_argument :formal-name {name:?} is undecided at a call in {path}: formal {} of {} has no recorded parameter name (its declaring artifact publishes none); select it by :formal-index",
            value
                .row()
                .formal_index
                .expect("an exactly bound actual has a formal index"),
            value
                .site
                .model_callable_id
                .as_deref()
                .or(value.site.semantic_target_id.as_deref())
                .unwrap_or("the resolved callee"),
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: attributed_rows_path(&report.file),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

// Follow the repository's ordered-map accounting: one entry and one link,
// plus owned paths and argument identities. Include per-file diagnostic copies.
fn undecided_site_bytes(site: &UndecidedCallSite, step: &QueryStep, new_file: bool) -> usize {
    let path = site.file.rel_path().as_os_str().len();
    let native_file = path.saturating_add(site.file.root().as_os_str().len());
    let link = std::mem::size_of::<usize>();
    let file_slot = std::mem::size_of::<(ProjectFile, UndecidedWitnessBuilder)>() + link;
    UndecidedCallSites::site_bytes(site).saturating_add(if new_file {
        let diagnostic = call_binding_selector_undecided_diagnostic_value(&site.file, step);
        file_slot
            .saturating_add(native_file)
            .saturating_add(UndecidedCallSites::allocation_overhead())
            .saturating_add(retained_diagnostic_bytes(&diagnostic))
    } else {
        0
    })
}

// Include the owned path copies and spare capacity absent from diagnostic_bytes.
fn retained_diagnostic_bytes(diagnostic: &CodeQueryDiagnostic) -> usize {
    let link = std::mem::size_of::<usize>();
    let origin_bytes = match &diagnostic.origin_paths {
        DiagnosticOriginPaths::Files(paths) => paths
            .iter()
            .map(|path| std::mem::size_of::<String>() + link + path.capacity())
            .sum::<usize>(),
        _ => 0,
    };
    memory_accounting::diagnostic_bytes(diagnostic)
        .saturating_add(
            diagnostic
                .message
                .capacity()
                .saturating_sub(diagnostic.message.len()),
        )
        .saturating_add(origin_bytes)
        .saturating_add(
            diagnostic
                .source
                .as_ref()
                .map_or(0, |source| source.path.capacity()),
        )
        .saturating_add(
            diagnostic
                .withheld_rows_path
                .as_ref()
                .map_or(0, String::capacity),
        )
}

fn retain_charged_read_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    mut diagnostic: CodeQueryDiagnostic,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
) -> Result<(), MemoryBudgetExceeded> {
    let mut reservation = MemoryReservation::new(memory_budget.clone());
    let bytes = retained_diagnostic_bytes(&diagnostic)
        .saturating_add(UndecidedCallSites::allocation_overhead());
    reserve_query_bytes(seed_cache, &mut reservation, bytes)?;
    // The diagnostic's shared evidence carrier keeps the charge alive through
    // diagnostic cloning and aggregation, even though this read has no sites.
    diagnostic.undecided_call_sites = UndecidedCallSites::freeze_charged(
        BTreeMap::new(),
        false,
        reservation,
        memory_budget.clone(),
    );
    diagnostics.push(diagnostic);
    Ok(())
}

struct UndecidedWitnessBuilder {
    sites: BTreeMap<UndecidedCallSite, MemoryReservation>,
    lost_sites: bool,
    reservation: MemoryReservation,
}

#[cfg(test)]
thread_local! {
    // Exercise witness-only refusal without also starving the later row lane.
    pub(super) static REFUSE_NEXT_WITNESS_CHARGE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn retain_undecided_site(
    by_file: &mut BTreeMap<ProjectFile, UndecidedWitnessBuilder>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    lost: &mut Option<MemoryBudgetExceeded>,
    site: UndecidedCallSite,
    step: &QueryStep,
) {
    let existing = by_file.get(&site.file);
    if existing.is_some_and(|sites| sites.sites.contains_key(&site)) {
        return;
    }
    let mut replaced_bytes = 0;
    if let Some(sites) = existing
        && sites.sites.len() == UndecidedCallSites::CAPACITY
    {
        let (last, grant) = sites
            .sites
            .last_key_value()
            .expect("a full site set is nonempty");
        if &site >= last {
            by_file.get_mut(&site.file).expect("file exists").lost_sites = true;
            return;
        }
        replaced_bytes = grant.bytes();
    }
    let bytes = undecided_site_bytes(&site, step, existing.is_none());
    let mut new_reservation = MemoryReservation::new(memory_budget.clone());
    let reservation = &mut new_reservation;
    #[cfg(test)]
    let refuse = REFUSE_NEXT_WITNESS_CHARGE.with(|flag| flag.replace(false));
    #[cfg(test)]
    let admission = if refuse {
        ExecutionMemoryBudget::new(0, None)
            .try_reserve(bytes.saturating_sub(replaced_bytes))
            .map(drop)
    } else {
        reserve_query_bytes(
            seed_cache,
            reservation,
            bytes.saturating_sub(replaced_bytes),
        )
    };
    #[cfg(not(test))]
    let admission = reserve_query_bytes(
        seed_cache,
        reservation,
        bytes.saturating_sub(replaced_bytes),
    );
    if let Err(exceeded) = admission {
        if let Some(sites) = by_file.get_mut(&site.file) {
            sites.lost_sites = true;
        }
        if lost.is_none() {
            *lost = Some(exceeded);
        }
        return;
    }
    let mut site_reservation = MemoryReservation::new(memory_budget.clone());
    if let Some(builder) = by_file.get_mut(&site.file) {
        if replaced_bytes > 0 {
            builder.lost_sites = true;
            let (_, mut old_grant) = builder.sites.pop_last().expect("replacement exists");
            old_grant.transfer_to(replaced_bytes.min(bytes), &mut site_reservation);
        }
        new_reservation.take_into(&mut site_reservation);
        builder.sites.insert(site, site_reservation);
    } else {
        let site_bytes = UndecidedCallSites::site_bytes(&site);
        new_reservation.transfer_to(site_bytes, &mut site_reservation);
        let mut sites = BTreeMap::new();
        sites.insert(site.clone(), site_reservation);
        by_file.insert(
            site.file.clone(),
            UndecidedWitnessBuilder {
                sites,
                lost_sites: false,
                reservation: new_reservation,
            },
        );
    }
}

// Written actuals come from the facts arena. An admitted candidate macro
// instead supplies runtime actuals from the selected semantic realization;
// those rows deliberately have no written position.
fn terminal_actual_is_known(
    coverage: brokk_bifrost_core::analyzer::structural::callable::CallShapeCoverage,
    argument: &crate::analyzer::usages::call_shape::ArgumentRow,
) -> bool {
    argument.position.is_some()
        || coverage
            == brokk_bifrost_core::analyzer::structural::callable::CallShapeCoverage::AdmittedCandidateMacro
}

#[allow(clippy::too_many_arguments)]
fn record_terminal_actuals(
    by_file: &mut BTreeMap<ProjectFile, UndecidedWitnessBuilder>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    lost: &mut Option<MemoryBudgetExceeded>,
    file: &ProjectFile,
    source_identity: Option<crate::analyzer::semantic::ContentIdentity>,
    call_range: (usize, usize),
    coverage: brokk_bifrost_core::analyzer::structural::callable::CallShapeCoverage,
    arguments: &[crate::analyzer::usages::call_shape::ArgumentRow],
    step: &QueryStep,
    location: impl Fn((usize, usize)) -> Option<GapSiteLocation>,
    display_pool: &mut GapDisplayPool,
) -> bool {
    let mut found = false;
    let mut all_known = true;
    for actual in arguments {
        if !terminal_actual_is_known(coverage, actual) {
            all_known = false;
            continue;
        }
        found = true;
        let site = UndecidedCallSite {
            source_identity,
            file: file.clone(),
            call_range,
            actual_range: Some((actual.range.start_byte, actual.range.end_byte)),
            actual_id: Some(actual.id.clone()),
        };
        retain_undecided_site(by_file, memory_budget, seed_cache, lost, site.clone(), step);
        if by_file
            .get(file)
            .is_some_and(|builder| builder.sites.contains_key(&site))
        {
            display_pool.record(
                memory_budget,
                site,
                location((actual.range.start_byte, actual.range.end_byte)),
            );
        }
    }
    found && all_known && coverage.is_exact()
}

fn call_binding_gap_location(
    value: &CallBindingValue,
    span: (usize, usize),
) -> Option<GapSiteLocation> {
    let callable = value
        .site
        .report
        .enclosing_callable
        .as_deref()
        .map(str::to_owned);
    let lines = value.site.shape.facts.as_deref().and_then(|facts| {
        u32::try_from(facts.line_of_byte(span.0))
            .ok()
            .zip(u32::try_from(facts.line_of_byte(span.0.max(span.1.saturating_sub(1)))).ok())
    });
    GapSiteLocation::new(callable, lines)
}

fn record_undecided_call(
    by_file: &mut BTreeMap<ProjectFile, UndecidedWitnessBuilder>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    lost: &mut Option<MemoryBudgetExceeded>,
    value: &CallBindingValue,
    step: &QueryStep,
    display_pool: &mut GapDisplayPool,
) {
    let row = value.row();
    let call = value.site.report.range;
    let call_range = (call.start_byte, call.end_byte);
    if matches!(step, QueryStep::CallArgument(_)) && row.terminal {
        // A terminal has no actual/formal pair; the retained shape may still
        // prove actuals whose formal selection is undecided.
        let shape = &value.site.shape.report;
        if record_terminal_actuals(
            by_file,
            memory_budget,
            seed_cache,
            lost,
            value.file(),
            value
                .site
                .shape
                .facts
                .as_ref()
                .map(|facts| facts.source_identity()),
            call_range,
            shape.outcome.coverage,
            &shape.arguments,
            step,
            |span| call_binding_gap_location(value, span),
            display_pool,
        ) {
            return;
        }
        // Partial or empty shapes still require a call-level unknown.
    }
    let actual = !matches!(step, QueryStep::ResolvedCall(_));
    let site = UndecidedCallSite {
        source_identity: value
            .site
            .shape
            .facts
            .as_ref()
            .map(|facts| facts.source_identity()),
        file: value.file().clone(),
        call_range,
        actual_range: actual
            .then_some(row.argument_id.as_ref())
            .flatten()
            .map(|_| (row.range.start_byte, row.range.end_byte)),
        actual_id: if actual {
            row.argument_id.clone()
        } else {
            None
        },
    };
    let location = call_binding_gap_location(value, site.actual_range.unwrap_or(site.call_range));
    retain_undecided_site(by_file, memory_budget, seed_cache, lost, site.clone(), step);
    if by_file
        .get(value.file())
        .is_some_and(|builder| builder.sites.contains_key(&site))
    {
        display_pool.record(memory_budget, site, location);
    }
}

#[cfg(test)]
fn call_binding_selector_undecided_diagnostic(
    file: &ProjectFile,
    step: &QueryStep,
) -> CodeQueryDiagnostic {
    // Rejected candidates for this decision are rows of this call file.
    let _proof = GapCapture::local_diagnostic_proof(
        CodeQueryDiagnosticCode::CallBindingSelectorRejected,
        WorkspaceRelativePath::try_from_path(file.rel_path()).ok(),
    );
    CodeQueryDiagnostic::new(call_binding_selector_undecided_diagnostic_value(file, step))
}

// Sizing a potential witness must not report a gap before it is admitted.
fn call_binding_selector_undecided_diagnostic_value(
    file: &ProjectFile,
    step: &QueryStep,
) -> CodeQueryDiagnostic {
    CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::single_file(file),
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        call_relation_facts: None,
        undecided_call_sites: Default::default(),
        uses_omissions: Vec::new(),
        incompleteness: Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::CallBindingSelectorRejected,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: "workspace",
        message: brokk_bifrost_core::bounded_prose!(
            "{} has witnessed call-binding candidates whose selection is undecided",
            step.label()
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: attributed_rows_path(file),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    }
}

fn row_literal_matches(actual: CodeQueryRowScalarRef<'_>, literal: &QueryRowLiteral) -> bool {
    if !actual
        .scalar_type()
        .accepts_literal_type(literal.scalar_type())
    {
        return false;
    }
    match (actual, literal) {
        (CodeQueryRowScalarRef::StableId(actual), QueryRowLiteral::String(expected))
        | (CodeQueryRowScalarRef::String(actual), QueryRowLiteral::String(expected))
        | (CodeQueryRowScalarRef::DeclarationIdentity(actual), QueryRowLiteral::String(expected))
        | (
            CodeQueryRowScalarRef::ConstrainedEnum(actual),
            QueryRowLiteral::ConstrainedEnum(expected),
        ) => actual == expected,
        (CodeQueryRowScalarRef::StringList(actual), QueryRowLiteral::StringList(expected)) => {
            actual == expected
        }
        (CodeQueryRowScalarRef::IntegerList(actual), QueryRowLiteral::IntegerList(expected)) => {
            actual == expected
        }
        (CodeQueryRowScalarRef::Integer(actual), QueryRowLiteral::Integer(expected)) => {
            actual == *expected
        }
        (CodeQueryRowScalarRef::Boolean(actual), QueryRowLiteral::Boolean(expected)) => {
            actual == *expected
        }
        (
            CodeQueryRowScalarRef::SiteValue(results::SiteConstantRef::Str(actual)),
            QueryRowLiteral::String(expected),
        ) => actual == expected,
        (
            CodeQueryRowScalarRef::SiteValue(results::SiteConstantRef::Bool(actual)),
            QueryRowLiteral::Boolean(expected),
        ) => actual == *expected,
        (
            CodeQueryRowScalarRef::SiteValue(results::SiteConstantRef::Null),
            QueryRowLiteral::SiteNull,
        ) => true,
        _ => false,
    }
}

fn row_regex_matches(actual: CodeQueryRowScalarRef<'_>, pattern: &str) -> bool {
    let value = match actual {
        CodeQueryRowScalarRef::StableId(value)
        | CodeQueryRowScalarRef::String(value)
        | CodeQueryRowScalarRef::DeclarationIdentity(value) => value,
        CodeQueryRowScalarRef::StringList(_)
        | CodeQueryRowScalarRef::IntegerList(_)
        | CodeQueryRowScalarRef::Integer(_)
        | CodeQueryRowScalarRef::Boolean(_)
        | CodeQueryRowScalarRef::SiteValue(_)
        | CodeQueryRowScalarRef::ConstrainedEnum(_) => {
            unreachable!("regex row predicates are validated over string fields")
        }
    };
    regex::Regex::new(pattern)
        .expect("regex row predicate is validated before execution")
        .is_match(value)
}

fn row_field_source<'a>(row: &'a PipelineRow, visible: &'a str) -> &'a str {
    row.row_projection
        .iter()
        .find(|column| column.name == visible)
        .map_or(visible, |column| column.source.as_str())
}

pub(super) use brokk_bifrost_rql_api::structural::search::is_occurrence_target_field;

pub(super) fn occurrence_target_execution_cause(
    row: &OccurrenceRow,
) -> Option<DerivationExecutionCause> {
    row.resolution_incompleteness
        .as_ref()
        .and_then(|gap| gap.execution_cause())
        .or(match row.target {
            OccurrenceTarget::Unresolved(DefinitionLookupStatus::Cancelled) => {
                Some(DerivationExecutionCause::Cancelled)
            }
            OccurrenceTarget::Unresolved(DefinitionLookupStatus::ExceededBudget(_)) => {
                Some(DerivationExecutionCause::Budget)
            }
            OccurrenceTarget::Unresolved(DefinitionLookupStatus::Unavailable) => {
                Some(DerivationExecutionCause::Provider)
            }
            _ => None,
        })
}

fn predicate_reads_occurrence_target(row: &PipelineRow, predicate: &QueryRowPredicate) -> bool {
    is_occurrence_target_field(row_field_source(row, &predicate.field))
        || matches!(
            &predicate.operand,
            QueryRowPredicateOperand::Field(field)
                if is_occurrence_target_field(row_field_source(row, field))
        )
}

fn predicate_reads_recursion_bound(row: &PipelineRow, predicate: &QueryRowPredicate) -> bool {
    let reads = |field: &str| {
        super::join::key_leaf(row, field).is_some_and(|(leaf, source)| {
            source == "self_recursion_bound" && matches!(leaf.value, PipelineValue::CallSite(_))
        })
    };
    reads(&predicate.field)
        || matches!(&predicate.operand, QueryRowPredicateOperand::Field(field) if reads(field))
}

fn predicate_reads_deferred_occurrence_target(
    row: &PipelineRow,
    predicate: &QueryRowPredicate,
) -> bool {
    let reads = |field: &str| {
        super::join::key_leaf(row, field).is_some_and(|(leaf, source)| {
            matches!(leaf.value, PipelineValue::Occurrence(_)) && is_occurrence_target_field(source)
        })
    };
    predicate_reads_occurrence_target(row, predicate)
        || reads(&predicate.field)
        || matches!(&predicate.operand, QueryRowPredicateOperand::Field(field) if reads(field))
}

fn predicate_reads_site_value(row: &PipelineRow, predicate: &QueryRowPredicate) -> bool {
    let reads = |field: &str| {
        super::join::key_leaf(row, field).is_some_and(|(_, source)| source == "site.value")
    };
    reads(&predicate.field)
        || matches!(&predicate.operand, QueryRowPredicateOperand::Field(field) if reads(field))
}

/// A false native conjunct rejects the row without preparing lazy fields.
/// Deferred, unknown, and failed reads remain for the full evaluator.
pub(super) fn native_conjunct_rejects_recursion_row(
    analyzer: &dyn IAnalyzer,
    row: &PipelineRow,
    predicates: &[QueryRowPredicate],
) -> bool {
    predicates.iter().any(|predicate| {
        !predicate_reads_recursion_bound(row, predicate)
            && !predicate_reads_deferred_occurrence_target(row, predicate)
            && !predicate_reads_site_value(row, predicate)
            && matches!(
                row_predicates_match(analyzer, row, std::slice::from_ref(predicate)),
                Ok(RowPredicateMatch::NoMatch)
            )
    })
}

fn predicate_decides_undecided_target_kind(
    row: &PipelineRow,
    predicate: &QueryRowPredicate,
) -> bool {
    if row_field_source(row, &predicate.field) != "target_kind" {
        return false;
    }
    match (predicate.op, &predicate.operand) {
        (QueryRowPredicateOp::Eq | QueryRowPredicateOp::Ne, QueryRowPredicateOperand::Literal(QueryRowLiteral::ConstrainedEnum(value))) => {
            matches!(value.as_str(), "none" | "unresolved")
        }
        (QueryRowPredicateOp::In, QueryRowPredicateOperand::Set(values)) => {
            values.iter().any(|value| matches!(value, QueryRowLiteral::ConstrainedEnum(label) if label == "unresolved"))
                || values.iter().all(|value| matches!(value, QueryRowLiteral::ConstrainedEnum(label) if label == "none"))
        }
        _ => false,
    }
}

/// Resolve occurrence rows selected by one target-consuming pipeline step.
/// Rows are grouped by file in first-seen order, and each file's surviving
/// references go through one shared definition batch.
fn resolve_pipeline_occurrence_targets(
    analyzer: &dyn IAnalyzer,
    (occurrence_cache, environment_cache): (
        &mut OccurrenceTraversalCache,
        &mut EnvironmentTraversalCache,
    ),
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    reuse: &mut ReuseVerdict,
    rows: &mut [PipelineRow],
    selected: &[usize],
    cancellation: Option<&CancellationToken>,
) -> bool {
    let mut groups: Vec<(ProjectFile, Vec<usize>)> = Vec::new();
    let mut group_indexes: HashMap<ProjectFile, usize> = HashMap::default();
    for &index in selected {
        let PipelineValue::Occurrence(value) = &rows[index].value else {
            continue;
        };
        let file = value.file().clone();
        let group = match group_indexes.get(&file) {
            Some(&group) => group,
            None => {
                let group = groups.len();
                group_indexes.insert(file.clone(), group);
                groups.push((file, Vec::new()));
                group
            }
        };
        groups[group].1.push(index);
    }

    for (file, indexes) in groups {
        if !indexes.iter().any(|&index| matches!(&rows[index].value, PipelineValue::Occurrence(value) if value.row.class == OccurrenceClass::Reference && matches!(value.row.target, OccurrenceTarget::NotDerived))) { continue; }
        let language = crate::analyzer::common::language_for_file(&file);
        let status = environment_cache.ensure_language_resolution(analyzer, language, cancellation);
        match status {
            super::environment::ResolutionEnsureStatus::Ready => {}
            super::environment::ResolutionEnsureStatus::Cancelled => return false,
            _ => {
                environment_cache.report_resolution_unavailable(
                    diagnostics,
                    language,
                    status,
                    cancellation,
                );
                reuse.join_in(EXECUTION_DEPENDENT);
                for index in indexes {
                    let PipelineValue::Occurrence(value) = &mut rows[index].value else {
                        unreachable!()
                    };
                    let row = Arc::make_mut(&mut value.row);
                    if row.class == OccurrenceClass::Reference
                        && matches!(row.target, OccurrenceTarget::NotDerived)
                    {
                        row.target =
                            OccurrenceTarget::Unresolved(DefinitionLookupStatus::Unavailable);
                    }
                }
                continue;
            }
        }

        let mut occurrence_rows = indexes
            .iter()
            .map(|&index| {
                let PipelineValue::Occurrence(value) = &rows[index].value else {
                    unreachable!("the occurrence row group contains only occurrences")
                };
                value.row.as_ref().clone()
            })
            .collect::<Vec<_>>();
        if !occurrence_cache.resolve_targets_for_rows(
            analyzer,
            &file,
            &mut occurrence_rows,
            cancellation,
        ) {
            return false;
        }
        for (index, occurrence) in indexes.into_iter().zip(occurrence_rows) {
            let PipelineValue::Occurrence(value) = &mut rows[index].value else {
                unreachable!("the occurrence row group contains only occurrences")
            };
            value.row = Arc::new(occurrence);
        }
    }
    true
}

#[derive(Debug)]
pub(super) struct RowPredicateReason {
    ordinal: usize,
    field: String,
    sentinel: String,
    detail: String,
    incompleteness: Incompleteness,
    execution_cause: Option<DerivationExecutionCause>,
    ambiguity: bool,
}

#[derive(Debug)]
pub(super) enum RowPredicateMatch {
    Match,
    NoMatch,
    Undecided(Vec<RowPredicateReason>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BindingPredicateDecision {
    DefinitelyTrue,
    DefinitelyFalse,
    Unknown,
}

impl BindingPredicateDecision {
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::DefinitelyFalse, _) | (_, Self::DefinitelyFalse) => Self::DefinitelyFalse,
            (Self::DefinitelyTrue, Self::DefinitelyTrue) => Self::DefinitelyTrue,
            _ => Self::Unknown,
        }
    }
}

pub(super) fn binding_seed_invariant_decision(
    binding: &BindingValue,
    filter: &crate::query::BindingFilter,
) -> BindingPredicateDecision {
    use BindingPredicateDecision::*;
    let row = binding.canonical_row();
    // Matching the representative's hoisting does not prove that an omitted
    // representative of the same key has the same hoisting.
    if !filter.matches_identity(row.kind, &row.name) {
        DefinitelyFalse
    } else if filter.hoisting.is_empty() {
        DefinitelyTrue
    } else {
        Unknown
    }
}

pub(super) fn binding_filter_invariant_decision(
    analyzer: &dyn IAnalyzer,
    binding: &BindingValue,
    predicates: &[QueryRowPredicate],
) -> BindingPredicateDecision {
    use BindingPredicateDecision::*;
    let row = PipelineRow {
        value: PipelineValue::Binding(BindingValue {
            index: binding.canonical_index(),
            shadowed: false,
            reached_from: None,
            ..binding.clone()
        }),
        call_path_evidence: None,
        traces: Vec::new(),
        provenance_truncated: false,
        row_projection: Vec::new(),
        tracked_bytes: 0,
    };
    // Filter IR is a conjunction of scalar predicates. A false conjunct is
    // decisive even if other conjuncts refer to physical row properties.
    let mut decision = DefinitelyTrue;
    for predicate in predicates {
        let answer = if matches!(predicate.field.as_str(), "name" | "kind")
            && !matches!(predicate.operand, QueryRowPredicateOperand::Field(_))
        {
            match row_predicates_match(analyzer, &row, std::slice::from_ref(predicate)) {
                Ok(RowPredicateMatch::Match) => DefinitelyTrue,
                Ok(RowPredicateMatch::NoMatch) => DefinitelyFalse,
                Ok(RowPredicateMatch::Undecided(_)) | Err(_) => Unknown,
            }
        } else {
            Unknown
        };
        decision = decision.and(answer);
        if decision == DefinitelyFalse {
            break;
        }
    }
    decision
}

/// Site values are prepared through the same admitted file window as joins
/// and unit projection. Owned constants are charged until filter decisions
/// have been prepared in input order.
struct PredicateSiteAccess<'a> {
    cache: &'a mut scalar_projection::SiteValueCache,
    seed_cache: &'a mut SeedMemo,
    cancellation: Option<&'a CancellationToken>,
    acquisition: Option<scalar_projection::SiteAcquisition<'a>>,
}

#[cfg(test)]
thread_local! {
    static E1A_WINDOW_CLEANUP: std::cell::Cell<(bool, bool)> = const { std::cell::Cell::new((false, false)) };
    static E1A_PRESSURE_STAGE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    static SITE_FILTER_PATH_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SITE_FILTER_COLUMNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CALL_BINDINGS_SORT_HEADROOM: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) fn set_e1a_pressure_stage(stage: Option<&'static str>) {
    E1A_PRESSURE_STAGE.with(|cell| cell.set(stage));
}

#[cfg(test)]
pub(super) fn take_e1a_window_cleanup() -> (bool, bool) {
    E1A_WINDOW_CLEANUP.with(|cell| cell.replace((false, false)))
}

#[cfg(test)]
pub(super) fn e1a_pressure(
    stage: &'static str,
    budget: &Arc<ExecutionMemoryBudget>,
) -> Option<MemoryReservation> {
    E1A_PRESSURE_STAGE.with(|cell| {
        (cell.get() == Some(stage)).then(|| {
            let mut reservation = MemoryReservation::new(Arc::clone(budget));
            let remaining = budget
                .local_capacity_bytes()
                .saturating_sub(budget.local_live_bytes());
            reservation.reserve(remaining).expect("test pressure fits");
            reservation
        })
    })
}

/// Leave only `headroom` request bytes free when the call-binding sort
/// reserves its scratch, by holding the rest for the duration of that
/// reservation. The refusal then goes through the production path.
#[cfg(test)]
pub(super) fn set_call_bindings_sort_headroom(headroom: Option<usize>) {
    CALL_BINDINGS_SORT_HEADROOM.with(|cell| cell.set(headroom));
}

#[cfg(test)]
pub(super) fn take_site_filter_path_checks() -> usize {
    SITE_FILTER_PATH_CHECKS.with(|count| count.replace(0))
}

#[cfg(test)]
pub(super) fn take_site_filter_columns() -> usize {
    SITE_FILTER_COLUMNS.with(|count| count.replace(0))
}

fn predicate_site_leaf<'a>(row: &'a PipelineRow, field: &'a str) -> Option<&'a PipelineRow> {
    #[cfg(test)]
    SITE_FILTER_PATH_CHECKS.with(|count| count.set(count.get() + 1));
    let (leaf, source) = super::join::key_leaf(row, field)?;
    (source == "site.value"
        && matches!(
            leaf.value,
            PipelineValue::ExpressionSite(_)
                | PipelineValue::CallArgument(_)
                | PipelineValue::CallBinding(_)
        ))
    .then_some(leaf)
}

fn predicate_site_value(
    analyzer: &dyn IAnalyzer,
    row: &PipelineRow,
    field: &str,
    access: &mut PredicateSiteAccess<'_>,
    reservation: &mut MemoryReservation,
) -> Result<Option<PredicateSiteValue>, scalar_projection::SiteReadError> {
    let Some(leaf) = predicate_site_leaf(row, field) else {
        return Ok(None);
    };
    let value = access.cache.field_with_acquisition(
        analyzer,
        leaf,
        access.seed_cache,
        access.cancellation,
        access.acquisition.as_mut(),
        None,
    )?;
    let value = match value {
        Ok(None) => Ok(None),
        Ok(Some(CodeQueryRowScalarRef::SiteValue(value))) => {
            let bytes = match value {
                results::SiteConstantRef::Str(value) => value.len(),
                results::SiteConstantRef::Int { magnitude, .. } => magnitude.len(),
                results::SiteConstantRef::Bool(_) | results::SiteConstantRef::Null => 0,
            };
            reserve_query_bytes(access.seed_cache, reservation, bytes)?;
            Ok(Some(value.to_owned()))
        }
        Ok(Some(_)) => unreachable!("site.value is a typed constant"),
        Err(reason) => {
            let bytes =
                memory_accounting::row_field_unknown_reason_bytes(&reason) + "site.value".len();
            reserve_query_bytes(access.seed_cache, reservation, bytes)?;
            let domain = scalar_projection::PipelineScalarRow::new(analyzer, leaf).domain();
            Err(CodeQueryRowFieldError::unknown(
                domain,
                "site.value",
                reason,
            ))
        }
    };
    Ok(Some(value))
}

type PredicateSiteValue = Result<Option<results::SiteConstant>, CodeQueryRowFieldError>;

struct PreparedPredicateSites<'a> {
    fields: &'a [&'a str],
    values: &'a [Option<PredicateSiteValue>],
}

#[cfg(test)]
pub(super) fn predicate_with_site_budget_for_test(
    analyzer: &dyn IAnalyzer,
    row: &PipelineRow,
    budget: Arc<ExecutionMemoryBudget>,
) -> Result<Result<RowPredicateMatch, String>, scalar_projection::SiteReadError> {
    let mut cache = scalar_projection::SiteValueCache::new(budget.clone());
    let mut reservation = MemoryReservation::new(budget);
    let mut seed_cache = SeedMemo::default();
    let mut query_budget = CodeQueryExecutionBudget::default();
    let mut diagnostics = Vec::new();
    let mut profile = None;
    let mut access = PredicateSiteAccess {
        cache: &mut cache,
        seed_cache: &mut seed_cache,
        cancellation: None,
        acquisition: Some(scalar_projection::SiteAcquisition {
            budget: &mut query_budget,
            scan_ledger: None,
            limits: CodeQueryExecutionLimits::default(),
            diagnostics: &mut diagnostics,
            cache_profile: &mut profile,
        }),
    };
    let value = predicate_site_value(analyzer, row, "site.value", &mut access, &mut reservation)?;
    let values = [value];
    let prepared = PreparedPredicateSites {
        fields: &["site.value"],
        values: &values,
    };
    Ok(row_predicates_match_with_sites(
        analyzer,
        row,
        &[QueryRowPredicate {
            field: "site.value".into(),
            op: QueryRowPredicateOp::IsNotNull,
            operand: QueryRowPredicateOperand::None,
        }],
        Some(&prepared),
        None,
    ))
}

pub(super) fn row_predicates_match(
    analyzer: &dyn IAnalyzer,
    row: &PipelineRow,
    predicates: &[QueryRowPredicate],
) -> Result<RowPredicateMatch, String> {
    row_predicates_match_with_sites(analyzer, row, predicates, None, None)
}

fn row_predicates_match_with_sites(
    analyzer: &dyn IAnalyzer,
    row: &PipelineRow,
    predicates: &[QueryRowPredicate],
    sites: Option<&PreparedPredicateSites<'_>>,
    sources: Option<&std::cell::RefCell<scalar_projection::ScalarSourceCache>>,
) -> Result<RowPredicateMatch, String> {
    let public = match sources {
        Some(sources) => scalar_projection::PipelineScalarRow::with_sources(analyzer, row, sources),
        None => scalar_projection::PipelineScalarRow::new(analyzer, row),
    };
    let mut reasons = Vec::new();
    let mut field_error = None;
    for (ordinal, predicate) in predicates.iter().enumerate() {
        if let PipelineValue::Occurrence(value) = &row.value
            && value.row.target.is_undecided()
            && predicate_reads_occurrence_target(row, predicate)
            // The reported unresolved kind and the non-reference none kind
            // decide these comparisons without certifying a target.
            && !predicate_decides_undecided_target_kind(row, predicate)
        {
            reasons.push(RowPredicateReason {
                ordinal,
                field: predicate.field.clone(),
                sentinel: occurrences::target_status_label(&value.row.target).to_owned(),
                detail: if matches!(
                    value.row.target,
                    OccurrenceTarget::Unresolved(DefinitionLookupStatus::Ambiguous)
                ) {
                    "occurrence target is ambiguous"
                } else {
                    "occurrence target resolution is incomplete"
                }
                .to_owned(),
                incompleteness: occurrence_target_execution_cause(&value.row)
                    .map_or(Incompleteness::Content, Incompleteness::Operational),
                execution_cause: occurrence_target_execution_cause(&value.row),
                ambiguity: matches!(
                    value.row.target,
                    OccurrenceTarget::Unresolved(DefinitionLookupStatus::Ambiguous)
                ),
            });
            continue;
        }
        let read_site = |field: &str| -> Result<Option<Option<&results::SiteConstant>>, String> {
            let Some(sites) = sites else { return Ok(None) };
            let Some(index) = sites.fields.iter().position(|name| *name == field) else {
                return Ok(None);
            };
            match &sites.values[index] {
                Some(Ok(value)) => Ok(Some(value.as_ref())),
                Some(Err(error)) => Err(error.to_string()),
                None => Ok(None),
            }
        };
        let operands = || -> Result<_, String> {
            let read = |field: &str| -> Result<Option<CodeQueryRowScalarRef<'_>>, String> {
                match read_site(field)? {
                    Some(value) => {
                        Ok(value.map(|value| CodeQueryRowScalarRef::SiteValue(value.borrowed())))
                    }
                    None => public
                        .field(row_field_source(row, field))
                        .map_err(|error| error.to_string()),
                }
            };
            let left = read(&predicate.field)?;
            let right = match &predicate.operand {
                QueryRowPredicateOperand::Field(field) => read(field)?,
                _ => None,
            };
            Ok((left, right))
        };
        let (left, right) = match operands() {
            Ok(operands) => operands,
            Err(error) => {
                // A later false conjunct still decides the whole predicate.
                field_error.get_or_insert(error);
                continue;
            }
        };
        // Resolve both operands through the projection before consulting metadata.
        let mut uncertain = Vec::new();
        let mut inspect = |visible: &str, actual: Option<CodeQueryRowScalarRef<'_>>| {
            let canonical = row_field_source(row, visible);
            if let Some(CodeQueryRowScalarRef::ConstrainedEnum(label)) = actual {
                let domain = public
                    .field_metadata(canonical)
                    .and_then(|field| field.value_domain)
                    .expect("enum fields declare a domain");
                if domain.is_undecided(label) {
                    uncertain.push((
                        canonical.to_string(),
                        visible.to_string(),
                        label.to_string(),
                        domain,
                    ));
                }
            }
        };
        inspect(&predicate.field, left);
        let explicit = match &predicate.operand {
            QueryRowPredicateOperand::None => true,
            QueryRowPredicateOperand::Literal(value) => {
                left.is_some_and(|actual| row_literal_matches(actual, value))
            }
            QueryRowPredicateOperand::Set(values) => left.is_some_and(|actual| {
                values
                    .iter()
                    .any(|value| row_literal_matches(actual, value))
            }),
            QueryRowPredicateOperand::Field(field) => {
                let right_source = row_field_source(row, field);
                inspect(field, right);
                if left.is_none() || right.is_none() {
                    // A certified absence cannot satisfy a field comparison.
                    uncertain.clear();
                    true
                } else {
                    // Equal undecided labels in two different fields do not show that
                    // the underlying properties are equal; only a field compared with
                    // itself is decided.
                    row_field_source(row, &predicate.field) == right_source
                }
            }
        };
        if !uncertain.is_empty() && !explicit {
            for (field, visible, label, domain) in uncertain {
                let incompleteness = super::join::key_leaf(row, &visible)
                    .and_then(|(leaf, source)| match (&leaf.value, source) {
                        (PipelineValue::CallSite(site), "self_recursion_bound") => {
                            site.10.map(|(_, cause)| cause)
                        }
                        _ => None,
                    })
                    .unwrap_or(Incompleteness::Content);
                reasons.push(RowPredicateReason {
                    ordinal,
                    field,
                    sentinel: label,
                    detail: format!(
                        "alias={visible:?}, domain={domain:?}, predicate={predicate:?}"
                    ),
                    incompleteness,
                    execution_cause: None,
                    ambiguity: false,
                });
            }
            continue;
        }
        let holds = match (predicate.op, &predicate.operand) {
            (QueryRowPredicateOp::IsNull, QueryRowPredicateOperand::None) => left.is_none(),
            (QueryRowPredicateOp::IsNotNull, QueryRowPredicateOperand::None) => left.is_some(),
            (QueryRowPredicateOp::In, QueryRowPredicateOperand::Set(values)) => {
                left.is_some_and(|actual| {
                    values
                        .iter()
                        .any(|value| row_literal_matches(actual, value))
                })
            }
            (op, QueryRowPredicateOperand::Literal(value)) => left.is_some_and(|actual| match op {
                QueryRowPredicateOp::Eq => row_literal_matches(actual, value),
                QueryRowPredicateOp::Ne => !row_literal_matches(actual, value),
                QueryRowPredicateOp::Regex => {
                    let QueryRowLiteral::String(pattern) = value else {
                        unreachable!("regex row predicate literal is validated as a string")
                    };
                    row_regex_matches(actual, pattern)
                }
                QueryRowPredicateOp::Lt
                | QueryRowPredicateOp::Le
                | QueryRowPredicateOp::Gt
                | QueryRowPredicateOp::Ge => {
                    let CodeQueryRowScalarRef::Integer(actual) = actual else {
                        unreachable!("ordered row predicates are validated over integers")
                    };
                    let QueryRowLiteral::Integer(expected) = value else {
                        unreachable!("ordered row predicate literal is validated as an integer")
                    };
                    match op {
                        QueryRowPredicateOp::Lt => actual < *expected,
                        QueryRowPredicateOp::Le => actual <= *expected,
                        QueryRowPredicateOp::Gt => actual > *expected,
                        QueryRowPredicateOp::Ge => actual >= *expected,
                        _ => unreachable!("ordered operator matched above"),
                    }
                }
                _ => unreachable!("predicate operand shape is validated before execution"),
            }),
            (op, QueryRowPredicateOperand::Field(_)) => match (left, right) {
                (Some(left), Some(right)) => match op {
                    QueryRowPredicateOp::Eq => left == right,
                    QueryRowPredicateOp::Ne => left != right,
                    QueryRowPredicateOp::Lt
                    | QueryRowPredicateOp::Le
                    | QueryRowPredicateOp::Gt
                    | QueryRowPredicateOp::Ge => {
                        let (
                            CodeQueryRowScalarRef::Integer(left),
                            CodeQueryRowScalarRef::Integer(right),
                        ) = (left, right)
                        else {
                            unreachable!("ordered row field comparison is validated over integers")
                        };
                        match op {
                            QueryRowPredicateOp::Lt => left < right,
                            QueryRowPredicateOp::Le => left <= right,
                            QueryRowPredicateOp::Gt => left > right,
                            QueryRowPredicateOp::Ge => left >= right,
                            _ => unreachable!("ordered operator matched above"),
                        }
                    }
                    _ => unreachable!("predicate operand shape is validated before execution"),
                },
                _ => false,
            },
            _ => unreachable!("predicate operator and operand are validated before execution"),
        };
        if !holds {
            return Ok(RowPredicateMatch::NoMatch);
        }
    }
    if let Some(error) = field_error {
        return Err(error);
    }
    Ok(if reasons.is_empty() {
        RowPredicateMatch::Match
    } else {
        RowPredicateMatch::Undecided(reasons)
    })
}

fn release_input_row(row: PipelineRow, input_reservation: &mut MemoryReservation) {
    let bytes = row.tracked_bytes;
    drop(row);
    input_reservation.release(bytes);
}

fn retain_row_local_step(
    mut row: PipelineRow,
    step: &QueryStep,
    op_bytes: usize,
    input_reservation: &mut MemoryReservation,
    output_reservation: &mut MemoryReservation,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
) -> Result<PipelineRow, MemoryBudgetExceeded> {
    // Pairs have no native provenance reference. Their operand traces already
    // identify the contributing rows, so preserve those through local steps.
    if !row.traces.is_empty() && !matches!(row.value, PipelineValue::Pair(_)) {
        let value = pipeline_trace_value(&row.value)
            .expect("every typed row domain has a detailed provenance value");
        let step = retain_trace_step(memory_budget, seed_cache, step, op_bytes, value, None)?;
        for trace in &mut row.traces {
            trace.push_step(memory_budget, seed_cache, step.clone())?;
        }
    }
    let old_bytes = row.tracked_bytes;
    let bytes = memory_accounting::compute_pipeline_row_tracked_bytes(
        &row.value,
        &row.traces,
        &row.row_projection,
        row.call_path_evidence.as_ref(),
    );
    reserve_query_bytes(
        seed_cache,
        output_reservation,
        bytes.saturating_sub(old_bytes),
    )?;
    input_reservation.transfer_to(old_bytes.min(bytes), output_reservation);
    input_reservation.release(old_bytes.saturating_sub(bytes));
    row.tracked_bytes = bytes;
    Ok(row)
}

/// One terminal step request and whether it narrowed any admitted procedure.
pub(super) type ReachesStepDemand<'a> = (
    &'a Result<Arc<super::ControlReachesDemand>, MemoryBudgetExceeded>,
    &'a std::cell::Cell<bool>,
);

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_plan_step(
    step: &QueryStep,
    site_filter: bool,
    recursion_demand: bool,
    python_receiver_demand: PythonReceiverDemand,
    call_binding_filter: Option<&ResolvedCallFilter>,
    token: QueryToken<'_>,
    derived_layer_request: Option<DerivedLayerRequest>,
    diagnostic_relevance_predicates: &[QueryRowPredicate],
    final_in_authored_suffix: bool,
    rows: Vec<PipelineRow>,
    input_truncated: bool,
    mut input_reservation: MemoryReservation,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    step_output_cap: StepOutputCap,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    instrumentation: Option<&mut QueryStepInstrumentation>,
    reaches_demand: Option<ReachesStepDemand<'_>>,
) -> PlanExecution {
    // Each authored expansion has its own incoming-miss allowance. Outgoing
    // work and earlier expansions remain charged to the query-wide scan limit.
    state.budget.callers_scanned_files = 0;
    state.budget.callers_scanned_source_bytes = 0;
    let input_incomplete =
        code_query_completion(input_truncated, diagnostics) != CodeQueryCompletion::Complete;
    let mut truncated = false;
    if state
        .cancellation
        .is_some_and(CancellationToken::is_cancelled)
    {
        return PlanExecution::cancelled();
    }
    if matches!(step, QueryStep::LeftOf | QueryStep::RightOf) {
        let mut output = Vec::new();
        let mut indexes = HashMap::default();
        let mut reservation = MemoryReservation::new(state.memory_budget.clone());
        let mut index_reservation = MemoryReservation::new(state.memory_budget.clone());
        let cap = step_output_cap.resolve(limits.max_pipeline_rows);
        let mut stopped = input_truncated;
        let mut configured_cap = false;
        for row in rows {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                push_cancelled_diagnostic(diagnostics);
                if !final_in_authored_suffix {
                    output.clear();
                }
                let mut result = PlanExecution::new(output, true, reservation);
                result.release_discarded_rows();
                result.mark_cancelled();
                return result;
            }
            let PipelineValue::Pair(pair) = &row.value else {
                unreachable!("the validated side selector receives paired rows");
            };
            let selected = if matches!(step, QueryStep::LeftOf) {
                &pair.left
            } else {
                &pair.right
            };
            let new_row = output.len() >= cap && !indexes.contains_key(&selected.value.key());
            if new_row && matches!(step_output_cap, StepOutputCap::Terminal(_)) {
                configured_cap = true;
                push_truncation_diagnostic(diagnostics, &state.budget, cap);
                break;
            }
            if new_row || state.budget.pipeline_rows >= limits.max_pipeline_rows {
                stopped = true;
                // dual-write: state
                state.mark_execution_dependent();
                push_pipeline_budget_diagnostic(diagnostics, &state.budget);
                break;
            }
            let selected = selected.clone();
            if let Err(exceeded) = merge_pipeline_row_budgeted(
                &mut output,
                &mut indexes,
                selected,
                &mut reservation,
                &mut index_reservation,
                &mut state.seed_cache,
            ) {
                stopped = true;
                // dual-write: state
                state.mark_execution_dependent();
                push_memory_budget_diagnostic(diagnostics, exceeded, step.label());
                break;
            }
            state.budget.pipeline_rows = state.budget.pipeline_rows.saturating_add(1);
        }
        input_reservation.release_all();
        let mut result = PlanExecution::new(output, stopped, reservation);
        if configured_cap {
            result.mark_configured_cap();
        }
        return result;
    }
    if matches!(step, QueryStep::CallSitesTo(_))
        && let Some(file) = state.call_cache.incoming_file.clone()
    {
        let mut seen = HashSet::default();
        let targets: Vec<_> = rows
            .iter()
            .filter_map(|row| match &row.value {
                PipelineValue::Declaration(value) if seen.insert(value.unit.clone()) => {
                    Some(value.unit.clone())
                }
                _ => None,
            })
            .collect();
        let scan_grants = IncomingCallScanGrants::remaining(&state.budget, limits);
        let relation_limits = scan_grants.provider;
        let answers = CallRelationService::incoming_in_file(
            state.analyzer,
            token,
            &file,
            &targets,
            relation_limits,
            state.cancellation,
        )
        .unwrap_or_else(|| {
            targets
                .iter()
                .map(|_| CallRelationResult {
                    proof_authority: UsageProofAuthority::Native,
                    caller_inventory: CallerInventoryCoverage::Incomplete,
                    ..CallRelationResult::default()
                })
                .collect()
        });
        assert_eq!(answers.len(), targets.len());
        for (target, answer) in targets.into_iter().zip(answers) {
            let relation_start = state.budget;
            // Prefetch scans spend the operational query and expansion limits.
            // Consumption separately charges answer-determined admission.
            state.budget.call_scanned_files = state
                .budget
                .call_scanned_files
                .saturating_add(answer.work.scanned_files);
            state.budget.call_scanned_source_bytes = state
                .budget
                .call_scanned_source_bytes
                .saturating_add(answer.work.scanned_source_bytes);
            state.budget.call_examined_references = state
                .budget
                .call_examined_references
                .saturating_add(answer.work.examined_candidates);
            state.budget.callers_scanned_files = state
                .budget
                .callers_scanned_files
                .saturating_add(answer.work.scanned_files);
            state.budget.callers_scanned_source_bytes = state
                .budget
                .callers_scanned_source_bytes
                .saturating_add(answer.work.scanned_source_bytes);
            if !answer.cancelled
                && (call_scan_budget_exceeded(&state.budget, limits) || answer.scan_grant_refused())
            {
                if call_scan_budget_exceeded(&state.budget, limits)
                    || scan_grants.user_refused(&answer)
                {
                    push_call_relation_budget_diagnostics(
                        diagnostics,
                        &state.budget,
                        limits,
                        &relation_start,
                        &answer.budget_refusals,
                    );
                } else {
                    push_call_scan_budget_diagnostic(diagnostics, target.source());
                }
                return PlanExecution::truncated();
            }
            if !answer.cancelled
                && (state.budget.callers_scanned_files > limits.max_call_scanned_files
                    || state.budget.callers_scanned_source_bytes
                        > limits.max_call_scanned_source_bytes)
            {
                push_call_scan_budget_diagnostic(diagnostics, target.source());
                return PlanExecution::truncated();
            }
            if !answer.cancelled && !answer.budget_refusals.is_empty() {
                let mut evidence = Vec::new();
                push_call_relation_budget_diagnostics(
                    &mut evidence,
                    &state.budget,
                    limits,
                    &relation_start,
                    &answer.budget_refusals,
                );
                state
                    .call_cache
                    .incoming_scan_refusals
                    .insert(target.clone(), evidence);
            } else {
                state.call_cache.incoming_scan_refusals.remove(&target);
            }
            state.call_cache.reporting.reported_incoming.remove(&target);
            state
                .call_cache
                .incoming
                .read_mut(&memo_attribution(state.analyzer), |memo| {
                    memo.insert(target, answer);
                });
        }
    }
    let script_modules = if matches!(step, QueryStep::PythonDocumentation) {
        let mut context = super::python_import_cycles::PythonImportCycleContext {
            analyzer: state.analyzer,
            access_mode: state.access_mode,
            budget: &mut state.budget,
            access_failure: &mut state.access_failure,
            limits,
            cancellation: state.cancellation,
            reuse: &mut state.reuse,
        };
        python_rule_facts::classify_script_modules(
            &mut context,
            &mut state.environment_cache,
            &rows,
            diagnostics,
        )
    } else {
        HashMap::default()
    };
    let mut use_snapshot_imports = false;
    let mut use_persisted_imports = false;
    let mut snapshot_lifecycle = None;
    let mut snapshot_relation_complete = true;
    let mut import_relation_incomplete = false;
    let mut persisted_import_content = None;
    let mut persisted_import_adjacency = None;
    let mut persisted_imports_exhausted = false;
    if !rows.is_empty() && matches!(step, QueryStep::ImportsOf | QueryStep::ImportersOf) {
        discard_stale_request_import_graph(state);
        if state.access_mode.permits_persisted_import_graph()
            && let Some(content_identity) = state.analyzer.workspace_content_identity()
        {
            // The receipt pairs the target content identity with the refusal.
            if state
                .import_refresh_refusal
                .is_some_and(|(cached_content, _)| cached_content != content_identity)
            {
                state.import_refresh_refusal = None;
            }
            let mut seeds = rows
                .iter()
                .filter_map(|row| match &row.value {
                    PipelineValue::File(file) => Some(file.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>();
            seeds.sort_by_key(rel_path_string);
            seeds.dedup();
            if !seeds.is_empty() {
                if brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
                    state.analyzer.read_ledger_attached()
                }) {
                    let languages = state.analyzer.languages().into_iter().collect::<Vec<_>>();
                    state
                        .analyzer
                        .record_read(state.analyzer.workspace_scope_read_key(&languages));
                }
                let direction = if step == &QueryStep::ImportersOf {
                    PersistedImportDirection::Reverse
                } else {
                    PersistedImportDirection::Forward
                };
                let edge_limit = limits
                    .max_pipeline_rows
                    .saturating_sub(state.budget.import_edges_resolved);
                match state.analyzer.read_persisted_import_adjacency(
                    content_identity,
                    direction,
                    &seeds,
                    edge_limit,
                ) {
                    Ok(Some(adjacency))
                        if state.analyzer.workspace_content_matches(content_identity) =>
                    {
                        state.budget.import_edges_resolved = state
                            .budget
                            .import_edges_resolved
                            .saturating_add(adjacency.rows_read);
                        persisted_imports_exhausted = adjacency.exhausted;
                        state.reuse.join_in(adjacency.reuse);
                        persisted_import_content = Some(content_identity);
                        use_persisted_imports = true;
                        if let Some(profile) = &mut state.cache_profile {
                            let relation = if step == &QueryStep::ImportersOf {
                                &mut profile.import_reverse
                            } else {
                                &mut profile.import_forward
                            };
                            relation.record_hit(Some(true), adjacency.rows_read);
                        }
                        persisted_import_adjacency = Some(adjacency);
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => {}
                    Err(error) => {
                        crate::profiling::note(format!(
                            "query_code persistent import graph read failed: {error}"
                        ));
                        if state.access_mode == StructuralAccessMode::IndexedRequired {
                            state.access_failure.get_or_insert_with(|| {
                                format!("reading persistent import graph failed: {error}")
                            });
                        }
                    }
                }
                if !use_persisted_imports {
                    let max_files = limits
                        .max_scanned_files
                        .saturating_sub(state.budget.import_files_resolved);
                    let max_edges = limits
                        .max_pipeline_rows
                        .saturating_sub(state.budget.import_edges_resolved);
                    // A refusal is reusable only against the same stored base
                    // and while the remaining allowance is below the recorded need.
                    let refused_before = match state.import_refresh_refusal {
                        Some((_, refusal)) if max_files < refusal.files => state
                            .analyzer
                            .persisted_import_graph_base()
                            .map(|base| base == refusal.base),
                        _ => Ok(false),
                    };
                    let refreshed = match refused_before {
                        Ok(true) => Ok(Default::default()),
                        Ok(false) => state.analyzer.refresh_persisted_import_graph(
                            content_identity,
                            state.cancellation,
                            max_files,
                            max_edges,
                        ),
                        Err(error) => Err(error),
                    };
                    if let Ok(outcome) = &refreshed
                        && let Some(refusal) = outcome.refused
                    {
                        state.import_refresh_refusal = Some((content_identity, refusal));
                    } else if let Ok(outcome) = &refreshed
                        && outcome.durable
                    {
                        state.import_refresh_refusal = None;
                    }
                    // A refresh that published nothing still resolved files and edges;
                    // the fallback below starts from what is left (#14219).
                    if let Ok(outcome) = &refreshed {
                        state.budget.import_files_resolved = state
                            .budget
                            .import_files_resolved
                            .saturating_add(outcome.work.recomputed_files);
                        state.budget.import_edges_resolved = state
                            .budget
                            .import_edges_resolved
                            .saturating_add(outcome.work.recomputed_edges);
                    }
                    // The refresh's store failure follows its charge.
                    let refreshed = refreshed.and_then(|outcome| match outcome.error {
                        Some(error) => Err(error),
                        None => Ok(outcome),
                    });
                    match refreshed.map(|outcome| outcome.durable.then_some(outcome.work)) {
                        Ok(Some(_)) => {
                            if state.analyzer.workspace_content_matches(content_identity) {
                                // The refresh was charged above: what is left is less than
                                // the allowance the first read used.
                                let refreshed_edge_limit = limits
                                    .max_pipeline_rows
                                    .saturating_sub(state.budget.import_edges_resolved);
                                match state.analyzer.read_persisted_import_adjacency(
                                    content_identity,
                                    direction,
                                    &seeds,
                                    refreshed_edge_limit,
                                ) {
                                    Ok(Some(adjacency))
                                        if state
                                            .analyzer
                                            .workspace_content_matches(content_identity) =>
                                    {
                                        state.budget.import_edges_resolved = state
                                            .budget
                                            .import_edges_resolved
                                            .saturating_add(adjacency.rows_read);
                                        persisted_imports_exhausted = adjacency.exhausted;
                                        state.reuse.join_in(adjacency.reuse);
                                        persisted_import_content = Some(content_identity);
                                        use_persisted_imports = true;
                                        if let Some(profile) = &mut state.cache_profile {
                                            let relation = if step == &QueryStep::ImportersOf {
                                                &mut profile.import_reverse
                                            } else {
                                                &mut profile.import_forward
                                            };
                                            relation.record_hit(Some(true), adjacency.rows_read);
                                        }
                                        persisted_import_adjacency = Some(adjacency);
                                    }
                                    Ok(Some(_)) | Ok(None) => {}
                                    Err(error) => {
                                        crate::profiling::note(format!(
                                            "query_code persistent import graph read after refresh failed: {error}"
                                        ));
                                        if state.access_mode
                                            == StructuralAccessMode::IndexedRequired
                                        {
                                            state.access_failure.get_or_insert_with(|| {
                                                format!(
                                                    "reading refreshed import graph failed: {error}"
                                                )
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(error) => {
                            crate::profiling::note(format!(
                                "query_code incremental import graph refresh failed: {error}"
                            ));
                            if state.access_mode == StructuralAccessMode::IndexedRequired {
                                state.access_failure.get_or_insert_with(|| {
                                    format!("refreshing persistent import graph failed: {error}")
                                });
                            }
                        }
                    }
                }
            }
        }
        if !use_persisted_imports && state.access_mode.permits_snapshot_import_topology() {
            let request = derived_layer_request
                .unwrap_or_else(DerivedLayerRequest::complete_direct_import_topology);
            let build_if_missing = derived_layer_request.is_some();
            snapshot_lifecycle =
                acquire_direct_import_layer(state, token, request, limits, build_if_missing);
        }
        discard_stale_direct_import_layer(state, derived_layer_request.is_some());
        if let Some(topology) = state
            .direct_import_layer
            .as_ref()
            .map(|layer| layer.direct_import_topology())
        {
            let within_request_budget = topology.resolved_files() <= limits.max_scanned_files
                && topology.resolved_edges() <= limits.max_pipeline_rows;
            let relation_complete =
                step == &QueryStep::ImportsOf || topology.reverse_relation_complete();
            use_snapshot_imports = within_request_budget;
            snapshot_relation_complete = relation_complete;
            if !within_request_budget || !relation_complete {
                record_direct_import_fallback(
                    state,
                    "complete direct import topology cannot satisfy this request",
                    derived_layer_request.is_some(),
                );
            }
        }

        if use_snapshot_imports {
            if brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
                state.analyzer.read_ledger_attached()
            }) {
                let languages = state.analyzer.languages().into_iter().collect::<Vec<_>>();
                state
                    .analyzer
                    .record_read(state.analyzer.workspace_scope_read_key(&languages));
            }
            import_relation_incomplete = !snapshot_relation_complete;
            let topology = state
                .direct_import_layer
                .as_deref()
                .expect("snapshot import layer was selected")
                .direct_import_topology();
            let replayed_edges = rows
                .iter()
                .filter_map(|row| match &row.value {
                    PipelineValue::File(file) if step == &QueryStep::ImportersOf => {
                        Some(topology.known_importer_count(file))
                    }
                    PipelineValue::File(file) => topology.import_count(file),
                    PipelineValue::Pair(_)
                    | PipelineValue::StructuralMatch(_)
                    | PipelineValue::Declaration(_)
                    | PipelineValue::Semantic(_)
                    | PipelineValue::ReferenceSite(_)
                    | PipelineValue::CallSite(_)
                    | PipelineValue::ExpressionSite(_)
                    | PipelineValue::JsxAttributeValue(_)
                    | PipelineValue::ReceiverAnalysis(_)
                    | PipelineValue::MemberTargetAnalysis(_)
                    | PipelineValue::ReceiverOutcome(_)
                    | PipelineValue::ReceiverEvidence(_)
                    | PipelineValue::PointsToCandidate(_)
                    | PipelineValue::FieldWriteValue(_)
                    | PipelineValue::RuntimeKeyedReadValue(_)
                    | PipelineValue::CallShape(_)
                    | PipelineValue::CallArgumentGroup(_)
                    | PipelineValue::CallArgument(_)
                    | PipelineValue::CallBinding(_)
                    | PipelineValue::CallEffect(_)
                    | PipelineValue::CallResultContract(_)
                    | PipelineValue::CallResultObligation(_)
                    | PipelineValue::ResultSubjectUse(_)
                    | PipelineValue::ResultContractUse(_)
                    | PipelineValue::ResultContractFailureUse(_)
                    | PipelineValue::NilnessOperation(_)
                    | PipelineValue::SwitchCoverage(_)
                    | PipelineValue::AssignmentRelation(_)
                    | PipelineValue::ClassSetRow(_)
                    | PipelineValue::AbsentMemberFinding(_)
                    | PipelineValue::DetachedTaskTransfer(_)
                    | PipelineValue::ProcedureEffect(_)
                    | PipelineValue::CallableSignature(_)
                    | PipelineValue::LiteralOccurrence(_)
                    | PipelineValue::CallableMetrics(_)
                    | PipelineValue::SignatureParameter(_)
                    | PipelineValue::DecoratedParameter(_)
                    | PipelineValue::CallableApplicability(_)
                    | PipelineValue::OverloadSelection(_)
                    | PipelineValue::MemberSelection(_)
                    | PipelineValue::Occurrence(_)
                    | PipelineValue::LexicalScope(_)
                    | PipelineValue::Binding(_)
                    | PipelineValue::ResolutionCandidate(_)
                    | PipelineValue::CandidateHop(_)
                    | PipelineValue::DispatchOutcome(_)
                    | PipelineValue::DispatchTarget(_)
                    | PipelineValue::MemberFamily(_)
                    | PipelineValue::MemberFamilyEdge(_)
                    | PipelineValue::PythonHierarchyFact(_)
                    | PipelineValue::GenerationSite(_)
                    | PipelineValue::Export(_)
                    | PipelineValue::DeclarationState(_)
                    | PipelineValue::ReferenceEdge(_) => None,
                    PipelineValue::DependencyEvidence(_)
                    | PipelineValue::ConfigurationFact(_)
                    | PipelineValue::CrossDomain(_) => None,
                    PipelineValue::StateEvent(_)
                    | PipelineValue::BindingInitializerCall(_)
                    | PipelineValue::FieldWrite(_)
                    | PipelineValue::FieldRead(_)
                    | PipelineValue::FlowRelation(_)
                    | PipelineValue::ControlRelation(_)
                    | PipelineValue::BranchRelation(_)
                    | PipelineValue::Directive(_)
                    | PipelineValue::CppExpression(_)
                    | PipelineValue::ContractCase(_)
                    | PipelineValue::ValueTransfer(_)
                    | PipelineValue::GuardedPath(_)
                    | PipelineValue::LoopRelation(_)
                    | PipelineValue::FailureHandlerState(_)
                    | PipelineValue::StatementReachability(_)
                    | PipelineValue::PendingCleanupFlow(_)
                    | PipelineValue::Guard(_)
                    | PipelineValue::LockHeld(_)
                    | PipelineValue::SourceSet(_)
                    | PipelineValue::BuildTarget(_)
                    | PipelineValue::FileTargetOwnership(_)
                    | PipelineValue::TopologyEdge(_)
                    | PipelineValue::BuildConfiguration(_)
                    | PipelineValue::RewritePath(_)
                    | PipelineValue::QualifiedPath(_)
                    | PipelineValue::PathSegment(_)
                    | PipelineValue::PythonRuleFact(_) => None,
                })
                .sum();
            if let Some(profile) = &mut state.cache_profile {
                let relation = if step == &QueryStep::ImportersOf {
                    &mut profile.import_reverse
                } else {
                    &mut profile.import_forward
                };
                if snapshot_lifecycle == Some(DerivedLayerLifecycle::Built) {
                    relation.record_miss();
                    relation.record_build(Some(snapshot_relation_complete));
                } else {
                    relation.record_hit(Some(snapshot_relation_complete), replayed_edges);
                }
            }
        } else if !use_persisted_imports {
            if state.import_graph.is_none() {
                state.import_graph = Some(RequestLocalDirectImportGraph::new(state.analyzer));
                state.import_graph_content = state.analyzer.workspace_content_identity();
            }
            let graph = state
                .import_graph
                .as_mut()
                .expect("request import graph was initialized");
            let graph_exhausted = if step == &QueryStep::ImportersOf {
                let cache_observation = state
                    .cache_profile
                    .as_ref()
                    .map(|_| (graph.is_complete(), graph.reverse_relation_complete()));
                if let (Some(profile), Some((cache_hit, cache_complete))) =
                    (&mut state.cache_profile, cache_observation)
                {
                    if cache_hit {
                        let replayed_edges = rows
                            .iter()
                            .filter_map(|row| match &row.value {
                                PipelineValue::File(file) => Some(graph.importer_count(file)),
                                PipelineValue::Pair(_)
                                | PipelineValue::StructuralMatch(_)
                                | PipelineValue::Declaration(_)
                                | PipelineValue::Semantic(_)
                                | PipelineValue::ReferenceSite(_)
                                | PipelineValue::CallSite(_)
                                | PipelineValue::ExpressionSite(_)
                                | PipelineValue::JsxAttributeValue(_)
                                | PipelineValue::ReceiverAnalysis(_)
                                | PipelineValue::MemberTargetAnalysis(_)
                                | PipelineValue::ReceiverOutcome(_)
                                | PipelineValue::ReceiverEvidence(_)
                                | PipelineValue::PointsToCandidate(_)
                                | PipelineValue::FieldWriteValue(_)
                                | PipelineValue::RuntimeKeyedReadValue(_)
                                | PipelineValue::CallShape(_)
                                | PipelineValue::CallArgumentGroup(_)
                                | PipelineValue::CallArgument(_)
                                | PipelineValue::CallBinding(_)
                                | PipelineValue::CallEffect(_)
                                | PipelineValue::CallResultContract(_)
                                | PipelineValue::CallResultObligation(_)
                                | PipelineValue::ResultContractUse(_)
                                | PipelineValue::ResultContractFailureUse(_)
                                | PipelineValue::ResultSubjectUse(_)
                                | PipelineValue::NilnessOperation(_)
                                | PipelineValue::SwitchCoverage(_)
                                | PipelineValue::AssignmentRelation(_)
                                | PipelineValue::ClassSetRow(_)
                                | PipelineValue::AbsentMemberFinding(_)
                                | PipelineValue::DetachedTaskTransfer(_)
                                | PipelineValue::ProcedureEffect(_)
                                | PipelineValue::CallableSignature(_)
                                | PipelineValue::LiteralOccurrence(_)
                                | PipelineValue::CallableMetrics(_)
                                | PipelineValue::SignatureParameter(_)
                                | PipelineValue::DecoratedParameter(_)
                                | PipelineValue::CallableApplicability(_)
                                | PipelineValue::OverloadSelection(_)
                                | PipelineValue::MemberSelection(_)
                                | PipelineValue::Occurrence(_)
                                | PipelineValue::LexicalScope(_)
                                | PipelineValue::Binding(_)
                                | PipelineValue::ResolutionCandidate(_)
                                | PipelineValue::CandidateHop(_)
                                | PipelineValue::DispatchOutcome(_)
                                | PipelineValue::DispatchTarget(_)
                                | PipelineValue::MemberFamily(_)
                                | PipelineValue::MemberFamilyEdge(_)
                                | PipelineValue::PythonHierarchyFact(_)
                                | PipelineValue::GenerationSite(_)
                                | PipelineValue::Export(_)
                                | PipelineValue::DeclarationState(_)
                                | PipelineValue::ReferenceEdge(_)
                                | PipelineValue::DependencyEvidence(_)
                                | PipelineValue::ConfigurationFact(_)
                                | PipelineValue::CrossDomain(_)
                                | PipelineValue::StateEvent(_)
                                | PipelineValue::BindingInitializerCall(_)
                                | PipelineValue::FieldWrite(_)
                                | PipelineValue::FieldRead(_)
                                | PipelineValue::FlowRelation(_)
                                | PipelineValue::ControlRelation(_)
                                | PipelineValue::BranchRelation(_)
                                | PipelineValue::Directive(_)
                                | PipelineValue::CppExpression(_)
                                | PipelineValue::ContractCase(_)
                                | PipelineValue::ValueTransfer(_)
                                | PipelineValue::GuardedPath(_)
                                | PipelineValue::LoopRelation(_)
                                | PipelineValue::FailureHandlerState(_)
                                | PipelineValue::StatementReachability(_)
                                | PipelineValue::PendingCleanupFlow(_)
                                | PipelineValue::Guard(_)
                                | PipelineValue::LockHeld(_)
                                | PipelineValue::SourceSet(_)
                                | PipelineValue::BuildTarget(_)
                                | PipelineValue::FileTargetOwnership(_)
                                | PipelineValue::TopologyEdge(_)
                                | PipelineValue::BuildConfiguration(_)
                                | PipelineValue::RewritePath(_)
                                | PipelineValue::QualifiedPath(_)
                                | PipelineValue::PathSegment(_)
                                | PipelineValue::PythonRuleFact(_) => None,
                            })
                            .sum();
                        profile
                            .import_reverse
                            .record_hit(Some(cache_complete), replayed_edges);
                    } else {
                        profile.import_reverse.record_miss();
                    }
                }
                let resolved_files_before = graph.resolved_files();
                let resolved_edges_before = graph.resolved_edges();
                let max_files = graph.resolved_files().saturating_add(
                    limits
                        .max_scanned_files
                        .saturating_sub(state.budget.import_files_resolved),
                );
                let max_edges = graph.resolved_edges().saturating_add(
                    limits
                        .max_pipeline_rows
                        .saturating_sub(state.budget.import_edges_resolved),
                );
                let exhausted = graph.ensure_complete(
                    state.analyzer,
                    token,
                    max_files,
                    max_edges,
                    state.cancellation,
                );
                import_relation_incomplete = !graph.reverse_relation_complete();
                state.budget.import_files_resolved = state
                    .budget
                    .import_files_resolved
                    .saturating_add(graph.resolved_files().saturating_sub(resolved_files_before));
                state.budget.import_edges_resolved = state
                    .budget
                    .import_edges_resolved
                    .saturating_add(graph.resolved_edges().saturating_sub(resolved_edges_before));
                if cache_observation.is_some_and(|(cache_hit, _)| !cache_hit)
                    && let Some(profile) = &mut state.cache_profile
                {
                    profile
                        .import_reverse
                        .record_build(Some(!exhausted && graph.reverse_relation_complete()));
                }
                exhausted
            } else {
                let mut frontier = rows
                    .iter()
                    .filter_map(|row| match &row.value {
                        PipelineValue::File(file) => Some(file.clone()),
                        PipelineValue::Pair(_)
                        | PipelineValue::StructuralMatch(_)
                        | PipelineValue::Declaration(_)
                        | PipelineValue::Semantic(_)
                        | PipelineValue::ReferenceSite(_)
                        | PipelineValue::CallSite(_)
                        | PipelineValue::ExpressionSite(_)
                        | PipelineValue::JsxAttributeValue(_)
                        | PipelineValue::ReceiverAnalysis(_)
                        | PipelineValue::MemberTargetAnalysis(_)
                        | PipelineValue::ReceiverOutcome(_)
                        | PipelineValue::ReceiverEvidence(_)
                        | PipelineValue::PointsToCandidate(_)
                        | PipelineValue::FieldWriteValue(_)
                        | PipelineValue::RuntimeKeyedReadValue(_)
                        | PipelineValue::CallShape(_)
                        | PipelineValue::CallArgumentGroup(_)
                        | PipelineValue::CallArgument(_)
                        | PipelineValue::CallBinding(_)
                        | PipelineValue::CallEffect(_)
                        | PipelineValue::CallResultContract(_)
                        | PipelineValue::CallResultObligation(_)
                        | PipelineValue::ResultContractUse(_)
                        | PipelineValue::ResultContractFailureUse(_)
                        | PipelineValue::ResultSubjectUse(_)
                        | PipelineValue::NilnessOperation(_)
                        | PipelineValue::SwitchCoverage(_)
                        | PipelineValue::AssignmentRelation(_)
                        | PipelineValue::ClassSetRow(_)
                        | PipelineValue::AbsentMemberFinding(_)
                        | PipelineValue::DetachedTaskTransfer(_)
                        | PipelineValue::ProcedureEffect(_)
                        | PipelineValue::CallableSignature(_)
                        | PipelineValue::LiteralOccurrence(_)
                        | PipelineValue::CallableMetrics(_)
                        | PipelineValue::SignatureParameter(_)
                        | PipelineValue::DecoratedParameter(_)
                        | PipelineValue::CallableApplicability(_)
                        | PipelineValue::OverloadSelection(_)
                        | PipelineValue::MemberSelection(_)
                        | PipelineValue::Occurrence(_)
                        | PipelineValue::LexicalScope(_)
                        | PipelineValue::Binding(_)
                        | PipelineValue::ResolutionCandidate(_)
                        | PipelineValue::CandidateHop(_)
                        | PipelineValue::DispatchOutcome(_)
                        | PipelineValue::DispatchTarget(_)
                        | PipelineValue::MemberFamily(_)
                        | PipelineValue::MemberFamilyEdge(_)
                        | PipelineValue::PythonHierarchyFact(_)
                        | PipelineValue::GenerationSite(_)
                        | PipelineValue::Export(_)
                        | PipelineValue::DeclarationState(_)
                        | PipelineValue::ReferenceEdge(_) => None,
                        PipelineValue::DependencyEvidence(_)
                        | PipelineValue::ConfigurationFact(_)
                        | PipelineValue::CrossDomain(_) => None,
                        PipelineValue::StateEvent(_)
                        | PipelineValue::BindingInitializerCall(_)
                        | PipelineValue::FieldWrite(_)
                        | PipelineValue::FieldRead(_)
                        | PipelineValue::FlowRelation(_)
                        | PipelineValue::ControlRelation(_)
                        | PipelineValue::BranchRelation(_)
                        | PipelineValue::Directive(_)
                        | PipelineValue::CppExpression(_)
                        | PipelineValue::ContractCase(_)
                        | PipelineValue::ValueTransfer(_)
                        | PipelineValue::GuardedPath(_)
                        | PipelineValue::LoopRelation(_)
                        | PipelineValue::FailureHandlerState(_)
                        | PipelineValue::StatementReachability(_)
                        | PipelineValue::PendingCleanupFlow(_)
                        | PipelineValue::Guard(_)
                        | PipelineValue::LockHeld(_)
                        | PipelineValue::SourceSet(_)
                        | PipelineValue::BuildTarget(_)
                        | PipelineValue::FileTargetOwnership(_)
                        | PipelineValue::TopologyEdge(_)
                        | PipelineValue::BuildConfiguration(_)
                        | PipelineValue::RewritePath(_)
                        | PipelineValue::QualifiedPath(_)
                        | PipelineValue::PathSegment(_)
                        | PipelineValue::PythonRuleFact(_) => None,
                    })
                    .collect::<Vec<_>>();
                frontier.sort_by_key(rel_path_string);
                frontier.dedup();
                let cache_observation = state.cache_profile.as_ref().map(|_| {
                    let cache_hit = frontier.iter().all(|file| graph.has_cached_forward(file));
                    let cache_complete = cache_hit && graph.forward_relation_complete(&frontier);
                    let replayed_edges = frontier
                        .iter()
                        .map(|file| graph.cached_forward_edge_count(file))
                        .sum();
                    (cache_hit, cache_complete, replayed_edges)
                });
                if let (Some(profile), Some((cache_hit, cache_complete, replayed_edges))) =
                    (&mut state.cache_profile, cache_observation)
                {
                    if cache_hit {
                        profile
                            .import_forward
                            .record_hit(Some(cache_complete), replayed_edges);
                    } else {
                        profile.import_forward.record_miss();
                    }
                }
                let resolved_files_before = graph.resolved_files();
                let resolved_edges_before = graph.resolved_edges();
                let max_files = graph.resolved_files().saturating_add(
                    limits
                        .max_scanned_files
                        .saturating_sub(state.budget.import_files_resolved),
                );
                let max_edges = graph.resolved_edges().saturating_add(
                    limits
                        .max_pipeline_rows
                        .saturating_sub(state.budget.import_edges_resolved),
                );
                let exhausted = graph.ensure_forward(
                    state.analyzer,
                    token,
                    &frontier,
                    max_files,
                    max_edges,
                    state.cancellation,
                );
                import_relation_incomplete = !graph.forward_relation_complete(&frontier);
                state.budget.import_files_resolved = state
                    .budget
                    .import_files_resolved
                    .saturating_add(graph.resolved_files().saturating_sub(resolved_files_before));
                state.budget.import_edges_resolved = state
                    .budget
                    .import_edges_resolved
                    .saturating_add(graph.resolved_edges().saturating_sub(resolved_edges_before));
                if cache_observation.is_some_and(|(cache_hit, _, _)| !cache_hit)
                    && let Some(profile) = &mut state.cache_profile
                {
                    profile.import_forward.record_build(Some(
                        !exhausted && graph.forward_relation_complete(&frontier),
                    ));
                }
                exhausted
            };
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                return PlanExecution::cancelled();
            }
            if graph_exhausted {
                truncated = true;
                import_relation_incomplete = true;
                push_import_graph_budget_diagnostic(
                    diagnostics,
                    graph.resolved_files(),
                    graph.resolved_edges(),
                    graph.refused_file_charge(),
                    graph.refused_edge_charge(),
                );
            }
        }
        if persisted_imports_exhausted {
            truncated = true;
            import_relation_incomplete = true;
            if let Some(adjacency) = persisted_import_adjacency
                .as_ref()
                .filter(|adjacency| adjacency.retention_refused)
            {
                state.reuse.join_in(adjacency.reuse);
                // dual-write: state.reuse
                brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
                import_relation_incomplete = true;
                diagnostics.push(incomplete_diagnostic(
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    Incompleteness::Operational(DerivationExecutionCause::Provider),
                    "workspace",
                    brokk_bifrost_core::bounded_prose!(
                        "persisted import graph retention was refused"
                    ),
                    Vec::new(),
                ));
            } else {
                push_import_graph_budget_diagnostic(
                    diagnostics,
                    0,
                    persisted_import_adjacency
                        .as_ref()
                        .map_or(0, |adjacency| adjacency.rows_read),
                    None,
                    Some((state.budget.import_edges_resolved, limits.max_pipeline_rows)),
                );
            }
        }
    }
    let max_step_outputs = match step_output_cap {
        StepOutputCap::PipelineRows => PipelineOutputLimit::Budget(limits.max_pipeline_rows),
        StepOutputCap::Terminal(cap) => PipelineOutputLimit::Authored(cap),
    };
    let import_access = if use_persisted_imports {
        persisted_import_adjacency
            .as_ref()
            .map(DirectImportAccess::Persisted)
    } else if use_snapshot_imports {
        state
            .direct_import_layer
            .as_ref()
            .map(|layer| layer.direct_import_topology())
            .map(DirectImportAccess::Snapshot)
    } else {
        state
            .import_graph
            .as_ref()
            .map(DirectImportAccess::RequestLocal)
    };
    if let Some(graph) = &import_access
        && matches!(step, QueryStep::ImportsOf | QueryStep::ImportersOf)
    {
        let seeds = rows
            .iter()
            .filter_map(|row| match &row.value {
                PipelineValue::File(file) => Some(file.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let direction = if step == &QueryStep::ImportersOf {
            PersistedImportDirection::Reverse
        } else {
            PersistedImportDirection::Forward
        };
        let remaining = (!use_persisted_imports).then(|| {
            limits
                .max_pipeline_rows
                .saturating_sub(state.budget.import_edges_resolved)
        });
        let (gaps, gap_sources, gap_budget_exceeded) = graph.gaps_for(&seeds, direction, remaining);
        import_relation_incomplete |= !gaps.is_empty();
        if let Some(remaining) = remaining {
            state.budget.import_edges_resolved = state
                .budget
                .import_edges_resolved
                .saturating_add(gap_sources.min(remaining));
            if gap_budget_exceeded {
                truncated = true;
                import_relation_incomplete = true;
                push_import_graph_budget_diagnostic(
                    diagnostics,
                    0,
                    state.budget.import_edges_resolved,
                    None,
                    Some((state.budget.import_edges_resolved, limits.max_pipeline_rows)),
                );
            }
        }
        if let Some(root) = seeds.first() {
            for (path, kind) in gaps {
                let file = root.with_rel_path(std::path::PathBuf::from(&path));
                let language = crate::analyzer::common::language_for_file(&file);
                push_diagnostic_with(diagnostics, || {
                    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                        origin_paths: DiagnosticOriginPaths::single_file(&file),
                        ambiguity_sites: Vec::new(),
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        call_relation_facts: None,
                        undecided_call_sites: Default::default(),
                        uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                        related: Vec::new(),
                        source: None,
                        code: if matches!(kind, brokk_bifrost_core::analyzer::capabilities::ImportSourceGapKind::DynamicRequire) { CodeQueryDiagnosticCode::DynamicImportTarget } else { CodeQueryDiagnosticCode::SemanticAnalysisPartial },
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: language.config_label(),
                        message: brokk_bifrost_core::bounded_prose!(
                            "import resolution for `{path}` is incomplete: {kind:?}"
                        ),
                        exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                    })
                });
            }
        }
    }
    let selected_layer_content = if use_persisted_imports {
        persisted_import_content
    } else if use_snapshot_imports {
        state.direct_import_layer_content
    } else {
        state.import_graph_content
    };
    let mut shape_context = if state.semantic.is_none()
        && matches!(step, QueryStep::CallShape)
        && call_shape::needs_semantic_context(state.analyzer, &rows)
    {
        (state.semantic_factory)()
    } else {
        None
    };
    state.call_cache.refusal_subject_limit = state.scope.refusal_subject_limit;
    let mut producer_unknown = false;
    let (mut rows, output_reservation, mut exhausted, mut step_truncated) = apply_pipeline_step(
        state.analyzer,
        token,
        state.workspace,
        state.access_mode,
        step,
        site_filter,
        recursion_demand,
        python_receiver_demand,
        call_binding_filter,
        diagnostic_relevance_predicates,
        state.call_binding_identity_request,
        rows,
        &mut input_reservation,
        import_access,
        Some(&mut state.indexed_declarations),
        &mut state.reference_cache,
        &mut state.call_cache,
        &mut state.occurrence_cache,
        &mut state.environment_cache,
        &script_modules,
        &mut state.materialization_cache,
        &mut state.edge_cache,
        &mut state.flow_state_cache,
        &mut state.control_relation_cache,
        &mut state.branch_relation_cache,
        &mut state.cpp_expression_cache,
        &mut state.cpp_class_fact_cache,
        &mut state.cpp_class_declaration_cache,
        &mut state.rust_marker_impls_cache,
        &mut state.callable_metrics_cache,
        &mut state.failure_handler_state_cache,
        &mut state.topology_cache,
        &mut state.rewrite_path_cache,
        &mut state.path_cache,
        &mut state.receiver_facts,
        &mut state.receiver_service,
        if matches!(step, QueryStep::CallShape) && state.semantic.is_none() {
            &mut shape_context
        } else {
            &mut state.semantic
        },
        &mut state.budget,
        &mut state.seed_scan_ledger,
        input_incomplete,
        state.scope.computes_depth_bound_status(),
        &mut state.depth_bound_status,
        &mut state.depth_answers,
        &mut state.access_failure,
        &mut state.reuse,
        limits,
        max_step_outputs,
        state.cancellation,
        diagnostics,
        state.receiver_budget_override,
        &mut state.cache_profile,
        instrumentation,
        state.scope.sink_sites.as_deref(),
        reaches_demand,
        &state.memory_budget,
        &mut state.seed_cache,
        state
            .collect_consumed_coverage
            .then_some(&mut producer_unknown),
    );
    if let Some(semantic) = &mut shape_context {
        diagnostics.extend(semantic.take_diagnostics());
        state.call_shape_work = state.call_shape_work.saturating_add(semantic.work());
        state.reuse.join_in(semantic.reuse());
    }
    if let Some(semantic) = &mut state.semantic {
        diagnostics.extend(semantic.take_diagnostics());
    }
    if let Some(selected_content) = selected_layer_content
        && !state.analyzer.workspace_content_matches(selected_content)
    {
        rows.clear();
        exhausted = true;
        step_truncated = true;
        state.direct_import_layer = None;
        state.direct_import_layer_content = None;
        state.import_graph = None;
        state.import_graph_content = None;
        diagnostics.push(super::QueryExecutionState::diagnostic(state.analyzer, CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                undecided_call_sites: Default::default(),
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("workspace content changed during direct import relation replay; retry the query for a coherent snapshot"),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }), Some(DerivationExecutionCause::Snapshot)));
        if state.access_mode == StructuralAccessMode::IndexedRequired {
            state.access_failure.get_or_insert_with(|| {
                "direct import topology became stale during replay".to_string()
            });
        }
    }
    truncated |= step_truncated;
    if state
        .cancellation
        .is_some_and(CancellationToken::is_cancelled)
    {
        // A partially produced row is usable only after the final step:
        // before then its value belongs to an intermediate domain and
        // cannot satisfy the query's validated terminal contract.
        if !final_in_authored_suffix {
            rows.clear();
        }
        let mut execution = PlanExecution::new(rows, true, output_reservation);
        execution.release_discarded_rows();
        execution.mark_cancelled();
        return execution;
    }
    if exhausted {
        truncated = true;
        if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            state.budget.pipeline_rows,
            limits.max_pipeline_rows,
        )
        .try_allow(1)
        .is_err()
            || brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                state.budget.provenance_steps,
                limits.max_pipeline_rows,
            )
            .try_allow(1)
            .is_err()
        {
            push_pipeline_budget_diagnostic(diagnostics, &state.budget);
        }
        if !final_in_authored_suffix {
            rows.clear();
        }
    }
    if exhausted && !final_in_authored_suffix {
        return PlanExecution::halted_pipeline();
    }
    let mut execution = PlanExecution::new(rows, truncated, output_reservation);
    if import_relation_incomplete {
        execution.gap_receipt = execution.gap_receipt.union(GapReceipt::Gap(
            brokk_bifrost_rql_api::GapAttribution::Unknown,
        ));
    }
    if producer_unknown {
        execution.consumed_coverage.mark_unknown();
    }
    execution.release_discarded_rows();
    execution
}

fn fair_cap(current: usize, maximum: usize, remaining: usize) -> usize {
    current.saturating_add(maximum.saturating_sub(current).div_ceil(remaining.max(1)))
}

pub(super) fn fair_branch_limits(
    budget: &CodeQueryExecutionBudget,
    parent: CodeQueryExecutionLimits,
    remaining_branches: usize,
) -> CodeQueryExecutionLimits {
    CodeQueryExecutionLimits {
        receiver_budget: parent.receiver_budget,
        // Physical scan work is operational, outside content admission sharing.
        max_call_scanned_files: parent.max_call_scanned_files,
        max_call_scanned_source_bytes: parent.max_call_scanned_source_bytes,
        max_pipeline_bytes: parent.max_pipeline_bytes,
        max_rendered_output_bytes: None,
        max_scanned_files: fair_cap(
            budget.scanned_files,
            parent.max_scanned_files,
            remaining_branches,
        ),
        max_scanned_source_bytes: fair_cap(
            budget.scanned_source_bytes,
            parent.max_scanned_source_bytes,
            remaining_branches,
        ),
        max_call_answers: fair_cap(
            budget
                .call_declarations
                .saturating_add(budget.call_sites)
                .saturating_add(budget.call_terminals),
            parent.max_call_answers,
            remaining_branches,
        ),
        max_fact_nodes: fair_cap(
            budget.fact_nodes.saturating_add(budget.examined_references),
            parent.max_fact_nodes,
            remaining_branches,
        ),
        max_pipeline_rows: fair_cap(
            budget.pipeline_rows.max(budget.provenance_steps),
            parent.max_pipeline_rows,
            remaining_branches,
        ),
        // Semantic materialization is request-scoped and shared rather than
        // divided among independently scheduled structural seed branches.
        semantic: parent.semantic,
        typestate: parent.typestate,
        value_flow: parent.value_flow,
        taint: parent.taint,
    }
}

pub(super) fn prefix_branch_rows(
    execution: &mut PlanExecution,
    branch: usize,
    state: &mut QueryExecutionState<'_>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    if let Err(exceeded) = execution.prefix_trace_branches(&[branch], &mut state.seed_cache) {
        push_memory_budget_diagnostic(diagnostics, exceeded, "set_branch_provenance");
        state.mark_execution_dependent();
    }
}

pub(super) fn prefix_branch_diagnostics(diagnostics: &mut [CodeQueryDiagnostic], branch: usize) {
    for diagnostic in diagnostics {
        diagnostic.branch.insert(0, branch);
    }
}

pub(super) struct SetMergeMeasurement {
    pub(super) rows_discarded: usize,
    pub(super) temporary_capacity_bytes_lower_bound: u64,
}

/// Join every operand's gap receipt and evidence, keeping file attribution.
pub(super) fn union_branch_gaps(branches: &[PlanExecution]) -> (GapReceipt, GapEvidence) {
    branches.iter().fold(
        (GapReceipt::NoGap, GapEvidence::default()),
        |(receipt, evidence), branch| {
            let evidence = if matches!(
                branch.gap_receipt,
                GapReceipt::Gap(
                    brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown
                )
            ) && !branch.gap_evidence.qualifying_file_overflow()
            {
                evidence.union(GapEvidence::unknown())
            } else {
                evidence.union(branch.gap_evidence.clone())
            };
            (receipt.union(branch.gap_receipt.clone()), evidence)
        },
    )
}

pub(super) fn combine_set_rows(
    op: SetOperator,
    mut branches: Vec<PlanExecution>,
    measure: bool,
    state: &mut QueryExecutionState<'_>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> (PlanExecution, Option<SetMergeMeasurement>) {
    let mut consumed_coverage = consumed_coverage::ConsumedCoverage::default();
    let mut gap_sites = GapSiteContributions::default();
    for branch in &mut branches {
        consumed_coverage.merge(std::mem::take(&mut branch.consumed_coverage));
        gap_sites.merge(branch.gap_sites.clone());
    }
    let (gap_receipt, gap_evidence) = union_branch_gaps(&branches);
    let gap_receipt = if op == SetOperator::Union {
        gap_receipt
    } else {
        gap_receipt.forget_file_attribution()
    };
    let operands_complete = branches
        .iter()
        .all(|branch| matches!(branch.gap_receipt, GapReceipt::NoGap));
    let gap_evidence = if op == SetOperator::Union {
        gap_evidence
    } else {
        gap_evidence.forget_file_attribution()
    };
    let input_rows = if measure {
        branches.iter().map(|branch| branch.rows.len()).sum()
    } else {
        0usize
    };
    let mut output = Vec::new();
    let mut rows_reservation = MemoryReservation::new(state.memory_budget.clone());
    let mut index_reservation = MemoryReservation::new(state.memory_budget.clone());
    for branch in &mut branches {
        branch.reservation.take_into(&mut rows_reservation);
    }
    let mut index_capacity_bytes = 0u64;
    let merge = (|| {
        match op {
            SetOperator::Union => {
                let mut indexes = HashMap::default();
                for branch in branches {
                    for row in branch.rows {
                        let charged = row.tracked_bytes;
                        merge_pipeline_row_with_reserved_bytes(
                            &mut output,
                            &mut indexes,
                            row,
                            &mut rows_reservation,
                            &mut index_reservation,
                            charged,
                            &mut state.seed_cache,
                        )?;
                    }
                }
                index_capacity_bytes =
                    hash_capacity_bytes_lower_bound::<PipelineKey, usize>(indexes.capacity());
            }
            SetOperator::Intersect => {
                let first = branches.remove(0);
                let mut later = Vec::with_capacity(branches.len());
                for branch in branches {
                    let mut by_key = HashMap::default();
                    for row in branch.rows {
                        let key = row.value.key();
                        let index_bytes = memory_accounting::pipeline_key_bytes(&key);
                        match by_key.entry(key) {
                            std::collections::hash_map::Entry::Vacant(entry) => {
                                reserve_query_bytes(
                                    &mut state.seed_cache,
                                    &mut index_reservation,
                                    index_bytes,
                                )?;
                                entry.insert(row);
                            }
                            std::collections::hash_map::Entry::Occupied(mut entry) => {
                                let replaced: PipelineRow = entry.insert(row);
                                rows_reservation.release(replaced.tracked_bytes);
                            }
                        }
                    }
                    index_capacity_bytes =
                        index_capacity_bytes.saturating_add(hash_capacity_bytes_lower_bound::<
                            PipelineKey,
                            PipelineRow,
                        >(
                            by_key.capacity()
                        ));
                    later.push(by_key);
                }
                let mut indexes = HashMap::default();
                for mut row in first.rows {
                    let key = row.value.key();
                    let mut charged = row.tracked_bytes;
                    if later.iter().all(|branch| branch.contains_key(&key)) {
                        for branch in &mut later {
                            let contribution =
                                branch.remove(&key).expect("intersection key was present");
                            charged = charged.saturating_add(contribution.tracked_bytes);
                            row.value.merge_intersect_evidence(
                                contribution.value,
                                &mut rows_reservation,
                                &mut state.seed_cache,
                            )?;
                            if let Some(evidence) = contribution.call_path_evidence {
                                match &mut row.call_path_evidence {
                                    Some(existing) => existing.merge(evidence),
                                    slot @ None => *slot = Some(evidence),
                                }
                            }
                            if matches!(row.value, PipelineValue::Pair(_)) {
                                render::merge_pipeline_provenance(
                                    &mut row,
                                    contribution.traces,
                                    contribution.provenance_truncated,
                                );
                            } else {
                                row.traces.extend(contribution.traces);
                                row.provenance_truncated |= contribution.provenance_truncated;
                            }
                        }
                        row.tracked_bytes = memory_accounting::compute_pipeline_row_tracked_bytes(
                            &row.value,
                            &row.traces,
                            &row.row_projection,
                            row.call_path_evidence.as_ref(),
                        );
                        merge_pipeline_row_with_reserved_bytes(
                            &mut output,
                            &mut indexes,
                            row,
                            &mut rows_reservation,
                            &mut index_reservation,
                            charged,
                            &mut state.seed_cache,
                        )?;
                    } else {
                        rows_reservation.release(charged);
                    }
                }
                index_capacity_bytes =
                    index_capacity_bytes
                        .saturating_add(hash_capacity_bytes_lower_bound::<PipelineKey, usize>(
                            indexes.capacity(),
                        ));
            }
            SetOperator::Except => {
                let first = branches.remove(0);
                let mut excluded = HashSet::default();
                for branch in branches {
                    for row in branch.rows {
                        let key = row.value.set_difference_key();
                        let charged = row.tracked_bytes;
                        drop(row);
                        rows_reservation.release(charged);
                        if !excluded.contains(&key) {
                            reserve_query_bytes(
                                &mut state.seed_cache,
                                &mut index_reservation,
                                memory_accounting::pipeline_key_bytes(&key),
                            )?;
                            excluded.insert(key);
                        }
                    }
                }
                for row in first.rows {
                    if !excluded.contains(&row.value.set_difference_key()) {
                        output.push(row);
                    }
                }
                index_capacity_bytes =
                    hash_capacity_bytes_lower_bound::<PipelineKey, ()>(excluded.capacity());
            }
        }
        Ok::<_, MemoryBudgetExceeded>(())
    })();
    if let Err(exceeded) = merge {
        push_memory_budget_diagnostic(diagnostics, exceeded, "set_merge");
        state.mark_execution_dependent();
        if op == SetOperator::Except {
            output.clear();
        }
    }
    let measurement = measure.then(|| SetMergeMeasurement {
        rows_discarded: input_rows.saturating_sub(output.len()),
        temporary_capacity_bytes_lower_bound: index_capacity_bytes,
    });
    let mut execution = PlanExecution::new(output, merge.is_err(), rows_reservation);
    execution.consumed_coverage = consumed_coverage;
    execution.gap_receipt = execution.gap_receipt.union(gap_receipt);
    execution.gap_evidence = gap_evidence;
    execution.gap_sites = gap_sites;
    debug_assert!(!matches!(execution.gap_receipt, GapReceipt::NoGap) || operands_complete);
    execution.release_discarded_rows();
    (execution, measurement)
}

// An insertion can split an existing full node. Two maximally sized B-tree
// nodes per distinct entry conservatively cover both the new sibling and a
// new root, including all inline slots and child pointers.
fn btree_node_charge<K, V>(_: &BTreeMap<K, V>) -> usize {
    let slots = 11_usize.saturating_mul(std::mem::size_of::<(K, V)>());
    let children = 12_usize.saturating_mul(std::mem::size_of::<usize>());
    slots
        .saturating_add(children)
        .saturating_add(4 * std::mem::size_of::<usize>())
        .saturating_mul(2)
}

fn btree_set_node_charge<K>(_: &BTreeSet<K>) -> usize {
    let slots = 11_usize.saturating_mul(std::mem::size_of::<K>());
    let children = 12_usize.saturating_mul(std::mem::size_of::<usize>());
    slots
        .saturating_add(children)
        .saturating_add(4 * std::mem::size_of::<usize>())
        .saturating_mul(2)
}

// `HashMap` uses 4, 8, then powers of two buckets with one control byte
// per bucket and an extra control group. Keep both old and new tables admitted
// while rehashing, then release the old table's charge.
fn map_table_bytes<K, V>(capacity: usize) -> usize {
    if capacity == 0 {
        return 0;
    }
    let buckets = if capacity <= 3 {
        4
    } else if capacity <= 7 {
        8
    } else {
        capacity.saturating_mul(8) / 7
    };
    buckets
        .saturating_mul(std::mem::size_of::<(K, V)>().saturating_add(1))
        .saturating_add(16)
}

// `reserve` rounds to a power-of-two bucket count and keeps one eighth of
// larger tables empty. Compute that capacity before allocating the table.
fn map_final_capacity(entries: usize) -> usize {
    match entries {
        0 => 0,
        1..=3 => 3,
        4..=7 => 7,
        n => {
            let buckets = n
                .saturating_add(n.saturating_add(6) / 7)
                .checked_next_power_of_two()
                .unwrap_or(usize::MAX);
            buckets.saturating_sub(buckets / 8)
        }
    }
}

fn reserve_final_map<K: Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    seed_cache: &mut SeedMemo,
    reservation: &mut MemoryReservation,
    entries: usize,
    key_bytes: usize,
) -> Result<(), MemoryBudgetExceeded> {
    assert!(map.is_empty() && map.capacity() == 0);
    let capacity = map_final_capacity(entries);
    reserve_query_bytes(
        seed_cache,
        reservation,
        map_table_bytes::<K, V>(capacity).saturating_add(key_bytes),
    )?;
    map.reserve(entries);
    assert!(map.capacity() <= capacity, "unexpected hash table capacity");
    Ok(())
}

fn reserve_map_insert<K: Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    seed_cache: &mut SeedMemo,
    reservation: &mut MemoryReservation,
) -> Result<(), MemoryBudgetExceeded> {
    if map.len() < map.capacity() {
        return Ok(());
    }
    let old = map_table_bytes::<K, V>(map.capacity());
    let next_capacity = match map.capacity() {
        0 => 3,
        3 => 7,
        7 => 14,
        n => n.saturating_mul(2),
    };
    let next = map_table_bytes::<K, V>(next_capacity);
    reserve_query_bytes(seed_cache, reservation, next)?;
    map.reserve(1);
    assert!(
        map.capacity() <= next_capacity,
        "unexpected hash table growth"
    );
    reservation.release(old);
    Ok(())
}

#[cfg(test)]
mod final_map_reservation_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#9440: hash insertion order changed the batch reservation peak")]
    fn final_map_is_fully_reserved_before_either_insertion_order() {
        let files = [
            ProjectFile::new(std::env::temp_dir(), "a.rs"),
            ProjectFile::new(std::env::temp_dir(), "much-longer-name.rs"),
            ProjectFile::new(std::env::temp_dir(), "nested/third.rs"),
            ProjectFile::new(std::env::temp_dir(), "d.rs"),
        ];
        let run = |files: &[ProjectFile]| {
            let budget = ExecutionMemoryBudget::unlimited();
            let mut reservation = MemoryReservation::new(budget.clone());
            let mut map = HashMap::<ProjectFile, usize>::default();
            let key_bytes = files.iter().fold(0_usize, |bytes, file| {
                bytes.saturating_add(file.retained_heap_bytes())
            });
            reserve_final_map(
                &mut map,
                &mut SeedMemo::default(),
                &mut reservation,
                files.len(),
                key_bytes,
            )
            .unwrap();
            let admitted = reservation.bytes();
            for (index, file) in files.iter().enumerate() {
                map.insert(file.clone(), index);
                assert_eq!(reservation.bytes(), admitted);
            }
            assert_eq!(budget.local_peak_bytes(), admitted);
            drop(map);
            drop(reservation);
            assert_eq!(budget.local_live_bytes(), 0);
            admitted
        };
        let mut reversed = files.clone();
        reversed.reverse();
        assert_eq!(run(&files), run(&reversed));
    }
}

pub(super) fn hash_capacity_bytes_lower_bound<K, V>(capacity: usize) -> u64 {
    u64::try_from(
        capacity.saturating_mul(std::mem::size_of::<K>().saturating_add(std::mem::size_of::<V>())),
    )
    .unwrap_or(u64::MAX)
}

pub(super) fn cancelled_query_result(session_subset: Option<SubsetCoverage>) -> CodeQueryResult {
    let mut diagnostics = Vec::new();
    push_cancelled_diagnostic(&mut diagnostics);
    CodeQueryResult {
        results: Vec::new(),
        truncated: true,
        depth_bound_status: None,
        session_subset,
        diagnostics: normalize_query_diagnostics(diagnostics).into(),
    }
}

pub(super) fn invalid_plan_result(
    session_subset: Option<SubsetCoverage>,
    error: impl ToString,
) -> CodeQueryResult {
    CodeQueryResult {
        results: Vec::new(),
        truncated: false,
        depth_bound_status: None,
        session_subset,
        diagnostics: normalize_query_diagnostics(vec![CodeQueryDiagnostic::new(
            CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                undecided_call_sites: Default::default(),
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                    brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                ),
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::InvalidPlan,
                impact: CodeQueryDiagnosticImpact::Invalid,
                branch: Vec::new(),
                language: "workspace",
                message: brokk_bifrost_core::bounded_prose!("{}", error.to_string()),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            },
        )])
        .into(),
    }
}

/// The result of a query that reads persisted semantic IR which this view
/// cannot provide. It did not run, so it returns no rows and one incomplete
/// provider diagnostic; callers that read completion see it as incomplete, not
/// as a clean negative.
pub(super) fn semantic_ir_unready_result(
    session_subset: Option<SubsetCoverage>,
    code: CodeQueryDiagnosticCode,
    message: brokk_bifrost_core::bounded_output::BoundedProse,
) -> CodeQueryResult {
    CodeQueryResult {
        results: Vec::new(),
        truncated: false,
        depth_bound_status: None,
        session_subset,
        diagnostics: normalize_query_diagnostics(vec![incomplete_diagnostic(
            code,
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
            "workspace",
            message,
            Vec::new(),
        )])
        .into(),
    }
}

/// Whether one step reads persisted semantic IR.
///
/// `semantic_facets()` is the schema-declared proof that a step reads IR, but
/// it is not sufficient: seven no-facet steps read IR through a semantic
/// service, and `call_sites_to` is the one incoming call direction without a
/// `Dispatch` facet. A producer-side predicate must include all of them, or a
/// query starting with one would run against missing rows.
#[cfg(test)]
pub(super) fn query_step_reads_persisted_semantic_ir(step: &QueryStep) -> bool {
    !step.semantic_facets().is_empty()
        || matches!(
            step.op(),
            QueryStepOp::CallShape
                | QueryStepOp::CallSitesTo
                | QueryStepOp::ReceiverTargets
                | QueryStepOp::PointsTo
                | QueryStepOp::MemberTargets
                | QueryStepOp::ReceiverOutcome
                | QueryStepOp::ReceiverEvidence
        )
}

/// Whether a plan or any nested child plan reads persisted semantic IR.
///
/// `CallReachability` counts even when both child plans are structural: the
/// relation itself asks the semantic call and dispatch services.
#[cfg(test)]
pub(super) fn query_plan_reads_persisted_semantic_ir(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if matches!(plan.source, CodeQueryPlanSource::CallReachability(_))
            || plan
                .steps
                .iter()
                .any(query_step_reads_persisted_semantic_ir)
        {
            return true;
        }
        pending.extend(plan.source.child_plans());
    }
    false
}

/// How broadly an IR-reading plan can reach languages.
///
/// The boolean predicate is deliberately conservative; only the language
/// argument is narrowed, and only where the IR read is exactly bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SemanticIrReadScope {
    /// Facet steps, `CallReachability`, incoming call sites, and receiver
    /// operations read IR for every language the plan selects.
    EveryPlanLanguage,
    /// `call_shape` creates a semantic context only for Rust candidate macros
    /// and Go call shapes with one nested unwritten argument.
    RustAndGo,
    /// Only the Rust `language_rule` seed module reads IR.
    RustOnly,
}

/// The narrowest language scope that still covers every IR read in `plan`.
///
/// `None` for a plan that reads no persisted IR. The value combines every
/// reason present: a broad reason outranks `call_shape`, which outranks the
/// Rust rule. The Rust rule is not part of the plan walk itself, so the caller
/// passes it separately.
pub(super) fn query_plan_semantic_ir_read_scope(
    plan: &CodeQueryPlan,
    uses_rust_language_rule: bool,
) -> Option<SemanticIrReadScope> {
    let mut broad = false;
    let mut call_shape = false;
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if matches!(plan.source, CodeQueryPlanSource::CallReachability(_)) {
            broad = true;
        }
        for (index, step) in plan.steps.iter().enumerate() {
            if !step.semantic_facets().is_empty() || plan.step_reads_self_recursion_bound(index) {
                broad = true;
            }
            match step.op() {
                QueryStepOp::CallSitesTo
                | QueryStepOp::ReceiverTargets
                | QueryStepOp::PointsTo
                | QueryStepOp::MemberTargets
                | QueryStepOp::ReceiverOutcome
                | QueryStepOp::ReceiverEvidence => broad = true,
                QueryStepOp::CallShape => call_shape = true,
                _ => {}
            }
        }
        pending.extend(plan.source.child_plans());
    }
    if broad {
        Some(SemanticIrReadScope::EveryPlanLanguage)
    } else if call_shape {
        Some(SemanticIrReadScope::RustAndGo)
    } else if uses_rust_language_rule {
        Some(SemanticIrReadScope::RustOnly)
    } else {
        None
    }
}

fn query_plan_has_step(
    plan: &CodeQueryPlan,
    mut matches_step: impl FnMut(&QueryStep) -> bool,
) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if plan.steps.iter().any(&mut matches_step) {
            return true;
        }
        pending.extend(plan.source.child_plans());
    }
    false
}

pub(super) fn query_plan_requires_resolution(plan: &CodeQueryPlan) -> bool {
    fn source_needs_resolution(source: &CodeQueryPlanSource) -> bool {
        match source {
            CodeQueryPlanSource::Seed(seed) => match seed.root.language_rule {
                Some(crate::query::LanguageRule::Rust(_)) => true,
                Some(crate::query::LanguageRule::CSharp(rule)) => {
                    rule == crate::query::CSharpRule::StaticArray
                }
                Some(crate::query::LanguageRule::Java(rule)) => matches!(
                    rule,
                    crate::query::JavaRule::NonFinalImmutableField
                        | crate::query::JavaRule::InconsistentJavadocThrows
                        | crate::query::JavaRule::UnknownJavadocParameter
                        | crate::query::JavaRule::UndocumentedException
                        | crate::query::JavaRule::UndocumentedFunction
                        | crate::query::JavaRule::UndocumentedParameter
                        | crate::query::JavaRule::UndocumentedReturnValue
                        | crate::query::JavaRule::UndocumentedType
                ),
                Some(crate::query::LanguageRule::Cpp(_))
                | Some(crate::query::LanguageRule::Js(_))
                | None => false,
            },
            CodeQueryPlanSource::CallReachability(_)
            | CodeQueryPlanSource::GenerationSites(_)
            | CodeQueryPlanSource::Exports(_) => true,
            CodeQueryPlanSource::Occurrences(_)
            | CodeQueryPlanSource::Scopes(_)
            | CodeQueryPlanSource::Bindings(_)
            | CodeQueryPlanSource::Paths(_)
            | CodeQueryPlanSource::ConfigurationFacts(_)
            | CodeQueryPlanSource::DependencyEvidence(_)
            | CodeQueryPlanSource::Set { .. }
            | CodeQueryPlanSource::Correlate(_)
            | CodeQueryPlanSource::RequireBoth(_)
            | CodeQueryPlanSource::Join(_) => false,
        }
    }
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if source_needs_resolution(&plan.source)
            || plan
                .steps
                .iter()
                .any(|step| step.op().requires_resolution())
        {
            return true;
        }
        pending.extend(plan.source.child_plans());
    }
    false
}

/// Whether a seed of the plan selects by a Rust language rule. Those rules read
/// each file's selected pattern admission, so the query needs its semantic
/// context: the file's artifact is then materialized once per query under the
/// query's semantic budget instead of by the rule on its own.
pub(super) fn query_plan_uses_rust_language_rule(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if let CodeQueryPlanSource::Seed(seed) = &plan.source
            && matches!(
                seed.root.language_rule,
                Some(crate::query::LanguageRule::Rust(_))
            )
        {
            return true;
        }
        pending.extend(plan.source.child_plans());
    }
    false
}

pub(super) fn query_plan_requires_semantic(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if matches!(plan.source, CodeQueryPlanSource::CallReachability(_))
            || plan.steps.iter().enumerate().any(|(index, step)| {
                query_step_requires_semantic(step) || plan.step_reads_self_recursion_bound(index)
            })
        {
            return true;
        }
        pending.extend(plan.source.child_plans());
    }
    false
}

/// Whether a plan reads incoming call-site rows in any set branch.
///
/// This is the pre-A2 semantic-context predicate for call-site identity: it
/// deliberately walks only set branches, so a `correlate`-nested
/// `call_sites_to` does not force a semantic context. The ensure predicate
/// (`query_plan_semantic_ir_read_scope`) still covers that plan, so its IR is
/// prepared even though the context stays optional.
pub(super) fn query_plan_has_call_site_rows(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if plan.steps.iter().any(|step| {
            matches!(
                step,
                QueryStep::CallSitesTo(_) | QueryStep::CallSitesFrom(_)
            )
        }) {
            return true;
        }
        if let CodeQueryPlanSource::Set { branches, .. } = &plan.source {
            pending.extend(branches);
        }
    }
    false
}

pub(super) fn query_plan_requires_call_binding_identity(
    plan: &CodeQueryPlan,
) -> call_binding::CallBindingIdentityRequest {
    let mut needs_path_identity = false;
    let mut needs_program_point = false;
    query_plan_has_step(plan, |step| {
        match step {
            QueryStep::Filter(predicates) => {
                predicates.iter().for_each(|predicate| {
                    needs_path_identity |=
                        matches!(predicate.field.as_str(), "binding_id" | "path_identity");
                    needs_program_point |= predicate.field == "program_point_id";
                    if let QueryRowPredicateOperand::Field(field) = &predicate.operand {
                        needs_path_identity |=
                            matches!(field.as_str(), "binding_id" | "path_identity");
                        needs_program_point |= field == "program_point_id";
                    }
                });
            }
            QueryStep::Project(columns) => {
                columns.iter().for_each(|column| {
                    needs_path_identity |=
                        matches!(column.source.as_str(), "binding_id" | "path_identity");
                    needs_program_point |= column.source == "program_point_id";
                });
            }
            _ => {}
        }
        false
    });
    if needs_path_identity {
        call_binding::CallBindingIdentityRequest::PathIdentityAndProgramPoint
    } else if needs_program_point {
        call_binding::CallBindingIdentityRequest::ProgramPoint
    } else {
        call_binding::CallBindingIdentityRequest::None
    }
}

pub(super) fn query_plan_requires_typestate(plan: &CodeQueryPlan) -> bool {
    query_plan_has_step(plan, |step| matches!(step, QueryStep::Typestate(_)))
}

pub(super) fn query_plan_requires_value_flow(plan: &CodeQueryPlan) -> bool {
    query_plan_has_step(plan, |step| {
        matches!(
            step,
            QueryStep::ValueFlow(_)
                | QueryStep::ClassSet
                | QueryStep::AbsentMember(_)
                | QueryStep::PythonIteratorReturnProtocol
                | QueryStep::RustPointerFindings
        )
    })
}

pub(super) fn query_plan_requests_witnesses(plan: &CodeQueryPlan) -> bool {
    query_plan_has_step(plan, |step| matches!(step, QueryStep::Witness(_)))
}

/// Whether this query can ask the Python absence solver to prove a missing
/// member from a selected Python structural seed. The declaration-surface
/// capability gate must run before seed enumeration, including when selected
/// files contain no procedures, so this intentionally reasons from files
/// rather than from produced rows.
pub(super) fn python_absent_member_file<'files>(
    plan: &CodeQueryPlan,
    files: impl Fn() -> &'files [ProjectFile],
) -> Option<ProjectFile> {
    let mut pending = vec![(plan, false)];
    while let Some((plan, downstream_absence)) = pending.pop() {
        let needs_absence = downstream_absence
            || plan
                .steps
                .iter()
                .any(|step| matches!(step, QueryStep::AbsentMember(_)));
        let (languages, globs) = match &plan.source {
            CodeQueryPlanSource::Seed(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::Occurrences(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::Scopes(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::Bindings(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::Paths(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::GenerationSites(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::Exports(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::DependencyEvidence(_)
            | CodeQueryPlanSource::ConfigurationFacts(_) => continue,
            CodeQueryPlanSource::Set { .. }
            | CodeQueryPlanSource::CallReachability(_)
            | CodeQueryPlanSource::Correlate(_)
            | CodeQueryPlanSource::RequireBoth(_)
            | CodeQueryPlanSource::Join(_) => {
                pending.extend(
                    plan.source
                        .child_plans()
                        .into_iter()
                        .rev()
                        .map(|branch| (branch, needs_absence)),
                );
                continue;
            }
        };
        if needs_absence
            && (languages.is_empty() || languages.contains(&Language::Python))
            && let Some(file) = files().iter().find(|file| {
                crate::analyzer::common::language_for_file(file) == Language::Python
                    && globs.matches(&rel_path_string(file))
            })
        {
            return Some(file.clone());
        }
    }
    None
}

pub(super) fn query_plan_requires_taint(plan: &CodeQueryPlan) -> bool {
    query_plan_has_step(plan, |step| matches!(step, QueryStep::Taint(_)))
}

pub(super) fn requested_protocol_refs(plan: &CodeQueryPlan) -> Vec<ProtocolRef> {
    requested_plan_refs(plan, |step| match step {
        QueryStep::Typestate(traversal) => Some(&traversal.protocol_ref),
        _ => None,
    })
}

pub(super) fn requested_value_flow_refs(plan: &CodeQueryPlan) -> Vec<ValueFlowPlanRef> {
    requested_plan_refs(plan, |step| match step {
        QueryStep::ValueFlow(traversal) => Some(&traversal.plan_ref),
        _ => None,
    })
}

pub(super) fn requested_taint_result_refs(plan: &CodeQueryPlan) -> Vec<TaintResultRef> {
    requested_plan_refs(plan, |step| match step {
        QueryStep::Taint(traversal) => Some(&traversal.taint_ref),
        _ => None,
    })
}

fn requested_plan_refs<'a, T>(
    plan: &'a CodeQueryPlan,
    mut reference_for_step: impl FnMut(&'a QueryStep) -> Option<&'a T>,
) -> Vec<T>
where
    T: Clone + PartialEq + 'a,
{
    let mut pending = vec![plan];
    let mut requested = Vec::new();
    while let Some(plan) = pending.pop() {
        for step in &plan.steps {
            if let Some(reference) = reference_for_step(step)
                && !requested.contains(reference)
            {
                requested.push(reference.clone());
            }
        }
        pending.extend(plan.source.child_plans().into_iter().rev());
    }
    requested
}

pub(super) fn query_analysis_context_error_result(
    session_subset: Option<SubsetCoverage>,
    error: QueryAnalysisContextError,
) -> CodeQueryResult {
    let code = match error {
        QueryAnalysisContextError::UnresolvedReference { .. } => {
            CodeQueryDiagnosticCode::UnresolvedProtocolReference
        }
        QueryAnalysisContextError::AnalysisRootMismatch => {
            CodeQueryDiagnosticCode::TypestateRootMismatch
        }
        QueryAnalysisContextError::StaleHandle => CodeQueryDiagnosticCode::TypestateHandleStale,
        QueryAnalysisContextError::UnresolvedValueFlowPlanReference { .. } => {
            CodeQueryDiagnosticCode::UnresolvedValueFlowPlanReference
        }
        QueryAnalysisContextError::ValueFlowRootMismatch => {
            CodeQueryDiagnosticCode::ValueFlowRootMismatch
        }
        QueryAnalysisContextError::StaleValueFlowPlanHandle => {
            CodeQueryDiagnosticCode::ValueFlowHandleStale
        }
        QueryAnalysisContextError::ValueFlowRetentionUnavailable { .. }
        | QueryAnalysisContextError::ValueFlowRegistrationInvalid { .. } => {
            CodeQueryDiagnosticCode::ValueFlowRegistrationStale
        }
        QueryAnalysisContextError::UnresolvedTaintResultReference { .. } => {
            CodeQueryDiagnosticCode::UnresolvedTaintResultReference
        }
        QueryAnalysisContextError::TaintRegistrationInvalid { .. } => {
            CodeQueryDiagnosticCode::TaintRegistrationStale
        }
        QueryAnalysisContextError::TaintResultRootMismatch => {
            CodeQueryDiagnosticCode::TaintRootMismatch
        }
        QueryAnalysisContextError::TaintPlanReportMismatch => {
            CodeQueryDiagnosticCode::TaintPlanReportMismatch
        }
        QueryAnalysisContextError::StaleTaintResultHandle => {
            CodeQueryDiagnosticCode::TaintHandleStale
        }
        QueryAnalysisContextError::Cancelled => CodeQueryDiagnosticCode::Cancelled,
        QueryAnalysisContextError::ValidationBudgetExceeded { .. } => {
            CodeQueryDiagnosticCode::SemanticBudgetExhausted
        }
        QueryAnalysisContextError::GenerationExhausted
        | QueryAnalysisContextError::TooManyResolvedProtocols
        | QueryAnalysisContextError::TooManyResolvedValueFlowPlans
        | QueryAnalysisContextError::TooManyResolvedTaintResults
        | QueryAnalysisContextError::WorkspaceGenerationMismatch { .. }
        | QueryAnalysisContextError::StaleArtifact { .. }
        | QueryAnalysisContextError::ArtifactIdentityUnavailable { .. }
        | QueryAnalysisContextError::ArtifactValidationFailed { .. } => {
            CodeQueryDiagnosticCode::TypestateRegistrationStale
        }
    };
    CodeQueryResult {
        results: Vec::new(),
        truncated: true,
        depth_bound_status: None,
        session_subset,
        diagnostics: normalize_query_diagnostics(vec![CodeQueryDiagnostic::new(
            CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                undecided_call_sites: Default::default(),
                uses_omissions: Vec::new(),
                incompleteness: super::context_error_incompleteness(&error),
                related: Vec::new(),
                source: None,
                code,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: "workspace",
                message: brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
                    if code == CodeQueryDiagnosticCode::SemanticBudgetExhausted {
                        brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE
                    } else {
                        0
                    },
                    format_args!("{error}"),
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            },
        )])
        .into(),
    }
}

pub(super) fn query_step_requires_semantic(step: &QueryStep) -> bool {
    !step.semantic_facets().is_empty()
}

pub(super) fn push_cancelled_diagnostic(diagnostics: &mut Vec<CodeQueryDiagnostic>) {
    if diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::Cancelled)
    {
        return;
    }
    push_diagnostic_with(diagnostics, || {
        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            call_relation_facts: None,
            undecided_call_sites: Default::default(),
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                brokk_bifrost_rql::DiagnosticExecutionCause::Cancelled,
            ),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::Cancelled,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "query_code cancelled; any already-produced results are partial",
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        })
    });
}

/// Push a diagnostic whose fields the caller computes.
///
/// `apply_pipeline_step_general` is a debug-build frame of well over 100 KiB.
/// A diagnostic literal written inside it reserves one `CodeQueryDiagnostic`
/// slot for the whole function, even though the value is consumed by the push
/// immediately. `#[inline(never)]` keeps the product's slot in this small
/// frame instead, one diagnostic at a time. The 2 MiB Windows test-thread
/// stack cannot afford another page in the step dispatcher (#14115).
#[inline(never)]
fn push_diagnostic_with(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    produce: impl FnOnce() -> CodeQueryDiagnostic,
) {
    diagnostics.push(produce());
}

#[cfg(test)]
thread_local! {
    pub(super) static RECURSION_PREPARATION_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static RECURSION_WINDOWS: std::cell::RefCell<Vec<bool>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[allow(clippy::too_many_arguments)]
fn apply_pipeline_step<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    workspace: Option<&'a WorkspaceAnalyzer>,
    access_mode: StructuralAccessMode,
    step: &QueryStep,
    site_filter: bool,
    recursion_demand: bool,
    python_receiver_demand: PythonReceiverDemand,
    call_binding_filter: Option<&ResolvedCallFilter>,
    diagnostic_relevance_predicates: &[QueryRowPredicate],
    identity_request: call_binding::CallBindingIdentityRequest,
    rows: Vec<PipelineRow>,
    input_reservation: &mut MemoryReservation,
    import_graph: Option<DirectImportAccess<'_>>,
    indexed_declarations: Option<&mut IndexedDeclarations>,
    reference_cache: &mut ReferenceTraversalCache,
    call_cache: &mut CallTraversalCache,
    occurrence_cache: &mut OccurrenceTraversalCache,
    environment_cache: &mut EnvironmentTraversalCache,
    script_modules: &HashMap<ProjectFile, &'static str>,
    materialization_cache: &mut materialization::MaterializationTraversalCache,
    edge_cache: &mut EdgeTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    control_relation_cache: &mut ControlRelationTraversalCache,
    branch_relation_cache: &mut BranchRelationTraversalCache,
    cpp_expression_cache: &mut HashMap<
        ProjectFile,
        Arc<brokk_bifrost_core::analyzer::cpp_facts::CppExpressionSourceFacts>,
    >,
    cpp_class_fact_cache: &mut HashMap<
        ProjectFile,
        Arc<brokk_bifrost_core::analyzer::cpp_facts::CppClassFactRows>,
    >,
    cpp_class_declaration_cache: &mut HashMap<
        ProjectFile,
        Arc<Vec<brokk_bifrost_core::analyzer::cpp_facts::CppDeclarationSourceFact>>,
    >,
    rust_marker_impls_cache: &mut rust_marker_impls::RustMarkerImplsCache,
    callable_metrics_cache: &mut HashMap<
        ProjectFile,
        Option<
            Vec<(
                CodeUnit,
                brokk_bifrost_core::analyzer::cognitive_complexity::CallableMetrics,
            )>,
        >,
    >,
    failure_handler_state_cache: &mut FailureHandlerStateCache,
    topology_cache: &mut TopologyTraversalCache,
    rewrite_path_cache: &mut RewritePathTraversalCache,
    path_cache: &mut PathTraversalCache,
    receiver_facts: &mut HashMap<ProjectFile, Arc<FileFacts>>,
    receiver_service_slot: &mut Option<ReceiverQueryService<'a>>,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    budget: &mut CodeQueryExecutionBudget,
    seed_scan_ledger: &mut SeedScanLedger,
    input_incomplete: bool,
    compute_depth_bound_status: bool,
    depth_bound_status: &mut Option<DepthBoundStatus>,
    depth_answers: &mut Vec<units::BoundedCallAnswer>,
    access_failure: &mut Option<String>,
    reuse: &mut ReuseVerdict,
    limits: CodeQueryExecutionLimits,
    max_step_outputs: PipelineOutputLimit,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    cache_profile: &mut Option<QueryCacheProfile>,
    instrumentation: Option<&mut QueryStepInstrumentation>,
    sink_sites: Option<&super::reached_sinks::ReachedSinkSites>,
    reaches_demand: Option<ReachesStepDemand<'_>>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    producer_unknown: Option<&mut bool>,
) -> (Vec<PipelineRow>, MemoryReservation, bool, bool) {
    let mut rows = rows;
    let recursion_fields: Vec<&str> = match step {
        QueryStep::Filter(predicates) => predicates
            .iter()
            .flat_map(|predicate| {
                std::iter::once(predicate.field.as_str()).chain(match &predicate.operand {
                    QueryRowPredicateOperand::Field(field) => Some(field.as_str()),
                    _ => None,
                })
            })
            .collect(),
        QueryStep::Project(columns) => columns
            .iter()
            .map(|column| column.source.as_str())
            .collect(),
        _ => Vec::new(),
    };
    if recursion_demand {
        // Group only the demanded leaves, preserving input row order for output.
        let mut demand_memory = MemoryReservation::new(memory_budget.clone());
        let mut demands = Vec::new();
        for (index, row) in rows.iter().enumerate() {
            #[cfg(test)]
            RECURSION_PREPARATION_ROWS.with(|count| count.set(count.get() + 1));
            if cancellation
                .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
            {
                push_cancelled_diagnostic(diagnostics);
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), MemoryReservation::empty(), true, false);
            }
            if let QueryStep::Filter(predicates) = step
                && native_conjunct_rejects_recursion_row(analyzer, row, predicates)
            {
                continue;
            }
            for (field_index, field) in recursion_fields.iter().enumerate() {
                if cancellation
                    .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
                {
                    push_cancelled_diagnostic(diagnostics);
                    reuse.join_in(EXECUTION_DEPENDENT);
                    return (Vec::new(), MemoryReservation::empty(), true, false);
                }
                let Some((leaf, source)) = super::join::key_leaf(row, field) else {
                    continue;
                };
                let PipelineValue::CallSite(site) = &leaf.value else {
                    continue;
                };
                if source != "self_recursion_bound" {
                    continue;
                }
                if let Err(error) = reserve_query_bytes(
                    seed_cache,
                    &mut demand_memory,
                    2 * std::mem::size_of::<(Option<&ProjectFile>, usize, usize)>(),
                ) {
                    push_memory_budget_diagnostic(diagnostics, error, "self_recursion_bound");
                    reuse.join_in(EXECUTION_DEPENDENT);
                    return (Vec::new(), MemoryReservation::empty(), true, false);
                }
                demands.push((Some(&site.0.file), index, field_index));
            }
        }
        let order = match scalar_projection::group_site_items(
            &demands,
            |demand| demand.0,
            memory_budget.clone(),
            seed_cache,
            cancellation,
        ) {
            Ok(order) => order,
            Err(scalar_projection::SiteReadError::Cancelled) => {
                push_cancelled_diagnostic(diagnostics);
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), MemoryReservation::empty(), true, false);
            }
            Err(scalar_projection::SiteReadError::Halted) => {
                unreachable!("grouping does not acquire facts")
            }
            Err(scalar_projection::SiteReadError::Memory(error)) => {
                push_memory_budget_diagnostic(diagnostics, error, "self_recursion_bound");
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), MemoryReservation::empty(), true, false);
            }
        };
        if let Err(error) = reserve_query_bytes(
            seed_cache,
            &mut demand_memory,
            demands
                .len()
                .saturating_mul(std::mem::size_of::<(usize, usize)>()),
        ) {
            push_memory_budget_diagnostic(diagnostics, error, "self_recursion_bound");
            reuse.join_in(EXECUTION_DEPENDENT);
            return (Vec::new(), MemoryReservation::empty(), true, false);
        }
        let positions: Vec<_> = order
            .indices
            .iter()
            .map(|&position| {
                let (_, row, field) = demands[position];
                (row, field)
            })
            .collect();
        let demand_bytes = demands
            .len()
            .saturating_mul(2 * std::mem::size_of::<(Option<&ProjectFile>, usize, usize)>());
        drop(order);
        drop(demands);
        demand_memory.release(demand_bytes);
        let windowed = semantic
            .as_ref()
            .is_some_and(SemanticQueryContext::can_start_artifact_windows);
        let mut active_file: Option<ProjectFile> = None;
        let mut memory_stop = false;
        let outcome = (|| -> Result<(), DiagnosticExecutionCause> {
            for (index, field_index) in positions {
                if cancellation
                    .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
                {
                    return Err(DiagnosticExecutionCause::Cancelled);
                }
                let field = recursion_fields[field_index];
                let site = match super::join::recursion_leaf_mut(
                    &mut rows[index],
                    field,
                    memory_budget,
                    seed_cache,
                ) {
                    Ok(Some(site)) => site,
                    Ok(None) => continue,
                    Err(error) => {
                        push_memory_budget_diagnostic(diagnostics, error, "self_recursion_bound");
                        memory_stop = true;
                        return Err(DiagnosticExecutionCause::Budget);
                    }
                };
                if windowed && active_file.as_ref() != Some(&site.0.file) {
                    if active_file.is_some() {
                        let context = semantic.as_mut().expect("windowed recursion context");
                        context.retain_artifact_window_dependencies();
                        context.release_artifact_window();
                        flow_state_cache.release_file_window();
                        #[cfg(test)]
                        RECURSION_WINDOWS.with(|events| events.borrow_mut().push(false));
                    }
                    semantic
                        .as_mut()
                        .expect("windowed recursion context")
                        .start_artifact_window(site.0.file.clone());
                    active_file = Some(site.0.file.clone());
                    #[cfg(test)]
                    RECURSION_WINDOWS.with(|events| events.borrow_mut().push(true));
                }
                if site.10.is_none() {
                    if let Some(workspace) = workspace {
                        super::self_recursion::prepare(
                            analyzer,
                            workspace,
                            site,
                            call_cache,
                            flow_state_cache,
                            semantic,
                            budget,
                            limits,
                            cancellation,
                            diagnostics,
                            memory_budget,
                        )?;
                    } else {
                        site.10 = Some((
                            results::SelfRecursionBoundVerdict::Unknown,
                            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
                        ));
                    }
                }
                if matches!(
                    site.10,
                    Some((
                        results::SelfRecursionBoundVerdict::Unknown,
                        Incompleteness::Operational(_)
                    ))
                ) {
                    // dual-write: reuse
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                }
            }
            Ok(())
        })();
        if active_file.is_some() {
            let context = semantic.as_mut().expect("windowed recursion context");
            if outcome.is_ok() {
                context.retain_artifact_window_dependencies();
            }
            context.release_artifact_window();
            flow_state_cache.release_file_window();
            #[cfg(test)]
            RECURSION_WINDOWS.with(|events| events.borrow_mut().push(false));
        }
        if let Err(cause) = outcome {
            if cause == DiagnosticExecutionCause::Cancelled {
                push_cancelled_diagnostic(diagnostics);
            } else if !memory_stop {
                diagnostics.push(incomplete_diagnostic(
                    CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                    Incompleteness::Operational(DiagnosticExecutionCause::Budget),
                    "workspace",
                    brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
                        brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE,
                        format_args!("self recursion bound evaluation exhausted its budget"),
                    ),
                    Vec::new(),
                ));
            }
            reuse.join_in(EXECUTION_DEPENDENT);
            return (Vec::new(), MemoryReservation::empty(), true, false);
        }
    }
    let target_rows = match step {
        QueryStep::OccurrenceTarget => rows
            .iter()
            .enumerate()
            .filter_map(|(index, row)| {
                matches!(&row.value, PipelineValue::Occurrence(_)).then_some(index)
            })
            .collect::<Vec<_>>(),
        QueryStep::Filter(predicates) => {
            let mut selected = Vec::new();
            for (index, row) in rows.iter().enumerate() {
                if !matches!(&row.value, PipelineValue::Occurrence(_))
                    || !predicates
                        .iter()
                        .any(|predicate| predicate_reads_occurrence_target(row, predicate))
                {
                    continue;
                }
                let identity_predicates = predicates
                    .iter()
                    .filter(|predicate| !predicate_reads_occurrence_target(row, predicate))
                    .cloned()
                    .collect::<Vec<_>>();
                if row_predicates_match(analyzer, row, &identity_predicates)
                    .is_ok_and(|result| !matches!(result, RowPredicateMatch::NoMatch))
                {
                    selected.push(index);
                }
            }
            selected
        }
        QueryStep::Project(columns) => rows
            .iter()
            .enumerate()
            .filter_map(|(index, row)| {
                (matches!(&row.value, PipelineValue::Occurrence(_))
                    && columns.iter().any(|column| {
                        is_occurrence_target_field(row_field_source(row, &column.source))
                    }))
                .then_some(index)
            })
            .collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    if !target_rows.is_empty()
        && !resolve_pipeline_occurrence_targets(
            analyzer,
            (occurrence_cache, environment_cache),
            diagnostics,
            reuse,
            &mut rows,
            &target_rows,
            cancellation,
        )
    {
        return (Vec::new(), MemoryReservation::empty(), true, false);
    }

    if matches!(step, QueryStep::CallBindings) {
        let isolated = call_cache.isolated_call_binding_receipts.clone();
        let execute = || {
            apply_call_bindings_pipeline_step(
                analyzer,
                step,
                call_binding_filter,
                rows,
                indexed_declarations,
                call_cache,
                occurrence_cache,
                environment_cache,
                identity_request,
                semantic,
                budget,
                limits,
                max_step_outputs,
                reuse,
                cancellation,
                diagnostics,
                instrumentation,
                memory_budget,
                seed_cache,
            )
        };
        return if let Some(sink) = isolated {
            // Call-shape and target-plan preparation have already finished.
            // Reads still forward to the enclosing ledger (#10985).
            let _candidate = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::capturing_candidate_classification(analyzer);
            let (result, receipt) =
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                    analyzer, execute,
                );
            sink.store_isolated(receipt);
            result
        } else {
            execute()
        };
    }

    if let QueryStep::IdenticalCaptures { left, right } = step {
        return apply_identical_captures_pipeline_step(
            analyzer,
            rows,
            left,
            right,
            environment_cache,
            budget,
            limits,
            max_step_outputs,
            reuse,
            cancellation,
            diagnostics,
            instrumentation,
            memory_budget,
            seed_cache,
        );
    }

    apply_pipeline_step_general(
        analyzer,
        token,
        workspace,
        access_mode,
        step,
        site_filter,
        python_receiver_demand,
        call_binding_filter,
        diagnostic_relevance_predicates,
        rows,
        input_reservation,
        import_graph,
        indexed_declarations,
        reference_cache,
        call_cache,
        occurrence_cache,
        environment_cache,
        script_modules,
        materialization_cache,
        edge_cache,
        flow_state_cache,
        control_relation_cache,
        branch_relation_cache,
        cpp_expression_cache,
        cpp_class_fact_cache,
        cpp_class_declaration_cache,
        rust_marker_impls_cache,
        callable_metrics_cache,
        failure_handler_state_cache,
        topology_cache,
        rewrite_path_cache,
        path_cache,
        receiver_facts,
        receiver_service_slot,
        semantic,
        budget,
        seed_scan_ledger,
        input_incomplete,
        compute_depth_bound_status,
        depth_bound_status,
        depth_answers,
        access_failure,
        reuse,
        limits,
        max_step_outputs,
        cancellation,
        diagnostics,
        receiver_budget_override,
        cache_profile,
        instrumentation,
        sink_sites,
        reaches_demand,
        memory_budget,
        seed_cache,
        producer_unknown,
    )
}

#[derive(Clone, Copy)]
enum PipelineOutputLimit {
    Authored(usize),
    Budget(usize),
}

impl PipelineOutputLimit {
    fn maximum(self) -> usize {
        match self {
            Self::Authored(maximum) | Self::Budget(maximum) => maximum,
        }
    }

    fn saturating_sub(self, used: usize) -> usize {
        self.maximum().saturating_sub(used)
    }

    /// Whether one more output fits. The caller stops the step on `false`.
    ///
    /// A budget refusal leaves input rows unread, so it sets `exhausted` and
    /// joins its verdict into `reuse`, like every other `max_pipeline_rows`
    /// refusal (#12047). The cumulative row counter normally refuses first,
    /// because seeds and outputs are charged to it, but a step must not rely
    /// on that to report its truncation. An authored cap is one above the
    /// terminal limit, so the terminal limit reports that cut.
    fn allows_next(self, used: usize, reuse: &mut ReuseVerdict, exhausted: &mut bool) -> bool {
        match self {
            Self::Authored(maximum) => used < maximum,
            Self::Budget(maximum) => {
                brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(used, maximum)
                    .try_allow(1)
                    .inspect_err(|refused| {
                        reuse.join_in(refused.reuse_verdict());
                        *exhausted = true;
                    })
                    .is_ok()
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_identical_captures_pipeline_step(
    analyzer: &dyn IAnalyzer,
    rows: Vec<PipelineRow>,
    left: &str,
    right: &str,
    environment_cache: &mut EnvironmentTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    max_step_outputs: PipelineOutputLimit,
    reuse: &mut ReuseVerdict,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    mut instrumentation: Option<&mut QueryStepInstrumentation>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
) -> (Vec<PipelineRow>, MemoryReservation, bool, bool) {
    use super::super::provider::StructuralSyntaxLimitedOutcome;
    use crate::analyzer::semantic::StableDigest;
    use brokk_bifrost_analysis::analyzer::structural::identity::{
        ComparisonContext, IdentityBudget, IdentityOpenReason, IdentityVerdict,
        StandardIdentityBudget, compare_trees,
    };
    use brokk_bifrost_rql::BranchRelationKind;

    enum Decision {
        Keep,
        Drop,
        Open(Vec<String>),
    }
    let captures = |seed: &SeedMatch, name: &str| -> Vec<Range> {
        seed.fact_match
            .captures
            .iter()
            .filter(|binding| binding.name == name)
            .map(|binding| Range {
                start_byte: binding.span.start_byte,
                end_byte: binding.span.end_byte,
                start_line: binding.start_line,
                end_line: binding.end_line,
            })
            .collect()
    };
    const MAX_OPEN_PAIR_REASONS: usize = 16;
    // The pair walk polls cancellation once per this many pairs.
    const PAIR_CANCELLATION_INTERVAL: usize = 256;
    let open_pairs =
        |_seed: &SeedMatch, reason: &str| -> String { format!("identical-captures: {reason}") };
    let mut scratch = MemoryReservation::new(memory_budget.clone());
    let mut group_reservation = MemoryReservation::new(memory_budget.clone());
    let mut map_reservation = MemoryReservation::new(memory_budget.clone());
    macro_rules! admit_group {
        ($bytes:expr) => {
            if let Err(exceeded) = reserve_query_bytes(seed_cache, &mut group_reservation, $bytes) {
                push_memory_budget_diagnostic(diagnostics, exceeded, "identical_captures_scratch");
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), MemoryReservation::empty(), true, true);
            }
        };
    }
    macro_rules! admit_scratch {
        ($bytes:expr) => {
            if let Err(exceeded) = reserve_query_bytes(seed_cache, &mut scratch, $bytes) {
                push_memory_budget_diagnostic(diagnostics, exceeded, "identical_captures_scratch");
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), MemoryReservation::empty(), true, true);
            }
        };
    }
    // Sort borrowed file references to count distinct files before admitting
    // either owner, without charging the same file twice within either map.
    let mut census_reservation = MemoryReservation::new(memory_budget.clone());
    #[cfg(test)]
    let _pressure = e1a_pressure("identical_captures_scratch", memory_budget);
    if let Err(exceeded) = reserve_query_bytes(
        seed_cache,
        &mut census_reservation,
        rows.len()
            .saturating_mul(std::mem::size_of::<&ProjectFile>()),
    ) {
        push_memory_budget_diagnostic(diagnostics, exceeded, "identical_captures_scratch");
        // dual-write: reuse
        analyzer.mark_execution_dependent();
        reuse.join_in(EXECUTION_DEPENDENT);
        return (Vec::new(), MemoryReservation::empty(), true, true);
    }
    let mut files = Vec::with_capacity(rows.len());
    for row in &rows {
        let PipelineValue::StructuralMatch(seed) = &row.value else {
            unreachable!("identical-captures accepts structural matches")
        };
        files.push(&seed.file);
    }
    files.sort_unstable();
    let (mut file_count, mut file_bytes) = (0_usize, 0_usize);
    for group in files.chunk_by(|left, right| left == right) {
        file_count = file_count.saturating_add(1);
        // Equal file handles can retain differently sized allocations. The
        // group will keep the first input handle, so admit the maximum rather
        // than depending on which equal reference an unstable sort returns.
        let retained = group
            .iter()
            .map(|file| file.retained_heap_bytes())
            .max()
            .unwrap_or(0);
        file_bytes = file_bytes.saturating_add(retained);
    }
    drop(files);
    drop(census_reservation);
    {
        #[cfg(test)]
        let _pressure = e1a_pressure("identical_captures_groups", memory_budget);
        admit_group!(
            file_count
                .saturating_mul(std::mem::size_of::<(ProjectFile, Vec<usize>)>())
                .saturating_add(file_bytes)
        );
    }
    let mut groups: Vec<(ProjectFile, Vec<usize>)> = Vec::with_capacity(file_count);
    let mut group_indices = HashMap::default();
    #[cfg(test)]
    let map_pressure = e1a_pressure("identical_captures_group_indices", memory_budget);
    if let Err(exceeded) = reserve_final_map(
        &mut group_indices,
        seed_cache,
        &mut map_reservation,
        file_count,
        file_bytes,
    ) {
        push_memory_budget_diagnostic(diagnostics, exceeded, "identical_captures_scratch");
        // dual-write: reuse
        analyzer.mark_execution_dependent();
        reuse.join_in(EXECUTION_DEPENDENT);
        return (Vec::new(), MemoryReservation::empty(), true, true);
    }
    #[cfg(test)]
    drop(map_pressure);
    for (index, row) in rows.iter().enumerate() {
        let PipelineValue::StructuralMatch(seed) = &row.value else {
            unreachable!("identical-captures accepts structural matches")
        };
        let group = *group_indices.entry(seed.file.clone()).or_insert_with(|| {
            groups.push((seed.file.clone(), Vec::new()));
            groups.len() - 1
        });
        let indices = &mut groups[group].1;
        if indices.len() == indices.capacity() {
            let old = indices.capacity();
            let next = old.saturating_mul(2).max(4);
            admit_group!(next.saturating_mul(std::mem::size_of::<usize>()));
            indices.reserve_exact(next - indices.len());
            assert!(indices.capacity() <= next);
            group_reservation.release(old.saturating_mul(std::mem::size_of::<usize>()));
        }
        indices.push(index);
    }
    {
        #[cfg(test)]
        let _pressure = e1a_pressure("identical_captures_decisions", memory_budget);
        admit_scratch!(rows.len().saturating_mul(std::mem::size_of::<Decision>()));
    }
    let mut decisions = (0..rows.len()).map(|_| Decision::Drop).collect::<Vec<_>>();
    #[cfg(test)]
    drop(_pressure);
    for (file, indices) in groups {
        let mut group_owner = MemoryReservation::new(memory_budget.clone());
        let owned_bytes = file.retained_heap_bytes().saturating_add(
            indices
                .capacity()
                .saturating_mul(std::mem::size_of::<usize>()),
        );
        group_reservation.transfer_to(owned_bytes, &mut group_owner);
        let mut filtered_reservation = MemoryReservation::new(memory_budget.clone());
        {
            #[cfg(test)]
            let _pressure = e1a_pressure("identical_captures_filtered_indices", memory_budget);
            if let Err(exceeded) = reserve_query_bytes(
                seed_cache,
                &mut filtered_reservation,
                indices.len().saturating_mul(std::mem::size_of::<usize>()),
            ) {
                push_memory_budget_diagnostic(diagnostics, exceeded, "identical_captures_scratch");
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), MemoryReservation::empty(), true, true);
            }
        }
        let mut filtered_indices = Vec::with_capacity(indices.len());
        filtered_indices.extend(indices.into_iter().filter(|&index| {
            let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                unreachable!()
            };
            // A label bound only by some alternatives can be absent from a
            // row. Such a row has no pair, so it is not identical whatever
            // the syntax or language support would say: it stays dropped.
            !captures(seed, left).is_empty() && !captures(seed, right).is_empty()
        }));
        let indices = filtered_indices;
        if indices.is_empty() {
            continue;
        }
        let PipelineValue::StructuralMatch(first) = &rows[indices[0]].value else {
            unreachable!()
        };
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            for index in indices {
                let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                    unreachable!()
                };
                let reason = open_pairs(seed, "cancelled");
                admit_scratch!(std::mem::size_of::<String>().saturating_add(reason.capacity()));
                let reasons = vec![reason];
                decisions[index] = Decision::Open(reasons);
            }
            continue;
        }
        if !branch_relations::supports_relation(first.language, BranchRelationKind::IdenticalBodies)
        {
            for index in indices {
                let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                    unreachable!()
                };
                let reason = open_pairs(seed, "unsupported_language");
                admit_scratch!(std::mem::size_of::<String>().saturating_add(reason.capacity()));
                let reasons = vec![reason];
                decisions[index] = Decision::Open(reasons);
            }
            continue;
        }
        let syntax = analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == first.language)
            .map_or(StructuralSyntaxLimitedOutcome::Unavailable, |provider| {
                if let Some(key) = provider.structural_file_read_key(&first.file) {
                    analyzer.record_read(key);
                } else {
                    analyzer.record_unattributed_read();
                }
                provider.structural_syntax_limited(&first.file, 1024 * 1024, cancellation)
            });
        let syntax = match syntax {
            StructuralSyntaxLimitedOutcome::Available(value) => Ok(value.clone_prepared()),
            StructuralSyntaxLimitedOutcome::Exceeded { .. } => Err("source_limit"),
            outcome @ StructuralSyntaxLimitedOutcome::Stopped(_) => {
                Err(outcome.stop_reason().expect("stopped syntax has a reason"))
            }
            StructuralSyntaxLimitedOutcome::Cancelled => Err("cancelled"),
            StructuralSyntaxLimitedOutcome::Unavailable => Err("syntax_unavailable"),
        };
        let syntax = match syntax {
            Ok(syntax) => syntax,
            Err(reason) => {
                for index in indices {
                    let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                        unreachable!()
                    };
                    let reason = open_pairs(seed, reason);
                    admit_scratch!(std::mem::size_of::<String>().saturating_add(reason.capacity()));
                    let reasons = vec![reason];
                    decisions[index] = Decision::Open(reasons);
                }
                continue;
            }
        };
        let actual = ContentIdentity::from_source_digest(
            StableDigest::from_array(syntax.source_sha256()),
            syntax.dialect().language(),
            syntax.parse_variant(),
        );
        let Some(proof_seed) = indices.iter().find_map(|&index| {
            let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                unreachable!()
            };
            (seed.facts.source_identity() == actual).then_some(seed)
        }) else {
            for index in indices {
                let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                    unreachable!()
                };
                let reason = open_pairs(seed, "snapshot_mismatch");
                admit_scratch!(std::mem::size_of::<String>().saturating_add(reason.capacity()));
                let reasons = vec![reason];
                decisions[index] = Decision::Open(reasons);
            }
            continue;
        };
        let env = environment_cache.environment_for(analyzer, &first.file);
        let mut ranges = Vec::new();
        for &index in &indices {
            let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                unreachable!()
            };
            if seed.facts.source_identity() == actual {
                ranges.extend(captures(seed, left));
                ranges.extend(captures(seed, right));
            }
        }
        ranges.sort_by_key(|range| (range.start_byte, range.end_byte));
        ranges.dedup_by_key(|range| (range.start_byte, range.end_byte));
        let mut syntax_cache = super::bounded_file_lru::BoundedFileLru::default();
        let proofs = branch_relations::resolve_references_in_ranges(
            analyzer,
            proof_seed,
            &syntax,
            &env,
            &ranges,
            &mut syntax_cache,
            cancellation,
        );
        for index in indices {
            let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                unreachable!()
            };
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                let reason = open_pairs(seed, "cancelled");
                admit_scratch!(std::mem::size_of::<String>().saturating_add(reason.capacity()));
                let reasons = vec![reason];
                decisions[index] = Decision::Open(reasons);
                continue;
            }
            if seed.facts.source_identity() != actual {
                let reason = open_pairs(seed, "snapshot_mismatch");
                admit_scratch!(std::mem::size_of::<String>().saturating_add(reason.capacity()));
                let reasons = vec![reason];
                decisions[index] = Decision::Open(reasons);
                continue;
            }
            let mut open_reservation = MemoryReservation::new(memory_budget.clone());
            let mut open = Vec::new();
            macro_rules! push_open {
                ($message:expr) => {{
                    let message = $message;
                    if open.capacity() == 0 {
                        if let Err(exceeded) = reserve_query_bytes(
                            seed_cache,
                            &mut open_reservation,
                            (MAX_OPEN_PAIR_REASONS + 2)
                                .saturating_mul(std::mem::size_of::<String>()),
                        ) {
                            push_memory_budget_diagnostic(
                                diagnostics,
                                exceeded,
                                "identical_captures_scratch",
                            );
                            // dual-write: reuse
                            analyzer.mark_execution_dependent();
                            reuse.join_in(EXECUTION_DEPENDENT);
                            return (Vec::new(), MemoryReservation::empty(), true, true);
                        }
                        open.reserve_exact(MAX_OPEN_PAIR_REASONS + 2);
                    }
                    if let Err(exceeded) =
                        reserve_query_bytes(seed_cache, &mut open_reservation, message.capacity())
                    {
                        push_memory_budget_diagnostic(
                            diagnostics,
                            exceeded,
                            "identical_captures_scratch",
                        );
                        // dual-write: reuse
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        return (Vec::new(), MemoryReservation::empty(), true, true);
                    }
                    open.push(message);
                }};
            }
            let mut open_count = 0usize;
            let mut identical = false;
            let mut cancelled = false;
            let mut exhausted_after = None;
            let mut work = StandardIdentityBudget::standard();
            let left_ranges = captures(seed, left);
            let right_ranges = captures(seed, right);
            let root = syntax.tree().root_node();
            // Every comparison charges the budget, so the walk ends within the
            // budget's pair allowance. An identical pair found before it runs
            // out keeps the row; after it runs out no further pair is tried.
            let pairs = left_ranges
                .iter()
                .flat_map(|left_range| right_ranges.iter().map(move |right| (left_range, right)));
            for (pair, (left_range, right_range)) in pairs.enumerate() {
                if pair.is_multiple_of(PAIR_CANCELLATION_INTERVAL)
                    && cancellation.is_some_and(CancellationToken::is_cancelled)
                {
                    cancelled = true;
                    break;
                }
                let l = root
                    .named_descendant_for_byte_range(left_range.start_byte, left_range.end_byte)
                    .filter(|node| {
                        node.start_byte() == left_range.start_byte
                            && node.end_byte() == left_range.end_byte
                    });
                let r = root
                    .named_descendant_for_byte_range(right_range.start_byte, right_range.end_byte)
                    .filter(|node| {
                        node.start_byte() == right_range.start_byte
                            && node.end_byte() == right_range.end_byte
                    });
                let verdict = match (l, r) {
                    (Some(l), Some(r)) => compare_trees(
                        l,
                        r,
                        &ComparisonContext {
                            language: seed.language,
                            owner_region: seed.facts.node(seed.fact_match.node).range,
                            source: syntax.source(),
                            env: &env,
                            members: &proofs,
                            enclosing_binders: &[],
                        },
                        &mut work,
                    ),
                    // A capture without an exact node is still a pair the walk
                    // examined, so it is charged like a comparison.
                    _ => IdentityVerdict::Open(
                        work.charge_comparison()
                            .err()
                            .unwrap_or(IdentityOpenReason::MissingField),
                    ),
                };
                match verdict {
                    IdentityVerdict::Identical => {
                        identical = true;
                        break;
                    }
                    IdentityVerdict::Distinct => {}
                    IdentityVerdict::Open(IdentityOpenReason::ComparisonBudget) => {
                        exhausted_after = Some(pair);
                        break;
                    }
                    IdentityVerdict::Open(reason) => {
                        open_count += 1;
                        if open.len() < MAX_OPEN_PAIR_REASONS {
                            let message =
                                format!("{:?} vs {:?}: {:?}", left_range, right_range, reason);
                            push_open!(message);
                        }
                    }
                }
            }
            decisions[index] = if identical {
                Decision::Keep
            } else if cancelled {
                {
                    let reason = open_pairs(seed, "cancelled");
                    admit_scratch!(std::mem::size_of::<String>().saturating_add(reason.capacity()));
                    let reasons = vec![reason];
                    Decision::Open(reasons)
                }
            } else if open.is_empty() && exhausted_after.is_none() {
                Decision::Drop
            } else {
                // Keep the reason list unchanged until the cap hides pairs.
                if open_count > open.len() {
                    let message = format!(
                        "{open_count} open pairs total; {} not listed",
                        open_count - open.len()
                    );
                    push_open!(message);
                }
                if let Some(compared) = exhausted_after {
                    let message = format!(
                        "identical-captures: comparison budget exhausted after {compared} of {} pairs",
                        left_ranges.len().saturating_mul(right_ranges.len())
                    );
                    push_open!(message);
                }
                let owned_bytes = open_reservation.bytes();
                open_reservation.transfer_to(owned_bytes, &mut scratch);
                Decision::Open(open)
            };
        }
    }
    drop(group_reservation);
    let mut output = Vec::new();
    let mut output_reservation = MemoryReservation::new(memory_budget.clone());
    let mut index_reservation = MemoryReservation::new(memory_budget.clone());
    let mut indexes = HashMap::default();
    let mut exhausted = false;
    for (row, decision) in rows.into_iter().zip(decisions) {
        if !max_step_outputs.allows_next(output.len(), reuse, &mut exhausted) {
            break;
        }
        let decision = if cancellation.is_some_and(CancellationToken::is_cancelled) {
            let PipelineValue::StructuralMatch(seed) = &row.value else {
                unreachable!()
            };
            let reason = open_pairs(seed, "cancelled");
            admit_scratch!(std::mem::size_of::<String>().saturating_add(reason.capacity()));
            let reasons = vec![reason];
            Decision::Open(reasons)
        } else {
            decision
        };
        match decision {
            Decision::Drop => continue,
            Decision::Open(reasons) => {
                let PipelineValue::StructuralMatch(seed) = &row.value else {
                    unreachable!()
                };
                push_diagnostic_with(diagnostics, || {
                    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                        origin_paths: DiagnosticOriginPaths::single_file(&seed.file),
                        ambiguity_sites: Vec::new(),
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        call_relation_facts: None,
                        undecided_call_sites: Default::default(),
                        uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                        related: Vec::new(),
                        source: None,
                        code: CodeQueryDiagnosticCode::IdenticalCapturesOpen,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: seed.language.config_label(),
                        message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                            format_args!(
                                "identical-captures in {}: {:?}",
                                rel_path_string(&seed.file),
                                reasons
                            ),
                            format_args!("identical-captures in {}", rel_path_string(&seed.file)),
                            reasons.iter(),
                        ),
                        exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                    })
                });
                continue;
            }
            Decision::Keep => {}
        }
        if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            budget.pipeline_rows,
            limits.max_pipeline_rows,
        )
        .try_allow(1)
        .is_err()
        {
            exhausted = true;
            break;
        }
        budget.pipeline_rows += 1;
        if let Some(instrumentation) = instrumentation.as_deref_mut() {
            instrumentation.relation_expansions =
                instrumentation.relation_expansions.saturating_add(1);
        }
        let traces = row.traces;
        if let Err(exceeded) = insert_pipeline_row_budgeted(
            &mut output,
            &mut indexes,
            row.value,
            traces,
            row.provenance_truncated,
            &mut output_reservation,
            &mut index_reservation,
            seed_cache,
        ) {
            push_memory_budget_diagnostic(diagnostics, exceeded, "identical_captures");
            analyzer.mark_execution_dependent();
            reuse.join_in(EXECUTION_DEPENDENT);
            exhausted = true;
            break;
        }
    }
    if let Some(instrumentation) = instrumentation {
        let index_bytes = indexes.capacity().saturating_mul(
            std::mem::size_of::<PipelineKey>().saturating_add(std::mem::size_of::<usize>()),
        );
        instrumentation.temporary_capacity_bytes_lower_bound =
            u64::try_from(index_bytes).unwrap_or(u64::MAX);
    }
    (output, output_reservation, exhausted, exhausted)
}

#[allow(clippy::too_many_arguments)]
fn apply_call_bindings_pipeline_step(
    analyzer: &dyn IAnalyzer,
    step: &QueryStep,
    call_binding_filter: Option<&ResolvedCallFilter>,
    rows: Vec<PipelineRow>,
    indexed_declarations: Option<&mut IndexedDeclarations>,
    call_cache: &mut CallTraversalCache,
    occurrence_cache: &mut OccurrenceTraversalCache,
    environment_cache: &mut EnvironmentTraversalCache,
    identity_request: call_binding::CallBindingIdentityRequest,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    max_step_outputs: PipelineOutputLimit,
    reuse: &mut ReuseVerdict,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    instrumentation: Option<&mut QueryStepInstrumentation>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
) -> (Vec<PipelineRow>, MemoryReservation, bool, bool) {
    let sink = call_cache.call_binding_receipts.clone();
    let mut captured = None;
    let diagnostics_before = diagnostics.len();
    let result = apply_call_bindings_pipeline_step_with_receipts(
        analyzer,
        step,
        call_binding_filter,
        rows,
        indexed_declarations,
        call_cache,
        occurrence_cache,
        environment_cache,
        identity_request,
        semantic,
        budget,
        limits,
        max_step_outputs,
        reuse,
        cancellation,
        diagnostics,
        instrumentation,
        memory_budget,
        seed_cache,
        sink.as_ref().map(|_| &mut captured),
    );
    if let Some(sink) = sink {
        let captured = captured.map(|(setup, requests)| {
            // A binding can report incomplete coverage without performing an
            // incomplete analyzer read (for example an absent formal layout).
            // Keep this structured producer result in the request union too.
            let (_, union) = brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
                requests.replay(analyzer);
                for diagnostic in &diagnostics[diagnostics_before..] {
                    if diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
                        && matches!(diagnostic.incompleteness, Incompleteness::Content)
                    {
                        analyzer.record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceGap(diagnostic.message.clone().into_string().into_boxed_str().into()));
                    }
                }
            });
            (setup, union)
        });
        sink.store(captured);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn apply_call_bindings_pipeline_step_with_receipts(
    analyzer: &dyn IAnalyzer,
    step: &QueryStep,
    call_binding_filter: Option<&ResolvedCallFilter>,
    rows: Vec<PipelineRow>,
    indexed_declarations: Option<&mut IndexedDeclarations>,
    call_cache: &mut CallTraversalCache,
    occurrence_cache: &mut OccurrenceTraversalCache,
    environment_cache: &mut EnvironmentTraversalCache,
    identity_request: call_binding::CallBindingIdentityRequest,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    max_step_outputs: PipelineOutputLimit,
    reuse: &mut ReuseVerdict,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    instrumentation: Option<&mut QueryStepInstrumentation>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    mut receipts: Option<
        &mut Option<(
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
        )>,
    >,
) -> (Vec<PipelineRow>, MemoryReservation, bool, bool) {
    assert!(matches!(step, QueryStep::CallBindings));
    let mut rows = rows;
    if let Some(owned) = &call_cache.owned_call_anchors {
        rows.retain(|row| {
            let PipelineValue::CallShape(value) = &row.value else {
                unreachable!("call_bindings accepts only call-shape rows")
            };
            owned.contains(&value.report.outcome.file, value.report.outcome.range)
        });
    }
    // Split-receipt callers keep their original candidates and capture behavior.
    // Ordinary selectors exclude before prefetch so a noncandidate's native
    // lookup cannot contribute an incomplete read to this selector.
    if receipts.is_none()
        && let Some(filter) = call_binding_filter
    {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return (Vec::new(), MemoryReservation::empty(), true, false);
        }
        let target = attested_callable_name(analyzer, &filter.resolves_to);
        rows.retain(|row| {
            let PipelineValue::CallShape(value) = &row.value else {
                unreachable!("call_bindings accepts only call-shape rows");
            };
            let outcome = &value.report.outcome;
            let excluded = method_call_proven_different(outcome, target.as_ref());
            if excluded && let Some(sink) = &call_cache.call_binding_receipts {
                sink.reject(outcome.file.clone(), outcome.range);
            }
            !excluded
        });
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return (Vec::new(), MemoryReservation::empty(), true, false);
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    if let Some(probe) = &call_cache.binding_candidate_probe {
        probe.record(rows.len());
    }

    // Stable grouping makes file-local admission independent of seed order.
    #[cfg(test)]
    let _sort_pressure = CALL_BINDINGS_SORT_HEADROOM
        .with(std::cell::Cell::get)
        .map(|headroom| {
            let mut pressure = MemoryReservation::new(memory_budget.clone());
            let free = memory_budget
                .local_capacity_bytes()
                .saturating_sub(memory_budget.local_live_bytes());
            pressure
                .reserve(free.saturating_sub(headroom))
                .expect("test pressure fits the free bytes");
            pressure
        });
    let mut sort_scratch = MemoryReservation::new(memory_budget.clone());
    if let Err(exceeded) = reserve_query_bytes(
        seed_cache,
        &mut sort_scratch,
        stable_sort_scratch_bytes(rows.len()),
    ) {
        push_memory_budget_diagnostic(diagnostics, exceeded, "call_bindings_sort");
        // dual-write: reuse
        analyzer.mark_execution_dependent();
        reuse.join_in(EXECUTION_DEPENDENT);
        return (Vec::new(), MemoryReservation::empty(), true, true);
    }
    stable_sort_with_reserved_scratch(&mut rows, &sort_scratch, |left, right| {
        let (PipelineValue::CallShape(left), PipelineValue::CallShape(right)) =
            (&left.value, &right.value)
        else {
            unreachable!("call_bindings accepts only call-shape rows")
        };
        compare_rel_path_strings(&left.report.outcome.file, &right.report.outcome.file)
    });
    drop(sort_scratch);

    #[cfg(any(test, feature = "test-support"))]
    if call_cache.binding_candidate_probe.is_some() {
        crate::analyzer::usages::call_relations::take_selected_lookup_count_for_test();
    }

    /// Small ordinary terminal Rust pages (`limit <= 31`, so `cap <= 32`
    /// including lookahead) with more candidates than the cap and no attached
    /// shared target cache resolve reached rows on demand instead of
    /// speculatively prefetching the full candidate set. This is a bounded
    /// performance shortcut for small interactive Rust pages, not a general
    /// cardinality proof (#21935 tracks general demand-driven resolution):
    /// larger limits, split receipts, shared-cache consumers (including policy
    /// compilation), `Budget` caps, and non-Rust or mixed-language inputs keep
    /// the original full-set batched prefetch path unchanged.
    const SMALL_AUTHORED_RUST_DEMAND_CAP: usize = 32;
    let skip_speculative_prefetch = receipts.is_none()
        && !call_cache
            .bindings
            .read(&memo_attribution(analyzer), |memo| {
                memo.has_shared_call_targets()
            })
        && matches!(
            max_step_outputs,
            PipelineOutputLimit::Authored(cap)
                if cap <= SMALL_AUTHORED_RUST_DEMAND_CAP && cap < rows.len()
        )
        && rows.iter().all(|row| {
            let PipelineValue::CallShape(value) = &row.value else {
                unreachable!("call_bindings accepts only call-shape rows")
            };
            value.report.outcome.file.language() == Language::Rust
        });
    let (selected_batches, _selection_reservation) = if skip_speculative_prefetch {
        (HashMap::default(), MemoryReservation::empty())
    } else {
        // Count files before building any hash table. Sorting references avoids
        // depending on hash iteration order, without cloning file backing.
        let (selected_count, selected_bytes) = if semantic.is_some() {
            let mut file_census_reservation = MemoryReservation::new(memory_budget.clone());
            if let Err(exceeded) = reserve_query_bytes(
                seed_cache,
                &mut file_census_reservation,
                rows.len()
                    .saturating_mul(std::mem::size_of::<(&ProjectFile, bool)>()),
            ) {
                push_memory_budget_diagnostic(diagnostics, exceeded, "call_bindings_selection");
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), MemoryReservation::empty(), true, true);
            }
            let mut file_census = Vec::with_capacity(rows.len());
            for row in &rows {
                let PipelineValue::CallShape(value) = &row.value else {
                    unreachable!("call_bindings accepts only call-shape rows");
                };
                file_census.push((
                    &value.report.outcome.file,
                    value.report.outcome.callee_range.is_some(),
                ));
            }
            file_census.sort_unstable_by(|left, right| left.0.cmp(right.0));
            let (mut selected_count, mut selected_bytes) = (0_usize, 0_usize);
            for group in file_census.chunk_by(|left, right| left.0 == right.0) {
                let bytes = group[0].0.retained_heap_bytes();
                if group.iter().any(|entry| entry.1) {
                    selected_count = selected_count.saturating_add(1);
                    selected_bytes = selected_bytes.saturating_add(bytes);
                }
            }
            drop(file_census);
            drop(file_census_reservation);
            (selected_count, selected_bytes)
        } else {
            (0, 0)
        };

        // Conservative: each Arc-backed file key keeps a charge even while its
        // backing may also be charged by an input row or another live map.
        let mut selection_reservation = MemoryReservation::new(memory_budget.clone());
        let mut selected_callees = HashMap::<ProjectFile, Vec<crate::analyzer::Range>>::default();
        if semantic.is_some() {
            #[cfg(test)]
            let _pressure = e1a_pressure("call_bindings_selection", memory_budget);
            if let Err(exceeded) = reserve_final_map(
                &mut selected_callees,
                seed_cache,
                &mut selection_reservation,
                selected_count,
                selected_bytes,
            ) {
                push_memory_budget_diagnostic(diagnostics, exceeded, "call_bindings_selection");
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), MemoryReservation::empty(), true, true);
            }
        }
        if semantic.is_some() {
            for row in &rows {
                let PipelineValue::CallShape(value) = &row.value else {
                    unreachable!("call_bindings accepts only call-shape rows");
                };
                if let Some(range) = value.report.outcome.callee_range {
                    let file = &value.report.outcome.file;
                    selected_callees.entry(file.clone()).or_default();
                    let ranges = selected_callees.get_mut(file).expect("inserted file");
                    if ranges.len() == ranges.capacity() {
                        let old = ranges.capacity();
                        let next = old.saturating_mul(2).max(4);
                        let item_bytes = std::mem::size_of::<crate::analyzer::Range>();
                        if let Err(exceeded) = reserve_query_bytes(
                            seed_cache,
                            &mut selection_reservation,
                            next.saturating_mul(item_bytes),
                        ) {
                            push_memory_budget_diagnostic(
                                diagnostics,
                                exceeded,
                                "call_bindings_selection",
                            );
                            // dual-write: reuse
                            analyzer.mark_execution_dependent();
                            reuse.join_in(EXECUTION_DEPENDENT);
                            return (Vec::new(), MemoryReservation::empty(), true, true);
                        }
                        ranges.reserve_exact(next - ranges.len());
                        assert!(ranges.capacity() <= next, "unexpected range buffer growth");
                        selection_reservation.release(old.saturating_mul(item_bytes));
                    }
                    ranges.push(range);
                }
            }
            for ranges in selected_callees.values_mut() {
                ranges.sort_unstable();
                ranges.dedup();
            }
        }
        if let Some(service) = semantic.as_ref() {
            let candidates = selected_callees
                .iter()
                .flat_map(|(file, ranges)| ranges.iter().map(|range| (file.clone(), *range)));
            if let Some(receipts) = receipts.as_deref_mut() {
                *receipts = call_cache
                    .bindings
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        service.prefetch_call_bindings_with_receipts(memo, candidates)
                    });
                if receipts.is_none() {
                    return (Vec::new(), MemoryReservation::empty(), true, false);
                }
            } else if let Err(error) = call_cache
                .bindings
                .read_mut(&memo_attribution(analyzer), |memo| {
                    service.prefetch_call_bindings(memo, candidates)
                })
            {
                report_call_target_prefetch_failure(diagnostics, &error);
                return (Vec::new(), MemoryReservation::empty(), true, false);
            }
        }

        let selected_batches = call_cache
            .bindings
            .read_mut(&memo_attribution(analyzer), |memo| {
                let (batch_count, batch_bytes) = selected_callees.iter().fold(
                    (0_usize, 0_usize),
                    |(count, bytes), (file, ranges)| {
                        if memo.selected_call_batch(file, ranges).is_some() {
                            (
                                count.saturating_add(1),
                                bytes.saturating_add(file.retained_heap_bytes()),
                            )
                        } else {
                            (count, bytes)
                        }
                    },
                );
                let mut batches = HashMap::default();
                reserve_final_map(
                    &mut batches,
                    seed_cache,
                    &mut selection_reservation,
                    batch_count,
                    batch_bytes,
                )?;
                for (file, ranges) in &selected_callees {
                    if let Some(batch) = memo.selected_call_batch(file, ranges) {
                        batches.insert(file.clone(), batch);
                    }
                }
                Ok::<_, MemoryBudgetExceeded>(batches)
            });
        let selected_batches = match selected_batches {
            Ok(batches) => batches,
            Err(exceeded) => {
                push_memory_budget_diagnostic(diagnostics, exceeded, "call_bindings_selection");
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), MemoryReservation::empty(), true, true);
            }
        };
        (selected_batches, selection_reservation)
    };
    let execute = || {
        let max_pipeline_rows = limits.max_pipeline_rows;
        let mut output = Vec::new();
        let mut output_reservation = MemoryReservation::new(memory_budget.clone());
        let mut index_reservation = MemoryReservation::new(memory_budget.clone());
        let mut indexes: HashMap<PipelineKey, usize> = HashMap::default();
        let mut exhausted = false;
        let mut instrumentation = instrumentation;
        let mut indexed_declarations = indexed_declarations;

        let mut skipped_reservation = MemoryReservation::new(memory_budget.clone());
        let mut skipped_files = HashMap::default();
        let mut truncated = false;
        let mut current_caller_file: Option<ProjectFile> = None;
        'rows: for row in rows {
            let PipelineValue::CallShape(value) = &row.value else {
                unreachable!("call_bindings accepts only call-shape rows");
            };
            if !max_step_outputs.allows_next(output.len(), reuse, &mut exhausted) {
                break;
            }
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return (output, output_reservation, true, false);
            }

            // Binding rows keep no artifact handle, so the previous caller
            // file's artifact is released before the next file loads.
            let caller_file = &value.report.outcome.file;
            if current_caller_file
                .as_ref()
                .is_some_and(|previous| previous != caller_file)
                && let Some(semantic) = semantic.as_mut()
            {
                semantic.release_unreferenced_artifacts();
            }
            if current_caller_file.as_ref() != Some(caller_file) {
                current_caller_file = Some(caller_file.clone());
            }
            if semantic.is_none()
                && !diagnostics.iter().any(|diagnostic| {
                    diagnostic.code == CodeQueryDiagnosticCode::SemanticWorkspaceRequired
                })
            {
                push_diagnostic_with(diagnostics, || {
                    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                        origin_paths: DiagnosticOriginPaths::Global,
                        ambiguity_sites: Vec::new(),
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        call_relation_facts: None,
                        undecided_call_sites: Default::default(),
                        uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                        related: Vec::new(),
                        source: None,
                        code: CodeQueryDiagnosticCode::SemanticWorkspaceRequired,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: "workspace",
                        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                            "call_bindings requires WorkspaceAnalyzer-backed dispatch services",
                        ),
                        exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                    })
                });
            }
            if skipped_files.contains_key(caller_file) {
                continue;
            }
            let admission_marker = semantic.as_ref().map(|s| s.call_binding_admission_marker());
            let indexed = indexed_declarations
                .as_deref_mut()
                .expect("semantic declaration index exists");
            let refusal_subject_limit = call_cache.refusal_subject_limit;
            let expansions = call_cache
                .bindings
                .read_mut(&memo_attribution(analyzer), |memo| {
                    call_binding::call_binding_expansions(
                        analyzer,
                        semantic.as_mut(),
                        indexed,
                        memo,
                        selected_batches.get(caller_file),
                        occurrence_cache,
                        environment_cache,
                        identity_request,
                        value,
                        cancellation,
                        refusal_subject_limit,
                        diagnostics,
                    )
                });

            let admission_marker = admission_marker.map(|proof| proof.finish());
            if let Some(instrumentation) = instrumentation.as_deref_mut() {
                instrumentation.relation_expansions = instrumentation
                    .relation_expansions
                    .saturating_add(expansions.len());
            }
            let row_exhausted = semantic
                .as_ref()
                .is_some_and(|service| service.current_budget_exhausted());

            if row_exhausted
                && let (Some(service), Some(marker)) = (semantic.as_mut(), admission_marker)
                && service.skip_oversized_call_binding_file(caller_file, marker)
            {
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                if !skipped_files.contains_key(caller_file) {
                    // Skips follow the stable sorted input rows, so the
                    // sequence of admissions and table growth is deterministic.
                    let charge = reserve_query_bytes(
                        seed_cache,
                        &mut skipped_reservation,
                        caller_file.retained_heap_bytes(),
                    )
                    .and_then(|()| {
                        reserve_map_insert(&mut skipped_files, seed_cache, &mut skipped_reservation)
                    });
                    if let Err(exceeded) = charge {
                        push_memory_budget_diagnostic(
                            diagnostics,
                            exceeded,
                            "call_bindings_skipped_files",
                        );
                        // dual-write: reuse
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        return (Vec::new(), MemoryReservation::empty(), true, true);
                    }
                    skipped_files.insert(caller_file.clone(), ());
                }
                truncated = true;
                continue;
            }

            for expansion in expansions {
                if !expansion.budgeted
                    && brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                        budget.pipeline_rows,
                        max_pipeline_rows,
                    )
                    .try_allow(1)
                    .is_err()
                {
                    exhausted = true;
                    break 'rows;
                }
                if !expansion.budgeted {
                    budget.pipeline_rows += 1;
                }
                let key = expansion.value.key();
                let trace_count = retained_expansion_traces(
                    &row.traces,
                    indexes.get(&key).map(|&idx| &output[idx]),
                    None,
                );
                let traces = match link_expansion_traces(
                    memory_budget,
                    seed_cache,
                    row.traces[..trace_count].iter(),
                    step,
                    memory_accounting::query_step_heap_bytes(step),
                    expansion.trace,
                    None,
                ) {
                    Ok(traces) => traces,
                    Err(exceeded) => {
                        push_memory_budget_diagnostic(diagnostics, exceeded, "call_bindings");
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        exhausted = true;
                        break 'rows;
                    }
                };
                let path_evidence = expansion.call_path_evidence.or_else(|| {
                    (key == row.value.key())
                        .then(|| row.call_path_evidence.clone())
                        .flatten()
                });
                let tracked_bytes = memory_accounting::compute_pipeline_row_tracked_bytes(
                    &expansion.value,
                    &traces,
                    &[],
                    path_evidence.as_ref(),
                );
                if let Err(exceeded) = merge_pipeline_row_budgeted(
                    &mut output,
                    &mut indexes,
                    PipelineRow {
                        value: expansion.value,
                        traces,
                        call_path_evidence: path_evidence,
                        provenance_truncated: row.provenance_truncated
                            || trace_count < row.traces.len(),
                        row_projection: Vec::new(),
                        tracked_bytes,
                    },
                    &mut output_reservation,
                    &mut index_reservation,
                    seed_cache,
                ) {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "call_bindings");
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    exhausted = true;
                    break 'rows;
                }
            }
            if row_exhausted {
                exhausted = true;
                break;
            }
        }

        if let Some(instrumentation) = instrumentation {
            let index_bytes = indexes.capacity().saturating_mul(
                std::mem::size_of::<PipelineKey>().saturating_add(std::mem::size_of::<usize>()),
            );
            instrumentation.temporary_capacity_bytes_lower_bound =
                u64::try_from(index_bytes).unwrap_or(u64::MAX);
        }

        (
            output,
            output_reservation,
            exhausted,
            exhausted || truncated,
        )
    };
    if let Some(receipts) = receipts {
        // Definition lookup is only the first part of binding construction.
        // Dispatch/formal-layout reads in the row loop belong to the same
        // request union, never to the shared setup partition.
        let (result, bindings) =
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                analyzer, execute,
            );
        if let Some((setup, requests)) = receipts.take() {
            let (_, union) =
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                    analyzer,
                    || {
                        requests.replay(analyzer);
                        bindings.replay(analyzer);
                    },
                );
            *receipts = Some((setup, union));
        }
        result
    } else {
        execute()
    }
}

/// The file a row carries for the `FileOf` step, if its kind has one.
///
/// This is a function, not one match arm per row kind inside
/// `apply_pipeline_step_general`: a debug build gives every arm its own stack
/// slots, and the arms together cost that frame about 60 KB (#11691).
fn file_of_pipeline_value(value: &PipelineValue) -> Option<&ProjectFile> {
    match value {
        PipelineValue::Semantic(SemanticPipelineValue::ProcedureReference(reference)) => {
            Some(&reference.file)
        }
        PipelineValue::Semantic(SemanticPipelineValue::ProgramPointReference(reference)) => {
            Some(&reference.procedure.file)
        }
        PipelineValue::Semantic(SemanticPipelineValue::ControlEdgeReference(reference)) => {
            Some(&reference.procedure.file)
        }
        PipelineValue::FailureHandlerState(value) => Some(&value.file),
        PipelineValue::BranchRelation(value) => Some(&value.file),
        PipelineValue::Directive(value) => Some(&value.file),
        PipelineValue::CppExpression(value) => Some(&value.file),
        PipelineValue::LoopRelation(value) => Some(&value.file),
        PipelineValue::StatementReachability(value) => Some(&value.file),
        PipelineValue::PendingCleanupFlow(value) => Some(&value.file),
        // Only a proven endpoint is a positive file. A terminal row (no
        // endpoint) is either a conclusive exclusion or an incomplete read;
        // its incompleteness is already reported by the keyed-read step, and
        // projecting it would turn a non-input into a positive file match.
        PipelineValue::RuntimeKeyedReadValue(value) => value.endpoint.as_ref().map(|_| &value.file),
        PipelineValue::StructuralMatch(seed) => Some(&seed.file),
        PipelineValue::Declaration(declaration) => Some(declaration.unit.source()),
        PipelineValue::AbsentMemberFinding(finding) => Some(finding.file()),
        PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)) => {
            Some(procedure.file())
        }
        PipelineValue::Semantic(SemanticPipelineValue::ProgramPoint(point)) => Some(point.file()),
        PipelineValue::Semantic(SemanticPipelineValue::ControlEdge(edge)) => Some(edge.file()),
        PipelineValue::Semantic(SemanticPipelineValue::TypestateFinding(finding)) => {
            Some(finding.file())
        }
        PipelineValue::Semantic(SemanticPipelineValue::TypestateWitness(witness)) => {
            Some(witness.file())
        }
        PipelineValue::Semantic(SemanticPipelineValue::FlowEndpoint(endpoint)) => {
            Some(endpoint.file())
        }
        PipelineValue::Semantic(SemanticPipelineValue::FlowWitness(witness)) => {
            Some(witness.file())
        }
        PipelineValue::Semantic(SemanticPipelineValue::AbsentMemberWitness(witness)) => {
            Some(witness.file())
        }
        PipelineValue::Semantic(SemanticPipelineValue::TaintFinding(finding)) => {
            Some(finding.file())
        }
        PipelineValue::ReferenceSite(site) => Some(&site.file),
        PipelineValue::CallSite(site) => Some(&site.0.file),
        PipelineValue::ExpressionSite(site) => Some(&site.call_site.0.file),
        PipelineValue::ReceiverAnalysis(value) | PipelineValue::MemberTargetAnalysis(value) => {
            Some(&value.report.site.file)
        }
        PipelineValue::DispatchOutcome(value) => Some(value.file()),
        PipelineValue::DispatchTarget(value) => Some(value.file()),
        PipelineValue::MemberFamily(value) => Some(value.file()),
        PipelineValue::MemberFamilyEdge(value) => Some(value.file()),
        PipelineValue::PythonHierarchyFact(value) => Some(value.file()),
        PipelineValue::ReceiverOutcome(value) => Some(&value.report.site.file),
        PipelineValue::CallableApplicability(value) => Some(&value.occurrence.file),
        PipelineValue::OverloadSelection(value) => Some(&value.occurrence.file),
        PipelineValue::CallableSignature(value) => Some(value.file()),
        PipelineValue::LiteralOccurrence(value) => Some(&value.file),
        PipelineValue::CallableMetrics(value) => Some(value.file()),
        PipelineValue::SignatureParameter(value) => Some(value.file()),
        PipelineValue::DecoratedParameter(value) => Some(&value.file),
        PipelineValue::CallShape(value) => Some(&value.report.outcome.file),
        PipelineValue::CallArgumentGroup(value) => Some(&value.shape.report.outcome.file),
        PipelineValue::CallArgument(value) => Some(&value.shape.report.outcome.file),
        PipelineValue::CallBinding(value) => Some(value.file()),
        PipelineValue::CallEffect(value) => Some(value.file()),
        PipelineValue::ProcedureEffect(value) => Some(value.file()),
        PipelineValue::ReceiverEvidence(value) => Some(&value.receiver.report.site.file),
        PipelineValue::PointsToCandidate(value) => Some(&value.file),
        PipelineValue::FieldWriteValue(value) => Some(&value.seed.file),
        PipelineValue::FieldWrite(value) => Some(&value.file),
        PipelineValue::FieldRead(value) => Some(&value.file),
        PipelineValue::Occurrence(value) => Some(value.file()),
        PipelineValue::LexicalScope(value) => Some(value.file()),
        PipelineValue::Binding(value) => Some(value.file()),
        PipelineValue::GenerationSite(value) => Some(value.file()),
        PipelineValue::Export(value) => Some(value.file()),
        PipelineValue::DeclarationState(value) => Some(value.file()),
        PipelineValue::QualifiedPath(value) => Some(&value.file),
        PipelineValue::PathSegment(value) => Some(&value.file),
        _ => None,
    }
}

fn close_external_callee_window(
    memo: &mut crate::analyzer::usages::call_relations::CallBindingCache,
    step: &QueryStep,
    file: Option<&ProjectFile>,
) {
    match step {
        QueryStep::ExactExternalCallee(Some(_)) => memo.release_targeted_external_session(),
        QueryStep::ExactExternalCallee(None) => {}
        _ => unreachable!("only external callee selectors open this window"),
    }
    // Both forms can open the file's scalar session: the untargeted form
    // always, and the targeted form when a repeated call span falls back
    // after its prefetched entry was consumed.
    if let Some(file) = file {
        memo.release_untargeted_external_session(file);
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_pipeline_step_general<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    workspace: Option<&'a WorkspaceAnalyzer>,
    access_mode: StructuralAccessMode,
    step: &QueryStep,
    site_filter: bool,
    python_receiver_demand: PythonReceiverDemand,
    call_binding_filter: Option<&ResolvedCallFilter>,
    diagnostic_relevance_predicates: &[QueryRowPredicate],
    rows: Vec<PipelineRow>,
    input_reservation: &mut MemoryReservation,
    import_graph: Option<DirectImportAccess<'_>>,
    indexed_declarations: Option<&mut IndexedDeclarations>,
    reference_cache: &mut ReferenceTraversalCache,
    call_cache: &mut CallTraversalCache,
    occurrence_cache: &mut OccurrenceTraversalCache,
    environment_cache: &mut EnvironmentTraversalCache,
    script_modules: &HashMap<ProjectFile, &'static str>,
    materialization_cache: &mut materialization::MaterializationTraversalCache,
    edge_cache: &mut EdgeTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    control_relation_cache: &mut ControlRelationTraversalCache,
    branch_relation_cache: &mut BranchRelationTraversalCache,
    cpp_expression_cache: &mut HashMap<
        ProjectFile,
        Arc<brokk_bifrost_core::analyzer::cpp_facts::CppExpressionSourceFacts>,
    >,
    cpp_class_fact_cache: &mut HashMap<
        ProjectFile,
        Arc<brokk_bifrost_core::analyzer::cpp_facts::CppClassFactRows>,
    >,
    cpp_class_declaration_cache: &mut HashMap<
        ProjectFile,
        Arc<Vec<brokk_bifrost_core::analyzer::cpp_facts::CppDeclarationSourceFact>>,
    >,
    rust_marker_impls_cache: &mut rust_marker_impls::RustMarkerImplsCache,
    callable_metrics_cache: &mut HashMap<
        ProjectFile,
        Option<
            Vec<(
                CodeUnit,
                brokk_bifrost_core::analyzer::cognitive_complexity::CallableMetrics,
            )>,
        >,
    >,
    failure_handler_state_cache: &mut FailureHandlerStateCache,
    topology_cache: &mut TopologyTraversalCache,
    rewrite_path_cache: &mut RewritePathTraversalCache,
    path_cache: &mut PathTraversalCache,
    receiver_facts: &mut HashMap<ProjectFile, Arc<FileFacts>>,
    receiver_service_slot: &mut Option<ReceiverQueryService<'a>>,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    budget: &mut CodeQueryExecutionBudget,
    seed_scan_ledger: &mut SeedScanLedger,
    input_incomplete: bool,
    compute_depth_bound_status: bool,
    depth_bound_status: &mut Option<DepthBoundStatus>,
    depth_answers: &mut Vec<units::BoundedCallAnswer>,
    access_failure: &mut Option<String>,
    reuse: &mut ReuseVerdict,
    limits: CodeQueryExecutionLimits,
    max_step_outputs: PipelineOutputLimit,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    cache_profile: &mut Option<QueryCacheProfile>,
    instrumentation: Option<&mut QueryStepInstrumentation>,
    sink_sites: Option<&super::reached_sinks::ReachedSinkSites>,
    reaches_demand: Option<ReachesStepDemand<'_>>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    mut producer_unknown: Option<&mut bool>,
) -> (Vec<PipelineRow>, MemoryReservation, bool, bool) {
    let mut guarded_path_sink = guarded_paths::DiagnosticSink::default();
    if let QueryStep::ValueTransfers {
        direction, port, ..
    } = step
    {
        guarded_paths::value_transfers::diagnose_unimplemented_combination(
            *direction,
            *port,
            diagnostics,
            &mut guarded_path_sink,
        );
    }
    let max_pipeline_rows = limits.max_pipeline_rows;
    let mut python_fact_diagnostics = PythonFactDiagnostics::new(diagnostics);
    let mut resolved_value_failed_languages = BTreeSet::new();
    let has_input_rows = !rows.is_empty();
    let dynamic_import_seed_files = (step == &QueryStep::ImportsOf).then(|| {
        let mut files = rows
            .iter()
            .filter_map(|row| match &row.value {
                PipelineValue::File(file) => Some(file.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        files.sort();
        files.dedup();
        files
    });
    // Only consecutive seeds from the same file retain syntax and declaration indexes.
    let mut directive_syntax_cache = None;
    let mut directive_declaration_indexes = directives::DirectiveDeclarationIndexes::default();
    let mut output = Vec::new();
    let mut output_reservation = MemoryReservation::new(memory_budget.clone());
    let mut index_reservation = MemoryReservation::new(memory_budget.clone());
    let mut python_import_site_cache = super::python_imports::PythonImportSiteCache::default();
    let mut python_commented_out_code_cache =
        super::python_commented_out_code::PythonCommentedOutCodeCache::default();
    let mut python_import_cycle_cache =
        super::python_import_cycles::PythonImportCycleCache::default();
    let mut configuration_absence_memo = configuration_absence::AbsenceStepMemo::default();
    let mut python_format_syntax_cache =
        super::python_format_issues::PythonFormatSyntaxCache::default();
    let mut indexes: HashMap<PipelineKey, usize> = HashMap::default();
    let mut unsupported_languages = BTreeSet::new();
    let mut semantic_omissions: BTreeMap<(Language, &'static str), usize> = BTreeMap::new();
    let mut receiver_diagnostics = ReceiverDiagnostics::new();
    // One per step execution, so every input row shares the member-form memo,
    // the charged files and the parsed syntax (#10229).
    let mut member_step = MemberFormStep::new(step);
    let mut procedure_reference_inventory = HashMap::default();
    let mut enclosing_declarations: HashMap<ProjectFile, EnclosingDeclarationIndex> =
        HashMap::default();
    // Every actual bound to one callee formal shares its answer; this step
    // carries one annotation type, so the callee declaration and formal key it.
    let mut formal_annotations: HashMap<
        (ProjectFile, usize, usize),
        decorator_binding::FormalAnnotationMatch,
    > = HashMap::default();
    let mut exhausted = false;
    let mut receiver_truncated = false;
    let mut scratch_refused = false;
    // Keep every witnessed undecided row, independently of selected rows in
    // the same file. The carrier bounds distinct sites and records overflow.
    let mut filter_undecided: BTreeMap<ProjectFile, UndecidedWitnessBuilder> = BTreeMap::new();
    let mut display_pool = GapDisplayPool::default();
    let mut witness_memory_loss = None;
    let receiver_service = if matches!(
        step,
        QueryStep::ReceiverTargets(_)
            | QueryStep::PointsTo(_)
            | QueryStep::MemberTargets(_)
            | QueryStep::ReceiverOutcome
            | QueryStep::ReceiverEvidence
    ) {
        if receiver_service_slot.is_none() {
            *receiver_service_slot = Some(workspace.map_or_else(
                || ReceiverQueryService::new(analyzer),
                ReceiverQueryService::from_workspace,
            ));
        }
        receiver_service_slot.as_ref()
    } else {
        None
    };
    if query_step_requires_semantic(step)
        && semantic.is_none()
        && !matches!(step, QueryStep::CallBindings)
    {
        if !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::SemanticWorkspaceRequired)
        {
            push_diagnostic_with(diagnostics, || {
                CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    call_relation_facts: None,
                    undecided_call_sites: Default::default(),
                    uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::SemanticWorkspaceRequired,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "workspace",
                    message: brokk_bifrost_core::bounded_prose!(
                        "{} requires WorkspaceAnalyzer-backed semantic services",
                        step.label()
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                })
            });
        }
        return (Vec::new(), output_reservation, true, false);
    }
    // A loaded policy leaves a locator unresolved only where its plan selects
    // no analyzed file (#8854). With no input row there is nothing for the
    // identity to filter, so only a step that has rows needs the identity.
    if let QueryStep::ResolvedCall(filter) = step
        && has_input_rows
        && !filter.identities_are_resolved()
    {
        push_diagnostic_with(diagnostics, || {
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                undecided_call_sites: Default::default(),
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                    brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                ),
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::InvalidPlan,
                impact: CodeQueryDiagnosticImpact::Invalid,
                branch: Vec::new(),
                language: "workspace",
                message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "resolved_call contains a qualified locator or receiver family that was not resolved at a loaded-policy boundary",
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            })
        });
        return (Vec::new(), output_reservation, true, false);
    }
    if let QueryStep::ResolvedValue(filter) = step
        && ((has_input_rows && filter.resolves_to.effective_identity().is_none())
            || filter.proof != ResolvedCallProof::Exact)
    {
        push_diagnostic_with(diagnostics, || {
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                undecided_call_sites: Default::default(),
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                    brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                ),
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::InvalidPlan,
                impact: CodeQueryDiagnosticImpact::Invalid,
                branch: Vec::new(),
                language: "workspace",
                message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "resolved_value requires a loaded-policy identity and exact proof",
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            })
        });
        return (Vec::new(), output_reservation, true, false);
    }
    let window_result_contract_artifacts = matches!(
        step,
        QueryStep::ResultContractCalls
            | QueryStep::CallResultContracts
            | QueryStep::CallResultObligations
            | QueryStep::ResultContractUses
            | QueryStep::ResultContractOperationUses
            | QueryStep::ResultContractFailureUses(_)
    ) && semantic
        .as_ref()
        .is_some_and(SemanticQueryContext::can_start_artifact_windows);
    let window_call_effect_artifacts = matches!(step, QueryStep::CallEffects)
        && semantic
            .as_ref()
            .is_some_and(SemanticQueryContext::can_start_artifact_windows);
    let window_lock_artifacts = matches!(step, QueryStep::LocksHeldAt)
        && semantic
            .as_ref()
            .is_some_and(SemanticQueryContext::can_start_artifact_windows);
    let window_result_subject_artifacts = matches!(step, QueryStep::ResultSubjectUses)
        && semantic
            .as_ref()
            .is_some_and(SemanticQueryContext::can_start_artifact_windows);
    let window_decorated_parameter_artifacts = matches!(step, QueryStep::DecoratorBindings(_))
        && semantic
            .as_ref()
            .is_some_and(SemanticQueryContext::can_start_artifact_windows);
    let window_procedure_producer =
        matches!(step, QueryStep::ProcedureOf | QueryStep::ProgramPointOf)
            && semantic
                .as_ref()
                .is_some_and(SemanticQueryContext::can_start_artifact_windows);
    let window_procedure_artifacts = window_procedure_producer
        || (!matches!(
            step,
            QueryStep::FileOf
                | QueryStep::Project(_)
                | QueryStep::Filter(_)
                | QueryStep::ValueFlow(_)
                | QueryStep::Taint(_)
                | QueryStep::Typestate(_)
                | QueryStep::StateEventsOf(_)
                | QueryStep::FlowRelationsOf(_)
                | QueryStep::GuardsOf
        ) && rows.iter().any(|row| {
            matches!(
                row.value,
                PipelineValue::Semantic(
                    SemanticPipelineValue::ProcedureReference(_)
                        | SemanticPipelineValue::ProgramPointReference(_)
                        | SemanticPipelineValue::ControlEdgeReference(_)
                )
            )
        }) && semantic
            .as_ref()
            .is_some_and(SemanticQueryContext::can_start_artifact_windows));
    let requested_step_outputs = max_step_outputs;
    // Grouping may visit a later input before an earlier one in another file.
    // Apply the authored output cap after restoring the original row order.
    let max_step_outputs = if window_procedure_artifacts {
        PipelineOutputLimit::Budget(max_pipeline_rows)
    } else {
        max_step_outputs
    };
    let window_semantic_artifacts = window_procedure_artifacts
        || window_call_effect_artifacts
        || window_lock_artifacts
        || window_result_contract_artifacts
        || window_result_subject_artifacts
        || window_decorated_parameter_artifacts;
    let mut rows = rows;
    // Conservative: the Arc backing may also be charged by the live input
    // row; after release this charge keeps it covered.
    let mut order_reservation = MemoryReservation::new(memory_budget.clone());
    let mut input_order = window_procedure_artifacts.then(HashMap::default);
    if let Some(order) = &mut input_order {
        // Every possible key comes from an input row. Reserving all row keys
        // also covers duplicates without constructing a temporary key index.
        let key_bytes = rows.iter().fold(0_usize, |bytes, row| {
            bytes.saturating_add(
                memory_accounting::pipeline_key_bytes(&row.value.key())
                    .saturating_sub(std::mem::size_of::<(PipelineKey, usize)>() + 16),
            )
        });
        #[cfg(test)]
        let _pressure = e1a_pressure("pipeline_input_order", memory_budget);
        if let Err(exceeded) = reserve_final_map(
            order,
            seed_cache,
            &mut order_reservation,
            rows.len(),
            key_bytes,
        ) {
            push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_input_order");
            // dual-write: reuse
            analyzer.mark_execution_dependent();
            reuse.join_in(EXECUTION_DEPENDENT);
            return (Vec::new(), output_reservation, true, true);
        }
        for (index, row) in rows.iter().enumerate() {
            order.insert(row.value.key(), index);
        }
    }
    let mut output_order: HashMap<PipelineKey, (usize, usize)> = HashMap::default();
    struct UndecidedPredicateSites {
        details: BTreeSet<String>,
        sites: BTreeSet<String>,
        incompleteness: Incompleteness,
        ambiguity_sites: BTreeSet<CodeQueryAmbiguitySite>,
    }
    impl Default for UndecidedPredicateSites {
        fn default() -> Self {
            Self {
                details: BTreeSet::new(),
                sites: BTreeSet::new(),
                incompleteness: Incompleteness::Content,
                ambiguity_sites: BTreeSet::new(),
            }
        }
    }
    let mut undecided_reservation = MemoryReservation::new(memory_budget.clone());
    let mut undecided_predicate_sites: BTreeMap<_, UndecidedPredicateSites> = BTreeMap::new();
    let mut occurrence_target_groups = OccurrenceTargetGroups::new();
    let window_result_contract_candidates = matches!(step, QueryStep::ResultContractCalls);
    let window_native_cpp_dispatch = matches!(step, QueryStep::CallResultObligations);
    let sort_result_contract_rows = window_result_contract_candidates
        || window_result_contract_artifacts
        || window_native_cpp_dispatch;
    let sort_artifact_rows = window_procedure_artifacts
        || window_call_effect_artifacts
        || window_lock_artifacts
        || sort_result_contract_rows
        || window_result_subject_artifacts
        || window_decorated_parameter_artifacts;
    let release_effect_file_windows = window_procedure_artifacts
        || window_call_effect_artifacts
        || window_lock_artifacts
        || sort_result_contract_rows
        || window_result_subject_artifacts;
    if sort_artifact_rows {
        let mut sort_scratch = MemoryReservation::new(memory_budget.clone());
        if let Err(exceeded) = reserve_query_bytes(
            seed_cache,
            &mut sort_scratch,
            stable_sort_scratch_bytes(rows.len()),
        ) {
            push_memory_budget_diagnostic(diagnostics, exceeded, "artifact_window_sort");
            // dual-write: reuse
            analyzer.mark_execution_dependent();
            reuse.join_in(EXECUTION_DEPENDENT);
            return (Vec::new(), output_reservation, true, true);
        }
        stable_sort_with_reserved_scratch(&mut rows, &sort_scratch, |left, right| {
            semantic_artifact_window_file(&left.value, step)
                .cmp(&semantic_artifact_window_file(&right.value, step))
        });
    }
    let mut artifact_window_file: Option<ProjectFile> = None;
    let mut artifact_window_has_policy_row = false;
    let mut result_contract_file_prepared = false;
    let mut native_cpp_file_prepared = false;
    let mut instrumentation = instrumentation;

    let mut indexed_declarations = indexed_declarations;
    let mut call_depth_probe = CallDepthProbeInput::for_consumer(compute_depth_bound_status);
    call_depth_probe.collect_filtered_uncertainty = producer_unknown.is_some();
    // Dropped upstream seeds can hide a shorter path or a frontier target's
    // bounded membership, even when this traversal itself finishes.
    call_depth_probe.undecided = input_incomplete;
    let selected_python_callees = if matches!(
        step,
        QueryStep::CallShape | QueryStep::ExactExternalCallee(_)
    ) {
        call_cache
            .bindings
            .read_mut(&memo_attribution(analyzer), |memo| {
                call_shape::prefetch_python_callees(
                    analyzer,
                    &rows,
                    // No more rows than the step can still emit.
                    max_step_outputs
                        .maximum()
                        .min(max_pipeline_rows.saturating_sub(budget.pipeline_rows)),
                    memo,
                    cancellation,
                )
            })
    } else {
        HashMap::default()
    };
    let mut exact_external_targets = HashMap::default();
    let mut prefetched_external_sites = HashSet::default();
    let mut external_window_file = None;
    // Definition batches per file for this step's builtin rows (#14591).
    let mut builtin_definitions = matches!(step, QueryStep::PythonBuiltinIdentity).then(|| {
        python_rule_facts::PythonBuiltinDefinitions::for_rows(
            rows.iter().filter_map(|row| match &row.value {
                PipelineValue::Occurrence(value) => Some(&*value.row),
                _ => None,
            }),
            max_step_outputs
                .maximum()
                .min(max_pipeline_rows.saturating_sub(budget.pipeline_rows)),
            cancellation,
        )
    });
    let op_bytes = memory_accounting::query_step_heap_bytes(step);
    #[cfg(any(test, feature = "test-support"))]
    if matches!(step, QueryStep::CallShape) {
        let probe = call_cache
            .binding_candidate_probe
            .as_ref()
            .map(|probe| probe.target_lookup_counter());
        call_cache
            .bindings
            .read_mut(&memo_attribution(analyzer), |memo| {
                memo.set_target_lookup_probe_for_test(probe);
            });
    }
    use crate::analyzer::usages::call_relations::CallTargetScalarSession;
    let isolated_rust_refinement = call_cache.call_binding_receipts.is_none();
    let mut call_shape_scalar_session =
        matches!(step, QueryStep::CallShape).then(|| CallTargetScalarSession::new(analyzer));
    let mut call_shape_session_file = None;
    let mut target_name = None;
    let mut deferred_defaults = DeferredDeclaredDefaults::new();
    let mut deferral_disabled = false;
    // Evaluate site predicates in one admitted file window at a time, then
    // consume their decisions in original input order (including output caps).
    let filter_sources = std::cell::RefCell::new(scalar_projection::ScalarSourceCache::new(
        memory_budget.clone(),
    ));
    let mut filter_decisions = if let QueryStep::Filter(predicates) = step {
        if site_filter {
            let mut values_reservation = MemoryReservation::new(memory_budget.clone());
            let field_capacity = predicates.len().saturating_mul(2);
            if let Err(error) = reserve_query_bytes(
                seed_cache,
                &mut values_reservation,
                field_capacity.saturating_mul(std::mem::size_of::<&str>()),
            ) {
                push_memory_budget_diagnostic(diagnostics, error, "pipeline_step");
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), output_reservation, true, false);
            }
            let mut fields = Vec::<&str>::with_capacity(field_capacity);
            for predicate in predicates {
                for field in
                    std::iter::once(predicate.field.as_str()).chain(match &predicate.operand {
                        QueryRowPredicateOperand::Field(field) => Some(field.as_str()),
                        _ => None,
                    })
                {
                    if fields.contains(&field) {
                        continue;
                    }
                    let mut is_site = false;
                    for row in &rows {
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return (Vec::new(), output_reservation, true, false);
                        }
                        if predicate_site_leaf(row, field).is_some() {
                            is_site = true;
                            break;
                        }
                    }
                    if is_site {
                        fields.push(field);
                    }
                }
            }
            #[cfg(test)]
            SITE_FILTER_COLUMNS.with(|count| count.set(fields.len()));
            let count = rows.len().saturating_mul(fields.len());
            let bytes = count.saturating_mul(
                std::mem::size_of::<Option<PredicateSiteValue>>()
                    + std::mem::size_of::<(Option<&ProjectFile>, usize, usize)>(),
            );
            if let Err(error) = reserve_query_bytes(seed_cache, &mut values_reservation, bytes) {
                push_memory_budget_diagnostic(diagnostics, error, "pipeline_step");
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), output_reservation, true, false);
            }
            let mut values = Vec::with_capacity(count);
            values.resize_with(count, || None);
            let mut demands = Vec::with_capacity(count);
            for (index, row) in rows.iter().enumerate() {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return (Vec::new(), output_reservation, true, false);
                }
                for (field_index, field) in fields.iter().enumerate() {
                    if let Some(leaf) = predicate_site_leaf(row, field) {
                        demands.push((terminal_source_file(&leaf.value), index, field_index));
                    }
                }
            }
            let order = match scalar_projection::group_site_items(
                &demands,
                |demand| demand.0,
                memory_budget.clone(),
                seed_cache,
                cancellation,
            ) {
                Ok(order) => order,
                Err(scalar_projection::SiteReadError::Cancelled) => {
                    return (Vec::new(), output_reservation, true, false);
                }
                Err(scalar_projection::SiteReadError::Halted) => {
                    unreachable!("grouping does not acquire facts")
                }
                Err(scalar_projection::SiteReadError::Memory(error)) => {
                    push_memory_budget_diagnostic(diagnostics, error, "pipeline_step");
                    // dual-write: reuse
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    return (Vec::new(), output_reservation, true, false);
                }
            };
            let mut cache = scalar_projection::SiteValueCache::new(memory_budget.clone());
            for &position in &order.indices {
                let (_, index, field_index) = demands[position];
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return (Vec::new(), output_reservation, true, false);
                }
                let mut access = PredicateSiteAccess {
                    cache: &mut cache,
                    seed_cache,
                    cancellation,
                    acquisition: Some(scalar_projection::SiteAcquisition {
                        budget,
                        scan_ledger: Some(seed_scan_ledger),
                        limits,
                        diagnostics,
                        cache_profile,
                    }),
                };
                let value = match predicate_site_value(
                    analyzer,
                    &rows[index],
                    fields[field_index],
                    &mut access,
                    &mut values_reservation,
                ) {
                    Ok(value) => value,
                    Err(scalar_projection::SiteReadError::Cancelled) => {
                        return (Vec::new(), output_reservation, true, false);
                    }
                    Err(scalar_projection::SiteReadError::Halted) => {
                        // dual-write: reuse
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        return (Vec::new(), output_reservation, true, false);
                    }
                    Err(scalar_projection::SiteReadError::Memory(error)) => {
                        push_memory_budget_diagnostic(diagnostics, error, "pipeline_step");
                        // dual-write: reuse
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        return (Vec::new(), output_reservation, true, false);
                    }
                };
                values[index * fields.len() + field_index] = value;
            }
            drop(cache);
            drop(order);
            drop(demands);
            let mut reservation = MemoryReservation::new(memory_budget.clone());
            let bytes = rows
                .len()
                .saturating_mul(std::mem::size_of::<Option<Result<RowPredicateMatch, String>>>());
            #[cfg(test)]
            let decision_pressure = e1a_pressure("pipeline_filter_decisions", memory_budget);
            if let Err(error) = reserve_query_bytes(seed_cache, &mut reservation, bytes) {
                push_memory_budget_diagnostic(diagnostics, error, "pipeline_filter_decisions");
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), output_reservation, true, true);
            }
            #[cfg(test)]
            drop(decision_pressure);
            let mut decisions = Vec::with_capacity(rows.len());
            assert!(decisions.capacity() <= rows.len());
            for (index, row) in rows.iter().enumerate() {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return (Vec::new(), output_reservation, true, false);
                }
                let prepared = PreparedPredicateSites {
                    fields: &fields,
                    values: &values[index * fields.len()..(index + 1) * fields.len()],
                };
                let decision = row_predicates_match_with_sites(
                    analyzer,
                    row,
                    predicates,
                    Some(&prepared),
                    Some(&filter_sources),
                );
                let bytes = match &decision {
                    Ok(RowPredicateMatch::Undecided(reasons)) => reasons
                        .capacity()
                        .saturating_mul(std::mem::size_of::<RowPredicateReason>())
                        .saturating_add(reasons.iter().fold(0_usize, |bytes, reason| {
                            bytes
                                .saturating_add(reason.field.capacity())
                                .saturating_add(reason.sentinel.capacity())
                                .saturating_add(reason.detail.capacity())
                        })),
                    Err(message) => message.capacity(),
                    _ => 0,
                };
                filter_sources.borrow_mut().clear();
                if let Err(error) = reserve_query_bytes(seed_cache, &mut reservation, bytes) {
                    push_memory_budget_diagnostic(diagnostics, error, "pipeline_filter_decisions");
                    // dual-write: reuse
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    return (Vec::new(), output_reservation, true, true);
                }
                decisions.push(Some(decision));
            }
            drop(values);
            drop(values_reservation);
            Some((decisions.into_iter(), reservation))
        } else {
            None
        }
    } else {
        None
    };
    // Prepare each report once in file order, then apply the memo in input order.
    let mut sibling_decisions: HashMap<
        *const crate::analyzer::usages::call_binding::CallBindingReport,
        (SiblingArgumentDecision, bool),
    > = HashMap::default();
    let mut sibling_decision_reservation = MemoryReservation::new(memory_budget.clone());
    if let QueryStep::SiblingArgument {
        selector,
        predicates,
    } = step
    {
        let order = match scalar_projection::group_site_items(
            &rows,
            |row| match &row.value {
                PipelineValue::CallBinding(value) => Some(value.file()),
                _ => None,
            },
            memory_budget.clone(),
            seed_cache,
            cancellation,
        ) {
            Ok(order) => order,
            Err(scalar_projection::SiteReadError::Memory(error)) => {
                push_memory_budget_diagnostic(diagnostics, error, "sibling_argument");
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), output_reservation, true, false);
            }
            Err(
                scalar_projection::SiteReadError::Cancelled
                | scalar_projection::SiteReadError::Halted,
            ) => {
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), output_reservation, true, false);
            }
        };
        let mut sibling_site_cache = scalar_projection::SiteValueCache::new(memory_budget.clone());
        for &index in &order.indices {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return (Vec::new(), output_reservation, true, false);
            }
            let row = &rows[index];
            let PipelineValue::CallBinding(value) = &row.value else {
                continue;
            };
            let key = Arc::as_ptr(&value.site.report);
            if sibling_decisions.contains_key(&key) {
                continue;
            }
            // Charge each distinct report's full uniqueness and actual
            // lookup scans exactly once, before carrying out the work.
            let work = value
                .site
                .report
                .rows
                .len()
                .saturating_add(value.site.shape.report.arguments.len());
            let projected = local_value::project_work(*budget, work, 0);
            if !local_value::work_fits(&projected, limits) {
                push_budget_diagnostic(
                    diagnostics,
                    &projected,
                    limits,
                    Some(budget),
                    "sibling_argument",
                );
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), output_reservation, true, false);
            }
            if let Err(error) = reserve_query_bytes(
                seed_cache,
                &mut sibling_decision_reservation,
                2 * std::mem::size_of::<(
                    *const crate::analyzer::usages::call_binding::CallBindingReport,
                    (SiblingArgumentDecision, bool),
                )>(),
            ) {
                push_memory_budget_diagnostic(diagnostics, error, "sibling_argument");
                // dual-write: reuse
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                return (Vec::new(), output_reservation, true, false);
            }
            budget.fact_nodes = projected.fact_nodes;
            let mut reservation = MemoryReservation::new(memory_budget.clone());
            let mut access = PredicateSiteAccess {
                cache: &mut sibling_site_cache,
                seed_cache,
                cancellation,
                acquisition: Some(scalar_projection::SiteAcquisition {
                    budget,
                    scan_ledger: Some(seed_scan_ledger),
                    limits,
                    diagnostics,
                    cache_profile,
                }),
            };
            let result = sibling_argument_decision(
                analyzer,
                row,
                value,
                selector,
                predicates,
                &mut access,
                &mut reservation,
            );
            if let Ok(ref decision) = result {
                if let SiblingArgumentDecision::ReadUnknown(reason) = decision {
                    let bytes = memory_accounting::row_field_unknown_reason_bytes(reason)
                        .saturating_add(2 * std::mem::size_of::<usize>());
                    if let Err(error) =
                        reserve_query_bytes(seed_cache, &mut sibling_decision_reservation, bytes)
                    {
                        push_memory_budget_diagnostic(diagnostics, error, "sibling_argument");
                        // dual-write: reuse
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        return (Vec::new(), output_reservation, true, false);
                    }
                }
                sibling_decisions.insert(key, (decision.clone(), false));
            }
            match result {
                Ok(_) => {}
                Err(scalar_projection::SiteReadError::Memory(error)) => {
                    push_memory_budget_diagnostic(diagnostics, error, "sibling_argument");
                    // dual-write: reuse
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    return (Vec::new(), output_reservation, true, false);
                }
                Err(
                    scalar_projection::SiteReadError::Cancelled
                    | scalar_projection::SiteReadError::Halted,
                ) => {
                    // dual-write: reuse
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    return (Vec::new(), output_reservation, true, false);
                }
            }
        }
    }
    let mut family_demand = None;
    let mut rows = rows.into_iter();
    // The strongest absent-member tier is known only after equal findings
    // from every procedure root have merged below.
    let merge_absent_member_findings_before_filter = matches!(step, QueryStep::AbsentMember(_));
    let resolved_value_scope =
        matches!(step, QueryStep::ResolvedValue(_)).then(|| AnalyzerQueryScope::new(analyzer));
    let mut resolved_value_context = resolved_value_scope
        .as_ref()
        .map(|scope| resolved_value::ValueIdentityStepContext::new(analyzer, scope.token()));
    'rows: while let Some(mut row) = rows.next() {
        if !merge_absent_member_findings_before_filter
            && !max_step_outputs.allows_next(output.len(), reuse, &mut exhausted)
        {
            call_depth_probe.undecided = true;
            break;
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            flush_occurrence_target_sites(
                &mut occurrence_target_groups,
                analyzer,
                diagnostics,
                reuse,
            );
            if window_semantic_artifacts {
                semantic
                    .as_mut()
                    .expect("windowed semantic context exists")
                    .release_artifact_window();
                flow_state_cache.release_file_window();
                control_relation_cache.release_file_window();
            }
            if release_effect_file_windows {
                call_cache
                    .effects
                    .read_mut(&memo_attribution(analyzer), |effects| {
                        effects.release_file_window()
                    });
            }
            if let Some(semantic) = semantic.as_mut() {
                semantic.release_definition_operations();
            }
            if matches!(step, QueryStep::ExactExternalCallee(_)) {
                call_cache
                    .bindings
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        close_external_callee_window(memo, step, external_window_file.as_ref())
                    });
            }
            reuse.join_in(member_step.reuse);
            reuse.join_in(python_import_site_cache.reuse);
            return (output, output_reservation, true, receiver_truncated);
        }
        if matches!(step, QueryStep::ExactExternalCallee(_))
            && let PipelineValue::CallShape(value) = &row.value
        {
            let outcome = &value.report.outcome;
            let file = &outcome.file;
            if external_window_file
                .as_ref()
                .is_some_and(|previous| previous != file)
            {
                call_cache
                    .bindings
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        close_external_callee_window(memo, step, external_window_file.as_ref())
                    });
                prefetched_external_sites.clear();
                external_window_file = None;
            }
            if file.language() == Language::Rust && external_window_file.is_none() {
                external_window_file = Some(file.clone());
            }
            if matches!(step, QueryStep::ExactExternalCallee(Some(_)))
                && file.language() == Language::Rust
                && !prefetched_external_sites.contains(&(file.clone(), outcome.range))
            {
                let count =
                    crate::analyzer::usages::call_relations::MAX_CPP_DISPATCH_PREFETCH_SITES;
                let mut spans = vec![outcome.range];
                for next in rows.as_slice().iter().take(count.saturating_sub(1)) {
                    let PipelineValue::CallShape(next) = &next.value else {
                        break;
                    };
                    if next.report.outcome.file != *file {
                        break;
                    }
                    spans.push(next.report.outcome.range);
                }
                spans.sort();
                spans.dedup();
                prefetched_external_sites.extend(spans.iter().map(|span| (file.clone(), *span)));
                call_cache
                    .bindings
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        memo.prefetch_complete_external_dispatches(
                            analyzer,
                            file,
                            &spans,
                            cancellation,
                        )
                    });
            }
        }
        if let Some(session) = &mut call_shape_scalar_session {
            let file = code_row_file(&row.value);
            if call_shape_session_file.as_ref() != Some(file) {
                session.close_file_window();
                call_shape_session_file = Some(file.clone());
            }
        }
        // Only inspect rows that reached this step's limits and cancellation gate.
        if matches!(step, QueryStep::CallShape)
            && call_binding_filter.is_some()
            && call_cache.call_binding_receipts.is_none()
            && code_row_file(&row.value).language() == Language::Rust
        {
            let file = code_row_file(&row.value);
            let facts = match &row.value {
                PipelineValue::StructuralMatch(seed) => Arc::clone(&seed.facts),
                _ => match receiver::receiver_facts_for_pipeline_row(
                    analyzer,
                    &row.traces,
                    file,
                    receiver_facts,
                    budget,
                    limits,
                    cancellation,
                    diagnostics,
                    cache_profile,
                ) {
                    PipelineReceiverFacts::Available(facts, _) => facts,
                    PipelineReceiverFacts::Unavailable => {
                        release_input_row(row, input_reservation);
                        continue;
                    }
                    PipelineReceiverFacts::Halted => {
                        return (output, output_reservation, true, receiver_truncated);
                    }
                },
            };
            if let Some(outcome) = call_shape::facts_only_rust_outcome(&row, &facts) {
                let target = target_name.get_or_insert_with(|| {
                    call_binding_filter
                        .and_then(|filter| attested_callable_name(analyzer, &filter.resolves_to))
                });
                if method_call_proven_different(&outcome, target.as_ref()) {
                    release_input_row(row, input_reservation);
                    continue;
                }
            }
        }
        let mut opened_result_contract_file = false;
        if sort_artifact_rows {
            let file = semantic_artifact_window_file(&row.value, step)
                .expect("windowed steps accept only artifact-backed rows");
            if artifact_window_file.as_ref() != Some(file) {
                if artifact_window_file.is_some() {
                    if window_semantic_artifacts {
                        if artifact_window_has_policy_row {
                            semantic
                                .as_mut()
                                .expect("windowed semantic context exists")
                                .retain_artifact_window_dependencies();
                        }
                        semantic
                            .as_mut()
                            .expect("windowed semantic context exists")
                            .release_artifact_window();
                        flow_state_cache.release_file_window();
                        control_relation_cache.release_file_window();
                    }
                    if window_call_effect_artifacts
                        || window_result_contract_artifacts
                        || window_result_contract_candidates
                        || window_native_cpp_dispatch
                        || window_result_subject_artifacts
                    {
                        call_cache
                            .effects
                            .read_mut(&memo_attribution(analyzer), |effects| {
                                effects.release_file_window()
                            });
                    }
                }
                artifact_window_file = Some(file.clone());
                artifact_window_has_policy_row = false;
                result_contract_file_prepared = false;
                native_cpp_file_prepared = false;
                opened_result_contract_file = window_result_contract_candidates;
                if window_semantic_artifacts {
                    semantic
                        .as_mut()
                        .expect("windowed semantic context exists")
                        .start_artifact_window(file.clone());
                }
            }
        }
        if let Some(instrumentation) = instrumentation.as_deref_mut() {
            instrumentation.rows_visited = instrumentation.rows_visited.saturating_add(1);
        }
        if let QueryStep::Project(columns) = step {
            let prior = std::mem::take(&mut row.row_projection);
            row.row_projection = columns
                .iter()
                .map(|column| QueryRowProjectionColumn {
                    source: prior
                        .iter()
                        .find(|prior| prior.name == column.source)
                        .map_or_else(|| column.source.clone(), |prior| prior.source.clone()),
                    name: column.name.clone(),
                })
                .collect();
            if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                budget.pipeline_rows,
                max_pipeline_rows,
            )
            .try_allow(1)
            .is_err()
            {
                exhausted = true;
                break;
            }
            budget.pipeline_rows += 1;
            match retain_row_local_step(
                row,
                step,
                op_bytes,
                input_reservation,
                &mut output_reservation,
                memory_budget,
                seed_cache,
            ) {
                Ok(row) => output.push(row),
                Err(exceeded) => {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    exhausted = true;
                    break;
                }
            }
            continue;
        }
        if let QueryStep::Filter(predicates) = step {
            let withheld_rows_path = || {
                if matches!(row.value, PipelineValue::Pair(_))
                    || predicates
                        .iter()
                        .any(|predicate| predicate_reads_occurrence_target(&row, predicate))
                {
                    return None;
                }
                super::attributed_rows_path(code_row_file(&row.value))
            };
            let decision = match &mut filter_decisions {
                Some((decisions, _reservation)) => {
                    filter_sources.borrow_mut().clear();
                    decisions
                        .next()
                        .expect("one decision per row")
                        .expect("prepared decision")
                }
                None => row_predicates_match_with_sites(
                    analyzer,
                    &row,
                    predicates,
                    None,
                    Some(&filter_sources),
                ),
            };
            match decision {
                Ok(RowPredicateMatch::NoMatch) => {
                    release_input_row(row, input_reservation);
                    continue;
                }
                Ok(RowPredicateMatch::Match) => {}
                Ok(RowPredicateMatch::Undecided(reasons)) => {
                    // The admitted verdict filter can withhold an open pair.
                    // Capture its owner before the per-file diagnostic groups
                    // multiple rows and loses their identities.
                    if GapCapture::identical_body_owners_enabled() {
                        match &row.value {
                            PipelineValue::BranchRelation(value)
                                if value.row.relation == "identical_bodies"
                                    && value.row.verdict == "open" =>
                            {
                                GapCapture::record_identical_body_owner(&value.row.owner_id);
                            }
                            _ => GapCapture::forget_identical_body_owners(),
                        }
                    }
                    let public = scalar_projection::PipelineScalarRow::new(analyzer, &row);
                    let id = if matches!(row.value, PipelineValue::Pair(_)) {
                        "paired row"
                    } else if matches!(row.value, PipelineValue::CallSite(_)) {
                        match public.field("site_id") {
                            Ok(Some(CodeQueryRowScalarRef::StableId(id))) => id,
                            _ => "call site",
                        }
                    } else {
                        let Some(CodeQueryRowScalarRef::StableId(id)) = public
                            .field("id")
                            .expect("every native row registers its identity")
                        else {
                            unreachable!("every native row has a stable identity")
                        };
                        id
                    };
                    let withheld_rows_path = withheld_rows_path();
                    for reason in reasons {
                        let predicate = &predicates[reason.ordinal];
                        let fields = std::iter::once(reason.field.as_str())
                            .chain(match &predicate.operand {
                                QueryRowPredicateOperand::Field(other) => {
                                    Some(row_field_source(&row, other))
                                }
                                _ => None,
                            })
                            .chain(std::iter::once(row_field_source(&row, &predicate.field)));
                        for field in fields {
                            let location = public.predicate_location(field);
                            let file = location.map(|(file, _)| file);
                            let path =
                                file.map_or_else(|| "workspace".to_string(), rel_path_string);
                            let origin_path = file.and_then(attributed_rows_path);
                            let range = location.and_then(|(_, range)| range).map(|range| {
                                (
                                    range.start_line,
                                    range.start_column,
                                    range.end_line,
                                    range.end_column,
                                )
                            });
                            let group_key = (
                                reason.ordinal,
                                reason.field.clone(),
                                path,
                                withheld_rows_path.clone(),
                                origin_path,
                                reason.execution_cause,
                                reason.ambiguity,
                            );
                            let new_group = !undecided_predicate_sites.contains_key(&group_key);
                            let group_bytes = if new_group {
                                btree_node_charge(&undecided_predicate_sites)
                                    .saturating_add(group_key.1.capacity())
                                    .saturating_add(group_key.2.capacity())
                                    .saturating_add(
                                        group_key.3.as_ref().map_or(0, String::capacity),
                                    )
                                    .saturating_add(
                                        group_key.4.as_ref().map_or(0, String::capacity),
                                    )
                            } else {
                                0
                            };
                            #[cfg(test)]
                            let _pressure = e1a_pressure("pipeline_predicate_sites", memory_budget);
                            if let Err(exceeded) = reserve_query_bytes(
                                seed_cache,
                                &mut undecided_reservation,
                                group_bytes,
                            ) {
                                push_memory_budget_diagnostic(
                                    diagnostics,
                                    exceeded,
                                    "pipeline_predicate_sites",
                                );
                                // dual-write: reuse
                                analyzer.mark_execution_dependent();
                                reuse.join_in(EXECUTION_DEPENDENT);
                                scratch_refused = true;
                                break 'rows;
                            }
                            let group = undecided_predicate_sites.entry(group_key).or_default();
                            if reason.ambiguity
                                && let PipelineValue::Occurrence(value) = &row.value
                            {
                                group.ambiguity_sites.insert(CodeQueryAmbiguitySite {
                                    path: rel_path_string(&value.row.file),
                                    start_byte: Some(value.row.range.start_byte),
                                    end_byte: Some(value.row.range.end_byte),
                                    owner_fq_name: value
                                        .row
                                        .enclosing
                                        .as_ref()
                                        .map(|unit| unit.fq_name().to_string()),
                                });
                            }
                            let site = format!("{id} at {range:?}, actual={:?}", reason.sentinel);
                            let details_bytes = if group.details.contains(&reason.detail) {
                                0
                            } else {
                                btree_set_node_charge(&group.details)
                                    .saturating_add(reason.detail.len())
                            };
                            let site_bytes = if group.sites.contains(&site) {
                                0
                            } else {
                                btree_set_node_charge(&group.sites).saturating_add(site.capacity())
                            };
                            if let Err(exceeded) = reserve_query_bytes(
                                seed_cache,
                                &mut undecided_reservation,
                                details_bytes.saturating_add(site_bytes),
                            ) {
                                push_memory_budget_diagnostic(
                                    diagnostics,
                                    exceeded,
                                    "pipeline_predicate_sites",
                                );
                                // dual-write: reuse
                                analyzer.mark_execution_dependent();
                                reuse.join_in(EXECUTION_DEPENDENT);
                                scratch_refused = true;
                                break 'rows;
                            }
                            group.details.insert(reason.detail.clone());
                            group.incompleteness =
                                group.incompleteness.combine(reason.incompleteness);
                            group
                                .sites
                                .insert(format!("{id} at {range:?}, actual={:?}", reason.sentinel));
                        }
                    }
                    release_input_row(row, input_reservation);
                    continue;
                }
                Err(message) => {
                    exhausted = true;
                    push_diagnostic_with(diagnostics, || {
                        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                            origin_paths: DiagnosticOriginPaths::single_file(code_row_file(
                                &row.value,
                            )),
                            ambiguity_sites: Vec::new(),
                            has_non_utf8_refusal: false,
                            refusal_sites: Default::default(),
                            call_relation_facts: None,
                            undecided_call_sites: Default::default(),
                            uses_omissions: Vec::new(),
                            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                            related: Vec::new(),
                            source: None,
                            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
                            impact: CodeQueryDiagnosticImpact::Incomplete,
                            branch: Vec::new(),
                            language: "workspace",
                            message: brokk_bifrost_core::bounded_prose!(
                                "filter could not read typed row evidence: {message}"
                            ),
                            exhausted_roots: Vec::new(),
                            withheld_rows_path: withheld_rows_path(),
                            step_index: None,
                            step_op: None,
                            no_rows_reason: None,
                            cause_codes: Vec::new(),
                        })
                    });
                    release_input_row(row, input_reservation);
                    continue;
                }
            }
            if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                budget.pipeline_rows,
                max_pipeline_rows,
            )
            .try_allow(1)
            .is_err()
            {
                exhausted = true;
                break;
            }
            budget.pipeline_rows += 1;
            filter_sources.borrow_mut().clear();
            match retain_row_local_step(
                row,
                step,
                op_bytes,
                input_reservation,
                &mut output_reservation,
                memory_budget,
                seed_cache,
            ) {
                Ok(row) => output.push(row),
                Err(exceeded) => {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    exhausted = true;
                    break;
                }
            }
            continue;
        }
        if query_step_requires_semantic(step)
            && semantic
                .as_mut()
                .is_some_and(|semantic| !semantic_row_seed_generations_current(semantic, &row))
        {
            release_input_row(row, input_reservation);
            continue;
        }
        let original_key = row.value.key();
        if step != &QueryStep::FileOf {
            let loaded = match &row.value {
                PipelineValue::Semantic(SemanticPipelineValue::ProcedureReference(reference)) => {
                    Some(
                        semantic
                            .as_mut()
                            .expect("semantic context exists")
                            .resolve_procedure_reference(reference)
                            .map(|value| SemanticPipelineValue::Procedure(Box::new(value))),
                    )
                }
                PipelineValue::Semantic(SemanticPipelineValue::ProgramPointReference(
                    reference,
                )) => Some(
                    semantic
                        .as_mut()
                        .expect("semantic context exists")
                        .resolve_point_reference(reference)
                        .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value))),
                ),
                PipelineValue::Semantic(SemanticPipelineValue::ControlEdgeReference(reference)) => {
                    Some(
                        semantic
                            .as_mut()
                            .expect("semantic context exists")
                            .resolve_edge_reference(reference)
                            .map(|value| SemanticPipelineValue::ControlEdge(Box::new(value))),
                    )
                }
                _ => None,
            };
            if let Some(loaded) = loaded {
                let Some(loaded) = loaded else {
                    if semantic
                        .as_ref()
                        .is_some_and(|context| context.current_budget_exhausted())
                    {
                        exhausted = true;
                        break;
                    }
                    release_input_row(row, input_reservation);
                    continue;
                };
                row.value = PipelineValue::Semantic(loaded);
            }
        }
        if matches!(step, QueryStep::ResultContractCalls) {
            let PipelineValue::CallShape(shape) = &row.value else {
                unreachable!("result_contract_calls accepts only call-shape rows");
            };
            let file = &shape.report.outcome.file;
            if opened_result_contract_file || !result_contract_file_prepared {
                let mut file_shapes = Vec::new();
                file_shapes.push(shape);
                file_shapes.extend(
                    rows.as_slice()
                        .iter()
                        .take_while(|candidate| {
                            matches!(
                                &candidate.value,
                                PipelineValue::CallShape(candidate_shape)
                                    if candidate_shape.report.outcome.file == *file
                            )
                        })
                        .map(|candidate| {
                            let PipelineValue::CallShape(candidate_shape) = &candidate.value else {
                                unreachable!("result_contract_calls accepts only call-shape rows");
                            };
                            candidate_shape
                        }),
                );
                call_cache
                    .effects
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        effects::prepare_result_contract_call_lookups(
                            analyzer,
                            memo,
                            limits,
                            cancellation,
                            &file_shapes,
                        )
                    });
                result_contract_file_prepared = true;
            }
        }
        if matches!(step, QueryStep::CallResultObligations) && !native_cpp_file_prepared {
            let PipelineValue::CallShape(shape) = &row.value else {
                unreachable!("call_result_obligations accepts only call-shape rows");
            };
            let file = &shape.report.outcome.file;
            let mut file_shapes = Vec::new();
            file_shapes.push(shape);
            file_shapes.extend(
                rows.as_slice()
                    .iter()
                    .take_while(|candidate| {
                        matches!(
                            &candidate.value,
                            PipelineValue::CallShape(candidate_shape)
                                if candidate_shape.report.outcome.file == *file
                        )
                    })
                    .map(|candidate| {
                        let PipelineValue::CallShape(candidate_shape) = &candidate.value else {
                            unreachable!("call_result_obligations accepts only call-shape rows");
                        };
                        candidate_shape
                    }),
            );
            call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::prepare_native_cpp_dispatches(
                        analyzer,
                        memo,
                        limits,
                        cancellation,
                        &file_shapes,
                    )
                });
            native_cpp_file_prepared = true;
        }
        let mut row_exhausted = false;
        if let (PipelineValue::StructuralMatch(seed), QueryStep::KeyedReadValue(filter)) =
            (&row.value, step)
        {
            let range = seed.facts.node(seed.fact_match.node).range;
            let request_filter = RuntimeKeyedReadFilter {
                runtime: filter.runtime.clone(),
                global: filter.global.clone(),
                container: filter.container.clone(),
                property: match filter.key.as_ref() {
                    Some(crate::query::KeyedReadKeySelector::ExactProperty(property)) => {
                        Some(property.clone())
                    }
                    _ => None,
                },
                index: match filter.key.as_ref() {
                    Some(crate::query::KeyedReadKeySelector::ExactIndex(index)) => Some(*index),
                    _ => None,
                },
                key_kind: filter.key.as_ref().and_then(|key| match key {
                    crate::query::KeyedReadKeySelector::StaticProperty => {
                        Some(RuntimeKeyedReadKeyKind::StaticProperty)
                    }
                    crate::query::KeyedReadKeySelector::StaticIndexRange { .. } => {
                        Some(RuntimeKeyedReadKeyKind::StaticIndex)
                    }
                    crate::query::KeyedReadKeySelector::ExactProperty(_)
                    | crate::query::KeyedReadKeySelector::ExactIndex(_) => None,
                }),
                index_min: match filter.key.as_ref() {
                    Some(crate::query::KeyedReadKeySelector::StaticIndexRange { min, .. }) => *min,
                    _ => None,
                },
                index_max: match filter.key.as_ref() {
                    Some(crate::query::KeyedReadKeySelector::StaticIndexRange { max, .. }) => *max,
                    _ => None,
                },
                pristine_input: filter.pristine_input,
            };
            let (result, interrupted) = match semantic.as_mut() {
                None => {
                    push_diagnostic_with(diagnostics, || {
                        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                            origin_paths: DiagnosticOriginPaths::Global,
                            ambiguity_sites: Vec::new(),
                            has_non_utf8_refusal: false,
                            refusal_sites: Default::default(),
                            call_relation_facts: None,
                            undecided_call_sites: Default::default(),
                            uses_omissions: Vec::new(),
                            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                            related: Vec::new(),
                            source: None,
                            code: CodeQueryDiagnosticCode::SemanticWorkspaceRequired,
                            impact: CodeQueryDiagnosticImpact::Incomplete,
                            branch: Vec::new(),
                            language: "workspace",
                            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                                "keyed_read_value requires WorkspaceAnalyzer-backed semantic services",
                            ),
                            exhausted_roots: Vec::new(),
                            withheld_rows_path: None,
                            step_index: None,
                            step_op: None,
                            no_rows_reason: None,
                            cause_codes: Vec::new(),
                        })
                    });
                    (RuntimeKeyedReadResult::default(), true)
                }
                Some(semantic) => {
                    match semantic.runtime_keyed_read_at_source(&seed.file, range, &request_filter)
                    {
                        Ok(outcome) => match outcome {
                            SemanticOutcome::Complete { value, .. } => (value, false),
                            SemanticOutcome::Unproven { partial: value, .. } => {
                                let interrupted = runtime_read_requires_interruption(&value);
                                (value, interrupted)
                            }
                            SemanticOutcome::Cancelled { partial, .. }
                            | SemanticOutcome::ExceededBudget { partial, .. } => {
                                (partial.unwrap_or_default(), true)
                            }
                            SemanticOutcome::Ambiguous { candidates, .. } => (candidates, true),
                            SemanticOutcome::Unknown { partial, .. }
                            | SemanticOutcome::Unsupported { partial, .. } => {
                                (partial.unwrap_or_default(), true)
                            }
                        },
                        Err(error) => {
                            // Provider errors are operational failures, rather than an
                            // impossible state. Retain the mandatory terminal row and
                            // route the typed failure through the normal diagnostic and
                            // truncation plumbing so it cannot be mistaken for a clean
                            // empty keyed-read relation.
                            push_diagnostic_with(diagnostics, || {
                                CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                                    origin_paths: DiagnosticOriginPaths::Global,
                                    ambiguity_sites: Vec::new(),
                                    has_non_utf8_refusal: false,
                                    refusal_sites: Default::default(),
                                    call_relation_facts: None,
                                    undecided_call_sites: Default::default(),
                                    uses_omissions: Vec::new(),
                                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                                    ),
                                    related: Vec::new(),
                                    source: None,
                                    code: CodeQueryDiagnosticCode::SemanticProviderFailed,
                                    impact: CodeQueryDiagnosticImpact::Incomplete,
                                    branch: Vec::new(),
                                    language: "workspace",
                                    message: brokk_bifrost_core::bounded_prose!(
                                        "runtime keyed-read analysis failed: {error}"
                                    ),
                                    exhausted_roots: Vec::new(),
                                    withheld_rows_path: None,
                                    step_index: None,
                                    step_op: None,
                                    no_rows_reason: None,
                                    cause_codes: Vec::new(),
                                })
                            });
                            (RuntimeKeyedReadResult::default(), true)
                        }
                    }
                }
            };
            let terminal_required =
                interrupted || result.conclusive_exclusion || !result.limitations.is_empty();
            let mut expansions = result
                .endpoints
                .into_iter()
                .filter(|endpoint| keyed_endpoint_matches_seed(seed, endpoint))
                .enumerate()
                .map(|(ordinal, endpoint)| PipelineExpansion {
                    value: PipelineValue::RuntimeKeyedReadValue(Box::new(RuntimeKeyedReadValue {
                        file: seed.file.clone(),
                        range: endpoint.expression,
                        endpoint: Some(endpoint),
                        limitations: result.limitations.clone(),
                        conclusive_exclusion: result.conclusive_exclusion,
                        ordinal,
                    })),
                    trace: vec![],
                    call_path_evidence: None,
                    budgeted: false,
                })
                .collect::<Vec<_>>();
            if expansions.is_empty() && terminal_required {
                expansions.push(PipelineExpansion {
                    value: PipelineValue::RuntimeKeyedReadValue(Box::new(RuntimeKeyedReadValue {
                        file: seed.file.clone(),
                        range,
                        endpoint: None,
                        limitations: result.limitations,
                        conclusive_exclusion: result.conclusive_exclusion,
                        ordinal: 0,
                    })),
                    trace: vec![],
                    call_path_evidence: None,
                    budgeted: false,
                });
            }
            if expansions.is_empty() {
                release_input_row(row, input_reservation);
                continue;
            }
            for expansion in expansions {
                // This derived relation is handled before the generic
                // expansion loop below, so apply the same row and output
                // caps here. A keyed read may produce one endpoint per
                // source observation; allowing it to bypass either cap
                // makes a policy query appear complete after exhausting the
                // shared pipeline budget.
                if !max_step_outputs.allows_next(output.len(), reuse, &mut exhausted) {
                    exhausted = true;
                    break 'rows;
                }
                if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                    budget.pipeline_rows,
                    max_pipeline_rows,
                )
                .try_allow(1)
                .is_err()
                {
                    exhausted = true;
                    break 'rows;
                }
                budget.pipeline_rows = budget.pipeline_rows.saturating_add(1);
                if let Err(exceeded) = insert_pipeline_row_budgeted(
                    &mut output,
                    &mut indexes,
                    expansion.value,
                    row.traces
                        .iter()
                        .take(MAX_PROVENANCE_TRACES)
                        .cloned()
                        .collect(),
                    row.provenance_truncated,
                    &mut output_reservation,
                    &mut index_reservation,
                    seed_cache,
                ) {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    exhausted = true;
                    break 'rows;
                }
            }
            row_exhausted |= interrupted;
            if row_exhausted {
                exhausted = true;
                break 'rows;
            }
            release_input_row(row, input_reservation);
            continue;
        }
        if let (
            PipelineValue::StructuralMatch(_),
            QueryStep::ReceiverTargets(filter)
            | QueryStep::PointsTo(filter)
            | QueryStep::MemberTargets(filter),
        ) = (&row.value, step)
            && filter.capture.is_some()
        {
            let operation = receiver_operation(step);
            for trace in &row.traces {
                if !max_step_outputs.allows_next(output.len(), reuse, &mut exhausted) {
                    break;
                }
                let (ranges, input) =
                    structural_receiver_ranges(&trace.seed, operation, filter.capture.as_deref());
                let mut trace_exhausted = false;
                let expansions = receiver_analysis_expansions(
                    receiver_service
                        .as_ref()
                        .expect("receiver query service exists for receiver steps"),
                    analyzer,
                    operation,
                    &trace.seed.file,
                    Some(&trace.seed.facts),
                    ranges,
                    input,
                    filter.capture.clone(),
                    budget,
                    limits,
                    receiver_budget_override,
                    max_step_outputs.saturating_sub(output.len()),
                    cancellation,
                    &mut receiver_diagnostics,
                    &mut member_step,
                    &mut trace_exhausted,
                    &mut receiver_truncated,
                );
                if let Some(instrumentation) = instrumentation.as_deref_mut() {
                    instrumentation.relation_expansions = instrumentation
                        .relation_expansions
                        .saturating_add(expansions.len());
                }
                for expansion in expansions {
                    let trace_count = retained_expansion_traces(
                        std::slice::from_ref(trace),
                        indexes.get(&expansion.value.key()).map(|&idx| &output[idx]),
                        None,
                    );
                    let result = link_expansion_traces(
                        memory_budget,
                        seed_cache,
                        std::slice::from_ref(trace)[..trace_count].iter(),
                        step,
                        op_bytes,
                        expansion.trace,
                        None,
                    )
                    .and_then(|traces| {
                        insert_pipeline_row_budgeted(
                            &mut output,
                            &mut indexes,
                            expansion.value,
                            traces,
                            row.provenance_truncated || trace_count == 0,
                            &mut output_reservation,
                            &mut index_reservation,
                            seed_cache,
                        )
                    });
                    if let Err(exceeded) = result {
                        push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        exhausted = true;
                        break 'rows;
                    }
                }
                if trace_exhausted {
                    exhausted = true;
                    break 'rows;
                }
            }
            release_input_row(row, input_reservation);
            continue;
        }
        let mut control_expansions = None;
        let mut control_expansion_subject = None;
        let trace_gaps = row_relations::TraceReadReporter {
            groups: &mut occurrence_target_groups,
            memory_budget,
            seed_cache,
            diagnostics,
            reuse,
        };
        let expansions = match (&row.value, step) {
            (PipelineValue::ConfigurationFact(value), QueryStep::ConfigurationAbsence(filter)) => {
                configuration_absence::expansions(
                    value,
                    filter,
                    &mut configuration_absence_memo,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CaptureAnchor(capture)) => {
                let expansions = capture_anchor_matches(&seed.fact_match, &seed.facts, capture)
                    .into_iter()
                    .map(|fact_match| {
                        let mut anchored = (**seed).clone();
                        anchored.fact_match = fact_match;
                        pipeline_expansion(PipelineValue::StructuralMatch(Arc::new(anchored)))
                    })
                    .collect::<Vec<_>>();
                // An alternative may match without binding this optional capture.
                expansions
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::StatementFacts(kind)) => {
                statement_facts::statement_fact_expansions(
                    workspace,
                    analyzer,
                    semantic,
                    seed,
                    *kind,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CppFacts(kind)) => {
                cpp_class_facts::cpp_class_fact_expansions(
                    analyzer,
                    cpp_class_fact_cache,
                    cpp_class_declaration_cache,
                    token,
                    seed,
                    *kind,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonImportSite) => {
                python_import_site_cache
                    .site_for_match(analyzer, environment_cache, token, seed, cancellation)
                    .map_or_else(Vec::new, |python_import| {
                        let mut enriched = (**seed).clone();
                        enriched.python_import = Some(python_import);
                        vec![pipeline_expansion(PipelineValue::StructuralMatch(
                            Arc::new(enriched),
                        ))]
                    })
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonCommentedOutCode) => {
                python_commented_out_code_cache.expansions_for_match(seed)
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonImportCycles) => {
                python_import_site_cache
                    .site_for_match(analyzer, environment_cache, token, seed, cancellation)
                    .map_or_else(Vec::new, |mut python_import| {
                        let mut context = super::python_import_cycles::PythonImportCycleContext {
                            analyzer,
                            access_mode,
                            budget,
                            access_failure,
                            limits,
                            cancellation,
                            reuse,
                        };
                        super::python_import_cycles::annotate_import_site(
                            &mut context,
                            &seed.file,
                            &mut python_import,
                            &mut python_import_cycle_cache,
                            diagnostics,
                        );
                        let mut enriched = (**seed).clone();
                        enriched.python_import = Some(python_import);
                        vec![pipeline_expansion(PipelineValue::StructuralMatch(
                            Arc::new(enriched),
                        ))]
                    })
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonComparisonConstants) => {
                super::python_comparisons::comparison_constants_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonComparisonUsingIs) => {
                super::python_comparisons::comparison_using_is_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    cancellation,
                    diagnostics,
                )
            }
            (
                PipelineValue::StructuralMatch(seed),
                QueryStep::PythonComparisonUsingIsNonPortable,
            ) => super::python_comparisons::comparison_using_is_non_portable_expansions(
                analyzer,
                environment_cache,
                seed,
                cancellation,
                diagnostics,
            ),
            (PipelineValue::StructuralMatch(seed), QueryStep::IdenticalOperands) => {
                super::python_comparisons::identical_operands_expansions(
                    analyzer,
                    occurrence_cache,
                    environment_cache,
                    seed,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonMissingSelf) => {
                super::python_comparisons::python_missing_self_expansions(
                    analyzer,
                    occurrence_cache,
                    environment_cache,
                    seed,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::JsxAttributeValue(filter)) => {
                jsx::jsx_attribute_value_expansions(analyzer, seed, filter, diagnostics)
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::ProcedureOf)
                if crate::analyzer::common::language_for_file(&seed.file) == Language::Python =>
            {
                let declaration =
                    exact_callable_declaration_value(analyzer, seed, &mut enclosing_declarations);
                procedure_reference_expansions(
                    semantic
                        .as_mut()
                        .expect("procedure inventory requires semantic services"),
                    &mut procedure_reference_inventory,
                    &seed.file,
                    seed_range(seed),
                    declaration
                        .as_ref()
                        .map(|declaration| declaration.unit.terminal_name()),
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::ProcedureOf)
                if crate::analyzer::common::language_for_file(declaration.unit.source())
                    == Language::Python =>
            {
                procedure_reference_expansions(
                    semantic
                        .as_mut()
                        .expect("procedure inventory requires semantic services"),
                    &mut procedure_reference_inventory,
                    declaration.unit.source(),
                    declaration.range,
                    Some(declaration.unit.terminal_name()),
                )
            }
            (PipelineValue::ContractCase(value), QueryStep::FileOf) => {
                if let Some(file) = value.event_file() {
                    if value.row.feasibility == GuardedPathFeasibility::RepresentedCfgPath {
                        guarded_paths::push_once(
                            diagnostics,
                            &mut guarded_path_sink,
                            incomplete_diagnostic(
                                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                                Incompleteness::Content,
                                "workspace",
                                brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                                    "file-of projected a contract-case row with represented_cfg_path feasibility (not SMT-decided), dropping its per-row feasibility field",
                                ),
                                Vec::new(),
                            ),
                        );
                    }
                    vec![pipeline_expansion(PipelineValue::File(file.clone()))]
                } else {
                    Vec::new()
                }
            }
            (PipelineValue::GuardedPath(value), QueryStep::FileOf) => {
                if let Some(file) = value.event_file() {
                    if value.row.feasibility == GuardedPathFeasibility::RepresentedCfgPath {
                        guarded_paths::push_once(
                            diagnostics,
                            &mut guarded_path_sink,
                            incomplete_diagnostic(
                                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                                Incompleteness::Content,
                                "workspace",
                                brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                                    "file-of projected a guarded-path row with represented_cfg_path feasibility (not SMT-decided), dropping its per-row feasibility field",
                                ),
                                Vec::new(),
                            ),
                        );
                    }
                    vec![pipeline_expansion(PipelineValue::File(file.clone()))]
                } else {
                    Vec::new()
                }
            }
            (value, QueryStep::FileOf) if let Some(file) = file_of_pipeline_value(value) => {
                vec![pipeline_expansion(PipelineValue::File(file.clone()))]
            }
            // Terminal keyed-read rows carry no endpoint and project to no file.
            (PipelineValue::RuntimeKeyedReadValue(_), QueryStep::FileOf) => Vec::new(),
            (PipelineValue::StructuralMatch(seed), QueryStep::ProcedureOf) => {
                let declaration =
                    exact_callable_declaration_value(analyzer, seed, &mut enclosing_declarations);
                let file_local_completeness =
                    super::execution::is_strictly_file_local_procedure_language(seed.language);
                let semantic = semantic
                    .as_mut()
                    .expect("CFG query service exists for semantic steps");
                let procedures = match declaration {
                    Some(declaration) => semantic.procedure_of_declaration_with_completeness(
                        &declaration,
                        file_local_completeness,
                    ),
                    None => {
                        semantic.procedure_of_match_with_completeness(seed, file_local_completeness)
                    }
                };
                procedures
                    .into_iter()
                    .map(|value| SemanticPipelineValue::Procedure(Box::new(value)))
                    .map(PipelineValue::Semantic)
                    .map(pipeline_expansion)
                    .collect()
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::ProgramPointOf) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .program_point_of_match(seed)
                .into_iter()
                .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (PipelineValue::Declaration(declaration), QueryStep::ProcedureOf) => {
                let language =
                    crate::analyzer::common::language_for_file(declaration.unit.source());
                let file_local_completeness =
                    super::execution::is_strictly_file_local_procedure_language(language);
                semantic
                    .as_mut()
                    .expect("CFG query service exists for semantic steps")
                    .procedure_of_declaration_with_completeness(
                        declaration,
                        file_local_completeness,
                    )
                    .into_iter()
                    .map(|value| SemanticPipelineValue::Procedure(Box::new(value)))
                    .map(PipelineValue::Semantic)
                    .map(pipeline_expansion)
                    .collect()
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::Callees(filter),
            ) => {
                // Callback procedure edges currently apply one hop, not the requested depth.
                // Their bounded membership cannot certify a declaration frontier.
                call_depth_probe.undecided = true;
                semantic
                    .as_mut()
                    .expect("callback call traversal requires semantic services")
                    .cfg()
                    .callback_invocation_edges(
                        procedure,
                        max_step_outputs.saturating_sub(output.len()),
                    )
                    .into_iter()
                    .filter(|edge| edge.callback_invocation)
                    .filter(|edge| match filter.proof {
                        None => true,
                        Some(proof) => {
                            let expected = match proof {
                                crate::analyzer::usages::UsageProof::Proven => "proven",
                                crate::analyzer::usages::UsageProof::Unproven => "unproven",
                            };
                            let matches = edge.proof.label() == expected;
                            if !matches
                                && edge.proof.label() != "proven"
                                && let Some(unknown) = producer_unknown.as_deref_mut()
                            {
                                *unknown = true;
                            }
                            matches
                        }
                    })
                    .map(|edge| SemanticPipelineValue::Procedure(Box::new(edge.target)))
                    .map(PipelineValue::Semantic)
                    .map(pipeline_expansion)
                    .collect()
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::ProcedureReturnProfile,
            ) => procedure_return_profile::procedure_return_profile_expansions(
                analyzer,
                environment_cache,
                procedure,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::TupleReturnGroups,
            ) => python_rule_facts::tuple_return_group_expansions(
                analyzer,
                environment_cache,
                procedure,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::ProgramPointById { id },
            ) => semantic
                .as_mut()
                .expect("point-ID selection requires semantic services")
                .cfg()
                .program_point_by_id(procedure, id)
                .into_iter()
                .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::CfgEntry,
            ) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .entry(procedure)
                .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value)))
                .map(PipelineValue::Semantic)
                .into_iter()
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::CfgExits,
            ) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .exits(procedure)
                .into_iter()
                .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::ProgramPoint(point)),
                QueryStep::CfgSuccessorEdges,
            ) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .successor_edges(point, max_step_outputs.saturating_sub(output.len()))
                .into_iter()
                .map(|value| SemanticPipelineValue::ControlEdge(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::ProgramPoint(point)),
                QueryStep::CfgPredecessorEdges,
            ) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .predecessor_edges(point, max_step_outputs.saturating_sub(output.len()))
                .into_iter()
                .map(|value| SemanticPipelineValue::ControlEdge(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::ControlEdge(edge)),
                QueryStep::CfgEdgeSource,
            ) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .edge_source(edge)
                .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value)))
                .map(PipelineValue::Semantic)
                .into_iter()
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::ControlEdge(edge)),
                QueryStep::CfgEdgeTarget,
            ) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .edge_target(edge)
                .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value)))
                .map(PipelineValue::Semantic)
                .into_iter()
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::Typestate(traversal),
            ) => semantic
                .as_mut()
                .expect("typestate query service exists for semantic steps")
                .typestate_findings(procedure, &traversal.protocol_ref)
                .into_iter()
                .map(|value| SemanticPipelineValue::TypestateFinding(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (PipelineValue::StructuralMatch(seed), QueryStep::RustMarkerImplsOf)
                if crate::analyzer::common::language_for_file(&seed.file) != Language::Rust =>
            {
                // A non-Rust declaration has no Rust marker impls whichever
                // owner it has, so its owner proof cannot withhold anything.
                Vec::new()
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::RustMarkerImplsOf) => {
                let (declaration, owner_omitted) =
                    enclosing_declaration_value(analyzer, seed, &mut enclosing_declarations);
                // A type declared in a function body has no declaration of its
                // own, so the smallest indexed one is the function around it.
                // That function's marker impls do not answer for the type. A
                // failed lookup may have missed the type, so keep that cause.
                let (declaration, owner_omitted) = match declaration {
                    Some(owner) if unindexed_type_inside_owner(seed, owner.range) => {
                        (None, Some(owner_omitted.unwrap_or(Incompleteness::Content)))
                    }
                    declaration => (declaration, owner_omitted),
                };
                // An omitted or tied owner (one file mounted as two modules)
                // is unknown, not a declaration without marker impls.
                if declaration.is_none()
                    && let Some(incompleteness) = owner_omitted
                {
                    report_unproven_enclosing_owner(
                        diagnostics,
                        &mut guarded_path_sink,
                        Language::Rust,
                        "rust-marker-impls-of",
                        incompleteness,
                    );
                }
                match declaration {
                    Some(declaration) => rust_marker_impls::expansions(
                        analyzer,
                        rust_marker_impls_cache,
                        &declaration.unit,
                        budget,
                        limits,
                        cancellation,
                        diagnostics,
                    ),
                    None => Vec::new(),
                }
            }
            (PipelineValue::Declaration(declaration), QueryStep::RustMarkerImplsOf) => {
                rust_marker_impls::expansions(
                    analyzer,
                    rust_marker_impls_cache,
                    &declaration.unit,
                    budget,
                    limits,
                    cancellation,
                    diagnostics,
                )
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::RustPointerFindings,
            ) => semantic
                .as_mut()
                .expect("Rust pointer provenance service exists for semantic steps")
                .rust_pointer_findings(procedure)
                .into_iter()
                .map(Box::new)
                .map(SemanticPipelineValue::RustPointerFinding)
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::ClassSet,
            ) => semantic
                .as_mut()
                .expect("class-set query service exists for semantic steps")
                .class_set_rows(procedure)
                .into_iter()
                .map(Box::new)
                .map(PipelineValue::ClassSetRow)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::PythonIteratorReturnProtocol,
            ) => {
                let class_sets = semantic
                    .as_mut()
                    .expect("iterator return query service exists for semantic steps")
                    .python_iterator_return_sets(procedure);
                python_rule_facts::iterator_return_protocol_expansions(
                    analyzer,
                    environment_cache,
                    workspace,
                    &class_sets,
                    cancellation,
                )
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::AbsentMember(_),
            ) => semantic
                .as_mut()
                .expect("absent-member query service exists for semantic steps")
                .absent_member_findings(procedure)
                .into_iter()
                .map(Box::new)
                .map(PipelineValue::AbsentMemberFinding)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::ValueFlow(traversal),
            ) => semantic
                .as_mut()
                .expect("value-flow query service exists for semantic steps")
                .value_flow_endpoints(
                    procedure,
                    &traversal.plan_ref,
                    max_step_outputs.saturating_sub(output.len()),
                )
                .into_iter()
                .map(|endpoint| SemanticPipelineValue::FlowEndpoint(Box::new(endpoint)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::Taint(traversal),
            ) => semantic
                .as_mut()
                .expect("taint projection service exists for semantic steps")
                .taint_findings(
                    procedure,
                    &traversal.taint_ref,
                    max_step_outputs.saturating_sub(output.len()),
                )
                .into_iter()
                .map(|finding| SemanticPipelineValue::TaintFinding(Box::new(finding)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::TypestateFinding(finding)),
                QueryStep::Witness(traversal),
            ) => {
                let (witnesses, truncated_count) = finding.witnesses(
                    workspace.expect("typestate findings require a workspace"),
                    traversal,
                    limits.typestate,
                );
                semantic
                    .as_mut()
                    .expect("typestate witness projection retains its semantic context")
                    .typestate_witness_truncated(truncated_count);
                witnesses
                    .into_iter()
                    .map(|value| SemanticPipelineValue::TypestateWitness(Box::new(value)))
                    .map(PipelineValue::Semantic)
                    .map(pipeline_expansion)
                    .collect()
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::FlowEndpoint(endpoint)),
                QueryStep::Witness(traversal),
            ) => semantic
                .as_mut()
                .expect("value-flow witness projection retains its semantic context")
                .value_flow_witnesses(endpoint, traversal)
                .into_iter()
                .map(|value| SemanticPipelineValue::FlowWitness(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (PipelineValue::AbsentMemberFinding(finding), QueryStep::Witness(traversal)) => {
                semantic
                    .as_mut()
                    .expect("absent-member witness projection retains its semantic context")
                    .absent_member_witnesses(finding, traversal)
                    .into_iter()
                    .map(|value| SemanticPipelineValue::AbsentMemberWitness(Box::new(value)))
                    .map(PipelineValue::Semantic)
                    .map(pipeline_expansion)
                    .collect()
            }
            (value, QueryStep::EnclosingDecl)
                if located_range_of_pipeline_value(value).is_some() =>
            {
                enclosing_declaration_of_located_row(
                    analyzer,
                    value,
                    &mut enclosing_declarations,
                    diagnostics,
                )
                .map(PipelineValue::Declaration)
                .into_iter()
                .map(pipeline_expansion)
                .collect()
            }
            (PipelineValue::File(file), QueryStep::ImportsOf) => {
                let graph = import_graph.expect("import graph exists for import steps");
                match graph.imports_of(file) {
                    ImportSourceRead::Complete(imports) | ImportSourceRead::Incomplete(imports) => {
                        imports
                            .into_iter()
                            .map(PipelineValue::File)
                            .map(pipeline_expansion)
                            .collect()
                    }
                    ImportSourceRead::Unsupported => {
                        unsupported_languages
                            .insert(crate::analyzer::common::language_for_file(file));
                        Vec::new()
                    }
                }
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonUnsafeCyclicImport) => {
                let mut context = super::python_import_cycles::PythonImportCycleContext {
                    analyzer,
                    access_mode,
                    budget,
                    access_failure,
                    limits,
                    cancellation,
                    reuse,
                };
                let facts = super::python_unsafe_import_cycles::unsafe_cyclic_import_expansions(
                    &mut context,
                    token,
                    environment_cache,
                    &mut python_import_site_cache,
                    &mut python_import_cycle_cache,
                    seed,
                    diagnostics,
                );
                facts
                    .into_iter()
                    .map(|fact| pipeline_expansion(PipelineValue::PythonRuleFact(Box::new(fact))))
                    .collect()
            }
            (PipelineValue::File(file), QueryStep::ImportersOf) => import_graph
                .expect("import graph exists for import steps")
                .importers_of(file)
                .into_iter()
                .map(PipelineValue::File)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Declaration(declaration),
                QueryStep::Supertypes(traversal) | QueryStep::Subtypes(traversal),
            ) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let (expansions, hierarchy_exhausted) = expand_hierarchy(
                    analyzer,
                    declaration,
                    step,
                    *traversal,
                    indexed,
                    budget,
                    max_pipeline_rows,
                    &mut semantic_omissions,
                    diagnostics,
                );
                row_exhausted = hierarchy_exhausted;
                expansions
            }
            (PipelineValue::Declaration(declaration), QueryStep::Members) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                if !is_type_declaration(analyzer, &declaration.unit) {
                    record_semantic_omission(
                        &mut semantic_omissions,
                        &declaration.unit,
                        "input is not a type declaration",
                    );
                    Vec::new()
                } else {
                    let (expansions, members_exhausted) = direct_member_expansions(
                        analyzer,
                        declaration,
                        analyzer.direct_children(&declaration.unit),
                        indexed,
                        budget,
                        max_pipeline_rows,
                        &mut semantic_omissions,
                    );
                    row_exhausted = members_exhausted;
                    expansions
                }
            }
            (PipelineValue::Declaration(declaration), QueryStep::Owner) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let (owner, owner_exhausted) = indexed.owner_of(
                    analyzer,
                    &declaration.unit,
                    &mut budget.pipeline_rows,
                    max_pipeline_rows,
                );
                row_exhausted = owner_exhausted;
                match owner {
                    Some(owner) => vec![budgeted_declaration_expansion(owner)],
                    None if !owner_exhausted => {
                        record_semantic_omission(
                            &mut semantic_omissions,
                            &declaration.unit,
                            "input is not a direct member declaration",
                        );
                        Vec::new()
                    }
                    None => Vec::new(),
                }
            }
            (
                PipelineValue::Declaration(declaration),
                QueryStep::ReferencesOf(filter) | QueryStep::UsedBy(filter),
            ) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let (expansions, reference_exhausted) = inbound_reference_expansions(
                    analyzer,
                    declaration,
                    step,
                    filter,
                    indexed,
                    reference_cache,
                    environment_cache,
                    budget,
                    limits,
                    diagnostics,
                    max_pipeline_rows.saturating_sub(budget.pipeline_rows),
                    cancellation,
                    cache_profile,
                    producer_unknown.as_deref_mut(),
                );
                row_exhausted = reference_exhausted;
                expansions
            }
            (PipelineValue::Declaration(declaration), QueryStep::FieldWritesOf) => {
                let semantic = semantic
                    .as_mut()
                    .expect("field_writes_of requires semantic context");
                if !declaration.unit.is_field() {
                    field_access::report_not_a_field(semantic, "field_writes_of", declaration);
                    Vec::new()
                } else {
                    let indexed = indexed_declarations
                        .as_deref_mut()
                        .expect("semantic declaration index exists");
                    let (expansions, access_exhausted) = field_access::field_write_expansions(
                        analyzer,
                        semantic,
                        declaration,
                        indexed,
                        reference_cache,
                        environment_cache,
                        budget,
                        limits,
                        diagnostics,
                        max_pipeline_rows.saturating_sub(budget.pipeline_rows),
                        cancellation,
                        cache_profile,
                    );
                    row_exhausted = access_exhausted;
                    expansions
                }
            }
            (PipelineValue::Declaration(declaration), QueryStep::FieldReadsOf) => {
                let semantic = semantic
                    .as_mut()
                    .expect("field_reads_of requires semantic context");
                if !declaration.unit.is_field() {
                    field_access::report_not_a_field(semantic, "field_reads_of", declaration);
                    Vec::new()
                } else {
                    let indexed = indexed_declarations
                        .as_deref_mut()
                        .expect("semantic declaration index exists");
                    let (expansions, access_exhausted) = field_access::field_read_expansions(
                        analyzer,
                        semantic,
                        declaration,
                        indexed,
                        reference_cache,
                        environment_cache,
                        budget,
                        limits,
                        diagnostics,
                        max_pipeline_rows.saturating_sub(budget.pipeline_rows),
                        cancellation,
                        cache_profile,
                    );
                    row_exhausted = access_exhausted;
                    expansions
                }
            }
            (PipelineValue::Declaration(declaration), QueryStep::Uses(filter)) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let (expansions, reference_exhausted) = outbound_reference_expansions(
                    analyzer,
                    declaration,
                    filter,
                    indexed,
                    reference_cache,
                    budget,
                    limits,
                    max_step_outputs.maximum(),
                    cancellation,
                    diagnostics,
                    cache_profile,
                    producer_unknown.as_deref_mut(),
                );
                row_exhausted = reference_exhausted;
                expansions
            }
            (
                PipelineValue::Declaration(declaration),
                QueryStep::Callers(filter) | QueryStep::Callees(filter),
            ) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let (expansions, call_exhausted) = call_declaration_expansions(
                    analyzer,
                    token,
                    declaration,
                    step,
                    filter,
                    indexed,
                    call_cache,
                    budget,
                    limits,
                    max_step_outputs.maximum(),
                    cancellation,
                    diagnostics,
                    cache_profile,
                    &mut call_depth_probe,
                    None,
                );
                row_exhausted = call_exhausted;
                expansions
            }
            (
                PipelineValue::Declaration(declaration),
                QueryStep::CallSitesTo(filter) | QueryStep::CallSitesFrom(filter),
            ) => {
                let (expansions, call_exhausted) = call_site_expansions(
                    analyzer,
                    token,
                    declaration,
                    step,
                    filter,
                    call_cache,
                    budget,
                    limits,
                    max_step_outputs.maximum(),
                    cancellation,
                    diagnostics,
                    cache_profile,
                    semantic,
                    producer_unknown.as_deref_mut(),
                );
                row_exhausted = call_exhausted;
                expansions
            }
            (PipelineValue::CallSite(site), QueryStep::LocksHeldAt) => locks::lock_held_expansions(
                semantic
                    .as_mut()
                    .expect("lock query requires semantic workspace"),
                site,
            ),
            (PipelineValue::CallSite(site), QueryStep::CallInput(selector)) => {
                // An unresolved (not external) target leaves the formals of
                // written actuals unknown, so a formal selector over it cannot
                // be answered: that is a content gap, not an advisory. An
                // external library target keeps the advisory boundary.
                let formal_binding_required =
                    relations::call_input_requires_formal_binding(&site.0, selector);
                if site.6.as_ref().is_some_and(|target| {
                    target.boundary_kind.is_some_and(|kind| {
                        kind != super::dispatch::DispatchBoundaryClass::External.label()
                    })
                }) && formal_binding_required
                {
                    record_semantic_omission(
                        &mut semantic_omissions,
                        &site.0.callee,
                        "a retained call site's target is unresolved, so its formals are unknown",
                    );
                    release_input_row(row, input_reservation);
                    continue;
                }
                if site
                    .6
                    .as_ref()
                    .is_some_and(|target| target.boundary_kind.is_some())
                {
                    push_diagnostic_with(diagnostics, || {
                        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                            origin_paths: DiagnosticOriginPaths::Global,
                            ambiguity_sites: Vec::new(),
                            has_non_utf8_refusal: false,
                            refusal_sites: Default::default(),
                            call_relation_facts: None,
                            undecided_call_sites: Default::default(),
                            uses_omissions: Vec::new(),
                            incompleteness: Incompleteness::Content,
                            related: Vec::new(),
                            source: None,
                            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
                            impact: CodeQueryDiagnosticImpact::Advisory,
                            branch: Vec::new(),
                            language: crate::analyzer::common::language_for_file(&site.0.file)
                                .config_label(),
                            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                                "call-input has no indexed declaration for an external or unresolved call target",
                            ),
                            exhausted_roots: Vec::new(),
                            withheld_rows_path: None,
                            step_index: None,
                            step_op: None,
                            no_rows_reason: None,
                            cause_codes: Vec::new(),
                        })
                    });
                    release_input_row(row, input_reservation);
                    continue;
                }
                // Rust outgoing sites (the only producer that attaches source
                // target evidence, `site.6`) are left unbound so call-sites-from
                // and reachability never pay for formal layouts. Bind a resolved
                // one here, with the shared rule the incoming direction and
                // call_bindings use, the first time its inputs are asked for
                // (#15017).
                // Binding the retained candidate says nothing about dispatch
                // candidates outside it, nor settles an unproven or partial
                // target (an open or truncated candidate set, or one that is
                // exhaustive but ambiguous).
                let unsettled = site.has_unsettled_target_evidence();
                let bound;
                // Only a site with an exact semantic call point binds: without
                // one, source dispatch may have answered for an enclosing call
                // (a call inside a `const` block the lowering skips), and its
                // target's formals would be pinned on the wrong actuals. Such a
                // site stays unbound and reports the binding gap.
                let site = if site.1 == CallBindingStatus::Unavailable
                    && site.6.is_some()
                    && site.3.is_some()
                    && formal_binding_required
                {
                    let mut value = site.clone();
                    value.1 = call_cache
                        .bindings
                        .read_mut(&memo_attribution(analyzer), |memo| {
                            bind_call_site_arguments(analyzer, &mut value.0, memo)
                        });
                    if unsettled {
                        // A positional slot names the same written actual for
                        // every Rust candidate, but a formal name belongs to
                        // this candidate only, so no row may carry it: name
                        // selectors find nothing and index rows have no name.
                        for argument in &mut value.0.arguments {
                            argument.formal_name = None;
                        }
                    }
                    bound = value;
                    &bound
                } else {
                    site
                };
                let (expansions, binding_incomplete) = call_input_expansions(site, selector);
                // The step stays incomplete for an unsettled target even when
                // the retained candidate binds.
                if site.1 == CallBindingStatus::Complete && unsettled {
                    record_semantic_omission(
                        &mut semantic_omissions,
                        &site.0.callee,
                        "a retained call site's dispatch target is not proven, complete and exhaustive",
                    );
                }
                // Each gap is reported per site and the step continues: one
                // site's gap must not drop the inputs of every later site.
                if binding_incomplete {
                    record_semantic_omission(
                        &mut semantic_omissions,
                        &site.0.callee,
                        "a retained call site had no exact formal-parameter binding layout",
                    );
                }
                expansions
            }
            (
                PipelineValue::StructuralMatch(seed),
                QueryStep::ReceiverTargets(filter)
                | QueryStep::PointsTo(filter)
                | QueryStep::MemberTargets(filter),
            ) => {
                let operation = receiver_operation(step);
                let (ranges, input) =
                    structural_receiver_ranges(seed, operation, filter.capture.as_deref());
                receiver_analysis_expansions(
                    receiver_service
                        .as_ref()
                        .expect("receiver query service exists for receiver steps"),
                    analyzer,
                    operation,
                    &seed.file,
                    Some(&seed.facts),
                    ranges,
                    input,
                    filter.capture.clone(),
                    budget,
                    limits,
                    receiver_budget_override,
                    max_step_outputs.saturating_sub(output.len()),
                    cancellation,
                    &mut receiver_diagnostics,
                    &mut member_step,
                    &mut row_exhausted,
                    &mut receiver_truncated,
                )
            }
            (
                PipelineValue::StructuralMatch(seed),
                QueryStep::ReceiverOutcome | QueryStep::ReceiverEvidence,
            ) => {
                let operation = receiver_operation(step);
                let (ranges, input) = structural_receiver_ranges(seed, operation, None);
                receiver_analysis_expansions(
                    receiver_service
                        .as_ref()
                        .expect("receiver query service exists for receiver steps"),
                    analyzer,
                    operation,
                    &seed.file,
                    Some(&seed.facts),
                    ranges,
                    input,
                    None,
                    budget,
                    limits,
                    receiver_budget_override,
                    max_step_outputs.saturating_sub(output.len()),
                    cancellation,
                    &mut receiver_diagnostics,
                    &mut member_step,
                    &mut row_exhausted,
                    &mut receiver_truncated,
                )
            }
            (
                PipelineValue::ReferenceSite(site),
                QueryStep::ReceiverTargets(_)
                | QueryStep::PointsTo(_)
                | QueryStep::MemberTargets(_)
                | QueryStep::ReceiverOutcome
                | QueryStep::ReceiverEvidence,
            ) => receiver_analysis_expansions_for_pipeline_row(
                analyzer,
                receiver_service
                    .as_ref()
                    .expect("receiver query service exists for receiver steps"),
                receiver_operation(step),
                &site.file,
                &row.traces,
                vec![site.range],
                if matches!(step, QueryStep::PointsTo(_)) {
                    ReceiverQueryInput::Expression
                } else {
                    ReceiverQueryInput::ContainingSite
                },
                receiver_facts,
                budget,
                limits,
                receiver_budget_override,
                max_step_outputs.saturating_sub(output.len()),
                cancellation,
                diagnostics,
                cache_profile,
                &mut receiver_diagnostics,
                &mut member_step,
                &mut row_exhausted,
                &mut receiver_truncated,
            ),
            (
                PipelineValue::CallSite(site),
                QueryStep::ReceiverTargets(_)
                | QueryStep::ReceiverOutcome
                | QueryStep::ReceiverEvidence,
            ) => receiver_analysis_expansions_for_pipeline_row(
                analyzer,
                receiver_service
                    .as_ref()
                    .expect("receiver query service exists for receiver steps"),
                ReceiverQueryOperation::ReceiverTargets,
                &site.0.file,
                &row.traces,
                vec![site.0.range],
                ReceiverQueryInput::ContainingSite,
                receiver_facts,
                budget,
                limits,
                receiver_budget_override,
                max_step_outputs.saturating_sub(output.len()),
                cancellation,
                diagnostics,
                cache_profile,
                &mut receiver_diagnostics,
                &mut member_step,
                &mut row_exhausted,
                &mut receiver_truncated,
            ),
            (
                PipelineValue::ExpressionSite(site),
                QueryStep::ReceiverTargets(_)
                | QueryStep::PointsTo(_)
                | QueryStep::ReceiverOutcome
                | QueryStep::ReceiverEvidence,
            ) => receiver_analysis_expansions_for_pipeline_row(
                analyzer,
                receiver_service
                    .as_ref()
                    .expect("receiver query service exists for receiver steps"),
                receiver_operation(step),
                &site.call_site.0.file,
                &row.traces,
                vec![site.range],
                ReceiverQueryInput::Expression,
                receiver_facts,
                budget,
                limits,
                receiver_budget_override,
                max_step_outputs.saturating_sub(output.len()),
                cancellation,
                diagnostics,
                cache_profile,
                &mut receiver_diagnostics,
                &mut member_step,
                &mut row_exhausted,
                &mut receiver_truncated,
            ),
            (
                PipelineValue::Occurrence(value),
                QueryStep::ReceiverTargets(_)
                | QueryStep::PointsTo(_)
                | QueryStep::MemberTargets(_)
                | QueryStep::ReceiverOutcome
                | QueryStep::ReceiverEvidence,
            ) => {
                let operation = receiver_operation(step);
                let input = if value.row.role == OccurrenceRole::ReceiverPosition
                    && operation != ReceiverQueryOperation::MemberTargets
                {
                    ReceiverQueryInput::Expression
                } else {
                    ReceiverQueryInput::ContainingSite
                };
                let mut expansions = receiver_analysis_expansions_for_pipeline_row(
                    analyzer,
                    receiver_service
                        .as_ref()
                        .expect("receiver query service exists for receiver steps"),
                    operation,
                    value.file(),
                    &row.traces,
                    vec![value.row.range],
                    input,
                    receiver_facts,
                    budget,
                    limits,
                    receiver_budget_override,
                    max_step_outputs.saturating_sub(output.len()),
                    cancellation,
                    diagnostics,
                    cache_profile,
                    &mut receiver_diagnostics,
                    &mut member_step,
                    &mut row_exhausted,
                    &mut receiver_truncated,
                );
                correlate_receiver_expansions(&mut expansions, value.row.ast_id());
                expansions
            }
            (
                PipelineValue::ReceiverAnalysis(value) | PipelineValue::MemberTargetAnalysis(value),
                QueryStep::ReceiverOutcome,
            ) => {
                vec![PipelineExpansion {
                    value: PipelineValue::ReceiverOutcome(value.clone()),
                    trace: vec![(PipelineTraceValue::ReceiverOutcome(value.clone()), None)],
                    call_path_evidence: None,
                    budgeted: false,
                }]
            }
            (PipelineValue::ReceiverAnalysis(value), QueryStep::ReceiverEvidence) => {
                receiver_evidence_expansions(value)
            }
            (PipelineValue::ReceiverAnalysis(value), QueryStep::PointsToCandidates) => {
                let mut call_ranges = row
                    .traces
                    .iter()
                    .filter_map(|trace| {
                        if trace.seed.file != value.report.site.file {
                            return None;
                        }
                        let node = trace.seed.facts.node(trace.seed.fact_match.node);
                        if node.kind != crate::analyzer::structural::NormalizedKind::Call
                            || node.range.start_byte > value.report.site.range.start_byte
                            || node.range.end_byte < value.report.site.range.end_byte
                        {
                            return None;
                        }
                        Some(node.range)
                    })
                    .collect::<Vec<_>>();
                call_ranges.sort_unstable_by_key(|range| (range.start_byte, range.end_byte));
                call_ranges.dedup_by_key(|range| (range.start_byte, range.end_byte));
                let semantic_identity =
                    (call_ranges.len() == 1)
                        .then(|| call_ranges[0])
                        .and_then(|range| {
                            semantic.as_mut().and_then(|semantic| {
                                semantic
                                    .call_site_identity_at_source(&value.report.site.file, range)
                            })
                        });
                receiver::points_to_candidate_expansions(value, semantic_identity)
            }
            (PipelineValue::MemberTargetAnalysis(value), QueryStep::FieldWriteValue(filter)) => {
                field_write::field_write_value_expansions(
                    analyzer,
                    value,
                    filter,
                    &row.traces,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CallShape) => {
                let fact_range = seed.facts.node(seed.fact_match.node).range;
                call_cache
                    .bindings
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        call_shape::call_shape_expansions_for_input(
                            analyzer,
                            semantic.as_mut(),
                            &row.traces,
                            &seed.file,
                            fact_range,
                            Some(&seed.facts),
                            Some(seed.fact_match.node),
                            memo,
                            selected_python_callees.get(&seed.file),
                            isolated_rust_refinement,
                            call_shape_scalar_session.as_mut(),
                            receiver_facts,
                            budget,
                            limits,
                            cancellation,
                            diagnostics,
                            &mut call_cache.reporting.reported_suppressed_shapes,
                            cache_profile,
                            &mut row_exhausted,
                        )
                    })
            }
            (PipelineValue::CallShape(value), QueryStep::ExactExternalCallee(target)) => {
                let language = value.report.outcome.file.language();
                let targets = target.as_ref().map(|target| {
                    exact_external_targets.entry(language).or_insert_with(|| {
                        call_shape::exact_external_callee_target_names(
                            analyzer,
                            target,
                            language,
                            cancellation,
                        )
                    })
                });
                let expansions =
                    call_cache
                        .bindings
                        .read_mut(&memo_attribution(analyzer), |memo| {
                            call_shape::exact_external_callee_expansions(
                                analyzer,
                                memo,
                                value,
                                targets.map(|names| &*names),
                                target.as_ref(),
                                selected_python_callees.get(&value.report.outcome.file),
                                cancellation,
                            )
                        });
                if !expansions.is_empty()
                    && target
                        .as_ref()
                        .is_some_and(CallIdentity::is_resolved_possible_semantic_model)
                {
                    diagnostics.push(possible_family_match_diagnostic(
                        &value.report.outcome.file,
                        target.as_ref().expect("possible family has target"),
                        "exact_external_callee",
                    ));
                }
                expansions
            }
            (PipelineValue::Occurrence(value), QueryStep::CallShape) => call_cache
                .bindings
                .read_mut(&memo_attribution(analyzer), |memo| {
                    call_shape::call_shape_expansions_for_input(
                        analyzer,
                        semantic.as_mut(),
                        &row.traces,
                        value.file(),
                        value.row.range,
                        None,
                        None,
                        memo,
                        None,
                        isolated_rust_refinement,
                        call_shape_scalar_session.as_mut(),
                        receiver_facts,
                        budget,
                        limits,
                        cancellation,
                        diagnostics,
                        &mut call_cache.reporting.reported_suppressed_shapes,
                        cache_profile,
                        &mut row_exhausted,
                    )
                }),
            (PipelineValue::CallShape(value), QueryStep::CallResultUse) => {
                python_rule_facts::call_result_use_expansions(
                    analyzer,
                    environment_cache,
                    semantic
                        .as_mut()
                        .expect("semantic context exists for Python call-result-use steps"),
                    value,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::LambdaForwarding) => {
                python_rule_facts::lambda_forwarding_expansions(
                    analyzer,
                    seed,
                    semantic
                        .as_mut()
                        .expect("semantic context exists for Python lambda-forwarding steps"),
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonAssertionContext) => {
                python_rule_facts::python_assertion_context_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::TupleReturnAssignment) => {
                python_rule_facts::tuple_return_assignment_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    semantic
                        .as_mut()
                        .expect("semantic context exists for Python tuple assignment steps"),
                )
            }
            (
                PipelineValue::StructuralMatch(seed),
                QueryStep::PythonImplicitStringConcatenation,
            ) => python_rule_facts::implicit_string_concatenation_expansions(
                analyzer,
                environment_cache,
                seed,
            ),
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonFormatIssues) => {
                python_format_issues::expansions_for_seed(
                    analyzer,
                    seed,
                    environment_cache,
                    &mut python_format_syntax_cache,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonUrlConstruction) => {
                python_url_construction::expansions_for_seed(
                    analyzer,
                    seed,
                    environment_cache,
                    &mut python_format_syntax_cache,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonRaiseLegality) => {
                python_rule_facts::python_raise_legality_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    cancellation,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonSpecialMethodRaise) => {
                python_rule_facts::python_special_method_raise_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    semantic
                        .as_mut()
                        .expect("semantic context exists for special-method raise steps"),
                    cancellation,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::DecoratorBindings(filter)) => {
                let expansions = decorator_binding::expansions_for_seed(
                    analyzer,
                    seed,
                    &mut enclosing_declarations,
                    semantic.as_mut(),
                    diagnostics,
                    &mut guarded_path_sink,
                    cancellation,
                )
                .into_iter()
                .filter(|expansion| match &expansion.value {
                    PipelineValue::DecoratedParameter(value) => {
                        let keep = filter
                            .module
                            .as_deref()
                            .is_none_or(|module| value.row.module.as_deref() == Some(module))
                            && filter.imported_name.as_deref().is_none_or(|imported_name| {
                                value.row.imported_name.as_deref() == Some(imported_name)
                            });
                        if !keep && (value.row.completion != "complete" || value.row.coverage != "complete")
                            && let Some(unknown) = producer_unknown.as_deref_mut()
                        {
                            *unknown = true;
                        }
                        keep
                            // An annotation whose type is unproven may be the
                            // requested one: keep its incomplete row so the
                            // selection stays incomplete instead of empty.
                            && filter.annotation_type.as_deref().is_none_or(|annotation_type| {
                                value.row.annotation_fq_name.as_deref() == Some(annotation_type)
                                    || value.row.annotation_status.is_some_and(|status| {
                                        status != crate::analyzer::JavaAnnotationTypeStatus::Resolved
                                    })
                            })
                    }
                    _ => true,
                })
                .collect::<Vec<_>>();
                if expansions.iter().any(|expansion| {
                    matches!(
                        &expansion.value,
                        PipelineValue::DecoratedParameter(value)
                            if value.row.completion != "complete"
                                || value.row.coverage != "complete"
                    )
                }) && !diagnostics.iter().any(|diagnostic| {
                    diagnostic.code == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
                        && diagnostic.language == seed.language.config_label()
                        && diagnostic.message.as_str() == "decorator_bindings retained one or more parameter rows whose decorator binding or parameter-port identity is incomplete"
                }) {
                    push_diagnostic_with(diagnostics, || CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                undecided_call_sites: Default::default(),
                uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Provider),
                        related: Vec::new(),
                        source: None,
                        code: CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: seed.language.config_label(),
                        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("decorator_bindings retained one or more parameter rows whose decorator binding or parameter-port identity is incomplete"),
                    exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
                    }));
                }
                expansions
            }
            (PipelineValue::CallSite(site), QueryStep::CallShape) => {
                if !presentation::caller_revision_matches(analyzer, &site.0.file, site.8) {
                    diagnostics.push(incomplete_diagnostic(
                        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                        Incompleteness::Content,
                        "workspace",
                        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                            "call-shape caller source revision is unavailable or changed",
                        ),
                        Vec::new(),
                    ));
                    if let Some(unknown) = producer_unknown.as_deref_mut() {
                        *unknown = true;
                    }
                    release_input_row(row, input_reservation);
                    continue;
                }
                call_cache
                    .bindings
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        call_shape::call_shape_expansions_for_input(
                            analyzer,
                            semantic.as_mut(),
                            &row.traces,
                            &site.0.file,
                            site.0.range,
                            None,
                            None,
                            memo,
                            None,
                            isolated_rust_refinement,
                            call_shape_scalar_session.as_mut(),
                            receiver_facts,
                            budget,
                            limits,
                            cancellation,
                            diagnostics,
                            &mut call_cache.reporting.reported_suppressed_shapes,
                            cache_profile,
                            &mut row_exhausted,
                        )
                    })
            }
            (
                PipelineValue::StructuralMatch(seed),
                QueryStep::DispatchOutcome | QueryStep::DispatchTargets,
            ) => dispatch::dispatch_expansions_for_input(
                analyzer,
                semantic
                    .as_mut()
                    .expect("semantic context exists for semantic steps"),
                &row.traces,
                &seed.file,
                seed_range(seed),
                None,
                matches!(step, QueryStep::DispatchTargets),
                producer_unknown.as_deref_mut(),
            ),
            (
                PipelineValue::CallSite(site),
                QueryStep::DispatchOutcome | QueryStep::DispatchTargets,
            ) => dispatch::dispatch_expansions_for_input(
                analyzer,
                semantic
                    .as_mut()
                    .expect("semantic context exists for semantic steps"),
                &row.traces,
                &site.0.file,
                site.0.range,
                None,
                matches!(step, QueryStep::DispatchTargets),
                producer_unknown.as_deref_mut(),
            ),
            (
                PipelineValue::ReferenceSite(site),
                QueryStep::DispatchOutcome | QueryStep::DispatchTargets,
            ) => dispatch::dispatch_expansions_for_input(
                analyzer,
                semantic
                    .as_mut()
                    .expect("semantic context exists for semantic steps"),
                &row.traces,
                &site.file,
                site.range,
                None,
                matches!(step, QueryStep::DispatchTargets),
                producer_unknown.as_deref_mut(),
            ),
            (
                PipelineValue::Occurrence(value),
                QueryStep::DispatchOutcome | QueryStep::DispatchTargets,
            ) => dispatch::dispatch_expansions_for_input(
                analyzer,
                semantic
                    .as_mut()
                    .expect("semantic context exists for semantic steps"),
                &row.traces,
                value.file(),
                value.row.range,
                Some(value.row.ast_id()),
                matches!(step, QueryStep::DispatchTargets),
                producer_unknown.as_deref_mut(),
            ),
            (PipelineValue::Declaration(declaration), QueryStep::CallableSignature) => {
                callable_signature::callable_signature_expansions_for_declaration(
                    analyzer,
                    environment_cache,
                    declaration,
                    python_receiver_demand,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::LiteralOccurrences) => {
                literal_occurrences::expansions_for_seed(seed)
            }
            (PipelineValue::Declaration(declaration), QueryStep::CallableMetrics) => {
                callable_metrics::callable_metrics_expansions_for_declaration(
                    analyzer,
                    declaration,
                    callable_metrics_cache,
                )
            }
            (PipelineValue::CallableSignature(value), QueryStep::SignatureParameters) => {
                callable_signature::signature_parameter_expansions(value)
            }
            (PipelineValue::CallShape(value), QueryStep::CallArgumentGroups) => {
                call_shape::call_argument_group_expansions(value)
            }
            (PipelineValue::CallShape(value), QueryStep::CallResults) => semantic
                .as_mut()
                .map(|semantic| {
                    let outcome = &value.report.outcome;
                    semantic
                        .call_results_at_source(
                            &outcome.file,
                            outcome.range,
                            &outcome.site_id,
                            &outcome.site_ast_id,
                        )
                        .into_iter()
                        .map(|value| SemanticPipelineValue::CallResult(Box::new(value)))
                        .map(PipelineValue::Semantic)
                        .map(pipeline_expansion)
                        .collect()
                })
                .unwrap_or_default(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::CallResult(result)),
                QueryStep::ResultSubjectUses,
            ) => {
                let expanded = call_cache
                    .effects
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        let expanded = effects::result_subject_use_expansions(
                            workspace.expect(
                                "result-subject use expansion requires a semantic workspace",
                            ),
                            semantic
                                .as_mut()
                                .expect("semantic context exists for semantic steps"),
                            memo,
                            flow_state_cache,
                            limits,
                            cancellation,
                            result,
                        );
                        memo.reuse.join_in(expanded.reuse);
                        expanded
                    });
                expanded
                    .uses
                    .into_iter()
                    .map(|expanded| {
                        let mut row = expanded.row;
                        let certificate_count = expanded.assignment_conversions.len();
                        let conversion_witnesses = expanded
                            .assignment_conversions
                            .iter()
                            .map(|evidence| project_result_subject_assignment(result, evidence))
                            .collect::<Option<Vec<_>>>();
                        match conversion_witnesses {
                            Some(conversion_witnesses)
                                if conversion_witnesses.len() == certificate_count =>
                            {
                                row.conversion_witnesses = conversion_witnesses;
                            }
                            _ => {
                                row.conversion_witnesses.clear();
                                row.subject_id = None;
                                row.proof = "unproven";
                                row.completeness = "partial";
                                row.outcome = CodeQueryResultSubjectOutcome::Incomplete;
                                row.reason =
                                    Some("result_subject_assignment_witness_projection_incomplete");
                            }
                        }
                        if row.completeness != "complete" {
                            let code = match row.outcome {
                                CodeQueryResultSubjectOutcome::Cancelled => {
                                    CodeQueryDiagnosticCode::Cancelled
                                }
                                CodeQueryResultSubjectOutcome::BudgetExhausted => {
                                    CodeQueryDiagnosticCode::SemanticBudgetExhausted
                                }
                                _ => CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                            };
                            let message = brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
                                if code == CodeQueryDiagnosticCode::SemanticBudgetExhausted { brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE } else { 0 },
                                format_args!("result_subject_uses: {}", row.reason.unwrap_or("receiver partition is incomplete")),
                            );
                            if !diagnostics.iter().any(|diagnostic| {
                                diagnostic.code == code
                                    && diagnostic.language == row.language
                                    && diagnostic.message == message
                            }) {
                                push_diagnostic_with(diagnostics, || {
                                    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                                        origin_paths: DiagnosticOriginPaths::Global,
                                        ambiguity_sites: Vec::new(),
                                        has_non_utf8_refusal: false,
                                        refusal_sites: Default::default(),
                                        call_relation_facts: None,
                                        undecided_call_sites: Default::default(),
                                        uses_omissions: Vec::new(),
                                        incompleteness: match row.outcome {
                                            CodeQueryResultSubjectOutcome::Cancelled => {
                                                Incompleteness::Operational(
                                                    DerivationExecutionCause::Cancelled,
                                                )
                                            }
                                            CodeQueryResultSubjectOutcome::BudgetExhausted => {
                                                Incompleteness::Operational(
                                                    DerivationExecutionCause::Budget,
                                                )
                                            }
                                            _ => Incompleteness::Content,
                                        },
                                        related: Vec::new(),
                                        source: None,
                                        code,
                                        impact: CodeQueryDiagnosticImpact::Incomplete,
                                        branch: Vec::new(),
                                        language: row.language,
                                        message,
                                        exhausted_roots: Vec::new(),
                                        withheld_rows_path: None,
                                        step_index: None,
                                        step_op: None,
                                        no_rows_reason: None,
                                        cause_codes: Vec::new(),
                                    })
                                });
                            }
                        }
                        pipeline_expansion(PipelineValue::ResultSubjectUse(Box::new(
                            ResultSubjectUseValue {
                                row,
                                assignment_conversions: expanded.assignment_conversions,
                                file: result.file().clone(),
                            },
                        )))
                    })
                    .collect()
            }
            (PipelineValue::CallArgumentGroup(value), QueryStep::CallArguments) => {
                call_shape::call_argument_expansions(value)
            }
            (PipelineValue::CallShape(value), QueryStep::CallEffects) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::call_effect_expansions(
                        analyzer,
                        semantic
                            .as_mut()
                            .expect("semantic context exists for semantic steps"),
                        memo,
                        diagnostics,
                        value,
                    )
                }),
            (PipelineValue::CallShape(value), QueryStep::ResultContractCalls) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::result_contract_call_expansions(analyzer, memo, diagnostics, value)
                }),
            (PipelineValue::CallShape(value), QueryStep::CallResultContracts) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::call_result_contract_expansions(
                        analyzer,
                        workspace
                            .expect("result-contract validation requires a semantic workspace"),
                        semantic
                            .as_mut()
                            .expect("semantic context exists for semantic steps"),
                        memo,
                        flow_state_cache,
                        cancellation,
                        diagnostics,
                        value,
                    )
                }),
            (PipelineValue::CallShape(value), QueryStep::CallResultObligations) => call_cache
                .bindings
                .read_mut(&memo_attribution(analyzer), |bindings| {
                    call_cache
                        .effects
                        .read_mut(&memo_attribution(analyzer), |memo| {
                            effects::call_result_obligation_expansions(
                                analyzer,
                                semantic
                                    .as_mut()
                                    .expect("semantic context exists for semantic steps"),
                                memo,
                                environment_cache,
                                bindings,
                                diagnostics,
                                value,
                            )
                        })
                }),
            (PipelineValue::CallResultContract(value), QueryStep::ResultContractUses) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::result_contract_use_expansions(
                        analyzer,
                        workspace
                            .expect("result-contract validation requires a semantic workspace"),
                        semantic
                            .as_mut()
                            .expect("semantic context exists for semantic steps"),
                        memo,
                        flow_state_cache,
                        limits,
                        cancellation,
                        diagnostics,
                        value,
                    )
                }),
            (PipelineValue::CallResultContract(value), QueryStep::ResultContractOperationUses) => {
                call_cache
                    .effects
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        effects::result_contract_operation_use_expansions(
                            analyzer,
                            workspace
                                .expect("result-contract validation requires a semantic workspace"),
                            semantic
                                .as_mut()
                                .expect("semantic context exists for semantic steps"),
                            memo,
                            flow_state_cache,
                            limits,
                            cancellation,
                            diagnostics,
                            value,
                        )
                    })
            }
            (
                PipelineValue::CallResultContract(value),
                QueryStep::ResultContractFailureUses(filter),
            ) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::result_contract_failure_use_expansions(
                        analyzer,
                        workspace.expect("failure-use projection requires a semantic workspace"),
                        semantic
                            .as_mut()
                            .expect("semantic context exists for semantic steps"),
                        memo,
                        flow_state_cache,
                        cancellation,
                        diagnostics,
                        filter,
                        value,
                    )
                }),
            (PipelineValue::Declaration(declaration), QueryStep::ProcedureEffects) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::procedure_effect_expansions(
                        analyzer,
                        semantic
                            .as_mut()
                            .expect("semantic context exists for semantic steps"),
                        memo,
                        budget,
                        limits,
                        cancellation,
                        diagnostics,
                        cache_profile,
                        declaration,
                    )
                }),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::ProcedureEffects,
            ) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::procedure_effect_expansions_for_procedure(
                        analyzer,
                        semantic
                            .as_mut()
                            .expect("semantic context exists for semantic steps"),
                        memo,
                        budget,
                        limits,
                        cancellation,
                        diagnostics,
                        cache_profile,
                        procedure,
                    )
                }),
            // A candidate bound exactly and exhaustively to another identity
            // is a proven non-match, not missing evidence, so it does not
            // count toward the step-level rejection (#11323).
            (PipelineValue::CallBinding(value), QueryStep::ResolvedCall(filter)) => {
                let proven_different = resolved_call_proven_different(value, filter);
                let witnessed_candidate = match filter.proof {
                    ResolvedCallProof::Exact => !proven_different,
                    ResolvedCallProof::Declared => filter
                        .resolves_to
                        .effective_identity()
                        .is_some_and(|expected| {
                            value.site.model_callable_id.as_deref() == Some(expected)
                                || stable_model_identity_matches(
                                    value.site.model_id.as_deref(),
                                    &value.site.model_aliases,
                                    expected,
                                )
                        }),
                };
                if resolved_call_filter_matches(value, filter) {
                    if filter.resolves_to.is_resolved_possible_semantic_model() {
                        diagnostics.push(possible_family_match_diagnostic(
                            &value.site.report.file,
                            &filter.resolves_to,
                            "resolved_call",
                        ));
                    }
                    vec![pipeline_expansion(PipelineValue::CallBinding(
                        value.clone(),
                    ))]
                } else {
                    // A failed predicate alone is not a rejection proof. Retain
                    // only a unique complete target known to be different.
                    if proven_different {
                        if let Some(sink) = &call_cache.call_binding_receipts {
                            sink.reject(
                                value.file().clone(),
                                value.site.shape.report.outcome.range,
                            );
                        }
                    } else if witnessed_candidate {
                        let candidate = declared_default_candidate(value, filter);
                        let already_selected = candidate && output.last().is_some_and(|selected| {
                            matches!(&selected.value, PipelineValue::CallBinding(selected)
                                if DeclaredPositiveKey::of(selected) == DeclaredPositiveKey::of(value))
                        });
                        let defer = !already_selected
                            && !deferral_disabled
                            && candidate
                            && match defer_declared_default(
                                &mut deferred_defaults,
                                memory_budget,
                                seed_cache,
                                DeclaredPositiveKey::of(value),
                            ) {
                                Ok(()) => {
                                    let key = DeclaredPositiveKey::of(value);
                                    let site = UndecidedCallSite {
                                        file: key.file.clone(),
                                        source_identity: key.source_identity,
                                        call_range: key.range,
                                        actual_range: None,
                                        actual_id: None,
                                    };
                                    display_pool.record(
                                        memory_budget,
                                        site,
                                        call_binding_gap_location(value, key.range),
                                    );
                                    true
                                }
                                Err(exceeded) => {
                                    deferral_disabled = true;
                                    flush_deferred_defaults(
                                        &mut deferred_defaults,
                                        &mut filter_undecided,
                                        memory_budget,
                                        seed_cache,
                                        &mut witness_memory_loss,
                                        step,
                                    );
                                    push_witness_memory_budget_diagnostic(
                                        diagnostics,
                                        exceeded,
                                        "declared_default_defer",
                                    );
                                    analyzer.mark_execution_dependent();
                                    reuse.join_in(ReuseVerdict::ExecutionDependent(
                                        brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::BudgetRefusal,
                                    ));
                                    false
                                }
                            };
                        if !already_selected && !defer {
                            record_undecided_call(
                                &mut filter_undecided,
                                memory_budget,
                                seed_cache,
                                &mut witness_memory_loss,
                                value,
                                step,
                                &mut display_pool,
                            );
                        }
                    }
                    Vec::new()
                }
            }
            (
                PipelineValue::CallBinding(value),
                QueryStep::CallArgument(CallArgumentSelector::FormalAnnotationType(
                    annotation_type,
                )),
            ) => {
                if !call_argument_row_bound(value) {
                    if !call_argument_mapping_is_exhaustive(value) {
                        record_undecided_call(
                            &mut filter_undecided,
                            memory_budget,
                            seed_cache,
                            &mut witness_memory_loss,
                            value,
                            step,
                            &mut display_pool,
                        );
                    }
                    Vec::new()
                } else {
                    let decided = match value.site.target.as_ref() {
                        Some(target) => formal_annotations
                            .entry((
                                target.unit.source().clone(),
                                target.range.start_byte,
                                value
                                    .row()
                                    .formal_index
                                    .expect("an exactly bound actual has a formal index"),
                            ))
                            .or_insert_with(|| {
                                decorator_binding::formal_annotation_match(
                                    analyzer,
                                    value,
                                    annotation_type,
                                    cancellation,
                                )
                            })
                            .clone(),
                        None => decorator_binding::formal_annotation_match(
                            analyzer,
                            value,
                            annotation_type,
                            cancellation,
                        ),
                    };
                    match decided {
                        decorator_binding::FormalAnnotationMatch::Carries => {
                            vec![pipeline_expansion(PipelineValue::CallBinding(
                                value.clone(),
                            ))]
                        }
                        decorator_binding::FormalAnnotationMatch::Lacks => Vec::new(),
                        decorator_binding::FormalAnnotationMatch::Undecided(reason) => {
                            record_undecided_call(
                                &mut filter_undecided,
                                memory_budget,
                                seed_cache,
                                &mut witness_memory_loss,
                                value,
                                step,
                                &mut display_pool,
                            );
                            diagnostics.push(formal_annotation_undecided_diagnostic(
                                value,
                                annotation_type,
                                &reason,
                            ));
                            Vec::new()
                        }
                    }
                }
            }
            (PipelineValue::CallBinding(value), QueryStep::SiblingArgument { .. }) => {
                let key = Arc::as_ptr(&value.site.report);
                let (decision, reported) = sibling_decisions
                    .get_mut(&key)
                    .expect("binding decision prepared");
                let first_read = !*reported;
                *reported = true;
                let decision = Ok::<_, scalar_projection::SiteReadError>(decision.clone());
                match decision {
                    Ok(SiblingArgumentDecision::Match) => vec![pipeline_expansion(
                        PipelineValue::CallBinding(value.clone()),
                    )],
                    Ok(SiblingArgumentDecision::NoMatch) => Vec::new(),
                    Ok(SiblingArgumentDecision::ReadUnknown(reason)) => {
                        let cause = sibling_site_read_cause(&reason)
                            .expect("read unknown has an operational cause");
                        // dual-write: reuse
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        if first_read {
                            let mut diagnostic = super::incomplete_diagnostic(
                                CodeQueryDiagnosticCode::SemanticResultsOmitted,
                                Incompleteness::Operational(cause),
                                "workspace",
                                brokk_bifrost_core::bounded_prose!(
                                    "sibling_argument could not read typed site.value evidence: {reason:?}"
                                ),
                                Vec::new(),
                            );
                            diagnostic.origin_paths =
                                DiagnosticOriginPaths::single_file(value.file());
                            diagnostic.withheld_rows_path = attributed_rows_path(value.file());
                            if let Err(error) = retain_charged_read_diagnostic(
                                diagnostics,
                                diagnostic,
                                memory_budget,
                                seed_cache,
                            ) {
                                push_memory_budget_diagnostic(
                                    diagnostics,
                                    error,
                                    "sibling_argument",
                                );
                                return (Vec::new(), output_reservation, true, false);
                            }
                        }
                        Vec::new()
                    }
                    Ok(SiblingArgumentDecision::ContentUnknown) => {
                        record_undecided_call(
                            &mut filter_undecided,
                            memory_budget,
                            seed_cache,
                            &mut witness_memory_loss,
                            value,
                            step,
                            &mut display_pool,
                        );
                        Vec::new()
                    }
                    Err(scalar_projection::SiteReadError::Memory(error)) => {
                        push_memory_budget_diagnostic(diagnostics, error, "sibling_argument");
                        // dual-write: reuse
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        return (Vec::new(), output_reservation, true, false);
                    }
                    Err(
                        scalar_projection::SiteReadError::Cancelled
                        | scalar_projection::SiteReadError::Halted,
                    ) => {
                        // dual-write: reuse
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        return (Vec::new(), output_reservation, true, false);
                    }
                }
            }
            (PipelineValue::CallBinding(value), QueryStep::CallArgument(selector)) => {
                if call_argument_filter_matches(value, selector) {
                    vec![pipeline_expansion(PipelineValue::CallBinding(
                        value.clone(),
                    ))]
                } else {
                    if !call_argument_mapping_is_exhaustive(value) {
                        record_undecided_call(
                            &mut filter_undecided,
                            memory_budget,
                            seed_cache,
                            &mut witness_memory_loss,
                            value,
                            step,
                            &mut display_pool,
                        );
                    }
                    if let CallArgumentSelector::FormalName(name) = selector
                        && call_argument_row_bound(value)
                        && value.row().formal_name.is_none()
                    {
                        record_undecided_call(
                            &mut filter_undecided,
                            memory_budget,
                            seed_cache,
                            &mut witness_memory_loss,
                            value,
                            step,
                            &mut display_pool,
                        );
                        diagnostics.push(formal_name_unrecorded_diagnostic(value, name));
                    }
                    Vec::new()
                }
            }
            (PipelineValue::CallBinding(value), QueryStep::CppBadStrncpySize) => {
                cpp_range_relations::bad_strncpy_size_expansions(
                    analyzer,
                    value,
                    cancellation,
                    diagnostics,
                )
            }
            (
                PipelineValue::CallBinding(value),
                QueryStep::CppNetworkToHostFunctionAsArrayBound,
            ) => cpp_range_relations::network_to_host_function_as_array_bound_expansions(
                analyzer,
                value,
                cancellation,
                diagnostics,
            ),
            (PipelineValue::CallBinding(value), QueryStep::CppNonConstantFormat) => {
                cpp_format::format_rule_expansions(
                    analyzer,
                    value,
                    cpp_format::FormatRule::NonConstant,
                    diagnostics,
                )
            }
            (PipelineValue::CallBinding(value), QueryStep::CppWrongNumberFormatArguments) => {
                cpp_format::format_rule_expansions(
                    analyzer,
                    value,
                    cpp_format::FormatRule::WrongNumber,
                    diagnostics,
                )
            }
            (PipelineValue::CallBinding(value), QueryStep::CppTooManyFormatArguments) => {
                cpp_format::format_rule_expansions(
                    analyzer,
                    value,
                    cpp_format::FormatRule::TooMany,
                    diagnostics,
                )
            }
            (PipelineValue::CallBinding(value), QueryStep::CppWrongTypeFormatArgument) => {
                cpp_format::format_rule_expansions(
                    analyzer,
                    value,
                    cpp_format::FormatRule::WrongType,
                    diagnostics,
                )
            }
            (PipelineValue::CallBinding(value), QueryStep::CppNonPortablePrintf) => {
                cpp_format::format_rule_expansions(
                    analyzer,
                    value,
                    cpp_format::FormatRule::NonPortable,
                    diagnostics,
                )
            }
            (PipelineValue::CallBinding(value), QueryStep::CppOverflowingSnprintf) => {
                cpp_format::format_rule_expansions(
                    analyzer,
                    value,
                    cpp_format::FormatRule::OverflowingSnprintf,
                    diagnostics,
                )
            }
            // `resolved_value` decides each candidate itself: a candidate whose
            // identity it cannot prove records its own incomplete diagnostic,
            // and one that resolves exactly to another identity is a proven
            // non-match. Neither counts toward the step-level rejection, which
            // would otherwise turn a clean near miss inconclusive (#8300).
            (PipelineValue::CallBinding(value), QueryStep::ResolvedValue(filter)) => {
                resolved_value::call_binding_expansions(
                    analyzer,
                    environment_cache,
                    value,
                    filter,
                    cancellation,
                    diagnostics,
                    &mut resolved_value_failed_languages,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::ResolvedValue(filter)) => {
                resolved_value::structural_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    resolved_value_context
                        .as_mut()
                        .expect("resolved value step has a context"),
                    filter,
                    cancellation,
                    diagnostics,
                    &mut resolved_value_failed_languages,
                )
            }
            (PipelineValue::File(file), QueryStep::OccurrencesIn(filter)) => {
                occurrence_expansions_for_file(
                    analyzer,
                    occurrence_cache,
                    file,
                    filter,
                    None,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::LexicalScope(scope), QueryStep::OccurrencesIn(filter)) => {
                occurrence_expansions_in_scope(
                    analyzer,
                    occurrence_cache,
                    scope,
                    filter,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::OccurrencesIn(filter)) => {
                // Containment is the arena's own pre-order subtree interval,
                // not a byte-range comparison: facts are stored in pre-order,
                // so a node's descendants are exactly `node..subtree_end`.
                let containing = OccurrenceSubtree {
                    content_identity: seed.facts.source_identity(),
                    root: seed.fact_match.node,
                    subtree_end: seed.facts.node(seed.fact_match.node).subtree_end,
                };
                occurrence_expansions_for_file(
                    analyzer,
                    occurrence_cache,
                    &seed.file,
                    filter,
                    Some(containing),
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::CallShape(shape), QueryStep::OccurrencesIn(filter)) => {
                // A filtered call shape retains the structural seed that
                // produced it. Use the exact call-site subtree so a generic
                // call-kind filter can be composed with lexical binding
                // joins without falling back to source-text matching.
                let containing = shape.seed.as_ref().map(|seed| OccurrenceSubtree {
                    content_identity: seed.facts.source_identity(),
                    root: seed.fact_match.node,
                    subtree_end: seed.facts.node(seed.fact_match.node).subtree_end,
                });
                let containing = containing.or_else(|| {
                    let facts = shape.facts.as_ref()?;
                    let node = facts
                        .nodes()
                        .iter()
                        .enumerate()
                        .find(|(_, node)| {
                            node.kind.satisfies(NormalizedKind::Call)
                                && node.range == shape.report.outcome.range
                        })
                        .map(|(node, _)| node as u32)?;
                    Some(OccurrenceSubtree {
                        content_identity: facts.source_identity(),
                        root: node,
                        subtree_end: facts.node(node).subtree_end,
                    })
                });
                occurrence_expansions_for_file(
                    analyzer,
                    occurrence_cache,
                    &shape.report.outcome.file,
                    filter,
                    containing,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::OccurrencesOf(filter)) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let (expansions, occurrence_exhausted) = occurrences_of_declaration(
                    analyzer,
                    declaration,
                    filter,
                    indexed,
                    reference_cache,
                    environment_cache,
                    occurrence_cache,
                    budget,
                    limits,
                    diagnostics,
                    max_pipeline_rows.saturating_sub(budget.pipeline_rows),
                    cancellation,
                    cache_profile,
                );
                row_exhausted = occurrence_exhausted;
                expansions
            }
            (PipelineValue::Occurrence(value), QueryStep::OccurrenceTarget) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                match &value.row.target {
                    OccurrenceTarget::Resolved(units) => units
                        .iter()
                        .filter_map(|unit| indexed.get(analyzer, unit))
                        .map(|declaration| {
                            pipeline_expansion(PipelineValue::Declaration(declaration))
                        })
                        .collect(),
                    OccurrenceTarget::Unresolved(_) if value.row.target.is_undecided() => {
                        if !record_occurrence_target_undecided(
                            &mut occurrence_target_groups,
                            memory_budget,
                            seed_cache,
                            &value.row,
                            analyzer,
                            diagnostics,
                            reuse,
                        ) {
                            row_exhausted = true;
                        }
                        Vec::new()
                    }
                    OccurrenceTarget::None
                    | OccurrenceTarget::Lexical(_)
                    | OccurrenceTarget::ModeledExternal(_)
                    | OccurrenceTarget::Unresolved(_) => Vec::new(),
                    // Unreachable in practice: a plan carrying this step
                    // derives targets. Stated rather than folded into the
                    // empty arm so a future plan that forgets to ask cannot
                    // silently read "not attempted" as "resolves to nothing".
                    OccurrenceTarget::NotDerived => {
                        debug_assert!(false, "an occurrence-target step requires derived targets");
                        Vec::new()
                    }
                }
            }
            (PipelineValue::Binding(value), QueryStep::ScopeOf) => {
                vec![pipeline_expansion(PipelineValue::LexicalScope(
                    ScopeValue {
                        file: value.file.clone(),
                        result: Arc::clone(&value.result),
                        index: value.row().declaring_scope,
                    },
                ))]
            }
            (PipelineValue::Occurrence(value), QueryStep::ScopeOf) => scope_of_position(
                analyzer,
                environment_cache,
                &value.row.file,
                value.row.range.start_byte,
                diagnostics,
            ),
            (PipelineValue::StructuralMatch(seed), QueryStep::ScopeOf) => scope_of_position(
                analyzer,
                environment_cache,
                &seed.file,
                seed.facts.node(seed.fact_match.node).range.start_byte,
                diagnostics,
            ),
            (PipelineValue::LexicalScope(value), QueryStep::ScopeAncestors) => {
                // `scope_ancestry` returns the scope itself first; the step is
                // documented as excluding it, so the chain is skipped by one.
                value
                    .result
                    .scope_ancestry(value.index)
                    .into_iter()
                    .skip(1)
                    .map(|index| {
                        pipeline_expansion(PipelineValue::LexicalScope(ScopeValue {
                            file: value.file.clone(),
                            result: Arc::clone(&value.result),
                            index,
                        }))
                    })
                    .collect()
            }
            (PipelineValue::LexicalScope(value), QueryStep::BindingsIn(filter)) => {
                environment_cache.report_completeness(
                    &value.file,
                    &value.result,
                    environment::BINDING_QUERY_AXES,
                    diagnostics,
                );
                environment::select_bindings(&value.result, filter)
                    .filter(|index| value.result.bindings[*index].declaring_scope == value.index)
                    .map(|index| {
                        pipeline_expansion(PipelineValue::Binding(BindingValue {
                            file: value.file.clone(),
                            result: Arc::clone(&value.result),
                            index,
                            shadowed: false,
                            reached_from: None,
                        }))
                    })
                    .collect()
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::BindingsIn(filter)) => {
                // Containment over a structural match is the arena's own
                // pre-order subtree interval on the *binder token*, so a
                // binding is inside a match exactly when its declaring token is.
                let node = seed.facts.node(seed.fact_match.node);
                let (start, end) = (node.range.start_byte, node.range.end_byte);
                let result = environment_cache.environment_for(analyzer, &seed.file);
                environment_cache.report_completeness(
                    &seed.file,
                    &result,
                    environment::BINDING_QUERY_AXES,
                    diagnostics,
                );
                environment::select_bindings(&result, filter)
                    .filter(|index| {
                        let row = &result.bindings[*index];
                        row.range.start_byte >= start && row.range.end_byte <= end
                    })
                    .map(|index| {
                        pipeline_expansion(PipelineValue::Binding(BindingValue {
                            file: seed.file.clone(),
                            result: Arc::clone(&result),
                            index,
                            shadowed: false,
                            reached_from: None,
                        }))
                    })
                    .collect()
            }
            (PipelineValue::Occurrence(value), QueryStep::BindingOf(options)) => {
                binding_of_expansions(
                    analyzer,
                    environment_cache,
                    &value.row,
                    options.include_shadowed,
                    true,
                    diagnostics,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::PythonBuiltinIdentity) => {
                python_rule_facts::builtin_identity_expansions(
                    analyzer,
                    environment_cache,
                    builtin_definitions
                        .as_mut()
                        .expect("prepared for the builtin-identity step"),
                    value,
                    cancellation,
                    max_step_outputs
                        .saturating_sub(output.len())
                        .min(max_pipeline_rows.saturating_sub(budget.pipeline_rows)),
                    diagnostics,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::PythonUninitializedVariable) => {
                let (Some(workspace), Some(semantic)) = (workspace, semantic.as_mut()) else {
                    unreachable!("semantic query steps require a workspace-backed context");
                };
                python_rule_facts::uninitialized_variable_expansions(
                    analyzer,
                    workspace,
                    semantic,
                    flow_state_cache,
                    environment_cache,
                    value,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonRaiseNotImplemented) => {
                python_rule_facts::raise_not_implemented_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    diagnostics,
                )
            }
            (PipelineValue::Binding(value), QueryStep::BindingOccurrence) => {
                binding_occurrence_expansions(
                    analyzer,
                    occurrence_cache,
                    value,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::Binding(value), QueryStep::BindingUses) => binding_uses_expansions(
                analyzer,
                occurrence_cache,
                environment_cache,
                value,
                cancellation,
                diagnostics,
                &mut row_exhausted,
            ),
            (PipelineValue::Binding(value), QueryStep::PythonVariableOf) => {
                python_variables::variable_of_binding_expansions(
                    analyzer,
                    environment_cache,
                    value,
                    diagnostics,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::PythonVariableOf) => {
                python_variables::variable_of_occurrence_expansions(
                    analyzer,
                    environment_cache,
                    value,
                    diagnostics,
                )
            }
            (PipelineValue::PythonRuleFact(value), QueryStep::PythonVariableDefinitions) => {
                python_variables::definitions(value)
            }
            (PipelineValue::PythonRuleFact(value), QueryStep::PythonVariableUses) => {
                python_variables::uses(value)
            }
            (PipelineValue::PythonRuleFact(value), QueryStep::PythonVariablePeers) => {
                python_variables::variable_peer_expansions(
                    analyzer,
                    environment_cache,
                    value,
                    diagnostics,
                )
            }
            (PipelineValue::PythonRuleFact(value), QueryStep::PythonVariableNestedLoops) => {
                python_variables::nested_loop_expansions(value)
            }
            (PipelineValue::Occurrence(value), QueryStep::CandidatesOf(filter)) => {
                candidate_expansions(
                    analyzer,
                    environment_cache,
                    &value.row,
                    filter,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                    producer_unknown.as_deref_mut(),
                    &mut occurrence_target_groups,
                    memory_budget,
                    seed_cache,
                    reuse,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::CandidateHierarchy) => {
                candidate_hierarchy_expansions(
                    analyzer,
                    environment_cache,
                    &value.row,
                    cancellation,
                    &mut row_exhausted,
                    trace_gaps,
                )
            }
            (
                PipelineValue::Declaration(declaration),
                QueryStep::MemberFamily | QueryStep::FamilyEdges,
            ) => member_family::member_family_expansions_for_declaration(
                analyzer,
                declaration,
                cancellation,
                matches!(step, QueryStep::FamilyEdges),
                diagnostics,
            ),
            (PipelineValue::Declaration(declaration), QueryStep::PythonOverrideSignatures) => {
                python_class_hierarchy::python_override_signature_expansions_for_declaration(
                    analyzer,
                    declaration,
                    cancellation,
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::PythonDocumentation) => {
                python_rule_facts::documentation_expansions(
                    analyzer,
                    environment_cache,
                    declaration,
                    script_modules
                        .get(declaration.unit.source())
                        .copied()
                        .unwrap_or("unknown"),
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::PythonUselessClass) => {
                python_rule_facts::useless_class_expansions(
                    analyzer,
                    environment_cache,
                    declaration,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::PythonAttributeShadowsMethod) => {
                python_attribute_shadow::expansions(
                    analyzer,
                    environment_cache,
                    declaration,
                    cancellation,
                )
            }
            (
                PipelineValue::Declaration(declaration),
                QueryStep::PythonModificationOfDefaultValue,
            ) => python_mutable_default::expansions(
                analyzer,
                environment_cache,
                declaration,
                cancellation,
            ),
            (PipelineValue::Declaration(declaration), QueryStep::PythonOverlyComplexDelete) => {
                let Some(semantic) = semantic.as_mut() else {
                    unreachable!("semantic query steps require a workspace-backed context");
                };
                let procedures = semantic.cfg().procedure_of_declaration(declaration);
                call_cache
                    .bindings
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        python_rule_facts::overly_complex_delete_expansions(
                            analyzer,
                            environment_cache,
                            semantic,
                            memo,
                            declaration,
                            &procedures,
                            cancellation,
                            diagnostics,
                        )
                    })
            }
            (
                PipelineValue::Declaration(declaration),
                QueryStep::ClassHierarchy
                | QueryStep::ClassBases
                | QueryStep::ClassMro
                | QueryStep::MroMembers
                | QueryStep::PythonOverrides,
            ) => python_class_hierarchy::python_hierarchy_expansions_for_declaration(
                analyzer,
                environment_cache,
                declaration,
                step.clone(),
                cancellation,
            ),
            (PipelineValue::Declaration(declaration), QueryStep::PythonCallRelations) => {
                let file = declaration.unit.source();
                let demand = *family_demand.get_or_insert_with(|| {
                    python_call_relations::family_demand(
                        analyzer,
                        declaration,
                        &row,
                        diagnostic_relevance_predicates,
                    )
                });
                match receiver::receiver_facts_for_pipeline_row(
                    analyzer,
                    &row.traces,
                    file,
                    receiver_facts,
                    budget,
                    limits,
                    cancellation,
                    diagnostics,
                    cache_profile,
                ) {
                    PipelineReceiverFacts::Available(facts, _) => {
                        python_call_relations::expansions_for_declaration(
                            analyzer,
                            declaration,
                            &facts,
                            demand,
                            semantic
                                .as_mut()
                                .expect("Python call relations require semantic dispatch"),
                            occurrence_cache,
                            environment_cache,
                            cancellation,
                            diagnostics,
                        )
                    }
                    PipelineReceiverFacts::Unavailable => python_call_relations::unavailable_facts(
                        analyzer,
                        declaration,
                        "unsupported_call_shape",
                        demand,
                    ),
                    PipelineReceiverFacts::Halted => {
                        row_exhausted = true;
                        python_call_relations::unavailable_facts(
                            analyzer,
                            declaration,
                            "visit_limit",
                            demand,
                        )
                    }
                }
            }
            (PipelineValue::Occurrence(value), QueryStep::CallableApplicability) => {
                applicability::callable_applicability_expansions(
                    analyzer,
                    environment_cache,
                    &value.row,
                    cancellation,
                    &mut row_exhausted,
                    producer_unknown.as_deref_mut(),
                    trace_gaps,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::OverloadSelection) => {
                applicability::overload_selection_expansions(
                    analyzer,
                    environment_cache,
                    &value.row,
                    cancellation,
                    &mut row_exhausted,
                    trace_gaps,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::MemberSelection) => {
                member_selection_expansions(
                    analyzer,
                    environment_cache,
                    &value.row,
                    cancellation,
                    &mut row_exhausted,
                    trace_gaps,
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::EdgesOf(filter)) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                inverse_edge_expansions(
                    analyzer,
                    edge_cache,
                    environment_cache,
                    indexed,
                    declaration,
                    filter,
                    cancellation,
                    budget,
                    limits,
                    diagnostics,
                    producer_unknown.as_deref_mut(),
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::EdgesFrom(filter)) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                forward_edge_expansions(
                    analyzer,
                    edge_cache,
                    environment_cache,
                    indexed,
                    value,
                    filter,
                    cancellation,
                    budget,
                    limits,
                    diagnostics,
                    &mut row_exhausted,
                    producer_unknown.as_deref_mut(),
                )
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::NilnessOperations,
            ) => {
                let receiver_facts = receiver::receiver_facts_for_pipeline_row(
                    analyzer,
                    &row.traces,
                    procedure.file(),
                    receiver_facts,
                    budget,
                    limits,
                    cancellation,
                    diagnostics,
                    cache_profile,
                );
                let facts = match receiver_facts {
                    receiver::PipelineReceiverFacts::Available(facts, _) => Some(facts),
                    receiver::PipelineReceiverFacts::Unavailable => None,
                    receiver::PipelineReceiverFacts::Halted => {
                        row_exhausted = true;
                        None
                    }
                };
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    row_exhausted = true;
                    push_cancelled_diagnostic(diagnostics);
                }
                if row_exhausted {
                    Vec::new()
                } else {
                    let expansions =
                        call_cache
                            .effects
                            .read_mut(&memo_attribution(analyzer), |memo| {
                                effects::nilness_operation_expansions(
                                    analyzer,
                                    workspace
                                        .expect("nilness operations require a semantic workspace"),
                                    semantic
                                        .as_mut()
                                        .expect("semantic context exists for nilness operations"),
                                    memo,
                                    flow_state_cache,
                                    limits,
                                    cancellation,
                                    diagnostics,
                                    procedure,
                                    facts.as_deref(),
                                )
                            });
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        row_exhausted = true;
                        push_cancelled_diagnostic(diagnostics);
                        Vec::new()
                    } else {
                        expansions
                    }
                }
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::SwitchCoverage,
            ) => effects::switch_coverage_expansions(procedure),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::AssignmentRelations(filter),
            ) => assignment_relations::assignment_relation_expansions(
                workspace.expect("assignment relations require a semantic workspace"),
                semantic
                    .as_mut()
                    .expect("semantic context exists for assignment relations"),
                flow_state_cache,
                environment_cache,
                cancellation,
                diagnostics,
                procedure,
                filter,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::DetachedTaskTransfers,
            ) => effects::detached_task_transfer_expansions(
                semantic
                    .as_mut()
                    .expect("semantic context exists for detached task transfers"),
                procedure,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::StateEventsOf(filter),
            ) => state_event_expansions(
                workspace.expect("flow-state steps require a semantic workspace"),
                semantic
                    .as_mut()
                    .expect("semantic context exists for flow-state steps"),
                flow_state_cache,
                procedure,
                filter,
                cancellation,
                diagnostics,
            ),
            (PipelineValue::Declaration(declaration), QueryStep::StateEventsOf(filter)) => {
                let procedures = semantic
                    .as_mut()
                    .expect("CFG query service exists for semantic steps")
                    .cfg()
                    .procedure_of_declaration(declaration);
                // A class seed reaches only its constructors, and other
                // non-callable seeds reach no procedure, so neither answer
                // covers the declaration's state events in other procedures.
                if !declaration.unit.is_callable() {
                    let file = declaration.unit.source();
                    let mut diagnostic = super::incomplete_diagnostic(
                        CodeQueryDiagnosticCode::FlowStateDerivationIncomplete,
                        Incompleteness::Content,
                        crate::analyzer::common::language_for_file(file).config_label(),
                        brokk_bifrost_core::bounded_prose!(
                            "{}: state_events_of evaluates only a callable declaration's own procedures, or a class's constructors; it did not evaluate state events about declaration {} ({:?}) in other procedures",
                            rel_path_string(file),
                            declaration.unit.fq_name(),
                            declaration.unit.kind()
                        ),
                        Vec::new(),
                    );
                    diagnostic.withheld_rows_path = Some(rel_path_string(file));
                    diagnostics.push(diagnostic);
                }
                let workspace = workspace.expect("flow-state steps require a semantic workspace");
                procedures
                    .iter()
                    .flat_map(|procedure| {
                        state_event_expansions(
                            workspace,
                            semantic
                                .as_mut()
                                .expect("semantic context exists for flow-state steps"),
                            flow_state_cache,
                            procedure,
                            filter,
                            cancellation,
                            diagnostics,
                        )
                    })
                    .collect()
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::ProgramPoint(point)),
                QueryStep::SelectedPropertyRelationsOf,
            ) => row_relations::selected_property_relation_expansions(
                workspace.expect("selected property relations require a semantic workspace"),
                semantic
                    .as_mut()
                    .expect("selected property relations require semantic context"),
                flow_state_cache,
                point,
                cancellation,
                diagnostics,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::FlowRelationsOf(filter),
            ) => flow_relation_expansions(
                workspace.expect("flow-state steps require a semantic workspace"),
                semantic
                    .as_mut()
                    .expect("semantic context exists for flow-state steps"),
                flow_state_cache,
                procedure,
                filter,
                cancellation,
                diagnostics,
            ),
            (PipelineValue::StateEvent(value), QueryStep::FlowRelationsOf(filter)) => {
                flow_relations_of_event(analyzer, value, filter, flow_state_cache, diagnostics)
            }
            (PipelineValue::StateEvent(value), QueryStep::BindingInitializerCallsOf) => {
                row_relations::binding_initializer_call_expansions(
                    workspace
                        .expect("binding initializer projection requires a semantic workspace"),
                    value,
                    cancellation,
                    diagnostics,
                )
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::ControlRelations(filter),
            ) => {
                control_expansion_subject = Some((
                    procedure.wire_id(),
                    crate::analyzer::common::language_for_file(procedure.file()),
                ));
                let relations = match reaches_demand {
                    Some((request, applied)) => {
                        let token = cancellation.cloned().unwrap_or_default();
                        let result = match request {
                            Ok(demand) => control_relation_cache.for_demand(
                                &procedure.handle,
                                procedure.wire_path(),
                                analyzer.project().analysis_generation(),
                                demand,
                                &token,
                                memory_budget,
                            ),
                            Err(exceeded) => Err(*exceeded),
                        };
                        match result {
                            Ok(relations) => {
                                applied.set(true);
                                relations
                            }
                            Err(exceeded) => {
                                analyzer.mark_execution_dependent();
                                reuse.join_in(EXECUTION_DEPENDENT);
                                push_memory_budget_diagnostic(
                                    diagnostics,
                                    exceeded,
                                    "control_reaches_demand",
                                );
                                exhausted = true;
                                break 'rows;
                            }
                        }
                    }
                    None => control_relation_cache.for_procedure(
                        analyzer,
                        semantic
                            .as_mut()
                            .expect("control relations require semantic context"),
                        procedure,
                        analyzer.project().analysis_generation(),
                        filter,
                        cancellation,
                    ),
                };
                control_expansions = Some(control_relation_expansions(
                    analyzer,
                    control_relation_cache,
                    procedure,
                    filter,
                    relations,
                    cancellation,
                    diagnostics,
                ));
                Vec::new()
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::FailureHandlerState) => {
                failure_handler_state::failure_handler_state_expansions(
                    analyzer,
                    workspace,
                    failure_handler_state_cache,
                    seed,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::BranchRelations(filter)) => {
                branch_relations::branch_relation_expansions(
                    analyzer,
                    workspace,
                    semantic,
                    branch_relation_cache,
                    environment_cache,
                    seed,
                    filter,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::DirectivesOf) => {
                directives::expansions(
                    analyzer,
                    &seed.file,
                    Some(seed.facts.node(seed.fact_match.node).range),
                    cancellation,
                    budget,
                    limits,
                    Some(&seed.facts),
                    None,
                    &mut directive_syntax_cache,
                    &mut directive_declaration_indexes,
                    receiver_facts,
                    memory_budget,
                    seed_cache,
                    &mut row_exhausted,
                    diagnostics,
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::DirectivesOf) => {
                directives::expansions(
                    analyzer,
                    declaration.unit.source(),
                    Some(declaration.range),
                    cancellation,
                    budget,
                    limits,
                    None,
                    Some(&declaration.unit),
                    &mut directive_syntax_cache,
                    &mut directive_declaration_indexes,
                    receiver_facts,
                    memory_budget,
                    seed_cache,
                    &mut row_exhausted,
                    diagnostics,
                )
            }
            (PipelineValue::File(file), QueryStep::DirectivesOf) => directives::expansions(
                analyzer,
                file,
                None,
                cancellation,
                budget,
                limits,
                None,
                None,
                &mut directive_syntax_cache,
                &mut directive_declaration_indexes,
                receiver_facts,
                memory_budget,
                seed_cache,
                &mut row_exhausted,
                diagnostics,
            ),
            (PipelineValue::StructuralMatch(seed), QueryStep::CppExpressions) => {
                cpp_expressions::expansions_for_seed(analyzer, cpp_expression_cache, seed)
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CppInconsistentLoopDirection) => {
                cpp_range_relations::inconsistent_loop_direction_expansions(
                    analyzer,
                    seed,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CppUnsafeArrayForDaysOfTheYear) => {
                cpp_range_relations::unsafe_array_for_days_of_the_year_expansions(
                    analyzer,
                    seed,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CppProvenance(filter)) => {
                provenance::provenance_expansions(
                    workspace,
                    semantic,
                    seed,
                    filter,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::CallBinding(value), QueryStep::CppProvenance(filter)) => {
                provenance::provenance_expansions_for_call_binding(
                    workspace,
                    semantic,
                    value,
                    filter,
                    cancellation,
                    diagnostics,
                )
            }
            (
                seed,
                QueryStep::ValueTransfers {
                    direction,
                    port,
                    depth,
                },
            ) => guarded_paths::value_transfers::execute_value_transfers(
                analyzer,
                token,
                semantic.as_mut(),
                budget,
                limits,
                cancellation,
                diagnostics,
                &mut guarded_path_sink,
                seed,
                *direction,
                *port,
                *depth,
            )
            .into_iter()
            .map(pipeline_expansion)
            .collect(),
            (seed, QueryStep::ContractCases { kind, depth }) => {
                guarded_paths::contract_cases::execute_contract_cases(
                    analyzer,
                    token,
                    workspace,
                    semantic.as_mut(),
                    flow_state_cache,
                    budget,
                    limits,
                    cancellation,
                    diagnostics,
                    &mut guarded_path_sink,
                    seed,
                    *kind,
                    *depth,
                )
                .into_iter()
                .map(pipeline_expansion)
                .collect()
            }
            (
                seed,
                QueryStep::GuardedPaths {
                    direction,
                    event,
                    depth,
                },
            ) => guarded_paths::execute_guarded_paths(
                analyzer,
                token,
                workspace,
                semantic.as_mut(),
                flow_state_cache,
                budget,
                limits,
                cancellation,
                diagnostics,
                &mut guarded_path_sink,
                seed,
                *direction,
                *event,
                *depth,
            )
            .into_iter()
            .map(pipeline_expansion)
            .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::LoopRelations,
            ) => loop_relations::loop_relation_expansions(
                workspace.expect("loop relations require a semantic workspace"),
                semantic
                    .as_mut()
                    .expect("loop relations require semantic context"),
                flow_state_cache,
                cancellation,
                diagnostics,
                procedure,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::StatementReachability,
            ) => statement_reachability::statement_reachability_expansions(
                workspace.expect("statement reachability requires a semantic workspace"),
                cancellation,
                diagnostics,
                procedure,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::PendingCleanupFlows,
            ) => pending_cleanup_flow::pending_cleanup_flow_expansions(
                analyzer,
                procedure,
                cancellation,
                diagnostics,
                reuse,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::GuardsOf,
            ) => guard_expansions(procedure, diagnostics),
            (PipelineValue::File(file), QueryStep::TargetOf) => {
                build_target_expansions(topology_cache, analyzer, file, diagnostics)
            }
            (PipelineValue::File(file), QueryStep::FileTargetOwnershipOf) => {
                match topology_rows::file_target_ownership_of(
                    topology_cache,
                    analyzer,
                    file,
                    memory_budget,
                    seed_cache,
                    diagnostics,
                ) {
                    Ok(values) => values
                        .into_iter()
                        .map(|value| {
                            pipeline_expansion(PipelineValue::FileTargetOwnership(Box::new(value)))
                        })
                        .collect(),
                    Err(exceeded) => {
                        push_memory_budget_diagnostic(
                            diagnostics,
                            exceeded,
                            "file_target_ownership_of",
                        );
                        // dual-write: reuse
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        row_exhausted = true;
                        Vec::new()
                    }
                }
            }
            (PipelineValue::File(file), QueryStep::SourceSetOf) => {
                source_set_expansions(topology_cache, analyzer, file, diagnostics)
            }
            (PipelineValue::File(file), QueryStep::BuildConfigurationOf) => {
                build_configuration_expansions(topology_cache, analyzer, token, file, diagnostics)
            }
            (PipelineValue::BuildTarget(target), QueryStep::TopologyEdgesOf) => {
                topology_edge_expansions(analyzer, topology_cache, target, diagnostics)
            }
            (PipelineValue::File(file), QueryStep::RewritePathsOf(filter)) => {
                rewrite_path_expansions(
                    analyzer,
                    rewrite_path_cache,
                    file,
                    filter,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::FlowRelation(value), QueryStep::FlowSource) => {
                vec![pipeline_expansion(PipelineValue::StateEvent(Box::new(
                    value.endpoint(false),
                )))]
            }
            (PipelineValue::FlowRelation(value), QueryStep::FlowTarget) => {
                vec![pipeline_expansion(PipelineValue::StateEvent(Box::new(
                    value.endpoint(true),
                )))]
            }
            (PipelineValue::ReferenceEdge(value), QueryStep::EdgeTarget) => {
                vec![pipeline_expansion(PipelineValue::Declaration(
                    value.target.clone(),
                ))]
            }
            (PipelineValue::ResolutionCandidate(value), QueryStep::CandidateTarget) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                environment::candidate_unit(&value.candidate.candidate)
                    .and_then(|unit| indexed.get(analyzer, unit))
                    .map(|declaration| {
                        vec![pipeline_expansion(PipelineValue::Declaration(declaration))]
                    })
                    .unwrap_or_default()
            }
            (PipelineValue::GenerationSite(value), QueryStep::Generates) => {
                let result = &value.result;
                value
                    .row()
                    .generated
                    .iter()
                    .filter_map(|(unit, _)| {
                        result.states.iter().position(|state| &state.unit == unit)
                    })
                    .map(|index| {
                        pipeline_expansion(PipelineValue::DeclarationState(
                            materialization::DeclarationStateValue {
                                file: value.file.clone(),
                                result: Arc::clone(result),
                                index,
                            },
                        ))
                    })
                    .collect()
            }
            (PipelineValue::Declaration(declaration), QueryStep::DeclarationStateOf(filter)) => {
                let file = declaration.unit.source().clone();
                let result = materialization_cache.materialization_for(analyzer, &file);
                // A filter over the configuration gate depends on the gating
                // axis: an unevaluated configuration must surface as
                // incomplete, never as a confidently gated/ungated answer.
                let required_axes: &[crate::structural::materialization::MaterializationAxis] =
                    if filter.config_gated.is_some() {
                        materialization::DECLARATION_STATE_AND_GATING_QUERY_AXES
                    } else {
                        materialization::DECLARATION_STATE_QUERY_AXES
                    };
                materialization_cache.report_completeness(
                    &file,
                    &result,
                    required_axes,
                    diagnostics,
                );
                result
                    .states
                    .iter()
                    .enumerate()
                    .filter(|(_, state)| {
                        state.unit == declaration.unit
                            && filter.matches(
                                state.origin,
                                state.declaration_only,
                                state.config_gated,
                            )
                    })
                    .map(|(index, _)| {
                        pipeline_expansion(PipelineValue::DeclarationState(
                            materialization::DeclarationStateValue {
                                file: file.clone(),
                                result: Arc::clone(&result),
                                index,
                            },
                        ))
                    })
                    .collect()
            }
            (PipelineValue::Declaration(declaration), QueryStep::GeneratedBy) => {
                let file = declaration.unit.source().clone();
                let result = materialization_cache.materialization_for(analyzer, &file);
                materialization_cache.report_completeness(
                    &file,
                    &result,
                    materialization::GENERATION_SITE_QUERY_AXES,
                    diagnostics,
                );
                result
                    .sites
                    .iter()
                    .enumerate()
                    .filter(|(_, site)| {
                        site.generated
                            .iter()
                            .any(|(unit, _)| unit == &declaration.unit)
                    })
                    .map(|(index, _)| {
                        pipeline_expansion(PipelineValue::GenerationSite(
                            materialization::GenerationSiteValue {
                                file: file.clone(),
                                result: Arc::clone(&result),
                                index,
                            },
                        ))
                    })
                    .collect()
            }
            (PipelineValue::DeclarationState(value), QueryStep::GeneratedBy) => {
                let unit = value.row().unit.clone();
                let result = &value.result;
                result
                    .sites
                    .iter()
                    .enumerate()
                    .filter(|(_, site)| {
                        site.generated
                            .iter()
                            .any(|(candidate, _)| candidate == &unit)
                    })
                    .map(|(index, _)| {
                        pipeline_expansion(PipelineValue::GenerationSite(
                            materialization::GenerationSiteValue {
                                file: value.file.clone(),
                                result: Arc::clone(result),
                                index,
                            },
                        ))
                    })
                    .collect()
            }
            (PipelineValue::DeclarationState(value), QueryStep::ImplementationOf) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let unit = &value.row().unit;
                value
                    .result
                    .links
                    .iter()
                    .filter(|link| &link.stub == unit)
                    .filter_map(|link| link.implementation.as_ref())
                    .filter_map(|implementation| indexed.get(analyzer, implementation))
                    .map(|declaration| pipeline_expansion(PipelineValue::Declaration(declaration)))
                    .collect()
            }
            (PipelineValue::Declaration(declaration), QueryStep::ImplementationOf) => {
                let file = declaration.unit.source().clone();
                let result = materialization_cache.materialization_for(analyzer, &file);
                materialization_cache.report_completeness(
                    &file,
                    &result,
                    materialization::IMPLEMENTATION_QUERY_AXES,
                    diagnostics,
                );
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                result
                    .links
                    .iter()
                    .filter(|link| link.stub == declaration.unit)
                    .filter_map(|link| link.implementation.as_ref())
                    .filter_map(|implementation| indexed.get(analyzer, implementation))
                    .map(|found| pipeline_expansion(PipelineValue::Declaration(found)))
                    .collect()
            }
            (PipelineValue::Declaration(declaration), QueryStep::StubsOf) => {
                // The inverse of `implementation-of` (#1660): the linkage is
                // derived per file, and a stub links only within its own file,
                // so the implementation's file holds every link that answers.
                let file = declaration.unit.source().clone();
                let result = materialization_cache.materialization_for(analyzer, &file);
                materialization_cache.report_completeness(
                    &file,
                    &result,
                    materialization::IMPLEMENTATION_QUERY_AXES,
                    diagnostics,
                );
                result
                    .links
                    .iter()
                    .filter(|link| link.implementation.as_ref() == Some(&declaration.unit))
                    .filter_map(|link| {
                        result
                            .states
                            .iter()
                            .position(|state| state.unit == link.stub)
                    })
                    .map(|index| {
                        pipeline_expansion(PipelineValue::DeclarationState(
                            materialization::DeclarationStateValue {
                                file: file.clone(),
                                result: Arc::clone(&result),
                                index,
                            },
                        ))
                    })
                    .collect()
            }
            (PipelineValue::Export(value), QueryStep::ExportTarget) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                value
                    .row()
                    .target
                    .as_ref()
                    .and_then(|unit| indexed.get(analyzer, unit))
                    .map(|declaration| {
                        vec![pipeline_expansion(PipelineValue::Declaration(declaration))]
                    })
                    .unwrap_or_default()
            }
            (PipelineValue::QualifiedPath(value), QueryStep::SegmentsOf(options)) => {
                // A resolved request derives the file's resolved variant and
                // re-anchors this path's segments in it, so the rows carry
                // statuses; a plain request reuses the result the path row
                // already shares.
                let derived = if options.resolved {
                    path_cache
                        .paths_for(analyzer, &value.file, true, cancellation)
                        .map(|result| (result, RESOLVED_PATH_QUERY_AXES))
                } else {
                    Some((Arc::clone(&value.result), PATH_QUERY_AXES))
                };
                let Some((result, axes)) = derived else {
                    // Only cancellation makes the derivation refuse; the
                    // surrounding loop's own cancellation check reports it,
                    // and an empty expansion list adds nothing meanwhile.
                    release_input_row(row, input_reservation);
                    continue;
                };
                path_cache.report_completeness(analyzer, &value.file, &result, axes, diagnostics);
                let terminal = value.row().terminal_node;
                result
                    .segments
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| row.path_terminal_node == terminal)
                    .map(|(index, _)| {
                        pipeline_expansion(PipelineValue::PathSegment(SegmentValue {
                            file: value.file.clone(),
                            result: Arc::clone(&result),
                            index,
                        }))
                    })
                    .collect()
            }
            (PipelineValue::PathSegment(value), QueryStep::SegmentTarget) => {
                // The step needs each segment's own resolution; a row from a
                // rows-only derivation is re-anchored in the resolved variant
                // by its (path, ordinal) identity.
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let row = value.row();
                let resolved_row;
                let resolution = if row.resolution.is_some() {
                    row.resolution.as_ref()
                } else {
                    match path_cache.paths_for(analyzer, &value.file, true, cancellation) {
                        Some(result) => {
                            path_cache.report_completeness(
                                analyzer,
                                &value.file,
                                &result,
                                RESOLVED_PATH_QUERY_AXES,
                                diagnostics,
                            );
                            resolved_row = result
                                .segments
                                .iter()
                                .find(|candidate| {
                                    candidate.path_terminal_node == row.path_terminal_node
                                        && candidate.ordinal == row.ordinal
                                })
                                .cloned();
                            resolved_row
                                .as_ref()
                                .and_then(|row| row.resolution.as_ref())
                        }
                        None => None,
                    }
                };
                resolution
                    .map(|resolution| {
                        resolution
                            .targets
                            .iter()
                            .filter_map(|unit| indexed.get(analyzer, unit))
                            .map(|declaration| {
                                pipeline_expansion(PipelineValue::Declaration(declaration))
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            }
            _ => unreachable!("query step domains are validated before execution"),
        };
        let mut expansions = expansions
            .into_iter()
            .map(|mut expansion| {
                expansion.value = match expansion.value {
                    PipelineValue::Semantic(SemanticPipelineValue::Procedure(value)) => {
                        PipelineValue::Semantic(SemanticPipelineValue::ProcedureReference(
                            Box::new(value.reference()),
                        ))
                    }
                    PipelineValue::Semantic(SemanticPipelineValue::ProgramPoint(value)) => {
                        PipelineValue::Semantic(SemanticPipelineValue::ProgramPointReference(
                            Box::new(value.reference()),
                        ))
                    }
                    PipelineValue::Semantic(SemanticPipelineValue::ControlEdge(value)) => {
                        PipelineValue::Semantic(SemanticPipelineValue::ControlEdgeReference(
                            Box::new(value.reference()),
                        ))
                    }
                    value => value,
                };
                expansion
            })
            .collect::<Vec<_>>();
        // Canonical endpoint identity is fixed before row keys or deduplication.
        for expansion in &mut expansions {
            if let PipelineValue::PythonRuleFact(value) = &mut expansion.value {
                let premises = std::mem::take(&mut value.hierarchy_premises);
                if let Some((PipelineTraceValue::PythonRuleFact(traced), _)) =
                    expansion.trace.last_mut()
                {
                    traced.hierarchy_premises.clear();
                }
                python_class_hierarchy::attach_hierarchy_premises(expansion, &premises);
            }
            if let PipelineValue::PythonHierarchyFact(value) = &mut expansion.value {
                value.finalize_endpoints(analyzer);
                // Producers attach the final basis/coverage after constructing
                // the expansion. Refresh its retained step value as well.
                if let Some((PipelineTraceValue::PythonHierarchyFact(traced), _)) =
                    expansion.trace.last_mut()
                {
                    *traced = value.clone();
                }
            }
        }
        // Record every produced fact before downstream filters can discard partial rows.
        for expansion in &expansions {
            if let PipelineValue::PythonHierarchyFact(value) = &expansion.value {
                python_fact_diagnostics.record_hierarchy_fact(analyzer, value, diagnostics);
            }
            let PipelineValue::PythonRuleFact(value) = &expansion.value else {
                continue;
            };
            if value.row.completeness == "complete" {
                continue;
            }
            if !diagnostic_relevance_predicates.is_empty() {
                let mut diagnostic_row = row.clone();
                diagnostic_row.value = expansion.value.clone();
                diagnostic_row.row_projection.clear();
                // Metadata uses canonical fields. An unreadable predicate
                // cannot establish irrelevance, so retain its obligation.
                if matches!(
                    row_predicates_match(
                        analyzer,
                        &diagnostic_row,
                        diagnostic_relevance_predicates
                    ),
                    Ok(RowPredicateMatch::NoMatch)
                ) {
                    continue;
                }
            }
            python_fact_diagnostics.record_rule_fact(analyzer, expansion, diagnostics);
        }
        let expansions = project_direct_receiver_terminal(step, expansions);
        // The base and summary result-contract projections are total relations. The base step
        // emits a modeled contract or terminal uncertainty row for every call
        // shape, and optional use validation preserves every contract row even
        // when its semantic answer is open. The generic semantic stop would
        // otherwise retain the first exhausted row and silently omit the rest.
        if !matches!(
            step,
            QueryStep::CallResultContracts
                | QueryStep::CallResultObligations
                | QueryStep::ResultContractUses
                | QueryStep::ResultSubjectUses
        ) && semantic
            .as_ref()
            .is_some_and(|service| service.current_budget_exhausted())
        {
            row_exhausted = true;
        }

        if let Some(instrumentation) = instrumentation.as_deref_mut() {
            instrumentation.relation_expansions = instrumentation
                .relation_expansions
                .saturating_add(expansions.len());
        }

        enum ProducedExpansion {
            Ordinary(PipelineExpansion),
            Control(control_relations::ControlRelationCandidate),
        }
        let streaming_control = control_expansions.is_some();
        for (expansion_index, expansion) in expansions
            .into_iter()
            .map(|expansion| Ok(ProducedExpansion::Ordinary(expansion)))
            .chain(
                control_expansions
                    .into_iter()
                    .flatten()
                    .map(|result| result.map(ProducedExpansion::Control)),
            )
            .enumerate()
        {
            let mut expansion = match expansion {
                Ok(ProducedExpansion::Ordinary(expansion)) => expansion,
                Ok(ProducedExpansion::Control(candidate)) => {
                    let PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)) =
                        &row.value
                    else {
                        unreachable!("control relation rows expand from a procedure");
                    };
                    let value = candidate.project(procedure);
                    let heap = memory_accounting::control_relation_heap(&value);
                    match BudgetedArc::try_new(memory_budget, seed_cache, value, heap) {
                        Ok(value) => pipeline_expansion(PipelineValue::ControlRelation(value)),
                        Err(exceeded) => {
                            push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                            analyzer.mark_execution_dependent();
                            reuse.join_in(EXECUTION_DEPENDENT);
                            row_exhausted = true;
                            break;
                        }
                    }
                }
                Err(stop) => {
                    // The lazy control expansion yields `Err` only from its
                    // cancellation/deadline stop (`ControlRelationExpansionStop`
                    // is built nowhere else), so any other reason is a bug.
                    assert!(
                        matches!(
                            stop.reason,
                            super::control_relations::ControlRelationIncompleteReason::Stopped { .. }
                        ),
                        "control expansion stop must be a cancellation or deadline stop"
                    );
                    let (subject, language) = control_expansion_subject
                        .as_ref()
                        .expect("only control expansion produces a stop");
                    control_relation_cache.report_expansion_stop(
                        analyzer,
                        subject,
                        *language,
                        stop,
                        diagnostics,
                    );
                    break 'rows;
                }
            };
            if streaming_control && let Some(instrumentation) = instrumentation.as_deref_mut() {
                instrumentation.relation_expansions =
                    instrumentation.relation_expansions.saturating_add(1);
            }
            if !expansion.budgeted
                && brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                    budget.pipeline_rows,
                    max_pipeline_rows,
                )
                .try_allow(1)
                .is_err()
            {
                exhausted = true;
                break 'rows;
            }
            if !expansion.budgeted {
                budget.pipeline_rows += 1;
            }
            // Preserve full nonlocal dependencies, but retain only demanded
            // terminal rows before allocating their provenance/output table.
            if sink_sites.is_some_and(|sites| !sites.contains(&expansion.value)) {
                continue;
            }
            if (window_result_contract_artifacts
                && matches!(
                    &expansion.value,
                    PipelineValue::CallResultContract(value)
                        if !value.terminal && value.result_ordinal.is_some()
                ))
                || (window_result_subject_artifacts
                    && matches!(&expansion.value, PipelineValue::ResultSubjectUse(_)))
                || (window_decorated_parameter_artifacts
                    && matches!(
                        &expansion.value,
                        PipelineValue::DecoratedParameter(value) if value.semantic.is_some()
                    ))
            {
                artifact_window_has_policy_row = true;
            }
            if let Some(input_order) = &input_order {
                let rank = (input_order[&original_key], expansion_index);
                // Insertions follow ordered input rows and their ordered
                // expansion vectors; this map is never iterated to drive work.
                let order_key = expansion.value.key();
                if let Some(existing) = output_order.get_mut(&order_key) {
                    *existing = (*existing).min(rank);
                } else {
                    let key_bytes = memory_accounting::pipeline_key_bytes(&order_key)
                        .saturating_sub(std::mem::size_of::<(PipelineKey, usize)>() + 16);
                    #[cfg(test)]
                    let _pressure = e1a_pressure("pipeline_output_order", memory_budget);
                    let charge = reserve_query_bytes(seed_cache, &mut order_reservation, key_bytes)
                        .and_then(|()| {
                            reserve_map_insert(
                                &mut output_order,
                                seed_cache,
                                &mut order_reservation,
                            )
                        });
                    if let Err(exceeded) = charge {
                        push_memory_budget_diagnostic(
                            diagnostics,
                            exceeded,
                            "pipeline_output_order",
                        );
                        // dual-write: reuse
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        #[cfg(test)]
                        E1A_WINDOW_CLEANUP.with(|cell| {
                            cell.set((
                                semantic
                                    .as_ref()
                                    .is_some_and(|s| s.artifact_window_open_for_test()),
                                false,
                            ));
                        });
                        scratch_refused = true;
                        break 'rows;
                    }
                    output_order.insert(order_key, rank);
                }
            }
            let key = expansion.value.key();
            // Dispatch rows get their final root-specific key at insertion.
            let existing = if matches!(expansion.value, PipelineValue::DispatchTarget(_)) {
                None
            } else {
                indexes.get(&key).map(|&idx| &output[idx])
            };
            let window_order = input_order
                .as_ref()
                .map(|order| (order[&original_key], expansion_index));
            let trace_count = retained_expansion_traces(&row.traces, existing, window_order);
            let mut estimated_delta = row.traces[..trace_count]
                .iter()
                .map(|trace| trace.tracked_bytes)
                .sum::<usize>();
            if trace_count != 0 {
                estimated_delta = estimated_delta
                    .saturating_add(memory_accounting::expansion_step_bytes(
                        op_bytes,
                        &expansion.trace,
                    ))
                    .saturating_add(
                        BudgetedArc::<PipelineTraceStepNode>::allocation_bytes(0)
                            .saturating_mul(trace_count)
                            .saturating_mul(expansion.trace.len()),
                    );
            }
            if existing.is_none() {
                estimated_delta = estimated_delta
                    .saturating_add(std::mem::size_of::<PipelineRow>())
                    .saturating_add(memory_accounting::pipeline_value_heap_bytes(
                        &expansion.value,
                    ))
                    .saturating_add(memory_accounting::pipeline_key_bytes(&key));
            }
            let preflight = {
                #[cfg(test)]
                let _pressure = owner_pipeline_pressure(
                    estimated_delta,
                    OwnerPipelinePressureSite::Preflight,
                    seed_cache,
                );
                retry_after_seed_eviction(seed_cache, || {
                    let live_bytes = memory_budget.local_live_bytes();
                    let capacity_bytes = memory_budget.local_capacity_bytes();
                    if estimated_delta > 0
                        && live_bytes.saturating_add(estimated_delta) > capacity_bytes
                    {
                        Err(MemoryBudgetExceeded {
                        scope:
                            brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope::Policy,
                        attempted_bytes: estimated_delta,
                        live_bytes,
                        capacity_bytes,
                    })
                    } else {
                        Ok(())
                    }
                })
            };
            if let Err(exceeded) = preflight {
                push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                row_exhausted = true;
                break;
            }
            if let PipelineValue::StructuralMatch(seed) = &mut expansion.value
                && seed.memory.owned.bytes() == 0
            {
                let mut charged = (**seed).clone();
                let mut reservation = MemoryReservation::new(Arc::clone(memory_budget));
                if let Err(exceeded) = charged.charge(&mut reservation, seed_cache) {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    row_exhausted = true;
                    break;
                }
                *seed = Arc::new(charged);
                for (value, _) in &mut expansion.trace {
                    if let PipelineTraceValue::StructuralMatch(traced) = value {
                        *traced = Arc::clone(seed);
                    }
                }
            }
            let traces = match link_expansion_traces(
                memory_budget,
                seed_cache,
                row.traces[..trace_count].iter(),
                step,
                op_bytes,
                expansion.trace,
                window_order,
            ) {
                Ok(traces) => traces,
                Err(exceeded) => {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    row_exhausted = true;
                    break;
                }
            };
            let path_evidence = expansion.call_path_evidence.or_else(|| {
                (key == row.value.key())
                    .then(|| row.call_path_evidence.clone())
                    .flatten()
            });
            let path_bytes = path_evidence
                .as_ref()
                .map_or(0, memory_accounting::call_path_evidence_bytes);
            if let Err(exceeded) =
                reserve_query_bytes(seed_cache, &mut output_reservation, path_bytes)
            {
                push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                row_exhausted = true;
                break;
            }
            let admitted = {
                #[cfg(test)]
                let _pressure = if indexes.contains_key(&key) {
                    None
                } else {
                    owner_pipeline_pressure(
                        memory_accounting::compute_pipeline_row_tracked_bytes(
                            &expansion.value,
                            &traces,
                            &[],
                            None,
                        )
                        .saturating_add(memory_accounting::pipeline_key_bytes(&key)),
                        OwnerPipelinePressureSite::Row,
                        seed_cache,
                    )
                };
                insert_pipeline_row_budgeted(
                    &mut output,
                    &mut indexes,
                    expansion.value,
                    traces,
                    row.provenance_truncated || trace_count < row.traces.len(),
                    &mut output_reservation,
                    &mut index_reservation,
                    seed_cache,
                )
            };
            if let Err(exceeded) = admitted {
                output_reservation.release(path_bytes);
                push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                row_exhausted = true;
                break;
            }
            if !deferred_defaults.is_empty()
                && let PipelineValue::CallBinding(selected) = &output[indexes[&key]].value
            {
                remove_deferred_positive(
                    &mut deferred_defaults,
                    &DeclaredPositiveKey::of(selected),
                );
            }
            if let Some(evidence) = path_evidence {
                let target = &mut output[indexes[&key]];
                let old_bytes = target
                    .call_path_evidence
                    .as_ref()
                    .map_or(0, memory_accounting::call_path_evidence_bytes);
                match &mut target.call_path_evidence {
                    Some(existing) => existing.merge(evidence),
                    slot @ None => *slot = Some(evidence),
                }
                let new_bytes = target
                    .call_path_evidence
                    .as_ref()
                    .map_or(0, memory_accounting::call_path_evidence_bytes);
                output_reservation.release((old_bytes + path_bytes).saturating_sub(new_bytes));
                target.tracked_bytes = target.tracked_bytes - old_bytes + new_bytes;
            }
        }
        release_input_row(row, input_reservation);
        if row_exhausted {
            exhausted = true;
            break;
        }
    }

    // The key ledger can refuse before this binding starts. Retain that
    // stop even when its ordinary semantic admission yielded no procedure.
    if let Some((Err(exceeded), _)) = reaches_demand
        && !exhausted
    {
        analyzer.mark_execution_dependent();
        reuse.join_in(EXECUTION_DEPENDENT);
        push_memory_budget_diagnostic(diagnostics, *exceeded, "control_reaches_demand");
        exhausted = true;
    }

    if let Some(semantic) = semantic.as_mut() {
        semantic.release_definition_operations();
    }

    if window_semantic_artifacts {
        if artifact_window_has_policy_row && !scratch_refused {
            semantic
                .as_mut()
                .expect("windowed semantic context exists")
                .retain_artifact_window_dependencies();
        }
        semantic
            .as_mut()
            .expect("windowed semantic context exists")
            .release_artifact_window();
        flow_state_cache.release_file_window();
        control_relation_cache.release_file_window();
    }
    if release_effect_file_windows {
        call_cache
            .effects
            .read_mut(&memo_attribution(analyzer), |effects| {
                effects.release_file_window()
            });
    }

    if step == &QueryStep::ProcedureOf {
        semantic
            .as_mut()
            .expect("procedure inventory has a semantic context")
            .finish_reference_inventory();
    }
    if scratch_refused {
        #[cfg(test)]
        E1A_WINDOW_CLEANUP.with(|cell| {
            let (opened, _) = cell.get();
            cell.set((
                opened,
                semantic
                    .as_ref()
                    .is_none_or(|s| !s.artifact_window_open_for_test()),
            ));
        });
        return (Vec::new(), output_reservation, true, true);
    }
    // Fewer than two rows are already in order and need no rank or scratch.
    if window_procedure_artifacts && output.len() >= 2 {
        // Look each row's rank up once: a procedure row's key boxes and
        // clones its reference, so keys must not be rebuilt per comparison.
        let mut sort_scratch = MemoryReservation::new(memory_budget.clone());
        if let Err(exceeded) = reserve_query_bytes(
            seed_cache,
            &mut sort_scratch,
            stable_sort_scratch_bytes(output.len()).saturating_add(
                output
                    .len()
                    .saturating_mul(std::mem::size_of::<(usize, usize)>()),
            ),
        ) {
            push_memory_budget_diagnostic(diagnostics, exceeded, "artifact_output_order_sort");
            // dual-write: reuse
            analyzer.mark_execution_dependent();
            reuse.join_in(EXECUTION_DEPENDENT);
            return (Vec::new(), output_reservation, true, true);
        }
        let ranks = output
            .iter()
            .map(|row| output_order[&row.value.key()])
            .collect::<Vec<_>>();
        let order = reserved_stable_order(output.len(), &sort_scratch, |left, right| {
            ranks[left].cmp(&ranks[right])
        });
        drop(ranks);
        apply_order_in_place(&mut output, order);
    }
    flush_occurrence_target_sites(&mut occurrence_target_groups, analyzer, diagnostics, reuse);
    for (
        (ordinal, field, path, withheld_rows_path, origin_path, execution_cause, ambiguity),
        UndecidedPredicateSites {
            details,
            sites,
            incompleteness,
            ambiguity_sites,
        },
    ) in undecided_predicate_sites
    {
        let items = details
            .iter()
            .map(|item| item as &dyn std::fmt::Debug)
            .chain(sites.iter().map(|item| item as &dyn std::fmt::Debug))
            .collect::<Vec<_>>();
        if incompleteness != Incompleteness::Content {
            // dual-write: reuse
            analyzer.mark_execution_dependent();
            reuse.join_in(EXECUTION_DEPENDENT);
        }
        push_diagnostic_with(diagnostics, || {
            let diagnostic = CodeQueryDiagnostic {
                origin_paths: origin_path.as_deref().map_or(
                    DiagnosticOriginPaths::Global,
                    DiagnosticOriginPaths::single_portable_path,
                ),
                ambiguity_sites: ambiguity_sites.iter().cloned().collect(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                undecided_call_sites: Default::default(),
                uses_omissions: Vec::new(),
                incompleteness,
                related: Vec::new(),
                source: None,
                code: if ambiguity {
                    CodeQueryDiagnosticCode::ReferenceTargetsAmbiguous
                } else {
                    CodeQueryDiagnosticCode::RowPredicateUndecided
                },
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: "workspace",
                message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!(
                        "row predicate {ordinal} on {field:?} in {path:?} is undecided ({details:?}); withheld sites: {sites:?}"
                    ),
                    format_args!(
                        "row predicate {ordinal} on {field:?} in {path:?} is undecided; details_count={}, withheld_site_count={}",
                        details.len(),
                        sites.len()
                    ),
                    items,
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: withheld_rows_path.clone(),
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            };
            if incompleteness == Incompleteness::Content && !ambiguity && execution_cause.is_none()
            {
                CodeQueryDiagnostic::new_file_gap(diagnostic, withheld_rows_path.as_deref().and_then(|path| {
                    brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath::try_from_path(std::path::Path::new(path)).ok()
                }))
            } else {
                CodeQueryDiagnostic::new(diagnostic)
            }
        });
    }

    drop(undecided_reservation);

    if let QueryStep::AbsentMember(proof) = step {
        output.retain(|row| {
            let PipelineValue::AbsentMemberFinding(finding) = &row.value else {
                unreachable!("absent_member emits only absent-member findings");
            };
            match proof {
                AbsentMemberProofFilter::Proven => {
                    let proven = finding.proof.is_proven();
                    if !proven && let Some(unknown) = producer_unknown.as_deref_mut() {
                        *unknown = true;
                    }
                    proven
                }
                AbsentMemberProofFilter::Conditional => !finding.proof.is_proven(),
                AbsentMemberProofFilter::Any => true,
            }
        });
        output.truncate(max_step_outputs.maximum());
    }

    if window_procedure_artifacts {
        output.truncate(requested_step_outputs.maximum());
        for row in &mut output {
            for trace in &mut row.traces {
                trace.window_order = None;
            }
        }
    }

    // Reconcile only with rows that survived the actual output gates. On
    // cancellation, unvisited defaults remain unmarked and therefore unknown.
    if !deferred_defaults.is_empty() {
        for selected in &output {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                break;
            }
            if let PipelineValue::CallBinding(value) = &selected.value {
                let key = DeclaredPositiveKey::of(value);
                remove_deferred_positive(&mut deferred_defaults, &key);
            }
        }
    }
    flush_deferred_defaults(
        &mut deferred_defaults,
        &mut filter_undecided,
        memory_budget,
        seed_cache,
        &mut witness_memory_loss,
        step,
    );

    for (file, sites) in filter_undecided {
        for site in sites.sites.keys() {
            GapCapture::record_gap_site(
                CodeQueryDiagnosticCode::CallBindingSelectorRejected,
                WorkspaceRelativePath::try_from_path(site.file.rel_path())
                    .ok()
                    .and_then(|path| {
                        GapSite::site(
                            path,
                            display_pool.location_for(site),
                            "Call-binding candidate selection is undecided",
                        )
                    }),
            );
        }
        // This guard spans both the one audited emission and its actual push.
        let proof = GapCapture::terminal_diagnostic_proof(
            WorkspaceRelativePath::try_from_path(file.rel_path()).ok(),
        );
        push_diagnostic_with(diagnostics, || {
            let mut diagnostic = CodeQueryDiagnostic::new(
                call_binding_selector_undecided_diagnostic_value(&file, step),
            );
            diagnostic.undecided_call_sites = UndecidedCallSites::freeze_charged(
                sites.sites,
                sites.lost_sites,
                sites.reservation,
                memory_budget.clone(),
            );
            diagnostic
        });
        proof.retained();
    }

    if let Some(exceeded) = witness_memory_loss {
        reuse.join_in(ReuseVerdict::ExecutionDependent(
            brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::BudgetRefusal,
        ));
        let mut diagnostic = super::incomplete_diagnostic(
            CodeQueryDiagnosticCode::CallBindingSelectorRejected,
            Incompleteness::Operational(DerivationExecutionCause::Budget),
            "workspace",
            brokk_bifrost_core::bounded_prose!(
                "{} has undecided call-binding sites omitted by the query byte budget",
                step.label()
            ),
            Vec::new(),
        );
        diagnostic.undecided_call_sites.lost_sites = true;
        diagnostics.push(diagnostic);
        push_witness_memory_budget_diagnostic(diagnostics, exceeded, "call_binding_witnesses");
    }

    if step == &QueryStep::ImportersOf
        && let Some(graph) = import_graph
    {
        unsupported_languages.extend(graph.unsupported_languages());
    }

    for language in unsupported_languages {
        push_diagnostic_with(diagnostics, || {
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                undecided_call_sites: Default::default(),
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::UnsupportedImportAnalysis,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: language.config_label(),
                message: brokk_bifrost_core::bounded_prose!(
                    "{} does not provide structured import analysis; {} omitted its affected files",
                    language.config_label(),
                    step.label()
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            })
        });
    }
    if matches!(step, QueryStep::ImportsOf | QueryStep::ImportersOf) && has_input_rows {
        let seed_files = dynamic_import_seed_files.as_deref();
        match analyzer.dynamic_import_sources(seed_files) {
            Ok(sources) => {
                let mut by_language = BTreeMap::<String, Vec<String>>::new();
                for (language, path) in sources {
                    by_language.entry(language).or_default().push(path);
                }
                for (language, mut paths) in by_language {
                    paths.sort_unstable();
                    paths.dedup();
                    let Some(language) = crate::analyzer::store::structural_vocabulary::structural_format_language_for_storage(&language) else {
                        access_failure.get_or_insert_with(|| "unrecognized dynamic import storage language".to_string());
                        continue;
                    };
                    push_diagnostic_with(diagnostics, || {
                        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                            origin_paths: DiagnosticOriginPaths::Global,
                            ambiguity_sites: Vec::new(),
                            has_non_utf8_refusal: false,
                            refusal_sites: Default::default(),
                            call_relation_facts: None,
                            undecided_call_sites: Default::default(),
                            uses_omissions: Vec::new(),
                            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                            related: Vec::new(),
                            source: None,
                            code: CodeQueryDiagnosticCode::DynamicImportTarget,
                            impact: CodeQueryDiagnosticImpact::Incomplete,
                            branch: Vec::new(),
                            language: language.config_label(),
                            message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                                format_args!(
                                    "dynamic include/require targets in workspace files {:?} were omitted from import traversal",
                                    paths
                                ),
                                format_args!(
                                    "dynamic include/require targets were omitted from import traversal"
                                ),
                                paths.iter(),
                            ),
                            exhausted_roots: Vec::new(),
                            withheld_rows_path: None,
                            step_index: None,
                            step_op: None,
                            no_rows_reason: None,
                            cause_codes: Vec::new(),
                        })
                    });
                }
            }
            Err(error) => {
                access_failure.get_or_insert_with(|| {
                    format!("reading live dynamic import sources failed: {error}")
                });
            }
        }
    }
    if let QueryStep::ResolvedValue(filter) = step {
        for language in resolved_value_failed_languages {
            resolved_value::record_model_type_id_conflict(
                analyzer,
                language,
                filter,
                cancellation,
                diagnostics,
            );
        }
    }
    append_semantic_omission_diagnostics(diagnostics, step, semantic_omissions);
    // Each input owns its diagnostic. Shared step counts change with slicing.
    for (code, language, operation, reason, cause) in receiver_diagnostics {
        let message = if reason == RECEIVER_PIPELINE_OUTPUT_CAP_REASON {
            brokk_bifrost_core::bounded_prose!(
                "{operation} omitted receiver analysis inputs at the pipeline output cap"
            )
        } else if code == CodeQueryDiagnosticCode::ReceiverAnalysisFailed {
            brokk_bifrost_core::bounded_prose!("{operation} receiver analysis failed: {reason}")
        } else {
            brokk_bifrost_core::bounded_prose!(
                "{operation} receiver analysis is incomplete: {reason}"
            )
        };
        diagnostics.push(super::QueryExecutionState::diagnostic(
            analyzer,
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                undecided_call_sites: Default::default(),
                uses_omissions: Vec::new(),
                incompleteness: match cause {
                    Some(cause) => brokk_bifrost_rql::Incompleteness::Operational(cause),
                    None => brokk_bifrost_rql::Incompleteness::Content,
                },
                related: Vec::new(),
                source: None,
                code,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: language.config_label(),
                message,
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }),
            cause,
        ));
    }
    reuse.join_in(member_step.reuse);
    reuse.join_in(python_import_site_cache.reuse);
    diagnostics.extend(member_step.diagnostics());
    if call_depth_probe.filtered_uncertainty
        && let Some(unknown) = producer_unknown
    {
        *unknown = true;
    }
    if let Some(instrumentation) = instrumentation {
        let index_bytes = indexes.capacity().saturating_mul(
            std::mem::size_of::<PipelineKey>().saturating_add(std::mem::size_of::<usize>()),
        );
        instrumentation.temporary_capacity_bytes_lower_bound =
            u64::try_from(index_bytes).unwrap_or(u64::MAX);
    }
    if compute_depth_bound_status
        && let QueryStep::Callers(filter) | QueryStep::Callees(filter) = step
    {
        let bounded_exhausted = exhausted;
        let status = if exhausted {
            DepthBoundStatus::Unknown
        } else {
            probe_call_depth_bound(
                analyzer,
                token,
                step,
                filter,
                call_cache,
                budget,
                limits,
                cancellation,
                &mut call_depth_probe,
            )
        };
        if let Some(mut answer) = call_depth_probe.answer.take() {
            if answer.budget_stopped {
                exhausted = true;
                push_budget_diagnostic(diagnostics, budget, limits, Some(budget), "call_depth");
            }
            answer.membership_unknown |= bounded_exhausted || input_incomplete;
            depth_answers.push(answer);
        } else {
            depth_answers.push(units::BoundedCallAnswer {
                traversal: String::new(),
                members: Vec::new(),
                frontier: Vec::new(),
                bound: filter.depth.get(),
                undecided_frontier: Vec::new(),
                membership_unknown: true,
                budget_stopped: exhausted,
            });
        }
        join_depth_bound_status(depth_bound_status, Some(status));
    }
    if matches!(step, QueryStep::ExactExternalCallee(_)) {
        call_cache
            .bindings
            .read_mut(&memo_attribution(analyzer), |memo| {
                close_external_callee_window(memo, step, external_window_file.as_ref())
            });
    }
    drop(indexes);
    drop(index_reservation);
    (output, output_reservation, exhausted, receiver_truncated)
}

pub(super) fn retain_trace_step(
    budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    op: &QueryStep,
    op_bytes: usize,
    value: PipelineTraceValue,
    via: Option<PipelineVia>,
) -> Result<BudgetedArc<PipelineTraceStep>, MemoryBudgetExceeded> {
    let value = match value {
        PipelineTraceValue::PreparedSemantic(snapshot) => {
            let heap = memory_accounting::semantic_trace_snapshot_heap(&snapshot);
            PipelineTraceValue::Semantic(BudgetedArc::try_new(budget, seed_cache, *snapshot, heap)?)
        }
        other => other,
    };
    let heap = memory_accounting::pipeline_trace_step_bytes_with_op(op_bytes, &value, via.as_ref());
    BudgetedArc::try_new(
        budget,
        seed_cache,
        PipelineTraceStep {
            op: Box::new(op.clone()),
            value,
            via,
        },
        heap,
    )
}

fn link_expansion_traces<'a>(
    budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    source: impl ExactSizeIterator<Item = &'a PipelineTrace>,
    op: &QueryStep,
    op_bytes: usize,
    expansion: Vec<(PipelineTraceValue, Option<PipelineVia>)>,
    window_order: Option<(usize, usize)>,
) -> Result<Vec<PipelineTrace>, MemoryBudgetExceeded> {
    let mut traces = Vec::with_capacity(source.len());
    if source.len() != 0 {
        let shared_steps = expansion
            .into_iter()
            .map(|(value, via)| retain_trace_step(budget, seed_cache, op, op_bytes, value, via))
            .collect::<Result<Vec<_>, _>>()?;
        for (trace_index, trace) in source.enumerate() {
            let mut trace = trace.clone();
            trace.tracked_bytes = trace.thin_bytes();
            if let Some((input_index, expansion_index)) = window_order {
                trace.window_order = Some((input_index, expansion_index, trace_index));
            }
            for step in &shared_steps {
                trace.push_step(budget, seed_cache, step.clone())?;
            }
            traces.push(trace);
        }
    }
    Ok(traces)
}

/// Count only incoming links that can survive a provenance merge. Windowed
/// inputs can displace existing traces according to their original order.
fn retained_expansion_traces(
    traces: &[PipelineTrace],
    existing: Option<&PipelineRow>,
    window_order: Option<(usize, usize)>,
) -> usize {
    let limit = match (existing, window_order) {
        (Some(existing), Some((input, expansion))) => {
            return (0..traces.len().min(MAX_PROVENANCE_TRACES))
                .take_while(|&index| {
                    let earlier = existing.traces.partition_point(|trace| {
                        trace
                            .window_order
                            .expect("windowed provenance has input order")
                            <= (input, expansion, index)
                    });
                    earlier + index < MAX_PROVENANCE_TRACES
                })
                .count();
        }
        (Some(existing), None) => MAX_PROVENANCE_TRACES.saturating_sub(existing.traces.len()),
        (None, _) => MAX_PROVENANCE_TRACES,
    };
    traces.len().min(limit)
}

#[test]
fn accepts_the_selected_model_id_and_its_declared_alias() {
    let aliases = vec!["member.system.getenv-string".to_owned()];

    assert!(stable_model_identity_matches(
        Some("jdk.java.lang.System.getenv(String)"),
        &aliases,
        "jdk.java.lang.System.getenv(String)"
    ));
    assert!(stable_model_identity_matches(
        Some("jdk.java.lang.System.getenv(String)"),
        &aliases,
        "member.system.getenv-string"
    ));
}

#[test]
fn rejects_an_unrelated_or_partial_alias() {
    let aliases = vec!["member.system.getenv-string".to_owned()];

    assert!(!stable_model_identity_matches(
        Some("jdk.java.lang.System.getenv(String)"),
        &aliases,
        "member.runtime.exec-string"
    ));
    assert!(!stable_model_identity_matches(
        Some("jdk.java.lang.System.getenv(String)"),
        &aliases,
        "member.system.getenv"
    ));
}

#[cfg(test)]
mod declared_defaulted_witness_tests {
    use super::*;
    use crate::analyzer::usages::call_binding::{
        CallBindingCoverage as Coverage, CallBindingKind as Kind, CallBindingMapping as Mapping,
        CallBindingRow,
    };

    fn defaulted() -> CallBindingRow {
        CallBindingRow {
            id: "default".into(),
            site_id: "site".into(),
            group_id: None,
            argument_id: None,
            actual_index: None,
            actual_name: None,
            formal_index: Some(1),
            formal_name: Some("optional".into()),
            binding_kind: Some(Kind::Defaulted),
            mapping: Mapping::Exact,
            reason: None,
            conversion: None,
            conversion_reason: None,
            range: crate::analyzer::Range {
                start_byte: 1,
                end_byte: 2,
                start_line: 0,
                end_line: 0,
            },
            terminal: false,
        }
    }

    #[test]
    fn default_first_cutoff_only_reconciles_actual_accepted_positive() {
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            "test.rs",
        );
        fn key<'a>(
            file: &'a ProjectFile,
            site_id: &'a str,
            range: (usize, usize),
        ) -> DeclaredPositiveKey<'a> {
            DeclaredPositiveKey {
                file,
                source_identity: Some(crate::analyzer::semantic::ContentIdentity::hash_bytes(
                    b"snapshot",
                )),
                range,
                site_id,
                target: Some("target"),
                declared_target: None,
                model: Some("model"),
                model_callable: Some("member"),
                layout: Some("layout"),
                signature: Some("signature"),
                pack: Some("pack"),
                receiver: None,
                actual_count: 1,
                bound_count: 1,
                coverage: Coverage::Exhaustive,
            }
        }
        let a = key(&file, "A", (10, 20));
        let b = key(&file, "B", (30, 40));
        let step = QueryStep::CallArgument(CallArgumentSelector::FormalIndex(0));
        let budget = ExecutionMemoryBudget::unlimited();
        let mut seed_cache = SeedMemo::default();
        let mut deferred = DeferredDeclaredDefaults::new();
        // Run the same output gate as the step on default A, positive B and
        // positive A. B fills the limit and A must never be marked positive.
        let mut accepted_output = Vec::new();
        let mut reuse = ReuseVerdict::Content;
        let mut exhausted = false;
        let cap = PipelineOutputLimit::Authored(1);
        for (key, positive) in [(a, false), (b, true), (a, true)] {
            if !cap.allows_next(accepted_output.len(), &mut reuse, &mut exhausted) {
                break;
            }
            if positive {
                accepted_output.push(key);
            } else {
                defer_declared_default(&mut deferred, &budget, &mut seed_cache, key).unwrap();
            }
        }
        assert_eq!(accepted_output.len(), 1);
        for positive in accepted_output {
            remove_deferred_positive(&mut deferred, &positive);
        }
        let mut witnesses = BTreeMap::new();
        let mut lost = None;
        flush_deferred_defaults(
            &mut deferred,
            &mut witnesses,
            &budget,
            &mut seed_cache,
            &mut lost,
            &step,
        );
        assert!(lost.is_none());
        assert!(
            witnesses[&file]
                .sites
                .keys()
                .any(|site| site.call_range == (10, 20))
        );
        drop(witnesses);
        assert_eq!(budget.local_live_bytes(), 0);

        // When A is accepted, no empty result buffer or reservation survives.
        defer_declared_default(&mut deferred, &budget, &mut seed_cache, a).unwrap();
        remove_deferred_positive(&mut deferred, &a);
        let mut witnesses = BTreeMap::new();
        flush_deferred_defaults(
            &mut deferred,
            &mut witnesses,
            &budget,
            &mut seed_cache,
            &mut lost,
            &step,
        );
        assert!(witnesses.is_empty());
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn deferred_default_preserves_snapshot_and_unknown_cannot_erase() {
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            "test.rs",
        );
        let source = crate::analyzer::semantic::ContentIdentity::hash_bytes(b"source-a");
        let other_source = crate::analyzer::semantic::ContentIdentity::hash_bytes(b"source-b");
        let key = DeclaredPositiveKey {
            file: &file,
            source_identity: Some(source),
            range: (10, 20),
            site_id: "same-site",
            target: Some("target"),
            declared_target: None,
            model: Some("model"),
            model_callable: Some("member"),
            layout: Some("layout"),
            signature: Some("signature"),
            pack: Some("pack"),
            receiver: None,
            actual_count: 1,
            bound_count: 1,
            coverage: Coverage::Exhaustive,
        };
        let budget = ExecutionMemoryBudget::unlimited();
        let mut seed = SeedMemo::default();
        let mut pending = DeferredDeclaredDefaults::new();
        defer_declared_default(&mut pending, &budget, &mut seed, key).unwrap();
        assert_eq!(
            budget.local_live_bytes(),
            OwnedDeclaredPositiveKey::bytes(key)
        );
        let mut other = key;
        other.source_identity = Some(other_source);
        remove_deferred_positive(&mut pending, &other);
        let mut unknown = key;
        unknown.source_identity = None;
        remove_deferred_positive(&mut pending, &unknown);
        assert_eq!(
            pending.len(),
            1,
            "other or missing snapshot cannot discharge the witness"
        );
        let step = QueryStep::CallArgument(CallArgumentSelector::FormalIndex(0));
        let mut witnesses = BTreeMap::new();
        let mut lost = None;
        flush_deferred_defaults(
            &mut pending,
            &mut witnesses,
            &budget,
            &mut seed,
            &mut lost,
            &step,
        );
        assert!(lost.is_none());
        assert!(
            witnesses[&file]
                .sites
                .keys()
                .any(|site| site.source_identity == Some(source))
        );
        drop(witnesses);
        assert_eq!(budget.local_live_bytes(), 0);

        // An absent snapshot is not an identity even when both sides lack it.
        defer_declared_default(&mut pending, &budget, &mut seed, unknown).unwrap();
        remove_deferred_positive(&mut pending, &unknown);
        assert_eq!(pending.len(), 1);
        let mut witnesses = BTreeMap::new();
        flush_deferred_defaults(
            &mut pending,
            &mut witnesses,
            &budget,
            &mut seed,
            &mut lost,
            &step,
        );
        assert!(
            witnesses[&file]
                .sites
                .keys()
                .any(|site| site.source_identity.is_none())
        );
        drop(witnesses);
        assert_eq!(budget.local_live_bytes(), 0);

        defer_declared_default(&mut pending, &budget, &mut seed, key).unwrap();
        remove_deferred_positive(&mut pending, &key);
        assert!(pending.is_empty());
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn duplicate_deferral_and_failed_promotion_are_accounted() {
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            "test.rs",
        );
        let key = DeclaredPositiveKey {
            file: &file,
            source_identity: Some(crate::analyzer::semantic::ContentIdentity::hash_bytes(
                b"snapshot",
            )),
            range: (10, 20),
            site_id: "site",
            target: Some("target"),
            declared_target: None,
            model: Some("model"),
            model_callable: Some("member"),
            layout: Some("layout"),
            signature: Some("signature"),
            pack: Some("pack"),
            receiver: None,
            actual_count: 1,
            bound_count: 1,
            coverage: Coverage::Exhaustive,
        };
        let step = QueryStep::CallArgument(CallArgumentSelector::FormalIndex(0));
        let site = UndecidedCallSite {
            source_identity: key.source_identity,
            file: file.clone(),
            call_range: key.range,
            actual_range: None,
            actual_id: None,
        };
        let witness_bytes = undecided_site_bytes(&site, &step, true);
        let entry_bytes = OwnedDeclaredPositiveKey::bytes(key);
        let single_entry_budget = ExecutionMemoryBudget::new(entry_bytes, None);
        let mut single_entry = DeferredDeclaredDefaults::new();
        let mut seed_cache = SeedMemo::default();
        for _ in 0..2 {
            defer_declared_default(
                &mut single_entry,
                &single_entry_budget,
                &mut seed_cache,
                key,
            )
            .expect("omitted formals from one binding alternative share one reservation");
        }
        assert_eq!(single_entry.len(), 1);
        assert_eq!(single_entry_budget.local_live_bytes(), entry_bytes);
        drop(single_entry);
        assert_eq!(single_entry_budget.local_live_bytes(), 0);
        assert!(witness_bytes > entry_bytes);
        let budget = ExecutionMemoryBudget::new(entry_bytes, None);
        let mut deferred = DeferredDeclaredDefaults::new();
        defer_declared_default(&mut deferred, &budget, &mut seed_cache, key).unwrap();
        let mut witnesses = BTreeMap::new();
        let mut lost = None;
        flush_deferred_defaults(
            &mut deferred,
            &mut witnesses,
            &budget,
            &mut seed_cache,
            &mut lost,
            &step,
        );
        assert!(
            lost.is_some(),
            "failed final witness admission must report loss"
        );
        assert!(witnesses.is_empty());
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn same_file_defaults_share_diagnostic_and_accepted_positive_releases_grant() {
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            "test.rs",
        );
        let key = |site_id: &'static str, range| DeclaredPositiveKey {
            file: &file,
            source_identity: Some(crate::analyzer::semantic::ContentIdentity::hash_bytes(
                b"snapshot",
            )),
            range,
            site_id,
            target: Some("target"),
            declared_target: None,
            model: Some("model"),
            model_callable: Some("member"),
            layout: Some("layout"),
            signature: Some("signature"),
            pack: Some("pack"),
            receiver: None,
            actual_count: 1,
            bound_count: 1,
            coverage: Coverage::Exhaustive,
        };
        let a = key("A", (10, 20));
        let b = key("B", (30, 40));
        let step = QueryStep::CallArgument(CallArgumentSelector::FormalIndex(0));
        let site_a = UndecidedCallSite {
            source_identity: a.source_identity,
            file: file.clone(),
            call_range: a.range,
            actual_range: None,
            actual_id: None,
        };
        let site_b = UndecidedCallSite {
            source_identity: b.source_identity,
            file: file.clone(),
            call_range: b.range,
            actual_range: None,
            actual_id: None,
        };
        let first_witness = undecided_site_bytes(&site_a, &step, true);
        let second_witness = undecided_site_bytes(&site_b, &step, false);
        let a_bytes = OwnedDeclaredPositiveKey::bytes(a);
        let b_bytes = OwnedDeclaredPositiveKey::bytes(b);
        // This admits both deferred keys and one file diagnostic, with enough
        // room to promote the first while the second key remains live.
        let cap = (a_bytes + b_bytes)
            .max(first_witness + b_bytes)
            .max(first_witness + second_witness);
        assert!(cap < a_bytes + b_bytes + 2 * first_witness);
        let budget = ExecutionMemoryBudget::new(cap, None);
        let mut seed = SeedMemo::default();
        let mut pending = DeferredDeclaredDefaults::new();
        defer_declared_default(&mut pending, &budget, &mut seed, a).unwrap();
        defer_declared_default(&mut pending, &budget, &mut seed, b).unwrap();
        assert_eq!(budget.local_live_bytes(), a_bytes + b_bytes);
        let mut witnesses = BTreeMap::new();
        let mut lost = None;
        flush_deferred_defaults(
            &mut pending,
            &mut witnesses,
            &budget,
            &mut seed,
            &mut lost,
            &step,
        );
        assert!(lost.is_none());
        assert_eq!(witnesses.len(), 1);
        assert_eq!(witnesses[&file].sites.len(), 2);
        drop(witnesses);
        assert_eq!(budget.local_live_bytes(), 0);

        defer_declared_default(&mut pending, &budget, &mut seed, a).unwrap();
        defer_declared_default(&mut pending, &budget, &mut seed, b).unwrap();
        remove_deferred_positive(&mut pending, &a);
        assert_eq!(budget.local_live_bytes(), b_bytes);
        assert!(pending.contains_key(&b as &dyn DeclaredKeyView));
        remove_deferred_positive(&mut pending, &b);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn declared_excludes_only_closed_defaulted_non_actuals() {
        let row = defaulted();
        assert!(declared_defaulted_row_is_excluded(
            ResolvedCallProof::Declared,
            &row,
            Coverage::Exhaustive,
            true
        ));
        // No positive was emitted for a default-only call (or after a prior
        // row filter removed it), even if the report itself is exhaustive.
        assert!(!declared_defaulted_row_is_excluded(
            ResolvedCallProof::Declared,
            &row,
            Coverage::Exhaustive,
            false,
        ));
        assert!(!declared_defaulted_row_is_excluded(
            ResolvedCallProof::Exact,
            &row,
            Coverage::Exhaustive,
            true
        ));
        for coverage in [
            Coverage::Partial,
            Coverage::Incomplete,
            Coverage::Unknown,
            Coverage::Unsupported,
        ] {
            assert!(!declared_defaulted_row_is_excluded(
                ResolvedCallProof::Declared,
                &row,
                coverage,
                true
            ));
        }
        for mapping in [
            Mapping::Incomplete,
            Mapping::Ambiguous,
            Mapping::Unsupported,
        ] {
            let mut other = row.clone();
            other.mapping = mapping;
            assert!(!declared_defaulted_row_is_excluded(
                ResolvedCallProof::Declared,
                &other,
                Coverage::Exhaustive,
                true
            ));
        }
        let mut terminal = row.clone();
        terminal.terminal = true;
        let mut actual = row.clone();
        actual.argument_id = Some("actual".into());
        let mut receiver = row.clone();
        receiver.binding_kind = Some(Kind::Receiver);
        let mut missing = row.clone();
        missing.binding_kind = Some(Kind::MissingRequired);
        let mut unknown = row.clone();
        unknown.binding_kind = None;
        for other in [terminal, actual, receiver, missing, unknown] {
            assert!(!declared_defaulted_row_is_excluded(
                ResolvedCallProof::Declared,
                &other,
                Coverage::Exhaustive,
                true
            ));
        }
    }
}

#[cfg(test)]
mod selector_gap_capture_tests {
    use super::*;
    use brokk_bifrost_rql_api::structural::results::GapAttribution;

    #[test]
    fn duplicate_gap_display_combines_without_changing_witness_admission() {
        let location =
            |name: Option<&str>| GapSiteLocation::new(name.map(str::to_owned), Some((3, 3)));
        for order in [[Some("a"), None, Some("b")], [Some("b"), Some("a"), None]] {
            let mut display = GapDisplay::default();
            for name in order {
                display.merge(location(name));
            }
            assert_eq!(display.location.unwrap().callable, None);
            assert!(display.conflict);
        }
        let mut display = GapDisplay::default();
        display.merge(location(None));
        display.merge(location(Some("a")));
        assert_eq!(display.location.unwrap().callable.as_deref(), Some("a"));
    }

    #[test]
    fn optional_pool_is_evicted_before_a_later_witness_is_refused() {
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("fixture"),
            "a.py",
        );
        let first = UndecidedCallSite {
            file: file.clone(),
            source_identity: None,
            call_range: (1, 10),
            actual_range: None,
            actual_id: None,
        };
        let mut second = first.clone();
        second.call_range = (11, 20);
        let step = QueryStep::CallArgument(CallArgumentSelector::FormalName("wanted".into()));
        let budget = ExecutionMemoryBudget::new(1_000_000, None);
        let mut seed_cache = SeedMemo::default();
        let mut sites = BTreeMap::new();
        let mut lost = None;
        let mut pool = GapDisplayPool::default();
        retain_undecided_site(
            &mut sites,
            &budget,
            &mut seed_cache,
            &mut lost,
            first.clone(),
            &step,
        );
        pool.record(
            &budget,
            first.clone(),
            GapSiteLocation::new(Some("module.function".into()), Some((3, 3))),
        );
        assert!(pool.location_for(&first).is_some());
        let second_charge = undecided_site_bytes(&second, &step, false);
        let filler = budget.local_capacity_bytes() - budget.local_live_bytes() - second_charge + 1;
        let hold = budget
            .try_reserve(filler)
            .expect("leave one byte too little for the next witness");
        retain_undecided_site(
            &mut sites,
            &budget,
            &mut seed_cache,
            &mut lost,
            second.clone(),
            &step,
        );
        assert!(lost.is_none());
        assert!(sites[&file].sites.contains_key(&second));
        assert!(
            pool.location_for(&first).is_none(),
            "mandatory admission evicts the pool"
        );
        pool.record(
            &budget,
            first.clone(),
            GapSiteLocation::new(Some("again".into()), Some((3, 3))),
        );
        assert!(
            pool.location_for(&first).is_none(),
            "an evicted pool stays evicted for this step"
        );
        drop(sites);
        drop(hold);
        drop(pool);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn refused_optional_pool_does_not_omit_witness_or_report_a_gap() {
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("fixture"),
            "a.py",
        );
        let site = UndecidedCallSite {
            file: file.clone(),
            source_identity: None,
            call_range: (1, 10),
            actual_range: None,
            actual_id: None,
        };
        let step = QueryStep::CallArgument(CallArgumentSelector::FormalName("wanted".into()));
        let budget = ExecutionMemoryBudget::new(undecided_site_bytes(&site, &step, true), None);
        let mut seed_cache = SeedMemo::default();
        let mut sites = BTreeMap::new();
        let mut lost = None;
        let mut pool = GapDisplayPool::default();
        let capture = GapCapture::enter(true);
        retain_undecided_site(
            &mut sites,
            &budget,
            &mut seed_cache,
            &mut lost,
            site.clone(),
            &step,
        );
        pool.record(
            &budget,
            site.clone(),
            GapSiteLocation::new(Some("module.function".into()), Some((3, 3))),
        );
        assert!(sites[&file].sites.contains_key(&site));
        assert!(!sites[&file].lost_sites && lost.is_none());
        assert!(pool.location_for(&site).is_none());
        assert_eq!(
            GapCapture::current(&CodeQueryCompletion::Complete, false, &[]),
            GapReceipt::NoGap
        );
        drop(capture);
    }

    #[test]
    fn refused_duplicate_display_drops_the_whole_site() {
        let site = UndecidedCallSite {
            file: ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                "a.py",
            ),
            source_identity: None,
            call_range: (1, 10),
            actual_range: None,
            actual_id: None,
        };
        let budget = ExecutionMemoryBudget::new(100_000, None);
        let mut pool = GapDisplayPool::default();
        pool.record(
            &budget,
            site.clone(),
            GapSiteLocation::new(None, Some((3, 3))),
        );
        assert!(pool.location_for(&site).is_some());
        let hold = budget
            .try_reserve(budget.local_capacity_bytes() - budget.local_live_bytes())
            .unwrap();
        pool.record(
            &budget,
            site.clone(),
            GapSiteLocation::new(Some("module.function".into()), Some((3, 3))),
        );
        assert!(pool.location_for(&site).is_none());
        drop(hold);
        pool.record(
            &budget,
            site.clone(),
            GapSiteLocation::new(Some("module.function".into()), Some((3, 3))),
        );
        assert!(pool.location_for(&site).is_none());
    }

    #[test]
    fn display_pool_merges_duplicate_callers_order_independently() {
        let site = UndecidedCallSite {
            file: ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                "a.py",
            ),
            source_identity: None,
            call_range: (1, 10),
            actual_range: None,
            actual_id: None,
        };
        for names in [
            [Some("first"), None, Some("second")],
            [Some("second"), Some("first"), None],
        ] {
            let budget = ExecutionMemoryBudget::unlimited();
            let mut pool = GapDisplayPool::default();
            for name in names {
                pool.record(
                    &budget,
                    site.clone(),
                    GapSiteLocation::new(name.map(str::to_owned), Some((3, 3))),
                );
            }
            let location = pool.location_for(&site).unwrap();
            assert_eq!(location.callable, None);
            assert_eq!((location.start_line, location.end_line), (Some(3), Some(3)));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17743: failed sibling reads must charge retained diagnostics"
    )]
    fn sibling_argument_read_diagnostics_respect_memory_budget() {
        let budget = ExecutionMemoryBudget::new(4096, None);
        let mut seed = SeedMemo::default();
        let mut diagnostics = Vec::new();
        let mut refused = false;
        for index in 0..100 {
            let file = ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                format!("dir/{index:04}/long_source_name.py"),
            );
            let mut diagnostic = super::super::incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticResultsOmitted,
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                "workspace",
                brokk_bifrost_core::bounded_prose!(
                    "sibling_argument could not read typed site.value evidence for {index}"
                ),
                Vec::new(),
            );
            diagnostic.origin_paths = DiagnosticOriginPaths::single_file(&file);
            diagnostic.withheld_rows_path = attributed_rows_path(&file);
            if let Err(error) =
                retain_charged_read_diagnostic(&mut diagnostics, diagnostic, &budget, &mut seed)
            {
                push_memory_budget_diagnostic(&mut diagnostics, error, "sibling_argument");
                refused = true;
                break;
            }
            assert!(budget.local_live_bytes() <= budget.local_capacity_bytes());
        }
        assert!(refused && diagnostics.len() > 1, "{diagnostics:?}");
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted)
        );
        let clone = diagnostics[0].clone();
        let held = budget.local_live_bytes();
        drop(diagnostics);
        assert!(budget.local_live_bytes() > 0 && budget.local_live_bytes() < held);
        drop(clone);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn witness_sizing_does_not_record_a_gap_but_emission_does() {
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("fixture"),
            "a/b.py",
        );
        let site = UndecidedCallSite {
            file: file.clone(),
            source_identity: None,
            call_range: (1, 10),
            actual_range: Some((3, 4)),
            actual_id: Some("a".into()),
        };
        let step = QueryStep::CallArgument(CallArgumentSelector::FormalName("wanted".into()));
        let _capture = GapCapture::enter(true);
        assert!(undecided_site_bytes(&site, &step, true) > 0);
        assert_eq!(
            GapCapture::current(&CodeQueryCompletion::Complete, false, &[]),
            GapReceipt::NoGap
        );

        let raw = call_binding_selector_undecided_diagnostic_value(&file, &step);
        let first = call_binding_selector_undecided_diagnostic(&file, &step);
        let second = call_binding_selector_undecided_diagnostic(&file, &step);
        // Normalization must not change the value or capacities used by sizing.
        assert_eq!(raw, first);
        assert_eq!(raw.origin_paths, first.origin_paths);
        assert_eq!(raw.message.capacity(), first.message.capacity());
        assert_eq!(
            raw.withheld_rows_path.as_ref().map(String::capacity),
            first.withheld_rows_path.as_ref().map(String::capacity)
        );
        assert_eq!(
            memory_accounting::diagnostic_bytes(&raw),
            memory_accounting::diagnostic_bytes(&first)
        );
        let diagnostics = [first, second];
        let completion = code_query_completion(false, &diagnostics);
        assert!(matches!(
            GapCapture::current(&completion, false, &diagnostics),
            GapReceipt::Gap(GapAttribution::FilesWithCauses { files, .. })
                if files.paths().len() == 1
                    && files.paths().iter().any(|path| path.as_str() == "a/b.py")
        ));
    }
}

#[cfg(all(test, unix))]
mod selector_diagnostic_tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::path::PathBuf;

    #[test]
    fn undecided_selector_attribution_requires_a_portable_native_path() {
        let step = QueryStep::CallArgument(CallArgumentSelector::FormalName("wanted".to_owned()));
        for (path, expected) in [
            (PathBuf::from("a/b.py"), Some("a/b.py")),
            (PathBuf::from("a\\b.py"), None),
            (
                PathBuf::from(OsString::from_vec(b"a/\xff.py".to_vec())),
                None,
            ),
        ] {
            let file = ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                path,
            );
            let _capture = GapCapture::enter(true);
            let diagnostic = call_binding_selector_undecided_diagnostic(&file, &step);
            assert_eq!(diagnostic.withheld_rows_path.as_deref(), expected);
            assert_eq!(
                diagnostic.origin_paths,
                expected.map_or(
                    DiagnosticOriginPaths::Global,
                    DiagnosticOriginPaths::single_portable_path,
                )
            );
            let diagnostics = [diagnostic];
            let completion = code_query_completion(false, &diagnostics);
            let receipt = GapCapture::current(&completion, false, &diagnostics);
            if expected.is_none() {
                assert!(receipt.is_unknown(), "{receipt:?}");
            } else {
                assert!(matches!(
                    receipt,
                    GapReceipt::Gap(
                        brokk_bifrost_rql_api::structural::results::GapAttribution::FilesWithCauses { .. }
                    )
                ));
            }
        }
    }
}

#[cfg(test)]
mod capture_anchor_tests {
    use super::*;
    use crate::structural::matcher::CaptureBinding;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn terminal_admitted_macro_uses_producer_actual_ids_without_written_positions() {
        use crate::analyzer::usages::call_shape::ArgumentRow;
        use brokk_bifrost_core::analyzer::structural::callable::CallShapeCoverage;
        let argument = |id: &str, start, position| ArgumentRow {
            id: id.into(),
            group_id: "group".into(),
            argument_index: start,
            name: None,
            spread: false,
            node: None,
            position,
            range: crate::analyzer::Range {
                start_byte: start,
                end_byte: start + 1,
                start_line: 0,
                end_line: 0,
            },
        };
        // These match call_shape_for_call's selected runtime candidate rows:
        // producer IDs, semantic source ranges and no written positions.
        let arguments = [
            argument("actual-a", 11, None),
            argument("actual-b", 22, None),
        ];
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("fixture"),
            "macro.rs",
        );
        let source_identity =
            crate::analyzer::semantic::ContentIdentity::hash_bytes(b"macro source");
        let step = QueryStep::CallArgument(CallArgumentSelector::FormalIndex(0));
        let budget = ExecutionMemoryBudget::unlimited();
        let mut files = BTreeMap::new();
        let mut seed_cache = SeedMemo::default();
        let mut lost = None;
        assert!(record_terminal_actuals(
            &mut files,
            &budget,
            &mut seed_cache,
            &mut lost,
            &file,
            Some(source_identity),
            (1, 30),
            CallShapeCoverage::AdmittedCandidateMacro,
            &arguments,
            &step,
            |_| None,
            &mut GapDisplayPool::default()
        ));
        let sites = &files[&file].sites;
        assert_eq!(sites.len(), 2);
        for (id, start) in [("actual-a", 11), ("actual-b", 22)] {
            assert!(
                sites
                    .keys()
                    .any(|site| site.actual_id.as_deref() == Some(id)
                        && site.actual_range == Some((start, start + 1))
                        && site.source_identity == Some(source_identity))
            );
        }
        assert!(lost.is_none());
        let mut refused = BTreeMap::new();
        assert!(!record_terminal_actuals(
            &mut refused,
            &budget,
            &mut seed_cache,
            &mut lost,
            &file,
            None,
            (1, 30),
            CallShapeCoverage::CandidateMacroDerived,
            &arguments,
            &step,
            |_| None,
            &mut GapDisplayPool::default()
        ));
        assert!(refused.is_empty());
        let written = [argument("written", 33, Some(0))];
        assert!(record_terminal_actuals(
            &mut refused,
            &budget,
            &mut seed_cache,
            &mut lost,
            &file,
            None,
            (31, 40),
            CallShapeCoverage::Exact,
            &written,
            &step,
            |_| None,
            &mut GapDisplayPool::default()
        ));
        assert_eq!(refused[&file].sites.len(), 1);
        assert!(!record_terminal_actuals(
            &mut BTreeMap::new(),
            &budget,
            &mut seed_cache,
            &mut lost,
            &file,
            None,
            (41, 50),
            CallShapeCoverage::UnknownDynamic,
            &[],
            &step,
            |_| None,
            &mut GapDisplayPool::default()
        ));
    }

    #[test]
    fn frozen_witness_keeps_query_grant_until_last_diagnostic_clone() {
        let budget = ExecutionMemoryBudget::unlimited();
        let step = QueryStep::CallArgument(CallArgumentSelector::FormalName("wanted".into()));
        let site = UndecidedCallSite {
            source_identity: None,
            file: ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                "source.py",
            ),
            call_range: (1, 10),
            actual_range: Some((3, 4)),
            actual_id: Some("a".into()),
        };
        let mut files = BTreeMap::new();
        let mut lost = None;
        retain_undecided_site(
            &mut files,
            &budget,
            &mut SeedMemo::default(),
            &mut lost,
            site,
            &step,
        );
        assert!(lost.is_none());
        let (file, builder) = files.into_iter().next().unwrap();
        let charged = builder.reservation.bytes()
            + builder
                .sites
                .values()
                .map(MemoryReservation::bytes)
                .sum::<usize>();
        assert!(charged > 0);
        let mut diagnostic = call_binding_selector_undecided_diagnostic(&file, &step);
        diagnostic.undecided_call_sites = UndecidedCallSites::freeze_charged(
            builder.sites,
            builder.lost_sites,
            builder.reservation,
            budget.clone(),
        );
        let replay = diagnostic.clone();
        let normalized = normalize_query_diagnostics(vec![diagnostic.clone(), diagnostic]);
        assert_eq!(normalized.len(), 1);
        assert_eq!(budget.local_live_bytes(), charged);
        assert_eq!(normalized[0].undecided_call_sites.sites().len(), 1);
        drop(normalized);
        assert_eq!(budget.local_live_bytes(), charged);
        assert_eq!(replay.undecided_call_sites.sites().len(), 1);
        drop(replay);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn witness_admission_charges_diagnostic_once_per_file() {
        let step = QueryStep::CallArgument(CallArgumentSelector::FormalName("wanted".into()));
        let first = UndecidedCallSite {
            source_identity: None,
            file: ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                "first.py",
            ),
            call_range: (10, 18),
            actual_range: Some((12, 13)),
            actual_id: Some("actual-10".into()),
        };
        let mut second = first.clone();
        second.call_range = (30, 38);
        second.actual_range = Some((32, 33));
        second.actual_id = Some("actual-30".into());
        let path = first.file.rel_path().as_os_str().len();
        let old_charge = std::mem::size_of::<UndecidedCallSite>()
            + std::mem::size_of::<usize>()
            + path
            + first.actual_id.as_ref().unwrap().capacity()
            + std::mem::size_of::<(ProjectFile, UndecidedCallSites)>()
            + std::mem::size_of::<usize>()
            + 4 * path;
        let first_charge = undecided_site_bytes(&first, &step, true);
        assert!(first_charge > old_charge);
        let budget = ExecutionMemoryBudget::new(old_charge, None);
        let mut seed_cache = SeedMemo::default();
        let mut sites = BTreeMap::new();
        let mut lost = None;
        retain_undecided_site(
            &mut sites,
            &budget,
            &mut seed_cache,
            &mut lost,
            first.clone(),
            &step,
        );
        assert!(lost.is_some());
        assert!(sites.is_empty());
        drop(budget);

        let extra = undecided_site_bytes(&second, &step, false);
        let budget = ExecutionMemoryBudget::new(first_charge + extra, None);
        let mut lost = None;
        retain_undecided_site(
            &mut sites,
            &budget,
            &mut seed_cache,
            &mut lost,
            first,
            &step,
        );
        retain_undecided_site(
            &mut sites,
            &budget,
            &mut seed_cache,
            &mut lost,
            second,
            &step,
        );
        assert!(lost.is_none());
        assert_eq!(sites.values().next().unwrap().sites.len(), 2);
        assert_eq!(
            sites
                .values()
                .map(|builder| builder.reservation.bytes()
                    + builder
                        .sites
                        .values()
                        .map(MemoryReservation::bytes)
                        .sum::<usize>())
                .sum::<usize>(),
            first_charge + extra
        );
    }

    #[test]
    #[hardwon("#15952: call witness admission must charge all files and signal loss")]
    fn undecided_call_witness_admission_is_shared_across_files() {
        let site = |path: &str, start| UndecidedCallSite {
            source_identity: None,
            file: ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                path,
            ),
            call_range: (start, start + 8),
            actual_range: Some((start + 2, start + 3)),
            actual_id: Some(format!("actual-{start}")),
        };
        let first = site("first.py", 10);
        let same_file = site("first.py", 30);
        let second_file = site("second.py", 50);
        let step = QueryStep::CallArgument(CallArgumentSelector::FormalName("wanted".into()));
        let cap = undecided_site_bytes(&first.clone(), &step, true);
        let budget = ExecutionMemoryBudget::new(cap, None);

        let mut seed_cache = SeedMemo::default();
        let mut sites = BTreeMap::new();
        let mut lost = None;

        retain_undecided_site(
            &mut sites,
            &budget,
            &mut seed_cache,
            &mut lost,
            first.clone(),
            &step,
        );
        assert!(lost.is_none(), "the first file fits exactly");
        assert_eq!(
            sites
                .values()
                .map(|builder| builder.reservation.bytes()
                    + builder
                        .sites
                        .values()
                        .map(MemoryReservation::bytes)
                        .sum::<usize>())
                .sum::<usize>(),
            cap
        );
        retain_undecided_site(
            &mut sites,
            &budget,
            &mut seed_cache,
            &mut lost,
            first.clone(),
            &step,
        );
        assert!(lost.is_none(), "a duplicate has no new byte charge");
        assert_eq!(
            sites
                .values()
                .map(|builder| builder.reservation.bytes()
                    + builder
                        .sites
                        .values()
                        .map(MemoryReservation::bytes)
                        .sum::<usize>())
                .sum::<usize>(),
            cap
        );
        retain_undecided_site(
            &mut sites,
            &budget,
            &mut seed_cache,
            &mut lost,
            same_file,
            &step,
        );
        assert!(lost.take().is_some(), "the denied witness must signal loss");
        assert!(sites[&first.file].lost_sites);
        assert_eq!(sites[&first.file].sites.len(), 1);
        retain_undecided_site(
            &mut sites,
            &budget,
            &mut seed_cache,
            &mut lost,
            second_file.clone(),
            &step,
        );
        assert!(lost.is_some(), "a refused new file must signal global loss");
        assert!(!sites.contains_key(&second_file.file));
        assert_eq!(sites.len(), 1);
        assert_eq!(
            sites
                .values()
                .map(|builder| builder.reservation.bytes()
                    + builder
                        .sites
                        .values()
                        .map(MemoryReservation::bytes)
                        .sum::<usize>())
                .sum::<usize>(),
            cap,
            "refusal must not retain an overshoot"
        );
        drop(sites);
    }

    #[test]
    #[hardwon(
        "#10229: round 6 found anchor copied the entire capture set for every captured range"
    )]
    fn anchored_rows_share_capture_allocation() {
        let bindings = (0..2048)
            .map(|index| CaptureBinding {
                name: "x".into(),
                span: crate::structural::facts::Span {
                    start_byte: index,
                    end_byte: index + 1,
                },
                text: "x".into(),
                start_line: 0,
                start_column: index,
                end_line: 0,
                end_column: index + 1,
                kind: None,
                source_identity: crate::analyzer::semantic::ContentIdentity::hash_bytes(b"x"),
                node: None,
            })
            .collect::<Vec<_>>();
        let matched = FactMatch {
            selected_pattern_source: Default::default(),
            node: 0,
            captures: bindings.into(),
            reported_range: None,
            heuristic: None,
        };
        let facts = FileFacts::from_source_and_rows(
            "x".into(),
            brokk_bifrost_core::analyzer::source_facts::SourceFactRows::new(Vec::new(), Vec::new()),
            brokk_bifrost_core::analyzer::structural::facts::StructuralFactRows::new(
                Vec::new(),
                brokk_bifrost_core::compact_graph::CompactRows::from_parts(vec![0], Vec::new()),
                brokk_bifrost_core::compact_graph::CompactRows::from_parts(vec![0], Vec::new()),
                vec![crate::structural::facts::Span {
                    start_byte: 0,
                    end_byte: 1,
                }],
            ),
        );
        let anchored = capture_anchor_matches(&matched, &facts, "x");
        assert_eq!(anchored.len(), 2048);
        for row in anchored {
            assert!(Arc::ptr_eq(&row.captures, &matched.captures));
        }
    }
}

#[cfg(test)]
mod method_name_tests {
    use super::method_names_proven_different;

    #[test]
    fn raw_identifiers_on_either_side_preserve_candidates() {
        for (written, target, excluded) in [
            ("try", "r#try", false),
            ("r#try", "try", false),
            ("r#try", "r#try", false),
            ("m", "r#n", true),
            ("r#m", "n", true),
            ("é", "m", false),
            ("m", "é", false),
        ] {
            assert_eq!(method_names_proven_different(written, target), excluded);
        }
    }
}

#[cfg(test)]
mod semantic_ir_read_tests {
    use super::{
        SemanticIrReadScope, query_plan_reads_persisted_semantic_ir,
        query_plan_semantic_ir_read_scope,
    };
    use crate::query::CodeQuery;

    fn plan(json: serde_json::Value) -> crate::query::CodeQueryPlan {
        CodeQuery::from_json(&json).expect("test plan decodes").plan
    }

    #[test]
    fn audited_no_facet_readers_count_as_persisted_ir_reads() {
        // Each of these steps has an empty `semantic_facets()` list, so the
        // schema annotation alone would miss it. The predicate must not.
        for steps in [
            serde_json::json!([{"op": "enclosing_decl"}, {"op": "call_sites_to"}]),
            serde_json::json!([{"op": "call_shape"}]),
            serde_json::json!([{"op": "receiver_targets"}]),
            serde_json::json!([{"op": "points_to"}]),
        ] {
            let plan = plan(serde_json::json!({
                "match": {"kind": "call", "callee": {"name": "OpenRes"}},
                "steps": steps,
            }));
            assert!(
                query_plan_reads_persisted_semantic_ir(&plan),
                "an audited no-facet IR reader must be in the plan predicate"
            );
        }
    }

    #[test]
    fn a_facet_step_is_a_persisted_ir_read() {
        let plan = plan(serde_json::json!({
            "languages": ["go"],
            "match": {"kind": "function", "name": "OpenRes"},
            "steps": [{"op": "enclosing_decl"}, {"op": "call_sites_from"}],
        }));
        assert!(query_plan_reads_persisted_semantic_ir(&plan));
        assert_eq!(
            query_plan_semantic_ir_read_scope(&plan, false),
            Some(SemanticIrReadScope::EveryPlanLanguage)
        );
    }

    #[test]
    fn pure_structural_queries_are_not_ir_reads() {
        let json = serde_json::json!({
            "languages": ["go"],
            "match": {"kind": "function", "name": "OpenRes"},
            "steps": [],
        });
        let plan = plan(json);
        assert!(!query_plan_reads_persisted_semantic_ir(&plan));
        assert_eq!(query_plan_semantic_ir_read_scope(&plan, false), None);
    }

    #[test]
    fn call_shape_narrows_to_its_exact_producer_languages() {
        let plan = plan(serde_json::json!({
            "languages": ["python"],
            "match": {"kind": "call", "callee": {"name": "run"}},
            "steps": [{"op": "call_shape"}],
        }));
        assert_eq!(
            query_plan_semantic_ir_read_scope(&plan, false),
            Some(SemanticIrReadScope::RustAndGo)
        );
    }

    #[test]
    fn a_rust_language_rule_seed_reads_ir_without_a_facet() {
        let plan = plan(serde_json::json!({
            "languages": ["rust"],
            "match": {"kind": "function", "name": "open_res"},
            "steps": [],
        }));
        assert!(!query_plan_reads_persisted_semantic_ir(&plan));
        assert_eq!(
            query_plan_semantic_ir_read_scope(&plan, true),
            Some(SemanticIrReadScope::RustOnly)
        );
    }
}

#[cfg(test)]
mod flow_relation_step_lifecycle_tests {
    use super::super::tests::inline_project::InlineTestProject;
    use super::*;
    use crate::analyzer::semantic::{SemanticBudget, SemanticRequest};
    use crate::analyzer::{AnalyzerConfig, AnalyzerQueryScope};
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    use brokk_bifrost_flow_lib::flow_state::{FlowRelation, FlowStateAxis, FlowStateAxisSet};
    use brokk_bifrost_rql::FlowRelationFilter;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21567: r2 review: relation-report dedupe conflated aggregate and retained derivations"
    )]
    fn relation_step_reports_retained_gap_in_both_input_orders() {
        const SOURCE: &str =
            "function selected(input) { const ns = {}; ns.value = input; return ns.value; }";
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file("main.js", SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        let file = project.file("main.js");
        let cancellation = CancellationToken::default();
        let outcome = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
            )
            .unwrap();
        let artifact = outcome.available_value().expect("JavaScript artifact");
        let handle = artifact
            .procedures()
            .iter()
            .find_map(|p| {
                (p.locator().declaration().last_segment_name() == Some("selected"))
                    .then(|| artifact.procedure_handle(p.id()).unwrap())
            })
            .expect("selected procedure");
        let procedure =
            semantic::SemanticProcedureValue::fixture(handle.clone(), file.clone(), SOURCE);
        let mut flow_cache = flow_state::FlowStateTraversalCache::default();
        let retained = flow_cache
            .for_seed_procedure(
                &workspace,
                &file,
                brokk_bifrost_analysis::test_support::same_key_budget_gap_outcome(&handle),
                &handle,
                None,
            )
            .expect("seed admitted");
        let aggregate = flow_cache.for_materialized_procedure(
            &workspace,
            &file,
            outcome.clone(),
            &handle,
            None,
        );
        let property_axis = FlowStateAxis::PropertyReachingRelation;
        assert!(!retained.completeness.covers(property_axis));
        assert!(aggregate.completeness.covers(property_axis));
        assert!(aggregate.procedures[0].completeness.covers(property_axis));
        let property_row = aggregate.procedures[0]
            .relations
            .iter()
            .find(|r| {
                r.relation == FlowRelation::Reaching
                    && aggregate.procedures[0].event(r.target_event).subject.kind()
                        == brokk_bifrost_flow_lib::flow_state::FlowSubjectKind::Property
            })
            .expect("aggregate property reaching relation");
        let point = aggregate.procedures[0]
            .event(property_row.target_event)
            .point;
        let selected =
            flow_cache.for_selected_property(&workspace, &file, outcome, &handle, point, None);
        let selected_derivation = &selected.procedures[0];
        assert!(!selected_derivation.relations.is_empty());
        let proof = Arc::new(flow_state::SelectedPropertyRelations {
            point,
            relations: selected_derivation.relations.clone().into_boxed_slice(),
            completeness: selected_derivation.completeness.clone(),
        });
        let relation = flow_state::FlowRelationValue {
            file_state: Arc::clone(&aggregate),
            procedure_index: 0,
            relation: 0,
            published_axes: FlowStateAxisSet::ALL,
            file: file.clone(),
            procedure_id: Arc::from(procedure.wire_id()),
            procedure: handle.clone(),
            diagnostic_procedure: procedure.clone(),
            selected_property: Some(proof),
        };
        let endpoint = relation.endpoint(true);
        let seed_event = retained.procedures[0]
            .events
            .iter()
            .position(|e| {
                e.point == point
                    && e.subject.kind()
                        == brokk_bifrost_flow_lib::flow_state::FlowSubjectKind::Property
            })
            .expect("retained property event");
        let seed = flow_state::StateEventValue {
            file_state: retained,
            procedure_index: 0,
            event: seed_event,
            published_axes: FlowStateAxisSet::ALL,
            file,
            procedure_id: Arc::from(procedure.wire_id()),
            procedure: handle,
            diagnostic_procedure: procedure,
            selected_property_origin: None,
        };
        let row = |value| PipelineRow {
            call_path_evidence: None,
            value,
            traces: Vec::new(),
            provenance_truncated: false,
            row_projection: Vec::new(),
            tracked_bytes: 0,
        };
        let step = QueryStep::FlowRelationsOf(FlowRelationFilter {
            relations: vec![FlowRelation::Reaching],
            ..Default::default()
        });
        let memory = ExecutionMemoryBudget::unlimited();
        let mut seed_cache = SeedMemo::default();
        let mut budget = CodeQueryExecutionBudget::default();
        let mut semantic = Some(semantic::SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits::default(),
        ));
        let mut run = |input: Vec<PipelineRow>, diagnostics: &mut Vec<CodeQueryDiagnostic>| {
            apply_pipeline_step(
                analyzer,
                scope.token(),
                Some(&workspace),
                StructuralAccessMode::ScanOnly,
                &step,
                false,
                false,
                PythonReceiverDemand::None,
                None,
                &[],
                call_binding::CallBindingIdentityRequest::None,
                input,
                &mut MemoryReservation::empty(),
                None,
                None,
                &mut Default::default(),
                &mut Default::default(),
                &mut Default::default(),
                &mut Default::default(),
                &HashMap::default(),
                &mut Default::default(),
                &mut Default::default(),
                &mut flow_cache,
                &mut Default::default(),
                &mut Default::default(),
                &mut Default::default(),
                &mut Default::default(),
                &mut Default::default(),
                &mut Default::default(),
                &mut Default::default(),
                &mut Default::default(),
                &mut Default::default(),
                &mut Default::default(),
                &mut Default::default(),
                &mut Default::default(),
                &mut None,
                &mut semantic,
                &mut budget,
                &mut Default::default(),
                false,
                false,
                &mut None,
                &mut Vec::new(),
                &mut None,
                &mut ReuseVerdict::Content,
                CodeQueryExecutionLimits::default(),
                PipelineOutputLimit::Budget(100),
                None,
                diagnostics,
                None,
                &mut None,
                None,
                None,
                None,
                &memory,
                &mut seed_cache,
                None,
            )
        };
        // Complete selected-property rows neither report nor render evidence.
        row_relations::RELATION_REPORT_CALLS.with(|count| count.set(0));
        semantic::DIAGNOSTIC_SOURCE_RENDERS.with(|count| count.set(0));
        semantic::RELATED_FLOW_REASON_RENDERS.with(|count| count.set(0));
        let mut complete_diagnostics = Vec::new();
        let complete_rows = (0..20)
            .map(|_| row(PipelineValue::StateEvent(Box::new(endpoint.clone()))))
            .collect();
        let (complete_output, _reservation, exhausted, truncated) =
            run(complete_rows, &mut complete_diagnostics);
        assert!(
            !complete_output.is_empty()
                && !exhausted
                && !truncated
                && complete_diagnostics.is_empty()
        );
        row_relations::RELATION_REPORT_CALLS.with(|count| assert_eq!(count.get(), 0));
        semantic::DIAGNOSTIC_SOURCE_RENDERS.with(|count| assert_eq!(count.get(), 0));
        semantic::RELATED_FLOW_REASON_RENDERS.with(|count| assert_eq!(count.get(), 0));

        for events in [
            [endpoint.clone(), seed.clone()],
            [seed.clone(), endpoint.clone()],
        ] {
            let mut diagnostics = Vec::new();
            let input = events
                .into_iter()
                .map(|event| row(PipelineValue::StateEvent(Box::new(event))))
                .collect();
            let (output, _reservation, exhausted, truncated) = run(input, &mut diagnostics);
            assert!(!exhausted && !truncated && !output.is_empty());
            assert!(
                diagnostics.iter().any(|d| d.incompleteness
                    == Incompleteness::Operational(DerivationExecutionCause::Budget)),
                "{diagnostics:?}"
            );
        }
    }
}

#[cfg(test)]
mod issue_22034_budget_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: occurrence gap base budget survives optional certificate refusal"
    )]
    fn occurrence_groups_do_not_require_certificate_budget() {
        use crate::analyzer::TestProject;
        use crate::analyzer::structural::occurrence_rows::occurrences_for_file;
        use brokk_bifrost_python_analysis::PythonAnalyzer;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = ProjectFile::new(root.clone(), "main.py");
        file.write("object.member()\n").unwrap();
        let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));
        let mut row = occurrences_for_file(&analyzer, &file, &CancellationToken::default())
            .unwrap()
            .rows
            .into_iter()
            .next()
            .unwrap();
        row.range.start_byte = 1;
        row.range.end_byte = 2;
        row.range.start_line = 1;
        row.range.end_line = 1;
        row.start_column = 2;
        row.end_column = 3;
        let mut groups = OccurrenceTargetGroups::new();
        let bytes = occurrence_target_group_bytes(&groups, &file);
        let budget = ExecutionMemoryBudget::new(bytes, None);
        let mut seed = SeedMemo::default();
        let mut diagnostics = Vec::new();
        let mut reuse = ReuseVerdict::Content;
        assert!(record_occurrence_gap(
            &mut groups,
            &budget,
            &mut seed,
            &row,
            &analyzer,
            &mut diagnostics,
            &mut reuse,
            OccurrenceGap::Target("ordinary"),
            None,
            None
        ));
        assert_eq!(budget.local_live_bytes(), bytes);
        assert!(groups.values().next().unwrap().certified_spans.is_none());
        groups.clear();
        assert_eq!(budget.local_live_bytes(), 0);
        assert!(record_certified_python_selection_gap(
            &mut groups,
            &budget,
            &mut seed,
            &row,
            &analyzer,
            &mut diagnostics,
            &mut reuse,
            None,
            None
        ));
        assert_eq!(budget.local_live_bytes(), bytes);
        assert!(groups.values().next().unwrap().certified_spans.is_none());
        assert!(diagnostics.is_empty());
        assert_eq!(reuse, EXECUTION_DEPENDENT);
        groups.clear();
        assert_eq!(budget.local_live_bytes(), 0);
        let roomy =
            ExecutionMemoryBudget::new(bytes + CERTIFIED_SPAN_BYTES + row.raw_spelling.len(), None);
        let mut retry_reuse = ReuseVerdict::Content;
        assert!(record_certified_python_selection_gap(
            &mut groups,
            &roomy,
            &mut seed,
            &row,
            &analyzer,
            &mut diagnostics,
            &mut retry_reuse,
            None,
            None,
        ));
        assert_eq!(
            groups
                .values()
                .next()
                .unwrap()
                .certified_spans
                .as_ref()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(retry_reuse, ReuseVerdict::Content);
        groups.clear();
        assert_eq!(roomy.local_live_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: many class fields share one mounted definition catalog"
    )]
    fn many_class_fields_are_narrowed_against_one_open_site() {
        use crate::structural::search::tests::inline_project::InlineTestProject;
        let mut fields = String::from("class Fields:\n");
        for n in 0..128 {
            fields.push_str(&format!("    field_{n} = []\n"));
        }
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("fields.py", fields)
            .file("open.py", "class Cursor:\n    @property\n    @vendor.hook\n    def f(self):\n        self.field_0 = []\n")
            .build();
        let workspace = fixture.workspace_analyzer(Default::default());
        let query = CodeQuery::from_sexp(r#"(limit 200 (except
          (enclosing-decl (language python (assignment :left (identifier) :right (collection_literal))))
          (candidate-target (filter :where ((outcome eq selected)) (candidates-of
            (occurrences-in :class reference :role member_position (language python
              (inside (assignment :left (field_access :object (identifier (name "self"))))
                      (field_access :object (identifier (name "self")))))))))))"#).unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let names: Vec<_> = result
            .results
            .iter()
            .filter_map(|row| match &row.value {
                CodeQueryResultValue::Declaration { value } => Some(value.fq_name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(names.len(), 127, "{result:#?}");
        assert!(!names.iter().any(|name| name.ends_with("Fields.field_0")));
        assert!(matches!(
            result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: optional certificate spans do not exhaust the base occurrence gap budget"
    )]
    fn occurrence_certificate_is_charged_only_when_retained() {
        let budget = ExecutionMemoryBudget::new(100, None);
        let mut reservation = MemoryReservation::new(budget.clone());
        let mut seed = SeedMemo::default();
        reserve_query_bytes(&mut seed, &mut reservation, 100).unwrap();
        let mut group = OccurrenceTargetSummary::with_reservation(reservation, budget.clone());
        assert_eq!(group.certified_reservation.bytes(), 0);
        assert!(group.certify_span((1, 2), "x"));
        assert!(group.certified_spans.is_none());
        assert_eq!(group.certified_reservation.bytes(), 0);
        assert_eq!(budget.local_live_bytes(), 100);
        group.clear_certified_spans();
        assert_eq!(budget.local_live_bytes(), 100);
    }
}
