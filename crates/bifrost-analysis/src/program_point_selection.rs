//! Selecting a semantic program point from a source position.
//!
//! One owner for the source mapping from a structural AST node to a program
//! point. RQL's `program-point-of` and the flow and reachability tools both
//! call [`source_mapped_points`]. A position that does not select exactly one
//! point is a typed refusal, never the nearest point.

use crate::analyzer::WorkspaceAnalyzer;
use crate::analyzer::semantic::workspace_oracle::dispatch::{
    ProcedureLookupProgress, ProcedureRangeLookupStatus, ProcedureSourceRangeIndex,
    procedure_source_extent, procedures_for_source_ranges,
};
use crate::analyzer::semantic::{
    CapabilitySupport, ProcedureHandle, ProcedureId, ProcedureSemantics, ProgramPoint,
    ProgramPointHandle, ProgramPointId, SemanticArtifact, SemanticBudget, SemanticCapability,
    SemanticEffect, SemanticOutcome, SemanticProviderError, SemanticRequest, SourceMappingKind,
    StructuralNodeIdentity,
};
use crate::analyzer::structural::facts::{FileFacts, NormalizedNode};
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};
use brokk_bifrost_core::cancellation::CancellationToken;
use std::sync::Arc;

use crate::site_context::{
    KnownValue, NotAnalyzedCause, SiteContext, SiteLocation, SiteRole, SiteValue, UnknownValueCause,
};

/// Operation labels passed to the `charge` callback of [`source_mapped_points`].
pub const POINT_OPERATION: &str = "program-point selection";
pub const SUSPEND_OPERATION: &str = "program-point suspend selection";

/// The program points of one procedure whose exact source mapping names
/// `identity`.
///
/// An await node selects only a point that carries an `AsyncSuspend` event:
/// uniqueness depends on the complete point inventory, even when one point has
/// an exact structural mapping. `charge` is called once per examined point and
/// once per examined event; when it returns false the scan stops and the
/// result is `None`, so the caller reports its own budget or cancellation.
pub fn source_mapped_points(
    semantics: &ProcedureSemantics,
    identity: StructuralNodeIdentity,
    is_await: bool,
    charge: &mut dyn FnMut(&'static str) -> bool,
) -> Option<Vec<ProgramPointId>> {
    let mut points = Vec::new();
    for id in semantics.structural_site_points(identity, charge)? {
        let point = semantics
            .point(id)
            .expect("an attested source point exists");
        if is_await && !point_has_async_suspend(point, charge)? {
            continue;
        }
        points.push(point.id);
    }
    Some(points)
}

fn point_has_async_suspend(
    point: &ProgramPoint,
    charge: &mut dyn FnMut(&'static str) -> bool,
) -> Option<bool> {
    for event in &point.events {
        if !charge(SUSPEND_OPERATION) {
            return None;
        }
        if matches!(event.effect, SemanticEffect::AsyncSuspend { .. }) {
            return Some(true);
        }
    }
    Some(false)
}

fn resolve_candidate_batch_to_points(
    procedures: &[ProcedureHandle],
    targets: &std::collections::HashMap<StructuralNodeIdentity, (u32, bool)>,
    cancellation: &CancellationToken,
) -> Result<std::collections::HashMap<u32, Vec<ProgramPointHandle>>, PointSelectionRefusal> {
    use std::collections::HashMap;
    let mut mapped = HashMap::<u32, Vec<ProgramPointHandle>>::new();
    let cancelled = || PointSelectionRefusal::ProcedureUnavailable(NotAnalyzedCause::Cancelled);
    let mut visits = 0usize;
    for procedure in procedures {
        let semantics = procedure.semantics();
        let mut per_node = HashMap::<u32, (bool, Vec<ProgramPointId>)>::new();
        for (source, point) in semantics
            .points()
            .iter()
            .map(|point| (point.source, point.id))
            .chain(
                semantics
                    .program_point_sources()
                    .iter()
                    .map(|site| (site.source, site.point)),
            )
        {
            if visits.is_multiple_of(256) && cancellation.is_cancelled() {
                return Err(cancelled());
            }
            visits += 1;
            if let Some(mapping) = semantics.source_mapping(source)
                && mapping.kind == SourceMappingKind::Exact
                && let Some(identity) = mapping.ast_identity
                && let Some(&(node, is_await)) = targets.get(&identity)
            {
                per_node
                    .entry(node)
                    .or_insert_with(|| (is_await, Vec::new()))
                    .1
                    .push(point);
            }
        }
        for (node, (is_await, mut ids)) in per_node {
            ids.sort_unstable();
            ids.dedup();
            for id in ids {
                if cancellation.is_cancelled() {
                    return Err(cancelled());
                }
                if is_await {
                    let point = semantics
                        .point(id)
                        .expect("an attested source point exists");
                    if !point_has_async_suspend(point, &mut |_| !cancellation.is_cancelled())
                        .ok_or_else(cancelled)?
                    {
                        continue;
                    }
                }
                mapped.entry(node).or_default().push(
                    procedure
                        .point_handle(id)
                        .expect("a procedure owns its points"),
                );
            }
        }
    }
    Ok(mapped)
}

/// A position in a source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourcePosition {
    /// 1-based line and 1-based column counting characters.
    LineColumn { line: usize, column: usize },
    /// Byte offset into the file's source.
    ByteOffset(usize),
}

/// The point a position selected, with the site it names.
#[derive(Debug, Clone)]
pub struct SelectedProgramPoint {
    pub identity: StructuralNodeIdentity,
    pub node_kind: NormalizedKind,
    pub point: ProgramPointHandle,
    pub site: SiteContext,
}

/// Why a position did not select exactly one program point.
#[derive(Debug, Clone)]
pub enum PointSelectionRefusal {
    /// No structural node of an admissible kind contains the position, or the
    /// position lies outside the file.
    NoNodeAtPosition,
    /// The innermost admissible nodes map to more than one program point.
    Ambiguous(Vec<ProgramPointHandle>),
    /// The selected node has no program point (its kind is not lowered).
    UnsupportedNode(NormalizedKind),
    /// The file has no structural facts in this workspace.
    FileNotAnalyzed,
    /// The semantic artifact for the file is not available.
    ProcedureUnavailable(NotAnalyzedCause),
}

/// Select the program point at `position` in `file`.
///
/// The node comes from the structural facts, which are derived from the
/// tree-sitter AST. Of the nodes whose span contains the position and whose
/// kind suits `role`, only those with the smallest span are candidates; the
/// source mapping then selects among them.
///
/// The caller first ensures persisted semantic IR for the workspace, as
/// `flow_query` does (`WorkspaceAnalyzer::ensure_semantic_ir_for_languages`).
/// Selection reads it to find the body the engines execute.
pub fn select_program_point(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    position: SourcePosition,
    role: SiteRole,
    cancellation: &CancellationToken,
) -> Result<SelectedProgramPoint, PointSelectionRefusal> {
    let facts = load_file_facts(workspace, file).ok_or(PointSelectionRefusal::FileNotAnalyzed)?;
    select_program_point_from_facts(workspace, file, &facts, position, role, cancellation)
        .map_err(|failure| failure.refusal)
}

fn load_file_facts(workspace: &WorkspaceAnalyzer, file: &ProjectFile) -> Option<Arc<FileFacts>> {
    let language = brokk_bifrost_core::analyzer::common::language_for_file(file);
    workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == language)
        .and_then(|provider| provider.structural_facts(file))
}

struct SelectionFailure<'a> {
    refusal: PointSelectionRefusal,
    bodies: Option<ExecutableBodies<'a>>,
}

impl From<PointSelectionRefusal> for SelectionFailure<'_> {
    fn from(refusal: PointSelectionRefusal) -> Self {
        Self {
            refusal,
            bodies: None,
        }
    }
}

/// A refusal together with optional suggestions from the same facts snapshot.
#[derive(Debug)]
pub struct PointSelectionRefusalWithHints {
    pub refusal: PointSelectionRefusal,
    pub hints: Result<Option<PointCandidates>, PointSelectionRefusal>,
}

/// Select a point, computing hints only if the source position is refused.
///
/// `accept_hint` filters candidate points using the caller's query-specific
/// endpoint semantics (for example, value-flow operand requirements).
/// The caller first ensures persisted semantic IR; see [`select_program_point`].
pub fn select_program_point_with_hints(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    position: SourcePosition,
    role: SiteRole,
    hint_role: &SiteRole,
    accept_hint: impl Fn(&ProgramPointHandle) -> bool,
    cancellation: &CancellationToken,
) -> Result<SelectedProgramPoint, PointSelectionRefusalWithHints> {
    let facts = load_file_facts(workspace, file).ok_or_else(|| PointSelectionRefusalWithHints {
        refusal: PointSelectionRefusal::FileNotAnalyzed,
        hints: Ok(None),
    })?;
    match select_program_point_from_facts(workspace, file, &facts, position, role, cancellation) {
        Ok(selected) => Ok(selected),
        Err(failure) => {
            let hints = if matches!(
                failure.refusal,
                PointSelectionRefusal::NoNodeAtPosition | PointSelectionRefusal::UnsupportedNode(_)
            ) {
                point_candidates_from_facts(
                    workspace,
                    file,
                    &facts,
                    failure.bodies,
                    position,
                    hint_role,
                    &accept_hint,
                    cancellation,
                )
            } else {
                Ok(None)
            };
            Err(PointSelectionRefusalWithHints {
                refusal: failure.refusal,
                hints,
            })
        }
    }
}

fn position_offset(
    facts: &FileFacts,
    position: SourcePosition,
) -> Result<usize, PointSelectionRefusal> {
    match position {
        SourcePosition::ByteOffset(offset) => Ok(offset),
        SourcePosition::LineColumn { line, column } => {
            let starts = facts.line_starts();
            let line_start = line
                .checked_sub(1)
                .and_then(|index| starts.get(index))
                .copied()
                .ok_or(PointSelectionRefusal::NoNodeAtPosition)?;
            let line_end = starts.get(line).copied().unwrap_or(facts.source().len());
            // The terminator is not on the line: the column just past the last
            // character may name it, no column beyond that exists.
            let text = facts.source()[line_start..line_end].trim_end_matches(['\n', '\r']);
            let skipped = column
                .checked_sub(1)
                .ok_or(PointSelectionRefusal::NoNodeAtPosition)?;
            let (byte, _) = text
                .char_indices()
                .chain(std::iter::once((text.len(), '\n')))
                .nth(skipped)
                .ok_or(PointSelectionRefusal::NoNodeAtPosition)?;
            Ok(line_start + byte)
        }
    }
}

/// Select the entry of the innermost non-synthetic procedure enclosing a source position.
/// The caller first ensures persisted semantic IR; see [`select_program_point`].
pub fn select_enclosing_procedure_entry(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    position: SourcePosition,
    cancellation: &CancellationToken,
) -> Result<SelectedProgramPoint, PointSelectionRefusal> {
    let cancelled = || PointSelectionRefusal::ProcedureUnavailable(NotAnalyzedCause::Cancelled);
    if cancellation.is_cancelled() {
        return Err(cancelled());
    }
    let facts = load_file_facts(workspace, file).ok_or(PointSelectionRefusal::FileNotAnalyzed)?;
    let offset = position_offset(&facts, position)?;
    if offset >= facts.source().len() {
        return Err(PointSelectionRefusal::NoNodeAtPosition);
    }
    let mut smallest = usize::MAX;
    let mut node_id = None;
    for (id, node) in facts.nodes().iter().enumerate() {
        if id.is_multiple_of(256) && cancellation.is_cancelled() {
            return Err(cancelled());
        }
        let span = node.span();
        if span.start_byte <= offset
            && offset < span.end_byte
            && span.end_byte - span.start_byte < smallest
        {
            smallest = span.end_byte - span.start_byte;
            node_id = Some(id as u32);
        }
    }
    let node_id = node_id.ok_or(PointSelectionRefusal::NoNodeAtPosition)?;
    let mut bodies = ExecutableBodies::new(workspace, file, cancellation)?;
    if bodies.artifact.key().revision().content() != facts.source_identity() {
        return Err(PointSelectionRefusal::ProcedureUnavailable(
            NotAnalyzedCause::Unknown,
        ));
    }
    use crate::analyzer::read_ledger::reason as derivation_reason;
    use crate::analyzer::semantic::statement_entries::ProcedureSyntax;
    use crate::analyzer::structural::facts::Span;
    let range = facts.range_of_span(Span {
        start_byte: offset,
        end_byte: offset + 1,
    });
    let lookup = procedures_for_source_ranges(&bodies.artifact, &[range], usize::MAX, cancellation);
    if lookup.status != ProcedureRangeLookupStatus::Complete {
        return Err(range_lookup_refusal(lookup.status));
    }
    let owners = innermost_procedures(
        lookup
            .handles
            .into_iter()
            .filter(|handle| !handle.semantics().properties().is_synthetic),
    )
    .iter()
    .map(|owner| bodies.select(owner.id()))
    .collect::<Result<Vec<_>, _>>()?;
    let entry = |owner: &ProcedureHandle| {
        owner
            .point_handle(owner.semantics().entry_point())
            .expect("procedure owns entry point")
    };
    let owner = match owners.as_slice() {
        [] => return Err(PointSelectionRefusal::NoNodeAtPosition),
        [owner] => owner,
        _ => {
            return Err(PointSelectionRefusal::Ambiguous(
                owners.iter().map(entry).collect(),
            ));
        }
    };
    use crate::analyzer::semantic::type_flow::source_span_for_node;
    use crate::analyzer::semantic::{SemanticBudgetDimension, SemanticBudgetExceeded};
    let max_source_bytes = SemanticBudget::default().limits().source_bytes;
    let prepared = ProcedureSyntax::prepare_with_max_source_bytes(
        workspace,
        owner,
        max_source_bytes,
        Some(cancellation),
    )
    .map_err(|open| {
        let minimum = open.minimum_source_bytes;
        let was_cancelled = open.cancelled;
        let reason = open.reason_joined(workspace.analyzer());
        if was_cancelled || reason == derivation_reason::CANCELLED {
            cancelled()
        } else if let Some(minimum) = minimum {
            PointSelectionRefusal::ProcedureUnavailable(NotAnalyzedCause::ExceededBudget(
                SemanticBudgetExceeded::new(
                    SemanticBudgetDimension::SourceBytes,
                    max_source_bytes,
                    minimum,
                ),
            ))
        } else {
            PointSelectionRefusal::ProcedureUnavailable(NotAnalyzedCause::Unknown)
        }
    })?;
    let proc_node = prepared
        .procedure_node(owner)
        .map_err(|_| PointSelectionRefusal::ProcedureUnavailable(NotAnalyzedCause::Unknown))?;
    let Some(cursor) = proc_node.named_descendant_for_byte_range(offset, offset + 1) else {
        return Err(PointSelectionRefusal::NoNodeAtPosition);
    };
    let body_node = proc_node.child_by_field_name("body");
    let mut ancestor = cursor;
    let mut steps = 0usize;
    while ancestor.id() != proc_node.id() {
        if steps.is_multiple_of(256) && cancellation.is_cancelled() {
            return Err(cancelled());
        }
        if (prepared.roles.nested_procedure)(ancestor)
            || ancestor.kind() == "const_block"
            || (body_node.is_some_and(|body| offset < body.start_byte())
                && (ancestor.child_by_field_name("body").is_some()
                    || matches!(ancestor.kind(), "block" | "compound_statement")))
        {
            return Err(PointSelectionRefusal::NoNodeAtPosition);
        }
        ancestor = ancestor
            .parent()
            .ok_or(PointSelectionRefusal::NoNodeAtPosition)?;
        steps += 1;
    }
    let candidates = candidates_at_offset(&facts, offset, &SiteRole::Value, cancellation)?;
    let mut mapped = resolve_candidates_to_points(
        &facts,
        &mut bodies,
        &candidates,
        &SiteRole::Value,
        cancellation,
    )?;
    if mapped.is_empty()
        && let [only] = candidates.as_slice()
        && let Some(call) = direct_callee_call(&facts, *only)
    {
        mapped = resolve_candidates_to_points(
            &facts,
            &mut bodies,
            &[call],
            &SiteRole::Call,
            cancellation,
        )?;
    }
    let (owner_start, owner_end) = procedure_source_extent(owner.semantics());
    let mapped_same_owner = !mapped.is_empty()
        && mapped
            .iter()
            .all(|(_, point)| point.procedure().id() == owner.id());
    if !mapped.is_empty()
        && !mapped_same_owner
        && mapped.iter().any(|(id, _)| {
            let span = facts.node(*id).span();
            (span.start_byte, span.end_byte) != (owner_start, owner_end)
        })
    {
        return Err(PointSelectionRefusal::NoNodeAtPosition);
    }
    let mapped_owner = mapped_same_owner
        && mapped.iter().all(|(id, _)| {
            let node = facts.node(*id);
            let span = node.span();
            (span.start_byte, span.end_byte) != (owner_start, owner_end)
                && (node.kind != NormalizedKind::Parameter
                    || node
                        .name_spans()
                        .any(|name| name.start_byte <= offset && offset < name.end_byte))
        });
    let mut owner_name = None;
    let mut name_conflict = false;
    for (index, node) in facts.nodes().iter().enumerate() {
        if index.is_multiple_of(256) && cancellation.is_cancelled() {
            return Err(cancelled());
        }
        let span = node.span();
        if node.satisfies_kind(NormalizedKind::Callable)
            && (span.start_byte, span.end_byte) == (owner_start, owner_end)
            && let Some(name) = node.name
        {
            if owner_name.is_some_and(|previous| previous != name) {
                name_conflict = true;
            }
            owner_name = Some(name);
        }
    }
    let owner_name_match = !name_conflict
        && owner_name.is_some_and(|name| name.start_byte <= offset && offset < name.end_byte);
    if !mapped_owner && !owner_name_match {
        let header = (cursor.id() == proc_node.id()
            && body_node
                .is_none_or(|body| offset < body.start_byte() || offset >= body.end_byte()))
            || proc_node
                .child_by_field_name("name")
                .is_some_and(|name| name.id() == cursor.id());
        let body = body_node.is_some_and(|body| {
            cursor.id() == body.id()
                || (cursor.kind() == "statement_list"
                    && cursor
                        .parent()
                        .is_some_and(|parent| parent.id() == body.id()))
        });
        let mut statement = false;
        if (prepared.roles.statement_kind)(cursor).is_some() {
            let cursor_span = source_span_for_node(cursor);
            for (index, site) in owner.semantics().statement_entries().iter().enumerate() {
                if index.is_multiple_of(256) && cancellation.is_cancelled() {
                    return Err(cancelled());
                }
                if owner
                    .semantics()
                    .source_mapping(site.source)
                    .is_some_and(|mapping| {
                        mapping.kind == SourceMappingKind::Exact
                            && mapping.locator.anchor().span() == cursor_span
                    })
                {
                    statement = true;
                    break;
                }
            }
        }
        if !(header || body || statement) {
            return Err(PointSelectionRefusal::NoNodeAtPosition);
        }
    }
    let (start, end) = procedure_source_extent(owner.semantics());
    let capped_end = facts
        .line_starts()
        .get(facts.line_of_byte(start))
        .copied()
        .unwrap_or(facts.source().len())
        .min(end);
    let text = facts.source().get(start..capped_end).ok_or(
        PointSelectionRefusal::ProcedureUnavailable(NotAnalyzedCause::Unknown),
    )?;
    let end = start + text.trim_end_matches(['\n', '\r']).len();
    Ok(SelectedProgramPoint {
        identity: StructuralNodeIdentity::new(facts.source_identity(), node_id),
        node_kind: facts.node(node_id).kind,
        point: entry(owner),
        site: SiteContext {
            site: source_site(file, &facts, start..end),
            role: SiteRole::Value,
            value: SiteValue::Unknown(UnknownValueCause::NotConstant),
        },
    })
}

fn candidates_at_offset(
    facts: &FileFacts,
    offset: usize,
    role: &SiteRole,
    cancellation: &CancellationToken,
) -> Result<Vec<u32>, PointSelectionRefusal> {
    let mut smallest = usize::MAX;
    let mut candidates = Vec::new();
    for (id, node) in facts.nodes().iter().enumerate() {
        if id.is_multiple_of(256) && cancellation.is_cancelled() {
            return Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Cancelled,
            ));
        }
        let span = node.span();
        if !(span.start_byte <= offset && offset < span.end_byte)
            || !role_admits(role, facts, id as u32)
        {
            continue;
        }
        let length = span.end_byte - span.start_byte;
        if length < smallest {
            smallest = length;
            candidates.clear();
        }
        if length == smallest {
            candidates.push(id as u32);
        }
    }
    Ok(candidates)
}

fn select_program_point_from_facts<'a>(
    workspace: &'a WorkspaceAnalyzer,
    file: &ProjectFile,
    facts: &FileFacts,
    position: SourcePosition,
    role: SiteRole,
    cancellation: &'a CancellationToken,
) -> Result<SelectedProgramPoint, SelectionFailure<'a>> {
    let offset = position_offset(facts, position)?;

    let candidates = candidates_at_offset(facts, offset, &role, cancellation)?;
    let Some(&first) = candidates.first() else {
        return Err(PointSelectionRefusal::NoNodeAtPosition.into());
    };

    let mut bodies = ExecutableBodies::new(workspace, file, cancellation)?;
    let mapped =
        resolve_candidates_to_points(facts, &mut bodies, &candidates, &role, cancellation)?;

    match mapped.as_slice() {
        [] => Err(SelectionFailure {
            refusal: PointSelectionRefusal::UnsupportedNode(facts.node(first).kind),
            bodies: Some(bodies),
        }),
        [(node_id, point)] => {
            let node = facts.node(*node_id);
            // The execution identity remains the call. The displayed site
            // names its actual operand using the same structured role edges.
            let operand = match &role {
                SiteRole::Argument { index, .. } => facts
                    .roles(*node_id)
                    .iter()
                    .filter(|target| matches!(target.role, Role::Arg | Role::Kwarg))
                    .nth(*index),
                SiteRole::Receiver => facts.role_targets(*node_id, Role::Receiver).next(),
                _ => None,
            };
            let span = operand.map_or_else(|| node.span(), |target| target.span);
            let value = operand.map_or_else(
                || node_site_value(node, file),
                |target| {
                    target
                        .node
                        .map_or(SiteValue::Unknown(UnknownValueCause::NotConstant), |id| {
                            node_site_value(facts.node(id), file)
                        })
                },
            );
            Ok(SelectedProgramPoint {
                identity: StructuralNodeIdentity::new(facts.source_identity(), *node_id),
                node_kind: node.kind,
                point: point.clone(),
                site: SiteContext {
                    site: source_site(file, facts, span.start_byte..span.end_byte),
                    role,
                    value,
                },
            })
        }
        _ => Err(PointSelectionRefusal::Ambiguous(
            mapped.into_iter().map(|(_, point)| point).collect(),
        )
        .into()),
    }
}

/// The value of a complete acquisition, or the refusal its stop names.
fn acquired<T>(
    outcome: Result<SemanticOutcome<T>, SemanticProviderError>,
) -> Result<T, PointSelectionRefusal> {
    let cause = match outcome {
        Ok(SemanticOutcome::Complete { value, .. }) => return Ok(value),
        Ok(SemanticOutcome::Unsupported { capability, .. }) => {
            NotAnalyzedCause::Unsupported(capability)
        }
        Ok(SemanticOutcome::ExceededBudget { exceeded, .. }) => {
            NotAnalyzedCause::ExceededBudget(exceeded)
        }
        Ok(SemanticOutcome::Cancelled { .. }) => NotAnalyzedCause::Cancelled,
        Ok(
            SemanticOutcome::Ambiguous { .. }
            | SemanticOutcome::Unknown { .. }
            | SemanticOutcome::Unproven { .. },
        ) => NotAnalyzedCause::Unknown,
        Err(error) => NotAnalyzedCause::ProviderFailed(error),
    };
    Err(PointSelectionRefusal::ProcedureUnavailable(cause))
}

fn range_lookup_refusal(status: ProcedureRangeLookupStatus) -> PointSelectionRefusal {
    PointSelectionRefusal::ProcedureUnavailable(match status {
        ProcedureRangeLookupStatus::Cancelled => NotAnalyzedCause::Cancelled,
        _ => NotAnalyzedCause::Unknown,
    })
}

/// The procedures with the smallest source extent; more than one if they tie.
fn innermost_procedures(
    procedures: impl IntoIterator<Item = ProcedureHandle>,
) -> Vec<ProcedureHandle> {
    let mut innermost = Vec::new();
    let mut minimum = usize::MAX;
    for procedure in procedures {
        let (start, end) = procedure_source_extent(procedure.semantics());
        let length = end - start;
        if length < minimum {
            minimum = length;
            innermost.clear();
        }
        if length == minimum {
            innermost.push(procedure);
        }
    }
    innermost
}

/// The key and the batch entry of one node whose points are wanted.
fn point_target(facts: &FileFacts, node: u32) -> (StructuralNodeIdentity, (u32, bool)) {
    (
        StructuralNodeIdentity::new(facts.source_identity(), node),
        (node, facts.node(node).kind == NormalizedKind::Await),
    )
}

/// The bodies that the engines execute for the procedures of one file, each
/// selected at most once for one position. A selected point names such a body:
/// an admitted macro gives it calls, points and values the base body lacks,
/// and the engines refuse a handle of any other body.
struct ExecutableBodies<'a> {
    workspace: &'a WorkspaceAnalyzer,
    cancellation: &'a CancellationToken,
    artifact: Arc<SemanticArtifact>,
    selected: std::collections::HashMap<ProcedureId, ProcedureHandle>,
}

impl<'a> ExecutableBodies<'a> {
    fn new(
        workspace: &'a WorkspaceAnalyzer,
        file: &ProjectFile,
        cancellation: &'a CancellationToken,
    ) -> Result<Self, PointSelectionRefusal> {
        Ok(Self {
            workspace,
            cancellation,
            artifact: materialize_point_artifact(workspace, file, cancellation)?,
            selected: std::collections::HashMap::new(),
        })
    }

    fn base(&self, id: ProcedureId) -> ProcedureHandle {
        self.artifact
            .procedure_handle(id)
            .expect("an artifact owns its procedures")
    }

    fn select(&mut self, id: ProcedureId) -> Result<ProcedureHandle, PointSelectionRefusal> {
        if let Some(body) = self.selected.get(&id) {
            return Ok(body.clone());
        }
        let mut budget = SemanticBudget::default();
        let body = acquired(self.workspace.executable_procedure_handle(
            &self.base(id),
            &mut SemanticRequest::new(&mut budget, self.cancellation),
        ))?
        .handle;
        self.selected.insert(id, body.clone());
        Ok(body)
    }

    /// The bodies that can own a point of `targets`, in artifact order.
    ///
    /// The owners of a node are the procedures whose base body has a point for
    /// it, even outside their extent: the parameters of a compact Java
    /// constructor stand in the record header. A node without a base point,
    /// such as a call in the arguments of an admitted macro, belongs to the
    /// innermost procedure that encloses it. Every other procedure keeps its
    /// body unselected, so its size and its refusals do not affect the targets.
    fn owning(
        &mut self,
        facts: &FileFacts,
        targets: &std::collections::HashMap<StructuralNodeIdentity, (u32, bool)>,
    ) -> Result<Vec<ProcedureHandle>, PointSelectionRefusal> {
        let bases: Vec<_> = self
            .artifact
            .procedures()
            .iter()
            .map(|procedure| self.base(procedure.id()))
            .collect();
        let mapped = resolve_candidate_batch_to_points(&bases, targets, self.cancellation)?;
        let mut owners: Vec<ProcedureId> = mapped
            .values()
            .flatten()
            .map(|point| point.procedure().id())
            .collect();
        let unmapped: Vec<u32> = targets
            .values()
            .map(|&(node, _)| node)
            .filter(|node| !mapped.contains_key(node))
            .collect();
        if !unmapped.is_empty() {
            let mut progress = ProcedureLookupProgress::new(usize::MAX, self.cancellation);
            let index = ProcedureSourceRangeIndex::new(&self.artifact, &mut progress)
                .map_err(range_lookup_refusal)?;
            for node in unmapped {
                let enclosing = index
                    .lookup(&facts.node(node).range, &mut progress)
                    .map_err(range_lookup_refusal)?;
                owners.extend(
                    innermost_procedures(enclosing)
                        .iter()
                        .map(|owner| owner.id()),
                );
            }
        }
        owners.sort_unstable();
        owners.dedup();
        owners.into_iter().map(|id| self.select(id)).collect()
    }
}

fn materialize_point_artifact(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    cancellation: &CancellationToken,
) -> Result<Arc<SemanticArtifact>, PointSelectionRefusal> {
    let mut budget = SemanticBudget::default();
    let artifact = acquired(workspace.materialize_program_semantics(
        file,
        &mut SemanticRequest::new(&mut budget, cancellation),
    ))?;

    match artifact
        .capabilities()
        .support(SemanticCapability::ProgramPoints)
    {
        CapabilitySupport::Complete => {}
        CapabilitySupport::Unsupported => {
            return Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Unsupported(SemanticCapability::ProgramPoints),
            ));
        }
        CapabilitySupport::Partial => {
            let cause = artifact
                .procedures()
                .iter()
                .flat_map(|procedure| procedure.gaps())
                .filter(|gap| gap.capability == SemanticCapability::ProgramPoints)
                .find_map(|gap| gap.budget)
                .map_or(NotAnalyzedCause::Unknown, NotAnalyzedCause::ExceededBudget);
            return Err(PointSelectionRefusal::ProcedureUnavailable(cause));
        }
    }
    Ok(artifact)
}

// A field access can name a load or a store. Check the executable point
// before deciding uniqueness, both for selection and for retry suggestions.
fn point_admits_role(
    point: &ProgramPointHandle,
    role: &SiteRole,
    cancellation: &CancellationToken,
) -> Result<bool, PointSelectionRefusal> {
    if !matches!(
        role,
        SiteRole::FieldRead { .. } | SiteRole::FieldWrite { .. }
    ) {
        return Ok(true);
    }
    let point = point
        .procedure()
        .semantics()
        .point(point.id())
        .expect("an attested source point exists");
    for event in &point.events {
        if cancellation.is_cancelled() {
            return Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Cancelled,
            ));
        }
        if matches!(
            (role, &event.effect),
            (
                SiteRole::FieldRead { .. },
                SemanticEffect::MemoryLoad { .. }
            ) | (
                SiteRole::FieldWrite { .. },
                SemanticEffect::MemoryStore { .. }
            )
        ) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn resolve_candidates_to_points(
    facts: &FileFacts,
    bodies: &mut ExecutableBodies<'_>,
    candidates: &[u32],
    role: &SiteRole,
    cancellation: &CancellationToken,
) -> Result<Vec<(u32, ProgramPointHandle)>, PointSelectionRefusal> {
    let mut points_of = |nodes: &[u32]| {
        let targets = nodes
            .iter()
            .map(|&node| point_target(facts, node))
            .collect();
        let procedures = bodies.owning(facts, &targets)?;
        let mut mapped: Vec<(u32, ProgramPointHandle)> = Vec::new();
        for &node_id in nodes {
            let (identity, (_, is_await)) = point_target(facts, node_id);
            for procedure in &procedures {
                let ids =
                    source_mapped_points(procedure.semantics(), identity, is_await, &mut |_| {
                        !cancellation.is_cancelled()
                    })
                    .ok_or(PointSelectionRefusal::ProcedureUnavailable(
                        NotAnalyzedCause::Cancelled,
                    ))?;
                for id in ids {
                    let point = procedure
                        .point_handle(id)
                        .expect("a procedure owns its points");
                    if point_admits_role(&point, role, cancellation)? {
                        mapped.push((node_id, point));
                    }
                }
            }
        }
        Ok::<_, PointSelectionRefusal>(mapped)
    };
    let mapped = points_of(candidates)?;
    // The `recv.name` of a method call is not evaluated as a value of its own
    // when it maps to no point: the call is what the position names, if `role`
    // admits the call.
    if let ([], [only]) = (mapped.as_slice(), candidates)
        && let Some(call) = method_call_of_callee_expression(facts, *only)
        && role_admits(role, facts, call)
    {
        return points_of(&[call]);
    }

    Ok(mapped)
}

/// A retryable, uniquely resolved point on the requested line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointCandidate {
    pub line: usize,
    pub column: usize,
    pub kind: NormalizedKind,
    pub text: String,
}

/// Bounded suggestions for a refused source position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointCandidates {
    pub candidates: Vec<PointCandidate>,
    pub truncated: bool,
}

/// Maximum number of retryable candidates returned for one line.
pub const MAX_POINT_CANDIDATES: usize = 8;
/// Maximum number of bytes scanned from the start of a line.
pub const MAX_HINT_LINE_BYTES: usize = 4_096;
/// Maximum number of admissible nodes intersecting the line window.
pub const MAX_HINT_WINDOW_NODES: usize = 512;
/// Maximum number of distinct visible node sets resolved on a line.
pub const MAX_HINT_SEMANTIC_PROBES: usize = 64;
/// Maximum number of characters in a candidate preview before an ellipsis.
pub const MAX_CANDIDATE_PREVIEW_CHARS: usize = 80;

/// Find bounded, individually retryable points on the position's source line.
/// The caller first ensures persisted semantic IR; see [`select_program_point`].
pub fn point_candidates(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    position: SourcePosition,
    role: &SiteRole,
    cancellation: &CancellationToken,
) -> Result<Option<PointCandidates>, PointSelectionRefusal> {
    let Some(facts) = load_file_facts(workspace, file) else {
        return Ok(None);
    };
    point_candidates_from_facts(
        workspace,
        file,
        &facts,
        None,
        position,
        role,
        &|_| true,
        cancellation,
    )
}

#[allow(clippy::too_many_arguments)]
fn point_candidates_from_facts(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    facts: &FileFacts,
    existing_bodies: Option<ExecutableBodies<'_>>,
    position: SourcePosition,
    role: &SiteRole,
    accept_hint: &dyn Fn(&ProgramPointHandle) -> bool,
    cancellation: &CancellationToken,
) -> Result<Option<PointCandidates>, PointSelectionRefusal> {
    use std::cmp::Reverse;
    use std::collections::{BinaryHeap, HashMap, HashSet};

    let source = facts.source();
    let starts = facts.line_starts();
    let empty = || {
        Some(PointCandidates {
            candidates: Vec::new(),
            truncated: false,
        })
    };
    let line_index = match position {
        SourcePosition::LineColumn { line, .. } => {
            match line.checked_sub(1).filter(|&i| i < starts.len()) {
                Some(index) => index,
                None => return Ok(empty()),
            }
        }
        SourcePosition::ByteOffset(offset) if offset <= source.len() => match starts
            .partition_point(|&start| start <= offset)
            .checked_sub(1)
        {
            Some(index) => index,
            None => return Ok(empty()),
        },
        SourcePosition::ByteOffset(_) => return Ok(empty()),
    };
    let start = starts[line_index];
    let end = starts.get(line_index + 1).copied().unwrap_or(source.len());
    let text_end = start + source[start..end].trim_end_matches(['\n', '\r']).len();
    if start == text_end {
        return Ok(empty());
    }
    let mut win_end = text_end.min(start.saturating_add(MAX_HINT_LINE_BYTES));
    while !source.is_char_boundary(win_end) {
        win_end -= 1;
    }
    let mut truncated = win_end < text_end;
    let mut overlapping = Vec::new();
    let mut xs = Vec::new();
    for (id, node) in facts.nodes().iter().enumerate() {
        if id % 256 == 0 && cancellation.is_cancelled() {
            return Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Cancelled,
            ));
        }
        let span = node.span();
        if span.start_byte < span.end_byte
            && span.start_byte < win_end
            && span.end_byte > start
            && role_admits(role, facts, id as u32)
        {
            if overlapping.len() == MAX_HINT_WINDOW_NODES {
                return Ok(Some(PointCandidates {
                    candidates: Vec::new(),
                    truncated: true,
                }));
            }
            let from = span.start_byte.max(start);
            let to = span.end_byte.min(win_end);
            overlapping.push((from, span.end_byte - span.start_byte, id as u32, to));
            xs.extend([from, to]);
        }
    }
    if overlapping.is_empty() {
        return Ok(Some(PointCandidates {
            candidates: Vec::new(),
            truncated,
        }));
    }
    overlapping.sort_unstable();
    xs.sort_unstable();
    xs.dedup();
    let mut heap = BinaryHeap::new();
    let mut cursor = 0;
    let mut visible = Vec::new();
    let mut seen = HashSet::new();
    for bounds in xs.windows(2) {
        if cancellation.is_cancelled() {
            return Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Cancelled,
            ));
        }
        let x = bounds[0];
        while cursor < overlapping.len() && overlapping[cursor].0 == x {
            let (_, len, id, end) = overlapping[cursor];
            heap.push(Reverse((len, id, end)));
            cursor += 1;
        }
        while heap.peek().is_some_and(|Reverse((_, _, end))| *end <= x) {
            heap.pop();
        }
        let Some(Reverse((min_len, _, _))) = heap.peek().copied() else {
            continue;
        };
        let mut ties = Vec::new();
        while heap
            .peek()
            .is_some_and(|Reverse((len, _, _))| *len == min_len)
        {
            let Reverse(item) = heap.pop().expect("peeked item");
            if item.2 > x {
                ties.push(item);
            }
        }
        let ids: Vec<u32> = ties.iter().map(|item| item.1).collect();
        for item in ties {
            heap.push(Reverse(item));
        }
        let Some(probe) = (x..bounds[1]).find(|&byte| source.is_char_boundary(byte)) else {
            continue;
        };
        if !ids.is_empty() && seen.insert(ids.clone()) {
            visible.push((probe, ids));
        }
    }
    if visible.is_empty() {
        return Ok(Some(PointCandidates {
            candidates: Vec::new(),
            truncated,
        }));
    }
    if visible.len() > MAX_HINT_SEMANTIC_PROBES {
        visible.truncate(MAX_HINT_SEMANTIC_PROBES);
        truncated = true;
    }
    let mut targets = HashMap::new();
    for (_, ids) in &visible {
        for &id in ids {
            targets.extend([point_target(facts, id)]);
        }
        if let [only] = ids.as_slice()
            && let Some(call) = method_call_of_callee_expression(facts, *only)
            && role_admits(role, facts, call)
        {
            targets.extend([point_target(facts, call)]);
        }
    }
    let procedures = existing_bodies
        .map_or_else(|| ExecutableBodies::new(workspace, file, cancellation), Ok)
        .and_then(|mut bodies| bodies.owning(facts, &targets));
    let procedures = match procedures {
        Ok(procedures) => procedures,
        Err(PointSelectionRefusal::ProcedureUnavailable(NotAnalyzedCause::Cancelled)) => {
            return Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Cancelled,
            ));
        }
        Err(_) => return Ok(None),
    };
    let mapped_by_node = resolve_candidate_batch_to_points(&procedures, &targets, cancellation)?;
    let mut chars = source[start..win_end].char_indices().enumerate().peekable();
    let mut column = 1;
    let mut result = Vec::new();
    let mut resolved = HashSet::new();
    for (probe, ids) in visible {
        if cancellation.is_cancelled() {
            return Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Cancelled,
            ));
        }
        while chars
            .peek()
            .is_some_and(|(_, (offset, _))| start + offset < probe)
        {
            let (idx, _) = chars.next().expect("peeked char");
            column = idx + 2;
        }
        let mut mapped = Vec::new();
        for id in &ids {
            for point in mapped_by_node.get(id).into_iter().flatten() {
                if point_admits_role(point, role, cancellation)? {
                    mapped.push((*id, point));
                }
            }
        }
        if mapped.is_empty()
            && let [only] = ids.as_slice()
            && let Some(call) = method_call_of_callee_expression(facts, *only)
            && role_admits(role, facts, call)
            && let Some(points) = mapped_by_node.get(&call)
        {
            mapped.extend(points.iter().map(|point| (call, point)));
        }
        if let [(id, point)] = mapped.as_slice() {
            if !accept_hint(point) {
                continue;
            }
            if !resolved.insert((*id, point.procedure().id(), point.id())) {
                continue;
            }
            if result.len() == MAX_POINT_CANDIDATES {
                truncated = true;
                break;
            }
            let span = facts.node(*id).span();
            let slice = &source[span.start_byte..span.end_byte];
            let mut preview = String::new();
            for (index, ch) in slice.chars().enumerate() {
                if index == MAX_CANDIDATE_PREVIEW_CHARS || matches!(ch, '\r' | '\n') {
                    preview.push_str("...");
                    break;
                }
                preview.push(ch);
            }
            result.push(PointCandidate {
                line: line_index + 1,
                column,
                kind: facts.node(*id).kind,
                text: preview,
            });
        }
    }
    Ok(Some(PointCandidates {
        candidates: result,
        truncated,
    }))
}

/// The source location of a byte range of `file`, as `facts` read it.
pub fn source_site(
    file: &ProjectFile,
    facts: &FileFacts,
    byte_range: std::ops::Range<usize>,
) -> SiteLocation {
    let (start_line, start_column) = facts.line_column_of_byte(byte_range.start);
    let (end_line, end_column) = facts.line_column_of_byte(byte_range.end);
    SiteLocation::Source {
        path: file.clone(),
        text: facts.source()[byte_range.clone()].to_string(),
        byte_range,
        start_line,
        start_column,
        end_line,
        end_column,
    }
}

/// Borrow a structural constant without copying its retained payload.
pub fn node_site_value_ref<'a>(
    node: &'a NormalizedNode,
    file: &ProjectFile,
) -> crate::site_context::SiteValueRef<'a> {
    use crate::site_context::{SiteValueRef, UnknownValueCauseRef};
    if node.kind == NormalizedKind::BooleanLiteral {
        let spec =
            crate::analyzer::structural_spec_for(crate::analyzer::common::language_for_file(file));
        if !spec.is_some_and(|spec| spec.boolean_literal_is_reserved()) {
            return SiteValueRef::Unknown(UnknownValueCauseRef::ConstantPayloadUnavailable);
        }
        return node.boolean_value.map_or(
            SiteValueRef::Unknown(UnknownValueCauseRef::ConstantPayloadUnavailable),
            SiteValueRef::Bool,
        );
    }
    if node.kind == NormalizedKind::NullLiteral {
        let spec =
            crate::analyzer::structural_spec_for(crate::analyzer::common::language_for_file(file));
        return if spec.is_some_and(|spec| spec.null_literal_is_reserved()) {
            SiteValueRef::Null
        } else {
            SiteValueRef::Unknown(UnknownValueCauseRef::ConstantPayloadUnavailable)
        };
    }
    match (&node.string_value, &node.integer_literal_value) {
        (Some(text), _) => SiteValueRef::Str(text),
        (None, Some(integer)) => match &integer.decimal {
            Some(decimal) => SiteValueRef::Int {
                decimal,
                negative: integer.negative,
            },
            None => SiteValueRef::Unknown(UnknownValueCauseRef::ConstantPayloadUnavailable),
        },
        (None, None) => SiteValueRef::Unknown(UnknownValueCauseRef::NotConstant),
    }
}

/// What the structural facts of `node` say about its constant value.
pub fn node_site_value(node: &NormalizedNode, file: &ProjectFile) -> SiteValue {
    use crate::site_context::{SiteValueRef, UnknownValueCauseRef};
    match node_site_value_ref(node, file) {
        SiteValueRef::Str(text) => SiteValue::Known(KnownValue::Str(text.to_owned())),
        SiteValueRef::Int { decimal, negative } => SiteValue::Known(KnownValue::Int(if negative {
            format!("-{decimal}")
        } else {
            decimal.to_owned()
        })),
        SiteValueRef::Bool(value) => SiteValue::Known(KnownValue::Bool(value)),
        SiteValueRef::Null => SiteValue::Known(KnownValue::Null),
        SiteValueRef::Unknown(UnknownValueCauseRef::NotConstant) => {
            SiteValue::Unknown(UnknownValueCause::NotConstant)
        }
        SiteValueRef::Unknown(UnknownValueCauseRef::ConstantPayloadUnavailable) => {
            SiteValue::Unknown(UnknownValueCause::ConstantPayloadUnavailable)
        }
        SiteValueRef::Unknown(_) => unreachable!("node facts do not produce analysis refusals"),
    }
}

/// Whether a node of `kind` can be selected for `role`. Roles without a
/// dedicated node kind select the innermost node at the position.
fn role_admits(role: &SiteRole, facts: &FileFacts, id: u32) -> bool {
    use brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole;
    let node = facts.node(id);
    match role {
        SiteRole::Call | SiteRole::Argument { .. } | SiteRole::Receiver => {
            node.kind == NormalizedKind::Call
        }
        SiteRole::Return => node.kind == NormalizedKind::Return,
        SiteRole::Binding => {
            matches!(
                node.kind,
                NormalizedKind::Assignment | NormalizedKind::Parameter
            ) || (node.kind == NormalizedKind::Identifier
                && facts.occurrence_roles(id).contains(&OccurrenceRole::Binder)
                // Formal values carry the identity of their Parameter owner.
                // Local tuple components instead carry their binder identity.
                && !std::iter::successors(node.parent, |parent| facts.node(*parent).parent)
                    .map(|parent| facts.node(parent).kind)
                    .find(|kind| matches!(kind, NormalizedKind::Parameter | NormalizedKind::Assignment))
                    .is_some_and(|kind| kind == NormalizedKind::Parameter))
        }
        SiteRole::FieldWrite { .. } | SiteRole::FieldRead { .. } => {
            node.kind == NormalizedKind::FieldAccess
        }
        SiteRole::Statement => node.kind.is_statement_level(),
        SiteRole::Value => {
            if node.kind != NormalizedKind::Identifier {
                return true;
            }
            // Qualified identifiers are one value expression; their name/path
            // children are not additional evaluations of that value.
            if node
                .parent
                .is_some_and(|parent| facts.node(parent).kind == NormalizedKind::Identifier)
            {
                return false;
            }
            !facts.occurrence_roles(id).iter().any(|role| {
                matches!(
                    role,
                    OccurrenceRole::MemberPosition
                        | OccurrenceRole::CalleePosition
                        | OccurrenceRole::TypeOperand
                        | OccurrenceRole::PathSegment
                        | OccurrenceRole::DeclarationName
                        | OccurrenceRole::LabelOrKey
                        | OccurrenceRole::Binder
                )
            })
        }
    }
}

/// The call `recv.name(..)` when `id` is its `recv.name` expression: the
/// call's receiver and callee name are role edges, and the expression must
/// contain the callee name. A node whose parent is not that call is not one.
/// Syntax alone does not say the expression is never evaluated (a Go `s.F()`
/// with a function-valued field loads `s.F`), so the selection reads it as the
/// call only when it maps to no point of its own.
fn method_call_of_callee_expression(facts: &FileFacts, id: u32) -> Option<u32> {
    let node = facts.node(id);
    let call = node
        .parent
        .filter(|&parent| facts.node(parent).kind == NormalizedKind::Call)?;
    let span = node.span();
    (facts.role_targets(call, Role::Receiver).next().is_some()
        && facts.role_targets(call, Role::Callee).any(|callee| {
            span.start_byte <= callee.span.start_byte && callee.span.end_byte <= span.end_byte
        }))
    .then_some(call)
}

/// The enclosing call when `id` is a direct callee identifier or selector of
/// its parent call. Used only for enclosing-entry ownership when `id` itself
/// maps to no value point (non-Rust languages do not emit `CalleePosition`).
fn direct_callee_call(facts: &FileFacts, id: u32) -> Option<u32> {
    let node = facts.node(id);
    if !matches!(
        node.kind,
        NormalizedKind::Identifier | NormalizedKind::FieldAccess
    ) {
        return None;
    }
    let call = node
        .parent
        .filter(|&p| facts.node(p).kind == NormalizedKind::Call)?;
    let span = node.span();
    facts
        .role_targets(call, Role::Callee)
        .any(|target| {
            target.node == Some(id)
                || (span.start_byte <= target.span.start_byte
                    && target.span.end_byte <= span.end_byte)
        })
        .then_some(call)
}
