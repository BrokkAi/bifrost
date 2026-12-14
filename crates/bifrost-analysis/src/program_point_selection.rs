//! Selecting a semantic program point from a source position.
//!
//! One owner for the source mapping from a structural AST node to a program
//! point. RQL's `program-point-of` and the flow and reachability tools both
//! call [`source_mapped_points`]. A position that does not select exactly one
//! point is a typed refusal, never the nearest point.

use crate::analyzer::WorkspaceAnalyzer;
use crate::analyzer::semantic::{
    CapabilitySupport, ProcedureSemantics, ProgramPointHandle, ProgramPointId, SemanticBudget,
    SemanticCapability, SemanticEffect, SemanticOutcome, SemanticRequest, StructuralNodeIdentity,
};
use crate::analyzer::structural::facts::{FileFacts, NormalizedNode};
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::text_utils::compute_line_starts;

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
        if is_await {
            let mut suspend_matches = false;
            for event in &point.events {
                if !charge(SUSPEND_OPERATION) {
                    return None;
                }
                if matches!(event.effect, SemanticEffect::AsyncSuspend { .. }) {
                    suspend_matches = true;
                    break;
                }
            }
            if !suspend_matches {
                continue;
            }
        }
        points.push(point.id);
    }
    Some(points)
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
pub fn select_program_point(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    position: SourcePosition,
    role: SiteRole,
    cancellation: &CancellationToken,
) -> Result<SelectedProgramPoint, PointSelectionRefusal> {
    let language = brokk_bifrost_core::analyzer::common::language_for_file(file);
    let facts = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == language)
        .and_then(|provider| provider.structural_facts(file))
        .ok_or(PointSelectionRefusal::FileNotAnalyzed)?;

    let offset = match position {
        SourcePosition::ByteOffset(offset) => offset,
        SourcePosition::LineColumn { line, column } => {
            let starts = compute_line_starts(facts.source());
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
            line_start + byte
        }
    };

    let mut smallest = usize::MAX;
    let mut candidates: Vec<u32> = Vec::new();
    for (id, node) in facts.nodes().iter().enumerate() {
        let span = node.span();
        if !(span.start_byte <= offset && offset < span.end_byte)
            || !role_admits(&role, &facts, id as u32)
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
    let Some(&first) = candidates.first() else {
        return Err(PointSelectionRefusal::NoNodeAtPosition);
    };

    let mut budget = SemanticBudget::default();
    let outcome = workspace
        .materialize_program_semantics(file, &mut SemanticRequest::new(&mut budget, cancellation))
        .map_err(|error| {
            PointSelectionRefusal::ProcedureUnavailable(NotAnalyzedCause::ProviderFailed(error))
        })?;
    let artifact = match outcome {
        SemanticOutcome::Complete { value, .. } => value,
        SemanticOutcome::Unsupported { capability, .. } => {
            return Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Unsupported(capability),
            ));
        }
        SemanticOutcome::ExceededBudget { exceeded, .. } => {
            return Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::ExceededBudget(exceeded),
            ));
        }
        SemanticOutcome::Cancelled { .. } => {
            return Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Cancelled,
            ));
        }
        SemanticOutcome::Ambiguous { .. }
        | SemanticOutcome::Unknown { .. }
        | SemanticOutcome::Unproven { .. } => {
            return Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Unknown,
            ));
        }
    };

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
    let points_of = |node_id: u32| -> Result<Vec<ProgramPointHandle>, PointSelectionRefusal> {
        let identity = StructuralNodeIdentity::new(facts.source_identity(), node_id);
        let is_await = facts.node(node_id).kind == NormalizedKind::Await;
        let mut points = Vec::new();
        for semantics in artifact.procedures().iter() {
            let ids = source_mapped_points(semantics, identity, is_await, &mut |_| {
                !cancellation.is_cancelled()
            })
            .ok_or(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Cancelled,
            ))?;
            let procedure = artifact
                .procedure_handle(semantics.id())
                .expect("an artifact owns its procedures");
            for id in ids {
                points.push(
                    procedure
                        .point_handle(id)
                        .expect("a procedure owns its points"),
                );
            }
        }
        Ok(points)
    };
    let mut mapped: Vec<(u32, ProgramPointHandle)> = Vec::new();
    for &node_id in &candidates {
        for point in points_of(node_id)? {
            mapped.push((node_id, point));
        }
    }
    // The `recv.name` of a method call is not evaluated as a value of its own
    // when it maps to no point: the call is what the position names, if `role`
    // admits the call.
    if let ([], [only]) = (mapped.as_slice(), candidates.as_slice())
        && let Some(call) = method_call_of_callee_expression(&facts, *only)
        && role_admits(&role, &facts, call)
    {
        for point in points_of(call)? {
            mapped.push((call, point));
        }
    }

    match mapped.as_slice() {
        [] => Err(PointSelectionRefusal::UnsupportedNode(
            facts.node(first).kind,
        )),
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
                    site: source_site(file, &facts, span.start_byte..span.end_byte),
                    role,
                    value,
                },
            })
        }
        _ => Err(PointSelectionRefusal::Ambiguous(
            mapped.into_iter().map(|(_, point)| point).collect(),
        )),
    }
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
