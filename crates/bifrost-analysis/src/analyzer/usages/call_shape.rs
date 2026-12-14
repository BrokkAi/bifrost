//! Structured call-shape rows (issue #1478).
//!
//! A call shape is the complete ordered structure of one call-shaped
//! occurrence: its [`CallKind`], its ordered argument-list groups, and each
//! group's ordered arguments. The facts arena already records every call with
//! [`Role::Arg`], [`Role::Kwarg`], and [`Role::Receiver`] targets, spread
//! flags, and keyword spans; today only get-definition consumes that structure
//! and discards it after filtering overload candidates. These rows keep it.
//!
//! One call site produces exactly one mandatory [`CallShapeOutcome`] plus zero
//! or more [`ArgumentGroupRow`]/[`ArgumentRow`] rows keyed to it by stable
//! IDs, following the receiver-outcome/evidence discipline: an empty argument
//! set is distinguishable from an unreadable one because the outcome's
//! [`CallShapeCoverage`] says which it is. Facts-derived shapes are `Exact`;
//! languages whose lowering cannot see a macro- or configuration-derived list
//! report the incomplete coverages when their per-language enrichment lands.
//!
//! Per-language enrichment reaches this module through
//! [`NormalizedNode::call_site`], which each language spec fills from its own
//! grammar node during extraction: a refined [`CallKind`] (a Java
//! `object_creation_expression` is a constructor call, a Scala
//! `infix_expression` is an infix application), a [`CallShapeCoverage`] below
//! `Exact` when the lowering cannot read the argument list at all (a C call
//! whose arguments come from a function-like macro), and a flag marking an
//! application that continues its callee's argument-list sequence, which is
//! how a Scala curried call `f(a)(b)` becomes one site with two ordered
//! groups. A language that fills nothing keeps the baseline.
//!
//! This module is derivation only: it never re-parses source, and it never
//! guesses arguments a language's structural lowering did not record.

use crate::analyzer::semantic::LengthDelimitedDigest;
use crate::analyzer::structural::facts::NormalizedNode;
use crate::analyzer::structural::occurrence_rows::ast_id;
use crate::analyzer::structural::{FileFacts, NormalizedKind, Role};
use crate::analyzer::{ProjectFile, Range};
use brokk_bifrost_core::analyzer::structural::callable::{
    ArgumentListKind, CallKind, CallShapeCoverage,
};

const CALL_SHAPE_SITE_ID_DOMAIN: &[u8] = b"bifrost.code_query.call_shape_site.v1";
const CALL_SHAPE_GROUP_ID_DOMAIN: &[u8] = b"bifrost.code_query.call_shape_group.v1";
const CALL_SHAPE_ARGUMENT_ID_DOMAIN: &[u8] = b"bifrost.code_query.call_shape_argument.v1";

/// The mandatory terminal row for one analyzed call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallShapeOutcome {
    pub callee_name_fixed_by_method_syntax: bool,
    /// Stable row ID; equal to `site_id` because the outcome is one-per-site.
    pub id: String,
    /// Content-scoped stable site identity shared by group and argument rows.
    pub site_id: String,
    /// The facts-arena AST identity of the exact call node.
    pub site_ast_id: String,
    pub file: ProjectFile,
    pub range: Range,
    /// The span of the token that names the callee, where the lowering
    /// recorded one. A callable-object call (`proc.(x)`) has none.
    pub callee_range: Option<Range>,
    /// The callee token recorded by the language lowering. This is decoded
    /// from the facts arena, not reparsed from the call's source text.
    pub callee_name: Option<String>,
    /// The span of the receiver expression the call is written against, where
    /// the lowering recorded one. A curried sequence names it on its innermost
    /// application, which is where the receiver is written. This is the actual
    /// a `receiver` binding row binds (issue #2499); whether it binds anything
    /// is the callee's answer, not the shape's.
    pub receiver_range: Option<Range>,
    pub call_kind: CallKind,
    pub coverage: CallShapeCoverage,
    pub callee_provenance:
        Option<brokk_bifrost_core::analyzer::structural::callable::CalleeProvenanceFact>,
}

/// One ordered argument-list group of a call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentGroupRow {
    pub id: String,
    pub site_id: String,
    /// Zero-based position of this group in the call's group sequence.
    pub group_index: usize,
    pub kind: ArgumentListKind,
    pub argument_count: usize,
}

/// One ordered argument inside one group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentRow {
    pub id: String,
    pub group_id: String,
    /// Zero-based position of this argument within its group.
    pub argument_index: usize,
    /// The parameter name this argument is matched by, for named groups.
    pub name: Option<String>,
    /// Whether the argument expands a pack (`*args`, `xs: _*`, `...xs`).
    pub spread: bool,
    /// The normalized structural node of the written argument, when the
    /// argument expression has a normalized kind. `None` for arguments with no
    /// normalized node and for rows that do not name one written expression
    /// (expanded result slots, admitted macro candidates). Consumers read the
    /// argument's constant value from this node.
    pub node: Option<u32>,
    /// Zero-based written position of the argument in its application's
    /// argument list, counting positional and keyword arguments in source
    /// order. `None` for an admitted macro candidate argument, which has no
    /// written argument list.
    pub position: Option<usize>,
    pub range: Range,
}

/// The complete shape of one call site: one outcome plus its ordered groups
/// and arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallShapeReport {
    pub outcome: CallShapeOutcome,
    pub groups: Vec<ArgumentGroupRow>,
    pub arguments: Vec<ArgumentRow>,
}

impl CallShapeReport {
    /// Call-wide `(position, written_position)` per argument, aligned with
    /// `self.arguments` (group-major emission order).
    ///
    /// `position` is a running counter over unnamed rows in `Ordinary`
    /// groups across every application of a curried call, so the second
    /// application of `f(1)(2)` continues at 1 instead of restarting at 0.
    /// Spread rows are counted: a spread actual keeps its ordinal,
    /// matching the single-application `argument_index` mapping the
    /// outgoing providers used before.
    /// `written_position` is the row's per-application `position` plus the
    /// number of argument rows in earlier applications (a new application
    /// starts at each `Ordinary` group; the following `Named` group keeps
    /// that base), counting positional and keyword arguments in written
    /// order across the whole call. Both are `None` exactly where the row
    /// itself carries no ordinal or written position.
    ///
    /// The base is derived by walking the groups themselves, not only the
    /// argument rows: an application whose `Ordinary` group is empty
    /// (`f(1)(b = 2)`, `f(1)()(2)`) contributes no rows under that group,
    /// but it still starts a new application, so the following `Named`
    /// group (or next application) counts every earlier row.
    ///
    /// The rows themselves are unchanged: `argument_index` remains the
    /// per-group index persisted call-binding rows use as `actual_index`.
    pub fn call_wide_positions(&self) -> Vec<(Option<usize>, Option<usize>)> {
        // Single ordered merge pass over the two group-major sequences:
        // `groups` and `arguments` arrive in matching order, so one
        // monotonic cursor over `groups` suffices — no per-group lookup
        // table and no allocation beyond the output. Advancing the cursor
        // visits every group up to the next argument's group, including
        // empty `Ordinary` groups, so each started application sets the
        // base to the row count before it (the current argument index)
        // and following groups keep that base.
        let mut positions = Vec::with_capacity(self.arguments.len());
        let mut ordinal = 0usize;
        let mut group_cursor = 0usize;
        let mut current_group: Option<usize> = None;
        let mut application_base = 0usize;
        let mut last_matched_group: Option<usize> = None;
        for (index, argument) in self.arguments.iter().enumerate() {
            let supplies =
                current_group.is_some_and(|group| self.groups[group].id == argument.group_id);
            if !supplies {
                current_group = None;
                while group_cursor < self.groups.len() {
                    let group = &self.groups[group_cursor];
                    group_cursor += 1;
                    if group.kind == ArgumentListKind::Ordinary {
                        application_base = index;
                    }
                    if group.id == argument.group_id {
                        current_group = Some(group_cursor - 1);
                        break;
                    }
                }
                match current_group {
                    Some(group) => {
                        debug_assert!(
                            last_matched_group.is_none_or(|last| group >= last),
                            "argument rows must arrive in group order"
                        );
                        last_matched_group = Some(group);
                    }
                    None => {
                        debug_assert!(
                            self.groups.is_empty(),
                            "every argument row's group must appear in groups, in order"
                        );
                    }
                }
            }
            // Rows without a group row are a single written list.
            let (ordinary, application_base) = match current_group {
                Some(group) => (
                    self.groups[group].kind == ArgumentListKind::Ordinary,
                    application_base,
                ),
                None => (true, 0),
            };
            let position = if ordinary && argument.name.is_none() {
                let position = ordinal;
                ordinal += 1;
                Some(position)
            } else {
                None
            };
            let written_position = argument
                .position
                .map(|position| application_base + position);
            positions.push((position, written_position));
        }
        positions
    }

    /// Project producer-proven result slots of one written actual. The caller
    /// supplies the existing semantic argument count, never an inferred arity.
    pub fn expand_sole_argument(&mut self, count: usize) {
        assert!(count > 1);
        let [argument] = self.arguments.as_slice() else {
            panic!("logical result expansion replaces one written argument");
        };
        let [group] = self.groups.as_mut_slice() else {
            panic!("logical result expansion has one ordinary argument group");
        };
        assert_eq!(group.kind, ArgumentListKind::Ordinary);
        assert!(!argument.spread && argument.name.is_none());
        group.argument_count = count;
        self.arguments = (0..count)
            .map(|argument_index| ArgumentRow {
                id: argument_row_id(&group.id, argument_index),
                argument_index,
                node: None,
                ..argument.clone()
            })
            .collect();
    }
}

fn argument_row_id(group_id: &str, index: usize) -> String {
    let mut digest = LengthDelimitedDigest::new(CALL_SHAPE_ARGUMENT_ID_DOMAIN);
    digest.push(group_id.as_bytes());
    digest.push(&index.to_le_bytes());
    digest.finish().to_string()
}

/// The callee token of the call site that `call_id` belongs to: the range
/// [`call_shape_for_call`] reports as `callee_range`, without deriving the
/// shape. A consumer uses it to name the callees of many calls before it
/// derives any shape.
pub fn call_site_callee_range(facts: &FileFacts, call_id: u32) -> Option<Range> {
    facts
        .node(call_id)
        .kind
        .satisfies(NormalizedKind::Call)
        .then(|| site_callee_range(facts, application_root(facts, call_id)))
        .flatten()
}

fn site_callee_range(facts: &FileFacts, site_call_id: u32) -> Option<Range> {
    facts
        .node(site_call_id)
        .name
        .map(|span| super::range_for_span(facts, span))
}

/// Derive the call shape of the call site `call_id` belongs to.
///
/// Returns `None` when `call_id` is not a call node. When `call_id` is one
/// application of a curried sequence, the report describes the whole sequence:
/// `f(a)(b)` is one call site with two ordered `Ordinary` groups, whichever of
/// its two arena nodes was asked for.
///
/// The facts arena models positional arguments, named arguments, spread flags,
/// receiver, and callee, so each application in the sequence contributes at
/// most one `Ordinary` group followed by at most one `Named` group. Type
/// arguments, contextual (`using`) lists, and trailing blocks are not recorded
/// by the shared lowering and are therefore never emitted; approximating them
/// from source text is forbidden.
pub fn call_shape_for_call(
    facts: &FileFacts,
    file: &ProjectFile,
    call_id: u32,
    selected: Option<&crate::analyzer::semantic::ProcedureHandle>,
) -> Option<CallShapeReport> {
    if !facts.node(call_id).kind.satisfies(NormalizedKind::Call) {
        return None;
    }
    // The site is the outermost application of the curried sequence, and its
    // argument lists are the sequence's lists in source order.
    let site_call_id = application_root(facts, call_id);
    let applications = application_sequence(facts, site_call_id);
    let call = facts.node(site_call_id);

    let content_identity = facts.source_identity();
    let mut digest = LengthDelimitedDigest::new(CALL_SHAPE_SITE_ID_DOMAIN);
    digest.push(content_identity.as_bytes());
    digest.push(&call.range.start_byte.to_le_bytes());
    digest.push(&call.range.end_byte.to_le_bytes());
    let site_id = digest.finish().to_string();
    let site_ast_id = ast_id(content_identity, site_call_id);

    let callee_range = site_callee_range(facts, site_call_id);
    // A written callee is its token; a Ruby writer or element access derives
    // `attr=`, `[]` or `[]=` from the token it records (`CalleeSpelling`).
    let callee_name = facts
        .node_name_text(site_call_id)
        .map(std::borrow::Cow::into_owned);
    // The receiver is written on the innermost application: `a.f(x)(y)` reads
    // its receiver at `a`, and the outer application has none of its own.
    let receiver_range = applications
        .iter()
        .find_map(|&id| facts.role_targets(id, Role::Receiver).next())
        .map(|target| super::range_for_span(facts, target.span));
    // Coverage is the least complete answer any application in the sequence
    // gave: one unreadable list makes the whole site's shape unreadable.
    let mut coverage = applications
        .iter()
        .map(|&id| site_coverage(facts.node(id)))
        .max_by_key(|coverage| coverage_rank(*coverage))
        .unwrap_or(CallShapeCoverage::Exact);
    let admitted = selected.and_then(|procedure| admitted_candidate_call(procedure, call.range));
    if coverage == CallShapeCoverage::CandidateMacroDerived && admitted.is_some() {
        coverage = CallShapeCoverage::AdmittedCandidateMacro;
    }
    let call_kind = call_kind_for(facts, &applications);

    let mut groups = Vec::new();
    let mut arguments = Vec::new();
    // An unreadable shape emits no group and no argument row. A fabricated
    // empty list would be indistinguishable from a real zero-argument call,
    // which is exactly the confusion the coverage field exists to prevent.
    if coverage.is_exact() && admitted.is_none() {
        let mut group_index = 0usize;
        for &application in &applications {
            for (kind, members) in argument_groups_of(facts, application) {
                // A call with no positional arguments still has one empty
                // `Ordinary` group: "applied to zero arguments" is a shape,
                // while a missing `Named` group means "no named arguments
                // exist", not "zero named arguments were passed".
                if members.is_empty() && kind != ArgumentListKind::Ordinary {
                    continue;
                }
                let mut digest = LengthDelimitedDigest::new(CALL_SHAPE_GROUP_ID_DOMAIN);
                digest.push(site_id.as_bytes());
                digest.push(&group_index.to_le_bytes());
                let group_id = digest.finish().to_string();
                for (argument_index, member) in members.iter().enumerate() {
                    arguments.push(ArgumentRow {
                        id: argument_row_id(&group_id, argument_index),
                        group_id: group_id.clone(),
                        argument_index,
                        name: member.name.clone(),
                        spread: member.spread,
                        node: member.node,
                        position: Some(member.position),
                        range: member.range,
                    });
                }
                groups.push(ArgumentGroupRow {
                    id: group_id,
                    site_id: site_id.clone(),
                    group_index,
                    kind,
                    argument_count: members.len(),
                });
                group_index += 1;
            }
        }
    }

    if let Some((procedure, admitted)) = admitted {
        let mut digest = LengthDelimitedDigest::new(CALL_SHAPE_GROUP_ID_DOMAIN);
        digest.push(site_id.as_bytes());
        digest.push(&0usize.to_le_bytes());
        let group_id = digest.finish().to_string();
        for (argument_index, argument) in admitted.arguments.iter().enumerate() {
            let value = procedure
                .value(argument.value)
                .expect("validated admitted actual");
            let mapping = procedure
                .source_mapping(value.source)
                .expect("validated actual source");
            let span = mapping.locator.anchor().span();
            let start = span.start_byte() as usize;
            let end = span.end_byte() as usize;
            let range = brokk_bifrost_core::analyzer::semantic_diagnostics::range_for_byte_offsets(
                facts.line_starts(),
                start,
                end,
            );
            arguments.push(ArgumentRow {
                id: argument_row_id(&group_id, argument_index),
                group_id: group_id.clone(),
                argument_index,
                name: argument.keyword.as_deref().map(str::to_owned),
                spread: false,
                node: None,
                position: None,
                range,
            });
        }
        groups.push(ArgumentGroupRow {
            id: group_id,
            site_id: site_id.clone(),
            group_index: 0,
            kind: ArgumentListKind::Ordinary,
            argument_count: arguments.len(),
        });
    }
    Some(CallShapeReport {
        outcome: CallShapeOutcome {
            id: site_id.clone(),
            site_id,
            site_ast_id,
            file: file.clone(),
            range: call.range,
            callee_range,
            callee_name,
            receiver_range,
            call_kind,
            coverage,
            callee_name_fixed_by_method_syntax: call
                .call_site
                .as_ref()
                .is_some_and(|site| site.callee_name_fixed_by_method_syntax),
            callee_provenance: call
                .call_site
                .as_ref()
                .and_then(|site| site.callee_provenance.clone()),
        },
        groups,
        arguments,
    })
}

/// The shape of a member selection that resolution admitted as a call
/// (`LanguageKnowledge::resolution_decided_application`): Scala's
/// parameterless `entry.getName` applies `getName` to `entry` and writes no
/// argument list, so it has no argument group.
pub fn selection_call_shape(
    facts: &FileFacts,
    file: &ProjectFile,
    selection_id: u32,
) -> CallShapeReport {
    let selection = facts.node(selection_id);
    assert_eq!(
        selection.kind,
        NormalizedKind::FieldAccess,
        "a resolution-decided application is a member selection"
    );
    let content_identity = facts.source_identity();
    let mut digest = LengthDelimitedDigest::new(CALL_SHAPE_SITE_ID_DOMAIN);
    digest.push(content_identity.as_bytes());
    digest.push(&selection.range.start_byte.to_le_bytes());
    digest.push(&selection.range.end_byte.to_le_bytes());
    let site_id = digest.finish().to_string();
    let member = facts.role_targets(selection_id, Role::Field).next();
    CallShapeReport {
        outcome: CallShapeOutcome {
            id: site_id.clone(),
            site_id,
            site_ast_id: ast_id(content_identity, selection_id),
            file: file.clone(),
            range: selection.range,
            callee_range: member.map(|target| super::range_for_span(facts, target.span)),
            callee_name: member.map(|target| target.span.text(facts.source()).to_owned()),
            receiver_range: facts
                .role_targets(selection_id, Role::Object)
                .next()
                .map(|target| super::range_for_span(facts, target.span)),
            call_kind: CallKind::Method,
            coverage: CallShapeCoverage::Exact,
            callee_name_fixed_by_method_syntax: false,
            callee_provenance: None,
        },
        groups: Vec::new(),
        arguments: Vec::new(),
    }
}

/// Derive the shapes of every call site in one file's facts, in arena order,
/// up to `limit` sites.
///
/// An application that only continues a curried sequence is not a site of its
/// own: `f(a)(b)` reports once, not twice.
pub fn call_shapes_in_file(
    facts: &FileFacts,
    file: &ProjectFile,
    limit: usize,
) -> Vec<CallShapeReport> {
    let _scope = crate::profiling::scope("call_shapes_in_file");
    let mut reports = Vec::new();
    for (id, node) in facts.nodes().iter().enumerate() {
        if reports.len() >= limit {
            break;
        }
        if !node.kind.satisfies(NormalizedKind::Call) {
            continue;
        }
        let call_id = u32::try_from(id).expect("facts arena node IDs fit u32");
        if application_root(facts, call_id) != call_id {
            continue;
        }
        if let Some(report) = call_shape_for_call(facts, file, call_id, None) {
            reports.push(report);
        }
    }
    reports
}

/// Index call-site spans without building argument groups or report identities.
pub(crate) fn call_site_ranges_in_file(facts: &FileFacts) -> Vec<Range> {
    call_site_ranges(facts).collect()
}

pub(crate) fn call_site_ranges(facts: &FileFacts) -> impl Iterator<Item = Range> + '_ {
    facts.nodes().iter().enumerate().filter_map(|(id, node)| {
        if !node.kind.satisfies(NormalizedKind::Call) {
            return None;
        }
        let call_id = u32::try_from(id).expect("facts arena node IDs fit u32");
        (application_root(facts, call_id) == call_id).then_some(node.range)
    })
}

/// What the selected procedure does with the candidate invocation at a source
/// range (#11251).
#[derive(Debug)]
pub enum AdmittedCandidateRealization<'a> {
    /// The selected alternate lowers the invocation to this runtime call.
    RuntimeCall(
        &'a crate::analyzer::semantic::ProcedureSemantics,
        &'a crate::analyzer::semantic::SemanticCallSite,
    ),
    /// The selected alternate lowers the invocation to control flow and values:
    /// it is not a call, and its call-shape row is dropped.
    Intrinsic,
    /// No admitted alternate realizes a candidate at this range: the base
    /// interpretation was selected (a refusal; its reason is the admission
    /// evidence of the selection) or no candidate is anchored here.
    NotAdmitted,
}

/// A candidate is executable only in the owner's selected alternate. The anchor
/// is a lookup index into this blob's records; nothing here is a digest input.
pub fn admitted_candidate_realization(
    selected: &crate::analyzer::semantic::ProcedureHandle,
    range: Range,
) -> AdmittedCandidateRealization<'_> {
    use crate::analyzer::semantic::{CandidateRealization, ProcedureInterpretation};
    if selected.durable_key().2 != ProcedureInterpretation::CandidateAlternate {
        return AdmittedCandidateRealization::NotAdmitted;
    }
    let Some(base) = selected.artifact().procedure(selected.id()) else {
        return AdmittedCandidateRealization::NotAdmitted;
    };
    let Some((_, records)) = base.candidate_macro_alternate() else {
        return AdmittedCandidateRealization::NotAdmitted;
    };
    let procedure = selected.semantics();
    let Some(record) = records.iter().find(|record| {
        record.anchor.start_byte as usize == range.start_byte
            && record.anchor.end_byte as usize == range.end_byte
    }) else {
        return AdmittedCandidateRealization::NotAdmitted;
    };
    match record.realization {
        CandidateRealization::RuntimeCall(id) => procedure
            .call_site(id)
            .map_or(AdmittedCandidateRealization::NotAdmitted, |call| {
                AdmittedCandidateRealization::RuntimeCall(procedure, call)
            }),
        CandidateRealization::Intrinsic => AdmittedCandidateRealization::Intrinsic,
        // The same logical call: find it by the shared anchor.
        CandidateRealization::LexicalNoItemsIntroduced => procedure
            .call_sites()
            .iter()
            .find(|call| {
                procedure
                    .source_mapping(call.source)
                    .is_some_and(|mapping| {
                        crate::analyzer::semantic::CandidateAnchor::of(
                            mapping.locator.anchor().span(),
                        ) == record.anchor
                    })
            })
            .map_or(AdmittedCandidateRealization::NotAdmitted, |call| {
                AdmittedCandidateRealization::RuntimeCall(procedure, call)
            }),
    }
}

/// A candidate call is executable only in the owner's selected alternate.
pub fn admitted_candidate_call(
    selected: &crate::analyzer::semantic::ProcedureHandle,
    range: Range,
) -> Option<(
    &crate::analyzer::semantic::ProcedureSemantics,
    &crate::analyzer::semantic::SemanticCallSite,
)> {
    match admitted_candidate_realization(selected, range) {
        AdmittedCandidateRealization::RuntimeCall(procedure, call) => Some((procedure, call)),
        AdmittedCandidateRealization::Intrinsic | AdmittedCandidateRealization::NotAdmitted => None,
    }
}

/// One argument of one group, before it is given a row identity.
struct ArgumentMember {
    range: Range,
    name: Option<String>,
    spread: bool,
    node: Option<u32>,
    /// Written position in this application's argument list.
    position: usize,
}

/// The positional and named groups one application node contributes.
fn argument_groups_of(
    facts: &FileFacts,
    call_id: u32,
) -> [(ArgumentListKind, Vec<ArgumentMember>); 2] {
    let mut positional = Vec::new();
    let mut named = Vec::new();
    let mut written_position = 0usize;
    for target in facts.roles(call_id) {
        if !matches!(target.role, Role::Arg | Role::Kwarg) {
            continue;
        }
        let position = written_position;
        written_position += 1;
        let member = ArgumentMember {
            range: super::range_for_span(facts, target.span),
            name: target
                .keyword
                .map(|keyword| keyword.text(facts.source()).to_owned()),
            spread: target.mode.is_spread(),
            node: target.node,
            position,
        };
        match target.role {
            Role::Arg => positional.push(member),
            Role::Kwarg => named.push(member),
            _ => {}
        }
    }
    [
        (ArgumentListKind::Ordinary, positional),
        (ArgumentListKind::Named, named),
    ]
}

/// The outermost application of the curried sequence `call_id` belongs to.
///
/// Walks up the containment chain while the enclosing call declares that its
/// own argument list continues this call's sequence. The walk is iterative and
/// bounded by the arena's parent chain, which is strictly decreasing in id.
fn application_root(facts: &FileFacts, call_id: u32) -> u32 {
    let mut current = call_id;
    while let Some(parent) = facts.node(current).parent {
        if continued_application_of(facts, parent) != Some(current) {
            break;
        }
        current = parent;
    }
    current
}

/// The applications of the curried sequence rooted at `root`, in source order
/// (the innermost application, whose list is written first, comes first).
fn application_sequence(facts: &FileFacts, root: u32) -> Vec<u32> {
    let mut sequence = vec![root];
    let mut current = root;
    while let Some(inner) = continued_application_of(facts, current) {
        sequence.push(inner);
        current = inner;
    }
    sequence.reverse();
    sequence
}

/// The application `call_id` continues, when its language says it continues
/// one: the call node directly below it that starts at the same byte.
///
/// The callee role edge points at the callee's *name* token, not at the inner
/// application, so the inner application is found through the arena's own
/// containment structure. Only one direct child call can begin where its
/// parent call begins, and that child is exactly the callee expression, so no
/// source text is consulted.
fn continued_application_of(facts: &FileFacts, call_id: u32) -> Option<u32> {
    let call = facts.node(call_id);
    if !call.kind.satisfies(NormalizedKind::Call)
        || !call
            .call_site
            .as_ref()
            .is_some_and(|site| site.continues_callee_groups)
    {
        return None;
    }
    let mut child = call_id + 1;
    while child < call.subtree_end {
        let node = facts.node(child);
        if node.parent == Some(call_id)
            && node.kind.satisfies(NormalizedKind::Call)
            && node.range.start_byte == call.range.start_byte
        {
            return Some(child);
        }
        // Skip the whole subtree of a child that is not the continued
        // application: only direct children can be it.
        child = if node.parent == Some(call_id) {
            node.subtree_end
        } else {
            child + 1
        };
    }
    None
}

fn site_coverage(node: &NormalizedNode) -> CallShapeCoverage {
    node.call_site
        .as_ref()
        .map_or(CallShapeCoverage::Exact, |facts| facts.coverage)
}

/// How incomplete a coverage is, so the least complete one wins.
fn coverage_rank(coverage: CallShapeCoverage) -> u8 {
    match coverage {
        CallShapeCoverage::Exact => 0,
        CallShapeCoverage::ExactMacroDerived | CallShapeCoverage::AdmittedCandidateMacro => 1,
        CallShapeCoverage::Partial => 2,
        CallShapeCoverage::UnknownDynamic => 3,
        CallShapeCoverage::UnknownMacroDerived | CallShapeCoverage::CandidateMacroDerived => 4,
    }
}

/// The call kind of a site: the language's own classification when it made
/// one, otherwise the receiver-derived baseline. A curried sequence is named
/// by its innermost application, which is where the callee and its receiver
/// are written.
fn call_kind_for(facts: &FileFacts, applications: &[u32]) -> CallKind {
    let innermost = *applications.first().expect("a site has one application");
    if let Some(kind) = facts
        .node(innermost)
        .call_site
        .as_ref()
        .and_then(|f| f.call_kind)
    {
        return kind;
    }
    if applications
        .iter()
        .any(|&id| facts.role_targets(id, Role::Receiver).next().is_some())
    {
        CallKind::Method
    } else {
        CallKind::Function
    }
}

#[cfg(test)]
mod tests {
    use std::env;

    use super::*;
    use crate::analyzer::structural::extract::extract_file_facts;
    use brokk_bifrost_cpp::structural::CPP_STRUCTURAL_SPEC;
    use brokk_bifrost_jvm::java::structural::JAVA_STRUCTURAL_SPEC;
    use brokk_bifrost_jvm::scala::structural::SCALA_STRUCTURAL_SPEC;
    use brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC;

    fn file(name: &str) -> ProjectFile {
        ProjectFile::new(env::temp_dir().join("bifrost-call-shape"), name)
    }

    fn python_facts(source: &str) -> FileFacts {
        let grammar = tree_sitter_python::LANGUAGE.into();
        extract_file_facts(&PYTHON_STRUCTURAL_SPEC, &grammar, source)
            .expect("Python structural facts")
    }

    /// A Scala curried application is one call site whose argument lists are
    /// the sequence's lists in source order, not two sites.
    #[test]
    fn scala_curried_application_is_one_site_with_ordered_groups() {
        let source =
            "object App {\n  def f(a: Int)(b: Int): Int = a + b\n  def g: Int = f(1)(2)\n}\n";
        let grammar = brokk_bifrost_jvm::scala::language::LANGUAGE.into();
        let facts = extract_file_facts(&SCALA_STRUCTURAL_SPEC, &grammar, source)
            .expect("Scala structural facts");
        let reports = call_shapes_in_file(&facts, &file("App.scala"), usize::MAX);

        let curried: Vec<_> = reports
            .iter()
            .filter(|report| {
                let range = report.outcome.range;
                &source[range.start_byte..range.end_byte] == "f(1)(2)"
            })
            .collect();
        assert_eq!(curried.len(), 1, "one site, not one per argument list");
        let report = curried[0];
        assert_eq!(report.outcome.call_kind, CallKind::Function);
        assert_eq!(report.groups.len(), 2, "{:?}", report.groups);
        assert!(
            report
                .groups
                .iter()
                .all(|group| group.kind == ArgumentListKind::Ordinary)
        );
        assert_eq!(
            report
                .groups
                .iter()
                .map(|group| group.group_index)
                .collect::<Vec<_>>(),
            [0, 1]
        );
        let texts: Vec<_> = report
            .arguments
            .iter()
            .map(|argument| &source[argument.range.start_byte..argument.range.end_byte])
            .collect();
        assert_eq!(texts, ["1", "2"], "lists stay in source order");

        // Asking for the inner application answers for the whole site.
        let inner_id = facts
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, node)| {
                node.kind == NormalizedKind::Call
                    && &source[node.range.start_byte..node.range.end_byte] == "f(1)"
            })
            .map(|(id, _)| u32::try_from(id).expect("node id fits u32"))
            .expect("inner application is a call fact");
        let from_inner =
            call_shape_for_call(&facts, &file("App.scala"), inner_id, None).expect("call shape");
        assert_eq!(&from_inner, report);
    }

    /// Scala infix applications carry the grammar's own distinction between a
    /// symbolic operator and a named infix method.
    #[test]
    fn scala_infix_and_operator_applications_are_classified() {
        let source = "object App {\n  def g(a: Int, b: Int): Int = a max b\n  def h(a: Int, b: Int): Int = a + b\n}\n";
        let grammar = brokk_bifrost_jvm::scala::language::LANGUAGE.into();
        let facts = extract_file_facts(&SCALA_STRUCTURAL_SPEC, &grammar, source)
            .expect("Scala structural facts");
        let kinds: Vec<_> = call_shapes_in_file(&facts, &file("App.scala"), usize::MAX)
            .into_iter()
            .map(|report| {
                let range = report.outcome.range;
                (
                    source[range.start_byte..range.end_byte].to_owned(),
                    report.outcome.call_kind,
                )
            })
            .collect();
        assert!(
            kinds.contains(&("a max b".to_owned(), CallKind::Infix)),
            "{kinds:?}"
        );
        assert!(
            kinds.contains(&("a + b".to_owned(), CallKind::Operator)),
            "{kinds:?}"
        );
    }

    /// A C++ call of a function-like macro defined in the same file reports
    /// unknown coverage and no argument rows: its source arguments are the
    /// macro's, not the callable's.
    #[test]
    fn cpp_macro_derived_call_has_unknown_coverage_and_no_arguments() {
        let source = "#define CALL_TWICE(a) helper(a, 1)\nint helper(int a, int b);\nint main() { CALL_TWICE(2); helper(1, 2); return 0; }\n";
        let grammar = tree_sitter_cpp::LANGUAGE.into();
        let facts = extract_file_facts(&CPP_STRUCTURAL_SPEC, &grammar, source).expect("C++ facts");
        let reports = call_shapes_in_file(&facts, &file("main.cpp"), usize::MAX);
        let by_text = |text: &str| {
            reports
                .iter()
                .find(|report| {
                    let range = report.outcome.range;
                    &source[range.start_byte..range.end_byte] == text
                })
                .unwrap_or_else(|| panic!("no call shape for `{text}`"))
        };

        let macro_call = by_text("CALL_TWICE(2)");
        assert_eq!(
            macro_call.outcome.coverage,
            CallShapeCoverage::UnknownMacroDerived
        );
        assert!(
            macro_call.groups.is_empty() && macro_call.arguments.is_empty(),
            "an unreadable shape must fabricate no rows: {macro_call:?}"
        );

        let ordinary = by_text("helper(1, 2)");
        assert_eq!(ordinary.outcome.coverage, CallShapeCoverage::Exact);
        assert_eq!(ordinary.groups.len(), 1);
        assert_eq!(ordinary.arguments.len(), 2);
    }

    #[test]
    fn site_group_and_argument_ids_are_stable_and_distinct() {
        let source = "def target(a, b): pass\ntarget(1, 2)\ntarget(1, 2)\n";
        let facts = python_facts(source);
        let reports = call_shapes_in_file(&facts, &file("shape.py"), usize::MAX);
        assert_eq!(reports.len(), 2);
        // Same spelling at different positions must mint different site IDs.
        assert_ne!(reports[0].outcome.site_id, reports[1].outcome.site_id);
        assert_ne!(
            reports[0].outcome.site_ast_id,
            reports[1].outcome.site_ast_id
        );

        // Re-derivation is deterministic.
        let again = call_shapes_in_file(&facts, &file("shape.py"), usize::MAX);
        assert_eq!(reports, again);

        // Row IDs never collide across domains or rows.
        let mut ids = std::collections::HashSet::new();
        for report in &reports {
            assert!(ids.insert(report.outcome.id.clone()));
            for group in &report.groups {
                assert!(ids.insert(group.id.clone()));
            }
            for argument in &report.arguments {
                assert!(ids.insert(argument.id.clone()));
            }
        }
    }

    #[test]
    fn java_object_creation_is_a_constructor_call() {
        let source = "class Widget { Widget(int size) {} static void build() { new Widget(2); helper(3); } static void helper(int a) {} }\n";
        let grammar = tree_sitter_java::LANGUAGE.into();
        let facts = extract_file_facts(&JAVA_STRUCTURAL_SPEC, &grammar, source)
            .expect("Java structural facts");
        let kinds: Vec<_> = call_shapes_in_file(&facts, &file("Widget.java"), usize::MAX)
            .into_iter()
            .map(|report| {
                let range = report.outcome.range;
                (
                    source[range.start_byte..range.end_byte].to_owned(),
                    report.outcome.call_kind,
                )
            })
            .collect();
        assert!(
            kinds.contains(&("new Widget(2)".to_owned(), CallKind::Constructor)),
            "{kinds:?}"
        );
        assert!(
            kinds.contains(&("helper(3)".to_owned(), CallKind::Function)),
            "{kinds:?}"
        );
    }

    /// A curried shape's call-wide positions continue across applications:
    /// ordinals count unnamed rows (spread included) without restarting,
    /// named rows carry no ordinal, and written positions shift by the
    /// earlier applications' row counts. An application with an empty
    /// `Ordinary` group still starts a new application, so a following
    /// named-only list counts every earlier row. The per-group
    /// `argument_index` rows keep their persisted meaning.
    #[test]
    fn call_wide_positions_continue_across_curried_applications() {
        let range = Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            end_line: 1,
        };
        // `(kind, argument_count)` per group, then
        // `(group, argument_index, name, spread, position)` per row, in
        // group-major emission order.
        type Row<'a> = (usize, usize, Option<&'a str>, bool, Option<usize>);
        let shape =
            |groups: &[(ArgumentListKind, usize)], arguments: &[Row<'_>]| -> CallShapeReport {
                CallShapeReport {
                    outcome: CallShapeOutcome {
                        id: "site".to_owned(),
                        site_id: "site".to_owned(),
                        site_ast_id: "site-ast".to_owned(),
                        file: file("App.scala"),
                        range,
                        callee_range: None,
                        callee_name: Some("f".to_owned()),
                        receiver_range: None,
                        call_kind: CallKind::Function,
                        coverage: CallShapeCoverage::Exact,
                        callee_name_fixed_by_method_syntax: false,
                        callee_provenance: None,
                    },
                    groups: groups
                        .iter()
                        .enumerate()
                        .map(|(group_index, &(kind, argument_count))| ArgumentGroupRow {
                            id: format!("group-{group_index}"),
                            site_id: "site".to_owned(),
                            group_index,
                            kind,
                            argument_count,
                        })
                        .collect(),
                    arguments: arguments
                        .iter()
                        .map(
                            |(group, argument_index, name, spread, position)| ArgumentRow {
                                id: format!("group-{group}-argument-{argument_index}"),
                                group_id: format!("group-{group}"),
                                argument_index: *argument_index,
                                name: name.map(str::to_owned),
                                spread: *spread,
                                node: None,
                                position: *position,
                                range,
                            },
                        )
                        .collect(),
                }
            };

        // `f(1, xs: _*)(2, b = 3)`
        let report = shape(
            &[
                (ArgumentListKind::Ordinary, 2),
                (ArgumentListKind::Ordinary, 1),
                (ArgumentListKind::Named, 1),
            ],
            &[
                (0, 0, None, false, Some(0)),
                (0, 1, None, true, Some(1)),
                (1, 0, None, false, Some(0)),
                (2, 0, Some("b"), false, Some(1)),
            ],
        );
        assert_eq!(
            report.call_wide_positions(),
            [
                (Some(0), Some(0)),
                (Some(1), Some(1)),
                (Some(2), Some(2)),
                (None, Some(3)),
            ],
            "ordinals and written positions are call-wide in written order"
        );
        assert_eq!(
            report
                .arguments
                .iter()
                .map(|argument| argument.argument_index)
                .collect::<Vec<_>>(),
            [0, 1, 0, 0],
            "per-group argument_index rows are unchanged"
        );

        // `f(1)(b = 2)`: the second application's ordinary group is empty,
        // so only its named group carries a row.
        let report = shape(
            &[
                (ArgumentListKind::Ordinary, 1),
                (ArgumentListKind::Ordinary, 0),
                (ArgumentListKind::Named, 1),
            ],
            &[
                (0, 0, None, false, Some(0)),
                (2, 0, Some("b"), false, Some(0)),
            ],
        );
        assert_eq!(
            report.call_wide_positions(),
            [(Some(0), Some(0)), (None, Some(1))],
            "a named-only application still advances the written base"
        );

        // `f(1)()(2)`: a zero-argument application between two applications.
        let report = shape(
            &[
                (ArgumentListKind::Ordinary, 1),
                (ArgumentListKind::Ordinary, 0),
                (ArgumentListKind::Ordinary, 1),
            ],
            &[(0, 0, None, false, Some(0)), (2, 0, None, false, Some(0))],
        );
        assert_eq!(
            report.call_wide_positions(),
            [(Some(0), Some(0)), (Some(1), Some(1))],
            "a zero-argument application does not restart the counts"
        );
    }

    #[test]
    fn limit_bounds_per_file_enumeration() {
        let source = "def target(): pass\ntarget()\ntarget()\ntarget()\n";
        let facts = python_facts(source);
        let reports = call_shapes_in_file(&facts, &file("shape.py"), 2);
        assert_eq!(reports.len(), 2);
    }
}
