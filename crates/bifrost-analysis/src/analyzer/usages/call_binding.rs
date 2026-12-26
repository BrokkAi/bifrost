//! Normalized actual-to-formal binding rows (issue #2438, first slice).
//!
//! Two disjoint pipelines used to hold half of this answer each. The facts
//! arena derives [`crate::analyzer::usages::call_shape`] rows, which carry
//! stable site, group and argument identities but say nothing about the
//! callable's parameter list. Tree-sitter call-relation binding
//! ([`crate::analyzer::usages::call_relations::bind_call_site_arguments`])
//! computes the formal index, formal name and variadic state of every actual,
//! but only ever surfaced them through a nested presentation value and through
//! id-less expression-site rows. Nothing joined the two.
//!
//! This module is that join. One [`CallBindingReport`] describes one exact call
//! site: it reuses the call-shape row identities for the actual side and the
//! shared formal-slot matcher below for the formal side, so a binding row joins
//! `call_shape.site_id`, `call_argument_group.id` and `call_argument.id`
//! directly, with no range or text comparison anywhere.
//!
//! Three rules are load-bearing.
//!
//! - The report is mandatory. A call whose shape is unreadable, whose callee
//!   does not resolve, or whose formals nobody recorded still produces exactly
//!   one row stating the typed reason, so zero rows can never be read as "this
//!   call passes no arguments". This is the same discipline
//!   [`crate::analyzer::usages::call_shape`] applies to its own outcome row.
//! - The matcher is never a second computation. The positional, keyword and
//!   variadic rules live in [`OrdinaryFormalSlots::slot_for`], which is the
//!   exact function the production call-relation binder calls, so a row can
//!   never disagree with what `call_input` binds.
//! - Overload selection is inherited, never redone. The callee identity handed
//!   to [`call_binding_report`] comes from the production definition resolver,
//!   which is the consumer of
//!   [`crate::analyzer::usages::applicability::ApplicabilityOutcome::winners`].
//!   This module never measures arity to pick between overloads.
//!
//! Issue #2499 added the three rows the first slice named but never minted.
//! None of them is an actual of the written argument list, and all three are
//! therefore outside the site's `coverage` partition, which stays a statement
//! about the actuals the call shape enumerated:
//!
//! - a `receiver` row for the receiver expression a call is written against,
//!   minted only where the resolved callee establishes a receiver position for
//!   it, so an owner-qualified static call's scope qualifier is never reported
//!   as a bound value;
//! - an `implicit` row where the language fills that position with no source
//!   syntax at all, which today is a Python constructor call binding the
//!   object it allocates to `__init__`'s declared `self`;
//! - a `defaulted` row for each ordinary formal that no actual bound and whose
//!   declaration carries a default expression, located at that expression.
//!
//! What decides those facts is the caller's, not this module's: this module
//! mints rows from [`CallReceiverBinding`] and from the layout's own
//! `default_range`, and never re-derives receiver evidence.

use crate::analyzer::lexical_definitions::FormalParameterLayout;
#[cfg(test)]
use crate::analyzer::lexical_definitions::FormalParameterSlot;
use crate::analyzer::semantic::LengthDelimitedDigest;
#[cfg(test)]
use crate::analyzer::semantic::{ArgumentDomain, CallArgumentExpansion, SemanticCallArgument};
use crate::analyzer::usages::call_conversion::{CallArgumentConversion, ConversionUnknown};
use crate::analyzer::usages::call_shape::CallShapeReport;
use crate::analyzer::{CodeUnit, Language, ProjectFile, Range};
use brokk_bifrost_core::analyzer::structural::callable::ArgumentListKind;

/// Domain separator for one actual-to-formal binding row id.
const CALL_BINDING_ID_DOMAIN: &[u8] = b"bifrost.code_query.call_binding.v1";

macro_rules! call_binding_enum {
    ($(#[$meta:meta])* $name:ident, $all:ident { $($variant:ident => $label:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $($variant,)+
        }

        pub const $all: &[$name] = &[$($name::$variant,)+];

        impl $name {
            /// Every label of this vocabulary, in declaration order: the value
            /// domain the matching row field publishes (issue #2515).
            pub const LABELS: &'static [&'static str] = &[$($label,)+];

            pub const fn label(self) -> &'static str {
                match self {
                    $($name::$variant => $label,)+
                }
            }

            pub fn from_label(label: &str) -> Option<$name> {
                $all.iter().copied().find(|value| value.label() == label)
            }
        }
    };
}

call_binding_enum! {
    /// How one actual reached the formal it is bound to.
    ///
    /// The whole vocabulary is declared now even though the first slice only
    /// ever mints `Positional`, `Named`, `Variadic` and `Spread`: a later slice
    /// that adds defaults, receivers or implicit arguments must add rows, not
    /// columns, and a policy written today against `binding_kind` must not need
    /// rewriting when it does.
    ///
    /// - `Positional`: an actual matched by its ordinal.
    /// - `Named`: an actual matched by the parameter name written at the call.
    /// - `Defaulted`: a formal with no source actual, bound by its declared
    ///   default. Not emitted in the first slice.
    /// - `MissingRequired`: a Python required formal that no actual supplied,
    ///   after the call's exact actual partition was established.
    /// - `Variadic`: an actual absorbed by a repeating formal.
    /// - `Spread`: an actual that expands a pack (`*args`, `xs: _*`, `...xs`).
    ///   The pack's members are not individually known, so the mapping status
    ///   of such a row is never `Exact`.
    /// - `Receiver`: the receiver expression bound to a receiver formal. Not
    ///   emitted in the first slice.
    /// - `Implicit`: an argument the language supplies without source syntax.
    ///   Not emitted in the first slice.
    CallBindingKind, ALL_CALL_BINDING_KINDS {
        Positional => "positional",
        Named => "named",
        Defaulted => "defaulted",
        MissingRequired => "missing_required",
        Variadic => "variadic",
        Spread => "spread",
        Receiver => "receiver",
        Implicit => "implicit",
    }
}

call_binding_enum! {
    /// How well established one binding row's own mapping is.
    ///
    /// - `Exact`: this actual is bound to exactly this formal.
    /// - `Ambiguous`: several formals or several callees could accept it.
    /// - `Incomplete`: the analyzer could not establish the mapping here, and
    ///   says why through [`CallBindingRow::reason`].
    /// - `Unsupported`: the source shape or the language adapter cannot carry
    ///   the mapping at all.
    CallBindingMapping, ALL_CALL_BINDING_MAPPINGS {
        Exact => "exact",
        Ambiguous => "ambiguous",
        Incomplete => "incomplete",
        Unsupported => "unsupported",
    }
}

call_binding_enum! {
    /// Coverage of the whole actual/formal partition of one call site.
    ///
    /// Repeated on every row of the site, exactly as `dispatch_target` repeats
    /// its site's candidate coverage, so one row alone is enough to reject an
    /// exact-set claim over the call's arguments.
    ///
    /// - `Exhaustive`: every actual of this call is bound exactly. A call that
    ///   passes no arguments is exhaustive.
    /// - `Partial`: some actuals are bound exactly and some are not.
    /// - `Incomplete`: the callee frontier or the actual-value partition is
    ///   still open; retained rows cannot establish exhaustive bindings.
    /// - `Unknown`: no actual could be bound, because the callee or its formals
    ///   could not be established.
    /// - `Unsupported`: the call's own argument structure is unreadable.
    CallBindingCoverage, ALL_CALL_BINDING_COVERAGES {
        Exhaustive => "exhaustive",
        Partial => "partial",
        Incomplete => "incomplete",
        Unknown => "unknown",
        Unsupported => "unsupported",
    }
}

call_binding_enum! {
    /// Why a row's mapping is not `Exact`. An exact row states none.
    ///
    /// - `ShapeUnreadable`: the call site's own [`CallShapeCoverage`] is below
    ///   `Exact`, so its arguments were never enumerated.
    /// - `CalleeUnresolved`: no callee declaration could be named for the site.
    /// - `CalleeAmbiguous`: the callee reference named several declarations.
    /// - `CalleeIncomplete`: the callee frontier stayed open with zero or one retained candidate.
    /// - `FormalsUnrecorded`: the callee resolves, but nothing recorded its
    ///   formal parameter list.
    /// - `NoMatchingFormal`: this actual matched no formal slot -- an arity or
    ///   name mismatch against the bound callable.
    /// - `UnknownKeyword`: this Python keyword actual names no formal and the
    ///   callable has no `**kwargs` slot that accepts it.
    /// - `SpreadNotExpanded`: this actual expands into values which the
    ///   binding report has not individually enumerated.
    /// - `ReceiverBindingUnsupported`: the language binds a receiver into the
    ///   declared parameter list, and this seam does not carry the receiver
    ///   evidence needed to decide whether it did.
    CallBindingReason, ALL_CALL_BINDING_REASONS {
        ShapeUnreadable => "shape_unreadable",
        CalleeUnresolved => "callee_unresolved",
        CalleeAmbiguous => "callee_ambiguous",
        CalleeIncomplete => "callee_incomplete",
        FormalsUnrecorded => "formals_unrecorded",
        NoMatchingFormal => "no_matching_formal",
        UnknownKeyword => "unknown_keyword",
        SpreadNotExpanded => "spread_not_expanded",
        ReceiverBindingUnsupported => "receiver_binding_unsupported",
    }
}

/// One actual/formal pair of one call site, or one call's terminal statement
/// that no pair could be produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallBindingRow {
    /// Stable row id, domain-separated over the site identity and either the
    /// call-shape argument id this row binds or the terminal marker.
    pub id: String,
    /// The `call_shape` row this binding belongs to.
    pub site_id: String,
    /// The argument-list group of the actual. Absent on a terminal row and on
    /// a defaulted formal, neither of which has a source group.
    pub group_id: Option<String>,
    /// The `call_argument` row of the actual. Absent for the same two reasons.
    pub argument_id: Option<String>,
    /// The actual's position inside its own group.
    pub actual_index: Option<usize>,
    /// The parameter name written at the call site, when one was written.
    pub actual_name: Option<String>,
    /// Zero-based position of the bound formal in the callable's ordinary
    /// (non-receiver) parameter list.
    pub formal_index: Option<usize>,
    /// The bound formal's canonical declared name.
    pub formal_name: Option<String>,
    pub binding_kind: Option<CallBindingKind>,
    pub mapping: CallBindingMapping,
    pub reason: Option<CallBindingReason>,
    /// The conversion or coercion the language applies to this actual before it
    /// reaches the formal, when an adapter establishes one (issue #2438's
    /// "conversion/coercion fact when established").
    ///
    /// Projected only through an exact join to [`CallBindingReport::conversion_facts`].
    /// Java and TypeScript publish bounded structured proofs; missing types,
    /// signature applicability or adapter capability leave this value absent.
    /// Conversion completeness is independent of actual/formal mapping.
    pub conversion: Option<String>,
    /// Missing conversion evidence, projected through the same exact join as its label.
    pub conversion_reason: Option<super::call_conversion::ConversionUnknown>,
    /// The actual's own span, or the whole call's span for a terminal row.
    pub range: Range,
    /// Whether this row states the call's status instead of one bound pair.
    pub terminal: bool,
}

/// Every binding row of one exact call site, with the per-call partition
/// coverage each row repeats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallBindingReport {
    /// Resident caller used only for query gap display.
    pub enclosing_callable: Option<std::sync::Arc<str>>,
    pub file: ProjectFile,
    pub site_id: String,
    pub site_ast_id: String,
    /// The whole call expression's span.
    pub range: Range,
    /// The exact callee declaration, when one was established.
    pub target: Option<CodeUnit>,
    pub fixed_array_invocation:
        Option<crate::analyzer::semantic::call_binding::FixedArrayInvocation>,
    pub coverage: CallBindingCoverage,
    /// Actual argument rows the call shape enumerated.
    pub actual_count: usize,
    /// Actuals bound to a formal with an exact mapping.
    pub bound_count: usize,
    /// At least one row, always.
    pub rows: Vec<CallBindingRow>,
    /// Resolver-proven conversions or typed unknown for each binding row.
    /// The syntax-only binder initializes unknown; [`super::call_conversion::CallConversionCache`]
    /// supplies query-local type evidence without changing target selection.
    pub conversion_facts: Vec<CallArgumentConversion>,
}

/// What the caller established about the callee before asking for the rows.
///
/// This is deliberately an input rather than something this module derives:
/// resolving a callee is the production definition resolver's job, and doing it
/// here would be the second overload computation issue #2438 forbids.
#[derive(Debug, Clone)]
pub enum CallBindingTarget {
    /// The callee resolves to exactly this declaration, whose ordinary formal
    /// slots are `layout` and whose receiver position this site fills as
    /// `receiver` says.
    Resolved {
        unit: CodeUnit,
        layout: FormalParameterLayout,
        receiver: CallReceiverBinding,
    },
    /// The selected-native resolver retained one source candidate, but its
    /// binding frontier remains open. Rows keep the candidate's formal
    /// positions; the site coverage records that the overall binding is
    /// incomplete.
    ResolvedIncomplete {
        unit: CodeUnit,
        layout: FormalParameterLayout,
        receiver: CallReceiverBinding,
    },
    /// The callee is an exact structured target outside the source workspace.
    ///
    /// A model-backed target can still publish a complete formal layout, but
    /// it has no source [`CodeUnit`] to render or join. Keeping this case
    /// separate from [`Self::Resolved`] prevents callers from manufacturing a
    /// source declaration merely to reuse the shared binder.
    ResolvedExternal {
        layout: FormalParameterLayout,
        receiver: CallReceiverBinding,
    },
    /// A selected source procedure with no indexed callable declaration.
    /// The caller has separately proved the exact lexical application.
    ResolvedSourceProcedure {
        layout: FormalParameterLayout,
        receiver: CallReceiverBinding,
    },
    /// The callee resolves, but nothing recorded its formal parameter list.
    FormalsUnrecorded { unit: CodeUnit },
    /// An exact external callee resolves, but nothing recorded its formal
    /// parameter list.
    FormalsUnrecordedExternal,
    /// The callee reference named several declarations.
    Ambiguous,
    /// The callee lookup stayed incomplete. A single retained source candidate
    /// remains visible, but neither it nor an empty frontier is treated as
    /// resolved.
    Incomplete { unit: Option<CodeUnit> },
    /// No callee declaration could be named for this site.
    Unresolved,
    /// The language binds a receiver into the declared parameter list, and the
    /// caller could not decide whether this call did.
    ReceiverBindingUnsupported { unit: CodeUnit },
}

/// How the resolved callee's receiver position is filled at one call site.
///
/// The caller decides this, because deciding it needs the workspace: the
/// callee's declared receiver contract, and -- in a language that writes the
/// receiver as an ordinary parameter -- what the receiver expression resolves
/// to. This module only mints the row the answer implies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallReceiverBinding {
    /// The callee establishes no receiver position at this site: a free
    /// function or a static-like callable. An owner-qualified static call
    /// writes a receiver *token*, but that token is a scope rather than a
    /// value, so it binds nothing and no row claims it does.
    Absent,
    /// The receiver expression written at `range` fills the position.
    Actual {
        range: Range,
        /// The callee declares its receiver as the first ordinary parameter
        /// (Python's `self` and `cls`, or the `this` parameter of a C#
        /// extension method called in reduced form), so that slot is not
        /// available to the written actuals.
        declared_first_ordinary: bool,
    },
    /// The language fills the position with no source syntax: a Python
    /// constructor call binds the object it allocates to `__init__`'s `self`.
    /// An instance call may bind an enclosing instance, including an outer
    /// instance; this variant does not claim a source expression or identity.
    Implicit { declared_first_ordinary: bool },
    /// A receiver expression is written at `range`, and nothing the callee
    /// publishes establishes whether it binds a receiver: the language's
    /// adapter records no receiver contract and the declaration names no
    /// receiver slot. The row exists and states that, because a silent absence
    /// would read as "this call has no receiver".
    Unestablished { range: Range },
    /// A syntactic function call (such as Rust UFCS `Type::method(&mut x, a)`
    /// or `Trait::method(x, a)`, or a Go method expression) targeting a callee
    /// whose declared layout has a receiver slot: the first written positional
    /// actual fills the receiver slot, and remaining positional actuals shift
    /// by one.
    FirstPositionalActual,
}

impl CallReceiverBinding {
    /// Whether the callee's receiver consumes the first declared ordinary
    /// slot, which is exactly the `bind_first` the production binder passes to
    /// [`OrdinaryFormalSlots::of`].
    pub fn consumes_first_ordinary(self) -> bool {
        match self {
            Self::Absent | Self::Unestablished { .. } | Self::FirstPositionalActual => false,
            Self::Actual {
                declared_first_ordinary,
                ..
            }
            | Self::Implicit {
                declared_first_ordinary,
            } => declared_first_ordinary,
        }
    }
}

/// Whether a syntactic `Function` call in `language` binds its first written
/// positional actual to the callee's declared receiver slot.
///
/// Shared by `call-bindings`, incoming `call-sites-to` + `call-input`, and
/// outgoing `call-sites-from` + `call-input` so all three surfaces apply one
/// rule (#15120).
pub fn function_call_binds_first_actual_as_receiver(
    language: Language,
    call_is_function: bool,
    layout: &FormalParameterLayout,
) -> bool {
    call_is_function
        && crate::analyzer::lexical_definitions::receiver_is_declared_parameter(language)
        && layout.slots.iter().any(|slot| slot.receiver)
}

/// Derive every binding row of one call site.
///
/// The actual side is exactly the call shape's own argument rows, in group and
/// then argument order, so the result is a deterministic function of the report
/// and never of result order. The formal side is [`OrdinaryFormalSlots`].
pub fn call_binding_report(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    file: &ProjectFile,
    shape: &CallShapeReport,
    target: CallBindingTarget,
    cancellation: Option<&crate::CancellationToken>,
) -> CallBindingReport {
    let outcome = &shape.outcome;
    let site_id = outcome.site_id.clone();
    let base = |target: Option<CodeUnit>,
                mut coverage: CallBindingCoverage,
                actual_count: usize,
                mut bound_count: usize,
                mut rows: Vec<CallBindingRow>| {
        let partition_complete = crate::analyzer::languages::language_support_for_hook(
            crate::analyzer::common::language_for_file(file),
            "call_argument_partition_is_complete",
        )
        .is_some_and(|support| {
            support.call_argument_partition_is_complete(analyzer, shape, cancellation)
        });
        if !partition_complete {
            // #7208: written arguments do not yet enumerate expanded values.
            // No consumer may observe a provisional exact argument partition.
            coverage = CallBindingCoverage::Incomplete;
            bound_count = 0;
            for row in &mut rows {
                if row.argument_id.is_some() {
                    row.mapping = CallBindingMapping::Incomplete;
                    row.reason = Some(CallBindingReason::SpreadNotExpanded);
                }
            }
        }
        let conversion_facts = rows
            .iter()
            .map(|row| {
                CallArgumentConversion::unknown(
                    row,
                    target.as_ref(),
                    None,
                    ConversionUnknown::UnresolvedSignature,
                )
            })
            .collect();
        CallBindingReport {
            enclosing_callable: None,
            file: file.clone(),
            site_id: site_id.clone(),
            site_ast_id: outcome.site_ast_id.clone(),
            range: outcome.range,
            target,
            fixed_array_invocation: None,
            coverage,
            actual_count,
            bound_count,
            rows,
            conversion_facts,
        }
    };

    // An unreadable shape enumerated no argument, so there is nothing to bind
    // and nothing to claim. The mandatory row says exactly that.
    if !outcome.coverage.is_exact() {
        return base(
            None,
            CallBindingCoverage::Unsupported,
            0,
            0,
            vec![terminal_row(
                &site_id,
                outcome.range,
                CallBindingMapping::Unsupported,
                Some(CallBindingReason::ShapeUnreadable),
            )],
        );
    }

    let actual_count = shape.arguments.len();
    let (unit, layout, receiver, target_incomplete) = match target {
        CallBindingTarget::Resolved {
            unit,
            layout,
            receiver,
        } => (Some(unit), layout, receiver, false),
        CallBindingTarget::ResolvedIncomplete {
            unit,
            layout,
            receiver,
        } => (Some(unit), layout, receiver, true),
        CallBindingTarget::ResolvedExternal { layout, receiver }
        | CallBindingTarget::ResolvedSourceProcedure { layout, receiver } => {
            (None, layout, receiver, false)
        }
        CallBindingTarget::FormalsUnrecorded { unit } => {
            return base(
                Some(unit),
                CallBindingCoverage::Unknown,
                actual_count,
                0,
                vec![terminal_row(
                    &site_id,
                    outcome.range,
                    CallBindingMapping::Incomplete,
                    Some(CallBindingReason::FormalsUnrecorded),
                )],
            );
        }
        CallBindingTarget::FormalsUnrecordedExternal => {
            return base(
                None,
                CallBindingCoverage::Unknown,
                actual_count,
                0,
                vec![terminal_row(
                    &site_id,
                    outcome.range,
                    CallBindingMapping::Incomplete,
                    Some(CallBindingReason::FormalsUnrecorded),
                )],
            );
        }
        CallBindingTarget::ReceiverBindingUnsupported { unit } => {
            return base(
                Some(unit),
                CallBindingCoverage::Unsupported,
                actual_count,
                0,
                vec![terminal_row(
                    &site_id,
                    outcome.range,
                    CallBindingMapping::Unsupported,
                    Some(CallBindingReason::ReceiverBindingUnsupported),
                )],
            );
        }
        CallBindingTarget::Ambiguous => {
            return base(
                None,
                CallBindingCoverage::Unknown,
                actual_count,
                0,
                vec![terminal_row(
                    &site_id,
                    outcome.range,
                    CallBindingMapping::Ambiguous,
                    Some(CallBindingReason::CalleeAmbiguous),
                )],
            );
        }
        CallBindingTarget::Incomplete { unit } => {
            return base(
                unit,
                CallBindingCoverage::Incomplete,
                actual_count,
                0,
                vec![terminal_row(
                    &site_id,
                    outcome.range,
                    CallBindingMapping::Incomplete,
                    Some(CallBindingReason::CalleeIncomplete),
                )],
            );
        }
        CallBindingTarget::Unresolved => {
            return base(
                None,
                CallBindingCoverage::Unknown,
                actual_count,
                0,
                vec![terminal_row(
                    &site_id,
                    outcome.range,
                    CallBindingMapping::Incomplete,
                    Some(CallBindingReason::CalleeUnresolved),
                )],
            );
        }
    };

    let slots = OrdinaryFormalSlots::of(&layout, receiver.consumes_first_ordinary());
    let mut rows = Vec::new();
    // The receiver row comes first, before the written actuals, because that is
    // the order the call is evaluated in and it makes the row sequence of one
    // site a deterministic function of the site alone.
    if let Some(row) = receiver_row(&site_id, outcome.range, &layout, receiver) {
        rows.push(row);
    }
    let mut bound_count = 0usize;
    let mut bound_slots = Vec::new();
    let mut first_actual_binds_receiver =
        matches!(receiver, CallReceiverBinding::FirstPositionalActual);
    let mut receiver_actual_blocked_by_spread = false;
    let first_spread = shape
        .arguments
        .iter()
        .filter(|argument| argument.spread)
        .min_by_key(|argument| argument.range.start_byte);
    let first_named_spread_start = shape
        .arguments
        .iter()
        .filter(|argument| {
            argument.spread
                && (argument.name.is_some()
                    || shape.groups.iter().any(|group| {
                        group.id == argument.group_id && group.kind == ArgumentListKind::Named
                    }))
        })
        .map(|argument| argument.range.start_byte)
        .min();
    // A positional spread already at the positional rest formal cannot shift
    // a later direct actual into a different formal, regardless of its width.
    let spread_rest = first_spread.and_then(|spread| {
        let spread_group = shape
            .groups
            .iter()
            .find(|group| group.id == spread.group_id)?;
        if spread_group.kind == ArgumentListKind::Named || spread.name.is_some() {
            return None;
        }
        let before = shape
            .arguments
            .iter()
            .filter(|argument| {
                argument.range.start_byte < spread.range.start_byte
                    && !argument.spread
                    && argument.name.is_none()
                    && shape.groups.iter().any(|group| {
                        group.id == argument.group_id && group.kind != ArgumentListKind::Named
                    })
            })
            .count();
        let cursor = before.saturating_sub(usize::from(matches!(
            receiver,
            CallReceiverBinding::FirstPositionalActual
        )));
        let (index, slot) = slots.slot_for(None, Some(cursor), false)?;
        if !slot.variadic.is_some_and(|kind| kind.accepts_positional())
            || slots
                .slots()
                .iter()
                .any(|(later, slot)| *later > index && slot.passing_mode.accepts_positional())
        {
            return None;
        }
        Some((index, slot))
    });
    // The positional ordinal is a running count over the ordinary groups in
    // group order, which is exactly the `position` the production call-site
    // syntax assigns to `Role::Arg` targets.
    let mut position = 0usize;
    for group in &shape.groups {
        for argument in shape
            .arguments
            .iter()
            .filter(|argument| argument.group_id == group.id)
        {
            let named = group.kind == ArgumentListKind::Named || argument.name.is_some();
            if !named && first_actual_binds_receiver {
                first_actual_binds_receiver = false;
                if argument.spread {
                    receiver_actual_blocked_by_spread = true;
                    rows.push(CallBindingRow {
                        id: row_id(&site_id, RowAnchor::Argument(&argument.id)),
                        site_id: site_id.clone(),
                        group_id: Some(group.id.clone()),
                        argument_id: Some(argument.id.clone()),
                        actual_index: Some(argument.argument_index),
                        actual_name: argument.name.clone(),
                        formal_index: None,
                        formal_name: None,
                        binding_kind: Some(CallBindingKind::Spread),
                        mapping: CallBindingMapping::Incomplete,
                        reason: Some(CallBindingReason::SpreadNotExpanded),
                        conversion: None,
                        conversion_reason: None,
                        range: argument.range,
                        terminal: false,
                    });
                } else {
                    bound_count += 1;
                    rows.push(CallBindingRow {
                        id: row_id(&site_id, RowAnchor::Argument(&argument.id)),
                        site_id: site_id.clone(),
                        group_id: Some(group.id.clone()),
                        argument_id: Some(argument.id.clone()),
                        actual_index: Some(argument.argument_index),
                        actual_name: None,
                        formal_index: None,
                        formal_name: receiver_formal_name(&layout, receiver),
                        binding_kind: Some(CallBindingKind::Receiver),
                        mapping: CallBindingMapping::Exact,
                        reason: None,
                        conversion: None,
                        conversion_reason: None,
                        range: argument.range,
                        terminal: false,
                    });
                }
                continue;
            }
            if !named
                && (receiver_actual_blocked_by_spread
                    || (!argument.spread
                        && first_spread.is_some_and(|spread| {
                            spread.range.start_byte < argument.range.start_byte
                        })
                        && (spread_rest.is_none()
                            || first_named_spread_start
                                .is_some_and(|start| start < argument.range.start_byte))))
            {
                rows.push(CallBindingRow {
                    id: row_id(&site_id, RowAnchor::Argument(&argument.id)),
                    site_id: site_id.clone(),
                    group_id: Some(group.id.clone()),
                    argument_id: Some(argument.id.clone()),
                    actual_index: Some(argument.argument_index),
                    actual_name: argument.name.clone(),
                    formal_index: None,
                    formal_name: None,
                    binding_kind: Some(if argument.spread {
                        CallBindingKind::Spread
                    } else {
                        CallBindingKind::Positional
                    }),
                    mapping: CallBindingMapping::Incomplete,
                    reason: Some(CallBindingReason::SpreadNotExpanded),
                    conversion: None,
                    conversion_reason: None,
                    range: argument.range,
                    terminal: false,
                });
                continue;
            }
            let ordinal = if named || argument.spread {
                None
            } else {
                let current = position;
                position += 1;
                Some(current)
            };
            let slot = if !named
                && !argument.spread
                && first_spread
                    .is_some_and(|spread| spread.range.start_byte < argument.range.start_byte)
            {
                spread_rest
            } else {
                slots.slot_for(argument.name.as_deref(), ordinal, argument.spread)
            };
            let (binding_kind, mapping, reason) = if argument.spread {
                (
                    CallBindingKind::Spread,
                    CallBindingMapping::Incomplete,
                    Some(CallBindingReason::SpreadNotExpanded),
                )
            } else if let Some((index, slot)) = slot {
                let kind = if slot.variadic.is_some() {
                    CallBindingKind::Variadic
                } else if named {
                    CallBindingKind::Named
                } else {
                    CallBindingKind::Positional
                };
                bound_count += 1;
                bound_slots.push(index);
                (kind, CallBindingMapping::Exact, None)
            } else {
                (
                    if named {
                        CallBindingKind::Named
                    } else {
                        CallBindingKind::Positional
                    },
                    CallBindingMapping::Incomplete,
                    Some(
                        if unit
                            .as_ref()
                            .is_some_and(|unit| unit.source().language() == Language::Python)
                            && is_written_keyword(argument)
                        {
                            CallBindingReason::UnknownKeyword
                        } else {
                            CallBindingReason::NoMatchingFormal
                        },
                    ),
                )
            };
            rows.push(CallBindingRow {
                id: row_id(&site_id, RowAnchor::Argument(&argument.id)),
                site_id: site_id.clone(),
                group_id: Some(group.id.clone()),
                argument_id: Some(argument.id.clone()),
                actual_index: Some(argument.argument_index),
                actual_name: argument.name.clone(),
                formal_index: slot.map(|(index, _)| index),
                formal_name: slot
                    .and_then(|(_, slot)| slot.names.first())
                    .map(|name| canonical_parameter_name(name)),
                binding_kind: Some(binding_kind),
                mapping,
                reason,
                conversion: None,
                conversion_reason: None,
                range: argument.range,
                terminal: false,
            });
        }
    }

    // The partition is over the actuals the shape enumerated, and over nothing
    // else: a receiver, an implicit argument and a defaulted formal are all
    // facts about this call that no written actual accounts for, so counting
    // them here would make `exhaustive` mean something different depending on
    // the language's calling convention.
    let coverage = if target_incomplete {
        CallBindingCoverage::Incomplete
    } else if bound_count == actual_count {
        CallBindingCoverage::Exhaustive
    } else if bound_count == 0 {
        CallBindingCoverage::Unknown
    } else {
        CallBindingCoverage::Partial
    };

    // A formal nobody passed and whose declaration carries a default is bound
    // by that default. The claim is only made over a partition that came out
    // exhaustive: when some actual failed to bind, which formal it should have
    // reached is exactly what is unknown, and calling the rest defaulted would
    // dress that up as an answer.
    if coverage == CallBindingCoverage::Exhaustive {
        for (index, slot) in slots.slots() {
            let Some(default_range) = slot.default_range else {
                continue;
            };
            if slot.variadic.is_some() || bound_slots.contains(index) {
                continue;
            }
            rows.push(CallBindingRow {
                id: row_id(&site_id, RowAnchor::Formal(*index)),
                site_id: site_id.clone(),
                group_id: None,
                argument_id: None,
                actual_index: None,
                actual_name: None,
                formal_index: Some(*index),
                formal_name: slot
                    .names
                    .first()
                    .map(|name| canonical_parameter_name(name)),
                binding_kind: Some(CallBindingKind::Defaulted),
                mapping: CallBindingMapping::Exact,
                reason: None,
                conversion: None,
                conversion_reason: None,
                range: default_range,
                terminal: false,
            });
        }
    }

    // Python source calls can also prove that a required formal received no
    // value. This is separate from `coverage`, which describes written
    // actuals: the call may map every actual exactly and still omit a required
    // parameter. A spread or unmatched actual makes the partition nonexact,
    // so it suppresses this absence claim.
    if coverage == CallBindingCoverage::Exhaustive
        && unit
            .as_ref()
            .is_some_and(|unit| unit.source().language() == Language::Python)
    {
        for (index, slot) in slots.slots() {
            if slot.default_range.is_some()
                || slot.variadic.is_some()
                || bound_slots.contains(index)
            {
                continue;
            }
            rows.push(CallBindingRow {
                id: row_id(&site_id, RowAnchor::MissingRequiredFormal(*index)),
                site_id: site_id.clone(),
                group_id: None,
                argument_id: None,
                actual_index: None,
                actual_name: None,
                formal_index: Some(*index),
                formal_name: slot
                    .names
                    .first()
                    .map(|name| canonical_parameter_name(name)),
                binding_kind: Some(CallBindingKind::MissingRequired),
                mapping: CallBindingMapping::Exact,
                reason: None,
                conversion: None,
                conversion_reason: None,
                range: outcome.range,
                terminal: false,
            });
        }
    }

    // A call that produced no pair at all still states its partition on the
    // mandatory row: exhaustively empty, with the exact callee named. Emitting
    // no row would make "binds no argument" indistinguishable from "was never
    // analyzed".
    if rows.is_empty() {
        rows.push(terminal_row(
            &site_id,
            outcome.range,
            CallBindingMapping::Exact,
            None,
        ));
    }
    base(unit, coverage, actual_count, bound_count, rows)
}

/// The row for the receiver expression a call is written against, when the
/// caller established that the resolved callee has a receiver position for it.
///
/// A receiver binds no ordinary formal, so `formal_index` is absent even in a
/// language that writes the receiver as the first declared parameter: the
/// ordinary ordinals a bound actual reports are re-based past it, and reporting
/// the receiver as ordinal 0 would collide with the first real parameter.
fn receiver_formal_name(
    layout: &FormalParameterLayout,
    receiver: CallReceiverBinding,
) -> Option<String> {
    // The receiver formal is the declared receiver slot where a language has
    // one (Rust's `self`, Java's and Go's receiver parameter), and otherwise
    // the first ordinary slot in a language that writes the receiver there.
    layout
        .slots
        .iter()
        .find(|slot| slot.receiver)
        .or_else(|| {
            receiver
                .consumes_first_ordinary()
                .then(|| layout.slots.iter().find(|slot| !slot.receiver))
                .flatten()
        })
        .and_then(|slot| slot.names.first())
        .map(|name| canonical_parameter_name(name))
}

/// Whether this actual is written as `name=value`. Only such an actual can bind
/// as [`CallBindingReason::UnknownKeyword`], so callers may rule that reason out
/// from the call shape alone.
pub fn is_written_keyword(argument: &super::call_shape::ArgumentRow) -> bool {
    argument.name.is_some() && !argument.spread
}

fn receiver_row(
    site_id: &str,
    call_range: Range,
    layout: &FormalParameterLayout,
    receiver: CallReceiverBinding,
) -> Option<CallBindingRow> {
    let (kind, range, mapping, reason) = match receiver {
        CallReceiverBinding::Absent | CallReceiverBinding::FirstPositionalActual => return None,
        CallReceiverBinding::Actual { range, .. } => (
            CallBindingKind::Receiver,
            range,
            CallBindingMapping::Exact,
            None,
        ),
        CallReceiverBinding::Implicit { .. } => (
            CallBindingKind::Implicit,
            call_range,
            CallBindingMapping::Exact,
            None,
        ),
        CallReceiverBinding::Unestablished { range } => (
            CallBindingKind::Receiver,
            range,
            CallBindingMapping::Incomplete,
            Some(CallBindingReason::ReceiverBindingUnsupported),
        ),
    };
    let formal = receiver_formal_name(layout, receiver);
    Some(CallBindingRow {
        id: row_id(site_id, RowAnchor::Receiver),
        site_id: site_id.to_owned(),
        group_id: None,
        argument_id: None,
        actual_index: None,
        actual_name: None,
        formal_index: None,
        formal_name: formal,
        binding_kind: Some(kind),
        mapping,
        reason,
        conversion: None,
        conversion_reason: None,
        range,
        terminal: false,
    })
}

enum RowAnchor<'a> {
    Argument(&'a str),
    /// A formal with no source actual: the defaulted rows.
    Formal(usize),
    /// A required formal with no source actual, proven by an exhaustive call.
    MissingRequiredFormal(usize),
    Receiver,
    Terminal,
}

fn row_id(site_id: &str, anchor: RowAnchor<'_>) -> String {
    let mut digest = LengthDelimitedDigest::new(CALL_BINDING_ID_DOMAIN);
    digest.push(site_id.as_bytes());
    match anchor {
        RowAnchor::Argument(argument_id) => {
            digest.push(b"argument");
            digest.push(argument_id.as_bytes());
        }
        RowAnchor::Formal(index) => {
            digest.push(b"formal");
            digest.push(&index.to_le_bytes());
        }
        RowAnchor::MissingRequiredFormal(index) => {
            digest.push(b"missing-required-formal");
            digest.push(&index.to_le_bytes());
        }
        RowAnchor::Receiver => digest.push(b"receiver"),
        RowAnchor::Terminal => digest.push(b"terminal"),
    }
    digest.finish().to_string()
}

/// The one row a call emits when it produces no actual/formal pair.
///
/// `reason` is `None` only for the benign case: a call that passes nothing and
/// whose callee is known, which is an exhaustively empty partition rather than
/// a failure.
fn terminal_row(
    site_id: &str,
    range: Range,
    mapping: CallBindingMapping,
    reason: Option<CallBindingReason>,
) -> CallBindingRow {
    CallBindingRow {
        id: row_id(site_id, RowAnchor::Terminal),
        site_id: site_id.to_owned(),
        group_id: None,
        argument_id: None,
        actual_index: None,
        actual_name: None,
        formal_index: None,
        formal_name: None,
        binding_kind: None,
        mapping,
        reason,
        conversion: None,
        conversion_reason: None,
        range,
        terminal: true,
    }
}

pub(crate) use crate::analyzer::semantic::call_binding::OrdinaryFormalSlots;

#[allow(unused_imports)]
pub(crate) use crate::analyzer::semantic::call_binding::bind_semantic_call_arguments;

#[allow(unused_imports)]
pub(crate) use crate::analyzer::semantic::call_binding::names_match;

pub(crate) fn canonical_parameter_name(name: &str) -> String {
    name.strip_prefix('$').unwrap_or(name).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::lexical_definitions::{FormalParameterPassingMode, FormalVariadicKind};
    use crate::analyzer::structural::FileFacts;
    use crate::analyzer::structural::extract::extract_file_facts;
    use crate::analyzer::usages::call_shape::call_shape_for_call;
    use brokk_bifrost_core::analyzer::model::CodeUnitType;
    use brokk_bifrost_jvm::java::structural::JAVA_STRUCTURAL_SPEC;
    use std::env;

    fn call_binding_report(
        file: &ProjectFile,
        shape: &CallShapeReport,
        target: CallBindingTarget,
    ) -> CallBindingReport {
        let language = crate::analyzer::common::language_for_file(file);
        let _rules =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[language]);
        let analyzer = crate::analyzer::workspace::EmptyAnalyzer::new(std::sync::Arc::new(
            crate::TestProject::new(std::env::temp_dir(), language),
        ));
        super::call_binding_report(&analyzer, file, shape, target, None)
    }

    fn file(name: &str) -> ProjectFile {
        ProjectFile::new(env::temp_dir().join("bifrost-call-binding"), name)
    }

    fn java_facts(source: &str) -> FileFacts {
        let grammar = tree_sitter_java::LANGUAGE.into();
        extract_file_facts(&JAVA_STRUCTURAL_SPEC, &grammar, source).expect("Java structural facts")
    }

    fn shape_for(source: &str, facts: &FileFacts, call_text: &str) -> CallShapeReport {
        let call_id = crate::analyzer::usages::test_support::call_node_id(source, facts, call_text);
        call_shape_for_call(facts, &file("Main.java"), call_id, None).expect("call shape")
    }

    fn unit(name: &str) -> CodeUnit {
        CodeUnit::new(file("Main.java"), CodeUnitType::Function, "app", name)
    }

    fn zero_range() -> Range {
        Range {
            start_byte: 0,
            end_byte: 0,
            start_line: 0,
            end_line: 0,
        }
    }

    fn slot(name: &str) -> FormalParameterSlot {
        FormalParameterSlot {
            names: vec![name.to_owned()],
            declaration_range: zero_range(),
            receiver: false,
            variadic: None,
            passing_mode: Default::default(),
            default_range: None,
        }
    }

    fn layout(names: &[&str]) -> FormalParameterLayout {
        FormalParameterLayout {
            slots: names.iter().map(|name| slot(name)).collect(),
            python_binding: None,
        }
    }

    #[test]
    fn formal_slots_enforce_positional_only_and_named_only_modes() {
        let mut modes = layout(&["args", "shell"]);
        modes.slots[0].passing_mode = FormalParameterPassingMode::PositionalOnly;
        modes.slots[1].passing_mode = FormalParameterPassingMode::NamedOnly;
        let slots = OrdinaryFormalSlots::of(&modes, false);

        assert_eq!(
            slots.slot_for(None, Some(0), false).map(|slot| slot.0),
            Some(0)
        );
        assert_eq!(slots.slot_for(None, Some(1), false), None);
        assert_eq!(slots.slot_for(Some("args"), None, false), None);
        assert_eq!(
            slots
                .slot_for(Some("shell"), None, false)
                .map(|slot| slot.0),
            Some(1)
        );
    }

    #[test]
    fn shared_call_matcher_binds_defaulted_formals_and_rejects_unknown_shapes() {
        let mut formals = layout(&["text", "parser", "handler"]);
        formals.slots[1].default_range = Some(zero_range());
        formals.slots[2].passing_mode =
            crate::analyzer::lexical_definitions::FormalParameterPassingMode::NamedOnly;
        let actuals = [
            SemanticCallArgument::direct(
                crate::analyzer::semantic::ValueId::new(0),
                ArgumentDomain::Positional,
            ),
            SemanticCallArgument::keyword(crate::analyzer::semantic::ValueId::new(1), "handler"),
        ];
        assert_eq!(
            bind_semantic_call_arguments(&actuals, &formals).as_deref(),
            Some([0, 2].as_slice())
        );
        assert!(
            bind_semantic_call_arguments(&actuals[..1], &formals).is_none(),
            "the required named-only formal cannot be omitted"
        );

        let unknown_keyword = [
            actuals[0].clone(),
            actuals[1].clone(),
            SemanticCallArgument::keyword(crate::analyzer::semantic::ValueId::new(2), "mystery"),
        ];
        assert!(bind_semantic_call_arguments(&unknown_keyword, &formals).is_none());

        let spread = [
            actuals[0].clone(),
            SemanticCallArgument {
                value: crate::analyzer::semantic::ValueId::new(3),
                expansion: CallArgumentExpansion::Spread(ArgumentDomain::Positional),
                keyword: None,
            },
            actuals[1].clone(),
        ];
        assert!(bind_semantic_call_arguments(&spread, &formals).is_none());
    }

    #[test]
    fn semantic_call_binding_repeats_direct_actuals_at_positional_rest_formal() {
        let mut formals = layout(&["value", "rest", "flag"]);
        formals.slots[1].variadic = Some(FormalVariadicKind::Positional);
        formals.slots[1].passing_mode = FormalParameterPassingMode::PositionalOnly;
        formals.slots[2].passing_mode = FormalParameterPassingMode::NamedOnly;
        formals.slots[2].default_range = Some(zero_range());
        let actuals = [
            SemanticCallArgument::direct(
                crate::analyzer::semantic::ValueId::new(0),
                ArgumentDomain::Positional,
            ),
            SemanticCallArgument::direct(
                crate::analyzer::semantic::ValueId::new(1),
                ArgumentDomain::Positional,
            ),
            SemanticCallArgument::direct(
                crate::analyzer::semantic::ValueId::new(2),
                ArgumentDomain::Positional,
            ),
            SemanticCallArgument::keyword(crate::analyzer::semantic::ValueId::new(3), "flag"),
        ];

        assert_eq!(
            bind_semantic_call_arguments(&actuals, &formals).as_deref(),
            Some([0, 1, 1, 2].as_slice())
        );
        assert_eq!(
            bind_semantic_call_arguments(&actuals[..1], &formals).as_deref(),
            Some([0].as_slice()),
            "an unpassed rest formal denotes its empty collection"
        );
    }

    #[test]
    fn semantic_call_binding_routes_unmatched_keywords_to_keyword_rest_only() {
        let mut formals = layout(&["value", "options"]);
        formals.slots[1].variadic = Some(FormalVariadicKind::Keyword);
        formals.slots[1].passing_mode = FormalParameterPassingMode::NamedOnly;
        let actuals = [
            SemanticCallArgument::direct(
                crate::analyzer::semantic::ValueId::new(0),
                ArgumentDomain::Positional,
            ),
            SemanticCallArgument::keyword(crate::analyzer::semantic::ValueId::new(1), "color"),
            SemanticCallArgument::keyword(crate::analyzer::semantic::ValueId::new(2), "size"),
        ];
        assert_eq!(
            bind_semantic_call_arguments(&actuals, &formals).as_deref(),
            Some([0, 1, 1].as_slice())
        );

        let no_keyword_rest = layout(&["value"]);
        assert!(bind_semantic_call_arguments(&actuals[1..], &no_keyword_rest).is_none());
    }

    #[test]
    fn semantic_call_binding_keeps_call_site_spreads_incomplete() {
        let mut formals = layout(&["rest"]);
        formals.slots[0].variadic = Some(FormalVariadicKind::Both);
        let positional_spread = [SemanticCallArgument {
            value: crate::analyzer::semantic::ValueId::new(0),
            expansion: CallArgumentExpansion::Spread(ArgumentDomain::Positional),
            keyword: None,
        }];
        let keyword_spread = [SemanticCallArgument {
            value: crate::analyzer::semantic::ValueId::new(1),
            expansion: CallArgumentExpansion::Spread(ArgumentDomain::Keyword),
            keyword: None,
        }];
        assert!(bind_semantic_call_arguments(&positional_spread, &formals).is_none());
        assert!(bind_semantic_call_arguments(&keyword_spread, &formals).is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18813: a spread makes a later structural positional binding uncertain"
    )]
    fn python_spread_prefix_does_not_bind_later_positional() {
        let source = "def sink(first, second): pass\nsink(*xs, value)";
        let grammar = tree_sitter_python::LANGUAGE.into();
        let facts = extract_file_facts(
            &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC,
            &grammar,
            source,
        )
        .expect("Python structural facts");
        let file = file("main.py");
        let call_id =
            crate::analyzer::usages::test_support::call_node_id(source, &facts, "sink(*xs, value)");
        let shape = call_shape_for_call(&facts, &file, call_id, None).expect("call shape");
        let report = call_binding_report(
            &file,
            &shape,
            CallBindingTarget::Resolved {
                unit: unit("sink"),
                layout: layout(&["first", "second"]),
                receiver: CallReceiverBinding::Absent,
            },
        );
        assert_eq!(report.rows.len(), 2);
        assert_eq!(report.rows[1].mapping, CallBindingMapping::Incomplete);
        assert_eq!(report.rows[1].formal_index, None);

        let mut rest_layout = layout(&["args"]);
        rest_layout.slots[0].variadic = Some(FormalVariadicKind::Positional);
        let rest_source = "def sink(*args): pass\nsink(*xs, value)";
        let rest_facts = extract_file_facts(
            &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC,
            &grammar,
            rest_source,
        )
        .expect("Python structural facts");
        let rest_call = crate::analyzer::usages::test_support::call_node_id(
            rest_source,
            &rest_facts,
            "sink(*xs, value)",
        );
        let rest_shape =
            call_shape_for_call(&rest_facts, &file, rest_call, None).expect("call shape");
        let rest_report = call_binding_report(
            &file,
            &rest_shape,
            CallBindingTarget::Resolved {
                unit: unit("sink"),
                layout: rest_layout,
                receiver: CallReceiverBinding::Absent,
            },
        );
        assert_eq!(rest_report.rows[1].mapping, CallBindingMapping::Exact);
        assert_eq!(rest_report.rows[1].formal_index, Some(0));
        assert_eq!(
            rest_report.rows[1].binding_kind,
            Some(CallBindingKind::Variadic)
        );
    }

    /// An incomplete selected-native target still supplies candidate formal
    /// positions, but its open candidate frontier keeps site coverage
    /// incomplete.
    #[test]
    fn incomplete_selected_target_keeps_candidate_bindings_without_closing_coverage() {
        let source =
            "class App { static void target(int value) {} static void run() { target(1); } }";
        let facts = java_facts(source);
        let shape = shape_for(source, &facts, "target(1)");
        let report = call_binding_report(
            &file("Main.java"),
            &shape,
            CallBindingTarget::ResolvedIncomplete {
                unit: unit("App.target"),
                layout: layout(&["value"]),
                receiver: CallReceiverBinding::Absent,
            },
        );

        assert_eq!(report.coverage, CallBindingCoverage::Incomplete);
        assert_eq!(report.actual_count, 1);
        assert_eq!(report.bound_count, 1);
        assert_eq!(report.rows.len(), 1);
        assert_eq!(report.rows[0].formal_index, Some(0));
        assert_eq!(report.rows[0].formal_name.as_deref(), Some("value"));
        assert_eq!(report.rows[0].mapping, CallBindingMapping::Exact);
    }

    /// An actual the callable's parameter list cannot accept is reported as an
    /// unbound row, and the site's partition stops being exhaustive.
    #[test]
    fn an_actual_beyond_the_declared_arity_is_reported_unbound() {
        let source =
            "class App { static void target(int a) {} static void run() { target(1, 2); } }";
        let facts = java_facts(source);
        let shape = shape_for(source, &facts, "target(1, 2)");
        let report = call_binding_report(
            &file("Main.java"),
            &shape,
            CallBindingTarget::Resolved {
                unit: unit("App.target"),
                layout: layout(&["a"]),
                receiver: CallReceiverBinding::Absent,
            },
        );

        assert_eq!(report.coverage, CallBindingCoverage::Partial);
        assert_eq!(report.bound_count, 1);
        assert_eq!(report.rows.len(), 2);
        assert_eq!(report.rows[1].mapping, CallBindingMapping::Incomplete);
        assert_eq!(
            report.rows[1].reason,
            Some(CallBindingReason::NoMatchingFormal)
        );
        assert_eq!(report.rows[1].formal_index, None);
    }

    /// A call that passes nothing still emits one row, so "binds no argument"
    /// stays distinguishable from "was never analyzed".
    #[test]
    fn a_zero_argument_call_emits_one_exhaustive_terminal_row() {
        let source = "class App { static void target() {} static void run() { target(); } }";
        let facts = java_facts(source);
        let shape = shape_for(source, &facts, "target()");
        let report = call_binding_report(
            &file("Main.java"),
            &shape,
            CallBindingTarget::Resolved {
                unit: unit("App.target"),
                layout: layout(&[]),
                receiver: CallReceiverBinding::Absent,
            },
        );

        assert_eq!(report.rows.len(), 1);
        assert!(report.rows[0].terminal);
        assert_eq!(report.rows[0].mapping, CallBindingMapping::Exact);
        assert_eq!(report.rows[0].reason, None);
        assert_eq!(report.coverage, CallBindingCoverage::Exhaustive);
    }

    /// An unresolvable callee still emits its mandatory row, and the row says
    /// why rather than vanishing.
    #[test]
    fn an_unresolved_callee_emits_a_terminal_incomplete_row() {
        let source = "class App { static void target(int a) {} static void run() { target(1); } }";
        let facts = java_facts(source);
        let shape = shape_for(source, &facts, "target(1)");
        let report = call_binding_report(&file("Main.java"), &shape, CallBindingTarget::Unresolved);

        assert_eq!(report.rows.len(), 1);
        assert!(report.rows[0].terminal);
        assert_eq!(report.rows[0].mapping, CallBindingMapping::Incomplete);
        assert_eq!(
            report.rows[0].reason,
            Some(CallBindingReason::CalleeUnresolved)
        );
        assert_eq!(report.coverage, CallBindingCoverage::Unknown);
        assert_eq!(report.actual_count, 1);
        assert_eq!(report.bound_count, 0);
    }

    #[test]
    fn an_external_callee_without_recorded_formals_uses_the_existing_reason() {
        let source = "class App { static void run() { target(1); } }";
        let facts = java_facts(source);
        let shape = shape_for(source, &facts, "target(1)");
        let report = call_binding_report(
            &file("Main.java"),
            &shape,
            CallBindingTarget::FormalsUnrecordedExternal,
        );

        assert!(report.target.is_none());
        assert_eq!(report.rows.len(), 1);
        assert_eq!(report.rows[0].mapping, CallBindingMapping::Incomplete);
        assert_eq!(
            report.rows[0].reason,
            Some(CallBindingReason::FormalsUnrecorded)
        );
        assert_eq!(report.coverage, CallBindingCoverage::Unknown);
    }

    /// A receiver row is a fact about the call that no written actual accounts
    /// for, so it is outside the partition: the site's `coverage`,
    /// `actual_count` and `bound_count` are the same with it as without it.
    #[test]
    fn a_receiver_row_stays_outside_the_actual_partition() {
        let source = "class App { static void target(int a) {} static void run() { target(1); } }";
        let facts = java_facts(source);
        let shape = shape_for(source, &facts, "target(1)");
        let with_receiver = call_binding_report(
            &file("Main.java"),
            &shape,
            CallBindingTarget::Resolved {
                unit: unit("App.target"),
                layout: layout(&["a"]),
                receiver: CallReceiverBinding::Actual {
                    range: shape.outcome.range,
                    declared_first_ordinary: false,
                },
            },
        );

        assert_eq!(with_receiver.rows.len(), 2);
        assert_eq!(
            with_receiver.rows[0].binding_kind,
            Some(CallBindingKind::Receiver)
        );
        assert_eq!(with_receiver.rows[0].formal_index, None);
        assert!(with_receiver.rows[0].argument_id.is_none());
        assert_eq!(with_receiver.coverage, CallBindingCoverage::Exhaustive);
        assert_eq!(with_receiver.actual_count, 1);
        assert_eq!(with_receiver.bound_count, 1);
    }

    /// A language that writes its receiver as the first declared formal has
    /// that slot dropped from the ordinary list, so the written actual binds
    /// ordinal 0 and the receiver row names the declared slot by name only.
    #[test]
    fn a_receiver_that_consumes_the_first_formal_re_bases_the_ordinals() {
        let source =
            "class App { static void target(int a, int b) {} static void run() { target(1); } }";
        let facts = java_facts(source);
        let shape = shape_for(source, &facts, "target(1)");
        let report = call_binding_report(
            &file("Main.java"),
            &shape,
            CallBindingTarget::Resolved {
                unit: unit("App.target"),
                layout: layout(&["self", "b"]),
                receiver: CallReceiverBinding::Actual {
                    range: shape.outcome.range,
                    declared_first_ordinary: true,
                },
            },
        );

        assert_eq!(
            report
                .rows
                .iter()
                .map(|row| (row.binding_kind, row.formal_index, row.formal_name.clone()))
                .collect::<Vec<_>>(),
            [
                (
                    Some(CallBindingKind::Receiver),
                    None,
                    Some("self".to_owned())
                ),
                (
                    Some(CallBindingKind::Positional),
                    Some(0),
                    Some("b".to_owned())
                ),
            ]
        );
    }

    /// A formal no actual bound and whose declaration carries a default is
    /// reported bound by that default, located at the default expression.
    #[test]
    fn an_unpassed_formal_with_a_default_is_reported_defaulted() {
        let source =
            "class App { static void target(int a, int b) {} static void run() { target(1); } }";
        let facts = java_facts(source);
        let shape = shape_for(source, &facts, "target(1)");
        let default_range = Range {
            start_byte: 7,
            end_byte: 9,
            start_line: 1,
            end_line: 1,
        };
        let mut slots = layout(&["a", "b"]);
        slots.slots[1].default_range = Some(default_range);
        let report = call_binding_report(
            &file("Main.java"),
            &shape,
            CallBindingTarget::Resolved {
                unit: unit("App.target"),
                layout: slots,
                receiver: CallReceiverBinding::Absent,
            },
        );

        assert_eq!(report.rows.len(), 2);
        assert_eq!(
            report.rows[1].binding_kind,
            Some(CallBindingKind::Defaulted)
        );
        assert_eq!(report.rows[1].formal_index, Some(1));
        assert_eq!(report.rows[1].mapping, CallBindingMapping::Exact);
        assert_eq!(report.rows[1].range, default_range);
        assert!(report.rows[1].argument_id.is_none());
        // The defaulted formal is not an actual, so it changes no count.
        assert_eq!(report.actual_count, 1);
        assert_eq!(report.bound_count, 1);
        assert_eq!(report.coverage, CallBindingCoverage::Exhaustive);
    }

    /// A complete external/model layout uses the same matcher as a source
    /// declaration but deliberately has no source target to render. Optional
    /// and variadic formals remain ordinary binding facts, not model-specific
    /// approximations.
    #[test]
    fn an_external_layout_binds_defaults_and_variadics_without_a_source_target() {
        let source = "class App { static void run() { target(1); target(1, 2, 3); } }";
        let facts = java_facts(source);
        let first_shape = shape_for(source, &facts, "target(1)");
        let mut default_layout = layout(&["a", "b", "rest"]);
        default_layout.slots[1].default_range = Some(first_shape.outcome.range);
        default_layout.slots[2].variadic = Some(FormalVariadicKind::Positional);
        let defaulted = call_binding_report(
            &file("Main.java"),
            &first_shape,
            CallBindingTarget::ResolvedExternal {
                layout: default_layout,
                receiver: CallReceiverBinding::Absent,
            },
        );

        assert!(defaulted.target.is_none());
        assert_eq!(defaulted.coverage, CallBindingCoverage::Exhaustive);
        assert_eq!(defaulted.rows[0].mapping, CallBindingMapping::Exact);
        assert_eq!(
            defaulted.rows[1].binding_kind,
            Some(CallBindingKind::Defaulted)
        );
        assert_eq!(defaulted.rows[1].formal_name.as_deref(), Some("b"));

        let variadic_shape = shape_for(source, &facts, "target(1, 2, 3)");
        let mut variadic_layout = layout(&["a", "rest"]);
        variadic_layout.slots[1].variadic = Some(FormalVariadicKind::Positional);
        let variadic = call_binding_report(
            &file("Main.java"),
            &variadic_shape,
            CallBindingTarget::ResolvedExternal {
                layout: variadic_layout,
                receiver: CallReceiverBinding::Absent,
            },
        );

        assert!(variadic.target.is_none());
        assert_eq!(variadic.coverage, CallBindingCoverage::Exhaustive);
        assert!(variadic.rows.iter().any(|row| {
            row.binding_kind == Some(CallBindingKind::Variadic)
                && row.mapping == CallBindingMapping::Exact
        }));
    }

    /// Row identities are a function of the site and the argument row, never
    /// of derivation order, and no two rows of one site collide.
    #[test]
    fn row_identities_are_stable_and_distinct() {
        let source =
            "class App { static void target(int a, int b) {} static void run() { target(1, 2); } }";
        let facts = java_facts(source);
        let shape = shape_for(source, &facts, "target(1, 2)");
        let mut defaults = layout(&["a", "b", "c"]);
        defaults.slots[2].default_range = Some(Range {
            start_byte: 7,
            end_byte: 9,
            start_line: 1,
            end_line: 1,
        });
        let with_every_row_kind = call_binding_report(
            &file("Main.java"),
            &shape,
            CallBindingTarget::Resolved {
                unit: unit("App.target"),
                layout: defaults,
                receiver: CallReceiverBinding::Actual {
                    range: shape.outcome.range,
                    declared_first_ordinary: false,
                },
            },
        );
        let mixed = with_every_row_kind
            .rows
            .iter()
            .map(|row| row.id.clone())
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(with_every_row_kind.rows.len(), 4);
        assert_eq!(mixed.len(), 4, "receiver, actual and defaulted ids differ");

        let build = || {
            call_binding_report(
                &file("Main.java"),
                &shape,
                CallBindingTarget::Resolved {
                    unit: unit("App.target"),
                    layout: layout(&["a", "b"]),
                    receiver: CallReceiverBinding::Absent,
                },
            )
        };
        assert_eq!(build(), build());
        let report = build();
        let ids = report
            .rows
            .iter()
            .map(|row| row.id.clone())
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(ids.len(), report.rows.len());
    }
}
