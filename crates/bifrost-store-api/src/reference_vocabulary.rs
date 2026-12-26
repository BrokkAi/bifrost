use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
use brokk_bifrost_core::analyzer::structural::edges::EdgeAxis;
use brokk_bifrost_core::analyzer::structural::edges::EdgeProvenance;
use brokk_bifrost_core::analyzer::structural::edges::OwnerRelation;
use brokk_bifrost_core::analyzer::structural::edges::SiteClass;

use brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole;

use brokk_bifrost_core::analyzer::CodeUnit;
use brokk_bifrost_core::analyzer::DeclarationId;
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::Range;
use brokk_bifrost_core::analyzer::usages::model::ReferenceFacets;
use brokk_bifrost_core::analyzer::usages::model::UsageHitKind;
use brokk_bifrost_core::analyzer::usages::model::UsageHitSurface;
use brokk_bifrost_core::analyzer::usages::model::UsageProof;

/// The site end of an edge: where in the workspace the reference is spelled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeSite {
    pub file: ProjectFile,
    pub range: Range,
    /// The content-scoped AST identity of the site token, present exactly when
    /// the producer can address the token as a facts-arena node. Occurrence-row
    /// forward edges carry it directly; native fact and inverse rows may still
    /// be addressed exactly by file plus byte range while their AST join is
    /// unavailable.
    /// Never fabricated: `None` means the site is addressed by `file` plus
    /// byte range over the same content, which is exact, not heuristic.
    pub ast_id: Option<String>,
    /// The declaration lexically enclosing the site, when known.
    pub enclosing: Option<CodeUnit>,
    /// The producing resolution site kind, when the producer recorded it.
    /// `Some(ConventionReference)` marks a site whose range spells some
    /// other token, not the target's name: it carries no editable name
    /// range, exact rename refuses it, and usage hits built from the edge
    /// are implied-by-syntax. `None` means the producer recorded no kind
    /// (ordinary spelled rows).
    pub site_kind: Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind>,
}

/// Why one callable receiver cannot yet be assigned to an edge channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactReferenceReceiverGap {
    MissingOrigin,
    UnresolvedReceiver,
    AmbiguousReceiver,
}

/// The precise cause of withholding one reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithheldReferenceReason {
    IncompleteBinding,
    /// The selected target has no single graph declaration.
    UnprojectedTarget,
    /// The selected target is not proven eligible for this convention.
    ConventionEligibilityUnproven,
    /// The binding is closed, but its callable receiver is undecided, so
    /// another receiver member may still be reached.
    UndecidedCallableReceiver,
    ReceiverAdmission(FactReferenceReceiverGap),
    /// The reference owner is known, but its relation to the target (for
    /// example through an unavailable type hierarchy) is not.
    UnclassifiedOwnerRelation,
    MissingSiteMetadata,
    UnknownReferenceOwner,
    OutOfGraphReferenceOwner,
    LegacyUnprovenSite,
}

impl WithheldReferenceReason {
    pub fn edge_reason(self) -> EdgeIncompleteReason {
        match self {
            Self::IncompleteBinding
            | Self::UnprojectedTarget
            | Self::ConventionEligibilityUnproven
            | Self::UndecidedCallableReceiver
            | Self::LegacyUnprovenSite => EdgeIncompleteReason::ForwardResolutionIncomplete,
            Self::ReceiverAdmission(_) | Self::UnclassifiedOwnerRelation => {
                EdgeIncompleteReason::ForwardAdmissionIncomplete
            }
            Self::MissingSiteMetadata => EdgeIncompleteReason::ForwardMetadataIncomplete,
            Self::UnknownReferenceOwner | Self::OutOfGraphReferenceOwner => {
                EdgeIncompleteReason::AxisUnsupported(EdgeAxis::OwnerClassification)
            }
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::IncompleteBinding => "The reference binding is incomplete.",
            Self::UnprojectedTarget => "The reference target has no single graph declaration.",
            Self::ConventionEligibilityUnproven => {
                "The convention reference target eligibility is not proven."
            }
            Self::UndecidedCallableReceiver => "The callable receiver is undecided.",
            Self::UnclassifiedOwnerRelation => {
                "The relation between the reference owner and the target is unknown."
            }
            Self::ReceiverAdmission(FactReferenceReceiverGap::MissingOrigin) => {
                "The receiver origin is missing."
            }
            Self::ReceiverAdmission(FactReferenceReceiverGap::UnresolvedReceiver) => {
                "The receiver is unresolved."
            }
            Self::ReceiverAdmission(FactReferenceReceiverGap::AmbiguousReceiver) => {
                "The receiver is ambiguous."
            }
            Self::MissingSiteMetadata => "The reference site metadata is missing.",
            Self::UnknownReferenceOwner => "The reference owner is unknown.",
            Self::OutOfGraphReferenceOwner => "The reference owner is outside the graph.",
            Self::LegacyUnprovenSite => "The legacy resolver could not prove the reference target.",
        }
    }
}

/// A possible inbound reference whose edge was withheld by projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithheldReference {
    pub site: EdgeSite,
    pub callee: WithheldCallee,
    pub reason: WithheldReferenceReason,
    /// Whether the projector positively resolved the reference owner to
    /// exactly the declaration in `site.enclosing`: `true` only when the
    /// owner named that graph declaration. Root-owned rows are `false`
    /// because their enclosing value is containment-derived, as are
    /// inferred and unresolved owners. Consumers that attribute a call
    /// to the enclosing caller must require this; the `reason` alone
    /// does not say whether the owner evidence is positive.
    pub owner_resolved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WithheldCallee {
    /// The target set is open; any declaration with this terminal name may be reached.
    Named(String),
    /// The target is known, but admission or missing metadata withheld its edge.
    Declaration(CodeUnit),
}

/// One canonical reference edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceEdgeRow {
    /// Per-reference dispatch openness from the selected forward answer.
    /// Unset is unknown, never permission to expand dispatch.
    pub dispatch_extensibility: Option<brokk_bifrost_core::analyzer::model::DispatchExtensibility>,
    pub site: EdgeSite,
    pub target: CodeUnit,
    /// Typed source-level classification. Unproven facets remain undecided.
    pub reference_kind: ReferenceFacets,
    pub proof: UsageProof,
    /// This exact target is one member of a closed ambiguous binding.
    /// Ranking graphs may retain it as a candidate edge while preserving the
    /// row's `Unproven` proof and the graph's incomplete inbound evidence.
    pub ambiguous_candidate: bool,
    pub usage_kind: UsageHitKind,
    pub site_class: SiteClass,
    /// How the site's enclosing declaration relates to the target, computed
    /// once by [`classify_owner_relation`] for both producers. `Unknown` when
    /// the classifier cannot relate the owners; never silently `External`.
    pub owner_relation: OwnerRelation,
    pub provenance: EdgeProvenance,
    /// The workspace generation both endpoints were read from. A comparison
    /// across two generations is refused, not fudged.
    pub generation: u64,
}

impl ReferenceEdgeRow {
    pub fn target_id(&self) -> DeclarationId {
        self.target.declaration_id()
    }

    /// The exact target declaration carries its source language in the
    /// declaration identity and source path. JVM edges may cross Java, Kotlin
    /// and Scala while retaining that target language.
    pub fn target_language(&self) -> Language {
        self.target.source().declaration_language()
    }

    pub fn source_id(&self) -> Option<DeclarationId> {
        self.site.enclosing.as_ref().map(CodeUnit::declaration_id)
    }

    /// Whether this edge belongs to the given usage surface. Definition sites
    /// and import bindings are editor-visible but not external usages, exactly
    /// as on the usage-hit surface this delegates to.
    pub fn included_in(&self, surface: UsageHitSurface) -> bool {
        self.usage_kind.included_in(surface)
    }

    /// Whether this source range overlaps any declaration span belonging to
    /// the target graph node in the same file.
    ///
    /// This predicate is intentionally independent of usage surface. A
    /// consumer may need the incumbent definition-overlap exclusion for a
    /// retained editor-only row such as an unproven self-receiver without
    /// reclassifying that row as an external usage.
    pub fn overlaps_target_definition_spans(
        &self,
        target_definition_spans: &[(ProjectFile, Range)],
    ) -> bool {
        target_definition_spans.iter().any(|(file, target)| {
            file == &self.site.file
                && target.start_byte < self.site.range.end_byte
                && self.site.range.start_byte < target.end_byte
        })
    }

    /// Retain references inside the target's declaration for navigation, while
    /// excluding them from external usage counts and budgets. Declaration
    /// spans, rather than the innermost owner, also cover nested field types.
    #[doc(hidden)]
    pub fn classify_target_self_reference(
        &mut self,
        target_definition_spans: &[(ProjectFile, Range)],
    ) {
        if self.overlaps_target_definition_spans(target_definition_spans) {
            self.usage_kind = UsageHitKind::SelfReceiver;
        }
    }

    /// Whether this row can enter the external workspace usage graph before
    /// graph-node membership is applied.
    ///
    /// The canonical row inventory deliberately retains self type/path
    /// references for editor and query consumers. The workspace graph has the
    /// narrower incumbent contract: it excludes every reference whose source
    /// range overlaps any declaration belonging to the target graph node in
    /// that file. `target_definition_spans` must contain file-tagged ranges from
    /// the same generation as this row, including every declaration grouped
    /// into a C++ or C# graph node. Graph-node membership and grouped self-edge
    /// exclusion remain the consumer's separate responsibility.
    pub fn included_in_external_usage_graph(
        &self,
        target_definition_spans: &[(ProjectFile, Range)],
    ) -> bool {
        if !self.included_in(UsageHitSurface::ExternalUsages) {
            return false;
        }
        if self.site.enclosing.is_none() {
            return false;
        }
        !self.overlaps_target_definition_spans(target_definition_spans)
    }
}

/// One gap site that keeps a reference inventory open.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpenInventorySite {
    /// The label of the typed gap kind that lowering recorded for the site.
    pub reason_kind: String,
    /// The workspace-relative path of the file that holds the site.
    pub file: String,
    /// The 1-based line of the site.
    pub line: u32,
    /// The path of the macro invocation at the site, when it is one.
    pub macro_name: Option<String>,
}

impl std::fmt::Display for OpenInventorySite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} at {}:{}", self.reason_kind, self.file, self.line)?;
        if let Some(name) = &self.macro_name {
            write!(f, " in macro {name}!")?;
        }
        Ok(())
    }
}

/// A Rust `#[cfg(...)]` site that is inactive under the selected configuration.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InactiveCfgSite {
    pub file: String,
    pub line: Option<u32>,
    pub cfg_predicate: String,
}

impl std::fmt::Display for InactiveCfgSite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(line) => write!(
                f,
                "#[cfg({})] at {}:{}",
                self.cfg_predicate, self.file, line
            ),
            None => write!(f, "#[cfg({})] at {}", self.cfg_predicate, self.file),
        }
    }
}

/// Why an edge derivation's rows are less than the whole truth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeIncompleteReason {
    /// The adapter declares the axis unsupported, so absence of rows for it
    /// says nothing.
    AxisUnsupported(EdgeAxis),
    /// No structural provider is registered for the language in question.
    NoStructuralAdapter,
    /// The usage listing was cut short (too many call sites, or a scan
    /// budget), so absent inverse edges are unknown, not absent.
    UsageListingTruncated,
    /// The usage analysis reported a typed failure for the seed declaration.
    UsageAnalysisFailed { reason_kind: String, reason: String },
    /// The usage query was cancelled before completing.
    Cancelled,
    /// A selected inverse query reached its soft time budget after confirming
    /// only part of the requested candidate-blob inventory.
    TimeBudgetExceeded,
    /// A selected inverse query's receiver-analysis budget ran out while it
    /// confirmed a candidate file's sites, so the sites it had not reached are
    /// unattempted. The sites it had finished are still reported.
    ReceiverBudgetExhausted,
    /// The file's occurrence rows do not cover these reference-producing
    /// roles, so forward edges at sites of those roles may be missing. Roles
    /// the file does cover are unaffected: a consumer narrowed to one role
    /// checks [`EdgeDerivationResult::covers_forward_role`] rather than this
    /// blanket reason.
    OccurrenceRowsIncomplete {
        uncovered_roles: Vec<OccurrenceRole>,
    },
    /// The native selected source could not prove that it enumerated every
    /// reference occurrence in the requested snapshot.
    ReferenceEnumerationIncomplete,
    /// A reference has an open binding or a legacy site has an unproven
    /// target, so omitted target edges may still exist.
    ForwardResolutionIncomplete,
    /// One native reference retained an open receiver/admission boundary, so
    /// its known channels remain available but another graph channel may
    /// still exist.
    ForwardAdmissionIncomplete,
    /// Exact source occurrence or declaration correspondence was unavailable
    /// for at least one native reference edge.
    ForwardMetadataIncomplete,
    /// A selected native inverse index could not prove that it enumerated
    /// every reference occurrence in its generation-bound workspace.
    InverseIndexReferenceEnumerationIncomplete,
    /// A selected native inverse index retained an open binding, so a target's
    /// indexed incoming rows may omit additional references.
    InverseIndexResolutionIncomplete,
    /// A Rust reverse candidate is outside every selected compiling crate.
    RustUnownedReverseCaller,
    /// One persisted gap site kept a selected inverse index's reference
    /// inventory open. It accompanies `InverseIndexResolutionIncomplete` and
    /// names the typed gap reason, the site's file and line, and the macro
    /// invocation when the site is one, so a consumer can say what stays open.
    InverseIndexOpenSite(OpenInventorySite),
    /// A selected inverse edge has an otherwise complete binding that depends
    /// on outstanding query obligations, so its proof remains conditional.
    InverseIndexQueryObligationsOutstanding,
    /// A selected native inverse index retained an open receiver/admission
    /// boundary, so a target's indexed incoming rows may omit another channel.
    InverseIndexAdmissionIncomplete,
    /// A selected native inverse index lacked required source or declaration
    /// correspondence for at least one reference edge.
    InverseIndexMetadataIncomplete,
    /// The requested declaration is not in the selected inverse index's exact
    /// covered target universe, so an empty bucket cannot prove absence.
    InverseIndexTargetUncovered,
    /// The language's registered selected inverse provider built no index for
    /// this generation, so no declaration in that language has a selected
    /// inverse answer. `reason_kind` names which refusal the provider gave and
    /// `reason` carries its exact detail.
    SelectedInverseIndexUnavailable { reason_kind: String, reason: String },
    /// The target declaration is inactive under the selected Rust `#[cfg(...)]`
    /// configuration, so callers under that configuration were not enumerated.
    InactiveCfgTarget(InactiveCfgSite),
}

impl EdgeIncompleteReason {
    /// Stable snake_case name of the reason, without its data.
    pub fn label(&self) -> &'static str {
        match self {
            Self::AxisUnsupported(_) => "axis_unsupported",
            Self::NoStructuralAdapter => "no_structural_adapter",
            Self::UsageListingTruncated => "usage_listing_truncated",
            Self::UsageAnalysisFailed { .. } => "usage_analysis_failed",
            Self::Cancelled => "cancelled",
            Self::TimeBudgetExceeded => "time_budget",
            Self::ReceiverBudgetExhausted => "receiver_budget",
            Self::OccurrenceRowsIncomplete { .. } => "occurrence_rows_incomplete",
            Self::ReferenceEnumerationIncomplete => "reference_enumeration_incomplete",
            Self::ForwardResolutionIncomplete => "forward_resolution_incomplete",
            Self::ForwardAdmissionIncomplete => "forward_admission_incomplete",
            Self::ForwardMetadataIncomplete => "forward_metadata_incomplete",
            Self::InverseIndexReferenceEnumerationIncomplete => {
                "inverse_index_reference_enumeration_incomplete"
            }
            Self::RustUnownedReverseCaller => "rust_unowned_reverse_caller",
            Self::InverseIndexResolutionIncomplete => "inverse_index_resolution_incomplete",
            Self::InverseIndexOpenSite(_) => "inverse_index_open_site",
            Self::InverseIndexQueryObligationsOutstanding => {
                "inverse_index_query_obligations_outstanding"
            }
            Self::InverseIndexAdmissionIncomplete => "inverse_index_admission_incomplete",
            Self::InverseIndexMetadataIncomplete => "inverse_index_metadata_incomplete",
            Self::InverseIndexTargetUncovered => "inverse_index_target_uncovered",
            Self::SelectedInverseIndexUnavailable { .. } => "selected_inverse_index_unavailable",
            Self::InactiveCfgTarget(_) => "inactive_cfg_target",
        }
    }

    /// Why a rerun could change this reason, or `None` when the reason is a
    /// deterministic property of the content (an unsupported axis, an inactive
    /// cfg target, a candidate no selected crate compiles). Every other reason
    /// is operational, so an unaudited reason fails closed.
    pub fn execution_cause(&self) -> Option<DerivationExecutionCause> {
        match self {
            Self::AxisUnsupported(_)
            | Self::RustUnownedReverseCaller
            | Self::InactiveCfgTarget(_) => None,
            Self::Cancelled => Some(DerivationExecutionCause::Cancelled),
            Self::UsageListingTruncated
            | Self::TimeBudgetExceeded
            | Self::ReceiverBudgetExhausted => Some(DerivationExecutionCause::Budget),
            Self::NoStructuralAdapter
            | Self::UsageAnalysisFailed { .. }
            | Self::OccurrenceRowsIncomplete { .. }
            | Self::ReferenceEnumerationIncomplete
            | Self::ForwardResolutionIncomplete
            | Self::ForwardAdmissionIncomplete
            | Self::ForwardMetadataIncomplete
            | Self::InverseIndexReferenceEnumerationIncomplete
            | Self::InverseIndexResolutionIncomplete
            | Self::InverseIndexOpenSite(_)
            | Self::InverseIndexQueryObligationsOutstanding
            | Self::InverseIndexAdmissionIncomplete
            | Self::InverseIndexMetadataIncomplete
            | Self::InverseIndexTargetUncovered
            | Self::SelectedInverseIndexUnavailable { .. } => {
                Some(DerivationExecutionCause::Provider)
            }
        }
    }
}

/// Which axes this derivation layer answers.
pub const EDGE_PRODUCER_AXES: &[EdgeAxis] = &[
    EdgeAxis::ForwardProjection,
    EdgeAxis::InverseProjection,
    EdgeAxis::KindClassification,
    EdgeAxis::ProofAttribution,
    EdgeAxis::OwnerClassification,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeCompleteness {
    Complete,
    Incomplete { reasons: Vec<EdgeIncompleteReason> },
}

impl EdgeCompleteness {
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }

    /// Whether rows for `axis` can be trusted to be the complete set.
    pub fn covers(&self, axis: EdgeAxis) -> bool {
        if !EDGE_PRODUCER_AXES.contains(&axis) {
            return false;
        }
        match self {
            Self::Complete => true,
            Self::Incomplete { reasons } => !reasons.iter().any(|reason| match reason {
                EdgeIncompleteReason::AxisUnsupported(unsupported) => *unsupported == axis,
                EdgeIncompleteReason::UsageListingTruncated
                | EdgeIncompleteReason::UsageAnalysisFailed { .. } => {
                    axis == EdgeAxis::InverseProjection
                }
                EdgeIncompleteReason::OccurrenceRowsIncomplete { .. } => {
                    axis == EdgeAxis::ForwardProjection
                }
                EdgeIncompleteReason::ReferenceEnumerationIncomplete
                | EdgeIncompleteReason::ForwardResolutionIncomplete
                | EdgeIncompleteReason::ForwardAdmissionIncomplete => {
                    axis == EdgeAxis::ForwardProjection
                }
                EdgeIncompleteReason::ForwardMetadataIncomplete => matches!(
                    axis,
                    EdgeAxis::ForwardProjection
                        | EdgeAxis::KindClassification
                        | EdgeAxis::OwnerClassification
                ),
                EdgeIncompleteReason::InverseIndexReferenceEnumerationIncomplete
                | EdgeIncompleteReason::InverseIndexResolutionIncomplete
                | EdgeIncompleteReason::RustUnownedReverseCaller
                | EdgeIncompleteReason::InverseIndexOpenSite(_)
                | EdgeIncompleteReason::InverseIndexQueryObligationsOutstanding
                | EdgeIncompleteReason::InverseIndexAdmissionIncomplete
                | EdgeIncompleteReason::InverseIndexTargetUncovered
                | EdgeIncompleteReason::TimeBudgetExceeded
                | EdgeIncompleteReason::ReceiverBudgetExhausted
                | EdgeIncompleteReason::SelectedInverseIndexUnavailable { .. }
                | EdgeIncompleteReason::InactiveCfgTarget(_) => axis == EdgeAxis::InverseProjection,
                EdgeIncompleteReason::InverseIndexMetadataIncomplete => matches!(
                    axis,
                    EdgeAxis::InverseProjection
                        | EdgeAxis::KindClassification
                        | EdgeAxis::OwnerClassification
                ),
                EdgeIncompleteReason::NoStructuralAdapter | EdgeIncompleteReason::Cancelled => true,
            }),
        }
    }
}

/// The owner-relation rule, with the inheritance test supplied by the caller:
/// `inherits(hierarchy, site, target)` says whether `target` is among `site`'s
/// ancestors.
/// A same-owner value reference is a member reference only when its target
/// belongs to a declaration rather than directly to a namespace. Sharing a
/// module does not turn a free function or constant into a self receiver.
#[doc(hidden)]
pub fn is_same_owner_member_reference(relation: OwnerRelation, target: &CodeUnit) -> bool {
    relation == OwnerRelation::SameOwner && target.fq().namespace_prefix().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new variant fails to compile here until it is given an index, and the
    /// table below fails until it holds that many rows.
    fn ordinal(reason: &EdgeIncompleteReason) -> usize {
        match reason {
            EdgeIncompleteReason::AxisUnsupported(_) => 0,
            EdgeIncompleteReason::NoStructuralAdapter => 1,
            EdgeIncompleteReason::UsageListingTruncated => 2,
            EdgeIncompleteReason::UsageAnalysisFailed { .. } => 3,
            EdgeIncompleteReason::Cancelled => 4,
            EdgeIncompleteReason::TimeBudgetExceeded => 5,
            EdgeIncompleteReason::ReceiverBudgetExhausted => 6,
            EdgeIncompleteReason::OccurrenceRowsIncomplete { .. } => 7,
            EdgeIncompleteReason::ReferenceEnumerationIncomplete => 8,
            EdgeIncompleteReason::ForwardResolutionIncomplete => 9,
            EdgeIncompleteReason::ForwardAdmissionIncomplete => 10,
            EdgeIncompleteReason::ForwardMetadataIncomplete => 11,
            EdgeIncompleteReason::InverseIndexReferenceEnumerationIncomplete => 12,
            EdgeIncompleteReason::InverseIndexResolutionIncomplete => 13,
            EdgeIncompleteReason::RustUnownedReverseCaller => 14,
            EdgeIncompleteReason::InverseIndexOpenSite(_) => 15,
            EdgeIncompleteReason::InverseIndexQueryObligationsOutstanding => 16,
            EdgeIncompleteReason::InverseIndexAdmissionIncomplete => 17,
            EdgeIncompleteReason::InverseIndexMetadataIncomplete => 18,
            EdgeIncompleteReason::InverseIndexTargetUncovered => 19,
            EdgeIncompleteReason::SelectedInverseIndexUnavailable { .. } => 20,
            EdgeIncompleteReason::InactiveCfgTarget(_) => 21,
        }
    }

    /// Every reason's class, as each reporting surface decided it before
    /// `execution_cause` existed: `None` is content (edges.rs, the references_of
    /// partition); the rest are the generic edge arm's causes.
    #[test]
    fn execution_cause_of_every_edge_reason() {
        use DerivationExecutionCause::{Budget, Cancelled, Provider};
        let open_site = OpenInventorySite {
            reason_kind: "gap".to_owned(),
            file: "src/lib.rs".to_owned(),
            line: 1,
            macro_name: None,
        };
        let cfg_site = InactiveCfgSite {
            file: "src/lib.rs".to_owned(),
            line: Some(1),
            cfg_predicate: "test".to_owned(),
        };
        let table = [
            (
                EdgeIncompleteReason::AxisUnsupported(EdgeAxis::InverseProjection),
                None,
            ),
            (EdgeIncompleteReason::NoStructuralAdapter, Some(Provider)),
            (EdgeIncompleteReason::UsageListingTruncated, Some(Budget)),
            (
                EdgeIncompleteReason::UsageAnalysisFailed {
                    reason_kind: String::new(),
                    reason: String::new(),
                },
                Some(Provider),
            ),
            (EdgeIncompleteReason::Cancelled, Some(Cancelled)),
            (EdgeIncompleteReason::TimeBudgetExceeded, Some(Budget)),
            (EdgeIncompleteReason::ReceiverBudgetExhausted, Some(Budget)),
            (
                EdgeIncompleteReason::OccurrenceRowsIncomplete {
                    uncovered_roles: Vec::new(),
                },
                Some(Provider),
            ),
            (
                EdgeIncompleteReason::ReferenceEnumerationIncomplete,
                Some(Provider),
            ),
            (
                EdgeIncompleteReason::ForwardResolutionIncomplete,
                Some(Provider),
            ),
            (
                EdgeIncompleteReason::ForwardAdmissionIncomplete,
                Some(Provider),
            ),
            (
                EdgeIncompleteReason::ForwardMetadataIncomplete,
                Some(Provider),
            ),
            (
                EdgeIncompleteReason::InverseIndexReferenceEnumerationIncomplete,
                Some(Provider),
            ),
            (
                EdgeIncompleteReason::InverseIndexResolutionIncomplete,
                Some(Provider),
            ),
            (EdgeIncompleteReason::RustUnownedReverseCaller, None),
            (
                EdgeIncompleteReason::InverseIndexOpenSite(open_site),
                Some(Provider),
            ),
            (
                EdgeIncompleteReason::InverseIndexQueryObligationsOutstanding,
                Some(Provider),
            ),
            (
                EdgeIncompleteReason::InverseIndexAdmissionIncomplete,
                Some(Provider),
            ),
            (
                EdgeIncompleteReason::InverseIndexMetadataIncomplete,
                Some(Provider),
            ),
            (
                EdgeIncompleteReason::InverseIndexTargetUncovered,
                Some(Provider),
            ),
            (
                EdgeIncompleteReason::SelectedInverseIndexUnavailable {
                    reason_kind: String::new(),
                    reason: String::new(),
                },
                Some(Provider),
            ),
            (EdgeIncompleteReason::InactiveCfgTarget(cfg_site), None),
        ];
        let mut seen = vec![false; table.len()];
        for (reason, expected) in &table {
            let ordinal = ordinal(reason);
            assert!(!seen[ordinal], "{reason:?} repeats ordinal {ordinal}");
            seen[ordinal] = true;
            assert_eq!(reason.execution_cause(), *expected, "{reason:?}");
        }
        assert!(
            seen.iter().all(|seen| *seen),
            "a variant is missing from the table"
        );
    }
}
