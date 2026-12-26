//! Pure outcome and identity records of the selected native resolution routes.
//!
//! These are the values the core operation facade returns. They hold no
//! connection, cache or transaction, so `brokk-bifrost-store` re-exports them at
//! the paths its consumers already use.

use crate::resolution::{FactResolutionAnswer, SemanticId};
use brokk_bifrost_core::analyzer::{CodeUnit, Language, ProjectFile};
use brokk_bifrost_store_api::lexical_definition::LexicalDefinition;
use brokk_bifrost_store_api::selection::{
    SelectedResolutionLocated, SelectedResolutionOperationOutcome,
};

#[derive(Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedNativeDefinition {
    Unit(CodeUnit),
    Lexical(LexicalDefinition),
    Intrinsic {
        canonical_name: String,
        tier: Option<brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier>,
    },
    ExternalOwner {
        owner: crate::resolution::ExternalOwnerIdentity,
        authority: ExternalOwnerDefinitionAuthority,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ExternalOwnerDefinitionAuthority {
    IndexedDeclaration,
    ModelDeclared,
    CanonicalLanguageRoot,
    OtherIntrinsicOwner,
}

#[doc(hidden)]
#[cfg_attr(any(test, feature = "test-support"), derive(Debug))]
pub enum SelectedNativeDefinitions {
    Ready(Vec<(SemanticId, SelectedNativeDefinition)>),
    Unavailable,
    Cancelled,
}

#[doc(hidden)]
#[cfg_attr(any(test, feature = "test-support"), derive(Debug))]
pub struct ProjectedNativeExternalMember {
    #[doc(hidden)]
    pub coordinate: crate::resolution::ExternalMemberCoordinate,
    #[doc(hidden)]
    pub identity: crate::resolution::ExternalMemberIdentity,
    #[doc(hidden)]
    pub member_name: String,
    #[doc(hidden)]
    pub is_static: bool,
    /// Whether this row comes from the built-in intrinsic member surface
    /// rather than an artifact inventory. An intrinsic row names a member but
    /// is not evidence enough to mint an inherited-call receipt.
    pub is_intrinsic: bool,
    /// Abstract flag of this exact inventory row; NULL remains unknown.
    pub declaration_is_abstract: Option<bool>,
    /// The parameter count of a method or constructor whose signature the
    /// inventory records; `None` for fields and signature-less rows.
    #[doc(hidden)]
    pub callable_parameter_count: Option<u32>,
    /// The language of the active pack that declares the member, when one does.
    #[doc(hidden)]
    pub declaring_language: Option<Language>,
    #[doc(hidden)]
    pub pack: Option<(String, String)>,
}

/// Stable coordinates and shape facts projected from one reached native
/// candidate. Request-minted SemanticIds never leave the selected operation
/// through call-target caches, even though its fact answer uses them locally.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ProjectedNativeModelMember {
    pub member: brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::ModelSymbolRef,
    pub declaration:
        brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::SemanticModelSymbol,
    pub owner: crate::resolution::ExternalOwnerIdentity,
    pub owner_path: Box<[Option<crate::resolution::ExternalOwnerIdentity>]>,
    pub receiver_owner: Option<crate::resolution::ExternalOwnerIdentity>,
    pub receiver_pointer_depth: u32,
    pub receiver_addressable: Option<bool>,
    pub receiver_runtime: bool,
    pub receiver_proven: bool,
    pub selected: bool,
    pub selection_complete: bool,
    pub abstract_owner: bool,
    pub owner_path_members_exact: bool,
    pub receiver_is_declaring_owner: bool,
    pub complete: bool,
    pub incomplete_reasons: Vec<String>,
    pub rejected: bool,
}

/// Native's invocation verdict, independently of family completeness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeInvocationOutcome {
    NoApplicable,
    Ambiguous,
    Unproven(NativeInvocationContentCause),
}

/// Open argument/formal types, incomplete shapes, or the deterministic syntax
/// depth cap. Dynamic budget/cancellation stops never become this cause: Java's
/// argument collector propagates JavaNativePointStop from the nested
/// BoundedResolution::Exceeded/Cancelled arms before invocation selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeInvocationContentCause {
    OpenEvidence,
}

/// An inventory overload without a model identity still competes for a layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeInvocationShape {
    pub parameter_count: usize,
    pub variadic: bool,
}

impl ProjectedNativeModelMember {
    /// Stable reached-record projection. Language adapters add only independently
    /// proven receiver and route facts to this initially unselected record.
    pub fn reached(
        declaration: brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::SemanticModelSymbol,
        member: brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::ModelSymbolRef,
        owner: crate::resolution::ExternalOwnerIdentity,
    ) -> Self {
        Self {
            declaration,
            member,
            owner,
            owner_path: Box::new([]),
            receiver_owner: None,
            receiver_pointer_depth: 0,
            receiver_addressable: None,
            receiver_runtime: false,
            receiver_proven: false,
            selected: false,
            selection_complete: false,
            abstract_owner: false,
            owner_path_members_exact: false,
            receiver_is_declaring_owner: false,
            complete: false,
            incomplete_reasons: Vec::new(),
            rejected: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ProjectedNativeModelMemberSelection {
    /// The one receiver type, when no selected provider declares it.
    pub undeclared_owner: Option<crate::resolution::ExternalOwnerIdentity>,
    pub outcome: Option<NativeInvocationOutcome>,
    pub identityless_shapes: Vec<NativeInvocationShape>,
    pub native_target_count: usize,
    pub candidates: Vec<ProjectedNativeModelMember>,
    pub complete: bool,
}

impl ProjectedNativeModelMemberSelection {
    /// A diagnostic family never supplies an executable candidate.
    pub fn selected_candidate(&self) -> Option<&ProjectedNativeModelMember> {
        if self.outcome.is_some() {
            return None;
        }
        let mut selected = self.candidates.iter().filter(|c| c.selected && !c.rejected);
        let candidate = selected.next()?;
        selected.next().is_none().then_some(candidate)
    }
}

/// One selected inherited external instance member reached from a source type.
/// This request-local receipt permits invocation proving, not publication.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct SelectedInheritedExternalMember {
    pub identity: crate::resolution::ExternalMemberIdentity,
    pub member_name: String,
    pub declaration_is_abstract: Option<bool>,
}

#[doc(hidden)]
#[cfg_attr(any(test, feature = "test-support"), derive(Debug))]
pub struct SelectedNativeReferenceUnits {
    /// Receiver admission and post-overload concrete-method proof for this answer.
    pub java_qualified_super_proven: bool,
    pub java_inherited_external_member: Option<SelectedInheritedExternalMember>,
    pub query_obligations: crate::resolution::QueryObligations,
    #[doc(hidden)]
    pub answer: FactResolutionAnswer,
    /// Binding after a separately proven exact argument conversion. The
    /// original answer and every result-type frontier keep their obligations.
    #[doc(hidden)]
    pub argument_binding: Option<crate::resolution::ResolutionAnswer>,
    /// Canonical identities let a proved nested call discharge only its own
    /// call-local obligations in another selected point operation.
    #[doc(hidden)]
    pub argument_reason_digests: Vec<(crate::resolution::SemanticId, [u8; 32])>,
    #[doc(hidden)]
    pub call_binding_reason_digests: Vec<[u8; 32]>,
    #[doc(hidden)]
    pub constructor_hierarchy_reason_digests: Vec<(std::sync::Arc<str>, [u8; 32])>,
    #[doc(hidden)]
    pub static_type_qualifier_reason_digests:
        Vec<(crate::resolution::ExternalOwnerIdentity, [u8; 32])>,
    /// Reasons that keep an ambiguous qualifier name open; see
    /// `JVM_IMPORT_MEMBER_ROUTE_OPEN_OBSCURING`.
    #[doc(hidden)]
    pub obscuring_name_reason_digests: Vec<[u8; 32]>,
    #[doc(hidden)]
    pub definitions: SelectedNativeDefinitions,
    #[doc(hidden)]
    pub external_members: Vec<ProjectedNativeExternalMember>,
    pub model_member_selection: Option<Box<ProjectedNativeModelMemberSelection>>,
    #[doc(hidden)]
    pub direct_target: Option<NativeExternalMemberTarget>,
    #[doc(hidden)]
    pub named_argument: Option<SelectedNativeNamedArgument>,
    #[doc(hidden)]
    /// The runtime-provided declaration that the reference binds, by the name
    /// its language's universe gives it.
    pub predeclared_symbol: Option<&'static str>,
    #[doc(hidden)]
    pub callable_applicability_candidates: Vec<(SemanticId, CodeUnit)>,
    #[doc(hidden)]
    pub member_contexts: Vec<ProjectedNativeMemberContext>,
    #[doc(hidden)]
    pub trace_provenance: ProjectedNativeTraceProvenance,
    #[doc(hidden)]
    pub declared_visibilities: Vec<(
        CodeUnit,
        brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility,
    )>,
    /// The owner types of the answer's absent-member fact, projected to their
    /// declarations. Empty when the answer has no such fact or an owner has no
    /// source-unit projection, so a consumer never names part of the owner set.
    #[doc(hidden)]
    pub absent_member_owners: Vec<CodeUnit>,
    #[doc(hidden)]
    pub named_reasons: Vec<(&'static str, String)>,
    #[doc(hidden)]
    pub diagnostic_identities: Vec<(SemanticId, String)>,
    /// The Java single-type import that wins this reference's simple type
    /// name, when the answer has no target and the import's own proof found
    /// no workspace source declaration.
    #[doc(hidden)]
    pub explicit_import_boundary: Option<crate::resolution::SelectedExplicitImportBoundary>,
}

#[doc(hidden)]
#[cfg_attr(any(test, feature = "test-support"), derive(Debug))]
pub enum SelectedNativeNamedArgument {
    Resolved(SemanticId, SelectedNativeDefinition),
    Incomplete(String),
    Absent(String),
}

#[derive(Debug)]
#[doc(hidden)]
pub struct ProjectedNativeMemberContext {
    #[doc(hidden)]
    pub target_identity: SemanticId,
    #[doc(hidden)]
    pub target: CodeUnit,
    #[doc(hidden)]
    pub owner_path: Vec<CodeUnit>,
    #[doc(hidden)]
    pub route_kind: crate::resolution::FactMemberRouteKind,
    #[doc(hidden)]
    pub go_interface_owner: Option<bool>,
    #[doc(hidden)]
    pub selected: bool,
    #[doc(hidden)]
    pub rejection: Option<brokk_bifrost_core::analyzer::structural::resolution::RejectionReason>,
    /// The native callable verdict for this member's target, or `Unknown` when
    /// the answer recorded none. Member attribution reports it as the
    /// candidate's applicability.
    #[doc(hidden)]
    pub applicability: brokk_bifrost_core::analyzer::structural::callable::ApplicabilityVerdict,
}

#[doc(hidden)]
pub enum SelectedNativeTypes {
    Ready {
        nominal: Vec<(SemanticId, SelectedNativeDefinition)>,
        intrinsic: Box<[crate::resolution::FactIntrinsicTypeDescriptor]>,
        external_owners: Vec<(SemanticId, crate::resolution::ExternalOwnerIdentity)>,
    },
    Unavailable,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum NativeExternalMemberTarget {
    Indexed(crate::resolution::ExternalMemberIdentity),
    Unindexed {
        provider_path: std::sync::Arc<str>,
        provider_package_id: Option<i64>,
        member_name: String,
    },
}

#[doc(hidden)]
pub struct SelectedNativeReferenceTypes {
    #[doc(hidden)]
    pub diagnostic_identities: Vec<(SemanticId, String)>,
    #[doc(hidden)]
    pub named_reasons: Vec<(&'static str, String)>,
    #[doc(hidden)]
    pub answer: FactResolutionAnswer,
    #[doc(hidden)]
    pub value_types: SelectedNativeTypes,
    /// A whole expression selects its exact value slot independently of the
    /// binding projections that its callee reference happens to publish.
    #[doc(hidden)]
    pub query_result_slot: Option<SemanticId>,
    /// Direct external-member evidence from the same selected answer, with
    /// indexed identities distinguished from unknown provider frontiers.
    /// Keeping this beside the projected expression type prevents consumers
    /// from trying to join mount-local semantic IDs from separate operations.
    #[doc(hidden)]
    pub direct_target: Option<NativeExternalMemberTarget>,
}

#[doc(hidden)]
pub type NativeReferenceUnitsOutcome =
    SelectedResolutionOperationOutcome<SelectedResolutionLocated<SelectedNativeReferenceUnits>>;
#[doc(hidden)]
pub type NativeReferenceTypesOutcome =
    SelectedResolutionOperationOutcome<SelectedResolutionLocated<SelectedNativeReferenceTypes>>;

/// Project every definition in one batch, with no all-or-nothing outcome: a
/// definition with no source or intrinsic projection has `None`, while the
/// others retain their available projections. `None` overall when cancelled.
///
/// A source-free boundary for diagnostic identities. Runtime aliases and
/// reference-site recipes never leave the selected operation through this API.
#[derive(Debug, Clone)]
pub enum SelectedDiagnosticIdentity {
    Declaration(CodeUnit),
    Lexical {
        canonical_name: String,
        source_file: Option<ProjectFile>,
    },
    Named {
        canonical_name: String,
    },
    Unavailable,
}

/// Query-owned projection of the selection's actual routes and outcomes.
#[derive(Default)]
#[doc(hidden)]
#[cfg_attr(any(test, feature = "test-support"), derive(Debug))]
pub struct ProjectedNativeTraceProvenance {
    #[doc(hidden)]
    pub rows: Vec<crate::resolution::trace_vocabulary::TraceCandidate>,
    #[doc(hidden)]
    pub rejection_coverage: bool,
    pub visibility_units: Vec<(SemanticId, CodeUnit)>,
}
/// One locator's selected semantic identity.
#[doc(hidden)]
pub enum LocatedSemantic {
    Found(SemanticId),
    Missing,
    Cancelled,
}

#[doc(hidden)]
pub struct SelectedNativeAssignmentValue {
    #[doc(hidden)]
    pub types: SelectedNativeReferenceTypes,
    #[doc(hidden)]
    pub observed_frontier_complete: bool,
}

pub type NativeAssignmentValueOutcome =
    SelectedResolutionOperationOutcome<SelectedResolutionLocated<SelectedNativeAssignmentValue>>;

use crate::resolution::{ResolutionCompletion, ResolutionIncompleteReason};
pub fn public_diagnostic_identity(
    kind: &str,
    declaration: Option<&CodeUnit>,
    shared_digest: Option<&[u8; 32]>,
    site: Option<&serde_json::Value>,
) -> String {
    if let Some(unit) = declaration {
        return unit.declaration_id().to_string();
    }
    if let Some(digest) = shared_digest {
        return format!(
            "shared:{}",
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
    }
    if let Some(site) = site
        && let (Some(path), Some(line), Some(column)) = (
            site.get("path").and_then(|v| v.as_str()),
            site.get("line"),
            site.get("column"),
        )
    {
        return format!("{path}:{line}:{column}");
    }
    kind.to_owned()
}

/// Keep alternative multiplicity while ordering by public evidence.
#[doc(hidden)]
pub fn public_diagnostic_targets(
    targets: &[SemanticId],
    project: impl Fn(SemanticId) -> String,
) -> Vec<String> {
    let mut projected = targets
        .iter()
        .map(|target| project(*target))
        .collect::<Vec<_>>();
    projected.sort_unstable();
    projected
}

/// The public structure of one incomplete reason, without Debug aliases.
#[doc(hidden)]
pub fn public_reason_details(
    reason: &ResolutionIncompleteReason,
) -> (&'static str, Option<SemanticId>) {
    match *reason {
        // An outward consumer may describe an evidence completion that already
        // carries the gap's origin.
        ResolutionIncompleteReason::StoredGap { semantic: id, .. }
        | ResolutionIncompleteReason::UnsupportedSemantic(id)
        | ResolutionIncompleteReason::ReceiverSubclassObligation(id) => {
            ("UnsupportedSemantic", Some(id))
        }
        ResolutionIncompleteReason::RustUnownedReverseCaller(id) => {
            ("RustUnownedReverseCaller", Some(id))
        }
        ResolutionIncompleteReason::OpenBoundary { semantic, .. } => {
            ("OpenBoundary", Some(semantic))
        }
        ResolutionIncompleteReason::CyclicPrefixDependency(id) => {
            ("CyclicPrefixDependency", Some(id))
        }
        ResolutionIncompleteReason::InconsistentPrecedence(id) => {
            ("InconsistentPrecedence", Some(id))
        }
        ResolutionIncompleteReason::ReceiverBudgetExhausted(id) => {
            ("ReceiverBudgetExhausted", Some(id))
        }
        ResolutionIncompleteReason::TimeBudgetExceeded(id) => ("TimeBudgetExceeded", Some(id)),
        ResolutionIncompleteReason::Cancelled => ("Cancelled", None),
        ResolutionIncompleteReason::CyclicExpansion(_) => ("CyclicExpansion", None),
        ResolutionIncompleteReason::UnmountedFile { .. } => ("UnmountedFile", None),
        ResolutionIncompleteReason::OverlayFrontierUnknown(id) => {
            ("OverlayFrontierUnknown", Some(id))
        }
        ResolutionIncompleteReason::InactiveCfgTarget(id) => ("InactiveCfgTarget", Some(id)),
        ResolutionIncompleteReason::ProviderPublicationChanged(id) => {
            ("ProviderPublicationChanged", Some(id))
        }
        ResolutionIncompleteReason::Unclassified(id) => ("Unclassified", Some(id)),
    }
}

#[doc(hidden)]
pub fn public_completion_details(
    completion: &ResolutionCompletion,
    project: impl Fn(SemanticId) -> String,
) -> String {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return "Complete".to_owned();
    };
    let mut details = reasons
        .iter()
        .map(|reason| {
            let (kind, semantic) = public_reason_details(reason);
            let mut fields = vec![kind.to_owned()];
            if let Some(semantic) = semantic {
                fields.push(project(semantic));
            }
            if let ResolutionIncompleteReason::OpenBoundary { status, .. } = reason {
                fields.push(status.label().to_owned());
            }
            fields.join(": ")
        })
        .collect::<Vec<_>>();
    details.sort_unstable();
    format!("Incomplete [{}]", details.join(", "))
}

pub fn selected_reverse_proof(
    route_proven: bool,
    obligations_outstanding: bool,
) -> (
    brokk_bifrost_core::analyzer::usages::model::UsageProof,
    bool,
) {
    use brokk_bifrost_core::analyzer::usages::model::UsageProof;
    if route_proven && !obligations_outstanding {
        (UsageProof::Proven, false)
    } else {
        (
            UsageProof::Unproven,
            route_proven && obligations_outstanding,
        )
    }
}

pub fn project_native_model_member_selection(
    selection: &crate::resolution::FactModelMemberSelection,
    cancellation: &CancellationToken,
) -> Option<Box<ProjectedNativeModelMemberSelection>> {
    let mut candidates = Vec::with_capacity(selection.candidates.len());
    for candidate in &selection.candidates {
        if cancellation.is_cancelled() {
            return None;
        }
        candidates.push(ProjectedNativeModelMember {
            owner_path: candidate.owner_coordinates.clone(),
            receiver_owner: candidate.receiver_owner.clone(),
            receiver_pointer_depth: candidate.receiver.ty().indirection(),
            receiver_addressable: candidate.receiver.addressable(),
            receiver_runtime: matches!(
                candidate.receiver,
                crate::resolution::ResolutionSlotValue::Runtime { .. }
            ),
            receiver_proven: candidate.receiver_proven,
            selected: candidate.selected,
            selection_complete: candidate.selection_complete,
            abstract_owner: candidate.abstract_owner,
            owner_path_members_exact: candidate.owner_path_members_exact,
            receiver_is_declaring_owner: candidate.receiver_is_declaring_owner,
            complete: candidate.completion == ResolutionCompletion::Complete,
            incomplete_reasons: candidate.incomplete_reasons.clone(),
            rejected: candidate.rejected,
            ..ProjectedNativeModelMember::reached(
                candidate.declaration.clone(),
                candidate.member.clone(),
                candidate.owner.clone(),
            )
        });
    }
    Some(Box::new(ProjectedNativeModelMemberSelection {
        outcome: None,
        identityless_shapes: Vec::new(),
        undeclared_owner: selection.undeclared_owner.clone(),
        native_target_count: selection.native_target_count,
        candidates,
        complete: selection.completion == ResolutionCompletion::Complete,
    }))
}
use brokk_bifrost_core::CancellationToken;
