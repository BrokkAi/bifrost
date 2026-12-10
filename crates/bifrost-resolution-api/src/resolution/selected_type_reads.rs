//! Selected type-evaluation reads and receiver-step contracts consumed by the
//! resolution engine and implemented by language supports.

use brokk_bifrost_core::analyzer::ProjectFile;
pub use brokk_bifrost_store_api::selection::{BinaryOperationTypeProof, SelectedTypeOwner};

/// Operation-owned language typing. Languages without a provider retain an
/// unproven result; absence never certifies an empty complete value set.
pub trait BinaryOperationTypeProvider: Send + Sync {
    /// Prove a result determined by the left operand independently of the right.
    fn prove_from_left(
        &self,
        _source: &mut dyn SelectedTypeHeadSource,
        _operator: brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinaryOperator,
        _left: crate::resolution::ResolutionSlotValue,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Option<crate::resolution::ResolutionSlotValue>>
    {
        Ok(None)
    }
    /// Selected references needed by this proof. The enclosing scheduler owns
    /// their evaluation; a prover must never start another evaluation itself.
    #[allow(clippy::too_many_arguments)]
    fn prerequisites(
        &self,
        _source: &dyn SelectedTypeHeadSource,
        _operator: brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinaryOperator,
        _output: crate::resolution::SemanticId,
        _left: crate::resolution::ResolutionSlotValue,
        _right: crate::resolution::ResolutionSlotValue,
        _right_reference: brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinaryReference,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Vec<crate::resolution::SemanticId>> {
        Ok(Vec::new())
    }
    #[allow(clippy::too_many_arguments)]
    fn prove(
        &self,
        source: &mut dyn SelectedTypeHeadSource,
        operator: brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinaryOperator,
        output: crate::resolution::SemanticId,
        left: crate::resolution::ResolutionSlotValue,
        right: crate::resolution::ResolutionSlotValue,
        right_reference: brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinaryReference,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<BinaryOperationTypeProof>;
}

/// A selected reader must distinguish an unavailable inventory from an
/// exhausted inventory containing no matching row.
pub enum SelectedTypeProofRead<T> {
    Available(T),
    Unavailable,
}

/// Safety questions distinguish a negative proof from missing selected authority.
pub enum SelectedTypeEvaluationRead<T> {
    Available(T),
    Unavailable(SelectedTypeEvaluationUnavailable),
}

#[derive(Clone, Copy, Debug)]
pub enum SelectedTypeEvaluationUnavailable {
    SelectedAuthorityUnavailable,
    IdentityUnavailable,
    Cancelled,
}

pub type SelectedExternalTypeRootRead = SelectedTypeProofRead<Option<([u8; 32], String)>>;

/// Complete operator inventory after the macro-occurrence guard, including
/// the recursive import-alias closure. Ephemeral proof input, not retained.
pub struct SelectedOperatorCandidates {
    pub files: Vec<ProjectFile>,
    pub spellings: Vec<String>,
}

pub enum SelectedNominalHead<'a> {
    Reference {
        file: &'a ProjectFile,
        range: std::ops::Range<usize>,
    },
    Declaration(crate::resolution::SemanticId),
}

/// A selected declaration head, without any instantiation or type proof.
pub struct SelectedNominalHeadDeclaration {
    /// Request-local selected producer kind. Missing evidence never implies a struct.
    pub rust_declaration_kind:
        Option<brokk_bifrost_core::analyzer::rust_facts::RustDeclarationKind>,
    pub identity: brokk_bifrost_core::analyzer::model::DeclarationId,
    pub declaration: brokk_bifrost_core::analyzer::model::CodeUnit,
}

/// Coverage of a committed, request-owned direct external-route read.
/// This is independent of lexical binding completion.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedExternalRouteCoverage {
    #[default]
    Unrecorded,
    KnownComplete,
    Incomplete,
}

impl SelectedExternalRouteCoverage {
    pub fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Incomplete, _) | (_, Self::Incomplete) => Self::Incomplete,
            (Self::KnownComplete, _) | (_, Self::KnownComplete) => Self::KnownComplete,
            _ => Self::Unrecorded,
        }
    }
}

/// One atomic snapshot of the existing selected external-route association.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedExternalTypeRoutes {
    pub paths: Vec<Vec<String>>,
    pub coverage: SelectedExternalRouteCoverage,
}

/// Generic operation accessors; language hooks interpret the selected values.
pub type SelectedDerefModels = (
    std::sync::Arc<dyn crate::operation::services::SelectedModelAuthority + Send + Sync>,
    std::sync::Arc<crate::active_models::ResolvedActiveSemanticModels>,
);

/// A typed per-reference fact. Unknown never means a proved negative.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectedContextFact<T> {
    Known(T),
    Unknown,
}

/// The source form controls receiver and UFCS argument interpretation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RustModelCallForm {
    Method,
    Associated,
    NamedTrait,
}

/// Syntax-derived inputs to a model member probe. This is query-local; it is
/// not a per-file resolution bundle and never contains parser nodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustModelCallContext {
    pub method_name: SelectedContextFact<String>,
    pub positional_arity: SelectedContextFact<u32>,
    pub form: SelectedContextFact<RustModelCallForm>,
    pub written_receiver:
        SelectedContextFact<brokk_bifrost_semantic_model::analyzer::semantic_model::TypeRef>,
    pub receiver_is_borrowed: SelectedContextFact<bool>,
    pub exact_shared_reference: SelectedContextFact<bool>,
    pub bare_qualifier: SelectedContextFact<bool>,
    pub explicit_self:
        SelectedContextFact<brokk_bifrost_semantic_model::analyzer::semantic_model::TypeRef>,
    pub named_trait:
        SelectedContextFact<brokk_bifrost_semantic_model::analyzer::semantic_model::TypeRef>,
    pub argument_types: SelectedContextFact<
        Vec<SelectedContextFact<brokk_bifrost_semantic_model::analyzer::semantic_model::TypeRef>>,
    >,
}

/// A producer can fail closed without requesting the same context again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectedLanguageCallContext {
    Rust(Box<RustModelCallContext>),
    Unknown,
}

/// A diagnostic hint only: none of these tags proves trait visibility,
/// applicability, scope closure, or the absence of other causes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectedTraitScopeCause {
    WorkspaceSameNameTrait,
    OpenScope(SelectedOpenScopeCause),
    UnmodeledExternalTrait(SelectedExternalTraitCause),
    CatalogInventoryUncertified,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectedOpenScopeCause {
    Glob,
    Macro,
    Unresolved,
    CfgUndecided,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectedExternalTraitCause {
    Named,
    Glob,
}

/// The census is not closed in PR 1a; causes are best-effort diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectedTraitRival {
    Unknown {
        causes: Vec<SelectedTraitScopeCause>,
    },
}

impl SelectedTraitRival {
    pub fn unknown() -> Self {
        Self::Unknown {
            causes: vec![SelectedTraitScopeCause::Other],
        }
    }
}

pub trait SelectedTypeHeadSource {
    /// Cheap operation-local test for an interned model token, when available.
    fn is_model_token(&self, _identity: crate::resolution::SemanticId) -> Option<bool> {
        None
    }
    /// Scheduler-only production for the requesting task; None means cancelled.
    fn produce_language_call_context(
        &self,
        _reference: crate::resolution::SemanticId,
        _site: crate::resolution::FactReferenceSiteMetadata,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Option<SelectedLanguageCallContext>> {
        Ok(Some(SelectedLanguageCallContext::Unknown))
    }
    /// Operation-owned model authority, with an attributed active or absent read.
    fn rust_deref_models(&self) -> Option<SelectedDerefModels> {
        None
    }
    /// Forward selected typed-read certification to the operation's recorded
    /// derivation bridge. Standalone proof sources have no retained receipts.
    fn record_selected_derivation(
        &self,
        _kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
        _question: &brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion,
    ) {
    }

    fn nominal_head_identity(
        &self,
        _head: SelectedNominalHead<'_>,
    ) -> brokk_bifrost_store_api::error::Result<
        SelectedTypeEvaluationRead<SelectedNominalHeadDeclaration>,
    > {
        Ok(SelectedTypeEvaluationRead::Unavailable(
            SelectedTypeEvaluationUnavailable::IdentityUnavailable,
        ))
    }
    fn nominal_is_union(
        &self,
        _symbol: &str,
    ) -> brokk_bifrost_store_api::error::Result<SelectedTypeEvaluationRead<bool>> {
        Ok(SelectedTypeEvaluationRead::Unavailable(
            SelectedTypeEvaluationUnavailable::SelectedAuthorityUnavailable,
        ))
    }
    fn evaluated_call_is_bit_reinterpretation(
        &self,
        _file: &ProjectFile,
        _source: &str,
        _tree: &tree_sitter::Tree,
        _site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<SelectedTypeEvaluationRead<bool>> {
        Ok(SelectedTypeEvaluationRead::Unavailable(
            if cancellation.is_cancelled() {
                SelectedTypeEvaluationUnavailable::Cancelled
            } else {
                SelectedTypeEvaluationUnavailable::SelectedAuthorityUnavailable
            },
        ))
    }
    fn glob_may_bind_name(
        &self,
        _file: &ProjectFile,
        _binding: &brokk_bifrost_core::analyzer::usages::model::ImportBinding,
        _name: &str,
    ) -> brokk_bifrost_store_api::error::Result<SelectedTypeProofRead<bool>> {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    fn model_type_owner(
        &self,
        _file: &ProjectFile,
        _range: std::ops::Range<usize>,
    ) -> brokk_bifrost_store_api::error::Result<SelectedTypeProofRead<SelectedTypeOwner>> {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    fn prelude_type(
        &self,
        _file: &ProjectFile,
        _name: &str,
    ) -> brokk_bifrost_store_api::error::Result<SelectedTypeProofRead<bool>> {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    /// Identity of the exact selected scope, for existing request-local memos.
    /// An unavailable identity must never share analysis-source memo entries.
    fn proof_selection_key(&self) -> Option<(u64, u64, [u8; 32])> {
        None
    }
    fn standard_type_root(
        &self,
        _file: &ProjectFile,
        _name: &str,
    ) -> brokk_bifrost_store_api::error::Result<SelectedTypeProofRead<bool>> {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    fn external_type_root(
        &self,
        _file: &ProjectFile,
        _name: &str,
    ) -> brokk_bifrost_store_api::error::Result<SelectedExternalTypeRootRead> {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    fn type_declaration(
        &self,
        _file: &ProjectFile,
        _range: std::ops::Range<usize>,
    ) -> brokk_bifrost_store_api::error::Result<
        SelectedTypeProofRead<brokk_bifrost_core::analyzer::model::CodeUnit>,
    > {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    fn operator_candidate_files(
        &self,
        _trait_name: &str,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<SelectedTypeProofRead<SelectedOperatorCandidates>>
    {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    /// Locate a reference in the pinned selection, without resolving it.
    fn type_reference(
        &self,
        _file: &ProjectFile,
        _range: std::ops::Range<usize>,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Option<crate::resolution::SemanticId>> {
        Ok(None)
    }
    /// Consume only an answer already produced by the enclosing scheduler.
    /// Absence, incompleteness, and ambiguity all remain unavailable.
    fn resolved_type_owner(
        &self,
        _reference: crate::resolution::SemanticId,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Option<SelectedTypeOwner>> {
        Ok(None)
    }
    fn selected_owner(
        &self,
        _identity: crate::resolution::SemanticId,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Option<SelectedTypeOwner>> {
        Ok(None)
    }
    fn intern_owner(
        &self,
        _owner: &SelectedTypeOwner,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Option<crate::resolution::SemanticId>> {
        Ok(None)
    }
    fn slot_file(
        &self,
        _slot: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<Option<ProjectFile>> {
        Ok(None)
    }
    fn named_reason(
        &self,
        semantic: crate::resolution::SemanticId,
    ) -> Option<(&'static str, std::sync::Arc<str>)>;
    fn external_type_import_routes(
        &self,
        semantic: crate::resolution::SemanticId,
    ) -> SelectedExternalTypeRoutes {
        SelectedExternalTypeRoutes {
            paths: self.cached_external_type_import_paths(semantic),
            coverage: SelectedExternalRouteCoverage::Unrecorded,
        }
    }
    // Raw data only. Authority consumers use the atomic coverage-aware row.
    fn cached_external_type_import_paths(
        &self,
        semantic: crate::resolution::SemanticId,
    ) -> Vec<Vec<String>>;
    fn external_type_import_path(
        &mut self,
        semantic: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<Option<Vec<String>>>;
    /// The crate edition that governs a typed slot's file, or `None` when the
    /// selection holds no single summary for that file. Edition-sensitive
    /// language decisions fail closed on `None`.
    fn rust_crate_edition(
        &self,
        _slot: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<Option<RustCrateEdition>> {
        Ok(None)
    }
    /// The crate edition when `[..].into_iter()` for the slot's file is the
    /// standard library's by-value array implementation, or `None` when the
    /// selection cannot prove it: a pre-2021 edition or a disabled prelude, or
    /// a glob import that could supply a different `IntoIterator`/`Iterator`.
    fn array_into_iter_edition(
        &self,
        _slot: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<Option<RustCrateEdition>> {
        Ok(None)
    }
    /// Best-effort cause hints for a selected call reference, never a proof.
    fn trait_rival_for_call(
        &self,
        _callee: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<SelectedTraitRival> {
        Ok(SelectedTraitRival::unknown())
    }
    /// Whether any workspace trait structurally in scope at the adapter call's
    /// member reference (`callee`) declares a method with the adapter's name,
    /// or an unresolved/incomplete workspace glob is active in that scope.
    /// Returns `true` to fail standard iteration inference closed whenever a
    /// visible workspace extension trait could win method resolution on an
    /// unindexed prelude container (#16603).
    fn has_visible_workspace_trait_method(
        &self,
        _callee: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<bool> {
        Ok(false)
    }
}

/// Substitution provenance for one operation-local receiver step. Slots keep
/// nested generic arguments in the existing typed evaluator rather than copying
/// their type trees into the controller.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SelectedReceiverInstantiation {
    pub application_slot: crate::resolution::SemanticId,
    pub substitutions: Vec<(crate::resolution::SemanticId, crate::resolution::SemanticId)>,
}

/// The language interprets one receiver; the shared controller owns ordering.
pub struct SelectedReceiverStepRequest<'a> {
    pub reference: crate::resolution::SemanticId,
    pub call: Option<crate::resolution::SemanticId>,
    pub qualifier_slot: crate::resolution::SemanticId,
    pub value: crate::resolution::ResolutionSlotValue,
    pub instantiation: &'a SelectedReceiverInstantiation,
}

/// A language may evaluate a Target frontier. The controller admits exactly
/// one value; several values stop that cursor with incomplete evidence.
pub struct SelectedReceiverStep {
    pub values: Vec<crate::resolution::ResolutionSlotValue>,
    pub instantiation: SelectedReceiverInstantiation,
    pub completion: crate::resolution::ResolutionCompletion,
    /// A language-specific conservative stop, named by the shared controller.
    pub stop_reason: Option<brokk_bifrost_store_api::resolution::FrozenLabel>,
    /// Certified implicit call carried for the later modeled-member probe.
    pub certificate:
        Option<Box<brokk_bifrost_semantic_model::analyzer::semantic_model::ReceiverAdjustment>>,
}

pub enum SelectedReceiverStepRead {
    ReadyNone,
    ReadyStep(SelectedReceiverStep),
    Pending,
    Cancelled,
}

/// A model receiver level must be completely probed before it can be stepped.
/// Rust reports incompleteness in PR 0; other languages do not opt in.
pub enum SelectedReceiverModelMemberRead {
    NotApplicable,
    Incomplete,
    /// A pending model probe requests language facts from the outer scheduler.
    PendingCallContext(crate::resolution::FactReferenceSiteMetadata),
    Pending,
    Cancelled,
}

/// Bounded operation-owned reads and demands, never an evaluator or SQL handle.
/// The bridge must never reenter native point resolution.
pub enum SelectedReceiverArguments {
    Ready(Vec<crate::resolution::SemanticId>),
    Incomplete,
    Cancelled,
}

pub trait SelectedReceiverStepSource {
    fn model_arguments(
        &mut self,
        application: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<SelectedReceiverArguments>;
    fn model_formal(
        &mut self,
        owner: crate::resolution::SemanticId,
        ordinal: usize,
    ) -> brokk_bifrost_store_api::error::Result<Option<crate::resolution::SemanticId>>;
    fn cancellation(&self) -> &brokk_bifrost_core::CancellationToken;
    fn rust_impl_targets(
        &mut self,
        owner: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<Vec<crate::resolution::SemanticId>>;
    fn impl_owner(
        &mut self,
        target: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<Option<crate::resolution::LoweredDeferredMemberOwner>>;
    fn applicability(
        &mut self,
        owner: crate::resolution::LoweredDeferredMemberOwner,
        request: &SelectedReceiverStepRequest<'_>,
    ) -> brokk_bifrost_store_api::error::Result<Option<crate::resolution::ResolutionCompletion>>;
    fn activation(
        &mut self,
        reference: crate::resolution::SemanticId,
        target: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<crate::resolution::DeclarationAccessDecision>;
    fn target(
        &mut self,
        target: crate::resolution::SemanticId,
        request: &SelectedReceiverStepRequest<'_>,
    ) -> brokk_bifrost_store_api::error::Result<SelectedReceiverSlotRead>;
    fn has_type_arguments(
        &mut self,
        application: crate::resolution::SemanticId,
        nominal: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<Option<bool>>;
    fn type_head_source(&mut self) -> &mut dyn SelectedTypeHeadSource;
    fn poll_cancelled(&mut self) -> bool;
    /// Missing state demands the slot and returns Pending on this round.
    fn slot(
        &mut self,
        slot: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<SelectedReceiverSlotRead>;
    fn gap_origins(
        &mut self,
        reasons: &[crate::resolution::SemanticId],
    ) -> brokk_bifrost_store_api::error::Result<
        Option<Vec<crate::resolution::SelectedGapReasonProvenance>>,
    >;
    fn declared_types(
        &mut self,
        definition: crate::resolution::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<
        Option<Vec<crate::resolution::LoweredDeclarationTypeProperty>>,
    >;
}

pub enum SelectedReceiverSlotRead {
    Ready(crate::resolution::TypedFrontierState),
    Pending,
    Cancelled,
}

/// One selected route and its language-owned wrapper classification.
pub struct SelectedWrapperPath {
    pub path: Vec<String>,
    pub projection: Option<WrapperPayloadProjection>,
}

/// Evidence for one boundary; canonical proven routes also discharge prefixes.
pub struct SelectedWrapperBoundary {
    pub coverage: SelectedExternalRouteCoverage,
    pub semantic: crate::resolution::SemanticId,
    pub canonical_proven_paths: Vec<Vec<String>>,
    pub paths: Vec<SelectedWrapperPath>,
}

/// The payload position and extra unproven indirection of a proven wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WrapperPayloadProjection {
    pub ordinal: u32,
    pub indirection_delta: i8,
}

/// Shared bound for explicit receiver adjustment selection, including models.
pub const MAX_EXPLICIT_RECEIVER_STEPS: usize = 8;

/// One structural iteration projection the shared evaluator asks a language to
/// certify. The shared walk already recovered the source value's static type:
/// its head boundaries and the written type-argument ordinals, plus which
/// alternative structural evidence exists. The language decides only which
/// standard identity the boundaries prove and which argument supplies the
/// element. It never sees or names a source spelling.
pub struct StandardIterationElementRequest<'a> {
    /// The persisted row kind, which fixes the adapter the projection means.
    pub kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeTransferKind,
    /// The open external boundaries of the source type's selected head.
    pub boundaries: &'a [crate::resolution::SemanticId],
    /// The ordinals the source type application writes, ascending.
    pub argument_ordinals: &'a [u32],
    /// Whether the source's written bound also carries an `Item = Ty` binding.
    pub has_item_binding: bool,
    /// Whether the source identity is a constructed sequence with a known
    /// element slot.
    pub has_sequence_element: bool,
    /// The row's own element slot, so a hook can ask selection-scoped
    /// questions about it (the crate edition of its file).
    pub slot: crate::resolution::SemanticId,
}

/// The Rust crate edition that governs a slot's file, as the crate context
/// derives it from the owning manifest. A language that has no edition answers
/// nothing, and every consumer fails closed on `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustCrateEdition {
    E2015,
    E2018,
    E2021,
    E2024,
}

impl RustCrateEdition {
    /// Whether `.into_iter()` on a sequence literal iterates it by value. Rust
    /// 2021 changed the method-call resolution from the array's reference to
    /// the array itself.
    pub const fn array_literal_into_iter_is_by_value(self) -> bool {
        matches!(self, Self::E2021 | Self::E2024)
    }
}

/// The certified iteration projection. The shared evaluator demands the named
/// slot and applies the deltas to its values, so the language never
/// materializes a type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandardIterationElement {
    /// The written type argument at `ordinal` supplies the element, behind the
    /// given number of extra pointer and reference layers.
    Argument {
        ordinal: u32,
        indirection_delta: i8,
        reference_indirection_delta: i8,
    },
    /// The certified standard iteration trait's `Item = Ty` binding supplies
    /// the element unchanged.
    ItemBinding,
    /// The constructed sequence type's element slot supplies the element.
    SequenceElement,
    /// `[..].into_iter()` supplies the element from the literal's own
    /// elements, behind the layers the crate edition decides.
    SequenceLiteralIntoIter {
        indirection_delta: i8,
        reference_indirection_delta: i8,
    },
}
