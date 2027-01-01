//! SQL-free Rust selected-operation capability and request-local answers.
//!
//! The store owns the connection-bound operation behind
//! [`RustSelectedOperation`]; the Rust analysis holds
//! `&dyn RustSelectedOperation<'input>` and never names a connection, a memo or
//! the concrete operation. Rust questions extend the graph stage capability,
//! which extends the core facade.
//!
//! Object-safety rewrites of the concrete inherent API:
//!
//! * `with_macro_frontier_reads`, which returned `Self`, is
//!   [`RustSelectedOperation::install_macro_frontier_reads`].
//! * `enter_retained_rust_operation_frame` returns an opaque
//!   [`OperationScope`] that borrows nothing from the operation.
//! * The consuming query runners take `self: Box<Self>` and a callback over a
//!   trait object; the `Ext` wrappers carry the generic result out
//!   ([`RustSelectedOperationExt::with_rust_forward_queries_in_session`],
//!   [`RustSelectedOperationExt::with_rust_row_reverse_queries`]).
//! * The Rust declaration-at-range lookup is
//!   [`RustSelectedOperation::rust_declaration_at_range_bounded`], which
//!   projects the declarations to Rust source definitions inside the store, so
//!   no callback reads the concrete ready state.
//! * The worker seam is [`RustSelectedOperation::rust_workers`]: the store
//!   opens each worker's own reader and hands answers back to the owner as
//!   [`ErasedWorkerAnswer`]s, re-interned by
//!   [`RustSelectedOperation::reintern_rust_worker_answer`]. The operation
//!   never exposes its `AnalyzerStore`.
//!
//! The request and answer DTOs of these questions (and the forward and reverse
//! query contracts) are declared here; the store re-exports them at their old
//! paths.
use super::stage::{ErasedWorkerAnswer, GraphStageOperation};
use super::*;
use crate::inventory::RustBlobActivity;
use crate::resolution::{
    FactReferenceSiteMetadata, FactResolutionAnswer, FactReverseReferenceBinding,
    FactReverseResolutionMetrics, ReferenceSearchAnswer, ResolutionBatchMetrics,
    SelectedSemanticLocator,
};
use brokk_bifrost_core::analyzer::model::ImportInfo;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
use brokk_bifrost_core::analyzer::rust_facts;
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
use brokk_bifrost_core::analyzer::{ProjectFile, Range};
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_store_api::Oid;
use brokk_bifrost_store_api::lexical_definition::LexicalDefinition;
use brokk_bifrost_store_api::selection::{
    SelectedResolutionLocated, SelectedResolutionStale, SelectedResolutionUnavailable,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// A Rust context built for named files, with the crates that compile them.
///
/// A forward request binds only inside the dependency closure of its own
/// crates, and it installs that scope before it collects its blueprint. The
/// crates are read while the context is built, so the caller that installs the
/// scope takes them from here instead of asking the crate rows again.
#[doc(hidden)]
pub enum SelectedRustFileContextOutcome {
    Ready {
        context: Box<SelectedResolutionContextSet>,
        crate_keys: Vec<[u8; 32]>,
    },
    Cancelled,
}

#[allow(clippy::large_enum_variant)]
#[doc(hidden)]
pub enum SelectedRustCallerReferenceOutcome<T = ()> {
    Operation(
        SelectedResolutionOperationOutcome<
            SelectedResolutionLocated<Vec<SelectedRustReferenceAnswer<T>>>,
        >,
    ),
    UnsupportedCallerProfile,
}

/// One located answer set per requested site, in request order.
pub type LocatedRustReferenceAnswers<T> =
    Vec<SelectedResolutionLocated<Vec<SelectedRustReferenceAnswer<T>>>>;

#[doc(hidden)]
pub enum SelectedRustSourceDefinition {
    /// Nominal identity and the selected source declaration's own range.
    /// Generated items without an authored declaration site carry `None`.
    Unit(CodeUnit, Option<Range>),
    Lexical(LexicalDefinition),
    /// A resolved target that is an entry of the language's fixed universe
    /// table: `i64` in a Rust type position, which the request interns as a
    /// shared name. It belongs to no file, so no source declaration projects
    /// it, and that is a fact about the target rather than a question this
    /// projection could not answer. One such target must not withdraw the
    /// answer of every sibling target in its batch. The usage graph's nodes
    /// are `CodeUnit`s, so such a target is out of the graph exactly as a
    /// lexical binder is, and the definition path publishes no name for it.
    UniverseEntry,
    /// A definition whose source declaration the parser recorded but published
    /// no `CodeUnit` for, and which is no lexical binder either.
    ///
    /// The usage graph's nodes are `CodeUnit`s, so such a definition is out of
    /// the graph exactly as a lexical binding is; every other Rust route
    /// answers it with the `MissingDefinitionUnit` unavailability it already
    /// publishes for a resolved target with no nominal unit. It is never an
    /// error: the resolver resolved, and the projection target simply does not
    /// exist in the `CodeUnit` model.
    ///
    /// On tract at `26edc98ea` 173 of 72,451 persisted definition semantics
    /// are in this class, in 38 of 958 fragment interiors. The shapes are
    /// associated items of an `impl` whose self type is not a declarable path
    /// (`impl Output for usize`, `impl PartialEq for dyn Lut`,
    /// `impl AttrScalarType for &'a str`), items inside a macro invocation's
    /// token tree, and a second item declared under a different `cfg`.
    ///
    /// A macro overlay's own definition is a fourth shape and the reason the
    /// range is optional. A staged producer publishes lexical declarations and
    /// nothing else -- `resolution_capsule_declarations` takes exactly the
    /// lexical binder kinds, and a capsule has no definition-to-unit crosswalk
    /// at all, because the items an expansion introduces are not in the host
    /// blob's `code_units` -- so a generated item is in neither vocabulary by
    /// construction. The one exception is an item the crate declared for a
    /// cross-file passthrough invocation: the stage records the name range of
    /// each capsule definition at admission, and replay's declaration at that
    /// range carries the item's `CodeUnit` (`selected_macro_item_unit`).
    WithoutUnit {
        source_file: ProjectFile,
        declaration_range: Option<Range>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedRustDefinitionSemanticOutcome {
    Found(SemanticId),
    Missing,
    Unavailable,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedRustBindingDefinitionOutcome {
    Found(SelectedRustBindingDefinition),
    Missing,
    Unavailable,
    Cancelled,
}

#[doc(hidden)]
pub enum SelectedRustBindingDefinitionUnitsOutcome {
    Ready(BTreeMap<SelectedRustBindingDefinition, CodeUnit>),
    Unavailable,
    Cancelled,
}

#[doc(hidden)]
pub enum SelectedRustRowBindingCandidatesOutcome {
    Ready(RustRowBindingCandidates),
    Missing,
    Unavailable(brokk_bifrost_store_api::selection::MissingDefinitionReason),
    Cancelled,
}

/// Where one selected member target was found, in the presentation vocabulary.
///
/// Declared beside the answer that carries it: the point route is its only
/// producer and the native definition adapter its only reader.
#[doc(hidden)]
pub struct SelectedRustMemberAttribution {
    /// The receiver identity actually searched, after built-in dereferences.
    #[doc(hidden)]
    pub receiver: SemanticId,
    #[doc(hidden)]
    pub receiver_kind: Option<rust_facts::RustDeclarationKind>,
    #[doc(hidden)]
    pub receiver_is_intrinsic: bool,
    #[doc(hidden)]
    pub target: SemanticId,
    #[doc(hidden)]
    pub owner: CodeUnit,
    #[doc(hidden)]
    pub reach: SelectedRustMemberReach,
    #[doc(hidden)]
    pub receiver_form:
        Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionCallableReceiverForm>,
    #[doc(hidden)]
    pub receiver_user_deref_steps: Option<u8>,
    #[doc(hidden)]
    pub written_reference_depth: Option<u8>,
}

/// The typed producer frontier for one gap retained by this Rust lookup.
/// Explicit macro invocations are checked by their native gap site; an
/// attribute frontier is the generated-item or scope/binder gap that does not
/// join an invocation input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedRustGapFrontierKind {
    ExplicitMacroInvocation,
    GeneratedItemSurface,
    UnsupportedScopeOrBinder,
    Other,
}

impl SelectedRustGapFrontierKind {
    /// Whether an attribute-frontier closure may consider this gap. This is a
    /// gate, not a label: a scope or binder gap is reported by `evidence_name`.
    #[doc(hidden)]
    pub const fn is_attribute_macro_frontier(self) -> bool {
        matches!(
            self,
            Self::GeneratedItemSurface | Self::UnsupportedScopeOrBinder
        )
    }

    #[doc(hidden)]
    pub const fn evidence_name(self) -> &'static str {
        match self {
            Self::ExplicitMacroInvocation => "explicit_macro_invocation",
            Self::GeneratedItemSurface => "GeneratedItemSurface",
            Self::UnsupportedScopeOrBinder => "UnsupportedScopeOrBinder",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedRustGapFrontier {
    #[doc(hidden)]
    pub semantic: SemanticId,
    #[doc(hidden)]
    pub kind: SelectedRustGapFrontierKind,
}

/// How the Rust member lookup got from the qualifier's own type to the owner.
#[doc(hidden)]
pub enum SelectedRustMemberReach {
    /// The qualifier's own type declares the member. `declared_by_trait_implementation`
    /// says whether the declaration sits in an `impl Trait for Type` block,
    /// which is what makes a direct find a trait dispatch rather than an
    /// inherent one. Read from the member's contract references, the rows the
    /// producer writes for exactly those declarations.
    Direct {
        declared_by_trait_implementation: bool,
    },
    /// The owner is a trait `implementor`, the qualifier's own type,
    /// implements, and the member is the trait's own declaration.
    Hierarchy {
        owner_path: Vec<CodeUnit>,
        implementation_hop: bool,
    },
}

/// A selected macro gap tied to its producer-recorded invocation, so an
/// activated model can account for that exact expansion without parsing a
/// diagnostic string or discharging unrelated incomplete bindings.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct SelectedRustMacroExpansionGap {
    #[doc(hidden)]
    pub semantic: SemanticId,
    #[doc(hidden)]
    pub anchor: Option<SelectedRustMacroAnchor>,
    #[doc(hidden)]
    pub macro_name: String,
    #[doc(hidden)]
    pub private_module_route: bool,
}

/// Source coordinates available only when invocation facts are persisted.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct SelectedRustMacroAnchor {
    pub relative_path: String,
    pub start_byte: usize,
    pub end_byte: usize,
}

#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SelectedRustBoundaryImport {
    pub relative_path: String,
    pub import_ordinal: u32,
    pub native_scope: u32,
    pub module_path: String,
    pub bound_name: String,
    pub binder_start: usize,
    pub binder_end: usize,
}

#[doc(hidden)]
pub struct SelectedRustReferenceAnswer<T = ()> {
    /// The `UnsupportedSemantic` reasons of the binding's completion whose
    /// minting site declared them snapshot-determined
    /// ([`ReasonDeterminism::Snapshot`]). An `UnsupportedSemantic` outside this
    /// list is not known to be a snapshot fact (#11510).
    #[doc(hidden)]
    pub snapshot_stops: Vec<SemanticId>,
    /// Per-semantic frozen unaudited classifications, captured in the operation.
    pub frozen_reasons: Vec<brokk_bifrost_store_api::resolution::FrozenReason>,
    /// The typed origin of each stored gap the binding's completion names,
    /// sorted by identity. The completion itself stays bare; the definition
    /// lookup attaches these with `ResolutionCompletion::with_gap_origins`
    /// where its evidence leaves for the consumer.
    #[doc(hidden)]
    pub gap_origins: Vec<(SemanticId, crate::resolution::LoweringGapOrigin)>,
    /// Per-raw-reason provenance from the original held fact operation.
    /// Diagnostic evidence only; it cannot authorize a target or close a gap.
    #[doc(hidden)]
    pub call_target_reasons: Vec<SelectedCallReason>,
    #[doc(hidden)]
    pub macro_expansion_gaps: Vec<SelectedRustMacroExpansionGap>,
    #[doc(hidden)]
    pub generated_surface_gaps: Vec<SemanticId>,
    #[doc(hidden)]
    pub retained_gap_frontiers: Vec<SelectedRustGapFrontier>,
    #[doc(hidden)]
    pub enumeration: Option<(ProjectFile, ResolutionCompletion)>,
    #[doc(hidden)]
    pub inventory_details: Vec<String>,
    /// True when the binding's completion carries an `InconsistentPrecedence`
    /// reason decoded from Rust crate-binding / import inventory (#14999).
    #[doc(hidden)]
    pub has_rust_import_precedence_conflict: bool,
    /// Shared assembly retains raw named facts. Explicit standalone point
    /// exits decorate them before publication; call scans use only
    /// `call_target_reasons` with their admitted-source renderer.
    /// The stable name and evidence of each named reason the binding's
    /// completion carries (`SelectedContextIdentities::named_semantic`), so a
    /// reply can say which dead end an incomplete answer stopped at.
    #[doc(hidden)]
    pub named_reasons: SelectedNamedReasons,
    #[doc(hidden)]
    pub resolution: FactResolutionAnswer,
    #[doc(hidden)]
    pub definitions: Vec<CodeUnit>,
    #[doc(hidden)]
    pub definition_sites: Vec<(CodeUnit, Option<Range>)>,
    #[doc(hidden)]
    pub lexical_definitions: Vec<LexicalDefinition>,
    /// The name each of the binding's own targets projects to, in the order
    /// `project_rust_source_definitions` returned them. A diagnostic that
    /// names a semantic can spell it when it is one of these; the presentation
    /// vocabularies below deliberately drop the semantic each row came from.
    #[doc(hidden)]
    pub definition_names: Vec<(SemanticId, String)>,
    #[doc(hidden)]
    pub diagnostic_identities: Vec<(SemanticId, String)>,
    /// Original structured import paths for external-boundary reasons.
    #[doc(hidden)]
    pub boundary_import_names: Vec<String>,
    /// Structured `(owner_segments, imported_name)` pairs for non-glob,
    /// non-`extern crate` external-dependency import boundaries.
    #[doc(hidden)]
    pub boundary_import_witnesses: Vec<(Vec<String>, String)>,
    pub boundary_import_coordinates: Vec<Vec<SelectedRustBoundaryImport>>,
    /// Member attribution for the targets the member lookup itself selected.
    /// A target reached lexically or through a module route has no row.
    #[doc(hidden)]
    pub member_attributions: Vec<SelectedRustMemberAttribution>,
    #[doc(hidden)]
    pub projection: T,
}

impl<T> SelectedRustReferenceAnswer<T> {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        boundary_import_names: Vec<String>,
        macro_expansion_gaps: Vec<SelectedRustMacroExpansionGap>,
        generated_surface_gaps: Vec<SemanticId>,
        retained_gap_frontiers: Vec<SelectedRustGapFrontier>,
        enumeration: Option<(ProjectFile, ResolutionCompletion)>,
        inventory_details: Vec<String>,
        named_reasons: SelectedNamedReasons,
        resolution: FactResolutionAnswer,
        definitions: Vec<CodeUnit>,
        lexical_definitions: Vec<LexicalDefinition>,
        definition_names: Vec<(SemanticId, String)>,
        member_attributions: Vec<SelectedRustMemberAttribution>,
        projection: T,
    ) -> Self {
        Self {
            snapshot_stops: Vec::new(),
            frozen_reasons: Vec::new(),
            gap_origins: Vec::new(),
            call_target_reasons: Vec::new(),
            boundary_import_names,
            boundary_import_witnesses: Vec::new(),
            boundary_import_coordinates: Vec::new(),
            macro_expansion_gaps,
            generated_surface_gaps,
            retained_gap_frontiers,
            enumeration,
            inventory_details,
            has_rust_import_precedence_conflict: false,
            named_reasons,
            resolution,
            definitions,
            definition_sites: Vec::new(),
            lexical_definitions,
            definition_names,
            diagnostic_identities: Vec::new(),
            member_attributions,
            projection,
        }
    }
}

#[doc(hidden)]
pub struct SelectedRustTypeProjection {
    #[doc(hidden)]
    pub diagnostic_identities: Vec<(SemanticId, String)>,
    #[doc(hidden)]
    pub named_reasons: Vec<(&'static str, String)>,
    #[doc(hidden)]
    pub nominal_types: Vec<(SemanticId, SelectedRustSourceDefinition)>,
    #[doc(hidden)]
    pub intrinsic_types: Box<[crate::resolution::FactIntrinsicTypeDescriptor]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedReferenceSourceSite {
    #[doc(hidden)]
    pub reference: SemanticId,
    #[doc(hidden)]
    pub file: ProjectFile,
    #[doc(hidden)]
    pub metadata: Option<FactReferenceSiteMetadata>,
    #[doc(hidden)]
    pub enclosing: Option<Option<CodeUnit>>,
}

impl SelectedReferenceSourceSite {
    #[doc(hidden)]
    pub const fn reference(&self) -> SemanticId {
        self.reference
    }

    #[doc(hidden)]
    pub fn file(&self) -> &ProjectFile {
        &self.file
    }

    #[doc(hidden)]
    pub const fn metadata(&self) -> Option<FactReferenceSiteMetadata> {
        self.metadata
    }

    /// The producer-owned enclosing declaration after parser-unit projection.
    ///
    /// `None` means ownership is unknown or was not requested. `Some(None)`
    /// means the reference has no enclosing unit -- the file root owns it, or
    /// its enclosing declaration is one the parser publishes no `CodeUnit` for,
    /// such as a block-local `fn`. `Some(Some(_))` is one exact declaration.
    #[doc(hidden)]
    pub fn enclosing(&self) -> Option<Option<&CodeUnit>> {
        self.enclosing.as_ref().map(Option::as_ref)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedReferenceSearchAnswer {
    #[doc(hidden)]
    pub answer: ReferenceSearchAnswer,
    #[doc(hidden)]
    pub source_sites: Box<[SelectedReferenceSourceSite]>,
}

impl SelectedReferenceSearchAnswer {
    #[doc(hidden)]
    pub fn answer(&self) -> &ReferenceSearchAnswer {
        &self.answer
    }

    #[doc(hidden)]
    pub fn references(&self) -> &[SemanticId] {
        self.answer.references()
    }

    #[doc(hidden)]
    pub fn completion(&self) -> &ResolutionCompletion {
        self.answer.completion()
    }

    #[doc(hidden)]
    pub fn source_sites(&self) -> &[SelectedReferenceSourceSite] {
        &self.source_sites
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedRustBindingSite {
    #[doc(hidden)]
    pub file: ProjectFile,
    #[doc(hidden)]
    pub metadata: Option<FactReferenceSiteMetadata>,
    #[doc(hidden)]
    pub owner: SelectedRustBindingOwner,
    #[doc(hidden)]
    pub definitions: Box<[SelectedRustBindingDefinition]>,
    #[doc(hidden)]
    pub completion: ResolutionCompletion,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedRustBindingOwner {
    Unknown,
    FileRoot,
    Definition(CodeUnit),
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum SelectedRustBindingDefinition {
    Stable(SemanticId),
}

impl SelectedRustBindingSite {
    #[doc(hidden)]
    pub fn file(&self) -> &ProjectFile {
        &self.file
    }

    #[doc(hidden)]
    pub const fn metadata(&self) -> Option<FactReferenceSiteMetadata> {
        self.metadata
    }

    #[doc(hidden)]
    pub const fn owner(&self) -> &SelectedRustBindingOwner {
        &self.owner
    }

    #[doc(hidden)]
    pub fn definitions(&self) -> &[SelectedRustBindingDefinition] {
        &self.definitions
    }

    #[doc(hidden)]
    pub const fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedRustBindingWorld {
    #[doc(hidden)]
    pub target: SelectedRustBindingDefinition,
    #[doc(hidden)]
    pub sites: Box<[SelectedRustBindingSite]>,
    #[doc(hidden)]
    pub completion: ResolutionCompletion,
}

impl SelectedRustBindingWorld {
    #[doc(hidden)]
    pub const fn target(&self) -> &SelectedRustBindingDefinition {
        &self.target
    }

    #[doc(hidden)]
    pub fn sites(&self) -> &[SelectedRustBindingSite] {
        &self.sites
    }

    #[doc(hidden)]
    pub const fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }
}

/// Request-local named cause records. The canonical semantic is the existing
/// selected-context producer identity, not presentation text or a new public ID.
/// No Debug/serialization or ordering uses this identity.
#[derive(Clone)]
#[doc(hidden)]
pub struct SelectedNamedReason {
    #[doc(hidden)]
    pub identity: SemanticId,
    #[doc(hidden)]
    pub details: (&'static str, String),
}

#[doc(hidden)]
#[derive(Clone, Default)]
pub struct SelectedNamedReasons(#[doc(hidden)] pub Vec<SelectedNamedReason>);

impl std::fmt::Debug for SelectedNamedReasons {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl SelectedNamedReasons {
    pub fn iter(&self) -> impl Iterator<Item = &(&'static str, String)> {
        self.0.iter().map(|record| &record.details)
    }

    /// Preserve distinct causes even when optional evidence renders equally;
    /// repeated observations of the same structured reason remain one cause.
    pub fn deduplicated_details<'a>(
        groups: impl IntoIterator<Item = &'a Self>,
    ) -> Vec<(&'static str, String)> {
        let mut seen = std::collections::HashSet::new();
        let mut details = groups
            .into_iter()
            .flat_map(|group| &group.0)
            .filter(|record| seen.insert((record.details.0, record.identity)))
            .map(|record| record.details.clone())
            .collect::<Vec<_>>();
        // Only public evidence orders presentation; process-local aliases
        // participate solely in the private membership test above.
        details.sort_unstable();
        details
    }

    #[doc(hidden)]
    pub fn push(&mut self, identity: SemanticId, details: (&'static str, String)) {
        self.0.push(SelectedNamedReason { identity, details });
    }

    #[doc(hidden)]
    pub fn into_details(self) -> Vec<(&'static str, String)> {
        self.0.into_iter().map(|record| record.details).collect()
    }
}

impl IntoIterator for SelectedNamedReasons {
    type Item = (&'static str, String);
    type IntoIter = std::vec::IntoIter<Self::Item>;

    fn into_iter(self) -> Self::IntoIter {
        self.into_details().into_iter()
    }
}

/// Whether configuration alone can certify cfg-dependent decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustCfgAuthority {
    Configuration,
    IncompleteBuildScript,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustConfigurationTarget {
    pub manifest_path: String,
    pub target_kind: String,
    pub target_name: String,
    pub cfg_authority: RustCfgAuthority,
    /// The crate topology's premise: a rustflags `--extern` in some build of
    /// this crate may supply an extern name no manifest declares.
    pub extern_prelude_open: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustFileConfigurationTargets {
    pub targets: Vec<RustConfigurationTarget>,
    pub membership_complete: bool,
}

/// Absolute Rust roots retain canonical identity separately from route locations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustAbsoluteRoot {
    Indexed {
        crate_summary: i64,
        consumed: usize,
    },
    /// Edition 2015: the crate root answers, and an active crate-root `use`
    /// binds the name. A caller may expand that import as it would for a
    /// relative path written in the crate root; no other import binds the name
    /// of a leading `::` path.
    CrateRootImport {
        crate_summary: i64,
    },
    /// At least one selected root is a non-standard external dependency.
    External(Vec<String>),
    /// Every selected root took the owner's standard-boundary terminal case.
    /// The path projection remains the same as External for legacy consumers.
    Standard(Vec<String>),
    Unavailable {
        reason: brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop,
        deterministic: bool,
    },
}

/// Selected rename sites together with the frontier's request-local evidence.
pub type RustRowBindingCandidates = (
    Vec<(PathBuf, SelectedSemanticLocator)>,
    crate::resolution::ResolutionCompletion,
);

/// F consumes plural shared session reports directly; point adapters stay outside F.
#[doc(hidden)]
pub type RustReverseConfirmation = ReverseBatch<
    Vec<ReverseSessionReport<SelectedRustReferenceAnswer>>,
    brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit,
>;

/// Borrowed selected source for optional diagnostic decoration. The call scan
/// supplies only sources it already admitted; the renderer performs no I/O.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct SelectedCallDiagnosticSource<'a> {
    pub blob_oid: brokk_bifrost_store_api::Oid,
    pub source: &'a str,
    pub line_starts: &'a [usize],
}

#[doc(hidden)]
pub trait SelectedCallDiagnosticSources {
    fn source(&self, file: &ProjectFile) -> Option<SelectedCallDiagnosticSource<'_>>;
}

impl SelectedCallDiagnosticSources for BTreeMap<ProjectFile, SelectedCallDiagnosticSource<'_>> {
    fn source(&self, file: &ProjectFile) -> Option<SelectedCallDiagnosticSource<'_>> {
        self.get(file).copied()
    }
}

/// The most distinct producer reasons one `diagnostic_read_causes` call
/// projects. Call scans intern reasons by [`SemanticId`] and project unseen
/// ones in pages of at most this many, so retained producer metadata and the
/// projection's SQL bind follow the page size, not the call count (#14457).
#[doc(hidden)]
pub const MAX_CALL_REASONS_PER_PROJECTION: usize = 256;

/// Plain producer records captured before the originating fact operation drops.
/// No reader, session, grant or capability crosses this boundary.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct SelectedCallReason {
    #[doc(hidden)]
    pub semantic: SemanticId,
    #[doc(hidden)]
    pub named: Option<(&'static str, std::sync::Arc<str>)>,
    #[doc(hidden)]
    pub determinism: Option<crate::resolution::ReasonDeterminism>,
    #[doc(hidden)]
    pub service: Option<(String, Vec<SemanticId>)>,
}

impl SelectedCallReason {
    /// Operation-local producer identity; never rendered or persisted here.
    pub fn semantic(&self) -> SemanticId {
        self.semantic
    }

    #[doc(hidden)]
    pub fn translate(
        mut self,
        translation: &impl crate::resolution::ResolutionIdentityTranslation,
    ) -> Self {
        self.semantic = translation.semantic(self.semantic);
        if let Some((_, operands)) = &mut self.service {
            for operand in operands {
                *operand = translation.semantic(*operand);
            }
        }
        self
    }
}

/// The store owns selected TEMP rows, while the engine owns read attribution.
/// Keep a preparation's receipt opaque until a later consumer replays it.
pub trait SelectedMacroFrontierReads: Send + Sync {
    fn capture(
        &self,
        active_model_set_hash: Option<&str>,
        prepare: &mut dyn FnMut() -> Result<SelectedResolutionStageOutcome>,
    ) -> (
        Result<SelectedResolutionStageOutcome>,
        Box<dyn std::any::Any + Send + Sync>,
    );

    fn replay(&self, receipt: &(dyn std::any::Any + Send + Sync));

    fn receipt_bytes(&self, receipt: &(dyn std::any::Any + Send + Sync)) -> usize;

    /// The front's own capture must be complete independently of its consumer.
    fn receipt_is_reusable(
        &self,
        receipt: &(dyn std::any::Any + Send + Sync),
        active_model_set_hash: Option<&str>,
    ) -> bool;

    fn policy_unit_label(&self) -> Option<String>;
}

#[doc(hidden)]
pub enum SelectedResolutionStageOutcome {
    Ready,
    Cancelled,
    Unavailable(SelectedResolutionUnavailable),
    Stale(SelectedResolutionStale),
}

/// Values returned by this callback are provisional. The enclosing selected
/// operation performs the final authority check before publishing them.
#[doc(hidden)]
pub trait SelectedRustForwardQueries {
    /// Project each raw producer reason before public identities collapse.
    /// `reasons` holds at most [`MAX_CALL_REASONS_PER_PROJECTION`] entries.
    fn diagnostic_read_causes(
        &mut self,
        reasons: &[SelectedCallReason],
        sources: &dyn SelectedCallDiagnosticSources,
    ) -> Result<
        Option<
            Vec<(
                SemanticId,
                brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete,
            )>,
        >,
    >;

    /// Canonical declarations and intrinsic names, in input order. None stops
    /// publication; a missing per-item projection remains explicit evidence.
    fn diagnostic_definitions(
        &mut self,
        definitions: &[SemanticId],
    ) -> Result<Option<Vec<SelectedDiagnosticIdentity>>>;

    /// Certify the producer's reference inventory for one admitted source
    /// fragment, including a fragment with no reference rows. This does not
    /// certify typing or invocation applicability of individual references.
    fn reference_inventory_completion(
        &mut self,
        fragment: BindingFragmentId,
    ) -> Result<ResolutionCompletion>;

    /// Resolve one structured locator using the shared fact session.
    ///
    /// The caller owns the metrics sink and must pass a fresh default value for
    /// every locator. A populated sink is rejected before any fact work starts.
    fn resolve_reference(
        &mut self,
        locator: &SelectedSemanticLocator,
        point_metrics: &mut ResolutionBatchMetrics,
    ) -> Result<
        SelectedResolutionOperationOutcome<SelectedResolutionLocated<SelectedRustReferenceAnswer>>,
    >;
}

#[derive(Debug)]
#[doc(hidden)]
pub struct SelectedRustTargetReferences {
    #[doc(hidden)]
    pub target: CodeUnit,
    #[doc(hidden)]
    pub search: SelectedReferenceSearchAnswer,
    #[doc(hidden)]
    pub bindings: Box<[FactReverseReferenceBinding]>,
    /// The persisted gap sites that keep the search's inventory open.
    #[doc(hidden)]
    pub open_sites: Box<[crate::resolution::reference_vocabulary::OpenInventorySite]>,
    /// Set when the target itself is inactive under a satisfiable Rust `#[cfg(...)]`.
    #[doc(hidden)]
    pub inactive_cfg_target: Option<crate::resolution::reference_vocabulary::InactiveCfgSite>,
    /// Candidate caller sites excluded because their Rust `#[cfg(...)]` is inactive (and satisfiable).
    #[doc(hidden)]
    pub inactive_cfg_sites: Box<[crate::resolution::reference_vocabulary::InactiveCfgSite]>,
    #[doc(hidden)]
    pub metrics: FactReverseResolutionMetrics,
}

#[doc(hidden)]
pub enum SelectedRustReverseBatchOutcome {
    Ready(Vec<SelectedRustTargetReferences>),
    Unavailable(SelectedResolutionUnavailable),
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum RustReverseRequest {
    References,
    CallSites,
}

/// One requested reference retains all of its selected root answers.
#[doc(hidden)]
pub enum ReferenceResolution {
    Answered(Vec<SelectedRustCallAnswer>),
    Omitted(ReferenceOmission),
}

/// The call recheck needs the fact answer and its original producer evidence.
#[doc(hidden)]
pub struct SelectedRustCallAnswer {
    pub resolution: FactResolutionAnswer,
    pub reasons: Vec<SelectedCallReason>,
}

#[derive(Clone, Copy, Debug)]
#[doc(hidden)]
pub enum ReferenceOmission {
    UnsupportedContext,
    ReceiverBudget(brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit),
    TimeBudgetExceeded,
}

/// Values returned inside this callback are provisional. Only the enclosing
/// selected operation can authorize publication after its final authority check.
#[doc(hidden)]
pub trait SelectedRustReverseQueries {
    /// Project each raw producer reason before public identities collapse.
    /// `reasons` holds at most [`MAX_CALL_REASONS_PER_PROJECTION`] entries.
    fn diagnostic_read_causes(
        &mut self,
        reasons: &[SelectedCallReason],
        sources: &dyn SelectedCallDiagnosticSources,
    ) -> Result<
        Option<
            Vec<(
                SemanticId,
                brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete,
            )>,
        >,
    >;

    /// Canonical declarations and intrinsic names, in input order. None stops
    /// publication; a missing per-item projection remains explicit evidence.
    fn diagnostic_definitions(
        &mut self,
        definitions: &[SemanticId],
    ) -> Result<Option<Vec<SelectedDiagnosticIdentity>>>;

    /// Whether an implementation member has callers outside the named inverse.
    fn unenumerable_member_dispatch(&mut self, target: &CodeUnit) -> Result<Option<bool>>;
    /// The project's analysis generation, as this operation captured it when
    /// it opened. `finish` checks it again before authorizing publication.
    fn analysis_generation(&self) -> u64;

    /// Enumerate each target's reverse candidates, one set per target in
    /// order. None stops the query; a target without a selected definition
    /// becomes this operation's unavailable outcome.
    fn candidate_sets(&mut self, targets: &[CodeUnit]) -> Result<Option<Vec<ReverseCandidateSet>>>;

    /// Query one batch of targets with the sets `candidate_sets` returned for
    /// them. A set is consumed here without being enumerated again, and may
    /// come from an earlier selected operation.
    fn references_to(
        &mut self,
        targets: &[CodeUnit],
        candidates: &[ReverseCandidateSet],
        request: RustReverseRequest,
    ) -> Result<SelectedRustReverseBatchOutcome>;

    fn rust_cfg_activation_for_caller_under_site_cfg(
        &mut self,
        caller: &std::path::Path,
        condition: &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<(
            brokk_bifrost_rust::selected_context::RustSelectedActivation,
            bool,
        )>,
    >;

    /// The value-namespace reference at a call's callee range in this
    /// selected inventory: the one a forward call edge at that range resolved.
    /// None stops publication.
    fn call_reference_in_file(
        &mut self,
        file: &ProjectFile,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<Option<SemanticId>>;

    /// Resolve canonical occurrences in request order, one slot per reference.
    /// None stops publication; the enclosing operation retains its terminal.
    fn resolve_references(
        &mut self,
        references: &[SemanticId],
    ) -> Result<Option<Vec<ReferenceResolution>>>;

    /// Test hook: actual persisted definition-map loads in this selected
    /// operation. This excludes transient lookups and is not a count of
    /// queried definitions.
    fn definition_mount_read_count(&self) -> usize {
        test_reverse_source_does_not_own_selected_reads()
    }

    /// Test hook: start counting the SQL work of this reverse request.
    fn begin_sql_work_trace(&self) {
        test_reverse_source_does_not_own_selected_reads()
    }

    /// Test hook: the SQL work counted since `begin_sql_work_trace`.
    fn finish_sql_work_trace(&self) -> (usize, usize) {
        test_reverse_source_does_not_own_selected_reads()
    }
}

fn test_reverse_source_does_not_own_selected_reads() -> ! {
    unreachable!("this reverse source does not own a selected SQL reader")
}

/// Analysis outcomes remain typed until the consumer's existing boundary.
#[doc(hidden)]
pub enum ReverseBatch<T, L> {
    Ready(T),
    Bounded(L),
    Stale(SelectedResolutionStale),
    Unavailable(SelectedResolutionUnavailable),
    UnsupportedContext,
    TimeStopped,
    Cancelled {
        stage: ReverseCancellationStage,
        completion: ResolutionCompletion,
    },
}

impl<T, L> ReverseBatch<T, L> {
    /// Build a cancellation stop with the standard incomplete completion.
    pub fn cancelled(stage: ReverseCancellationStage) -> Self {
        Self::Cancelled {
            stage,
            completion: crate::resolution::cancelled_completion(),
        }
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> ReverseBatch<U, L> {
        match self {
            Self::Ready(value) => ReverseBatch::Ready(f(value)),
            Self::Bounded(limit) => ReverseBatch::Bounded(limit),
            Self::Stale(reason) => ReverseBatch::Stale(reason),
            Self::Unavailable(reason) => ReverseBatch::Unavailable(reason),
            Self::UnsupportedContext => ReverseBatch::UnsupportedContext,
            Self::TimeStopped => ReverseBatch::TimeStopped,
            Self::Cancelled { stage, completion } => ReverseBatch::Cancelled { stage, completion },
        }
    }
    pub fn map_limit<M>(self, f: impl FnOnce(L) -> M) -> ReverseBatch<T, M> {
        match self {
            Self::Ready(value) => ReverseBatch::Ready(value),
            Self::Bounded(limit) => ReverseBatch::Bounded(f(limit)),
            Self::Stale(reason) => ReverseBatch::Stale(reason),
            Self::Unavailable(reason) => ReverseBatch::Unavailable(reason),
            Self::UnsupportedContext => ReverseBatch::UnsupportedContext,
            Self::TimeStopped => ReverseBatch::TimeStopped,
            Self::Cancelled { stage, completion } => ReverseBatch::Cancelled { stage, completion },
        }
    }
}

impl<L> From<SelectedResolutionContextValidationOutcome>
    for ReverseBatch<SelectedResolutionContextInputs, L>
{
    /// Convert selected-context validation into its reverse batch outcome.
    fn from(value: SelectedResolutionContextValidationOutcome) -> Self {
        match value {
            SelectedResolutionContextValidationOutcome::Ready(context) => Self::Ready(context),
            SelectedResolutionContextValidationOutcome::Cancelled => {
                Self::cancelled(ReverseCancellationStage::Prepare)
            }
        }
    }
}

impl<L> From<super::ContextRegistrationOutcome> for ReverseBatch<(), L> {
    /// Convert context registration into its reverse batch outcome.
    fn from(value: super::ContextRegistrationOutcome) -> Self {
        match value {
            super::ContextRegistrationOutcome::Ready => Self::Ready(()),
            super::ContextRegistrationOutcome::Cancelled => {
                Self::cancelled(ReverseCancellationStage::Register)
            }
        }
    }
}

impl<T, L> ReverseBatch<T, L> {
    /// Separate a ready value from every outcome that stopped the stage, so a
    /// caller can keep the stop without a payload it does not have.
    pub fn into_stop(self) -> std::result::Result<T, ReverseBatch<std::convert::Infallible, L>> {
        match self {
            Self::Ready(value) => Ok(value),
            Self::Bounded(limit) => Err(ReverseBatch::Bounded(limit)),
            Self::Stale(reason) => Err(ReverseBatch::Stale(reason)),
            Self::Unavailable(reason) => Err(ReverseBatch::Unavailable(reason)),
            Self::UnsupportedContext => Err(ReverseBatch::UnsupportedContext),
            Self::TimeStopped => Err(ReverseBatch::TimeStopped),
            Self::Cancelled { stage, completion } => {
                Err(ReverseBatch::Cancelled { stage, completion })
            }
        }
    }
}

impl<L> ReverseBatch<std::convert::Infallible, L> {
    /// A stop carries no value, so it fits any batch type.
    pub fn widen<T>(self) -> ReverseBatch<T, L> {
        self.map(|never| match never {})
    }
}

impl<T, L> From<SelectedResolutionOperationOutcome<T>> for ReverseBatch<T, L> {
    fn from(value: SelectedResolutionOperationOutcome<T>) -> Self {
        match value {
            SelectedResolutionOperationOutcome::Native(value) => Self::Ready(value),
            SelectedResolutionOperationOutcome::Stale(reason) => Self::Stale(reason),
            SelectedResolutionOperationOutcome::Unavailable(reason) => Self::Unavailable(reason),
            SelectedResolutionOperationOutcome::Cancelled(completion) => Self::Cancelled {
                stage: ReverseCancellationStage::Projection,
                completion,
            },
        }
    }
}

/// Explicit association is retained even when one locator has several meanings.
#[doc(hidden)]
pub enum ReverseSessionReport<A> {
    Found {
        locator: SelectedSemanticLocator,
        meanings: Vec<(SemanticId, Vec<A>)>,
    },
    Missing {
        locator: SelectedSemanticLocator,
    },
    /// The session's receiver budget ran out before this locator finished.
    /// Nothing was proved or refuted for it. Only a session that keeps its
    /// finished locators across a budget stop produces this report.
    Unattempted {
        locator: SelectedSemanticLocator,
        limit: ReceiverBudgetLimit,
    },
}

#[cfg(any(test, feature = "test-support"))]
impl<A> ReverseSessionReport<A> {
    #[doc(hidden)]
    pub fn answers_mut(&mut self) -> impl Iterator<Item = &mut A> {
        let meanings = match self {
            Self::Found { meanings, .. } => meanings.as_mut_slice(),
            Self::Missing { .. } | Self::Unattempted { .. } => &mut [],
        };
        meanings.iter_mut().flat_map(|(_, answers)| answers)
    }
    #[doc(hidden)]
    pub fn into_answers(self) -> impl Iterator<Item = A> {
        let meanings = match self {
            Self::Found { meanings, .. } => meanings,
            Self::Missing { .. } | Self::Unattempted { .. } => Vec::new(),
        };
        meanings.into_iter().flat_map(|(_, answers)| answers)
    }
}

#[derive(Clone, Copy, Debug)]
#[doc(hidden)]
pub enum ReverseCancellationStage {
    File,
    Context,
    Prepare,
    Blueprint,
    Register,
    Locator,
    Projection,
}

pub struct ReverseCandidateSet {
    #[doc(hidden)]
    pub locators: Vec<SelectedSemanticLocator>,
    #[doc(hidden)]
    pub names: Vec<(i64, String, String)>,
    #[doc(hidden)]
    pub completion: ResolutionCompletion,
    /// Relative paths of files whose reference inventory is open in a way
    /// that may name the target, such as an unparsed macro input that spells
    /// it. They nominate no site, but they are candidate files: an answer
    /// admitted to the candidate files must examine their gaps, or it would
    /// certify absence over a region it never read.
    #[doc(hidden)]
    pub open_frontier_paths: Vec<String>,
}

impl ReverseCandidateSet {
    /// Request-local evidence about routes the selected placements cannot prove.
    #[doc(hidden)]
    pub fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }

    #[doc(hidden)]
    pub fn into_seeded_locators(
        mut self,
        seeds: &[SelectedSemanticLocator],
    ) -> Vec<SelectedSemanticLocator> {
        self.locators.extend(seeds.iter().cloned());
        self.locators.sort();
        self.locators.dedup();
        self.locators
    }

    /// The defining file is admitted even if discovery found no references,
    /// and so is every file with an open frontier that may name the target.
    #[doc(hidden)]
    pub fn files<'a>(
        &'a self,
        root: &'a Path,
        target: &'a CodeUnit,
    ) -> impl Iterator<Item = ProjectFile> + 'a {
        std::iter::once(target.source().clone())
            .chain(
                self.locators
                    .iter()
                    .map(move |locator| ProjectFile::new(root, locator.relative_path())),
            )
            .chain(
                self.open_frontier_paths
                    .iter()
                    .map(move |path| ProjectFile::new(root, path)),
            )
    }
}

/// One requested definition and its own answer. An error says why this
/// definition has no source projection and nothing about the others in its
/// request, so a caller chooses what a missing answer withdraws.
#[doc(hidden)]
pub type ProjectedRustSourceDefinition = (
    SemanticId,
    std::result::Result<
        SelectedRustSourceDefinition,
        brokk_bifrost_store_api::selection::MissingDefinitionReason,
    >,
);

#[doc(hidden)]
pub enum SelectedRustSourceDefinitionProjection {
    /// One row for each requested definition, in request order.
    Complete(Vec<ProjectedRustSourceDefinition>),
    Cancelled,
}

/// One worker operation's answer, in flight from the worker thread to the
/// owner that re-interns it. Opaque: only the store that produced it reads it
/// back, in [`RustSelectedOperation::reintern_rust_worker_answer`].
#[doc(hidden)]
pub struct RustWorkerDelivery(Box<dyn std::any::Any + Send>);

impl RustWorkerDelivery {
    #[doc(hidden)]
    pub fn new<T: Send + 'static>(delivery: T) -> Self {
        Self(Box::new(delivery))
    }

    #[doc(hidden)]
    pub fn into_inner<T: 'static>(self) -> T {
        *self
            .0
            .downcast::<T>()
            .expect("a Rust worker delivery is read back as the type it was made from")
    }
}

/// The independent worker readers of one Rust request.
///
/// Each call opens a reader of its own from the owner's captured authority,
/// runs `work` on it, validates it, and hands the answer back for the owner to
/// re-intern. Calls may run on several threads at once. A worker's input
/// lifetime may be shorter than the owner's, which is what lets `work` borrow
/// request-local state.
#[doc(hidden)]
pub trait RustSelectedWorkers<'input>: Sync {
    #[allow(clippy::type_complexity)]
    fn run_worker<'worker>(
        &self,
        cancellation: &CancellationToken,
        work: &mut dyn FnMut(
            &mut dyn RustSelectedOperation<'worker>,
        )
            -> Result<SelectedResolutionOperationOutcome<ErasedWorkerAnswer>>,
    ) -> Result<SelectedResolutionOperationOutcome<RustWorkerDelivery>>
    where
        'input: 'worker;
}

/// The confirmation callback of a reverse request: it runs on worker
/// operations of any input lifetime.
#[doc(hidden)]
pub type RustReverseConfirm<'a> = dyn for<'confirm> Fn(
        &mut dyn RustSelectedOperation<'confirm>,
        &Path,
        &[&SelectedSemanticLocator],
    ) -> Result<RustReverseConfirmation>
    + Sync
    + 'a;

/// Rust questions answered within one selected operation.
#[doc(hidden)]
pub trait RustSelectedOperation<'input>: GraphStageOperation<'input> {
    #[cfg(feature = "test-support")]
    fn selected_type_heads_for_test(
        &self,
    ) -> Option<&dyn crate::resolution::selected_type_reads::SelectedTypeHeadSource> {
        None
    }

    /// The store implements this behind its own `test-support` feature. The
    /// default keeps the trait complete when the store is built without it,
    /// because a dependency's `test-support` feature can be enabled on its own
    /// without enabling the store's.
    fn resolve_rust_assignment_value_bounded(
        &mut self,
        _caller: &std::path::Path,
        _locator: &crate::resolution::SelectedSemanticLocator,
        _budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<
            super::native::NativeAssignmentValueOutcome,
        >,
    > {
        Err(brokk_bifrost_store_api::error::StoreError::new(
            "resolve_rust_assignment_value_bounded requires feature \"test-support\"",
        ))
    }

    /// A retained operation is active only while it lends its selection.
    fn release_rust_operation_activity(&mut self);

    /// Mark this thread as inside a retained Rust operation until the scope
    /// drops. The scope borrows nothing from the operation, so the operation
    /// stays mutable while a holder keeps it.
    fn enter_retained_rust_operation_frame(&self) -> Box<dyn OperationScope>;

    /// Enter a retained frame only when this operation was released and still
    /// needs activity for a borrowed read or resolution call.
    fn enter_retained_rust_operation_frame_if_released(&self) -> Option<Box<dyn OperationScope>>;

    /// Drop dormant operation-local memos after a request made this operation
    /// reusable but idle.
    fn prune_dormant_operation_memos(&mut self);

    /// Resolve a standard macro invocation's identity against this operation.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn standard_macro_identity(
        &self,
        file: &Path,
        syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
        cancellation: &CancellationToken,
        charge: &mut dyn FnMut(usize) -> bool,
        root_prelude: &mut dyn FnMut(
            &Path,
            brokk_bifrost_store_api::Oid,
        ) -> std::result::Result<
            brokk_bifrost_rust::macro_matcher::RootMacroPrelude,
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown,
        >,
        rootless_prelude: &mut dyn FnMut(
        ) -> brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown,
    ) -> Result<
        SelectedResolutionOperationOutcome<
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity,
        >,
    >;

    /// Install the engine's read attribution for reusable Rust frontier work.
    fn install_macro_frontier_reads(&mut self, reads: Box<dyn SelectedMacroFrontierReads + 'input>);

    /// Let this operation's parallel confirmation workers use the installed
    /// reads. Only a caller whose workers run independent whole-blob
    /// partitions opts in.
    fn share_macro_frontier_reads_with_workers(&mut self);

    /// Report the downstream consumer for legacy would-drop diagnostics.
    fn observe_macro_retention_result(&self, complete: bool);

    /// Pure in-memory identity stamp for same-operation memo lookups on this
    /// open operation. `None` means the operation latched a terminal stale
    /// state, the project analysis generation advanced, or the inventory sits
    /// inside an open schema/boundary fence or paused/lost stage.
    fn operation_local_memo_stamp(
        &self,
        project_analysis_generation: u64,
    ) -> Option<brokk_bifrost_store_api::resolution::memo::OperationLocalMemoStamp>;

    /// Pure in-memory read-snapshot epochs
    /// (`binding_transaction_epoch`, `read_snapshot_epoch`) used to detect
    /// whether a promoted request-memo entry crossed a read-transaction
    /// boundary on this operation.
    fn read_snapshot_epochs(&self) -> (u64, u64);

    /// Whether the publication a request-memo entry was promoted from is still
    /// current on this operation.
    fn promoted_publication_remains_current(
        &self,
        expected_data_version: i64,
        expected_snapshot_epochs: (u64, u64),
    ) -> bool;

    /// Clean single-caller macro/workspace TEMP state stamp, or `None` when the
    /// operation is terminally stale or its state is not clean enough to key a
    /// request memo.
    fn request_memo_caller_macro_stage_state(
        &self,
        caller: &Path,
    ) -> Option<brokk_bifrost_store_api::resolution::memo::RequestMemoCallerStageKey>;

    /// Prepare the selected macro frontiers of `files`, latched against this
    /// operation's stage state.
    fn prepare_selected_macro_frontiers_for_files(
        &self,
        files: &[&Path],
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionStageOutcome>;

    /// The worker readers of this request; see [`RustSelectedWorkers`].
    fn rust_workers(&self) -> Box<dyn RustSelectedWorkers<'input> + '_>;

    /// Re-intern one worker answer into this operation's identities.
    fn reintern_rust_worker_answer(
        &self,
        delivery: RustWorkerDelivery,
        cancellation: &CancellationToken,
    ) -> Result<ErasedWorkerAnswer>;

    fn rust_context_for_file(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustFileContextOutcome>;

    fn rust_file_configuration_targets(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<RustFileConfigurationTargets>;

    fn rust_absolute_root(
        &self,
        file: &ProjectFile,
        name: &str,
        namespace: ResolutionNamespace,
        cancellation: &CancellationToken,
    ) -> Result<RustAbsoluteRoot>;

    fn rust_callers_reaching(
        &self,
        callers: &[ProjectFile],
        targets: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<Vec<ProjectFile>>;

    fn selected_rust_import_infos(
        &self,
        file: &ProjectFile,
        cfg_contexts: Option<&[BTreeSet<String>]>,
        cancellation: &CancellationToken,
    ) -> Result<Option<(Oid, Vec<ImportInfo>)>>;

    fn selected_rust_imports_have_cfg(
        &self,
        file: &ProjectFile,
        cancellation: &CancellationToken,
    ) -> Result<bool>;

    fn rust_blob_placement_activity(&self, blobs: &[i64]) -> Result<Vec<(i64, RustBlobActivity)>>;

    fn rust_prelude_for_caller(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<Option<(String, String)>>;

    fn rust_row_binding_candidates(
        &self,
        target: &SelectedRustBindingDefinition,
        extra_names: &[String],
        seeds: &[SelectedSemanticLocator],
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustRowBindingCandidatesOutcome>;

    fn rust_binding_definition_units(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustBindingDefinitionUnitsOutcome>;

    fn locate_rust_definition(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustDefinitionSemanticOutcome>;

    fn locate_rust_binding_definition(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustBindingDefinitionOutcome>;

    #[allow(clippy::type_complexity)]
    fn match_selected_textual_macro(
        &self,
        caller: &Path,
        invocation_start: usize,
        arguments_start: usize,
        name: &str,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<
            std::result::Result<
                brokk_bifrost_rust::macro_matcher::MacroArmMatch,
                brokk_bifrost_rust::macro_matcher::MacroMatchError,
            >,
        >,
    >;

    #[allow(clippy::type_complexity)]
    fn rust_cfg_activation_for_caller_under_site_cfg(
        &self,
        caller: &Path,
        condition: &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<(
            brokk_bifrost_rust::selected_context::RustSelectedActivation,
            bool,
        )>,
    >;

    fn resolve_rust_reference_for_caller_bounded(
        &mut self,
        caller: &Path,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
    ) -> Result<BoundedResolution<SelectedRustCallerReferenceOutcome>>;

    fn resolve_rust_references_for_caller_bounded_per_locator(
        &mut self,
        caller: &Path,
        locators: &[&SelectedSemanticLocator],
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<Vec<BoundedResolution<SelectedRustCallerReferenceOutcome>>>;

    fn resolve_rust_type_for_caller_bounded(
        &mut self,
        caller: &Path,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
    ) -> Result<BoundedResolution<SelectedRustCallerReferenceOutcome<SelectedRustTypeProjection>>>;

    /// Resolve one reference of a rename and project it to its binding site.
    fn resolve_rust_binding_site_for_caller(
        self: Box<Self>,
        caller: &Path,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustCallerReferenceOutcome<SelectedRustBindingSite>>;

    /// The declarations at one declaration range, projected to Rust source
    /// definitions while the lookup's session is open. `None` when the range
    /// is not a declaration route; see
    /// [`SelectedOperation::declaration_at_range_bounded_callback`].
    #[allow(clippy::type_complexity)]
    fn rust_declaration_at_range_bounded(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<
            BoundedResolution<
                SelectedResolutionOperationOutcome<SelectedRustSourceDefinitionProjection>,
            >,
        >,
    >;

    /// Confirm the reverse candidates of one caller root, on a worker
    /// operation.
    fn confirm_rust_reverse_references(
        &mut self,
        root: &Path,
        locators: &[&SelectedSemanticLocator],
        cancellation: &CancellationToken,
    ) -> Result<RustReverseConfirmation>;

    fn finish_rust_row_binding_world(
        self: Box<Self>,
        target: SelectedRustBindingDefinition,
        sites: Vec<SelectedRustBindingSite>,
        completion: ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<SelectedRustBindingWorld>>;

    /// Run `run` over several forward queries sharing one selected context and
    /// fact session; see
    /// [`RustSelectedOperationExt::with_rust_forward_queries_in_session`].
    #[allow(clippy::too_many_arguments)]
    fn with_rust_forward_queries_in_session_callback(
        self: Box<Self>,
        context: SelectedResolutionContextSet,
        crate_keys: &[[u8; 32]],
        files: &[&Path],
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        session: &ResolutionSession,
        run: &mut dyn FnMut(&mut dyn SelectedRustForwardQueries) -> Result<()>,
    ) -> Result<SelectedResolutionOperationOutcome<()>>;

    /// Run `run` over the reverse queries of one selected inventory; see
    /// [`RustSelectedOperationExt::with_rust_row_reverse_queries`]. `frame` is
    /// entered after the operation reached its final address and dropped
    /// before the operation's cleanup.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn with_rust_row_reverse_queries_callback<'a>(
        self: Box<Self>,
        admitted: Option<&'a HashSet<ProjectFile>>,
        advisory_admitted: Option<&'a HashSet<ProjectFile>>,
        cancellation: &'a CancellationToken,
        confirm: &RustReverseConfirm<'_>,
        frame: &mut dyn FnMut(
            &dyn RustSelectedOperation<'input>,
        ) -> Result<Box<dyn OperationScope + 'input>>,
        run: &mut dyn FnMut(&mut dyn SelectedRustReverseQueries) -> Result<()>,
    ) -> Result<SelectedResolutionOperationOutcome<()>>;
}

/// Generic wrappers the object-safe [`RustSelectedOperation`] cannot declare.
#[doc(hidden)]
pub trait RustSelectedOperationExt<'input>: RustSelectedOperation<'input> {
    /// Execute several Rust forward queries through one selected context and
    /// one operation-local fact session. Callback values remain provisional
    /// until selected inventory and overlay authority are revalidated.
    ///
    /// `crate_keys` are the crates that compile `files`, which the caller read
    /// when it built `context`. They bound the mounts this request may bind
    /// into.
    #[allow(clippy::too_many_arguments)]
    fn with_rust_forward_queries_in_session<T>(
        self: Box<Self>,
        context: SelectedResolutionContextSet,
        crate_keys: &[[u8; 32]],
        files: &[&Path],
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        session: &ResolutionSession,
        run: impl FnOnce(&mut dyn SelectedRustForwardQueries) -> Result<T>,
    ) -> Result<SelectedResolutionOperationOutcome<T>> {
        let mut run = Some(run);
        let mut value = None;
        Ok(
            match self.with_rust_forward_queries_in_session_callback(
                context,
                crate_keys,
                files,
                cancellation,
                context_metrics,
                session,
                &mut |queries| {
                    value = Some(run
                        .take()
                        .expect("a forward query callback runs at most once")(
                        queries
                    )?);
                    Ok(())
                },
            )? {
                SelectedResolutionOperationOutcome::Native(()) => {
                    SelectedResolutionOperationOutcome::Native(
                        value.expect("a native forward query run ran its callback"),
                    )
                }
                SelectedResolutionOperationOutcome::Cancelled(c) => {
                    SelectedResolutionOperationOutcome::Cancelled(c)
                }
                SelectedResolutionOperationOutcome::Stale(r) => {
                    SelectedResolutionOperationOutcome::Stale(r)
                }
                SelectedResolutionOperationOutcome::Unavailable(r) => {
                    SelectedResolutionOperationOutcome::Unavailable(r)
                }
            },
        )
    }

    /// Run the reverse queries of one selected inventory. `frame` builds the
    /// caller's read frame once the operation sits at its final address; the
    /// frame drops before the operation's terminal cleanup.
    #[allow(clippy::too_many_arguments)]
    fn with_rust_row_reverse_queries<'a, T, Frame>(
        self: Box<Self>,
        admitted: Option<&'a HashSet<ProjectFile>>,
        advisory_admitted: Option<&'a HashSet<ProjectFile>>,
        cancellation: &'a CancellationToken,
        confirm: impl for<'confirm> Fn(
            &mut dyn RustSelectedOperation<'confirm>,
            &Path,
            &[&SelectedSemanticLocator],
        ) -> Result<RustReverseConfirmation>
        + Sync,
        frame: impl FnOnce(&dyn RustSelectedOperation<'input>) -> Result<Frame>,
        run: impl FnOnce(&mut dyn SelectedRustReverseQueries) -> Result<T>,
    ) -> Result<SelectedResolutionOperationOutcome<T>>
    where
        Frame: OperationScope + 'input,
    {
        let mut run = Some(run);
        let mut frame = Some(frame);
        let mut value = None;
        Ok(
            match self.with_rust_row_reverse_queries_callback(
                admitted,
                advisory_admitted,
                cancellation,
                &confirm,
                &mut |operation| {
                    let frame = frame
                        .take()
                        .expect("a reverse read frame is entered at most once")(
                        operation
                    )?;
                    Ok(Box::new(frame))
                },
                &mut |queries| {
                    value = Some(run
                        .take()
                        .expect("a reverse query callback runs at most once")(
                        queries
                    )?);
                    Ok(())
                },
            )? {
                SelectedResolutionOperationOutcome::Native(()) => {
                    SelectedResolutionOperationOutcome::Native(
                        value.expect("a native reverse query run ran its callback"),
                    )
                }
                SelectedResolutionOperationOutcome::Cancelled(c) => {
                    SelectedResolutionOperationOutcome::Cancelled(c)
                }
                SelectedResolutionOperationOutcome::Stale(r) => {
                    SelectedResolutionOperationOutcome::Stale(r)
                }
                SelectedResolutionOperationOutcome::Unavailable(r) => {
                    SelectedResolutionOperationOutcome::Unavailable(r)
                }
            },
        )
    }
}

impl<'input, T: RustSelectedOperation<'input> + ?Sized> RustSelectedOperationExt<'input> for T {}

pub fn rust_block_local_binding_is_decided(
    definitions: &[CodeUnit],
    lexical: &[LexicalDefinition],
    completion: &ResolutionCompletion,
) -> bool {
    definitions.is_empty()
        && matches!(lexical, [definition]
            if matches!(definition.kind,
                brokk_bifrost_core::analyzer::model::DeclarationKind::BlockLocalItem
                    | brokk_bifrost_core::analyzer::model::DeclarationKind::BlockLocalType))
        && matches!(completion, ResolutionCompletion::Incomplete(reasons)
        if reasons.iter().all(|reason| matches!(
            reason,
            crate::resolution::ResolutionIncompleteReason::UnsupportedSemantic(_) | crate::resolution::ResolutionIncompleteReason::ReceiverSubclassObligation(_)
        )))
}
