//! Analyzer-owned call relations shared by query traversal and LSP call hierarchy.

use std::cell::Cell;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::Mutex;

/// One caller file's speculative native answers, keyed by the exact callee
/// byte range of each retained reverse site. The owning language's
/// `LanguageSupport::prefetch_reverse_call_targets` fills these before the
/// demanding walk asks, so this stays language-neutral.
type PrefetchedOutcome = (
    (usize, usize),
    CallTargetLookupOutcome,
    Option<CompletedExpansion>,
);

#[doc(hidden)]
pub struct PrefetchedCallFile {
    #[doc(hidden)]
    pub source_identity: ContentIdentity,
    #[doc(hidden)]
    pub outcomes: Vec<PrefetchedOutcome>,
    #[doc(hidden)]
    pub work: CallRelationWork,
    #[doc(hidden)]
    pub native_execution_delta: usize,
}

use super::FuzzyResult;
use super::UsageFinder;
use super::UsageHit;
use super::UsageHitKind;
use super::UsageProof;
use super::UsageProofAuthority;
use super::UsageQueryCompletion;
use super::proof_rank;
use brokk_bifrost_core::analyzer::usages::model::CallRelationKind;

use crate::analyzer::common::language_for_file;

use crate::analyzer::content_identity::WorkspaceContentIdentity;

use crate::analyzer::languages::ExternalCalleeFileEvidence;
use crate::analyzer::languages::ExternalCalleeSite;
use crate::analyzer::languages::SourceCallableApplication;
use crate::analyzer::languages::language_support_for_hook;

use crate::analyzer::lexical_definitions::FormalParameterLayout;
use crate::analyzer::lexical_definitions::LexicalDefinition;
use crate::analyzer::lexical_definitions::PythonMethodBinding;
use crate::analyzer::lexical_definitions::formal_parameter_slots;
use crate::analyzer::lexical_definitions::formal_parameter_slots_for_owner_bounded;

use crate::analyzer::read_ledger::ReadLedger;

use crate::analyzer::semantic::ContentIdentity;
use crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity;
use crate::analyzer::semantic::{ProcedureId, SemanticArtifactKey};

use crate::analyzer::structural::FileFacts;

use crate::analyzer::structural::occurrence_rows::OccurrencesCancelled;

use crate::analyzer::structural::reference_edges::{
    EdgeDerivationResult, forward_axis_gate, forward_edges_for_file,
};

use crate::analyzer::structural::resolution::BoundaryStatus;

use crate::analyzer::usages::call_binding::OrdinaryFormalSlots;
use crate::analyzer::usages::call_binding::canonical_parameter_name;

use crate::analyzer::usages::call_shape::call_shapes_in_file;

use crate::analyzer::usages::get_definition::CallApplicationKind;
use crate::analyzer::usages::get_definition::CallSiteSyntax;
use crate::analyzer::usages::get_definition::CallSyntaxKind;
use crate::analyzer::usages::get_definition::CallTargetLookupOutcome;
use crate::analyzer::usages::get_definition::DefinitionLookupOutcome;
use crate::analyzer::usages::get_definition::DefinitionLookupRequest;
use crate::analyzer::usages::get_definition::DefinitionLookupStatus;
use crate::analyzer::usages::get_definition::ExactCallReference;
use crate::analyzer::usages::get_definition::ExactCallReferenceGap;
use crate::analyzer::usages::get_definition::ExactExternalCallProof;
use crate::analyzer::usages::get_definition::GO_MODELED_PACKAGE_CALL_NOT_APPLICABLE_DIAGNOSTIC_KIND;
use crate::analyzer::usages::get_definition::IMPORT_BINDINGS_TRUNCATED_DIAGNOSTIC;
use crate::analyzer::usages::get_definition::LOCAL_VARIABLE_REFERENCE_DIAGNOSTIC_KIND;
use crate::analyzer::usages::get_definition::PARTIAL_IMPORT_BOUNDARY_DIAGNOSTIC;
use crate::analyzer::usages::get_definition::PARTIAL_IMPORT_UNRESOLVED_DIAGNOSTIC;
use crate::analyzer::usages::get_definition::call_reference_ranges_in_tree;
use crate::analyzer::usages::get_definition::call_reference_requires_point_lookup;
use crate::analyzer::usages::get_definition::call_site_syntax_for_reference;
use crate::analyzer::usages::get_definition::exact_call_reference_for_call;
use crate::analyzer::usages::get_definition::is_adjudicated_answer_diagnostic_kind;
use crate::analyzer::usages::get_definition::parse_tree_for_language;
use crate::analyzer::usages::get_definition::range_is_call_keyword_label;
use crate::analyzer::usages::get_definition::resolve_definition_batch_with_source;
use crate::analyzer::usages::get_definition::{
    resolve_call_target_batch_with_source, resolve_call_target_batch_with_source_tree,
};

use crate::analyzer::usages::python_class_hierarchy::PythonHierarchyOutcome;

use crate::analyzer::AnalyzerQueryScope;
use crate::analyzer::CodeUnit;
use crate::analyzer::DispatchExtensibility;
use crate::analyzer::IAnalyzer;
use crate::analyzer::Language;
use crate::analyzer::ProjectFile;
use crate::analyzer::QueryScope;
use crate::analyzer::Range;
use crate::analyzer::capture_query_reads;
use crate::analyzer::replay_query_reads;

use crate::cancellation::CancellationToken;

use crate::hash::HashMap;
use crate::hash::HashSet;

use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::tree_walk::node_for_exact_range_with_step;

use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallArgument {
    pub range: Range,
    pub name: Option<String>,
    pub position: Option<usize>,
    /// Zero-based written position in the call's argument list, counting
    /// positional and keyword arguments in source order. `None` for an
    /// argument with no written argument list, such as a macro-admitted
    /// candidate.
    pub written_position: Option<usize>,
    pub formal_index: Option<usize>,
    pub formal_name: Option<String>,
    pub variadic: bool,
    pub spread: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallSite {
    pub file: ProjectFile,
    pub range: Range,
    pub callee_range: Range,
    pub caller: CodeUnit,
    pub callee: CodeUnit,
    pub kind: CallSyntaxKind,
    pub proof: UsageProof,
    pub receiver: Option<Range>,
    pub arguments: Vec<CallArgument>,
}

/// One exact source-backed call expression. The range covers the complete
/// call expression; the dispatch service derives the precise callee reference
/// through tree-sitter before invoking definition resolution.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct ExactCallLocation {
    #[doc(hidden)]
    pub file: ProjectFile,
    #[doc(hidden)]
    pub call_span: Range,
}

/// One workspace definition retained by exact call-site dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct CallDispatchTarget {
    #[doc(hidden)]
    pub definition: CodeUnit,
    #[doc(hidden)]
    pub proof: UsageProof,
    /// The unique incomplete Java source candidate came from the selected
    /// native operation itself. This provenance permits candidate-local
    /// argument rows while the dispatch frontier remains open.
    #[doc(hidden)]
    pub native_incomplete_source_reason: Option<Box<str>>,
}

/// Keep exact source identity after location-first dispatch. C/C++ declaration
/// and body candidates are related by the structured include graph in the
/// definition resolver; external linkage alone is not a workspace-global
/// identity because one workspace can contain several independently linked
/// binaries or modules.
pub(crate) fn call_dispatch_equivalence_source(
    _analyzer: &dyn IAnalyzer,
    definition: &CodeUnit,
) -> Option<ProjectFile> {
    Some(definition.source().clone())
}

/// A dispatch arm that has no workspace procedure target.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum CallDispatchBoundaryKind {
    /// Resolution proved that the referenced declaration crosses the indexed
    /// workspace boundary, but cannot name an external body. The dotted callee
    /// text is retained when the resolver produced one, so a fully-qualified
    /// unmaterialized external callee can still bind an activated summary (#1978).
    External {
        from_import_boundary: bool,
        callee_text: Option<Box<str>>,
        /// Canonical Java owner proven by the definition resolver to be the
        /// call's type qualifier rather than a runtime receiver. Other
        /// languages and value receivers leave this absent.
        normalized_static_owner: Option<Box<str>>,
        /// Resolver-owned external owner/member identity. This is weaker than
        /// an exact call-shape proof and never mints a semantic target.
        external_callee_identity: Option<ResolverOwnedExternalCalleeIdentity>,
    },
    /// The exact resolver status is retained rather than collapsed into an
    /// empty target list.
    Unresolved(DefinitionLookupStatus),
    /// Resolution remains unproven, but the same structured resolver outcome
    /// retained a canonical callee identity that semantic lowering may be able
    /// to address with an authored model. This never upgrades the status: if
    /// the semantic call shape cannot mint the canonical target, lowering
    /// falls back to the ordinary targetless unresolved boundary.
    UnresolvedWithTarget {
        status: DefinitionLookupStatus,
        callee_text: Box<str>,
        normalized_static_owner: Option<Box<str>>,
    },
    /// A source-backed Go receiver proves an interface selector, but neither
    /// the module census nor an unclosed external interface is exhaustive.
    UnresolvedReason(Box<str>),
    /// Structured declaration/body evidence exists, but no build graph proves
    /// that the retained C/C++ body belongs to this call's link unit.
    UnprovenTargetIdentity,
    /// A candidate set was retained only up to the supplied target bound.
    Truncated,
}

/// A possible runtime target of a call, added by dispatch expansion. Candidates
/// live in [`CallRelationResult::dispatch_candidates`], never in `sites`, so a
/// consumer that reads only `sites` keeps reading static bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchCandidateSite {
    pub site: CallSite,
    pub relation_kind: CallRelationKind,
}

impl DispatchCandidateSite {
    pub fn new(site: CallSite) -> Self {
        assert_eq!(
            site.proof,
            UsageProof::Unproven,
            "a dispatch candidate is never proven: {site:?}"
        );
        Self {
            site,
            relation_kind: CallRelationKind::DispatchCandidate,
        }
    }
}

/// Typed result of resolving one exact call expression.
///
/// `cancelled`, `budget_exhausted`, and `truncated` are deliberately
/// independent. A request can, for example, retain a truncated candidate set
/// because its target budget was exhausted without being cancelled.
#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct CallDispatchLookup {
    #[doc(hidden)]
    pub source_member_evidence: Option<Box<[super::get_definition::SourceMemberCallEvidence]>>,
    #[doc(hidden)]
    pub native_resolution: Option<Box<crate::analyzer::usages::get_definition::NativeResolutionCompletion>>,
    #[doc(hidden)]
    pub model_member_selection: Option<Box<crate::analyzer::store::resolution_operation::native_units::ProjectedNativeModelMemberSelection>>,
    #[doc(hidden)]
    pub status: Option<DefinitionLookupStatus>,
    /// The refined external-root evidence for a
    /// [`DefinitionLookupStatus::UnresolvableImportBoundary`] status, shared
    /// with the resolution trace (#1474). `None` for every other status.
    #[doc(hidden)]
    pub boundary: Option<BoundaryStatus>,
    #[doc(hidden)]
    pub targets: Vec<CallDispatchTarget>,
    #[doc(hidden)]
    pub boundaries: Vec<CallDispatchBoundaryKind>,
    /// The exact resolver proved that a no-definition answer is intentional
    /// (for example a local binder), rather than failing to reach a target.
    #[doc(hidden)]
    pub adjudicated_no_target: bool,
    /// The exact resolver proved this call expression is not an applicable
    /// call at all: its callee names a declaration an activated Go model
    /// publishes, and positive declaration facts rule out a callable with
    /// this argument list. In Go that is a conversion to a modeled type
    /// (`http.HandlerFunc(f)`), so the call expression has no callee and
    /// dispatch is a complete empty target set, not an unreached one.
    #[doc(hidden)]
    pub adjudicated_non_callable: bool,
    /// Receiver-application evidence produced by the same exact language
    /// resolution that populated the dispatch boundaries.
    #[doc(hidden)]
    pub call_application: CallApplicationKind,
    /// Exact call-site dispatch extensibility retained from that same
    /// resolution pass. A language can derive it from the selected declaration
    /// or a nonvirtual receiver origin. Absence is unknown, never implicitly
    /// open or closed.
    #[doc(hidden)]
    pub dispatch_extensibility: Option<DispatchExtensibility>,
    /// Resolver-owned external identity and applicable call shape. Consumers
    /// that mint an external model key must use this proof rather than combine
    /// the boundary spelling with independently lowered receiver or arity
    /// facts.
    #[doc(hidden)]
    pub exact_external_call: Option<ExactExternalCallProof>,
    /// The exact Go receiver type fact identifies an interface. A later
    /// workspace-oracle points-to query may close this receiver over its
    /// exhaustive concrete allocation set.
    #[doc(hidden)]
    pub go_interface_receiver: bool,
    #[doc(hidden)]
    pub go_selector_member: Option<String>,
    /// Exact selector occurrence proven to load a field rather than a method.
    #[doc(hidden)]
    pub member_field_anchor: Option<crate::analyzer::semantic::SourceAnchor>,
    /// Exact method receiver preparation retained from the target resolver.
    #[doc(hidden)]
    pub member_receiver_preparation: Option<crate::analyzer::semantic::MemberReceiverPreparation>,
    /// Whether the selected member belongs directly to the receiver type.
    #[doc(hidden)]
    pub receiver_owner_relation: crate::analyzer::semantic::ReceiverOwnerRelation,
    #[doc(hidden)]
    pub truncated: bool,
    #[doc(hidden)]
    pub cancelled: bool,
    #[doc(hidden)]
    pub budget_exhausted: bool,
    #[doc(hidden)]
    pub diagnostics: Vec<String>,
    /// Kinds of the definition-lookup diagnostics behind `status`, sorted and
    /// deduplicated. An unresolved dispatch boundary names them, so a call that
    /// stays unresolved says which lookup outcome left it so (#4823).
    #[doc(hidden)]
    pub diagnostic_kinds: Vec<Box<str>>,
    #[doc(hidden)]
    pub work: CallRelationWork,
    /// One-time canonicalization work for a language dispatch memo receipt.
    #[doc(hidden)]
    pub receipt_retain_work: crate::analyzer::semantic::SemanticWork,
}

/// One external callable selected by exact call-site dispatch, including the
/// call shape that the language resolver proved for it.
///
/// This is the cross-crate view used by structural selectors. It can only be
/// produced when dispatch has one named external boundary and an exact
/// resolver-owned call proof; incomplete or ambiguous lookups remain absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverOwnedExternalCallDispatch {
    /// Exact selected implicit instance receiver route, when established.
    pub implicit_receiver: bool,
    #[doc(hidden)]
    pub identity: ResolverOwnedExternalCalleeIdentity,
    #[doc(hidden)]
    pub parameter_count: u32,
    #[doc(hidden)]
    pub has_receiver: bool,
    /// A reduced-form extension call: the written receiver value is the
    /// first declared argument, which `parameter_count` counts.
    #[doc(hidden)]
    pub receiver_is_first_argument: bool,
    #[doc(hidden)]
    pub selected_external_descriptor: Option<crate::analyzer::resolution::ExternalMemberIdentity>,
    /// Type arguments bound by the exact selection (receiver type arguments
    /// and the selected method's own type parameters). Absent when selection
    /// used no bindings.
    #[doc(hidden)]
    pub type_argument_bindings: Option<super::get_definition::ExternalCallTypeBindings>,
}

impl ResolverOwnedExternalCallDispatch {
    pub fn identity(&self) -> &ResolverOwnedExternalCalleeIdentity {
        &self.identity
    }

    pub const fn parameter_count(&self) -> u32 {
        self.parameter_count
    }

    pub const fn has_receiver(&self) -> bool {
        self.has_receiver
    }

    pub const fn receiver_is_first_argument(&self) -> bool {
        self.receiver_is_first_argument
    }
}

impl CallDispatchLookup {
    fn resolver_owned_external_call(&self) -> Option<ResolverOwnedExternalCallDispatch> {
        if self.status != Some(DefinitionLookupStatus::Resolved)
            || !self.targets.is_empty()
            || self.boundaries.len() != 1
            || self.cancelled
            || self.truncated
            || self.budget_exhausted
        {
            return None;
        }
        let [
            CallDispatchBoundaryKind::External {
                external_callee_identity: Some(identity),
                ..
            },
        ] = self.boundaries.as_slice()
        else {
            return None;
        };
        let proof = self.exact_external_call.as_ref()?;
        Some(ResolverOwnedExternalCallDispatch {
            implicit_receiver: proof.has_receiver() && proof.implicit_receiver,
            identity: identity.clone(),
            parameter_count: proof.parameter_count(),
            has_receiver: proof.has_receiver(),
            receiver_is_first_argument: proof.call_application()
                == super::get_definition::CallApplicationKind::ExtensionArgument,
            selected_external_descriptor: proof.external_member_identity().cloned(),
            type_argument_bindings: proof.type_argument_bindings.clone(),
        })
    }
}

/// Inputs for a language-owned exact-call dispatch extension. The framework
/// supplies the parsed source call; the registered language adapter decides
/// whether it has a structured special case before generic reference lookup.
#[doc(hidden)]
/// Optional facts of one exact-source file window. The syntax owner keeps
/// the tree identities live for the lifetime of these entries.
#[derive(Default)]
pub struct SpecialDispatchMemos {
    tree: HashMap<usize, Arc<dyn std::any::Any + Send + Sync>>,
    named: HashMap<(usize, String), NamedDispatchMemo>,
}

struct NamedDispatchMemo {
    value: Arc<dyn std::any::Any + Send + Sync>,
    charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}

impl SpecialDispatchMemos {
    pub fn get(&self, tree: &usize) -> Option<&Arc<dyn std::any::Any + Send + Sync>> {
        self.tree.get(tree)
    }

    pub fn insert(&mut self, tree: usize, value: Arc<dyn std::any::Any + Send + Sync>) {
        self.tree.insert(tree, value);
    }

    #[doc(hidden)]
    pub fn named<T: Send + Sync + 'static>(&self, root: usize, name: &str) -> Option<&T> {
        self.named
            .get(&(root, name.to_owned()))?
            .value
            .downcast_ref()
    }

    #[doc(hidden)]
    pub fn insert_named<T: Send + Sync + 'static>(
        &mut self,
        root: usize,
        name: &str,
        value: T,
        payload_bytes: usize,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::retention_budget::AllocationCharge;
        let name = name.to_owned();
        let bytes = payload_bytes
            .saturating_add(allocation_size(
                std::mem::size_of::<T>() + 2 * std::mem::size_of::<usize>(),
            ))
            .saturating_add(allocation_size(name.capacity()))
            .saturating_add(4 * std::mem::size_of::<((usize, String), NamedDispatchMemo)>());
        let charge = AllocationCharge::acquire(budget, bytes);
        if charge.is_charged() {
            self.named.insert(
                (root, name),
                NamedDispatchMemo {
                    value: Arc::new(value),
                    charge,
                },
            );
        }
    }

    #[doc(hidden)]
    pub fn remove_named(&mut self, root: usize, name: &str) {
        self.named.remove(&(root, name.to_owned()));
    }

    fn named_retained_bytes(&self) -> usize {
        self.named
            .values()
            .map(|entry| entry.charge.bytes() as usize)
            .sum()
    }

    fn discard_named(&mut self) {
        self.named = HashMap::default();
    }
}

pub struct CallDispatchLanguageRequest<'a> {
    #[doc(hidden)]
    pub analyzer: &'a dyn IAnalyzer,
    #[doc(hidden)]
    pub token: QueryToken<'a>,
    #[doc(hidden)]
    pub file: &'a ProjectFile,
    #[doc(hidden)]
    pub source: &'a str,
    #[doc(hidden)]
    pub tree: &'a tree_sitter::Tree,
    pub macro_inventory: Option<&'a brokk_bifrost_rust::macro_matcher::MacroDefinitionInventory>,
    #[doc(hidden)]
    pub call_span: &'a Range,
    /// Adapter-authored selection for a call without a written callee.
    #[doc(hidden)]
    pub member_selection: Option<&'a crate::analyzer::semantic::DeferredMemberSelection>,
    #[doc(hidden)]
    pub cancellation: Option<&'a CancellationToken>,
    #[doc(hidden)]
    pub work: CallRelationWork,
    #[doc(hidden)]
    pub special_dispatch_memos: &'a mut SpecialDispatchMemos,
}

use brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxForest;
use brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxStop;

/// One outer request's exact dispatch syntax (#15180).
///
/// A dispatch session parses its whole file for the first call it resolves.
/// `DispatchOracle::resolve_call` opens a session per call, and a typestate
/// compile builds an oracle per operation, so without this memo one compile
/// parsed a file once per dispatched call. The parse depends on the file's
/// path, its language and the exact source only, so within one outer request
/// each file is parsed once.
///
/// The memo is a resource of the outer request, carried to its workers and
/// closed with it. It is not in the analyzer's query-scope memos, which
/// overlapping requests share until the last of them ends. Its entries live
/// in request-private regions of the analyzer owner's retention budget, which
/// invalidate when the request closes or drops; eviction under pressure means
/// another parse.
struct RequestDispatchSyntax {
    /// One region per retention owner; `None` once the request has closed,
    /// so a session still parsing then keeps nothing.
    regions: Mutex<Option<Vec<DispatchSyntaxRegion>>>,
    // How many files were parsed under the memo; no answer depends on it.
    parses: std::sync::atomic::AtomicUsize,
}

type DispatchSyntaxRegion = (
    brokk_bifrost_core::retention_budget::RetentionBudget,
    brokk_bifrost_core::retention_budget::BudgetRegion<
        ParsedDispatchSyntaxKey,
        ParsedDispatchSyntax,
    >,
);

impl Default for RequestDispatchSyntax {
    fn default() -> Self {
        Self {
            regions: Mutex::new(Some(Vec::new())),
            parses: std::sync::atomic::AtomicUsize::default(),
        }
    }
}

impl brokk_bifrost_core::analyzer::outer_request::RequestResource for RequestDispatchSyntax {
    fn close(&self) {
        self.invalidate();
    }
}

impl Drop for RequestDispatchSyntax {
    fn drop(&mut self) {
        self.invalidate();
    }
}

impl RequestDispatchSyntax {
    /// The current outer request's memo; `None` outside a request or once it
    /// has closed.
    fn current() -> Option<Arc<Self>> {
        crate::analyzer::i_analyzer::current_outer_request()?
            .resource::<Self, std::convert::Infallible>(
                brokk_bifrost_core::analyzer::outer_request::RequestEntryKey::DispatchSyntax,
                || Ok(Arc::default()),
            )
            .ok()
    }

    fn invalidate(&self) {
        let closed = self
            .regions
            .lock()
            .expect("request dispatch syntax poisoned")
            .take();
        for (_, region) in closed.into_iter().flatten() {
            region.invalidate_all();
        }
    }

    /// This request's private region of `analyzer`'s retention owner; `None`
    /// when the analyzer has no active query or the request has closed.
    fn region(
        &self,
        analyzer: &dyn IAnalyzer,
    ) -> Option<
        brokk_bifrost_core::retention_budget::BudgetRegion<
            ParsedDispatchSyntaxKey,
            ParsedDispatchSyntax,
        >,
    > {
        let registry = analyzer.owned_lookup_memo()?;
        let budget = registry.owner();
        let mut regions = self
            .regions
            .lock()
            .expect("request dispatch syntax poisoned");
        let regions = regions.as_mut()?;
        if let Some((_, region)) = regions.iter().find(|(owner, _)| owner.ptr_eq(budget)) {
            return Some(region.clone());
        }
        let region = budget.region("request-dispatch-syntax", None);
        regions.push((budget.clone(), region.clone()));
        Some(region)
    }

    /// Keep `parsed` unless the request has closed. The check and the insert
    /// hold the lock `invalidate` takes, so no entry lands after it. A closed
    /// request or a refused admission hands the parse back request-owned.
    fn insert(
        &self,
        region: &brokk_bifrost_core::retention_budget::BudgetRegion<
            ParsedDispatchSyntaxKey,
            ParsedDispatchSyntax,
        >,
        key: ParsedDispatchSyntaxKey,
        parsed: ParsedDispatchSyntax,
    ) -> brokk_bifrost_core::retention_budget::BudgetedValue<ParsedDispatchSyntax> {
        let regions = self
            .regions
            .lock()
            .expect("request dispatch syntax poisoned");
        if regions.is_some() {
            region.insert(key, parsed)
        } else {
            brokk_bifrost_core::retention_budget::BudgetedValue::request_only(parsed)
        }
    }
}

/// Files the current outer request parsed for exact dispatch.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn dispatch_syntax_parses_for_test() -> usize {
    crate::analyzer::i_analyzer::current_outer_request()
        .and_then(|request| {
            request.resource_if_present::<RequestDispatchSyntax>(
                &brokk_bifrost_core::analyzer::outer_request::RequestEntryKey::DispatchSyntax,
            )
        })
        .map_or(0, |memo| {
            memo.parses.load(std::sync::atomic::Ordering::Relaxed)
        })
}

/// One exact source snapshot of a file.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ParsedDispatchSyntaxKey {
    file: ProjectFile,
    language: Language,
    source: ContentIdentity,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for ParsedDispatchSyntaxKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.file.retained_bytes()
    }
}

/// A file's primary tree and the embedded forest parsed from it, with the
/// read receipt of the parse. The entry owns both, and a session borrows them
/// through the budgeted handle it holds. It keeps no source text.
struct ParsedDispatchSyntax {
    primary: tree_sitter::Tree,
    forest: EmbeddedSyntaxForest,
    source_bytes: usize,
    receipt: crate::analyzer::common::QueryCacheBuildReceipt,
}

/// The shared prepared-syntax estimate for the primary tree and for each
/// embedded fragment, as `PreparedMacroSource` charges its trees. That
/// estimate includes the pinned source text, which this entry does not hold,
/// so it errs high.
impl brokk_bifrost_core::retention_budget::RetainedBytes for ParsedDispatchSyntax {
    fn retained_bytes(&self) -> usize {
        use crate::analyzer::tree_sitter_analyzer::prepared_syntax_retained_bytes;
        std::mem::size_of::<Self>()
            + prepared_syntax_retained_bytes(self.source_bytes)
            + self.forest.retained_structure_bytes()
            + self
                .forest
                .trees()
                .iter()
                .map(|fragment| {
                    prepared_syntax_retained_bytes(
                        fragment
                            .range
                            .end_byte
                            .saturating_sub(fragment.range.start_byte),
                    )
                })
                .sum::<usize>()
            + self.receipt.allocated_bytes()
    }
}

/// File-local syntax authority shared by serial and batched exact dispatch.
enum CallDispatchSyntax {
    /// Parsed for this session alone: outside a request, or by a parse the
    /// request may not share.
    Session {
        primary: tree_sitter::Tree,
        forest: EmbeddedSyntaxForest,
    },
    /// A macro language's prepared source and its complete embedded forest.
    Macro {
        source: brokk_bifrost_core::retention_budget::BudgetedValue<
            super::prepared_macro_source::PreparedMacroSource,
        >,
        forest: Arc<EmbeddedSyntaxForest>,
    },
    /// The request's parse of this file. An entry evicted while the session
    /// reads it stays charged to the budget until this handle drops.
    Request(brokk_bifrost_core::retention_budget::BudgetedValue<ParsedDispatchSyntax>),
}

impl CallDispatchSyntax {
    /// The exact dispatch syntax of `file`, parsed once per outer request.
    ///
    /// A language with macro source answers from its own request memo. For
    /// every other language a hit replays the reads of the parse that filled
    /// the entry into the caller's capture. A parse that failed, stopped, or
    /// depended on execution or budget is used once and not published.
    /// Outside a request every call parses.
    fn parse(
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        language: Language,
        source: &str,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Option<Self>, EmbeddedSyntaxStop> {
        let support = crate::analyzer::languages::language_support(language);
        if let Some(support) = support
            && let Some(backing) = support.prepared_macro_source(analyzer, file, cancellation)?
        {
            if backing.prepared.source() != source {
                analyzer.record_query_incomplete(
                    crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                        "prepared source differs from exact dispatch source".into(),
                    ),
                );
                return Ok(None);
            }
            return Self::from_prepared_macro_source(backing).map(Some);
        }
        let memo = RequestDispatchSyntax::current().and_then(|memo| {
            let region = memo.region(analyzer)?;
            let key = ParsedDispatchSyntaxKey {
                file: file.clone(),
                language,
                source: ContentIdentity::hash_bytes(source.as_bytes()),
            };
            Some((memo, region, key))
        });
        let note = |reused: bool| {
            crate::profiling::note_with(|| {
                format!(
                    "call_dispatch.syntax file={file} source_bytes={} reused={reused}",
                    source.len()
                )
            });
        };
        if let Some((memo, region, key)) = &memo {
            if let Some(parsed) = region.get(key) {
                // The parse's reads belong to every session that uses it.
                parsed.receipt.replay();
                note(true);
                return Ok(Some(Self::Request(
                    brokk_bifrost_core::retention_budget::BudgetedValue::Retained(parsed),
                )));
            }
            memo.parses
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        note(false);
        let parse = || -> Result<Option<Self>, EmbeddedSyntaxStop> {
            let Some(primary) = parse_tree_for_language(file, language, source) else {
                return Ok(None);
            };
            if let Some(support) = support
                && let Some(backing) =
                    support.exact_macro_source(&Arc::from(source), &primary, cancellation)?
            {
                return Self::from_prepared_macro_source(backing).map(Some);
            }
            let spec = crate::analyzer::structural_spec_for(language)
                .expect("a parsed language has a structural specification");
            let forest = EmbeddedSyntaxForest::parse(
                spec,
                primary.root_node(),
                source,
                200_000,
                cancellation,
            )?;
            Ok(Some(Self::Session { primary, forest }))
        };
        let Some((memo, region, key)) = memo else {
            return parse();
        };
        let (parsed, receipt) = crate::analyzer::common::capture_query_cache_build(analyzer, parse);
        let publish = receipt.request_memo_admissible()
            && receipt.unattributed_reads() == 0
            && !cancellation.is_some_and(CancellationToken::is_cancelled);
        Ok(match parsed? {
            Some(Self::Session { primary, forest }) if publish => Some(Self::Request(memo.insert(
                &region,
                key,
                ParsedDispatchSyntax {
                    primary,
                    forest,
                    source_bytes: source.len(),
                    receipt,
                },
            ))),
            parsed => parsed,
        })
    }

    fn from_prepared_macro_source(
        source: brokk_bifrost_core::retention_budget::BudgetedValue<
            super::prepared_macro_source::PreparedMacroSource,
        >,
    ) -> Result<Self, EmbeddedSyntaxStop> {
        Ok(Self::Macro {
            forest: source.embedded.clone()?,
            source,
        })
    }

    fn primary(&self) -> &tree_sitter::Tree {
        match self {
            Self::Session { primary, .. } => primary,
            Self::Macro { source, .. } => source.prepared.tree(),
            Self::Request(parsed) => &parsed.primary,
        }
    }

    fn macro_inventory(
        &self,
        tree: &tree_sitter::Tree,
    ) -> Option<&brokk_bifrost_rust::macro_matcher::MacroDefinitionInventory> {
        match self {
            Self::Macro { source, .. } => Some(source.macro_inventory(tree).as_ref()),
            Self::Session { .. } | Self::Request(_) => None,
        }
    }

    fn tree(&self, range: &Range) -> &tree_sitter::Tree {
        let forest = match self {
            Self::Session { forest, .. } => forest,
            Self::Macro { forest, .. } => forest,
            Self::Request(parsed) => &parsed.forest,
        };
        forest.tree_for_range(self.primary(), range.start_byte, range.end_byte)
    }
}

fn stopped_dispatch_syntax(
    stop: &EmbeddedSyntaxStop,
    work: CallRelationWork,
) -> CallDispatchLookup {
    CallDispatchLookup {
        cancelled: matches!(stop, EmbeddedSyntaxStop::Cancelled),
        budget_exhausted: matches!(stop, EmbeddedSyntaxStop::Exceeded),
        diagnostics: vec![format!(
            "exact call dispatch syntax preparation stopped: {stop:?}"
        )],
        work,
        ..CallDispatchLookup::default()
    }
}

enum CallDispatchParse {
    Uninitialized,
    Ready(Result<Option<CallDispatchSyntax>, EmbeddedSyntaxStop>),
}

#[doc(hidden)]
pub type CompletedExpansion = Option<(ExactExternalCallProof, ResolverOwnedExternalCalleeIdentity)>;

/// A serial exact-dispatch session for one immutable source snapshot.
///
/// Parsing is lazy, so merely opening a file window performs no semantic
/// work. The first call that is actually requested pays the source scan and
/// parse; later calls reuse that tree and pay only their own definition
/// lookup. Definition resolution itself stays one-call-at-a-time so
/// cancellation and budget outcomes keep request order.
#[doc(hidden)]
pub struct CallDispatchSession {
    admission: Arc<()>,
    file: ProjectFile,
    exact_source: Arc<str>,
    language: Language,
    parse: CallDispatchParse,
    /// Shared with the parse, and for the same reason: the file-wide owner
    /// proofs classification needs are the same for every call in this window.
    file_evidence: ExternalCalleeFileEvidence,
    /// C/C++ dispatch is requested one source range at a time by the
    /// semantic source projection. Resolve a bounded set of exact call spans
    /// together, then serve the individual projections from this query-local
    /// cache. The cache is deliberately owned by the file session rather than
    /// the analyzer, so it cannot grow with the workspace or cross queries.
    cpp_dispatch_cache: HashMap<(usize, usize), CallDispatchLookup>,
    cpp_dispatch_prefetched: bool,
    /// Whole-call spans the caller announced it will dispatch through this
    /// session. The next call that reaches the definition resolver resolves
    /// their callee ranges in its own batch (see [`Self::expect_calls`]).
    expected_calls: Vec<Range>,
    /// Definition-resolver outcomes by callee byte range, filled by such a
    /// batch for the calls that did not trigger it. Like the C/C++ cache it
    /// is owned by the file session, so it is bounded by the calls one query
    /// announced in one file.
    callee_outcomes: HashMap<(usize, usize), CallTargetLookupOutcome>,
    /// Speculative native answers only. They can be removed without losing
    /// any answer the sequential session itself resolved.
    prefetched_callees: HashSet<(usize, usize)>,
    /// Only completed source-checked worker expansions; absence is explicit.
    prefetched_expansions: HashMap<(usize, usize), CompletedExpansion>,
    /// Whole-file facts a language's special dispatch derives for one call and
    /// reuses for the rest of this session. Owned by the file session rather
    /// than the analyzer, so it cannot grow with the workspace or cross
    /// queries, like `callee_outcomes` above.
    special_dispatch_memos: SpecialDispatchMemos,
}

const MAX_CPP_DISPATCH_PREFETCH_SITES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CallRelationLimits {
    pub max_files: usize,
    pub max_source_bytes: usize,
    /// Maximum dispatch targets per exact call, or syntactic incoming candidates
    /// per incoming-call request. The batched exact-call API applies this to
    /// each call's target arms; the incoming API applies it across selected rows
    /// that have call syntax, before caller admission and site deduplication.
    pub max_candidates: usize,
}

fn unbounded_call_relation_limits(max_files: usize, max_candidates: usize) -> CallRelationLimits {
    CallRelationLimits {
        max_files,
        max_source_bytes: usize::MAX,
        max_candidates,
    }
}

#[doc(hidden)]
pub fn request_for_callee_range(file: &ProjectFile, range: Range) -> DefinitionLookupRequest {
    DefinitionLookupRequest {
        file: file.clone(),
        line: None,
        column: None,
        start_byte: Some(range.start_byte),
        end_byte: Some(range.end_byte),
    }
}

pub use crate::analyzer::semantic::call_relations::CallRelationWork;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallRelationScanLimit {
    Files,
    SourceBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallRelationDiagnosticCode {
    BudgetExhausted,
    /// The supplied file or source-byte scan grant refused required work.
    ScanGrantRefused(CallRelationScanLimit),
    ParseFailed,
    CandidatesOmitted,
    TargetsAmbiguous,
    CandidateLimit,
    AnalysisFailed,
    ExternalBoundary,
    InactiveCfgTarget,
    InactiveCfgSite,
}

/// Presentation coordinates are deliberately excluded from answer identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRelationDiagnosticLocation {
    pub file: ProjectFile,
    pub range: Option<Range>,
}

/// A failure whose upstream API supplies no structured detail. Free text is
/// neither displayed nor treated as semantic evidence (#8407).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallRelationFailure {
    Unavailable,
    Stale,
    StoreError,
    InputUnavailable,
    Upstream { kind: String },
}

/// Portable declaration/name evidence. The payload boundary accepts neither
/// SemanticId nor CodeUnit, so runtime aliases and source positions cannot be
/// retained accidentally in a hashed diagnostic (#8407).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallRelationCanonicalTarget {
    Declaration {
        name: String,
        signature: Option<String>,
        path: String,
    },
    Named {
        name: String,
    },
    /// Structured projection found no declaration or intrinsic name.
    Unavailable,
}
impl From<&CodeUnit> for CallRelationCanonicalTarget {
    fn from(unit: &CodeUnit) -> Self {
        Self::Declaration {
            name: unit.fq_name(),
            signature: unit.signature().map(str::to_owned),
            path: crate::path_utils::rel_path_string(unit.source()),
        }
    }
}
impl CallRelationCanonicalTarget {
    pub fn from_projection(
        definition: &crate::analyzer::store::resolution_operation::native_units::SelectedDiagnosticIdentity,
    ) -> Self {
        use crate::analyzer::store::resolution_operation::native_units::SelectedDiagnosticIdentity;
        match definition {
            SelectedDiagnosticIdentity::Declaration(unit) => unit.into(),
            SelectedDiagnosticIdentity::Lexical {
                canonical_name,
                source_file,
            } => match source_file {
                Some(file) => Self::Declaration {
                    name: canonical_name.clone(),
                    signature: None,
                    path: crate::path_utils::rel_path_string(file),
                },
                None => Self::Named {
                    name: canonical_name.clone(),
                },
            },
            SelectedDiagnosticIdentity::Named { canonical_name } => Self::Named {
                name: canonical_name.clone(),
            },
            SelectedDiagnosticIdentity::Unavailable => Self::Unavailable,
        }
    }
}

/// Aliases are used only while projecting evidence inside the selected query.
/// The returned canonical payloads never retain them.
pub fn call_relation_completion_semantics(
    completion: &brokk_bifrost_store_api::resolution::ResolutionCompletion,
) -> Vec<brokk_bifrost_store_api::resolution::SemanticId> {
    use brokk_bifrost_store_api::resolution::ResolutionCompletion;
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Vec::new();
    };
    let mut semantics = reasons
        .iter()
        .filter_map(|reason| {
            crate::analyzer::store::resolution_operation::native_units::public_reason_details(
                reason,
            )
            .1
        })
        .collect::<Vec<_>>();
    semantics.sort();
    semantics.dedup();
    semantics
}
pub fn call_relation_diagnostic_semantics(
    answer: &crate::analyzer::resolution::fact_resolution::FactResolutionAnswer,
) -> Vec<brokk_bifrost_store_api::resolution::SemanticId> {
    let mut semantics = call_relation_completion_semantics(&answer.call_target_completion());
    semantics.extend_from_slice(answer.binding().targets());
    semantics.extend(
        answer
            .callable_receiver_dispositions()
            .iter()
            .map(|item| item.target()),
    );
    semantics.sort();
    semantics.dedup();
    semantics
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallRelationCompletionReasonKind {
    Cancelled,
    CyclicExpansion,
    CyclicPrefixDependency,
    InconsistentPrecedence,
    OpenBoundary,
    UnsupportedSemantic,
    ReceiverBudgetExhausted,
    TimeBudgetExceeded,
    UnmountedFile,
    ReceiverSubclassObligation,
    Unclassified,
    OverlayFrontierUnknown,
    InactiveCfgTarget,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallRelationCompletionReason {
    pub kind: CallRelationCompletionReasonKind,
    pub target: Option<CallRelationCanonicalTarget>,
    pub boundary: Option<brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus>,
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallRelationCompletion {
    Complete,
    Incomplete(Vec<CallRelationCompletionReason>),
}
impl CallRelationCompletion {
    pub fn from_resolution(
        completion: &brokk_bifrost_store_api::resolution::ResolutionCompletion,
        mut project: impl FnMut(
            brokk_bifrost_store_api::resolution::SemanticId,
        ) -> CallRelationCanonicalTarget,
    ) -> Self {
        use brokk_bifrost_store_api::resolution::ResolutionCompletion;
        use brokk_bifrost_store_api::resolution::ResolutionIncompleteReason;
        let ResolutionCompletion::Incomplete(reasons) = completion else {
            return Self::Complete;
        };
        let mut reasons = reasons
            .iter()
            .map(|reason| {
                use CallRelationCompletionReasonKind as Kind;
                let (kind, semantic, boundary) = match *reason {
                    ResolutionIncompleteReason::Cancelled => (Kind::Cancelled, None, None),
                    ResolutionIncompleteReason::CyclicExpansion(_) => {
                        (Kind::CyclicExpansion, None, None)
                    }
                    ResolutionIncompleteReason::CyclicPrefixDependency(id) => {
                        (Kind::CyclicPrefixDependency, Some(id), None)
                    }
                    ResolutionIncompleteReason::InconsistentPrecedence(id) => {
                        (Kind::InconsistentPrecedence, Some(id), None)
                    }
                    ResolutionIncompleteReason::OpenBoundary { semantic, status } => {
                        (Kind::OpenBoundary, Some(semantic), Some(status))
                    }
                    ResolutionIncompleteReason::StoredGap { semantic: id, .. }
                    | ResolutionIncompleteReason::UnsupportedSemantic(id) => {
                        (Kind::UnsupportedSemantic, Some(id), None)
                    }
                    ResolutionIncompleteReason::ReceiverBudgetExhausted(id) => {
                        (Kind::ReceiverBudgetExhausted, Some(id), None)
                    }
                    ResolutionIncompleteReason::TimeBudgetExceeded(id) => {
                        (Kind::TimeBudgetExceeded, Some(id), None)
                    }
                    ResolutionIncompleteReason::UnmountedFile { .. } => {
                        (Kind::UnmountedFile, None, None)
                    }
                    ResolutionIncompleteReason::ReceiverSubclassObligation(id) => {
                        (Kind::ReceiverSubclassObligation, Some(id), None)
                    }
                    ResolutionIncompleteReason::Unclassified(id) => {
                        (Kind::Unclassified, Some(id), None)
                    }
                    ResolutionIncompleteReason::OverlayFrontierUnknown(id) => {
                        (Kind::OverlayFrontierUnknown, Some(id), None)
                    }
                    ResolutionIncompleteReason::InactiveCfgTarget(id) => {
                        (Kind::InactiveCfgTarget, Some(id), None)
                    }
                };
                CallRelationCompletionReason {
                    kind,
                    target: semantic.map(&mut project),
                    boundary,
                }
            })
            .collect::<Vec<_>>();
        reasons.sort();
        reasons.dedup();
        Self::Incomplete(reasons)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallRelationReceiverChannels {
    None,
    SelfReceiver,
    External,
    SelfAndExternal,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallRelationReceiverGap {
    MissingOrigin,
    UnresolvedReceiver,
    AmbiguousReceiver,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallRelationReceiverDisposition {
    pub target: CallRelationCanonicalTarget,
    pub channels: CallRelationReceiverChannels,
    pub gap: Option<CallRelationReceiverGap>,
}
impl CallRelationReceiverDisposition {
    pub fn from_resolution(
        dispositions: &[crate::analyzer::resolution::fact_resolution::FactCallableReceiverTargetDisposition],
        mut project: impl FnMut(
            brokk_bifrost_store_api::resolution::SemanticId,
        ) -> CallRelationCanonicalTarget,
    ) -> Vec<Self> {
        use crate::analyzer::resolution::fact_resolution::{
            FactCallableReceiverChannels as Channels, FactReferenceReceiverGap as Gap,
        };
        let mut result = dispositions
            .iter()
            .map(|item| Self {
                target: project(item.target()),
                channels: match item.disposition().channels() {
                    Channels::None => CallRelationReceiverChannels::None,
                    Channels::SelfReceiver => CallRelationReceiverChannels::SelfReceiver,
                    Channels::External => CallRelationReceiverChannels::External,
                    Channels::SelfAndExternal => CallRelationReceiverChannels::SelfAndExternal,
                },
                gap: item.disposition().gap().map(|gap| match gap {
                    Gap::MissingOrigin => CallRelationReceiverGap::MissingOrigin,
                    Gap::UnresolvedReceiver => CallRelationReceiverGap::UnresolvedReceiver,
                    Gap::AmbiguousReceiver => CallRelationReceiverGap::AmbiguousReceiver,
                }),
            })
            .collect::<Vec<_>>();
        result.sort();
        result.dedup();
        result
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallRelationInventoryReason {
    AxisUnsupported(brokk_bifrost_core::analyzer::structural::edges::EdgeAxis),
    NoStructuralAdapter,
    UsageListingTruncated,
    UsageAnalysisFailed {
        kind: String,
    },
    Cancelled,
    TimeBudgetExceeded,
    ReceiverBudgetExhausted,
    OccurrenceRowsIncomplete {
        uncovered_roles: Vec<brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole>,
    },
    ReferenceEnumerationIncomplete,
    ForwardResolutionIncomplete,
    ForwardAdmissionIncomplete,
    ForwardMetadataIncomplete,
    InverseIndexReferenceEnumerationIncomplete,
    InverseIndexResolutionIncomplete,
    InverseIndexOpenSite {
        reason_kind: String,
        file: String,
        line: u32,
        macro_name: Option<String>,
    },
    InverseIndexQueryObligationsOutstanding,
    InverseIndexAdmissionIncomplete,
    InverseIndexMetadataIncomplete,
    InverseIndexTargetUncovered,
    SelectedInverseUnavailable {
        kind: String,
    },
    InactiveCfgTarget {
        file: String,
        line: Option<u32>,
        cfg_predicate: String,
    },
}
impl From<&crate::analyzer::structural::reference_edges::EdgeIncompleteReason>
    for CallRelationInventoryReason
{
    fn from(reason: &crate::analyzer::structural::reference_edges::EdgeIncompleteReason) -> Self {
        use crate::analyzer::structural::reference_edges::EdgeIncompleteReason as Reason;
        match reason {
            Reason::AxisUnsupported(axis) => Self::AxisUnsupported(*axis),
            Reason::NoStructuralAdapter => Self::NoStructuralAdapter,
            Reason::UsageListingTruncated => Self::UsageListingTruncated,
            Reason::UsageAnalysisFailed { reason_kind, .. } => Self::UsageAnalysisFailed {
                kind: reason_kind.clone(),
            },
            Reason::Cancelled => Self::Cancelled,
            Reason::TimeBudgetExceeded => Self::TimeBudgetExceeded,
            Reason::ReceiverBudgetExhausted => Self::ReceiverBudgetExhausted,
            Reason::OccurrenceRowsIncomplete { uncovered_roles } => {
                let mut roles = uncovered_roles.clone();
                roles.sort();
                roles.dedup();
                Self::OccurrenceRowsIncomplete {
                    uncovered_roles: roles,
                }
            }
            Reason::ReferenceEnumerationIncomplete => Self::ReferenceEnumerationIncomplete,
            Reason::ForwardResolutionIncomplete => Self::ForwardResolutionIncomplete,
            Reason::ForwardAdmissionIncomplete => Self::ForwardAdmissionIncomplete,
            Reason::ForwardMetadataIncomplete => Self::ForwardMetadataIncomplete,
            Reason::InverseIndexReferenceEnumerationIncomplete => {
                Self::InverseIndexReferenceEnumerationIncomplete
            }
            Reason::InverseIndexResolutionIncomplete => Self::InverseIndexResolutionIncomplete,
            Reason::InverseIndexOpenSite(site) => Self::InverseIndexOpenSite {
                reason_kind: site.reason_kind.clone(),
                file: site.file.clone(),
                line: site.line,
                macro_name: site.macro_name.clone(),
            },
            Reason::InverseIndexQueryObligationsOutstanding => {
                Self::InverseIndexQueryObligationsOutstanding
            }
            Reason::InverseIndexAdmissionIncomplete => Self::InverseIndexAdmissionIncomplete,
            Reason::InverseIndexMetadataIncomplete => Self::InverseIndexMetadataIncomplete,
            Reason::InverseIndexTargetUncovered => Self::InverseIndexTargetUncovered,
            Reason::SelectedInverseIndexUnavailable { reason_kind, .. } => {
                Self::SelectedInverseUnavailable {
                    kind: reason_kind.clone(),
                }
            }
            Reason::InactiveCfgTarget(site) => Self::InactiveCfgTarget {
                file: site.file.clone(),
                line: site.line,
                cfg_predicate: site.cfg_predicate.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallRelationSelectionReason {
    NestedRustOperation,
    CatalogInputUnavailable,
    NativeDemandUnavailable {
        language: String,
        path: String,
    },
    JvmContextUnavailable {
        language: String,
        path: String,
    },
    GoContextUnavailable {
        path: String,
    },
    MissingWorkspaceSnapshot {
        language: String,
    },
    MissingProducerEpoch {
        language: String,
    },
    MissingBlob {
        language: String,
        path: String,
    },
    BlobGenerationMismatch {
        language: String,
        path: String,
    },
    IncompleteParsedBlob {
        language: String,
        path: String,
    },
    MissingInterior {
        language: String,
        path: String,
    },
    IncompleteInterior {
        language: String,
        path: String,
    },
    InteriorOwnershipMismatch {
        language: String,
        path: String,
    },
    MissingTransientReplacement {
        language: String,
        path: String,
    },
    MissingTransientOverlayInput {
        language: String,
        path: String,
    },
    MissingDefinitionUnit {
        reason: CallRelationMissingDefinition,
        language: String,
        path: String,
    },
    NativeContextPublication {
        language: String,
    },
    WorkspaceRevision {
        language: String,
    },
    AnalysisGeneration {
        language: String,
    },
    ProducerEpoch {
        language: String,
    },
    MountInventoryChanged,
    TransientAnalysisGeneration,
    TransientOverlayChanged {
        language: String,
        path: String,
    },
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallRelationMissingDefinition {
    Unprojected {
        paths: Vec<String>,
    },
    Uncertified,
    /// Only fixed language-universe targets, pending the consumer shadow proof.
    Universe,
    Unplaced,
}
impl From<&brokk_bifrost_store_api::selection::SelectedResolutionUnavailable>
    for CallRelationSelectionReason
{
    fn from(reason: &brokk_bifrost_store_api::selection::SelectedResolutionUnavailable) -> Self {
        use brokk_bifrost_store_api::selection::{
            MissingDefinitionReason, SelectedResolutionUnavailable as Reason,
        };
        match reason {
            Reason::NestedRustOperation => Self::NestedRustOperation,
            Reason::CatalogInputUnavailable { .. } => Self::CatalogInputUnavailable,
            Reason::NativeDemandUnavailable {
                storage_language,
                persisted_relative_path,
            } => Self::NativeDemandUnavailable {
                language: storage_language.clone(),
                path: persisted_relative_path.clone(),
            },
            Reason::JvmContextUnavailable {
                storage_language,
                persisted_relative_path,
            } => Self::JvmContextUnavailable {
                language: storage_language.clone(),
                path: persisted_relative_path.clone(),
            },
            Reason::GoContextUnavailable {
                persisted_relative_path,
            } => Self::GoContextUnavailable {
                path: persisted_relative_path.clone(),
            },
            Reason::MissingWorkspaceSnapshot { storage_language } => {
                Self::MissingWorkspaceSnapshot {
                    language: storage_language.clone(),
                }
            }
            Reason::MissingProducerEpoch { storage_language } => Self::MissingProducerEpoch {
                language: storage_language.clone(),
            },
            Reason::MissingBlob {
                storage_language,
                persisted_relative_path,
            } => Self::MissingBlob {
                language: storage_language.clone(),
                path: persisted_relative_path.clone(),
            },
            Reason::BlobGenerationMismatch {
                storage_language,
                persisted_relative_path,
            } => Self::BlobGenerationMismatch {
                language: storage_language.clone(),
                path: persisted_relative_path.clone(),
            },
            Reason::IncompleteParsedBlob {
                storage_language,
                persisted_relative_path,
            } => Self::IncompleteParsedBlob {
                language: storage_language.clone(),
                path: persisted_relative_path.clone(),
            },
            Reason::MissingInterior {
                storage_language,
                persisted_relative_path,
            } => Self::MissingInterior {
                language: storage_language.clone(),
                path: persisted_relative_path.clone(),
            },
            Reason::IncompleteInterior {
                storage_language,
                persisted_relative_path,
            } => Self::IncompleteInterior {
                language: storage_language.clone(),
                path: persisted_relative_path.clone(),
            },
            Reason::InteriorOwnershipMismatch {
                storage_language,
                persisted_relative_path,
            } => Self::InteriorOwnershipMismatch {
                language: storage_language.clone(),
                path: persisted_relative_path.clone(),
            },
            Reason::MissingTransientReplacement {
                storage_language,
                persisted_relative_path,
            } => Self::MissingTransientReplacement {
                language: storage_language.clone(),
                path: persisted_relative_path.clone(),
            },
            Reason::MissingTransientOverlayInput {
                storage_language,
                persisted_relative_path,
            } => Self::MissingTransientOverlayInput {
                language: storage_language.clone(),
                path: persisted_relative_path.clone(),
            },
            Reason::MissingDefinitionUnit {
                reason,
                storage_language,
                persisted_relative_path,
            } => Self::MissingDefinitionUnit {
                reason: match reason {
                    MissingDefinitionReason::UnprojectedDefinition { target_files } => {
                        let mut paths = target_files
                            .iter()
                            .map(|(path, _)| path.clone())
                            .collect::<Vec<_>>();
                        paths.sort();
                        paths.dedup();
                        CallRelationMissingDefinition::Unprojected { paths }
                    }
                    MissingDefinitionReason::UncertifiedDefinition
                    | MissingDefinitionReason::RustPlacementUnpublished => {
                        CallRelationMissingDefinition::Uncertified
                    }
                    MissingDefinitionReason::UniverseDefinition => {
                        CallRelationMissingDefinition::Universe
                    }
                    MissingDefinitionReason::UnplacedDefinition => {
                        CallRelationMissingDefinition::Unplaced
                    }
                },
                language: storage_language.clone(),
                path: persisted_relative_path.clone(),
            },
        }
    }
}
impl From<&brokk_bifrost_store_api::selection::SelectedResolutionStale>
    for CallRelationSelectionReason
{
    fn from(reason: &brokk_bifrost_store_api::selection::SelectedResolutionStale) -> Self {
        use brokk_bifrost_store_api::selection::SelectedResolutionStale as Reason;
        match reason {
            Reason::NativeContextPublication { storage_language } => {
                Self::NativeContextPublication {
                    language: storage_language.clone(),
                }
            }
            Reason::WorkspaceRevision { storage_language } => Self::WorkspaceRevision {
                language: storage_language.clone(),
            },
            Reason::AnalysisGeneration { storage_language } => Self::AnalysisGeneration {
                language: storage_language.clone(),
            },
            Reason::ProducerEpoch { storage_language } => Self::ProducerEpoch {
                language: storage_language.clone(),
            },
            Reason::MountInventoryChanged => Self::MountInventoryChanged,
            Reason::TransientAnalysisGeneration { .. } => Self::TransientAnalysisGeneration,
            Reason::TransientOverlayChanged {
                storage_language,
                persisted_relative_path,
                ..
            } => Self::TransientOverlayChanged {
                language: storage_language.clone(),
                path: persisted_relative_path.clone(),
            },
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CallRelationUsageFailure {
    pub fq_name: String,
    pub strategy: String,
    pub reason_kind: String,
}
impl std::fmt::Debug for CallRelationUsageFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsageAnalysisDiagnostic")
            .field("fq_name", &self.fq_name)
            .field("strategy", &self.strategy)
            .field("reason_kind", &self.reason_kind)
            .finish()
    }
}

/// Typed evidence owned by the producer. No rendered message is an input.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallRelationDiagnosticPayload {
    BudgetOmitted {
        subject: String,
    },
    BudgetFileOmitted,
    IncomingScanGrantRefused {
        target: String,
        path: String,
        limit: CallRelationScanLimit,
    },
    SourceBudgetRefused {
        target: String,
    },
    SourceBudgetTruncated {
        target: String,
    },
    FileBudgetTruncated {
        target: String,
    },
    RetainedCandidates {
        target: String,
        limit: usize,
    },
    NavigationTruncated {
        target: String,
    },
    ParseFailed,
    IndexedSourceUnavailable,
    DeclarationRangeUnavailable {
        target: String,
    },
    OutgoingAmbiguous {
        target: String,
        count: usize,
    },
    OutgoingOmitted {
        target: String,
        count: usize,
    },
    IncomingOmitted {
        target: String,
        count: usize,
    },
    UnprovenOmitted {
        target: String,
        count: usize,
    },
    TooManyCandidates {
        target: String,
        total: usize,
        limit: usize,
    },
    IncomingAmbiguous {
        target: String,
        signature: Option<String>,
    },
    IncomingUnproven {
        target: String,
        signature: Option<String>,
    },
    UsageIncomplete {
        diagnostics: Vec<CallRelationUsageFailure>,
    },
    Failure {
        reason: CallRelationFailure,
    },
    RustInventory {
        completion: CallRelationCompletion,
    },
    RustShape {
        coverage: brokk_bifrost_core::analyzer::structural::callable::CallShapeCoverage,
    },
    GoShape {
        coverage: brokk_bifrost_core::analyzer::structural::callable::CallShapeCoverage,
    },
    RustStructuredReferenceUnavailable,
    RustReferenceUnavailable,
    RustCanonicalOwnerUnavailable,
    RustTargetUnavailable,
    GoStructuredReferenceUnavailable,
    GoSelectedReferenceUnavailable,
    GoCanonicalOwnerUnavailable,
    GoTargetUnavailable,
    GoNoWorkspaceTarget {
        site_kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind,
        namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
        targets: Vec<CallRelationCanonicalTarget>,
        completion: CallRelationCompletion,
    },
    NativeUnavailable {
        reason: CallRelationSelectionReason,
    },
    NativeStale {
        reason: CallRelationSelectionReason,
    },
    RustAmbiguous {
        targets: Vec<CallRelationCanonicalTarget>,
    },
    RustSelectedAmbiguous {
        targets: Vec<CallRelationCanonicalTarget>,
    },
    RustIncomplete {
        completion: CallRelationCompletion,
        receivers: Vec<CallRelationReceiverDisposition>,
    },
    RustSelectedIncomplete {
        completion: CallRelationCompletion,
        receivers: Vec<CallRelationReceiverDisposition>,
    },
    RustExternalTerminal,
    RustCandidateBound {
        limit: usize,
    },
    RustBudget {
        limit: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit,
        work: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork,
    },
    GoBudget {
        limit: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit,
        work: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork,
    },
    RustIncomingBudget {
        limits: CallRelationLimits,
    },
    RustIncomingOmitted {
        lane: String,
        count: usize,
    },
    RustTargetNotCallable {
        target: CallRelationCanonicalTarget,
    },
    GoAmbiguous {
        targets: Vec<CallRelationCanonicalTarget>,
    },
    GoCandidateBound {
        limit: usize,
    },
    GoIncomplete {
        completion: CallRelationCompletion,
        receivers: Vec<CallRelationReceiverDisposition>,
    },
    GoExternalReceiver {
        target: String,
    },
    GoIncomingBudget {
        target: String,
    },
    JavaIncomingBudget {
        target: String,
    },
    RustFactsUnavailable,
    GoFactsUnavailable,
    JavaFactsUnavailable,
    RustOwnerUnavailable {
        enclosing: Option<CallRelationCanonicalTarget>,
    },
    GoOwnerUnavailable {
        enclosing: Option<CallRelationCanonicalTarget>,
    },
    JavaOwnerUnavailable {
        enclosing: Option<CallRelationCanonicalTarget>,
    },
    GoSourceUnavailable,
    GoSourceStale,
    GoStructuralSourceStale,
    JavaSourceUnavailable,
    JavaSourceStale,
    JavaStructuralSourceStale,
    JavaParseFailed,
    JavaDispatchUnenumerable {
        target: String,
    },
    JavaWithoutInvocation {
        target: String,
    },
    JavaBindingCount {
        count: Option<usize>,
        enclosing: Option<CallRelationCanonicalTarget>,
    },
    JavaCallerIncomplete {
        kind: String,
    },
    RustInventoryIncomplete {
        target: String,
        reason: CallRelationInventoryReason,
    },
    GoInventoryIncomplete {
        target: String,
        reason: CallRelationInventoryReason,
    },
    JavaInventoryIncomplete {
        target: String,
        reason: CallRelationInventoryReason,
    },
    RustInactiveCfgTarget {
        target: String,
        file: String,
        line: Option<u32>,
        cfg_predicate: String,
    },
    RustInactiveCfgSite {
        target: String,
        file: String,
        line: Option<u32>,
        cfg_predicate: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallRelationDiagnosticFacts {
    pub subject: String,
    pub scan_limits: Option<CallRelationLimits>,
    pub payload: CallRelationDiagnosticPayload,
    pub omitted_count: Option<usize>,
    pub ambiguous_count: Option<usize>,
    pub configured_limit: Option<usize>,
}

/// Numeric primitives have a fixed byte order and width even on 32-bit hosts.
/// Hash's derive traverses typed variants/fields; no Debug or presentation
/// string participates. Locations cannot cross this boundary (they lack Hash).
struct CallRelationFactHasher(crate::analyzer::canonical_hash::CanonicalHasher);
impl std::hash::Hasher for CallRelationFactHasher {
    fn write(&mut self, bytes: &[u8]) {
        self.0.value(bytes);
    }
    fn write_usize(&mut self, value: usize) {
        self.write(&(value as u64).to_be_bytes());
    }
    fn write_isize(&mut self, value: isize) {
        self.write(&(value as i64).to_be_bytes());
    }
    fn write_u8(&mut self, value: u8) {
        self.write(&value.to_be_bytes());
    }
    fn write_u16(&mut self, value: u16) {
        self.write(&value.to_be_bytes());
    }
    fn write_u32(&mut self, value: u32) {
        self.write(&value.to_be_bytes());
    }
    fn write_u64(&mut self, value: u64) {
        self.write(&value.to_be_bytes());
    }
    fn write_u128(&mut self, value: u128) {
        self.write(&value.to_be_bytes());
    }
    fn write_i8(&mut self, value: i8) {
        self.write(&value.to_be_bytes());
    }
    fn write_i16(&mut self, value: i16) {
        self.write(&value.to_be_bytes());
    }
    fn write_i32(&mut self, value: i32) {
        self.write(&value.to_be_bytes());
    }
    fn write_i64(&mut self, value: i64) {
        self.write(&value.to_be_bytes());
    }
    fn write_i128(&mut self, value: i128) {
        self.write(&value.to_be_bytes());
    }
    fn finish(&self) -> u64 {
        unreachable!("call fact hashing consumes the full SHA-256 digest")
    }
}
impl CallRelationDiagnosticFacts {
    fn answer_digest(&self) -> [u8; 32] {
        let mut hasher =
            CallRelationFactHasher(crate::analyzer::canonical_hash::CanonicalHasher::new(
                b"bifrost-call-diagnostic-facts:v1",
            ));
        std::hash::Hash::hash(self, &mut hasher);
        hasher.0.finish()
    }
}

/// Immutable call evidence. Identity is private execution provenance, never
/// semantic identity or rendered data. The backing owns its existing owner charge.
#[derive(Clone)]
#[doc(hidden)]
pub struct CallRelationRead(std::sync::Arc<CallRelationReadBacking>);
struct CallRelationReadBacking {
    observation: u64,
    read: crate::analyzer::QueryReadIncomplete,
    _charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}
impl CallRelationRead {
    pub fn new(
        read: crate::analyzer::QueryReadIncomplete,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        use brokk_bifrost_core::{
            allocation_size::allocation_size, retention_budget::AllocationCharge,
        };
        static NEXT_OBSERVATION: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let observation = NEXT_OBSERVATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert_ne!(
            observation,
            u64::MAX,
            "call-read observation identity exhausted"
        );
        let bytes = allocation_size(
            std::mem::size_of::<CallRelationReadBacking>() + 2 * std::mem::size_of::<usize>(),
        ) + read.allocated_payload_bytes();
        let charge = AllocationCharge::acquire_required_with_control(budget, bytes);
        Self(std::sync::Arc::new(CallRelationReadBacking {
            observation,
            read,
            _charge: charge,
        }))
    }
    pub fn observation(&self) -> u64 {
        self.0.observation
    }
}
impl std::ops::Deref for CallRelationRead {
    type Target = crate::analyzer::QueryReadIncomplete;
    fn deref(&self) -> &Self::Target {
        &self.0.read
    }
}
impl AsRef<crate::analyzer::QueryReadIncomplete> for CallRelationRead {
    fn as_ref(&self) -> &crate::analyzer::QueryReadIncomplete {
        self
    }
}
impl std::fmt::Debug for CallRelationRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.read.fmt(f)
    }
}
impl PartialEq for CallRelationRead {
    fn eq(&self, other: &Self) -> bool {
        self.0.read == other.0.read
    }
}
impl Eq for CallRelationRead {}
impl PartialEq<crate::analyzer::QueryReadIncomplete> for CallRelationRead {
    fn eq(&self, other: &crate::analyzer::QueryReadIncomplete) -> bool {
        self.as_ref() == other
    }
}

/// Borrowed identity for presentation grouping, independent of read evidence.
#[derive(PartialEq, Eq)]
#[doc(hidden)]
pub struct CallRelationDiagnosticIdentity<'a> {
    code: CallRelationDiagnosticCode,
    facts: &'a CallRelationDiagnosticFacts,
    location: &'a [CallRelationDiagnosticLocation],
    context: &'a str,
    reason_kind: Option<&'a str>,
    semantic_count: Option<usize>,
}
impl std::hash::Hash for CallRelationDiagnosticIdentity<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        (
            self.code,
            self.facts,
            self.context,
            self.reason_kind,
            self.semantic_count,
        )
            .hash(state);
        self.location.len().hash(state);
        for location in self.location {
            (&location.file, location.range).hash(state);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRelationDiagnostic {
    pub code: CallRelationDiagnosticCode,
    pub facts: CallRelationDiagnosticFacts,
    /// Producer read evidence, kept outside the hashable semantic facts.
    /// Distinct native reasons retain their records even when their public
    /// target identities project to the same value.
    pub incomplete_reads: Vec<CallRelationRead>,
    pub location: Vec<CallRelationDiagnosticLocation>,
    pub context: String,
    pub reason_kind: Option<String>,
    pub semantic_count: Option<usize>,
}

// Diagnostics remain sortable for deterministic emission. Debug here is only
// an ordering of typed values, never a source of semantic facts.
impl Ord for CallRelationDiagnostic {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (
            self.code,
            self.message(),
            &self.context,
            &self.reason_kind,
            self.semantic_count,
        )
            .cmp(&(
                other.code,
                other.message(),
                &other.context,
                &other.reason_kind,
                other.semantic_count,
            ))
            .then_with(|| format!("{self:?}").cmp(&format!("{other:?}")))
    }
}
impl PartialOrd for CallRelationDiagnostic {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Construction input keeps presentation coordinates out of semantic payloads.
#[derive(Debug, Clone)]
pub struct LocatedCallRelationDiagnostic {
    payload: CallRelationDiagnosticPayload,
    location: Vec<CallRelationDiagnosticLocation>,
}
impl From<CallRelationDiagnosticPayload> for LocatedCallRelationDiagnostic {
    fn from(payload: CallRelationDiagnosticPayload) -> Self {
        Self {
            payload,
            location: Vec::new(),
        }
    }
}
impl CallRelationDiagnosticPayload {
    pub fn at(self, file: &ProjectFile, range: Option<Range>) -> LocatedCallRelationDiagnostic {
        LocatedCallRelationDiagnostic::from(self).at(file, range)
    }
}
impl LocatedCallRelationDiagnostic {
    pub fn at(mut self, file: &ProjectFile, range: Option<Range>) -> Self {
        self.location.push(CallRelationDiagnosticLocation {
            file: file.clone(),
            range,
        });
        self
    }
    pub fn at_locations(
        mut self,
        locations: impl IntoIterator<Item = CallRelationDiagnosticLocation>,
    ) -> Self {
        self.location.extend(locations);
        self
    }
}

impl CallRelationDiagnostic {
    pub fn new(
        code: CallRelationDiagnosticCode,
        payload: impl Into<LocatedCallRelationDiagnostic>,
        context: String,
    ) -> Self {
        let LocatedCallRelationDiagnostic { payload, location } = payload.into();
        let (omitted_count, ambiguous_count, configured_limit) = match &payload {
            CallRelationDiagnosticPayload::OutgoingAmbiguous { count, .. } => {
                (None, Some(*count), None)
            }
            CallRelationDiagnosticPayload::IncomingAmbiguous { .. } => (
                None,
                Some(
                    location
                        .len()
                        .checked_sub(1)
                        .expect("incoming ambiguity has a target location"),
                ),
                None,
            ),
            CallRelationDiagnosticPayload::OutgoingOmitted { count, .. }
            | CallRelationDiagnosticPayload::IncomingOmitted { count, .. }
            | CallRelationDiagnosticPayload::UnprovenOmitted { count, .. }
            | CallRelationDiagnosticPayload::RustIncomingOmitted { count, .. } => {
                (Some(*count), None, None)
            }
            CallRelationDiagnosticPayload::TooManyCandidates { total, limit, .. } => {
                (Some(total.saturating_sub(*limit)), None, Some(*limit))
            }
            CallRelationDiagnosticPayload::JavaBindingCount { count, .. }
                if code == CallRelationDiagnosticCode::TargetsAmbiguous =>
            {
                (None, *count, None)
            }
            CallRelationDiagnosticPayload::RetainedCandidates { limit, .. }
            | CallRelationDiagnosticPayload::RustCandidateBound { limit }
            | CallRelationDiagnosticPayload::GoCandidateBound { limit } => {
                (None, None, Some(*limit))
            }
            _ => (None, None, None),
        };
        Self {
            code,
            facts: CallRelationDiagnosticFacts {
                subject: context.clone(),
                scan_limits: None,
                payload,
                omitted_count,
                ambiguous_count,
                configured_limit,
            },
            incomplete_reads: Vec::new(),
            location,
            context,
            reason_kind: None,
            semantic_count: None,
        }
    }

    pub fn at(mut self, file: &ProjectFile, range: Option<Range>) -> Self {
        self.location.push(CallRelationDiagnosticLocation {
            file: file.clone(),
            range,
        });
        self
    }

    pub fn with_count(mut self, count: usize) -> Self {
        self.semantic_count = Some(count);
        match self.code {
            CallRelationDiagnosticCode::TargetsAmbiguous => {
                self.facts.ambiguous_count = Some(count)
            }
            _ => self.facts.omitted_count = Some(count),
        }
        self
    }

    pub fn with_incomplete_reads(mut self, reads: Vec<CallRelationRead>) -> Self {
        self.incomplete_reads = reads;
        self.normalize_reads();
        self
    }

    pub fn with_read_causes(
        self,
        reads: Vec<crate::analyzer::QueryReadIncomplete>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        self.with_incomplete_reads(
            reads
                .into_iter()
                .map(|read| CallRelationRead::new(read, budget))
                .collect(),
        )
    }

    pub fn normalize_reads(&mut self) {
        let mut seen = crate::hash::HashSet::default();
        self.incomplete_reads
            .retain(|read| seen.insert(read.observation()));
        self.incomplete_reads
            .sort_by_cached_key(|read| read.answer_order_key());
    }

    pub fn identity(&self) -> CallRelationDiagnosticIdentity<'_> {
        let Self {
            code,
            facts,
            incomplete_reads: _,
            location,
            context,
            reason_kind,
            semantic_count,
        } = self;
        CallRelationDiagnosticIdentity {
            code: *code,
            facts,
            location,
            context,
            reason_kind: reason_kind.as_deref(),
            semantic_count: *semantic_count,
        }
    }

    /// Suppress only replay copies; equal text from distinct observations stays.
    pub fn deduplicate(diagnostics: &mut Vec<Self>) {
        let mut buckets = crate::hash::HashMap::<u64, Vec<usize>>::default();
        let mut output: Vec<Self> = Vec::with_capacity(diagnostics.len());
        for mut diagnostic in diagnostics.drain(..) {
            diagnostic.normalize_reads();
            // Commutative identity fingerprint; no observation affects ordering.
            let reads = diagnostic
                .incomplete_reads
                .iter()
                .fold(0u64, |value, read| {
                    value ^ crate::hash::hash_one(&read.observation())
                });
            let hash = crate::hash::hash_one(&(
                diagnostic.identity(),
                reads,
                diagnostic.incomplete_reads.len(),
            ));
            let candidates = buckets.entry(hash).or_default();
            let incoming = diagnostic
                .incomplete_reads
                .iter()
                .map(CallRelationRead::observation)
                .collect::<crate::hash::HashSet<_>>();
            if candidates.iter().any(|&index| {
                let existing = &output[index];
                diagnostic.identity() == existing.identity()
                    && existing.incomplete_reads.len() == incoming.len()
                    && existing
                        .incomplete_reads
                        .iter()
                        .all(|read| incoming.contains(&read.observation()))
            }) {
                continue;
            }
            candidates.push(output.len());
            output.push(diagnostic);
        }
        output.sort();
        *diagnostics = output;
    }

    pub fn with_scan_limits(mut self, limits: CallRelationLimits) -> Self {
        self.facts.scan_limits = Some(limits);
        self
    }

    pub fn with_limit(mut self, limit: usize) -> Self {
        self.facts.configured_limit = Some(limit);
        self
    }

    pub fn analysis_failed(
        payload: impl Into<LocatedCallRelationDiagnostic>,
        context: String,
        reason_kind: String,
    ) -> Self {
        let mut diagnostic =
            Self::new(CallRelationDiagnosticCode::AnalysisFailed, payload, context);
        diagnostic.reason_kind = Some(reason_kind);
        diagnostic
    }

    pub fn message(&self) -> String {
        let message = self.fact_message();
        if self.incomplete_reads.is_empty() {
            message
        } else {
            let mut kinds = self
                .incomplete_reads
                .iter()
                .map(|read| read.label())
                .collect::<Vec<_>>();
            kinds.sort_unstable();
            kinds.dedup();
            brokk_bifrost_core::bounded_output::bounded_diagnostic_items_with_summary(
                format_args!("{message}; read causes: {:?}", self.incomplete_reads),
                &format!("read_cause_kinds={kinds:?}"),
                format_args!("{message}"),
                self.incomplete_reads.iter(),
            )
        }
    }

    fn fact_message(&self) -> String {
        use CallRelationDiagnosticPayload::*;
        let loc = || {
            self.location
                .first()
                .expect("diagnostic presentation location")
        };
        let range = || loc().range.expect("diagnostic presentation range");
        match &self.facts.payload {
            IncomingScanGrantRefused {
                target,
                path,
                limit,
            } => format!("incoming call scan grant refused {limit:?} for {target} in {path}"),
            BudgetFileOmitted => format!("call relation budget omitted {}", loc().file),
            BudgetOmitted { subject } => format!("call relation budget omitted {subject}"),
            SourceBudgetRefused { target } => format!(
                "call relation source-byte budget refused {} for {target}",
                loc().file.rel_path().display()
            ),
            SourceBudgetTruncated { target } => {
                format!("call relation source-byte budget truncated candidate files for {target}")
            }
            FileBudgetTruncated { target } => {
                format!("call relation file budget truncated candidate files for {target}")
            }
            RetainedCandidates { target, limit } => {
                format!("call relation retained the first {limit} call candidates for {target}")
            }
            NavigationTruncated { target } => {
                format!("call relation target navigation was truncated for {target}")
            }
            ParseFailed => format!("failed to parse {}", loc().file),
            IndexedSourceUnavailable => format!("indexed source is unavailable for {}", loc().file),
            DeclarationRangeUnavailable { target } => {
                format!("declaration range is unavailable for {target}")
            }
            OutgoingAmbiguous { target, count } => format!(
                "call targets for {target} were ambiguous at {count} candidate site{}; all candidates are unproven",
                if *count == 1 { "" } else { "s" }
            ),
            OutgoingOmitted { target, count } => format!(
                "omitted {count} unresolved call candidate{} for {target}",
                if *count == 1 { "" } else { "s" }
            ),
            IncomingOmitted { target, count } => format!(
                "omitted {count} incoming call candidate{} for {target} because exact caller or call syntax was unavailable",
                if *count == 1 { "" } else { "s" }
            ),
            UnprovenOmitted { target, count } => {
                format!("omitted {count} unproven call candidates for {target}")
            }
            TooManyCandidates {
                target,
                total,
                limit,
            } => format!("found {total} call candidates for {target}, retaining the first {limit}"),
            IncomingAmbiguous { target, signature } | IncomingUnproven { target, signature } => {
                let target_file = loc().file.rel_path().to_string_lossy().replace('\\', "/");
                let sites = self
                    .location
                    .iter()
                    .skip(1)
                    .map(|location| {
                        (
                            crate::path_utils::rel_path_string(&location.file),
                            location.range.expect("call range"),
                        )
                    })
                    .collect::<Vec<_>>();
                if matches!(&self.facts.payload, IncomingAmbiguous { .. }) {
                    format!(
                        "incoming call target identity was ambiguous for {target} {signature:?} in {target_file} at {sites:?}; all candidates are unproven"
                    )
                } else {
                    format!(
                        "incoming call target identity was unproven for {target} {signature:?} in {target_file} at {sites:?}"
                    )
                }
            }
            UsageIncomplete { diagnostics } => {
                format!("Usage analysis is incomplete: {diagnostics:?}")
            }
            Failure { reason } => match reason {
                CallRelationFailure::Unavailable => "selected call relation is unavailable".into(),
                CallRelationFailure::Stale => "selected call relation is stale".into(),
                CallRelationFailure::StoreError => "selected call relation failed".into(),
                CallRelationFailure::InputUnavailable => {
                    "call relation input is unavailable".into()
                }
                CallRelationFailure::Upstream { kind } => {
                    format!("call relation analysis failed: {kind}")
                }
            },
            RustInventory { completion } => {
                format!("caller source reference inventory: {completion:?}")
            }
            RustShape { coverage } => format!("call shape is {coverage:?} at {:?}", range()),
            GoShape { coverage } => format!("Go call shape is {coverage:?} at {:?}", range()),
            RustStructuredReferenceUnavailable => {
                format!("call has no structured callee reference at {:?}", range())
            }
            RustReferenceUnavailable => format!("call has no native reference at {:?}", range()),
            RustCanonicalOwnerUnavailable => {
                format!("call has no canonical owner at {:?}", range())
            }
            RustTargetUnavailable => format!(
                "call at {:?} has no complete callable unit projection",
                range()
            ),
            GoStructuredReferenceUnavailable => format!(
                "Go call has no structured callee reference at {:?}",
                range()
            ),
            GoSelectedReferenceUnavailable => {
                format!("call has no selected native reference at {:?}", loc().range)
            }
            GoCanonicalOwnerUnavailable => format!(
                "call has no canonical owner at {}..{}",
                range().start_byte,
                range().end_byte
            ),
            GoTargetUnavailable => format!(
                "call at {}..{} has one or more targets without a callable workspace unit",
                range().start_byte,
                range().end_byte
            ),
            GoNoWorkspaceTarget {
                site_kind,
                namespace,
                targets,
                completion,
            } => format!(
                "call at {}..{} has no workspace target and no exact external proof; site kind {site_kind:?}, namespace {namespace:?}, targets {targets:?}, completion {completion:?}",
                range().start_byte,
                range().end_byte
            ),
            NativeUnavailable { reason } => format!("{reason:?}"),
            NativeStale { reason } => format!("{reason:?}"),
            RustAmbiguous { targets } => format!(
                "native call at {:?} has ambiguous canonical targets: {targets:?}",
                range()
            ),
            RustSelectedAmbiguous { targets } => {
                format!(
                    "selected Rust call for {} at {} {:?} has ambiguous targets: {targets:?}",
                    self.context,
                    crate::path_utils::rel_path_string(&loc().file),
                    range()
                )
            }
            RustIncomplete {
                completion,
                receivers,
            } => format!(
                "call resolution at {:?}: {completion:?}; receiver dispositions: {receivers:?}",
                range()
            ),
            RustSelectedIncomplete {
                completion,
                receivers,
            } => format!(
                "selected Rust call for {} at {} {:?} has incomplete call-target evidence: {completion:?}; receiver dispositions: {receivers:?}",
                self.context,
                crate::path_utils::rel_path_string(&loc().file),
                range()
            ),
            RustExternalTerminal => format!(
                "native call at {:?} reaches a declared external terminal",
                range()
            ),
            RustCandidateBound { .. } => {
                format!("call at {:?} exceeds its candidate bound", range())
            }
            RustBudget { limit, work } => {
                format!("native outgoing resolution exceeded {limit:?} after {work:?}")
            }
            GoBudget { limit, work } => {
                format!("native Go outgoing resolution exceeded {limit:?} after {work:?}")
            }
            RustIncomingBudget { limits } => {
                format!("selected Rust incoming call projection exceeded limits {limits:?}")
            }
            RustIncomingOmitted { lane, count } => format!(
                "{count} incoming call sites kept unproven because the {lane} budget stopped their binding recheck"
            ),
            RustTargetNotCallable { target } => {
                format!("native call target is not callable: {target:?}")
            }
            GoAmbiguous { targets } => format!(
                "Go call at {}..{} has ambiguous canonical targets: {targets:?}",
                range().start_byte,
                range().end_byte
            ),
            GoCandidateBound { .. } => format!(
                "Go call at {}..{} exceeds its candidate bound",
                range().start_byte,
                range().end_byte
            ),
            GoIncomplete {
                completion,
                receivers,
            } => format!(
                "call resolution at {}..{}: {completion:?}; receiver dispositions: {receivers:?}",
                range().start_byte,
                range().end_byte
            ),
            GoExternalReceiver { target } => {
                format!("external Go receiver member {target} has no indexed declaration")
            }
            GoIncomingBudget { target } => {
                format!("native Go incoming-call budget omitted {target}")
            }
            JavaIncomingBudget { target } => {
                format!("native Java incoming-call budget omitted {target}")
            }
            RustFactsUnavailable => {
                format!("structured Rust facts are unavailable in {}", loc().file)
            }
            GoFactsUnavailable => {
                format!("Go structural call facts are unavailable: {}", loc().file)
            }
            JavaFactsUnavailable => {
                format!("Java structural call facts are unavailable: {}", loc().file)
            }
            RustOwnerUnavailable { enclosing }
            | GoOwnerUnavailable { enclosing }
            | JavaOwnerUnavailable { enclosing } => {
                let language = match &self.facts.payload {
                    RustOwnerUnavailable { .. } => "Rust",
                    GoOwnerUnavailable { .. } => "Go",
                    _ => "Java",
                };
                format!(
                    "selected {language} call at {} {:?} has no callable owner; enclosing: {enclosing:?}",
                    crate::path_utils::rel_path_string(&loc().file),
                    range()
                )
            }
            GoSourceUnavailable => {
                format!("selected Go call source is unavailable: {}", loc().file)
            }
            GoSourceStale => format!("selected Go call source changed: {}", loc().file),
            GoStructuralSourceStale => {
                format!("selected Go structural source changed: {}", loc().file)
            }
            JavaSourceUnavailable => {
                format!("selected Java call source is unavailable: {}", loc().file)
            }
            JavaSourceStale => format!("selected Java call source changed: {}", loc().file),
            JavaStructuralSourceStale => {
                format!("selected Java structural source changed: {}", loc().file)
            }
            JavaParseFailed => format!("cannot parse selected Java call source: {}", loc().file),
            JavaDispatchUnenumerable { target } => {
                format!("Java dispatch can reach {target} without a selected inverse row")
            }
            JavaWithoutInvocation { target } => {
                format!("no projected Java invocation certifies callers of {target}")
            }
            JavaBindingCount { count, enclosing } => format!(
                "selected Java binding target count is {count:?} at {} {:?}; enclosing: {enclosing:?}",
                crate::path_utils::rel_path_string(&loc().file),
                range()
            ),
            JavaCallerIncomplete { kind } => format!(
                "Java caller identity is incomplete at {:?}: {kind}",
                range()
            ),
            RustInventoryIncomplete { target, reason } => format!(
                "selected Rust reverse call inventory for {target} is incomplete: {reason:?}"
            ),
            GoInventoryIncomplete { target, reason } => format!(
                "selected Go incoming-call inventory is incomplete for {target}: {reason:?}"
            ),
            JavaInventoryIncomplete { target, reason } => format!(
                "selected Java incoming-call inventory is incomplete for {target}: {reason:?}"
            ),
            RustInactiveCfgTarget {
                target,
                file,
                line,
                cfg_predicate,
            } => {
                let loc = match line {
                    Some(l) => format!("{file}:{l}"),
                    None => file.clone(),
                };
                format!(
                    "target {target} is inactive under the selected Rust cfg (#[cfg({cfg_predicate})] at {loc}); callers under that configuration were not enumerated"
                )
            }
            RustInactiveCfgSite {
                target,
                file,
                line,
                cfg_predicate,
            } => {
                let loc = match line {
                    Some(l) => format!("{file}:{l}"),
                    None => file.clone(),
                };
                format!(
                    "candidate call site to {target} at {loc} is inactive under the selected Rust cfg (#[cfg({cfg_predicate})])"
                )
            }
        }
    }
}

/// Coverage of the candidate inventory, independent of candidate binding proof.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CallerInventoryCoverage {
    #[default]
    Unknown,
    Complete,
    Incomplete,
}

/// A refused admission, separate from work that was actually performed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallRelationBudgetRefusal {
    Files {
        consumed: usize,
        limit: usize,
    },
    SourceBytes {
        consumed: usize,
        attempted: usize,
        limit: usize,
    },
    Candidates {
        consumed: usize,
        limit: usize,
    },
}

impl CallRelationBudgetRefusal {
    /// Name the first zero admission allowance before a provider starts work.
    pub fn preflight(limits: CallRelationLimits) -> Option<Self> {
        if limits.max_files == 0 {
            Some(Self::Files {
                consumed: 0,
                limit: 0,
            })
        } else if limits.max_source_bytes == 0 {
            Some(Self::SourceBytes {
                consumed: 0,
                attempted: 0,
                limit: 0,
            })
        } else if limits.max_candidates == 0 {
            Some(Self::Candidates {
                consumed: 0,
                limit: 0,
            })
        } else {
            None
        }
    }

    /// Keep one real refusal per dimension; later files need not grow telemetry.
    pub fn record(self, refusals: &mut Vec<Self>) {
        if !refusals
            .iter()
            .any(|known| std::mem::discriminant(known) == std::mem::discriminant(&self))
        {
            refusals.push(self);
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CallRelationResult {
    /// Complete means every site in the analyzed workspace sources that could
    /// call the selected target was enumerated. Callers outside those sources
    /// are not counted: an entry point such as Rust `main`, a `#[no_mangle]`
    /// `extern "C"` function, a test function, or a Go `init`, `//export` or
    /// `TestX` function has no named caller and can still be Complete.
    pub caller_inventory: CallerInventoryCoverage,
    pub sites: Vec<CallSite>,
    pub dispatch_candidates: Vec<DispatchCandidateSite>,
    /// Exact source sites whose target is a named external terminal leaf.
    pub external_terminal_sites: Vec<(ProjectFile, Range)>,
    pub truncated: bool,
    pub cancelled: bool,
    pub diagnostics: Vec<CallRelationDiagnostic>,
    /// The authority of the producer that answered, so a consumer can tell an
    /// incompleteness diagnostic that reports a gap in a certified inventory
    /// from one a legacy resolver has always reported alongside a usable list.
    /// The engine below answers as [`UsageProofAuthority::Legacy`]; a
    /// registered provider's answer is stamped with that provider's authority.
    pub proof_authority: UsageProofAuthority,
    pub work: CallRelationWork,
    /// Request-local telemetry; a refusal need not consume any work.
    pub budget_refusals: Vec<CallRelationBudgetRefusal>,
}

impl CallRelationResult {
    /// Adds a dispatch candidate unless `sites` already holds a static binding
    /// for the same call and target: the static binding wins.
    pub fn push_dispatch_candidate(&mut self, candidate: DispatchCandidateSite) {
        let candidate_site = &candidate.site;
        if self.sites.iter().any(|site| {
            site.file == candidate_site.file
                && site.range == candidate_site.range
                && site.callee == candidate_site.callee
        }) {
            return;
        }
        self.dispatch_candidates.push(candidate);
    }

    /// A scan provider, rather than a downstream consumer, refused the grant.
    pub fn scan_grant_refused(&self) -> bool {
        self.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic.code,
                CallRelationDiagnosticCode::ScanGrantRefused(_)
            )
        })
    }
}

impl CallRelationResult {
    /// A bounded outgoing session stopped on a budget. Keep the sites finished
    /// before the stop (`selected` carries them when the walk reached its end),
    /// mark the result truncated and add the typed `failure` diagnostic. A stop
    /// that left no native value keeps only the failure.
    pub fn budget_stopped<E>(
        selected: Result<
            brokk_bifrost_store_api::selection::SelectedResolutionOperationOutcome<
                CallRelationResult,
            >,
            E,
        >,
        mut failure: CallRelationResult,
    ) -> CallRelationResult {
        use brokk_bifrost_store_api::selection::SelectedResolutionOperationOutcome::Native;
        let mut kept = match selected {
            Ok(Native(partial)) => partial,
            _ => CallRelationResult::default(),
        };
        kept.truncated = true;
        kept.diagnostics.append(&mut failure.diagnostics);
        CallRelationDiagnostic::deduplicate(&mut kept.diagnostics);
        kept
    }
}

impl CallRelationResult {
    /// Only cap-bearing evidence records the scan grant. Ordinary complete
    /// answers remain independent of unused allowance.
    pub fn with_diagnostic_limits(mut self, limits: CallRelationLimits) -> Self {
        for diagnostic in &mut self.diagnostics {
            if matches!(
                diagnostic.code,
                CallRelationDiagnosticCode::BudgetExhausted
                    | CallRelationDiagnosticCode::ScanGrantRefused(_)
                    | CallRelationDiagnosticCode::CandidateLimit
            ) {
                diagnostic.facts.scan_limits = Some(limits);
            }
        }
        self
    }
}

/// A language-owned call relation authority. Once registered, both directions
/// use this provider exclusively, including incomplete and terminal outcomes.
#[doc(hidden)]
pub trait CallRelationProvider: Send + Sync {
    /// Structural opt-in for forward incoming projection in one entered file.
    fn supports_incoming_in_file(&self) -> bool {
        false
    }

    /// Whether this provider's proof tiers are authoritative. Every answer it
    /// returns is stamped with this value, so no construction site inside a
    /// provider can forget it.
    fn proof_authority(&self) -> UsageProofAuthority;

    fn incoming(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CallRelationResult;

    fn outgoing(
        &self,
        analyzer: &dyn IAnalyzer,
        caller: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CallRelationResult;

    /// Incoming calls to each of `targets` from `file`, whose forward edges are
    /// `forward`, one result per target in order. Every target has
    /// already passed the request preflight. `None` means the language has no
    /// in-file form, so a consumer keeps the whole-workspace relation. An
    /// implementation projects through the same language rules as `incoming`;
    /// see `native_incoming::project_in_file_incoming`. The limits cover the
    /// total reported work across all targets, not each target independently.
    fn incoming_in_file(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _forward: &EdgeDerivationResult,
        _targets: &[CodeUnit],
        _limits: CallRelationLimits,
        _cancellation: Option<&CancellationToken>,
    ) -> Option<Vec<CallRelationResult>> {
        None
    }

    /// Resolve a language-specific exact call shape before the framework's
    /// ordinary callee-reference route. `None` leaves generic dispatch in
    /// charge; `Some` is the language adapter's complete answer.
    fn dispatch_special_call_site(
        &self,
        _request: CallDispatchLanguageRequest<'_>,
    ) -> Option<CallDispatchLookup> {
        None
    }
}

/// Domain for the digest of one call-relation answer.
const CALL_RELATION_ANSWER_DOMAIN: &[u8] = b"bifrost-read-ledger:call-relation-answer:v3";

/// Record the callers or callees answer for one declaration.
///
/// This is the funnel behind the `callers` and `callees` steps and behind
/// every other consumer of the call relation, so recording here covers the
/// request-scoped memo above it too: a memo hit means the funnel was crossed
/// earlier in the same request, which already recorded the key.
///
/// The two directions record two kinds -- [`LookupKind::Callers`] and
/// [`LookupKind::Callees`] -- because verification replays the funnel a kind
/// names, and a kind that named both this relation and the usage finder could
/// never be replayed: the two answer the same subject with different digests.
fn record_call_relation_read(
    analyzer: &dyn IAnalyzer,
    kind: crate::analyzer::read_ledger::LookupKind,
    subject: &CodeUnit,
    result: &CallRelationResult,
) {
    if !crate::analyzer::read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
        return;
    }
    record_call_relation_identity(
        analyzer,
        kind,
        subject,
        result,
        call_relation_answer_digest(result),
    );
}

fn record_call_relation_identity(
    analyzer: &dyn IAnalyzer,
    kind: crate::analyzer::read_ledger::LookupKind,
    subject: &CodeUnit,
    result: &CallRelationResult,
    identity: crate::analyzer::semantic::StableDigest,
) {
    if !crate::analyzer::read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
        return;
    }
    for site in &result.sites {
        crate::analyzer::record_position_read(analyzer, &site.file);
    }
    for candidate in &result.dispatch_candidates {
        crate::analyzer::record_position_read(analyzer, &candidate.site.file);
    }
    for (file, _) in &result.external_terminal_sites {
        crate::analyzer::record_position_read(analyzer, file);
    }
    // Semantic call answers ignore coordinates. A consumer retaining rendered
    // diagnostic coordinates still owes the same presentation read as a site.
    for location in result
        .diagnostics
        .iter()
        .flat_map(|diagnostic| &diagnostic.location)
    {
        if location.range.is_some() {
            crate::analyzer::record_position_read(analyzer, &location.file);
        }
    }
    analyzer.record_read(crate::analyzer::read_ledger::ReadKey::lookup(
        kind,
        crate::analyzer::read_ledger::LookupQuestion::declaration(subject),
        identity,
    ));
}

/// Canonical outgoing result and its actual computation receipt. This is not
/// an additional memo: lower owners retain and replay their own receipts.
struct OutgoingCallAnswer {
    relation: CallRelationResult,
    computation: Option<crate::analyzer::i_analyzer::QueryReadReceipt>,
    identity: Option<crate::analyzer::semantic::StableDigest>,
    owned_completion: bool,
}

pub(crate) enum OutgoingReplay {
    Identity(
        crate::analyzer::semantic::StableDigest,
        crate::analyzer::query_content::CauseCoverage,
    ),
    Unavailable,
}

fn outgoing_answer_identity(
    result: &CallRelationResult,
    completion: &crate::analyzer::query_content::CapturedCompletion,
    keys: &[crate::analyzer::ReadKey],
) -> (crate::analyzer::semantic::StableDigest, bool) {
    use crate::analyzer::canonical_hash::CanonicalHasher;
    use crate::analyzer::read_ledger::ReadKey;
    // Build only for lookup gaps, then reuse across their distinct spans. A
    // bucket is usable exactly when all matching keys have the same digest.
    let file_anchors = std::cell::LazyCell::new(|| {
        let mut anchors = HashMap::default();
        let mut seen = HashSet::default();
        for key in keys {
            if let ReadKey::File {
                language, rel_path, ..
            } = key
                && seen.insert(key)
            {
                let digest = key.canonical_digest();
                let anchor = anchors
                    .entry((*language, rel_path.as_ref()))
                    .or_insert(Some(digest));
                if *anchor != Some(digest) {
                    *anchor = None;
                }
            }
        }
        anchors
    });
    let mut projections = Vec::new();
    let mut owned = completion.coverage.is_owned();
    for owner in completion.coverage.owners() {
        let reason = owner.reason();
        let mut gap = CanonicalHasher::new(b"bifrost-outgoing-owned-gap:v1");
        gap.field("owner", owner.semantic_key().as_bytes());
        gap.field("cause", reason.label().as_bytes());
        if let Some(lookup) = reason.lookup_provenance() {
            let path = crate::path_utils::rel_path_string(&lookup.file);
            gap.field("path", path.as_bytes());
            gap.field("name", lookup.name.as_bytes());
            gap.field("tier", lookup.tier.as_bytes());
            gap.field("start", &(lookup.byte_span.start as u64).to_be_bytes());
            gap.field("end", &(lookup.byte_span.end as u64).to_be_bytes());
            if let Some(Some(anchor)) = file_anchors.get(&(lookup.file.language(), path.as_str())) {
                gap.field("source", anchor.as_bytes());
            } else {
                owned = false;
                gap.field("source", b"unavailable");
            }
        } else {
            // A typed gap without its actual lookup/source binding is not a
            // certificate for this caller's answer.
            owned = false;
            gap.field("lookup", b"unavailable");
        }
        owned &= !reason.is_execution_dependent();
        projections.push(gap.finish());
    }
    projections.sort();
    projections.dedup();
    let mut digest = CanonicalHasher::new(b"bifrost-read-ledger:outgoing-call-answer:v1");
    digest.field("relation", call_relation_answer_digest(result).as_bytes());
    digest.field("owned_completion", &[u8::from(owned)]);
    digest.sequence("completion", &projections, |hash, key| hash.value(key));
    // Uncertified answers still have an identity for normal recording, but
    // neither this marker nor identity presence can admit a replay.
    if !owned {
        let mut labels = completion
            .causes
            .iter()
            .map(|cause| cause.reason().label())
            .collect::<Vec<_>>();
        labels.sort();
        labels.dedup();
        digest.sequence("uncertified", &labels, |hash, label| {
            hash.value(label.as_bytes())
        });
    }
    (
        crate::analyzer::semantic::StableDigest::from_array(digest.finish()),
        owned,
    )
}

fn strip_json_coordinates(text: &str, max_nested_json: u8) -> String {
    let Ok(mut root) = serde_json::from_str::<serde_json::Value>(text) else {
        return text.to_owned();
    };
    let mut stack = vec![&mut root];
    while let Some(value) = stack.pop() {
        match value {
            serde_json::Value::Object(map) => {
                map.remove("line");
                map.remove("column");
                for child in map.values_mut() {
                    stack.push(child);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items.iter_mut() {
                    stack.push(item);
                }
            }
            serde_json::Value::String(inner) if max_nested_json > 0 => {
                let trimmed = inner.trim_start();
                if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    *inner = strip_json_coordinates(inner, max_nested_json - 1);
                }
            }
            _ => {}
        }
    }
    root.sort_all_objects();
    serde_json::to_string(&root).unwrap_or_else(|_| text.to_owned())
}

fn canonical_incomplete_read_digest(read: &crate::analyzer::QueryReadIncomplete) -> [u8; 32] {
    use crate::analyzer::QueryReadIncomplete as Read;
    use crate::analyzer::read_ledger::DerivationExecutionCause as Cause;
    let mut hasher =
        crate::analyzer::canonical_hash::CanonicalHasher::new(b"bifrost-call-diagnostic-read:v1");
    if let Some(lookup) = read.lookup_provenance() {
        hasher.field("attributed", &[1]);
        hasher.field(
            "lookup_file",
            crate::path_utils::rel_path_string(&lookup.file).as_bytes(),
        );
        hasher.field("lookup_name", lookup.name.as_bytes());
        hasher.field("lookup_tier", lookup.tier.as_bytes());
    } else {
        hasher.field("attributed", &[0]);
    }
    match read.base_cause() {
        Read::Attributed(_) => unreachable!("base_cause unwraps Attributed"),
        Read::Cancelled => {
            hasher.field("kind", &[0]);
        }
        Read::InternalInvariant(reason) => {
            hasher.field("kind", &[1]);
            hasher.field("reason", reason.as_bytes());
        }
        Read::ProofStopped { reason, cause } => {
            hasher.field("kind", &[2]);
            hasher.field("reason", reason.as_bytes());
            let cause_tag = match cause {
                None => 0,
                Some(Cause::Cancelled) => 1,
                Some(Cause::Budget) => 2,
                Some(Cause::Snapshot) => 3,
                Some(Cause::Provider) => 4,
            };
            hasher.field("cause", &[cause_tag]);
        }
        Read::StructureUnavailable(file) => {
            hasher.field("kind", &[3]);
            hasher.field("file", crate::path_utils::rel_path_string(file).as_bytes());
        }
        Read::SemanticModelsPending => {
            hasher.field("kind", &[4]);
        }
        Read::StoreFailure(error) => {
            hasher.field("kind", &[5]);
            hasher.field("error", error.to_string().as_bytes());
        }
        Read::ArtifactUnavailable(text) => {
            hasher.field("kind", &[6]);
            hasher.field("text", strip_json_coordinates(text, 4).as_bytes());
        }
        Read::SemanticEvidenceGap(text) => {
            hasher.field("kind", &[7]);
            hasher.field("text", strip_json_coordinates(text, 4).as_bytes());
        }
        Read::SemanticEvidenceUnavailable(text) => {
            hasher.field("kind", &[8]);
            hasher.field("text", strip_json_coordinates(text, 4).as_bytes());
        }
        Read::GapOrigin(origin) => {
            hasher.field("kind", &[9]);
            hasher.field("origin", origin.kind().label().as_bytes());
        }
    }
    hasher.finish()
}

fn canonical_incomplete_reads_digest(reads: &[CallRelationRead]) -> Option<[u8; 32]> {
    if reads.is_empty() {
        return None;
    }
    let mut digests = reads
        .iter()
        .map(|read| canonical_incomplete_read_digest(read.as_ref()))
        .collect::<Vec<_>>();
    digests.sort_unstable();
    let mut hasher =
        crate::analyzer::canonical_hash::CanonicalHasher::new(b"bifrost-call-diagnostic-reads:v1");
    hasher.sequence("reads", &digests, |hash, item| hash.value(item));
    Some(hasher.finish())
}

/// The canonical digest of one call-relation answer.
///
/// Verification and real-producer regression fixtures share this codec rather
/// than maintaining a second implementation.
#[doc(hidden)]
pub fn call_relation_answer_digest(
    result: &CallRelationResult,
) -> crate::analyzer::semantic::ids::StableDigest {
    let mut sites = result
        .sites
        .iter()
        .map(|site| {
            (
                crate::path_utils::rel_path_string(&site.file),
                site.range.start_byte,
                site.range.end_byte,
                site.caller.fq_name(),
                site.callee.fq_name(),
                match site.proof {
                    UsageProof::Proven => 0_u8,
                    UsageProof::Unproven => 1_u8,
                },
            )
        })
        .collect::<Vec<_>>();
    sites.sort();
    sites.dedup();
    let mut external_terminal_sites = result
        .external_terminal_sites
        .iter()
        .map(|(file, range)| {
            (
                crate::path_utils::rel_path_string(file),
                range.start_byte,
                range.end_byte,
            )
        })
        .collect::<Vec<_>>();
    external_terminal_sites.sort();
    external_terminal_sites.dedup();
    let mut hasher =
        crate::analyzer::canonical_hash::CanonicalHasher::new(CALL_RELATION_ANSWER_DOMAIN);
    hasher.field(
        "proof_authority",
        &[match result.proof_authority {
            UsageProofAuthority::Legacy => 0,
            UsageProofAuthority::Native => 1,
        }],
    );
    // A truncated or cancelled answer is a different fact about the workspace
    // from a complete one that happens to hold the same sites.
    hasher.field("truncated", &[u8::from(result.truncated)]);
    hasher.field("cancelled", &[u8::from(result.cancelled)]);
    hasher.field(
        "caller_inventory",
        &[match result.caller_inventory {
            CallerInventoryCoverage::Unknown => 0,
            CallerInventoryCoverage::Complete => 1,
            CallerInventoryCoverage::Incomplete => 2,
        }],
    );
    // Presentation coordinates never participate in semantic read identity (#8407).
    let mut diagnostics = result
        .diagnostics
        .iter()
        .map(|diagnostic| {
            (
                diagnostic.code,
                diagnostic.reason_kind.as_deref(),
                diagnostic.context.as_str(),
                diagnostic.facts.answer_digest(),
                diagnostic.semantic_count,
                canonical_incomplete_reads_digest(&diagnostic.incomplete_reads),
            )
        })
        .collect::<Vec<_>>();
    diagnostics.sort();
    for (code, reason, context, facts, count, reads_digest) in diagnostics {
        let tag = match code {
            CallRelationDiagnosticCode::BudgetExhausted => 0,
            CallRelationDiagnosticCode::ParseFailed => 1,
            CallRelationDiagnosticCode::CandidatesOmitted => 2,
            CallRelationDiagnosticCode::TargetsAmbiguous => 3,
            CallRelationDiagnosticCode::CandidateLimit => 4,
            CallRelationDiagnosticCode::AnalysisFailed => 5,
            CallRelationDiagnosticCode::ExternalBoundary => 6,
            CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::Files) => 7,
            CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::SourceBytes) => 8,
            CallRelationDiagnosticCode::InactiveCfgTarget => 9,
            CallRelationDiagnosticCode::InactiveCfgSite => 10,
        };
        hasher.field("diagnostic", &[tag]);
        hasher.field("reason", reason.unwrap_or("").as_bytes());
        hasher.field("context", context.as_bytes());
        hasher.field("facts", &facts);
        hasher.field(
            "count",
            &count
                .map(|value| value as u64)
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        );
        if let Some(reads_digest) = reads_digest {
            hasher.field("incomplete_reads", &reads_digest);
        }
    }
    for (rank, (path, _, _, caller, callee, proof)) in sites.into_iter().enumerate() {
        hasher.field(&path, &(rank as u64).to_be_bytes());
        hasher.field("caller", caller.as_bytes());
        hasher.field("callee", callee.as_bytes());
        hasher.field("proof", &[proof]);
    }
    for (path, start, end) in external_terminal_sites {
        hasher.field("external_path", path.as_bytes());
        hasher.field("external_start", &(start as u64).to_be_bytes());
        hasher.field("external_end", &(end as u64).to_be_bytes());
    }
    // Candidates join the digest only when present, so an answer without
    // candidates keeps the digest it had before candidates existed.
    let mut dispatch_candidates = result
        .dispatch_candidates
        .iter()
        .map(|candidate| {
            (
                crate::path_utils::rel_path_string(&candidate.site.file),
                candidate.site.range.start_byte,
                candidate.site.range.end_byte,
                candidate.site.caller.fq_name(),
                candidate.site.callee.fq_name(),
            )
        })
        .collect::<Vec<_>>();
    dispatch_candidates.sort();
    dispatch_candidates.dedup();
    // Like static sites, offsets only order the candidates; coordinates never
    // take part in semantic read identity (#8407).
    for (rank, (path, _, _, caller, callee)) in dispatch_candidates.into_iter().enumerate() {
        hasher.field("candidate_path", path.as_bytes());
        hasher.field("candidate_rank", &(rank as u64).to_be_bytes());
        hasher.field("candidate_caller", caller.as_bytes());
        hasher.field("candidate_callee", callee.as_bytes());
    }
    crate::analyzer::semantic::ids::StableDigest::from_array(hasher.finish())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CallTargetOutcomeAuthority {
    workspace: WorkspaceContentIdentity,
    analysis_generation: u64,
    active_model_set_hash: Option<String>,
}

#[derive(Debug, Clone)]
struct SharedRustCallTargetPrefetch {
    targets: HashMap<Range, CallTargetLookupOutcome>,
    reads: Vec<Arc<ReadLedger>>,
}

/// One selected file batch, retained only by the requesting query.
#[doc(hidden)]
pub struct PrefetchedCallTargets {
    #[doc(hidden)]
    pub targets: Vec<(Range, CallTargetLookupOutcome)>,
    #[doc(hidden)]
    pub reads: Arc<ReadLedger>,
}

/// Exact Rust call-target answers shared only by one policy compilation.
///
/// The cache namespace captures the analyzed content, selected-resolution
/// generation, and active model set. It is request-owned and never persisted.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct CallTargetOutcomeCache {
    authority: CallTargetOutcomeAuthority,
    prefetches: Arc<Mutex<HashMap<ProjectFile, Arc<SharedRustCallTargetPrefetch>>>>,
}

impl CallTargetOutcomeCache {
    /// Create the cache only when this analyzer can attest the workspace
    /// snapshot its call-target answers will describe.
    #[doc(hidden)]
    pub fn for_policy_compilation(analyzer: &dyn IAnalyzer) -> Option<Self> {
        let workspace = analyzer.workspace_content_identity()?;
        let active_model_set_hash = analyzer
            .active_semantic_models()
            .map(|models| models.active_model_set_hash().to_owned());
        Some(Self {
            authority: CallTargetOutcomeAuthority {
                workspace,
                analysis_generation: analyzer.project().analysis_generation(),
                active_model_set_hash,
            },
            prefetches: Arc::new(Mutex::new(HashMap::default())),
        })
    }

    #[doc(hidden)]
    pub fn matches_current(
        &self,
        analyzer: &dyn IAnalyzer,
        active_models: Option<&crate::analyzer::semantic_model::ResolvedActiveSemanticModels>,
    ) -> bool {
        analyzer
            .workspace_content_identity()
            .is_some_and(|workspace| {
                self.authority.workspace == workspace
                    && self.authority.analysis_generation
                        == analyzer.project().analysis_generation()
            })
            && self.authority.active_model_set_hash.as_deref()
                == active_models.map(|models| models.active_model_set_hash())
    }

    fn get_prefetch(&self, file: &ProjectFile) -> Option<Arc<SharedRustCallTargetPrefetch>> {
        self.prefetches
            .lock()
            .expect("call-target outcome cache lock poisoned")
            .get(file)
            .cloned()
    }

    fn insert_prefetch(
        &self,
        file: &ProjectFile,
        targets: HashMap<Range, CallTargetLookupOutcome>,
        reads: Arc<ReadLedger>,
    ) {
        let mut prefetches = self
            .prefetches
            .lock()
            .expect("call-target outcome cache lock poisoned");
        let prefetch = Arc::make_mut(prefetches.entry(file.clone()).or_insert_with(|| {
            Arc::new(SharedRustCallTargetPrefetch {
                targets: HashMap::default(),
                reads: Vec::new(),
            })
        }));
        prefetch.targets.extend(targets);
        prefetch.reads.push(reads);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceCallableStop {
    Cancelled,
    ExceededBudget,
}

#[derive(Debug, Clone)]
pub enum SourceCallableResult<T> {
    Found(T),
    Unavailable,
    Stopped(SourceCallableStop),
}

#[derive(Debug, Clone)]
pub struct SourceCallableLayout {
    pub layout: FormalParameterLayout,
    pub application: SourceCallableApplication,
}

#[derive(Default)]
pub struct CallBindingCache {
    reads: Option<super::common::RequestReadState>,
    conversions: super::call_conversion::CallConversionCache,
    formals: HashMap<(CodeUnit, usize), Option<FormalParameterLayout>>,
    source_layouts: HashMap<
        (ProjectFile, SemanticArtifactKey, ProcedureId, Range),
        Option<SourceCallableLayout>,
    >,
    source_trees: HashMap<ProjectFile, (Arc<str>, tree_sitter::Tree)>,
    python_receiver_is_class: HashMap<(ProjectFile, usize, usize), Option<bool>>,
    /// Exact callee ranges demanded by this query, including narrow on-demand
    /// misses after a candidate batch. No entry promises whole-file coverage.
    call_targets: HashMap<(ProjectFile, Range), CallTargetLookupOutcome>,
    /// Exact per-file call-dispatch sessions used by structural selectors.
    /// Each session owns one source snapshot and parser tree only for this
    /// query, so retained state is bounded by the active query's file set.
    call_dispatch_sessions: HashMap<ProjectFile, CallDispatchSession>,
    /// Exact external call-site dispatch answers already requested by this
    /// query, keyed by the immutable file and whole-call range.
    call_dispatches: HashMap<(ProjectFile, Range), Option<ResolverOwnedExternalCallDispatch>>,
    shared_call_targets: Option<CallTargetOutcomeCache>,
}

impl CallBindingCache {
    fn with_read_capture<T>(
        &mut self,
        analyzer: &dyn IAnalyzer,
        operation: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let previous = self.reads.take();
        let (value, reads) = super::common::capture_mutable_memo_reads(
            super::common::QueryMemoOwner::CallBinding,
            analyzer,
            self,
            previous.as_ref(),
            |cache| {
                let shared = cache.shared_call_targets.take();
                if let Some(shared) = &shared {
                    shared
                        .prefetches
                        .lock()
                        .expect("call-target outcome cache lock poisoned")
                        .clear();
                }
                *cache = Self::default();
                cache.shared_call_targets = shared;
            },
            |cache| operation(cache),
        );
        self.reads = reads;
        value
    }

    /// Attach compilation-local Rust call-target outcomes, when available.
    #[doc(hidden)]
    pub fn with_shared_call_target_outcomes(
        mut self,
        outcomes: Option<CallTargetOutcomeCache>,
    ) -> Self {
        self.shared_call_targets = outcomes;
        self
    }

    /// Select the one structured model overload proven applicable to this
    /// exact written application, using the conversion cache's source index.
    pub fn select_model_signature(
        &mut self,
        analyzer: &dyn IAnalyzer,
        shape: &super::call_shape::CallShapeReport,
        caller_source: Option<(&ProjectFile, &str)>,
        candidates: &[(String, crate::analyzer::semantic_model::Signature)],
    ) -> Result<
        Option<crate::analyzer::usages::call_conversion::ModelSignatureSelection>,
        crate::analyzer::usages::call_conversion::ConversionUnknown,
    > {
        self.with_read_capture(analyzer, |cache| {
            cache.select_model_signature_with_memo(analyzer, shape, caller_source, candidates)
        })
    }

    /// Whether a written actual provably cannot convert to its formal in the
    /// one layout-compatible model member, using the conversion cache's
    /// source index.
    pub fn model_signature_rejects_call(
        &mut self,
        analyzer: &dyn IAnalyzer,
        shape: &super::call_shape::CallShapeReport,
        caller_source: Option<(&ProjectFile, &str)>,
        signature: &crate::analyzer::semantic_model::Signature,
    ) -> Result<bool, crate::analyzer::usages::call_conversion::ConversionUnknown> {
        self.with_read_capture(analyzer, |cache| {
            cache.conversions.model_signature_rejects_call(
                analyzer,
                shape,
                caller_source,
                signature,
            )
        })
    }

    fn select_model_signature_with_memo(
        &mut self,
        analyzer: &dyn IAnalyzer,
        shape: &super::call_shape::CallShapeReport,
        caller_source: Option<(&ProjectFile, &str)>,
        candidates: &[(String, crate::analyzer::semantic_model::Signature)],
    ) -> Result<
        Option<crate::analyzer::usages::call_conversion::ModelSignatureSelection>,
        crate::analyzer::usages::call_conversion::ConversionUnknown,
    > {
        self.conversions
            .select_model_signature(analyzer, shape, caller_source, candidates)
    }

    /// Populate the adjacent shared conversion relation using this query's
    /// source cache and the already-selected signature.
    pub fn populate_conversions(
        &mut self,
        analyzer: &dyn IAnalyzer,
        report: &mut super::call_binding::CallBindingReport,
        signature: Option<&str>,
        model_signature: Option<(&str, &str, &crate::analyzer::semantic_model::Signature)>,
    ) {
        self.with_read_capture(analyzer, |cache| {
            cache.populate_conversions_with_memo(analyzer, report, signature, model_signature)
        })
    }

    fn populate_conversions_with_memo(
        &mut self,
        analyzer: &dyn IAnalyzer,
        report: &mut super::call_binding::CallBindingReport,
        signature: Option<&str>,
        model_signature: Option<(&str, &str, &crate::analyzer::semantic_model::Signature)>,
    ) {
        match model_signature {
            Some((model_target_id, model_signature_id, signature)) => {
                self.conversions.populate_model_signature(
                    analyzer,
                    report,
                    model_target_id,
                    model_signature_id,
                    signature,
                )
            }
            None => self.conversions.populate(analyzer, report, signature),
        }
    }

    /// The callable's syntax-derived formal parameter layout, read once per
    /// declaration. Shared with the `call_binding` row producer so both read
    /// one cache entry rather than re-parsing the declaring file twice.
    pub fn formal_layout(
        &mut self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        actual_count: usize,
    ) -> Option<FormalParameterLayout> {
        self.with_read_capture(analyzer, |cache| {
            cache.formal_layout_with_memo(analyzer, unit, actual_count)
        })
    }

    fn formal_layout_with_memo(
        &mut self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        actual_count: usize,
    ) -> Option<FormalParameterLayout> {
        self.formals
            .entry((unit.clone(), actual_count))
            .or_insert_with(|| formal_slots_for_unit(analyzer, unit, actual_count))
            .clone()
    }

    fn source_tree<'a>(
        &'a mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        exact_source: &str,
    ) -> Option<&'a tree_sitter::Tree> {
        if !self.source_trees.contains_key(file) {
            let (source, tree, _) = prepare_callable_source(analyzer, file)?;
            if source != exact_source {
                return None;
            }
            self.source_trees
                .insert(file.clone(), (Arc::<str>::from(source), tree));
        }
        let (source, tree) = self.source_trees.get(file)?;
        (source.as_ref() == exact_source).then_some(tree)
    }

    /// Read only the authored layout of one exact source procedure. The full
    /// artifact key and procedure ID keep query-local reuse revision-specific;
    /// selected-call and lexical evidence are deliberately outside this memo.
    #[allow(clippy::too_many_arguments)]
    pub fn source_callable_layout(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        artifact_key: &SemanticArtifactKey,
        procedure: ProcedureId,
        callable_range: Range,
        exact_source: &str,
        scope_step: &mut dyn FnMut() -> Result<(), SourceCallableStop>,
    ) -> SourceCallableResult<SourceCallableLayout> {
        self.with_read_capture(analyzer, |cache| {
            cache.source_callable_layout_with_memo(
                analyzer,
                file,
                artifact_key,
                procedure,
                callable_range,
                exact_source,
                scope_step,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn source_callable_layout_with_memo(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        artifact_key: &SemanticArtifactKey,
        procedure: ProcedureId,
        callable_range: Range,
        exact_source: &str,
        scope_step: &mut dyn FnMut() -> Result<(), SourceCallableStop>,
    ) -> SourceCallableResult<SourceCallableLayout> {
        if let Err(reason) = scope_step() {
            return SourceCallableResult::Stopped(reason);
        }
        let language = language_for_file(file);
        let key = (
            file.clone(),
            artifact_key.clone(),
            procedure,
            callable_range,
        );
        let cached = self.source_layouts.get(&key).cloned();
        let Some(tree) = self.source_tree(analyzer, file, exact_source) else {
            return SourceCallableResult::Unavailable;
        };
        if let Some(layout) = cached {
            return layout.map_or(
                SourceCallableResult::Unavailable,
                SourceCallableResult::Found,
            );
        }
        let support = language_support_for_hook(language, "source_callable_application");
        let stop = Cell::new(None);
        let mut charged = || {
            if stop.get().is_some() {
                return false;
            }
            match scope_step() {
                Ok(()) => true,
                Err(reason) => {
                    stop.set(Some(reason));
                    false
                }
            }
        };
        let owner = node_for_exact_range_with_step(tree.root_node(), &callable_range, &mut charged);
        let answer = owner
            .and_then(|owner| {
                support
                    .and_then(|support| support.source_callable_application(owner, &mut charged))
                    .map(|application| (owner, application))
            })
            .and_then(|(owner, application)| {
                formal_parameter_slots_for_owner_bounded(
                    language,
                    owner,
                    exact_source,
                    &mut charged,
                )
                .map(|layout| SourceCallableLayout {
                    layout,
                    application,
                })
            });
        if let Some(reason) = stop.get() {
            return SourceCallableResult::Stopped(reason);
        }
        self.source_layouts.insert(key, answer.clone());
        answer.map_or(
            SourceCallableResult::Unavailable,
            SourceCallableResult::Found,
        )
    }

    /// Check one lexical declaration's direct initializer against a selected
    /// callable in the same prepared source. This is a per-call fact and is
    /// never retained as selected-callee authority.
    pub fn source_callable_matches_binding(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        exact_source: &str,
        binding: &LexicalDefinition,
        callable_range: Range,
        scope_step: &mut dyn FnMut() -> Result<(), SourceCallableStop>,
    ) -> SourceCallableResult<()> {
        self.with_read_capture(analyzer, |cache| {
            cache.source_callable_matches_binding_uncached(
                analyzer,
                file,
                exact_source,
                binding,
                callable_range,
                scope_step,
            )
        })
    }

    fn source_callable_matches_binding_uncached(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        exact_source: &str,
        binding: &LexicalDefinition,
        callable_range: Range,
        scope_step: &mut dyn FnMut() -> Result<(), SourceCallableStop>,
    ) -> SourceCallableResult<()> {
        if let Err(reason) = scope_step() {
            return SourceCallableResult::Stopped(reason);
        }
        if binding
            .source_file
            .as_ref()
            .is_some_and(|source| source != file)
            || exact_source.get(binding.name_range.start_byte..binding.name_range.end_byte)
                != Some(binding.identifier.as_str())
        {
            return SourceCallableResult::Unavailable;
        }
        let language = language_for_file(file);
        let Some(tree) = self.source_tree(analyzer, file, exact_source) else {
            return SourceCallableResult::Unavailable;
        };
        let Some(support) =
            language_support_for_hook(language, "source_callable_initializer_matches")
        else {
            return SourceCallableResult::Unavailable;
        };
        let stop = Cell::new(None);
        let mut charged = || {
            if stop.get().is_some() {
                return false;
            }
            match scope_step() {
                Ok(()) => true,
                Err(reason) => {
                    stop.set(Some(reason));
                    false
                }
            }
        };
        let matched = node_for_exact_range_with_step(
            tree.root_node(),
            &binding.declaration_range,
            &mut charged,
        )
        .is_some_and(|declaration| {
            support.source_callable_initializer_matches(
                declaration,
                &binding.name_range,
                &callable_range,
                &mut charged,
            )
        });
        if let Some(reason) = stop.get() {
            SourceCallableResult::Stopped(reason)
        } else if matched {
            SourceCallableResult::Found(())
        } else {
            SourceCallableResult::Unavailable
        }
    }

    /// Capture receiver-type evidence with the same receipt as target lookup.
    pub fn receiver_type_parameter_dependency(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        receiver: Range,
    ) -> crate::analyzer::languages::ReceiverTypeParameterDependency {
        self.with_read_capture(analyzer, |_| {
            crate::analyzer::languages::language_support(language_for_file(file))
                .expect("registered language support")
                .receiver_type_parameter_dependency(analyzer, file, receiver)
        })
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn has_call_target_for_test(&self, file: &ProjectFile, callee_range: Range) -> bool {
        self.call_targets
            .contains_key(&(file.clone(), callee_range))
    }

    /// Resolve this exact callee range. Pipeline consumers batch their selected
    /// candidates first; other consumers and late misses demand only this site.
    pub fn resolved_call_target(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_range: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<CallTargetLookupOutcome> {
        self.with_read_capture(analyzer, |cache| {
            cache.resolved_call_target_with_memo(analyzer, file, callee_range, cancellation)
        })
    }

    /// Resolve every not-yet-cached callee range of one file in one resolver
    /// batch, so a consumer that needs many sites of the file pays the
    /// resolver setup once. Outcomes live only in this query-local cache.
    pub fn prefetch_call_targets_in_file(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        ranges: impl IntoIterator<Item = Range>,
        cancellation: Option<&CancellationToken>,
    ) {
        self.with_read_capture(analyzer, |cache| {
            cache.load_shared_call_targets(analyzer, file, cancellation);
            let mut ranges = ranges
                .into_iter()
                .filter(|range| !cache.call_targets.contains_key(&(file.clone(), *range)))
                .collect::<Vec<_>>();
            ranges.sort();
            ranges.dedup();
            if !ranges.is_empty() {
                cache.prefetch_call_targets_uncached(analyzer, file, ranges, cancellation);
            }
        });
    }

    fn resolved_call_target_with_memo(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_range: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<CallTargetLookupOutcome> {
        if !self
            .call_targets
            .contains_key(&(file.clone(), callee_range))
        {
            self.load_shared_call_targets(analyzer, file, cancellation);
        }
        if !self
            .call_targets
            .contains_key(&(file.clone(), callee_range))
        {
            self.prefetch_call_targets_uncached(analyzer, file, vec![callee_range], cancellation);
        }
        self.call_targets
            .get(&(file.clone(), callee_range))
            .cloned()
    }

    /// The exact external callee proved by the production resolver for this
    /// call site's callee token, when one is available.
    pub fn resolved_exact_external_callee(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_range: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<String> {
        self.resolved_call_target(analyzer, file, callee_range, cancellation)?
            .exact_external_call
            .map(|proof| proof.canonical_callee().to_owned())
    }

    /// Resolve a whole call through the shared exact-dispatch path and return
    /// its one resolver-owned external identity with the proven formal arity.
    /// The per-file session keeps parsing and Rust's macro visibility walk
    /// query-local while reusing the exact source snapshot across call sites.
    pub fn resolved_external_call_dispatch(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        call_span: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<ResolverOwnedExternalCallDispatch> {
        self.with_read_capture(analyzer, |cache| {
            cache.resolved_external_call_dispatch_with_memo(analyzer, file, call_span, cancellation)
        })
    }

    fn resolved_external_call_dispatch_with_memo(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        call_span: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<ResolverOwnedExternalCallDispatch> {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let key = (file.clone(), call_span);
        if let Some(dispatch) = self.call_dispatches.get(&key) {
            return dispatch.clone();
        }
        let source = Arc::<str>::from(analyzer.indexed_source(file)?);
        let session = self
            .call_dispatch_sessions
            .entry(file.clone())
            .or_insert_with(|| {
                CallRelationService::dispatch_session(file.clone(), Arc::clone(&source))
            });
        assert_eq!(
            session.exact_source.as_ref(),
            source.as_ref(),
            "one call-binding query retains one exact source snapshot per file"
        );
        let query_scope = AnalyzerQueryScope::new(analyzer);
        let dispatch = session
            .dispatch_at_bounded(analyzer, query_scope.token(), &call_span, 100, cancellation)
            .resolver_owned_external_call();
        if !cancellation.is_some_and(CancellationToken::is_cancelled) {
            self.call_dispatches.insert(key, dispatch.clone());
        }
        dispatch
    }

    fn load_shared_call_targets(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        cancellation: Option<&CancellationToken>,
    ) {
        if language_for_file(file) == Language::Rust
            && !cancellation.is_some_and(CancellationToken::is_cancelled)
            && let Some(prefetch) = self
                .shared_call_targets
                .as_ref()
                .and_then(|cache| cache.get_prefetch(file))
        {
            for reads in &prefetch.reads {
                replay_query_reads(analyzer, reads);
            }
            if let Some(ledger) = crate::analyzer::i_analyzer::innermost_read_ledger() {
                debug_assert!(
                    prefetch
                        .reads
                        .iter()
                        .all(|reads| reads.keys().iter().all(|key| ledger.keys().contains(key))),
                    "a shared prefetch hit must replay all retained inputs"
                );
            }
            self.call_targets.extend(
                prefetch
                    .targets
                    .iter()
                    .map(|(range, outcome)| ((file.clone(), *range), outcome.clone())),
            );
        }
    }

    fn retain_call_targets(
        &mut self,
        file: &ProjectFile,
        targets: Vec<(Range, CallTargetLookupOutcome)>,
        reads: Arc<ReadLedger>,
        cancellation: Option<&CancellationToken>,
    ) {
        if language_for_file(file) == Language::Rust
            && !cancellation.is_some_and(CancellationToken::is_cancelled)
            && targets
                .iter()
                .all(|(_, outcome)| outcome.outcome.status != DefinitionLookupStatus::Cancelled)
            && let Some(shared) = &self.shared_call_targets
        {
            shared.insert_prefetch(file, targets.iter().cloned().collect(), reads);
        }
        self.call_targets.extend(
            targets
                .into_iter()
                .map(|(range, outcome)| ((file.clone(), range), outcome)),
        );
    }

    /// Resolve exactly the callee rows selected by the requesting pipeline.
    /// File groups share resolver setup, without speculating about other calls.
    /// All retained groups and outcomes die with this query or policy compile.
    pub fn prefetch_selected_call_targets(
        &mut self,
        workspace: &crate::analyzer::WorkspaceAnalyzer,
        candidates: impl IntoIterator<Item = (ProjectFile, Range)>,
        cancellation: Option<&CancellationToken>,
    ) -> brokk_bifrost_store_api::error::Result<()> {
        self.with_read_capture(workspace.analyzer(), |cache| {
            cache.prefetch_selected_call_targets_with_memo(workspace, candidates, cancellation)
        })
    }

    /// Split receipts are never reconstructed from merged-only cache entries.
    /// None refuses classification, including any existing selected target hit.
    pub fn prefetch_selected_call_targets_with_receipts(
        &mut self,
        workspace: &crate::analyzer::WorkspaceAnalyzer,
        candidates: impl IntoIterator<Item = (ProjectFile, Range)>,
        cancellation: Option<&CancellationToken>,
    ) -> Option<(
        crate::analyzer::i_analyzer::QueryReadReceipt,
        crate::analyzer::i_analyzer::QueryReadReceipt,
    )> {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        let analyzer = workspace.analyzer();
        let mut files: HashMap<ProjectFile, Vec<Range>> = HashMap::default();
        for (file, range) in candidates {
            if self.call_targets.contains_key(&(file.clone(), range)) {
                return None;
            }
            files.entry(file).or_default().push(range);
        }
        // Stable file order also stabilizes receipt reason order.
        let mut files = files.into_iter().collect::<Vec<_>>();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        let mut setups = Vec::new();
        let mut unions = Vec::new();
        let mut targets = Vec::new();
        for (file, mut ranges) in files {
            ranges.sort();
            ranges.dedup();
            let (source, source_reads) = QueryReadReceipt::capture(analyzer, || {
                analyzer.indexed_source(&file).map(Arc::<str>::from)
            });
            setups.push(source_reads);
            let source = source?;
            let requests = ranges
                .iter()
                .map(|range| request_for_callee_range(&file, *range))
                .collect();
            let scope = AnalyzerQueryScope::new(analyzer);
            let support = language_support_for_hook(
                language_for_file(&file),
                "resolve_call_targets_with_receipts",
            )?;
            let (mut outcomes, setup, union) = support.resolve_call_targets_with_receipts(
                analyzer,
                scope.token(),
                requests,
                file.clone(),
                Arc::clone(&source),
                cancellation,
            )?;
            setups.push(setup);
            unions.push(union);
            let (_, expansion) = QueryReadReceipt::capture(analyzer, || {
                if language_for_file(&file) == Language::Python
                    && let Some(tree) = parse_tree_for_language(&file, Language::Python, &source)
                {
                    let evidence = ExternalCalleeFileEvidence::default();
                    let mut definition_session =
                        super::get_definition::ScalarCallTargetSession::new(analyzer);
                    for (range, outcome) in ranges.iter().zip(&mut outcomes) {
                        *outcome = expand_python_call_target_identity(
                            analyzer,
                            &file,
                            &ExternalCalleeSite {
                                source: &source,
                                tree: &tree,
                                callee_start_byte: range.start_byte,
                                file_evidence: &evidence,
                            },
                            outcome.clone(),
                            &mut definition_session,
                        );
                    }
                }
            });
            unions.push(expansion);
            assert_eq!(ranges.len(), outcomes.len());
            // Keep these local: shared entries retain only merged receipts.
            targets.extend(
                ranges
                    .into_iter()
                    .zip(outcomes)
                    .map(|(range, outcome)| ((file.clone(), range), outcome)),
            );
        }
        let (_, setup) = QueryReadReceipt::capture(analyzer, || {
            for receipt in setups {
                receipt.replay(analyzer);
            }
        });
        let (_, union) = QueryReadReceipt::capture(analyzer, || {
            for receipt in unions {
                receipt.replay(analyzer);
            }
        });
        // Publish only after every file and its receipts succeeded. Refusal
        // must not leave answers whose admission receipts were discarded.
        self.with_read_capture(analyzer, |cache| {
            setup.replay(analyzer);
            union.replay(analyzer);
            cache.call_targets.extend(targets);
        });
        Some((setup, union))
    }

    fn prefetch_selected_call_targets_with_memo(
        &mut self,
        workspace: &crate::analyzer::WorkspaceAnalyzer,
        candidates: impl IntoIterator<Item = (ProjectFile, Range)>,
        cancellation: Option<&CancellationToken>,
    ) -> brokk_bifrost_store_api::error::Result<()> {
        let analyzer = workspace.analyzer();
        let mut files = Vec::<(ProjectFile, Vec<Range>)>::new();
        let mut indices = HashMap::default();
        for (file, range) in candidates {
            let next = files.len();
            let index = *indices.entry(file.clone()).or_insert_with(|| {
                self.load_shared_call_targets(analyzer, &file, cancellation);
                files.push((file, Vec::new()));
                next
            });
            if !self
                .call_targets
                .contains_key(&(files[index].0.clone(), range))
            {
                files[index].1.push(range);
            }
        }
        for (_, ranges) in &mut files {
            ranges.sort();
            ranges.dedup();
        }
        files.retain(|(_, ranges)| !ranges.is_empty());
        let uncancelled = CancellationToken::default();
        let token = cancellation.unwrap_or(&uncancelled);
        let snapshot = analyzer.active_semantic_model_snapshot();
        let mut languages = HashSet::default();
        for (file, _) in &files {
            if languages.insert(file.language())
                && let Some(support) =
                    language_support_for_hook(file.language(), "prefetch_selected_call_targets")
                && let Some(result) = support.prefetch_selected_call_targets(
                    workspace,
                    &files,
                    token,
                    snapshot.clone(),
                )
            {
                for (file, answer) in result? {
                    self.retain_call_targets(&file, answer.targets, answer.reads, cancellation);
                }
            }
        }
        // Unsupported languages and single-connection stores retain the same
        // serial resolver. A late or unattempted range never widens the batch.
        for (file, ranges) in files {
            let missing = ranges
                .into_iter()
                .filter(|range| !self.call_targets.contains_key(&(file.clone(), *range)))
                .collect::<Vec<_>>();
            if !missing.is_empty() {
                self.prefetch_call_targets_uncached(analyzer, &file, missing, cancellation);
            }
        }
        Ok(())
    }

    fn prefetch_call_targets_uncached(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        ranges: Vec<Range>,
        cancellation: Option<&CancellationToken>,
    ) {
        let (targets, reads) = capture_query_reads(analyzer, || {
            let Some(source) = analyzer.indexed_source(file).map(Arc::<str>::from) else {
                return Vec::new();
            };
            let requests = ranges
                .iter()
                .map(|range| request_for_callee_range(file, *range))
                .collect();
            let scope = AnalyzerQueryScope::new(analyzer);
            let mut outcomes = resolve_call_target_batch_with_source(
                analyzer,
                scope.token(),
                requests,
                file.clone(),
                Arc::clone(&source),
                cancellation,
            );
            if language_for_file(file) == Language::Python
                && let Some(tree) = parse_tree_for_language(file, Language::Python, &source)
            {
                let file_evidence = ExternalCalleeFileEvidence::default();
                let mut definition_session =
                    super::get_definition::ScalarCallTargetSession::new(analyzer);
                for (range, outcome) in ranges.iter().zip(&mut outcomes) {
                    *outcome = expand_python_call_target_identity(
                        analyzer,
                        file,
                        &ExternalCalleeSite {
                            source: &source,
                            tree: &tree,
                            callee_start_byte: range.start_byte,
                            file_evidence: &file_evidence,
                        },
                        outcome.clone(),
                        &mut definition_session,
                    );
                }
            }
            assert_eq!(outcomes.len(), ranges.len());
            ranges.into_iter().zip(outcomes).collect()
        });
        // Cancelled ranges retain their explicit terminal outcomes locally;
        // they are never published to a later selector's shared cache.
        self.retain_call_targets(file, targets, reads, cancellation);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallBindingStatus {
    Complete,
    Unavailable,
}

#[doc(hidden)]
pub struct CallSyntaxCache {
    files: super::common::QueryReadMemo<ProjectFile, Option<Arc<FileFacts>>>,
}

impl Default for CallSyntaxCache {
    fn default() -> Self {
        Self {
            files: super::common::query_read_memo(),
        }
    }
}

impl CallSyntaxCache {
    fn facts(&mut self, analyzer: &dyn IAnalyzer, file: &ProjectFile) -> Option<Arc<FileFacts>> {
        let value = super::common::query_memo_value(&self.files, analyzer, file, || {
            analyzer
                .structural_fact_providers()
                .into_iter()
                .find_map(|provider| provider.structural_facts(file))
        });
        (*value).clone()
    }

    fn syntax_for_range(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        start_byte: usize,
        end_byte: usize,
    ) -> Option<CallSiteSyntax> {
        call_site_syntax_for_reference(self.facts(analyzer, file)?.as_ref(), start_byte, end_byte)
    }

    fn range_is_keyword_label(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        start_byte: usize,
        end_byte: usize,
    ) -> bool {
        self.facts(analyzer, file)
            .is_some_and(|facts| range_is_call_keyword_label(&facts, start_byte, end_byte))
    }
}

pub struct CallRelationService;

#[doc(hidden)]
pub struct OutgoingCallCandidate {
    proof: Option<UsageProof>,
    #[doc(hidden)]
    pub callees: Vec<CodeUnit>,
    #[doc(hidden)]
    pub omitted: usize,
    ambiguous: bool,
    #[doc(hidden)]
    pub fully_retained: bool,
}

#[doc(hidden)]
pub fn resolve_outgoing_call_candidate(
    analyzer: &dyn IAnalyzer,
    status: DefinitionLookupStatus,
    definitions: Vec<CodeUnit>,
) -> OutgoingCallCandidate {
    let (mut proof, mut ambiguous) = match status {
        DefinitionLookupStatus::Resolved => (Some(UsageProof::Proven), false),
        DefinitionLookupStatus::Ambiguous => (Some(UsageProof::Unproven), true),
        _ => {
            return OutgoingCallCandidate {
                proof: None,
                callees: Vec::new(),
                omitted: 1,
                ambiguous: false,
                fully_retained: false,
            };
        }
    };

    let mut callees = Vec::new();
    let mut omitted = 0usize;
    for definition in definitions {
        if let Some(callee) = nearest_call_relation_unit(analyzer, definition) {
            callees.push(callee);
        } else {
            omitted = omitted.saturating_add(1);
        }
    }
    if callees.is_empty() && omitted == 0 {
        // A resolved/ambiguous outcome promises at least one candidate site.
        // An empty definition set therefore omits one lower-bound candidate.
        omitted = 1;
    }
    // Several dispatch targets in different owners can all be proven. Several
    // signatures of the same owner/name still require overload selection, even
    // when the resolver reports that member family as Resolved (#8153).
    let mut signatures = HashMap::default();
    for callee in &callees {
        if let Some(signature) = callee.signature()
            && signatures
                .insert(callee.fq(), signature)
                .is_some_and(|previous| previous != signature)
        {
            proof = Some(UsageProof::Unproven);
            ambiguous = true;
            break;
        }
    }
    let fully_retained = omitted == 0 && !callees.is_empty();
    OutgoingCallCandidate {
        proof,
        callees,
        omitted,
        ambiguous,
        fully_retained,
    }
}

fn append_outgoing_candidate_diagnostics(
    diagnostics: &mut Vec<CallRelationDiagnostic>,
    caller: &CodeUnit,
    ambiguous: usize,
    retained_ambiguous: usize,
    omitted: usize,
) {
    // Ambiguity is advisory only when every alternative survived the
    // definition-to-callable projection. Otherwise the omission diagnostic is
    // the completeness-bearing outcome and we must not claim all candidates
    // were emitted as unproven.
    if ambiguous > 0 && retained_ambiguous == ambiguous {
        diagnostics.push(
            CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::TargetsAmbiguous,
                CallRelationDiagnosticPayload::OutgoingAmbiguous {
                    target: caller.fq_name().to_string(),
                    count: ambiguous,
                },
                caller.fq_name().to_string(),
            )
            .with_count(ambiguous),
        );
    }
    if omitted > 0 {
        diagnostics.push(
            CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::CandidatesOmitted,
                CallRelationDiagnosticPayload::OutgoingOmitted {
                    target: caller.fq_name().to_string(),
                    count: omitted,
                },
                caller.fq_name().to_string(),
            )
            .with_count(omitted),
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum IncomingCallOmission {
    CallerUnavailable,
    SyntaxUnavailable,
    /// The hit is a named argument's label. It references the callee's
    /// parameter without being a call site, so dropping it costs the call
    /// relation nothing.
    KeywordLabel,
}

#[doc(hidden)]
pub fn project_incoming_call_hit(
    analyzer: &dyn IAnalyzer,
    syntax_cache: &mut CallSyntaxCache,
    target: &CodeUnit,
    hit: UsageHit,
    proof: UsageProof,
) -> Result<CallSite, IncomingCallOmission> {
    let caller = nearest_call_relation_unit(analyzer, hit.enclosing.clone())
        .ok_or(IncomingCallOmission::CallerUnavailable)?;
    let Some(syntax) =
        syntax_cache.syntax_for_range(analyzer, &hit.file, hit.start_offset, hit.end_offset)
    else {
        // A hit inside the target itself that has no call syntax is the
        // target's own declaration name, which is not a call candidate at
        // all: every function declaration produces exactly this hit, and
        // counting it as an unresolved candidate would fail every strict
        // incoming scan over a resolvable call.
        if caller == *target {
            return Err(IncomingCallOmission::KeywordLabel);
        }
        return Err(
            if syntax_cache.range_is_keyword_label(
                analyzer,
                &hit.file,
                hit.start_offset,
                hit.end_offset,
            ) {
                IncomingCallOmission::KeywordLabel
            } else {
                IncomingCallOmission::SyntaxUnavailable
            },
        );
    };
    Ok(raw_call_site(
        hit.file,
        caller,
        target.clone(),
        syntax,
        proof,
    ))
}

/// Legacy usage graphs can establish a member family without selecting one
/// overload. Prove incoming callees with the same resolver as outgoing calls;
/// keep the original source argument, including any cast, intact for that proof.
fn refine_incoming_call_targets(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    sites: Vec<CallSite>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CallRelationDiagnostic>,
) -> (Vec<CallSite>, bool) {
    let mut cache = CallBindingCache::default();
    // Resolve the selected sites once per file, without scanning other calls.
    // Stable group order keeps bounded resolver admission deterministic.
    {
        let mut requests = sites
            .iter()
            .map(|site| (&site.file, site.callee_range))
            .collect::<Vec<_>>();
        requests.sort_unstable();
        requests.dedup();
        for group in requests.chunk_by(|left, right| left.0 == right.0) {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                break;
            }
            cache.prefetch_call_targets_uncached(
                analyzer,
                group[0].0,
                group.iter().map(|(_, range)| *range).collect(),
                cancellation,
            );
        }
    }
    let mut retained = Vec::with_capacity(sites.len());
    let mut unproven_sites = Vec::new();
    let mut ambiguous_sites = Vec::new();
    let mut truncated = false;
    for mut site in sites {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            break;
        }
        let mut complete_ambiguity = false;
        let matches_target =
            match cache.resolved_call_target(analyzer, &site.file, site.callee_range, cancellation)
            {
                Some(outcome) if outcome.exact_external_call.is_some() => Some(false),
                Some(outcome) => {
                    truncated |= outcome.truncated;
                    let certain = !outcome.structure_unavailable
                        && !outcome.unproven_link_unit
                        && !outcome.truncated;
                    let resolution = resolve_outgoing_call_candidate(
                        analyzer,
                        outcome.outcome.status,
                        outcome.outcome.definitions,
                    );
                    complete_ambiguity =
                        certain && resolution.ambiguous && resolution.fully_retained;
                    (certain
                        && resolution.proof == Some(UsageProof::Proven)
                        && resolution.omitted == 0)
                        .then(|| resolution.callees.contains(target))
                }
                None => None,
            };
        match matches_target {
            Some(false) => continue,
            Some(true) => {}
            None => {
                site.proof = UsageProof::Unproven;
                let sites = if complete_ambiguity {
                    &mut ambiguous_sites
                } else {
                    &mut unproven_sites
                };
                sites.push((
                    crate::path_utils::rel_path_string(&site.file),
                    site.callee_range,
                ));
            }
        }
        retained.push(site);
    }
    if !ambiguous_sites.is_empty() {
        // The callers are known even when overload selection is uncertain.
        // Reverse-caller consumers must be able to retain all these edges.
        diagnostics.push(CallRelationDiagnostic::new(
            CallRelationDiagnosticCode::TargetsAmbiguous,
            CallRelationDiagnosticPayload::IncomingAmbiguous {
                target: target.fq_name().to_string(),
                signature: target.signature().map(str::to_owned),
            }
            .at(target.source(), None)
            .at_locations(ambiguous_sites.iter().map(|(path, range)| {
                CallRelationDiagnosticLocation {
                    file: ProjectFile::new(target.source().root().to_path_buf(), path),
                    range: Some(*range),
                }
            })),
            target.fq_name().to_string(),
        ));
    }
    if !unproven_sites.is_empty() {
        diagnostics.push(CallRelationDiagnostic::analysis_failed(
            CallRelationDiagnosticPayload::IncomingUnproven {
                target: target.fq_name().to_string(),
                signature: target.signature().map(str::to_owned),
            }
            .at(target.source(), None)
            .at_locations(unproven_sites.iter().map(|(path, range)| {
                CallRelationDiagnosticLocation {
                    file: ProjectFile::new(target.source().root().to_path_buf(), path),
                    range: Some(*range),
                }
            })),
            target.fq_name().to_string(),
            "incoming_call_target_unproven".to_string(),
        ));
    }
    (retained, truncated)
}

#[doc(hidden)]
pub fn append_incoming_projection_omission(
    diagnostics: &mut Vec<CallRelationDiagnostic>,
    target: &CodeUnit,
    omitted: usize,
) {
    if omitted == 0 {
        return;
    }
    // The ambiguity producer claims every returned candidate is available as
    // an unproven edge. Once projection drops one, incompleteness replaces
    // that advisory for this incoming scan.
    diagnostics
        .retain(|diagnostic| diagnostic.code != CallRelationDiagnosticCode::TargetsAmbiguous);
    diagnostics.push(
        CallRelationDiagnostic::new(
            CallRelationDiagnosticCode::CandidatesOmitted,
            CallRelationDiagnosticPayload::IncomingOmitted {
                target: target.fq_name().to_string(),
                count: omitted,
            },
            target.fq_name().to_string(),
        )
        .with_count(omitted),
    );
}

impl CallDispatchSession {
    pub(crate) fn source_admission(&self) -> (&Arc<()>, usize) {
        (&self.admission, self.exact_source.len())
    }

    pub(crate) fn install_prefetched(&mut self, prefetched: PrefetchedCallFile) {
        if prefetched.source_identity != ContentIdentity::hash_bytes(self.exact_source.as_bytes()) {
            return;
        }
        debug_assert_eq!(
            prefetched.work.scanned_source_bytes,
            self.exact_source.len()
        );
        debug_assert_eq!(prefetched.native_execution_delta, 0);
        for (key, outcome, expansion) in prefetched.outcomes {
            if let std::collections::hash_map::Entry::Vacant(entry) =
                self.callee_outcomes.entry(key)
            {
                entry.insert(outcome);
                self.prefetched_callees.insert(key);
                if let Some(expansion) = expansion {
                    self.prefetched_expansions.insert(key, expansion);
                }
            }
        }
    }

    pub(crate) fn discard_prefetched(&mut self) {
        self.prefetched_expansions.clear();
        for key in self.prefetched_callees.drain() {
            self.callee_outcomes.remove(&key);
        }
    }

    /// Conservative live footprint of this prepared file dispatch session.
    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        self.retained_syntax_bytes()
            .saturating_add(self.special_dispatch_memos.named_retained_bytes())
    }

    pub(crate) fn retained_syntax_bytes(&self) -> usize {
        crate::analyzer::tree_sitter_analyzer::prepared_syntax_retained_bytes(
            self.exact_source.len(),
        )
        .saturating_add(self.file.retained_bytes())
    }

    pub(crate) fn discard_optional_special_memos(&mut self) {
        self.special_dispatch_memos.discard_named();
    }

    /// Batch the first C/C++ dispatch window against the same exact source
    /// snapshot used by this session. The current call is always included,
    /// even when the structural fact arena has already reached the prefetch
    /// cap. A missing or stale facts snapshot simply leaves the ordinary
    /// single-call path in charge.
    fn prefetch_cpp_dispatches(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        current_span: &Range,
        max_candidates: usize,
        cancellation: Option<&CancellationToken>,
    ) -> Option<CallDispatchLookup> {
        self.cpp_dispatch_prefetched = true;
        let facts = analyzer
            .structural_fact_providers()
            .into_iter()
            .find_map(|provider| provider.structural_facts(&self.file))?;
        if facts.source_identity() != ContentIdentity::hash_bytes(self.exact_source.as_bytes()) {
            return None;
        }

        let current_key = (current_span.start_byte, current_span.end_byte);
        let mut spans = call_shapes_in_file(
            &facts,
            &self.file,
            MAX_CPP_DISPATCH_PREFETCH_SITES.saturating_sub(1),
        )
        .into_iter()
        .map(|shape| (shape.outcome.range.start_byte, shape.outcome.range.end_byte))
        .collect::<Vec<_>>();
        spans.push(current_key);
        spans.sort_unstable();
        spans.dedup();
        if spans.len() <= 1 {
            return None;
        }

        let ranges = spans
            .iter()
            .map(|&(start_byte, end_byte)| Range {
                start_byte,
                end_byte,
                start_line: 0,
                end_line: 0,
            })
            .collect::<Vec<_>>();
        let lookups = CallRelationService::dispatch_many_at_bounded(
            analyzer,
            token,
            &self.file,
            &ranges,
            Arc::clone(&self.exact_source),
            CallRelationLimits {
                max_files: 1,
                max_source_bytes: usize::MAX,
                max_candidates,
            },
            cancellation,
        );
        for (key, mut lookup) in spans.into_iter().zip(lookups) {
            // The batch shares one parse/source scan. The triggering call
            // owns that first source charge; later projections retain only
            // their per-call resolver work, matching the serial session.
            if key != current_key {
                lookup.work.scanned_files = 0;
                lookup.work.scanned_source_bytes = 0;
            }
            self.cpp_dispatch_cache.insert(key, lookup);
        }
        self.cpp_dispatch_cache.get(&current_key).cloned()
    }

    /// Announce whole-call spans this session will be asked to dispatch.
    ///
    /// Nothing is resolved here. The next call whose dispatch reaches the
    /// definition resolver resolves its own callee range together with the
    /// announced calls' callee ranges in one batch, and the announced calls
    /// later read their outcome from the session. One batch pays the
    /// per-batch resolver setup (for Rust, the definition operation factory
    /// and its macro frontiers) once instead of once per call.
    pub(crate) fn expect_calls(&mut self, call_spans: impl IntoIterator<Item = Range>) {
        self.expected_calls.extend(call_spans);
    }

    #[doc(hidden)]
    pub fn dispatch_at_bounded(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        call_span: &Range,
        max_candidates: usize,
        cancellation: Option<&CancellationToken>,
    ) -> CallDispatchLookup {
        self.dispatch_at_bounded_with_operation(
            analyzer,
            token,
            call_span,
            max_candidates,
            cancellation,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dispatch_at_bounded_with_operation<'a>(
        &mut self,
        analyzer: &'a dyn IAnalyzer,
        token: QueryToken<'_>,
        call_span: &Range,
        max_candidates: usize,
        cancellation: Option<&CancellationToken>,
        definition_session: Option<&mut super::get_definition::ScalarCallTargetSession<'a>>,
        member_selection: Option<&crate::analyzer::semantic::DeferredMemberSelection>,
    ) -> CallDispatchLookup {
        let mut fallback_session = super::get_definition::ScalarCallTargetSession::new(analyzer);
        let mut definition_session = Some(match definition_session {
            Some(session) => session,
            None => &mut fallback_session,
        });
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            self.discard_optional_special_memos();
            return CallDispatchLookup {
                cancelled: true,
                ..CallDispatchLookup::default()
            };
        }
        let call_key = (call_span.start_byte, call_span.end_byte);
        if let Some(lookup) = self.cpp_dispatch_cache.get(&call_key) {
            return lookup.clone();
        }
        if max_candidates == 0 {
            return CallDispatchLookup {
                budget_exhausted: true,
                diagnostics: vec![format!(
                    "exact call dispatch candidate budget omitted {}",
                    self.file
                )],
                ..CallDispatchLookup::default()
            };
        }

        let parse_was_uninitialized = matches!(self.parse, CallDispatchParse::Uninitialized);
        let mut work = CallRelationWork {
            examined_candidates: 1,
            ..CallRelationWork::default()
        };
        if matches!(self.parse, CallDispatchParse::Uninitialized) {
            work.scanned_files = 1;
            work.scanned_source_bytes = self.exact_source.len();
            let tree = if self.language == Language::None {
                Ok(None)
            } else {
                CallDispatchSyntax::parse(
                    analyzer,
                    &self.file,
                    self.language,
                    &self.exact_source,
                    cancellation,
                )
            };
            self.parse = CallDispatchParse::Ready(tree);
        }
        if self.language == Language::None {
            return unresolved_dispatch_lookup(
                DefinitionLookupStatus::UnsupportedLanguage,
                "exact call dispatch does not support this file language".to_string(),
                work,
            );
        }
        if let CallDispatchParse::Ready(Err(stop)) = &self.parse {
            return stopped_dispatch_syntax(stop, work);
        }
        if !matches!(self.parse, CallDispatchParse::Ready(Ok(Some(_)))) {
            return unresolved_dispatch_lookup(
                DefinitionLookupStatus::NotFound,
                format!("failed to parse {} for exact call dispatch", self.file),
                work,
            );
        };
        if self.language == Language::Cpp
            && !self.cpp_dispatch_prefetched
            && let Some(lookup) = self.prefetch_cpp_dispatches(
                analyzer,
                token,
                call_span,
                max_candidates,
                cancellation,
            )
        {
            return lookup;
        }
        let CallDispatchParse::Ready(Ok(Some(syntax))) = &self.parse else {
            unreachable!("a parsed C/C++ dispatch session retains its syntax tree");
        };
        let tree = syntax.tree(call_span);
        let special_dispatch_memos = &mut self.special_dispatch_memos;
        let language_request = CallDispatchLanguageRequest {
            analyzer,
            token,
            file: &self.file,
            source: &self.exact_source,
            tree,
            macro_inventory: syntax.macro_inventory(tree),
            call_span,
            member_selection,
            cancellation,
            work,
            special_dispatch_memos,
        };
        if let Some(lookup) = language_support_for_hook(self.language, "call_relation_provider")
            .and_then(|support| support.dispatch_special_call_site(language_request))
        {
            if lookup.cancelled || lookup.budget_exhausted {
                self.discard_optional_special_memos();
            }
            return lookup;
        }
        let callee_range = match classify_exact_reference_for_dispatch(
            exact_call_reference_for_call(tree, self.language, call_span),
            || {
                format!(
                    "range [{}, {}) is not one exact supported call expression in {}",
                    call_span.start_byte, call_span.end_byte, self.file
                )
            },
            work,
        ) {
            ControlFlow::Continue(range) => range,
            ControlFlow::Break(lookup) => return lookup,
        };
        // Batched resolution gives each callee range the outcome a batch of
        // that range alone gives: the per-file prefetch of `CallBindingCache`
        // (#2765) and the C/C++ dispatch prefetch above rest on the same
        // property of `resolve_call_target_batch_with_source`. So an outcome
        // an earlier batch resolved for an announced call answers that call,
        // and only the post-resolution steps below run per call.
        let callee_key = (callee_range.start_byte, callee_range.end_byte);
        let (outcome, cancelled) = if let Some(outcome) = self.callee_outcomes.get(&callee_key) {
            if self.prefetched_callees.contains(&callee_key) {
                // Speculation does not pay source/call work. This lookup runs
                // the same parse and scalar charge as a sequential demand.
                let sequential_work = CallRelationWork {
                    scanned_files: usize::from(parse_was_uninitialized),
                    scanned_source_bytes: if parse_was_uninitialized {
                        self.exact_source.len()
                    } else {
                        0
                    },
                    examined_candidates: 1,
                };
                debug_assert_eq!(
                    work, sequential_work,
                    "prefetch preserves staged scalar dispatch work"
                );
            }
            (
                Some(outcome.clone()),
                cancellation.is_some_and(CancellationToken::is_cancelled),
            )
        } else {
            let mut references = vec![callee_range];
            let mut batched = HashSet::from_iter([callee_key]);
            for call_span in std::mem::take(&mut self.expected_calls) {
                if let Some(ExactCallReference::Resolvable(range)) = exact_call_reference_for_call(
                    syntax.tree(&call_span),
                    self.language,
                    &call_span,
                ) {
                    let key = (range.start_byte, range.end_byte);
                    if !self.callee_outcomes.contains_key(&key) && batched.insert(key) {
                        references.push(range);
                    }
                }
            }
            if crate::profiling::enabled() {
                crate::profiling::note(format!(
                    "call_dispatch.batch file={} requests={}",
                    self.file,
                    references.len()
                ));
            }
            let batch = resolve_call_references_with_source(
                analyzer,
                token,
                &self.file,
                Arc::clone(&self.exact_source),
                syntax.primary(),
                tree,
                &references,
                cancellation,
                definition_session.as_deref_mut(),
            );
            let cancelled =
                batch.cancelled || cancellation.is_some_and(CancellationToken::is_cancelled);
            let mut own = None;
            for (range, outcome) in batch.resolved {
                let key = (range.start_byte, range.end_byte);
                if key == callee_key {
                    own = Some(outcome);
                } else if !cancelled {
                    // A cancelled batch may hold cancelled outcomes; the
                    // announced calls then resolve on their own.
                    self.callee_outcomes.insert(key, outcome);
                }
            }
            (own, cancelled)
        };
        let Some(outcome) = outcome else {
            return if cancelled {
                CallDispatchLookup {
                    cancelled: true,
                    work,
                    ..CallDispatchLookup::default()
                }
            } else {
                unresolved_dispatch_lookup(
                    DefinitionLookupStatus::NotFound,
                    "definition resolver returned no outcome for the exact call reference"
                        .to_string(),
                    work,
                )
            };
        };
        let mut lookup = CallDispatchLookup {
            cancelled,
            work,
            ..CallDispatchLookup::default()
        };
        if outcome.outcome.status == DefinitionLookupStatus::UnresolvableImportBoundary {
            lookup.boundary = Some(call_target_boundary_evidence(
                analyzer, &self.file, &outcome,
            ));
        }
        let site = ExternalCalleeSite {
            source: &self.exact_source,
            tree,
            callee_start_byte: callee_range.start_byte,
            file_evidence: &self.file_evidence,
        };
        apply_call_target_outcome(
            Some(analyzer),
            &mut lookup,
            expand_imported_external_callee_with_prefetched(
                analyzer,
                &self.file,
                outcome,
                Some(&site),
                self.prefetched_expansions.get(&callee_key),
                definition_session.as_deref_mut(),
            ),
            max_candidates,
            self.language,
            Some(&site),
        );
        refine_resolved_call_target_proofs(
            &mut lookup,
            self.language,
            analyzer,
            token,
            &self.file,
            &site,
            definition_session,
        );
        refine_selector_call_target_at_call(
            &mut lookup,
            analyzer,
            token,
            &self.file,
            &self.exact_source,
            tree,
            &callee_range,
            cancellation,
            member_selection,
        );
        lookup
    }
}

#[allow(clippy::too_many_arguments)]
fn refine_selector_call_target_at_call(
    lookup: &mut CallDispatchLookup,
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    tree: &tree_sitter::Tree,
    callee_range: &Range,
    cancellation: Option<&CancellationToken>,
    member_selection: Option<&crate::analyzer::semantic::DeferredMemberSelection>,
) {
    if let Some(support) =
        language_support_for_hook(language_for_file(file), "refine_selector_call_target")
    {
        let mut reuse = crate::analyzer::reuse_verdict::ReuseVerdict::Content;
        support.refine_selector_call_target(
            lookup,
            analyzer,
            token,
            file,
            source,
            tree,
            callee_range,
            cancellation,
            member_selection,
            &mut reuse,
        );
        // The dispatch lookup cannot carry a verdict; it joins the current
        // captures, where the hook's ambient mark went.
        analyzer.join_reuse_verdict(reuse);
    }
}

impl CallRelationService {
    #[doc(hidden)]
    pub fn dispatch_session(file: ProjectFile, exact_source: Arc<str>) -> CallDispatchSession {
        CallDispatchSession {
            admission: Arc::new(()),
            language: language_for_file(&file),
            file,
            exact_source,
            parse: CallDispatchParse::Uninitialized,
            file_evidence: ExternalCalleeFileEvidence::default(),
            cpp_dispatch_cache: HashMap::default(),
            cpp_dispatch_prefetched: false,
            expected_calls: Vec::new(),
            callee_outcomes: HashMap::default(),
            prefetched_callees: HashSet::default(),
            prefetched_expansions: HashMap::default(),
            special_dispatch_memos: SpecialDispatchMemos::default(),
        }
    }

    /// Resolve one exact whole-call span against one exact source snapshot.
    ///
    /// The caller supplies the source owned by the semantic artifact's
    /// revision. This method never rereads the file, so its byte span cannot
    /// race a newer disk or overlay snapshot. The same batched definition
    /// resolution core is used by legacy outgoing call relations below.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn dispatch_at_bounded(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        location: &ExactCallLocation,
        exact_source: Arc<str>,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CallDispatchLookup {
        Self::dispatch_many_at_bounded(
            analyzer,
            token,
            &location.file,
            std::slice::from_ref(&location.call_span),
            exact_source,
            limits,
            cancellation,
        )
        .pop()
        .expect("one exact call location produces one dispatch lookup")
    }

    /// Resolve several exact call spans in one source snapshot with one parse
    /// and one definition-resolution batch.
    ///
    /// This is crate-visible only so analyzer-owned projections can reject
    /// broad structural candidates before semantic lowering without exposing
    /// low-level dispatch boundaries as public API. `max_candidates` applies
    /// independently to each call's target set, not to `call_spans` itself.
    pub(crate) fn dispatch_many_at_bounded(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        file: &ProjectFile,
        call_spans: &[Range],
        exact_source: Arc<str>,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> Vec<CallDispatchLookup> {
        let repeated = |lookup: CallDispatchLookup| vec![lookup; call_spans.len()];
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return repeated(CallDispatchLookup {
                cancelled: true,
                ..CallDispatchLookup::default()
            });
        }
        if limits.max_files == 0 || limits.max_source_bytes == 0 || limits.max_candidates == 0 {
            return repeated(CallDispatchLookup {
                budget_exhausted: true,
                diagnostics: vec![format!("exact call dispatch budget omitted {file}")],
                ..CallDispatchLookup::default()
            });
        }
        if exact_source.len() > limits.max_source_bytes {
            return repeated(CallDispatchLookup {
                budget_exhausted: true,
                diagnostics: vec![format!("exact call dispatch source budget omitted {file}")],
                ..CallDispatchLookup::default()
            });
        }

        let work = CallRelationWork {
            scanned_files: 1,
            scanned_source_bytes: exact_source.len(),
            examined_candidates: 1,
        };
        let language = language_for_file(file);
        if language == Language::None {
            return repeated(unresolved_dispatch_lookup(
                DefinitionLookupStatus::UnsupportedLanguage,
                "exact call dispatch does not support this file language".to_string(),
                work,
            ));
        }
        let syntax = match CallDispatchSyntax::parse(
            analyzer,
            file,
            language,
            &exact_source,
            cancellation,
        ) {
            Ok(syntax) => syntax,
            Err(stop) => return repeated(stopped_dispatch_syntax(&stop, work)),
        };
        let Some(syntax) = syntax else {
            return repeated(unresolved_dispatch_lookup(
                DefinitionLookupStatus::NotFound,
                format!("failed to parse {file} for exact call dispatch"),
                work,
            ));
        };
        let mut lookups = vec![None; call_spans.len()];
        let mut resolvable = Vec::with_capacity(call_spans.len());
        let mut special_dispatch_memos = SpecialDispatchMemos::default();
        for (index, call_span) in call_spans.iter().enumerate() {
            let tree = syntax.tree(call_span);
            if let Some(lookup) = language_support_for_hook(language, "call_relation_provider")
                .and_then(|support| {
                    support.dispatch_special_call_site(CallDispatchLanguageRequest {
                        analyzer,
                        token,
                        file,
                        source: &exact_source,
                        tree,
                        macro_inventory: syntax.macro_inventory(tree),
                        call_span,
                        member_selection: None,
                        cancellation,
                        work,
                        special_dispatch_memos: &mut special_dispatch_memos,
                    })
                })
            {
                lookups[index] = Some(lookup);
                continue;
            }
            match classify_exact_reference_for_dispatch(
                exact_call_reference_for_call(tree, language, call_span),
                || {
                    format!(
                        "range [{}, {}) is not one exact supported call expression in {file}",
                        call_span.start_byte, call_span.end_byte
                    )
                },
                work,
            ) {
                ControlFlow::Continue(range) => resolvable.push((index, range)),
                ControlFlow::Break(lookup) => lookups[index] = Some(lookup),
            }
        }
        let references = resolvable
            .iter()
            .map(|(_, range)| *range)
            .collect::<Vec<_>>();
        // One session holds the language's batch operation for the whole file,
        // so each call's expansion and refinement read through the operation
        // that resolved it, as `CallDispatchSession` does.
        let mut definition_session = super::get_definition::ScalarCallTargetSession::new(analyzer);
        let batch = resolve_call_references_with_source(
            analyzer,
            token,
            file,
            Arc::clone(&exact_source),
            syntax.primary(),
            syntax.primary(),
            &references,
            cancellation,
            Some(&mut definition_session),
        );
        // One memo for the whole file: every site below classifies its callee
        // against the same exact source and admitted syntax forest.
        let file_evidence = ExternalCalleeFileEvidence::default();
        for ((index, callee_range), (_, outcome)) in resolvable.iter().zip(batch.resolved) {
            let tree = syntax.tree(&call_spans[*index]);
            let mut lookup = CallDispatchLookup {
                cancelled: batch.cancelled,
                work,
                ..CallDispatchLookup::default()
            };
            if outcome.outcome.status == DefinitionLookupStatus::UnresolvableImportBoundary {
                lookup.boundary = Some(call_target_boundary_evidence(analyzer, file, &outcome));
            }
            let site = ExternalCalleeSite {
                source: &exact_source,
                tree,
                callee_start_byte: callee_range.start_byte,
                file_evidence: &file_evidence,
            };
            apply_call_target_outcome(
                Some(analyzer),
                &mut lookup,
                expand_imported_external_callee_with_prefetched(
                    analyzer,
                    file,
                    outcome,
                    Some(&site),
                    None,
                    Some(&mut definition_session),
                ),
                limits.max_candidates,
                language,
                Some(&site),
            );
            refine_resolved_call_target_proofs(
                &mut lookup,
                language,
                analyzer,
                token,
                file,
                &site,
                Some(&mut definition_session),
            );
            if language == Language::Go {
                refine_selector_call_target_at_call(
                    &mut lookup,
                    analyzer,
                    token,
                    file,
                    &exact_source,
                    tree,
                    callee_range,
                    cancellation,
                    None,
                );
            }
            lookups[*index] = Some(lookup);
        }
        let cancelled =
            batch.cancelled || cancellation.is_some_and(CancellationToken::is_cancelled);
        lookups
            .into_iter()
            .map(|lookup| {
                let mut lookup = lookup.unwrap_or_else(|| {
                    if cancelled {
                        CallDispatchLookup {
                            cancelled: true,
                            work,
                            ..CallDispatchLookup::default()
                        }
                    } else {
                        unresolved_dispatch_lookup(
                            DefinitionLookupStatus::NotFound,
                            "definition resolver returned no outcome for the exact call reference"
                                .to_string(),
                            work,
                        )
                    }
                });
                lookup.cancelled |= cancelled;
                lookup
            })
            .collect()
    }

    pub fn incoming(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        target: &CodeUnit,
        max_files: usize,
        max_sites: usize,
    ) -> CallRelationResult {
        Self::incoming_bounded(
            analyzer,
            token,
            target,
            unbounded_call_relation_limits(max_files, max_sites),
            None,
        )
    }

    pub fn incoming_bounded(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        target: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CallRelationResult {
        Self::incoming_with_unproven_limit(
            analyzer,
            token,
            target,
            limits,
            FuzzyResult::MAX_UNPROVEN_HITS_PER_SYMBOL,
            cancellation,
        )
    }

    /// Incoming call evidence with an explicit unproven retention grant.
    pub fn incoming_with_unproven_limit(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        target: &CodeUnit,
        limits: CallRelationLimits,
        max_unproven: usize,
        cancellation: Option<&CancellationToken>,
    ) -> CallRelationResult {
        Self::incoming_batch_with_unproven_limit(
            analyzer,
            token,
            std::slice::from_ref(target),
            limits,
            max_unproven,
            cancellation,
        )
        .pop()
        .expect("a batch of one returns one result")
    }

    /// One incoming result per target, with independent admission and output caps.
    pub fn incoming_batch_with_unproven_limit(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        targets: &[CodeUnit],
        limits: CallRelationLimits,
        max_unproven: usize,
        cancellation: Option<&CancellationToken>,
    ) -> Vec<CallRelationResult> {
        let mut answers: Vec<Option<CallRelationResult>> =
            (0..targets.len()).map(|_| None).collect();
        let mut legacy = Vec::new();
        let mut indices = Vec::new();
        for (index, target) in targets.iter().enumerate() {
            if let Some(answer) =
                Self::incoming_without_usage(analyzer, target, limits, cancellation)
            {
                answers[index] = Some(answer);
            } else {
                legacy.push(target.clone());
                indices.push(index);
            }
        }
        let mut finder = UsageFinder::new().with_unproven_limit(max_unproven);
        if let Some(cancellation) = cancellation {
            finder = finder.with_cancellation(cancellation.clone());
        }
        let queries = finder.query_batch_with_source_budget(
            analyzer,
            &legacy,
            limits.max_files,
            limits.max_candidates,
            limits.max_source_bytes,
        );
        assert_eq!(queries.len(), legacy.len());
        for ((index, target), query) in indices.into_iter().zip(&legacy).zip(queries) {
            answers[index] = Some(Self::project_incoming_query(
                analyzer,
                token,
                target,
                limits,
                cancellation,
                query,
            ));
        }
        targets
            .iter()
            .zip(answers)
            .map(|(target, answer)| {
                let result = answer
                    .expect("every incoming target has an answer")
                    .with_diagnostic_limits(limits);
                record_call_relation_read(
                    analyzer,
                    crate::analyzer::read_ledger::LookupKind::Callers,
                    target,
                    &result,
                );
                result
            })
            .collect()
    }

    /// The answer for a request no provider needs to see: a target that is not
    /// a call-relation unit, or a budget with no room for any work.
    #[doc(hidden)]
    pub fn incoming_preflight(
        target: &CodeUnit,
        limits: CallRelationLimits,
    ) -> Option<CallRelationResult> {
        if !is_call_relation_unit(target) {
            return Some(CallRelationResult::default());
        }
        if let Some(budget_refusal) = CallRelationBudgetRefusal::preflight(limits) {
            let context = target.fq_name().to_string();
            return Some(CallRelationResult {
                caller_inventory: CallerInventoryCoverage::Incomplete,
                truncated: true,
                budget_refusals: vec![budget_refusal],
                diagnostics: vec![CallRelationDiagnostic::new(
                    if limits.max_files == 0 {
                        CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::Files)
                    } else if limits.max_source_bytes == 0 {
                        CallRelationDiagnosticCode::ScanGrantRefused(
                            CallRelationScanLimit::SourceBytes,
                        )
                    } else {
                        CallRelationDiagnosticCode::BudgetExhausted
                    },
                    CallRelationDiagnosticPayload::BudgetOmitted {
                        subject: target.fq_name().to_string(),
                    },
                    context,
                )],
                ..CallRelationResult::default()
            });
        }
        None
    }

    /// The call sites in `file` whose callee is one of `targets`, one result
    /// per target in order, computed in the forward direction: every call site
    /// of the file is resolved and the sites resolving to a target are
    /// projected through the language's incoming-call rules. The union of the
    /// answers over every file equals [`Self::incoming_bounded`]'s sites for
    /// the target, so a consumer that needs only one file's rows reads only
    /// that file, its resolution lookups and the targets' declarations.
    ///
    /// Incompleteness is per file: a reference in `file` that the forward
    /// resolver left unresolved or ambiguous makes every target's answer for
    /// the file Incomplete, never silently empty. None means the file's
    /// language has no in-file form: no native call-relation provider, or no
    /// forward edge surface (Go has none today).
    ///
    /// The file's language selects the provider, so a target in another
    /// language is answered only when the file's resolver reaches it.
    /// Whether the language supplies an in-file incoming projection.
    pub fn supports_incoming_in_file(language: crate::analyzer::Language) -> bool {
        language_support_for_hook(language, "call_relation_provider")
            .and_then(|support| support.call_relation_provider())
            .is_some_and(|provider| provider.supports_incoming_in_file())
    }

    pub fn incoming_in_file(
        analyzer: &dyn IAnalyzer,
        _token: QueryToken<'_>,
        file: &ProjectFile,
        targets: &[CodeUnit],
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> Option<Vec<CallRelationResult>> {
        let provider = language_support_for_hook(language_for_file(file), "call_relation_provider")
            .and_then(|support| support.call_relation_provider())?;
        if forward_axis_gate(analyzer, file, analyzer.project().analysis_generation()).is_some() {
            // The language has no forward producer, so a forward answer would
            // be an Incomplete file with no rows instead of an in-file form.
            return None;
        }
        let mut answers: Vec<Option<CallRelationResult>> = vec![None; targets.len()];
        let mut admitted = Vec::new();
        let mut indices = Vec::new();
        for (index, target) in targets.iter().enumerate() {
            if let Some(answer) = Self::incoming_preflight(target, limits) {
                answers[index] = Some(answer);
            } else {
                admitted.push(target.clone());
                indices.push(index);
            }
        }
        if !admitted.is_empty() {
            // Admit bytes before deriving occurrences or resolving the file.
            // As in the reverse projection, a refused source has no sites and
            // consumes no file, byte, or candidate work.
            let refused_source_bytes = if cancellation.is_some_and(CancellationToken::is_cancelled)
            {
                None
            } else {
                analyzer
                    .indexed_source(file)
                    .map(|source| source.len())
                    .filter(|&bytes| bytes > limits.max_source_bytes)
            };
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                for index in indices {
                    answers[index] = Some(CallRelationResult {
                        caller_inventory: CallerInventoryCoverage::Incomplete,
                        cancelled: true,
                        ..CallRelationResult::default()
                    });
                }
                return Some(Self::stamp_in_file_answers(
                    provider, targets, answers, limits,
                ));
            }
            if let Some(attempted) = refused_source_bytes {
                for index in indices {
                    let target = &targets[index];
                    answers[index] = Some(CallRelationResult {
                        caller_inventory: CallerInventoryCoverage::Incomplete,
                        truncated: true,
                        budget_refusals: vec![CallRelationBudgetRefusal::SourceBytes {
                            consumed: 0,
                            attempted,
                            limit: limits.max_source_bytes,
                        }],
                        diagnostics: vec![CallRelationDiagnostic::new(
                            CallRelationDiagnosticCode::ScanGrantRefused(
                                CallRelationScanLimit::SourceBytes,
                            ),
                            CallRelationDiagnosticPayload::SourceBudgetRefused {
                                target: target.fq_name().to_string(),
                            }
                            .at(file, None),
                            target.fq_name().to_string(),
                        )],
                        ..CallRelationResult::default()
                    });
                }
                return Some(Self::stamp_in_file_answers(
                    provider, targets, answers, limits,
                ));
            }
            let fallback = CancellationToken::new();
            let forward =
                match forward_edges_for_file(analyzer, file, cancellation.unwrap_or(&fallback)) {
                    Ok(forward) => forward,
                    Err(OccurrencesCancelled) => {
                        for index in indices {
                            answers[index] = Some(CallRelationResult {
                                caller_inventory: CallerInventoryCoverage::Incomplete,
                                cancelled: true,
                                ..CallRelationResult::default()
                            });
                        }
                        return Some(Self::stamp_in_file_answers(
                            provider, targets, answers, limits,
                        ));
                    }
                };
            let projected = provider.incoming_in_file(
                analyzer,
                file,
                &forward,
                &admitted,
                limits,
                cancellation,
            )?;
            assert_eq!(
                projected.len(),
                admitted.len(),
                "an in-file answer per admitted target"
            );
            for (index, answer) in indices.into_iter().zip(projected) {
                answers[index] = Some(answer);
            }
        }
        Some(Self::stamp_in_file_answers(
            provider, targets, answers, limits,
        ))
    }

    fn stamp_in_file_answers(
        provider: &dyn CallRelationProvider,
        targets: &[CodeUnit],
        answers: Vec<Option<CallRelationResult>>,
        limits: CallRelationLimits,
    ) -> Vec<CallRelationResult> {
        answers
            .into_iter()
            .zip(targets)
            .map(|(answer, target)| {
                let mut answer = answer.expect("every in-file target has an answer");
                // Preflight is provider-independent, matching the reverse
                // path which returns it before assigning provider authority.
                if Self::incoming_preflight(target, limits).is_none() {
                    answer.proof_authority = provider.proof_authority();
                }
                answer.with_diagnostic_limits(limits)
            })
            .collect()
    }

    fn incoming_without_usage(
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> Option<CallRelationResult> {
        if let Some(answer) = Self::incoming_preflight(target, limits) {
            return Some(answer);
        }
        if let Some(provider) =
            language_support_for_hook(language_for_file(target.source()), "call_relation_provider")
                .and_then(|support| support.call_relation_provider())
        {
            let mut answer = provider.incoming(analyzer, target, limits, cancellation);
            answer.proof_authority = provider.proof_authority();
            return Some(answer);
        }
        None
    }

    fn project_incoming_query(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        target: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
        query: super::finder::QueryResult,
    ) -> CallRelationResult {
        let mut budget_refusals = Vec::new();
        if query.candidate_files_budget_exhausted {
            CallRelationBudgetRefusal::Files {
                consumed: limits.max_files,
                limit: limits.max_files,
            }
            .record(&mut budget_refusals);
        }
        if let Some((consumed, attempted, limit)) = query.source_byte_refusal {
            CallRelationBudgetRefusal::SourceBytes {
                consumed,
                attempted,
                limit,
            }
            .record(&mut budget_refusals);
        }
        let mut work = CallRelationWork {
            scanned_files: query.candidate_files.len(),
            scanned_source_bytes: query.scanned_source_bytes,
            examined_candidates: 0,
        };
        let query_cancelled = query.completion == UsageQueryCompletion::Cancelled;
        let (mut hits, mut truncated, mut diagnostics) = call_hits(query.result, target);
        if query.source_bytes_truncated {
            diagnostics.push(CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::SourceBytes),
                CallRelationDiagnosticPayload::SourceBudgetTruncated {
                    target: target.fq_name().to_string(),
                },
                target.fq_name().to_string(),
            ));
        }
        if query.candidate_files_budget_exhausted {
            diagnostics.push(CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::Files),
                CallRelationDiagnosticPayload::FileBudgetTruncated {
                    target: target.fq_name().to_string(),
                },
                target.fq_name().to_string(),
            ));
        }
        truncated |= query.candidate_files_truncated || query.source_bytes_truncated;
        let mut syntax_cache = CallSyntaxCache::default();
        let mut sites = Vec::new();
        let mut cancelled = query_cancelled;
        truncated |= query_cancelled;
        let mut omitted = 0usize;
        // call_hits flattens HashMaps, so its order varies between runs. Sort
        // before the cap so the retained candidates are the same on every run.
        // Proven hits sort first, so the cap does not drop a proven caller in
        // favor of an unproven one from an earlier file.
        hits.sort_by(|(left, left_proof), (right, right_proof)| {
            proof_rank(*left_proof)
                .cmp(&proof_rank(*right_proof))
                .then_with(|| left.file.cmp(&right.file))
                .then_with(|| left.start_offset.cmp(&right.start_offset))
                .then_with(|| left.end_offset.cmp(&right.end_offset))
                .then_with(|| left.enclosing.cmp(&right.enclosing))
                .then_with(|| left.kind.cmp(&right.kind))
        });
        if hits.len() > limits.max_candidates {
            truncated = true;
            CallRelationBudgetRefusal::Candidates {
                consumed: limits.max_candidates,
                limit: limits.max_candidates,
            }
            .record(&mut budget_refusals);
            diagnostics.push(
                CallRelationDiagnostic::new(
                    CallRelationDiagnosticCode::CandidateLimit,
                    CallRelationDiagnosticPayload::RetainedCandidates {
                        target: target.fq_name().to_string(),
                        limit: limits.max_candidates,
                    },
                    target.fq_name().to_string(),
                )
                .with_count(hits.len().saturating_sub(limits.max_candidates)),
            );
        }
        hits.truncate(limits.max_candidates);
        for (hit, proof) in hits {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                cancelled = true;
                truncated = true;
                break;
            }
            if !matches!(
                hit.kind,
                UsageHitKind::Reference | UsageHitKind::SelfReceiver
            ) {
                continue;
            }
            work.examined_candidates = work.examined_candidates.saturating_add(1);
            match project_incoming_call_hit(analyzer, &mut syntax_cache, target, hit, proof) {
                Ok(site) => sites.push(site),
                Err(IncomingCallOmission::KeywordLabel) => {}
                Err(
                    IncomingCallOmission::CallerUnavailable
                    | IncomingCallOmission::SyntaxUnavailable,
                ) => {
                    omitted = omitted.saturating_add(1);
                }
            }
        }
        if omitted > 0 {
            truncated = true;
            append_incoming_projection_omission(&mut diagnostics, target, omitted);
        }
        if language_support_for_hook(
            language_for_file(target.source()),
            "incoming_call_target_proof",
        )
        .is_some_and(|support| support.refine_legacy_incoming_overload_families())
        {
            let (refined, target_lookup_truncated) = refine_incoming_call_targets(
                analyzer,
                target,
                sites,
                cancellation,
                &mut diagnostics,
            );
            sites = refined;
            truncated |= target_lookup_truncated;
            cancelled |= cancellation.is_some_and(CancellationToken::is_cancelled);
            truncated |= cancelled;
        }

        // Usage graphs intentionally suppress references enclosed by the target
        // itself. Recover those exact recursive edges from the target's own
        // outgoing relation so incoming and outgoing traversal stay symmetric.
        if !cancelled {
            let recursive = Self::outgoing_bounded(
                analyzer,
                token,
                target,
                CallRelationLimits {
                    max_files: limits.max_files.saturating_sub(work.scanned_files),
                    max_source_bytes: limits
                        .max_source_bytes
                        .saturating_sub(work.scanned_source_bytes),
                    max_candidates: limits
                        .max_candidates
                        .saturating_sub(work.examined_candidates),
                },
                cancellation,
            );
            work.add(recursive.work);
            for refusal in recursive.budget_refusals {
                refusal.record(&mut budget_refusals);
            }
            truncated |= recursive.truncated;
            cancelled |= recursive.cancelled;
            diagnostics.extend(recursive.diagnostics);
            sites.extend(
                recursive
                    .sites
                    .into_iter()
                    .filter(|site| site.caller == *target && site.callee == *target),
            );
        }

        sort_and_dedup_sites(&mut sites);
        if sites.len() > limits.max_candidates {
            let omitted = sites.len().saturating_sub(limits.max_candidates);
            sites.truncate(limits.max_candidates);
            truncated = true;
            CallRelationBudgetRefusal::Candidates {
                consumed: limits.max_candidates,
                limit: limits.max_candidates,
            }
            .record(&mut budget_refusals);
            diagnostics.push(
                CallRelationDiagnostic::new(
                    CallRelationDiagnosticCode::CandidateLimit,
                    CallRelationDiagnosticPayload::RetainedCandidates {
                        target: target.fq_name().to_string(),
                        limit: limits.max_candidates,
                    },
                    target.fq_name().to_string(),
                )
                .with_count(omitted),
            );
        }
        CallRelationDiagnostic::deduplicate(&mut diagnostics);
        CallRelationResult {
            sites,
            dispatch_candidates: Vec::new(),
            external_terminal_sites: Vec::new(),
            truncated,
            cancelled,
            diagnostics,
            caller_inventory: CallerInventoryCoverage::Unknown,
            proof_authority: UsageProofAuthority::Legacy,
            work,
            budget_refusals,
        }
    }

    pub fn outgoing(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        caller: &CodeUnit,
        max_sites: usize,
    ) -> CallRelationResult {
        Self::outgoing_bounded(
            analyzer,
            token,
            caller,
            unbounded_call_relation_limits(1, max_sites),
            None,
        )
    }

    pub fn outgoing_bounded(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        caller: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CallRelationResult {
        Self::outgoing_answer(analyzer, token, caller, limits, cancellation).0
    }

    fn build_outgoing_answer(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        caller: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> OutgoingCallAnswer {
        let compute = || {
            Self::outgoing_bounded_inner(analyzer, token, caller, limits, cancellation)
                .with_diagnostic_limits(limits)
        };
        let (relation, computation) = if crate::analyzer::read_attribution_records_reads(|| {
            analyzer.read_ledger_attached()
        }) {
            let (relation, computation) =
                crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, compute);
            (relation, Some(computation))
        } else {
            // Registration still selects request state and reports opener
            // and teardown failures. Only unused ledger/identity work is skipped.
            let _scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
            (compute(), None)
        };
        let (identity, owned_completion) =
            computation.as_ref().map_or((None, false), |computation| {
                let (identity, owned) = outgoing_answer_identity(
                    &relation,
                    computation.completion(),
                    &computation.captured_keys(),
                );
                (Some(identity), owned)
            });
        OutgoingCallAnswer {
            relation,
            computation,
            identity,
            owned_completion,
        }
    }

    pub(crate) fn outgoing_with_identity(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        caller: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> (CallRelationResult, crate::analyzer::semantic::StableDigest) {
        let compute = || Self::outgoing_answer(analyzer, token, caller, limits, cancellation);
        let (relation, identity) = if crate::analyzer::read_attribution_records_reads(|| {
            analyzer.read_ledger_attached()
        }) {
            compute()
        } else {
            // An explicit identity consumer needs a ledger even when its
            // caller has none. Result-only consumers never enter here.
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, compute).0
        };
        (
            relation,
            identity.expect("identity consumer captures outgoing reads"),
        )
    }

    fn outgoing_answer(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        caller: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> (
        CallRelationResult,
        Option<crate::analyzer::semantic::StableDigest>,
    ) {
        let answer = Self::build_outgoing_answer(analyzer, token, caller, limits, cancellation);
        // Fresh capture has already forwarded normal completion, reads and
        // original failures. Only retained lower receipts replay on a hit.
        if let Some(identity) = answer.identity {
            record_call_relation_identity(
                analyzer,
                crate::analyzer::read_ledger::LookupKind::Callees,
                caller,
                &answer.relation,
                identity,
            );
        }
        (answer.relation, answer.identity)
    }

    pub(crate) fn verify_outgoing_answer(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        caller: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
        verified: &mut crate::analyzer::query_content::VerifiedInputs,
    ) -> OutgoingReplay {
        use crate::analyzer::i_analyzer::capture_quiet_read_verification;
        let (answer, evidence) = capture_quiet_read_verification(analyzer, || {
            Self::build_outgoing_answer(analyzer, token, caller, limits, cancellation)
        });
        let computation = answer
            .computation
            .as_ref()
            .expect("verification attaches its read ledger");
        let expected_identity = answer
            .identity
            .expect("captured outgoing answer has identity");
        if !evidence.allows_owned_output()
            || !computation.content_reads_bounded()
            || !answer.owned_completion
            || !evidence.completion.coverage.is_owned()
            || answer.relation.cancelled
            || answer.relation.truncated
            || !answer.relation.budget_refusals.is_empty()
            || cancellation.is_some_and(CancellationToken::is_cancelled)
            || answer.relation.diagnostics.iter().any(|diagnostic| {
                matches!(
                    diagnostic.code,
                    CallRelationDiagnosticCode::AnalysisFailed
                        | CallRelationDiagnosticCode::ParseFailed
                        | CallRelationDiagnosticCode::BudgetExhausted
                        | CallRelationDiagnosticCode::CandidateLimit
                        | CallRelationDiagnosticCode::ScanGrantRefused(_)
                )
            })
        {
            return OutgoingReplay::Unavailable;
        }
        let (identity, covered) = outgoing_answer_identity(
            &answer.relation,
            &evidence.completion,
            &computation.captured_keys(),
        );
        if !covered || identity != expected_identity {
            return OutgoingReplay::Unavailable;
        }
        if !evidence
            .completion
            .coverage
            .inputs_current(analyzer, verified)
        {
            return OutgoingReplay::Unavailable;
        }
        OutgoingReplay::Identity(expected_identity, evidence.completion.coverage)
    }

    fn outgoing_bounded_inner(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        caller: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CallRelationResult {
        if !is_call_relation_unit(caller) {
            return CallRelationResult::default();
        }
        if let Some(provider) =
            language_support_for_hook(language_for_file(caller.source()), "call_relation_provider")
                .and_then(|support| support.call_relation_provider())
        {
            let mut answer = provider.outgoing(analyzer, caller, limits, cancellation);
            answer.proof_authority = provider.proof_authority();
            return answer;
        }
        if let Some(refusal) = CallRelationBudgetRefusal::preflight(limits) {
            let context = caller.fq_name().to_string();
            return CallRelationResult {
                truncated: true,
                budget_refusals: vec![refusal],
                diagnostics: vec![CallRelationDiagnostic::new(
                    if limits.max_files == 0 {
                        CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::Files)
                    } else if limits.max_source_bytes == 0 {
                        CallRelationDiagnosticCode::ScanGrantRefused(
                            CallRelationScanLimit::SourceBytes,
                        )
                    } else {
                        CallRelationDiagnosticCode::BudgetExhausted
                    },
                    CallRelationDiagnosticPayload::BudgetOmitted {
                        subject: caller.fq_name().to_string(),
                    },
                    context,
                )],
                ..CallRelationResult::default()
            };
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return CallRelationResult {
                truncated: true,
                cancelled: true,
                ..CallRelationResult::default()
            };
        }
        let Some(source) = analyzer
            .indexed_source(caller.source())
            .map(Arc::<str>::from)
        else {
            return CallRelationResult {
                diagnostics: vec![CallRelationDiagnostic::analysis_failed(
                    CallRelationDiagnosticPayload::IndexedSourceUnavailable
                        .at(caller.source(), None),
                    caller.fq_name().to_string(),
                    "indexed_source_unavailable".to_string(),
                )],
                ..CallRelationResult::default()
            };
        };
        if source.len() > limits.max_source_bytes || limits.max_files == 0 {
            let context = caller.fq_name().to_string();
            return CallRelationResult {
                truncated: true,
                budget_refusals: vec![CallRelationBudgetRefusal::SourceBytes {
                    consumed: 0,
                    attempted: source.len(),
                    limit: limits.max_source_bytes,
                }],
                diagnostics: vec![CallRelationDiagnostic::new(
                    CallRelationDiagnosticCode::ScanGrantRefused(
                        CallRelationScanLimit::SourceBytes,
                    ),
                    CallRelationDiagnosticPayload::BudgetFileOmitted.at(caller.source(), None),
                    context,
                )],
                ..CallRelationResult::default()
            };
        }
        let language = language_for_file(caller.source());
        let Some(tree) = parse_tree_for_language(caller.source(), language, &source) else {
            return CallRelationResult {
                diagnostics: vec![CallRelationDiagnostic::new(
                    CallRelationDiagnosticCode::ParseFailed,
                    CallRelationDiagnosticPayload::ParseFailed.at(caller.source(), None),
                    caller.fq_name().to_string(),
                )],
                ..CallRelationResult::default()
            };
        };
        let Some(caller_range) = analyzer.ranges_of(caller).into_iter().min_by_key(range_key)
        else {
            return CallRelationResult {
                diagnostics: vec![CallRelationDiagnostic::analysis_failed(
                    CallRelationDiagnosticPayload::DeclarationRangeUnavailable {
                        target: caller.fq_name().to_string(),
                    },
                    caller.fq_name().to_string(),
                    "declaration_range_unavailable".to_string(),
                )],
                ..CallRelationResult::default()
            };
        };
        let candidate_limit = limits.max_candidates.saturating_add(1);
        let candidates =
            call_reference_ranges_in_tree(&tree, language, &caller_range, candidate_limit);
        let mut truncated = candidates.len() > limits.max_candidates;
        let budget_refusals = if truncated {
            vec![CallRelationBudgetRefusal::Candidates {
                consumed: limits.max_candidates,
                limit: limits.max_candidates,
            }]
        } else {
            Vec::new()
        };
        let mut diagnostics = truncated
            .then(|| {
                CallRelationDiagnostic::new(
                    CallRelationDiagnosticCode::CandidateLimit,
                    CallRelationDiagnosticPayload::RetainedCandidates {
                        target: caller.fq_name().to_string(),
                        limit: limits.max_candidates,
                    },
                    caller.fq_name().to_string(),
                )
                .with_count(candidates.len().saturating_sub(limits.max_candidates))
            })
            .into_iter()
            .collect::<Vec<_>>();
        let candidates = candidates
            .into_iter()
            .take(limits.max_candidates)
            .collect::<Vec<_>>();
        let batch = resolve_call_references_with_source(
            analyzer,
            token,
            caller.source(),
            Arc::clone(&source),
            &tree,
            &tree,
            &candidates,
            cancellation,
            None,
        );
        let mut sites = Vec::new();
        let mut syntax_cache = CallSyntaxCache::default();
        let mut ambiguous = 0usize;
        let mut retained_ambiguous = 0usize;
        let mut omitted = 0usize;
        let mut navigation_truncated = false;
        let mut cancelled = batch.cancelled;
        for (candidate, outcome) in batch.resolved {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                cancelled = true;
                break;
            }
            if outcome.exact_external_call.is_some() {
                // The resolver has named a callable outside the indexed
                // workspace. It is a complete boundary leaf for this
                // declaration traversal, even though it has no CodeUnit to
                // publish as a workspace callee. Counting it as an omitted
                // candidate makes a caller relation incomplete for a call
                // whose identity is already proven structurally. Rust publishes
                // the resolver-owned identity with the proof; Go's native
                // adapter publishes the proof alone, and neither is read here.
                assert!(
                    outcome.outcome.definitions.is_empty(),
                    "an exact external call cannot also have workspace definitions"
                );
                continue;
            }
            let uncertain_identity = outcome.structure_unavailable || outcome.unproven_link_unit;
            if outcome.truncated {
                navigation_truncated = true;
                truncated = true;
                omitted = omitted.saturating_add(1);
            }
            let mut resolution = resolve_outgoing_call_candidate(
                analyzer,
                outcome.outcome.status,
                outcome.outcome.definitions,
            );
            if uncertain_identity && resolution.proof.is_some() {
                resolution.proof = Some(UsageProof::Unproven);
            }
            let Some(proof) = resolution.proof else {
                omitted = omitted.saturating_add(resolution.omitted);
                continue;
            };
            ambiguous = ambiguous.saturating_add(usize::from(resolution.ambiguous));
            let Some(syntax) = syntax_cache.syntax_for_range(
                analyzer,
                caller.source(),
                candidate.start_byte,
                candidate.end_byte,
            ) else {
                omitted = omitted.saturating_add(1);
                continue;
            };
            omitted = omitted.saturating_add(resolution.omitted);
            if resolution.ambiguous && resolution.fully_retained && !outcome.truncated {
                retained_ambiguous = retained_ambiguous.saturating_add(1);
            }
            for callee in resolution.callees {
                sites.push(raw_call_site(
                    caller.source().clone(),
                    caller.clone(),
                    callee,
                    syntax.clone(),
                    proof,
                ));
            }
        }
        if navigation_truncated
            && !diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == CallRelationDiagnosticCode::CandidateLimit)
        {
            diagnostics.push(CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::CandidateLimit,
                CallRelationDiagnosticPayload::NavigationTruncated {
                    target: caller.fq_name().to_string(),
                },
                caller.fq_name().to_string(),
            ));
        }
        append_outgoing_candidate_diagnostics(
            &mut diagnostics,
            caller,
            ambiguous,
            retained_ambiguous,
            omitted,
        );
        sort_and_dedup_sites(&mut sites);
        CallRelationResult {
            sites,
            dispatch_candidates: Vec::new(),
            external_terminal_sites: Vec::new(),
            truncated,
            cancelled,
            diagnostics,
            caller_inventory: CallerInventoryCoverage::Unknown,
            proof_authority: UsageProofAuthority::Legacy,
            work: CallRelationWork {
                scanned_files: 1,
                scanned_source_bytes: source.len(),
                examined_candidates: candidates.len(),
            },
            budget_refusals,
        }
    }
}

struct CallReferenceResolutionBatch {
    resolved: Vec<(Range, CallTargetLookupOutcome)>,
    cancelled: bool,
}

fn call_target_boundary_evidence(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    outcome: &CallTargetLookupOutcome,
) -> BoundaryStatus {
    let resolved_target = outcome
        .outcome
        .resolved_reference_target()
        .unwrap_or_default();
    if let Some(exact_target) = outcome.exact_external_call.as_ref() {
        debug_assert_eq!(
            exact_target.canonical_callee(),
            resolved_target,
            "exact external call proof must name the returned boundary"
        );
        if exact_target.canonical_callee() == resolved_target {
            return BoundaryStatus::ExternalIndexed;
        }
    }
    if language_for_file(file) == Language::Go
        && outcome.outcome.diagnostics.iter().any(|diagnostic| {
            diagnostic.claim.as_ref().is_some_and(|claim| {
                claim.kind == super::get_definition::UnindexedClaimKind::ExternalBoundary
                    && claim.role == super::get_definition::ClaimSubjectRole::Module
                    && claim.subjects.iter().any(|subject| {
                        super::get_definition::trace::boundary_evidence(analyzer, file, subject).0
                            == BoundaryStatus::ExternalIndexed
                    })
            })
        })
    {
        return BoundaryStatus::ExternalIndexed;
    }
    super::get_definition::trace::call_target_boundary_evidence(analyzer, file, resolved_target).0
}

/// Resolve already-structured call reference ranges in one shared batch.
/// Exact semantic dispatch supplies one range; outgoing call relations supply
/// every range in the caller. Cancellation may shorten the lower-level result
/// vector, so pairing is retained explicitly rather than silently assuming
/// one outcome per request.
#[allow(clippy::too_many_arguments)]
fn resolve_call_references_with_source<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: Arc<str>,
    primary_tree: &tree_sitter::Tree,
    tree: &tree_sitter::Tree,
    references: &[Range],
    cancellation: Option<&CancellationToken>,
    definition_session: Option<&mut super::get_definition::ScalarCallTargetSession<'a>>,
) -> CallReferenceResolutionBatch {
    let requests = references
        .iter()
        .map(|range| DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(range.start_byte),
            end_byte: (!call_reference_requires_point_lookup(tree, language_for_file(file), range))
                .then_some(range.end_byte),
        })
        .collect();
    let outcomes = match definition_session {
        Some(session) => session.resolve(
            token,
            requests,
            file.clone(),
            source,
            primary_tree,
            cancellation,
        ),
        None => resolve_call_target_batch_with_source_tree(
            analyzer,
            token,
            requests,
            file.clone(),
            source,
            Some(primary_tree.clone()),
            cancellation,
        ),
    };
    let resolved = references.iter().copied().zip(outcomes).collect::<Vec<_>>();
    CallReferenceResolutionBatch {
        resolved,
        cancelled: cancellation.is_some_and(CancellationToken::is_cancelled),
    }
}

#[doc(hidden)]
pub fn unresolved_dispatch_lookup(
    status: DefinitionLookupStatus,
    diagnostic: String,
    work: CallRelationWork,
) -> CallDispatchLookup {
    CallDispatchLookup {
        status: Some(status),
        boundaries: vec![CallDispatchBoundaryKind::Unresolved(status)],
        diagnostics: vec![diagnostic],
        work,
        ..CallDispatchLookup::default()
    }
}

fn classify_exact_reference_for_dispatch(
    reference: Option<ExactCallReference>,
    invalid_location: impl FnOnce() -> String,
    work: CallRelationWork,
) -> ControlFlow<CallDispatchLookup, Range> {
    match reference {
        Some(ExactCallReference::Resolvable(range)) => ControlFlow::Continue(range),
        Some(ExactCallReference::Unsupported(ExactCallReferenceGap::RubyCallableObject)) => {
            ControlFlow::Break(unresolved_dispatch_lookup(
                DefinitionLookupStatus::NoDefinition,
                "unsupported_ruby_callable_object_dispatch: resolving `receiver.(...)` requires value/heap callable-target information"
                    .to_string(),
                work,
            ))
        }
        Some(ExactCallReference::Unsupported(ExactCallReferenceGap::CallOfValue)) => {
            ControlFlow::Break(unresolved_dispatch_lookup(
                DefinitionLookupStatus::NoDefinition,
                "unsupported_call_of_value: callee expression does not name a declaration; dispatch requires callable-value information"
                    .to_string(),
                work,
            ))
        }
        None => ControlFlow::Break(unresolved_dispatch_lookup(
            DefinitionLookupStatus::InvalidLocation,
            invalid_location(),
            work,
        )),
    }
}

fn unresolved_call_boundary(
    status: DefinitionLookupStatus,
    callee_text: Option<Box<str>>,
    normalized_static_owner: Option<Box<str>>,
) -> CallDispatchBoundaryKind {
    match callee_text {
        Some(callee_text) => CallDispatchBoundaryKind::UnresolvedWithTarget {
            status,
            callee_text,
            normalized_static_owner,
        },
        None => CallDispatchBoundaryKind::Unresolved(status),
    }
}

#[cfg(any(test, feature = "test-support"))]
/// The test-facing entry point, which has no parsed file behind it. A call
/// site with no file evidence can never admit a single-segment external owner;
/// that decision belongs to [`apply_call_target_outcome`], which the production
/// path uses.
#[doc(hidden)]
pub fn apply_dispatch_outcome(
    lookup: &mut CallDispatchLookup,
    outcome: DefinitionLookupOutcome,
    max_targets: usize,
    language: Language,
) {
    apply_dispatch_outcome_with_flags(
        lookup,
        outcome,
        max_targets,
        language,
        super::get_definition::DefinitionResolutionAuthority::Incumbent,
        None,
        None,
        None,
        false,
        false,
        false,
        false,
        None,
        None,
    );
}

/// Give the owning language a chance to expand an imported callee spelling to
/// the external identity that semantic models publish.
///
/// Both statuses that can publish an external boundary carrying a callee text
/// are offered the expansion. Java's import-qualified callees land on
/// `NoDefinition` (#2364); Rust's land on `UnresolvableImportBoundary`, because
/// its resolver followed the `use` out of the workspace before giving up
/// (#2596). Gating on only one of the two would have made the expansion dead
/// for one of the two languages that implement it.
///
/// The returned bit is provenance, not a convenience flag. Kotlin's dotted
/// source spelling can be a receiver-expression chain, so that language may
/// publish the expanded text only when its external declaration resolver
/// produced it.
fn expand_imported_external_callee(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    outcome: CallTargetLookupOutcome,
    site: Option<&ExternalCalleeSite<'_>>,
) -> ExpandedExternalCallee {
    expand_imported_external_callee_with_prefetched(analyzer, file, outcome, site, None, None)
}

fn retain_external_callable_boundary(outcome: &mut CallTargetLookupOutcome) {
    if outcome.outcome.status == DefinitionLookupStatus::Resolved {
        outcome.outcome.status = DefinitionLookupStatus::UnresolvableImportBoundary;
        outcome.outcome.modeled_definitions.clear();
        outcome.outcome.definitions.clear();
        outcome.outcome.lexical_definition = None;
        outcome.source_member_evidence = None;
    }
}

fn expand_imported_external_callee_with_prefetched(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    mut outcome: CallTargetLookupOutcome,
    site: Option<&ExternalCalleeSite<'_>>,
    prefetched: Option<&CompletedExpansion>,
    definition_session: Option<&mut super::get_definition::ScalarCallTargetSession<'_>>,
) -> ExpandedExternalCallee {
    if crate::analyzer::languages::language_knowledge(language_for_file(file))
        .is_some_and(|rules| rules.external_callee_expansion_requires_receiver_binding())
        && outcome.call_application
            == super::get_definition::CallApplicationKind::ReceiverBindingUnknown
    {
        return ExpandedExternalCallee::unproven(outcome);
    }
    if crate::analyzer::languages::language_knowledge(language_for_file(file))
        .is_some_and(|rules| rules.exact_external_call_keeps_import_boundary())
        && outcome.exact_external_call.is_some()
    {
        retain_external_callable_boundary(&mut outcome);
        return ExpandedExternalCallee {
            resolver_proven_identity: true,
            outcome,
        };
    }
    if matches!(language_for_file(file), Language::Java | Language::Go)
        && matches!(
            outcome.authority,
            super::get_definition::DefinitionResolutionAuthority::NativeJavaSelected
                | super::get_definition::DefinitionResolutionAuthority::NativeGoSelected
        )
    {
        return ExpandedExternalCallee {
            resolver_proven_identity: outcome.exact_external_call.is_some()
                || outcome.external_callee_identity.is_some(),
            outcome,
        };
    }
    let language = language_for_file(file);
    let python_resolved_call =
        language == Language::Python && outcome.outcome.status == DefinitionLookupStatus::Resolved;
    let kotlin_import_resolved_without_target = language == Language::Kotlin
        && outcome.outcome.status == DefinitionLookupStatus::Resolved
        && outcome.outcome.definitions.is_empty();
    if !kotlin_import_resolved_without_target
        && !python_resolved_call
        && !matches!(
            outcome.outcome.status,
            DefinitionLookupStatus::NoDefinition
                | DefinitionLookupStatus::UnresolvableImportBoundary
        )
    {
        return ExpandedExternalCallee::unproven(outcome);
    }
    let structured_kotlin_callee = kotlin_import_resolved_without_target
        .then(|| site.and_then(kotlin_callee_text))
        .flatten();
    let structured_python_callee = (language == Language::Python)
        .then(|| site.and_then(python_callee_text))
        .flatten();
    let Some(text) = structured_kotlin_callee
        .or_else(|| outcome.outcome.resolved_reference_target())
        .or(structured_python_callee)
    else {
        return ExpandedExternalCallee::unproven(outcome);
    };
    let expanded = match prefetched {
        Some(answer) => Ok(answer.as_ref().map(|(proof, identity)| {
            crate::analyzer::languages::ImportedExternalCallee::proven(
                proof.clone(),
                identity.clone(),
            )
        })),
        None => match definition_session {
            Some(session) => session.expand_imported_external_callee(file, text, site),
            None => language_support_for_hook(
                language_for_file(file),
                "expand_imported_external_callee",
            )
            .map_or(Ok(None), |support| {
                support.expand_imported_external_callee(analyzer, file, text, site)
            }),
        },
    };
    let expanded = match expanded {
        Ok(expanded) => expanded,
        Err(cause) => {
            outcome.outcome.status = match cause {
                crate::analyzer::read_ledger::DerivationExecutionCause::Cancelled => {
                    DefinitionLookupStatus::Cancelled
                }
                crate::analyzer::read_ledger::DerivationExecutionCause::Budget
                | crate::analyzer::read_ledger::DerivationExecutionCause::Snapshot
                | crate::analyzer::read_ledger::DerivationExecutionCause::Provider => {
                    DefinitionLookupStatus::Incomplete
                }
            };
            outcome.outcome.add_incomplete_reason(
                crate::analyzer::usages::get_definition::DefinitionLookupReason::Execution(cause),
            );
            outcome.source_member_evidence = None;
            return ExpandedExternalCallee::unproven(outcome);
        }
    };
    let Some(expanded) = expanded else {
        return ExpandedExternalCallee::unproven(outcome);
    };
    if let Some(reference) = outcome.outcome.reference.as_mut() {
        reference.text = expanded.canonical_callee;
    }
    // A language that selected the callable itself carries its exact proof and
    // owner/member identity into the common dispatch path, where they replace
    // the spelling-derived identity the boundary would otherwise mint from
    // text. The proof also states how the selected callable takes its
    // receiver, which is the same fact the written-out route records beside
    // its proof, so the call shape and the declaration it describes stay one
    // answer. An expansion that only translated a spelling leaves whatever the
    // resolver already proved exactly as it was.
    if let Some(proof) = expanded.exact_external_call {
        outcome.call_application = proof.call_application();
        outcome.dispatch_extensibility = proof.dispatch_extensibility();
        outcome.exact_external_call = Some(proof);
        outcome.external_callee_identity = expanded.external_callee_identity;
        if language == Language::Python
            && outcome.outcome.status == DefinitionLookupStatus::Resolved
        {
            // The Python adapter's exact import or ctypes proof identifies a
            // package callable behind the resolved local binding. Preserve
            // that external boundary instead of also publishing the
            // intermediate import/handle assignment as a callable target.
            retain_external_callable_boundary(&mut outcome);
        }
    }
    // Kotlin can resolve the local import binding while still having no
    // workspace definition for the imported member. Once the external-member
    // resolver proves that member, preserve the import cut as an external
    // boundary instead of reporting a targetless `Resolved` outcome.
    if kotlin_import_resolved_without_target {
        outcome.outcome.status = DefinitionLookupStatus::UnresolvableImportBoundary;
        outcome.source_member_evidence = None;
    }
    ExpandedExternalCallee {
        outcome,
        resolver_proven_identity: true,
    }
}

/// Apply the same Python identity adapter used by exact call dispatch to the
/// resolver-backed call-target cache. RQL call-shape consumers share this
/// cache and otherwise bypassed the adapter entirely.
fn expand_python_call_target_identity(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    site: &ExternalCalleeSite<'_>,
    outcome: CallTargetLookupOutcome,
    definition_session: &mut super::get_definition::ScalarCallTargetSession<'_>,
) -> CallTargetLookupOutcome {
    expand_imported_external_callee_with_prefetched(
        analyzer,
        file,
        outcome,
        Some(site),
        None,
        Some(definition_session),
    )
    .outcome
}

fn python_callee_text<'a>(site: &ExternalCalleeSite<'a>) -> Option<&'a str> {
    let start = site.callee_start_byte;
    let mut callee = site
        .tree
        .root_node()
        .named_descendant_for_byte_range(start, start.checked_add(1)?)?;
    loop {
        let parent = callee.parent()?;
        if parent.kind() == "attribute" && parent.child_by_field_name("attribute") == Some(callee) {
            callee = parent;
            continue;
        }
        if parent.kind() == "call" && parent.child_by_field_name("function") == Some(callee) {
            return site.source.get(callee.byte_range());
        }
        return None;
    }
}

fn kotlin_callee_text<'a>(site: &'a ExternalCalleeSite<'_>) -> Option<&'a str> {
    let mut node = site.tree.root_node().named_descendant_for_byte_range(
        site.callee_start_byte,
        site.callee_start_byte.saturating_add(1),
    )?;
    while node.kind() != "call_expression" {
        node = node.parent()?;
    }
    let callee =
        crate::analyzer::languages::language_knowledge(Language::Kotlin)?.call_callee_node(node)?;
    site.source.get(callee.byte_range())
}

struct ExpandedExternalCallee {
    outcome: CallTargetLookupOutcome,
    resolver_proven_identity: bool,
}

impl ExpandedExternalCallee {
    fn unproven(outcome: CallTargetLookupOutcome) -> Self {
        Self {
            outcome,
            resolver_proven_identity: false,
        }
    }
}

/// Project an adapter's resolved implicit call through ordinary dispatch assembly.
#[doc(hidden)]
pub fn dispatch_selected_call(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    resolution: super::get_definition::DefinitionResolution,
    work: CallRelationWork,
) -> CallDispatchLookup {
    let mut lookup = CallDispatchLookup {
        work,
        ..Default::default()
    };
    let outcome = CallTargetLookupOutcome::from_resolution(resolution);
    apply_call_target_outcome(
        Some(analyzer),
        &mut lookup,
        expand_imported_external_callee(analyzer, file, outcome, None),
        usize::MAX,
        language_for_file(file),
        None,
    );
    lookup
}

fn apply_call_target_outcome(
    analyzer: Option<&dyn IAnalyzer>,
    lookup: &mut CallDispatchLookup,
    expanded: ExpandedExternalCallee,
    max_targets: usize,
    language: Language,
    site: Option<&ExternalCalleeSite<'_>>,
) {
    let ExpandedExternalCallee {
        mut outcome,
        resolver_proven_identity,
    } = expanded;
    // An imported-boundary expansion may replace or demote the selected
    // definitions. Member facts from the earlier source answer then cannot
    // execute, even when their old projected units still exist elsewhere.
    if outcome.outcome.status != DefinitionLookupStatus::Resolved
        || outcome
            .source_member_evidence
            .as_ref()
            .is_some_and(|members| {
                members
                    .iter()
                    .any(|member| !outcome.outcome.definitions.contains(&member.definition))
            })
    {
        outcome.source_member_evidence = None;
    }
    let native_incomplete_source_reason = outcome
        .unique_incomplete_native_source_candidate()
        .map(|(_, reason)| Box::<str>::from(reason));
    let CallTargetLookupOutcome {
        source_member_evidence,
        fixed_array_source: _,
        native_resolution,
        model_member_selection,
        outcome,
        authority,
        call_application,
        dispatch_extensibility,
        exact_external_call,
        external_callee_identity,
        structure_unavailable,
        unproven_link_unit,
        truncated,
    } = outcome;
    lookup.native_resolution = native_resolution;
    lookup.source_member_evidence = source_member_evidence;
    // A selection with a native invocation outcome is diagnostic evidence for
    // call bindings only (#8167); it never reaches a dispatch decision.
    lookup.model_member_selection =
        model_member_selection.filter(|selection| selection.outcome.is_none());
    let exact_external_callee = exact_external_call
        .as_ref()
        .map(|proof| Box::<str>::from(proof.canonical_callee()));
    let normalized_static_owner = csharp_normalized_static_owner(
        analyzer,
        language,
        exact_external_callee
            .as_deref()
            .or_else(|| outcome.resolved_reference_target()),
    );
    if let Some(proof) = &exact_external_call {
        debug_assert_eq!(proof.call_application(), call_application);
        debug_assert_eq!(proof.dispatch_extensibility(), dispatch_extensibility);
        debug_assert_eq!(
            proof.canonical_callee(),
            outcome.resolved_reference_target().unwrap_or_default(),
            "exact external proof and returned boundary must retain one identity"
        );
    }
    lookup.call_application = exact_external_call
        .as_ref()
        .map_or(call_application, ExactExternalCallProof::call_application);
    lookup.dispatch_extensibility = exact_external_call.as_ref().map_or(
        dispatch_extensibility,
        ExactExternalCallProof::dispatch_extensibility,
    );
    lookup.exact_external_call = exact_external_call;
    if let Some(identity) = &external_callee_identity {
        debug_assert!(
            crate::analyzer::languages::calls_external_declarations_of(
                language,
                identity.language()
            ),
            "a {language:?} call cannot select a {:?} declaration",
            identity.language()
        );
        if let Some(proof) = &lookup.exact_external_call {
            // The proof's text and the identity are two spellings of one
            // callee: the text keeps the language's own separator
            // (`std::net::TcpStream::connect`), while the identity is the
            // structured owner/member pair authored summaries and
            // unmaterialized external targets are indexed under. Cutting the
            // text with the same shared splitter the summary minting side uses
            // compares the two spellings structurally instead of assuming the
            // owner is dot-joined in the text (#3484).
            debug_assert_eq!(
                crate::analyzer::semantic::split_canonical_qualified_callee(
                    proof.canonical_callee(),
                    language,
                ),
                Some((
                    identity.owner_fqn().to_owned(),
                    identity.member().to_owned()
                )),
                "external identity and exact proof must describe one callee"
            );
        }
    }
    apply_dispatch_outcome_with_flags(
        lookup,
        outcome,
        max_targets,
        language,
        authority,
        exact_external_callee,
        external_callee_identity,
        site,
        resolver_proven_identity,
        structure_unavailable,
        unproven_link_unit,
        truncated,
        native_incomplete_source_reason,
        normalized_static_owner,
    );
}

/// The arguments are the outcome plus the four independent facts the caller
/// already proved about it; a struct would only rename them.
#[allow(clippy::too_many_arguments)]
fn apply_dispatch_outcome_with_flags(
    lookup: &mut CallDispatchLookup,
    outcome: DefinitionLookupOutcome,
    max_targets: usize,
    language: Language,
    authority: super::get_definition::DefinitionResolutionAuthority,
    exact_external_callee: Option<Box<str>>,
    external_callee_identity: Option<ResolverOwnedExternalCalleeIdentity>,
    site: Option<&ExternalCalleeSite<'_>>,
    resolver_proven_external_identity: bool,
    structure_unavailable: bool,
    unproven_link_unit: bool,
    navigation_targets_truncated: bool,
    native_incomplete_source_reason: Option<Box<str>>,
    normalized_static_owner: Option<Box<str>>,
) {
    let DefinitionLookupOutcome {
        selected_sites: _,
        inventory_evidence: _,
        incomplete_evidence: _,
        modeled_definitions,
        status,
        mut definitions,
        lexical_definition,
        diagnostics,
        reference,
    } = outcome;
    let native_java_ambiguity_is_complete = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.kind == "ambiguous_definition")
        && !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "incomplete_binding");
    // A resolver-owned exact proof is already canonical and outranks syntax
    // classification; this is how an imported single-segment Python owner such
    // as `subprocess` crosses the boundary without making every
    // `subprocess.run` spelling globally trusted. Otherwise the syntactic
    // callee text (`java.net.URLDecoder.decode`) is the only identity an
    // unmaterialized external callee leaves behind, so canonicalize it once
    // here and retain either one bindable identity or none (#1978, #2598).
    // Kotlin's dotted syntax additionally requires the external-member
    // resolver provenance carried alongside the lookup (#2781).
    let external_callee_text: Option<Box<str>> = exact_external_callee.or_else(|| {
        reference
            .as_ref()
            .and_then(|reference| {
                canonical_external_callee(
                    &reference.text,
                    language,
                    site,
                    resolver_proven_external_identity,
                )
            })
            .map(Box::<str>::from)
    });
    let normalized_static_owner = normalized_static_owner.or_else(|| {
        external_callee_text
            .as_deref()
            .and_then(|callee_text| java_normalized_static_owner(callee_text, language, site))
    });
    let unproven_target_identity = structure_unavailable || unproven_link_unit;
    let partial_external_boundary = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.kind == PARTIAL_IMPORT_BOUNDARY_DIAGNOSTIC);
    let partial_unresolved_import = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.kind == PARTIAL_IMPORT_UNRESOLVED_DIAGNOSTIC);
    let import_bindings_truncated = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.kind == IMPORT_BINDINGS_TRUNCATED_DIAGNOSTIC);
    lookup.adjudicated_no_target |= lexical_definition.is_some()
        || diagnostics
            .iter()
            .any(|diagnostic| is_adjudicated_answer_diagnostic_kind(&diagnostic.kind));
    lookup.adjudicated_non_callable |= diagnostics.iter().any(|diagnostic| {
        diagnostic.kind == GO_MODELED_PACKAGE_CALL_NOT_APPLICABLE_DIAGNOSTIC_KIND
    });
    if lookup.adjudicated_non_callable {
        debug_assert!(
            definitions.is_empty(),
            "a non-callable package member answer never retains a definition"
        );
    }
    lookup.status = Some(status);
    lookup.diagnostic_kinds.extend(
        diagnostics
            .iter()
            .map(|diagnostic| diagnostic.kind.as_str().into()),
    );
    lookup.diagnostic_kinds.sort();
    lookup.diagnostic_kinds.dedup();
    lookup.diagnostics.extend(
        diagnostics
            .into_iter()
            .map(|diagnostic| format!("{}: {}", diagnostic.kind, diagnostic.message)),
    );
    if navigation_targets_truncated {
        lookup.truncated = true;
        lookup.budget_exhausted = true;
        lookup.boundaries.push(CallDispatchBoundaryKind::Truncated);
    }
    if partial_external_boundary {
        lookup.boundaries.push(CallDispatchBoundaryKind::External {
            from_import_boundary: true,
            callee_text: external_callee_text.clone(),
            normalized_static_owner: normalized_static_owner.clone(),
            external_callee_identity: external_callee_identity.clone(),
        });
    }
    if partial_unresolved_import {
        lookup.boundaries.push(unresolved_call_boundary(
            DefinitionLookupStatus::NoDefinition,
            external_callee_text.clone(),
            normalized_static_owner.clone(),
        ));
    }
    if import_bindings_truncated {
        lookup.truncated = true;
        lookup.budget_exhausted = true;
        if !lookup
            .boundaries
            .contains(&CallDispatchBoundaryKind::Truncated)
        {
            lookup.boundaries.push(CallDispatchBoundaryKind::Truncated);
        }
    }

    definitions.sort();
    definitions.dedup();
    let targets_truncated = definitions.len() > max_targets;
    if targets_truncated {
        definitions.truncate(max_targets);
        lookup.truncated = true;
        lookup.budget_exhausted = true;
        if !lookup
            .boundaries
            .contains(&CallDispatchBoundaryKind::Truncated)
        {
            lookup.boundaries.push(CallDispatchBoundaryKind::Truncated);
        }
    }
    let native_java_complete_candidate_set = language == Language::Java
        && authority == super::get_definition::DefinitionResolutionAuthority::NativeJavaSelected
        && status == DefinitionLookupStatus::Ambiguous
        && modeled_definitions.is_empty()
        && lexical_definition.is_none()
        && !structure_unavailable
        && !unproven_link_unit
        && !navigation_targets_truncated
        && !targets_truncated
        && definitions.len() > 1
        && native_incomplete_source_reason.is_none()
        && native_java_ambiguity_is_complete;
    let proof = if (status == DefinitionLookupStatus::Resolved
        || native_java_complete_candidate_set)
        && !unproven_target_identity
    {
        UsageProof::Proven
    } else {
        UsageProof::Unproven
    };
    debug_assert!(
        native_incomplete_source_reason.is_none()
            || (matches!(language, Language::Java | Language::Go)
                && status == DefinitionLookupStatus::Incomplete
                && modeled_definitions.is_empty()
                && lexical_definition.is_none()
                && !structure_unavailable
                && !unproven_link_unit
                && !navigation_targets_truncated
                && definitions.len() == 1),
        "candidate-local binding requires one incomplete selected-native source declaration"
    );
    lookup.targets.extend(
        definitions
            .into_iter()
            .map(|definition| CallDispatchTarget {
                definition,
                proof,
                native_incomplete_source_reason: native_incomplete_source_reason.clone(),
            }),
    );
    if unproven_target_identity {
        lookup
            .boundaries
            .push(CallDispatchBoundaryKind::UnprovenTargetIdentity);
    }

    match status {
        DefinitionLookupStatus::Resolved | DefinitionLookupStatus::Ambiguous
            if lookup.targets.is_empty() =>
        {
            lookup.boundaries.push(unresolved_call_boundary(
                status,
                external_callee_text,
                normalized_static_owner,
            ));
        }
        DefinitionLookupStatus::Resolved | DefinitionLookupStatus::Ambiguous => {}
        DefinitionLookupStatus::UnresolvableImportBoundary => {
            lookup.boundaries.push(CallDispatchBoundaryKind::External {
                from_import_boundary: true,
                callee_text: external_callee_text,
                normalized_static_owner,
                external_callee_identity,
            })
        }
        // #1978: a fully-qualified callee with no workspace or classpath
        // definition (`java.net.URLDecoder.decode`) is external, not merely
        // unresolvable. Java classifies it `NoDefinition` rather than
        // `UnresolvableImportBoundary`, so route only that fully-qualified subset
        // to the external boundary that can carry an activated summary. Every
        // other `NoDefinition` -- an unqualified or single-segment callee -- keeps
        // its unresolved boundary, so the classification blast radius is limited
        // to callees that name a bindable external identity.
        // Go's resolver uses `UnresolvableImportBoundary` after it has proven
        // and canonicalized an imported package qualifier. A `NoDefinition`
        // selector such as `missing.Open` therefore has no package-binding
        // proof: its dotted spelling alone must not mint an exact external
        // identity or turn an applicable modeled member into a clean miss.
        //
        // An adjudicated non-callable model member is the one Go no-definition
        // answer with no unresolved arm to retain: `http.HandlerFunc(f)` is a
        // conversion, so the call expression names no callee at all and its
        // empty target set is complete by the same facts that ruled the
        // function out.
        DefinitionLookupStatus::NoDefinition
            if language == Language::Go && lookup.adjudicated_non_callable => {}
        DefinitionLookupStatus::NoDefinition if language == Language::Go => lookup
            .boundaries
            .push(CallDispatchBoundaryKind::Unresolved(status)),
        DefinitionLookupStatus::NoDefinition => match external_callee_text {
            Some(text) => lookup.boundaries.push(CallDispatchBoundaryKind::External {
                from_import_boundary: false,
                callee_text: Some(text),
                normalized_static_owner,
                external_callee_identity,
            }),
            None => lookup.boundaries.push(unresolved_call_boundary(
                status,
                None,
                normalized_static_owner,
            )),
        },
        DefinitionLookupStatus::NotAReference
        | DefinitionLookupStatus::UnsupportedLanguage
        | DefinitionLookupStatus::Unavailable
        | DefinitionLookupStatus::Incomplete
        | DefinitionLookupStatus::Cancelled
        | DefinitionLookupStatus::ExceededBudget(_)
        | DefinitionLookupStatus::InvalidLocation
        | DefinitionLookupStatus::NotFound => lookup.boundaries.push(unresolved_call_boundary(
            status,
            external_callee_text,
            normalized_static_owner,
        )),
    }
}

/// Let the language that owns a resolved call refine target proof from its
/// structured receiver evidence.
fn refine_resolved_call_target_proofs(
    lookup: &mut CallDispatchLookup,
    language: Language,
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    site: &ExternalCalleeSite<'_>,
    definition_session: Option<&mut super::get_definition::ScalarCallTargetSession<'_>>,
) {
    if lookup.status != Some(DefinitionLookupStatus::Resolved) || lookup.targets.is_empty() {
        return;
    }
    match definition_session {
        // The retained operation's resolver refines through its own receipt.
        Some(session) => {
            session.refine_resolved_call_targets(token, file, site, &mut lookup.targets);
        }
        None => language_support_for_hook(language, "refine_resolved_call_targets")
            .expect("every resolved call language has registered support")
            .refine_resolved_call_targets(analyzer, token, file, site, &mut lookup.targets),
    }
}

/// The canonical owner of a Java method-invocation object that the definition
/// resolver proved to be a type qualifier.
///
/// `callee_text` is already the resolver's canonical external identity. Java
/// publishes that text only after its structured receiver/type ladder has
/// rejected lexical value shadowing and resolved imports. Comparing the exact
/// AST object with that resolved owner distinguishes `URLDecoder.decode` and
/// `java.net.URLDecoder.decode` from an instance receiver such as `s.trim`
/// without reimplementing Java name resolution here.
fn java_normalized_static_owner(
    callee_text: &str,
    language: Language,
    site: Option<&ExternalCalleeSite<'_>>,
) -> Option<Box<str>> {
    if language != Language::Java {
        return None;
    }
    let site = site?;
    let (owner, member) =
        crate::analyzer::semantic::split_canonical_qualified_callee(callee_text, language)?;
    let mut node = site.tree.root_node().named_descendant_for_byte_range(
        site.callee_start_byte,
        site.callee_start_byte.saturating_add(1),
    )?;
    while node.kind() != "method_invocation" {
        node = node.parent()?;
    }
    let name = node.child_by_field_name("name")?;
    if site.source.get(name.byte_range())? != member {
        return None;
    }
    let object = node.child_by_field_name("object")?;
    let object_text = site.source.get(object.byte_range())?;
    let owner_matches = object_text == owner
        || owner
            .strip_suffix(object_text)
            .is_some_and(|prefix| prefix.ends_with('.'));
    owner_matches.then(|| owner.into_boxed_str())
}

/// The canonical owner of a C# static member the external declaration surface
/// proved. C# member-access syntax gives static calls the same receiver-shaped
/// form as instance calls, so the target shape comes from the exact activated
/// declaration fact rather than from source text or the member name.
fn csharp_normalized_static_owner(
    analyzer: Option<&dyn IAnalyzer>,
    language: Language,
    callee_text: Option<&str>,
) -> Option<Box<str>> {
    if language != Language::CSharp {
        return None;
    }
    let callee_text = callee_text?;
    let analyzer = analyzer?;
    let (owner, member) =
        crate::analyzer::semantic::split_canonical_qualified_callee(callee_text, language)?;
    let is_static = language_support_for_hook(language, "external_member_is_static")?
        .external_member_is_static(
            analyzer,
            analyzer.semantic_model_overlay_read().published(),
            &owner,
            &member,
        );
    is_static
        .is_some_and(|is_static| is_static)
        .then(|| owner.into_boxed_str())
}

/// The external identity `callee_text` names, or `None` when it names none.
///
/// A multi-segment owner present verbatim in the spelling the source wrote
/// (`java.net.URLDecoder.decode`, `std::str::from_utf8`) is an identity on its
/// own evidence and is returned unchanged (#1978, #2596): the cut follows the
/// language's own separator, and the owner is compared in its canonical
/// dot-joined form, so one rule serves both spellings. The text is returned as
/// written rather than dot-joined, because the minting side re-cuts it with the
/// same separator.
///
/// An unqualified callee (`trim`) names nothing here; resolving it needs type
/// information this cut does not have. A single-segment owner
/// (`URLDecoder.decode`, `Path::new`, `JSON.parse`) is offered to the language
/// (#2598), which is the only party that can say whether such an owner is an
/// identity in its surface and, if so, which one. A language that can prove an
/// import expansion instead performs it upstream in
/// [`expand_imported_external_callee`], so a callee it handles arrives here
/// already multi-segment.
///
/// Constraint (#2596): an implicit-prelude spelling stays excluded. Rust's
/// `String::from(x)` has no `use` declaration for the import binder to read, so
/// admitting it would need a checked-in prelude table -- reviewed content
/// rather than resolution -- which Bifrost does not carry. Such a call keeps
/// the boundary it already had and binds no authored summary.
///
/// Go's exact resolver is an additional structured route: it has already
/// replaced the source qualifier with the canonical import path before this
/// function runs. A one-segment Go standard-library path such as `os` is thus
/// an identity, while a shadowed local receiver never reaches this boundary as
/// that canonical unresolved import.
#[doc(hidden)]
pub fn canonical_external_callee(
    callee_text: &str,
    language: Language,
    site: Option<&ExternalCalleeSite<'_>>,
    resolver_proven_external_identity: bool,
) -> Option<String> {
    // Kotlin writes package paths and receiver-expression chains with the same
    // separator. PHP's reference range can likewise span an argument-unpack or
    // concatenation expression. A source spelling proves no package or
    // namespace root for either language; only resolver-owned evidence may
    // publish an external identity (#2781, #2793). Rust's `::`-joined path is
    // the same shape of claim: a multi-segment spelling such as
    // `std::net::TcpStream::connect` names the standard-library API only when
    // the resolver proved the leading segment names no workspace declaration,
    // so an unresolved member under a workspace `std` must stay open rather
    // than borrow a summary from its spelling (#3484).
    if matches!(language, Language::Kotlin | Language::Php | Language::Rust)
        && !resolver_proven_external_identity
    {
        return None;
    }
    let (owner, member) =
        crate::analyzer::semantic::split_canonical_qualified_callee(callee_text, language)?;
    if owner.contains('.') {
        return Some(callee_text.to_owned());
    }
    if language == Language::Go {
        return Some(callee_text.to_owned());
    }
    let support = language_support_for_hook(
        language,
        "knowledge.publishes_single_segment_external_owners",
    )?;
    if !support
        .knowledge()
        .publishes_single_segment_external_owners()
    {
        return None;
    }
    // Without the call site's own file evidence there is nothing to decide a
    // single-segment owner on, and guessing one is exactly what #2598 forbids.
    let canonical_owner = support.single_segment_external_owner(&owner, &member, site?)?;
    Some(format!(
        "{canonical_owner}{}{member}",
        support.knowledge().qualified_call_separator()
    ))
}

fn call_hits(
    result: FuzzyResult,
    target: &CodeUnit,
) -> (
    Vec<(UsageHit, UsageProof)>,
    bool,
    Vec<CallRelationDiagnostic>,
) {
    let semantic_diagnostics = match &result {
        FuzzyResult::Incomplete { diagnostics, .. } => {
            vec![CallRelationDiagnostic::analysis_failed(
                CallRelationDiagnosticPayload::UsageIncomplete {
                    diagnostics: diagnostics
                        .iter()
                        .map(|diagnostic| CallRelationUsageFailure {
                            fq_name: diagnostic.fq_name.clone(),
                            strategy: diagnostic.strategy.clone(),
                            reason_kind: diagnostic.reason_kind.clone(),
                        })
                        .collect(),
                },
                target.fq_name().to_string(),
                "semantic_incomplete".to_string(),
            )]
        }
        _ => Vec::new(),
    };
    match result {
        FuzzyResult::Success {
            hits_by_overload,
            unproven_by_overload,
            unproven_total_by_overload,
        }
        | FuzzyResult::Incomplete {
            hits_by_overload,
            unproven_by_overload,
            unproven_total_by_overload,
            ..
        } => {
            let proven = hits_by_overload
                .into_values()
                .flatten()
                .map(|hit| (hit, UsageProof::Proven));
            let unproven = unproven_by_overload
                .into_values()
                .flatten()
                .map(|hit| (hit, UsageProof::Unproven));
            let retained_unproven = unproven_total_by_overload.values().sum::<usize>();
            let hits = proven.chain(unproven).collect::<Vec<_>>();
            let omitted = retained_unproven.saturating_sub(
                hits.iter()
                    .filter(|(_, proof)| *proof == UsageProof::Unproven)
                    .count(),
            );
            let diagnostics = (omitted > 0)
                .then(|| {
                    CallRelationDiagnostic::new(
                        CallRelationDiagnosticCode::CandidatesOmitted,
                        CallRelationDiagnosticPayload::UnprovenOmitted {
                            target: target.fq_name().to_string(),
                            count: omitted,
                        },
                        target.fq_name().to_string(),
                    )
                    .with_count(omitted)
                })
                .into_iter()
                .chain(semantic_diagnostics)
                .collect();
            (hits, false, diagnostics)
        }
        FuzzyResult::TooManyCallsites {
            total_callsites,
            limit,
            sample_hits,
            ..
        } => (
            sample_hits
                .into_iter()
                .take(limit)
                .map(|hit| (hit, UsageProof::Proven))
                .collect(),
            true,
            vec![CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::CandidateLimit,
                CallRelationDiagnosticPayload::TooManyCandidates {
                    target: target.fq_name().to_string(),
                    total: total_callsites,
                    limit,
                },
                target.fq_name().to_string(),
            )],
        ),
        FuzzyResult::Failure { reason_kind, .. } => (
            Vec::new(),
            false,
            vec![CallRelationDiagnostic::analysis_failed(
                CallRelationDiagnosticPayload::Failure {
                    reason: CallRelationFailure::Upstream {
                        kind: reason_kind.clone(),
                    },
                },
                target.fq_name().to_string(),
                reason_kind,
            )],
        ),
    }
}

#[doc(hidden)]
pub fn raw_call_site(
    file: ProjectFile,
    caller: CodeUnit,
    callee: CodeUnit,
    syntax: CallSiteSyntax,
    proof: UsageProof,
) -> CallSite {
    let kind = if callee.is_class() || callee.kind().display_lowercase() == "constructor" {
        CallSyntaxKind::Constructor
    } else {
        syntax.kind
    };
    let arguments = syntax
        .arguments
        .into_iter()
        .enumerate()
        .map(|(written_position, argument)| CallArgument {
            range: argument.range,
            name: argument.name,
            position: argument.position,
            // Syntax arguments are the call's Arg and Kwarg roles in source order.
            written_position: Some(written_position),
            formal_index: None,
            formal_name: None,
            variadic: false,
            spread: argument.spread,
        })
        .collect();
    CallSite {
        file,
        range: syntax.range,
        callee_range: syntax.callee_range,
        caller,
        callee,
        kind,
        proof,
        receiver: syntax.receiver,
        arguments,
    }
}

pub fn bind_call_site_arguments(
    analyzer: &dyn IAnalyzer,
    site: &mut CallSite,
    cache: &mut CallBindingCache,
) -> CallBindingStatus {
    let Some((formal_owner, constructor_binding)) = formal_owner_for_callee(analyzer, &site.callee)
    else {
        return CallBindingStatus::Unavailable;
    };
    let Some(layout) = cache.formal_layout(analyzer, &formal_owner, site.arguments.len()) else {
        return CallBindingStatus::Unavailable;
    };
    let Some(bind_first) = python_first_formal_is_bound(
        analyzer,
        &site.file,
        site.receiver,
        &formal_owner,
        &layout,
        cache,
        constructor_binding,
    ) else {
        return CallBindingStatus::Unavailable;
    };
    // The matching rule itself lives beside the `call_binding` rows so the
    // production binding and the published rows can never be two computations
    // that drift apart (issue #2438).
    let formal_language = language_for_file(formal_owner.source());
    let first_actual_binds_receiver =
        crate::analyzer::usages::call_binding::function_call_binds_first_actual_as_receiver(
            formal_language,
            site.kind == CallSyntaxKind::Function,
            &layout,
        );
    let ordinary_slots = OrdinaryFormalSlots::of(&layout, bind_first);

    if first_actual_binds_receiver {
        let first_positional = site
            .arguments
            .iter()
            .enumerate()
            .find(|(_, argument)| argument.name.is_none());
        match first_positional {
            Some((_, argument)) if argument.spread => {
                site.receiver = None;
                for argument in &mut site.arguments {
                    argument.formal_index = None;
                    argument.formal_name = None;
                    argument.variadic = false;
                }
                return CallBindingStatus::Unavailable;
            }
            Some((receiver_index, argument)) => {
                site.receiver = Some(argument.range);
                let mut position = 0usize;
                for (index, argument) in site.arguments.iter_mut().enumerate() {
                    if index == receiver_index {
                        argument.formal_index = None;
                        argument.formal_name = None;
                        argument.variadic = false;
                        continue;
                    }
                    let ordinal = if argument.name.is_some() || argument.spread {
                        None
                    } else {
                        let current = position;
                        position += 1;
                        Some(current)
                    };
                    let slot =
                        ordinary_slots.slot_for(argument.name.as_deref(), ordinal, argument.spread);
                    argument.formal_index = slot.map(|(index, _)| index);
                    argument.formal_name = slot
                        .and_then(|(_, slot)| slot.names.first())
                        .map(|name| canonical_parameter_name(name));
                    argument.variadic = slot.is_some_and(|(_, slot)| slot.variadic.is_some());
                }
            }
            None => {
                site.receiver = None;
                for argument in &mut site.arguments {
                    let slot = ordinary_slots.slot_for(
                        argument.name.as_deref(),
                        argument.position,
                        argument.spread,
                    );
                    argument.formal_index = slot.map(|(index, _)| index);
                    argument.formal_name = slot
                        .and_then(|(_, slot)| slot.names.first())
                        .map(|name| canonical_parameter_name(name));
                    argument.variadic = slot.is_some_and(|(_, slot)| slot.variadic.is_some());
                }
            }
        }
        return CallBindingStatus::Complete;
    }

    if site.kind == CallSyntaxKind::Function
        && crate::analyzer::lexical_definitions::receiver_is_declared_parameter(formal_language)
        && formal_language != Language::Python
    {
        // A Function-kind call (such as Rust `Type::new(..)`) to a callee with
        // no receiver slot writes a scope qualifier, not a value receiver.
        site.receiver = None;
    }

    for argument in &mut site.arguments {
        let slot =
            ordinary_slots.slot_for(argument.name.as_deref(), argument.position, argument.spread);
        argument.formal_index = slot.map(|(index, _)| index);
        argument.formal_name = slot
            .and_then(|(_, slot)| slot.names.first())
            .map(|name| canonical_parameter_name(name));
        argument.variadic = slot.is_some_and(|(_, slot)| slot.variadic.is_some());
    }
    CallBindingStatus::Complete
}

/// The callable whose formal list one resolved callee's arguments bind, and
/// whether the language binds its first declared formal to the constructed
/// object.
///
/// A callee that is already a callable owns its own formals. A *class* callee
/// names the language's indexed constructor child when that convention is
/// structured and unique. Python's allocation additionally binds `self`; a
/// JavaScript or TypeScript constructor declares only its written parameters.
/// Shared with the `call_binding` row producer so both answer from one rule
/// (issue #2499).
pub fn formal_owner_for_callee(
    analyzer: &dyn IAnalyzer,
    callee: &CodeUnit,
) -> Option<(CodeUnit, bool)> {
    if !callee.is_class() {
        return Some((callee.clone(), false));
    }
    let language = language_for_file(callee.source());
    if language == Language::Python {
        let mut children = analyzer.direct_children(callee);
        children.sort();
        children.dedup();

        let direct_initializers = children
            .iter()
            .filter(|unit| unit.identifier() == "__init__")
            .collect::<Vec<_>>();
        match direct_initializers.as_slice() {
            [initializer] if initializer.is_callable() => {
                return Some(((**initializer).clone(), true));
            }
            [] => {}
            _ => return None,
        }

        if let Some(provider) = analyzer.python_class_hierarchy_provider_for(callee) {
            let answer = provider.mro_members(callee, None);
            if answer.hierarchy.outcome != PythonHierarchyOutcome::Complete {
                return None;
            }
            if let Some(initializer) = answer
                .members
                .iter()
                .find(|member| member.name == "__init__")
            {
                return initializer
                    .member
                    .is_callable()
                    .then(|| (initializer.member.clone(), true));
            }
            // A retained __new__ does not establish absence of __init__ on
            // an unknown external member surface earlier in the full MRO.
            if answer.outcome != PythonHierarchyOutcome::Complete {
                return None;
            }
            if let Some(allocation) = answer
                .members
                .iter()
                .find(|member| member.name == "__new__")
            {
                return allocation
                    .member
                    .is_callable()
                    .then(|| (allocation.member.clone(), true));
            }
            return None;
        }

        let direct_allocators = children
            .into_iter()
            .filter(|unit| unit.is_callable() && unit.identifier() == "__new__")
            .collect::<Vec<_>>();
        return match direct_allocators.as_slice() {
            [allocator] => Some(((*allocator).clone(), true)),
            _ => None,
        };
    }

    let constructor_names = match language {
        Language::JavaScript | Language::TypeScript => ["constructor", ""],
        Language::Kotlin => [callee.identifier(), ""],
        _ => return None,
    };
    let mut children = analyzer
        .direct_children(callee)
        .into_iter()
        .filter(|unit| unit.is_callable())
        .collect::<Vec<_>>();
    children.sort();
    children.dedup();
    for constructor_name in constructor_names {
        let mut constructors = children
            .iter()
            .filter(|unit| unit.identifier() == constructor_name)
            .cloned()
            .collect::<Vec<_>>();
        if constructors.len() == 1 {
            return Some((constructors.remove(0), language == Language::Python));
        }
        if !constructors.is_empty() {
            return None;
        }
    }
    None
}

/// Whether the callee's first declared formal is consumed by the call's
/// receiver rather than by a written actual.
///
/// This is Python's whole receiver discipline: `self` and `cls` occupy declared
/// slots, so what the receiver expression resolves to decides which slot the
/// first written actual reaches. `None` means the receiver's own resolution
/// failed, which is undecidable rather than "not bound" -- a caller that
/// guessed here would report every actual one slot off.
pub fn python_first_formal_is_bound(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    receiver: Option<Range>,
    formal_owner: &CodeUnit,
    layout: &FormalParameterLayout,
    cache: &mut CallBindingCache,
    constructor_binding: bool,
) -> Option<bool> {
    if constructor_binding {
        return Some(true);
    }
    if language_for_file(formal_owner.source()) != Language::Python
        || !analyzer
            .parent_of(formal_owner)
            .is_some_and(|owner| owner.is_class())
    {
        return Some(false);
    }
    match layout.python_binding {
        Some(PythonMethodBinding::Static) | None => Some(false),
        Some(PythonMethodBinding::Class) => Some(receiver.is_some()),
        Some(PythonMethodBinding::Instance) => {
            let Some(receiver) = receiver else {
                return Some(false);
            };
            python_receiver_resolves_to_class(analyzer, file, receiver, cache)
                .map(|is_class| !is_class)
        }
    }
}

fn python_receiver_resolves_to_class(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    receiver: Range,
    cache: &mut CallBindingCache,
) -> Option<bool> {
    let key = (file.clone(), receiver.start_byte, receiver.end_byte);
    if let Some(is_class) = cache.python_receiver_is_class.get(&key) {
        return *is_class;
    }
    let source = analyzer.indexed_source(file).map(Arc::<str>::from);
    let is_class = source
        .clone()
        .and_then(|source| {
            resolve_definition_batch_with_source(
                analyzer,
                vec![DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(receiver.start_byte),
                    end_byte: Some(receiver.end_byte),
                }],
                file.clone(),
                source,
            )
            .into_iter()
            .next()
        })
        .and_then(|outcome| match outcome.status {
            DefinitionLookupStatus::Resolved => {
                Some(outcome.definitions.iter().any(CodeUnit::is_class))
            }
            // The resolver identified what the name binds to and answered that
            // it is a local binder no analyzer publishes as a CodeUnit -- a
            // parameter, or a variable assigned in this body. That is an
            // adjudicated answer, not a miss, and a local binder is not the
            // class-reference spelling `Class.method(instance)` needs. The
            // known boundary is a local that holds a class object, such as
            // `alias = Store` followed by `alias.put(store, key)`; deciding
            // that needs value flow, and nothing here pretends to have it.
            DefinitionLookupStatus::NoDefinition
                if outcome.diagnostics.iter().any(|diagnostic| {
                    diagnostic.kind == LOCAL_VARIABLE_REFERENCE_DIAGNOSTIC_KIND
                }) =>
            {
                Some(false)
            }
            _ => None,
        })
        .or_else(|| {
            // The resolver adjudicates names. A receiver that is not a name --
            // a call expression such as `make_store().put(key)` -- has no
            // definition to look up, but its own syntax is the answer: a
            // call's value is the callable's return value, an instance, never
            // the class-reference spelling `Class.method(instance)` needs.
            // Reaching this binding at all means the production resolver
            // already attributed the member through that receiver's proven
            // return type (#2495). The known boundary is a callable returning
            // a class object, which is the same value-flow boundary as a
            // local holding one.
            python_receiver_is_call_expression(file, receiver, source.as_deref()).then_some(false)
        });
    cache.python_receiver_is_class.insert(key, is_class);
    is_class
}

/// Whether the receiver span is a call expression (possibly parenthesized) in
/// the file's own tree. Answered from tree-sitter structure, never from text.
fn python_receiver_is_call_expression(
    file: &ProjectFile,
    receiver: Range,
    source: Option<&str>,
) -> bool {
    let Some(source) = source else {
        return false;
    };
    let Some(tree) = parse_tree_for_language(file, Language::Python, source) else {
        return false;
    };
    // Iterative descent to the smallest named node covering the receiver span.
    let mut node = tree.root_node();
    let mut smallest = None;
    loop {
        if node.is_named()
            && node.start_byte() == receiver.start_byte
            && node.end_byte() == receiver.end_byte
        {
            smallest = Some(node);
        }
        let mut descended = false;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.start_byte() <= receiver.start_byte && receiver.end_byte <= child.end_byte() {
                node = child;
                descended = true;
                break;
            }
        }
        if !descended {
            break;
        }
    }
    let Some(mut node) = smallest else {
        return false;
    };
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = node.named_child(0) else {
            return false;
        };
        node = inner;
    }
    node.kind() == "call"
}

/// Locate the source body belonging to the same persisted signature selection
/// used by call bindings. Overloads sharing a CodeUnit must not inherit the
/// first declaration's formals or semantic body.
pub fn selected_callable_range(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
    actual_count: usize,
) -> Option<Range> {
    selected_callable_layout(analyzer, unit, actual_count).map(|(range, _)| range)
}

fn prepare_callable_source(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Option<(String, tree_sitter::Tree, Language)> {
    let source = analyzer.indexed_source(file)?;
    let language = language_for_file(file);
    let tree = parse_tree_for_language(file, language, &source)?;
    Some((source, tree, language))
}

fn selected_callable_layout(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
    actual_count: usize,
) -> Option<(Range, FormalParameterLayout)> {
    use super::callable_signature::{callable_signature_reports, signature_choice};
    if unit.is_class() {
        return None;
    }
    let ranges = analyzer.ranges_of(unit);
    let entries = analyzer.signature_metadata(unit);
    let reports = callable_signature_reports("selection-only", unit, &entries);
    let selection = signature_choice(&reports, actual_count);
    if selection.ambiguous {
        return None;
    }
    let (source, tree, language) = prepare_callable_source(analyzer, unit.source())?;
    if let [range] = ranges.as_slice() {
        if let Some(layout) = language_support_for_hook(
            language,
            "implicit_callable_parameter_layout",
        )
        .and_then(|support| {
            support.implicit_callable_parameter_layout(unit, tree.root_node(), &source, range)
        }) {
            return Some((*range, layout));
        }
        return formal_parameter_slots(language, tree.root_node(), &source, range)
            .map(|layout| (*range, layout));
    }
    let arity = entries.get(selection.ordinal?)?.callable_arity()?;
    // ParameterMetadata offsets are signature-relative in some adapters and
    // file-relative in others. Read each declaration's AST-owned layout instead.
    // The shared selector has already refused different accepting signatures;
    // several matching ranges here are equivalent declarations of that signature.
    ranges
        .into_iter()
        .filter_map(|range| {
            let layout = formal_parameter_slots(language, tree.root_node(), &source, &range)?;
            let ordinary = layout
                .slots
                .iter()
                .filter(|slot| !slot.receiver)
                .collect::<Vec<_>>();
            let required = ordinary
                .iter()
                .filter(|slot| slot.default_range.is_none() && slot.variadic.is_none())
                .count();
            let repeated = ordinary.iter().any(|slot| slot.variadic.is_some());
            (crate::analyzer::CallableArity::new(required, ordinary.len(), repeated) == arity)
                .then_some((range, layout))
        })
        .min_by_key(|(range, _)| range_key(range))
}

fn formal_slots_for_unit(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
    actual_count: usize,
) -> Option<FormalParameterLayout> {
    selected_callable_layout(analyzer, unit, actual_count).map(|(_, layout)| layout)
}

pub fn nearest_call_relation_unit(
    analyzer: &dyn IAnalyzer,
    mut unit: CodeUnit,
) -> Option<CodeUnit> {
    loop {
        if is_call_relation_unit(&unit) {
            return Some(unit);
        }
        unit = analyzer.parent_of(&unit)?;
    }
}

pub fn is_call_relation_unit(unit: &CodeUnit) -> bool {
    (unit.is_callable() || unit.is_class()) && !unit.is_synthetic()
}

#[doc(hidden)]
pub fn is_call_relation_binding(
    language: Language,
    site_kind: ResolutionSiteKind,
    namespace: ResolutionNamespace,
    target: &CodeUnit,
) -> bool {
    is_call_relation_unit(target)
        && !language_support_for_hook(language, "call_relation_target_is_conversion").is_some_and(
            |support| support.call_relation_target_is_conversion(site_kind, namespace, target),
        )
}

fn range_key(range: &Range) -> (usize, usize, usize, usize) {
    (
        range.start_line,
        range.start_byte,
        range.end_line,
        range.end_byte,
    )
}

fn sort_and_dedup_sites(sites: &mut Vec<CallSite>) {
    sites.sort_by(|left, right| {
        left.file
            .cmp(&right.file)
            .then_with(|| range_key(&left.range).cmp(&range_key(&right.range)))
            .then_with(|| left.caller.cmp(&right.caller))
            .then_with(|| left.callee.cmp(&right.callee))
            .then_with(|| proof_rank(left.proof).cmp(&proof_rank(right.proof)))
    });
    let mut seen = HashSet::default();
    sites.retain(|site| seen.insert(site.clone()));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod registry_fixture_support {
    use super::test_support::*;
    use super::*;
    use crate::analyzer::AnalyzerQueryScope;

    use crate::analyzer::Language;
    use crate::analyzer::QueryScope;
    use crate::analyzer::TestProject;

    /// A Kotlin workspace whose only external evidence is one activated
    /// declaration-facts pack. Discovery is explicitly disabled so the
    /// resolver-proven identity can come only from the pack's declaration.
    #[doc(hidden)]
    pub struct KotlinExternalMemberFixture {
        _temp: tempfile::TempDir,
        #[doc(hidden)]
        pub analyzer: crate::analyzer::WorkspaceAnalyzer,
        #[doc(hidden)]
        pub root: std::path::PathBuf,
    }
    impl KotlinExternalMemberFixture {
        #[doc(hidden)]
        pub fn new(source: &str) -> Self {
            use crate::analyzer::semantic_model::{
                CatalogOptions, CompilerOptions, SemanticModelActivationControl,
                SemanticModelActivationEvidence, SemanticModelActivationRequest,
                SemanticModelControlAction, SemanticModelControlScope, SemanticModelPackSelector,
                SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome, SemanticPackCatalog,
                SessionPackSource, SessionPackSourceKind, SourceFormat,
                acquire_active_semantic_models_with_evidence, compile_source,
            };

            use crate::analyzer::{
                AnalyzerConfig, JvmAnalyzerConfig, JvmDependencyDiscoveryConfig,
                JvmDependencyDiscoveryMode, JvmStandardLibraryDiscoveryConfig, WorkspaceAnalyzer,
            };

            let temp = tempfile::tempdir().expect("temp dir");
            let root = temp.path().canonicalize().expect("canonical temp dir");
            ProjectFile::new(root.clone(), "App.kt")
                .write(source)
                .expect("write Kotlin fixture");

            let type_id = "fixture.kotlin.external.ext";
            let pack = serde_json::json!({
                "schema_version": 2,
                "pack_id": "fixture.kotlin-external",
                "version": "1.0.0",
                "producer": { "name": "kotlin-dispatch-fixture", "version": "1.0.0" },
                "language": "kotlin",
                "ecosystem": "maven",
                "compatibility": { "bifrost": "*", "toolchains": [] },
                "provenance": { "source": "fixture" },
                "license": "NOASSERTION",
                "completeness": "partial",
                "safety": { "generated_code_only": false, "review_required": false },
                "shards": [{
                    "id": "declarations.fixture.kotlin-external",
                    "activation": [{ "package": { "name": "com.example.ext" } }],
                    "payload": {
                        "kind": "declaration_facts",
                        "types": [{
                            "id": type_id,
                            "name": "com.example.ext.Ext",
                            "type_kind": "class",
                            "visibility": "public",
                            "hierarchy": [],
                            "locator": {
                                "kind": "artifact",
                                "path": "fixture-source",
                                "symbol": "com.example.ext.Ext"
                            }
                        }],
                        "members": [{
                            "id": "fixture.kotlin.external.ext.wrap",
                            "owner": type_id,
                            "name": "wrap",
                            "member_kind": "method",
                            "visibility": "public",
                            "is_static": false,
                            "signature": {
                                "type_parameters": [],
                                "parameters": [{
                                    "name": "value",
                                    "type": {
                                        "kind": "named",
                                        "name": "kotlin.String",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": false
                                }],
                                "returns": {
                                    "kind": "named",
                                    "name": "kotlin.String",
                                    "arguments": [],
                                    "nullable": false
                                }
                            },
                            "locator": {
                                "kind": "artifact",
                                "path": "fixture-source",
                                "symbol": "com.example.ext.Ext.wrap"
                            }
                        }],
                        "relations": []
                    }
                }]
            });
            let pack = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&pack).expect("serialize Kotlin declaration fixture"),
                &CompilerOptions::default(),
            )
            .unwrap_or_else(|diagnostics| {
                panic!("Kotlin declaration fixture must compile: {diagnostics:#?}")
            });
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
                .expect("open ephemeral semantic-pack catalog");
            catalog
                .register_session_pack(
                    &pack,
                    &SessionPackSource {
                        kind: SessionPackSourceKind::Embedded,
                        source_id: "fixture.kotlin-external".to_owned(),
                    },
                )
                .expect("register Kotlin declaration fixture");

            let project = TestProject::new(root.clone(), Language::Kotlin);
            let config = AnalyzerConfig {
                jvm: JvmAnalyzerConfig {
                    dependency_discovery: JvmDependencyDiscoveryConfig {
                        mode: JvmDependencyDiscoveryMode::Disabled,
                        ..JvmDependencyDiscoveryConfig::default()
                    },
                    standard_library_discovery: JvmStandardLibraryDiscoveryConfig {
                        discover_java_home: false,
                        ..JvmStandardLibraryDiscoveryConfig::default()
                    },
                    ..JvmAnalyzerConfig::default()
                },
                ..AnalyzerConfig::default()
            };
            let analyzer = WorkspaceAnalyzer::build_ephemeral_footgun(Arc::new(project), config)
                .expect("build ephemeral Kotlin workspace");

            let request = SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION"))
                    .expect("crate version parses"),
                evidence: vec![SemanticModelActivationEvidence {
                    language: "kotlin".to_owned(),
                    ecosystem: "maven".to_owned(),
                    package: Some(crate::analyzer::semantic_model::CatalogCoordinate {
                        name: "com.example.ext".to_owned(),
                        version: None,
                    }),
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                controls: vec![SemanticModelActivationControl {
                    scope: SemanticModelControlScope::Workspace,
                    action: SemanticModelControlAction::Enable,
                    selector: SemanticModelPackSelector {
                        pack_id: "fixture.kotlin-external".to_owned(),
                        version: None,
                        manifest_digest: None,
                    },
                }],
                limits: SemanticModelRuntimeLimits::default(),
            };
            let SemanticModelRuntimeOutcome::Ready { .. } =
                acquire_active_semantic_models_with_evidence(
                    analyzer.analyzer(),
                    &catalog,
                    None,
                    &request,
                    None,
                    &CancellationToken::new(),
                )
            else {
                panic!("Kotlin declaration fixture must activate");
            };
            assert!(
                analyzer
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published()
                    .is_some()
            );

            Self {
                _temp: temp,
                analyzer,
                root,
            }
        }
    }
    #[doc(hidden)]
    pub fn dispatch_kotlin_call(source: &str, call: &str) -> CallDispatchLookup {
        let fixture = KotlinExternalMemberFixture::new(source);
        let scope = AnalyzerQueryScope::new(fixture.analyzer.analyzer());
        CallRelationService::dispatch_at_bounded(
            fixture.analyzer.analyzer(),
            scope.token(),
            &ExactCallLocation {
                file: ProjectFile::new(fixture.root, "App.kt"),
                call_span: call_span(source, call),
            },
            Arc::from(source),
            generous_limits(),
            None,
        )
    }
    #[doc(hidden)]
    pub fn dispatch_kotlin_external_member(callee: &str) {
        let imported = callee == "Ext.wrap";
        let import = imported.then_some("import com.example.ext.Ext\n\n");
        let call = format!("{callee}(value)");
        let source = format!(
            "package app\n\n{}fun caller(value: String): String = {call}\n",
            import.unwrap_or_default(),
        );
        let lookup = dispatch_kotlin_call(&source, &call);

        assert!(
            lookup.targets.is_empty(),
            "an external declaration is not a workspace target: {lookup:#?}"
        );
        assert_eq!(
            lookup.boundaries,
            vec![CallDispatchBoundaryKind::External {
                // The import binder makes the resolver answer
                // `UnresolvableImportBoundary`; the fully-qualified spelling
                // has no binder and reaches the external boundary through the
                // `NoDefinition` fallback, which reports false (#14989).
                from_import_boundary: imported,
                callee_text: Some("com.example.ext.Ext.wrap".into()),
                normalized_static_owner: None,
                external_callee_identity: None,
            }],
            "the resolver-proven external member must retain its package-rooted identity: {lookup:#?}"
        );
    }
}

/// Admit a native incoming-call request before resolving its language analyzer.
/// The diagnostic is constructed only after cancellation and target validation.
pub fn native_incoming_preflight(
    target: &CodeUnit,
    limits: CallRelationLimits,
    cancellation: &CancellationToken,
    budget_diagnostic: impl FnOnce() -> CallRelationDiagnostic,
) -> Option<CallRelationResult> {
    if cancellation.is_cancelled() {
        return Some(CallRelationResult {
            cancelled: true,
            caller_inventory: CallerInventoryCoverage::Incomplete,
            proof_authority: UsageProofAuthority::Native,
            ..CallRelationResult::default()
        });
    }
    if !is_call_relation_unit(target) {
        return Some(CallRelationResult {
            caller_inventory: CallerInventoryCoverage::Incomplete,
            proof_authority: UsageProofAuthority::Native,
            ..CallRelationResult::default()
        });
    }
    if limits.max_files == 0 || limits.max_source_bytes == 0 || limits.max_candidates == 0 {
        let mut diagnostic = budget_diagnostic();
        if limits.max_files == 0 {
            diagnostic.code =
                CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::Files);
        } else if limits.max_source_bytes == 0 {
            diagnostic.code =
                CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::SourceBytes);
        }
        return Some(CallRelationResult {
            truncated: true,
            caller_inventory: CallerInventoryCoverage::Incomplete,
            proof_authority: UsageProofAuthority::Native,
            diagnostics: vec![diagnostic.with_scan_limits(limits)],
            ..CallRelationResult::default()
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::analyzer::CodeUnitType;

    use crate::analyzer::Language;

    use crate::analyzer::usages::get_definition::DefinitionLookupDiagnostic;
    use crate::analyzer::usages::get_definition::DefinitionLookupOutcome;

    use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

    use std::collections::BTreeSet;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15442: retained dispatch syntax omitted its seed memo charges"
    )]
    fn optional_dispatch_memos_are_charged_before_window_retention() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;

        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "src/lib.rs");
        let mut session = CallRelationService::dispatch_session(file, Arc::from("fn a() {}"));
        let syntax = session.retained_bytes();

        session.special_dispatch_memos.insert_named(
            1,
            "format",
            (),
            2048,
            &RetentionBudget::retain_nothing(),
        );
        assert!(
            session
                .special_dispatch_memos
                .named::<()>(1, "format")
                .is_none()
        );
        assert_eq!(session.retained_bytes(), syntax);

        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        session
            .special_dispatch_memos
            .insert_named(1, "format", (), 2048, &budget);
        assert!(
            session
                .special_dispatch_memos
                .named::<()>(1, "format")
                .is_some()
        );
        assert!(session.retained_bytes() >= syntax + 2048);
        session.discard_optional_special_memos();
        assert_eq!(session.retained_bytes(), syntax);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10470: outgoing identity omitted typed completion or persisted a process/worktree-local cause key"
    )]
    fn outgoing_completion_codec_is_portable_and_binds_typed_provenance() {
        use crate::analyzer::i_analyzer::{QueryLookupProvenance, QueryReadReceipt};
        use crate::analyzer::query_content::{
            record_owned_query_content_gap,
            tests::{owned_gap_for_test, with_emission_key_for_test},
        };
        use crate::analyzer::semantic::StableDigest;
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer, QueryReadIncomplete, ReadKey};
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let blob = git2::Oid::hash_object(git2::ObjectType::Blob, b"same selected source").unwrap();
        let encode =
            |root: &std::path::Path, coordinate: &[u8], tier, source: git2::Oid, extra_input| {
                let analyzer = MultiAnalyzer::default();
                let _isolate = AnalyzerQueryScope::for_advisory_read(&analyzer);
                let file = ProjectFile::new(root, "Caller.java");
                let reason = QueryReadIncomplete::ArtifactUnavailable(
                    "display prose is not the domain key".into(),
                )
                .attributed(QueryLookupProvenance {
                    file,
                    byte_span: 8..14,
                    name: "Helper".into(),
                    tier,
                });
                let gap = owned_gap_for_test(reason, StableDigest::sha256(coordinate));
                let gap = if extra_input {
                    with_emission_key_for_test(
                        gap,
                        ReadKey::Models(StableDigest::sha256(b"private model input")),
                    )
                } else {
                    gap
                };
                let (_, receipt) = QueryReadReceipt::capture(&analyzer, || {
                    record_owned_query_content_gap(&analyzer, gap)
                });
                let mut keys = vec![ReadKey::File {
                    language: Language::Java,
                    rel_path: "Caller.java".into(),
                    blob: source,
                    parse_variant: crate::gitblob::ParseVariant::Empty,
                }];
                if extra_input {
                    keys.push(ReadKey::Configuration(StableDigest::sha256(
                        b"another input",
                    )));
                }
                let (identity, owned) = outgoing_answer_identity(
                    &CallRelationResult::default(),
                    receipt.completion(),
                    &keys,
                );
                assert!(owned);
                identity
            };
        let base = encode(first.path(), b"coordinate-a", "same-package", blob, false);
        assert_eq!(
            base,
            encode(second.path(), b"coordinate-a", "same-package", blob, false)
        );
        assert_eq!(
            base,
            encode(first.path(), b"coordinate-a", "same-package", blob, true)
        );
        assert_ne!(
            base,
            encode(first.path(), b"coordinate-b", "same-package", blob, false)
        );
        assert_ne!(
            base,
            encode(first.path(), b"coordinate-a", "on-demand", blob, false)
        );
        assert_ne!(
            base,
            encode(
                first.path(),
                b"coordinate-a",
                "same-package",
                git2::Oid::zero(),
                false
            )
        );
        let (clean, owned) =
            outgoing_answer_identity(&CallRelationResult::default(), &Default::default(), &[]);
        assert!(owned);
        assert_ne!(clean, base);
        assert_ne!(
            clean,
            call_relation_answer_digest(&CallRelationResult::default()),
            "outgoing-only domain"
        );
    }

    #[test]
    fn call_relation_answer_digest_has_v3_domain() {
        use crate::analyzer::canonical_hash::CanonicalHasher;
        let mut legacy_domain =
            CanonicalHasher::new(b"bifrost-read-ledger:call-relation-answer:v2");
        legacy_domain.field("proof_authority", &[0]);
        legacy_domain.field("truncated", &[0]);
        legacy_domain.field("cancelled", &[0]);
        legacy_domain.field("caller_inventory", &[0]);
        assert_ne!(
            call_relation_answer_digest(&CallRelationResult::default()),
            crate::analyzer::semantic::ids::StableDigest::from_array(legacy_domain.finish()),
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14267: call_relation_answer_digest ignored incomplete_reads while presentation coordinates must stay excluded"
    )]
    fn call_relation_answer_digest_tracks_incomplete_reads_without_coordinates() {
        use crate::analyzer::QueryReadIncomplete as Read;
        use crate::analyzer::read_ledger::DerivationExecutionCause as Cause;
        let budget =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let make = |reads: Vec<Read>| CallRelationResult {
            diagnostics: vec![
                CallRelationDiagnostic::analysis_failed(
                    CallRelationDiagnosticPayload::Failure {
                        reason: CallRelationFailure::Upstream {
                            kind: "native_call_resolution_incomplete".into(),
                        },
                    },
                    "caller".into(),
                    "native_call_resolution_incomplete".into(),
                )
                .with_read_causes(reads, &budget),
            ],
            ..Default::default()
        };
        let content_gap = make(vec![Read::SemanticEvidenceGap(
            r#"{"lowering":{"path":"src/lib.rs","site":{"column":12,"line":4,"path":"src/lib.rs","spelling":"Gate"}}}"#.into(),
        )]);
        let shifted_content_gap = make(vec![Read::SemanticEvidenceGap(
            r#"{"lowering":{"path":"src/lib.rs","site":{"column":25,"line":99,"path":"src/lib.rs","spelling":"Gate"}}}"#.into(),
        )]);
        let nested_evidence_a = make(vec![Read::SemanticEvidenceUnavailable(
            r#"{"evidence":"{\"evidence\":[{\"invocation\":{\"column\":5,\"line\":37,\"path\":\"src/lib.rs\",\"spelling\":\"m!()\"}}]}","producer":"UnsupportedMacroGeneratedModule"}"#.into(),
        )]);
        let nested_evidence_b = make(vec![Read::SemanticEvidenceUnavailable(
            r#"{"evidence":"{\"evidence\":[{\"invocation\":{\"column\":19,\"line\":101,\"path\":\"src/lib.rs\",\"spelling\":\"m!()\"}}]}","producer":"UnsupportedMacroGeneratedModule"}"#.into(),
        )]);
        let provider_stop = make(vec![Read::ProofStopped {
            reason: "resolution_unsupported_semantic",
            cause: Some(Cause::Provider),
        }]);
        assert_eq!(
            call_relation_answer_digest(&content_gap),
            call_relation_answer_digest(&shifted_content_gap),
            "line/column shifts in incomplete_reads must not change answer digest"
        );
        assert_eq!(
            call_relation_answer_digest(&nested_evidence_a),
            call_relation_answer_digest(&nested_evidence_b),
            "line/column shifts in nested JSON evidence must not change answer digest"
        );
        assert_ne!(
            call_relation_answer_digest(&content_gap),
            call_relation_answer_digest(&provider_stop),
            "distinct incomplete_reads must produce distinct answer digests"
        );
        assert_ne!(
            call_relation_answer_digest(&content_gap),
            call_relation_answer_digest(&nested_evidence_a),
            "distinct incomplete_reads payloads must produce distinct answer digests"
        );
    }

    #[test]
    fn split_prefetch_refuses_a_merged_only_cache_hit() {
        use crate::analyzer::{AnalyzerConfig, TestProject, WorkspaceAnalyzer};
        let root = tempfile::tempdir().expect("temporary workspace");
        let file = ProjectFile::new(root.path(), "hit.java");
        let range = Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 0,
            end_line: 0,
        };
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(TestProject::new(root.path().to_path_buf(), Language::None)),
            AnalyzerConfig::default(),
        )
        .expect("workspace");
        let mut cache = CallBindingCache::default();
        cache.call_targets.insert((file.clone(), range), CallTargetLookupOutcome::from_resolution(
            crate::analyzer::usages::get_definition::DefinitionResolution::from(DefinitionLookupOutcome {
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
        status: crate::analyzer::usages::get_definition::DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(), reference: None, definitions: Vec::new(), lexical_definition: None, diagnostics: Vec::new(),
            })
        ));
        assert!(
            cache
                .prefetch_selected_call_targets_with_receipts(&workspace, [(file, range)], None)
                .is_none()
        );
    }

    #[cfg(test)]
    #[test]
    fn incomplete_call_hits_preserve_proof_and_semantic_diagnostics() {
        let file = ProjectFile::new(std::env::temp_dir(), "incomplete_calls.rs");
        let target = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "target");
        let proven = UsageHit::new(file.clone(), 1, 0, 6, target.clone(), 1.0, "target");
        let unproven = UsageHit::new(file, 2, 10, 16, target.clone(), 0.5, "target");
        let result = FuzzyResult::Incomplete {
            hits_by_overload: [(target.clone(), BTreeSet::from([proven.clone()]))]
                .into_iter()
                .collect(),
            unproven_by_overload: [(target.clone(), BTreeSet::from([unproven.clone()]))]
                .into_iter()
                .collect(),
            unproven_total_by_overload: [(target.clone(), 1)].into_iter().collect(),
            diagnostics: vec![crate::analyzer::usages::UsageAnalysisDiagnostic {
                fq_name: target.fq_name().to_string(),
                strategy: "native".to_string(),
                reason_kind: "unsupported_reference".to_string(),
                reason: "Another call cannot be resolved".to_string(),
            }],
        };
        let (hits, truncated, diagnostics) = call_hits(result, &target);
        assert_eq!(
            hits,
            vec![
                (proven, UsageProof::Proven),
                (unproven, UsageProof::Unproven)
            ]
        );
        assert!(
            !truncated,
            "semantic incompleteness is not a callsite budget"
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0].code,
            CallRelationDiagnosticCode::AnalysisFailed
        );
        assert!(diagnostics[0].message().contains("unsupported_reference"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: external boundary demotion retained Go source member execution evidence"
    )]
    fn external_boundary_demotion_discards_source_member_evidence() {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind;
        let definition = CodeUnit::new(
            ProjectFile::new(std::env::temp_dir(), "external.go"),
            CodeUnitType::Function,
            "",
            "method",
        );
        let mut outcome = CallTargetLookupOutcome {
            fixed_array_source: None,
            source_member_evidence: Some(
                vec![
                    crate::analyzer::usages::get_definition::SourceMemberCallEvidence {
                        definition: definition.clone(),
                        kind: ResolutionMemberKind::Method,
                        call_application: CallApplicationKind::Unknown,
                        method_owner_is_interface: None,
                        receiver_preparation: None,
                        receiver_owner_relation:
                            crate::analyzer::semantic::ReceiverOwnerRelation::Unknown,
                        field_anchor: None,
                    },
                ]
                .into_boxed_slice(),
            ),
            native_resolution: None,
            model_member_selection: None,
            outcome: DefinitionLookupOutcome {
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                modeled_definitions: Vec::new(),
                status: DefinitionLookupStatus::Resolved,
                reference: None,
                definitions: vec![definition],
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
            authority:
                crate::analyzer::usages::get_definition::DefinitionResolutionAuthority::Incumbent,
            call_application: CallApplicationKind::Unknown,
            dispatch_extensibility: None,
            exact_external_call: None,
            external_callee_identity: None,
            structure_unavailable: false,
            unproven_link_unit: false,
            truncated: false,
        };
        retain_external_callable_boundary(&mut outcome);
        assert_eq!(
            outcome.outcome.status,
            DefinitionLookupStatus::UnresolvableImportBoundary
        );
        assert!(outcome.outcome.definitions.is_empty());
        assert!(outcome.source_member_evidence.is_none());
    }

    #[cfg(test)]
    #[brokk_bifrost_test_macros::hardwon(
        "65290303b8a6: C++ navigation uncertainty used to discard candidate call targets instead of retaining them as unproven"
    )]
    #[test]
    fn exact_dispatch_preserves_cpp_navigation_uncertainty() {
        let definition = CodeUnit::new(
            ProjectFile::new(std::env::temp_dir(), "relay.cpp"),
            CodeUnitType::Function,
            "",
            "relay",
        );
        let outcome = |status, structure_unavailable, truncated| CallTargetLookupOutcome {
            source_member_evidence: None,
            fixed_array_source: None,
            native_resolution: None,
            model_member_selection: None,
            outcome: DefinitionLookupOutcome {
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                modeled_definitions: Vec::new(),
                status,
                reference: None,
                definitions: vec![definition.clone()],
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
            authority:
                crate::analyzer::usages::get_definition::DefinitionResolutionAuthority::Incumbent,
            call_application: CallApplicationKind::Unknown,
            dispatch_extensibility: None,
            exact_external_call: None,
            external_callee_identity: None,
            structure_unavailable,
            unproven_link_unit: false,
            truncated,
        };

        let mut unavailable = CallDispatchLookup::default();
        apply_call_target_outcome(
            None,
            &mut unavailable,
            ExpandedExternalCallee::unproven(outcome(
                DefinitionLookupStatus::Resolved,
                true,
                false,
            )),
            8,
            Language::Cpp,
            None,
        );
        assert_eq!(unavailable.targets.len(), 1, "{unavailable:#?}");
        assert_eq!(unavailable.targets[0].proof, UsageProof::Unproven);
        assert!(
            unavailable
                .boundaries
                .contains(&CallDispatchBoundaryKind::UnprovenTargetIdentity),
            "{unavailable:#?}"
        );

        // Since #1440 an ambiguous lookup surfaces its candidate definitions as
        // Unproven targets instead of dropping them; the truncation flags and
        // boundary still record that navigation gave up early.
        let mut truncated = CallDispatchLookup::default();
        apply_call_target_outcome(
            None,
            &mut truncated,
            ExpandedExternalCallee::unproven(outcome(
                DefinitionLookupStatus::Ambiguous,
                false,
                true,
            )),
            8,
            Language::Cpp,
            None,
        );
        assert_eq!(truncated.targets.len(), 1, "{truncated:#?}");
        assert_eq!(truncated.targets[0].proof, UsageProof::Unproven);
        assert!(truncated.truncated, "{truncated:#?}");
        assert!(truncated.budget_exhausted, "{truncated:#?}");
        assert!(
            truncated
                .boundaries
                .contains(&CallDispatchBoundaryKind::Truncated),
            "{truncated:#?}"
        );
        assert!(
            !truncated
                .boundaries
                .contains(&CallDispatchBoundaryKind::Unresolved(
                    DefinitionLookupStatus::Ambiguous
                )),
            "{truncated:#?}"
        );
    }

    #[cfg(test)]
    #[brokk_bifrost_test_macros::hardwon(
        "adf896b7d160: ambiguous TypeScript dispatch dropped candidate declarations and empty-boundary status evidence"
    )]
    #[test]
    fn dispatch_mapping_preserves_ambiguous_targets_and_empty_boundary() {
        let root = std::env::temp_dir();
        let file = ProjectFile::new(&root, "dispatch.ts");
        let first = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "first");
        let second = CodeUnit::new(file, CodeUnitType::Function, "", "second");
        let mut ambiguous = CallDispatchLookup::default();
        apply_dispatch_outcome(
            &mut ambiguous,
            DefinitionLookupOutcome {
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                modeled_definitions: Vec::new(),
                status: DefinitionLookupStatus::Ambiguous,
                reference: None,
                definitions: vec![second, first],
                lexical_definition: None,
                diagnostics: vec![DefinitionLookupDiagnostic {
                    claim: None,
                    kind: "ambiguous_definition".to_string(),
                    message: "two candidates".to_string(),
                }],
            },
            2,
            Language::TypeScript,
        );
        assert_eq!(ambiguous.status, Some(DefinitionLookupStatus::Ambiguous));
        assert_eq!(
            ambiguous
                .targets
                .iter()
                .map(|target| (target.definition.fq_name(), target.proof))
                .collect::<Vec<_>>(),
            vec![
                ("first".to_string(), UsageProof::Unproven),
                ("second".to_string(), UsageProof::Unproven),
            ]
        );
        assert!(!ambiguous.truncated);
        assert!(!ambiguous.budget_exhausted);
        assert!(ambiguous.boundaries.is_empty());

        let retained = CodeUnit::new(
            ProjectFile::new(root, "partial.ts"),
            CodeUnitType::Function,
            "",
            "retained",
        );
        let mut partial_ambiguous = CallDispatchLookup::default();
        apply_dispatch_outcome(
            &mut partial_ambiguous,
            DefinitionLookupOutcome {
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                modeled_definitions: Vec::new(),
                status: DefinitionLookupStatus::Ambiguous,
                reference: None,
                definitions: vec![retained],
                lexical_definition: None,
                diagnostics: vec![
                    DefinitionLookupDiagnostic {
                        claim: None,
                        kind: PARTIAL_IMPORT_BOUNDARY_DIAGNOSTIC.to_string(),
                        message: "one candidate is external".to_string(),
                    },
                    DefinitionLookupDiagnostic {
                        claim: None,
                        kind: PARTIAL_IMPORT_UNRESOLVED_DIAGNOSTIC.to_string(),
                        message: "one candidate is unresolved".to_string(),
                    },
                ],
            },
            2,
            Language::TypeScript,
        );
        assert_eq!(partial_ambiguous.targets.len(), 1);
        assert_eq!(
            partial_ambiguous.boundaries,
            vec![
                CallDispatchBoundaryKind::External {
                    from_import_boundary: true,
                    callee_text: None,
                    normalized_static_owner: None,
                    external_callee_identity: None,
                },
                CallDispatchBoundaryKind::Unresolved(DefinitionLookupStatus::NoDefinition),
            ]
        );

        let mut empty_ambiguous = CallDispatchLookup::default();
        apply_dispatch_outcome(
            &mut empty_ambiguous,
            DefinitionLookupOutcome {
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                modeled_definitions: Vec::new(),
                status: DefinitionLookupStatus::Ambiguous,
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: vec![DefinitionLookupDiagnostic {
                    claim: None,
                    kind: "ambiguous_definition".to_string(),
                    message: "ambiguous without retainable candidates".to_string(),
                }],
            },
            1,
            Language::TypeScript,
        );
        assert_eq!(
            empty_ambiguous.boundaries,
            vec![CallDispatchBoundaryKind::Unresolved(
                DefinitionLookupStatus::Ambiguous
            )]
        );

        let mut external = CallDispatchLookup::default();
        apply_dispatch_outcome(
            &mut external,
            DefinitionLookupOutcome {
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                modeled_definitions: Vec::new(),
                status: DefinitionLookupStatus::UnresolvableImportBoundary,
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
            1,
            Language::TypeScript,
        );
        assert_eq!(
            external.boundaries,
            vec![CallDispatchBoundaryKind::External {
                from_import_boundary: true,
                callee_text: None,
                normalized_static_owner: None,
                external_callee_identity: None,
            }]
        );

        for status in [
            DefinitionLookupStatus::NoDefinition,
            DefinitionLookupStatus::UnsupportedLanguage,
            DefinitionLookupStatus::InvalidLocation,
            DefinitionLookupStatus::NotFound,
        ] {
            let mut unresolved = CallDispatchLookup::default();
            apply_dispatch_outcome(
                &mut unresolved,
                DefinitionLookupOutcome {
                    selected_sites: Vec::new(),
                    inventory_evidence: None,
                    incomplete_evidence: None,
                    modeled_definitions: Vec::new(),
                    status,
                    reference: None,
                    definitions: Vec::new(),
                    lexical_definition: None,
                    diagnostics: Vec::new(),
                },
                1,
                Language::TypeScript,
            );
            assert_eq!(unresolved.status, Some(status));
            assert_eq!(
                unresolved.boundaries,
                vec![CallDispatchBoundaryKind::Unresolved(status)]
            );
        }
    }

    #[cfg(test)]
    #[brokk_bifrost_test_macros::hardwon(
        "#2579: unresolved residuals lost a structured target needed to bind modeled effects"
    )]
    #[test]
    fn unresolved_outcome_retains_only_a_structured_canonical_callee_target() {
        let canonical_reference = ResolvedReferenceSite {
            path: "Caller.java".to_owned(),
            text: "com.example.Missing.run".to_owned(),
            range: Range {
                start_byte: 0,
                end_byte: 23,
                start_line: 1,
                end_line: 1,
            },
            focus_start_byte: 20,
            focus_end_byte: 23,
        };
        let mut named = CallDispatchLookup::default();
        apply_dispatch_outcome(
            &mut named,
            DefinitionLookupOutcome {
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                modeled_definitions: Vec::new(),
                status: DefinitionLookupStatus::NotFound,
                reference: Some(canonical_reference),
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
            1,
            Language::Java,
        );
        assert!(matches!(
            named.boundaries.as_slice(),
            [CallDispatchBoundaryKind::UnresolvedWithTarget {
                status: DefinitionLookupStatus::NotFound,
                callee_text,
                ..
            }] if callee_text.as_ref() == "com.example.Missing.run"
        ));

        let mut unnamed = CallDispatchLookup::default();
        apply_dispatch_outcome(
            &mut unnamed,
            DefinitionLookupOutcome {
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                modeled_definitions: Vec::new(),
                status: DefinitionLookupStatus::NotFound,
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
            1,
            Language::Java,
        );
        assert_eq!(
            unnamed.boundaries,
            vec![CallDispatchBoundaryKind::Unresolved(
                DefinitionLookupStatus::NotFound
            )],
            "an unnamed residual must remain targetless"
        );
    }

    #[cfg(test)]
    #[brokk_bifrost_test_macros::hardwon(
        "2b11cc505fc4: a Kotlin receiver expression could be mistaken for a package-rooted external identity"
    )]
    #[test]
    fn kotlin_external_identity_requires_resolver_proven_package_root() {
        assert_eq!(
            canonical_external_callee("com.example.ext.Ext.wrap", Language::Kotlin, None, true,),
            Some("com.example.ext.Ext.wrap".to_owned()),
            "the Kotlin external-member resolver may publish its canonical identity"
        );
        for expression_spelling in [
            "value.value.toString",
            "this.kotlin.notRegisteredMessage",
            "type.upperBounds.first",
        ] {
            assert_eq!(
                canonical_external_callee(expression_spelling, Language::Kotlin, None, false,),
                None,
                "a receiver-expression spelling is not a package-rooted identity"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn ambiguous_outgoing_advisory_requires_every_candidate_to_survive() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root, "src/app.ts");
        let caller = CodeUnit::new(file, CodeUnitType::Function, "", "caller");
        let mut diagnostics = Vec::new();

        append_outgoing_candidate_diagnostics(&mut diagnostics, &caller, 1, 0, 1);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0].code,
            CallRelationDiagnosticCode::CandidatesOmitted
        );

        diagnostics.clear();
        append_outgoing_candidate_diagnostics(&mut diagnostics, &caller, 1, 1, 0);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0].code,
            CallRelationDiagnosticCode::TargetsAmbiguous
        );
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[path = "owner_memo_tests.rs"]
pub mod owner_memo_tests;
