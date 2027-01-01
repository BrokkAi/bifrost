//! Analyzer-owned call relations shared by query traversal and LSP call hierarchy.

use brokk_bifrost_core::execution_memory_budget::{
    ExecutionMemoryBudget, MemoryPressureEvictor, MemoryReservation,
};
use std::cell::Cell;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::Weak;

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
use super::common::RequestMemoEntry;
use super::proof_rank;
use brokk_bifrost_core::analyzer::usages::model::CallRelationKind;
use brokk_bifrost_core::analyzer::usages::parsed_tree::{
    ParseSpec, ParsedTreeHandle, UsageCandidateParse, parse_usage_candidate,
};

use crate::analyzer::common::language_for_file;
use crate::analyzer::{parser_flavor_for_path, parser_language_for_path};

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
use crate::analyzer::CodeUnitType;
use crate::analyzer::DispatchExtensibility;
use crate::analyzer::IAnalyzer;
use crate::analyzer::Language;
use crate::analyzer::ProjectFile;
use crate::analyzer::QueryScope;
use crate::analyzer::Range;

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
    /// Every definition candidate survived projection into the dispatch frontier.
    #[doc(hidden)]
    pub selector_candidate_projection_complete: bool,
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
    /// The resolver identified a lexical value binder, not a direct callable.
    #[doc(hidden)]
    pub adjudicated_value_binding: bool,
    /// The exact resolver proved this call expression is not an applicable
    /// call at all: its callee names a declaration an activated Go model
    /// publishes, and positive declaration facts rule out a callable with
    /// this argument list. In Go that is a conversion to a modeled type
    /// (`http.HandlerFunc(f)`), so the call expression has no callee and
    /// dispatch is a complete empty target set, not an unreached one.
    #[doc(hidden)]
    pub adjudicated_non_callable: bool,
    /// A consulted or competing Rust import gap left this call demand open (#14999).
    #[doc(hidden)]
    pub consulted_import_gap: bool,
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
    /// The receiver form the one selected member declares, retained from the
    /// same resolution; see [`crate::analyzer::semantic::DeclaredReceiver`].
    #[doc(hidden)]
    pub declared_receiver: Option<crate::analyzer::semantic::DeclaredReceiver>,
    #[doc(hidden)]
    pub truncated: bool,
    #[doc(hidden)]
    pub cancelled: bool,
    #[doc(hidden)]
    pub budget_exhausted: bool,
    /// The typed execution cause behind an `Incomplete` status, taken from
    /// the resolver's incomplete evidence, native completion reasons included.
    /// `None` for deterministic content gaps and non-operational statuses.
    /// Missing evidence for an incomplete or unavailable lookup defaults to `Provider`.
    #[doc(hidden)]
    pub incomplete_cause: Option<crate::analyzer::read_ledger::DerivationExecutionCause>,
    /// The dispatch-specific operational cause; deterministic resolution limits remain content.
    #[doc(hidden)]
    pub dispatch_execution_cause: Option<crate::analyzer::read_ledger::DerivationExecutionCause>,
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

#[cfg(any(test, feature = "test-support"))]
thread_local! { static SCALAR_DISPATCH_SESSION_HIGH_WATER: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn scalar_dispatch_session_high_water_for_test() -> usize {
    SCALAR_DISPATCH_SESSION_HIGH_WATER.with(|peak| peak.replace(0))
}

#[cfg(any(test, feature = "test-support"))]
thread_local! { static SELECTOR_UNKNOWN_SITE: std::cell::Cell<Option<Range>> = const { std::cell::Cell::new(None) }; }

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_unknown_selector_site_for_test<T>(span: Range, f: impl FnOnce() -> T) -> T {
    SELECTOR_UNKNOWN_SITE.with(|site| {
        let old = site.replace(Some(span));
        let result = f();
        site.set(old);
        result
    })
}

#[derive(Clone, Debug)]
struct SelectorAmbiguity {
    exhaustive: bool,
    external_names: Vec<String>,
}

impl SelectorAmbiguity {
    fn may_match(&self, names: &HashSet<String>) -> bool {
        names.is_empty()
            || !self.exhaustive
            || self.external_names.iter().any(|name| names.contains(name))
    }
}

impl CallDispatchLookup {
    fn selector_ambiguity(&self) -> Option<SelectorAmbiguity> {
        if self.status != Some(DefinitionLookupStatus::Ambiguous) {
            return None;
        }
        let mut exhaustive = self.native_resolution.as_ref().is_some_and(|native| {
            matches!(
                native.completion,
                brokk_bifrost_store_api::resolution::ResolutionCompletion::Complete
            )
        }) && self.selector_candidate_projection_complete
            && !self.selector_unknown()
            && !self.consulted_import_gap
            && (!self.targets.is_empty() || !self.boundaries.is_empty());
        let mut external_names = Vec::new();
        for boundary in &self.boundaries {
            if let CallDispatchBoundaryKind::External {
                external_callee_identity: Some(identity),
                ..
            } = boundary
            {
                external_names.push(format!("{}.{}", identity.owner_fqn(), identity.member()));
            } else {
                exhaustive = false;
            }
        }
        Some(SelectorAmbiguity {
            exhaustive,
            external_names,
        })
    }

    fn proves_workspace_target(&self) -> bool {
        self.status == Some(DefinitionLookupStatus::Resolved)
            && !self.cancelled
            && !self.truncated
            && !self.budget_exhausted
            && self.boundaries.is_empty()
            && self.targets.len() == 1
            && self.targets[0].proof == UsageProof::Proven
            && matches!(
                self.targets[0].definition.kind(),
                CodeUnitType::Function | CodeUnitType::Field
            )
    }

    /// A resolved local binder names a value; value-flow calls are outside the selector.
    fn proves_adjudicated_local_value(&self) -> bool {
        self.status == Some(DefinitionLookupStatus::Resolved)
            && !self.cancelled
            && !self.truncated
            && !self.budget_exhausted
            && self.adjudicated_no_target
            && (self.adjudicated_value_binding
                || self.diagnostic_kinds.iter().any(|kind| {
                    kind.as_ref() == super::get_definition::LOCAL_VARIABLE_REFERENCE_DIAGNOSTIC_KIND
                }))
            && self.targets.is_empty()
            && self.boundaries.as_slice()
                == [CallDispatchBoundaryKind::Unresolved(
                    DefinitionLookupStatus::Resolved,
                )]
    }

    fn selector_boundary_names(&self) -> Vec<String> {
        if !matches!(
            self.status,
            Some(
                DefinitionLookupStatus::Resolved
                    | DefinitionLookupStatus::UnresolvableImportBoundary
            )
        ) {
            return Vec::new();
        }
        self.boundaries
            .iter()
            .filter_map(|boundary| match boundary {
                CallDispatchBoundaryKind::External {
                    external_callee_identity: Some(identity),
                    ..
                } => Some(format!("{}.{}", identity.owner_fqn(), identity.member())),
                _ => None,
            })
            .collect()
    }

    fn selector_unknown(&self) -> bool {
        if self.cancelled || self.truncated || self.budget_exhausted {
            return true;
        }
        // Ambiguity and named boundaries retain candidates for target-specific
        // comparison; every other status needs a positive proof to stay quiet.
        match self.status {
            Some(DefinitionLookupStatus::Resolved) => {
                !(self.unique_external_call().is_some()
                    || self.proves_workspace_target()
                    || self.proves_adjudicated_local_value())
            }
            Some(DefinitionLookupStatus::UnresolvableImportBoundary) => {
                self.boundaries.is_empty()
                    || self.boundaries.iter().any(|boundary| {
                        !matches!(
                            boundary,
                            CallDispatchBoundaryKind::External {
                                external_callee_identity: Some(_),
                                ..
                            }
                        )
                    })
            }
            Some(DefinitionLookupStatus::Ambiguous) => false,
            Some(
                DefinitionLookupStatus::Unavailable
                | DefinitionLookupStatus::Incomplete
                | DefinitionLookupStatus::Cancelled
                | DefinitionLookupStatus::NotAReference
                | DefinitionLookupStatus::NoDefinition
                | DefinitionLookupStatus::UnsupportedLanguage
                | DefinitionLookupStatus::InvalidLocation
                | DefinitionLookupStatus::NotFound
                | DefinitionLookupStatus::ExceededBudget(_),
            )
            | None => true,
        }
    }

    fn resolver_owned_external_call(&self) -> Option<ResolverOwnedExternalCallDispatch> {
        if self.status != Some(DefinitionLookupStatus::Resolved) {
            return None;
        }
        self.unique_external_call()
    }

    fn resolver_proven_static_external_call(&self) -> Option<ResolverOwnedExternalCallDispatch> {
        if self.status != Some(DefinitionLookupStatus::UnresolvableImportBoundary)
            || !self
                .exact_external_call
                .as_ref()?
                .resolver_proves_static_external_call()
        {
            return None;
        }
        self.unique_external_call()
    }

    fn unique_external_call(&self) -> Option<ResolverOwnedExternalCallDispatch> {
        if !self.targets.is_empty()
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

/// The exact callee-token answer the first dispatch resolved, together with
/// the receipt of that lookup. Request-local: it is produced beside one
/// `CallDispatchLookup` and consumed by the immediately following source
/// projection.
///
/// It exists so `static_call_proof` does not re-resolve the same callee token
/// cold when the dispatch already answered it. Using it is only sound for the
/// exact question it answered, so the carrier keeps the request, the source
/// identity it was resolved against and the capture that received the receipt;
/// a consumer that cannot prove all three takes the existing lookup instead.
/// Request identity of the analyzer state that produced one carrier.
///
/// The check is deliberately O(1): the outer request is unique per request and
/// a request is pinned to one analyzer snapshot, so the request pointer plus
/// the analysis generation identify the producing state without visiting the
/// workspace. A later request (or a different generation) refuses and takes the
/// cold lookup. `DispatchCalleeBinding`'s empty clone already keeps carriers
/// from escaping through caches.
#[derive(Clone)]
struct CalleeBindingAuthority {
    outer_request: Option<Arc<brokk_bifrost_core::analyzer::outer_request::OuterRequest>>,
    analysis_generation: u64,
}

impl CalleeBindingAuthority {
    fn capture(analyzer: &dyn IAnalyzer) -> Self {
        Self {
            outer_request: crate::analyzer::i_analyzer::current_outer_request(),
            analysis_generation: analyzer.project().analysis_generation(),
        }
    }

    fn permits(&self, analyzer: &dyn IAnalyzer) -> bool {
        // Both sides must name the same concrete request. A requestless
        // producer or consumer always takes the cold lookup: analyzer
        // generations are not unique across analyzers (they can both be 0), so
        // generation equality alone cannot prove the same snapshot. The
        // pointer identity is unique per request; nothing here computes or
        // reads workspace content.
        let (Some(current), Some(producer)) = (
            crate::analyzer::i_analyzer::current_outer_request(),
            self.outer_request.as_ref(),
        ) else {
            return false;
        };
        Arc::ptr_eq(&current, producer)
            && self.analysis_generation == analyzer.project().analysis_generation()
    }
}

#[doc(hidden)]
#[derive(Clone)]
pub struct CalleeTokenBinding {
    outcome: CallTargetLookupOutcome,
    request: super::get_definition::DefinitionLookupRequest,
    file: ProjectFile,
    callee_range: Range,
    /// The live indexed-source identity the first-pass lookup read when this
    /// carrier was produced. Consumption resolves the current identity through
    /// the same path and accepts only when it equals this one.
    source_oid: git2::Oid,
    receipt: crate::analyzer::i_analyzer::QueryReadReceipt,
    /// The pass-1 build was seeded from retained `ScalarDefinitionMemo` state,
    /// whose own reads are not part of `receipt`. Those reads were published
    /// when their fills ran, so a consumer in that capture chain is covered; a
    /// consumer in a different capture must take the cold lookup (#16417).
    reused_retained_memo_state: bool,
    /// Capture the receipt was published into (stamped by source projection
    /// after the dispatch fill closed and forwarded).
    published_in: Option<brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity>,
    /// Request and analyzer snapshot that produced this answer. A carrier that
    /// survived a copy must not answer outside them.
    authority: CalleeBindingAuthority,
}

impl std::fmt::Debug for CalleeTokenBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CalleeTokenBinding")
            .field("file", &self.file)
            .field("callee_range", &self.callee_range)
            .field("request", &self.request)
            .field(
                "reused_retained_memo_state",
                &self.reused_retained_memo_state,
            )
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// One-shot hook run immediately after a cross-capture carrier reads the
    /// live source, before any decision to accept it. Tests use it to cancel in
    /// that window and to observe whether a receipt was replayed too early.
    static AFTER_CALLEE_BINDING_SOURCE_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_after_callee_binding_source_read_hook_for_test<T>(
    hook: impl FnOnce() + 'static,
    run: impl FnOnce() -> T,
) -> T {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            AFTER_CALLEE_BINDING_SOURCE_READ.with(|slot| {
                slot.borrow_mut().take();
            });
        }
    }
    AFTER_CALLEE_BINDING_SOURCE_READ.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
    let _restore = Restore;
    run()
}

#[cfg(any(test, feature = "test-support"))]
fn run_after_callee_binding_source_read_hook_for_test() {
    AFTER_CALLEE_BINDING_SOURCE_READ.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(not(any(test, feature = "test-support")))]
fn run_after_callee_binding_source_read_hook_for_test() {}

impl CalleeTokenBinding {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        analyzer: &dyn IAnalyzer,
        outcome: CallTargetLookupOutcome,
        request: super::get_definition::DefinitionLookupRequest,
        file: ProjectFile,
        callee_range: Range,
        source_oid: git2::Oid,
        receipt: crate::analyzer::i_analyzer::QueryReadReceipt,
        reused_retained_memo_state: bool,
    ) -> Self {
        Self {
            outcome,
            request,
            file,
            callee_range,
            source_oid,
            receipt,
            reused_retained_memo_state,
            published_in: None,
            authority: CalleeBindingAuthority::capture(analyzer),
        }
    }

    /// Record the capture the producing dispatch published the receipt into.
    /// Source projection runs after that dispatch's fill closed and forwarded,
    /// so the then-current capture is the one that already has the reads.
    #[doc(hidden)]
    pub fn mark_published(&mut self, analyzer: &dyn IAnalyzer) {
        self.published_in =
            crate::analyzer::workspace_authority::memo_attribution(analyzer).capture_identity();
    }

    /// Whether the pass-1 build could use retained scalar-memo state.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub const fn reused_retained_memo_state_for_test(&self) -> bool {
        self.reused_retained_memo_state
    }

    /// The exact callee token this carrier answers, for conformance tests.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub const fn callee_range_for_test(&self) -> Range {
        self.callee_range
    }

    /// The source identity the carrier will compare, for conformance tests.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub const fn source_oid_for_test(&self) -> git2::Oid {
        self.source_oid
    }

    /// The marginal lookup receipt this carrier owns, for conformance tests
    /// that compare it with the cold second-pass receipt.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn receipt_for_test(&self) -> crate::analyzer::i_analyzer::QueryReadReceipt {
        self.receipt.clone()
    }

    /// Consume this carrier for the exact source call awaiting a static proof.
    ///
    /// `Some(outcome)` means the caller may use the dispatch's own answer.
    /// `None` means the carrier cannot stand in for the lookup: the caller
    /// replays nothing extra and takes the existing cold lookup, which
    /// reproduces the full receipt.
    #[doc(hidden)]
    pub fn consume_for_static_proof(
        self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_range: Range,
        single_source_observation: bool,
        is_rust_macro_invocation: bool,
    ) -> Option<CallTargetLookupOutcome> {
        if is_rust_macro_invocation
            || !single_source_observation
            || self.file != *file
            || self.callee_range.start_byte != callee_range.start_byte
            || self.callee_range.end_byte != callee_range.end_byte
            || self.request != request_for_callee_range(file, callee_range)
            || self.outcome.outcome.status == DefinitionLookupStatus::Cancelled
        {
            return None;
        }
        if !self.authority.permits(analyzer) {
            // A copy retained by a cache can outlive the request and snapshot
            // that produced it. Its callee answer is stale even when the
            // calling file's bytes are unchanged; the cold lookup must read
            // the current workspace.
            return None;
        }
        let current_capture =
            crate::analyzer::workspace_authority::memo_attribution(analyzer).capture_identity();
        let cross_capture = current_capture != self.published_in;
        if cross_capture {
            // The receipt was not published into this capture. A marginal
            // receipt may only stand in when its build did not lean on
            // retained memo state; otherwise fall back to the cold lookup.
            if self.reused_retained_memo_state {
                return None;
            }
        }
        // Resolve the live source identity once, through the same path the
        // cold lookup's `indexed_source` read uses. That call records exactly
        // the read it returns, so the answer and the recorded read cannot
        // disagree. A carrier whose recorded identity no longer matches takes
        // the cold lookup without recording the source read; a rejected
        // carrier must not leak its receipt into the consumer's capture.
        #[cfg(any(test, feature = "test-support"))]
        note_callee_binding_source_check_for_test();
        let source_identity = analyzer.record_indexed_source_read(file, self.source_oid);
        run_after_callee_binding_source_read_hook_for_test();
        source_identity?;
        if cross_capture {
            self.receipt.replay(analyzer);
        }
        Some(self.outcome)
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// Carrier source checks on this thread, so a warm cache hit can prove it
    /// never consulted the carrier's source identity.
    static CALLEE_BINDING_SOURCE_CHECKS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
fn note_callee_binding_source_check_for_test() {
    CALLEE_BINDING_SOURCE_CHECKS.with(|count| count.set(count.get() + 1));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn callee_binding_source_checks_for_test() -> usize {
    CALLEE_BINDING_SOURCE_CHECKS.with(std::cell::Cell::get)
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
    /// One language hook's owned, session-scoped admission or cache. Unlike
    /// `tree`, this slot is not keyed by a file's syntax; the hook that fills
    /// it owns the meaning. It must be ordinary owned `Send + Sync` data:
    /// the dispatch session can move between threads.
    session_value: Option<SessionDispatchValue>,
}

struct NamedDispatchMemo {
    value: Arc<dyn std::any::Any + Send + Sync>,
    charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}

struct SessionDispatchValue {
    value: Arc<dyn std::any::Any + Send + Sync>,
    charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}

impl SpecialDispatchMemos {
    /// The language hook's owned session value, when it installed one.
    #[doc(hidden)]
    pub fn session_value<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.session_value
            .as_ref()
            .and_then(|entry| Arc::clone(&entry.value).downcast::<T>().ok())
    }

    /// Install the language hook's owned session value, replacing an earlier
    /// one. The value must not borrow the analyzer. It is charged through the
    /// same retention budget as named memos; an uncharged value is left for
    /// the caller to use request-only and is not retained. Returns whether the
    /// value was charged and retained.
    #[doc(hidden)]
    pub fn set_session_value<T: Send + Sync + 'static>(
        &mut self,
        value: Arc<T>,
        payload_bytes: usize,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> bool {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::retention_budget::AllocationCharge;
        let bytes = payload_bytes
            .saturating_add(allocation_size(
                std::mem::size_of::<T>() + 2 * std::mem::size_of::<usize>(),
            ))
            .saturating_add(2 * std::mem::size_of::<usize>());
        let charge = AllocationCharge::acquire(budget, bytes);
        let retained = charge.is_charged();
        // A refused replacement drops the earlier value (and its charge): the
        // caller recomputes rather than keep a stale admission.
        self.session_value = retained.then_some(SessionDispatchValue { value, charge });
        retained
    }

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

    fn session_retained_bytes(&self) -> usize {
        self.session_value
            .as_ref()
            .map_or(0, |entry| entry.charge.bytes() as usize)
    }

    fn discard_optional(&mut self) {
        self.named = HashMap::default();
        // Dropping the value drops its charge with it; the next qualified site
        // recomputes the admission, so an eviction never reuses admitted inputs.
        self.session_value = None;
    }
}

/// The exact caller source bytes a dispatch session parsed, bound to the
/// prepared tree's raw source identity and the file.
///
/// The session carries its immutable `Arc<str>` here instead of rehashing the
/// whole file per site. The proof accepts it only when the dispatched `&str` is
/// the same live backing allocation, the file matches, and the prepared tree's
/// source oid still equals the selected mount oid.
#[doc(hidden)]
#[derive(Clone)]
pub struct CallDispatchSourceWitness {
    source: Arc<str>,
    file: ProjectFile,
    source_oid: git2::Oid,
}

impl CallDispatchSourceWitness {
    #[doc(hidden)]
    pub fn new(source: Arc<str>, file: ProjectFile, source_oid: git2::Oid) -> Self {
        Self {
            source,
            file,
            source_oid,
        }
    }

    #[doc(hidden)]
    pub fn source(&self) -> &Arc<str> {
        &self.source
    }

    #[doc(hidden)]
    pub fn file(&self) -> &ProjectFile {
        &self.file
    }

    #[doc(hidden)]
    pub fn source_oid(&self) -> git2::Oid {
        self.source_oid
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
    /// The session's immutable exact source and prepared identity, when the
    /// caller has one. A bare `&str` caller leaves this `None`.
    #[doc(hidden)]
    pub source_witness: Option<&'a CallDispatchSourceWitness>,
    #[doc(hidden)]
    pub tree: &'a tree_sitter::Tree,
    pub macro_inventory: Option<&'a brokk_bifrost_rust::macro_matcher::MacroDefinitionInventory>,
    pub macro_source: Option<&'a super::prepared_macro_source::PreparedMacroSource>,
    pub macro_proof_request: Option<&'a dyn super::call_conversion::ConversionProofRequest>,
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
#[derive(Default)]
struct RequestDispatchSyntax {
    regions: crate::analyzer::request_private_regions::RequestPrivateRegions<
        ParsedDispatchSyntaxKey,
        ParsedDispatchSyntax,
    >,
    // How many files were parsed under the memo; no answer depends on it.
    parses: std::sync::atomic::AtomicUsize,
}

impl brokk_bifrost_core::analyzer::outer_request::RequestResource for RequestDispatchSyntax {
    fn close(&self) {
        self.regions.close();
    }
}

impl Drop for RequestDispatchSyntax {
    fn drop(&mut self) {
        self.regions.close();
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

    fn region(
        &self,
        analyzer: &dyn IAnalyzer,
    ) -> Option<
        brokk_bifrost_core::retention_budget::BudgetRegion<
            ParsedDispatchSyntaxKey,
            ParsedDispatchSyntax,
        >,
    > {
        self.regions.region(analyzer, "request-dispatch-syntax")
    }
    fn insert(
        &self,
        region: &brokk_bifrost_core::retention_budget::BudgetRegion<
            ParsedDispatchSyntaxKey,
            ParsedDispatchSyntax,
        >,
        key: ParsedDispatchSyntaxKey,
        parsed: ParsedDispatchSyntax,
    ) -> brokk_bifrost_core::retention_budget::BudgetedValue<ParsedDispatchSyntax> {
        self.regions.insert(region, key, parsed)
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
    js_ts_imports: Option<Box<brokk_bifrost_js_ts::syntax::JsTsImportBinder>>,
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
            + self.js_ts_imports.as_deref().map_or(
                0,
                brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes,
            )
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
        js_ts_imports: Option<Box<brokk_bifrost_js_ts::syntax::JsTsImportBinder>>,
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
        #[cfg(any(test, feature = "test-support"))]
        super::get_definition::test_support::record_dispatch_parse();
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
            let js_ts_imports = matches!(language, Language::JavaScript | Language::TypeScript)
                .then(|| {
                    Box::new(brokk_bifrost_js_ts::syntax::compute_import_binder(
                        source, &primary,
                    ))
                });
            Ok(Some(Self::Session {
                primary,
                forest,
                js_ts_imports,
            }))
        };
        let Some((memo, region, key)) = memo else {
            return parse();
        };
        let (parsed, receipt) = crate::analyzer::common::capture_query_cache_build(analyzer, parse);
        let publish = receipt.request_memo_admissible()
            && receipt.unattributed_reads() == 0
            && !cancellation.is_some_and(CancellationToken::is_cancelled);
        Ok(match parsed? {
            Some(Self::Session {
                primary,
                forest,
                js_ts_imports,
            }) if publish => Some(Self::Request(memo.insert(
                &region,
                key,
                ParsedDispatchSyntax {
                    primary,
                    forest,
                    source_bytes: source.len(),
                    js_ts_imports,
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

    fn js_ts_imports(&self) -> Option<&brokk_bifrost_js_ts::syntax::JsTsImportBinder> {
        match self {
            Self::Session { js_ts_imports, .. } => js_ts_imports.as_deref(),
            Self::Request(parsed) => parsed.js_ts_imports.as_deref(),
            Self::Macro { .. } => None,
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

    fn macro_source(&self) -> Option<&super::prepared_macro_source::PreparedMacroSource> {
        match self {
            Self::Macro { source, .. } => Some(&**source),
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
        budget_exhausted: matches!(
            stop,
            EmbeddedSyntaxStop::Exceeded | EmbeddedSyntaxStop::Memory(_)
        ),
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

/// Request-local state allocated only when a caller requests a carrier.
#[derive(Default)]
pub(crate) struct CalleeBindingCapture {
    pub(crate) source_oid: Option<git2::Oid>,
    pub(crate) binding: Option<Box<CalleeTokenBinding>>,
}

enum RetainedCalleeReads {
    External,
    Own(Arc<crate::analyzer::i_analyzer::QueryReadReceipt>),
    Warm { lineage: u64 },
}

struct RetainedCalleeOutcome {
    outcome: CallTargetLookupOutcome,
    reads: RetainedCalleeReads,
}

#[derive(Default)]
struct CalleeOutcomeCache {
    outcomes: HashMap<(usize, usize), RetainedCalleeOutcome>,
    prefetched: HashSet<(usize, usize)>,
    expansions: HashMap<(usize, usize), CompletedExpansion>,
    snapshot_version: Option<(u64, u64)>,
    outer_request: Option<u64>,
    outcome_heap_bytes: usize,
    expansion_heap_bytes: usize,
    own_receipt_bytes: usize,
}

struct CppDispatchBatch {
    lookups: HashMap<(usize, usize), CallDispatchLookup>,
    receipt: crate::analyzer::i_analyzer::QueryReadReceipt,
}

enum CppAutomaticPrefetch {
    NotTried,
    Ready {
        spans: Vec<(usize, usize)>,
        preparation: Box<crate::analyzer::i_analyzer::QueryReadReceipt>,
        batches: HashMap<usize, CppDispatchBatch>,
        retained_bytes: usize,
    },
    Unavailable,
}

#[doc(hidden)]
pub const MAX_CPP_AUTOMATIC_PREFETCH_SITES: usize = 8192;

/// Request-scoped record of C++ batches discarded by a retention owner.
#[derive(Clone, Default)]
#[doc(hidden)]
pub struct CppDispatchBatchLoss(Arc<std::sync::Mutex<HashSet<ProjectFile>>>);

impl CppDispatchBatchLoss {
    #[doc(hidden)]
    pub fn contains(&self, file: &ProjectFile) -> bool {
        self.0.lock().expect("C++ batch loss lock").contains(file)
    }
    fn record(&self, file: &ProjectFile) {
        self.0
            .lock()
            .expect("C++ batch loss lock")
            .insert(file.clone());
    }
}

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
    cpp_automatic: CppAutomaticPrefetch,
    cpp_batch_loss: Option<CppDispatchBatchLoss>,
    #[cfg(any(test, feature = "test-support"))]
    cpp_limit_rebuilds: usize,
    binding_cpp_active: bool,
    // Binding dispatch uses source-ordered, content-defined chunks. Each
    // populated chunk has its own receipt; no other chunk inherits its reads.
    binding_cpp_calls: Vec<(usize, usize)>,
    binding_cpp_receipts: Vec<Option<Arc<super::common::RequestReadState>>>,
    /// Whole-call spans the caller announced it will dispatch through this
    /// session. The next call that reaches the definition resolver resolves
    /// their callee ranges in its own batch (see [`Self::expect_calls`]).
    expected_calls: Vec<Range>,
    /// Own, announced and prefetched outcomes for this session, discarded
    /// with optional retention, when the analysis generation changes, or when
    /// the enclosing outer request changes.
    callee_outcomes: CalleeOutcomeCache,
    /// Whole-file facts a language's special dispatch derives for one call and
    /// reuses for the rest of this session. Owned by the file session rather
    /// than the analyzer, so it cannot grow with the workspace or cross
    /// queries, like `callee_outcomes` above.
    special_dispatch_memos: SpecialDispatchMemos,
}

pub const MAX_CPP_DISPATCH_PREFETCH_SITES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CallRelationLimits {
    pub receiver_budget:
        brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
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
        receiver_budget: Default::default(),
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

pub fn scan_limit_label(limit: CallRelationScanLimit) -> &'static str {
    match limit {
        CallRelationScanLimit::Files => "files",
        CallRelationScanLimit::SourceBytes => "source_bytes",
    }
}

pub fn selection_reason_label(reason: &CallRelationSelectionReason) -> &'static str {
    use CallRelationSelectionReason as Reason;
    match reason {
        Reason::NestedRustOperation => "nested_rust_operation",
        Reason::CatalogInputUnavailable => "catalog_input_unavailable",
        Reason::NativeDemandUnavailable { .. } => "native_demand_unavailable",
        Reason::JvmContextUnavailable { .. } => "jvm_context_unavailable",
        Reason::GoContextUnavailable { .. } => "go_context_unavailable",
        Reason::MissingWorkspaceSnapshot { .. } => "missing_workspace_snapshot",
        Reason::MissingProducerEpoch { .. } => "missing_producer_epoch",
        Reason::MissingBlob { .. } => "missing_blob",
        Reason::BlobGenerationMismatch { .. } => "blob_generation_mismatch",
        Reason::IncompleteParsedBlob { .. } => "incomplete_parsed_blob",
        Reason::MissingInterior { .. } => "missing_interior",
        Reason::IncompleteInterior { .. } => "incomplete_interior",
        Reason::InteriorOwnershipMismatch { .. } => "interior_ownership_mismatch",
        Reason::MissingTransientReplacement { .. } => "missing_transient_replacement",
        Reason::MissingTransientOverlayInput { .. } => "missing_transient_overlay_input",
        Reason::MissingDefinitionUnit { reason, .. } => match reason {
            CallRelationMissingDefinition::Unprojected { .. } => "missing_definition_unprojected",
            CallRelationMissingDefinition::Uncertified => "missing_definition_uncertified",
            CallRelationMissingDefinition::Universe => "missing_definition_universe",
            CallRelationMissingDefinition::Unplaced => "missing_definition_unplaced",
        },
        Reason::NativeContextPublication { .. } => "native_context_publication",
        Reason::WorkspaceRevision { .. } => "workspace_revision",
        Reason::AnalysisGeneration { .. } => "analysis_generation",
        Reason::ProducerEpoch { .. } => "producer_epoch",
        Reason::MountInventoryChanged => "mount_inventory_changed",
        Reason::TransientAnalysisGeneration => "transient_analysis_generation",
        Reason::TransientOverlayChanged { .. } => "transient_overlay_changed",
    }
}

pub fn completion_kind_label(kind: CallRelationCompletionReasonKind) -> &'static str {
    match kind {
        CallRelationCompletionReasonKind::ProviderPublicationChanged => {
            "jvm_provider_publication_changed"
        }
        CallRelationCompletionReasonKind::Cancelled => "cancelled",
        CallRelationCompletionReasonKind::CyclicExpansion => "cyclic_expansion",
        CallRelationCompletionReasonKind::CyclicPrefixDependency => "cyclic_prefix_dependency",
        CallRelationCompletionReasonKind::InconsistentPrecedence => "inconsistent_precedence",
        CallRelationCompletionReasonKind::OpenBoundary => "open_boundary",
        CallRelationCompletionReasonKind::UnsupportedSemantic => "unsupported_semantic",
        CallRelationCompletionReasonKind::RustUnownedReverseCaller => "rust_unowned_reverse_caller",
        CallRelationCompletionReasonKind::ReceiverBudgetExhausted => "receiver_budget_exhausted",
        CallRelationCompletionReasonKind::TimeBudgetExceeded => "time_budget_exceeded",
        CallRelationCompletionReasonKind::UnmountedFile => "unmounted_file",
        CallRelationCompletionReasonKind::ReceiverSubclassObligation => {
            "receiver_subclass_obligation"
        }
        CallRelationCompletionReasonKind::Unclassified => "unclassified",
        CallRelationCompletionReasonKind::OverlayFrontierUnknown => "overlay_frontier_unknown",
        CallRelationCompletionReasonKind::InactiveCfgTarget => "inactive_cfg_target",
    }
}

pub fn receiver_gap_label(gap: CallRelationReceiverGap) -> &'static str {
    match gap {
        CallRelationReceiverGap::MissingOrigin => "missing_origin",
        CallRelationReceiverGap::UnresolvedReceiver => "unresolved_receiver",
        CallRelationReceiverGap::AmbiguousReceiver => "ambiguous_receiver",
    }
}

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
    SourceAdmissionRefused,
}

/// Presentation coordinates are deliberately excluded from answer identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRelationDiagnosticLocation {
    pub file: ProjectFile,
    pub range: Option<Range>,
    pub start_column: Option<usize>,
    pub end_column: Option<usize>,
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
    RustUnownedReverseCaller,
    ProviderPublicationChanged,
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
                    ResolutionIncompleteReason::ProviderPublicationChanged(id) => {
                        (Kind::ProviderPublicationChanged, Some(id), None)
                    }
                    ResolutionIncompleteReason::CyclicPrefixDependency(id) => {
                        (Kind::CyclicPrefixDependency, Some(id), None)
                    }
                    ResolutionIncompleteReason::InconsistentPrecedence(id) => {
                        (Kind::InconsistentPrecedence, Some(id), None)
                    }
                    ResolutionIncompleteReason::OpenBoundary {
                        semantic, status, ..
                    } => (Kind::OpenBoundary, Some(semantic), Some(status)),
                    ResolutionIncompleteReason::StoredGap { semantic: id, .. }
                    | ResolutionIncompleteReason::UnsupportedSemantic(id) => {
                        (Kind::UnsupportedSemantic, Some(id), None)
                    }
                    ResolutionIncompleteReason::RustUnownedReverseCaller(id) => {
                        (Kind::RustUnownedReverseCaller, Some(id), None)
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
    RustUnownedReverseCaller,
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
            Reason::RustUnownedReverseCaller => Self::RustUnownedReverseCaller,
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
    SourceAdmissionRefused {
        path: String,
        class: crate::analyzer::selected_source_gaps::RefusedSourceClass,
        owner: Option<crate::analyzer::Language>,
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
struct ReadCausesDisplay<'a>(&'a [CallRelationRead]);
impl std::fmt::Display for ReadCausesDisplay<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use brokk_bifrost_core::analyzer::query_read_incomplete::ReadCauseDisplay;
        f.debug_list()
            .entries(self.0.iter().map(|read| ReadCauseDisplay(read.as_ref())))
            .finish()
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
            start_column: None,
            end_column: None,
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

struct Operand<'a, T: ?Sized>(&'a T);

impl std::fmt::Display for Operand<'_, Range> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let r = self.0;
        write!(
            f,
            "bytes {}..{}, lines {}..{}",
            r.start_byte, r.end_byte, r.start_line, r.end_line
        )
    }
}
impl std::fmt::Display for Operand<'_, CallRelationCanonicalTarget> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            CallRelationCanonicalTarget::Declaration {
                name,
                signature,
                path,
            } => {
                write!(f, "declaration(name={name:?}, signature=")?;
                match signature {
                    Some(s) => write!(f, "{s:?}")?,
                    None => f.write_str("none")?,
                }
                write!(f, ", path={path:?})")
            }
            CallRelationCanonicalTarget::Named { name } => write!(f, "named({name:?})"),
            CallRelationCanonicalTarget::Unavailable => f.write_str("unavailable"),
        }
    }
}
impl std::fmt::Display for Operand<'_, CallRelationCompletionReason> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = self.0;
        write!(f, "{}(target=", completion_kind_label(reason.kind))?;
        match &reason.target {
            Some(target) => write!(f, "{}", Operand(target))?,
            None => f.write_str("none")?,
        }
        f.write_str(", boundary=")?;
        match reason.boundary {
            Some(boundary) => f.write_str(boundary.label())?,
            None => f.write_str("none")?,
        }
        f.write_str(")")
    }
}
impl std::fmt::Display for Operand<'_, CallRelationCompletion> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            CallRelationCompletion::Complete => f.write_str("complete"),
            CallRelationCompletion::Incomplete(reasons) => {
                write!(f, "incomplete({})", OperandList(reasons))
            }
        }
    }
}

fn completion_reasons(completion: &CallRelationCompletion) -> &[CallRelationCompletionReason] {
    match completion {
        CallRelationCompletion::Complete => &[],
        CallRelationCompletion::Incomplete(reasons) => reasons,
    }
}
fn completion_summary(completion: &CallRelationCompletion) -> String {
    match completion {
        CallRelationCompletion::Complete => "completion=complete".to_owned(),
        CallRelationCompletion::Incomplete(reasons) => {
            let kinds = reasons
                .iter()
                .map(|reason| completion_kind_label(reason.kind))
                .collect::<std::collections::BTreeSet<_>>();
            format!(
                "completion_kinds=[{}]",
                kinds.into_iter().collect::<Vec<_>>().join(", ")
            )
        }
    }
}
fn completion_state(completion: &CallRelationCompletion) -> &'static str {
    match completion {
        CallRelationCompletion::Complete => "complete",
        CallRelationCompletion::Incomplete(_) => "incomplete",
    }
}
impl std::fmt::Display for Operand<'_, CallRelationReceiverDisposition> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let channels = match self.0.channels {
            CallRelationReceiverChannels::None => "none",
            CallRelationReceiverChannels::SelfReceiver => "self_receiver",
            CallRelationReceiverChannels::External => "external",
            CallRelationReceiverChannels::SelfAndExternal => "self_and_external",
        };
        write!(
            f,
            "receiver(target={}, channels={channels}, gap={})",
            Operand(&self.0.target),
            self.0.gap.map(receiver_gap_label).unwrap_or("none")
        )
    }
}
impl std::fmt::Display for Operand<'_, CallRelationUsageFailure> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "usage(name={:?}, strategy={:?}, reason={:?})",
            self.0.fq_name, self.0.strategy, self.0.reason_kind
        )
    }
}
impl<T: ?Sized> std::fmt::Debug for Operand<'_, T>
where
    for<'a> Operand<'a, T>: std::fmt::Display,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}
impl std::fmt::Display
    for Operand<'_, brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let w = self.0;
        write!(
            f,
            "work(setup_nodes={}, summary_expansions={}, resolution_rounds={}, scope_nodes={}, hierarchy_order_steps={})",
            w.setup_nodes,
            w.summary_expansions,
            w.resolution_rounds,
            w.scope_nodes,
            w.hierarchy_order_steps
        )
    }
}
impl std::fmt::Display for Operand<'_, CallRelationLimits> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let l = self.0;
        let b = &l.receiver_budget;
        write!(
            f,
            "limits(max_files={}, max_source_bytes={}, max_candidates={}, receiver_budget=budget(context_depth={}, max_targets={}, max_summary_expansions={}, max_resolution_rounds={}, max_hierarchy_order_work={}, max_hierarchy_order_steps={}))",
            l.max_files,
            l.max_source_bytes,
            l.max_candidates,
            b.context_depth,
            b.max_targets,
            b.max_summary_expansions,
            b.max_resolution_rounds,
            b.max_hierarchy_order_work,
            b.max_hierarchy_order_steps
        )
    }
}
impl std::fmt::Display for Operand<'_, CallRelationSelectionReason> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use CallRelationSelectionReason as R;
        let label = selection_reason_label(self.0);
        match self.0 {
            R::NativeDemandUnavailable { language, path }
            | R::JvmContextUnavailable { language, path }
            | R::MissingBlob { language, path }
            | R::BlobGenerationMismatch { language, path }
            | R::IncompleteParsedBlob { language, path }
            | R::MissingInterior { language, path }
            | R::IncompleteInterior { language, path }
            | R::InteriorOwnershipMismatch { language, path }
            | R::MissingTransientReplacement { language, path }
            | R::MissingTransientOverlayInput { language, path }
            | R::TransientOverlayChanged { language, path } => {
                write!(f, "{label}(language={language:?}, path={path:?})")
            }
            R::GoContextUnavailable { path } => write!(f, "{label}(path={path:?})"),
            R::MissingWorkspaceSnapshot { language }
            | R::MissingProducerEpoch { language }
            | R::NativeContextPublication { language }
            | R::WorkspaceRevision { language }
            | R::AnalysisGeneration { language }
            | R::ProducerEpoch { language } => write!(f, "{label}(language={language:?})"),
            R::MissingDefinitionUnit {
                reason,
                language,
                path,
            } => {
                write!(f, "{label}(language={language:?}, path={path:?}, reason=")?;
                match reason {
                    CallRelationMissingDefinition::Unprojected { paths } => {
                        f.write_str("unprojected(paths=[")?;
                        for (index, path) in paths.iter().enumerate() {
                            if index > 0 {
                                f.write_str(", ")?;
                            }
                            write!(f, "{:?}", path.as_str())?;
                        }
                        f.write_str("])")?;
                    }
                    CallRelationMissingDefinition::Uncertified => f.write_str("uncertified")?,
                    CallRelationMissingDefinition::Universe => f.write_str("universe")?,
                    CallRelationMissingDefinition::Unplaced => f.write_str("unplaced")?,
                }
                f.write_str(")")
            }
            R::NestedRustOperation
            | R::CatalogInputUnavailable
            | R::MountInventoryChanged
            | R::TransientAnalysisGeneration => f.write_str(label),
        }
    }
}
impl std::fmt::Display for Operand<'_, CallRelationInventoryReason> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use CallRelationInventoryReason as R;
        match self.0 {
            R::AxisUnsupported(axis) => write!(f, "axis_unsupported(axis={})", axis.label()),
            R::UsageAnalysisFailed { kind } => write!(f, "usage_analysis_failed(kind={kind:?})"),
            R::OccurrenceRowsIncomplete { uncovered_roles } => {
                f.write_str("occurrence_rows_incomplete(uncovered_roles=[")?;
                for (i, role) in uncovered_roles.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    f.write_str(role.label())?;
                }
                f.write_str("])")
            }
            R::InverseIndexOpenSite {
                reason_kind,
                file,
                line,
                macro_name,
            } => {
                write!(
                    f,
                    "inverse_index_open_site(reason_kind={reason_kind:?}, file={file:?}, line={line}, macro_name="
                )?;
                match macro_name {
                    Some(name) => write!(f, "{name:?}")?,
                    None => f.write_str("none")?,
                }
                f.write_str(")")
            }
            R::SelectedInverseUnavailable { kind } => {
                write!(f, "selected_inverse_unavailable(kind={kind:?})")
            }
            R::InactiveCfgTarget {
                file,
                line,
                cfg_predicate,
            } => {
                write!(f, "inactive_cfg_target(file={file:?}, line=")?;
                match line {
                    Some(line) => write!(f, "{line}")?,
                    None => f.write_str("none")?,
                }
                write!(f, ", predicate={cfg_predicate:?})")
            }
            other => f.write_str(match other {
                R::NoStructuralAdapter => "no_structural_adapter",
                R::UsageListingTruncated => "usage_listing_truncated",
                R::Cancelled => "cancelled",
                R::TimeBudgetExceeded => "time_budget_exceeded",
                R::ReceiverBudgetExhausted => "receiver_budget_exhausted",
                R::ReferenceEnumerationIncomplete => "reference_enumeration_incomplete",
                R::ForwardResolutionIncomplete => "forward_resolution_incomplete",
                R::ForwardAdmissionIncomplete => "forward_admission_incomplete",
                R::ForwardMetadataIncomplete => "forward_metadata_incomplete",
                R::InverseIndexReferenceEnumerationIncomplete => {
                    "inverse_index_reference_enumeration_incomplete"
                }
                R::InverseIndexResolutionIncomplete => "inverse_index_resolution_incomplete",
                R::RustUnownedReverseCaller => "rust_unowned_reverse_caller",
                R::InverseIndexQueryObligationsOutstanding => {
                    "inverse_index_query_obligations_outstanding"
                }
                R::InverseIndexAdmissionIncomplete => "inverse_index_admission_incomplete",
                R::InverseIndexMetadataIncomplete => "inverse_index_metadata_incomplete",
                R::InverseIndexTargetUncovered => "inverse_index_target_uncovered",
                R::AxisUnsupported(_)
                | R::UsageAnalysisFailed { .. }
                | R::OccurrenceRowsIncomplete { .. }
                | R::InverseIndexOpenSite { .. }
                | R::SelectedInverseUnavailable { .. }
                | R::InactiveCfgTarget { .. } => unreachable!(),
            }),
        }
    }
}
impl std::fmt::Display for Operand<'_, crate::analyzer::selected_source_gaps::RefusedSourceClass> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::analyzer::selected_source_gaps::RefusedSourceClass as R;
        use brokk_bifrost_core::analyzer::query_batch::SourceAdmissionRefusalCode as C;
        match self.0 {
            R::Content(code) => write!(
                f,
                "content(code={})",
                match code {
                    C::Binary => "binary",
                    C::ProofRejected => "proof_rejected",
                    C::StructuralLine => "structural_line",
                    C::Budget => "budget",
                }
            ),
            R::PathEvidenceDenial => f.write_str("path_evidence_denial"),
            R::ListingOmission => f.write_str("listing_omission"),
            R::UnpublishedSource => f.write_str("unpublished_source"),
        }
    }
}
struct OptionalOperand<'a, T>(&'a Option<T>);
impl<T> std::fmt::Display for OptionalOperand<'_, T>
where
    for<'a> Operand<'a, T>: std::fmt::Display,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(value) => write!(f, "{}", Operand(value)),
            None => f.write_str("none"),
        }
    }
}
struct OptionalNumber<'a, T>(&'a Option<T>);
impl<T: std::fmt::Display> std::fmt::Display for OptionalNumber<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(value) => write!(f, "{value}"),
            None => f.write_str("none"),
        }
    }
}
struct RelativePath<'a>(&'a ProjectFile);
impl std::fmt::Display for RelativePath<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct Slashes<'a, 'b>(&'a mut std::fmt::Formatter<'b>);
        impl std::fmt::Write for Slashes<'_, '_> {
            fn write_str(&mut self, s: &str) -> std::fmt::Result {
                for c in s.chars() {
                    self.0.write_char(if c == '\\' { '/' } else { c })?;
                }
                Ok(())
            }
        }
        use std::fmt::Write as _;
        write!(Slashes(f), "{}", self.0.rel_path().display())
    }
}
impl std::fmt::Display for Operand<'_, CallRelationDiagnosticLocation> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use brokk_bifrost_core::analyzer::query_read_incomplete::DebugText;
        write!(
            f,
            "site(path={}, range={})",
            DebugText(RelativePath(&self.0.file)),
            Operand(&self.0.range.expect("call range"))
        )
    }
}
struct CfgLocation<'a>(&'a str, Option<u32>);
impl std::fmt::Display for CfgLocation<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "file={:?}, line=", self.0)?;
        match self.1 {
            Some(line) => write!(f, "{line}"),
            None => f.write_str("none"),
        }
    }
}
struct OptionalString<'a>(&'a Option<String>);
impl std::fmt::Display for OptionalString<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(s) => write!(f, "{s:?}"),
            None => f.write_str("none"),
        }
    }
}
struct OperandList<'a, T>(&'a [T]);
impl<T> std::fmt::Display for OperandList<'_, T>
where
    for<'a> Operand<'a, T>: std::fmt::Display,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[")?;
        for (i, item) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{}", Operand(item))?;
        }
        f.write_str("]")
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
            start_column: None,
            end_column: None,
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

    pub fn message(&self) -> brokk_bifrost_core::bounded_output::BoundedProse {
        let message = self.fact_message();
        if self.incomplete_reads.is_empty() {
            message
        } else {
            let kinds = self
                .incomplete_reads
                .iter()
                .map(|read| read.label())
                .collect::<std::collections::BTreeSet<_>>();
            brokk_bifrost_core::bounded_output::bounded_diagnostic_items_with_summary(
                format_args!(
                    "{message}; read causes: {}",
                    ReadCausesDisplay(&self.incomplete_reads)
                ),
                &format!("read_cause_kinds={kinds:?}"),
                format_args!("read causes: {message}"),
                self.incomplete_reads.iter().map(|read| {
                    brokk_bifrost_core::analyzer::query_read_incomplete::ReadCauseDisplay(
                        read.as_ref(),
                    )
                }),
            )
        }
    }

    fn fact_message(&self) -> brokk_bifrost_core::bounded_output::BoundedProse {
        use CallRelationDiagnosticPayload::*;
        let loc = || {
            self.location
                .first()
                .expect("diagnostic presentation location")
        };
        let range = || loc().range.expect("diagnostic presentation range");
        match &self.facts.payload {
            SourceAdmissionRefused { path, class, owner } => match owner {
                Some(owner) if path.is_empty() => brokk_bifrost_core::bounded_prose!(
                    "source admission refused for {owner:?}: {}",
                    Operand(class)
                ),
                Some(owner) => brokk_bifrost_core::bounded_prose!(
                    "source admission refused {path} ({owner:?}): {}",
                    Operand(class)
                ),
                None => brokk_bifrost_core::bounded_prose!(
                    "source admission refused {path}: {}",
                    Operand(class)
                ),
            },
            IncomingScanGrantRefused {
                target,
                path,
                limit,
            } => brokk_bifrost_core::bounded_prose!(
                "incoming call scan grant refused {} for {target} in {path}",
                scan_limit_label(*limit)
            ),
            BudgetFileOmitted => {
                brokk_bifrost_core::bounded_prose!("call relation budget omitted {}", loc().file)
            }
            BudgetOmitted { subject } => {
                brokk_bifrost_core::bounded_prose!("call relation budget omitted {subject}")
            }
            SourceBudgetRefused { target } => brokk_bifrost_core::bounded_prose!(
                "call relation source-byte budget refused {} for {target}",
                loc().file.rel_path().display()
            ),
            SourceBudgetTruncated { target } => {
                brokk_bifrost_core::bounded_prose!(
                    "call relation source-byte budget truncated candidate files for {target}"
                )
            }
            FileBudgetTruncated { target } => {
                brokk_bifrost_core::bounded_prose!(
                    "call relation file budget truncated candidate files for {target}"
                )
            }
            RetainedCandidates { target, limit } => {
                brokk_bifrost_core::bounded_prose!(
                    "call relation retained the first {limit} call candidates for {target}"
                )
            }
            NavigationTruncated { target } => {
                brokk_bifrost_core::bounded_prose!(
                    "call relation target navigation was truncated for {target}"
                )
            }
            ParseFailed => brokk_bifrost_core::bounded_prose!("failed to parse {}", loc().file),
            IndexedSourceUnavailable => brokk_bifrost_core::bounded_prose!(
                "indexed source is unavailable for {}",
                loc().file
            ),
            DeclarationRangeUnavailable { target } => {
                brokk_bifrost_core::bounded_prose!("declaration range is unavailable for {target}")
            }
            OutgoingAmbiguous { target, count } => brokk_bifrost_core::bounded_prose!(
                "call targets for {target} were ambiguous at {count} candidate site{}; all candidates are unproven",
                if *count == 1 { "" } else { "s" }
            ),
            OutgoingOmitted { target, count } => brokk_bifrost_core::bounded_prose!(
                "omitted {count} unresolved call candidate{} for {target}",
                if *count == 1 { "" } else { "s" }
            ),
            IncomingOmitted { target, count } => {
                if self.location.is_empty() {
                    return brokk_bifrost_core::bounded_prose!(
                        "omitted {count} incoming call candidate{} for {target} because exact caller or call syntax was unavailable",
                        if *count == 1 { "" } else { "s" }
                    );
                }
                let sites = OperandList(&self.location);
                brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!(
                        "omitted {count} incoming call candidate{} for {target} because exact caller or call syntax was unavailable at {sites}",
                        if *count == 1 { "" } else { "s" }
                    ),
                    format_args!(
                        "omitted {count} incoming call candidate{} for {target} because exact caller or call syntax was unavailable",
                        if *count == 1 { "" } else { "s" }
                    ),
                    self.location.iter().map(Operand),
                )
            }
            UnprovenOmitted { target, count } => {
                brokk_bifrost_core::bounded_prose!(
                    "omitted {count} unproven call candidates for {target}"
                )
            }
            TooManyCandidates {
                target,
                total,
                limit,
            } => brokk_bifrost_core::bounded_prose!(
                "found {total} call candidates for {target}, retaining the first {limit}"
            ),
            IncomingAmbiguous { target, signature } | IncomingUnproven { target, signature } => {
                let target_file = RelativePath(&loc().file);
                let sites = &self.location[1..];
                let signature = OptionalString(signature);
                let sites = OperandList(sites);
                if matches!(&self.facts.payload, IncomingAmbiguous { .. }) {
                    brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                        format_args!(
                            "incoming call target identity was ambiguous for {target} {signature} in {target_file} at {sites}; all candidates are unproven"
                        ),
                        format_args!(
                            "incoming call target identity was ambiguous for {target} {signature} in {target_file}; all candidates are unproven"
                        ),
                        self.location.iter().skip(1).map(Operand),
                    )
                } else {
                    brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                        format_args!(
                            "incoming call target identity was unproven for {target} {signature} in {target_file} at {sites}"
                        ),
                        format_args!(
                            "incoming call target identity was unproven for {target} {signature} in {target_file}"
                        ),
                        self.location.iter().skip(1).map(Operand),
                    )
                }
            }
            UsageIncomplete { diagnostics } => {
                brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!("Usage analysis is incomplete: {}", OperandList(diagnostics)),
                    format_args!("Usage analysis is incomplete"),
                    diagnostics.iter().map(Operand),
                )
            }
            Failure { reason } => match reason {
                CallRelationFailure::Unavailable => {
                    brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                        "selected call relation is unavailable",
                    )
                }
                CallRelationFailure::Stale => {
                    brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                        "selected call relation is stale",
                    )
                }
                CallRelationFailure::StoreError => {
                    brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                        "selected call relation failed",
                    )
                }
                CallRelationFailure::InputUnavailable => {
                    brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                        "call relation input is unavailable",
                    )
                }
                CallRelationFailure::Upstream { kind } => {
                    brokk_bifrost_core::bounded_prose!("call relation analysis failed: {kind}")
                }
            },
            RustInventory { completion } => {
                brokk_bifrost_core::bounded_output::bounded_diagnostic_items_with_summary(
                    format_args!("caller source reference inventory: {}", Operand(completion)),
                    &completion_summary(completion),
                    format_args!(
                        "caller source reference inventory: {}",
                        completion_state(completion)
                    ),
                    completion_reasons(completion).iter().map(Operand),
                )
            }
            RustShape { coverage } => {
                brokk_bifrost_core::bounded_prose!(
                    "call shape is {} at {}",
                    coverage.label(),
                    Operand(&range())
                )
            }
            GoShape { coverage } => {
                brokk_bifrost_core::bounded_prose!(
                    "Go call shape is {} at {}",
                    coverage.label(),
                    Operand(&range())
                )
            }
            RustStructuredReferenceUnavailable => {
                brokk_bifrost_core::bounded_prose!(
                    "call has no structured callee reference at {}",
                    Operand(&range())
                )
            }
            RustReferenceUnavailable => {
                brokk_bifrost_core::bounded_prose!(
                    "call has no native reference at {}",
                    Operand(&range())
                )
            }
            RustCanonicalOwnerUnavailable => {
                brokk_bifrost_core::bounded_prose!(
                    "call has no canonical owner at {}",
                    Operand(&range())
                )
            }
            RustTargetUnavailable => brokk_bifrost_core::bounded_prose!(
                "call at {} has no complete callable unit projection",
                Operand(&range())
            ),
            GoStructuredReferenceUnavailable => brokk_bifrost_core::bounded_prose!(
                "Go call has no structured callee reference at {}",
                Operand(&range())
            ),
            GoSelectedReferenceUnavailable => {
                brokk_bifrost_core::bounded_prose!(
                    "call has no selected native reference at {}",
                    OptionalOperand(&loc().range)
                )
            }
            GoCanonicalOwnerUnavailable => brokk_bifrost_core::bounded_prose!(
                "call has no canonical owner at {}..{}",
                range().start_byte,
                range().end_byte
            ),
            GoTargetUnavailable => brokk_bifrost_core::bounded_prose!(
                "call at {}..{} has one or more targets without a callable workspace unit",
                range().start_byte,
                range().end_byte
            ),
            GoNoWorkspaceTarget {
                site_kind,
                namespace,
                targets,
                completion,
            } => brokk_bifrost_core::bounded_output::bounded_diagnostic_items_with_summary(
                format_args!(
                    "call at {}..{} has no workspace target and no exact external proof; site kind {}, namespace {}, targets {}, completion {}",
                    range().start_byte,
                    range().end_byte,
                    site_kind.label(),
                    namespace.label(),
                    OperandList(targets),
                    Operand(completion)
                ),
                &completion_summary(completion),
                format_args!(
                    "call at {}..{} has no workspace target and no exact external proof; site kind {}, namespace {}, completion {}",
                    range().start_byte,
                    range().end_byte,
                    site_kind.label(),
                    namespace.label(),
                    completion_state(completion)
                ),
                targets.iter().map(Operand),
            ),
            NativeUnavailable { reason } => {
                brokk_bifrost_core::bounded_prose!("{}", Operand(reason))
            }
            NativeStale { reason } => brokk_bifrost_core::bounded_prose!("{}", Operand(reason)),
            RustAmbiguous { targets } => {
                brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!(
                        "native call at {} has ambiguous canonical targets: {}",
                        Operand(&range()),
                        OperandList(targets)
                    ),
                    format_args!(
                        "native call at {} has ambiguous canonical targets",
                        Operand(&range())
                    ),
                    targets.iter().map(Operand),
                )
            }
            RustSelectedAmbiguous { targets } => {
                brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!(
                        "selected Rust call for {} at {} {} has ambiguous targets: {}",
                        self.context,
                        RelativePath(&loc().file),
                        Operand(&range()),
                        OperandList(targets)
                    ),
                    format_args!(
                        "selected Rust call for {} at {} {} has ambiguous targets",
                        self.context,
                        RelativePath(&loc().file),
                        Operand(&range())
                    ),
                    targets.iter().map(Operand),
                )
            }
            RustIncomplete {
                completion,
                receivers,
            } => brokk_bifrost_core::bounded_output::bounded_diagnostic_items_with_summary(
                format_args!(
                    "call resolution at {}: {}; receiver dispositions: {}",
                    Operand(&range()),
                    Operand(completion),
                    OperandList(receivers)
                ),
                &completion_summary(completion),
                format_args!(
                    "call resolution at {}: {}",
                    Operand(&range()),
                    completion_state(completion)
                ),
                receivers.iter().map(Operand),
            ),
            RustSelectedIncomplete {
                completion,
                receivers,
            } => brokk_bifrost_core::bounded_output::bounded_diagnostic_items_with_summary(
                format_args!(
                    "selected Rust call for {} at {} {} has incomplete call-target evidence: {}; receiver dispositions: {}",
                    self.context,
                    RelativePath(&loc().file),
                    Operand(&range()),
                    Operand(completion),
                    OperandList(receivers)
                ),
                &completion_summary(completion),
                format_args!(
                    "selected Rust call for {} at {} {}: {}",
                    self.context,
                    RelativePath(&loc().file),
                    Operand(&range()),
                    completion_state(completion)
                ),
                receivers.iter().map(Operand),
            ),
            RustExternalTerminal => brokk_bifrost_core::bounded_prose!(
                "native call at {} reaches a declared external terminal",
                Operand(&range())
            ),
            RustCandidateBound { .. } => {
                brokk_bifrost_core::bounded_prose!(
                    "call at {} exceeds its candidate bound",
                    Operand(&range())
                )
            }
            RustBudget { limit, work } => {
                brokk_bifrost_core::bounded_prose!(
                    "native outgoing resolution exceeded {} after {}",
                    limit.as_str(),
                    Operand(work)
                )
            }
            GoBudget { limit, work } => {
                brokk_bifrost_core::bounded_prose!(
                    "native Go outgoing resolution exceeded {} after {}",
                    limit.as_str(),
                    Operand(work)
                )
            }
            RustIncomingBudget { limits } => {
                brokk_bifrost_core::bounded_prose!(
                    "selected Rust incoming call projection exceeded {}",
                    Operand(limits)
                )
            }
            RustIncomingOmitted { lane, count } => brokk_bifrost_core::bounded_prose!(
                "{count} incoming call sites kept unproven because the {lane} budget stopped their binding recheck"
            ),
            RustTargetNotCallable { target } => {
                brokk_bifrost_core::bounded_prose!(
                    "native call target is not callable: {}",
                    Operand(target)
                )
            }
            GoAmbiguous { targets } => {
                brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!(
                        "Go call at {}..{} has ambiguous canonical targets: {}",
                        range().start_byte,
                        range().end_byte,
                        OperandList(targets)
                    ),
                    format_args!("GoAmbiguous call relation evidence"),
                    targets.iter().map(Operand),
                )
            }
            GoCandidateBound { .. } => brokk_bifrost_core::bounded_prose!(
                "Go call at {}..{} exceeds its candidate bound",
                range().start_byte,
                range().end_byte
            ),
            GoIncomplete {
                completion,
                receivers,
            } => brokk_bifrost_core::bounded_output::bounded_diagnostic_items_with_summary(
                format_args!(
                    "call resolution at {}..{}: {}; receiver dispositions: {}",
                    range().start_byte,
                    range().end_byte,
                    Operand(completion),
                    OperandList(receivers)
                ),
                &completion_summary(completion),
                format_args!(
                    "call resolution at {}..{}: {}",
                    range().start_byte,
                    range().end_byte,
                    completion_state(completion)
                ),
                receivers.iter().map(Operand),
            ),
            GoExternalReceiver { target } => {
                brokk_bifrost_core::bounded_prose!(
                    "external Go receiver member {target} has no indexed declaration"
                )
            }
            GoIncomingBudget { target } => {
                brokk_bifrost_core::bounded_prose!(
                    "native Go incoming-call budget omitted {target}"
                )
            }
            JavaIncomingBudget { target } => {
                brokk_bifrost_core::bounded_prose!(
                    "native Java incoming-call budget omitted {target}"
                )
            }
            RustFactsUnavailable => {
                brokk_bifrost_core::bounded_prose!(
                    "structured Rust facts are unavailable in {}",
                    loc().file
                )
            }
            GoFactsUnavailable => {
                brokk_bifrost_core::bounded_prose!(
                    "Go structural call facts are unavailable: {}",
                    loc().file
                )
            }
            JavaFactsUnavailable => {
                brokk_bifrost_core::bounded_prose!(
                    "Java structural call facts are unavailable: {}",
                    loc().file
                )
            }
            RustOwnerUnavailable { enclosing }
            | GoOwnerUnavailable { enclosing }
            | JavaOwnerUnavailable { enclosing } => {
                let language = match &self.facts.payload {
                    RustOwnerUnavailable { .. } => "Rust",
                    GoOwnerUnavailable { .. } => "Go",
                    _ => "Java",
                };
                brokk_bifrost_core::bounded_prose!(
                    "selected {language} call at {} {} has no callable owner; enclosing: {}",
                    RelativePath(&loc().file),
                    Operand(&range()),
                    OptionalOperand(enclosing)
                )
            }
            GoSourceUnavailable => {
                brokk_bifrost_core::bounded_prose!(
                    "selected Go call source is unavailable: {}",
                    loc().file
                )
            }
            GoSourceStale => brokk_bifrost_core::bounded_prose!(
                "selected Go call source changed: {}",
                loc().file
            ),
            GoStructuralSourceStale => {
                brokk_bifrost_core::bounded_prose!(
                    "selected Go structural source changed: {}",
                    loc().file
                )
            }
            JavaSourceUnavailable => {
                brokk_bifrost_core::bounded_prose!(
                    "selected Java call source is unavailable: {}",
                    loc().file
                )
            }
            JavaSourceStale => brokk_bifrost_core::bounded_prose!(
                "selected Java call source changed: {}",
                loc().file
            ),
            JavaStructuralSourceStale => {
                brokk_bifrost_core::bounded_prose!(
                    "selected Java structural source changed: {}",
                    loc().file
                )
            }
            JavaParseFailed => brokk_bifrost_core::bounded_prose!(
                "cannot parse selected Java call source: {}",
                loc().file
            ),
            JavaDispatchUnenumerable { target } => {
                brokk_bifrost_core::bounded_prose!(
                    "Java dispatch can reach {target} without a selected inverse row"
                )
            }
            JavaWithoutInvocation { target } => {
                brokk_bifrost_core::bounded_prose!(
                    "no projected Java invocation certifies callers of {target}"
                )
            }
            JavaBindingCount { count, enclosing } => brokk_bifrost_core::bounded_prose!(
                "selected Java binding target count is {} at {} {}; enclosing: {}",
                OptionalNumber(count),
                RelativePath(&loc().file),
                Operand(&range()),
                OptionalOperand(enclosing)
            ),
            JavaCallerIncomplete { kind } => brokk_bifrost_core::bounded_prose!(
                "Java caller identity is incomplete at {}: {kind}",
                Operand(&range())
            ),
            RustInventoryIncomplete { target, reason } => brokk_bifrost_core::bounded_prose!(
                "selected Rust reverse call inventory for {target} is incomplete: {}",
                Operand(reason)
            ),
            GoInventoryIncomplete { target, reason } => brokk_bifrost_core::bounded_prose!(
                "selected Go incoming-call inventory is incomplete for {target}: {}",
                Operand(reason)
            ),
            JavaInventoryIncomplete { target, reason } => brokk_bifrost_core::bounded_prose!(
                "selected Java incoming-call inventory is incomplete for {target}: {}",
                Operand(reason)
            ),
            RustInactiveCfgTarget {
                target,
                file,
                line,
                cfg_predicate,
            } => {
                let loc = CfgLocation(file, *line);
                brokk_bifrost_core::bounded_prose!(
                    "target {target} is inactive under the selected Rust cfg (#[cfg({cfg_predicate})] at {loc}); callers under that configuration were not enumerated"
                )
            }
            RustInactiveCfgSite {
                target,
                file,
                line,
                cfg_predicate,
            } => {
                let loc = CfgLocation(file, *line);
                brokk_bifrost_core::bounded_prose!(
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
    /// The provider certified the inventory before selected-source refusals.
    pub inventory_incomplete_only_by_source_refusals: bool,
    /// All inventory gaps are deterministic content refusals.
    pub inventory_incomplete_only_by_content_refusals: bool,
    /// Refusal identities retained independently of diagnostic caps.
    pub source_refusal_identities: Vec<(
        String,
        crate::analyzer::selected_source_gaps::RefusedSourceClass,
        Option<crate::analyzer::Language>,
    )>,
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

fn add_source_refusal_diagnostics(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    result: &mut CallRelationResult,
    sources: &[&crate::analyzer::selected_source_gaps::RefusedSource],
    cancellation: Option<&CancellationToken>,
) {
    for source in sources {
        // Refusal reads can reopen sources; stop at the deadline. The caller
        // publishes the answer as cancelled.
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            break;
        }
        result
            .source_refusal_identities
            .push((source.path.clone(), source.class, source.owner));
        crate::analyzer::selected_source_gaps::record_refused_source_read(analyzer, source);
        result.diagnostics.push(CallRelationDiagnostic::new(
            CallRelationDiagnosticCode::SourceAdmissionRefused,
            CallRelationDiagnosticPayload::SourceAdmissionRefused {
                path: source.path.clone(),
                class: source.class,
                owner: source.owner,
            }
            .at(&source.file, None),
            target.fq_name().to_string(),
        ));
    }
    sort_incoming_diagnostics(&mut result.diagnostics);
    CallRelationDiagnostic::deduplicate(&mut result.diagnostics);
}

fn sort_incoming_diagnostics(diagnostics: &mut [CallRelationDiagnostic]) {
    diagnostics.sort_by(
        |left, right| match (&left.facts.payload, &right.facts.payload) {
            (
                CallRelationDiagnosticPayload::SourceAdmissionRefused {
                    path: left_path,
                    class: left_class,
                    owner: left_owner,
                },
                CallRelationDiagnosticPayload::SourceAdmissionRefused {
                    path: right_path,
                    class: right_class,
                    owner: right_owner,
                },
            ) => (left_path, left_class, left_owner).cmp(&(right_path, right_class, right_owner)),
            _ => left.cmp(right),
        },
    );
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
    brokk_bifrost_core::sorted_json::key_sorted_json(root)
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
        Read::ProviderNotPrepared => {
            hasher.field("kind", &[11]);
        }
        Read::BudgetRefusal => {
            hasher.field("kind", &[10]);
        }
        Read::InternalInvariant(reason) => {
            hasher.field("kind", &[1]);
            hasher.field("reason", reason.as_bytes());
        }
        Read::ProofStopped { stop, scope } => {
            let reason = stop.reason();
            let cause = stop.cause();
            hasher.field("kind", &[2]);
            hasher.field("reason", reason.as_bytes());
            // A global stop hashes exactly as before this scope existed.
            if *scope == crate::analyzer::ProofStopScope::PerSiteResolutionLimit {
                hasher.field("scope", &[1]);
            }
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
        Read::RouteEvidenceGap(gap) => {
            hasher.field("kind", &[10]);
            hasher.field("route_gap", gap.canonical_encoding().as_bytes());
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
    if !result.source_refusal_identities.is_empty() {
        hasher.field(
            "inventory_only_source_refusals",
            &[result.inventory_incomplete_only_by_source_refusals as u8],
        );
        hasher.field(
            "inventory_only_content_refusals",
            &[result.inventory_incomplete_only_by_content_refusals as u8],
        );
        let mut refusal_identities = result.source_refusal_identities.clone();
        refusal_identities.sort();
        refusal_identities.dedup();
        for (path, class, owner) in refusal_identities {
            hasher.field("refused_path", path.as_bytes());
            hasher.field("refused_class", &[class.identity_tag()]);
            hasher.field("refused_owner_present", &[u8::from(owner.is_some())]);
            if let Some(owner) = owner {
                hasher.field("refused_owner", owner.config_label().as_bytes());
            }
        }
    }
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
            CallRelationDiagnosticCode::SourceAdmissionRefused => 11,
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

/// One request-local call-target answer and the complete receipt of the work
/// that produced it.
///
/// A shared entry either binds one exact site (`selected_batch == None`, an
/// independently captured on-demand result) or belongs to exactly one sorted
/// selected batch. The two shared namespaces never mix: a site lookup replays
/// only its own entry, and a batch lookup replays exactly the receipt of the
/// complete selected set that was prefetched (#16206, #16417).
#[derive(Clone)]
struct CallTargetEntry {
    /// The outcome payload is shared, never deep-copied: the publishing query,
    /// the shared batch/site entry and every importer hold the same allocation,
    /// so the optional-budget charge covers exactly one payload per site.
    target: RequestMemoEntry<Arc<CallTargetLookupOutcome>>,
    preparation: Option<Arc<super::common::RequestReadState>>,
    selected_batch: Option<Arc<[Range]>>,
    /// The optional-budget charge of the shared copy this entry came from.
    /// Imported entries keep it, so evicting the shared map cannot release
    /// bytes while a consumer still holds the receipts and ranges.
    charge: Option<Arc<SharedCallTargetCharge>>,
}

/// One shared publication's optional-budget reservation. Shared entries and
/// every imported clone hold this owner, so the reservation is released only
/// when the last holder drops.
#[derive(Debug)]
struct SharedCallTargetCharge {
    _retained: MemoryReservation,
}

/// The receipts one entry replays, recorded so a receipt shared by every
/// member of one prefetched batch reaches a consuming capture at most once.
///
/// The handles are weak on purpose. A live `Weak` pins the `ArcInner`, so the
/// allocator cannot recycle its address while it is tracked (no ABA), but it
/// keeps no strong reference: the receipt payload and the optional-budget
/// reservation behind it drop with the last real owner instead of lingering
/// in this query's replay tracker.
#[derive(Clone)]
struct ReplayedCallTargetReceipt {
    reads: std::sync::Weak<super::common::RequestReadState>,
    preparation: Option<std::sync::Weak<super::common::RequestReadState>>,
}

impl ReplayedCallTargetReceipt {
    fn of(
        reads: &Arc<super::common::RequestReadState>,
        preparation: Option<&Arc<super::common::RequestReadState>>,
    ) -> Self {
        Self {
            reads: Arc::downgrade(reads),
            preparation: preparation.map(Arc::downgrade),
        }
    }

    /// Whether this record is the live receipt pair the caller holds. A dead
    /// weak cannot be the caller's live `Arc`, so it never matches.
    fn matches(
        &self,
        reads: &Arc<super::common::RequestReadState>,
        preparation: Option<&Arc<super::common::RequestReadState>>,
    ) -> bool {
        self.reads.strong_count() > 0
            && std::sync::Weak::ptr_eq(&self.reads, &Arc::downgrade(reads))
            && self.preparation.as_ref().map(std::sync::Weak::as_ptr)
                == preparation.map(Arc::as_ptr)
    }
}

/// One hash key per receipt pair: the addresses the weak handles pin. A
/// preparation address is never null, so zero is an unambiguous "none".
fn replay_receipt_key(
    reads: &Arc<super::common::RequestReadState>,
    preparation: Option<&Arc<super::common::RequestReadState>>,
) -> (usize, usize) {
    (
        Arc::as_ptr(reads) as usize,
        preparation.map_or(0, |preparation| Arc::as_ptr(preparation) as usize),
    )
}

/// Receipts already replayed into one consuming capture, probed by address in
/// O(1) however many batches that capture consumes.
type ReplayedCallTargetReceipts = HashMap<(usize, usize), ReplayedCallTargetReceipt>;

/// How many consuming captures one query keeps replay records for. Captures
/// nest and close, and an identity comes from a counter, so a recycled address
/// can never alias one. Dropping an older record releases every weak handle it
/// held and can only repeat a replay (sound), never skip one.
const MAX_TRACKED_REPLAY_CAPTURES: usize = 16;

impl CallTargetEntry {
    /// Shared publication requires every receipt the result consumed to admit
    /// reuse: the answer's own completion and the preparation around it.
    fn receipts_admitted(&self) -> bool {
        self.target.reads.admitted().is_some()
            && self
                .preparation
                .as_ref()
                .is_none_or(|preparation| preparation.admitted().is_some())
    }

    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + 2 * std::mem::size_of::<usize>()
            + self.target.value.retained_heap_bytes()
            + receipt_retained_bytes(self.target.reads.as_ref())
            + self.preparation.as_ref().map_or(0, |preparation| {
                receipt_retained_bytes(preparation.as_ref())
            })
    }
}

impl std::fmt::Debug for CallTargetEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallTargetEntry")
            .field("value", &self.target.value)
            .field("has_preparation", &self.preparation.is_some())
            .field("selected_batch", &self.selected_batch)
            .field("has_charge", &self.charge.is_some())
            .finish()
    }
}

fn receipt_retained_bytes(reads: &super::common::RequestReadState) -> usize {
    brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(reads)
}

/// One exact selected batch: the complete sorted range set plus one entry per
/// range. Every entry carries the batch's own receipt, so a hit replays the
/// complete selected request and nothing else.
#[derive(Debug)]
struct SharedRustCallTargetBatch {
    ranges: Arc<[Range]>,
    entries: HashMap<Range, CallTargetEntry>,
}

#[derive(Debug, Default)]
struct SharedRustCallTargetFile {
    /// Independently captured per-site answers. These are the only entries a
    /// scalar lookup may replay; a selected batch never stands in for one.
    sites: HashMap<Range, CallTargetEntry>,
    /// Exact selected batches keyed by their complete sorted range set.
    batches: HashMap<Arc<[Range]>, Arc<SharedRustCallTargetBatch>>,
}

type SharedRustCallTargetFiles = HashMap<ProjectFile, SharedRustCallTargetFile>;

#[derive(Debug)]
struct CallTargetBatchEvictor {
    prefetches: Weak<Mutex<SharedRustCallTargetFiles>>,
}

impl MemoryPressureEvictor for CallTargetBatchEvictor {
    fn evict(&self) {
        if let Some(prefetches) = self.prefetches.upgrade() {
            *prefetches
                .lock()
                .expect("call-target outcome cache lock poisoned") = HashMap::default();
        }
    }
}

/// One selected file batch, retained only by the requesting query.
#[doc(hidden)]
pub struct PrefetchedCallTargets {
    #[doc(hidden)]
    pub source_available: bool,
    #[doc(hidden)]
    pub targets: Vec<(Range, CallTargetLookupOutcome)>,
    #[doc(hidden)]
    pub reads: crate::analyzer::i_analyzer::QueryReadReceipt,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrefetchTestAnswer {
    PassThrough,
    UnavailableSource,
    TruncatedTargets,
    OperationalStop,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static PREFETCH_HAND_BACK_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static PREFETCH_TEST_ANSWER: std::cell::Cell<PrefetchTestAnswer> = const { std::cell::Cell::new(PrefetchTestAnswer::PassThrough) };
    static SELECTED_LOOKUP_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CPP_CHUNK_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_selected_lookup_count_for_test() -> usize {
    SELECTED_LOOKUP_CALLS.with(|count| count.replace(0))
}

#[cfg(test)]
thread_local! {
    /// Receipts actually replayed into a consuming capture, so a test can pin
    /// that one batch receipt is walked once instead of once per member.
    static SELECTED_RECEIPT_REPLAYS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_selected_receipt_replay_for_test() {
    SELECTED_RECEIPT_REPLAYS.with(|slot| slot.set(slot.get().saturating_add(1)));
}

#[cfg(test)]
fn selected_receipt_replays_for_test() -> usize {
    SELECTED_RECEIPT_REPLAYS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn reset_selected_receipt_replays_for_test() {
    SELECTED_RECEIPT_REPLAYS.with(|slot| slot.set(0));
}

#[cfg(test)]
thread_local! {
    /// One hash probe per replay check, so a test can pin that the tracker
    /// costs O(consumed receipts), never a scan over earlier batches.
    static REPLAY_TRACKER_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_replay_tracker_probe_for_test() {
    REPLAY_TRACKER_PROBES.with(|slot| slot.set(slot.get().saturating_add(1)));
}

#[cfg(test)]
fn replay_tracker_probes_for_test() -> usize {
    REPLAY_TRACKER_PROBES.with(std::cell::Cell::get)
}

#[cfg(test)]
fn reset_replay_tracker_probes_for_test() {
    REPLAY_TRACKER_PROBES.with(|slot| slot.set(0));
}

#[cfg(test)]
thread_local! {
    /// Entry copies made by an admitted batch publication. The outcome
    /// payload is an `Arc` clone, never a deep copy.
    static PUBLICATION_OUTCOME_CLONES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_publication_outcome_clone_for_test() {
    PUBLICATION_OUTCOME_CLONES.with(|slot| slot.set(slot.get().saturating_add(1)));
}

#[cfg(test)]
fn publication_outcome_clones_for_test() -> usize {
    PUBLICATION_OUTCOME_CLONES.with(std::cell::Cell::get)
}

#[cfg(test)]
fn reset_publication_outcome_clones_for_test() {
    PUBLICATION_OUTCOME_CLONES.with(|slot| slot.set(0));
}

#[cfg(test)]
thread_local! {
    /// Ranges one query-local batch assembly handled, so a test can pin that
    /// joining covered and remainder entries costs one step per range and
    /// nothing when the exact batch is already retained.
    static ASSEMBLY_RANGE_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_assembly_range_step_for_test() {
    ASSEMBLY_RANGE_STEPS.with(|slot| slot.set(slot.get().saturating_add(1)));
}

#[cfg(test)]
fn assembly_range_steps_for_test() -> usize {
    ASSEMBLY_RANGE_STEPS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn reset_assembly_range_steps_for_test() {
    ASSEMBLY_RANGE_STEPS.with(|slot| slot.set(0));
}

/// Exact Rust call-target answers shared only by one policy compilation.
///
/// The cache namespace captures the analyzed content, selected-resolution
/// generation, and active model set. It is request-owned and never persisted.
#[doc(hidden)]
#[derive(Clone)]
pub struct CallTargetOutcomeCache {
    authority: CallTargetOutcomeAuthority,
    prefetches: Arc<Mutex<SharedRustCallTargetFiles>>,
    memory_budget: Arc<ExecutionMemoryBudget>,
    _evictor: Arc<dyn MemoryPressureEvictor>,
}

impl std::fmt::Debug for CallTargetOutcomeCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallTargetOutcomeCache")
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

impl CallTargetOutcomeCache {
    /// Create the cache only when this analyzer can attest the workspace
    /// snapshot its call-target answers will describe.
    #[doc(hidden)]
    pub fn for_policy_compilation(
        analyzer: &dyn IAnalyzer,
        memory_budget: Arc<ExecutionMemoryBudget>,
    ) -> Option<Self> {
        let workspace = analyzer.workspace_content_identity()?;
        let active_model_set_hash = analyzer
            .active_semantic_models()
            .map(|models| models.active_model_set_hash().to_owned());
        let prefetches = Arc::new(Mutex::new(HashMap::default()));
        let evictor: Arc<dyn MemoryPressureEvictor> = Arc::new(CallTargetBatchEvictor {
            prefetches: Arc::downgrade(&prefetches),
        });
        memory_budget.register_evictor(Arc::downgrade(&evictor));
        if let Some(request) = memory_budget.shared() {
            // A separate child keeps selector peak baselines stable, while
            // request pressure can still release these optional copies.
            request.register_evictor(Arc::downgrade(&evictor));
        }
        Some(Self {
            authority: CallTargetOutcomeAuthority {
                workspace,
                analysis_generation: analyzer.project().analysis_generation(),
                active_model_set_hash,
            },
            prefetches,
            memory_budget,
            _evictor: evictor,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn retained_bytes_for_test(&self) -> usize {
        self.memory_budget.local_live_bytes()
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

    /// The independently captured receipt of one exact site. A site is never
    /// served from a selected batch: that receipt can include the reads and
    /// gaps of its peers.
    fn get_site(&self, file: &ProjectFile, range: Range) -> Option<CallTargetEntry> {
        let prefetches = self
            .prefetches
            .lock()
            .expect("call-target outcome cache lock poisoned");
        let site = prefetches.get(file)?.sites.get(&range)?;
        debug_assert!(
            site.selected_batch.is_none(),
            "an on-demand shared hit must use its own site receipt"
        );
        debug_assert!(
            site.charge.is_some(),
            "a published site keeps its optional-budget charge"
        );
        Some(site.clone())
    }

    /// Whether the shared scalar namespace holds this exact token and receipt.
    /// Non-filling: it neither resolves nor promotes anything, and it performs
    /// no identity work. The owner admitted this cache against the workspace
    /// when the query acquired it; the old hit path relies on that admission
    /// too, so re-validating here would only add a workspace-wide identity
    /// computation to the first shared peek of each file.
    fn has_call_target(&self, file: &ProjectFile, callee_range: Range) -> bool {
        self.prefetches
            .lock()
            .expect("call-target outcome cache lock poisoned")
            .get(file)
            .and_then(|prefetch| prefetch.sites.get(&callee_range))
            .is_some_and(|site| site.selected_batch.is_none())
    }

    /// Only the exact selected batch whose complete sorted set is the
    /// requesting query's set is reusable; a larger or different batch never
    /// stands in for it.
    fn get_batch(
        &self,
        file: &ProjectFile,
        ranges: &[Range],
    ) -> Option<Vec<(Range, CallTargetEntry)>> {
        let prefetches = self
            .prefetches
            .lock()
            .expect("call-target outcome cache lock poisoned");
        let batch = prefetches.get(file)?.batches.get(ranges)?;
        debug_assert_eq!(
            batch.ranges.as_ref(),
            ranges,
            "a shared batch is keyed by its complete sorted site set"
        );
        Some(
            batch
                .ranges
                .iter()
                .map(|range| {
                    (
                        *range,
                        batch
                            .entries
                            .get(range)
                            .expect("a published batch has every entry")
                            .clone(),
                    )
                })
                .collect(),
        )
    }

    /// An exact singleton batch is an independently captured result for the
    /// one site it names: it has no peer whose reads or gaps its receipt could
    /// include, so the native singleton refinement may adopt it.
    fn get_singleton_batch(&self, file: &ProjectFile, range: Range) -> Option<CallTargetEntry> {
        let prefetches = self
            .prefetches
            .lock()
            .expect("call-target outcome cache lock poisoned");
        let batch = prefetches
            .get(file)?
            .batches
            .get(std::slice::from_ref(&range))?;
        assert_eq!(batch.ranges.len(), 1);
        assert_eq!(batch.ranges[0], range);
        let entry = batch.entries.get(&range)?.clone();
        debug_assert_eq!(
            entry.selected_batch.as_deref(),
            Some(std::slice::from_ref(&range)),
            "a singleton batch entry belongs to exactly that batch"
        );
        Some(entry)
    }

    /// Publish one independently captured site result. The reservation covers
    /// the payload, its receipts and the map metadata; a refused admission
    /// publishes nothing. The returned owner keeps the charge alive while the
    /// publisher or an importer still holds the entry.
    fn insert_site(
        &self,
        file: &ProjectFile,
        range: Range,
        mut entry: CallTargetEntry,
    ) -> Option<Arc<SharedCallTargetCharge>> {
        assert!(
            entry.selected_batch.is_none(),
            "the shared scalar namespace holds only independent site receipts"
        );
        assert!(
            entry.charge.is_none(),
            "a shared publication owns its own charge"
        );
        let bytes = entry
            .retained_bytes()
            .saturating_add(4 * (std::mem::size_of::<(Range, CallTargetEntry)>() + 1))
            .saturating_add(std::mem::size_of::<SharedRustCallTargetFile>());
        let Ok(retained) = self.memory_budget.try_reserve_optional(bytes) else {
            return None;
        };
        let charge = Arc::new(SharedCallTargetCharge {
            _retained: retained,
        });
        let mut prefetches = self
            .prefetches
            .lock()
            .expect("call-target outcome cache lock poisoned");
        let file = prefetches.entry(file.clone()).or_default();
        if file.sites.contains_key(&range) {
            return None;
        }
        entry.charge = Some(Arc::clone(&charge));
        file.sites.insert(range, entry);
        Some(charge)
    }

    /// Publish one admitted exact selected batch. `ranges` is the complete
    /// sorted set the batch was resolved for, and every entry must share the
    /// batch's own receipt: a locally assembled group of mixed receipts is
    /// never published.
    ///
    /// The entries are inspected by reference. The optional reservation is
    /// taken over the borrowed payloads, and only an admitted publication
    /// clones them into the shared copy, so a refusal clones nothing.
    fn insert_batch(
        &self,
        file: &ProjectFile,
        ranges: &[Range],
        entries: &[(Range, &CallTargetEntry)],
    ) -> Option<Arc<SharedCallTargetCharge>> {
        assert_eq!(
            ranges.len(),
            entries.len(),
            "a selected batch has one entry per range"
        );
        let first = entries[0].1;
        assert!(
            entries.iter().all(|(_, entry)| {
                Arc::ptr_eq(&entry.target.reads, &first.target.reads)
                    && entry.preparation.as_ref().map(Arc::as_ptr)
                        == first.preparation.as_ref().map(Arc::as_ptr)
            }),
            "one selected batch shares one receipt"
        );
        assert!(
            entries.iter().all(|(_, entry)| entry.charge.is_none()),
            "a shared publication owns its own charge"
        );
        let bytes = entries
            .iter()
            .fold(0usize, |bytes, (_, entry)| {
                bytes
                    .saturating_add(std::mem::size_of::<CallTargetEntry>())
                    .saturating_add(2 * std::mem::size_of::<usize>())
                    .saturating_add(entry.target.value.retained_heap_bytes())
                    .saturating_add(4 * (std::mem::size_of::<(Range, CallTargetEntry)>() + 1))
            })
            .saturating_add(receipt_retained_bytes(first.target.reads.as_ref()))
            .saturating_add(first.preparation.as_ref().map_or(0, |preparation| {
                receipt_retained_bytes(preparation.as_ref())
            }))
            .saturating_add(ranges.len().saturating_mul(std::mem::size_of::<Range>()))
            .saturating_add(std::mem::size_of::<SharedRustCallTargetBatch>())
            .saturating_add(std::mem::size_of::<SharedRustCallTargetFile>())
            .saturating_add(4 * (std::mem::size_of::<Arc<SharedRustCallTargetBatch>>() + 1));
        let Ok(retained) = self.memory_budget.try_reserve_optional(bytes) else {
            return None;
        };
        let charge = Arc::new(SharedCallTargetCharge {
            _retained: retained,
        });
        let mut prefetches = self
            .prefetches
            .lock()
            .expect("call-target outcome cache lock poisoned");
        let file = prefetches.entry(file.clone()).or_default();
        let ranges: Arc<[Range]> = Arc::from(ranges);
        if file.batches.contains_key(&ranges) {
            return None;
        }
        // Admission succeeded: this is the only place a publication copies the
        // retained outcomes.
        let entries = entries
            .iter()
            .map(|(range, entry)| {
                #[cfg(test)]
                note_publication_outcome_clone_for_test();
                let mut entry = (*entry).clone();
                entry.charge = Some(Arc::clone(&charge));
                (*range, entry)
            })
            .collect::<HashMap<_, _>>();
        file.batches.insert(
            Arc::clone(&ranges),
            Arc::new(SharedRustCallTargetBatch { ranges, entries }),
        );
        Some(charge)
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

#[derive(Clone)]
struct CapturedExternalDispatch {
    macro_call: Option<ResolverOwnedExternalCallDispatch>,
    static_call: Option<ResolverOwnedExternalCallDispatch>,
    complete: bool,
    unknown: bool,
    ambiguity: Option<SelectorAmbiguity>,
    proven_workspace: bool,
    boundary_names: Vec<String>,
}

#[derive(Default)]
pub struct CallBindingCache {
    conversions: super::call_conversion::CallConversionCache,
    formals: HashMap<(CodeUnit, usize), RequestMemoEntry<Option<FormalParameterLayout>>>,
    source_layouts: HashMap<
        (ProjectFile, SemanticArtifactKey, ProcedureId, Range),
        RequestMemoEntry<Option<SourceCallableLayout>>,
    >,
    source_trees: HashMap<ProjectFile, RequestMemoEntry<(Arc<str>, tree_sitter::Tree)>>,
    python_receiver_is_class: HashMap<(ProjectFile, usize, usize), RequestMemoEntry<Option<bool>>>,
    /// Exact callee ranges demanded by this query, including narrow on-demand
    /// misses after a candidate batch. No entry promises whole-file coverage.
    call_targets: HashMap<(ProjectFile, Range), CallTargetEntry>,
    selected_call_targets: HashMap<(ProjectFile, Range), CallTargetEntry>,
    selected_call_batches: HashMap<ProjectFile, Arc<[Range]>>,
    /// File preparation is shared; site answers retain their own receipts.
    call_dispatch_sessions: HashMap<ProjectFile, RequestMemoEntry<CallDispatchSession>>,
    /// Prepared targeted-selector syntax belongs to one file window only.
    targeted_dispatch_session: Option<(ProjectFile, RequestMemoEntry<CallDispatchSession>)>,
    /// Chunk-scoped selector outcomes must never affect independent scalar queries.
    targeted_dispatches: HashMap<(ProjectFile, Range), RequestMemoEntry<CapturedExternalDispatch>>,
    /// Exact external call-site dispatch answers already requested by this
    /// query, keyed by the immutable file and whole-call range.
    call_dispatches: HashMap<(ProjectFile, Range), RequestMemoEntry<CapturedExternalDispatch>>,
    /// Sites withheld when their selector batch could not retain a receipt.
    withheld_external_dispatches: HashSet<(ProjectFile, Range)>,
    shared_call_targets: Option<CallTargetOutcomeCache>,
    /// The consuming capture of the cache operation in flight, by identity.
    /// Every member of one prefetched batch holds the same full receipt, and
    /// multiple members can be consumed in one capture, so the receipt must
    /// reach that capture once, not once per member.
    consuming_capture: Option<u64>,
    /// Receipts already replayed into recently seen consuming captures, by
    /// address in a per-capture hash map: no linear scan and no strong owner.
    replayed_captures: Vec<(u64, ReplayedCallTargetReceipts)>,
    #[cfg(any(test, feature = "test-support"))]
    target_lookup_probe: Option<Arc<std::sync::atomic::AtomicU64>>,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static SCALAR_WINDOW_REUSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Reuses pure single-file source preparation (`source`, parsed tree, line
/// starts) and its capture receipt across scalar Rust refinements within one
/// outer request and read capture. Each site resolves with a fresh batch
/// resolver and publishes its own independent receipt.
pub struct CallTargetScalarSession<'a> {
    analyzer: &'a dyn IAnalyzer,
    window_owner: Option<(u64, Option<u64>)>,
    retired: bool,
    window: Option<ActiveFileWindow>,
}

struct ActiveFileWindow {
    file: ProjectFile,
    prepared: super::get_definition::PreparedDefinitionSource,
    reads: super::common::RequestReadState,
}

enum FileWindowPreparation<'a> {
    Prepared(&'a ActiveFileWindow),
    UnpreparedSource(Arc<str>),
    Missing,
}

impl<'a> CallTargetScalarSession<'a> {
    pub fn new(analyzer: &'a dyn IAnalyzer) -> Self {
        Self {
            analyzer,
            window_owner: None,
            retired: false,
            window: None,
        }
    }

    pub fn close_file_window(&mut self) {
        self.window = None;
    }

    pub(crate) fn retire(&mut self) {
        self.retired = true;
        self.close_file_window();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn is_retired_for_test(&self) -> bool {
        self.retired
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn has_active_window_for_test(&self) -> bool {
        self.window.is_some()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn take_window_reuses_for_test() -> usize {
        SCALAR_WINDOW_REUSES.replace(0)
    }

    fn prepare_file_window(&mut self, file: &ProjectFile) -> FileWindowPreparation<'_> {
        let analyzer = self.analyzer;
        let reused = if self.window.is_none() {
            let (built, reads) = super::common::capture_mutable_memo_reads(
                super::common::QueryMemoOwner::CallBinding,
                analyzer,
                &mut (),
                None,
                |_| {},
                |_| {
                    let source = analyzer.indexed_source(file).map(Arc::<str>::from)?;
                    let prepared = super::get_definition::PreparedDefinitionSource::for_occurrences(
                        analyzer,
                        file,
                        Arc::clone(&source),
                    );
                    Some((source, prepared))
                },
            );
            let Some((source, prepared)) = built else {
                return FileWindowPreparation::Missing;
            };
            let Some(prepared) = prepared else {
                return FileWindowPreparation::UnpreparedSource(source);
            };
            let Some(reads) = reads else {
                self.retire();
                return FileWindowPreparation::UnpreparedSource(source);
            };
            self.window = Some(ActiveFileWindow {
                file: file.clone(),
                prepared,
                reads,
            });
            false
        } else {
            true
        };
        let Some(window) = self.window.as_ref() else {
            unreachable!("window initialized or already present");
        };
        if reused {
            #[cfg(any(test, feature = "test-support"))]
            SCALAR_WINDOW_REUSES.set(SCALAR_WINDOW_REUSES.get() + 1);
            window.reads.replay(analyzer);
        }
        FileWindowPreparation::Prepared(window)
    }
}

enum ScalarLookupStep {
    Hit(CallTargetLookupOutcome),
    Fresh(Option<CallTargetLookupOutcome>),
}

impl CallBindingCache {
    fn with_read_capture<T>(
        &mut self,
        analyzer: &dyn IAnalyzer,
        operation: impl FnOnce(&mut Self) -> T,
    ) -> T {
        self.capture_entry(analyzer, operation).0
    }

    fn capture_entry<T>(
        &mut self,
        analyzer: &dyn IAnalyzer,
        operation: impl FnOnce(&mut Self) -> T,
    ) -> (T, Option<Arc<super::common::RequestReadState>>) {
        self.capture_entry_in(analyzer, None, |cache, _| operation(cache))
    }

    fn capture_entry_in<'a, T>(
        &mut self,
        analyzer: &dyn IAnalyzer,
        session: Option<&mut CallTargetScalarSession<'a>>,
        operation: impl FnOnce(&mut Self, Option<&mut CallTargetScalarSession<'a>>) -> T,
    ) -> (T, Option<Arc<super::common::RequestReadState>>) {
        // The ledger that was current before this operation is the capture the
        // operation's reads ultimately reach. A nested capture's own ledger is
        // what its parent operation forwards into, so restoring the previous
        // identity keeps each level's dedupe scoped to its own capture.
        let enclosing_capture = self.consuming_capture;
        self.consuming_capture = analyzer
            .current_thread_read_ledger()
            .map(|ledger| ledger.capture_identity().0);
        let (value, reads) = super::common::capture_mutable_memo_reads(
            super::common::QueryMemoOwner::CallBinding,
            analyzer,
            &mut (&mut *self, session),
            None,
            |(cache, session)| {
                if let Some(session) = session.as_deref_mut() {
                    session.retire();
                }
                let shared = cache.shared_call_targets.take();
                if let Some(shared) = &shared {
                    shared
                        .prefetches
                        .lock()
                        .expect("call-target outcome cache lock poisoned")
                        .clear();
                }
                #[cfg(any(test, feature = "test-support"))]
                let probe = cache.target_lookup_probe.take();
                **cache = Self::default();
                cache.shared_call_targets = shared;
                #[cfg(any(test, feature = "test-support"))]
                {
                    cache.target_lookup_probe = probe;
                }
            },
            |(cache, session)| operation(cache, session.as_deref_mut()),
        );
        self.consuming_capture = enclosing_capture;
        (value, reads.map(Arc::new))
    }

    /// The value and own receipts of one cached entry, cloned so the cache can
    /// record the replay without holding a borrow of the map it reads.
    fn entry_replay_parts(
        targets: &HashMap<(ProjectFile, Range), CallTargetEntry>,
        key: &(ProjectFile, Range),
    ) -> Option<(
        CallTargetLookupOutcome,
        Arc<super::common::RequestReadState>,
        Option<Arc<super::common::RequestReadState>>,
    )> {
        let entry = targets.get(key)?;
        Some((
            (*entry.target.value).clone(),
            Arc::clone(&entry.target.reads),
            entry.preparation.clone(),
        ))
    }

    /// The receipts of one cached entry, cloned so the cache can record a
    /// replay without holding a borrow of the map it reads.
    fn entry_receipt_parts(
        targets: &HashMap<(ProjectFile, Range), CallTargetEntry>,
        key: &(ProjectFile, Range),
    ) -> Option<(
        Arc<super::common::RequestReadState>,
        Option<Arc<super::common::RequestReadState>>,
    )> {
        let entry = targets.get(key)?;
        Some((Arc::clone(&entry.target.reads), entry.preparation.clone()))
    }

    /// Whether one cached entry's capture covers only this exact site, so it
    /// can stand in for the site without importing a peer's reads or gaps.
    fn entry_is_captured_for_one_site(entry: &CallTargetEntry, range: Range) -> bool {
        match &entry.selected_batch {
            None => true,
            Some(batch) => batch.len() == 1 && batch[0] == range,
        }
    }

    /// Replay one entry's receipt at most once per consuming capture.
    ///
    /// Every member of a freshly prefetched selected batch holds the same full
    /// receipt, and call binding resolves a row twice; replaying per member
    /// walks the receipt's keys O(N) times even though the capture already
    /// recorded them. A different capture always receives its own full replay,
    /// and without a consuming capture nothing is skipped.
    fn replay_in_consuming_capture(
        &mut self,
        analyzer: &dyn IAnalyzer,
        reads: &Arc<super::common::RequestReadState>,
        preparation: Option<&Arc<super::common::RequestReadState>>,
    ) {
        let Some(capture) = self.consuming_capture else {
            if let Some(preparation) = preparation {
                preparation.replay(analyzer);
            }
            reads.replay(analyzer);
            return;
        };
        let index = match self
            .replayed_captures
            .iter()
            .position(|(seen, _)| *seen == capture)
        {
            Some(index) => index,
            None => {
                if self.replayed_captures.len() >= MAX_TRACKED_REPLAY_CAPTURES {
                    self.replayed_captures.remove(0);
                }
                self.replayed_captures.push((capture, HashMap::default()));
                self.replayed_captures.len() - 1
            }
        };
        let key = replay_receipt_key(reads, preparation);
        let replayed = &mut self.replayed_captures[index].1;
        #[cfg(test)]
        note_replay_tracker_probe_for_test();
        if replayed
            .get(&key)
            .is_some_and(|seen| seen.matches(reads, preparation))
        {
            return;
        }
        // The weak handles pin the addresses without keeping the payload or
        // its charge alive; the table stays a hash probe per consumed
        // receipt however many batches this capture reads.
        replayed.insert(key, ReplayedCallTargetReceipt::of(reads, preparation));
        #[cfg(test)]
        note_selected_receipt_replay_for_test();
        if let Some(preparation) = preparation {
            preparation.replay(analyzer);
        }
        reads.replay(analyzer);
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

    /// Whether this cache is attached to a compilation-shared outcome cache.
    #[doc(hidden)]
    pub fn has_shared_call_targets(&self) -> bool {
        self.shared_call_targets.is_some()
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
        let key = (unit.clone(), actual_count);
        if let Some(entry) = self.formals.get(&key) {
            return entry.replay(analyzer);
        }
        let (value, reads) = self.capture_entry(analyzer, |_| {
            formal_slots_for_unit(analyzer, unit, actual_count)
        });
        if let Some(reads) = reads {
            self.formals.insert(
                key,
                RequestMemoEntry {
                    value: value.clone(),
                    reads,
                },
            );
        }
        value
    }

    fn source_tree(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        exact_source: &str,
    ) -> Option<tree_sitter::Tree> {
        if !self.source_trees.contains_key(file) {
            let (prepared, reads) =
                self.capture_entry(analyzer, |_| prepare_callable_source(analyzer, file));
            let (source, tree, _) = prepared?;
            if source != exact_source {
                return None;
            }
            if let Some(reads) = reads {
                self.source_trees.insert(
                    file.clone(),
                    RequestMemoEntry {
                        value: (Arc::<str>::from(source), tree.clone()),
                        reads,
                    },
                );
            }
            return Some(tree);
        }
        let (source, tree) = self.source_trees.get(file)?.replay(analyzer);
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
        let Some(tree) = self.source_tree(analyzer, file, exact_source) else {
            return SourceCallableResult::Unavailable;
        };
        if let Some(layout) = self
            .source_layouts
            .get(&key)
            .map(|entry| entry.replay(analyzer))
        {
            return layout.map_or(
                SourceCallableResult::Unavailable,
                SourceCallableResult::Found,
            );
        }
        let stop = Cell::new(None);
        let (answer, reads) = self.capture_entry(analyzer, |_| {
            let support = language_support_for_hook(language, "source_callable_application");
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
            let owner =
                node_for_exact_range_with_step(tree.root_node(), &callable_range, &mut charged);
            owner
                .and_then(|owner| {
                    support
                        .and_then(|support| {
                            support.source_callable_application(owner, &mut charged)
                        })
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
                })
        });
        if let Some(reason) = stop.get() {
            return SourceCallableResult::Stopped(reason);
        }
        if let Some(reads) = reads {
            self.source_layouts.insert(
                key,
                RequestMemoEntry {
                    value: answer.clone(),
                    reads,
                },
            );
        }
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
            || self
                .selected_call_targets
                .contains_key(&(file.clone(), callee_range))
    }

    /// Resolve this exact callee independently of any selected batch.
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

    /// Whether this capture already holds a completed callee answer for the
    /// exact token, locally or in the shared prefetch. Non-filling: it builds
    /// nothing and promotes nothing, so a caller can choose between a carried
    /// first-pass answer and the existing hit path without paying for a lookup.
    pub fn has_completed_call_target(&self, file: &ProjectFile, callee_range: Range) -> bool {
        self.call_targets
            .contains_key(&(file.clone(), callee_range))
            || self
                .shared_call_targets
                .as_ref()
                .is_some_and(|shared| shared.has_call_target(file, callee_range))
    }

    /// Take the admitted shared prefetch for a test that starts from a warm
    /// shared cache and an empty capture, so the peek's cost is isolated.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn take_shared_call_targets_for_test(&mut self) -> Option<CallTargetOutcomeCache> {
        self.shared_call_targets.take()
    }

    /// Return an identity handle only for this exact sorted selected batch.
    pub fn selected_call_batch(
        &self,
        file: &ProjectFile,
        selected: &[Range],
    ) -> Option<Arc<[Range]>> {
        self.selected_call_batches
            .get(file)
            .filter(|batch| batch.as_ref() == selected)
            .cloned()
    }

    /// Resolve a reached site, reusing single-file pure source preparation on
    /// Rust misses and publishing each site with its own independent receipt.
    pub fn resolved_call_target_in_session(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_range: Range,
        cancellation: Option<&CancellationToken>,
        session: Option<&mut CallTargetScalarSession<'_>>,
    ) -> Option<CallTargetLookupOutcome> {
        let Some(session) = session else {
            return self.resolved_call_target(analyzer, file, callee_range, cancellation);
        };
        if session.retired {
            return self.resolved_call_target(analyzer, file, callee_range, cancellation);
        }
        self.resolve_in_session_with(analyzer, file, callee_range, cancellation, session, |_| {})
    }

    /// Resolve one reached selector row, adopting an exact singleton shared
    /// receipt on hits and reusing single-file pure source preparation on
    /// misses. Every resolved site publishes its own independent receipt.
    pub fn resolved_call_target_with_exact_shared_batch_in_session(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_range: Range,
        cancellation: Option<&CancellationToken>,
        session: Option<&mut CallTargetScalarSession<'_>>,
    ) -> Option<CallTargetLookupOutcome> {
        let Some(session) = session else {
            return self.resolved_call_target_with_exact_shared_batch(
                analyzer,
                file,
                callee_range,
                cancellation,
            );
        };
        if session.retired {
            return self.resolved_call_target_with_exact_shared_batch(
                analyzer,
                file,
                callee_range,
                cancellation,
            );
        }
        self.resolve_in_session_with(
            analyzer,
            file,
            callee_range,
            cancellation,
            session,
            |cache| {
                if !cache
                    .call_targets
                    .contains_key(&(file.clone(), callee_range))
                {
                    cache.load_shared_singleton_call_target(
                        analyzer,
                        file,
                        callee_range,
                        cancellation,
                    );
                }
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_in_session_with(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_range: Range,
        cancellation: Option<&CancellationToken>,
        session: &mut CallTargetScalarSession<'_>,
        preload: impl FnOnce(&mut Self),
    ) -> Option<CallTargetLookupOutcome> {
        debug_assert!(std::ptr::addr_eq(analyzer, session.analyzer));
        // A standalone query can have a request but no ledger. Without an
        // enclosing request this scope gives each bare lookup a distinct owner.
        let request = AnalyzerQueryScope::new(analyzer);
        let owner = (
            request.outer_request().id(),
            analyzer
                .current_thread_read_ledger()
                .map(|ledger| ledger.capture_identity().0),
        );
        if session.window_owner != Some(owner)
            || session
                .window
                .as_ref()
                .is_some_and(|window| window.file != *file)
        {
            session.close_file_window();
            session.window_owner = Some(owner);
        }

        let (step, reads) = self.capture_entry_in(analyzer, Some(session), |cache, session| {
            preload(cache);
            if let Some(value) = cache.scalar_hit(analyzer, file, callee_range, cancellation) {
                return ScalarLookupStep::Hit(value);
            }
            if language_for_file(file) == Language::Rust
                && !cancellation.is_some_and(CancellationToken::is_cancelled)
                && let Some(session) = session
                && !session.retired
            {
                let target = match session.prepare_file_window(file) {
                    FileWindowPreparation::Prepared(window) => {
                        let scope = AnalyzerQueryScope::new(analyzer);
                        super::get_definition::resolve_call_target_batch_with_preparation(
                            analyzer,
                            scope.token(),
                            vec![request_for_callee_range(file, callee_range)],
                            file.clone(),
                            Arc::clone(window.prepared.source()),
                            None,
                            Some(&window.prepared),
                            cancellation,
                        )
                        .into_iter()
                        .next()
                    }
                    FileWindowPreparation::UnpreparedSource(source) => {
                        let scope = AnalyzerQueryScope::new(analyzer);
                        resolve_call_target_batch_with_source(
                            analyzer,
                            scope.token(),
                            vec![request_for_callee_range(file, callee_range)],
                            file.clone(),
                            source,
                            cancellation,
                        )
                        .into_iter()
                        .next()
                    }
                    FileWindowPreparation::Missing => None,
                };
                return ScalarLookupStep::Fresh(target);
            }
            ScalarLookupStep::Fresh(Self::lookup_scalar(
                analyzer,
                file,
                callee_range,
                cancellation,
            ))
        });
        match step {
            ScalarLookupStep::Hit(value) => Some(value),
            ScalarLookupStep::Fresh(target) => {
                if cancellation.is_some_and(CancellationToken::is_cancelled)
                    || target.as_ref().is_some_and(|value| {
                        value.outcome.status == DefinitionLookupStatus::Cancelled
                    })
                {
                    session.retire();
                } else if let (Some(value), Some(reads)) = (&target, reads) {
                    self.retain_scalar_target(file, callee_range, value, reads);
                }
                target
            }
        }
    }

    /// Consume a site from the exact selection whose batch was prefetched.
    /// A missing or mismatched selection resolves the site independently.
    pub fn resolved_selected_call_target(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_range: Range,
        selected: Option<&Arc<[Range]>>,
        cancellation: Option<&CancellationToken>,
    ) -> Option<CallTargetLookupOutcome> {
        #[cfg(any(test, feature = "test-support"))]
        SELECTED_LOOKUP_CALLS.with(|count| count.set(count.get() + 1));
        self.with_read_capture(analyzer, |cache| {
            let matching = !cancellation.is_some_and(CancellationToken::is_cancelled)
                && selected.is_some_and(|selected| {
                    cache
                        .selected_call_batches
                        .get(file)
                        .is_some_and(|batch| Arc::ptr_eq(batch, selected))
                });
            let key = (file.clone(), callee_range);
            if matching
                && let Some((value, reads, preparation)) =
                    Self::entry_replay_parts(&cache.selected_call_targets, &key)
            {
                cache.replay_in_consuming_capture(analyzer, &reads, preparation.as_ref());
                return Some(value);
            }
            cache.resolved_call_target_with_memo(analyzer, file, callee_range, cancellation)
        })
    }

    /// Resolve one reached selector row, reusing only an exact singleton
    /// receipt captured for that one site. The cold path is the ordinary
    /// scalar cold path.
    pub fn resolved_call_target_with_exact_shared_batch(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_range: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<CallTargetLookupOutcome> {
        self.with_read_capture(analyzer, |cache| {
            if !cache
                .call_targets
                .contains_key(&(file.clone(), callee_range))
            {
                cache.load_shared_singleton_call_target(analyzer, file, callee_range, cancellation);
            }
            cache.resolved_call_target_with_memo(analyzer, file, callee_range, cancellation)
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_target_lookup_probe_for_test(
        &mut self,
        probe: Option<Arc<std::sync::atomic::AtomicU64>>,
    ) {
        self.target_lookup_probe = probe;
    }

    /// Resolve exactly the selected set as one file batch, including a site
    /// previously cached by a different batch or by an on-demand lookup. Each
    /// site keeps its own receipt; the batch itself is the whole sorted set.
    pub fn prefetch_call_targets_in_file(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        ranges: impl IntoIterator<Item = Range>,
        cancellation: Option<&CancellationToken>,
    ) {
        self.with_read_capture(analyzer, |cache| {
            let mut ranges = ranges.into_iter().collect::<Vec<_>>();
            ranges.sort();
            ranges.dedup();
            if !ranges.is_empty()
                && !cache.replay_selected_batch(analyzer, file, &ranges, cancellation)
            {
                cache.fill_selected_batch(analyzer, file, &ranges, cancellation);
            }
        });
    }

    /// Import the exact shared selected batch whose complete sorted set is
    /// this request's set, then replay its receipt once for the prefetch
    /// operation itself. A larger or different batch is never adopted.
    fn replay_selected_batch(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        ranges: &[Range],
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        if ranges.is_empty() || cancellation.is_some_and(CancellationToken::is_cancelled) {
            return false;
        }
        if !self.contains_selected_batch(file, ranges)
            && let Some(entries) = self
                .shared_call_targets
                .as_ref()
                .and_then(|cache| cache.get_batch(file, ranges))
        {
            self.evict_selected_batch(file);
            let selected = entries
                .first()
                .expect("a shared selected batch is nonempty")
                .1
                .selected_batch
                .as_ref()
                .expect("a shared batch entry belongs to its batch")
                .clone();
            self.selected_call_batches
                .insert(file.clone(), Arc::clone(&selected));
            for (range, entry) in entries {
                self.selected_call_targets
                    .insert((file.clone(), range), entry);
            }
        }
        if self.contains_selected_batch(file, ranges) {
            // Replay every site's own receipt for the prefetch operation. A
            // homogeneous batch still reaches the capture once thanks to the
            // per-capture tracker; an assembled batch of earlier scalar
            // lookups plus a remainder keeps one receipt per site, and every
            // one of them must reach the capture.
            for range in ranges {
                let key = (file.clone(), *range);
                if let Some((reads, preparation)) =
                    Self::entry_receipt_parts(&self.selected_call_targets, &key)
                {
                    self.replay_in_consuming_capture(analyzer, &reads, preparation.as_ref());
                }
            }
            true
        } else {
            false
        }
    }

    fn contains_selected_batch(&self, file: &ProjectFile, ranges: &[Range]) -> bool {
        let Some(selected) = self.selected_call_batches.get(file) else {
            return false;
        };
        if selected.as_ref() != ranges {
            return false;
        }
        ranges.iter().all(|range| {
            self.selected_call_targets
                .get(&(file.clone(), *range))
                .is_some_and(|entry| {
                    entry
                        .selected_batch
                        .as_ref()
                        .is_some_and(|batch| Arc::ptr_eq(batch, selected))
                })
        })
    }

    fn evict_selected_batch(&mut self, file: &ProjectFile) {
        if let Some(selected) = self.selected_call_batches.remove(file) {
            for range in selected.iter() {
                let key = (file.clone(), *range);
                debug_assert!(
                    self.selected_call_targets.get(&key).is_none_or(|entry| {
                        entry
                            .selected_batch
                            .as_ref()
                            .is_none_or(|batch| Arc::ptr_eq(batch, &selected))
                    }),
                    "one file retains at most one selected batch"
                );
                if self.selected_call_targets.get(&key).is_some_and(|entry| {
                    entry
                        .selected_batch
                        .as_ref()
                        .is_some_and(|batch| Arc::ptr_eq(batch, &selected))
                }) {
                    self.selected_call_targets.remove(&key);
                }
            }
        }
    }

    fn retain_selected_batch(
        &mut self,
        file: &ProjectFile,
        ranges: &[Range],
        outcomes: Vec<CallTargetLookupOutcome>,
        preparation: Option<Arc<super::common::RequestReadState>>,
        reads: Arc<super::common::RequestReadState>,
        cancellation: Option<&CancellationToken>,
    ) {
        if cancellation.is_some_and(CancellationToken::is_cancelled)
            || outcomes
                .iter()
                .any(|outcome| outcome.outcome.status == DefinitionLookupStatus::Cancelled)
        {
            return;
        }
        assert_eq!(ranges.len(), outcomes.len());
        self.evict_selected_batch(file);
        let selected: Arc<[Range]> = Arc::from(ranges);
        self.selected_call_batches
            .insert(file.clone(), Arc::clone(&selected));
        let entries = ranges
            .iter()
            .copied()
            .zip(outcomes)
            .map(|(range, value)| {
                (
                    range,
                    CallTargetEntry {
                        target: RequestMemoEntry {
                            value: Arc::new(value),
                            reads: Arc::clone(&reads),
                        },
                        preparation: preparation.clone(),
                        selected_batch: Some(Arc::clone(&selected)),
                        charge: None,
                    },
                )
            })
            .collect::<HashMap<_, _>>();
        self.selected_call_targets.extend(
            entries
                .into_iter()
                .map(|(range, entry)| ((file.clone(), range), entry)),
        );
    }

    /// Publish the local selected batch only when the batch completion and
    /// every preparation it consumed admit shared reuse, the entries share the
    /// one fill's receipts, and no answer is a request-only stop. A refused or
    /// mixed batch keeps its receipts in this query and publishes nothing.
    /// The query's own entries keep the published charge, so eviction from the
    /// shared map cannot release bytes this query still holds.
    fn publish_selected_batch(&mut self, file: &ProjectFile, ranges: &[Range]) {
        if language_for_file(file) != Language::Rust || !self.contains_selected_batch(file, ranges)
        {
            return;
        }
        // Inspect and price the retained entries by reference: admission and
        // the optional reservation both run before anything is copied.
        let charge = {
            let Some(shared) = self.shared_call_targets.as_ref() else {
                return;
            };
            let entries = ranges
                .iter()
                .map(|range| {
                    self.selected_call_targets
                        .get(&(file.clone(), *range))
                        .map(|entry| (*range, entry))
                })
                .collect::<Option<Vec<_>>>();
            let Some(entries) = entries else {
                return;
            };
            let first = entries[0].1;
            let homogeneous = entries.iter().all(|(_, entry)| {
                Arc::ptr_eq(&entry.target.reads, &first.target.reads)
                    && entry.preparation.as_ref().map(Arc::as_ptr)
                        == first.preparation.as_ref().map(Arc::as_ptr)
            });
            let reusable = entries.iter().all(|(_, entry)| {
                entry.receipts_admitted()
                    && !matches!(
                        entry.target.value.outcome.status,
                        DefinitionLookupStatus::Cancelled
                            | DefinitionLookupStatus::ExceededBudget(_)
                            | DefinitionLookupStatus::Unavailable
                    )
            });
            if !homogeneous || !reusable {
                return;
            }
            let Some(charge) = shared.insert_batch(file, ranges, &entries) else {
                return;
            };
            charge
        };
        for range in ranges {
            if let Some(entry) = self.selected_call_targets.get_mut(&(file.clone(), *range)) {
                entry.charge = Some(Arc::clone(&charge));
            }
        }
    }

    fn fill_selected_batch(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        ranges: &[Range],
        cancellation: Option<&CancellationToken>,
    ) {
        let (source, preparation) = self.capture_entry(analyzer, |_| {
            analyzer.indexed_source(file).map(Arc::<str>::from)
        });
        let Some(source) = source else {
            return;
        };
        #[cfg(any(test, feature = "test-support"))]
        if let Some(probe) = &self.target_lookup_probe {
            probe.fetch_add(
                u64::try_from(ranges.len()).unwrap_or(u64::MAX),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        let (outcomes, reads) = self.capture_entry(analyzer, |_| {
            let scope = AnalyzerQueryScope::new(analyzer);
            let requests = ranges
                .iter()
                .map(|range| request_for_callee_range(file, *range))
                .collect();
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
                let evidence = ExternalCalleeFileEvidence::default();
                let mut session = super::get_definition::ScalarCallTargetSession::new(analyzer);
                for (range, outcome) in ranges.iter().zip(&mut outcomes) {
                    *outcome = expand_python_call_target_identity(
                        analyzer,
                        file,
                        &ExternalCalleeSite {
                            source: &source,
                            tree: &tree,
                            callee_start_byte: range.start_byte,
                            file_evidence: &evidence,
                        },
                        outcome.clone(),
                        &mut session,
                    );
                }
            }
            outcomes
        });
        if let (Some(preparation), Some(reads)) = (preparation, reads) {
            self.retain_selected_batch(
                file,
                ranges,
                outcomes,
                Some(preparation),
                reads,
                cancellation,
            );
            if !cancellation.is_some_and(CancellationToken::is_cancelled) {
                self.publish_selected_batch(file, ranges);
            }
        }
    }

    fn resolved_call_target_with_memo(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_range: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<CallTargetLookupOutcome> {
        if let Some(value) = self.scalar_hit(analyzer, file, callee_range, cancellation) {
            return Some(value);
        }
        let (target, reads) = self.capture_entry(analyzer, |_| {
            Self::lookup_scalar(analyzer, file, callee_range, cancellation)
        });
        if let (Some(value), Some(reads)) = (&target, reads)
            && !cancellation.is_some_and(CancellationToken::is_cancelled)
            && value.outcome.status != DefinitionLookupStatus::Cancelled
        {
            self.retain_scalar_target(file, callee_range, value, reads);
        }
        target
    }

    fn scalar_hit(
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
            self.load_shared_scalar_call_target(analyzer, file, callee_range, cancellation);
        }
        let key = (file.clone(), callee_range);
        if let Some((value, reads, preparation)) =
            Self::entry_replay_parts(&self.call_targets, &key)
        {
            self.replay_in_consuming_capture(analyzer, &reads, preparation.as_ref());
            return Some(value);
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(probe) = &self.target_lookup_probe {
            probe.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        None
    }

    fn lookup_scalar(
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_range: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<CallTargetLookupOutcome> {
        let source = analyzer.indexed_source(file).map(Arc::<str>::from)?;
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut outcome = resolve_call_target_batch_with_source(
            analyzer,
            scope.token(),
            vec![request_for_callee_range(file, callee_range)],
            file.clone(),
            Arc::clone(&source),
            cancellation,
        )
        .into_iter()
        .next()?;
        if language_for_file(file) == Language::Python
            && let Some(tree) = parse_tree_for_language(file, Language::Python, &source)
        {
            let evidence = ExternalCalleeFileEvidence::default();
            let mut session = super::get_definition::ScalarCallTargetSession::new(analyzer);
            outcome = expand_python_call_target_identity(
                analyzer,
                file,
                &ExternalCalleeSite {
                    source: &source,
                    tree: &tree,
                    callee_start_byte: callee_range.start_byte,
                    file_evidence: &evidence,
                },
                outcome,
                &mut session,
            );
        }
        Some(outcome)
    }

    fn retain_scalar_target(
        &mut self,
        file: &ProjectFile,
        callee_range: Range,
        value: &CallTargetLookupOutcome,
        reads: Arc<super::common::RequestReadState>,
    ) {
        let mut entry = CallTargetEntry {
            target: RequestMemoEntry {
                value: Arc::new(value.clone()),
                reads,
            },
            preparation: None,
            selected_batch: None,
            charge: None,
        };
        // A current-request-only refusal keeps its value and receipt
        // locally and publishes nothing; a shared site entry replays only
        // this one site's own work. The published charge stays with the
        // query's own entry too, so shared eviction cannot release bytes
        // this query still holds.
        if language_for_file(file) == Language::Rust
            && entry.receipts_admitted()
            && !matches!(
                entry.target.value.outcome.status,
                DefinitionLookupStatus::ExceededBudget(_) | DefinitionLookupStatus::Unavailable
            )
            && let Some(shared) = &self.shared_call_targets
            && let Some(charge) = shared.insert_site(file, callee_range, entry.clone())
        {
            entry.charge = Some(charge);
        }
        self.call_targets
            .insert((file.clone(), callee_range), entry);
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
    /// Reads and completion are forwarded to the enclosing query. The returned
    /// identity alone does not certify that the captured reads were complete.
    pub fn resolved_external_call_dispatch(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        call_span: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<ResolverOwnedExternalCallDispatch> {
        self.with_read_capture(analyzer, |cache| {
            cache
                .resolved_external_call_dispatch_with_memo(analyzer, file, call_span, cancellation)
                .and_then(|selection| selection.macro_call)
        })
    }

    /// Batch exact selector dispatches within one file. A chunk shares one
    /// receipt: if any read is incomplete, no site in that chunk proves an
    /// external identity. Individual lookup outcomes are never substituted.
    pub fn prefetch_complete_external_dispatches(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        spans: &[Range],
        cancellation: Option<&CancellationToken>,
    ) {
        for chunk in spans.chunks(MAX_CPP_DISPATCH_PREFETCH_SITES) {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return;
            }
            let previous = self.targeted_dispatch_session.take();
            let (session, preparation) = if let Some((_, entry)) =
                previous.filter(|(previous_file, _)| previous_file == file)
            {
                (Some(entry.value), Some(entry.reads))
            } else {
                self.capture_entry(analyzer, |_| {
                    let source = Arc::<str>::from(analyzer.indexed_source(file)?);
                    let mut session = CallRelationService::dispatch_session_retained_across_calls(
                        file.clone(),
                        source,
                    );
                    session.prepare_binding_syntax(analyzer, cancellation);
                    Some(session)
                })
            };
            let (Some(mut session), Some(preparation)) = (session, preparation) else {
                self.withhold_targeted_chunk(file, chunk);
                continue;
            };
            let (selections, reads) = self.capture_entry(analyzer, |_| {
                preparation.replay(analyzer);
                session.expect_calls(chunk.iter().copied());
                let scope = AnalyzerQueryScope::new(analyzer);
                let mut selections = Vec::with_capacity(chunk.len());
                for span in chunk {
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return None;
                    }
                    let lookup = session.dispatch_at_bounded(
                        analyzer,
                        scope.token(),
                        span,
                        100,
                        cancellation,
                    );
                    selections.push(CapturedExternalDispatch {
                        macro_call: lookup.resolver_owned_external_call(),
                        static_call: lookup.resolver_proven_static_external_call(),
                        complete: false,
                        ambiguity: lookup.selector_ambiguity(),
                        proven_workspace: lookup.proves_workspace_target()
                            || lookup.proves_adjudicated_local_value(),
                        boundary_names: lookup.selector_boundary_names(),
                        unknown: lookup.selector_unknown() || {
                            #[cfg(any(test, feature = "test-support"))]
                            {
                                SELECTOR_UNKNOWN_SITE.with(|site| site.get() == Some(*span))
                            }
                            #[cfg(not(any(test, feature = "test-support")))]
                            {
                                false
                            }
                        },
                    });
                }
                if matches!(&session.parse, CallDispatchParse::Ready(Err(_))) {
                    return None;
                }
                Some(selections)
            });
            // Resolver outcomes belong to the just-captured chunk. Retain only
            // the source and prepared syntax across independently receipted batches.
            session.expected_calls.clear();
            session.callee_outcomes.clear();
            session.discard_prefetched();
            session.special_dispatch_memos = SpecialDispatchMemos::default();
            if preparation
                .admitted()
                .is_some_and(|reads| reads.is_complete(analyzer))
                && !matches!(&session.parse, CallDispatchParse::Ready(Err(_)))
                && !cancellation.is_some_and(CancellationToken::is_cancelled)
            {
                self.targeted_dispatch_session = Some((
                    file.clone(),
                    RequestMemoEntry {
                        value: session,
                        reads: preparation,
                    },
                ));
            }
            let (Some(selections), Some(reads)) = (selections, reads) else {
                self.withhold_targeted_chunk(file, chunk);
                continue;
            };
            let complete = reads
                .admitted()
                .is_some_and(|reads| reads.is_complete(analyzer));
            for (span, mut selection) in chunk.iter().zip(selections) {
                selection.complete = complete && !selection.unknown;
                // The latest chunk decision for a span replaces an earlier one.
                self.withheld_external_dispatches
                    .remove(&(file.clone(), *span));
                self.targeted_dispatches.insert(
                    (file.clone(), *span),
                    RequestMemoEntry {
                        value: selection,
                        reads: Arc::clone(&reads),
                    },
                );
            }
        }
    }

    fn withhold_targeted_chunk(&mut self, file: &ProjectFile, chunk: &[Range]) {
        for span in chunk {
            let key = (file.clone(), *span);
            self.targeted_dispatches.remove(&key);
            self.withheld_external_dispatches.insert(key);
        }
    }

    /// Release the scalar session an external callee selector opened for `file`.
    pub fn release_untargeted_external_session(&mut self, file: &ProjectFile) {
        self.call_dispatch_sessions.remove(file);
    }

    /// Close the targeted selector's file window and discard unconsumed sites.
    pub fn release_targeted_external_session(&mut self) {
        self.targeted_dispatch_session = None;
        self.targeted_dispatches.clear();
        self.withheld_external_dispatches.clear();
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn targeted_dispatch_count_for_test(&self) -> usize {
        self.targeted_dispatches.len() + self.withheld_external_dispatches.len()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn has_prepared_external_session_for_test(&self, file: &ProjectFile) -> bool {
        self.targeted_dispatch_session
            .as_ref()
            .is_some_and(|(prepared, _)| prepared == file)
    }

    /// A static external function with complete site-specific reads.
    pub fn complete_external_call_dispatch(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        call_span: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<ResolverOwnedExternalCallDispatch> {
        self.complete_external_dispatch_selection(analyzer, file, call_span, cancellation)?
            .static_call
    }

    /// A macro dispatch meeting the original resolved-status and receipt requirements.
    pub fn complete_macro_external_call_dispatch(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        call_span: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<ResolverOwnedExternalCallDispatch> {
        self.complete_external_dispatch_selection(analyzer, file, call_span, cancellation)?
            .macro_call
    }

    /// Resolve a targeted selector while surfacing site-level uncertainty.
    pub fn targeted_external_call_dispatch(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        call_span: Range,
        cancellation: Option<&CancellationToken>,
        macro_call: bool,
        target_names: &HashSet<String>,
    ) -> Option<ResolverOwnedExternalCallDispatch> {
        self.targeted_external_call_dispatch_with_exclusion(
            analyzer,
            file,
            call_span,
            cancellation,
            macro_call,
            target_names,
        )
        .0
    }

    /// Also report a proven different workspace or named external target.
    pub fn targeted_external_call_dispatch_with_exclusion(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        call_span: Range,
        cancellation: Option<&CancellationToken>,
        macro_call: bool,
        target_names: &HashSet<String>,
    ) -> (Option<ResolverOwnedExternalCallDispatch>, bool) {
        let key = (file.clone(), call_span);
        // Entries stay until the file window closes, so every row naming the
        // same call span gets the chunk's decision regardless of row order.
        let withheld = self.withheld_external_dispatches.contains(&key);
        let cached = self
            .targeted_dispatches
            .get(&key)
            .map(|entry| (entry.value.clone(), entry.reads.clone()));
        let (selection, receipt_complete) = if withheld {
            (None, false)
        } else if let Some((selection, reads)) = cached {
            // The chunk receipt was certified at prefetch time. Replay it into
            // this consuming capture once, rather than rebuilding it per row.
            let previous = self.consuming_capture;
            self.consuming_capture = analyzer
                .current_thread_read_ledger()
                .map(|ledger| ledger.capture_identity().0);
            self.replay_in_consuming_capture(analyzer, &reads, None);
            self.consuming_capture = previous;
            (Some(selection), true)
        } else {
            let (selection, reads) = self.capture_entry(analyzer, |cache| {
                cache.resolved_external_call_dispatch_with_memo(
                    analyzer,
                    file,
                    call_span,
                    cancellation,
                )
            });
            let complete = reads
                .as_ref()
                .and_then(|reads| reads.admitted())
                .is_some_and(|reads| reads.is_complete(analyzer));
            (selection, complete)
        };
        let complete = selection
            .as_ref()
            .is_some_and(|selection| selection.complete && !selection.unknown)
            && receipt_complete
            && !cancellation.is_some_and(CancellationToken::is_cancelled);
        if !complete {
            analyzer.record_query_incomplete(
                crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "targeted external call dispatch is incomplete".into(),
                ),
            );
            return (None, false);
        }
        let selection = selection.expect("complete dispatch has a selection");
        if selection
            .ambiguity
            .as_ref()
            .is_some_and(|ambiguity| ambiguity.may_match(target_names))
        {
            analyzer.record_query_incomplete(
                crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "targeted external call dispatch is ambiguous".into(),
                ),
            );
            return (None, false);
        }
        let ambiguity_excludes = selection
            .ambiguity
            .as_ref()
            .is_some_and(|ambiguity| !ambiguity.may_match(target_names));
        let different_boundary = !selection.boundary_names.is_empty()
            && !target_names.is_empty()
            && selection
                .boundary_names
                .iter()
                .all(|name| !target_names.contains(name));
        let selected = if macro_call {
            selection.macro_call
        } else {
            selection.static_call
        };
        if selected.is_none() && !selection.boundary_names.is_empty() && !different_boundary {
            analyzer.record_query_incomplete(
                crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "targeted external boundary has no exact call proof".into(),
                ),
            );
        }
        (
            selected,
            selection.proven_workspace || different_boundary || ambiguity_excludes,
        )
    }

    fn complete_external_dispatch_selection(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        call_span: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<CapturedExternalDispatch> {
        let (selection, reads) = self.capture_entry(analyzer, |cache| {
            cache.resolved_external_call_dispatch_with_memo(analyzer, file, call_span, cancellation)
        });
        let selection = selection?;
        if cancellation.is_some_and(CancellationToken::is_cancelled)
            || !reads?.admitted()?.is_complete(analyzer)
            || !selection.complete
        {
            return None;
        }
        Some(selection)
    }

    fn resolved_external_call_dispatch_with_memo(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        call_span: Range,
        cancellation: Option<&CancellationToken>,
    ) -> Option<CapturedExternalDispatch> {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let key = (file.clone(), call_span);
        if let Some(dispatch) = self.call_dispatches.get(&key) {
            return Some(dispatch.replay(analyzer));
        }
        let session = self.call_dispatch_sessions.remove(file);
        let (mut session, preparation) = if let Some(entry) = session {
            (Some(entry.value), Some(entry.reads))
        } else {
            let (prepared, deferred) =
                crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(analyzer, || {
                    self.capture_entry(analyzer, |_| {
                        let source = Arc::<str>::from(analyzer.indexed_source(file)?);
                        let mut session =
                            CallRelationService::dispatch_session_retained_across_calls(
                                file.clone(),
                                source,
                            );
                        session.prepare_binding_syntax(analyzer, cancellation);
                        Some(session)
                    })
                });
            if prepared.0.is_none() || prepared.1.is_none() {
                deferred.replay(analyzer);
            }
            prepared
        };
        let mut session = session.take()?;
        if let Ok(index) = session
            .binding_cpp_calls
            .binary_search(&(call_span.start_byte, call_span.end_byte))
        {
            let chunk = index / MAX_CPP_DISPATCH_PREFETCH_SITES;
            if session.binding_cpp_receipts[chunk].is_none() {
                let start = chunk * MAX_CPP_DISPATCH_PREFETCH_SITES;
                let end =
                    (start + MAX_CPP_DISPATCH_PREFETCH_SITES).min(session.binding_cpp_calls.len());
                let spans = session.binding_cpp_calls[start..end].to_vec();
                let ((_, receipt), deferred) =
                    crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                        analyzer,
                        || {
                            self.capture_entry(analyzer, |_| {
                                let scope = AnalyzerQueryScope::new(analyzer);
                                session.prefetch_cpp_spans(
                                    analyzer,
                                    scope.token(),
                                    spans,
                                    None,
                                    100,
                                    cancellation,
                                    CallRelationWork::default(),
                                );
                                #[cfg(any(test, feature = "test-support"))]
                                if CPP_CHUNK_FAILURE.with(|slot| slot.replace(false)) {
                                    analyzer.record_query_incomplete(
                                        crate::analyzer::QueryReadIncomplete::StoreFailure(
                                            brokk_bifrost_store_api::error::StoreError::new(
                                                "injected C++ chunk failure",
                                            ),
                                        ),
                                    );
                                }
                            })
                        },
                    );
                let Some(receipt) = receipt else {
                    if let Some(preparation) = &preparation {
                        preparation.replay(analyzer);
                    }
                    deferred.replay(analyzer);
                    return None;
                };
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    if let Some(preparation) = &preparation {
                        preparation.replay(analyzer);
                    }
                    deferred.replay(analyzer);
                    return None;
                }
                session.binding_cpp_receipts[chunk] = Some(receipt);
            }
        }
        let (dispatch, reads) = self.capture_entry(analyzer, |_| {
            if let Some(preparation) = &preparation {
                preparation.replay(analyzer);
            }
            if let Ok(index) = session
                .binding_cpp_calls
                .binary_search(&(call_span.start_byte, call_span.end_byte))
            {
                let chunk = index / MAX_CPP_DISPATCH_PREFETCH_SITES;
                session.binding_cpp_receipts[chunk]
                    .as_ref()
                    .expect("prefetched chunk receipt")
                    .replay(analyzer);
            }
            let query_scope = AnalyzerQueryScope::new(analyzer);
            let lookup = session.dispatch_at_bounded(
                analyzer,
                query_scope.token(),
                &call_span,
                100,
                cancellation,
            );
            CapturedExternalDispatch {
                macro_call: lookup.resolver_owned_external_call(),
                static_call: lookup.resolver_proven_static_external_call(),
                complete: false,
                unknown: lookup.selector_unknown(),
                ambiguity: lookup.selector_ambiguity(),
                proven_workspace: lookup.proves_workspace_target()
                    || lookup.proves_adjudicated_local_value(),
                boundary_names: lookup.selector_boundary_names(),
            }
        });
        let mut dispatch = dispatch;
        dispatch.complete = !dispatch.unknown
            && reads
                .as_ref()
                .and_then(|r| r.admitted())
                .is_some_and(|r| r.is_complete(analyzer))
            && preparation
                .as_ref()
                .and_then(|r| r.admitted())
                .is_some_and(|r| r.is_complete(analyzer))
            && !matches!(&session.parse, CallDispatchParse::Ready(Err(_)));
        if !cancellation.is_some_and(CancellationToken::is_cancelled)
            && !matches!(&session.parse, CallDispatchParse::Ready(Err(_)))
            && let (Some(reads), Some(preparation)) = (reads, preparation)
        {
            // Per-site outcomes live in call_dispatches; keep only source and syntax here.
            session.callee_outcomes.clear();
            self.call_dispatch_sessions.insert(
                file.clone(),
                RequestMemoEntry {
                    value: session,
                    reads: preparation,
                },
            );
            #[cfg(any(test, feature = "test-support"))]
            SCALAR_DISPATCH_SESSION_HIGH_WATER
                .with(|peak| peak.set(peak.get().max(self.call_dispatch_sessions.len())));
            self.call_dispatches.insert(
                key,
                RequestMemoEntry {
                    value: dispatch.clone(),
                    reads,
                },
            );
        }
        Some(dispatch)
    }

    /// Adopt the shared independently captured receipt of one exact site. A
    /// selected batch never stands in for a scalar site (#16206).
    fn load_shared_scalar_call_target(
        &mut self,
        _analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        range: Range,
        cancellation: Option<&CancellationToken>,
    ) {
        if language_for_file(file) != Language::Rust
            || cancellation.is_some_and(CancellationToken::is_cancelled)
        {
            return;
        }
        let entry = self
            .shared_call_targets
            .as_ref()
            .and_then(|cache| cache.get_site(file, range));
        if let Some(entry) = entry {
            self.call_targets.insert((file.clone(), range), entry);
        }
    }

    /// Adopt a shared exact singleton receipt for one native refinement site.
    /// A singleton batch has no peer, so its receipt is that one site's own
    /// work; a shared per-site entry is the same thing captured on demand.
    fn load_shared_singleton_call_target(
        &mut self,
        _analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        range: Range,
        cancellation: Option<&CancellationToken>,
    ) {
        if language_for_file(file) != Language::Rust
            || cancellation.is_some_and(CancellationToken::is_cancelled)
        {
            return;
        }
        let entry = self
            .shared_call_targets
            .as_ref()
            .and_then(|cache| cache.get_site(file, range))
            .or_else(|| {
                self.shared_call_targets
                    .as_ref()
                    .and_then(|cache| cache.get_singleton_batch(file, range))
            });
        if let Some(entry) = entry {
            self.call_targets.insert((file.clone(), range), entry);
        }
    }

    /// Add one complete request set's entries to the query-local selected
    /// namespace while keeping each site's own receipt.
    ///
    /// `entries` are the receipts this request may consume: earlier
    /// independently captured per-site results and this request's remainder
    /// batch. A multi-site batch is never relabelled as a smaller set, and the
    /// mixed group is never published to the shared cache.
    fn assemble_selected_batch(
        &mut self,
        file: &ProjectFile,
        ranges: &[Range],
        entries: HashMap<Range, CallTargetEntry>,
    ) {
        if ranges.is_empty() || self.contains_selected_batch(file, ranges) {
            return;
        }
        if ranges.iter().any(|range| !entries.contains_key(range)) {
            return;
        }
        self.evict_selected_batch(file);
        let selected: Arc<[Range]> = Arc::from(ranges);
        self.selected_call_batches
            .insert(file.clone(), Arc::clone(&selected));
        for (range, mut entry) in entries {
            entry.selected_batch = Some(Arc::clone(&selected));
            self.selected_call_targets
                .insert((file.clone(), range), entry);
        }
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
        let analyzer = workspace.analyzer();
        self.with_read_capture(analyzer, |cache| {
            let mut files = HashMap::<ProjectFile, Vec<Range>>::default();
            for (file, range) in candidates {
                files.entry(file).or_default().push(range);
            }
            cache.prefetch_selected_sets_with_memo(workspace, files, cancellation)
        })
    }

    /// Prefetch the binding step's remainder after validating this selector's
    /// local memo. Its earlier source-exact Shape set already owns its reads,
    /// so each site keeps the receipt it was captured with.
    pub fn prefetch_missing_selected_call_targets(
        &mut self,
        workspace: &crate::analyzer::WorkspaceAnalyzer,
        candidates: impl IntoIterator<Item = (ProjectFile, Range)>,
        cancellation: Option<&CancellationToken>,
    ) -> brokk_bifrost_store_api::error::Result<()> {
        let analyzer = workspace.analyzer();
        self.with_read_capture(analyzer, |cache| {
            let mut requested = HashMap::<ProjectFile, Vec<Range>>::default();
            for (file, range) in candidates {
                requested.entry(file).or_default().push(range);
            }
            let mut files = requested.into_iter().collect::<Vec<_>>();
            files.sort_by(|a, b| a.0.cmp(&b.0));
            for (_, ranges) in &mut files {
                ranges.sort();
                ranges.dedup();
            }
            files.retain(|(_, ranges)| !ranges.is_empty());
            let mut remainder = HashMap::<ProjectFile, Vec<Range>>::default();
            let mut complete = Vec::new();
            for (file, ranges) in files {
                if cache.contains_selected_batch(&file, &ranges)
                    || cache.replay_selected_batch(analyzer, &file, &ranges, cancellation)
                {
                    continue;
                }
                // Only an independently captured per-site result covers a
                // requested site. A shape batch shares one receipt across its
                // callees, so a filtered survivor is resolved again instead of
                // relabelling that multi-site receipt as the smaller set.
                let mut missing = Vec::new();
                let mut covered = Vec::new();
                for range in &ranges {
                    let key = (file.clone(), *range);
                    let entry = cache.call_targets.get(&key).or_else(|| {
                        cache.selected_call_targets.get(&key).filter(|entry| {
                            CallBindingCache::entry_is_captured_for_one_site(entry, *range)
                        })
                    });
                    match entry {
                        Some(entry) => covered.push((*range, entry.clone())),
                        None => missing.push(*range),
                    }
                }
                complete.push((file.clone(), ranges, covered));
                if !missing.is_empty() {
                    remainder.insert(file, missing);
                }
            }
            if !remainder.is_empty() {
                cache.prefetch_selected_sets_with_memo(
                    workspace,
                    remainder.clone(),
                    cancellation,
                )?;
            }
            // The binding step consumes the complete request set. A prefetch
            // that already retained exactly that set needs no assembly, so
            // skip it before copying anything; otherwise join the per-site
            // entries with the remainder batch's entries by key, one step per
            // range.
            for (file, ranges, covered) in complete {
                if cache.contains_selected_batch(&file, &ranges) {
                    continue;
                }
                let mut entries = HashMap::default();
                for (range, entry) in covered {
                    #[cfg(test)]
                    note_assembly_range_step_for_test();
                    entries.insert(range, entry);
                }
                if let Some(missing) = remainder.get(&file) {
                    let retained = cache.contains_selected_batch(&file, missing);
                    for range in missing {
                        #[cfg(test)]
                        note_assembly_range_step_for_test();
                        if !retained || entries.contains_key(range) {
                            continue;
                        }
                        if let Some(entry) =
                            cache.selected_call_targets.get(&(file.clone(), *range))
                        {
                            entries.insert(*range, entry.clone());
                        }
                    }
                }
                cache.assemble_selected_batch(&file, &ranges, entries);
            }
            Ok(())
        })
    }

    /// Resolve and retain the given per-file selected sets. Each file keeps
    /// one exact batch with its own complete receipt pair.
    fn prefetch_selected_sets_with_memo(
        &mut self,
        workspace: &crate::analyzer::WorkspaceAnalyzer,
        files: HashMap<ProjectFile, Vec<Range>>,
        cancellation: Option<&CancellationToken>,
    ) -> brokk_bifrost_store_api::error::Result<()> {
        let analyzer = workspace.analyzer();
        let mut files = files.into_iter().collect::<Vec<_>>();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, ranges) in &mut files {
            ranges.sort();
            ranges.dedup();
        }
        files.retain(|(_, ranges)| !ranges.is_empty());
        files.retain(|(file, ranges)| {
            !self.replay_selected_batch(analyzer, file, ranges, cancellation)
        });
        let uncancelled = CancellationToken::default();
        let token = cancellation.unwrap_or(&uncancelled);
        let semantic_model_input =
            crate::analyzer::semantic_model::SemanticModelInput::capture(analyzer);
        let mut languages = HashSet::default();
        let mut handled_by_provider = HashSet::default();
        for (file, _) in &files {
            if languages.insert(file.language())
                && let Some(support) =
                    language_support_for_hook(file.language(), "prefetch_selected_call_targets")
                && let Some(result) = support.prefetch_selected_call_targets(
                    workspace,
                    &files,
                    token,
                    semantic_model_input.clone(),
                )
            {
                #[cfg(any(test, feature = "test-support"))]
                let result = if PREFETCH_HAND_BACK_FAILURE.with(|slot| slot.replace(false)) {
                    assert!(
                        !self.selected_call_targets.is_empty(),
                        "a batch must be imported before the injected failure"
                    );
                    Err(brokk_bifrost_store_api::error::StoreError::new(
                        "injected prefetch handback failure",
                    ))
                } else {
                    result
                };
                for (file, answer) in super::common::memo_store_result(analyzer, result)? {
                    #[cfg(any(test, feature = "test-support"))]
                    let (answer, inject_stop) = {
                        let mut answer = answer;
                        let mode = PREFETCH_TEST_ANSWER
                            .with(|slot| slot.replace(PrefetchTestAnswer::PassThrough));
                        match mode {
                            PrefetchTestAnswer::UnavailableSource => {
                                answer.source_available = false
                            }
                            PrefetchTestAnswer::TruncatedTargets => {
                                answer.targets.pop();
                            }
                            PrefetchTestAnswer::PassThrough
                            | PrefetchTestAnswer::OperationalStop => {}
                        }
                        (answer, mode == PrefetchTestAnswer::OperationalStop)
                    };
                    let index = files
                        .binary_search_by(|(candidate, _)| candidate.cmp(&file))
                        .expect("worker returned an unselected file");
                    let ranges = &files[index].1;
                    if answer.targets.len() != ranges.len()
                        || answer
                            .targets
                            .iter()
                            .zip(ranges)
                            .any(|((range, _), expected)| range != expected)
                    {
                        continue;
                    }
                    if !answer.source_available {
                        continue;
                    }
                    handled_by_provider.insert(index);
                    #[cfg(any(test, feature = "test-support"))]
                    if let Some(probe) = &self.target_lookup_probe {
                        probe.fetch_add(
                            u64::try_from(answer.targets.len()).unwrap_or(u64::MAX),
                            std::sync::atomic::Ordering::Relaxed,
                        );
                    }
                    // The worker already forwarded this receipt to the prefetch
                    // caller. Capture its retained copy behind an advisory
                    // boundary to avoid forwarding the same channels twice.
                    let ((_, reads), _) =
                        crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                            analyzer,
                            || {
                                self.capture_entry(analyzer, |_| {
                                answer.reads.replay(analyzer);
                                #[cfg(any(test, feature = "test-support"))]
                                if inject_stop {
                                    analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::ProofStopped {
                                        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(
                                            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable,
                                        ),
                                        scope: crate::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                                    });
                                }
                            })
                            },
                        );
                    let Some(reads) = reads else {
                        continue;
                    };
                    // The worker receipt already includes source preparation as
                    // well as the batch answers.
                    self.retain_selected_batch(
                        &file,
                        ranges,
                        answer
                            .targets
                            .into_iter()
                            .map(|(_, outcome)| outcome)
                            .collect(),
                        None,
                        reads,
                        cancellation,
                    );
                    if !cancellation.is_some_and(CancellationToken::is_cancelled) {
                        self.publish_selected_batch(&file, ranges);
                    }
                }
            }
        }
        for (index, (file, ranges)) in files.into_iter().enumerate() {
            if !handled_by_provider.contains(&index)
                && !self.contains_selected_batch(&file, &ranges)
            {
                self.fill_selected_batch(analyzer, &file, &ranges, cancellation);
            }
        }
        Ok(())
    }

    /// Return aggregate setup and candidate receipts while retaining each
    /// file's exact selected batch with its own complete receipt pair.
    ///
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
            files.entry(file).or_default().push(range);
        }
        let mut files = files.into_iter().collect::<Vec<_>>();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, ranges) in &mut files {
            ranges.sort();
            ranges.dedup();
        }
        // A merged-only hit cannot reconstruct the API's split receipt. A
        // different batch is recomputed with the complete selected set.
        if !files.is_empty()
            && files
                .iter()
                .all(|(file, ranges)| self.contains_selected_batch(file, ranges))
        {
            return None;
        }
        let mut setups = Vec::new();
        let mut unions = Vec::new();
        let mut batches = Vec::new();
        for (file, ranges) in files {
            let ((source, source_reads), preparation) = self.capture_entry(analyzer, |_| {
                QueryReadReceipt::capture(analyzer, || {
                    analyzer.indexed_source(&file).map(Arc::<str>::from)
                })
            });
            let source = source?;
            let preparation = preparation?;
            setups.push(source_reads);
            let support = language_support_for_hook(
                language_for_file(&file),
                "resolve_call_targets_with_receipts",
            )?;
            let (result, reads) = self.capture_entry(analyzer, |_| {
                let scope = AnalyzerQueryScope::new(analyzer);
                let requests = ranges
                    .iter()
                    .map(|range| request_for_callee_range(&file, *range))
                    .collect();
                let (mut outcomes, setup, union) = support.resolve_call_targets_with_receipts(
                    analyzer,
                    scope.token(),
                    requests,
                    file.clone(),
                    Arc::clone(&source),
                    cancellation,
                )?;
                let (_, expansion) = QueryReadReceipt::capture(analyzer, || {
                    if language_for_file(&file) == Language::Python
                        && let Some(tree) =
                            parse_tree_for_language(&file, Language::Python, &source)
                    {
                        let evidence = ExternalCalleeFileEvidence::default();
                        let mut session =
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
                                &mut session,
                            );
                        }
                    }
                });
                Some((outcomes, setup, union, expansion))
            });
            let (outcomes, setup, union, expansion) = result?;
            let reads = reads?;
            if cancellation.is_some_and(CancellationToken::is_cancelled)
                || outcomes
                    .iter()
                    .any(|outcome| outcome.outcome.status == DefinitionLookupStatus::Cancelled)
            {
                return None;
            }
            assert_eq!(ranges.len(), outcomes.len());
            setups.push(setup);
            unions.push(union);
            unions.push(expansion);
            batches.push((file, ranges, outcomes, preparation, reads));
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
        // Split receipts stay query-local: they are never shared, so a later
        // consumer cannot rebuild them from a merged-only entry.
        for (file, ranges, outcomes, preparation, reads) in batches {
            self.retain_selected_batch(
                &file,
                &ranges,
                outcomes,
                Some(preparation),
                reads,
                cancellation,
            );
        }
        Some((setup, union))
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
    last_fallback: Option<LastFallbackSyntax>,
}

struct LastFallbackSyntax {
    facts: Arc<FileFacts>,
    parsed: Arc<dyn ParsedTreeHandle>,
}

impl Default for CallSyntaxCache {
    fn default() -> Self {
        Self {
            files: super::common::query_read_memo(),
            last_fallback: None,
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
        start: usize,
        end: usize,
    ) -> Option<CallSiteSyntax> {
        self.facts(analyzer, file)
            .as_deref()
            .and_then(|facts| call_site_syntax_for_reference(facts, start, end))
    }

    fn fallback_tree(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        facts: &Arc<FileFacts>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Arc<dyn ParsedTreeHandle>, IncomingCallOmission> {
        if let Some(last) = &self.last_fallback
            && Arc::ptr_eq(&last.facts, facts)
        {
            return Ok(Arc::clone(&last.parsed));
        }
        let language = language_for_file(file);
        let Some(grammar) = parser_language_for_path(language, file.rel_path()) else {
            return Err(IncomingCallOmission::SyntaxUnavailable);
        };
        let flavor = parser_flavor_for_path(language, file.rel_path());
        let spec_id = match (language, flavor) {
            (_, crate::analyzer::ParserFlavor::Tsx) => "tsx:whole",
            (Language::Php, _) => "php:whole",
            (Language::Python, _) => "python:whole",
            (Language::JavaScript, _) => "javascript:whole",
            (Language::TypeScript, _) => "typescript:whole",
            (Language::Ruby, _) => "ruby:whole",
            _ => return Err(IncomingCallOmission::CallerUnavailable),
        };
        let uncancelled = CancellationToken::default();
        let cancellation = cancellation.unwrap_or(&uncancelled);
        let parsed = match parse_usage_candidate(
            analyzer,
            file,
            Ok(std::borrow::Cow::Borrowed(facts.source())),
            spec_id,
            ParseSpec::whole(&grammar),
            cancellation,
        ) {
            UsageCandidateParse::Parsed(parsed) => parsed,
            UsageCandidateParse::Omitted(_) => {
                return Err(IncomingCallOmission::SyntaxUnavailable);
            }
            UsageCandidateParse::Cancelled => return Err(IncomingCallOmission::Cancelled),
        };
        if cancellation.is_cancelled() {
            return Err(IncomingCallOmission::Cancelled);
        }
        self.last_fallback = Some(LastFallbackSyntax {
            facts: Arc::clone(facts),
            parsed: Arc::clone(&parsed),
        });
        Ok(parsed)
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
        // A field or other value holder is not the code a call runs, and its
        // enclosing class or function is not either (#23066). Only a callable
        // or class definition climbs, so a synthetic constructor still reaches
        // its owner.
        if (definition.is_callable() || definition.is_class())
            && let Some(callee) = nearest_call_relation_unit(analyzer, definition)
        {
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
    Cancelled,
    /// The hit is a named argument's label. It references the callee's
    /// parameter without being a call site, so dropping it costs the call
    /// relation nothing.
    KeywordLabel,
}

#[doc(hidden)]
#[derive(Debug)]
pub struct IncomingOmissionLocation {
    file: ProjectFile,
    start_byte: usize,
    end_byte: usize,
    facts: Arc<FileFacts>,
}

#[doc(hidden)]
pub fn project_incoming_call_hit(
    analyzer: &dyn IAnalyzer,
    syntax_cache: &mut CallSyntaxCache,
    target: &CodeUnit,
    hit: UsageHit,
    proof: UsageProof,
    cancellation: Option<&CancellationToken>,
) -> Result<CallSite, (IncomingCallOmission, Option<IncomingOmissionLocation>)> {
    let nearest = nearest_call_relation_unit(analyzer, hit.enclosing.clone());
    let facts = syntax_cache.facts(analyzer, &hit.file);
    let omission = |kind| {
        (
            kind,
            facts.as_ref().map(|facts| IncomingOmissionLocation {
                file: hit.file.clone(),
                start_byte: hit.start_offset,
                end_byte: hit.end_offset,
                facts: Arc::clone(facts),
            }),
        )
    };
    let Some(syntax) = facts
        .as_deref()
        .and_then(|facts| call_site_syntax_for_reference(facts, hit.start_offset, hit.end_offset))
    else {
        // A hit inside the target itself that has no call syntax is the
        // target's own declaration name, which is not a call candidate at
        // all: every function declaration produces exactly this hit, and
        // counting it as an unresolved candidate would fail every strict
        // incoming scan over a resolvable call.
        if nearest.as_ref() == Some(target) {
            return Err(omission(IncomingCallOmission::KeywordLabel));
        }
        let kind = if facts.as_ref().is_some_and(|facts| {
            range_is_call_keyword_label(facts, hit.start_offset, hit.end_offset)
        }) {
            IncomingCallOmission::KeywordLabel
        } else {
            IncomingCallOmission::SyntaxUnavailable
        };
        return Err(omission(kind));
    };
    let caller = match nearest {
        Some(caller) => caller,
        None => {
            let language = language_for_file(&hit.file);
            let Some(support) = language_support_for_hook(language, "file_scope_caller_enclosing")
            else {
                return Err(omission(IncomingCallOmission::CallerUnavailable));
            };
            if !support.allows_file_scope_caller_enclosing(&hit.file, &hit.enclosing) {
                return Err(omission(IncomingCallOmission::CallerUnavailable));
            }
            let facts = facts
                .as_ref()
                .expect("resolved call syntax has resident facts");
            let parsed = match syntax_cache.fallback_tree(analyzer, &hit.file, facts, cancellation)
            {
                Ok(parsed) => parsed,
                Err(error) => return Err(omission(error)),
            };
            let owned = support.call_node_is_file_initializer_owned(
                parsed.tree(),
                syntax.range,
                syntax.callee_range,
                cancellation,
            );
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(omission(IncomingCallOmission::Cancelled));
            }
            if !owned {
                return Err(omission(IncomingCallOmission::CallerUnavailable));
            }
            CodeUnit::file_scope(hit.file.clone())
        }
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
    let mut selected_batches = HashMap::default();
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
            let selected = group.iter().map(|(_, range)| *range).collect::<Vec<_>>();
            cache.prefetch_call_targets_in_file(
                analyzer,
                group[0].0,
                selected.iter().copied(),
                cancellation,
            );
            if let Some(batch) = cache.selected_call_batch(group[0].0, &selected) {
                selected_batches.insert(group[0].0.clone(), batch);
            }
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
        let matches_target = match cache.resolved_selected_call_target(
            analyzer,
            &site.file,
            site.callee_range,
            selected_batches.get(&site.file),
            cancellation,
        ) {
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
                complete_ambiguity = certain && resolution.ambiguous && resolution.fully_retained;
                (certain && resolution.proof == Some(UsageProof::Proven) && resolution.omitted == 0)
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
                    start_column: None,
                    end_column: None,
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
                    start_column: None,
                    end_column: None,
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
    locations: Vec<CallRelationDiagnosticLocation>,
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
            LocatedCallRelationDiagnostic::from(CallRelationDiagnosticPayload::IncomingOmitted {
                target: target.fq_name().to_string(),
                count: omitted,
            })
            .at_locations(locations),
            target.fq_name().to_string(),
        )
        .with_count(omitted),
    );
}

fn cpp_call_index(facts: &crate::analyzer::structural::FileFacts) -> Vec<(usize, usize)> {
    let mut calls = super::call_shape::call_site_ranges_in_file(facts)
        .into_iter()
        .map(|range| (range.start_byte, range.end_byte))
        .collect::<Vec<_>>();
    calls.sort_unstable();
    calls.dedup();
    calls
}

fn cpp_call_index_limited(
    facts: &crate::analyzer::structural::FileFacts,
    cap: usize,
) -> Option<Vec<(usize, usize)>> {
    let mut distinct = HashSet::default();
    for range in super::call_shape::call_site_ranges(facts) {
        #[cfg(any(test, feature = "test-support"))]
        if super::get_definition::test_support::cpp_omits_site(range.start_byte) {
            continue;
        }
        #[cfg(any(test, feature = "test-support"))]
        super::get_definition::test_support::record_cpp_index_visit();
        if distinct.insert((range.start_byte, range.end_byte)) && distinct.len() > cap {
            return None;
        }
    }
    let mut spans = distinct.into_iter().collect::<Vec<_>>();
    spans.sort_unstable();
    Some(spans)
}

fn cpp_lookup_cache_bytes(cache: &HashMap<(usize, usize), CallDispatchLookup>) -> usize {
    let mut bytes = brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
        (usize, usize),
        CallDispatchLookup,
    )>(cache.capacity());
    for lookup in cache.values() {
        bytes = bytes
            .saturating_add(brokk_bifrost_core::hash::allocated_vec_slot_bytes(
                &lookup.targets,
            ))
            .saturating_add(brokk_bifrost_core::hash::allocated_vec_slot_bytes(
                &lookup.boundaries,
            ))
            .saturating_add(brokk_bifrost_core::hash::allocated_vec_slot_bytes(
                &lookup.diagnostics,
            ))
            .saturating_add(brokk_bifrost_core::hash::allocated_vec_slot_bytes(
                &lookup.diagnostic_kinds,
            ));
        for target in &lookup.targets {
            bytes = bytes
                .saturating_add(target.definition.retained_bytes())
                .saturating_add(
                    target
                        .native_incomplete_source_reason
                        .as_ref()
                        .map_or(0, |s| s.len()),
                );
        }
        for boundary in &lookup.boundaries {
            bytes = bytes.saturating_add(match boundary {
                CallDispatchBoundaryKind::External {
                    callee_text,
                    normalized_static_owner,
                    external_callee_identity,
                    ..
                } => {
                    callee_text.as_ref().map_or(0, |s| s.len())
                        + normalized_static_owner.as_ref().map_or(0, |s| s.len())
                        + external_callee_identity
                            .as_ref()
                            .map_or(0, |identity| identity.retained_heap_bytes())
                }
                CallDispatchBoundaryKind::UnresolvedWithTarget {
                    callee_text,
                    normalized_static_owner,
                    ..
                } => callee_text.len() + normalized_static_owner.as_ref().map_or(0, |s| s.len()),
                CallDispatchBoundaryKind::UnresolvedReason(reason) => reason.len(),
                _ => 0,
            });
        }
        bytes = bytes.saturating_add(
            lookup
                .go_selector_member
                .as_ref()
                .map_or(0, |s| s.capacity()),
        );
        for diagnostic in &lookup.diagnostics {
            bytes = bytes.saturating_add(diagnostic.capacity());
        }
        for kind in &lookup.diagnostic_kinds {
            bytes = bytes.saturating_add(kind.len());
        }
        bytes = bytes.saturating_add(super::get_definition::call_evidence_retained_heap_bytes(
            &lookup.source_member_evidence,
            &None,
            &lookup.native_resolution,
            &lookup.model_member_selection,
            &lookup.exact_external_call,
            &None,
        ));
    }
    bytes
}

impl CalleeOutcomeCache {
    fn clear(&mut self) {
        *self = Self::default();
    }

    /// Keep cached outcomes live only within the outer request that produced
    /// them. A prepared session may resolve calls in separate requests, and a
    /// later request cannot verify request-pinned reads or header edits that
    /// did not advance the generation snapshot.
    fn ensure_outer_request(&mut self, request: Option<u64>) {
        if self.outer_request != request {
            self.clear();
            self.outer_request = request;
        }
    }

    fn ensure_snapshot_version(&mut self, version: (u64, u64)) {
        if self
            .snapshot_version
            .is_some_and(|previous| previous != version)
        {
            let outer_request = self.outer_request;
            self.clear();
            self.outer_request = outer_request;
        }
        self.snapshot_version = Some(version);
    }

    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::hash::allocated_table_slot_bytes;
        allocated_table_slot_bytes::<((usize, usize), RetainedCalleeOutcome)>(
            self.outcomes.capacity(),
        )
        .saturating_add(allocated_table_slot_bytes::<(usize, usize)>(
            self.prefetched.capacity(),
        ))
        .saturating_add(allocated_table_slot_bytes::<(
            (usize, usize),
            CompletedExpansion,
        )>(self.expansions.capacity()))
        .saturating_add(self.outcome_heap_bytes)
        .saturating_add(self.expansion_heap_bytes)
        .saturating_add(self.own_receipt_bytes)
    }

    fn expansion_bytes(expansion: &CompletedExpansion) -> usize {
        expansion.as_ref().map_or(0, |(proof, identity)| {
            proof
                .retained_heap_bytes()
                .saturating_add(identity.retained_heap_bytes())
        })
    }

    fn install_prefetched(&mut self, entries: Vec<PrefetchedOutcome>) {
        for (key, outcome, expansion) in entries {
            if let std::collections::hash_map::Entry::Vacant(entry) = self.outcomes.entry(key) {
                self.outcome_heap_bytes = self
                    .outcome_heap_bytes
                    .saturating_add(outcome.retained_heap_bytes());
                entry.insert(RetainedCalleeOutcome {
                    outcome,
                    reads: RetainedCalleeReads::External,
                });
                self.prefetched.insert(key);
                if let Some(expansion) = expansion {
                    self.expansion_heap_bytes = self
                        .expansion_heap_bytes
                        .saturating_add(Self::expansion_bytes(&expansion));
                    self.expansions.insert(key, expansion);
                }
            }
        }
    }

    fn discard_prefetched(&mut self) {
        self.expansions.clear();
        self.expansion_heap_bytes = 0;
        for key in self.prefetched.drain() {
            if let Some(old) = self.outcomes.remove(&key) {
                self.outcome_heap_bytes = self
                    .outcome_heap_bytes
                    .saturating_sub(old.outcome.retained_heap_bytes());
            }
        }
    }

    fn remove_stale_warm(&mut self, key: &(usize, usize)) {
        if let Some(old) = self.outcomes.remove(key) {
            debug_assert!(matches!(old.reads, RetainedCalleeReads::Warm { .. }));
            self.outcome_heap_bytes = self
                .outcome_heap_bytes
                .saturating_sub(old.outcome.retained_heap_bytes());
        }
    }

    fn entry_is_live(&self, key: &(usize, usize), lineage: Option<u64>) -> bool {
        self.outcomes
            .get(key)
            .is_some_and(|entry| match entry.reads {
                RetainedCalleeReads::External | RetainedCalleeReads::Own(_) => true,
                RetainedCalleeReads::Warm { lineage: existing } => lineage == Some(existing),
            })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_batch_outcomes(
        &mut self,
        callee_key: (usize, usize),
        batch: CallReferenceResolutionBatch,
        reads: crate::analyzer::i_analyzer::QueryReadReceipt,
        lineage_before: Option<u64>,
        lineage_after: Option<u64>,
        snapshot_stable: bool,
        cancellation: Option<&CancellationToken>,
    ) -> (Option<CallTargetLookupOutcome>, bool) {
        let cancelled =
            batch.cancelled || cancellation.is_some_and(CancellationToken::is_cancelled);
        let allowed = !cancelled
            && snapshot_stable
            && reads.reads_allow_request_replay()
            && (lineage_before.is_none() || lineage_before == lineage_after);
        let mut own = None;
        let mut inserts = Vec::new();
        for (range, outcome) in batch.resolved {
            let key = (range.start_byte, range.end_byte);
            let cacheable = allowed
                && !matches!(
                    outcome.outcome.status,
                    DefinitionLookupStatus::Cancelled
                        | DefinitionLookupStatus::Unavailable
                        | DefinitionLookupStatus::ExceededBudget(_)
                );
            let keep_first = self
                .outcomes
                .get(&key)
                .is_some_and(|entry| match entry.reads {
                    RetainedCalleeReads::Own(_) => true,
                    RetainedCalleeReads::External => false,
                    RetainedCalleeReads::Warm { lineage } => lineage_after == Some(lineage),
                });
            if key == callee_key {
                if cacheable && !keep_first {
                    inserts.push((key, outcome.clone()));
                }
                own = Some(outcome);
            } else if cacheable && !keep_first {
                inserts.push((key, outcome));
            }
        }
        if !inserts.is_empty() {
            let own_reads = if lineage_before.is_none() {
                let reads = Arc::new(reads);
                self.own_receipt_bytes = self
                    .own_receipt_bytes
                    .saturating_add(reads.retained_bytes());
                Some(reads)
            } else {
                None
            };
            for (key, outcome) in inserts {
                if let Some(old) = self.outcomes.remove(&key) {
                    self.outcome_heap_bytes = self
                        .outcome_heap_bytes
                        .saturating_sub(old.outcome.retained_heap_bytes());
                    self.prefetched.remove(&key);
                    if let Some(expansion) = self.expansions.remove(&key) {
                        self.expansion_heap_bytes = self
                            .expansion_heap_bytes
                            .saturating_sub(Self::expansion_bytes(&expansion));
                    }
                }
                self.outcome_heap_bytes = self
                    .outcome_heap_bytes
                    .saturating_add(outcome.retained_heap_bytes());
                self.outcomes.insert(
                    key,
                    RetainedCalleeOutcome {
                        outcome,
                        reads: match &own_reads {
                            Some(reads) => RetainedCalleeReads::Own(Arc::clone(reads)),
                            None => RetainedCalleeReads::Warm {
                                lineage: lineage_before.expect("warm fill has lineage"),
                            },
                        },
                    },
                );
            }
        }
        (own, cancelled)
    }
}

fn cpp_automatic_retained_bytes(
    spans: &Vec<(usize, usize)>,
    preparation: &crate::analyzer::i_analyzer::QueryReadReceipt,
    batches: &HashMap<usize, CppDispatchBatch>,
) -> usize {
    #[cfg(any(test, feature = "test-support"))]
    super::get_definition::test_support::record_cpp_retained_census();
    let mut heap = brokk_bifrost_store_api::cache_budget::RetainedHeap::default();
    heap.vec(spans);
    heap.add(std::mem::size_of_val(preparation));
    preparation.retained_heap(&mut heap);
    let mut bytes = brokk_bifrost_core::hash::allocated_table_slot_bytes::<(usize, CppDispatchBatch)>(
        batches.capacity(),
    );
    for batch in batches.values() {
        batch.receipt.retained_heap(&mut heap);
        bytes = bytes.saturating_add(cpp_lookup_cache_bytes(&batch.lookups));
    }
    heap.total().saturating_add(bytes)
}

impl Drop for CallDispatchSession {
    fn drop(&mut self) {
        self.record_lost_cpp_batch();
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static SKIP_CPP_DISPATCH_PREFETCH_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct SkipCppDispatchPrefetchForTest(bool);

#[cfg(any(test, feature = "test-support"))]
impl Drop for SkipCppDispatchPrefetchForTest {
    fn drop(&mut self) {
        SKIP_CPP_DISPATCH_PREFETCH_FOR_TEST.with(|flag| flag.set(self.0));
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn skip_cpp_dispatch_prefetch_for_test() -> SkipCppDispatchPrefetchForTest {
    SkipCppDispatchPrefetchForTest(
        SKIP_CPP_DISPATCH_PREFETCH_FOR_TEST.with(|flag| flag.replace(true)),
    )
}

impl CallDispatchSession {
    fn wants_binding_receipt(&self, has_capture: bool) -> bool {
        has_capture && self.language == Language::Rust
    }

    pub(crate) fn record_lost_cpp_batch(&self) {
        if let (Some(loss), CppAutomaticPrefetch::Ready { .. }) =
            (&self.cpp_batch_loss, &self.cpp_automatic)
        {
            loss.record(&self.file);
        }
    }

    /// Attach the request owner that records lost automatic batches.
    #[doc(hidden)]
    pub fn track_cpp_batch_loss(&mut self, loss: CppDispatchBatchLoss) {
        self.cpp_batch_loss = Some(loss);
    }

    fn prepare_binding_syntax(
        &mut self,
        analyzer: &dyn IAnalyzer,
        cancellation: Option<&CancellationToken>,
    ) {
        if self.language != Language::None && matches!(self.parse, CallDispatchParse::Uninitialized)
        {
            self.parse = CallDispatchParse::Ready(CallDispatchSyntax::parse(
                analyzer,
                &self.file,
                self.language,
                &self.exact_source,
                cancellation,
            ));
        }
        if self.language == Language::Cpp {
            self.binding_cpp_active = true;
            if let Some(facts) = analyzer
                .structural_fact_providers()
                .into_iter()
                .find_map(|provider| provider.structural_facts(&self.file))
                && facts.source_identity()
                    == ContentIdentity::hash_bytes(self.exact_source.as_bytes())
            {
                // One span-only arena walk per prepared file. Full call-shape
                // reports are unnecessary for dispatch; each demanded chunk
                // resolves only its own at-most-1024 structured call spans.
                self.binding_cpp_calls = cpp_call_index(&facts);
                self.binding_cpp_receipts = vec![
                    None;
                    self.binding_cpp_calls
                        .len()
                        .div_ceil(MAX_CPP_DISPATCH_PREFETCH_SITES)
                ];
            }
        }
    }

    /// Uses the already prepared source snapshot; no per-call file parse or
    /// import-binder walk is needed for namespace mutation authority.
    pub(crate) fn js_ts_nested_module_root(
        &self,
        span: &Range,
    ) -> Option<Option<(String, String)>> {
        if !matches!(self.language, Language::JavaScript | Language::TypeScript) {
            return Some(None);
        }
        let CallDispatchParse::Ready(Ok(Some(syntax))) = &self.parse else {
            return None;
        };
        brokk_bifrost_js_ts::syntax::nested_module_call_root(
            syntax.primary().root_node(),
            &self.exact_source,
            span.start_byte,
            span.end_byte,
            syntax.js_ts_imports()?,
        )
    }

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
        self.callee_outcomes.ensure_outer_request(
            crate::analyzer::i_analyzer::current_outer_request().map(|request| request.id()),
        );
        self.callee_outcomes.install_prefetched(prefetched.outcomes);
    }

    pub(crate) fn discard_prefetched(&mut self) {
        self.callee_outcomes.discard_prefetched();
    }

    /// Conservative live footprint of this prepared file dispatch session.
    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        let automatic = match &self.cpp_automatic {
            CppAutomaticPrefetch::Ready { retained_bytes, .. } => *retained_bytes,
            _ => 0,
        };
        self.retained_syntax_bytes()
            .saturating_add(self.special_dispatch_memos.named_retained_bytes())
            .saturating_add(self.special_dispatch_memos.session_retained_bytes())
            .saturating_add(automatic)
            .saturating_add(cpp_lookup_cache_bytes(&self.cpp_dispatch_cache))
            .saturating_add(self.callee_outcomes.retained_bytes())
    }

    pub(crate) fn retained_syntax_bytes(&self) -> usize {
        crate::analyzer::tree_sitter_analyzer::prepared_syntax_retained_bytes(
            self.exact_source.len(),
        )
        .saturating_add(self.file.retained_bytes())
        .saturating_add(match &self.parse {
            CallDispatchParse::Ready(Ok(Some(CallDispatchSyntax::Session {
                js_ts_imports: Some(imports),
                ..
            }))) => brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(
                imports.as_ref(),
            ),
            _ => 0,
        })
    }

    pub(crate) fn discard_optional_special_memos(&mut self) {
        self.special_dispatch_memos.discard_optional();
    }

    pub(crate) fn discard_optional_retention(&mut self) {
        self.callee_outcomes.clear();
        self.discard_optional_special_memos();
        if matches!(&self.cpp_automatic, CppAutomaticPrefetch::Ready { .. }) {
            self.record_lost_cpp_batch();
            self.cpp_automatic = CppAutomaticPrefetch::Unavailable;
        }
    }

    /// Batch a small complete file once per candidate limit. Operationally
    /// failed fills are delivered once and never retained or retried.
    fn prefetch_cpp_dispatches(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        current_span: &Range,
        max_candidates: usize,
        cancellation: Option<&CancellationToken>,
        source_work: CallRelationWork,
    ) -> Option<CallDispatchLookup> {
        use super::common::{QueryMemoOwner, capture_mutable_memo_reads};
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        let state = std::mem::replace(&mut self.cpp_automatic, CppAutomaticPrefetch::Unavailable);
        let (spans, preparation, mut batches, retained_bytes) = match state {
            CppAutomaticPrefetch::Unavailable => return None,
            CppAutomaticPrefetch::Ready {
                spans,
                preparation,
                batches,
                retained_bytes,
            } => (spans, preparation, batches, retained_bytes),
            CppAutomaticPrefetch::NotTried => {
                #[cfg(any(test, feature = "test-support"))]
                let cap = super::get_definition::test_support::cpp_prefetch_cap(
                    MAX_CPP_AUTOMATIC_PREFETCH_SITES,
                );
                #[cfg(not(any(test, feature = "test-support")))]
                let cap = MAX_CPP_AUTOMATIC_PREFETCH_SITES;
                let mut index = None;
                let ((_, admitted), preparation) =
                    QueryReadReceipt::capture_deferred(analyzer, || {
                        capture_mutable_memo_reads(
                            QueryMemoOwner::DispatchPrefetch,
                            analyzer,
                            &mut index,
                            None,
                            |index| *index = None,
                            |index| {
                                *index = analyzer
                                    .structural_fact_providers()
                                    .into_iter()
                                    .find_map(|provider| provider.structural_facts(&self.file))
                                    .filter(|facts| {
                                        facts.source_identity()
                                            == ContentIdentity::hash_bytes(
                                                self.exact_source.as_bytes(),
                                            )
                                    })
                                    .and_then(|facts| cpp_call_index_limited(&facts, cap));
                                #[cfg(any(test, feature = "test-support"))]
                                super::get_definition::test_support::fail_cpp_index_if_requested(
                                    analyzer,
                                );
                            },
                        )
                    });
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    self.cpp_automatic = CppAutomaticPrefetch::NotTried;
                    return None;
                }
                let spans = index?;
                admitted.as_ref()?;
                let batches = HashMap::default();
                let retained_bytes = cpp_automatic_retained_bytes(&spans, &preparation, &batches);
                (spans, Box::new(preparation), batches, retained_bytes)
            }
        };
        let key = (current_span.start_byte, current_span.end_byte);
        if spans.binary_search(&key).is_err() {
            self.cpp_automatic = CppAutomaticPrefetch::Ready {
                spans,
                preparation,
                batches,
                retained_bytes,
            };
            return None;
        }
        preparation.replay(analyzer);
        if let Some(batch) = batches.get(&max_candidates) {
            batch.receipt.replay(analyzer);
            let answer = batch.lookups.get(&key).cloned().map(|mut lookup| {
                lookup.work.scanned_files = 0;
                lookup.work.scanned_source_bytes = 0;
                lookup
            });
            self.cpp_automatic = CppAutomaticPrefetch::Ready {
                spans,
                preparation,
                batches,
                retained_bytes,
            };
            return answer;
        }
        #[cfg(any(test, feature = "test-support"))]
        if !batches.is_empty() {
            self.cpp_limit_rebuilds += 1;
        }
        let ((answer, admitted), receipt) = QueryReadReceipt::capture_deferred(analyzer, || {
            capture_mutable_memo_reads(
                QueryMemoOwner::DispatchPrefetch,
                analyzer,
                self,
                None,
                |session| session.cpp_dispatch_cache.clear(),
                |session| {
                    session.prefetch_cpp_spans(
                        analyzer,
                        token,
                        spans.clone(),
                        Some(key),
                        max_candidates,
                        cancellation,
                        source_work,
                    );
                    session.cpp_dispatch_cache.get(&key).cloned()
                },
            )
        });
        receipt.replay(analyzer);
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            self.cpp_dispatch_cache = HashMap::default();
            self.cpp_automatic = CppAutomaticPrefetch::NotTried;
            return answer;
        }
        if admitted.is_none() || answer.is_none() {
            self.cpp_dispatch_cache = HashMap::default();
            return answer;
        }
        batches.insert(
            max_candidates,
            CppDispatchBatch {
                lookups: std::mem::take(&mut self.cpp_dispatch_cache),
                receipt,
            },
        );
        let retained_bytes = cpp_automatic_retained_bytes(&spans, &preparation, &batches);
        self.cpp_automatic = CppAutomaticPrefetch::Ready {
            spans,
            preparation,
            batches,
            retained_bytes,
        };
        answer
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn cpp_limit_rebuilds_for_test(&self) -> usize {
        self.cpp_limit_rebuilds
    }

    #[allow(clippy::too_many_arguments)]
    fn prefetch_cpp_spans(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        spans: Vec<(usize, usize)>,
        charged_span: Option<(usize, usize)>,
        max_candidates: usize,
        cancellation: Option<&CancellationToken>,
        source_work: CallRelationWork,
    ) {
        #[cfg(any(test, feature = "test-support"))]
        super::get_definition::test_support::record_dispatch_batch_size(&self.file, spans.len());
        let ranges = spans
            .iter()
            .map(|&(start_byte, end_byte)| Range {
                start_byte,
                end_byte,
                start_line: 0,
                end_line: 0,
            })
            .collect::<Vec<_>>();
        let syntax = match &self.parse {
            CallDispatchParse::Ready(Ok(Some(syntax))) => Some(syntax),
            _ => None,
        };
        let lookups = CallRelationService::dispatch_many_at_bounded_with_syntax(
            analyzer,
            token,
            &self.file,
            &ranges,
            Arc::clone(&self.exact_source),
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: 1,
                max_source_bytes: usize::MAX,
                max_candidates,
            },
            cancellation,
            syntax,
        );
        for (key, mut lookup) in spans.into_iter().zip(lookups) {
            // The batch shares one parse/source scan. The triggering call
            // owns that first source charge; later projections retain only
            // their per-call resolver work, matching the serial session.
            lookup.work.scanned_files = if Some(key) == charged_span {
                source_work.scanned_files
            } else {
                0
            };
            lookup.work.scanned_source_bytes = if Some(key) == charged_span {
                source_work.scanned_source_bytes
            } else {
                0
            };
            self.cpp_dispatch_cache.insert(key, lookup);
        }
    }

    /// Classify one exact call using the syntax already held by this session.
    /// This never initializes syntax or visits the procedure's semantic rows.
    pub(crate) fn is_field_callable(&self, call_span: &Range) -> Option<bool> {
        let CallDispatchParse::Ready(Ok(Some(syntax))) = &self.parse else {
            return None;
        };
        let Some(support) = language_support_for_hook(self.language, "field_callable_dispatch")
        else {
            return Some(false);
        };
        if !support.field_callable_dispatch() {
            return Some(false);
        }
        let tree = syntax.tree(call_span);
        let mut node = tree
            .root_node()
            .named_descendant_for_byte_range(call_span.start_byte, call_span.end_byte)?;
        loop {
            if node.start_byte() != call_span.start_byte || node.end_byte() != call_span.end_byte {
                return None;
            }
            if matches!(node.kind(), "call_expression" | "macro_invocation") {
                return Some(support.field_callable_syntax(node));
            }
            node = node.parent()?;
        }
    }

    /// Prepare the same source syntax for a supplied lookup that has no session.
    pub(crate) fn prepare_field_callable_syntax(
        &mut self,
        analyzer: &dyn IAnalyzer,
        cancellation: &CancellationToken,
        call_span: &Range,
    ) -> Result<Option<bool>, EmbeddedSyntaxStop> {
        self.prepare_binding_syntax(analyzer, Some(cancellation));
        match &self.parse {
            CallDispatchParse::Ready(Err(stop)) => Err(*stop),
            _ => Ok(self.is_field_callable(call_span)),
        }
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
            None,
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
        definition_session: Option<
            &mut (dyn super::get_definition::DefinitionDispatchSession + 'a),
        >,
        member_selection: Option<&crate::analyzer::semantic::DeferredMemberSelection>,
        macro_budget: Option<&mut crate::analyzer::semantic::SemanticBudget>,
        macro_proof_token: Option<QueryToken<'_>>,
        mut capture: Option<&mut CalleeBindingCapture>,
    ) -> CallDispatchLookup {
        if let Some(capture) = capture.as_mut() {
            capture.binding = None;
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            self.discard_optional_special_memos();
            return CallDispatchLookup {
                cancelled: true,
                ..CallDispatchLookup::default()
            };
        }
        let call_key = (call_span.start_byte, call_span.end_byte);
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
        self.callee_outcomes.ensure_outer_request(
            crate::analyzer::i_analyzer::current_outer_request().map(|request| request.id()),
        );

        if self.binding_cpp_active
            && max_candidates == 100
            && let Some(lookup) = self.cpp_dispatch_cache.get(&call_key)
        {
            return lookup.clone();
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
        #[cfg(any(test, feature = "test-support"))]
        if SKIP_CPP_DISPATCH_PREFETCH_FOR_TEST.with(std::cell::Cell::get) {
            // The automatic prefetch slot replaced the old prefetched flag;
            // Unavailable keeps every call on the single-call path.
            self.cpp_automatic = CppAutomaticPrefetch::Unavailable;
        }
        if self.language == Language::Cpp
            && !self.binding_cpp_active
            && let Some(lookup) = self.prefetch_cpp_dispatches(
                analyzer,
                token,
                call_span,
                max_candidates,
                cancellation,
                work,
            )
        {
            return lookup;
        }
        let CallDispatchParse::Ready(Ok(Some(syntax))) = &self.parse else {
            unreachable!("a parsed C/C++ dispatch session retains its syntax tree");
        };
        let tree = syntax.tree(call_span);
        let mut fallback_session = None;
        let mut definition_session = Some(match definition_session {
            Some(session) => session,
            None => fallback_session.insert(super::get_definition::ScalarCallTargetSession::new(
                analyzer,
            )),
        });
        let special_dispatch_memos = &mut self.special_dispatch_memos;
        let mut dispatch_special =
            |macro_proof_request: Option<&dyn super::call_conversion::ConversionProofRequest>| {
                let source_witness = syntax.macro_source().map(|source| {
                    CallDispatchSourceWitness::new(
                        Arc::clone(&self.exact_source),
                        self.file.clone(),
                        source.prepared.source_oid(),
                    )
                });
                let language_request = CallDispatchLanguageRequest {
                    analyzer,
                    token: macro_proof_request.map_or(token, |proof| proof.token()),
                    file: &self.file,
                    source: &self.exact_source,
                    source_witness: source_witness.as_ref(),
                    tree,
                    macro_inventory: syntax.macro_inventory(tree),
                    macro_source: syntax.macro_source(),
                    macro_proof_request,
                    call_span,
                    member_selection,
                    cancellation,
                    work,
                    special_dispatch_memos,
                };
                language_support_for_hook(self.language, "call_relation_provider")
                    .and_then(|support| support.dispatch_special_call_site(language_request))
            };
        let lookup = if let Some(budget) = macro_budget {
            let fallback_cancellation = CancellationToken::new();
            let proof = super::call_conversion::CallConversionProofContext::new(
                macro_proof_token.unwrap_or(token),
                cancellation.unwrap_or(&fallback_cancellation),
                budget,
                definition_session
                    .as_deref_mut()
                    .expect("dispatch owns its definition session"),
            );
            let mut lookup = dispatch_special(Some(
                &proof as &dyn super::call_conversion::ConversionProofRequest,
            ));
            if proof.exceeded().is_some() {
                let lookup = lookup.get_or_insert_with(CallDispatchLookup::default);
                lookup.budget_exhausted = true;
            }
            lookup
        } else {
            dispatch_special(None)
        };
        if let Some(lookup) = lookup {
            if lookup.cancelled || lookup.budget_exhausted {
                self.discard_optional_special_memos();
            }
            return lookup;
        }
        let (callee_range, invocation_role) = match classify_exact_reference_for_dispatch(
            super::get_definition::call_sites::exact_call_for_call(tree, self.language, call_span),
            self.language,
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
        let snapshot_before = (
            analyzer.project().analysis_generation(),
            brokk_bifrost_core::analyzer::project::analyzer_input_epoch(),
        );
        self.callee_outcomes
            .ensure_snapshot_version(snapshot_before);
        let callee_key = (callee_range.start_byte, callee_range.end_byte);
        let mut binding_receipt: Option<super::get_definition::CallTargetLookupReceipt> = None;
        // A Rust receipt describes exactly one callee resolution; bypass the
        // outcome cache and leave announced calls for a later batch.
        let capture_receipt = self.wants_binding_receipt(capture.is_some());
        let cached_hit = if capture_receipt {
            false
        } else if let Some(outcome) = self.callee_outcomes.outcomes.get(&callee_key) {
            match &outcome.reads {
                RetainedCalleeReads::External => true,
                RetainedCalleeReads::Own(reads) => {
                    reads.replay(analyzer);
                    true
                }
                RetainedCalleeReads::Warm { lineage } => {
                    definition_session.as_deref().is_some_and(|session| {
                        session.replay_retained_reads(analyzer, &self.file, *lineage)
                    })
                }
            }
        } else {
            false
        };
        if !cached_hit
            && !capture_receipt
            && self
                .callee_outcomes
                .outcomes
                .get(&callee_key)
                .is_some_and(|entry| matches!(entry.reads, RetainedCalleeReads::Warm { .. }))
        {
            self.callee_outcomes.remove_stale_warm(&callee_key);
        }
        let (outcome, cancelled) = if cached_hit {
            let outcome = &self.callee_outcomes.outcomes[&callee_key];
            if self.callee_outcomes.prefetched.contains(&callee_key) {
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
                Some(outcome.outcome.clone()),
                cancellation.is_some_and(CancellationToken::is_cancelled),
            )
        } else {
            let lineage_before = definition_session
                .as_deref()
                .and_then(|session| session.retained_reads_lineage(&self.file));
            let mut references = vec![callee_range];
            let mut batched = HashSet::from_iter([callee_key]);
            let expected_calls = if capture_receipt {
                Vec::new()
            } else {
                std::mem::take(&mut self.expected_calls)
            };
            for call_span in expected_calls {
                if let Some(ExactCallReference::Resolvable(range)) = exact_call_reference_for_call(
                    syntax.tree(&call_span),
                    self.language,
                    &call_span,
                ) {
                    let key = (range.start_byte, range.end_byte);
                    if !self.callee_outcomes.entry_is_live(&key, lineage_before)
                        && batched.insert(key)
                    {
                        references.push(range);
                    }
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            super::get_definition::test_support::record_dispatch_batch_size(
                &self.file,
                references.len(),
            );
            if crate::profiling::enabled() {
                crate::profiling::note(format!(
                    "call_dispatch.batch file={} requests={}",
                    self.file,
                    references.len()
                ));
            }
            debug_assert!(!capture_receipt || references.len() == 1);
            let (batch, reads) =
                crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
                    resolve_call_references_with_source(
                        analyzer,
                        token,
                        &self.file,
                        Arc::clone(&self.exact_source),
                        syntax.primary(),
                        tree,
                        &references,
                        cancellation,
                        definition_session.as_deref_mut(),
                        // A sidecar answers one exact callee question, so it is only
                        // captured when this batch is exactly that one request.
                        capture_receipt.then_some(&mut binding_receipt),
                    )
                });
            let lineage_after = definition_session
                .as_deref()
                .and_then(|session| session.retained_reads_lineage(&self.file));
            let snapshot_stable = (
                analyzer.project().analysis_generation(),
                brokk_bifrost_core::analyzer::project::analyzer_input_epoch(),
            ) == snapshot_before;
            if !snapshot_stable {
                self.callee_outcomes.clear();
            }
            self.callee_outcomes.record_batch_outcomes(
                callee_key,
                batch,
                reads,
                lineage_before,
                lineage_after,
                snapshot_stable,
                cancellation,
            )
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
        if let Some(receipt) = binding_receipt
            && !cancelled
            && self.language == Language::Rust
            && outcome.outcome.status != DefinitionLookupStatus::Cancelled
        {
            let capture = capture.expect("a receipt requires a carrier destination");
            // Hash the held exact source only once a carrier is actually
            // built: other languages, special dispatches and early exits
            // never pay the full-file pass. The hash is cached for the
            // rest of this source window.
            let exact_source = &self.exact_source;
            let source_oid = *capture.source_oid.get_or_insert_with(|| {
                git2::Oid::hash_object(git2::ObjectType::Blob, exact_source.as_bytes())
                    .expect("hashing an in-memory source blob")
            });
            // The consumer proves the exact request again from its structural
            // call site; storing the plain callee request means a point-range
            // or otherwise different first-pass question can never match.
            capture.binding = Some(Box::new(CalleeTokenBinding::new(
                analyzer,
                outcome.clone(),
                request_for_callee_range(&self.file, callee_range),
                self.file.clone(),
                callee_range,
                source_oid,
                receipt.receipt,
                receipt.reused_retained_memo_state,
            )));
        }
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
        apply_call_target_outcome_with_role(
            Some(analyzer),
            &mut lookup,
            expand_imported_external_callee_with_prefetched(
                analyzer,
                &self.file,
                outcome,
                Some(&site),
                self.callee_outcomes.expansions.get(&callee_key),
                definition_session,
            ),
            max_candidates,
            self.language,
            Some(&site),
            invocation_role,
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
    pub fn dispatch_session_retained_across_calls(
        file: ProjectFile,
        exact_source: Arc<str>,
    ) -> CallDispatchSession {
        CallDispatchSession {
            admission: Arc::new(()),
            language: language_for_file(&file),
            file,
            exact_source,
            parse: CallDispatchParse::Uninitialized,
            file_evidence: ExternalCalleeFileEvidence::default(),
            cpp_dispatch_cache: HashMap::default(),
            cpp_automatic: CppAutomaticPrefetch::NotTried,
            cpp_batch_loss: None,
            #[cfg(any(test, feature = "test-support"))]
            cpp_limit_rebuilds: 0,
            binding_cpp_active: false,
            binding_cpp_calls: Vec::new(),
            binding_cpp_receipts: Vec::new(),
            expected_calls: Vec::new(),
            callee_outcomes: CalleeOutcomeCache::default(),
            special_dispatch_memos: SpecialDispatchMemos::default(),
        }
    }

    /// Open a session for one demand, without speculative C++ dispatch.
    #[doc(hidden)]
    pub fn dispatch_session_for_one_call(
        file: ProjectFile,
        exact_source: Arc<str>,
    ) -> CallDispatchSession {
        let mut session = Self::dispatch_session_retained_across_calls(file, exact_source);
        session.cpp_automatic = CppAutomaticPrefetch::Unavailable;
        session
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
        Self::dispatch_many_at_bounded_with_syntax(
            analyzer,
            token,
            file,
            call_spans,
            exact_source,
            limits,
            cancellation,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_many_at_bounded_with_syntax(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        file: &ProjectFile,
        call_spans: &[Range],
        exact_source: Arc<str>,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
        prepared: Option<&CallDispatchSyntax>,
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
        let parsed;
        let syntax = if let Some(syntax) = prepared {
            syntax
        } else {
            parsed = match CallDispatchSyntax::parse(
                analyzer,
                file,
                language,
                &exact_source,
                cancellation,
            ) {
                Ok(syntax) => syntax,
                Err(stop) => return repeated(stopped_dispatch_syntax(&stop, work)),
            };
            let Some(syntax) = &parsed else {
                return repeated(unresolved_dispatch_lookup(
                    DefinitionLookupStatus::NotFound,
                    format!("failed to parse {file} for exact call dispatch"),
                    work,
                ));
            };
            syntax
        };
        let mut lookups = vec![None; call_spans.len()];
        let mut resolvable = Vec::with_capacity(call_spans.len());
        let mut special_dispatch_memos = SpecialDispatchMemos::default();
        let source_witness = syntax.macro_source().map(|source| {
            CallDispatchSourceWitness::new(
                Arc::clone(&exact_source),
                file.clone(),
                source.prepared.source_oid(),
            )
        });
        for (index, call_span) in call_spans.iter().enumerate() {
            let tree = syntax.tree(call_span);
            if let Some(lookup) = language_support_for_hook(language, "call_relation_provider")
                .and_then(|support| {
                    support.dispatch_special_call_site(CallDispatchLanguageRequest {
                        analyzer,
                        token,
                        file,
                        source: &exact_source,
                        source_witness: source_witness.as_ref(),
                        tree,
                        macro_inventory: syntax.macro_inventory(tree),
                        macro_source: syntax.macro_source(),
                        macro_proof_request: None,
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
                super::get_definition::call_sites::exact_call_for_call(tree, language, call_span),
                language,
                || {
                    format!(
                        "range [{}, {}) is not one exact supported call expression in {file}",
                        call_span.start_byte, call_span.end_byte
                    )
                },
                work,
            ) {
                ControlFlow::Continue((range, role)) => resolvable.push((index, range, role)),
                ControlFlow::Break(lookup) => lookups[index] = Some(lookup),
            }
        }
        let references = resolvable
            .iter()
            .map(|(_, range, _)| *range)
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
            None,
        );
        // One memo for the whole file: every site below classifies its callee
        // against the same exact source and admitted syntax forest.
        let file_evidence = ExternalCalleeFileEvidence::default();
        for ((index, callee_range, invocation_role), (_, outcome)) in
            resolvable.iter().zip(batch.resolved)
        {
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
            apply_call_target_outcome_with_role(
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
                *invocation_role,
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
        let mut finder = UsageFinder::new()
            .with_source_gaps_reported_by_caller()
            .with_unproven_limit(max_unproven);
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
        for ((index, target), (query, provider_stop, stopped_work)) in
            indices.into_iter().zip(&legacy).zip(queries)
        {
            answers[index] = Some(Self::project_incoming_query(
                analyzer,
                token,
                target,
                limits,
                cancellation,
                query,
                provider_stop,
                stopped_work,
            ));
        }
        let is_cancelled = || cancellation.is_some_and(CancellationToken::is_cancelled);
        // A cancelled request reads no refusal inventory.
        let sources = if is_cancelled() {
            Vec::new()
        } else {
            crate::analyzer::selected_source_gaps::reverse_source_inventory(analyzer)
        };
        let languages = analyzer.languages();
        targets
            .iter()
            .zip(answers)
            .map(|(target, answer)| {
                let mut result = answer.expect("every incoming target has an answer");
                let needs_refusal_check =
                    !result.cancelled && Self::incoming_preflight(target, limits).is_none();
                if needs_refusal_check && !is_cancelled() {
                    let gaps = sources
                        .iter()
                        .filter(|source| {
                            crate::analyzer::selected_source_gaps::covers_reverse_domain(
                                source,
                                language_for_file(target.source()),
                                &languages,
                            )
                        })
                        .collect::<Vec<_>>();
                    if !gaps.is_empty() {
                        result.inventory_incomplete_only_by_source_refusals =
                            result.caller_inventory == CallerInventoryCoverage::Complete;
                        result.inventory_incomplete_only_by_content_refusals = result.inventory_incomplete_only_by_source_refusals && gaps.iter().all(|source| matches!(source.class, crate::analyzer::selected_source_gaps::RefusedSourceClass::Content(_)));
                        result.caller_inventory = CallerInventoryCoverage::Incomplete;
                        let (_, stopped) = crate::analyzer::i_analyzer::capture_provider_stop_during(analyzer, || {
                            add_source_refusal_diagnostics(
                                analyzer,
                                target,
                                &mut result,
                                &gaps,
                                cancellation,
                            );
                        });
                        if stopped {
                            result.sites.clear();
                            result.dispatch_candidates.clear();
                            result.external_terminal_sites.clear();
                            result.truncated = true;
                            result.caller_inventory = CallerInventoryCoverage::Incomplete;
                            result.inventory_incomplete_only_by_source_refusals = false;
                            result.inventory_incomplete_only_by_content_refusals = false;
                            Self::record_incoming_provider_stop(&mut result.diagnostics, target);
                        }
                    }
                }
                // Checked when the answer is published, after the refusal
                // pass: a request cancelled before or during it has no
                // certified inventory.
                if needs_refusal_check && is_cancelled() {
                    result.cancelled = true;
                    result.caller_inventory = CallerInventoryCoverage::Incomplete;
                }
                let result = result.with_diagnostic_limits(limits);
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
        if !provider.supports_incoming_in_file() {
            return None;
        }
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
        let mut indexed_source = None;
        if !admitted.is_empty() && !cancellation.is_some_and(CancellationToken::is_cancelled) {
            // The point API reads retained in-memory sets; the list API clones
            // and sorts all selected denials.
            let possible_gap = analyzer.selected_source_admission_refused(file.rel_path())
                != Some(false)
                || analyzer.languages().into_iter().any(|language| {
                    analyzer.selected_path_evidence_denied(language, file.rel_path())
                })
                || {
                    let source = analyzer.indexed_source(file);
                    let missing = source.is_none();
                    indexed_source = Some(source);
                    missing
                };
            if possible_gap {
                let sources =
                    crate::analyzer::selected_source_gaps::reverse_source_inventory(analyzer);
                let matching = sources
                    .iter()
                    .filter(|source| &source.file == file)
                    .collect::<Vec<_>>();
                if !matching.is_empty() {
                    for &index in &indices {
                        let target = &targets[index];
                        // No provider projected this file, so nothing certified
                        // the rest of its inventory (for example unenumerable
                        // dispatch to the target): the refusal is not known to
                        // be the only gap, and the answer fails closed.
                        let mut result = CallRelationResult {
                            caller_inventory: CallerInventoryCoverage::Incomplete,
                            ..CallRelationResult::default()
                        };
                        add_source_refusal_diagnostics(
                            analyzer,
                            target,
                            &mut result,
                            &matching,
                            cancellation,
                        );
                        answers[index] = Some(result);
                    }
                    // Checked when publishing: a request cancelled before or
                    // during the refusal pass falls through to the ordinary
                    // cancellation answer below.
                    if !cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return Some(Self::stamp_in_file_answers(
                            provider, targets, answers, limits,
                        ));
                    }
                }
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
                indexed_source
                    .unwrap_or_else(|| analyzer.indexed_source(file))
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
            use crate::analyzer::selected_source_gaps::RefusedSourceClass;
            let file_language = language_for_file(file);
            let sources = if analyzer
                .source_publication_incomplete_languages()
                .contains(&file_language)
            {
                crate::analyzer::selected_source_gaps::reverse_source_inventory(analyzer)
                    .into_iter()
                    .filter(|source| {
                        source.class == RefusedSourceClass::UnpublishedSource
                            && source.language_wide()
                            && source.owner == Some(file_language)
                    })
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            let matching = sources.iter().collect::<Vec<_>>();
            for (&index, mut answer) in indices.iter().zip(projected) {
                if !matching.is_empty() {
                    answer.caller_inventory = CallerInventoryCoverage::Incomplete;
                    add_source_refusal_diagnostics(
                        analyzer,
                        &targets[index],
                        &mut answer,
                        &matching,
                        cancellation,
                    );
                }
                answers[index] = Some(answer);
            }
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                for index in indices {
                    answers[index] = Some(CallRelationResult {
                        caller_inventory: CallerInventoryCoverage::Incomplete,
                        cancelled: true,
                        ..CallRelationResult::default()
                    });
                }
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

    fn record_incoming_provider_stop(
        diagnostics: &mut Vec<CallRelationDiagnostic>,
        target: &CodeUnit,
    ) {
        diagnostics.push(CallRelationDiagnostic::analysis_failed(
            CallRelationDiagnosticPayload::UsageIncomplete {
                diagnostics: vec![CallRelationUsageFailure {
                    fq_name: target.fq_name().to_string(),
                    strategy: "provider_admission".to_owned(),
                    reason_kind: "semantic_evidence_unavailable".to_owned(),
                }],
            },
            target.fq_name().to_string(),
            "semantic_incomplete".to_owned(),
        ));
    }

    #[allow(clippy::too_many_arguments)] // Carries the admitted query and its stop receipt into projection.
    fn project_incoming_query(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        target: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
        query: super::finder::QueryResult,
        provider_stop: Option<crate::analyzer::QueryReadIncomplete>,
        stopped_work: usize,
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
            examined_candidates: stopped_work,
        };
        let query_cancelled = query.completion == UsageQueryCompletion::Cancelled;
        let (mut hits, mut truncated, mut diagnostics) = call_hits(query.result, target);
        if provider_stop.is_some() {
            truncated = true;
            Self::record_incoming_provider_stop(&mut diagnostics, target);
        }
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
        let mut cancelled =
            query_cancelled || cancellation.is_some_and(CancellationToken::is_cancelled);
        truncated |= cancelled;
        let mut omitted = 0usize;
        let mut omitted_locations = Vec::new();
        // call_hits flattens HashMaps, so its order varies between runs. Sort
        // before the cap so the retained candidates are the same on every run.
        // Select candidates before ordering the retained hits by file.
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
        hits.sort_by(|(left, left_proof), (right, right_proof)| {
            left.file
                .cmp(&right.file)
                .then_with(|| proof_rank(*left_proof).cmp(&proof_rank(*right_proof)))
                .then_with(|| left.start_offset.cmp(&right.start_offset))
                .then_with(|| left.end_offset.cmp(&right.end_offset))
                .then_with(|| left.enclosing.cmp(&right.enclosing))
                .then_with(|| left.kind.cmp(&right.kind))
        });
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
            if stopped_work == 0 {
                work.examined_candidates = work.examined_candidates.saturating_add(1);
            }
            if provider_stop.is_some() {
                continue;
            }
            match project_incoming_call_hit(
                analyzer,
                &mut syntax_cache,
                target,
                hit,
                proof,
                cancellation,
            ) {
                Ok(site) => sites.push(site),
                Err((IncomingCallOmission::KeywordLabel, _)) => {}
                Err((IncomingCallOmission::Cancelled, _)) => {
                    cancelled = true;
                    truncated = true;
                    break;
                }
                Err((
                    IncomingCallOmission::CallerUnavailable
                    | IncomingCallOmission::SyntaxUnavailable,
                    location,
                )) => {
                    omitted = omitted.saturating_add(1);
                    if let Some(location) = location
                        && omitted_locations.len() < 8
                        && !omitted_locations.iter().any(
                            |existing: &CallRelationDiagnosticLocation| {
                                existing.file == location.file
                                    && existing.range.is_some_and(|range| {
                                        range.start_byte == location.start_byte
                                            && range.end_byte == location.end_byte
                                    })
                            },
                        )
                    {
                        let (start_line, start_column) =
                            location.facts.line_column_of_byte(location.start_byte);
                        let (end_line, end_column) =
                            location.facts.line_column_of_byte(location.end_byte);
                        omitted_locations.push(CallRelationDiagnosticLocation {
                            file: location.file,
                            range: Some(Range {
                                start_byte: location.start_byte,
                                end_byte: location.end_byte,
                                start_line,
                                end_line,
                            }),
                            start_column: Some(start_column),
                            end_column: Some(end_column),
                        });
                    }
                }
            }
        }
        if omitted > 0 {
            truncated = true;
            let mut locations = omitted_locations.into_iter().collect::<Vec<_>>();
            locations.sort_by(|left, right| {
                left.file.cmp(&right.file).then_with(|| {
                    left.range
                        .as_ref()
                        .map(range_key)
                        .cmp(&right.range.as_ref().map(range_key))
                })
            });
            append_incoming_projection_omission(&mut diagnostics, target, omitted, locations);
        }
        if !cancelled
            && provider_stop.is_none()
            && language_support_for_hook(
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
        let mut recovery_stopped = false;
        if !cancelled && provider_stop.is_none() {
            let (recursive, stopped) =
                crate::analyzer::i_analyzer::capture_provider_stop_during(analyzer, || {
                    Self::outgoing_bounded(
                        analyzer,
                        token,
                        target,
                        CallRelationLimits {
                            receiver_budget: limits.receiver_budget,
                            max_files: limits.max_files.saturating_sub(work.scanned_files),
                            max_source_bytes: limits
                                .max_source_bytes
                                .saturating_sub(work.scanned_source_bytes),
                            max_candidates: limits
                                .max_candidates
                                .saturating_sub(work.examined_candidates),
                        },
                        cancellation,
                    )
                });
            recovery_stopped = stopped;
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
        if recovery_stopped {
            sites.clear();
            truncated = true;
            Self::record_incoming_provider_stop(&mut diagnostics, target);
        }
        cancelled |= cancellation.is_some_and(CancellationToken::is_cancelled);
        truncated |= cancelled;
        CallRelationDiagnostic::deduplicate(&mut diagnostics);
        CallRelationResult {
            sites,
            dispatch_candidates: Vec::new(),
            external_terminal_sites: Vec::new(),
            truncated,
            cancelled,
            diagnostics,
            caller_inventory: CallerInventoryCoverage::Unknown,
            inventory_incomplete_only_by_source_refusals: false,
            inventory_incomplete_only_by_content_refusals: false,
            source_refusal_identities: Vec::new(),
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
            inventory_incomplete_only_by_source_refusals: false,
            inventory_incomplete_only_by_content_refusals: false,
            source_refusal_identities: Vec::new(),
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
    definition_session: Option<&mut (dyn super::get_definition::DefinitionDispatchSession + 'a)>,
    binding_receipt: Option<&mut Option<super::get_definition::CallTargetLookupReceipt>>,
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
        Some(session) => match binding_receipt {
            Some(binding) => session.resolve_with_binding_receipt(
                token,
                requests,
                file.clone(),
                source,
                primary_tree,
                cancellation,
                binding,
            ),
            None => session.resolve(
                token,
                requests,
                file.clone(),
                source,
                primary_tree,
                cancellation,
            ),
        },
        None => match binding_receipt {
            Some(binding) => {
                let (outcomes, receipt) =
                    crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                        analyzer,
                        || {
                            resolve_call_target_batch_with_source_tree(
                                analyzer,
                                token,
                                requests,
                                file.clone(),
                                source,
                                Some(primary_tree.clone()),
                                cancellation,
                            )
                        },
                    );
                // Publish the marginal reads now; the cold carrier has no
                // retained memo state, so the receipt is transitive.
                receipt.replay(analyzer);
                *binding = Some(super::get_definition::CallTargetLookupReceipt {
                    receipt,
                    reused_retained_memo_state: false,
                });
                outcomes
            }
            None => resolve_call_target_batch_with_source_tree(
                analyzer,
                token,
                requests,
                file.clone(),
                source,
                Some(primary_tree.clone()),
                cancellation,
            ),
        },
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
    call: Option<super::get_definition::call_sites::ExactCall<'_>>,
    language: Language,
    invalid_location: impl FnOnce() -> String,
    work: CallRelationWork,
) -> ControlFlow<CallDispatchLookup, (Range, super::get_definition::call_sites::CallInvocationRole)>
{
    let role = call.as_ref().map(|call| call.invocation_role(language));
    match call.map(|call| call.reference) {
        Some(ExactCallReference::Resolvable(range)) => ControlFlow::Continue((range, role.expect("call has role"))),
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
        super::get_definition::call_sites::CallInvocationRole::Ordinary,
        true,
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

fn expand_imported_external_callee_with_prefetched<'a>(
    analyzer: &'a dyn IAnalyzer,
    file: &ProjectFile,
    mut outcome: CallTargetLookupOutcome,
    site: Option<&ExternalCalleeSite<'_>>,
    prefetched: Option<&CompletedExpansion>,
    definition_session: Option<&mut (dyn super::get_definition::DefinitionDispatchSession + 'a)>,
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
    if outcome
        .external_callee_identity
        .as_ref()
        .is_some_and(|identity| identity.declared_shape().is_some())
    {
        return ExpandedExternalCallee {
            resolver_proven_identity: false,
            outcome,
        };
    }
    if outcome.authority.owns_external_callee_proofs() {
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
fn expand_python_call_target_identity<'a>(
    analyzer: &'a dyn IAnalyzer,
    file: &ProjectFile,
    site: &ExternalCalleeSite<'_>,
    outcome: CallTargetLookupOutcome,
    definition_session: &mut (dyn super::get_definition::DefinitionDispatchSession + 'a),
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
    apply_call_target_outcome_with_role(
        analyzer,
        lookup,
        expanded,
        max_targets,
        language,
        site,
        super::get_definition::call_sites::CallInvocationRole::Ordinary,
    );
}

fn apply_call_target_outcome_with_role(
    analyzer: Option<&dyn IAnalyzer>,
    lookup: &mut CallDispatchLookup,
    expanded: ExpandedExternalCallee,
    max_targets: usize,
    language: Language,
    site: Option<&ExternalCalleeSite<'_>>,
    invocation_role: super::get_definition::call_sites::CallInvocationRole,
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
        selection_callable: _,
        binding_external_call: _,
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
        analyzer,
        invocation_role,
        site.is_some(),
    );
}

#[derive(Debug, PartialEq, Eq)]
enum RustBoundaryClass {
    External,
    UnknownTarget,
    Neutral,
}

fn rust_boundary_class(
    entitlements: &[super::get_definition::RustClosedWorld],
) -> RustBoundaryClass {
    use super::get_definition::RustClosedWorld;
    let mut class = RustBoundaryClass::Neutral;
    for entitlement in entitlements {
        match entitlement {
            RustClosedWorld::ProvedExternalBoundary
            | RustClosedWorld::ModelBackedExternal
            | RustClosedWorld::ExactExternalCallable => return RustBoundaryClass::External,
            RustClosedWorld::UnsupportedSurface | RustClosedWorld::InactiveSelection => {
                class = RustBoundaryClass::UnknownTarget
            }
            RustClosedWorld::NotAReference
            | RustClosedWorld::Adjudicated
            | RustClosedWorld::SelectionComplete => {}
        }
    }
    class
}

fn is_external_constructor_member(language: Language, owner: &str, member: &str) -> bool {
    match language {
        Language::Java => member == "<init>",
        Language::Kotlin => member == "<init>" || owner.rsplit('.').next() == Some(member),
        Language::Scala => matches!(member, "<init>" | "this"),
        Language::CSharp => member == ".ctor",
        Language::Php => member == "__construct",
        Language::JavaScript | Language::TypeScript => member == "constructor",
        Language::Cpp => owner.rsplit("::").next() == Some(member),
        _ => false,
    }
}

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
    analyzer: Option<&dyn IAnalyzer>,
    invocation_role: super::get_definition::call_sites::CallInvocationRole,
    has_structural_call: bool,
) {
    let DefinitionLookupOutcome {
        selection_reason: _,
        selected_sites: _,
        inventory_evidence: _,
        incomplete_evidence,
        modeled_definitions,
        status,
        mut definitions,
        lexical_definition,
        diagnostics,
        reference,
    } = outcome;
    lookup.incomplete_cause = match status {
        DefinitionLookupStatus::Unavailable => Some(
            incomplete_evidence
                .as_ref()
                .and_then(|evidence| evidence.execution_cause())
                .unwrap_or(crate::analyzer::read_ledger::DerivationExecutionCause::Provider),
        ),
        DefinitionLookupStatus::Incomplete => incomplete_evidence.as_ref().map_or(
            Some(crate::analyzer::read_ledger::DerivationExecutionCause::Provider),
            |evidence| evidence.execution_cause(),
        ),
        _ => None,
    };
    lookup.dispatch_execution_cause = match status {
        DefinitionLookupStatus::Unavailable => Some(
            incomplete_evidence
                .as_ref()
                .and_then(|evidence| evidence.execution_cause())
                .unwrap_or(crate::analyzer::read_ledger::DerivationExecutionCause::Provider),
        ),
        DefinitionLookupStatus::Incomplete => incomplete_evidence
            .as_ref()
            .and_then(|evidence| evidence.dispatch_execution_cause()),
        DefinitionLookupStatus::ExceededBudget(_) => {
            Some(crate::analyzer::read_ledger::DerivationExecutionCause::Budget)
        }
        DefinitionLookupStatus::Cancelled => {
            Some(crate::analyzer::read_ledger::DerivationExecutionCause::Cancelled)
        }
        _ => None,
    };
    let consulted_import_gap = incomplete_evidence.as_ref().is_some_and(|evidence| {
        evidence.reasons.iter().any(|reason| {
            matches!(
                reason,
                super::get_definition::DefinitionLookupReason::ConsultedImportGap
            )
        })
    });
    lookup.consulted_import_gap |= consulted_import_gap;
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
    // A native member-family answer can retain a declaration even when an
    // unindexed ancestor leaves dispatch open. The structured inventory claim
    // is a positive candidate, not an exhaustive call selection. Carry it via
    // the existing partial boundary alongside the unresolved status below.
    let open_native_member = (status == DefinitionLookupStatus::Incomplete
        && matches!(
            language,
            Language::Java | Language::Kotlin | Language::Scala
        ))
    .then(|| {
        diagnostics.iter().find_map(|diagnostic| {
            if diagnostic.kind != "native_external_member_inventory" {
                return None;
            }
            let claim = diagnostic.claim.as_ref()?;
            let [subject] = claim.subjects.as_slice() else {
                return None;
            };
            (claim.kind == super::get_definition::UnindexedClaimKind::ExternalBoundary
                && claim.role == super::get_definition::ClaimSubjectRole::Member
                && reference.as_ref().is_some_and(|site| site.text == *subject)
                && external_callee_identity.as_ref().is_some_and(|identity| {
                    format!("{}.{}", identity.owner_fqn(), identity.member()) == *subject
                }))
            .then(|| Box::<str>::from(subject.as_str()))
        })
    })
    .flatten();
    use super::get_definition::call_sites::CallInvocationRole;
    // Claims describe the selected declaration, not every diagnostic observed
    // while resolving it. Only a matching member claim can certify a callable.
    let matching_member_claim = reference.as_ref().is_some_and(|reference| {
        diagnostics.iter().any(|diagnostic| {
            diagnostic.claim.as_ref().is_some_and(|claim| {
                matches!(
                    claim.kind,
                    super::get_definition::UnindexedClaimKind::ExternalBoundary
                        | super::get_definition::UnindexedClaimKind::ResolvedExternal
                ) && claim.role == super::get_definition::ClaimSubjectRole::Member
                    && claim.subjects.as_slice() == [reference.text.as_str()]
                    && (invocation_role == CallInvocationRole::Ordinary
                        || crate::analyzer::semantic::split_canonical_qualified_callee(
                            &reference.text,
                            language,
                        )
                        .is_some_and(|(owner, member)| {
                            is_external_constructor_member(language, &owner, &member)
                        }))
            })
        })
    });
    let matching_identity = external_callee_identity.as_ref().is_some_and(|identity| {
        crate::analyzer::languages::calls_external_declarations_of(language, identity.language())
            && (invocation_role == CallInvocationRole::Ordinary
                || is_external_constructor_member(
                    identity.language(),
                    identity.owner_fqn(),
                    identity.member(),
                ))
            && reference.as_ref().is_some_and(|reference| {
                (invocation_role == CallInvocationRole::ExplicitCreation
                    && reference.text == identity.owner_fqn())
                    || crate::analyzer::semantic::split_canonical_qualified_callee(
                        &reference.text,
                        language,
                    )
                    .is_some_and(|(owner, member)| {
                        owner == identity.owner_fqn() && member == identity.member()
                    })
            })
    });
    let callable_proven = exact_external_callee.is_some()
        || open_native_member.is_some()
        || matching_member_claim
        || matching_identity;
    let reject_creation =
        invocation_role == CallInvocationRole::ExplicitCreation && !callable_proven;
    let raw_text_allowed = !reject_creation
        && (!matches!(
            status,
            DefinitionLookupStatus::Cancelled
                | DefinitionLookupStatus::ExceededBudget(_)
                | DefinitionLookupStatus::InvalidLocation
                | DefinitionLookupStatus::NotAReference
                | DefinitionLookupStatus::UnsupportedLanguage
        ) || callable_proven)
        && (status != DefinitionLookupStatus::NotFound || has_structural_call || callable_proven);
    let external_callee_identity = if reject_creation || !raw_text_allowed {
        None
    } else {
        external_callee_identity
    };
    let external_callee_text: Option<Box<str>> = exact_external_callee
        .or_else(|| open_native_member.clone())
        .or_else(|| {
            reference
                .as_ref()
                .filter(|_| raw_text_allowed)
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
    let normalized_static_owner =
        csharp_normalized_static_owner(analyzer, language, external_callee_text.as_deref())
            .or_else(|| {
                external_callee_text.as_deref().and_then(|callee_text| {
                    java_normalized_static_owner(callee_text, language, site)
                })
            });
    let unproven_target_identity = structure_unavailable || unproven_link_unit;
    let rust_entitlements = diagnostics
        .iter()
        .filter_map(|diagnostic| {
            super::get_definition::rust_closed_world_for_diagnostic_kind(&diagnostic.kind)
        })
        .collect::<Vec<_>>();
    let non_external_rust_boundary =
        rust_boundary_class(&rust_entitlements) != RustBoundaryClass::External;
    let partial_external_boundary = open_native_member.is_some()
        || diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == PARTIAL_IMPORT_BOUNDARY_DIAGNOSTIC);
    let partial_unresolved_import = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.kind == PARTIAL_IMPORT_UNRESOLVED_DIAGNOSTIC);
    let import_bindings_truncated = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.kind == IMPORT_BINDINGS_TRUNCATED_DIAGNOSTIC);
    lookup.adjudicated_value_binding |= lexical_definition.as_ref().is_some_and(|definition| {
        use brokk_bifrost_core::analyzer::model::DeclarationKind;
        matches!(
            definition.kind,
            DeclarationKind::Parameter
                | DeclarationKind::ReceiverParameter
                | DeclarationKind::LocalVariable
                | DeclarationKind::LambdaParameter
                | DeclarationKind::PatternVariable
                | DeclarationKind::Field
        )
    });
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
    lookup.selector_candidate_projection_complete = modeled_definitions.is_empty()
        && lexical_definition.is_none()
        && !structure_unavailable
        && !unproven_link_unit
        && !navigation_targets_truncated;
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
        if reject_creation {
            lookup.boundaries.push(CallDispatchBoundaryKind::Unresolved(
                DefinitionLookupStatus::UnresolvableImportBoundary,
            ));
        } else {
            lookup.boundaries.push(CallDispatchBoundaryKind::External {
                from_import_boundary: true,
                callee_text: external_callee_text.clone(),
                normalized_static_owner: normalized_static_owner.clone(),
                external_callee_identity: external_callee_identity.clone(),
            });
        }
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
            || (authority.is_native_selected()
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
        _ if reject_creation
            && !matches!(
                status,
                DefinitionLookupStatus::Resolved | DefinitionLookupStatus::Ambiguous
            ) =>
        {
            lookup
                .boundaries
                .push(CallDispatchBoundaryKind::Unresolved(status))
        }
        DefinitionLookupStatus::Resolved | DefinitionLookupStatus::Ambiguous
            if lookup.targets.is_empty() =>
        {
            lookup.boundaries.push(unresolved_call_boundary(
                status,
                external_callee_text,
                normalized_static_owner,
            ));
        }
        DefinitionLookupStatus::Ambiguous if consulted_import_gap => {
            lookup.boundaries.push(unresolved_call_boundary(
                status,
                external_callee_text,
                normalized_static_owner,
            ));
        }
        DefinitionLookupStatus::Resolved | DefinitionLookupStatus::Ambiguous => {}
        DefinitionLookupStatus::UnresolvableImportBoundary
            if language == Language::Rust && non_external_rust_boundary =>
        {
            lookup
                .boundaries
                .push(CallDispatchBoundaryKind::UnresolvedReason(
                    format!("Rust target is unknown: {rust_entitlements:?}").into_boxed_str(),
                ));
        }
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
            if open_native_member.is_some() {
                None
            } else {
                external_callee_text
            },
            normalized_static_owner,
        )),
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
        return is_class.replay(analyzer);
    }
    let (is_class, reads) = cache.capture_entry(analyzer, |_| {
        let source = analyzer.indexed_source(file).map(Arc::<str>::from);
        source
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
                python_receiver_is_call_expression(file, receiver, source.as_deref())
                    .then_some(false)
            })
    });
    if let Some(reads) = reads {
        cache.python_receiver_is_class.insert(
            key,
            RequestMemoEntry {
                value: is_class,
                reads,
            },
        );
    }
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
            authored_block: None,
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

            let cancellation = CancellationToken::new();
            assert!(matches!(
                analyzer
                    .ensure_resolution_for_languages(
                        &[Language::Kotlin],
                        &cancellation,
                        &cancellation,
                    )
                    .unwrap(),
                crate::analyzer::ResolutionEnsureOutcome::Ready(_)
            ));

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

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod own_outcome_tests {
    fn own_outcome_fixture(
        language: super::Language,
        f: impl FnOnce(
            &crate::test_support::AnalyzerFixture,
            &mut super::CallDispatchSession,
            super::Range,
        ),
    ) {
        use super::*;
        let (path, source) = match language {
            Language::Rust => (
                "lib.rs",
                "fn local() {}\nfn run() { local(); local(); local(); local(); local(); }\n",
            ),
            Language::Go => (
                "main.go",
                "package main\nfunc local() {}\nfunc run() { local(); local(); }\n",
            ),
            _ => unreachable!(),
        };
        let fixture =
            crate::test_support::AnalyzerFixture::new_for_language(language, &[(path, source)]);
        let file = ProjectFile::new(fixture.project_root(), path);
        let start = source.find("local();").unwrap();
        let span = Range {
            start_byte: start,
            end_byte: start + "local()".len(),
            start_line: if language == Language::Go { 2 } else { 1 },
            end_line: if language == Language::Go { 2 } else { 1 },
        };
        let mut session =
            CallRelationService::dispatch_session_retained_across_calls(file, Arc::from(source));
        f(&fixture, &mut session, span);
    }

    pub fn own_outcome_same_session_repeat_resolves_once() {
        use super::*;
        for language in [Language::Rust, Language::Go] {
            own_outcome_fixture(language, |fixture, session, span| {
                let analyzer = fixture.analyzer.analyzer();
                if language == Language::Go {
                    crate::test_support::ensure_analyzer_resolution(analyzer);
                }
                let scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
                let mut definitions =
                    super::super::get_definition::ScalarCallTargetSession::new(analyzer);
                // Initialize session syntax and scalar preparation on another callee.
                let mut other = span;
                other.start_byte += "local(); ".len();
                other.end_byte += "local(); ".len();
                session.dispatch_at_bounded_with_operation(
                    analyzer,
                    scope.token(),
                    &other,
                    100,
                    None,
                    Some(&mut definitions),
                    None,
                    None,
                    None,
                    None,
                );
                let probe = super::super::get_definition::test_support::DispatchBatchProbe::new(
                    &fixture.project_root(),
                );
                let (first, first_reads) =
                    crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
                        session.dispatch_at_bounded_with_operation(
                            analyzer,
                            scope.token(),
                            &span,
                            100,
                            None,
                            Some(&mut definitions),
                            None,
                            None,
                            None,
                            None,
                        )
                    });
                assert_eq!(
                    probe.sizes(),
                    vec![1],
                    "{language:?} first: {:?} {:?}",
                    first.status,
                    first_reads.channels()
                );
                assert!(
                    session
                        .callee_outcomes
                        .outcomes
                        .contains_key(&(span.start_byte, span.start_byte + "local".len())),
                    "{language:?} outcome {:?} channels {:?}",
                    first.status,
                    first_reads.channels()
                );
                let (second, second_reads) =
                    crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
                        session.dispatch_at_bounded_with_operation(
                            analyzer,
                            scope.token(),
                            &span,
                            100,
                            None,
                            Some(&mut definitions),
                            None,
                            None,
                            None,
                            None,
                        )
                    });
                assert!(!first_reads.captured_keys().is_empty());
                assert_eq!(first_reads.captured_keys(), second_reads.captured_keys());
                assert_eq!(first.status, second.status);
                assert_eq!(
                    format!("{:?}", first.targets),
                    format!("{:?}", second.targets)
                );
                assert_eq!(probe.sizes(), vec![1]);
            });
        }
    }

    pub fn callee_outcome_cache_warm_receipts_replay() {
        use super::*;
        own_outcome_fixture(Language::Rust, |fixture, session, span| {
            let analyzer = fixture.analyzer.analyzer();
            let scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
            let mut definitions =
                super::super::get_definition::ScalarCallTargetSession::new(analyzer);
            let probe = super::super::get_definition::test_support::DispatchBatchProbe::new(
                &fixture.project_root(),
            );
            let mut warm_keys = Vec::new();
            for index in 0..5 {
                let mut call = span;
                call.start_byte += index * "local(); ".len();
                call.end_byte += index * "local(); ".len();
                let (_, reads) =
                    crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
                        session.dispatch_at_bounded_with_operation(
                            analyzer,
                            scope.token(),
                            &call,
                            100,
                            None,
                            Some(&mut definitions),
                            None,
                            None,
                            None,
                            None,
                        )
                    });
                if index == 1 {
                    warm_keys = reads.captured_keys();
                }
            }
            assert!(!warm_keys.is_empty());
            assert_eq!(probe.sizes(), vec![1; 5]);
            let mut warm_call = span;
            warm_call.start_byte += "local(); ".len();
            warm_call.end_byte += "local(); ".len();
            let warm_key = (warm_call.start_byte, warm_call.start_byte + "local".len());
            assert!(matches!(
                session
                    .callee_outcomes
                    .outcomes
                    .get(&warm_key)
                    .unwrap()
                    .reads,
                RetainedCalleeReads::Warm { .. }
            ));
            let (_, hit) = crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
                session.dispatch_at_bounded_with_operation(
                    analyzer,
                    scope.token(),
                    &warm_call,
                    100,
                    None,
                    Some(&mut definitions),
                    None,
                    None,
                    None,
                    None,
                )
            });
            let hit_keys = hit.captured_keys();
            assert!(warm_keys.iter().all(|key| hit_keys.contains(key)));
            assert_eq!(probe.sizes(), vec![1; 5]);
            assert_eq!(
                session
                    .callee_outcomes
                    .outcomes
                    .values()
                    .filter(|entry| matches!(entry.reads, RetainedCalleeReads::Warm { .. }))
                    .count(),
                4
            );
        });
    }

    pub fn callee_outcome_cache_lineage_replay_and_eviction() {
        use super::super::get_definition::test_support::DispatchBatchProbe;
        use super::super::get_definition::with_scalar_content_gap_for_test;
        use super::*;
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        let source = "fn local() {} fn g() {}\nfn run() { local(); local(); g(); }\n";
        let fixture = crate::test_support::AnalyzerFixture::new_for_language(
            Language::Rust,
            &[("lib.rs", source)],
        );
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "lib.rs");
        let mut session =
            CallRelationService::dispatch_session_retained_across_calls(file, Arc::from(source));
        let scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
        let probe = DispatchBatchProbe::new(&fixture.project_root());
        let mut scalar = super::super::get_definition::ScalarCallTargetSession::new(analyzer);
        let start = source.find("local();").unwrap();
        let span = |start_byte, len| Range {
            start_byte,
            end_byte: start_byte + len,
            start_line: 1,
            end_line: 1,
        };
        let first = span(start, "local()".len());
        let x = span(start + "local(); ".len(), "local()".len());
        let y = span(source.rfind("g();").unwrap(), "g()".len());
        let run = |session: &mut CallDispatchSession,
                   scalar: &mut super::super::get_definition::ScalarCallTargetSession<'_>,
                   span: &Range,
                   capture: Option<&mut CalleeBindingCapture>| {
            QueryReadReceipt::capture_deferred(analyzer, || {
                session.dispatch_at_bounded_with_operation(
                    analyzer,
                    scope.token(),
                    span,
                    100,
                    None,
                    Some(scalar),
                    None,
                    None,
                    None,
                    capture,
                )
            })
        };
        run(&mut session, &mut scalar, &first, None);
        run(&mut session, &mut scalar, &x, None);
        let (_, gap_fill) =
            with_scalar_content_gap_for_test(|| run(&mut session, &mut scalar, &y, None));
        assert!(
            !gap_fill.incomplete_reasons().is_empty(),
            "gap must propagate"
        );
        let (_, hit) = run(&mut session, &mut scalar, &x, None);
        let mut capture = CalleeBindingCapture::default();
        let (_, control) = run(&mut session, &mut scalar, &x, Some(&mut capture));
        assert_eq!(hit.captured_keys(), control.captured_keys());
        assert_eq!(hit.incomplete_reasons(), control.incomplete_reasons());
        assert_eq!(probe.sizes(), vec![1, 1, 1, 1]);
        let gap_reasons = gap_fill.incomplete_reasons().to_vec();
        let warm_key = (y.start_byte, y.start_byte + "g".len());
        assert!(matches!(
            session
                .callee_outcomes
                .outcomes
                .get(&warm_key)
                .unwrap()
                .reads,
            RetainedCalleeReads::Warm { .. }
        ));
        let mut fresh = super::super::get_definition::ScalarCallTargetSession::new(analyzer);
        let (_, fresh_result) = run(&mut session, &mut fresh, &y, None);
        assert_eq!(probe.sizes(), vec![1, 1, 1, 1, 1]);
        assert!(matches!(
            session
                .callee_outcomes
                .outcomes
                .get(&warm_key)
                .unwrap()
                .reads,
            RetainedCalleeReads::Own(_)
        ));
        assert!(
            !fresh_result
                .incomplete_reasons()
                .iter()
                .any(|reason| gap_reasons.contains(reason))
        );
        let full = session
            .callee_outcomes
            .outcomes
            .values()
            .map(|entry| entry.outcome.retained_heap_bytes())
            .sum::<usize>();
        assert_eq!(session.callee_outcomes.outcome_heap_bytes, full);
    }

    pub fn own_outcome_cancelled_lookup_is_not_retained() {
        use super::*;
        own_outcome_fixture(Language::Rust, |fixture, session, span| {
            let analyzer = fixture.analyzer.analyzer();
            let probe = super::super::get_definition::test_support::DispatchBatchProbe::new(
                &fixture.project_root(),
            );
            let scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            assert!(
                session
                    .dispatch_at_bounded(analyzer, scope.token(), &span, 100, Some(&cancelled))
                    .cancelled
            );
            assert!(session.callee_outcomes.outcomes.is_empty());
            assert!(
                !session
                    .dispatch_at_bounded(analyzer, scope.token(), &span, 100, None)
                    .cancelled
            );
            assert_eq!(probe.sizes(), vec![1]);
            assert_eq!(session.callee_outcomes.outcomes.len(), 1);
        });
    }

    pub fn own_outcome_rust_capture_bypasses_cache_and_keeps_announced_calls() {
        use super::*;
        own_outcome_fixture(Language::Rust, |fixture, session, span| {
            let analyzer = fixture.analyzer.analyzer();
            let probe = super::super::get_definition::test_support::DispatchBatchProbe::new(
                &fixture.project_root(),
            );
            let scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
            session.dispatch_at_bounded(analyzer, scope.token(), &span, 100, None);
            let mut other = span;
            other.start_byte += "local(); ".len();
            other.end_byte += "local(); ".len();
            session.expect_calls([other]);
            let mut capture = CalleeBindingCapture::default();
            let mut definitions =
                super::super::get_definition::ScalarCallTargetSession::new(analyzer);
            session.dispatch_at_bounded_with_operation(
                analyzer,
                scope.token(),
                &span,
                100,
                None,
                Some(&mut definitions),
                None,
                None,
                None,
                Some(&mut capture),
            );
            assert!(capture.binding.is_some());
            assert_eq!(session.expected_calls.len(), 1);
            session.dispatch_at_bounded(analyzer, scope.token(), &span, 100, None);
            assert_eq!(probe.sizes(), vec![1, 1]);
            let mut bindings = CallBindingCache::default();
            let file = session.file.clone();
            let dispatch =
                bindings.resolved_external_call_dispatch_with_memo(analyzer, &file, span, None);
            assert!(dispatch.is_some());
            let retained = bindings
                .call_dispatch_sessions
                .get(&file)
                .expect("external dispatch retained a session");
            assert!(retained.value.callee_outcomes.outcomes.is_empty());
            assert_eq!(retained.value.callee_outcomes.retained_bytes(), 0);
            assert!(bindings.call_dispatches.contains_key(&(file, span)));
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn callee_outcomes_retains_only_completed_results() {
        use super::*;
        use crate::analyzer::usages::get_definition::DefinitionResolutionAuthority;
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;

        let outcome = |status| CallTargetLookupOutcome {
            source_member_evidence: None,
            fixed_array_source: None,
            native_resolution: None,
            model_member_selection: None,
            outcome: DefinitionLookupOutcome {
                selection_reason: None,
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
            authority: DefinitionResolutionAuthority::Incumbent,
            call_application: CallApplicationKind::Unknown,
            dispatch_extensibility: None,
            exact_external_call: None,
            external_callee_identity: None,
            selection_callable: false,
            binding_external_call: None,
            structure_unavailable: false,
            unproven_link_unit: false,
            truncated: false,
        };
        let range = |start_byte| Range {
            start_byte,
            end_byte: start_byte + 1,
            start_line: 0,
            end_line: 0,
        };
        let own = range(1);
        let announced = range(2);
        let key = (own.start_byte, own.end_byte);
        let file = ProjectFile::new(std::env::temp_dir(), "retention.rs");
        let mut session =
            CallRelationService::dispatch_session_retained_across_calls(file, Arc::from(""));
        let analyzer = crate::analyzer::MultiAnalyzer::default();
        let (_, reads) = crate::analyzer::i_analyzer::QueryReadReceipt::capture(&analyzer, || ());
        // Compare the incrementally maintained weight against an independent walk.
        let check = |cache: &CalleeOutcomeCache| {
            use brokk_bifrost_core::hash::allocated_table_slot_bytes;
            let mut seen = HashSet::default();
            let mut expected = allocated_table_slot_bytes::<((usize, usize), RetainedCalleeOutcome)>(
                cache.outcomes.capacity(),
            ) + allocated_table_slot_bytes::<(usize, usize)>(
                cache.prefetched.capacity(),
            ) + allocated_table_slot_bytes::<((usize, usize), CompletedExpansion)>(
                cache.expansions.capacity(),
            );
            for retained in cache.outcomes.values() {
                expected += retained.outcome.retained_heap_bytes();
                if let RetainedCalleeReads::Own(reads) = &retained.reads
                    && seen.insert(Arc::as_ptr(reads))
                {
                    expected += reads.retained_bytes();
                }
            }
            expected += cache
                .expansions
                .values()
                .map(CalleeOutcomeCache::expansion_bytes)
                .sum::<usize>();
            assert_eq!(cache.retained_bytes(), expected);
        };
        let batch = CallReferenceResolutionBatch {
            resolved: vec![
                (own, outcome(DefinitionLookupStatus::Resolved)),
                (announced, outcome(DefinitionLookupStatus::Resolved)),
            ],
            cancelled: true,
        };
        let (result, cancelled) = session.callee_outcomes.record_batch_outcomes(
            key,
            batch,
            reads.clone(),
            None,
            None,
            true,
            None,
        );
        assert!(cancelled);
        assert_eq!(
            result.unwrap().outcome.status,
            DefinitionLookupStatus::Resolved
        );
        assert!(session.callee_outcomes.outcomes.is_empty());
        let batch = CallReferenceResolutionBatch {
            resolved: vec![
                (own, outcome(DefinitionLookupStatus::Resolved)),
                (announced, outcome(DefinitionLookupStatus::Resolved)),
            ],
            cancelled: false,
        };
        let (result, cancelled) = session.callee_outcomes.record_batch_outcomes(
            key,
            batch,
            reads.clone(),
            None,
            None,
            false,
            None,
        );
        assert!(!cancelled);
        assert_eq!(
            result.unwrap().outcome.status,
            DefinitionLookupStatus::Resolved
        );
        assert!(session.callee_outcomes.outcomes.is_empty());
        for after in [None, Some(2)] {
            let batch = CallReferenceResolutionBatch {
                resolved: vec![
                    (own, outcome(DefinitionLookupStatus::Resolved)),
                    (announced, outcome(DefinitionLookupStatus::Resolved)),
                ],
                cancelled: false,
            };
            let (result, cancelled) = session.callee_outcomes.record_batch_outcomes(
                key,
                batch,
                reads.clone(),
                Some(1),
                after,
                true,
                None,
            );
            assert!(!cancelled);
            assert_eq!(
                result.unwrap().outcome.status,
                DefinitionLookupStatus::Resolved
            );
            assert!(session.callee_outcomes.outcomes.is_empty());
        }
        for status in [
            DefinitionLookupStatus::Cancelled,
            DefinitionLookupStatus::Unavailable,
            DefinitionLookupStatus::ExceededBudget(ReceiverBudgetLimit::TotalWork),
        ] {
            let batch = CallReferenceResolutionBatch {
                resolved: vec![(own, outcome(status)), (announced, outcome(status))],
                cancelled: false,
            };
            let (result, cancelled) = session.callee_outcomes.record_batch_outcomes(
                key,
                batch,
                reads.clone(),
                None,
                None,
                true,
                None,
            );
            assert!(!cancelled);
            assert_eq!(result.unwrap().outcome.status, status);
            assert!(session.callee_outcomes.outcomes.is_empty());
        }
        let baseline = session.retained_bytes();
        let (_, stopped_reads) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(&analyzer, || {
                analyzer.mark_execution_dependent()
            });
        assert!(!stopped_reads.reads_allow_request_replay());
        let batch = CallReferenceResolutionBatch {
            resolved: vec![
                (own, outcome(DefinitionLookupStatus::Resolved)),
                (announced, outcome(DefinitionLookupStatus::Resolved)),
            ],
            cancelled: false,
        };
        session.callee_outcomes.record_batch_outcomes(
            key,
            batch,
            stopped_reads,
            None,
            None,
            true,
            None,
        );
        assert!(session.callee_outcomes.outcomes.is_empty());
        assert_eq!(session.retained_bytes(), baseline);
        let batch = CallReferenceResolutionBatch {
            resolved: vec![(own, outcome(DefinitionLookupStatus::Resolved))],
            cancelled: false,
        };
        session.callee_outcomes.record_batch_outcomes(
            key,
            batch,
            reads.clone(),
            None,
            None,
            true,
            None,
        );
        assert!(session.retained_bytes() > baseline);
        check(&session.callee_outcomes);
        session.callee_outcomes.clear();
        session.callee_outcomes.install_prefetched(vec![(
            key,
            outcome(DefinitionLookupStatus::NotFound),
            Some(None),
        )]);
        check(&session.callee_outcomes);
        let batch = CallReferenceResolutionBatch {
            resolved: vec![(own, outcome(DefinitionLookupStatus::Resolved))],
            cancelled: false,
        };
        let (result, cancelled) = session.callee_outcomes.record_batch_outcomes(
            key,
            batch,
            reads.clone(),
            None,
            None,
            true,
            None,
        );
        assert!(!cancelled);
        assert_eq!(
            result.unwrap().outcome.status,
            DefinitionLookupStatus::Resolved
        );
        assert!(!session.callee_outcomes.prefetched.contains(&key));
        assert!(!session.callee_outcomes.expansions.contains_key(&key));
        check(&session.callee_outcomes);
        session.discard_prefetched();
        check(&session.callee_outcomes);
        assert_eq!(
            session
                .callee_outcomes
                .outcomes
                .get(&key)
                .unwrap()
                .outcome
                .outcome
                .status,
            DefinitionLookupStatus::Resolved
        );
        check(&session.callee_outcomes);
        let batch = || CallReferenceResolutionBatch {
            resolved: vec![
                (own, outcome(DefinitionLookupStatus::Resolved)),
                (announced, outcome(DefinitionLookupStatus::Resolved)),
            ],
            cancelled: false,
        };
        let weight = session.callee_outcomes.retained_bytes();
        session.callee_outcomes.record_batch_outcomes(
            key,
            batch(),
            reads.clone(),
            None,
            None,
            true,
            None,
        );
        check(&session.callee_outcomes);
        let populated = session.callee_outcomes.retained_bytes();
        assert!(populated >= weight);
        session.callee_outcomes.record_batch_outcomes(
            key,
            batch(),
            reads.clone(),
            None,
            None,
            true,
            None,
        );
        assert_eq!(session.callee_outcomes.retained_bytes(), populated);
        check(&session.callee_outcomes);
        let third = range(3);
        let fourth = range(4);
        for target in [third, fourth] {
            session.callee_outcomes.record_batch_outcomes(
                (target.start_byte, target.end_byte),
                CallReferenceResolutionBatch {
                    resolved: vec![(target, outcome(DefinitionLookupStatus::Resolved))],
                    cancelled: false,
                },
                reads.clone(),
                Some(1),
                Some(1),
                true,
                None,
            );
            check(&session.callee_outcomes);
        }
        assert!(
            session
                .callee_outcomes
                .outcomes
                .values()
                .any(|entry| matches!(entry.reads, RetainedCalleeReads::Warm { .. }))
        );
        use brokk_bifrost_core::analyzer::project::{
            Project, TestProject, advance_analyzer_input_epoch, analyzer_input_epoch,
        };
        let project = TestProject::new(std::env::temp_dir(), Language::Rust);
        let generation = project.analysis_generation();
        let before = (generation, analyzer_input_epoch());
        session.callee_outcomes.ensure_snapshot_version(before);
        assert!(!session.callee_outcomes.outcomes.is_empty());
        advance_analyzer_input_epoch();
        let after = (project.analysis_generation(), analyzer_input_epoch());
        assert_eq!(before.0, after.0);
        assert_ne!(before.1, after.1);
        session.callee_outcomes.ensure_snapshot_version(after);
        assert_eq!(session.callee_outcomes.retained_bytes(), 0);
        let before = after;
        advance_analyzer_input_epoch();
        let after = (project.analysis_generation(), analyzer_input_epoch());
        assert_eq!(before.0, after.0);
        let (result, cancelled) = session.callee_outcomes.record_batch_outcomes(
            key,
            batch(),
            reads.clone(),
            None,
            None,
            before == after,
            None,
        );
        assert!(!cancelled);
        assert_eq!(
            result.unwrap().outcome.status,
            DefinitionLookupStatus::Resolved
        );
        assert!(session.callee_outcomes.outcomes.is_empty());
        session.callee_outcomes.clear();
        session.callee_outcomes.record_batch_outcomes(
            key,
            batch(),
            reads.clone(),
            None,
            None,
            true,
            None,
        );
        session.callee_outcomes.ensure_snapshot_version((5, 0));
        assert!(!session.callee_outcomes.outcomes.is_empty());
        session.callee_outcomes.ensure_snapshot_version((6, 0));
        assert_eq!(session.callee_outcomes.retained_bytes(), 0);
        check(&session.callee_outcomes);
        session
            .callee_outcomes
            .record_batch_outcomes(key, batch(), reads, None, None, true, None);
        check(&session.callee_outcomes);
        let entries = &session.callee_outcomes.outcomes;
        let (RetainedCalleeReads::Own(first), RetainedCalleeReads::Own(second)) = (
            &entries.get(&key).unwrap().reads,
            &entries
                .get(&(announced.start_byte, announced.end_byte))
                .unwrap()
                .reads,
        ) else {
            panic!("cold batch must own its receipt")
        };
        assert!(Arc::ptr_eq(first, second));
        session.discard_optional_retention();
        assert_eq!(session.callee_outcomes.retained_bytes(), 0);
        assert_eq!(session.retained_bytes(), session.retained_syntax_bytes());
        session.callee_outcomes.clear();
        check(&session.callee_outcomes);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12527: overflow keeps completion kinds and whole receiver and target records"
    )]
    fn completion_overflow_keeps_kinds_and_details() {
        use super::*;
        let reason = CallRelationCompletionReason {
            kind: CallRelationCompletionReasonKind::UnsupportedSemantic,
            target: Some(CallRelationCanonicalTarget::Named {
                name: "long target ".repeat(30),
            }),
            boundary: None,
        };
        let cancelled = CallRelationCompletionReason {
            kind: CallRelationCompletionReasonKind::Cancelled,
            ..reason.clone()
        };
        let reasons: Vec<_> = (0..40)
            .map(|i| {
                if i % 2 == 0 {
                    reason.clone()
                } else {
                    cancelled.clone()
                }
            })
            .collect();
        let completion = CallRelationCompletion::Incomplete(reasons.clone());
        let file = ProjectFile::new(std::env::temp_dir(), "source.rs");
        let range = Range {
            start_byte: 1,
            end_byte: 2,
            start_line: 3,
            end_line: 4,
        };
        let short = |name: &str| CallRelationCanonicalTarget::Named { name: name.into() };
        let receivers = vec![
            CallRelationReceiverDisposition {
                target: short("first"),
                channels: CallRelationReceiverChannels::None,
                gap: None,
            },
            CallRelationReceiverDisposition {
                target: short("second"),
                channels: CallRelationReceiverChannels::None,
                gap: None,
            },
        ];
        let targets = vec![short("first"), short("second")];
        let retained = |text: &str| -> (usize, usize, String) {
            let total = text
                .split_once("total_items=")
                .and_then(|(_, rest)| rest.split(|c: char| !c.is_ascii_digit()).next())
                .expect("total count")
                .parse()
                .expect("numeric total count");
            let (prefix, omitted) = text
                .rsplit_once("], omitted_items=")
                .expect("omission count");
            let items = prefix
                .split_once("retained_items=[")
                .expect("retained items")
                .1
                .to_owned();
            (
                total,
                omitted.parse().expect("numeric omission count"),
                items,
            )
        };
        let message = |payload: CallRelationDiagnosticPayload| {
            CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::AnalysisFailed,
                payload.at(&file, Some(range)),
                "target".into(),
            )
            .message()
            .as_str()
            .to_owned()
        };
        // Long completion reasons must not starve the receiver or target
        // records; their kinds stay in the finite summary.
        let receiver_text = receivers
            .iter()
            .map(|receiver| format!("{}", Operand(receiver)))
            .collect::<Vec<_>>()
            .join(", ");
        let target_text = targets
            .iter()
            .map(|target| format!("{}", Operand(target)))
            .collect::<Vec<_>>()
            .join(", ");
        for (payload, expected) in [
            (
                CallRelationDiagnosticPayload::RustIncomplete {
                    completion: completion.clone(),
                    receivers: receivers.clone(),
                },
                &receiver_text,
            ),
            (
                CallRelationDiagnosticPayload::GoIncomplete {
                    completion: completion.clone(),
                    receivers: receivers.clone(),
                },
                &receiver_text,
            ),
            (
                CallRelationDiagnosticPayload::GoNoWorkspaceTarget {
                    site_kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::ValueReference,
                    namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Value,
                    targets: targets.clone(),
                    completion: completion.clone(),
                },
                &target_text,
            ),
        ] {
            let text = message(payload);
            assert!(
                text.contains("completion_kinds=[cancelled, unsupported_semantic]"),
                "{text}"
            );
            assert_eq!(retained(&text), (2, 0, expected.clone()), "{text}");
        }
        // Inventory has only completion reasons, so they are the records.
        let text = message(CallRelationDiagnosticPayload::RustInventory { completion });
        assert!(
            text.contains("completion_kinds=[cancelled, unsupported_semantic]"),
            "{text}"
        );
        let (total, omitted, items) = retained(&text);
        assert_eq!(total, reasons.len(), "{text}");
        assert!(omitted > 0 && omitted < total, "{text}");
        assert_eq!(
            items,
            reasons[..total - omitted]
                .iter()
                .map(|reason| format!("{}", Operand(reason)))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17890: ambiguous external selector candidates must not silently exclude a target"
    )]
    fn selector_ambiguity_requires_exhaustive_exclusion() {
        use super::*;
        let names = HashSet::from_iter(["pkg.target".to_owned()]);
        let external = |member| CallDispatchBoundaryKind::External {
            from_import_boundary: true,
            callee_text: None,
            normalized_static_owner: None,
            external_callee_identity: Some(ResolverOwnedExternalCalleeIdentity::new(
                Language::Rust,
                "pkg",
                member,
            )),
        };
        let mut lookup = CallDispatchLookup {
            status: Some(DefinitionLookupStatus::Ambiguous),
            selector_candidate_projection_complete: true,
            boundaries: vec![external("target"), external("other")],
            native_resolution: Some(Box::new(
                super::super::get_definition::NativeResolutionCompletion {
                    completion: brokk_bifrost_store_api::resolution::ResolutionCompletion::Complete,
                    identities: Default::default(),
                },
            )),
            ..Default::default()
        };
        assert!(lookup.selector_ambiguity().unwrap().may_match(&names));
        lookup.boundaries.remove(0);
        assert!(!lookup.selector_ambiguity().unwrap().may_match(&names));
        assert!(
            lookup
                .selector_ambiguity()
                .unwrap()
                .may_match(&HashSet::default())
        );
        lookup.selector_candidate_projection_complete = false;
        assert!(lookup.selector_ambiguity().unwrap().may_match(&names));
        lookup.native_resolution = None;
        assert!(lookup.selector_ambiguity().unwrap().may_match(&names));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17890: unsupported Rust import boundaries silently excluded targeted calls"
    )]
    fn targeted_import_boundary_requires_a_proven_identity() {
        use super::*;
        let mut lookup = CallDispatchLookup {
            status: Some(DefinitionLookupStatus::UnresolvableImportBoundary),
            boundaries: vec![CallDispatchBoundaryKind::UnresolvedReason(
                "Rust target is unknown".into(),
            )],
            ..Default::default()
        };
        assert!(lookup.selector_unknown());
        lookup.boundaries = vec![CallDispatchBoundaryKind::External {
            from_import_boundary: true,
            callee_text: None,
            normalized_static_owner: None,
            external_callee_identity: Some(ResolverOwnedExternalCalleeIdentity::new(
                Language::Rust,
                "other",
                "call",
            )),
        }];
        assert!(!lookup.selector_unknown());
        assert_eq!(lookup.selector_boundary_names(), ["other.call"]);
        lookup.exact_external_call =
            Some(ExactExternalCallProof::rust_external_call("other.call", 0));
        assert!(!lookup.selector_unknown());
        assert!(lookup.resolver_proven_static_external_call().is_some());
        for status in [
            DefinitionLookupStatus::NoDefinition,
            DefinitionLookupStatus::NotFound,
            DefinitionLookupStatus::NotAReference,
            DefinitionLookupStatus::UnsupportedLanguage,
        ] {
            lookup.status = Some(status);
            assert!(lookup.selector_unknown(), "{status:?} must remain unknown");
        }
        lookup.status = None;
        assert!(lookup.selector_unknown());
        lookup.status = Some(DefinitionLookupStatus::Resolved);
        lookup.exact_external_call = None;
        lookup.boundaries = vec![CallDispatchBoundaryKind::Unresolved(
            DefinitionLookupStatus::Resolved,
        )];
        assert!(lookup.selector_unknown());
        lookup.adjudicated_no_target = true;
        lookup.adjudicated_value_binding = true;
        assert!(!lookup.selector_unknown());
    }

    use super::*;

    use crate::analyzer::CodeUnitType;

    use crate::analyzer::Language;

    use crate::analyzer::usages::get_definition::DefinitionLookupDiagnostic;
    use crate::analyzer::usages::get_definition::DefinitionLookupOutcome;

    use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

    use std::collections::BTreeSet;

    #[test]
    fn cancelled_token_wins_over_stopped_incoming_projection() {
        use crate::analyzer::usages::finder::QueryResult;
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer, QueryReadIncomplete};

        let analyzer = MultiAnalyzer::default();
        let scope = AnalyzerQueryScope::new(&analyzer);
        let temp = tempfile::tempdir().unwrap();
        let target = CodeUnit::new(
            ProjectFile::new(temp.path(), "test.py"),
            CodeUnitType::Function,
            "",
            "target",
        );
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let query = QueryResult {
            candidate_files_budget_exhausted: false,
            completion: UsageQueryCompletion::Complete,
            candidate_files: Default::default(),
            candidate_files_truncated: false,
            source_bytes_truncated: false,
            source_byte_refusal: None,
            unavailable_sources: Vec::new(),
            refused_sources: Vec::new(),
            scanned_source_bytes: 0,
            candidate_files_sample: None,
            result: FuzzyResult::Incomplete {
                hits_by_overload: Default::default(),
                unproven_by_overload: Default::default(),
                unproven_total_by_overload: Default::default(),
                diagnostics: Vec::new(),
            },
            proof_authority: UsageProofAuthority::Legacy,
            graph_failure: None,
            advisory_diagnostics: Vec::new(),
        };
        let result = CallRelationService::project_incoming_query(
            &analyzer,
            scope.token(),
            &target,
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: 10,
                max_source_bytes: 1000,
                max_candidates: 10,
            },
            Some(&cancellation),
            query,
            Some(QueryReadIncomplete::ProviderNotPrepared),
            0,
        );
        assert!(result.cancelled, "{result:#?}");
        assert!(result.truncated, "{result:#?}");
        assert!(result.sites.is_empty(), "{result:#?}");
    }

    #[test]
    fn provider_stop_digest_preserves_legacy_bytes() {
        use brokk_bifrost_core::analyzer::query_read_incomplete::{ProofStop, ProviderProofStop};
        let read = crate::analyzer::QueryReadIncomplete::ProofStopped {
            stop: ProofStop::Provider(ProviderProofStop::ResolutionOpenBoundary),
            scope: crate::analyzer::QueryReadIncomplete::GLOBAL_STOP,
        };
        assert_eq!(
            canonical_incomplete_read_digest(&read),
            [
                0xda, 0xd2, 0x93, 0x94, 0x0a, 0x00, 0xd9, 0x78, 0x25, 0x36, 0x53, 0x58, 0x4b, 0x3b,
                0x0a, 0x2b, 0xbc, 0xf6, 0x5b, 0x1b, 0x0e, 0xaa, 0xb8, 0xbc, 0x65, 0x97, 0x4a, 0x4b,
                0x95, 0x82, 0x0e, 0xe8,
            ]
        );
        assert_eq!(
            format!("{read:?}"),
            "ProofStopped { reason: \"resolution_open_boundary\", cause: Some(Provider) }"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15442: retained dispatch syntax omitted its seed memo charges"
    )]
    fn optional_dispatch_memos_are_charged_before_window_retention() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;

        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "src/lib.rs");
        let mut session = CallRelationService::dispatch_session_retained_across_calls(
            file,
            Arc::from("fn a() {}"),
        );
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
        "8a77c7e2bef8: cached session admission bypassed dispatch-session retention accounting"
    )]
    fn session_admission_is_charged_and_eviction_returns_its_bytes() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;

        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "src/lib.rs");
        let mut session = CallRelationService::dispatch_session_retained_across_calls(
            file,
            Arc::from("fn a() {}"),
        );
        let syntax = session.retained_bytes();
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let admission = Arc::new(vec![0u8; 2048]);
        assert!(session.special_dispatch_memos.set_session_value(
            Arc::clone(&admission),
            2048,
            &budget,
        ));
        assert!(
            session
                .special_dispatch_memos
                .session_value::<Vec<u8>>()
                .is_some()
        );
        let charged = session.retained_bytes();
        assert!(
            charged >= syntax + 2048,
            "cached admission must report its bytes: {charged} vs {syntax}"
        );
        session.discard_optional_special_memos();
        assert!(
            session
                .special_dispatch_memos
                .session_value::<Vec<u8>>()
                .is_none()
        );
        assert_eq!(session.retained_bytes(), syntax);

        assert!(!session.special_dispatch_memos.set_session_value(
            Arc::clone(&admission),
            2048,
            &RetentionBudget::retain_nothing(),
        ));
        assert!(
            session
                .special_dispatch_memos
                .session_value::<Vec<u8>>()
                .is_none()
        );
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
    #[brokk_bifrost_test_macros::hardwon(
        "#13970: refusal metadata changed clean caller and callee receipt identities"
    )]
    fn clean_call_relation_digest_keeps_pre_refusal_encoding() {
        use crate::analyzer::canonical_hash::CanonicalHasher;
        use std::hash::Hash;
        #[allow(dead_code)]
        #[derive(Hash)]
        enum LegacyPayload {
            BudgetOmitted { subject: String },
            BudgetFileOmitted,
        }
        #[derive(Hash)]
        struct LegacyFacts {
            subject: String,
            scan_limits: Option<CallRelationLimits>,
            payload: LegacyPayload,
            omitted_count: Option<usize>,
            ambiguous_count: Option<usize>,
            configured_limit: Option<usize>,
        }
        let context = "target".to_string();
        let diagnostic = CallRelationDiagnostic::new(
            CallRelationDiagnosticCode::BudgetExhausted,
            CallRelationDiagnosticPayload::BudgetOmitted {
                subject: context.clone(),
            },
            context.clone(),
        );
        let mut fact_hasher =
            CallRelationFactHasher(CanonicalHasher::new(b"bifrost-call-diagnostic-facts:v1"));
        LegacyFacts {
            subject: context.clone(),
            scan_limits: None,
            payload: LegacyPayload::BudgetOmitted {
                subject: context.clone(),
            },
            omitted_count: None,
            ambiguous_count: None,
            configured_limit: None,
        }
        .hash(&mut fact_hasher);
        let old_facts = fact_hasher.0.finish();
        assert_eq!(
            diagnostic.facts.answer_digest(),
            old_facts,
            "the old payload discriminant is unchanged"
        );
        let mut old = CanonicalHasher::new(CALL_RELATION_ANSWER_DOMAIN);
        old.field("proof_authority", &[0]);
        old.field("truncated", &[0]);
        old.field("cancelled", &[0]);
        old.field("caller_inventory", &[0]);
        old.field("diagnostic", &[0]);
        old.field("reason", b"");
        old.field("context", context.as_bytes());
        old.field("facts", &old_facts);
        old.field("count", &u64::MAX.to_be_bytes());
        let result = CallRelationResult {
            diagnostics: vec![diagnostic],
            ..CallRelationResult::default()
        };
        assert_eq!(
            call_relation_answer_digest(&result),
            crate::analyzer::semantic::StableDigest::from_array(old.finish())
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
        let omitted = |location: Option<CallRelationDiagnosticLocation>| {
            let diagnostic = CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::CandidatesOmitted,
                LocatedCallRelationDiagnostic::from(
                    CallRelationDiagnosticPayload::IncomingOmitted {
                        target: "target".into(),
                        count: 1,
                    },
                )
                .at_locations(location),
                "target".into(),
            )
            .with_count(1);
            CallRelationResult {
                diagnostics: vec![diagnostic],
                ..Default::default()
            }
        };
        assert_eq!(
            omitted(None).diagnostics[0].message().to_string(),
            "omitted 1 incoming call candidate for target because exact caller or call syntax was unavailable"
        );
        let file = ProjectFile::new(std::env::temp_dir(), "caller.php");
        let location = |start_byte| CallRelationDiagnosticLocation {
            file: file.clone(),
            range: Some(Range {
                start_byte,
                end_byte: start_byte + 4,
                start_line: 1,
                end_line: 1,
            }),
            start_column: Some(start_byte + 1),
            end_column: Some(start_byte + 5),
        };
        assert_eq!(
            call_relation_answer_digest(&omitted(None)),
            call_relation_answer_digest(&omitted(Some(location(3))))
        );
        assert_eq!(
            call_relation_answer_digest(&omitted(Some(location(3)))),
            call_relation_answer_digest(&omitted(Some(location(30))))
        );
        let provider_stop = make(vec![Read::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ResolutionUnsupportedSemantic),
            scope: Read::GLOBAL_STOP,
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
    fn call_relation_digest_tracks_omitted_route_gap_units() {
        use crate::analyzer::QueryReadIncomplete as Read;
        use brokk_bifrost_core::analyzer::query_read_incomplete::RustRouteEvidenceGap;
        let mut units: Vec<[u8; 32]> = (0u16..200)
            .map(|n| {
                let mut key = [0; 32];
                key[..2].copy_from_slice(&n.to_be_bytes());
                key
            })
            .collect();
        let first = RustRouteEvidenceGap::units(&units);
        units[199][1] = 200;
        let second = RustRouteEvidenceGap::units(&units);
        assert_eq!(
            first.render(),
            second.render(),
            "changed key must be omitted from bounded text"
        );
        assert_ne!(
            canonical_incomplete_read_digest(&Read::RouteEvidenceGap(Box::new(first))),
            canonical_incomplete_read_digest(&Read::RouteEvidenceGap(Box::new(second)))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15808: a transient native store failure poisoned overlapping pooled call targets"
    )]
    fn transient_call_target_batches_do_not_poison_overlapping_replay() {
        use crate::analyzer::read_ledger::DerivationExecutionCause;
        use crate::analyzer::usages::get_definition::{
            DefinitionLookupReason, DefinitionResolution,
        };
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer};

        let (shared, _prefetches) = test_shared_call_target_cache(16 * 1024 * 1024);
        let file = ProjectFile::new(std::env::temp_dir(), "overlap.rs");
        let range = |start_byte| Range {
            start_byte,
            end_byte: start_byte + 1,
            start_line: 0,
            end_line: 0,
        };
        let (a, b, c) = (range(1), range(2), range(3));
        let outcome = |status| {
            CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
                DefinitionLookupOutcome {
                    selection_reason: None,
                    selected_sites: Vec::new(),
                    inventory_evidence: None,
                    incomplete_evidence: None,
                    status,
                    modeled_definitions: Vec::new(),
                    reference: None,
                    definitions: Vec::new(),
                    lexical_definition: None,
                    diagnostics: Vec::new(),
                },
            ))
        };
        let good = outcome(DefinitionLookupStatus::NotFound);
        let analyzer = MultiAnalyzer::default();
        let mut fill = CallBindingCache::default();
        let (value, reads) = fill.capture_entry(&analyzer, |_| good.clone());
        let reads = reads.expect("an admitted fill retains a receipt");
        let selected: Arc<[Range]> = Arc::from([a, b].as_slice());
        let entry = CallTargetEntry {
            target: RequestMemoEntry {
                value: Arc::new(value),
                reads: Arc::clone(&reads),
            },
            preparation: None,
            selected_batch: Some(Arc::clone(&selected)),
            charge: None,
        };
        shared.insert_batch(&file, &[a, b], &[(a, &entry), (b, &entry)]);
        assert!(shared.get_batch(&file, &[a, b]).is_some());
        assert!(
            shared.get_site(&file, a).is_none(),
            "a selected batch never stands in for an independent site receipt"
        );

        // A failed fill is rolled back by the request capture before it can be
        // retained or published, and the store error joins its receipt.
        let _scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let (_, failed_reads) = fill.capture_entry(&analyzer, |_| {
            let result: brokk_bifrost_store_api::error::Result<()> = Err(
                brokk_bifrost_store_api::error::StoreError::new("injected native store failure"),
            );
            assert!(super::super::common::memo_store_result(&analyzer, result).is_err());
            outcome(DefinitionLookupStatus::Unavailable)
        });
        assert!(
            failed_reads.is_none(),
            "a store failure rolls its fill back"
        );
        drop(_scope);
        assert!(
            shared.get_batch(&file, &[b, c]).is_none(),
            "a failed request publishes no partial batch"
        );
        assert!(
            !shared.prefetches.lock().unwrap()[&file]
                .batches
                .contains_key(&Arc::<[Range]>::from([b, c].as_slice()))
        );
        assert!(shared.get_site(&file, c).is_none());

        // An overlapping set keeps its own payload and receipt instead of
        // interning the first batch's differing outcome.
        let mut gap = outcome(DefinitionLookupStatus::Incomplete);
        gap.outcome
            .add_incomplete_reason(DefinitionLookupReason::Execution(
                DerivationExecutionCause::Provider,
            ));
        let (value, reads) = fill.capture_entry(&analyzer, |_| gap.clone());
        let reads = reads.expect("a reproducible gap is admitted");
        let selected: Arc<[Range]> = Arc::from([a, c].as_slice());
        let gap_entry = CallTargetEntry {
            target: RequestMemoEntry {
                value: Arc::new(value),
                reads: Arc::clone(&reads),
            },
            preparation: None,
            selected_batch: Some(Arc::clone(&selected)),
            charge: None,
        };
        shared.insert_batch(&file, &[a, c], &[(a, &gap_entry), (c, &gap_entry)]);
        {
            let first = shared.get_batch(&file, &[a, b]).expect("first batch");
            let second = shared.get_batch(&file, &[a, c]).expect("overlapping batch");
            assert_eq!(
                first[0].1.target.value.outcome.status,
                DefinitionLookupStatus::NotFound
            );
            assert_eq!(
                second[0].1.target.value.outcome.status,
                DefinitionLookupStatus::Incomplete
            );
            assert!(
                !Arc::ptr_eq(&first[0].1.target.reads, &second[0].1.target.reads),
                "overlapping sets keep their own receipts"
            );
        }

        // The exact hit replays the batch's own answer, not the overlap's.
        let mut replay =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        let _scope = AnalyzerQueryScope::for_advisory_read(&analyzer);
        assert!(replay.replay_selected_batch(&analyzer, &file, &[a, b], None));
        assert_eq!(
            replay.selected_call_targets[&(file.clone(), a)]
                .target
                .value
                .outcome
                .status,
            DefinitionLookupStatus::NotFound
        );
        drop(_scope);

        // Eviction releases the shared map's references, but this query still
        // holds the imported receipts, so their optional charge stays until it
        // drops them (see the dedicated charge-lifetime test).
        shared._evictor.evict();
        assert_eq!(shared.prefetches.lock().unwrap().capacity(), 0);
        assert!(shared.memory_budget.local_live_bytes() > 0);
        drop(replay);
        assert_eq!(shared.memory_budget.local_live_bytes(), 0);
    }

    fn test_shared_call_target_cache(
        capacity: usize,
    ) -> (
        CallTargetOutcomeCache,
        Arc<Mutex<SharedRustCallTargetFiles>>,
    ) {
        let prefetches = Arc::new(Mutex::new(HashMap::default()));
        let evictor: Arc<dyn MemoryPressureEvictor> = Arc::new(CallTargetBatchEvictor {
            prefetches: Arc::downgrade(&prefetches),
        });
        (
            CallTargetOutcomeCache {
                authority: CallTargetOutcomeAuthority {
                    workspace: WorkspaceContentIdentity::unattested(),
                    analysis_generation: 0,
                    active_model_set_hash: None,
                },
                prefetches: Arc::clone(&prefetches),
                memory_budget: ExecutionMemoryBudget::new(capacity, None),
                _evictor: evictor,
            },
            prefetches,
        )
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "c40ec6841284: a refused optional reservation still published part of a call-target batch"
    )]
    fn optional_budget_refusal_publishes_no_partial_batch() {
        use crate::analyzer::MultiAnalyzer;
        use crate::analyzer::usages::get_definition::DefinitionResolution;

        let (shared, prefetches) = test_shared_call_target_cache(1);
        let file = ProjectFile::new(std::env::temp_dir(), "refused.rs");
        let range = |start_byte| Range {
            start_byte,
            end_byte: start_byte + 1,
            start_line: 0,
            end_line: 0,
        };
        let (a, b) = (range(1), range(2));
        let outcome = CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
            DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                status: DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(),
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
        ));
        let analyzer = MultiAnalyzer::default();
        let mut fill = CallBindingCache::default();
        let (value, reads) = fill.capture_entry(&analyzer, |_| outcome.clone());
        let reads = reads.expect("an admitted fill retains a receipt");
        let selected: Arc<[Range]> = Arc::from([a, b].as_slice());
        let entry = CallTargetEntry {
            target: RequestMemoEntry {
                value: Arc::new(value),
                reads,
            },
            preparation: None,
            selected_batch: Some(Arc::clone(&selected)),
            charge: None,
        };
        // Both publications are refused by the optional budget: no outcome
        // payload, no receipt, and no batch key becomes visible.
        shared.insert_batch(&file, &[a, b], &[(a, &entry), (b, &entry)]);
        shared.insert_site(&file, a, {
            let mut site = entry.clone();
            site.selected_batch = None;
            site
        });
        assert!(shared.get_batch(&file, &[a, b]).is_none());
        assert!(shared.get_site(&file, a).is_none());
        assert!(prefetches.lock().unwrap().get(&file).is_none());
        assert_eq!(shared.memory_budget.local_live_bytes(), 0);

        // The requesting query still keeps its own answers and receipts.
        let mut local = CallBindingCache::default();
        let (_, local_reads) = local.capture_entry(&analyzer, |_| outcome.clone());
        assert!(local_reads.is_some());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "c40ec6841284: batch publication copied outcomes before optional admission"
    )]
    fn refused_publication_clones_no_outcomes() {
        use crate::analyzer::MultiAnalyzer;
        use crate::analyzer::usages::common::{QueryMemoOwner, with_memo_fill_refusal_for_test};
        use crate::analyzer::usages::get_definition::DefinitionResolution;

        let analyzer = MultiAnalyzer::default();
        let outcome = CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
            DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                status: DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(),
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
        ));
        let range = |start_byte| Range {
            start_byte,
            end_byte: start_byte + 1,
            start_line: 0,
            end_line: 0,
        };
        let (a, b) = (range(1), range(2));
        let publish = |capacity: usize, refuse_fill: bool| {
            let (shared, _prefetches) = test_shared_call_target_cache(capacity);
            let file = ProjectFile::new(std::env::temp_dir(), "publication_clone.rs");
            let mut cache =
                CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
            let (value, reads) = if refuse_fill {
                with_memo_fill_refusal_for_test(QueryMemoOwner::CallBinding, || {
                    cache.capture_entry(&analyzer, |_| outcome.clone())
                })
            } else {
                cache.capture_entry(&analyzer, |_| outcome.clone())
            };
            let reads = reads.expect("the fill keeps its request-local receipt");
            cache.retain_selected_batch(
                &file,
                &[a, b],
                vec![value.clone(), value],
                None,
                reads,
                None,
            );
            reset_publication_outcome_clones_for_test();
            cache.publish_selected_batch(&file, &[a, b]);
            (
                publication_outcome_clones_for_test(),
                shared.get_batch(&file, &[a, b]).is_some(),
                shared.memory_budget.local_live_bytes(),
            )
        };
        assert_eq!(
            publish(16 * 1024 * 1024, true),
            (0, false, 0),
            "a non-admissible batch copies nothing and reserves nothing"
        );
        assert_eq!(
            publish(1, false),
            (0, false, 0),
            "a refused optional reservation copies nothing and publishes nothing"
        );
        let (clones, published, charged) = publish(16 * 1024 * 1024, false);
        assert_eq!(
            clones, 2,
            "an admitted batch copies each retained outcome once"
        );
        assert!(published);
        assert!(charged > 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16206: an exact singleton refinement adopted a batch receipt with sibling reads"
    )]
    fn exact_singleton_adopts_only_single_site_receipts() {
        use crate::analyzer::MultiAnalyzer;
        use crate::analyzer::usages::get_definition::DefinitionResolution;

        let (shared, _prefetches) = test_shared_call_target_cache(16 * 1024 * 1024);
        let file = ProjectFile::new(std::env::temp_dir(), "singleton.rs");
        let range = |start_byte| Range {
            start_byte,
            end_byte: start_byte + 1,
            start_line: 0,
            end_line: 0,
        };
        let (a, b) = (range(1), range(2));
        let outcome = CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
            DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                status: DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(),
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
        ));
        let analyzer = MultiAnalyzer::default();
        let mut fill = CallBindingCache::default();
        let (value, reads) = fill.capture_entry(&analyzer, |_| outcome.clone());
        let reads = reads.expect("an admitted fill retains a receipt");
        let selected: Arc<[Range]> = Arc::from([a, b].as_slice());
        let mut entry = CallTargetEntry {
            target: RequestMemoEntry {
                value: Arc::new(value),
                reads: Arc::clone(&reads),
            },
            preparation: None,
            selected_batch: Some(Arc::clone(&selected)),
            charge: None,
        };
        shared.insert_batch(&file, &[a, b], &[(a, &entry), (b, &entry)]);

        // A site inside a two-site batch is not an independent singleton: the
        // refinement path must not adopt its receipt.
        let mut cache =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        cache.load_shared_singleton_call_target(&analyzer, &file, a, None);
        assert!(
            cache.call_targets.is_empty(),
            "a non-singleton batch never feeds a scalar site"
        );

        // An independently captured site entry is exactly one site's work.
        entry.selected_batch = None;
        shared.insert_site(&file, b, entry.clone());
        cache.load_shared_singleton_call_target(&analyzer, &file, b, None);
        assert!(Arc::ptr_eq(
            &cache.call_targets[&(file.clone(), b)].target.reads,
            &entry.target.reads
        ));
        assert!(shared.get_batch(&file, &[b]).is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16206: a shared batch receipt was walked once per consuming member"
    )]
    fn one_selected_batch_receipt_replays_once_per_consuming_capture() {
        use crate::analyzer::ReadKey;
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::usages::get_definition::DefinitionResolution;
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer};

        let (shared, _prefetches) = test_shared_call_target_cache(16 * 1024 * 1024);
        let file = ProjectFile::new(std::env::temp_dir(), "replay_once.rs");
        let range = |start_byte| Range {
            start_byte,
            end_byte: start_byte + 1,
            start_line: 0,
            end_line: 0,
        };
        let ranges = [range(1), range(2), range(3)];
        let outcome = CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
            DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                status: DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(),
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
        ));
        let analyzer = MultiAnalyzer::default();
        let keys = [
            ReadKey::PathAbsent {
                language: Language::Rust,
                rel_path: "one.rs".into(),
            },
            ReadKey::PathAbsent {
                language: Language::Rust,
                rel_path: "two.rs".into(),
            },
        ];
        let mut fill = CallBindingCache::default();
        let (value, reads) = fill.capture_entry(&analyzer, |_| {
            for key in &keys {
                analyzer.record_read(key.clone());
            }
            outcome.clone()
        });
        let reads = reads.expect("an admitted fill retains a receipt");
        let selected: Arc<[Range]> = Arc::from(ranges.as_slice());
        let entry = CallTargetEntry {
            target: RequestMemoEntry {
                value: Arc::new(value),
                reads,
            },
            preparation: None,
            selected_batch: Some(Arc::clone(&selected)),
            charge: None,
        };
        shared.insert_batch(
            &file,
            &ranges,
            &ranges
                .iter()
                .map(|range| (*range, &entry))
                .collect::<Vec<_>>(),
        );

        let _scope = AnalyzerQueryScope::for_advisory_read(&analyzer);
        let mut cache =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        reset_selected_receipt_replays_for_test();
        // The prefetch imports the batch and resolves the prefetch operation
        // itself; every row is then resolved twice, all in one capture.
        let (answers, receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
            assert!(cache.replay_selected_batch(&analyzer, &file, &ranges, None));
            let handle = cache
                .selected_call_batch(&file, &ranges)
                .expect("the imported batch is the selected set");
            assert!(Arc::ptr_eq(&handle, &selected));
            let mut answers = Vec::new();
            for _ in 0..2 {
                for range in &ranges {
                    answers.push(cache.resolved_selected_call_target(
                        &analyzer,
                        &file,
                        *range,
                        Some(&handle),
                        None,
                    ));
                }
            }
            answers
        });
        assert!(answers.iter().all(Option::is_some));
        assert_eq!(
            selected_receipt_replays_for_test(),
            1,
            "one batch receipt reaches one consuming capture once, not once per member or lookup"
        );
        assert_eq!(
            receipt.captured_keys().len(),
            keys.len(),
            "the capture records the receipt's own keys"
        );

        // A different capture receives its own full replay.
        let (_, fresh) = QueryReadReceipt::capture(&analyzer, || {
            let handle = cache
                .selected_call_batch(&file, &ranges)
                .expect("the local batch keeps its handle");
            for range in &ranges {
                assert!(
                    cache
                        .resolved_selected_call_target(
                            &analyzer,
                            &file,
                            *range,
                            Some(&handle),
                            None,
                        )
                        .is_some()
                );
            }
        });
        assert_eq!(
            selected_receipt_replays_for_test(),
            2,
            "a different consuming capture gets the full replay"
        );
        assert_eq!(receipt.digest(), fresh.digest(), "receipts stay exact");
        assert_eq!(receipt.captured_keys().len(), fresh.captured_keys().len());
        assert_eq!(receipt.incomplete_reasons(), fresh.incomplete_reasons());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17890: selector chunk receipts were replayed once per row"
    )]
    fn external_selector_replays_shared_receipt_once_per_capture() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer};
        let analyzer = MultiAnalyzer::default();
        let mut cache = CallBindingCache::default();
        let file = ProjectFile::new(std::env::temp_dir(), "selector-replay.rs");
        let (_, reads) = cache.capture_entry(&analyzer, |_| ());
        let reads = reads.expect("captured receipt");
        let spans = (0..4)
            .map(|n| Range {
                start_byte: n,
                end_byte: n + 1,
                start_line: 0,
                end_line: 0,
            })
            .collect::<Vec<_>>();
        reset_selected_receipt_replays_for_test();
        reset_replay_tracker_probes_for_test();
        let _scope = AnalyzerQueryScope::for_advisory_read(&analyzer);
        for _ in 0..2 {
            for span in &spans {
                cache.targeted_dispatches.insert(
                    (file.clone(), *span),
                    RequestMemoEntry {
                        value: CapturedExternalDispatch {
                            macro_call: None,
                            static_call: None,
                            complete: true,
                            unknown: false,
                            ambiguity: None,
                            proven_workspace: true,
                            boundary_names: Vec::new(),
                        },
                        reads: Arc::clone(&reads),
                    },
                );
            }
            let _receipt = QueryReadReceipt::capture_deferred(&analyzer, || {
                for span in &spans {
                    let (_, excluded) = cache.targeted_external_call_dispatch_with_exclusion(
                        &analyzer,
                        &file,
                        *span,
                        None,
                        false,
                        &HashSet::default(),
                    );
                    assert!(excluded);
                }
            });
        }
        assert_eq!(
            selected_receipt_replays_for_test(),
            2,
            "one replay per consuming capture"
        );
        assert_eq!(
            replay_tracker_probes_for_test(),
            8,
            "one constant-time probe per row"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16206: the replay tracker scanned every receipt already seen in the capture"
    )]
    fn replay_tracker_checks_are_linear_in_consumed_batches() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::usages::get_definition::DefinitionResolution;
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer};

        let analyzer = MultiAnalyzer::default();
        let outcome = CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
            DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                status: DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(),
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
        ));
        let run = |batches: usize| {
            let mut cache = CallBindingCache::default();
            let mut windows = Vec::new();
            for index in 0..batches {
                let file = ProjectFile::new(
                    std::env::temp_dir(),
                    format!("tracker_{batches}_{index}.rs"),
                );
                let range = Range {
                    start_byte: index,
                    end_byte: index + 1,
                    start_line: 0,
                    end_line: 0,
                };
                let (value, reads) = cache.capture_entry(&analyzer, |_| outcome.clone());
                let reads = reads.expect("an admitted fill retains a receipt");
                cache.retain_selected_batch(&file, &[range], vec![value], None, reads, None);
                windows.push((file, range));
            }
            reset_selected_receipt_replays_for_test();
            reset_replay_tracker_probes_for_test();
            let _scope = AnalyzerQueryScope::for_advisory_read(&analyzer);
            let _receipt = QueryReadReceipt::capture_deferred(&analyzer, || {
                // Every batch is consumed twice: the first pass replays its own
                // receipt, the second is an in-capture hit.
                for _ in 0..2 {
                    for (file, range) in &windows {
                        let handle = cache
                            .selected_call_batch(file, std::slice::from_ref(range))
                            .expect("local batch");
                        assert!(
                            cache
                                .resolved_selected_call_target(
                                    &analyzer,
                                    file,
                                    *range,
                                    Some(&handle),
                                    None,
                                )
                                .is_some()
                        );
                    }
                }
            });
            (
                replay_tracker_probes_for_test(),
                selected_receipt_replays_for_test(),
            )
        };
        assert_eq!(
            run(1),
            (2, 1),
            "one hash probe per replay check, one replay per receipt"
        );
        assert_eq!(
            run(32),
            (64, 32),
            "one hash probe per consumed receipt, never a scan over earlier batches"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16206: the replay tracker kept a strong receipt reference after its last consumer"
    )]
    fn replayed_receipts_hold_no_strong_reference_or_charge() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::usages::get_definition::DefinitionResolution;
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer};

        let (shared, _prefetches) = test_shared_call_target_cache(16 * 1024 * 1024);
        let file = ProjectFile::new(std::env::temp_dir(), "tracker_lifetime.rs");
        let range = |start_byte| Range {
            start_byte,
            end_byte: start_byte + 1,
            start_line: 0,
            end_line: 0,
        };
        let (a, b) = (range(1), range(2));
        let outcome = CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
            DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                status: DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(),
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
        ));
        let analyzer = MultiAnalyzer::default();
        let mut fill = CallBindingCache::default();
        let (value, reads) = fill.capture_entry(&analyzer, |_| outcome.clone());
        let reads = reads.expect("an admitted fill retains a receipt");
        let selected: Arc<[Range]> = Arc::from([a].as_slice());
        let entry = CallTargetEntry {
            target: RequestMemoEntry {
                value: Arc::new(value),
                reads: Arc::clone(&reads),
            },
            preparation: None,
            selected_batch: Some(Arc::clone(&selected)),
            charge: None,
        };
        assert!(shared.insert_batch(&file, &[a], &[(a, &entry)]).is_some());
        // Publication borrowed the entry; drop the local owner so only the
        // receipt observer below holds it strongly.
        drop(entry);
        assert!(shared.memory_budget.local_live_bytes() > 0);

        let _scope = AnalyzerQueryScope::for_advisory_read(&analyzer);
        let mut query =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        let _capture = QueryReadReceipt::capture_deferred(&analyzer, || {
            assert!(query.replay_selected_batch(&analyzer, &file, &[a], None));
            let handle = query
                .selected_call_batch(&file, &[a])
                .expect("the imported batch is the selected set");
            assert!(
                query
                    .resolved_selected_call_target(&analyzer, &file, a, Some(&handle), None)
                    .is_some()
            );
        });
        // Replace the query's local batch: the imported entry and its strong
        // receipt reference drop, but this capture's tracker record stays.
        let (replacement, replacement_reads) = query.capture_entry(&analyzer, |_| outcome.clone());
        let replacement_reads = replacement_reads.expect("an admitted fill retains a receipt");
        query.retain_selected_batch(
            &file,
            &[b],
            vec![replacement],
            None,
            replacement_reads,
            None,
        );
        // Evict the shared publication as memory pressure would.
        shared._evictor.evict();
        assert_eq!(shared.prefetches.lock().unwrap().capacity(), 0);
        assert_eq!(
            shared.memory_budget.local_live_bytes(),
            0,
            "the charge dies with the last strong owner"
        );
        assert_eq!(
            Arc::strong_count(&reads),
            1,
            "only this test holds the receipt strongly"
        );
        let tracked = query
            .replayed_captures
            .iter()
            .flat_map(|(_, receipts)| receipts.values())
            .find(|tracked| std::sync::Weak::ptr_eq(&tracked.reads, &Arc::downgrade(&reads)))
            .expect("the tracker recorded the batch receipt")
            .reads
            .clone();
        assert_eq!(tracked.strong_count(), 1);
        drop(reads);
        assert_eq!(tracked.strong_count(), 0);
        assert!(
            tracked.upgrade().is_none(),
            "the receipt payload drops with its last owner, not with the tracker"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16206: an assembled selected batch replayed only its first site's receipt"
    )]
    fn assembled_batch_replays_every_sites_own_receipt() {
        use crate::analyzer::ReadKey;
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::usages::get_definition::DefinitionResolution;
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer};

        let analyzer = MultiAnalyzer::default();
        let file = ProjectFile::new(std::env::temp_dir(), "assembled.rs");
        let range = |start_byte| Range {
            start_byte,
            end_byte: start_byte + 1,
            start_line: 0,
            end_line: 0,
        };
        let (a, b) = (range(1), range(2));
        let outcome = CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
            DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                status: DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(),
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
        ));
        let key = |site: &str| ReadKey::PathAbsent {
            language: Language::Rust,
            rel_path: format!("{site}.rs").into(),
        };
        let gap = |site: &str| {
            crate::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
                format!("{site} site gap").into(),
            )
        };
        let mut cache = CallBindingCache::default();
        let (value_a, reads_a) = cache.capture_entry(&analyzer, |_| {
            analyzer.record_read(key("first"));
            analyzer.record_query_incomplete(gap("first"));
            outcome.clone()
        });
        let reads_a = reads_a.expect("an admitted fill retains a receipt");
        let (value_b, reads_b) = cache.capture_entry(&analyzer, |_| {
            analyzer.record_read(key("second"));
            analyzer.record_query_incomplete(gap("second"));
            outcome.clone()
        });
        let reads_b = reads_b.expect("an admitted fill retains a receipt");
        let site_entry = |value, reads| CallTargetEntry {
            target: RequestMemoEntry {
                value: Arc::new(value),
                reads,
            },
            preparation: None,
            selected_batch: None,
            charge: None,
        };
        cache
            .call_targets
            .insert((file.clone(), a), site_entry(value_a, Arc::clone(&reads_a)));
        cache
            .call_targets
            .insert((file.clone(), b), site_entry(value_b, Arc::clone(&reads_b)));
        // The binding prefetch assembles the complete set from earlier scalar
        // lookups; the two members keep different receipts.
        cache.assemble_selected_batch(
            &file,
            &[a, b],
            [
                (a, cache.call_targets[&(file.clone(), a)].clone()),
                (b, cache.call_targets[&(file.clone(), b)].clone()),
            ]
            .into_iter()
            .collect(),
        );
        assert_eq!(
            cache.selected_call_batch(&file, &[a, b]).as_deref(),
            Some(&[a, b][..])
        );

        let _scope = AnalyzerQueryScope::for_advisory_read(&analyzer);
        let (_, expected) = QueryReadReceipt::capture_deferred(&analyzer, || {
            reads_a.replay(&analyzer);
            reads_b.replay(&analyzer);
        });
        let (_, actual) = QueryReadReceipt::capture_deferred(&analyzer, || {
            assert!(cache.replay_selected_batch(&analyzer, &file, &[a, b], None));
        });
        let mut expected_keys = expected.captured_keys();
        expected_keys.sort();
        let mut actual_keys = actual.captured_keys();
        actual_keys.sort();
        assert_eq!(
            actual_keys, expected_keys,
            "every assembled site's keys reach the capture"
        );
        assert_eq!(actual.incomplete_reasons(), expected.incomplete_reasons());
        assert_eq!(actual.digest(), expected.digest());
        assert!(actual.incomplete_reasons().contains(&gap("first")));
        assert!(actual.incomplete_reasons().contains(&gap("second")));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16479: a filtered callee's batch receipt leaked into a narrowed binding lookup"
    )]
    fn filtered_shape_sites_never_import_the_dropped_callees_receipt() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::usages::get_definition::DefinitionResolution;
        use crate::analyzer::{AnalyzerConfig, ReadKey, TestProject, WorkspaceAnalyzer};

        let root = tempfile::tempdir().expect("temporary workspace");
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(TestProject::new(root.path().to_path_buf(), Language::None)),
            AnalyzerConfig::default(),
        )
        .expect("workspace");
        let analyzer = workspace.analyzer();
        let file = ProjectFile::new(root.path(), "filtered");
        let range = |start_byte| Range {
            start_byte,
            end_byte: start_byte + 1,
            start_line: 0,
            end_line: 0,
        };
        let (a, b) = (range(1), range(2));
        let outcome = CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
            DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                status: DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(),
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
        ));
        let dropped_read = ReadKey::PathAbsent {
            language: Language::None,
            rel_path: "dropped.py".into(),
        };
        let dropped_gap =
            crate::analyzer::QueryReadIncomplete::SemanticEvidenceGap("dropped callee gap".into());
        let (value, reads) = {
            let mut fill = CallBindingCache::default();
            fill.capture_entry(analyzer, |_| {
                analyzer.record_read(dropped_read.clone());
                analyzer.record_query_incomplete(dropped_gap.clone());
                outcome.clone()
            })
        };
        let reads = reads.expect("an admitted fill retains a receipt");
        // One shape prefetch batch resolves both callees and shares its receipt
        // (including the dropped callee's read and gap) across them.
        let mut cache = CallBindingCache::default();
        cache.retain_selected_batch(
            &file,
            &[a, b],
            vec![outcome.clone(), value],
            None,
            Arc::clone(&reads),
            None,
        );
        let (_, shape) = QueryReadReceipt::capture_deferred(analyzer, || {
            let handle = cache
                .selected_call_batch(&file, &[a, b])
                .expect("shape batch");
            for range in [a, b] {
                assert!(
                    cache
                        .resolved_selected_call_target(analyzer, &file, range, Some(&handle), None,)
                        .is_some()
                );
            }
        });
        assert!(shape.captured_keys().contains(&dropped_read));
        assert!(shape.incomplete_reasons().contains(&dropped_gap));

        // A filter drops b. The narrowed prefetch must never relabel the
        // multi-site batch receipt as the survivor's singleton receipt.
        let (_, narrowed) = QueryReadReceipt::capture_deferred(analyzer, || {
            cache
                .prefetch_missing_selected_call_targets(&workspace, [(file.clone(), a)], None)
                .expect("prefetch");
        });
        assert!(
            cache.selected_call_batch(&file, &[a]).is_none(),
            "a multi-site batch receipt is never relabelled as a singleton"
        );
        assert!(
            !narrowed.captured_keys().contains(&dropped_read),
            "the narrowed prefetch imports no dropped callee reads"
        );
        assert!(
            !narrowed.incomplete_reasons().contains(&dropped_gap),
            "the narrowed prefetch imports no dropped callee gaps"
        );

        // A different capture resolving the surviving site records nothing of
        // the dropped callee's receipt either.
        let (_, lookup) = QueryReadReceipt::capture_deferred(analyzer, || {
            let _ = cache.resolved_selected_call_target(analyzer, &file, a, None, None);
        });
        assert!(!lookup.captured_keys().contains(&dropped_read));
        assert!(!lookup.incomplete_reasons().contains(&dropped_gap));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16206: importers deep-copied a shared call-target outcome instead of sharing it"
    )]
    fn importers_share_one_published_outcome_payload() {
        use crate::analyzer::MultiAnalyzer;
        use crate::analyzer::usages::get_definition::DefinitionResolution;

        let (shared, _prefetches) = test_shared_call_target_cache(16 * 1024 * 1024);
        let file = ProjectFile::new(std::env::temp_dir(), "shared_payload.rs");
        let range = |start_byte| Range {
            start_byte,
            end_byte: start_byte + 1,
            start_line: 0,
            end_line: 0,
        };
        let (a, b) = (range(1), range(2));
        let outcome = CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
            DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                status: DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(),
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
        ));
        let analyzer = MultiAnalyzer::default();
        let mut fill = CallBindingCache::default();
        let (value_a, reads) = fill.capture_entry(&analyzer, |_| outcome.clone());
        let reads = reads.expect("an admitted fill retains a receipt");
        let value_b = value_a.clone();
        let selected: Arc<[Range]> = Arc::from([a, b].as_slice());
        let entry = |value, reads| CallTargetEntry {
            target: RequestMemoEntry {
                value: Arc::new(value),
                reads,
            },
            preparation: None,
            selected_batch: Some(Arc::clone(&selected)),
            charge: None,
        };
        let entry_a = entry(value_a, Arc::clone(&reads));
        let entry_b = entry(value_b, Arc::clone(&reads));
        assert!(
            shared
                .insert_batch(&file, &[a, b], &[(a, &entry_a), (b, &entry_b)])
                .is_some()
        );
        let charged = shared.memory_budget.local_live_bytes();
        assert!(charged > 0);

        let mut first =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        let mut second =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        assert!(first.replay_selected_batch(&analyzer, &file, &[a, b], None));
        assert!(second.replay_selected_batch(&analyzer, &file, &[a, b], None));
        let published = shared.get_batch(&file, &[a, b]).expect("published batch");
        let published_a = Arc::clone(&published[0].1.target.value);
        drop(published);
        let first_a = Arc::clone(&first.selected_call_targets[&(file.clone(), a)].target.value);
        let second_a = Arc::clone(
            &second.selected_call_targets[&(file.clone(), a)]
                .target
                .value,
        );
        assert!(
            Arc::ptr_eq(&first_a, &second_a),
            "two importers share the published outcome payload"
        );
        assert!(
            Arc::ptr_eq(&first_a, &published_a),
            "importers share the publisher's payload, not a deep copy"
        );

        // One publication charge covers that one payload and stays alive until
        // the last importer drops.
        shared._evictor.evict();
        assert_eq!(shared.prefetches.lock().unwrap().capacity(), 0);
        assert_eq!(shared.memory_budget.local_live_bytes(), charged);
        drop(first);
        assert_eq!(shared.memory_budget.local_live_bytes(), charged);
        drop(second);
        assert_eq!(shared.memory_budget.local_live_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16479: joining a prefetched set scanned and copied earlier sites quadratically"
    )]
    fn batch_assembly_costs_one_step_per_range() {
        use crate::analyzer::usages::get_definition::DefinitionResolution;
        use crate::analyzer::{AnalyzerConfig, TestProject, WorkspaceAnalyzer};

        let root = tempfile::tempdir().expect("temporary workspace");
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(TestProject::new(root.path().to_path_buf(), Language::None)),
            AnalyzerConfig::default(),
        )
        .expect("workspace");
        let analyzer = workspace.analyzer();
        let file = ProjectFile::new(root.path(), "assembly");
        let range = |start_byte| Range {
            start_byte,
            end_byte: start_byte + 1,
            start_line: 0,
            end_line: 0,
        };
        let ranges = [range(1), range(2), range(3), range(4)];
        let outcome = CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
            DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                status: DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(),
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
        ));
        let candidates = || {
            ranges
                .iter()
                .map(|range| (file.clone(), *range))
                .collect::<Vec<_>>()
        };

        // A prefetch that already retained exactly this set skips the join
        // before copying anything.
        let mut complete = CallBindingCache::default();
        let (value, reads) = complete.capture_entry(analyzer, |_| outcome.clone());
        let reads = reads.expect("an admitted fill retains a receipt");
        let selected: Arc<[Range]> = Arc::from(ranges.as_slice());
        complete.retain_selected_batch(
            &file,
            &ranges,
            vec![value; ranges.len()],
            None,
            reads,
            None,
        );
        assert_eq!(selected.as_ref(), ranges.as_slice());
        reset_assembly_range_steps_for_test();
        complete
            .prefetch_missing_selected_call_targets(&workspace, candidates(), None)
            .expect("prefetch");
        assert_eq!(
            assembly_range_steps_for_test(),
            0,
            "a complete set skips the join entirely"
        );

        // A mixed set joins earlier per-site entries with the remainder by
        // key: one step per range, never a scan over a growing vector.
        let mut mixed = CallBindingCache::default();
        for range in &ranges[..2] {
            let (value, reads) = mixed.capture_entry(analyzer, |_| outcome.clone());
            let reads = reads.expect("an admitted fill retains a receipt");
            mixed.call_targets.insert(
                (file.clone(), *range),
                CallTargetEntry {
                    target: RequestMemoEntry {
                        value: Arc::new(value),
                        reads,
                    },
                    preparation: None,
                    selected_batch: None,
                    charge: None,
                },
            );
        }
        reset_assembly_range_steps_for_test();
        mixed
            .prefetch_missing_selected_call_targets(&workspace, candidates(), None)
            .expect("prefetch");
        assert_eq!(
            assembly_range_steps_for_test(),
            ranges.len(),
            "one keyed step per range"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "c40ec6841284: imported call-target receipts released their optional charge on shared eviction"
    )]
    fn imported_call_target_receipts_stay_charged_until_the_last_consumer_drops() {
        use crate::analyzer::usages::get_definition::DefinitionResolution;
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer};

        let (shared, _prefetches) = test_shared_call_target_cache(16 * 1024 * 1024);
        let file = ProjectFile::new(std::env::temp_dir(), "charged.rs");
        let range = |start_byte| Range {
            start_byte,
            end_byte: start_byte + 1,
            start_line: 0,
            end_line: 0,
        };
        let (a, b, c) = (range(1), range(2), range(3));
        let outcome = CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
            DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                status: DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(),
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
        ));
        let analyzer = MultiAnalyzer::default();
        let mut fill = CallBindingCache::default();
        let (value, reads) = fill.capture_entry(&analyzer, |_| outcome.clone());
        let reads = reads.expect("an admitted fill retains a receipt");
        let selected: Arc<[Range]> = Arc::from([a, b].as_slice());
        let entry = CallTargetEntry {
            target: RequestMemoEntry {
                value: Arc::new(value),
                reads: Arc::clone(&reads),
            },
            preparation: None,
            selected_batch: Some(Arc::clone(&selected)),
            charge: None,
        };
        assert!(
            shared
                .insert_batch(&file, &[a, b], &[(a, &entry), (b, &entry)])
                .is_some(),
            "the batch is admitted"
        );
        let (value, reads) = fill.capture_entry(&analyzer, |_| outcome.clone());
        let reads = reads.expect("an admitted fill retains a receipt");
        let site = CallTargetEntry {
            target: RequestMemoEntry {
                value: Arc::new(value),
                reads,
            },
            preparation: None,
            selected_batch: None,
            charge: None,
        };
        assert!(
            shared.insert_site(&file, c, site).is_some(),
            "the site is admitted"
        );
        let charged = shared.memory_budget.local_live_bytes();
        assert!(charged > 0, "publication charges the optional budget");

        let _scope = AnalyzerQueryScope::for_advisory_read(&analyzer);
        let mut query =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        assert!(query.replay_selected_batch(&analyzer, &file, &[a, b], None));
        assert!(query.selected_call_targets.contains_key(&(file.clone(), a)));
        query.load_shared_scalar_call_target(&analyzer, &file, c, None);
        assert!(query.call_targets.contains_key(&(file.clone(), c)));
        drop(_scope);

        // Eviction drops only the shared map's references. The query still
        // holds the imported receipts and ranges, so their charge survives.
        shared._evictor.evict();
        assert_eq!(shared.prefetches.lock().unwrap().capacity(), 0);
        assert_eq!(
            shared.memory_budget.local_live_bytes(),
            charged,
            "imported receipts stay charged after shared eviction"
        );
        drop(query);
        assert_eq!(
            shared.memory_budget.local_live_bytes(),
            0,
            "the last consumer releases the charge"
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
        let (value, reads) = cache.capture_entry(workspace.analyzer(), |_| CallTargetLookupOutcome::from_resolution(
            crate::analyzer::usages::get_definition::DefinitionResolution::from(DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
        status: crate::analyzer::usages::get_definition::DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(), reference: None, definitions: Vec::new(), lexical_definition: None, diagnostics: Vec::new(),
            })
        ));
        cache.call_targets.insert(
            (file.clone(), range),
            CallTargetEntry {
                target: RequestMemoEntry {
                    value: Arc::new(value),
                    reads: reads.expect("test entry is admitted"),
                },
                preparation: None,
                selected_batch: None,
                charge: None,
            },
        );
        assert!(
            cache
                .prefetch_selected_call_targets_with_receipts(&workspace, [(file, range)], None)
                .is_none()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22647: a shared hit must discard the scalar window on rollback"
    )]
    fn shared_scalar_hit_rollback_retires_the_session() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::usages::common::{QueryMemoOwner, with_memo_fill_reason_for_test};
        use crate::analyzer::usages::get_definition::DefinitionResolution;
        use crate::analyzer::{MultiAnalyzer, QueryReadIncomplete};

        let analyzer = MultiAnalyzer::default();
        let file = ProjectFile::new(std::env::temp_dir(), "hit.rs");
        let range = Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            end_line: 1,
        };
        let outcome = CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
            DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                status: DefinitionLookupStatus::NotFound,
                modeled_definitions: Vec::new(),
                reference: None,
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            },
        ));
        let (shared, _) = test_shared_call_target_cache(16 * 1024 * 1024);
        let mut fill =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        let (_, reads) = fill.capture_entry(&analyzer, |_| ());
        fill.retain_scalar_target(&file, range, &outcome, reads.unwrap());
        assert!(shared.get_site(&file, range).is_some());
        let mut cache = CallBindingCache::default().with_shared_call_target_outcomes(Some(shared));
        let mut session = CallTargetScalarSession::new(&analyzer);
        let failure = QueryReadIncomplete::StoreFailure(crate::analyzer::store::StoreError::new(
            "shared hit rollback",
        ));
        let (value, reads) = QueryReadReceipt::capture(&analyzer, || {
            with_memo_fill_reason_for_test(QueryMemoOwner::CallBinding, failure, || {
                cache.resolved_call_target_in_session(
                    &analyzer,
                    &file,
                    range,
                    None,
                    Some(&mut session),
                )
            })
        });
        assert_eq!(
            value.unwrap().outcome.status,
            DefinitionLookupStatus::NotFound
        );
        assert!(!reads.incomplete_reasons().is_empty());
        assert!(session.is_retired_for_test());
        assert!(cache.call_targets.is_empty());
        assert!(!cache.has_completed_call_target(&file, range));
    }

    #[test]
    fn exact_shared_batch_in_session_adopts_singleton_and_reuses_window() {
        use crate::analyzer::CodeUnitIndex;
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::usages::get_definition::{self, DefinitionResolution};
        use crate::analyzer::usages::test_support::byte_range;
        use std::collections::BTreeSet;

        // This unit-test binary links the Rust grammar, but no Rust delegate.
        // Supply one indexed file and use the ordinary query and receipt owner.
        struct ScalarSource {
            inner: crate::analyzer::MultiAnalyzer,
            project: crate::analyzer::TestProject,
            file: ProjectFile,
            source: String,
            refuse_source: bool,
        }
        impl CodeUnitIndex for ScalarSource {
            crate::forward_tree_sitter_wrapper!(CodeUnitIndex {
                all_declarations,
                search_definitions,
                enclosing_code_unit,
                enclosing_code_unit_for_lines,
                get_skeleton,
                get_skeleton_header,
                get_sources,
            });
            fn project(&self) -> &dyn crate::analyzer::Project {
                &self.project
            }
            fn languages(&self) -> BTreeSet<Language> {
                BTreeSet::from([Language::Rust])
            }
            fn indexed_source(&self, file: &ProjectFile) -> Option<String> {
                if self.refuse_source {
                    self.refuse_read_reuse();
                }
                (file == &self.file).then(|| self.source.clone())
            }
        }
        impl IAnalyzer for ScalarSource {
            crate::forward_query_read_ledger!();
            crate::forward_tree_sitter_wrapper!(IAnalyzer {
                begin_query,
                end_query,
                find_nearest_declaration,
                is_access_expression,
            });
            fn update_with_listing(
                &self,
                _: &BTreeSet<ProjectFile>,
                _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
            ) -> Self {
                unimplemented!()
            }
            fn update_all(&self) -> Self {
                unimplemented!()
            }
        }
        use crate::analyzer::store::{StoreError, StoreLanguageSupport};
        use crate::analyzer::tree_sitter_analyzer::AnalyzerStoreContext;
        use crate::analyzer::{AnalyzerConfig, BuildProgress, Project};

        struct Support;
        impl StoreLanguageSupport for Support {}
        impl crate::analyzer::languages::LanguageSupport for Support {
            fn build_analyzer(
                &self,
                _project: Arc<dyn Project>,
                _config: AnalyzerConfig,
                _store_context: AnalyzerStoreContext,
                _progress: Option<BuildProgress>,
            ) -> Result<crate::analyzer::multi_analyzer::AnalyzerDelegate, StoreError> {
                unimplemented!()
            }
            fn forward_query_provider<'a>(
                &self,
                _analyzer: &'a dyn IAnalyzer,
            ) -> Option<&'a dyn crate::analyzer::ForwardQueryProvider> {
                None
            }
            fn declaration_ranges_limited(
                &self,
                _analyzer: &dyn IAnalyzer,
                _unit: &CodeUnit,
                _limit: usize,
            ) -> Option<crate::analyzer::store::LimitedQueryRows<Range>> {
                None
            }
            fn resolve_definition_dispatch<'a>(
                &self,
                _: &'a dyn IAnalyzer,
                _: crate::analyzer::QueryToken<'_>,
                _: &mut get_definition::DefinitionBatchContext<'a, '_>,
                _: &DefinitionLookupRequest,
                _: &Arc<str>,
                _: &Option<tree_sitter::Tree>,
                _: &get_definition::ResolvedReferenceSite,
                _: Option<crate::navigation::NavigationOperation>,
                _: Option<&CancellationToken>,
                _: Option<&get_definition::ResolutionSession>,
            ) -> std::ops::ControlFlow<DefinitionResolution, DefinitionResolution> {
                // The fixture contains calls but no definitions.
                std::ops::ControlFlow::Break(get_definition::candidates_outcome(Vec::new()).into())
            }
            fn knowledge(
                &self,
            ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge
            {
                &brokk_bifrost_rust::RustKnowledge
            }
            fn ecosystem(&self) -> crate::analyzer::usages::workspace_graph::UsageEcosystem {
                crate::analyzer::usages::workspace_graph::UsageEcosystem::Unknown
            }
            fn reference_usage_strategy(
                &self,
            ) -> &'static dyn crate::analyzer::usages::GraphUsageAnalyzer {
                unimplemented!()
            }
            fn reference_graph_backend(&self) -> crate::analyzer::languages::LanguageGraphBackend {
                unimplemented!()
            }
        }
        let _rules = crate::analyzer::languages::neutral_fixture::language_rules_fixture(&Support);
        let dir = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(dir.path(), "src/lib.rs");
        let source = "fn f() { alpha(); beta(); gamma(); }\n";
        let r_alpha = byte_range(source, "alpha");
        let r_beta = byte_range(source, "beta");
        let r_gamma = byte_range(source, "gamma");
        let mut analyzer = ScalarSource {
            inner: crate::analyzer::MultiAnalyzer::default(),
            project: crate::analyzer::TestProject::new(dir.path(), Language::Rust),
            file: file.clone(),
            source: source.to_owned(),
            refuse_source: false,
        };
        let (shared, _) = test_shared_call_target_cache(16 * 1024 * 1024);

        // Pre-populate one exact singleton batch for `alpha` and one multi-site
        // batch for `[beta, gamma]`.
        let make_outcome = |status| {
            CallTargetLookupOutcome::from_resolution(DefinitionResolution::from(
                DefinitionLookupOutcome {
                    selection_reason: None,
                    selected_sites: Vec::new(),
                    inventory_evidence: None,
                    incomplete_evidence: None,
                    status,
                    modeled_definitions: Vec::new(),
                    reference: None,
                    definitions: Vec::new(),
                    lexical_definition: None,
                    diagnostics: Vec::new(),
                },
            ))
        };
        let mut seed =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        let (_, reads) = seed.capture_entry(&analyzer, |_| ());
        let reads = reads.unwrap();
        seed.retain_selected_batch(
            &file,
            &[r_alpha],
            vec![make_outcome(DefinitionLookupStatus::NotFound)],
            None,
            Arc::clone(&reads),
            None,
        );
        seed.publish_selected_batch(&file, &[r_alpha]);
        seed.retain_selected_batch(
            &file,
            &[r_beta, r_gamma],
            vec![
                make_outcome(DefinitionLookupStatus::Ambiguous),
                make_outcome(DefinitionLookupStatus::Ambiguous),
            ],
            None,
            reads,
            None,
        );
        seed.publish_selected_batch(&file, &[r_beta, r_gamma]);

        let mut cache =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        let mut session = CallTargetScalarSession::new(&analyzer);
        let _outer = AnalyzerQueryScope::new(&analyzer);
        CallTargetScalarSession::take_window_reuses_for_test();

        // Singleton batch hits without opening a file window.
        let hit = cache.resolved_call_target_with_exact_shared_batch_in_session(
            &analyzer,
            &file,
            r_alpha,
            None,
            Some(&mut session),
        );
        assert_eq!(
            hit.unwrap().outcome.status,
            DefinitionLookupStatus::NotFound
        );
        assert!(!session.has_active_window_for_test());

        // Multi-site batch is not adopted; first miss opens the preparation
        // window and publishes its independent site entry, and second miss
        // reuses the prepared syntax while also publishing its own independent
        // site entry.
        let first = cache.resolved_call_target_with_exact_shared_batch_in_session(
            &analyzer,
            &file,
            r_beta,
            None,
            Some(&mut session),
        );
        assert!(first.is_some());
        assert_ne!(
            first.unwrap().outcome.status,
            DefinitionLookupStatus::Ambiguous
        );
        assert!(session.has_active_window_for_test());
        assert!(shared.get_site(&file, r_beta).is_some());

        let second = cache.resolved_call_target_with_exact_shared_batch_in_session(
            &analyzer,
            &file,
            r_gamma,
            None,
            Some(&mut session),
        );
        assert!(second.is_some());
        assert_eq!(CallTargetScalarSession::take_window_reuses_for_test(), 1);
        assert!(shared.get_site(&file, r_gamma).is_some());
        assert!(cache.has_completed_call_target(&file, r_gamma));

        // A fresh cache in another capture reuses every published site from
        // the shared cache with zero extra lookups and without opening a window.
        let probe = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut warm =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        warm.set_target_lookup_probe_for_test(Some(Arc::clone(&probe)));
        let mut warm_session = CallTargetScalarSession::new(&analyzer);
        let (warm_gamma, _) = QueryReadReceipt::capture(&analyzer, || {
            warm.resolved_call_target_with_exact_shared_batch_in_session(
                &analyzer,
                &file,
                r_gamma,
                None,
                Some(&mut warm_session),
            )
        });
        assert!(warm_gamma.is_some());
        assert_eq!(probe.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert!(!warm_session.has_active_window_for_test());
        drop(warm_session);
        drop(session);
        drop(_outer);

        // Refused source preparation keeps the window local-only: site 0 and
        // reused site 1 both stay in call_targets and publish nothing shared.
        analyzer.refuse_source = true;
        let (refused_shared, _) = test_shared_call_target_cache(16 * 1024 * 1024);
        let mut refused_cache = CallBindingCache::default()
            .with_shared_call_target_outcomes(Some(refused_shared.clone()));
        let mut refused_session = CallTargetScalarSession::new(&analyzer);
        CallTargetScalarSession::take_window_reuses_for_test();
        let _refused_outer = AnalyzerQueryScope::new(&analyzer);
        assert!(
            refused_cache
                .resolved_call_target_with_exact_shared_batch_in_session(
                    &analyzer,
                    &file,
                    r_beta,
                    None,
                    Some(&mut refused_session),
                )
                .is_some()
        );
        assert!(
            refused_cache
                .resolved_call_target_with_exact_shared_batch_in_session(
                    &analyzer,
                    &file,
                    r_gamma,
                    None,
                    Some(&mut refused_session),
                )
                .is_some()
        );
        assert_eq!(CallTargetScalarSession::take_window_reuses_for_test(), 1);
        assert!(refused_cache.has_completed_call_target(&file, r_beta));
        assert!(refused_cache.has_completed_call_target(&file, r_gamma));
        assert!(refused_shared.get_site(&file, r_beta).is_none());
        assert!(refused_shared.get_site(&file, r_gamma).is_none());
        assert_eq!(refused_shared.memory_budget.local_live_bytes(), 0);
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
                callsite_cap: None,
                fq_name: target.fq_name().to_string(),
                strategy: "native".to_string(),
                reason_kind: "unsupported_reference".to_string(),
                reason: "Another call cannot be resolved".to_string(),
                execution_cause: Some(
                    brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause::Provider,
                ),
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
                        declared_receiver: None,
                        field_anchor: None,
                    },
                ]
                .into_boxed_slice(),
            ),
            native_resolution: None,
            model_member_selection: None,
            outcome: DefinitionLookupOutcome {
                selection_reason: None,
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
            selection_callable: false,
            binding_external_call: None,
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
                selection_reason: None,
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
            selection_callable: false,
            binding_external_call: None,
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

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
    )]
    fn dispatch_keeps_the_typed_cause_of_an_incomplete_resolution() {
        use crate::analyzer::read_ledger::DerivationExecutionCause as Cause;
        use crate::analyzer::usages::get_definition::{
            DefinitionLookupEvidence, DefinitionLookupReason,
        };
        use brokk_bifrost_store_api::resolution::{
            ResolutionCompletion, ResolutionIncompleteReason as Native, SemanticId,
        };
        let semantic = SemanticId::for_test("budgeted origin");
        let cause_of = |status, evidence| {
            let mut lookup = CallDispatchLookup::default();
            apply_dispatch_outcome(
                &mut lookup,
                DefinitionLookupOutcome {
                    selection_reason: None,
                    selected_sites: Vec::new(),
                    inventory_evidence: None,
                    incomplete_evidence: evidence,
                    modeled_definitions: Vec::new(),
                    status,
                    reference: None,
                    definitions: Vec::new(),
                    lexical_definition: None,
                    diagnostics: Vec::new(),
                },
                2,
                Language::Rust,
            );
            lookup.incomplete_cause
        };
        let native = |reason| {
            Some(DefinitionLookupEvidence {
                completion: ResolutionCompletion::incomplete([reason]),
                reasons: Vec::new(),
                snapshot_stops: Vec::new(),
                frozen_reasons: Vec::new(),
            })
        };
        let executed = |cause| {
            Some(DefinitionLookupEvidence {
                completion: ResolutionCompletion::Complete,
                reasons: vec![DefinitionLookupReason::Execution(cause)],
                snapshot_stops: Vec::new(),
                frozen_reasons: Vec::new(),
            })
        };
        let incomplete = DefinitionLookupStatus::Incomplete;
        // Native receiver and time budgets, and the budget cause the imported
        // callee expansion records, are budget exhaustion.
        assert_eq!(
            cause_of(
                incomplete,
                native(Native::ReceiverBudgetExhausted(semantic))
            ),
            Some(Cause::Budget)
        );
        assert_eq!(
            cause_of(incomplete, native(Native::TimeBudgetExceeded(semantic))),
            Some(Cause::Budget)
        );
        assert_eq!(
            cause_of(incomplete, executed(Cause::Budget)),
            Some(Cause::Budget)
        );
        assert_eq!(
            cause_of(incomplete, native(Native::Cancelled)),
            Some(Cause::Cancelled)
        );
        // Unclassified native gaps and missing evidence fail closed to Provider.
        assert_eq!(
            cause_of(incomplete, native(Native::UnsupportedSemantic(semantic))),
            Some(Cause::Provider)
        );
        assert_eq!(cause_of(incomplete, None), Some(Cause::Provider));
        assert_eq!(
            cause_of(DefinitionLookupStatus::Unavailable, None),
            Some(Cause::Provider)
        );
        assert_eq!(cause_of(DefinitionLookupStatus::Resolved, None), None);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17939: dispatch must retain operational stops without reclassifying deterministic limits"
    )]
    fn dispatch_stop_cause_distinguishes_operational_and_content() {
        use crate::analyzer::read_ledger::DerivationExecutionCause as Cause;
        use crate::analyzer::usages::get_definition::{
            DefinitionLookupEvidence, DefinitionLookupReason,
        };
        use brokk_bifrost_store_api::resolution::{
            ResolutionCompletion, ResolutionIncompleteReason as Native, SemanticId,
        };
        let cause_of = |status, evidence| {
            let mut lookup = CallDispatchLookup::default();
            apply_dispatch_outcome(
                &mut lookup,
                DefinitionLookupOutcome {
                    selection_reason: None,
                    selected_sites: Vec::new(),
                    inventory_evidence: None,
                    incomplete_evidence: evidence,
                    modeled_definitions: Vec::new(),
                    status,
                    reference: None,
                    definitions: Vec::new(),
                    lexical_definition: None,
                    diagnostics: Vec::new(),
                },
                2,
                Language::Rust,
            );
            lookup.dispatch_execution_cause
        };
        let evidence = |reasons, completion| {
            Some(DefinitionLookupEvidence {
                completion,
                reasons,
                snapshot_stops: Vec::new(),
                frozen_reasons: Vec::new(),
            })
        };
        let incomplete = DefinitionLookupStatus::Incomplete;
        assert_eq!(
            cause_of(
                DefinitionLookupStatus::Cancelled,
                evidence(
                    vec![DefinitionLookupReason::Execution(Cause::Cancelled)],
                    ResolutionCompletion::Complete
                )
            ),
            Some(Cause::Cancelled)
        );
        assert_eq!(cause_of(incomplete, None), None);
        assert_eq!(
            cause_of(
                incomplete,
                evidence(Vec::new(), ResolutionCompletion::Complete)
            ),
            None
        );
        assert_eq!(
            cause_of(DefinitionLookupStatus::Unavailable, None),
            Some(Cause::Provider)
        );
        assert_eq!(
            cause_of(
                DefinitionLookupStatus::ExceededBudget(
                    brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::TotalWork
                ),
                None
            ),
            Some(Cause::Budget)
        );
        assert_eq!(
            cause_of(
                incomplete,
                evidence(
                    vec![DefinitionLookupReason::ConsultedImportGap],
                    ResolutionCompletion::Complete
                )
            ),
            None
        );
        assert_eq!(
            cause_of(
                incomplete,
                evidence(
                    vec![DefinitionLookupReason::Execution(Cause::Provider)],
                    ResolutionCompletion::Complete
                )
            ),
            Some(Cause::Provider)
        );
        assert_eq!(
            cause_of(
                incomplete,
                evidence(
                    vec![
                        DefinitionLookupReason::ConsultedImportGap,
                        DefinitionLookupReason::Execution(Cause::Budget)
                    ],
                    ResolutionCompletion::Complete
                )
            ),
            Some(Cause::Budget)
        );
        let semantic = SemanticId::for_test("dispatch stop");
        assert_eq!(
            cause_of(
                incomplete,
                evidence(
                    Vec::new(),
                    ResolutionCompletion::incomplete([Native::UnsupportedSemantic(semantic)])
                )
            ),
            Some(Cause::Provider)
        );
        assert_eq!(
            cause_of(
                incomplete,
                evidence(
                    Vec::new(),
                    ResolutionCompletion::incomplete([Native::ReceiverBudgetExhausted(semantic)])
                )
            ),
            Some(Cause::Budget)
        );
        assert_eq!(
            cause_of(
                incomplete,
                evidence(
                    Vec::new(),
                    ResolutionCompletion::incomplete([Native::CyclicPrefixDependency(semantic)])
                )
            ),
            Some(Cause::Provider)
        );
        assert_eq!(
            cause_of(
                incomplete,
                evidence(
                    Vec::new(),
                    ResolutionCompletion::incomplete([Native::Unclassified(semantic)])
                )
            ),
            Some(Cause::Provider)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#18729: unaudited semantic stops made dispatch reusable")]
    fn dispatch_uncertified_semantic_stops_are_not_reusable() {
        use crate::analyzer::i_analyzer::QueryReadIncomplete;
        use crate::analyzer::read_ledger::DerivationExecutionCause as Cause;
        use crate::analyzer::usages::get_definition::{
            DefinitionLookupEvidence, DefinitionLookupReason,
        };
        use brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;
        use brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOrigin;
        use brokk_bifrost_store_api::resolution::{
            FrozenLabel, FrozenReason, ResolutionCompletion, ResolutionIncompleteReason as Native,
            SemanticId, SemanticLabel,
        };
        let semantic = SemanticId::for_test("unaudited budget producer");
        let assemble = |evidence: DefinitionLookupEvidence| {
            let strict = evidence.execution_cause();
            let mut lookup = CallDispatchLookup::default();
            apply_dispatch_outcome(
                &mut lookup,
                DefinitionLookupOutcome {
                    selection_reason: None,
                    selected_sites: Vec::new(),
                    inventory_evidence: None,
                    incomplete_evidence: Some(evidence),
                    modeled_definitions: Vec::new(),
                    status: DefinitionLookupStatus::Incomplete,
                    reference: None,
                    definitions: Vec::new(),
                    lexical_definition: None,
                    diagnostics: Vec::new(),
                },
                2,
                Language::Python,
            );
            (lookup.dispatch_execution_cause, strict)
        };
        assert_eq!(
            assemble(DefinitionLookupEvidence {
                completion: ResolutionCompletion::incomplete([Native::UnsupportedSemantic(
                    semantic
                )]),
                reasons: Vec::new(),
                snapshot_stops: Vec::new(),
                frozen_reasons: vec![FrozenReason {
                    semantic,
                    label: SemanticLabel::Unlisted
                }],
            }),
            (Some(Cause::Provider), Some(Cause::Provider))
        );
        assert_eq!(
            assemble(DefinitionLookupEvidence {
                completion: ResolutionCompletion::incomplete([Native::UnsupportedSemantic(
                    semantic
                )]),
                reasons: Vec::new(),
                snapshot_stops: Vec::new(),
                frozen_reasons: vec![FrozenReason {
                    semantic,
                    label: SemanticLabel::Frozen(FrozenLabel::ReceiverStepCycle)
                }],
            }),
            (None, Some(Cause::Provider))
        );
        assert_eq!(
            assemble(DefinitionLookupEvidence {
                completion: ResolutionCompletion::incomplete([
                    Native::UnsupportedSemantic(semantic),
                    Native::StoredGap {
                        semantic: SemanticId::for_test("literal"),
                        origin: ResolutionGapOrigin::Extracted(
                            ResolutionGapKind::UnsupportedLiteralReceiver
                        )
                    },
                ]),
                reasons: vec![DefinitionLookupReason::QueryRead {
                    semantic,
                    cause: QueryReadIncomplete::ProofStopped {
                        stop: ProofStop::Content("depth_limit"),
                        scope: QueryReadIncomplete::GLOBAL_STOP,
                    }
                }],
                snapshot_stops: Vec::new(),
                frozen_reasons: Vec::new(),
            }),
            (None, None)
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
                selection_reason: None,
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
                selection_reason: None,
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
                selection_reason: None,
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
                selection_reason: None,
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
                    selection_reason: None,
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
                selection_reason: None,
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
                selection_reason: None,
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

#[cfg(test)]
mod rust_entitlement_tests {
    use super::super::get_definition::RustClosedWorld;
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#15892: external proof wins mixed diagnostics; absent proof refuses")]
    fn boundary_class_table() {
        use RustClosedWorld::*;
        for entitlement in [
            NotAReference,
            Adjudicated,
            InactiveSelection,
            SelectionComplete,
            ProvedExternalBoundary,
            ModelBackedExternal,
            ExactExternalCallable,
            UnsupportedSurface,
        ] {
            let expected = match entitlement {
                ProvedExternalBoundary | ModelBackedExternal | ExactExternalCallable => {
                    RustBoundaryClass::External
                }
                UnsupportedSurface | InactiveSelection => RustBoundaryClass::UnknownTarget,
                NotAReference | Adjudicated | SelectionComplete => RustBoundaryClass::Neutral,
            };
            assert_eq!(rust_boundary_class(&[entitlement]), expected);
            let kind = match entitlement {
                NotAReference => "rust_non_reference_syntax",
                Adjudicated => "macro_matcher_failed",
                InactiveSelection => "InactiveCfgPlacement",
                SelectionComplete => "no_indexed_definition",
                ProvedExternalBoundary => "unindexed_import_boundary",
                ModelBackedExternal => "rust_model_backed_external_callable",
                ExactExternalCallable => "rust_exact_external_callable",
                UnsupportedSurface => "unsupported_generated_surface_boundary",
            };
            let mut outcome = super::super::get_definition::boundary_unchecked(
                "test".into(),
                super::super::get_definition::UnindexedClaim::external_boundary(
                    "dep",
                    super::super::get_definition::ClaimSubjectRole::Any,
                ),
            );
            outcome.diagnostics[0].kind = kind.into();
            let mut lookup = CallDispatchLookup::default();
            apply_dispatch_outcome(&mut lookup, outcome, 10, Language::Rust);
            assert_eq!(
                lookup
                    .boundaries
                    .iter()
                    .any(|b| matches!(b, CallDispatchBoundaryKind::External { .. })),
                expected == RustBoundaryClass::External
            );
        }
        assert_eq!(rust_boundary_class(&[]), RustBoundaryClass::Neutral);
        assert_eq!(
            rust_boundary_class(&[ProvedExternalBoundary, UnsupportedSurface]),
            RustBoundaryClass::External
        );
        assert_eq!(
            rust_boundary_class(&[UnsupportedSurface, ProvedExternalBoundary]),
            RustBoundaryClass::External
        );
    }
}

#[cfg(test)]
mod issue_22244_tests {
    use super::super::get_definition::call_sites::CallInvocationRole;
    use super::super::get_definition::{
        ClaimSubjectRole, DefinitionLookupDiagnostic, UnindexedClaim,
    };
    use super::super::reference_site::ResolvedReferenceSite;
    use super::*;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#22244: external type spellings and incomplete calls fabricated callable targets")]
    fn external_callee_admission_respects_invocation_role_and_evidence() {
        let reference = ResolvedReferenceSite {
            path: "Caller.java".to_owned(),
            text: "com.missing.Base".to_owned(),
            range: Range {
                start_byte: 0,
                end_byte: 16,
                start_line: 1,
                end_line: 1,
            },
            focus_start_byte: 12,
            focus_end_byte: 16,
        };
        for (status, role, claim) in [
            (
                DefinitionLookupStatus::NoDefinition,
                CallInvocationRole::ExplicitCreation,
                None,
            ),
            (
                DefinitionLookupStatus::UnresolvableImportBoundary,
                CallInvocationRole::ExplicitCreation,
                Some(ClaimSubjectRole::Type),
            ),
            (
                DefinitionLookupStatus::Incomplete,
                CallInvocationRole::ExplicitCreation,
                None,
            ),
            (
                DefinitionLookupStatus::Unavailable,
                CallInvocationRole::ExplicitCreation,
                None,
            ),
            (
                DefinitionLookupStatus::Cancelled,
                CallInvocationRole::Ordinary,
                None,
            ),
            (
                DefinitionLookupStatus::ExceededBudget(ReceiverBudgetLimit::TotalWork),
                CallInvocationRole::Ordinary,
                None,
            ),
        ] {
            let mut lookup = CallDispatchLookup::default();
            let outcome = DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: vec![],
                inventory_evidence: None,
                incomplete_evidence: None,
                modeled_definitions: vec![],
                status,
                reference: Some(reference.clone()),
                definitions: vec![],
                lexical_definition: None,
                diagnostics: claim
                    .map(|role| {
                        vec![DefinitionLookupDiagnostic {
                            kind: "external".into(),
                            message: "external type".into(),
                            claim: Some(UnindexedClaim::external_boundary(
                                "com.missing.Base",
                                role,
                            )),
                        }]
                    })
                    .unwrap_or_default(),
            };
            apply_dispatch_outcome_with_flags(
                &mut lookup,
                outcome,
                8,
                Language::Java,
                super::super::get_definition::DefinitionResolutionAuthority::Incumbent,
                None,
                None,
                None,
                false,
                false,
                false,
                false,
                None,
                None,
                role,
                true,
            );
            assert_eq!(
                lookup.boundaries,
                vec![CallDispatchBoundaryKind::Unresolved(status)]
            );
        }
    }

    #[test]
    #[hardwon("#22244: partial import gaps remain open on unproved constructor calls")]
    fn creation_retains_partial_import_boundary() {
        let outcome = DefinitionLookupOutcome {
            selection_reason: None,
            selected_sites: vec![],
            inventory_evidence: None,
            incomplete_evidence: None,
            modeled_definitions: vec![],
            status: DefinitionLookupStatus::Resolved,
            reference: None,
            definitions: vec![],
            lexical_definition: None,
            diagnostics: vec![DefinitionLookupDiagnostic {
                kind: PARTIAL_IMPORT_BOUNDARY_DIAGNOSTIC.into(),
                message: "partial import".into(),
                claim: None,
            }],
        };
        let mut lookup = CallDispatchLookup::default();
        apply_dispatch_outcome_with_flags(
            &mut lookup,
            outcome,
            8,
            Language::Java,
            super::super::get_definition::DefinitionResolutionAuthority::Incumbent,
            None,
            None,
            None,
            false,
            false,
            false,
            false,
            None,
            None,
            CallInvocationRole::ExplicitCreation,
            true,
        );
        assert!(
            lookup
                .boundaries
                .contains(&CallDispatchBoundaryKind::Unresolved(
                    DefinitionLookupStatus::UnresolvableImportBoundary
                )),
            "{lookup:#?}"
        );
        assert!(
            !lookup.boundaries.iter().any(|boundary| matches!(
                boundary,
                CallDispatchBoundaryKind::External { .. }
                    | CallDispatchBoundaryKind::UnresolvedWithTarget { .. }
            )),
            "{lookup:#?}"
        );
    }

    #[test]
    #[hardwon(
        "#22244: callable constructor evidence and ordinary unresolved method identities must survive the type gate"
    )]
    fn callable_evidence_and_ordinary_methods_remain_available() {
        for (text, status, role, claim, exact) in [
            (
                "com.example.Missing.run",
                DefinitionLookupStatus::NoDefinition,
                CallInvocationRole::Ordinary,
                None,
                None,
            ),
            (
                "com.example.Type.<init>",
                DefinitionLookupStatus::UnresolvableImportBoundary,
                CallInvocationRole::ExplicitCreation,
                Some(ClaimSubjectRole::Member),
                None,
            ),
            (
                "com.example.Type.<init>",
                DefinitionLookupStatus::UnresolvableImportBoundary,
                CallInvocationRole::ExplicitCreation,
                None,
                Some("com.example.Type.<init>"),
            ),
        ] {
            let outcome = DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: vec![],
                inventory_evidence: None,
                incomplete_evidence: None,
                modeled_definitions: vec![],
                status,
                reference: Some(ResolvedReferenceSite {
                    path: "Caller.java".into(),
                    text: text.into(),
                    range: Range {
                        start_byte: 0,
                        end_byte: text.len(),
                        start_line: 1,
                        end_line: 1,
                    },
                    focus_start_byte: 0,
                    focus_end_byte: text.len(),
                }),
                definitions: vec![],
                lexical_definition: None,
                diagnostics: claim
                    .map(|role| {
                        vec![DefinitionLookupDiagnostic {
                            kind: "external".into(),
                            message: "external member".into(),
                            claim: Some(UnindexedClaim::external_boundary(text, role)),
                        }]
                    })
                    .unwrap_or_default(),
            };
            let mut lookup = CallDispatchLookup::default();
            apply_dispatch_outcome_with_flags(
                &mut lookup,
                outcome,
                8,
                Language::Java,
                super::super::get_definition::DefinitionResolutionAuthority::Incumbent,
                exact.map(Box::<str>::from),
                None,
                None,
                false,
                false,
                false,
                false,
                None,
                None,
                role,
                true,
            );
            assert!(
                matches!(lookup.boundaries.as_slice(), [CallDispatchBoundaryKind::External { callee_text: Some(actual), .. }] if actual.as_ref() == text),
                "{lookup:#?}"
            );
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn dispatch_many_for_test(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    spans: &[Range],
    source: Arc<str>,
    limits: CallRelationLimits,
) -> Vec<CallDispatchLookup> {
    CallRelationService::dispatch_many_at_bounded(
        analyzer, token, file, spans, source, limits, None,
    )
}
