use crate::analyzer::common::IdentifierSeek;
use crate::analyzer::common::decorated_identifier_seeks;
use crate::analyzer::common::language_for_file;
use crate::analyzer::derivation_host::read_frame::OperationReadFrame;

use crate::analyzer::languages::language_support_for_hook;

use crate::analyzer::lexical_definitions::LexicalBindingResolution;
use crate::analyzer::lexical_definitions::LexicalDefinition;
use crate::analyzer::lexical_definitions::resolve_lexical_binding_with_visibility;

use crate::analyzer::read_ledger::IndexFamily;
use crate::analyzer::read_ledger::ReadKey;

use crate::analyzer::usages::common::namespace_prefixes;

use crate::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;

pub(crate) use crate::analyzer::usages::reference_site::ResolvedReferenceSite;
pub(crate) use crate::analyzer::usages::reference_site::SourceLocationRequest;
pub(crate) use crate::analyzer::usages::reference_site::resolve_reference_site_with_line_starts;

use crate::analyzer::QueryReadIncomplete;
use crate::analyzer::QueryScope;
use crate::analyzer::QueryToken;

use brokk_bifrost_core::analyzer::definition_lookup::sort_units;

use crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity;

use crate::analyzer::structural::PrecedenceTier;

use serde::Deserialize;
use serde::Serialize;

use crate::analyzer::AnalyzerDefinitionLookup;
use crate::analyzer::AnalyzerQueryScope;
use crate::analyzer::BoundedDefinitionLookup;
use crate::analyzer::CodeUnit;
use crate::analyzer::DispatchExtensibility;
use crate::analyzer::IAnalyzer;

use crate::analyzer::Language;
use crate::analyzer::ProjectFile;
use crate::analyzer::Range;

use crate::cancellation::CancellationToken;

use crate::hash::HashMap;
use crate::hash::HashSet;

use crate::navigation::NavigationOperation;

use crate::path_utils::rel_path_string;

use crate::profiling;

fn compute_line_starts(source: &str) -> Vec<usize> {
    #[cfg(any(test, feature = "test-support"))]
    test_support::count_preparation_work(0, source.len(), 0);
    crate::text_utils::compute_line_starts(source)
}

use brokk_bifrost_core::analyzer::weighted_cache::build_weighted_cache;
use brokk_bifrost_core::analyzer::weighted_cache::weight_source_text;

use moka::sync::Cache;

use std::sync::Arc;
use std::sync::OnceLock;

use tree_sitter::Node;
use tree_sitter::Parser;
use tree_sitter::Tree;

#[doc(hidden)]
pub const CPP_UNPROVEN_LINK_UNIT_DIAGNOSTIC: &str = "unproven_cpp_link_unit";
#[doc(hidden)]
pub struct DefinitionNavigationSelection {
    #[doc(hidden)]
    pub targets: Vec<NavigationTarget>,
    #[doc(hidden)]
    pub structure_unavailable: bool,
    #[doc(hidden)]
    pub unproven_link_unit: bool,
    #[doc(hidden)]
    pub truncated: bool,
}

pub(crate) const NAVIGATION_TARGETS_TRUNCATED_DIAGNOSTIC: &str = "navigation_targets_truncated";
#[doc(hidden)]
pub const PARTIAL_IMPORT_BOUNDARY_DIAGNOSTIC: &str = "partial_import_boundary";
#[doc(hidden)]
pub const PARTIAL_IMPORT_UNRESOLVED_DIAGNOSTIC: &str = "partial_import_unresolved";
#[doc(hidden)]
pub const IMPORT_BINDINGS_TRUNCATED_DIAGNOSTIC: &str = "import_bindings_truncated";
#[doc(hidden)]
pub const CPP_NAVIGATION_STRUCTURE_UNAVAILABLE_DIAGNOSTIC: &str =
    "cpp_navigation_structure_unavailable";
/// Maximum navigation targets retained for one reference.
///
/// This is deliberately a per-result bound. Dividing it by the number of
/// requests in a batch made unrelated references change a C++ answer: a
/// request with two valid targets became a one-target truncated answer in a
/// large batch (#4512).
#[doc(hidden)]
pub const MAX_NAVIGATION_TARGETS_PER_RESULT: usize = 256;

#[doc(hidden)]
pub fn summary_step(
    session: Option<&brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession>,
) -> bool {
    crate::analyzer::resolution::charge_summary_step(session)
}

#[doc(hidden)]
pub fn record_hierarchy_parents(
    parents: &mut HashMap<CodeUnit, CodeUnit>,
    owner: &CodeUnit,
    ancestors: &[CodeUnit],
) {
    for ancestor in ancestors {
        parents
            .entry(ancestor.clone())
            .or_insert_with(|| owner.clone());
    }
}

#[doc(hidden)]
pub fn record_member_trace_found<Owner, MakeOwner>(
    found: &mut HashMap<CodeUnit, (Owner, usize)>,
    candidates: &[CodeUnit],
    make_owner: MakeOwner,
    depth: usize,
) where
    MakeOwner: Fn() -> Owner,
{
    for candidate in candidates {
        found
            .entry(candidate.clone())
            .or_insert_with(|| (make_owner(), depth));
    }
}

#[doc(hidden)]
pub fn query_limited_definition_units(
    session: &ResolutionSession,
    query: impl FnOnce(usize) -> brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<CodeUnit>,
) -> Vec<CodeUnit> {
    crate::analyzer::definition_lookup::sort_dedup_units(session.query_limited_rows(query))
}

#[doc(hidden)]
pub fn fqn_direct_children(
    owners: Vec<CodeUnit>,
    mut query: impl FnMut(&CodeUnit) -> Vec<CodeUnit>,
    mut observe_cancellation: impl FnMut() -> bool,
) -> Vec<CodeUnit> {
    let mut children = Vec::new();
    for owner in owners {
        children.extend(query(&owner));
        if !observe_cancellation() {
            return Vec::new();
        }
    }
    crate::analyzer::definition_lookup::sort_dedup_units(children)
}

#[doc(hidden)]
pub fn record_external_member_identity(
    slot: &mut Option<ResolverOwnedExternalCalleeIdentity>,
    language: Language,
    owner_fqn: &str,
    member: &str,
) {
    let identity =
        ResolverOwnedExternalCalleeIdentity::new(language, owner_fqn.to_owned(), member.to_owned());
    debug_assert!(
        slot.as_ref().is_none_or(|existing| existing == &identity),
        "one call cannot resolve to conflicting external identities"
    );
    *slot = Some(identity);
}

#[doc(hidden)]
pub fn record_companion_owner<S: std::hash::BuildHasher>(
    companion_of: &mut std::collections::HashMap<CodeUnit, CodeUnit, S>,
    owner: &CodeUnit,
    companion: &CodeUnit,
) {
    companion_of
        .entry(companion.clone())
        .or_insert_with(|| owner.clone());
}

#[doc(hidden)]
pub mod call_sites;

#[doc(hidden)]
pub fn member_precedence_tier(depth: usize) -> PrecedenceTier {
    if depth == 0 {
        PrecedenceTier::OwnMember
    } else {
        PrecedenceTier::InheritedMember
    }
}
pub mod trace;

#[doc(hidden)]
pub fn record_native_external_route(name: String) {
    trace::record_named_boundary(name);
}

#[doc(hidden)]
pub fn record_native_external_route_with_target(name: String, target: String) {
    trace::record_named_boundary_with_target(name, target);
}

pub(crate) use brokk_bifrost_core::analyzer::usages::resolution_session;

pub use call_sites::CallSyntaxKind;

pub use call_sites::call_signature_context;

pub(crate) use call_sites::CallSiteSyntax;
pub(crate) use call_sites::ExactCallReference;
pub(crate) use call_sites::ExactCallReferenceGap;
pub(crate) use call_sites::call_reference_ranges_in_tree;
pub(crate) use call_sites::call_reference_requires_point_lookup;
pub(crate) use call_sites::call_site_syntax_for_reference;
pub(crate) use call_sites::exact_call_for_call;
pub(crate) use call_sites::exact_call_reference_for_call;
pub(crate) use call_sites::range_is_call_keyword_label;

pub(crate) use resolution_session::BoundedResolution;
pub(crate) use resolution_session::ResolutionSession;

#[doc(hidden)]
pub fn session_scope_step(session: Option<&ResolutionSession>) -> bool {
    ResolutionSession::scope_step_with_optional_session(session)
}

pub use trace::DispatchQuality;
pub use trace::ResolutionTraceResult;
pub use trace::TraceCandidate;
pub use trace::TraceCandidateRef;
pub use trace::TraceCompleteness;
pub use trace::boundary_evidence;
pub use trace::dispatch_quality_for_status;
pub use trace::resolve_definition_batch_with_trace;

/// Resolve a bare `name` against the lexically enclosing scope chain, innermost
/// first — the language-agnostic generalization of Java's nested-type resolution
/// (`java_nested_type_from_context`).
///
/// Finds the enclosing declaration at `byte` via the generic `enclosing_code_unit`
/// primitive (which every analyzer implements), then walks its fully-qualified name
/// outward one segment at a time, trying `{scope}.{name}` at each level and
/// returning the innermost match. This makes a bare reference inside `mod b` (Rust)
/// / `namespace B` (C++/C#) / `class B` resolve to `B`'s member rather than a
/// same-named sibling scope's — the #431 scope-blind collapse — because it uses the
/// reference's *position* instead of a flat, position-blind short-name map.
///
/// Walking fqn segments (rather than `parent_of`) is what makes it uniform across
/// languages: scopes that are CodeUnits (Rust modules) and scopes that are only fqn
/// prefixes (C#/C++ namespaces, which are not indexed as units) are handled the same
/// way. `accept` filters the wanted declaration kind (e.g. `CodeUnit::is_class`).
#[doc(hidden)]
pub fn resolve_in_enclosing_scopes(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    name: &str,
    byte: usize,
    accept: impl Fn(&CodeUnit) -> bool,
) -> Option<CodeUnit> {
    if name.is_empty() || name.contains('.') {
        return None;
    }
    resolve_qualified_in_enclosing_scopes(analyzer, file, name, byte, accept)
}

/// The dotted-reference generalization of [`resolve_in_enclosing_scopes`]:
/// `internal::EachMatcher` inside `namespace testing` must resolve to
/// `testing::internal::EachMatcher` — the reference is multi-segment, so the
/// single-segment walk above cannot try it (tier-4 gmock shape, #1129's
/// sibling).
///
/// Both sides are now interned segments (M2). The reference is parsed once into
/// an [`crate::analyzer::fq_name::FqName`] via
/// [`crate::analyzer::symbol_lookup::parse_symbol_path_fq`] (which honors the
/// language's full separator set — `::`, `.`, `\`, `/`, `+` — and per-language
/// normalization), and the enclosing scope's own structured `fq` supplies the
/// prefix chain. Composing a candidate is a segment push, not a
/// `format!("{scope}.{reference}")`, so the M1-era reference-normalization shim
/// (`normalize_reference_to_fq_segments`) is gone: a `::`-qualified reference
/// resolving to a `.`-joined candidate falls straight out of the segment
/// rendering (#1162), with no per-call string massaging.
///
/// The scope prefix walk descends only across boundaries the native spelling
/// renders as a literal `.`, so a C++ `::`-headed namespace scope
/// (`cutlass::gemm::warp.OperandSharedStorage`) is never descended into its
/// sibling namespaces — exactly the legacy dot-only `namespace_prefixes` walk,
/// which is why issue #1163 stays pinned until M4 flips it deliberately.
///
/// Cache-loaded scope units carry an empty `fq` until persistence ships
/// segments (M3); they take the string fallback arm below, which renders the
/// reference to the same `.`-joined normalization the deleted shim produced and
/// walks the verbatim scope string. Both arms are proven identical by the
/// `issue_1162_separator_aware_enclosing_scope` suite and the dual-arm unit
/// tests. The fallback arm is deleted in M4.
pub(super) fn resolve_qualified_in_enclosing_scopes(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    reference: &str,
    byte: usize,
    accept: impl Fn(&CodeUnit) -> bool,
) -> Option<CodeUnit> {
    if reference.is_empty() {
        return None;
    }
    let language = language_for_file(file);
    let interner = crate::analyzer::fq_name::segment_interner();
    let reference_fq =
        crate::analyzer::symbol_lookup::parse_symbol_path_fq(language, reference, interner);
    if reference_fq.is_empty() {
        return None;
    }
    let range = Range {
        start_byte: byte,
        end_byte: byte + 1,
        start_line: 0,
        end_line: 0,
    };
    let scope_unit = analyzer.enclosing_code_unit(file, &range)?;

    // The enclosing scope unit always comes from FileState declarations, which
    // carry a populated structured `fq` (extracted at M1, rehydrated from
    // persisted segments at M3), so the composition is a pure segment push. The
    // M2-era empty-fq string fallback (which walked the verbatim scope string and
    // rendered the reference via `display`) is deleted; both sides are segments.
    if scope_unit.fq().is_empty() {
        return None;
    }
    resolve_qualified_name_in_shrinking_scopes_fq(
        language,
        scope_unit.fq(),
        &reference_fq,
        interner,
        || true,
        |fqn| analyzer.definitions(fqn).collect(),
        accept,
    )
}

/// Segment-composed sibling of [`resolve_qualified_name_in_shrinking_scopes`]:
/// tries `{scope} + reference` at the full enclosing scope, then at each
/// progressively shorter prefix of `scope`, composing each candidate by pushing
/// the reference's segments onto the scope prefix (no separator inference) and
/// rendering natively for the string-keyed `definitions` lookup.
///
/// A prefix boundary is a valid cut point only where the native rendering
/// places a literal `.`, which reproduces the legacy dot-only
/// `namespace_prefixes` walk exactly: a `::`-joined C++ namespace head, a `/`
/// path join, or a `$` nesting boundary is not a `.`, so the walk never
/// descends across it. `charge_hop` is polled once per attempted prefix (same
/// count as the string core), so budget-charging callers truncate identically.
pub(super) fn resolve_qualified_name_in_shrinking_scopes_fq(
    language: Language,
    scope: &crate::analyzer::fq_name::FqName,
    reference: &crate::analyzer::fq_name::FqName,
    interner: &crate::analyzer::fq_name::SegmentInterner,
    charge_hop: impl FnMut() -> bool,
    definitions_for: impl FnMut(&str) -> Vec<CodeUnit>,
    accept: impl Fn(&CodeUnit) -> bool,
) -> Option<CodeUnit> {
    let segments = scope.segments();
    let prefix_lengths = (1..=segments.len()).rev().filter(|&len| {
        len == segments.len()
            || interner.separator_between(segments[len - 1], segments[len], language) == "."
    });
    resolve_qualified_name_in_fq_prefixes(
        language,
        scope,
        reference,
        interner,
        prefix_lengths,
        charge_hop,
        definitions_for,
        accept,
    )
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn resolve_qualified_name_in_fq_prefixes(
    language: Language,
    scope: &crate::analyzer::fq_name::FqName,
    reference: &crate::analyzer::fq_name::FqName,
    interner: &crate::analyzer::fq_name::SegmentInterner,
    prefix_lengths: impl IntoIterator<Item = usize>,
    mut charge_hop: impl FnMut() -> bool,
    mut definitions_for: impl FnMut(&str) -> Vec<CodeUnit>,
    accept: impl Fn(&CodeUnit) -> bool,
) -> Option<CodeUnit> {
    for len in prefix_lengths {
        debug_assert!(len <= scope.segments().len());
        if !charge_hop() {
            break;
        }
        let mut candidate = crate::analyzer::fq_name::FqName::new();
        for &id in &scope.segments()[..len] {
            candidate.push(id);
        }
        for &id in reference.segments() {
            candidate.push(id);
        }
        let candidate_str = candidate.display_native(language, interner);
        if let Some(unit) = definitions_for(&candidate_str)
            .into_iter()
            .find(|unit| accept(unit))
        {
            return Some(unit);
        }
    }
    None
}

/// Budget-parametric core shared by the empty-fq fallback arm of
/// [`resolve_qualified_in_enclosing_scopes`]
/// and C#'s bounded fork (`resolve_csharp_in_enclosing_scopes`): try
/// `{prefix}.{reference}` at `scope`, then at each progressively shorter
/// dotted prefix of `scope` in turn (never the bare top level — see the doc
/// comment above), returning the first hit `definitions_for` reports that
/// `accept` approves.
///
/// `definitions_for` supplies the definitions source (an unbounded
/// `analyzer.definitions` call, or a session-aware/budget-charging one), and
/// `charge_hop` gates each prefix attempt (an always-`true` closure for
/// unbounded callers). Once `charge_hop` declines, the walk stops
/// immediately without formatting or looking up further prefixes — matching
/// how csharp's/java's per-hop `scope_step` budgets truncate the walk today.
#[doc(hidden)]
pub fn resolve_qualified_name_in_shrinking_scopes(
    scope: &str,
    reference: &str,
    mut charge_hop: impl FnMut() -> bool,
    mut definitions_for: impl FnMut(&str) -> Vec<CodeUnit>,
    accept: impl Fn(&CodeUnit) -> bool,
) -> Option<CodeUnit> {
    namespace_prefixes(scope)
        .take_while(|prefix| !prefix.is_empty())
        .map_while(|prefix| charge_hop().then_some(prefix))
        .find_map(|prefix| {
            let candidate = format!("{prefix}.{reference}");
            definitions_for(&candidate)
                .into_iter()
                .find(|unit| accept(unit))
        })
}

#[doc(hidden)]
pub const SCALA_UNSUPPORTED_CALL_TARGET_SHAPE: &str = "unsupported_scala_call_target_shape";
#[doc(hidden)]
pub const SCALA_UNSUPPORTED_RECEIVER: &str = "unsupported_scala_receiver";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionLookupRequest {
    pub file: ProjectFile,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub start_byte: Option<usize>,
    pub end_byte: Option<usize>,
}

impl DefinitionLookupRequest {
    fn as_source_location(&self) -> SourceLocationRequest {
        crate::analyzer::usages::source_location_request(
            &self.file,
            self.line,
            self.column,
            self.start_byte,
            self.end_byte,
        )
    }
}

#[derive(Debug, Clone)]
pub struct DefinitionLookupOutcome {
    /// Producer-declared reason that selection remains open.
    pub selection_reason: Option<&'static str>,
    /// Physical sites supplied by the resolver; nominal units remain grouped.
    pub selected_sites: Vec<NavigationTarget>,
    pub inventory_evidence:
        Option<brokk_bifrost_store_api::selection::ReferenceInventoryCompleteness>,
    /// Query-local evidence; absence does not certify deterministic incompleteness.
    pub incomplete_evidence: Option<DefinitionLookupEvidence>,
    /// Explicit declarations proved by an activated semantic model.
    pub modeled_definitions:
        Vec<std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>>,
    pub status: DefinitionLookupStatus,
    pub reference: Option<ResolvedReferenceSite>,
    pub definitions: Vec<CodeUnit>,
    pub lexical_definition: Option<LexicalDefinition>,
    pub diagnostics: Vec<DefinitionLookupDiagnostic>,
}

/// Missing proof fails closed as an operational provider stop.
pub fn incomplete_lookup_execution_cause(
    evidence: Option<&DefinitionLookupEvidence>,
) -> Option<crate::analyzer::read_ledger::DerivationExecutionCause> {
    evidence.map_or(
        Some(crate::analyzer::read_ledger::DerivationExecutionCause::Provider),
        DefinitionLookupEvidence::execution_cause,
    )
}

#[derive(Debug, Clone)]
pub struct DefinitionLookupEvidence {
    pub completion: brokk_bifrost_store_api::resolution::ResolutionCompletion,
    pub reasons: Vec<DefinitionLookupReason>,
    /// The `UnsupportedSemantic` reasons of `completion` whose minting site
    /// declared them snapshot-determined. Any other `UnsupportedSemantic` is a
    /// request-dependent or unaudited stop (#11510).
    pub snapshot_stops: Vec<brokk_bifrost_store_api::resolution::SemanticId>,
    pub frozen_reasons: Vec<brokk_bifrost_store_api::resolution::FrozenReason>,
}

#[derive(Debug, Clone)]
pub enum DefinitionLookupReason {
    UnprojectedDefinition {
        target_files: Vec<(String, git2::Oid)>,
    },
    UnplacedDefinition,
    MacroExpansionContextRequired,
    UnknownActivation,
    MacroFragmentNoNamespace,
    MacroModuleHeadUnbound,
    UnprojectedTypeFrontier,
    ConsultedImportGap,
    SelectedGlobRouteMissing,
    UnprovedClosedWorld,
    /// A method call reached an external boundary, but the workspace declares
    /// a method of the same name that the call can dispatch to.
    WorkspaceMethodRival,
    LexicalBindingUnproven,
    Execution(crate::analyzer::read_ledger::DerivationExecutionCause),
    /// A Python receiver prefix exceeded the deterministic exact-origin step
    /// bound. This is a content stop: the same source is refused on every
    /// rerun, unlike an operational resolution budget.
    ReceiverPrefixBound,
    /// Associate a producer's read stop with one native gap. The identity
    /// associates evidence; determinism belongs to the typed cause, not the
    /// association. Snapshot provenance alone is not a certificate (#11510).
    QueryRead {
        semantic: brokk_bifrost_store_api::resolution::SemanticId,
        cause: crate::analyzer::i_analyzer::QueryReadIncomplete,
    },
}

impl DefinitionLookupOutcome {
    /// Conservative structural heap bytes, for retention accounting: every
    /// owned string, element slot and code unit, and each model symbol as the
    /// model overlay's own cache charges it. Typed reasons and completions
    /// count one slot each, as `ResolutionAnswer::structural_bytes` counts
    /// shared reasons.
    #[doc(hidden)]
    pub fn retained_heap_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::hash::allocated_vec_slot_bytes;
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        let completion =
            |completion: &brokk_bifrost_store_api::resolution::ResolutionCompletion| {
                match completion {
                    brokk_bifrost_store_api::resolution::ResolutionCompletion::Complete => 0,
                    brokk_bifrost_store_api::resolution::ResolutionCompletion::Incomplete(
                        reasons,
                    ) => allocation_size(
                        reasons.len()
                            * std::mem::size_of::<
                                brokk_bifrost_store_api::resolution::ResolutionIncompleteReason,
                            >(),
                    ),
                }
            };
        let Self {
            selection_reason: _,
            selected_sites,
            inventory_evidence,
            incomplete_evidence,
            modeled_definitions,
            status: _,
            reference,
            definitions,
            lexical_definition,
            diagnostics,
        } = self;
        let evidence = incomplete_evidence.as_ref().map_or(0, |evidence| {
            let DefinitionLookupEvidence {
                completion: reasons,
                reasons: lookup_reasons,
                snapshot_stops,
                frozen_reasons,
            } = evidence;
            completion(reasons)
                + allocated_vec_slot_bytes(lookup_reasons)
                + lookup_reasons
                    .iter()
                    .map(|reason| match reason {
                        DefinitionLookupReason::UnprojectedDefinition { target_files } => {
                            allocated_vec_slot_bytes(target_files)
                                + target_files
                                    .iter()
                                    .map(|(path, _)| allocation_size(path.capacity()))
                                    .sum::<usize>()
                        }
                        _ => 0,
                    })
                    .sum::<usize>()
                + allocated_vec_slot_bytes(snapshot_stops)
                + allocated_vec_slot_bytes(frozen_reasons)
        });
        let lexical = lexical_definition.as_ref().map_or(0, |definition| {
            let LexicalDefinition {
                source_file,
                identifier,
                kind: _,
                name_range: _,
                declaration_range: _,
            } = definition;
            allocation_size(identifier.capacity())
                + source_file
                    .as_ref()
                    .map_or(0, RetainedBytes::retained_bytes)
        });
        allocated_vec_slot_bytes(selected_sites)
            + selected_sites
                .iter()
                .map(|target| target.code_unit.retained_bytes())
                .sum::<usize>()
            + inventory_evidence
                .as_ref()
                .map_or(0, |inventory| {
                    match inventory {
                brokk_bifrost_store_api::selection::ReferenceInventoryCompleteness::Incomplete(
                    reasons, frozen,
                ) => completion(reasons) + allocated_vec_slot_bytes(frozen),
                _ => 0,
            }
                })
            + evidence
            + allocated_vec_slot_bytes(modeled_definitions)
            + modeled_definitions
                .iter()
                .map(|symbol| {
                    crate::analyzer::semantic_model::overlay::symbol_retained_bytes(symbol)
                })
                .sum::<usize>()
            + reference.as_ref().map_or(0, |site| {
                allocation_size(site.path.capacity()) + allocation_size(site.text.capacity())
            })
            + allocated_vec_slot_bytes(definitions)
            + definitions
                .iter()
                .map(RetainedBytes::retained_bytes)
                .sum::<usize>()
            + lexical
            + allocated_vec_slot_bytes(diagnostics)
            + diagnostics
                .iter()
                .map(|diagnostic| {
                    let DefinitionLookupDiagnostic {
                        kind,
                        message,
                        claim,
                    } = diagnostic;
                    allocation_size(kind.capacity())
                        + allocation_size(message.capacity())
                        + claim.as_ref().map_or(0, |claim| {
                            allocated_vec_slot_bytes(&claim.subjects)
                                + claim
                                    .subjects
                                    .iter()
                                    .map(|subject| allocation_size(subject.capacity()))
                                    .sum::<usize>()
                        })
                })
                .sum::<usize>()
    }
}

impl CallEvidence {
    /// Conservative owned heap bytes for retention accounting. Shared native
    /// identity tables retain their context-owner accounting.
    #[doc(hidden)]
    pub fn retained_heap_bytes(&self) -> usize {
        let Self {
            source_member_evidence,
            fixed_array_source,
            native_resolution,
            model_member_selection,
            authority: _,
            call_application: _,
            dispatch_extensibility: _,
            exact_external_call,
            external_callee_identity,
            selection_callable: _,
            binding_external_call,
            member_value_unproven: _,
        } = self;
        call_evidence_retained_heap_bytes(
            source_member_evidence,
            fixed_array_source,
            native_resolution,
            model_member_selection,
            exact_external_call,
            external_callee_identity,
        ) + binding_external_call
            .as_ref()
            .map_or(0, ExactExternalCallProof::retained_heap_bytes)
    }
}

fn external_owner_heap_bytes(owner: &crate::analyzer::resolution::ExternalOwnerIdentity) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    allocation_size(owner.provider_id.len() + 2 * std::mem::size_of::<usize>())
        + allocation_size(owner.owner_fqn.len() + 2 * std::mem::size_of::<usize>())
}

pub(super) fn call_evidence_retained_heap_bytes(
    source_member_evidence: &Option<Box<[SourceMemberCallEvidence]>>,
    fixed_array_source: &Option<(
        CodeUnit,
        crate::analyzer::semantic::call_binding::FixedArrayInvocation,
    )>,
    native_resolution: &Option<Box<NativeResolutionCompletion>>,
    model_member_selection: &Option<Box<crate::analyzer::store::resolution_operation::native_units::ProjectedNativeModelMemberSelection>>,
    exact_external_call: &Option<ExactExternalCallProof>,
    external_callee_identity: &Option<ResolverOwnedExternalCalleeIdentity>,
) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    use brokk_bifrost_core::hash::allocated_vec_slot_bytes;
    source_member_evidence.as_ref().map_or(0, |evidence| {
        allocation_size(std::mem::size_of_val(evidence.as_ref()))
            + evidence
                .iter()
                .map(|member| member.definition.retained_bytes())
                .sum::<usize>()
    }) + fixed_array_source
        .as_ref()
        .map_or(0, |(unit, _)| unit.retained_bytes())
        + native_resolution.as_ref().map_or(0, |native| {
            allocation_size(std::mem::size_of_val(native.as_ref()))
                + native.identities.owned_heap_bytes()
                + match &native.completion {
                    brokk_bifrost_store_api::resolution::ResolutionCompletion::Complete => 0,
                    brokk_bifrost_store_api::resolution::ResolutionCompletion::Incomplete(
                        reasons,
                    ) => allocation_size(
                        reasons.len()
                            * std::mem::size_of::<
                                brokk_bifrost_store_api::resolution::ResolutionIncompleteReason,
                            >(),
                    ),
                }
        })
        + model_member_selection.as_ref().map_or(0, |selection| {
            allocation_size(std::mem::size_of_val(selection.as_ref()))
                + selection
                    .undeclared_owner
                    .as_ref()
                    .map_or(0, external_owner_heap_bytes)
                + allocated_vec_slot_bytes(&selection.identityless_shapes)
                + allocated_vec_slot_bytes(&selection.candidates)
                + selection
                    .candidates
                    .iter()
                    .map(|candidate| {
                        let member = &candidate.member;
                        let provider = &member.provider;
                        allocation_size(member.symbol_id.capacity())
                            + allocation_size(provider.pack_id.capacity())
                            + allocation_size(provider.pack_version.capacity())
                            + allocation_size(provider.pack_digest.capacity())
                            + crate::analyzer::semantic_model::overlay::symbol_retained_bytes(
                                &candidate.declaration,
                            )
                            .saturating_sub(std::mem::size_of_val(&candidate.declaration))
                            + external_owner_heap_bytes(&candidate.owner)
                            + allocation_size(std::mem::size_of_val(candidate.owner_path.as_ref()))
                            + candidate
                                .owner_path
                                .iter()
                                .flatten()
                                .map(external_owner_heap_bytes)
                                .sum::<usize>()
                            + candidate
                                .receiver_owner
                                .as_ref()
                                .map_or(0, external_owner_heap_bytes)
                            + allocated_vec_slot_bytes(&candidate.incomplete_reasons)
                            + candidate
                                .incomplete_reasons
                                .iter()
                                .map(|reason| allocation_size(reason.capacity()))
                                .sum::<usize>()
                    })
                    .sum::<usize>()
        })
        + exact_external_call
            .as_ref()
            .map_or(0, ExactExternalCallProof::retained_heap_bytes)
        + external_callee_identity.as_ref().map_or(
            0,
            crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity::retained_heap_bytes,
        )
}

/// Preserve one native reason's producer attribution before identities are
/// projected or deduplicated. The callback must return evidence for exactly the
/// requested semantic; absence remains an operational provider stop.
pub fn resolution_reason_incomplete_read(
    reason: &brokk_bifrost_store_api::resolution::ResolutionIncompleteReason,
    producer_read: impl FnOnce(
        brokk_bifrost_store_api::resolution::SemanticId,
    ) -> Option<crate::analyzer::i_analyzer::QueryReadIncomplete>,
) -> crate::analyzer::i_analyzer::QueryReadIncomplete {
    resolution_reason_read(reason, producer_read, |read| read)
}

fn boundary_reason_key(
    reason: brokk_bifrost_store_api::resolution::ResolutionIncompleteReason,
) -> brokk_bifrost_store_api::resolution::ResolutionIncompleteReason {
    use brokk_bifrost_store_api::resolution::ResolutionIncompleteReason;
    match reason {
        ResolutionIncompleteReason::OpenBoundary {
            semantic, status, ..
        } => ResolutionIncompleteReason::OpenBoundary {
            semantic,
            status,
            provenance: None,
        },
        other => other,
    }
}

fn distinct_boundary_reasons<'a>(
    reasons: impl Iterator<Item = &'a brokk_bifrost_store_api::resolution::ResolutionIncompleteReason>
    + 'a,
) -> impl Iterator<Item = &'a brokk_bifrost_store_api::resolution::ResolutionIncompleteReason> + 'a
{
    use brokk_bifrost_store_api::resolution::ResolutionIncompleteReason;
    let mut seen = HashSet::default();
    reasons.filter(move |reason| match **reason {
        ResolutionIncompleteReason::OpenBoundary {
            semantic, status, ..
        } => seen.insert((semantic, status)),
        _ => true,
    })
}

fn resolution_reason_read<R>(
    reason: &brokk_bifrost_store_api::resolution::ResolutionIncompleteReason,
    producer_read: impl FnOnce(brokk_bifrost_store_api::resolution::SemanticId) -> Option<R>,
    fallback: impl FnOnce(crate::analyzer::QueryReadIncomplete) -> R,
) -> R {
    use crate::analyzer::i_analyzer::QueryReadIncomplete;
    use brokk_bifrost_store_api::resolution::ResolutionIncompleteReason as Native;

    use brokk_bifrost_core::analyzer::query_read_incomplete::{ProofStop, ProviderProofStop as P};
    let (stop, semantic) = match reason {
        Native::ProviderPublicationChanged(_) => (
            ProofStop::Snapshot("jvm_provider_publication_changed"),
            None,
        ),
        Native::Cancelled => (ProofStop::Cancelled("cancelled"), None),
        Native::ReceiverBudgetExhausted(_) => (
            ProofStop::Budget("resolution_receiver_budget_exhausted"),
            None,
        ),
        Native::TimeBudgetExceeded(_) => {
            (ProofStop::Budget("resolution_time_budget_exceeded"), None)
        }
        Native::RustUnownedReverseCaller(semantic) => (
            ProofStop::Content("resolution_unowned_caller"),
            Some(*semantic),
        ),
        Native::UnsupportedSemantic(semantic) => (
            ProofStop::Provider(P::ResolutionUnsupportedSemantic),
            Some(*semantic),
        ),
        Native::ReceiverSubclassObligation(semantic) => (
            ProofStop::Provider(P::ResolutionReceiverSubclassObligation),
            Some(*semantic),
        ),
        Native::CyclicPrefixDependency(semantic) => (
            ProofStop::Provider(P::ResolutionCyclicPrefixDependency),
            Some(*semantic),
        ),
        Native::OpenBoundary { semantic, .. } => (
            ProofStop::Provider(P::ResolutionOpenBoundary),
            Some(*semantic),
        ),
        Native::CyclicExpansion(_) => (ProofStop::Provider(P::ResolutionCyclicExpansion), None),
        Native::InconsistentPrecedence(semantic) => (
            ProofStop::Provider(P::ResolutionInconsistentPrecedence),
            Some(*semantic),
        ),
        Native::OverlayFrontierUnknown(semantic) => (
            ProofStop::Provider(P::ResolutionOverlayFrontierUnknown),
            Some(*semantic),
        ),
        Native::InactiveCfgTarget(semantic) => (
            ProofStop::Provider(P::ResolutionInactiveCfgTarget),
            Some(*semantic),
        ),
        Native::StoredGap { semantic, origin } => {
            if let Some(read) = producer_read(*semantic) {
                return read;
            }
            // producer_read ran first: the gap's origin is only the fallback
            // when no producer answers. A persisted gap's typed origin is
            // classified by the closed determinism function, never by its
            // label. The request-local classification of this reason is
            // `request_stable_gap_origin` (#13024); it relies on this being
            // the only production source of `GapOrigin`.
            return fallback(QueryReadIncomplete::GapOrigin(*origin));
        }
        Native::Unclassified(semantic) => (
            ProofStop::Provider(P::ResolutionUnclassified),
            Some(*semantic),
        ),
        Native::UnmountedFile { .. } => (ProofStop::Provider(P::ResolutionUnmountedFile), None),
    };
    if let Some(semantic) = semantic
        && let Some(read) = producer_read(semantic)
    {
        return read;
    }
    fallback(QueryReadIncomplete::ProofStopped {
        stop,
        scope: QueryReadIncomplete::GLOBAL_STOP,
    })
}

/// Required assembly state for one call scan, never a cross-request cache.
/// Canonical observations survive recomputation; output handles own their charge.
#[doc(hidden)]
pub struct CallReadPool<'a> {
    budget: &'a brokk_bifrost_core::retention_budget::RetentionBudget,
    producers: crate::hash::HashMap<
        brokk_bifrost_store_api::resolution::SemanticId,
        Option<super::call_relations::CallRelationRead>,
    >,
    fallbacks: crate::hash::HashMap<
        brokk_bifrost_store_api::resolution::ResolutionIncompleteReason,
        super::call_relations::CallRelationRead,
    >,
    index_charge: brokk_bifrost_core::retention_budget::AllocationCharge,
    index_bytes: usize,
}
impl<'a> CallReadPool<'a> {
    pub fn new(budget: &'a brokk_bifrost_core::retention_budget::RetentionBudget) -> Self {
        Self {
            budget,
            producers: Default::default(),
            fallbacks: Default::default(),
            index_charge: Default::default(),
            index_bytes: 0,
        }
    }
    pub fn contains_producer(
        &self,
        semantic: brokk_bifrost_store_api::resolution::SemanticId,
    ) -> bool {
        self.producers.contains_key(&semantic)
    }
    pub fn record_producer(
        &mut self,
        semantic: brokk_bifrost_store_api::resolution::SemanticId,
        read: Option<QueryReadIncomplete>,
    ) {
        if self.contains_producer(semantic) {
            return;
        }
        self.producers.insert(
            semantic,
            read.map(|read| super::call_relations::CallRelationRead::new(read, self.budget)),
        );
        self.charge_index();
    }
    fn charge_index(&mut self) {
        use brokk_bifrost_core::{
            hash::allocated_table_slot_bytes, retention_budget::AllocationCharge,
        };
        let bytes = allocated_table_slot_bytes::<(
            brokk_bifrost_store_api::resolution::SemanticId,
            Option<super::call_relations::CallRelationRead>,
        )>(self.producers.capacity())
        .saturating_add(allocated_table_slot_bytes::<(
            brokk_bifrost_store_api::resolution::ResolutionIncompleteReason,
            super::call_relations::CallRelationRead,
        )>(self.fallbacks.capacity()));
        if bytes != self.index_bytes {
            // The table has already resized; its old charge is no longer live.
            // Release it before reclamation for the replacement can evict entries.
            drop(std::mem::take(&mut self.index_charge));
            self.index_charge = AllocationCharge::acquire_required_with_control(self.budget, bytes);
            self.index_bytes = bytes;
        }
    }
    pub fn completion_reads(
        &mut self,
        completion: &brokk_bifrost_store_api::resolution::ResolutionCompletion,
    ) -> Vec<super::call_relations::CallRelationRead> {
        let brokk_bifrost_store_api::resolution::ResolutionCompletion::Incomplete(reasons) =
            completion
        else {
            return Vec::new();
        };
        let reads = distinct_boundary_reasons(reasons.iter())
            .map(|reason| {
                resolution_reason_read(
                    reason,
                    |semantic| self.producers.get(&semantic).and_then(Clone::clone),
                    |read| {
                        self.fallbacks
                            .entry(boundary_reason_key(*reason))
                            .or_insert_with(|| {
                                super::call_relations::CallRelationRead::new(read, self.budget)
                            })
                            .clone()
                    },
                )
            })
            .collect();
        self.charge_index();
        reads
    }
}

/// Preserve each reason through the shared classifier; provenance variants of
/// the same boundary represent one read cause.
pub fn resolution_completion_incomplete_reads(
    completion: &brokk_bifrost_store_api::resolution::ResolutionCompletion,
    mut producer_read: impl FnMut(
        brokk_bifrost_store_api::resolution::SemanticId,
    ) -> Option<QueryReadIncomplete>,
) -> Vec<QueryReadIncomplete> {
    let brokk_bifrost_store_api::resolution::ResolutionCompletion::Incomplete(reasons) = completion
    else {
        return Vec::new();
    };
    distinct_boundary_reasons(reasons.iter())
        .map(|reason| resolution_reason_incomplete_read(reason, &mut producer_read))
        .collect()
}

#[cfg(test)]
mod call_read_sharing_tests {
    use super::*;

    #[test]
    fn provenance_variants_of_one_boundary_produce_one_read_cause() {
        use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use brokk_bifrost_store_api::resolution::{
            ResolutionCompletion, ResolutionIncompleteReason, RustOpenBoundaryKind,
            RustOpenBoundaryProvenance, RustStandardCrate, SemanticId,
        };

        let head = SemanticId::for_test("head");
        let other = SemanticId::for_test("other");
        let boundary = |semantic, provenance| ResolutionIncompleteReason::OpenBoundary {
            semantic,
            status: BoundaryStatus::ExternalDeclaredUnindexed,
            provenance,
        };
        let unproven = boundary(head, None);
        let proven = boundary(
            head,
            Some(RustOpenBoundaryProvenance {
                kind: RustOpenBoundaryKind::StdPrelude,
                krate: RustStandardCrate::Std,
            }),
        );
        let completion =
            ResolutionCompletion::incomplete([unproven, proven, boundary(other, None)]);
        assert_eq!(
            resolution_completion_incomplete_reads(&completion, |_| None).len(),
            2
        );
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut pool = CallReadPool::new(&budget);
        assert_eq!(pool.completion_reads(&completion).len(), 2);
        assert!(completion.contains_reason(unproven));
        assert!(completion.contains_reason(proven));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: replacing a call-read index charge evicted warm entries that still fit"
    )]
    fn growing_call_read_index_keeps_fitting_warm_entries() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use brokk_bifrost_store_api::resolution::SemanticId;

        // Measure the real owner charges rather than pin allocator/table sizes.
        let probe = RetentionBudget::for_test_capacity(1024 * 1024);
        let warm = probe.region::<u64, u64>("warm", None);
        drop(warm.insert(1, 2));
        probe.run_pending_tasks();
        let warm_bytes = probe.accounted_bytes();
        let mut measured = CallReadPool::new(&probe);
        for key in ["one", "two", "three", "four"] {
            measured.record_producer(SemanticId::for_test(key), None);
        }
        let index_bytes = measured.index_charge.bytes();
        assert!(warm_bytes > 0 && index_bytes > 0);

        let owner = RetentionBudget::for_test_capacity(warm_bytes + index_bytes);
        let warm = owner.region::<u64, u64>("warm", None);
        drop(warm.insert(1, 2));
        owner.run_pending_tasks();
        let mut pool = CallReadPool::new(&owner);
        for key in ["one", "two", "three"] {
            pool.record_producer(SemanticId::for_test(key), None);
        }
        let old_capacity = pool.producers.capacity();
        pool.record_producer(SemanticId::for_test("four"), None);
        assert!(pool.producers.capacity() > old_capacity);
        owner.run_pending_tasks();
        assert_eq!(pool.index_charge.bytes(), index_bytes);
        assert!(
            warm.get(&1).is_some(),
            "the resized index and warm entry fit"
        );
        assert_eq!(warm.stats().evictions, 0);
        assert_eq!(owner.accounted_bytes(), warm_bytes + index_bytes);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: inheriting diagnostics deep-cloned source evidence and lost its retained charge"
    )]
    fn shared_call_reads_keep_one_charged_backing_until_the_last_handle() {
        use crate::analyzer::{
            resolution::{ResolutionCompletion, ResolutionIncompleteReason, SemanticId},
            usages::call_relations::{CallRelationDiagnostic, CallRelationDiagnosticPayload},
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let semantic = SemanticId::for_test("shared source spelling");
        let text =
            serde_json::json!({"lowering":{"site":{"spelling":"x".repeat(3999)}}}).to_string();
        let completion =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                semantic,
            )]);
        let mut pool = CallReadPool::new(&owner);
        pool.record_producer(
            semantic,
            Some(QueryReadIncomplete::SemanticEvidenceUnavailable(
                text.clone().into(),
            )),
        );
        let reads = pool.completion_reads(&completion);
        let observation = reads[0].observation();
        let diagnostic = CallRelationDiagnostic::analysis_failed(
            CallRelationDiagnosticPayload::Failure {
                reason: crate::analyzer::usages::call_relations::CallRelationFailure::Unavailable,
            },
            "caller".into(),
            "native_call_resolution_incomplete".into(),
        )
        .with_incomplete_reads(reads);
        let charged = owner.accounted_bytes();
        assert!(charged > text.len() as u64);
        let copies = vec![diagnostic.clone(); 64];
        assert_eq!(owner.accounted_bytes(), charged);
        let original = diagnostic.incomplete_reads[0].as_ref();
        for copy in &copies {
            assert_eq!(copy.incomplete_reads[0].observation(), observation);
            assert!(std::ptr::eq(copy.incomplete_reads[0].as_ref(), original));
        }
        pool.record_producer(
            semantic,
            Some(QueryReadIncomplete::SemanticEvidenceUnavailable(
                text.into(),
            )),
        );
        assert_eq!(
            pool.completion_reads(&completion)[0].observation(),
            observation,
            "recomputation must reuse the canonical observation"
        );
        assert_eq!(owner.accounted_bytes(), charged);
        assert_eq!(
            format!("{:?}", diagnostic.incomplete_reads[0]),
            format!("{original:?}"),
            "identity and accounting must never enter Debug"
        );
        {
            let distinct = diagnostic
                .clone()
                .with_read_causes(vec![original.clone()], &owner);
            let mut repeated = vec![diagnostic.clone(), distinct, diagnostic.clone()];
            CallRelationDiagnostic::deduplicate(&mut repeated);
            assert_eq!(
                repeated.len(),
                2,
                "early dedup must retain distinct equal-text observations"
            );
        }
        assert_eq!(owner.accounted_bytes(), charged);
        drop(pool);
        drop(copies);
        let last = diagnostic.incomplete_reads[0].clone();
        drop(diagnostic);
        assert!(owner.accounted_bytes() > 0);
        drop(last);
        assert_eq!(owner.accounted_bytes(), 0);
    }
}

fn native_reason_evidence_read<'a>(
    reason: &brokk_bifrost_store_api::resolution::ResolutionIncompleteReason,
    certificate: impl Fn(
        brokk_bifrost_store_api::resolution::SemanticId,
    ) -> Option<&'a QueryReadIncomplete>,
) -> QueryReadIncomplete {
    use brokk_bifrost_store_api::resolution::ResolutionIncompleteReason as Native;
    // Only these three variants may be certified by an associated read.
    let certifiable = match reason {
        Native::UnsupportedSemantic(_)
        | Native::ReceiverSubclassObligation(_)
        | Native::StoredGap { .. } => true,
        Native::Cancelled
        | Native::ReceiverBudgetExhausted(_)
        | Native::TimeBudgetExceeded(_)
        | Native::CyclicExpansion(_)
        | Native::CyclicPrefixDependency(_)
        | Native::ProviderPublicationChanged(_)
        | Native::InconsistentPrecedence(_)
        | Native::OpenBoundary { .. }
        | Native::UnmountedFile { .. }
        | Native::Unclassified(_)
        | Native::OverlayFrontierUnknown(_)
        | Native::InactiveCfgTarget(_)
        | Native::RustUnownedReverseCaller(_) => false,
    };
    resolution_reason_incomplete_read(reason, |semantic| {
        if certifiable {
            certificate(semantic)
                .filter(|read| deterministic_content_read(read))
                .cloned()
        } else {
            None
        }
    })
}

#[derive(Clone, Copy)]
enum ReasonClass {
    Content,
    Operational(crate::analyzer::read_ledger::DerivationExecutionCause),
    FrozenUnaudited(brokk_bifrost_store_api::resolution::FrozenLabel),
    // Frozen pending audit, tracked with the Unlabelled entry in #18931.
    FrozenRow(&'static str),
}

fn native_reason_class<'a>(
    reason: &brokk_bifrost_store_api::resolution::ResolutionIncompleteReason,
    certificate: impl Fn(
        brokk_bifrost_store_api::resolution::SemanticId,
    ) -> Option<&'a QueryReadIncomplete>,
    label: impl Fn(
        brokk_bifrost_store_api::resolution::SemanticId,
    ) -> Option<brokk_bifrost_store_api::resolution::SemanticLabel>,
) -> (ReasonClass, QueryReadIncomplete) {
    use brokk_bifrost_store_api::resolution::{
        FrozenLabel, ResolutionIncompleteReason as Native, SemanticLabel,
    };
    if let Native::UnsupportedSemantic(semantic) = reason
        && label(*semantic) == Some(SemanticLabel::Frozen(FrozenLabel::CandidateAccessDenied))
    {
        return (
            ReasonClass::Content,
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                    FrozenLabel::CandidateAccessDenied.label(),
                ),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            },
        );
    }
    let read = native_reason_evidence_read(reason, certificate);
    if read.execution_cause().is_none() {
        return (ReasonClass::Content, read);
    }
    let class = match reason {
        Native::UnsupportedSemantic(semantic) => match label(*semantic) {
            Some(SemanticLabel::Frozen(label)) => ReasonClass::FrozenUnaudited(label),
            Some(SemanticLabel::Unlabelled) => {
                ReasonClass::FrozenUnaudited(FrozenLabel::Unlabelled)
            }
            Some(SemanticLabel::Unlisted) | None => {
                ReasonClass::Operational(read.execution_cause().expect("operational read"))
            }
        },
        Native::OpenBoundary { status, .. } => {
            use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
            match status {
                BoundaryStatus::WorkspaceLocal
                | BoundaryStatus::ExternalIndexed
                | BoundaryStatus::ExternalDeclaredUnindexed
                | BoundaryStatus::ExternalUnknown => {
                    ReasonClass::FrozenUnaudited(FrozenLabel::OpenBoundary(*status))
                }
            }
        }
        Native::CyclicExpansion(_) => ReasonClass::FrozenRow("CyclicExpansion"),
        Native::InconsistentPrecedence(_) => ReasonClass::FrozenRow("InconsistentPrecedence"),
        Native::UnmountedFile { .. } => ReasonClass::FrozenRow("UnmountedFile"),
        Native::OverlayFrontierUnknown(_) => ReasonClass::FrozenRow("OverlayFrontierUnknown"),
        Native::InactiveCfgTarget(_) => ReasonClass::FrozenRow("InactiveCfgTarget"),
        Native::ReceiverSubclassObligation(_) => {
            ReasonClass::FrozenRow("ReceiverSubclassObligation")
        }
        Native::StoredGap { .. } => ReasonClass::FrozenRow("StoredGap"),
        Native::RustUnownedReverseCaller(_) => {
            // This reason always becomes a deterministic content stop, so
            // the early content return above is the only path that sees it.
            unreachable!("an unowned reverse caller is a deterministic content stop")
        }
        Native::Cancelled
        | Native::ReceiverBudgetExhausted(_)
        | Native::TimeBudgetExceeded(_)
        | Native::CyclicPrefixDependency(_)
        | Native::ProviderPublicationChanged(_)
        | Native::Unclassified(_) => {
            ReasonClass::Operational(read.execution_cause().expect("operational read"))
        }
    };
    (class, read)
}

fn deterministic_content_read(read: &QueryReadIncomplete) -> bool {
    use crate::analyzer::i_analyzer::DETERMINISTIC_PROOF_STOP_LABELS;
    use brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop;
    matches!(read.base_cause(), QueryReadIncomplete::ProofStopped { stop: ProofStop::Content(label), .. } if DETERMINISTIC_PROOF_STOP_LABELS.contains(label))
}

pub fn native_completion_execution_cause<'a>(
    completion: &brokk_bifrost_store_api::resolution::ResolutionCompletion,
    certificate: impl Fn(
        brokk_bifrost_store_api::resolution::SemanticId,
    ) -> Option<&'a QueryReadIncomplete>,
    label: impl Fn(
        brokk_bifrost_store_api::resolution::SemanticId,
    ) -> Option<brokk_bifrost_store_api::resolution::SemanticLabel>,
) -> Option<crate::analyzer::read_ledger::DerivationExecutionCause> {
    use brokk_bifrost_store_api::resolution::ResolutionCompletion;
    match completion {
        ResolutionCompletion::Complete => None,
        ResolutionCompletion::Incomplete(reasons) => reasons
            .iter()
            .filter_map(|reason| {
                dispatch_reason_cause(native_reason_class(reason, &certificate, &label).0)
            })
            .min(),
    }
}

fn dispatch_reason_cause(
    class: ReasonClass,
) -> Option<crate::analyzer::read_ledger::DerivationExecutionCause> {
    match class {
        ReasonClass::Content => None,
        ReasonClass::Operational(cause) => Some(cause),
        ReasonClass::FrozenRow(kind) => {
            brokk_bifrost_core::profiling::profile_count_labeled(
                "definition_lookup.frozen_unaudited",
                kind,
                1,
            );
            None
        }
        ReasonClass::FrozenUnaudited(label) => {
            brokk_bifrost_core::profiling::profile_count_labeled(
                "definition_lookup.frozen_unaudited",
                label.label(),
                1,
            );
            None
        }
    }
}

fn definition_reason_incomplete_read(reason: &DefinitionLookupReason) -> QueryReadIncomplete {
    use crate::analyzer::i_analyzer::DETERMINISTIC_PROOF_STOP_LABELS;
    use brokk_bifrost_core::analyzer::query_read_incomplete::{ProofStop, ProviderProofStop as P};
    let stop = match reason {
        DefinitionLookupReason::QueryRead { cause, .. } => {
            if cause.execution_cause().is_some()
                || matches!(cause.base_cause(),
                        QueryReadIncomplete::ProofStopped { stop: ProofStop::Content(reason), .. }
                        if DETERMINISTIC_PROOF_STOP_LABELS.contains(reason))
            {
                return cause.clone();
            }
            ProofStop::Provider(P::Incomplete)
        }
        DefinitionLookupReason::Execution(cause) => ProofStop::with_cause(P::Incomplete, *cause),
        DefinitionLookupReason::SelectedGlobRouteMissing => {
            ProofStop::Provider(P::SelectedGlobRouteMissing)
        }
        DefinitionLookupReason::UnprojectedDefinition { .. } => {
            ProofStop::Content("resolution_unprojected_definition")
        }
        DefinitionLookupReason::UnplacedDefinition => ProofStop::Provider(P::Incomplete),
        DefinitionLookupReason::MacroExpansionContextRequired => {
            ProofStop::Provider(P::ResolutionMacroExpansionContextRequired)
        }
        DefinitionLookupReason::UnknownActivation => {
            ProofStop::Provider(P::ResolutionUnknownActivation)
        }
        DefinitionLookupReason::MacroFragmentNoNamespace => {
            ProofStop::Provider(P::ResolutionMacroFragmentNoNamespace)
        }
        DefinitionLookupReason::MacroModuleHeadUnbound => {
            ProofStop::Provider(P::ResolutionMacroModuleHeadUnbound)
        }
        DefinitionLookupReason::UnprojectedTypeFrontier => {
            ProofStop::Provider(P::ResolutionUnprojectedTypeFrontier)
        }
        DefinitionLookupReason::ReceiverPrefixBound => ProofStop::Content(
            brokk_bifrost_core::analyzer::query_read_incomplete::PYTHON_RECEIVER_PREFIX_BOUND_REASON,
        ),
        DefinitionLookupReason::ConsultedImportGap => {
            ProofStop::Provider(P::ResolutionConsultedImportGap)
        }
        DefinitionLookupReason::UnprovedClosedWorld => {
            ProofStop::Provider(P::ResolutionUnprovedClosedWorld)
        }
        DefinitionLookupReason::WorkspaceMethodRival => {
            ProofStop::Content("resolution_workspace_method_rival")
        }
        DefinitionLookupReason::LexicalBindingUnproven => {
            ProofStop::Provider(P::ResolutionLexicalBindingUnproven)
        }
    };
    QueryReadIncomplete::ProofStopped {
        stop,
        scope: QueryReadIncomplete::GLOBAL_STOP,
    }
}

fn definition_reason_execution_cause(
    reason: &DefinitionLookupReason,
) -> Option<crate::analyzer::read_ledger::DerivationExecutionCause> {
    // These existing rows are frozen pending audit with Unlabelled in #18931.
    let class = match reason {
        DefinitionLookupReason::UnplacedDefinition => ReasonClass::FrozenRow("UnplacedDefinition"),
        DefinitionLookupReason::MacroExpansionContextRequired => {
            ReasonClass::FrozenRow("MacroExpansionContextRequired")
        }
        DefinitionLookupReason::UnknownActivation => ReasonClass::FrozenRow("UnknownActivation"),
        DefinitionLookupReason::MacroFragmentNoNamespace => {
            ReasonClass::FrozenRow("MacroFragmentNoNamespace")
        }
        DefinitionLookupReason::MacroModuleHeadUnbound => {
            ReasonClass::FrozenRow("MacroModuleHeadUnbound")
        }
        DefinitionLookupReason::UnprojectedTypeFrontier => {
            ReasonClass::FrozenRow("UnprojectedTypeFrontier")
        }
        DefinitionLookupReason::ConsultedImportGap => ReasonClass::FrozenRow("ConsultedImportGap"),
        DefinitionLookupReason::UnprovedClosedWorld => {
            ReasonClass::FrozenRow("UnprovedClosedWorld")
        }
        DefinitionLookupReason::LexicalBindingUnproven => {
            ReasonClass::FrozenRow("LexicalBindingUnproven")
        }
        DefinitionLookupReason::UnprojectedDefinition { .. }
        | DefinitionLookupReason::WorkspaceMethodRival
        | DefinitionLookupReason::ReceiverPrefixBound
        | DefinitionLookupReason::SelectedGlobRouteMissing
        | DefinitionLookupReason::Execution(_)
        | DefinitionLookupReason::QueryRead { .. } => definition_reason_incomplete_read(reason)
            .execution_cause()
            .map_or(ReasonClass::Content, ReasonClass::Operational),
    };
    dispatch_reason_cause(class)
}

impl DefinitionLookupEvidence {
    /// Classify each gap at the typed resolver boundary. Consumers transport
    /// these stops without interpreting a diagnostic code or message.
    pub fn incomplete_reads(
        &self,
    ) -> impl Iterator<Item = crate::analyzer::i_analyzer::QueryReadIncomplete> + '_ {
        use brokk_bifrost_store_api::resolution::ResolutionCompletion;
        let native = match &self.completion {
            ResolutionCompletion::Complete => None,
            ResolutionCompletion::Incomplete(reasons) => Some(reasons),
        };
        distinct_boundary_reasons(native.into_iter().flat_map(|reasons| reasons.iter()))
            .map(|reason| {
                let (class, read) = native_reason_class(
                    reason,
                    |semantic| self.certificate(semantic),
                    |semantic| {
                        self.frozen_reasons
                            .iter()
                            .find(|entry| entry.semantic == semantic)
                            .map(|entry| entry.label)
                    },
                );
                match class {
                    ReasonClass::Content
                    | ReasonClass::Operational(_)
                    | ReasonClass::FrozenUnaudited(_)
                    | ReasonClass::FrozenRow(_) => read,
                }
            })
            .chain(self.reasons.iter().map(definition_reason_incomplete_read))
    }

    fn certificate(
        &self,
        semantic: brokk_bifrost_store_api::resolution::SemanticId,
    ) -> Option<&QueryReadIncomplete> {
        self.reasons.iter().find_map(|reason| match reason {
            DefinitionLookupReason::QueryRead {
                semantic: candidate,
                cause,
            } if *candidate == semantic && deterministic_content_read(cause) => Some(cause),
            _ => None,
        })
    }

    /// Dispatch preserves frozen unaudited labels and fails unlisted stops closed (#18729).
    pub fn dispatch_execution_cause(
        &self,
    ) -> Option<crate::analyzer::read_ledger::DerivationExecutionCause> {
        native_completion_execution_cause(
            &self.completion,
            |semantic| self.certificate(semantic),
            |semantic| {
                self.frozen_reasons
                    .iter()
                    .find(|entry| entry.semantic == semantic)
                    .map(|entry| entry.label)
            },
        )
        .into_iter()
        .chain(
            self.reasons
                .iter()
                .filter_map(definition_reason_execution_cause),
        )
        .min()
    }

    /// Any operational gap prevents content reuse. Missing evidence fails
    /// closed; certified gaps never hide an uncertified sibling.
    pub fn execution_cause(
        &self,
    ) -> Option<crate::analyzer::read_ledger::DerivationExecutionCause> {
        let mut observed = false;
        let mut cause = None;
        for stop in self.incomplete_reads() {
            observed = true;
            if let Some(next) = stop.execution_cause() {
                cause = Some(cause.map_or(
                    next,
                    |current: crate::analyzer::read_ledger::DerivationExecutionCause| {
                        current.min(next)
                    },
                ));
            }
        }
        if observed {
            cause
        } else {
            Some(crate::analyzer::read_ledger::DerivationExecutionCause::Provider)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedValueIdentityKind {
    WorkspaceDeclaration,
    ActiveSemanticModel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedValueIdentity {
    pub kind: ResolvedValueIdentityKind,
    pub identity: String,
    pub aliases: Vec<String>,
}

impl DefinitionLookupOutcome {
    pub fn with_incomplete_reason(mut self, reason: DefinitionLookupReason) -> Self {
        self.add_incomplete_reason(reason);
        self
    }

    pub fn add_incomplete_reason(&mut self, reason: DefinitionLookupReason) {
        self.incomplete_evidence
            .get_or_insert_with(|| DefinitionLookupEvidence {
                completion: brokk_bifrost_store_api::resolution::ResolutionCompletion::Complete,
                reasons: Vec::new(),
                snapshot_stops: Vec::new(),
                frozen_reasons: Vec::new(),
            })
            .reasons
            .push(reason);
    }

    pub fn resolved_reference_target(&self) -> Option<&str> {
        self.reference
            .as_ref()
            .map(|reference| reference.text.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavigationTarget {
    pub code_unit: CodeUnit,
    pub declaration_range: Option<Range>,
}

/// Associated navigation preserves known targets without claiming an open
/// member family was exhaustively enumerated.
pub struct AssociatedNavigationTargets {
    pub targets: Vec<NavigationTarget>,
    pub truncated: bool,
    pub structure_unavailable: bool,
    pub unproven_link_unit: bool,
    pub incomplete_reason:
        Option<brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason>,
}

impl From<DefinitionNavigationSelection> for AssociatedNavigationTargets {
    fn from(selection: DefinitionNavigationSelection) -> Self {
        Self {
            targets: selection.targets,
            truncated: selection.truncated,
            structure_unavailable: selection.structure_unavailable,
            unproven_link_unit: selection.unproven_link_unit,
            incomplete_reason: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NavigationLookupOutcome {
    #[doc(hidden)]
    pub modeled_definitions:
        Vec<std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>>,
    pub status: DefinitionLookupStatus,
    #[doc(hidden)]
    pub reference: Option<ResolvedReferenceSite>,
    pub targets: Vec<NavigationTarget>,
    pub lexical_definition: Option<LexicalDefinition>,
    pub diagnostics: Vec<DefinitionLookupDiagnostic>,
    #[doc(hidden)]
    pub structure_unavailable: bool,
    #[doc(hidden)]
    pub unproven_link_unit: bool,
    #[doc(hidden)]
    pub truncated: bool,
    /// The resolver's own call evidence for this request, retained so the
    /// navigation route can answer a call-target batch without discarding it.
    #[doc(hidden)]
    pub evidence: CallEvidence,
}

impl NavigationLookupOutcome {
    pub fn resolved_reference_target(&self) -> Option<&str> {
        self.reference
            .as_ref()
            .map(|reference| reference.text.as_str())
    }
}

/// Receipt of one demanded call-target lookup together with the one fact a
/// consumer needs to decide whether that receipt can stand in for a cold
/// lookup: whether the build was seeded from retained scalar-memo state.
///
/// `reused_retained_memo_state` is what keeps a marginal receipt honest. A
/// build served from `ScalarDefinitionMemo` depends on reads made by earlier
/// calls in the same file window. Those reads were published when their own
/// fills ran, so a consumer in that same capture chain is covered; a consumer
/// in a different capture must take the cold lookup instead of replaying a
/// marginal receipt (#16074 PR 2, #16417).
#[doc(hidden)]
pub struct CallTargetLookupReceipt {
    pub receipt: crate::analyzer::i_analyzer::QueryReadReceipt,
    pub reused_retained_memo_state: bool,
}

#[derive(Debug, Clone)]
pub struct CallTargetLookupOutcome {
    #[doc(hidden)]
    pub source_member_evidence: Option<Box<[SourceMemberCallEvidence]>>,
    pub fixed_array_source: Option<(CodeUnit, crate::analyzer::semantic::call_binding::FixedArrayInvocation)>,
    #[doc(hidden)]
    pub native_resolution: Option<Box<NativeResolutionCompletion>>,
    #[doc(hidden)]
    pub model_member_selection: Option<Box<crate::analyzer::store::resolution_operation::native_units::ProjectedNativeModelMemberSelection>>,
    pub outcome: DefinitionLookupOutcome,
    /// Which definition operation supplied this call target. The call-binding
    /// consumer may retain a source candidate from an incomplete answer only
    /// when the selected-native operation itself supplied it.
    pub authority: DefinitionResolutionAuthority,
    /// Structured classification of how the resolved callable supplies its
    /// receiver, retained from the same language-resolution pass that produced
    /// `outcome`. This shapes model applicability without identifying a method
    /// target.
    #[doc(hidden)]
    pub call_application: CallApplicationKind,
    /// Exact declaration-side evidence about whether the selected callable can
    /// dispatch beyond itself. `None` means the resolver did not prove it.
    #[doc(hidden)]
    pub dispatch_extensibility: Option<DispatchExtensibility>,
    /// Canonical external callee identity carried from the exact declaration
    /// proof that selected it, together with every call-shape fact needed to
    /// bind a model. This is stronger than recovering a name or arity from
    /// `outcome` and the structural call independently: presence proves one
    /// modeled callable rather than merely a spelling that crossed the
    /// workspace boundary.
    #[doc(hidden)]
    pub exact_external_call: Option<ExactExternalCallProof>,
    /// Resolver-owned external owner/member identity. Unlike
    /// `exact_external_call`, this carries no arity or receiver evidence and
    /// must never mint an exact semantic procedure target on its own.
    #[doc(hidden)]
    pub external_callee_identity: Option<ResolverOwnedExternalCalleeIdentity>,
    /// The structured selection is known to apply a callable; this does not
    /// certify a unique overload or exhaustive dispatch.
    #[doc(hidden)]
    pub selection_callable: bool,
    /// An exact declaration and application proof for binding only; it does
    /// not close runtime dispatch or the navigation frontier.
    #[doc(hidden)]
    pub binding_external_call: Option<ExactExternalCallProof>,
    pub structure_unavailable: bool,
    pub unproven_link_unit: bool,
    pub truncated: bool,
}

impl CallTargetLookupOutcome {
    /// Heap retained by one cached answer, excluding its enclosing table slot.
    /// Shared native identity tables keep their context-owner accounting.
    #[doc(hidden)]
    pub fn retained_heap_bytes(&self) -> usize {
        let Self {
            source_member_evidence,
            fixed_array_source,
            native_resolution,
            model_member_selection,
            outcome,
            authority: _,
            call_application: _,
            dispatch_extensibility: _,
            exact_external_call,
            external_callee_identity,
            selection_callable: _,
            binding_external_call,
            structure_unavailable: _,
            unproven_link_unit: _,
            truncated: _,
        } = self;
        outcome
            .retained_heap_bytes()
            .saturating_add(call_evidence_retained_heap_bytes(
                source_member_evidence,
                fixed_array_source,
                native_resolution,
                model_member_selection,
                exact_external_call,
                external_callee_identity,
            ))
            .saturating_add(
                binding_external_call
                    .as_ref()
                    .map_or(0, ExactExternalCallProof::retained_heap_bytes),
            )
    }

    /// One resolver answer with every fact it proved about the call retained,
    /// and no navigation limit reached.
    ///
    /// The evidence fields are copied from the resolution rather than decided
    /// here, because only the resolver knows whether it proved anything. A
    /// route that decides instead -- by language, as this one did until #3496
    /// -- silently drops the proof of any language it has not been taught
    /// about.
    ///
    /// A call runs the member's value, so an unproven value opens the outcome
    /// here, once for every consumer of call targets.
    #[doc(hidden)]
    pub fn from_resolution(mut resolution: DefinitionResolution) -> Self {
        resolution
            .evidence
            .open_unproven_member_value(&mut resolution.outcome);
        Self {
            source_member_evidence: resolution.evidence.source_member_evidence,
            fixed_array_source: resolution.evidence.fixed_array_source,
            native_resolution: resolution.evidence.native_resolution,
            model_member_selection: resolution.evidence.model_member_selection,
            outcome: resolution.outcome,
            authority: resolution.evidence.authority,
            call_application: resolution.evidence.call_application,
            dispatch_extensibility: resolution.evidence.dispatch_extensibility,
            exact_external_call: resolution.evidence.exact_external_call,
            external_callee_identity: resolution.evidence.external_callee_identity,
            selection_callable: resolution.evidence.selection_callable,
            binding_external_call: resolution.evidence.binding_external_call,
            structure_unavailable: false,
            unproven_link_unit: false,
            truncated: false,
        }
    }

    /// The resolution an outcome came from, for a step that must run on the
    /// resolution after `from_resolution` copied it, such as a Rust exact
    /// external-call proof deferred to the consumer. Only an outcome straight
    /// from `from_resolution` has one: the availability flags a caller sets
    /// later have no place in a resolution.
    #[doc(hidden)]
    pub fn into_resolution(self) -> DefinitionResolution {
        assert!(
            !self.structure_unavailable && !self.unproven_link_unit && !self.truncated,
            "only an outcome straight from a resolution converts back to one"
        );
        DefinitionResolution {
            outcome: self.outcome,
            evidence: CallEvidence {
                source_member_evidence: self.source_member_evidence,
                fixed_array_source: self.fixed_array_source,
                native_resolution: self.native_resolution,
                model_member_selection: self.model_member_selection,
                authority: self.authority,
                call_application: self.call_application,
                dispatch_extensibility: self.dispatch_extensibility,
                exact_external_call: self.exact_external_call,
                external_callee_identity: self.external_callee_identity,
                selection_callable: self.selection_callable,
                binding_external_call: self.binding_external_call,
                // `from_resolution` already opened the outcome for this gap.
                member_value_unproven: false,
            },
            call_binding_discharge_digests: Vec::new(),
        }
    }

    /// The one source declaration an incomplete selected-native lookup
    /// retained. Consumers may use its source signature for
    /// candidate-local relations, but must keep the lookup's original
    /// incomplete completion.
    pub fn unique_incomplete_native_source_candidate(&self) -> Option<(&CodeUnit, &str)> {
        let source_access_is_open = self
            .outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "java-source-access-open");
        if !self.authority.is_native_selected()
            || self.outcome.status != DefinitionLookupStatus::Incomplete
            || !self.outcome.modeled_definitions.is_empty()
            || self.outcome.lexical_definition.is_some()
            || (self.structure_unavailable && !source_access_is_open)
            || self.unproven_link_unit
            || self.truncated
            || !self
                .outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "incomplete_binding")
        {
            return None;
        }
        let [candidate] = self.outcome.definitions.as_slice() else {
            return None;
        };
        let reason = self
            .outcome
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.kind == "incomplete_binding")?
            .message
            .as_str();
        Some((candidate, reason))
    }
}

pub use crate::analyzer::store::active_models::ExternalCallTypeBindings;

/// One resolver-owned proof for an exact external callable and its applicable
/// call shape.
///
/// The canonical callee, receiver application, dispatch extensibility, and
/// effective argument count must travel together. In particular, a Go call
/// with one written argument can supply several effective arguments when that
/// argument is an exact modeled multi-result call, while a JS/TS direct named
/// import has no receiver even though its package identity is not written at
/// the call site. Consumers must not rebuild these facts from separate display,
/// structural, or semantic representations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ExactExternalCallProof {
    /// Selected resolution proved the implicit instance receiver route.
    /// Static imports, static members and missing receiver evidence leave this false.
    pub implicit_receiver: bool,
    /// Ruby singleton versus instance domain, proved by the resolver.
    ruby_is_static: Option<bool>,
    /// Navigation crossed a receiver call without a complete Identity summary.
    /// Query-local: flow consumers must treat it as potentially effectful.
    pub unadmitted_receiver_deref: bool,
    pub fixed_array_invocation:
        Option<crate::analyzer::semantic::call_binding::FixedArrayInvocation>,
    /// Selected implicit receiver calls, in evaluation order; never persisted.
    pub receiver_adjustments: Box<[crate::analyzer::semantic_model::ReceiverAdjustment]>,
    #[doc(hidden)]
    pub canonical_callee: Box<str>,
    #[doc(hidden)]
    pub call_application: CallApplicationKind,
    #[doc(hidden)]
    pub dispatch_extensibility: Option<DispatchExtensibility>,
    /// Abstract status of the exact selected declaration; query-local only.
    /// Missing evidence does not establish a concrete or abstract method.
    pub declaration_is_abstract: Option<bool>,
    /// Selection stopped at a declaration it could not join to an implementation
    /// (the open trait item of an unjoined member, #16311): the call names a
    /// declaration, never the body that runs. Query-local only.
    #[doc(hidden)]
    pub declaration_only: bool,
    #[doc(hidden)]
    pub parameter_count: u32,
    /// The source module's configured, prepared JDK artifact, retained only
    /// after the selected callee declaration names the same exact artifact.
    /// A separate model and dispatch check is still required for an obligation.
    #[doc(hidden)]
    pub source_jdk_artifact:
        Option<crate::analyzer::semantic_model::SemanticModelActivationEvidence>,
    /// Exact PyPI artifact resolved for this Python callable from installed
    /// artifact state joined to an active semantic profile, and promoted only
    /// by matching defining-binding and provider tokens.
    #[doc(hidden)]
    pub python_runtime_artifact:
        Option<crate::analyzer::semantic_model::SemanticModelActivationEvidence>,
    /// Formal declaration slots copied only from the checked Python defining
    /// binding that promoted this proof.
    #[doc(hidden)]
    pub python_formal_slots:
        Option<Box<[crate::analyzer::lexical_definitions::FormalParameterSlot]>>,
    #[doc(hidden)]
    pub python_model_manifest_sha256: Option<Box<str>>,
    external_member_identity: Option<crate::analyzer::resolution::ExternalMemberIdentity>,
    /// Receiver-only evidence from an exactly applicable singleton model record.
    pub receiver_passing_record: Option<crate::analyzer::semantic::ReceiverOnlyRecord>,
    /// Type argument bindings established by this exact call selection. None means
    /// selection used no bindings; nested result typing consumes this proof fact.
    pub type_argument_bindings: Option<ExternalCallTypeBindings>,
    /// Generic-signature obligation digests that this call's receiver discharged
    /// when the call was admitted: the members whose results, back from this
    /// call's receiver through an unbroken run of ground results, are proven
    /// exact. A consumer of this call's own ground result inherits them. They
    /// are never exported as call-binding reasons.
    pub receiver_result_discharges: Vec<[u8; 32]>,
}

impl ExactExternalCallProof {
    /// Conservative structural heap bytes, for retention accounting: owned
    /// text, element slots, receiver adjustments and owned type bindings.
    #[doc(hidden)]
    pub fn retained_heap_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::hash::allocated_vec_slot_bytes;
        let Self {
            implicit_receiver: _,
            ruby_is_static: _,
            unadmitted_receiver_deref: _,
            fixed_array_invocation: _,
            receiver_adjustments,
            canonical_callee,
            call_application: _,
            dispatch_extensibility: _,
            declaration_is_abstract: _,
            declaration_only: _,
            parameter_count: _,
            source_jdk_artifact,
            python_runtime_artifact,
            python_formal_slots,
            python_model_manifest_sha256,
            external_member_identity,
            receiver_passing_record,
            type_argument_bindings,
            receiver_result_discharges,
        } = self;
        let activation =
            |evidence: &crate::analyzer::semantic_model::SemanticModelActivationEvidence| {
                let crate::analyzer::semantic_model::SemanticModelActivationEvidence {
                    authored_block,
                    language,
                    ecosystem,
                    package,
                    module,
                    toolchain,
                    target,
                    configuration,
                    verified_raw_artifacts,
                    production_input_digest,
                } = evidence;
                [
                    Some(language),
                    Some(ecosystem),
                    target.as_ref(),
                    configuration.as_ref(),
                    production_input_digest.as_ref(),
                ]
                .into_iter()
                .flatten()
                .chain(
                    [package, module, toolchain]
                        .into_iter()
                        .flatten()
                        .map(|coordinate| &coordinate.name),
                )
                .chain(
                    verified_raw_artifacts
                        .iter()
                        .filter_map(|artifact| artifact.module.as_ref()),
                )
                .map(|text| allocation_size(text.capacity()))
                .sum::<usize>()
                    + allocated_vec_slot_bytes(verified_raw_artifacts)
                    + authored_block.as_ref().map_or(0, |block| {
                        let crate::analyzer::semantic_model::runtime::AuthoredActivationBlock::AmbiguousLockedVersions { versions } = block;
                        allocated_vec_slot_bytes(versions) + versions.iter().map(|version| allocation_size(version.capacity())).sum::<usize>()
                    })
            };
        allocation_size(std::mem::size_of_val(receiver_adjustments.as_ref()))
            + receiver_adjustments
                .iter()
                .map(crate::analyzer::semantic_model::ReceiverAdjustment::retained_heap_bytes)
                .sum::<usize>()
            + allocation_size(canonical_callee.len())
            + receiver_passing_record.as_ref().map_or(0, |record| {
                allocation_size(record.pack_digest.len()) + allocation_size(record.record_id.len())
            })
            + source_jdk_artifact.as_ref().map_or(0, activation)
            + python_runtime_artifact.as_ref().map_or(0, activation)
            + python_formal_slots.as_ref().map_or(0, |slots| {
                allocation_size(std::mem::size_of_val(slots.as_ref()))
                    + slots
                        .iter()
                        .map(|slot| {
                            allocated_vec_slot_bytes(&slot.names)
                                + slot
                                    .names
                                    .iter()
                                    .map(|name| allocation_size(name.capacity()))
                                    .sum::<usize>()
                        })
                        .sum::<usize>()
            })
            + python_model_manifest_sha256
                .as_ref()
                .map_or(0, |digest| allocation_size(digest.len()))
            + allocated_vec_slot_bytes(receiver_result_discharges)
            + external_member_identity.as_ref().map_or(0, |identity| {
                external_owner_heap_bytes(&identity.owner)
                    + identity
                        .hidden_owner_record_id
                        .as_ref()
                        .map_or(0, |id| allocation_size(id.len()))
                    + identity.hidden_visible_lookup.as_ref().map_or(0, |key| {
                        allocation_size(key.receiver_owner.len())
                            + allocation_size(key.receiver_record_id.len())
                            + allocation_size(key.receiver_pack_digest.len())
                            + allocation_size(key.member.len())
                    })
            })
            + type_argument_bindings.as_ref().map_or(0, |bindings| {
                use crate::analyzer::semantic::service::TypeRefRetentionExt;
                let mut census =
                    crate::analyzer::semantic::service::ArtifactRetentionCensus::default();
                for (_, ty) in bindings.iter() {
                    ty.retained_allocations(&mut census);
                }
                allocation_size(std::mem::size_of_val(bindings.as_ref()))
                    + bindings
                        .iter()
                        .map(|(name, _)| allocation_size(name.len()))
                        .sum::<usize>()
                    + census
                        .shared_allocation_records()
                        .fold(0usize, |bytes, (_, size)| {
                            bytes.saturating_add(allocation_size(size))
                        })
            })
    }

    /// Attach the provider-inventory identity of the one declaration this
    /// proof selected, so model consumers bind that record and not every
    /// same-keyed member (#13916).
    #[doc(hidden)]
    pub fn with_external_member_identity(
        mut self,
        identity: Option<crate::analyzer::resolution::ExternalMemberIdentity>,
    ) -> Self {
        self.external_member_identity = identity;
        self
    }

    #[doc(hidden)]
    pub fn external_member_identity(
        &self,
    ) -> Option<&crate::analyzer::resolution::ExternalMemberIdentity> {
        self.external_member_identity.as_ref()
    }

    fn package_function(canonical_callee: impl Into<Box<str>>, parameter_count: u32) -> Self {
        Self {
            implicit_receiver: false,
            ruby_is_static: None,
            unadmitted_receiver_deref: false,
            fixed_array_invocation: None,
            receiver_adjustments: Box::default(),
            canonical_callee: canonical_callee.into(),
            call_application: CallApplicationKind::PackageFunction,
            dispatch_extensibility: None,
            declaration_is_abstract: None,
            declaration_only: false,
            parameter_count,
            source_jdk_artifact: None,
            python_runtime_artifact: None,
            python_model_manifest_sha256: None,
            python_formal_slots: None,
            external_member_identity: None,
            receiver_passing_record: None,
            type_argument_bindings: None,
            receiver_result_discharges: Vec::new(),
        }
    }

    fn bound_receiver(canonical_callee: impl Into<Box<str>>, parameter_count: u32) -> Self {
        Self {
            implicit_receiver: false,
            ruby_is_static: None,
            unadmitted_receiver_deref: false,
            fixed_array_invocation: None,
            receiver_adjustments: Box::default(),
            canonical_callee: canonical_callee.into(),
            call_application: CallApplicationKind::BoundReceiver,
            dispatch_extensibility: None,
            declaration_is_abstract: None,
            declaration_only: false,
            parameter_count,
            source_jdk_artifact: None,
            python_runtime_artifact: None,
            python_model_manifest_sha256: None,
            python_formal_slots: None,
            external_member_identity: None,
            receiver_passing_record: None,
            type_argument_bindings: None,
            receiver_result_discharges: Vec::new(),
        }
    }

    #[track_caller]
    fn bound_external_member(owner: &str, member: &str, parameter_count: u32) -> Self {
        assert!(
            !owner.is_empty(),
            "an external receiver owner must be named"
        );
        assert!(!member.is_empty(), "an external member must be named");
        Self::bound_receiver(format!("{owner}.{member}"), parameter_count)
    }

    #[track_caller]
    fn static_external_member(owner: &str, member: &str, parameter_count: u32) -> Self {
        assert!(
            !owner.is_empty(),
            "an external receiver owner must be named"
        );
        assert!(!member.is_empty(), "an external member must be named");
        Self::package_function(format!("{owner}.{member}"), parameter_count)
    }

    #[doc(hidden)]
    pub fn go_package_function(
        canonical_callee: impl Into<Box<str>>,
        parameter_count: u32,
    ) -> Self {
        Self::package_function(canonical_callee, parameter_count)
    }

    #[doc(hidden)]
    pub fn go_concrete_receiver(
        canonical_callee: impl Into<Box<str>>,
        parameter_count: u32,
    ) -> Self {
        Self {
            implicit_receiver: false,
            ruby_is_static: None,
            unadmitted_receiver_deref: false,
            fixed_array_invocation: None,
            receiver_adjustments: Box::default(),
            canonical_callee: canonical_callee.into(),
            call_application: CallApplicationKind::BoundReceiver,
            dispatch_extensibility: Some(DispatchExtensibility::Closed),
            declaration_is_abstract: None,
            declaration_only: false,
            parameter_count,
            source_jdk_artifact: None,
            python_runtime_artifact: None,
            python_model_manifest_sha256: None,
            python_formal_slots: None,
            external_member_identity: None,
            receiver_passing_record: None,
            type_argument_bindings: None,
            receiver_result_discharges: Vec::new(),
        }
    }

    #[doc(hidden)]
    pub fn go_interface_receiver(
        canonical_callee: impl Into<Box<str>>,
        parameter_count: u32,
    ) -> Self {
        Self {
            implicit_receiver: false,
            ruby_is_static: None,
            unadmitted_receiver_deref: false,
            fixed_array_invocation: None,
            receiver_adjustments: Box::default(),
            canonical_callee: canonical_callee.into(),
            call_application: CallApplicationKind::BoundReceiver,
            dispatch_extensibility: Some(DispatchExtensibility::Open),
            declaration_is_abstract: None,
            declaration_only: false,
            parameter_count,
            source_jdk_artifact: None,
            python_runtime_artifact: None,
            python_model_manifest_sha256: None,
            python_formal_slots: None,
            external_member_identity: None,
            receiver_passing_record: None,
            type_argument_bindings: None,
            receiver_result_discharges: Vec::new(),
        }
    }

    /// Canonical identity from an exact structured receiver type and selector
    /// when external declaration facts do not prove the method body or its
    /// dispatch closure. This can name a reviewed model lookup, but cannot
    /// discharge the caller's dynamic-dispatch gap.
    #[doc(hidden)]
    pub fn go_receiver_candidate(
        canonical_callee: impl Into<Box<str>>,
        parameter_count: u32,
    ) -> Self {
        Self::bound_receiver(canonical_callee, parameter_count)
    }

    #[doc(hidden)]
    pub fn js_ts_direct_named_import(
        module_specifier: &str,
        imported_name: &str,
        parameter_count: u32,
    ) -> Self {
        assert!(
            !module_specifier.is_empty(),
            "an imported module must be named"
        );
        assert!(
            !imported_name.is_empty(),
            "an imported callable must be named"
        );
        Self {
            implicit_receiver: false,
            ruby_is_static: None,
            unadmitted_receiver_deref: false,
            fixed_array_invocation: None,
            receiver_adjustments: Box::default(),
            canonical_callee: format!("{module_specifier}.{imported_name}").into_boxed_str(),
            call_application: CallApplicationKind::PackageFunction,
            dispatch_extensibility: None,
            declaration_is_abstract: None,
            declaration_only: false,
            parameter_count,
            source_jdk_artifact: None,
            python_runtime_artifact: None,
            python_model_manifest_sha256: None,
            python_formal_slots: None,
            external_member_identity: None,
            receiver_passing_record: None,
            type_argument_bindings: None,
            receiver_result_discharges: Vec::new(),
        }
    }

    /// A receiverless call to one member of the language's global object.
    ///
    /// `fetch(url)` writes no receiver, so nothing at the call site spells the
    /// owner. The owner is the global object's own identity, proven by the
    /// modeled declaration rather than by the callee's spelling, and the call
    /// shape is a package function because no written value participates --
    /// exactly as a direct named import is receiverless.
    #[doc(hidden)]
    pub fn js_ts_global_function(global_object: &str, member: &str, parameter_count: u32) -> Self {
        assert!(!global_object.is_empty(), "a global object must be named");
        assert!(!member.is_empty(), "a global member must be named");
        Self::package_function(format!("{global_object}.{member}"), parameter_count)
    }

    #[doc(hidden)]
    #[track_caller]
    pub fn js_ts_bound_external_member(owner: &str, member: &str, parameter_count: u32) -> Self {
        // JavaScript and TypeScript permit runtime prototype changes. The
        // active callable family proves the selected declaration, not that
        // the language has a closed dispatch universe.
        Self::bound_external_member(owner, member, parameter_count)
    }

    /// A modeled Ruby instance member whose receiver type is external.
    /// The selected declaration does not close Ruby's dynamic dispatch universe.
    /// Caller must first prove the workspace neither declares nor shadows the owner.
    #[doc(hidden)]
    #[track_caller]
    pub fn for_ruby_unshadowed_external(owner: &str, member: &str, parameter_count: u32) -> Self {
        let mut proof = Self::bound_external_member(owner, member, parameter_count);
        proof.ruby_is_static = Some(false);
        proof
    }

    pub fn ruby_is_static(&self) -> Option<bool> {
        self.ruby_is_static
    }

    /// A PHP `$value->member(...)` call whose receiver type and member an
    /// activated pack publishes. A PHP subclass can override the method, so
    /// the proof leaves dispatch extensibility open.
    #[doc(hidden)]
    #[track_caller]
    pub fn php_bound_external_member(owner: &str, member: &str, parameter_count: u32) -> Self {
        Self::bound_external_member(owner, member, parameter_count)
    }

    /// A PHP `Owner::member(...)` call that names its class and whose static
    /// member an activated pack publishes. A named scope selects the method
    /// statically; no written value participates.
    #[doc(hidden)]
    #[track_caller]
    pub fn php_static_external_member(owner: &str, member: &str, parameter_count: u32) -> Self {
        Self::static_external_member(owner, member, parameter_count)
    }

    /// A PHP `new Owner(...)` expression whose constructor an activated pack
    /// declares. The named class selects its constructor; nothing dispatches
    /// it dynamically.
    #[doc(hidden)]
    pub fn php_external_constructor(owner: &str, member: &str, parameter_count: u32) -> Self {
        assert!(
            !owner.is_empty(),
            "an external constructor owner must be named"
        );
        assert!(!member.is_empty(), "an external constructor must be named");
        let mut proof = Self::package_function(format!("{owner}.{member}"), parameter_count);
        proof.dispatch_extensibility = Some(DispatchExtensibility::Closed);
        proof
    }

    #[doc(hidden)]
    /// An instance call whose external declaration proved one applicable
    /// signature for the written value receiver.
    ///
    /// Java instance methods can be overridden, so the selected signature does
    /// not prove that dispatch is closed.
    #[track_caller]
    pub fn java_bound_external_member(owner: &str, member: &str, parameter_count: u32) -> Self {
        Self::bound_external_member(owner, member, parameter_count)
    }

    #[doc(hidden)]
    /// A type-qualifier call whose external declaration proved one static
    /// signature. The receiver shape is the proof that no written value
    /// participates; it does not by itself close every other declaration of
    /// the same name.
    #[track_caller]
    pub fn java_static_external_member(owner: &str, member: &str, parameter_count: u32) -> Self {
        Self::static_external_member(owner, member, parameter_count)
    }

    /// A C# type-qualified call whose modeled declaration proves one static
    /// signature. The receiverless application is kept with the canonical
    /// owner/member identity so an activated summary can select its formals.
    #[doc(hidden)]
    #[track_caller]
    pub fn csharp_static_external_member(owner: &str, member: &str, parameter_count: u32) -> Self {
        Self::static_external_member(owner, member, parameter_count)
    }

    /// A C# call in reduced extension form, `v.M(args...)`, whose modeled
    /// declaration is the static extension method `M(this T v, ...)`.
    /// `parameter_count` counts the written value as the first argument.
    #[doc(hidden)]
    #[track_caller]
    pub fn csharp_extension_external_member(
        owner: &str,
        member: &str,
        parameter_count: u32,
    ) -> Self {
        assert!(
            parameter_count >= 1,
            "an extension method declares its receiver parameter"
        );
        let mut proof = Self::static_external_member(owner, member, parameter_count);
        proof.call_application = CallApplicationKind::ExtensionArgument;
        proof
    }

    /// A C# instance call whose external declaration proves the receiver's
    /// owner and one applicable signature. The target may still dispatch to
    /// an external override, so the proof leaves dispatch extensibility open.
    #[doc(hidden)]
    #[track_caller]
    pub fn csharp_bound_external_member(owner: &str, member: &str, parameter_count: u32) -> Self {
        Self::bound_external_member(owner, member, parameter_count)
    }

    #[doc(hidden)]
    /// An external Java constructor has no written receiver. Its declaration
    /// and arity are proved independently of argument conversion and behavior.
    pub fn java_external_constructor(owner: &str, member: &str, parameter_count: u32) -> Self {
        assert!(
            !owner.is_empty(),
            "an external constructor owner must be named"
        );
        assert!(!member.is_empty(), "an external constructor must be named");
        Self::package_function(format!("{owner}.{member}"), parameter_count)
    }

    /// An external C# object creation has no written receiver. Its exact
    /// constructor declaration and applicable arity are supplied by the
    /// assembly/model surface, just as for an external Java constructor.
    #[doc(hidden)]
    pub fn csharp_external_constructor(owner: &str, member: &str, parameter_count: u32) -> Self {
        assert!(
            !owner.is_empty(),
            "an external constructor owner must be named"
        );
        assert!(!member.is_empty(), "an external constructor must be named");
        let mut proof = Self::package_function(format!("{owner}.{member}"), parameter_count);
        proof.dispatch_extensibility = Some(DispatchExtensibility::Closed);
        proof
    }

    #[doc(hidden)]
    pub fn python_imported_call(
        canonical_callee: impl Into<Box<str>>,
        parameter_count: u32,
    ) -> Self {
        Self::python_package_function(canonical_callee, parameter_count)
    }

    #[doc(hidden)]
    #[track_caller]
    pub fn python_bound_external_member(owner: &str, member: &str, parameter_count: u32) -> Self {
        Self::bound_external_member(owner, member, parameter_count)
    }

    #[doc(hidden)]
    pub fn python_builtin_call(
        canonical_callee: impl Into<Box<str>>,
        parameter_count: u32,
    ) -> Self {
        Self::python_package_function(canonical_callee, parameter_count)
    }

    fn python_package_function(
        canonical_callee: impl Into<Box<str>>,
        parameter_count: u32,
    ) -> Self {
        let canonical_callee = canonical_callee.into();
        assert!(
            !canonical_callee.is_empty(),
            "an external Python package function must be named"
        );
        Self::package_function(canonical_callee, parameter_count)
    }

    /// A Rust method call whose receiver's written type, reached through
    /// built-in reference dereferences or an admitted query-time chain of
    /// exact complete Identity summaries, an activated model declares
    /// with one instance member at the written arity (#3757). A concrete Rust
    /// receiver type dispatches statically, so the selected member is closed.
    ///
    /// `owner` is the dot-joined model key. The member follows the Rust
    /// qualified-call separator, which is where the shared splitter cuts the
    /// text back into the same owner and member.
    #[doc(hidden)]
    pub fn rust_bound_external_member(owner: &str, member: &str, parameter_count: u32) -> Self {
        assert!(
            !owner.is_empty(),
            "an external receiver owner must be named"
        );
        assert!(!member.is_empty(), "an external member must be named");
        Self {
            implicit_receiver: false,
            ruby_is_static: None,
            unadmitted_receiver_deref: false,
            fixed_array_invocation: None,
            receiver_adjustments: Box::default(),
            canonical_callee: format!("{owner}::{member}").into_boxed_str(),
            call_application: CallApplicationKind::BoundReceiver,
            dispatch_extensibility: Some(DispatchExtensibility::Closed),
            declaration_is_abstract: None,
            declaration_only: false,
            parameter_count,
            source_jdk_artifact: None,
            python_runtime_artifact: None,
            python_model_manifest_sha256: None,
            python_formal_slots: None,
            external_member_identity: None,
            receiver_passing_record: None,
            type_argument_bindings: None,
            receiver_result_discharges: Vec::new(),
        }
    }

    /// An exact Rust trait declaration with an open implementation set.
    #[doc(hidden)]
    pub fn rust_trait_declaration(owner: &str, member: &str, parameter_count: u32) -> Self {
        let mut proof = Self::rust_bound_external_member(owner, member, parameter_count);
        proof.dispatch_extensibility = Some(DispatchExtensibility::Open);
        proof
    }

    /// A call written as `crate::module::Owner::member(...)` whose leading
    /// segment the Rust resolver proved names no workspace declaration.
    ///
    /// The Rust path is not a receiver expression: `TcpStream::connect(x)`
    /// writes the owner as a type path, so the selected callable is bound to
    /// no written value and the receiver contract is `PackageFunction`
    /// (`has_receiver: false`), exactly as #2596 pinned for the summary key.
    /// The emitted member is the path's terminal segment and the owner is the
    /// dot-joined prefix.
    #[doc(hidden)]
    pub fn rust_external_call(canonical_callee: impl Into<Box<str>>, parameter_count: u32) -> Self {
        let canonical_callee = canonical_callee.into();
        assert!(
            !canonical_callee.is_empty(),
            "a qualified Rust callable must be named"
        );
        Self::package_function(canonical_callee, parameter_count)
    }

    /// A bare C call whose compile-database-scoped header closure declares one
    /// file-scope function of that name at the written arity.
    ///
    /// C declares `connect` at file scope, where no namespace or class owns it,
    /// so the header that declares it is the only structured owner the callee
    /// has. The owner is that header's module identity (`sys/socket` for
    /// `<sys/socket.h>`), the identity a reviewed summary names through its
    /// target `path` (#2610). The text uses the C/C++ scope separator so the
    /// shared call-site splitter recovers exactly that pair. A C function binds
    /// no written value, so the call shape is a package function.
    #[doc(hidden)]
    pub fn c_header_function(header_module: &str, function: &str, parameter_count: u32) -> Self {
        assert!(
            !header_module.is_empty() && !header_module.contains("::"),
            "a header module identity must round-trip through the C/C++ separator: {header_module:?}"
        );
        assert!(!function.is_empty(), "a header function must be named");
        Self::package_function(format!("{header_module}::{function}"), parameter_count)
    }

    /// A namespace-qualified C++ call whose compile-database-scoped header
    /// closure declares one exact external function at the written arity.
    /// The namespace is part of the structured declaration identity, so it may
    /// contain nested scope components.
    #[doc(hidden)]
    pub fn cpp_header_function(namespace: &str, function: &str, parameter_count: u32) -> Self {
        assert!(!namespace.is_empty(), "a C++ namespace must be named");
        assert!(!function.is_empty(), "a C++ function must be named");
        Self::package_function(format!("{namespace}::{function}"), parameter_count)
    }

    #[doc(hidden)]
    pub fn canonical_callee(&self) -> &str {
        &self.canonical_callee
    }

    #[doc(hidden)]
    pub fn with_source_jdk_artifact(
        mut self,
        artifact: Option<crate::analyzer::semantic_model::SemanticModelActivationEvidence>,
    ) -> Self {
        debug_assert!(
            artifact.as_ref().is_none_or(|evidence| {
                evidence.language == "java"
                    && evidence.ecosystem == "jdk"
                    && !evidence.verified_raw_artifacts.is_empty()
            }),
            "only an exact prepared Java JDK can be selected as a source toolchain"
        );
        self.source_jdk_artifact = artifact;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_dispatch_extensibility(
        mut self,
        dispatch_extensibility: Option<DispatchExtensibility>,
    ) -> Self {
        self.dispatch_extensibility = dispatch_extensibility;
        self
    }

    #[doc(hidden)]
    pub fn source_jdk_artifact(
        &self,
    ) -> Option<&crate::analyzer::semantic_model::SemanticModelActivationEvidence> {
        self.source_jdk_artifact.as_ref()
    }

    #[doc(hidden)]
    pub fn python_model_manifest_sha256(&self) -> Option<&str> {
        self.python_model_manifest_sha256.as_deref()
    }

    #[doc(hidden)]
    pub fn python_runtime_artifact(
        &self,
    ) -> Option<&crate::analyzer::semantic_model::SemanticModelActivationEvidence> {
        self.python_runtime_artifact.as_ref()
    }

    #[doc(hidden)]
    pub fn python_formal_slots(
        &self,
    ) -> Option<&[crate::analyzer::lexical_definitions::FormalParameterSlot]> {
        self.python_formal_slots.as_deref()
    }

    #[doc(hidden)]
    pub const fn call_application(&self) -> CallApplicationKind {
        self.call_application
    }

    #[doc(hidden)]
    pub const fn dispatch_extensibility(&self) -> Option<DispatchExtensibility> {
        self.dispatch_extensibility
    }

    #[doc(hidden)]
    pub const fn parameter_count(&self) -> u32 {
        self.parameter_count
    }

    /// An exact package function selects a static target, not merely a declaration.
    #[doc(hidden)]
    pub fn resolver_proves_static_external_call(&self) -> bool {
        self.call_application() == CallApplicationKind::PackageFunction
            && !self.declaration_only
            && self.dispatch_extensibility() != Some(DispatchExtensibility::Open)
    }

    #[doc(hidden)]
    pub const fn has_receiver(&self) -> bool {
        matches!(self.call_application, CallApplicationKind::BoundReceiver)
    }

    /// Whether the proof names a declaration without selecting the body that
    /// runs: a selection that stopped at an unjoined trait item, or an open
    /// call that has no receiver (#16311).
    #[doc(hidden)]
    pub fn selects_declaration_only(&self) -> bool {
        self.declaration_only
            || (self.dispatch_extensibility() == Some(DispatchExtensibility::Open)
                && !self.has_receiver())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[doc(hidden)]
pub enum CallApplicationKind {
    /// `p.F(args...)`: no receiver participates in the callable contract.
    PackageFunction,
    /// `v.M(args...)`: the selected method is bound to the written value.
    BoundReceiver,
    /// `v.M(args...)` where `M` is a static extension method, such as C#'s
    /// reduced form of `static M(this T v, ...)`. No receiver participates in
    /// the callable contract: the written value is the first declared
    /// argument, and the parameter count includes it.
    ExtensionArgument,
    /// A receiver selection is present, but resolution did not distinguish a
    /// bound value method from a type method expression.
    ReceiverBindingUnknown,
    #[default]
    Unknown,
}

/// Typed native completion and its request's reason identities. This evidence
/// is query-local, never persisted or reused across selected operations.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct NativeResolutionCompletion {
    pub completion: brokk_bifrost_store_api::resolution::ResolutionCompletion,
    pub identities: crate::analyzer::resolution::selected_context::SelectedContextIdentities,
}

/// What one language resolver proved about a call beyond the declarations it
/// selected.
///
/// Every batch route carries this from [`resolve_one_with_evidence`] to the
/// [`CallTargetLookupOutcome`] it builds, unchanged. A resolver that proves
/// nothing leaves the default, which is the same answer the route used to
/// hard-code for every language it did not recognise. Carrying the default
/// rather than selecting the route by language is the point: a hand-kept list
/// of evidence-publishing languages discarded Ruby's boundary proof for as
/// long as Ruby was missing from it (#3459, #3496).
#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct CallEvidence {
    #[doc(hidden)]
    pub source_member_evidence: Option<Box<[SourceMemberCallEvidence]>>,
    pub fixed_array_source: Option<(CodeUnit, crate::analyzer::semantic::call_binding::FixedArrayInvocation)>,
    #[doc(hidden)]
    pub native_resolution: Option<Box<NativeResolutionCompletion>>,
    #[doc(hidden)]
    pub model_member_selection: Option<Box<crate::analyzer::store::resolution_operation::native_units::ProjectedNativeModelMemberSelection>>,
    #[doc(hidden)]
    pub authority: DefinitionResolutionAuthority,
    #[doc(hidden)]
    pub call_application: CallApplicationKind,
    #[doc(hidden)]
    pub dispatch_extensibility: Option<DispatchExtensibility>,
    #[doc(hidden)]
    pub exact_external_call: Option<ExactExternalCallProof>,
    #[doc(hidden)]
    pub external_callee_identity: Option<ResolverOwnedExternalCalleeIdentity>,
    /// The structured selection is known to apply a callable; this does not
    /// certify a unique overload or exhaustive dispatch.
    #[doc(hidden)]
    pub selection_callable: bool,
    /// Exact declaration/application for call binding, separate from dispatch.
    #[doc(hidden)]
    pub binding_external_call: Option<ExactExternalCallProof>,
    /// The outcome proves which member declaration the name selects, but not
    /// what that member holds: a Python class-body value may be a descriptor or
    /// any object. A reader that asks about the value or the callable applies
    /// [`Self::open_unproven_member_value`] first.
    #[doc(hidden)]
    pub member_value_unproven: bool,
}

/// Query-local facts for one projected member association at the caller site.
/// The canonical unit also appears in the definition answer. Multiple rows
/// may project to the same unit and must agree before a call-level fact is used.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct SourceMemberCallEvidence {
    pub definition: CodeUnit,
    pub kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind,
    pub call_application: CallApplicationKind,
    pub method_owner_is_interface: Option<bool>,
    pub receiver_preparation: Option<crate::analyzer::semantic::MemberReceiverPreparation>,
    pub receiver_owner_relation: crate::analyzer::semantic::ReceiverOwnerRelation,
    /// The receiver form the selected member declares and the `Deref` steps
    /// that reach it. Absent for a typed self or an unproven selection.
    pub declared_receiver: Option<crate::analyzer::semantic::DeclaredReceiver>,
    pub field_anchor: Option<crate::analyzer::semantic::SourceAnchor>,
}

impl CallEvidence {
    /// Turn a complete declaration answer into the answer about the member's
    /// value, which stays incomplete while the value is unproven. The selected
    /// declaration and every existing gap stay on the outcome.
    #[doc(hidden)]
    pub fn open_unproven_member_value(&self, outcome: &mut DefinitionLookupOutcome) {
        if !self.member_value_unproven || outcome.status != DefinitionLookupStatus::Resolved {
            return;
        }
        assert!(
            self.exact_external_call.is_none() && self.binding_external_call.is_none(),
            "an exact external call cannot select a member whose value is unproven"
        );
        outcome.status = DefinitionLookupStatus::Incomplete;
        outcome.diagnostics.insert(
            0,
            DefinitionLookupDiagnostic {
                kind: "incomplete_binding".into(),
                message: "the selected member declaration is proven, but its value is not".into(),
                claim: None,
            },
        );
    }

    /// One exact external member a resolver selected for a call. The proof
    /// states the owner, member, receiver application and arity together, and
    /// the identity names the same member for the common dispatch path, so a
    /// consumer never rebuilds either from the callee's spelling.
    #[doc(hidden)]
    pub fn selected_external_call(
        language: Language,
        proof: ExactExternalCallProof,
        owner: &str,
        member: &str,
        authority: DefinitionResolutionAuthority,
    ) -> Self {
        Self {
            source_member_evidence: None,
            fixed_array_source: None,
            native_resolution: None,
            model_member_selection: None,
            call_application: proof.call_application(),
            dispatch_extensibility: proof.dispatch_extensibility(),
            exact_external_call: Some(proof),
            external_callee_identity: Some(ResolverOwnedExternalCalleeIdentity::new(
                language,
                owner.to_owned(),
                member.to_owned(),
            )),
            authority,
            selection_callable: false,
            binding_external_call: None,
            member_value_unproven: false,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn native_java_selected() -> Self {
        Self {
            authority: DefinitionResolutionAuthority::NativeJavaSelected,
            ..Self::default()
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_native_java_external_call(
        mut self,
        proof: ExactExternalCallProof,
        owner: &str,
        member: &str,
        dispatch_closed: bool,
    ) -> Self {
        let proof = proof
            .with_dispatch_extensibility(dispatch_closed.then_some(DispatchExtensibility::Closed));
        self.call_application = proof.call_application();
        self.dispatch_extensibility = proof.dispatch_extensibility();
        self.external_callee_identity = Some(ResolverOwnedExternalCalleeIdentity::new(
            Language::Java,
            owner.to_owned(),
            member.to_owned(),
        ));
        self.exact_external_call = Some(proof);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_native_java_external_member_identity(mut self, owner: &str, member: &str) -> Self {
        self.external_callee_identity = Some(ResolverOwnedExternalCalleeIdentity::new(
            Language::Java,
            owner.to_owned(),
            member.to_owned(),
        ));
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_native_java_source_call(
        mut self,
        call_application: CallApplicationKind,
        dispatch_extensibility: Option<DispatchExtensibility>,
    ) -> Self {
        self.call_application = call_application;
        self.dispatch_extensibility = dispatch_extensibility;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub const fn call_application(&self) -> CallApplicationKind {
        self.call_application
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub const fn dispatch_extensibility(&self) -> Option<DispatchExtensibility> {
        self.dispatch_extensibility
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn exact_external_call(&self) -> Option<&ExactExternalCallProof> {
        self.exact_external_call.as_ref()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn external_callee_identity(&self) -> Option<&ResolverOwnedExternalCalleeIdentity> {
        self.external_callee_identity.as_ref()
    }
}

/// The operation that supplied a call-target lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DefinitionResolutionAuthority {
    /// The language's incumbent resolver supplied the answer.
    #[default]
    Incumbent,
    /// The selected-native operation supplied the Java source candidate.
    NativeJavaSelected,
    /// The selected-native operation supplied the Go source candidate.
    NativeGoSelected,
}

impl DefinitionResolutionAuthority {
    /// Whether a language's selected-native operation, not its incumbent
    /// resolver, supplied the answer.
    pub fn is_native_selected(self) -> bool {
        match self {
            Self::Incumbent => false,
            Self::NativeJavaSelected | Self::NativeGoSelected => true,
        }
    }

    /// Whether the resolver that supplied the answer owns every external
    /// callee proof for the call, proven or not, so shared call relations must
    /// not run the language's `expand_imported_external_callee` hook after it.
    ///
    /// A native-selected resolver may still leave hook routes it does not
    /// cover; Rust's keeps non-field type calls and static-import binders in
    /// the hook (#7630). A new native-selected authority must therefore decide
    /// here explicitly rather than inherit [`Self::is_native_selected`].
    pub fn owns_external_callee_proofs(self) -> bool {
        match self {
            Self::Incumbent => false,
            Self::NativeJavaSelected | Self::NativeGoSelected => true,
        }
    }
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct DefinitionResolution {
    #[doc(hidden)]
    pub outcome: DefinitionLookupOutcome,
    #[doc(hidden)]
    pub evidence: CallEvidence,
    /// Exact call-binding obligations discharged by this selected answer.
    /// Derived under the same frozen operation inputs and read ledger as `outcome`;
    /// the query-local native point memo replays them together.
    #[doc(hidden)]
    pub call_binding_discharge_digests: Vec<[u8; 32]>,
}

impl From<DefinitionLookupOutcome> for DefinitionResolution {
    fn from(outcome: DefinitionLookupOutcome) -> Self {
        Self {
            outcome,
            evidence: CallEvidence::default(),
            call_binding_discharge_digests: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefinitionLookupStatus {
    Resolved,
    Unavailable,
    /// Resolution produced a source-backed partial answer, but the resolver
    /// could not establish an exhaustive result. This is not a proven absence
    /// and must never be projected as a precise singleton.
    ///
    /// The status is the worst thing that happened to the binding, so a
    /// definition the route did find still arrives under it: an open gap may
    /// hide a declaration that shadows the one that was found, which is why
    /// `Resolved` would overclaim. A consumer therefore reads `definitions`
    /// here too and carries the doubt through the channel it already has --
    /// `complete` on `DefinitionLookupResult`, the diagnostics array, a hover
    /// note -- instead of answering nothing. See `carries_definitions`.
    Incomplete,
    /// Resolution was stopped by an operational cancellation request.
    Cancelled,
    /// The selected producer certified that this range is not a reference.
    NotAReference,
    NoDefinition,
    UnresolvableImportBoundary,
    Ambiguous,
    UnsupportedLanguage,
    InvalidLocation,
    NotFound,
    /// Bounded resolution exhausted the named receiver-analysis budget before
    /// it could finish. The answer is incomplete, not a proven absence.
    ExceededBudget(ReceiverBudgetLimit),
}

impl DefinitionLookupStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Unavailable => "unavailable",
            Self::Incomplete => "incomplete",
            Self::Cancelled => "cancelled",
            Self::NotAReference => "not_a_reference",
            Self::NoDefinition => "no_definition",
            Self::UnresolvableImportBoundary => "unresolvable_import_boundary",
            Self::Ambiguous => "ambiguous",
            Self::UnsupportedLanguage => "unsupported_language",
            Self::InvalidLocation => "invalid_location",
            Self::NotFound => "not_found",
            Self::ExceededBudget(_) => "exceeded_budget",
        }
    }

    /// Whether an outcome with this status leaves a definition set a consumer
    /// may answer with.
    ///
    /// `Incomplete` is included deliberately; its own documentation says why.
    /// `Ambiguous` is not: an ambiguous answer has more than one winner, and
    /// a surface that wants a single target rejects it on its own terms.
    pub const fn carries_definitions(self) -> bool {
        matches!(self, Self::Resolved | Self::Incomplete)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DefinitionLookupDiagnostic {
    pub kind: String,
    pub message: String,
    /// The indexing claim this diagnostic makes, in structured form: which
    /// unit the resolver asserts is outside the workspace, and in which role.
    /// `None` for diagnostics that make no indexing claim. Lets contract
    /// consumers (the MCP property fuzzer's I4) test the claim without
    /// parsing `message`.
    pub claim: Option<UnindexedClaim>,
}

/// The indexing claim a failure diagnostic makes, in structured form.
/// `subject` is the resolver's fully-qualified intent where one exists (the
/// Java static-import site passes `butterknife.lint`, not the backticked
/// `lint` the message shows); `role` names the kind of unit the subject was
/// resolved as, which is the search bucket a contradicting in-workspace hit
/// must come from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnindexedClaim {
    pub kind: UnindexedClaimKind,
    /// The units the claim is about, exactly as the resolver means them (a
    /// fully-qualified import path where one exists, e.g. `butterknife.lint`,
    /// not the backticked terminal the message shows). Several entries when
    /// one message claims a list (Go dot-imported packages).
    pub subjects: Vec<String>,
    pub role: ClaimSubjectRole,
}

/// What a failure claim asserts about indexing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnindexedClaimKind {
    /// The subject itself is asserted to be outside the indexed workspace
    /// (an import/include/using/crate boundary).
    ExternalBoundary,
    /// The name resolved to an external declaration (a builtin, an external
    /// package's member); the workspace is not claimed to lack a declaration
    /// of the name, so only an identity-exact in-workspace hit contradicts.
    ResolvedExternal,
    /// The resolver admits ignorance: the name may be declared by an owner
    /// the workspace does not index (a supertype/base type). Any in-workspace
    /// declaration of the name contradicts the claim.
    UnindexedOwner,
}

/// The kind of unit a claim's subject was resolved as, named after the search
/// bucket a contradicting in-workspace hit must come from. `Any` keeps the
/// caller's prior behavior (a site whose subject could be more than one kind
/// passes this, so an unsure site changes nothing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClaimSubjectRole {
    Module,
    Type,
    Member,
    Any,
}

impl UnindexedClaim {
    /// The subject itself is asserted to be outside the indexed workspace.
    pub fn external_boundary(subject: impl Into<String>, role: ClaimSubjectRole) -> Self {
        Self::external_boundary_many(vec![subject.into()], role)
    }

    /// The multi-subject form (one message claiming a list of externals).
    pub fn external_boundary_many<S: AsRef<str>>(
        subjects: impl IntoIterator<Item = S>,
        role: ClaimSubjectRole,
    ) -> Self {
        Self {
            kind: UnindexedClaimKind::ExternalBoundary,
            subjects: subjects
                .into_iter()
                .map(|subject| subject.as_ref().to_string())
                .collect(),
            role,
        }
    }

    /// The name resolved to an external declaration (a builtin, an external
    /// package's member); the workspace is not claimed to lack the name.
    pub fn resolved_external(subject: impl Into<String>, role: ClaimSubjectRole) -> Self {
        Self {
            kind: UnindexedClaimKind::ResolvedExternal,
            subjects: vec![subject.into()],
            role,
        }
    }

    /// The resolver admits ignorance: the name may be declared by an owner
    /// the workspace does not index (a supertype/base type).
    pub fn unindexed_owner(subject: impl Into<String>, role: ClaimSubjectRole) -> Self {
        Self {
            kind: UnindexedClaimKind::UnindexedOwner,
            subjects: vec![subject.into()],
            role,
        }
    }
}

/// Historical forward evidence that stopped at an indexed selector prefix.
/// New resolvers must not emit this for an exact focused token, but the
/// differential checker still recognizes recorded outcomes carrying it.
pub const PARTIAL_SELECTOR_CHAIN_DIAGNOSTIC_KIND: &str = "partial_selector_chain";

/// The name binds to a local binder -- a `case` pattern binding, a block-local
/// `val`/`def`, a parameter -- which no analyzer publishes as a CodeUnit.
pub const LOCAL_VARIABLE_REFERENCE_DIAGNOSTIC_KIND: &str = "local_variable_reference";

/// The name resolves to a language-provided predeclared symbol, such as Go's
/// `error`, `len`, or `append`, rather than a declaration in the workspace.
pub const PREDECLARED_SYMBOL_REFERENCE_DIAGNOSTIC_KIND: &str = "predeclared_symbol_reference";

/// The site is a declaration or import occurrence, not a reference, so there is
/// no definition for it to reach.
pub const DECLARATION_OR_IMPORT_SITE_DIAGNOSTIC_KIND: &str = "declaration_or_import_site";

/// A complete Go package and dot-import scope contains no declaration for an
/// unqualified call name.
pub const GO_UNQUALIFIED_CALL_NO_TARGET_DIAGNOSTIC_KIND: &str = "go_unqualified_call_no_target";

/// Positive Go declaration facts prove that the selected package name is not
/// one public function applicable to this ordinary argument list.
pub const GO_MODELED_PACKAGE_CALL_NOT_APPLICABLE_DIAGNOSTIC_KIND: &str =
    "go_modeled_package_call_not_applicable";

/// A Go declaration model mentions the selected package name, but conflicts
/// or missing call-shape facts prevent a positive or negative callable proof.
pub const GO_MODELED_PACKAGE_CALL_UNPROVEN_DIAGNOSTIC_KIND: &str =
    "go_modeled_package_call_unproven";

/// A `macro_rules!` matcher was found but no arm consumed the invocation.
pub const MACRO_MATCHER_FAILED_DIAGNOSTIC_KIND: &str = "macro_matcher_failed";

/// Two matcher arms or two indexed macros bound the focused token differently.
pub const MACRO_MATCHER_DISAGREEMENT_DIAGNOSTIC_KIND: &str = "macro_matcher_disagreement";

/// The selected matcher fragment carries no namespace (`tt`, `meta`, `vis`,
/// `lifetime`, `literal`, or an `ident` whose transcriber role is mixed).
pub const MACRO_FRAGMENT_NO_NAMESPACE_DIAGNOSTIC_KIND: &str = "macro_fragment_no_namespace";

/// Successful matcher binding evidence for census grading.
pub const MACRO_MATCHER_BINDING_DIAGNOSTIC_KIND: &str = "macro_matcher_binding";

/// The matcher bound the focused token to a declaration-position fragment, so
/// the token denotes itself and there is nothing else to reach.
///
/// This is the half of `macro_matcher_binding` that is an answer. The other
/// half is [`MACRO_FRAGMENT_NO_NAMESPACE_DIAGNOSTIC_KIND`], which is the
/// matcher saying it does not know, and the two must not share a kind: a
/// consumer that reads one kind cannot tell a decided declaration from an
/// undecided token tree.
pub const MACRO_MATCHER_DECLARATION_DIAGNOSTIC_KIND: &str = "macro_matcher_declaration";

/// Whether a diagnostic kind carries an ADJUDICATED answer: the resolver
/// identified what the site is and answered it, rather than failing to reach a
/// target it was looking for.
///
/// That distinction is what separates an answer from joint blindness, and any
/// consumer that grades forward misses must honour it. The status alone cannot:
/// [`DefinitionLookupStatus::NoDefinition`] carries both "the target exists and
/// I could not reach it" and "there is no target to reach, and here is why".
/// [`DefinitionLookupStatus::UnresolvableImportBoundary`] says it in the status;
/// the kinds here say it in the diagnostic, because the resolver PROVED the name
/// binds to something the declaration index deliberately does not publish
/// (#1858).
/// The focused Rust wildcard, inferred type, or unnamed alias has no
/// declaration to reach.
pub const RUST_NON_REFERENCE_SYNTAX_DIAGNOSTIC_KIND: &str = "rust_non_reference_syntax";

/// The focused token is an explicit `crate` path anchor, which is syntax and
/// not a reference to any declaration.
pub const RUST_CRATE_ANCHOR_DIAGNOSTIC_KIND: &str = "crate_anchor";

/// The selected Rust `cfg` predicate over the focused declaration is refuted,
/// so the declaration is not in this build at all.
pub const RUST_INACTIVE_CFG_DIAGNOSTIC_KIND: &str = "inactive_cfg";

/// The selected Rust binding was complete and named no source-backed
/// definition.
pub const RUST_NO_INDEXED_DEFINITION_DIAGNOSTIC_KIND: &str = "no_indexed_definition";

/// The selected Rust binding's only incompleteness is an open boundary at a
/// declared dependency nothing indexed, which is itself the boundary claim.
pub const RUST_UNINDEXED_IMPORT_BOUNDARY_DIAGNOSTIC_KIND: &str = "unindexed_import_boundary";

/// The selected Rust route reached a source-declared macro or attribute
/// surface whose generated items this analyzer does not expand.
pub const RUST_UNSUPPORTED_GENERATED_SURFACE_BOUNDARY_DIAGNOSTIC_KIND: &str =
    "unsupported_generated_surface_boundary";

/// The selected Rust type answer was typed-complete, examined at least one
/// projected answer, and named no type.
///
/// This is the type route's analogue of
/// [`RUST_NO_INDEXED_DEFINITION_DIAGNOSTIC_KIND`]. The entitlement is the same
/// shape -- `typed_complete` and `projected_answers > 0` -- and the kind is
/// what makes it visible from outside `adapt_type_answer`, so the
/// decided-negative guard can cover `TypeLookupStatus::NoType`.
pub const RUST_NO_TYPED_PROJECTION_DIAGNOSTIC_KIND: &str = "no_typed_projection";

/// A Rust path head that names a crate this workspace compiles, by its extern
/// name or through an alias of its root. A crate root has no declaration, so
/// the answer is `no_definition`, and the diagnostic names the crate.
pub const RUST_WORKSPACE_CRATE_NAMESPACE_DIAGNOSTIC_KIND: &str = "workspace_crate_namespace";

/// A decided negative reached a consumer without proving the world it claims,
/// and was answered as the honest incompleteness instead.
pub const UNPROVED_CLOSED_WORLD_DIAGNOSTIC_KIND: &str = "unproved_closed_world";

/// Why a Rust answer is entitled to publish a decided negative.
///
/// A decided negative -- [`DefinitionLookupStatus::NoDefinition`] or
/// [`DefinitionLookupStatus::UnresolvableImportBoundary`] -- is a claim about a
/// whole world: "I looked everywhere this name could have been declared, and it
/// is not there." For a tree-sitter language that world is the workspace
/// declaration index, which is complete by construction, and the load-bearing
/// second question is answered structurally by [`gated_boundary`]. For Rust the
/// world is the query's SELECTION, which can be partial, so the claim needs
/// either `ResolutionCompletion::Complete` on the answer or a reason the
/// selection was never the question.
///
/// Five of the 2026-09-16 census triage's wrong-answer groups are one shape: a
/// Rust route answered a decided negative on a path that had proved neither.
/// `DefinitionLookupStatus::Incomplete` carrying the reason was available at
/// every one of them, and a consumer already knows how to read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustClosedWorld {
    /// The focused range does not denote a reference at all, and the retained
    /// AST says so. No selection was consulted, so none can be demanded.
    NotAReference,
    /// The resolver identified what the focused name binds to and answered it,
    /// rather than failing to reach a target it was looking for.
    Adjudicated,
    /// Persisted Cargo topology proves this source module is excluded by the
    /// selected cfg/feature world.
    InactiveSelection,
    /// The resolution engine finished this reference's whole selection.
    SelectionComplete,
    /// The selection finished at a declared dependency nothing indexed. That
    /// completion is itself the boundary claim, and nothing weaker is.
    ProvedExternalBoundary,
    /// An active model declared the exact external callable.
    ModelBackedExternal,
    /// The resolver proved an exact external callable.
    ExactExternalCallable,
    /// The selected source names a structured macro or attribute boundary the
    /// analyzer does not expand; this is an explicit unsupported surface.
    UnsupportedSurface,
}

impl RustClosedWorld {
    pub fn admits(self, status: DefinitionLookupStatus) -> bool {
        match self {
            Self::ProvedExternalBoundary
            | Self::ModelBackedExternal
            | Self::ExactExternalCallable => {
                status == DefinitionLookupStatus::UnresolvableImportBoundary
            }
            Self::NotAReference | Self::Adjudicated | Self::SelectionComplete => {
                status == DefinitionLookupStatus::NoDefinition
            }
            Self::InactiveSelection | Self::UnsupportedSurface => matches!(
                status,
                DefinitionLookupStatus::NoDefinition
                    | DefinitionLookupStatus::UnresolvableImportBoundary
            ),
        }
    }
}

/// The closed world a Rust point-route diagnostic kind proves, if it proves
/// one.
///
/// This registry is the rule, not a lookup table of convenience.
/// [`hold_rust_answer_to_its_proof`] answers any decided negative whose
/// diagnostics name no entry here as the honest incompleteness instead, so a
/// new Rust emission site fails CLOSED: it publishes doubt, never a claim it
/// has not earned. A site that IS entitled to the claim records the entitlement
/// here, once, where a reader can check it against the code that emits the
/// kind.
///
/// Every entry is earned. `macro_matcher_binding` used to cover two different
/// findings under one kind and one message, and its entry was the one the
/// decided-negative audit marked UNEARNED. `rust::native_points` now splits
/// them: a token the matcher bound to a declaration position is
/// [`MACRO_MATCHER_DECLARATION_DIAGNOSTIC_KIND`], which is adjudicated and is
/// registered below, and a token whose fragment carries no namespace at all
/// (`tt`, `meta`, `vis`, `lifetime`, `literal`, or an `ident` whose transcriber
/// role is mixed, unused or undetermined --
/// `brokk_bifrost_rust::macro_matcher`) is
/// [`MACRO_FRAGMENT_NO_NAMESPACE_DIAGNOSTIC_KIND`], which is the matcher saying
/// it could not decide and answers `Incomplete` on its own. That kind is
/// deliberately absent from this registry and from
/// [`is_adjudicated_answer_diagnostic_kind`].
pub fn rust_closed_world_for_diagnostic_kind(kind: &str) -> Option<RustClosedWorld> {
    match kind {
        "rust_model_backed_external_callable" => Some(RustClosedWorld::ModelBackedExternal),
        "rust_exact_external_callable" => Some(RustClosedWorld::ExactExternalCallable),
        RUST_NON_REFERENCE_SYNTAX_DIAGNOSTIC_KIND | RUST_CRATE_ANCHOR_DIAGNOSTIC_KIND => {
            Some(RustClosedWorld::NotAReference)
        }
        RUST_INACTIVE_CFG_DIAGNOSTIC_KIND => Some(RustClosedWorld::InactiveSelection),
        "InactiveCfgPlacement" => Some(RustClosedWorld::InactiveSelection),
        MACRO_MATCHER_FAILED_DIAGNOSTIC_KIND
        | MACRO_MATCHER_DECLARATION_DIAGNOSTIC_KIND
        // Rust emits this kind from one site only: a focused `lifetime` node
        // in the retained AST (`rust::native_points`). The token binds to the
        // lifetime binder the route named, which is what `Adjudicated` means,
        // and the binder is never a CodeUnit in any language.
        | LOCAL_VARIABLE_REFERENCE_DIAGNOSTIC_KIND
        // `rust::native_points` projects it for a path head the selected
        // resolver classified as a workspace crate's root: the resolver named
        // what the head binds, and a crate root is never a CodeUnit.
        | RUST_WORKSPACE_CRATE_NAMESPACE_DIAGNOSTIC_KIND => Some(RustClosedWorld::Adjudicated),
        RUST_NO_INDEXED_DEFINITION_DIAGNOSTIC_KIND | RUST_NO_TYPED_PROJECTION_DIAGNOSTIC_KIND => {
            Some(RustClosedWorld::SelectionComplete)
        }
        RUST_UNINDEXED_IMPORT_BOUNDARY_DIAGNOSTIC_KIND => {
            Some(RustClosedWorld::ProvedExternalBoundary)
        }
        RUST_UNSUPPORTED_GENERATED_SURFACE_BOUNDARY_DIAGNOSTIC_KIND => {
            Some(RustClosedWorld::UnsupportedSurface)
        }
        _ => None,
    }
}

/// Hold one Rust point answer to the decided-negative rule on its way out of
/// the language dispatch.
///
/// Every Rust definition, declaration, and navigation answer passes through
/// this function exactly once, so the rule cannot be bypassed by adding an
/// emission site: an unproved decided negative becomes
/// [`DefinitionLookupStatus::Incomplete`] with the claim it tried to make and
/// the diagnostics it carried, which is what the route should have answered.
///
/// The downgrade is deliberately not an assertion. A missing entitlement is a
/// gap a lane can introduce, not a state that cannot occur, and the answer a
/// consumer needs in that case is doubt, not a panic.
#[doc(hidden)]
pub fn hold_rust_answer_to_its_proof(
    mut outcome: DefinitionLookupOutcome,
) -> DefinitionLookupOutcome {
    let claimed = match outcome.status {
        DefinitionLookupStatus::NoDefinition
        | DefinitionLookupStatus::UnresolvableImportBoundary => outcome.status,
        _ => return outcome,
    };
    if outcome.diagnostics.iter().any(|diagnostic| {
        rust_closed_world_for_diagnostic_kind(&diagnostic.kind)
            .is_some_and(|proof| proof.admits(claimed))
    }) {
        return outcome;
    }
    let carried = format!("{:?}", outcome.diagnostics);
    outcome.status = DefinitionLookupStatus::Incomplete;
    outcome.selection_reason = Some(UNPROVED_CLOSED_WORLD_DIAGNOSTIC_KIND);
    outcome.add_incomplete_reason(DefinitionLookupReason::UnprovedClosedWorld);
    outcome.diagnostics.push(DefinitionLookupDiagnostic {
        claim: None,
        kind: UNPROVED_CLOSED_WORLD_DIAGNOSTIC_KIND.to_string(),
        message: format!(
            "the selected Rust route answered `{}` without proving the selection that claim is about; carried diagnostics: {carried}",
            claimed.as_str()
        ),
    });
    outcome
}

pub fn is_adjudicated_answer_diagnostic_kind(kind: &str) -> bool {
    matches!(
        kind,
        LOCAL_VARIABLE_REFERENCE_DIAGNOSTIC_KIND
            | PREDECLARED_SYMBOL_REFERENCE_DIAGNOSTIC_KIND
            | DECLARATION_OR_IMPORT_SITE_DIAGNOSTIC_KIND
            | GO_MODELED_PACKAGE_CALL_NOT_APPLICABLE_DIAGNOSTIC_KIND
            | MACRO_MATCHER_FAILED_DIAGNOSTIC_KIND
            | MACRO_MATCHER_DISAGREEMENT_DIAGNOSTIC_KIND
    )
}

fn with_definition_batch_context<T>(
    analyzer: &dyn IAnalyzer,
    resolve: impl for<'a> FnOnce(&'a dyn IAnalyzer, &mut DefinitionBatchContext<'a, '_>) -> T,
) -> T {
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut context = DefinitionBatchContext::new(analyzer, scope.token());
    let result = resolve(analyzer, &mut context);
    // Private per-request captures retain named probes only. Source errors
    // observed by this empty-context batch must still make its enclosing
    // read receipt unbounded; cached errors do not prove path absence.
    let source_errors = context
        .sources
        .values()
        .filter(|source| source.is_err())
        .count();
    analyzer.record_unattributed_reads(source_errors);
    result
}

#[doc(hidden)]
pub fn resolve_definition_batch(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    requests: Vec<DefinitionLookupRequest>,
) -> Vec<DefinitionLookupOutcome> {
    let _scope = profiling::scope("get_definition::resolve_definition_batch");
    if profiling::enabled() {
        profiling::note(format!("request_count={}", requests.len()));
    }
    with_definition_batch_context(analyzer, |analyzer, context| {
        resolve_definition_requests(analyzer, token, context, requests, None, None)
    })
}

#[doc(hidden)]
pub fn resolve_navigation_batch(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    requests: Vec<DefinitionLookupRequest>,
    operation: NavigationOperation,
    cancellation: Option<&CancellationToken>,
) -> Vec<(NavigationLookupOutcome, Option<QueryReadIncomplete>)> {
    let _scope = profiling::scope("get_definition::resolve_navigation_batch");
    if profiling::enabled() {
        profiling::note(format!(
            "request_count={}, operation={operation:?}",
            requests.len()
        ));
    }
    with_definition_batch_context(analyzer, |analyzer, context| {
        resolve_navigation_requests(analyzer, token, context, requests, operation, cancellation)
    })
}

fn resolve_navigation_requests<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    requests: Vec<DefinitionLookupRequest>,
    operation: NavigationOperation,
    cancellation: Option<&CancellationToken>,
) -> Vec<(NavigationLookupOutcome, Option<QueryReadIncomplete>)> {
    let languages: Vec<_> = requests
        .iter()
        .map(|request| language_for_file(&request.file))
        .collect();
    // The reference file each outcome answers for. C++ navigation needs it to
    // build the visibility index its identity comparisons read, and the
    // requests are consumed by the resolution below.
    let reference_files: Vec<_> = requests
        .iter()
        .map(|request| request.file.clone())
        .collect();
    let resolutions = resolve_definition_resolutions(
        analyzer,
        token,
        context,
        requests,
        cancellation,
        Some(operation),
        None,
        &mut Vec::new(),
    );
    languages
        .into_iter()
        .zip(reference_files)
        .zip(resolutions)
        .map(
            |((language, reference_file), (resolution, resolution_read_gap))| {
                // Converting a resolution into a navigation outcome reads
                // file-derived facts of its own. Keep those reads with this
                // lookup rather than with the batch that resolved its
                // siblings.
                let outcome_scope =
                    AnalyzerQueryScope::with_optional_cancellation(analyzer, cancellation);
                let outcome = navigation_lookup_outcome(
                    analyzer,
                    token,
                    context,
                    &reference_file,
                    resolution,
                    language,
                    operation,
                );
                (
                    outcome,
                    QueryReadIncomplete::merge_optional(
                        resolution_read_gap,
                        outcome_scope.read_completion().err(),
                    ),
                )
            },
        )
        .collect()
}

/// Convert a selected bounded point without treating an in-budget open answer as resolved.
#[doc(hidden)]
pub fn definition_resolution_from_bounded(
    result: BoundedResolution<(DefinitionLookupOutcome, CallEvidence)>,
    language: Language,
    authority: DefinitionResolutionAuthority,
) -> DefinitionResolution {
    let stopped = !matches!(&result, BoundedResolution::Complete { .. });
    let mut resolution: DefinitionResolution = match result {
        BoundedResolution::Complete {
            value: (outcome, evidence),
            ..
        } => DefinitionResolution {
            outcome,
            evidence,
            call_binding_discharge_digests: Vec::new(),
        },
        BoundedResolution::Exceeded { limit, .. } => exceeded_budget(
            limit,
            format!(
                "{language:?} definition resolution exceeded its {} budget",
                limit.as_str()
            ),
        )
        .into(),
        BoundedResolution::Unavailable { reason, .. } => diagnostic_outcome(
            DefinitionLookupStatus::Unavailable,
            if reason == "native_store_error" {
                "native_store_error"
            } else {
                "resolution_input_unavailable"
            },
            format!("{language:?} definition resolution input unavailable: {reason}"),
        )
        .into(),
        BoundedResolution::Cancelled { .. } => {
            cancelled(format!("{language:?} definition resolution was cancelled")).into()
        }
    };
    if stopped {
        resolution.evidence.authority = authority;
    }
    resolution
}

/// Constructor proof borrowed for the duration of one dispatch continuation.
#[doc(hidden)]
pub type ExternalClassCallResolver<'a> = dyn FnMut(
        &crate::analyzer::WorkspaceAnalyzer,
        &crate::analyzer::semantic::ProcedureHandle,
        &crate::analyzer::semantic::SemanticCallSite,
    ) -> Option<crate::analyzer::semantic::ClassIdentity>
    + 'a;

#[doc(hidden)]
pub type DependentDispatchContinuation<'a> =
    dyn FnMut(Option<OperationReadFrame<'_>>, &mut ExternalClassCallResolver<'_>) + 'a;

pub(crate) fn independent_external_class_call_identity(
    workspace: &crate::analyzer::WorkspaceAnalyzer,
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    call: &crate::analyzer::semantic::SemanticCallSite,
) -> Option<crate::analyzer::semantic::ClassIdentity> {
    language_support_for_hook(
        procedure.artifact().key().language().language(),
        "external_class_call_identity",
    )?
    .external_class_call_identity(workspace, procedure, call)
}

#[doc(hidden)]
/// Optional per-batch resolver supplied by the language. Its operation and
/// factory remain owned by that language for the duration of this query.
pub trait DefinitionBatchResolver<'a> {
    #[cfg(any(test, feature = "test-support"))]
    fn retains_selected_operation(&self) -> bool {
        false
    }

    fn prepare_conversion_proofs(
        &mut self,
        _cancellation: &CancellationToken,
    ) -> crate::analyzer::store::Result<()> {
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn standard_macro_identity(
        &mut self,
        _file: &ProjectFile,
        _syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
        _token: QueryToken<'_>,
        _cancellation: &CancellationToken,
        _budget: &mut crate::analyzer::semantic::SemanticBudget,
    ) -> Result<
        Option<brokk_bifrost_rust::macro_matcher::StandardMacroIdentity>,
        crate::analyzer::semantic::SemanticBudgetExceeded,
    > {
        Ok(None)
    }

    /// End a provider-owned borrow without dropping its selected reader.
    /// Short-lived callers never request dormancy.
    fn make_file_operation_dormant(&mut self) {}

    fn expand_imported_external_callee(
        &mut self,
        analyzer: &'a dyn IAnalyzer,
        file: &ProjectFile,
        callee_text: &str,
        site: Option<&crate::analyzer::languages::ExternalCalleeSite<'_>>,
    ) -> Result<
        Option<crate::analyzer::languages::ImportedExternalCallee>,
        crate::analyzer::read_ledger::DerivationExecutionCause,
    > {
        language_support_for_hook(file.language(), "expand_imported_external_callee")
            .map_or(Ok(None), |support| {
                support.expand_imported_external_callee(analyzer, file, callee_text, site)
            })
    }
    /// Extend this batch's existing operation to its enclosing dispatch file window.
    fn retain_file_operation(&mut self) {}

    /// Release reader-backed operation state before a caller needs store writes.
    fn release_file_operation(&mut self) {}

    /// Conservative boundary before generic analysis may check out store reads.
    fn release_before_store_read(&mut self) {
        self.release_file_operation();
    }

    /// Frame dependent reads with the selected operation this resolver retains.
    fn enter_dependent_read_frame(
        &self,
    ) -> brokk_bifrost_store_api::error::Result<Option<OperationReadFrame<'_>>> {
        Ok(None)
    }

    /// Run the continuation while its frame and constructor request are borrowed.
    /// Languages whose constructor probes share this operation supply that
    /// borrowing probe here. Other languages retain their existing frame and
    /// independent language entry without mutably borrowing the framed owner.
    fn with_dependent_dispatch(
        &mut self,
        continuation: &mut DependentDispatchContinuation<'_>,
    ) -> brokk_bifrost_store_api::error::Result<()> {
        let frame = self.enter_dependent_read_frame()?;
        continuation(frame, &mut independent_external_class_call_identity);
        Ok(())
    }

    /// Prepare answers for a whole batch before its requests are resolved.
    /// A language that does so keeps each answer in a slot owned by the
    /// request's index in `requests`; the default prepares nothing.
    fn precompute(
        &mut self,
        _analyzer: &dyn IAnalyzer,
        _context: &mut DefinitionBatchContext<'_, '_>,
        _requests: &[DefinitionLookupRequest],
        _cancellation: Option<&CancellationToken>,
    ) {
    }

    /// `request_index` is the request's position in the batch handed to
    /// [`Self::precompute`], or `None` for a request that is not part of one.
    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_dispatch(
        &mut self,
        analyzer: &'a dyn IAnalyzer,
        token: QueryToken<'_>,
        context: &mut DefinitionBatchContext<'a, '_>,
        request: &DefinitionLookupRequest,
        source: &Arc<str>,
        tree: &Option<Tree>,
        site: &ResolvedReferenceSite,
        operation: Option<NavigationOperation>,
        cancellation: Option<&CancellationToken>,
        go_session: Option<&ResolutionSession>,
        request_index: Option<usize>,
    ) -> std::ops::ControlFlow<DefinitionResolution, DefinitionResolution>;
}

/// Resolve one batch of requests for callers that need only the declarations.
///
/// The batch driver keeps each resolver's [`CallEvidence`]; a caller that
/// answers a definition question has no use for it and drops it here. A
/// caller that answers a *call* question keeps it, so that no route has to
/// know which languages publish evidence.
#[doc(hidden)]
pub(crate) fn resolve_definition_requests<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    requests: Vec<DefinitionLookupRequest>,
    cancellation: Option<&CancellationToken>,
    operation: Option<NavigationOperation>,
) -> Vec<DefinitionLookupOutcome> {
    resolve_definition_resolutions(
        analyzer,
        token,
        context,
        requests,
        cancellation,
        operation,
        None,
        &mut Vec::new(),
    )
    .into_iter()
    .map(|(resolution, _)| resolution.outcome)
    .collect()
}

/// Record what every request in one batch probes, before any of them runs.
///
/// The entry is the only place a batch can name its inputs unconditionally.
/// A resolver that reaches a declaration names its own reads on the way, but
/// one that reaches nothing -- an import specifier that named no file, a
/// receiver with no proven type, a name in no visible scope -- returns before
/// any funnel runs, and a memoized answer skips the funnel a second time. So
/// every request names its speculative keys here before it resolves.
#[doc(hidden)]
pub fn record_definition_batch_probe_reads(
    analyzer: &dyn IAnalyzer,
    context: &mut DefinitionBatchContext<'_, '_>,
    requests: &[DefinitionLookupRequest],
) {
    if !crate::analyzer::read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
        return;
    }
    let _scope = profiling::scope("get_definition::record_batch_probe_reads");
    for request in requests {
        let language = language_for_file(&request.file);
        if language == Language::None {
            continue;
        }
        let source = match context.source(&request.file) {
            Ok(source) => source,
            // Missing or generation-mismatched selected bytes do not prove
            // that the path is absent, so preserve this read as unattributed.
            Err(_) => {
                analyzer.record_unattributed_read();
                continue;
            }
        };
        let tree = context.tree(&request.file, language, &source);
        // An unresolvable location is an answer about this file's own bytes,
        // which the reader that produced the request already named.
        if let Ok(site) = focused_reference_site(context, request, language, &source, tree.as_ref())
        {
            record_definition_probe_reads(analyzer, language, &site, &source);
        }
    }
}

/// Replay selected target files that decided a missing projection. A guarded
/// universe-only stop has no target file: its constructor records its source,
/// root and topology reads directly. Rust has no configured parse variants,
/// matching prepared_indexed_syntax.
pub fn record_unprojected_definition_read(
    analyzer: &dyn IAnalyzer,
    reason: &DefinitionLookupReason,
) {
    if let DefinitionLookupReason::UnprojectedDefinition { target_files } = reason {
        for (path, oid) in target_files {
            analyzer.record_read(ReadKey::file(
                Language::Rust,
                path.clone(),
                *oid,
                brokk_bifrost_core::gitblob::ParseVariant::Empty,
            ));
        }
    }
}

/// Publish the precise inputs of one successful definition request.
///
/// Shared declaration readers already publish their exact answers while hiding
/// hydration. All remaining resolver reads stay dependencies: they can supply
/// imports, re-exports, incomplete metadata, or other context that the selected
/// declarations do not encode. A request that resolves nothing also retains
/// every speculative probe to detect a declaration added later.
fn publish_definition_reads(
    analyzer: &dyn IAnalyzer,
    outcome: &DefinitionLookupOutcome,
    mut reads: Vec<ReadKey>,
) {
    if let Some(evidence) = &outcome.incomplete_evidence {
        for reason in &evidence.reasons {
            record_unprojected_definition_read(analyzer, reason);
        }
    }
    if outcome.definitions.is_empty() {
        for read in reads {
            analyzer.record_read(read);
        }
        return;
    }

    let (_, declaration_reads) =
        crate::analyzer::i_analyzer::capture_nested_reads(analyzer, || {
            let indexes = analyzer.workspace_fact_indexes();
            for declaration in &outcome.definitions {
                if let Some(index) = indexes
                    .iter()
                    .find(|index| index.fact_index_language() == declaration.source().language())
                {
                    index.declaration_facts_digest(declaration);
                }
            }
        });
    reads.extend(declaration_reads);

    for read in reads {
        analyzer.record_read(read);
    }
}

/// Record the index keys one definition request probes, whatever answer the
/// resolution reaches.
///
/// A resolution that finds a declaration records its own probes: every store
/// funnel names the index key it read, so its read set is already exact. A
/// resolution that finds nothing often records nothing at all, because it
/// returns before any funnel runs -- the import specifier named no file, the
/// receiver had no proven type, the name was in no visible scope. That
/// negative answer still depends on the workspace: a file added later that
/// declares the name would answer it, and a read set that stayed silent would
/// let the unit be reused where the name now resolves. So the request names
/// the keys the funnels would have named, at the site, before the language
/// resolvers can return.
///
/// Two spellings are named, because a request may focus any segment of a
/// qualified reference (`qualified_paths` builds one request per segment):
/// the focused token, which is the identifier every declaration of that name
/// publishes, and the whole reference expression, which is the exact
/// qualified name an exact-name probe uses. A declaration added anywhere
/// under either spelling is in the changed-key set, and it is spelled there
/// by the store's own row builders, which is why the bytes here are the
/// site's own text and the adapter's own normalization of it rather than any
/// second interpretation.
///
/// One seek cannot be named exactly. A language whose index stores decorated
/// identifiers as a *prefix* range rather than as keys (C# generic arity)
/// probes that range, and exact-key membership can verify no range, so such a
/// request records the whole-language scope -- the same coarse, honest key
/// the identifier funnel itself records for that seek.
///
/// Recording at the site over-records for a reference that turns out to be a
/// parameter or a local, whose answer is a function of its own file. That is
/// the sound direction: naming an input the request did not read costs reuse,
/// while learning that it was a local only after the resolver ran would mean
/// recording behind the early return this exists to get in front of.
pub fn record_definition_probe_reads(
    analyzer: &dyn IAnalyzer,
    language: Language,
    site: &ResolvedReferenceSite,
    source: &str,
) {
    if !crate::analyzer::read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
        return;
    }
    debug_assert!(
        source
            .get(site.focus_start_byte..site.focus_end_byte)
            .is_some(),
        "a reference site's focus is a range of the source it was resolved in"
    );
    let identifier = source
        .get(site.focus_start_byte..site.focus_end_byte)
        .unwrap_or(site.text.as_str());
    analyzer.record_read(ReadKey::index(
        IndexFamily::DefinitionIdentifier,
        identifier,
    ));
    analyzer.record_read(ReadKey::index(IndexFamily::DefinitionExact, &site.text));
    let normalized = language_support_for_hook(language, "forward_query_provider")
        .and_then(|support| support.forward_query_provider(analyzer))
        .map_or_else(
            || site.text.clone(),
            |provider| provider.normalize_rendered_name(&site.text),
        );
    analyzer.record_read(ReadKey::index(
        IndexFamily::DefinitionNormalizedTail,
        normalized,
    ));
    for seek in decorated_identifier_seeks(language, identifier) {
        match seek {
            IdentifierSeek::Exact(spelling) => {
                analyzer.record_read(ReadKey::index(IndexFamily::DefinitionIdentifier, spelling))
            }
            IdentifierSeek::Prefix(_) => {
                analyzer.record_read(analyzer.workspace_scope_read_key(&[language]))
            }
        }
    }
}

// The two monomorphizations share all request processing. Only the native
// projection and the availability of the call-evidence batch differ.
trait DefinitionMode {
    fn points(
        language: Language,
    ) -> Option<&'static dyn crate::analyzer::languages::StructuralReceiverResolver>;
    fn native(
        points: &dyn crate::analyzer::languages::StructuralReceiverResolver,
        query: crate::analyzer::languages::BoundedReceiverQuery<'_>,
        language: Language,
    ) -> DefinitionResolution;
    fn batch<'a>(
        open: impl FnOnce() -> Option<Box<dyn DefinitionBatchResolver<'a> + 'a>>,
    ) -> Option<Box<dyn DefinitionBatchResolver<'a> + 'a>>;
    #[cfg(any(test, feature = "test-support"))]
    fn trial(
        resolve: impl FnOnce() -> Option<DefinitionResolution>,
    ) -> Option<DefinitionResolution>;
}
struct WithDefinitionCallEvidence;
struct DefinitionOnly;
impl DefinitionMode for WithDefinitionCallEvidence {
    fn points(
        language: Language,
    ) -> Option<&'static dyn crate::analyzer::languages::StructuralReceiverResolver> {
        language_support_for_hook(language, "default_definition_points")
            .and_then(|support| support.default_definition_points())
    }
    fn native(
        points: &dyn crate::analyzer::languages::StructuralReceiverResolver,
        query: crate::analyzer::languages::BoundedReceiverQuery<'_>,
        language: Language,
    ) -> DefinitionResolution {
        definition_resolution_from_bounded(
            points.resolve_definition_with_call_evidence_bounded(query),
            language,
            points.definition_authority(),
        )
    }
    fn batch<'a>(
        open: impl FnOnce() -> Option<Box<dyn DefinitionBatchResolver<'a> + 'a>>,
    ) -> Option<Box<dyn DefinitionBatchResolver<'a> + 'a>> {
        open()
    }
    #[cfg(any(test, feature = "test-support"))]
    fn trial(
        resolve: impl FnOnce() -> Option<DefinitionResolution>,
    ) -> Option<DefinitionResolution> {
        resolve()
    }
}
impl DefinitionMode for DefinitionOnly {
    fn points(
        language: Language,
    ) -> Option<&'static dyn crate::analyzer::languages::StructuralReceiverResolver> {
        language_support_for_hook(language, "definition_only_points").and_then(|support| {
            support
                .definition_only_points()
                .or_else(|| support.default_definition_points())
        })
    }
    fn native(
        points: &dyn crate::analyzer::languages::StructuralReceiverResolver,
        query: crate::analyzer::languages::BoundedReceiverQuery<'_>,
        language: Language,
    ) -> DefinitionResolution {
        definition_resolution_from_bounded(
            points
                .resolve_definition_only_bounded(query)
                .map(|value| (value, CallEvidence::default())),
            language,
            points.definition_authority(),
        )
    }
    fn batch<'a>(
        _open: impl FnOnce() -> Option<Box<dyn DefinitionBatchResolver<'a> + 'a>>,
    ) -> Option<Box<dyn DefinitionBatchResolver<'a> + 'a>> {
        None
    }
    #[cfg(any(test, feature = "test-support"))]
    fn trial(
        _resolve: impl FnOnce() -> Option<DefinitionResolution>,
    ) -> Option<DefinitionResolution> {
        None
    }
}

/// Resolve one batch of requests, keeping each resolver's own call evidence
/// and optionally draining the resolution trace after each one.
///
/// Definition, navigation, and traced batches run through here. The evidence
/// travels with the resolution the whole way, so a route that answers a call
/// -- C/C++ call targets reach one through [`resolve_navigation_requests`] --
/// never has to decide in advance which languages publish any (#3496).
///
/// `trace_session` and `traces` travel together and are `None`/empty for every
/// caller but [`trace::resolve_definition_batch_with_trace`]. They are
/// parameters rather than context state because the drain must happen exactly
/// at the per-request boundary, which is here and nowhere else: the recorder is
/// append-only, so without a drain point every request would inherit the rows
/// of the ones before it.
#[allow(clippy::too_many_arguments)]
fn resolve_definition_resolutions<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    requests: Vec<DefinitionLookupRequest>,
    cancellation: Option<&CancellationToken>,
    operation: Option<NavigationOperation>,
    trace_session: Option<&trace::TraceSession>,
    traces: &mut Vec<(Vec<TraceCandidate>, Option<trace::TraceCompleteness>)>,
) -> Vec<(DefinitionResolution, Option<QueryReadIncomplete>)> {
    resolve_definition_resolutions_mode::<WithDefinitionCallEvidence>(
        analyzer,
        token,
        context,
        requests,
        cancellation,
        operation,
        trace_session,
        traces,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_definition_resolutions_mode<'a, M: DefinitionMode>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    requests: Vec<DefinitionLookupRequest>,
    cancellation: Option<&CancellationToken>,
    operation: Option<NavigationOperation>,
    trace_session: Option<&trace::TraceSession>,
    traces: &mut Vec<(Vec<TraceCandidate>, Option<trace::TraceCompleteness>)>,
) -> Vec<(DefinitionResolution, Option<QueryReadIncomplete>)> {
    let _query_scope = cancellation.map_or_else(
        || AnalyzerQueryScope::new(analyzer),
        |cancellation| AnalyzerQueryScope::with_cancellation(analyzer, cancellation),
    );
    let reusable_definition_batch = trace_session.is_none()
        && operation.is_none()
        && requests.len() > 1
        && requests
            .first()
            .is_some_and(|first| requests.iter().all(|request| request.file == first.file));
    let mut definition_batch = M::batch(|| {
        reusable_definition_batch
            .then(|| {
                language_support_for_hook(
                    language_for_file(&requests[0].file),
                    "definition_batch_resolver",
                )
                .and_then(|support| support.definition_batch_resolver(analyzer, cancellation))
            })
            .flatten()
    });

    requests
        .into_iter()
        .map(|request| {
            let result = resolve_definition_request_mode::<M>(
                analyzer,
                token,
                context,
                request,
                cancellation,
                operation,
                definition_batch
                    .as_mut()
                    .map(|batch| batch.as_mut() as &mut dyn DefinitionBatchResolver<'a>),
            );
            if let Some(session) = trace_session {
                traces.push(session.take_request_trace());
            }
            result
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn resolve_definition_request_mode<'a, M: DefinitionMode>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    request: DefinitionLookupRequest,
    cancellation: Option<&CancellationToken>,
    operation: Option<NavigationOperation>,
    definition_batch: Option<&mut dyn DefinitionBatchResolver<'a>>,
) -> (DefinitionResolution, Option<QueryReadIncomplete>) {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return (
            cancelled("definition resolution was cancelled before this request completed").into(),
            Some(QueryReadIncomplete::Cancelled),
        );
    }
    // A batch shares its sources, but a read gap belongs to the
    // request that observed it. A JS property-reaching gap reported
    // while resolving one reference says nothing about a sibling that
    // never read that evidence (#10917).
    let request_scope = AnalyzerQueryScope::with_optional_cancellation(analyzer, cancellation);
    #[cfg(any(test, feature = "test-support"))]
    test_support::inject_navigation_gap(analyzer, &request);
    let probes = if crate::analyzer::read_attribution_records_reads(|| {
        analyzer.read_ledger_attached()
    }) {
        crate::analyzer::i_analyzer::capture_nested_reads(analyzer, || {
            record_definition_batch_probe_reads(analyzer, context, std::slice::from_ref(&request));
        })
        .1
    } else {
        Vec::new()
    };
    let resolve = || {
        resolve_one_mode::<M>(
            analyzer,
            token,
            context,
            request,
            operation,
            cancellation,
            None,
            None,
            definition_batch,
        )
    };
    let resolution =
        if crate::analyzer::read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
            let (resolution, mut reads) =
                crate::analyzer::i_analyzer::capture_nested_reads(analyzer, resolve);
            // Only the speculative site probes are subsumed by a
            // successful resolution. Preserve every actual resolver read.
            reads.extend(probes.into_iter().filter(|read| {
                resolution.outcome.definitions.is_empty()
                    || !matches!(read, ReadKey::Index { .. } | ReadKey::Scope { .. })
            }));
            publish_definition_reads(analyzer, &resolution.outcome, reads);
            resolution
        } else {
            resolve()
        };
    (resolution, request_scope.read_completion().err())
}

pub fn resolve_definition_batch_with_source(
    analyzer: &dyn IAnalyzer,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
) -> Vec<DefinitionLookupOutcome> {
    resolve_definition_batch_with_source_tree(analyzer, requests, file, source, None)
}

/// [`resolve_definition_batch_with_source`] that stops when `cancellation`
/// fires, reporting the unanswered requests as cancelled.
pub fn resolve_definition_batch_with_source_within(
    analyzer: &dyn IAnalyzer,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    cancellation: &CancellationToken,
) -> Vec<DefinitionLookupOutcome> {
    resolve_source_batch(analyzer, requests, file, source, None, Some(cancellation))
}

/// Resolve declarations using an already parsed requesting file when available.
/// The supplied tree must describe `source` exactly.
pub fn resolve_definition_batch_with_source_tree(
    analyzer: &dyn IAnalyzer,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    primary_tree: Option<Tree>,
) -> Vec<DefinitionLookupOutcome> {
    resolve_source_batch(analyzer, requests, file, source, primary_tree, None)
}

/// Resolve through the shared definition driver without Rust call evidence.
/// The optional tree must describe the supplied source exactly.
pub fn resolve_definition_only_batch_with_source_tree(
    analyzer: &dyn IAnalyzer,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    primary_tree: Option<Tree>,
    cancellation: Option<&CancellationToken>,
) -> Vec<DefinitionLookupOutcome> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let mut context = definition_batch_context_with_source(analyzer, token, file.clone(), source);
    context.primary_source_tree = primary_tree.map(|tree| (file, tree));
    resolve_definition_resolutions_mode::<DefinitionOnly>(
        analyzer,
        token,
        &mut context,
        requests,
        cancellation,
        None,
        None,
        &mut Vec::new(),
    )
    .into_iter()
    .map(|(resolution, _)| resolution.outcome)
    .collect()
}

fn resolve_source_batch(
    analyzer: &dyn IAnalyzer,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    primary_tree: Option<Tree>,
    cancellation: Option<&CancellationToken>,
) -> Vec<DefinitionLookupOutcome> {
    // Recorded per analyzer instance through the test-hook counter on
    // `analyzer` itself, rather than a process-wide static: a static here was
    // inflated by any other test calling this function concurrently (#3010).
    // A batching caller asserts this collapsed many per-edge calls into one
    // call per file rather than re-deriving that from timing (bifrost#15).
    #[cfg(test)]
    analyzer
        .test_hooks()
        .record_resolve_definition_batch_with_source_call_for_test();
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut context =
        definition_batch_context_with_source(analyzer, scope.token(), file.clone(), source);
    context.primary_source_tree = primary_tree.map(|tree| (file, tree));
    resolve_definition_requests(analyzer, token, &mut context, requests, cancellation, None)
}

fn definition_batch_context_with_source<'a, 'token>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'token>,
    file: ProjectFile,
    source: Arc<str>,
) -> DefinitionBatchContext<'a, 'token> {
    let mut context = DefinitionBatchContext::new(analyzer, token);
    context.sources.insert(file, Ok(source));
    context
}

pub fn resolve_value_identity_with_source(
    analyzer: &dyn IAnalyzer,
    request: DefinitionLookupRequest,
    file: ProjectFile,
    source: Arc<str>,
    cancellation: Option<&CancellationToken>,
) -> Option<ResolvedValueIdentity> {
    match resolve_value_identity_with_source_outcome(analyzer, request, file, source, cancellation)
    {
        Ok(identity) => identity,
        Err(_) => {
            // This best-effort identity surface cannot return operational
            // provenance. Its read receipt must still refuse reuse.
            crate::analyzer::i_analyzer::join_execution_dependence(analyzer);
            None
        }
    }
}

/// Resolve the same identity while preserving operational lookup stops.
/// `Ok(None)` is a content rejection; an opaque failed provider is never one.
pub fn resolve_value_identity_with_source_outcome(
    analyzer: &dyn IAnalyzer,
    request: DefinitionLookupRequest,
    file: ProjectFile,
    source: Arc<str>,
    cancellation: Option<&CancellationToken>,
) -> Result<Option<ResolvedValueIdentity>, crate::analyzer::read_ledger::DerivationExecutionCause> {
    let scope = AnalyzerQueryScope::new(analyzer);
    ValueIdentityFileContext::new(analyzer, scope.token(), file, source)
        .resolve_outcome(request, cancellation)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static VALUE_CONTEXT_TEST_COUNTS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_value_context_test_counts() {
    VALUE_CONTEXT_TEST_COUNTS.set((0, 0));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn value_context_test_counts() -> (usize, usize) {
    VALUE_CONTEXT_TEST_COUNTS.get()
}

/// A source-bound definition context scoped to a caller's open query.
pub struct ValueIdentityFileContext<'a: 'token, 'token> {
    file: ProjectFile,
    source: Arc<str>,
    context: DefinitionBatchContext<'a, 'token>,
}

impl<'a: 'token, 'token> ValueIdentityFileContext<'a, 'token> {
    pub fn new(
        analyzer: &'a dyn IAnalyzer,
        token: QueryToken<'token>,
        file: ProjectFile,
        source: Arc<str>,
    ) -> Self {
        #[cfg(any(test, feature = "test-support"))]
        VALUE_CONTEXT_TEST_COUNTS.with(|counter| {
            let (contexts, calls) = counter.get();
            counter.set((contexts + 1, calls));
        });
        Self {
            context: definition_batch_context_with_source(
                analyzer,
                token,
                file.clone(),
                Arc::clone(&source),
            ),
            file,
            source,
        }
    }

    pub fn resolve_outcome(
        &mut self,
        request: DefinitionLookupRequest,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Option<ResolvedValueIdentity>, crate::analyzer::read_ledger::DerivationExecutionCause>
    {
        use crate::analyzer::read_ledger::DerivationExecutionCause;
        #[cfg(any(test, feature = "test-support"))]
        VALUE_CONTEXT_TEST_COUNTS.with(|counter| {
            let (contexts, calls) = counter.get();
            counter.set((contexts, calls + 1));
        });
        assert_eq!(request.file, self.file);
        let analyzer = self.context.analyzer;
        let _scope = AnalyzerQueryScope::with_optional_cancellation(analyzer, cancellation);
        let outcome = resolve_definition_request_mode::<WithDefinitionCallEvidence>(
            analyzer,
            self.context.token,
            &mut self.context,
            request.clone(),
            cancellation,
            None,
            None,
        )
        .0
        .outcome;
        match outcome.status {
            DefinitionLookupStatus::Cancelled => return Err(DerivationExecutionCause::Cancelled),
            DefinitionLookupStatus::ExceededBudget(_) => {
                return Err(DerivationExecutionCause::Budget);
            }
            DefinitionLookupStatus::Unavailable | DefinitionLookupStatus::Incomplete => {
                return Err(DerivationExecutionCause::Provider);
            }
            DefinitionLookupStatus::Resolved
            | DefinitionLookupStatus::NotAReference
            | DefinitionLookupStatus::NoDefinition
            | DefinitionLookupStatus::UnresolvableImportBoundary
            | DefinitionLookupStatus::Ambiguous
            | DefinitionLookupStatus::UnsupportedLanguage
            | DefinitionLookupStatus::InvalidLocation
            | DefinitionLookupStatus::NotFound => {}
        }
        value_identity_from_lookup(
            analyzer,
            &request,
            &self.file,
            &self.source,
            cancellation,
            outcome,
        )
    }
}

fn value_identity_from_lookup(
    analyzer: &dyn IAnalyzer,
    request: &DefinitionLookupRequest,
    file: &ProjectFile,
    source: &str,
    cancellation: Option<&CancellationToken>,
    outcome: DefinitionLookupOutcome,
) -> Result<Option<ResolvedValueIdentity>, crate::analyzer::read_ledger::DerivationExecutionCause> {
    if outcome.status == DefinitionLookupStatus::Resolved {
        let mut definitions = outcome.definitions;
        definitions.sort_by_key(|definition| definition.declaration_id());
        definitions.dedup_by(|left, right| left.declaration_id() == right.declaration_id());
        let mut modeled = outcome.modeled_definitions;
        modeled.sort_by(|left, right| left.id.cmp(&right.id));
        modeled.dedup_by(|left, right| left.id == right.id);
        let resolved = match (definitions.as_slice(), modeled.as_slice()) {
            ([definition], []) => Some(ResolvedValueIdentity {
                kind: ResolvedValueIdentityKind::WorkspaceDeclaration,
                identity: definition.declaration_id().to_string(),
                aliases: Vec::new(),
            }),
            ([], [symbol]) if exact_semantic_model_value_identity(symbol) => {
                Some(ResolvedValueIdentity {
                    kind: ResolvedValueIdentityKind::ActiveSemanticModel,
                    identity: symbol.id.clone(),
                    aliases: symbol.aliases.clone(),
                })
            }
            _ => None,
        };
        if resolved.is_some() {
            return Ok(resolved);
        }
        let Some(support) =
            language_support_for_hook(language_for_file(file), "definition_value_identity")
        else {
            return Ok(None);
        };
        return support.definition_value_identity(analyzer, request, file, source, cancellation);
    }

    if outcome.status == DefinitionLookupStatus::InvalidLocation {
        let Some(support) =
            language_support_for_hook(language_for_file(file), "definition_value_identity")
        else {
            return Ok(None);
        };
        return support.definition_value_identity(analyzer, request, file, source, cancellation);
    }

    if outcome.status != DefinitionLookupStatus::UnresolvableImportBoundary
        || !matches!(
            crate::analyzer::common::language_for_file(file),
            Language::Python | Language::CSharp
        )
    {
        return Ok(None);
    }
    if crate::analyzer::common::language_for_file(file) == Language::CSharp {
        let Some(reference) = outcome
            .reference
            .as_ref()
            .map(|reference| reference.text.as_str())
        else {
            return Ok(None);
        };
        let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
            return Ok(None);
        };
        let matched = overlay.symbols_named(reference);
        let [symbol] = matched.records.as_slice() else {
            return Ok(None);
        };
        if matched.disposition
            != crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
            || symbol.owner_id.is_none()
            || symbol.language != Language::CSharp.config_label()
            || symbol.qualified_name != reference
            || symbol.provenance.ambiguous
            || symbol.provenance.completeness
                != crate::analyzer::semantic_model::SemanticModelCompleteness::Complete
        {
            return Ok(None);
        }
        return Ok(Some(ResolvedValueIdentity {
            kind: ResolvedValueIdentityKind::ActiveSemanticModel,
            identity: symbol.id.clone(),
            aliases: symbol.aliases.clone(),
        }));
    }
    let Some(support) =
        language_support_for_hook(language_for_file(file), "definition_value_identity")
    else {
        return Ok(None);
    };
    support.definition_value_identity(analyzer, request, file, source, cancellation)
}

#[doc(hidden)]
pub fn exact_semantic_model_value_identity(
    symbol: &crate::analyzer::semantic_model::SemanticModelSymbol,
) -> bool {
    !symbol.provenance.ambiguous
        && (symbol.provenance.completeness
            == crate::analyzer::semantic_model::SemanticModelCompleteness::Complete
            || matches!(
                symbol.kind,
                crate::analyzer::semantic_model::SemanticModelSymbolKind::Field
                    | crate::analyzer::semantic_model::SemanticModelSymbolKind::Property
            ))
}

/// Resolve explicit target-token requests without allowing a language resolver
/// to substitute a neighboring token from the expanded reference expression.
/// The context-reference tool is the sole caller because its `target` field is
/// an exact-token contract; location, differential, rename, and inverse scans
/// retain their established point-navigation semantics.
#[doc(hidden)]
pub fn resolve_definition_batch_with_source_exact_token_focus(
    analyzer: &dyn IAnalyzer,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    cancellation: Option<&CancellationToken>,
) -> Vec<DefinitionLookupOutcome> {
    let scope = cancellation.map_or_else(
        || AnalyzerQueryScope::new(analyzer),
        |cancellation| AnalyzerQueryScope::with_cancellation(analyzer, cancellation),
    );
    let token = scope.token();
    let mut context = DefinitionBatchContext::new(analyzer, scope.token());
    context.exact_token_focus = true;
    context.sources.insert(file, Ok(source));
    resolve_definition_requests(analyzer, token, &mut context, requests, cancellation, None)
}

/// The traced counterpart of [`resolve_definition_batch_with_source`]: same
/// inputs and the same resolver decisions, plus one [`ResolutionTraceResult`]
/// per request. Probe callers (external-boundary auditing) have no
/// cancellation source of their own, so this wraps
/// [`trace::resolve_definition_batch_with_trace`] with a token that never
/// cancels, matching the untraced entry point's unconditional-completion
/// contract.
pub fn resolve_definition_batch_with_source_traced(
    analyzer: &dyn IAnalyzer,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
) -> Vec<(DefinitionLookupOutcome, ResolutionTraceResult)> {
    resolve_definition_batch_with_trace(analyzer, requests, file, source, &CancellationToken::new())
}

pub fn resolve_navigation_batch_with_source(
    analyzer: &dyn IAnalyzer,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    operation: NavigationOperation,
) -> Vec<NavigationLookupOutcome> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut context = definition_batch_context_with_source(analyzer, scope.token(), file, source);
    resolve_navigation_requests(analyzer, token, &mut context, requests, operation, None)
        .into_iter()
        .map(|(outcome, _)| outcome)
        .collect()
}

fn navigation_truncation_diagnostic(operation: NavigationOperation) -> DefinitionLookupDiagnostic {
    DefinitionLookupDiagnostic {
        claim: None,
        kind: NAVIGATION_TARGETS_TRUNCATED_DIAGNOSTIC.to_string(),
        message: format!(
            "{} navigation targets were truncated to the request budget of {}",
            match operation {
                NavigationOperation::Declaration => "declaration",
                NavigationOperation::Definition => "definition",
            },
            MAX_NAVIGATION_TARGETS_PER_RESULT
        ),
    }
}

fn append_navigation_selection_diagnostics(
    diagnostics: &mut Vec<DefinitionLookupDiagnostic>,
    operation: NavigationOperation,
    structure_unavailable: bool,
    unproven_link_unit: bool,
    truncated: bool,
) {
    if structure_unavailable
        && !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == CPP_NAVIGATION_STRUCTURE_UNAVAILABLE_DIAGNOSTIC)
    {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: CPP_NAVIGATION_STRUCTURE_UNAVAILABLE_DIAGNOSTIC.to_string(),
            message: "one or more C/C++ candidates could not be classified from indexed syntax"
                .to_string(),
        });
    }
    if unproven_link_unit {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: CPP_UNPROVEN_LINK_UNIT_DIAGNOSTIC.to_string(),
            message:
                "multiple C/C++ definition bodies remain, but no build graph proves one link unit"
                    .to_string(),
        });
    }
    if truncated {
        diagnostics.push(navigation_truncation_diagnostic(operation));
    }
}

fn associated_navigation_result(
    result: Result<
        AssociatedNavigationTargets,
        brokk_bifrost_core::analyzer::capabilities::Cancelled,
    >,
    status: &mut DefinitionLookupStatus,
    diagnostics: &mut Vec<DefinitionLookupDiagnostic>,
) -> (Vec<NavigationTarget>, bool, bool, bool) {
    let answer = match result {
        Ok(answer) => answer,
        Err(_) => {
            *status = DefinitionLookupStatus::Cancelled;
            return (Vec::new(), false, false, false);
        }
    };
    if let Some(reason) = answer.incomplete_reason {
        if matches!(
            *status,
            DefinitionLookupStatus::Resolved
                | DefinitionLookupStatus::NoDefinition
                | DefinitionLookupStatus::Ambiguous
        ) {
            *status = DefinitionLookupStatus::Incomplete;
        }
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "definition_candidate_lookup_incomplete".to_string(),
            message: format!("associated member family is incomplete: {}", reason.label()),
        });
    }
    (
        answer.targets,
        answer.truncated,
        answer.structure_unavailable,
        answer.unproven_link_unit,
    )
}

pub fn navigation_declaration_site_targets(
    analyzer: &dyn IAnalyzer,
    candidate: CodeUnit,
    operation: NavigationOperation,
) -> NavigationLookupOutcome {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let result = match language_support_for_hook(
        language_for_file(candidate.source()),
        "definition_declaration_site_targets",
    ) {
        Some(support) => {
            support.definition_declaration_site_targets(analyzer, token, candidate, operation)
        }
        None => Ok(AssociatedNavigationTargets {
            targets: vec![NavigationTarget {
                code_unit: candidate,
                declaration_range: None,
            }],
            incomplete_reason: None,
            truncated: false,
            structure_unavailable: false,
            unproven_link_unit: false,
        }),
    };
    let result = if analyzer
        .active_query_cancellation()
        .is_some_and(|token| token.is_cancelled())
    {
        Err(brokk_bifrost_core::analyzer::capabilities::Cancelled)
    } else {
        result
    };
    declaration_site_navigation_result(result, operation)
}

/// Preserve a reported ambiguity while preventing uncertain selectors from
/// turning a single or missing target into a confident result.
fn preserve_navigation_uncertainty(
    status: &mut DefinitionLookupStatus,
    diagnostics: &mut Vec<DefinitionLookupDiagnostic>,
    structure_unavailable: bool,
    unproven_link_unit: bool,
) {
    if (structure_unavailable || unproven_link_unit)
        && matches!(
            *status,
            DefinitionLookupStatus::Resolved | DefinitionLookupStatus::NoDefinition
        )
    {
        *status = DefinitionLookupStatus::Incomplete;
        diagnostics.retain(|diagnostic| {
            !matches!(diagnostic.kind.as_str(), "no_definition" | "no_declaration")
        });
    }
}

/// Order targets by `(code_unit, declaration_range)`, drop duplicates, then
/// cap at the per-result budget. Sorting and deduplicating first makes the
/// retained prefix independent of producer order and keeps duplicates from
/// consuming the budget (#17938).
fn canonical_capped_navigation_targets(targets: &mut Vec<NavigationTarget>, truncated: &mut bool) {
    targets.sort_by(|left, right| {
        (&left.code_unit, left.declaration_range).cmp(&(&right.code_unit, right.declaration_range))
    });
    targets.dedup();
    if targets.len() > MAX_NAVIGATION_TARGETS_PER_RESULT {
        targets.truncate(MAX_NAVIGATION_TARGETS_PER_RESULT);
        *truncated = true;
    }
}

fn declaration_site_navigation_result(
    result: Result<
        AssociatedNavigationTargets,
        brokk_bifrost_core::analyzer::capabilities::Cancelled,
    >,
    operation: NavigationOperation,
) -> NavigationLookupOutcome {
    let mut status = DefinitionLookupStatus::Resolved;
    let mut diagnostics = Vec::new();
    let (mut targets, mut truncated, structure_unavailable, unproven_link_unit) =
        associated_navigation_result(result, &mut status, &mut diagnostics);
    canonical_capped_navigation_targets(&mut targets, &mut truncated);
    if status == DefinitionLookupStatus::Resolved {
        status = match targets.len() {
            _ if truncated => DefinitionLookupStatus::Ambiguous,
            0 => DefinitionLookupStatus::NoDefinition,
            1 => DefinitionLookupStatus::Resolved,
            _ => DefinitionLookupStatus::Ambiguous,
        };
    }
    preserve_navigation_uncertainty(
        &mut status,
        &mut diagnostics,
        structure_unavailable,
        unproven_link_unit,
    );
    append_navigation_selection_diagnostics(
        &mut diagnostics,
        operation,
        structure_unavailable,
        unproven_link_unit,
        truncated,
    );
    NavigationLookupOutcome {
        modeled_definitions: Vec::new(),
        status,
        reference: None,
        targets,
        lexical_definition: None,
        diagnostics,
        structure_unavailable,
        unproven_link_unit,
        truncated,
        evidence: CallEvidence::default(),
    }
}

#[cfg(test)]
mod declaration_site_result_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13148: declaration-site C++ uncertainty was projected as a confident result"
    )]
    fn cpp_selector_uncertainty_is_incomplete_at_public_outcome() {
        for (structure_unavailable, unproven_link_unit) in [(true, false), (false, true)] {
            let selection = DefinitionNavigationSelection {
                targets: Vec::new(),
                structure_unavailable,
                unproven_link_unit,
                truncated: false,
            };
            let result = declaration_site_navigation_result(
                Ok(selection.into()),
                NavigationOperation::Definition,
            );
            assert_eq!(result.status, DefinitionLookupStatus::Incomplete);
            let expected = if structure_unavailable {
                CPP_NAVIGATION_STRUCTURE_UNAVAILABLE_DIAGNOSTIC
            } else {
                CPP_UNPROVEN_LINK_UNIT_DIAGNOSTIC
            };
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.kind == expected)
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13148: selector uncertainty must preserve ambiguous outcomes"
    )]
    fn selector_uncertainty_preserves_ambiguity() {
        for (structure_unavailable, unproven_link_unit) in [(true, false), (false, true)] {
            for initial in [
                DefinitionLookupStatus::Resolved,
                DefinitionLookupStatus::NoDefinition,
                DefinitionLookupStatus::Ambiguous,
            ] {
                let mut status = initial;
                preserve_navigation_uncertainty(
                    &mut status,
                    &mut Vec::new(),
                    structure_unavailable,
                    unproven_link_unit,
                );
                assert_eq!(
                    status,
                    if initial == DefinitionLookupStatus::Ambiguous {
                        DefinitionLookupStatus::Ambiguous
                    } else {
                        DefinitionLookupStatus::Incomplete
                    }
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13148: declaration-site C++ selector truncation was dropped"
    )]
    fn cpp_selector_truncation_reaches_public_navigation() {
        let selection = DefinitionNavigationSelection {
            targets: Vec::new(),
            structure_unavailable: false,
            unproven_link_unit: false,
            truncated: true,
        };
        let result = declaration_site_navigation_result(
            Ok(selection.into()),
            NavigationOperation::Definition,
        );
        assert_eq!(result.status, DefinitionLookupStatus::Ambiguous);
        assert!(result.truncated);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == NAVIGATION_TARGETS_TRUNCATED_DIAGNOSTIC)
        );
    }

    fn targets(count: usize) -> Vec<NavigationTarget> {
        let file = ProjectFile::new(std::env::temp_dir(), "Contract.java");
        (0..count)
            .map(|index| NavigationTarget {
                code_unit: CodeUnit::new(
                    file.clone(),
                    brokk_bifrost_core::analyzer::model::CodeUnitType::Class,
                    "",
                    format!("Impl{index:04}"),
                ),
                declaration_range: None,
            })
            .collect()
    }

    fn associated(targets: Vec<NavigationTarget>, truncated: bool) -> AssociatedNavigationTargets {
        AssociatedNavigationTargets {
            targets,
            truncated,
            structure_unavailable: false,
            unproven_link_unit: false,
            incomplete_reason: None,
        }
    }

    fn has_truncation_diagnostic(result: &NavigationLookupOutcome) -> bool {
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == NAVIGATION_TARGETS_TRUNCATED_DIAGNOSTIC)
    }

    /// #17938: the declaration-site result had no target budget, and reference
    /// navigation capped before sorting, so the retained prefix followed the
    /// producer's order.
    #[test]
    fn over_budget_declaration_targets_keep_one_canonical_prefix() {
        let ascending = targets(300);
        let reversed: Vec<_> = ascending.iter().rev().cloned().collect();
        // 7 is coprime to 300, so this visits every target once.
        let shuffled: Vec<_> = (0..300)
            .map(|index| ascending[index * 7 % 300].clone())
            .collect();
        let mut expected = ascending.clone();
        expected.truncate(MAX_NAVIGATION_TARGETS_PER_RESULT);
        for order in [ascending, reversed, shuffled] {
            let result = declaration_site_navigation_result(
                Ok(associated(order, false)),
                NavigationOperation::Declaration,
            );
            assert_eq!(result.targets, expected);
            assert!(result.truncated);
            assert_eq!(result.status, DefinitionLookupStatus::Ambiguous);
            assert!(has_truncation_diagnostic(&result));
        }
    }

    #[test]
    fn duplicates_do_not_consume_the_declaration_target_budget() {
        let mut rows = targets(250);
        rows.extend(rows[..10].to_vec());
        assert_eq!(rows.len(), 260);
        // A distinct declaration range makes a distinct target.
        let mut ranged = rows[0].clone();
        ranged.declaration_range = Some(brokk_bifrost_core::analyzer::model::Range {
            start_byte: 1,
            end_byte: 2,
            start_line: 0,
            end_line: 0,
        });
        rows.push(ranged);
        let result = declaration_site_navigation_result(
            Ok(associated(rows.clone(), false)),
            NavigationOperation::Declaration,
        );
        assert_eq!(result.targets.len(), 251);
        assert!(!result.truncated);
        assert!(!has_truncation_diagnostic(&result));
        assert_eq!(result.status, DefinitionLookupStatus::Ambiguous);
        // A hook that already reported truncation stays truncated.
        let hooked = declaration_site_navigation_result(
            Ok(associated(rows, true)),
            NavigationOperation::Declaration,
        );
        assert_eq!(hooked.targets.len(), 251);
        assert!(hooked.truncated);
        assert!(has_truncation_diagnostic(&hooked));
    }

    #[test]
    fn capping_never_weakens_an_incomplete_family() {
        let mut answer = associated(targets(300), false);
        answer.incomplete_reason = Some(
            brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason::HierarchyTruncated,
        );
        let result =
            declaration_site_navigation_result(Ok(answer), NavigationOperation::Declaration);
        assert_eq!(result.targets.len(), MAX_NAVIGATION_TARGETS_PER_RESULT);
        assert!(result.truncated);
        assert_eq!(result.status, DefinitionLookupStatus::Incomplete);
        assert!(has_truncation_diagnostic(&result));
    }
}

/// Whether the allocation expression at `offset` binds its result by
/// reference (`Some(true)`) or creates an inline value (`Some(false)`).
///
/// `None` means that the source does not contain one of the exact structured
/// Go forms supported by the producer, or that a named type's declaration is
/// unavailable or ambiguous. The caller must hold a semantic Allocation row
/// at this offset: the producer has already established that `new` or `make`
/// denotes the builtin, rather than a shadowing callable.
pub fn allocation_binds_by_reference_at_offset(
    file: &ProjectFile,
    source: &str,
    offset: usize,
) -> Option<bool> {
    language_support_for_hook(
        language_for_file(file),
        "allocation_binds_by_reference_at_offset",
    )
    .and_then(|support| support.allocation_binds_by_reference_at_offset(file, source, offset))
}

/// Whether the allocation expression at `offset` boxes a reference payload
/// when it is bound into an interface wrapper.
///
/// `Some(true)` names an allocation a wrapper keeps by reference: a pointed-to
/// object or a channel. `Some(false)` proves an inline value or a slice or map
/// header, whose descriptor the wrapper copies. `None` means the shape is
/// unavailable, so the wrapper stays unnamed. The caller must hold a semantic
/// Allocation row at this offset, exactly as for the binding-mode question.
pub fn allocation_boxes_reference_payload_at_offset(
    file: &ProjectFile,
    source: &str,
    offset: usize,
) -> Option<bool> {
    language_support_for_hook(
        language_for_file(file),
        "allocation_boxes_reference_payload_at_offset",
    )
    .and_then(|support| support.allocation_boxes_reference_payload_at_offset(file, source, offset))
}

/// Whether one exact indexed Go callable result binds by reference.
///
/// The analyzer declaration range identifies the callable; the Go adapter then
/// maps the requested result ordinal through the declaration's AST. Unsupported
/// nominal, generic, alias, and recovery cases remain unknown.
pub fn result_binds_by_reference_at_ordinal(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    declaration: &CodeUnit,
    ordinal: usize,
) -> Option<bool> {
    language_support_for_hook(
        language_for_file(file),
        "result_binds_by_reference_at_ordinal",
    )
    .and_then(|support| {
        support.result_binds_by_reference_at_ordinal(analyzer, file, source, declaration, ordinal)
    })
}

/// Exact pointer-versus-copy binding for a parameter at a callable source
/// span, including anonymous Go literals. Backing descriptors remain copies
/// in this domain; unavailable type or source identity remains unknown.
pub fn parameter_binds_by_reference_at_span(
    file: &ProjectFile,
    source: &str,
    start: usize,
    end: usize,
    ordinal: usize,
) -> Option<bool> {
    language_support_for_hook(
        language_for_file(file),
        "parameter_binds_by_reference_at_span",
    )
    .and_then(|support| {
        support.parameter_binds_by_reference_at_span(file, source, start, end, ordinal)
    })
}

/// Whether one exact Go callable parameter copies a slice, map, or channel
/// descriptor while preserving its backing storage. Unsupported named types
/// and missing source identity remain unknown.
pub fn parameter_preserves_backing_at_span(
    file: &ProjectFile,
    source: &str,
    start: usize,
    end: usize,
    ordinal: usize,
) -> Option<bool> {
    language_support_for_hook(
        language_for_file(file),
        "parameter_preserves_backing_at_span",
    )
    .and_then(|support| {
        support.parameter_preserves_backing_at_span(file, source, start, end, ordinal)
    })
}

/// Whether one exact Go callable parameter's declared type is an interface
/// that boxes one reference payload. A copied interface argument still carries
/// the caller's object inside the wrapper. Unavailable or ambiguous type
/// declarations remain unknown.
pub fn parameter_boxes_reference_payload_at_span(
    file: &ProjectFile,
    source: &str,
    start: usize,
    end: usize,
    ordinal: usize,
) -> Option<bool> {
    language_support_for_hook(
        language_for_file(file),
        "parameter_boxes_reference_payload_at_span",
    )
    .and_then(|support| {
        support.parameter_boxes_reference_payload_at_span(file, source, start, end, ordinal)
    })
}

/// Whether one exact indexed Go callable parameter is proven to be a
/// reference-free primitive value. Unsupported or shadowed types remain
/// unknown.
pub fn parameter_is_reference_free_at_ordinal(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    declaration: &CodeUnit,
    ordinal: usize,
) -> Option<bool> {
    language_support_for_hook(
        language_for_file(file),
        "parameter_is_reference_free_at_ordinal",
    )
    .and_then(|support| {
        support.parameter_is_reference_free_at_ordinal(analyzer, file, source, declaration, ordinal)
    })
}

/// Prove that an exact selector occurrence names a modeled method declaration.
/// This consumes resolver-owned selection evidence, not the receiver shape of
/// a callable value that might have been loaded from a mutable field.
pub fn modeled_method_selection_at_offset(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    offset: usize,
) -> Option<String> {
    language_support_for_hook(
        language_for_file(file),
        "modeled_method_selection_at_offset",
    )
    .and_then(|support| support.modeled_method_selection_at_offset(analyzer, file, source, offset))
}

/// Whether the Go lexical binding declared at `offset` may be created more
/// than once during one procedure invocation.
///
/// `None` means the offset is not an exact supported binding identifier, the
/// source could not be parsed, or recovery made the relevant AST path
/// unreliable. Languages without this distinction remain unsupported rather
/// than being classified as singleton storage.
pub fn lexical_binding_repeats_at_offset(
    file: &ProjectFile,
    source: &str,
    offset: usize,
) -> Option<bool> {
    language_support_for_hook(language_for_file(file), "lexical_binding_repeats_at_offset")
        .and_then(|support| support.lexical_binding_repeats_at_offset(file, source, offset))
}

/// The declaration one offset falls inside, for a consumer holding an
/// analyzer.
///
/// [`navigation_declaration_site_at_offset`] answers from source alone. Go's
/// declarations come from the analyzer, so this takes one. A caller asking
/// what declaration an occurrence *is*, rather than what it refers to, needs
/// this: a definition lookup at a declaration has no reference to follow.
pub fn declaration_site_at_offset(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    offset: usize,
) -> Option<CodeUnit> {
    language_support_for_hook(language_for_file(file), "declaration_site_at_offset")
        .and_then(|support| support.declaration_site_at_offset(analyzer, file, source, offset))
}

pub fn navigation_declaration_site_at_offset(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    offset: usize,
) -> Option<CodeUnit> {
    language_support_for_hook(
        language_for_file(file),
        "navigation_declaration_site_at_offset",
    )
    .and_then(|support| {
        support.navigation_declaration_site_at_offset(analyzer, file, source, offset)
    })
}

pub fn resolve_definition_batch_with_source_and_cancellation(
    analyzer: &dyn IAnalyzer,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    cancellation: &CancellationToken,
) -> Vec<DefinitionLookupOutcome> {
    resolve_definition_batch_with_source_tree_and_cancellation(
        analyzer,
        requests,
        file,
        source,
        None,
        cancellation,
    )
}

/// Occurrence derivation needs the individual read gaps as well as the answers.
pub(crate) fn resolve_occurrence_definition_batch(
    analyzer: &dyn IAnalyzer,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    prepared: Option<&PreparedDefinitionSource>,
    cancellation: &CancellationToken,
) -> Vec<(DefinitionLookupOutcome, Option<QueryReadIncomplete>)> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut context =
        definition_batch_context_with_source(analyzer, scope.token(), file.clone(), source);
    if let Some(prepared) = prepared {
        context
            .line_starts
            .insert(file.clone(), Arc::clone(&prepared.line_starts));
        context.trees.insert(
            (file.clone(), language_for_file(&file)),
            Some(prepared.tree.clone()),
        );
    }
    context.lookup_view = DefinitionLookupView::Occurrence;
    resolve_definition_resolutions(
        analyzer,
        token,
        &mut context,
        requests,
        Some(cancellation),
        None,
        None,
        &mut Vec::new(),
    )
    .into_iter()
    .map(|(resolution, gap)| (resolution.outcome, gap))
    .collect()
}

/// Resolve declarations with an already parsed requesting file, observing
/// `cancellation`. The supplied tree must describe `source` exactly.
pub fn resolve_definition_batch_with_source_tree_and_cancellation(
    analyzer: &dyn IAnalyzer,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    primary_tree: Option<Tree>,
    cancellation: &CancellationToken,
) -> Vec<DefinitionLookupOutcome> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut context =
        definition_batch_context_with_source(analyzer, scope.token(), file.clone(), source);
    context.primary_source_tree = primary_tree.map(|tree| (file, tree));
    resolve_definition_requests(
        analyzer,
        token,
        &mut context,
        requests,
        Some(cancellation),
        None,
    )
}

/// Object-safe carrier for the existing scalar session. Erasing the session
/// type, while keeping the object's lifetime, lets artifact windows remain
/// covariant in their analyzer borrow. Resolution and memo ownership stay in
/// ScalarCallTargetSession.
pub(crate) trait DefinitionDispatchSession:
    super::call_conversion::ConversionMacroResolver
{
    /// Lineage of the retained cumulative memo reads for `file`, if any.
    fn retained_reads_lineage(&self, _file: &ProjectFile) -> Option<u64> {
        None
    }

    /// Replay retained cumulative reads only when their lineage still matches.
    fn replay_retained_reads(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _lineage: u64,
    ) -> bool {
        false
    }

    fn resolve(
        &mut self,
        token: QueryToken<'_>,
        requests: Vec<DefinitionLookupRequest>,
        file: ProjectFile,
        source: Arc<str>,
        primary_tree: &Tree,
        cancellation: Option<&CancellationToken>,
    ) -> Vec<CallTargetLookupOutcome>;
    /// Resolve exactly as [`Self::resolve`], additionally retaining the
    /// marginal receipt of this call's own build. A carrier that cannot scope a
    /// receipt refuses by leaving `binding` empty; callers then keep the
    /// existing cold lookup.
    #[allow(clippy::too_many_arguments)]
    fn resolve_with_binding_receipt(
        &mut self,
        token: QueryToken<'_>,
        requests: Vec<DefinitionLookupRequest>,
        file: ProjectFile,
        source: Arc<str>,
        primary_tree: &Tree,
        cancellation: Option<&CancellationToken>,
        binding: &mut Option<CallTargetLookupReceipt>,
    ) -> Vec<CallTargetLookupOutcome> {
        *binding = None;
        self.resolve(token, requests, file, source, primary_tree, cancellation)
    }
    fn expand_imported_external_callee(
        &mut self,
        file: &ProjectFile,
        callee_text: &str,
        site: Option<&crate::analyzer::languages::ExternalCalleeSite<'_>>,
    ) -> Result<
        Option<crate::analyzer::languages::ImportedExternalCallee>,
        crate::analyzer::read_ledger::DerivationExecutionCause,
    >;
    fn release_before_store_read(&mut self);
    fn with_dependent_dispatch(
        &mut self,
        continuation: &mut DependentDispatchContinuation<'_>,
    ) -> crate::analyzer::store::Result<()>;
    fn make_file_operation_dormant(&mut self);
    #[cfg(any(test, feature = "test-support"))]
    fn retains_selected_operation(&self) -> bool;
}

// One file window retains owned preparation; request guards remain per lookup.
pub(crate) struct ScalarCallTargetSession<'a> {
    analyzer: &'a dyn IAnalyzer,
    resolver: Option<Box<dyn DefinitionBatchResolver<'a> + 'a>>,
    initialized: bool,
    disabled: bool,
    reset_stale_at_dormancy: bool,
    #[cfg(any(test, feature = "test-support"))]
    resolver_wrapper: Option<test_support::ResolverWrapper<'a>>,
    memos: Option<
        brokk_bifrost_core::retention_budget::BudgetRegion<ProjectFile, ScalarDefinitionMemoSlot>,
    >,
    /// Language state a prepared dispatch session lends to this one-call
    /// session. Only the no-resolver route reads it, and only states whose
    /// every fill replays its own build receipt come back out.
    language_carry: Option<DefinitionLanguageCarry>,
}

/// Language-owned definition state keyed by its concrete type.
type DefinitionLanguageStates = HashMap<std::any::TypeId, Box<dyn DefinitionLanguageState>>;

/// Definition state carried between the calls of one prepared dispatch
/// session. It is weighed only where a holder admits it, never per lookup.
#[doc(hidden)]
#[derive(Default)]
pub struct DefinitionLanguageCarry {
    states: DefinitionLanguageStates,
    /// The request and input selection the states were built under. A carry
    /// is reused only under the same one: inputs are pinned within a request,
    /// and live-source seeding already ran in it.
    scope: Option<DefinitionCarryScope>,
}

/// The enclosing caller-visible request, its cache domain, its generation
/// snapshot and the analyzer that owns the request memos.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DefinitionCarryScope {
    request: u64,
    cache_domain: Option<u64>,
    generation: Option<(u64, u64)>,
    analyzer: u64,
}

impl DefinitionCarryScope {
    /// The scope of the current lookup, or None when nothing may be carried:
    /// no enclosing request, a quiet read verification, a request this
    /// analyzer's ledgers do not belong to, or an analyzer without a request
    /// memo identity.
    fn current(analyzer: &dyn IAnalyzer) -> Option<Self> {
        use crate::analyzer::i_analyzer::{
            current_generation_snapshot, current_outer_request, current_request_cache_domain,
            in_quiet_read_verification,
        };
        if in_quiet_read_verification() {
            return None;
        }
        let request = current_outer_request()?;
        if !analyzer
            .read_ledger_contexts()
            .iter()
            .any(|context| context.same_outer_request(&request))
        {
            return None;
        }
        let analyzer_id = analyzer.request_memo_owner_id();
        if analyzer_id == 0 {
            return None;
        }
        Some(Self {
            request: request.id(),
            cache_domain: current_request_cache_domain(),
            generation: current_generation_snapshot()
                .map(|snapshot| (snapshot.lineage_id(), snapshot.epoch())),
            analyzer: analyzer_id,
        })
    }
}

impl DefinitionLanguageCarry {
    /// Keep only states that may cross calls: each reusable fill replays its
    /// own build receipt and no outside owner can still fill it. Nothing is
    /// kept outside an enclosing request.
    fn admit(mut states: DefinitionLanguageStates, scope: Option<DefinitionCarryScope>) -> Self {
        if scope.is_none() {
            return Self::default();
        }
        states.retain(|_, state| state.fills_are_self_receipted() && state.can_carry());
        Self { states, scope }
    }

    /// The carried states, if they were built under `scope`; otherwise none.
    fn states_for(self, scope: Option<DefinitionCarryScope>) -> DefinitionLanguageStates {
        if scope.is_some() && self.scope == scope {
            self.states
        } else {
            DefinitionLanguageStates::default()
        }
    }

    /// Full weight of the carried states and their table, measured now.
    pub(crate) fn weigh(&self) -> usize {
        brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
            std::any::TypeId,
            Box<dyn DefinitionLanguageState>,
        )>(self.states.capacity())
            + self
                .states
                .values()
                .map(|state| {
                    state
                        .retention_bytes()
                        .expect("a self-receipted definition state can be weighed")
                })
                .sum::<usize>()
    }
}

/// Definition state a standalone prepared dispatch session keeps between its
/// calls. It is charged to the analyzer's retention budget in a region the
/// session owns, so pressure evicts it and the next call rebuilds it; dropping
/// the session releases the charge.
#[doc(hidden)]
#[derive(Default)]
pub struct RetainedDefinitionCarry {
    region:
        Option<brokk_bifrost_core::retention_budget::BudgetRegion<u8, DefinitionLanguageCarrySlot>>,
}

#[doc(hidden)]
pub struct DefinitionLanguageCarrySlot {
    carry: std::sync::Mutex<Option<DefinitionLanguageCarry>>,
    bytes: usize,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for DefinitionLanguageCarrySlot {
    fn retained_bytes(&self) -> usize {
        self.bytes
    }
}

impl RetainedDefinitionCarry {
    const KEY: u8 = 0;

    /// Weight admitted for the carry now held, or 0.
    pub(crate) fn retained_bytes(&self) -> usize {
        self.region
            .as_ref()
            .and_then(|region| region.get(&Self::KEY))
            .map_or(0, |slot| slot.bytes)
    }

    /// Take the held carry out of the budget for one call.
    pub(crate) fn take(&mut self) -> DefinitionLanguageCarry {
        let Some(region) = &self.region else {
            return DefinitionLanguageCarry::default();
        };
        let Some(slot) = region.get(&Self::KEY) else {
            return DefinitionLanguageCarry::default();
        };
        let carry = slot
            .carry
            .lock()
            .expect("definition carry slot poisoned")
            .take();
        region.invalidate(&Self::KEY);
        drop(slot);
        // Settle the retired charge before the call can admit a new one.
        region.run_pending_tasks();
        carry.unwrap_or_default()
    }

    /// Weigh a carry handed back by a call and admit it to the budget. Without
    /// a retention budget nothing is kept.
    pub(crate) fn retain(&mut self, analyzer: &dyn IAnalyzer, carry: DefinitionLanguageCarry) {
        if carry.states.is_empty() {
            return;
        }
        if self.region.is_none() {
            self.region = analyzer.snapshot_caches().map(|caches| {
                caches
                    .retention_budget()
                    .region("analysis.prepared_definition_carry", None)
            });
        }
        if let Some(region) = &self.region {
            let bytes = std::mem::size_of::<DefinitionLanguageCarrySlot>() + carry.weigh();
            drop(region.insert(
                Self::KEY,
                DefinitionLanguageCarrySlot {
                    carry: std::sync::Mutex::new(Some(carry)),
                    bytes,
                },
            ));
        }
    }
}

impl Drop for RetainedDefinitionCarry {
    fn drop(&mut self) {
        if let Some(region) = &self.region {
            region.invalidate_all();
            region.run_pending_tasks();
        }
    }
}

/// Language-owned mutable preparation must be measurable before retention.
/// The slot mutex supplies synchronization; language state only needs Send.
#[doc(hidden)]
pub trait DefinitionLanguageState: std::any::Any + Send {
    /// None explicitly refuses reusable retention until the language can weigh
    /// all its owned lookup state. No private or unaccounted cache is retained.
    fn retention_bytes(&self) -> Option<usize>;

    /// Every reusable fill records and replays its own build receipt. A state
    /// that says so may be carried between calls and must also be weighable
    /// (`retention_bytes` returns Some).
    fn fills_are_self_receipted(&self) -> bool {
        false
    }

    /// Whether retained allocations can still be mutated by outside owners.
    fn can_carry(&self) -> bool {
        true
    }
}

struct ScalarDefinitionMemoSlot {
    memo: std::sync::Mutex<Option<ScalarDefinitionMemo>>,
    bytes: usize,
}
impl ScalarDefinitionMemoSlot {
    fn new(memo: ScalarDefinitionMemo) -> Self {
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        Self {
            bytes: std::mem::size_of::<Self>().saturating_add(memo.retained_bytes()),
            memo: std::sync::Mutex::new(Some(memo)),
        }
    }
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for ScalarDefinitionMemoSlot {
    fn retained_bytes(&self) -> usize {
        self.bytes
    }
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for ScalarDefinitionMemo {
    /// Conservative: shared source/CodeUnit allocations are charged per handle.
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::hash::allocated_table_slot_bytes;
        let mut bytes = std::mem::size_of::<Self>();
        bytes += self
            .reads
            .as_ref()
            .map_or(0, |reads| reads.retained_bytes());
        bytes += allocated_table_slot_bytes::<(std::any::TypeId, Box<dyn DefinitionLanguageState>)>(
            self.language_state.capacity(),
        );
        bytes += self
            .language_state
            .values()
            .map(|state| {
                state
                    .retention_bytes()
                    .expect("admitted language state is weighed")
            })
            .sum::<usize>();
        bytes += allocated_table_slot_bytes::<(ProjectFile, Result<Arc<str>, String>)>(
            self.sources.capacity(),
        );
        bytes += self
            .sources
            .iter()
            .map(|(file, source)| {
                file.retained_bytes()
                    + match source {
                        Ok(source) => source.retained_bytes(),
                        Err(error) => error.retained_bytes(),
                    }
            })
            .sum::<usize>();
        bytes += allocated_table_slot_bytes::<((ProjectFile, Language), Option<Tree>)>(
            self.trees.capacity(),
        );
        bytes += self
            .trees
            .iter()
            .map(|((file, _), tree)| {
                file.retained_bytes()
                    + tree.as_ref().map_or(0, |tree| {
                        crate::analyzer::tree_sitter_analyzer::prepared_syntax_retained_bytes(
                            tree.root_node().end_byte(),
                        )
                    })
            })
            .sum::<usize>();
        bytes += allocated_table_slot_bytes::<(ProjectFile, Arc<Vec<usize>>)>(
            self.line_starts.capacity(),
        );
        bytes += self
            .line_starts
            .iter()
            .map(|(file, lines)| {
                file.retained_bytes()
                    + lines.as_ref().retained_bytes()
                    + 2 * std::mem::size_of::<usize>()
            })
            .sum::<usize>();
        bytes += allocated_table_slot_bytes::<(CodeUnit, Arc<Vec<CodeUnit>>)>(
            self.enclosing_owner_chains.capacity(),
        );
        bytes += self
            .enclosing_owner_chains
            .iter()
            .map(|(owner, chain)| {
                owner.retained_bytes()
                    + chain.as_ref().retained_bytes()
                    + 2 * std::mem::size_of::<usize>()
            })
            .sum::<usize>();
        bytes
    }
}

static NEXT_SCALAR_MEMO_LINEAGE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

#[cfg(any(test, feature = "test-support"))]
thread_local! { static SCALAR_CONTENT_GAP_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn with_scalar_content_gap_for_test<T>(f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            SCALAR_CONTENT_GAP_FOR_TEST.with(|active| active.set(false));
        }
    }
    SCALAR_CONTENT_GAP_FOR_TEST.with(|active| assert!(!active.replace(true)));
    let _reset = Reset;
    f()
}

struct ScalarDefinitionMemo {
    lineage: u64,
    reads: Option<super::common::RequestReadState>,
    language_state: HashMap<std::any::TypeId, Box<dyn DefinitionLanguageState>>,
    sources: HashMap<ProjectFile, Result<Arc<str>, String>>,
    trees: HashMap<(ProjectFile, Language), Option<Tree>>,
    line_starts: HashMap<ProjectFile, Arc<Vec<usize>>>,
    enclosing_owner_chains: HashMap<CodeUnit, Arc<Vec<CodeUnit>>>,
}

impl<'a> ScalarCallTargetSession<'a> {
    fn take_memo(&self, file: &ProjectFile) -> Option<ScalarDefinitionMemo> {
        let region = self.memos.as_ref()?;
        let slot = region.get(file)?;
        let value = slot.memo.lock().expect("scalar memo slot poisoned").take();
        region.invalidate(file);
        drop(slot);
        // Settle the invalidated entry before the mutable batch starts, so
        // re-admission cannot overlap the retired allocation's byte charge.
        region.run_pending_tasks();
        value
    }

    fn retain_completed_memo(
        &mut self,
        file: ProjectFile,
        completed: Option<ScalarDefinitionMemo>,
        reads: Option<super::common::RequestReadState>,
    ) {
        let (Some(mut memo), Some(reads)) = (completed, reads) else {
            // A rolled-back capture cannot lend mutated preparation without
            // the reads that justify it, even within this request.
            return;
        };
        if memo
            .language_state
            .values()
            .any(|state| state.retention_bytes().is_none())
        {
            return;
        }
        memo.reads = Some(reads);
        if self.memos.is_none() {
            self.memos = self.analyzer.snapshot_caches().map(|caches| {
                caches
                    .retention_budget()
                    .region("analysis.scalar_definition_memos", None)
            });
        }
        if let Some(region) = &self.memos {
            drop(region.insert(file, ScalarDefinitionMemoSlot::new(memo)));
        }
    }

    pub(crate) fn retained_reads_lineage(&self, file: &ProjectFile) -> Option<u64> {
        if self.disabled {
            return None;
        }
        let slot = self.memos.as_ref()?.get(file)?;
        let guard = slot.memo.lock().expect("scalar memo slot poisoned");
        guard
            .as_ref()
            .filter(|memo| memo.reads.is_some())
            .map(|memo| memo.lineage)
    }

    pub(crate) fn replay_retained_reads(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        lineage: u64,
    ) -> bool {
        if self.disabled {
            return false;
        }
        let Some(slot) = self.memos.as_ref().and_then(|region| region.get(file)) else {
            return false;
        };
        let guard = slot.memo.lock().expect("scalar memo slot poisoned");
        let Some(memo) = guard.as_ref().filter(|memo| memo.lineage == lineage) else {
            return false;
        };
        let Some(reads) = memo.reads.as_ref() else {
            return false;
        };
        reads.replay(analyzer);
        true
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn retains_selected_operation(&self) -> bool {
        self.resolver
            .as_ref()
            .is_some_and(|resolver| resolver.retains_selected_operation())
    }

    pub(crate) fn make_file_operation_dormant(&mut self) {
        if let Some(resolver) = &mut self.resolver {
            resolver.make_file_operation_dormant();
        }
        if self.reset_stale_at_dormancy {
            debug_assert!(self.disabled && self.resolver.is_none());
            self.initialized = false;
            self.disabled = false;
            self.reset_stale_at_dormancy = false;
        }
    }

    pub(crate) fn expand_imported_external_callee(
        &mut self,
        file: &ProjectFile,
        callee_text: &str,
        site: Option<&crate::analyzer::languages::ExternalCalleeSite<'_>>,
    ) -> Result<
        Option<crate::analyzer::languages::ImportedExternalCallee>,
        crate::analyzer::read_ledger::DerivationExecutionCause,
    > {
        // A session that has not resolved a batch (or was reset after one)
        // still holds one operation for this call's expansion and refinement.
        self.ensure_resolver(file, None);
        match self.resolver.as_deref_mut() {
            Some(resolver) => {
                resolver.expand_imported_external_callee(self.analyzer, file, callee_text, site)
            }
            None => language_support_for_hook(file.language(), "expand_imported_external_callee")
                .map_or(Ok(None), |support| {
                    support.expand_imported_external_callee(self.analyzer, file, callee_text, site)
                }),
        }
    }
    pub(crate) fn new(analyzer: &'a dyn IAnalyzer) -> Self {
        Self {
            analyzer,
            resolver: None,
            initialized: false,
            disabled: false,
            reset_stale_at_dormancy: false,
            #[cfg(any(test, feature = "test-support"))]
            resolver_wrapper: None,
            memos: None,
            language_carry: None,
        }
    }

    /// Lend carried language state to the next lookups of this session.
    pub(crate) fn install_language_carry(&mut self, carry: DefinitionLanguageCarry) {
        self.language_carry = Some(carry);
    }

    /// Return the carried language state, empty when a lookup dropped it.
    pub(crate) fn take_language_carry(&mut self) -> Option<DefinitionLanguageCarry> {
        self.language_carry.take()
    }

    pub(crate) fn release_before_store_read(&mut self) {
        if let Some(resolver) = &mut self.resolver {
            resolver.release_before_store_read();
        }
    }

    pub(crate) fn with_dependent_dispatch(
        &mut self,
        continuation: &mut DependentDispatchContinuation<'_>,
    ) -> brokk_bifrost_store_api::error::Result<()> {
        match self.resolver.as_deref_mut() {
            Some(resolver) => resolver.with_dependent_dispatch(continuation),
            None => {
                continuation(None, &mut independent_external_class_call_identity);
                Ok(())
            }
        }
    }

    pub(crate) fn enter_dependent_read_frame(
        &self,
    ) -> brokk_bifrost_store_api::error::Result<Option<OperationReadFrame<'_>>> {
        match self.resolver.as_deref() {
            Some(resolver) => resolver.enter_dependent_read_frame(),
            None => Ok(None),
        }
    }

    pub(crate) fn is_active(&self) -> bool {
        self.resolver.is_some()
    }

    /// Create the language's batch resolver the first time the session needs
    /// one. A session reset by a rejected receipt starts uninitialized again.
    fn ensure_resolver(&mut self, file: &ProjectFile, cancellation: Option<&CancellationToken>) {
        if self.initialized {
            return;
        }
        self.resolver =
            language_support_for_hook(language_for_file(file), "definition_batch_resolver")
                .and_then(|support| support.definition_batch_resolver(self.analyzer, cancellation));
        #[cfg(any(test, feature = "test-support"))]
        if let Some(wrapper) = &mut self.resolver_wrapper {
            self.resolver = self.resolver.take().map(wrapper);
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            self.resolver = self
                .resolver
                .take()
                .map(test_support::wrap_selected_definition_fault);
        }
        self.initialized = true;
        if let Some(resolver) = &mut self.resolver {
            resolver.retain_file_operation();
        } else {
            self.disabled = true;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resolve(
        &mut self,
        token: QueryToken<'_>,
        requests: Vec<DefinitionLookupRequest>,
        file: ProjectFile,
        source: Arc<str>,
        primary_tree: &Tree,
        cancellation: Option<&CancellationToken>,
    ) -> Vec<CallTargetLookupOutcome> {
        self.resolve_impl(
            token,
            requests,
            file,
            source,
            primary_tree,
            cancellation,
            None,
        )
    }

    /// [`Self::resolve`] with a deferred copy of this call's own build receipt.
    ///
    /// The scalar memo's per-call receipt is cumulative: it replays every
    /// earlier call's reads before building. A consumer that wants to stand in
    /// for one cold lookup cannot replay that union (#16206, #16417). Capture
    /// the build in its own deferred receipt, then replay that exact marginal
    /// receipt into the enclosing scalar capture so the retained memo keeps its
    /// existing dependency set. The returned copy is the one a consumer may
    /// replay; `reused_retained_memo_state` says whether the build could use
    /// memo state whose own reads are not in that copy.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resolve_with_binding_receipt(
        &mut self,
        token: QueryToken<'_>,
        requests: Vec<DefinitionLookupRequest>,
        file: ProjectFile,
        source: Arc<str>,
        primary_tree: &Tree,
        cancellation: Option<&CancellationToken>,
        binding: &mut Option<CallTargetLookupReceipt>,
    ) -> Vec<CallTargetLookupOutcome> {
        *binding = None;
        self.resolve_impl(
            token,
            requests,
            file,
            source,
            primary_tree,
            cancellation,
            Some(binding),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_impl(
        &mut self,
        token: QueryToken<'_>,
        requests: Vec<DefinitionLookupRequest>,
        file: ProjectFile,
        source: Arc<str>,
        primary_tree: &Tree,
        cancellation: Option<&CancellationToken>,
        binding: Option<&mut Option<CallTargetLookupReceipt>>,
    ) -> Vec<CallTargetLookupOutcome> {
        let analyzer = self.analyzer;
        let memo_file = file.clone();
        let memo = std::cell::RefCell::new(self.take_memo(&memo_file));
        let existing_lineage = memo
            .borrow()
            .as_ref()
            .and_then(|memo| memo.reads.as_ref().map(|_| memo.lineage));
        let previous = memo
            .borrow_mut()
            .as_mut()
            .and_then(|memo| memo.reads.take());
        let reused_retained_memo_state = previous.is_some();
        let ((outcomes, completed), reads) = super::common::capture_mutable_memo_reads(
            super::common::QueryMemoOwner::ScalarDefinition,
            analyzer,
            self,
            previous.as_ref(),
            |session| {
                memo.borrow_mut().take();
                // A rolled-back capture may have filled carried entries from
                // reads it does not publish; keep none of them.
                if let Some(carry) = &mut session.language_carry {
                    *carry = DefinitionLanguageCarry::default();
                }
            },
            |session| {
                let build = |session: &mut Self| {
                    #[cfg(any(test, feature = "test-support"))]
                    SCALAR_CONTENT_GAP_FOR_TEST.with(|active| {
                        if active.get() {
                            analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::ProofStopped {
                                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content("not_found"),
                                scope: crate::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                            });
                        }
                    });
                    session.resolve_with_memo(
                        token,
                        requests,
                        file,
                        source,
                        primary_tree,
                        cancellation,
                        memo.borrow_mut().take(),
                    )
                };
                match binding {
                    None => build(session),
                    Some(slot) => {
                        let (answer, receipt) =
                            crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                                analyzer,
                                || build(session),
                            );
                        // The retained scalar memo must keep the dependency set
                        // it had before this split. The sidecar keeps the same
                        // receipt deferred from its consumer's point of view.
                        receipt.replay(analyzer);
                        *slot = Some(CallTargetLookupReceipt {
                            receipt,
                            reused_retained_memo_state,
                        });
                        answer
                    }
                }
            },
        );
        let completed = completed.map(|mut memo| {
            memo.lineage = existing_lineage.unwrap_or_else(|| {
                let lineage =
                    NEXT_SCALAR_MEMO_LINEAGE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                assert_ne!(lineage, 0, "scalar memo lineage exhausted");
                lineage
            });
            memo
        });
        self.retain_completed_memo(memo_file, completed, reads);
        outcomes
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_with_memo(
        &mut self,
        token: QueryToken<'_>,
        requests: Vec<DefinitionLookupRequest>,
        file: ProjectFile,
        source: Arc<str>,
        primary_tree: &Tree,
        cancellation: Option<&CancellationToken>,
        memo: Option<ScalarDefinitionMemo>,
    ) -> (Vec<CallTargetLookupOutcome>, Option<ScalarDefinitionMemo>) {
        let _timing = profiling::scope("get_definition::resolve_call_target_batch");
        // A scalar demand can carry the file pool's announced callees.
        // Keep their existing shared precompute and per-point resolution.
        let analyzer = self.analyzer;
        self.ensure_resolver(&file, cancellation);
        if self.disabled
            && let Some(carry) = self.language_carry.take()
        {
            let (outcomes, carry) = resolve_call_target_batch_with_language_carry(
                analyzer,
                token,
                requests,
                file,
                source,
                Some(primary_tree.clone()),
                cancellation,
                carry,
            );
            self.language_carry = Some(carry);
            return (outcomes, None);
        }
        if self.disabled {
            return (
                resolve_call_target_batch_with_source_tree(
                    analyzer,
                    token,
                    requests,
                    file,
                    source,
                    Some(primary_tree.clone()),
                    cancellation,
                ),
                None,
            );
        }
        // Request guards are recreated on demand; only the context's owned
        // memo state survives. The bounded reader's incomplete-read flag is
        // request-local too. A QueryToken must never borrow an owned guard
        // in the same struct, nor be extended beyond its actual scope.
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut context = DefinitionBatchContext::new(analyzer, scope.token());
        if let Some(memo) = memo {
            context.language_state = memo.language_state;
            context.sources = memo.sources;
            context.trees = memo.trees;
            context.line_starts = memo.line_starts;
            context.enclosing_owner_chains = memo.enclosing_owner_chains;
        }
        // A shared request session can cross artifact windows. Each batch
        // supplies its exact primary input, including its parse configuration.
        context.sources.insert(file.clone(), Ok(source));
        context.primary_source_tree = Some((file.clone(), primary_tree.clone()));
        let _deadline = cancellation
            .map(|cancellation| AnalyzerQueryScope::with_cancellation(analyzer, cancellation));
        record_definition_batch_probe_reads(analyzer, &mut context, &requests);
        let outcomes = resolve_call_target_requests(
            analyzer,
            token,
            &mut context,
            requests,
            cancellation,
            self.resolver
                .as_mut()
                .map(|batch| batch.as_mut() as &mut dyn DefinitionBatchResolver<'a>),
        );
        // Release any reader that excludes other store access at the lookup
        // boundary, before the caller expands targets or starts another lookup.
        self.release_before_store_read();
        let errors = [scope.store_error(), context.read_scope.store_error()];
        let typed_stale = |error: &crate::analyzer::store::StoreError| {
            error.is_stale_resolution() || error.is_stale_generation()
        };
        let has_diagnostic = |kind: &str| {
            outcomes.iter().any(|outcome| {
                outcome
                    .outcome
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.kind == kind)
            })
        };
        let stale = errors.iter().flatten().any(typed_stale) || has_diagnostic("native_stale");
        // Staleness invalidates this selected operation. The next file borrow
        // must open and revalidate a fresh operation, never retry this lookup.
        // Store errors stay sticky: #15941 tracks preserving their typed kind
        // across native diagnostics, which currently carry only strings.
        // Generic does not prove a per-file failure; an unclassified error
        // must keep the session disabled, fail-closed and reported incomplete.
        // Cancellation is request-wide. Either sticky condition wins over stale.
        let sticky = cancellation.is_some_and(CancellationToken::is_cancelled)
            || errors.iter().flatten().any(|error| !typed_stale(error))
            || has_diagnostic("native_store_error");
        if sticky || stale {
            self.reset_stale_at_dormancy = stale && !sticky;
            self.disabled = true;
            self.resolver = None;
            return (outcomes, None);
        }
        (outcomes, Some(context.take_scalar_memo(file)))
    }
}

impl Drop for ScalarCallTargetSession<'_> {
    fn drop(&mut self) {
        self.resolver = None;
        if let Some(region) = &self.memos {
            region.invalidate_all();
        }
    }
}

impl DefinitionDispatchSession for ScalarCallTargetSession<'_> {
    fn retained_reads_lineage(&self, file: &ProjectFile) -> Option<u64> {
        ScalarCallTargetSession::retained_reads_lineage(self, file)
    }
    fn replay_retained_reads(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        lineage: u64,
    ) -> bool {
        ScalarCallTargetSession::replay_retained_reads(self, analyzer, file, lineage)
    }

    fn resolve(
        &mut self,
        token: QueryToken<'_>,
        requests: Vec<DefinitionLookupRequest>,
        file: ProjectFile,
        source: Arc<str>,
        primary_tree: &Tree,
        cancellation: Option<&CancellationToken>,
    ) -> Vec<CallTargetLookupOutcome> {
        ScalarCallTargetSession::resolve(
            self,
            token,
            requests,
            file,
            source,
            primary_tree,
            cancellation,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_with_binding_receipt(
        &mut self,
        token: QueryToken<'_>,
        requests: Vec<DefinitionLookupRequest>,
        file: ProjectFile,
        source: Arc<str>,
        primary_tree: &Tree,
        cancellation: Option<&CancellationToken>,
        binding: &mut Option<CallTargetLookupReceipt>,
    ) -> Vec<CallTargetLookupOutcome> {
        ScalarCallTargetSession::resolve_with_binding_receipt(
            self,
            token,
            requests,
            file,
            source,
            primary_tree,
            cancellation,
            binding,
        )
    }

    fn expand_imported_external_callee(
        &mut self,
        file: &ProjectFile,
        callee_text: &str,
        site: Option<&crate::analyzer::languages::ExternalCalleeSite<'_>>,
    ) -> Result<
        Option<crate::analyzer::languages::ImportedExternalCallee>,
        crate::analyzer::read_ledger::DerivationExecutionCause,
    > {
        ScalarCallTargetSession::expand_imported_external_callee(self, file, callee_text, site)
    }

    fn release_before_store_read(&mut self) {
        ScalarCallTargetSession::release_before_store_read(self);
    }
    fn with_dependent_dispatch(
        &mut self,
        continuation: &mut DependentDispatchContinuation<'_>,
    ) -> crate::analyzer::store::Result<()> {
        ScalarCallTargetSession::with_dependent_dispatch(self, continuation)
    }
    fn make_file_operation_dormant(&mut self) {
        ScalarCallTargetSession::make_file_operation_dormant(self);
    }
    #[cfg(any(test, feature = "test-support"))]
    fn retains_selected_operation(&self) -> bool {
        ScalarCallTargetSession::retains_selected_operation(self)
    }
}

impl super::call_conversion::ConversionMacroResolver for ScalarCallTargetSession<'_> {
    fn prepare_conversion_proofs(
        &mut self,
        file: &ProjectFile,
        cancellation: &CancellationToken,
    ) -> crate::analyzer::store::Result<()> {
        self.ensure_resolver(file, Some(cancellation));
        match self.resolver.as_deref_mut() {
            Some(resolver) => resolver.prepare_conversion_proofs(cancellation),
            None => Ok(()),
        }
    }

    fn standard_macro_identity(
        &mut self,
        file: &ProjectFile,
        syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
        token: QueryToken<'_>,
        cancellation: &CancellationToken,
        budget: &mut crate::analyzer::semantic::SemanticBudget,
    ) -> Result<
        Option<brokk_bifrost_rust::macro_matcher::StandardMacroIdentity>,
        crate::analyzer::semantic::SemanticBudgetExceeded,
    > {
        self.ensure_resolver(file, Some(cancellation));
        match self.resolver.as_deref_mut() {
            Some(resolver) => {
                // Conversion memos and source-only proofs need no selection.
                // This owner opens its one operation on the first real borrow.
                if let Err(error) = resolver.prepare_conversion_proofs(cancellation) {
                    let reason = if error.is_cancelled() {
                        cancellation.cancel();
                        crate::analyzer::QueryReadIncomplete::Cancelled
                    } else {
                        crate::analyzer::QueryReadIncomplete::StoreFailure(error)
                    };
                    crate::analyzer::i_analyzer::record_current_query_incomplete(reason);
                    return Ok(None);
                }
                resolver.standard_macro_identity(file, syntax, token, cancellation, budget)
            }
            None => Ok(None),
        }
    }
}

/// Pure source preparation. Its exact bytes guard against reuse across edits.
/// Language definition-tree hooks still decide how to use the primary tree.
pub struct PreparedDefinitionSource {
    source: Arc<str>,
    tree: Tree,
    line_starts: Arc<Vec<usize>>,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for PreparedDefinitionSource {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + crate::analyzer::tree_sitter_analyzer::prepared_syntax_retained_bytes(
                self.source.len(),
            )
            + brokk_bifrost_core::hash::allocated_vec_slot_bytes(&self.line_starts)
            + 4 * std::mem::size_of::<usize>()
    }
}

impl PreparedDefinitionSource {
    pub(crate) fn new(source: Arc<str>, tree: Tree) -> Self {
        #[cfg(any(test, feature = "test-support"))]
        test_support::count_preparation_work(0, 0, 1);
        let line_starts = Arc::new(compute_line_starts(&source));
        Self {
            source,
            tree,
            line_starts,
        }
    }

    /// Prepare the same definition-tree hook used by the cold batch.
    /// Callers must capture and replay reads from this operation.
    #[doc(hidden)]
    pub fn for_occurrences(
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: Arc<str>,
    ) -> Option<Self> {
        let scope = AnalyzerQueryScope::new(analyzer);
        let language = language_for_file(file);
        let tree = language_support_for_hook(language, "definition_tree")?.definition_tree(
            analyzer,
            scope.token(),
            file,
            language,
            &source,
            None,
        )?;
        Some(Self::new(source, tree))
    }

    pub(crate) fn source(&self) -> &Arc<str> {
        &self.source
    }
}

fn assert_prepared_source_matches(prepared: &PreparedDefinitionSource, source: &Arc<str>) {
    #[cfg(any(test, feature = "test-support"))]
    test_support::count_source_validation_bytes(0);
    assert!(
        Arc::ptr_eq(&prepared.source, source) && prepared.source.len() == source.len(),
        "definition preparation must match exact source identity"
    );
}

pub fn resolve_call_target_batch_with_source(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    cancellation: Option<&CancellationToken>,
) -> Vec<CallTargetLookupOutcome> {
    resolve_call_target_batch_with_source_tree(
        analyzer,
        token,
        requests,
        file,
        source,
        None,
        cancellation,
    )
}

/// Resolve against an exact source and its primary parser tree. Language hooks
/// retain ownership of any transformed definition tree, such as Python's
/// stitched tree; an embedded call tree is not a primary source tree.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_call_target_batch_with_source_tree(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    primary_tree: Option<Tree>,
    cancellation: Option<&CancellationToken>,
) -> Vec<CallTargetLookupOutcome> {
    resolve_call_target_batch_with_preparation(
        analyzer,
        token,
        requests,
        file,
        source,
        primary_tree,
        None,
        cancellation,
    )
}

/// [`resolve_call_target_batch_with_source_tree`] for a language without a
/// batch resolver, seeded with language state carried from earlier lookups of
/// the same prepared dispatch session.
///
/// A carried state is reused only when every reusable fill in it replays its
/// own build receipt, so a later lookup inherits the reads of exactly the
/// entries it uses and never the reads of unrelated earlier lookups. Its
/// weight must be known before it may be held. A cancelled lookup, a store
/// error or a failed native operation may leave partial fills behind, so the
/// whole carry is dropped then. Stable incomplete answers keep it: replaying
/// such an entry records what a fresh build of it would record.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_call_target_batch_with_language_carry(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    primary_tree: Option<Tree>,
    cancellation: Option<&CancellationToken>,
    carry: DefinitionLanguageCarry,
) -> (Vec<CallTargetLookupOutcome>, DefinitionLanguageCarry) {
    #[cfg(any(test, feature = "test-support"))]
    test_support::count_resolver_batch();
    let _scope = profiling::scope("get_definition::resolve_call_target_batch");
    match language_support_for_hook(
        language_for_file(&file),
        "resolve_definition_call_target_batch_with_carry",
    ) {
        Some(support) => {
            let mut reuse = crate::analyzer::reuse_verdict::ReuseVerdict::Content;
            let resolved = support.resolve_definition_call_target_batch_with_carry(
                analyzer,
                token,
                requests,
                file,
                source,
                primary_tree,
                cancellation,
                carry,
                &mut reuse,
            );
            // As in the uncarried batch, the hook's verdict joins the
            // current captures.
            analyzer.join_reuse_verdict(reuse);
            resolved
        }
        None => resolve_generic_call_target_batch_with_carry(
            analyzer,
            token,
            requests,
            file,
            source,
            primary_tree,
            cancellation,
            carry,
        ),
    }
}

/// The generic call-target driver seeded with carried language state; see
/// [`resolve_call_target_batch_with_language_carry`].
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn resolve_generic_call_target_batch_with_carry(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    primary_tree: Option<Tree>,
    cancellation: Option<&CancellationToken>,
    carry: DefinitionLanguageCarry,
) -> (Vec<CallTargetLookupOutcome>, DefinitionLanguageCarry) {
    let carry_scope = DefinitionCarryScope::current(analyzer);
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut context = DefinitionBatchContext::new(analyzer, scope.token());
    context.language_state = carry.states_for(carry_scope);
    prepare_call_target_context(
        &mut context,
        &requests,
        file.clone(),
        source,
        primary_tree,
        None,
        cancellation,
    );
    let outcomes = resolve_generic_call_target_with_context(
        analyzer,
        token,
        &mut context,
        requests,
        &file,
        cancellation,
    );
    let failed = cancellation.is_some_and(CancellationToken::is_cancelled)
        || scope.store_error().is_some()
        || context.read_scope.store_error().is_some()
        || outcomes.iter().any(|outcome| {
            outcome
                .outcome
                .diagnostics
                .iter()
                .any(|diagnostic| super::common::is_native_operation_failure(&diagnostic.kind))
        });
    let states = std::mem::take(&mut context.language_state);
    let carry = if failed {
        DefinitionLanguageCarry::default()
    } else {
        DefinitionLanguageCarry::admit(states, carry_scope)
    };
    (outcomes, carry)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_call_target_batch_with_preparation(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    primary_tree: Option<Tree>,
    preparation: Option<&PreparedDefinitionSource>,
    cancellation: Option<&CancellationToken>,
) -> Vec<CallTargetLookupOutcome> {
    #[cfg(any(test, feature = "test-support"))]
    test_support::count_resolver_batch();
    if let Some(prepared) = preparation {
        assert_prepared_source_matches(prepared, &source);
    }
    let primary_tree = preparation
        .map(|prepared| prepared.tree.clone())
        .or(primary_tree);
    let _scope = profiling::scope("get_definition::resolve_call_target_batch");
    if profiling::enabled() {
        profiling::note(format!("request_count={}", requests.len()));
    }
    match language_support_for_hook(
        language_for_file(&file),
        "resolve_definition_call_target_batch",
    ) {
        Some(support) => {
            let mut reuse = crate::analyzer::reuse_verdict::ReuseVerdict::Content;
            let outcomes = support.resolve_definition_call_target_batch(
                analyzer,
                token,
                requests,
                file,
                source,
                primary_tree,
                preparation,
                cancellation,
                &mut reuse,
            );
            // The lookup outcomes cannot carry a verdict; it joins the current
            // captures, where the hook's ambient marks went.
            analyzer.join_reuse_verdict(reuse);
            outcomes
        }
        None => resolve_generic_call_target_batch(
            analyzer,
            token,
            requests,
            file,
            source,
            primary_tree,
            preparation,
            cancellation,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_call_target_context(
    context: &mut DefinitionBatchContext<'_, '_>,
    requests: &[DefinitionLookupRequest],
    file: ProjectFile,
    source: Arc<str>,
    primary_tree: Option<Tree>,
    preparation: Option<&PreparedDefinitionSource>,
    _cancellation: Option<&CancellationToken>,
) {
    #[cfg(any(test, feature = "test-support"))]
    {
        let mut reuse = crate::analyzer::reuse_verdict::ReuseVerdict::Content;
        context.native_points =
            language_support_for_hook(language_for_file(&file), "native_point_batch").and_then(
                |support| {
                    support.native_point_batch(
                        context.analyzer,
                        file.clone(),
                        Arc::clone(&source),
                        _cancellation,
                        &mut reuse,
                    )
                },
            );
        // The batch context cannot carry a verdict; it joins the current
        // captures, where the hook's ambient mark went.
        context.analyzer.join_reuse_verdict(reuse);
    }
    if let Some(prepared) = preparation {
        assert_prepared_source_matches(prepared, &source);
        context
            .line_starts
            .insert(file.clone(), Arc::clone(&prepared.line_starts));
    }
    context.sources.insert(file.clone(), Ok(source));
    context.primary_source_tree = primary_tree.map(|tree| (file.clone(), tree));
    debug_assert!(
        requests.iter().all(|request| request.file == file),
        "one call-target source batch must contain requests for that source file"
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_generic_call_target_batch(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    primary_tree: Option<Tree>,
    preparation: Option<&PreparedDefinitionSource>,
    cancellation: Option<&CancellationToken>,
) -> Vec<CallTargetLookupOutcome> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut context = DefinitionBatchContext::new(analyzer, scope.token());
    prepare_call_target_context(
        &mut context,
        &requests,
        file.clone(),
        source,
        primary_tree,
        preparation,
        cancellation,
    );

    resolve_generic_call_target_with_context(
        analyzer,
        token,
        &mut context,
        requests,
        &file,
        cancellation,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_generic_call_target_with_context<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    requests: Vec<DefinitionLookupRequest>,
    file: &ProjectFile,
    cancellation: Option<&CancellationToken>,
) -> Vec<CallTargetLookupOutcome> {
    // C/C++ call targets are navigation answers: one call names a declaration
    // whose defining body the link-unit selection has to choose, so the
    // request runs the navigation route and reports what that selection could
    // not prove.
    if language_for_file(file) == Language::Cpp {
        return resolve_navigation_requests(
            analyzer,
            token,
            context,
            requests,
            NavigationOperation::Definition,
            cancellation,
        )
        .into_iter()
        // The gap is on enclosing captures; cached C++ sibling dispatches replay their prefetch receipt in call_relations.
        .map(|(navigation, _)| CallTargetLookupOutcome {
            source_member_evidence: navigation.evidence.source_member_evidence,
            fixed_array_source: navigation.evidence.fixed_array_source,
            native_resolution: navigation.evidence.native_resolution,
            model_member_selection: navigation.evidence.model_member_selection,
            authority: navigation.evidence.authority,
            call_application: navigation.evidence.call_application,
            dispatch_extensibility: navigation.evidence.dispatch_extensibility,
            exact_external_call: navigation.evidence.exact_external_call,
            external_callee_identity: navigation.evidence.external_callee_identity,
            selection_callable: navigation.evidence.selection_callable,
            binding_external_call: navigation.evidence.binding_external_call,
            structure_unavailable: navigation.structure_unavailable,
            unproven_link_unit: navigation.unproven_link_unit,
            truncated: navigation.truncated,
            outcome: DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                modeled_definitions: navigation.modeled_definitions,
                status: navigation.status,
                reference: navigation.reference,
                definitions: navigation
                    .targets
                    .into_iter()
                    .map(|target| target.code_unit)
                    .collect(),
                lexical_definition: navigation.lexical_definition,
                diagnostics: navigation.diagnostics,
            },
        })
        .collect();
    }

    // Every other language takes one route, and it keeps whatever its resolver
    // proved. Nothing here enumerates the languages that publish evidence:
    // that list existed, and it silently flattened Ruby's boundary proof to
    // `None` for as long as Ruby was absent from it (#3459, #3496).
    //
    // A call-target batch names what it probes once, up front, and lets each
    // resolver's own reads land on the ambient ledger, rather than running the
    // definition route's per-request capture. The difference is visible:
    // `publish_definition_reads` trades a resolved request's speculative index
    // probes for its declarations' fact digests, and for an edited callee that
    // turns the caller's unit from an exact file dependency into a
    // whole-language scope dependency (`read_ledger_verification::
    // an_edited_callee_invalidates_the_callees_unit`). The caller's deadline
    // still reaches the reads below, which is what the discarded route
    // contributed.
    let _deadline = cancellation
        .map(|cancellation| AnalyzerQueryScope::with_cancellation(analyzer, cancellation));
    record_definition_batch_probe_reads(analyzer, context, &requests);
    let mut definition_batch = (!requests.is_empty())
        .then(|| {
            language_support_for_hook(language_for_file(file), "definition_batch_resolver")
                .and_then(|support| support.definition_batch_resolver(analyzer, cancellation))
        })
        .flatten();
    resolve_call_target_requests(
        analyzer,
        token,
        context,
        requests,
        cancellation,
        definition_batch
            .as_mut()
            .map(|batch| batch.as_mut() as &mut dyn DefinitionBatchResolver<'_>),
    )
}

/// Query-local setup, candidate-union, and answer rows.
#[doc(hidden)]
pub type SplitCallTargetBatch = (
    Vec<CallTargetLookupOutcome>,
    crate::analyzer::i_analyzer::QueryReadReceipt,
    crate::analyzer::i_analyzer::QueryReadReceipt,
);

/// Opt-in generic batch. Navigation routes require their own receipt split.
#[doc(hidden)]
pub fn resolve_generic_call_targets_with_receipts(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    cancellation: Option<&CancellationToken>,
) -> Option<SplitCallTargetBatch> {
    use crate::analyzer::i_analyzer::QueryReadReceipt;
    if language_for_file(&file) == Language::Cpp {
        return None;
    }
    let _deadline = cancellation.map(|c| AnalyzerQueryScope::with_cancellation(analyzer, c));
    let scope = AnalyzerQueryScope::new(analyzer);
    // The context owns a scope guard. Construct it outside the capture so
    // scopes close in stack order; its read-producing setup stays captured.
    let mut context = DefinitionBatchContext::new(analyzer, scope.token());
    let (mut batch, query_setup) = QueryReadReceipt::capture(analyzer, || {
        prepare_call_target_context(
            &mut context,
            &requests,
            file.clone(),
            source,
            None,
            None,
            cancellation,
        );
        record_definition_batch_probe_reads(analyzer, &mut context, &requests);
        (!requests.is_empty())
            .then(|| {
                language_support_for_hook(language_for_file(&file), "definition_batch_resolver")
                    .and_then(|support| support.definition_batch_resolver(analyzer, cancellation))
            })
            .flatten()
    });
    // Capture the entire request loop as one union: context memo hits cannot
    // replay independent per-candidate receipts.
    let answer = {
        resolve_call_target_requests_with_setup_receipt(
            analyzer,
            token,
            &mut context,
            requests,
            cancellation,
            batch
                .as_mut()
                .map(|b| b.as_mut() as &mut dyn DefinitionBatchResolver<'_>),
        )
    };
    let (_, setup) = QueryReadReceipt::capture(analyzer, || {
        query_setup.replay(analyzer);
        answer.setup_receipt.replay(analyzer);
    });
    Some((answer.outcomes, setup, answer.union_receipt))
}

#[doc(hidden)]
pub fn resolve_call_target_requests<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    requests: Vec<DefinitionLookupRequest>,
    cancellation: Option<&CancellationToken>,
    mut definition_batch: Option<&mut dyn DefinitionBatchResolver<'a>>,
) -> Vec<CallTargetLookupOutcome> {
    if let Some(batch) = definition_batch.as_mut() {
        batch.precompute(analyzer, context, &requests, cancellation);
    }
    resolve_precomputed_call_target_requests(
        analyzer,
        token,
        context,
        requests,
        cancellation,
        definition_batch,
    )
}

/// A batched answer and the receipt for shared precompute work. This carrier
/// exists independently of the rows: even an empty batch can have a setup gap.
/// Per-request work is deliberately not captured separately in a shared
/// DefinitionBatchContext; its memo hits cannot replay independent receipts.
#[doc(hidden)]
pub struct CallTargetBatchWithSetupReceipt {
    pub outcomes: Vec<CallTargetLookupOutcome>,
    pub setup_receipt: crate::analyzer::i_analyzer::QueryReadReceipt,
    pub union_receipt: crate::analyzer::i_analyzer::QueryReadReceipt,
}

#[doc(hidden)]
pub fn resolve_call_target_requests_with_setup_receipt<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    requests: Vec<DefinitionLookupRequest>,
    cancellation: Option<&CancellationToken>,
    mut definition_batch: Option<&mut dyn DefinitionBatchResolver<'a>>,
) -> CallTargetBatchWithSetupReceipt {
    let (_, setup_receipt) =
        crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
            if let Some(batch) = definition_batch.as_mut() {
                batch.precompute(analyzer, context, &requests, cancellation);
            }
        });
    let (outcomes, union_receipt) =
        crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
            resolve_precomputed_call_target_requests(
                analyzer,
                token,
                context,
                requests,
                cancellation,
                definition_batch,
            )
        });
    CallTargetBatchWithSetupReceipt {
        outcomes,
        setup_receipt,
        union_receipt,
    }
}

fn resolve_precomputed_call_target_requests<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    requests: Vec<DefinitionLookupRequest>,
    cancellation: Option<&CancellationToken>,
    mut definition_batch: Option<&mut dyn DefinitionBatchResolver<'a>>,
) -> Vec<CallTargetLookupOutcome> {
    requests
        .into_iter()
        .enumerate()
        .map(|(request_index, request)| {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return CallTargetLookupOutcome::from_resolution(
                    cancelled("call-target resolution was cancelled").into(),
                );
            }
            CallTargetLookupOutcome::from_resolution(
                resolve_one_mode::<WithDefinitionCallEvidence>(
                    analyzer,
                    token,
                    context,
                    request,
                    None,
                    cancellation,
                    None,
                    Some(request_index),
                    definition_batch
                        .as_mut()
                        .map(|batch| &mut **batch as &mut dyn DefinitionBatchResolver<'a>),
                ),
            )
        })
        .collect()
}

/// The consumer's interpretation of a focused definition request.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DefinitionLookupView {
    #[default]
    Ordinary,
    Occurrence,
}

#[doc(hidden)]
pub struct DefinitionBatchContext<'a: 'token, 'token> {
    #[cfg(any(test, feature = "test-support"))]
    pub native_points: Option<crate::analyzer::native_points::NativePointBatch>,
    #[doc(hidden)]
    pub analyzer: &'a dyn IAnalyzer,
    /// Proof that the batch's request scope is open for the batch's whole life
    /// (issue #2414 step 3).
    #[doc(hidden)]
    pub token: QueryToken<'token>,
    #[doc(hidden)]
    pub bounded_support: AnalyzerDefinitionLookup<'a>,
    #[doc(hidden)]
    pub language_state: HashMap<std::any::TypeId, Box<dyn DefinitionLanguageState>>,
    #[doc(hidden)]
    pub sources: HashMap<ProjectFile, Result<Arc<str>, String>>,
    trees: HashMap<(ProjectFile, Language), Option<Tree>>,
    primary_source_tree: Option<(ProjectFile, Tree)>,
    // Keep the existing allocation charge alive while batch-local tree clones use it.
    resident_prepared_syntax: Vec<Arc<crate::analyzer::tree_sitter_analyzer::PreparedSyntaxTree>>,
    #[doc(hidden)]
    pub line_starts: HashMap<ProjectFile, Arc<Vec<usize>>>,
    // Covers visibility construction as well as candidate lookup. Incomplete
    // reads stay visible after a nested cancelling scope closes.
    #[doc(hidden)]
    pub read_scope: AnalyzerQueryScope<'a>,
    #[doc(hidden)]
    pub enclosing_owner_chains: HashMap<CodeUnit, Arc<Vec<CodeUnit>>>,
    #[doc(hidden)]
    pub navigation_operation: Option<NavigationOperation>,
    #[doc(hidden)]
    pub exact_token_focus: bool,
    #[doc(hidden)]
    pub lookup_view: DefinitionLookupView,
}

impl<'a: 'token, 'token> DefinitionBatchContext<'a, 'token> {
    #[doc(hidden)]
    pub fn new(analyzer: &'a dyn IAnalyzer, token: QueryToken<'token>) -> Self {
        Self {
            analyzer,
            token,
            bounded_support: AnalyzerDefinitionLookup::new(analyzer, Language::None),
            #[cfg(any(test, feature = "test-support"))]
            native_points: None,
            language_state: HashMap::default(),
            sources: HashMap::default(),
            trees: HashMap::default(),
            primary_source_tree: None,
            resident_prepared_syntax: Vec::new(),
            line_starts: HashMap::default(),
            read_scope: AnalyzerQueryScope::new(analyzer),
            enclosing_owner_chains: HashMap::default(),
            navigation_operation: None,
            exact_token_focus: false,
            lookup_view: DefinitionLookupView::Ordinary,
        }
    }

    #[doc(hidden)]
    pub fn language_state<T: Default + DefinitionLanguageState>(&mut self) -> &mut T {
        let value: &mut dyn std::any::Any = self
            .language_state
            .entry(std::any::TypeId::of::<T>())
            .or_insert_with(|| Box::new(T::default()))
            .as_mut();
        value
            .downcast_mut::<T>()
            .expect("definition language state matches its type key")
    }

    #[doc(hidden)]
    pub fn language_state_ref<T: Default + DefinitionLanguageState>(&self) -> &T {
        let value: &dyn std::any::Any = self
            .language_state
            .get(&std::any::TypeId::of::<T>())
            .expect("definition language state was initialized")
            .as_ref();
        value
            .downcast_ref::<T>()
            .expect("definition language state matches its type key")
    }

    #[doc(hidden)]
    pub fn bounded_support(&self) -> &dyn BoundedDefinitionLookup {
        &self.bounded_support
    }

    #[doc(hidden)]
    pub fn source(&mut self, file: &ProjectFile) -> Result<Arc<str>, String> {
        self.sources
            .entry(file.clone())
            .or_insert_with(|| {
                let Some(source) = self.analyzer.indexed_source(file) else {
                    return Err(format!(
                        "selected source is not indexed for `{}`",
                        rel_path_string(file)
                    ));
                };
                if !self.analyzer.indexed_source_matches(file, &source) {
                    return Err(format!(
                        "selected source does not match the indexed generation for `{}`",
                        rel_path_string(file)
                    ));
                }
                Ok(Arc::<str>::from(source))
            })
            .clone()
    }

    #[doc(hidden)]
    pub fn tree(&mut self, file: &ProjectFile, language: Language, source: &str) -> Option<Tree> {
        self.trees
            .entry((file.clone(), language))
            .or_insert_with(|| {
                let support = language_support_for_hook(language, "definition_tree")?;
                let primary = self
                    .primary_source_tree
                    .as_ref()
                    .and_then(|(tree_file, tree)| {
                        (tree_file == file && language == language_for_file(file)).then_some(tree)
                    });
                if primary.is_none()
                    && let Some(prepared) = support.resident_prepared_definition_syntax(
                        self.analyzer,
                        file,
                        language,
                        source,
                    )
                {
                    let tree = prepared.tree().clone();
                    self.resident_prepared_syntax.push(prepared);
                    return Some(tree);
                }
                support.definition_tree(self.analyzer, self.token, file, language, source, primary)
            })
            .clone()
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_primary_tree_for_test(&mut self, file: ProjectFile, tree: Tree) {
        self.primary_source_tree = Some((file, tree));
    }

    fn take_scalar_memo(&mut self, primary_file: ProjectFile) -> ScalarDefinitionMemo {
        // Every scalar batch supplies its primary again. Retaining its ordinary
        // Rust clone would charge the whole native tree on every re-admission.
        // Borrow &mut self so read_scope keeps its lexical LIFO drop order
        // after any nested query scope guard such as _deadline.
        if language_for_file(&primary_file) == Language::Rust {
            let key = (primary_file, Language::Rust);
            if self.trees.get(&key).is_some_and(Option::is_some) {
                self.trees.remove(&key);
            }
        }
        ScalarDefinitionMemo {
            lineage: 0,
            reads: None,
            language_state: std::mem::take(&mut self.language_state),
            sources: std::mem::take(&mut self.sources),
            trees: std::mem::take(&mut self.trees),
            line_starts: std::mem::take(&mut self.line_starts),
            enclosing_owner_chains: std::mem::take(&mut self.enclosing_owner_chains),
        }
    }

    #[doc(hidden)]
    pub fn line_starts(&mut self, file: &ProjectFile, source: &str) -> Arc<Vec<usize>> {
        self.line_starts
            .entry(file.clone())
            .or_insert_with(|| Arc::new(compute_line_starts(source)))
            .clone()
    }

    /// Generalized, memoized version of the enclosing-owner-chain walk (see
    /// `common::enclosing_owner_chain`): `owner` plus every contiguous
    /// ancestor `accept` approves, stopping at the first rejection.
    ///
    /// The cache key is `owner` alone, not `(owner, accept)` — every caller
    /// today shares one predicate (C++'s `CodeUnit::is_class`). A second
    /// predicate reused through this same cache would silently return the
    /// first-cached chain for a given owner; give it a predicate-aware key
    /// before adding one.
    #[doc(hidden)]
    pub fn enclosing_owner_chain(
        &mut self,
        owner: CodeUnit,
        accept: impl Fn(&CodeUnit) -> bool,
    ) -> Arc<Vec<CodeUnit>> {
        let analyzer = self.analyzer;
        self.enclosing_owner_chains
            .entry(owner.clone())
            .or_insert_with(|| {
                Arc::new(
                    crate::analyzer::usages::common::enclosing_owner_chain(owner, |unit| {
                        analyzer.parent_of(unit)
                    })
                    .take_while(|unit| accept(unit))
                    .collect(),
                )
            })
            .clone()
    }
}

/// The reference site one request names, focused the way the language's own
/// resolver focuses it.
///
/// Stated once because two readers must agree on it by construction: the
/// resolver, which resolves the focused token, and the batch entry, which
/// records the index keys that token probes before any resolver can return
/// without probing. A second spelling of this in either place would record a
/// name the resolver never asked for and, worse, miss the one it did.
#[doc(hidden)]
pub fn focused_reference_site(
    context: &mut DefinitionBatchContext<'_, '_>,
    request: &DefinitionLookupRequest,
    language: Language,
    source: &str,
    tree: Option<&Tree>,
) -> Result<ResolvedReferenceSite, String> {
    let _scope = profiling::scope("get_definition::reference_site");
    let line_starts = context.line_starts(&request.file, source);
    let site = resolve_reference_site_with_line_starts(
        &request.as_source_location(),
        source,
        &line_starts,
        tree.map(Tree::root_node),
    )?;
    Ok(match tree {
        Some(tree) => match language_support_for_hook(language, "definition_site_for_focus") {
            Some(support) => support.definition_site_for_focus(
                site,
                tree,
                source,
                request.start_byte,
                request.end_byte,
            ),
            None => site,
        },
        None => site,
    })
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn resolve_one_with_evidence<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    request: DefinitionLookupRequest,
    operation: Option<NavigationOperation>,
    cancellation: Option<&CancellationToken>,
    go_session: Option<&ResolutionSession>,
    definition_batch: Option<&mut dyn DefinitionBatchResolver<'a>>,
) -> DefinitionResolution {
    resolve_one_mode::<WithDefinitionCallEvidence>(
        analyzer,
        token,
        context,
        request,
        operation,
        cancellation,
        go_session,
        None,
        definition_batch,
    )
}

/// Resolve one request. `request_index` is the request's position in the batch
/// that was given to [`DefinitionBatchResolver::precompute`]; only the batch
/// loop supplies it, so a request can never take a sibling's precomputed slot.
#[allow(clippy::too_many_arguments)]
fn resolve_one_mode<'a, M: DefinitionMode>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    request: DefinitionLookupRequest,
    operation: Option<NavigationOperation>,
    cancellation: Option<&CancellationToken>,
    go_session: Option<&ResolutionSession>,
    request_index: Option<usize>,
    definition_batch: Option<&mut dyn DefinitionBatchResolver<'a>>,
) -> DefinitionResolution {
    // A nested function cannot be called by another entry point, so raw
    // outcomes cannot bypass the request's operational completion fold.
    fn resolve_one_inner<'a, M: DefinitionMode>(
        analyzer: &'a dyn IAnalyzer,
        token: QueryToken<'_>,
        context: &mut DefinitionBatchContext<'a, '_>,
        request: DefinitionLookupRequest,
        operation: Option<NavigationOperation>,
        cancellation: Option<&CancellationToken>,
        go_session: Option<&ResolutionSession>,
        request_index: Option<usize>,
        definition_batch: Option<&mut dyn DefinitionBatchResolver<'a>>,
    ) -> DefinitionResolution {
        let _scope = profiling::scope("get_definition::resolve_one");
        brokk_bifrost_core::profile_count!("resolve_one.calls", 1);
        context.navigation_operation = operation;
        let language = language_for_file(&request.file);
        context.bounded_support.set_language(language);
        if profiling::enabled() {
            profiling::note(format!("language={language:?}"));
        }
        if matches!(language, Language::None) {
            return diagnostic_outcome(
                DefinitionLookupStatus::UnsupportedLanguage,
                "unsupported_language",
                format!("{language:?} get_definition is not implemented yet"),
            )
            .into();
        }

        let source = {
            let _scope = profiling::scope("get_definition::source");
            match context.source(&request.file) {
                Ok(source) => source,
                Err(message) => {
                    return diagnostic_outcome(
                        DefinitionLookupStatus::NotFound,
                        "file_read_failed",
                        message,
                    )
                    .into();
                }
            }
        };

        let tree = {
            let _scope = profiling::scope("get_definition::parse_tree");
            context.tree(&request.file, language, &source)
        };

        let site = match focused_reference_site(context, &request, language, &source, tree.as_ref())
        {
            Ok(site) => site,
            Err(message) => {
                return diagnostic_outcome(
                    DefinitionLookupStatus::InvalidLocation,
                    "invalid_location",
                    message,
                )
                .into();
            }
        };
        let site = match language_support_for_hook(language, "definition_lexical_site")
            .expect("supported definition language")
            .definition_lexical_site(analyzer, context, &request, &source, tree.as_ref(), site)
        {
            std::ops::ControlFlow::Break(resolution) => return resolution,
            std::ops::ControlFlow::Continue(site) => site,
        };
        // Languages whose native operation owns local declarations bypass shared
        // lexical discovery so both paths keep the same authority and completion.
        if language_support_for_hook(language, "definition_lexical_authority")
            .expect("supported definition language")
            .lexical_definitions_are_authoritative()
            && let Some(tree) = tree.as_ref()
            && let Some(identifier) = source.get(site.focus_start_byte..site.focus_end_byte)
        {
            let lexical_binding = match resolve_lexical_binding_with_visibility(
                language,
                tree.root_node(),
                &source,
                site.focus_start_byte,
                site.focus_end_byte,
                identifier,
            ) {
                Ok(binding) => binding,
                // A field/type name is refused lexical lookup by syntax. Its
                // namespace-specific lookup remains authoritative (#11830).
                Err(
                    crate::analyzer::lexical_definitions::LexicalBindingUnproven::NonLexicalFocus,
                ) => None,
                Err(_) => {
                    let mut outcome = diagnostic_outcome(
                        DefinitionLookupStatus::Incomplete,
                        "lexical_binding_unproven",
                        "the lexical binding is unavailable from the source syntax",
                    )
                    .with_incomplete_reason(DefinitionLookupReason::LexicalBindingUnproven);
                    if matches!(language, Language::Python | Language::Rust) {
                        outcome.selection_reason = Some("lexical_binding_unproven");
                    }
                    return finish_lookup_outcome(outcome, site).into();
                }
            }
            .or_else(|| {
                language_support_for_hook(language, "definition_lexical_fallback").and_then(
                    |support| {
                        support.definition_lexical_fallback(
                            analyzer,
                            token,
                            &request.file,
                            &source,
                            tree,
                            &site,
                            identifier,
                        )
                    },
                )
            });
            match lexical_binding {
                Some(
                    LexicalBindingResolution::Parameter(definition)
                    | LexicalBindingResolution::OtherLocal(definition),
                ) => {
                    return finish_lookup_outcome(lexical_definition_outcome(definition), site)
                        .into();
                }
                None => {}
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(resolution) = M::trial(|| {
            language_support_for_hook(language, "trial_definition").and_then(|support| {
                let query = crate::analyzer::languages::BoundedReceiverQuery {
                    analyzer,
                    file: &request.file,
                    source: &source,
                    tree: tree.as_ref(),
                    site: &site,
                    budget:
                        crate::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
                    cancellation,
                };
                support.trial_definition_in_batch(query, context.native_points.as_ref())
            })
        }) {
            return resolution;
        }
        let native_points = M::points(language);
        #[cfg(any(test, feature = "test-support"))]
        let native_points = native_points.or_else(|| {
            (language == Language::Scala
                && std::env::var_os("BIFROST_TRIAL_NATIVE_SCALA").is_some())
            .then(|| {
                language_support_for_hook(language, "native_rollout_points")
                    .and_then(|support| support.native_rollout_points())
            })
            .flatten()
        });
        let _dispatch_scope = profiling::scope("get_definition::language_dispatch");
        // The caller's batch owns the selected operation across these points.
        // A native point answer is finished exactly like a dispatch answer.
        let resolution = match (definition_batch, native_points) {
            (None, Some(native_points)) => {
                let query = crate::analyzer::languages::BoundedReceiverQuery {
                    analyzer,
                    file: &request.file,
                    source: &source,
                    tree: tree.as_ref(),
                    site: &site,
                    budget:
                        crate::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
                    cancellation,
                };
                std::ops::ControlFlow::Continue(M::native(native_points, query, language))
            }
            (Some(batch), _) => batch.resolve_definition_dispatch(
                analyzer,
                token,
                context,
                &request,
                &source,
                &tree,
                &site,
                operation,
                cancellation,
                go_session,
                request_index,
            ),
            (None, None) => language_support_for_hook(language, "resolve_definition_dispatch")
                .expect("supported definition language")
                .resolve_definition_dispatch(
                    analyzer,
                    token,
                    context,
                    &request,
                    &source,
                    &tree,
                    &site,
                    operation,
                    cancellation,
                    go_session,
                ),
        };
        let DefinitionResolution {
            outcome: resolved,
            evidence,
            call_binding_discharge_digests,
        } = match resolution {
            std::ops::ControlFlow::Break(resolution) => return resolution,
            std::ops::ControlFlow::Continue(resolution) => resolution,
        };

        let resolved = if let Some(operation) = operation {
            if language == Language::Cpp {
                resolved
            } else {
                finalize_navigation_outcome(resolved, operation)
            }
        } else {
            resolved
        };

        DefinitionResolution {
            outcome: finish_lookup_outcome(resolved, site),
            evidence,
            call_binding_discharge_digests,
        }
    }

    let refuse = |error: brokk_bifrost_store_api::error::StoreError| {
        crate::analyzer::i_analyzer::join_execution_dependence(analyzer);
        diagnostic_outcome(
            DefinitionLookupStatus::Unavailable,
            crate::analyzer::native_points::native_store_error_kind(&error),
            error.to_string(),
        )
        .into()
    };
    // This precedes every memo and lexical/source early return. Both probes
    // read the existing request completion, rather than a caller-owned flag.
    if let Some(error) = context.read_scope.request_store_error() {
        return refuse(error);
    }
    let resolution = resolve_one_inner::<M>(
        analyzer,
        token,
        context,
        request,
        operation,
        cancellation,
        go_session,
        request_index,
        definition_batch,
    );
    context
        .read_scope
        .request_store_error()
        .map_or(resolution, refuse)
}

#[doc(hidden)]
pub fn finish_lookup_outcome(
    mut outcome: DefinitionLookupOutcome,
    site: ResolvedReferenceSite,
) -> DefinitionLookupOutcome {
    if outcome.reference.is_none() {
        outcome.reference = Some(site);
    }
    outcome
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum QualifiedAccessFocus {
    Qualifier,
    Member,
}

#[doc(hidden)]
pub fn qualified_access_focus(
    focus: Node<'_>,
    access: Node<'_>,
    qualifier_fields: &[&str],
    member_fields: &[&str],
) -> Option<QualifiedAccessFocus> {
    if fields_contain_focus(access, qualifier_fields, focus) {
        return Some(QualifiedAccessFocus::Qualifier);
    }
    if fields_contain_focus(access, member_fields, focus) {
        return Some(QualifiedAccessFocus::Member);
    }
    None
}

fn fields_contain_focus(access: Node<'_>, fields: &[&str], focus: Node<'_>) -> bool {
    fields.iter().any(|field| {
        access
            .child_by_field_name(field)
            .is_some_and(|child| node_contains_focus(child, focus))
    })
}

#[doc(hidden)]
pub fn node_contains_focus(node: Node<'_>, focus: Node<'_>) -> bool {
    node.id() == focus.id()
        || (node.start_byte() <= focus.start_byte() && focus.end_byte() <= node.end_byte())
}

/// A whole-file parse memoized on the exact source bytes, the issue #1219
/// `parse_rust_tree` pattern generalized for the other language resolvers
/// (#2679).
///
/// The definition resolvers re-parse files the batch caches cannot reach:
/// Java re-parses the file it is resolving in once per local-type candidate,
/// Kotlin re-parses every declaring file it inspects once per occurrence, and
/// Go re-parses package variable files per selector chain. A parse is a pure
/// function of the source bytes, so the memo is observationally identical,
/// and the byte-weighted cache ages stale sources out exactly like the Rust
/// tree memo in `bifrost-rust`.
///
/// One memo per language: source bytes alone must never answer for a
/// different grammar's parse.
#[doc(hidden)]
pub struct TreeParseMemo {
    cache: OnceLock<Cache<Arc<str>, Option<Tree>>>,
}

const TREE_PARSE_MEMO_SOURCE_BUDGET_BYTES: u64 = 32 * 1024 * 1024;

impl TreeParseMemo {
    #[doc(hidden)]
    pub const fn new() -> Self {
        Self {
            cache: OnceLock::new(),
        }
    }

    fn cache(&self) -> &Cache<Arc<str>, Option<Tree>> {
        self.cache.get_or_init(|| {
            build_weighted_cache(TREE_PARSE_MEMO_SOURCE_BUDGET_BYTES, weight_source_text)
        })
    }

    #[doc(hidden)]
    pub fn parse(&self, source: &str, parse: impl FnOnce(&str) -> Option<Tree>) -> Option<Tree> {
        let cache = self.cache();
        if let Some(tree) = cache.get(source) {
            return tree;
        }
        let tree = parse(source);
        cache.insert(Arc::from(source), tree.clone());
        tree
    }
}

/// Parse `source` under the grammar registered for `language`.
///
/// `file` selects the grammar flavor, which TypeScript distinguishes for `.tsx`.
/// C# additionally uses its directive-aware pre-parse so every consumer sees the
/// same selected conditional-compilation branches as declaration extraction and
/// usage analysis. `None` means the language has no grammar (`Language::None`) or
/// the source did not parse.
pub fn parse_tree_for_language(
    file: &ProjectFile,
    language: Language,
    source: &str,
) -> Option<Tree> {
    parse_tree_for_language_outcome(file, language, source)
        .ok()
        .flatten()
}

/// Parse once and retain the preprocessing evidence for source-backed consumers.
pub fn parse_tree_for_language_preprocessed(
    file: &ProjectFile,
    language: Language,
    source: &str,
) -> Option<(
    Tree,
    Option<std::sync::Arc<dyn brokk_bifrost_core::analyzer::prepared_syntax::SourcePreprocessor>>,
)> {
    if language == Language::CSharp {
        let (tree, scan) = brokk_bifrost_csharp::preprocessor::parse_csharp_scanned(source)?;
        return Some((tree, Some(std::sync::Arc::new(scan))));
    }
    parse_tree_for_language(file, language, source).map(|tree| (tree, None))
}

pub fn parse_tree_for_language_outcome(
    file: &ProjectFile,
    language: Language,
    source: &str,
) -> Result<Option<Tree>, crate::analyzer::read_ledger::DerivationExecutionCause> {
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    let failed = || {
        brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
        DerivationExecutionCause::Provider
    };
    if language == Language::CSharp {
        return brokk_bifrost_csharp::preprocessor::parse_csharp(source)
            .map(Some)
            .ok_or_else(failed);
    }
    if language == Language::Go {
        return brokk_bifrost_go::parse::parse_go(source)
            .map(Some)
            .ok_or_else(failed);
    }
    let Some(grammar) = crate::analyzer::parser_language_for_path(language, file.rel_path()) else {
        return Ok(None);
    };
    let mut parser = Parser::new();
    parser.set_language(&grammar).map_err(|_| failed())?;
    #[cfg(any(test, feature = "test-support"))]
    test_support::count_preparation_work(1, 0, 0);
    let tree = parser.parse(source, None).ok_or_else(failed)?;
    if language == Language::Cpp
        && let Some(ranges) =
            brokk_bifrost_cpp::graph::syntax::function_macro_included_ranges(source, &tree, || {
                false
            })
            .continue_value()
            .ok_or_else(failed)?
    {
        drop(tree);
        parser.set_included_ranges(&ranges).map_err(|_| failed())?;
        return parser.parse(source, None).map(Some).ok_or_else(failed);
    }
    Ok(Some(tree))
}

#[doc(hidden)]
pub fn candidates_outcome(mut candidates: Vec<CodeUnit>) -> DefinitionLookupOutcome {
    sort_units(&mut candidates);
    candidates.dedup();
    let mut semantic_keys = HashSet::default();
    for candidate in &candidates {
        semantic_keys.insert(definition_symbol_key(candidate));
    }
    // Zero candidates is "nothing was found", never an ambiguity: an answer
    // that lists nothing gives a caller nothing to choose between (#1811).
    let (status, diagnostics) = match semantic_keys.len() {
        0 => (
            DefinitionLookupStatus::NoDefinition,
            vec![DefinitionLookupDiagnostic {
                claim: None,
                kind: "no_indexed_definition".to_string(),
                message: "the reference resolved to no workspace definition".to_string(),
            }],
        ),
        1 => (DefinitionLookupStatus::Resolved, Vec::new()),
        _ => (
            DefinitionLookupStatus::Ambiguous,
            vec![DefinitionLookupDiagnostic {
                claim: None,
                kind: "ambiguous_definition".to_string(),
                message: "reference resolved to multiple workspace definitions".to_string(),
            }],
        ),
    };
    let outcome = DefinitionLookupOutcome {
        selection_reason: None,
        selected_sites: Vec::new(),
        inventory_evidence: None,
        incomplete_evidence: None,
        modeled_definitions: Vec::new(),
        status,
        reference: None,
        definitions: candidates,
        lexical_definition: None,
        diagnostics,
    };
    trace::record_selected_units(&outcome);
    outcome
}

#[doc(hidden)]
pub fn finalize_navigation_outcome(
    mut outcome: DefinitionLookupOutcome,
    operation: NavigationOperation,
) -> DefinitionLookupOutcome {
    sort_units(&mut outcome.definitions);
    outcome.definitions.dedup();
    if matches!(
        outcome.status,
        DefinitionLookupStatus::Unavailable
            | DefinitionLookupStatus::Cancelled
            | DefinitionLookupStatus::ExceededBudget(_)
    ) {
        // A stopped resolver or unavailable source authority cannot publish
        // a target prefix. Retain its status and diagnostics only.
        outcome.selected_sites.clear();
        outcome.definitions.clear();
        outcome.modeled_definitions.clear();
        outcome.lexical_definition = None;
        return outcome;
    }
    if matches!(
        outcome.status,
        DefinitionLookupStatus::Incomplete | DefinitionLookupStatus::Ambiguous
    ) {
        // Presentation cardinality cannot strengthen canonical binding proof.
        // Distinct canonical alternatives can project to the same display target.
        return outcome;
    }
    if outcome.lexical_definition.is_some() {
        outcome.status = DefinitionLookupStatus::Resolved;
        return outcome;
    }
    if outcome.definitions.is_empty() {
        return outcome;
    }
    outcome.status = if outcome.definitions.len() == 1 {
        DefinitionLookupStatus::Resolved
    } else {
        DefinitionLookupStatus::Ambiguous
    };
    outcome
        .diagnostics
        .retain(|diagnostic| diagnostic.kind != "ambiguous_definition");
    if outcome.status == DefinitionLookupStatus::Ambiguous {
        outcome.diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "ambiguous_definition".to_string(),
            message: format!(
                "{} navigation resolved to multiple workspace targets",
                match operation {
                    NavigationOperation::Declaration => "declaration",
                    NavigationOperation::Definition => "definition",
                }
            ),
        });
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn navigation_lookup_outcome(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'_, '_>,
    reference_file: &ProjectFile,
    resolution: DefinitionResolution,
    language: Language,
    operation: NavigationOperation,
) -> NavigationLookupOutcome {
    let DefinitionResolution {
        mut outcome,
        evidence,
        ..
    } = resolution;
    if let Some(support) = language_support_for_hook(language, "attach_navigation_claim") {
        support.attach_navigation_claim(&mut outcome);
    }
    let DefinitionLookupOutcome {
        selection_reason: _,
        mut selected_sites,
        inventory_evidence: _,
        incomplete_evidence: _,
        mut modeled_definitions,
        mut status,
        reference,
        mut definitions,
        mut lexical_definition,
        mut diagnostics,
    } = outcome;
    if matches!(
        status,
        DefinitionLookupStatus::Unavailable
            | DefinitionLookupStatus::Cancelled
            | DefinitionLookupStatus::ExceededBudget(_)
    ) {
        // Unavailable authority and stopped work publish no target prefix.
        definitions.clear();
        selected_sites.clear();
        modeled_definitions.clear();
        lexical_definition = None;
    }
    let (mut targets, structure_unavailable, unproven_link_unit, mut truncated) = if language
        == Language::Cpp
    {
        // C++ candidates_outcome already groups one logical symbol across
        // physical declarations as Resolved, and bypasses the generic
        // definition finalizer. Its occurrence selector can therefore choose
        // that symbol's body or conditional-family representative below.
        // Explicit Ambiguous outcomes also cover base-subobject and receiver
        // uncertainty; selecting one occurrence cannot discharge those proofs.
        let selection = language_support_for_hook(language, "definition_navigation_selection")
            .expect("supported navigation language")
            .definition_navigation_selection(
                context,
                token,
                reference_file,
                &definitions,
                operation,
            )
            .expect("C++ navigation selects physical occurrences");
        (
            selection.targets,
            selection.structure_unavailable
                || diagnostics.iter().any(|diagnostic| {
                    diagnostic.kind == CPP_NAVIGATION_STRUCTURE_UNAVAILABLE_DIAGNOSTIC
                }),
            selection.unproven_link_unit,
            selection.truncated,
        )
    } else {
        // A reference's definition is the resolver's answer. The resolver
        // already names an impl's associated type for a concrete qualifier
        // (`View::Node`), so a trait's declaration here means the qualifier is
        // bounded by traits: a type parameter (`G::Node` under `G: Dense`) or
        // `Self` in a trait body. Every impl of the trait is not a definition
        // of that reference, so only the upward (declaration) direction
        // follows the member family. A click on the trait's own declaration
        // still reaches its impls (`navigation_declaration_site_targets`).
        let mut associated_truncated = false;
        let mut associated_structure_unavailable = false;
        let mut associated_unproven_link_unit = false;
        let mut targets: Vec<_> = definitions
            .iter()
            .cloned()
            .flat_map(|code_unit| match operation {
                NavigationOperation::Declaration => {
                    match language_support_for_hook(
                        language_for_file(code_unit.source()),
                        "definition_associated_navigation_targets",
                    ) {
                        Some(support) => {
                            let (targets, truncated, structure_unavailable, unproven_link_unit) =
                                associated_navigation_result(
                                    support.definition_associated_navigation_targets(
                                        analyzer, token, code_unit, operation,
                                    ),
                                    &mut status,
                                    &mut diagnostics,
                                );
                            associated_truncated |= truncated;
                            associated_structure_unavailable |= structure_unavailable;
                            associated_unproven_link_unit |= unproven_link_unit;
                            targets
                        }
                        None => vec![NavigationTarget {
                            code_unit,
                            declaration_range: None,
                        }],
                    }
                }
                NavigationOperation::Definition => vec![NavigationTarget {
                    code_unit,
                    declaration_range: None,
                }],
            })
            .collect();
        // Selected physical sites belong to this resolution. Preserve them
        // after nominal associated-target mapping, in either direction.
        targets = targets
            .into_iter()
            .flat_map(|target| {
                let sites: Vec<_> = selected_sites
                    .iter()
                    .filter(|site| site.code_unit == target.code_unit)
                    .cloned()
                    .collect();
                if sites.is_empty() {
                    vec![target]
                } else {
                    sites
                }
            })
            .collect();
        (
            targets,
            associated_structure_unavailable,
            associated_unproven_link_unit,
            associated_truncated,
        )
    };
    if analyzer
        .active_query_cancellation()
        .is_some_and(|token| token.is_cancelled())
    {
        status = DefinitionLookupStatus::Cancelled;
    }
    if status == DefinitionLookupStatus::Cancelled {
        targets.clear();
        modeled_definitions.clear();
        lexical_definition = None;
        truncated = false;
    }
    canonical_capped_navigation_targets(&mut targets, &mut truncated);
    let remaining = MAX_NAVIGATION_TARGETS_PER_RESULT.saturating_sub(targets.len());
    if modeled_definitions.len() > remaining {
        modeled_definitions.truncate(remaining);
        truncated = true;
        if status == DefinitionLookupStatus::Resolved {
            status = DefinitionLookupStatus::Ambiguous;
        }
    }

    diagnostics.retain(|diagnostic| {
        !matches!(
            diagnostic.kind.as_str(),
            "no_definition"
                | "no_declaration"
                | NAVIGATION_TARGETS_TRUNCATED_DIAGNOSTIC
                | CPP_UNPROVEN_LINK_UNIT_DIAGNOSTIC
        )
    });

    if matches!(
        status,
        DefinitionLookupStatus::Incomplete
            | DefinitionLookupStatus::Ambiguous
            | DefinitionLookupStatus::Unavailable
            | DefinitionLookupStatus::Cancelled
            | DefinitionLookupStatus::ExceededBudget(_)
    ) {
        // Preserve canonical uncertainty and operational authority even when
        // presentation deduplication leaves a single target.
    } else if lexical_definition.is_some() {
        status = if truncated {
            DefinitionLookupStatus::Ambiguous
        } else {
            DefinitionLookupStatus::Resolved
        };
    } else if targets.is_empty() {
        if truncated {
            status = DefinitionLookupStatus::Ambiguous;
        } else if !definitions.is_empty() {
            diagnostics.retain(|diagnostic| diagnostic.kind != "ambiguous_definition");
            status = DefinitionLookupStatus::NoDefinition;
            diagnostics.push(DefinitionLookupDiagnostic {
                claim: None,
                kind: match operation {
                    NavigationOperation::Declaration => "no_declaration",
                    NavigationOperation::Definition => "no_definition",
                }
                .to_string(),
                message: match operation {
                    NavigationOperation::Declaration => {
                        "navigation candidates contain no declaration target"
                    }
                    NavigationOperation::Definition => {
                        "navigation candidates contain no implementation body"
                    }
                }
                .to_string(),
            });
        }
    } else {
        diagnostics.retain(|diagnostic| diagnostic.kind != "ambiguous_definition");
        status = if targets.len() == 1 && !truncated {
            DefinitionLookupStatus::Resolved
        } else {
            DefinitionLookupStatus::Ambiguous
        };
        if status == DefinitionLookupStatus::Ambiguous {
            diagnostics.push(DefinitionLookupDiagnostic {
                claim: None,
                kind: "ambiguous_definition".to_string(),
                message: format!(
                    "{} navigation resolved to multiple workspace targets",
                    match operation {
                        NavigationOperation::Declaration => "declaration",
                        NavigationOperation::Definition => "definition",
                    }
                ),
            });
        }
    }

    preserve_navigation_uncertainty(
        &mut status,
        &mut diagnostics,
        structure_unavailable,
        unproven_link_unit,
    );
    append_navigation_selection_diagnostics(
        &mut diagnostics,
        operation,
        structure_unavailable,
        unproven_link_unit,
        truncated,
    );

    NavigationLookupOutcome {
        modeled_definitions,
        status,
        reference,
        targets,
        lexical_definition,
        diagnostics,
        structure_unavailable,
        unproven_link_unit,
        truncated,
        evidence,
    }
}

/// Report `candidates` as an ambiguity the caller must decide, keeping every
/// candidate in the answer.
///
/// An empty candidate set downgrades to `no_definition`, mirroring the same
/// downgrade in [`navigation_lookup_outcome`]: ambiguity means "choose one of
/// these", so an answer with nothing to choose from is a missing answer, not an
/// ambiguous one (#1811).
#[doc(hidden)]
pub fn ambiguous_candidates_outcome(
    candidates: Vec<CodeUnit>,
    message: impl Into<String>,
) -> DefinitionLookupOutcome {
    ambiguous_candidates_outcome_of_kind(candidates, "ambiguous_definition", message)
}

/// Report `candidates` as an ambiguity under a resolver's own diagnostic kind.
///
/// A resolver that names the tier where the tie arose -- Scala's
/// `ambiguous_scala_type`, `ambiguous_scala_enclosing_member`,
/// `ambiguous_scala_named_argument_owner` -- keeps that kind, because it says
/// something the plain kind does not. What it must not keep is an empty answer:
/// the contenders travel with the verdict so a caller, and an audit, can see
/// what the resolver was choosing between (#2167).
#[doc(hidden)]
pub fn ambiguous_candidates_outcome_of_kind(
    mut candidates: Vec<CodeUnit>,
    kind: impl Into<String>,
    message: impl Into<String>,
) -> DefinitionLookupOutcome {
    sort_units(&mut candidates);
    candidates.dedup();
    if candidates.is_empty() {
        return no_definition("no_indexed_definition", message);
    }
    DefinitionLookupOutcome {
        selection_reason: None,
        selected_sites: Vec::new(),
        inventory_evidence: None,
        incomplete_evidence: None,
        modeled_definitions: Vec::new(),
        status: DefinitionLookupStatus::Ambiguous,
        reference: None,
        definitions: candidates,
        lexical_definition: None,
        diagnostics: vec![DefinitionLookupDiagnostic {
            claim: None,
            kind: kind.into(),
            message: message.into(),
        }],
    }
}

#[doc(hidden)]
pub fn lexical_definition_outcome(definition: LexicalDefinition) -> DefinitionLookupOutcome {
    let outcome = DefinitionLookupOutcome {
        selection_reason: None,
        selected_sites: Vec::new(),
        inventory_evidence: None,
        incomplete_evidence: None,
        modeled_definitions: Vec::new(),
        status: DefinitionLookupStatus::Resolved,
        reference: None,
        definitions: Vec::new(),
        lexical_definition: Some(definition),
        diagnostics: Vec::new(),
    };
    trace::record_selected_lexical(&outcome);
    outcome
}

#[doc(hidden)]
pub fn definition_symbol_key(unit: &CodeUnit) -> (String, String) {
    (unit.fq_name(), format!("{:?}", unit.kind()))
}

/// Emit a confident cross-workspace boundary claim *without* the structural
/// workspace-internal gate. This is the raw emitter; it is `_unchecked` on
/// purpose so that every remaining call site is greppable and must justify why
/// it does not go through [`gated_boundary`].
///
/// Prefer [`gated_boundary`] for any new site: it forces the second, load-
/// bearing question ("does the workspace nonetheless declare this?") to be
/// answered structurally. Only call `boundary_unchecked` when that question is
/// already answered upstream on this path — an exhausted resolver verdict, a
/// preceding enclosing-scope/workspace-namespace probe that returned early, or a
/// predicate that already fused the workspace check. Each such call MUST carry a
/// `// gated upstream:` comment naming where its guard lives.
#[doc(hidden)]
pub fn boundary_unchecked(message: String, claim: UnindexedClaim) -> DefinitionLookupOutcome {
    boundary_unchecked_with_cause(message, claim, None)
}

/// A language's structured explanation of an import refusal, already rendered
/// from that language's typed evidence rather than from diagnostic text.
pub struct ImportBoundaryCause {
    pub message: String,
}

#[doc(hidden)]
pub fn boundary_unchecked_with_cause(
    message: String,
    claim: UnindexedClaim,
    cause: Option<ImportBoundaryCause>,
) -> DefinitionLookupOutcome {
    let claim = cause.is_none().then_some(claim);
    diagnostic_outcome_with_claim(
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "unresolvable_import_boundary",
        import_boundary_workspace_message(message, cause),
        claim,
    )
}

/// Emit a confident cross-workspace boundary claim only when the target is *not*
/// workspace-internal.
///
/// Every confident `boundary()` claim answers two questions, and the second one
/// is the one call sites keep forgetting:
///
/// 1. Is there an *external signal* — an unresolved import/include/using, a
///    looks-external path? The caller checks this at the call site (it is
///    language- and shape-specific) and only reaches here when it is true.
/// 2. Does the workspace nonetheless *declare or contain* this target — a
///    same-named enclosing-scope member (the #1126 shape) or a workspace
///    namespace/module the qualifier names (the #1089 shape)? If so, the honest
///    outcome is `no_definition`, never a boundary.
///
/// `workspace_internal` answers (2). Routing confident claims through this
/// constructor makes the second check structural instead of a per-site
/// convention: a new emission site cannot skip it, because it cannot reach
/// [`boundary_unchecked`] without supplying the closure. Where both guard
/// families apply, callers `OR` them inside the closure.
/// `claim` is the structured form of the indexing claim the boundary message
/// makes (which unit is asserted external, and in which role), so contract
/// consumers can test the claim without parsing the message.
#[doc(hidden)]
pub fn gated_boundary(
    workspace_internal: impl FnOnce() -> bool,
    boundary_message: String,
    claim: UnindexedClaim,
    no_definition_kind: impl Into<String>,
    no_definition_message: impl Into<String>,
) -> DefinitionLookupOutcome {
    if workspace_internal() {
        no_definition(no_definition_kind, no_definition_message)
    } else {
        trace::record_boundary_gate();
        boundary_unchecked(boundary_message, claim)
    }
}

#[doc(hidden)]
pub fn external_member_boundary_outcome(
    canonical: String,
    message: String,
    mut reference: Option<ResolvedReferenceSite>,
) -> DefinitionLookupOutcome {
    trace::record_named_boundary(canonical.clone());
    if let Some(reference) = &mut reference {
        reference.text = canonical.clone();
    }
    let mut outcome = boundary_unchecked(
        message,
        UnindexedClaim::external_boundary(canonical, ClaimSubjectRole::Member),
    );
    outcome.reference = reference;
    outcome
}

/// Workspace declarations sitting at *exactly* `fqn` but written in a language
/// other than `own_language`.
///
/// Polyglot repositories address one declaration from two languages that share a
/// fully-qualified namespace: Scala names Java types by their exact JVM fq, and
/// pythonnet's Python tests name CLR types by their exact CLR fq
/// (`Python.Test.ClassCtorTest2`).  A language-scoped resolver sees none of
/// those declarations, so without this it cannot tell "not in the workspace"
/// apart from "in the workspace, in another language" — and the confident
/// boundary claim fires for a workspace-indexed target (#1174, same invariant as
/// #1126/#1089).
///
/// Matching is exact-fq only, never normalized and never identifier-level, so a
/// merely same-named declaration in another language can never be produced.
#[doc(hidden)]
pub fn cross_language_declarations(
    support: &dyn BoundedDefinitionLookup,
    fqn: &str,
    own_language: Language,
) -> Vec<CodeUnit> {
    let mut units = support
        .fqn_in_any_language(fqn)
        .into_iter()
        .filter(|unit| unit.fq_name() == fqn && language_for_file(unit.source()) != own_language)
        .collect::<Vec<_>>();
    sort_units(&mut units);
    units.dedup();
    units
}

fn import_boundary_workspace_message(
    message: String,
    cause: Option<ImportBoundaryCause>,
) -> String {
    if let Some(cause) = cause {
        return cause.message;
    }
    let message = message.replace(
        "outside this partial ",
        "outside the indexed workspace, including this partial ",
    );
    if message.contains("outside the indexed workspace") {
        return message;
    }
    format!(
        "{message}; the imported package, module, namespace, or file may be outside the indexed workspace, including when only a partial workspace is indexed"
    )
}

#[doc(hidden)]
pub fn no_definition(
    kind: impl Into<String>,
    message: impl Into<String>,
) -> DefinitionLookupOutcome {
    diagnostic_outcome(DefinitionLookupStatus::NoDefinition, kind, message)
}

#[doc(hidden)]
pub fn exceeded_budget(
    limit: ReceiverBudgetLimit,
    message: impl Into<String>,
) -> DefinitionLookupOutcome {
    diagnostic_outcome(
        DefinitionLookupStatus::ExceededBudget(limit),
        "resolution_budget_exceeded",
        message,
    )
}

#[doc(hidden)]
pub fn cancelled(message: impl Into<String>) -> DefinitionLookupOutcome {
    diagnostic_outcome(DefinitionLookupStatus::Cancelled, "cancelled", message)
}

/// Report an ambiguity whose contenders are *not* indexed code units.
///
/// This is the raw emitter; it is named `_without_candidates` on purpose so
/// that every call site is greppable and must justify why the caller is given
/// nothing to choose between. Prefer [`ambiguous_candidates_outcome`] on any
/// path that holds the contenders: an answer a caller can act on beats a status
/// it can only log, and dropping a *proven* candidate here is exactly the C
/// regression in #1811 (2008 of 2010 ambiguous census sites answered with an
/// empty target list).
///
/// It is legitimate only where the ambiguity verdict genuinely arrives without
/// units - a fail-closed `LexicalTypeResolution::Ambiguous`, competing template
/// specialization patterns, semantic-model records, or a provider that
/// deliberately withholds candidate evidence. Each such call site MUST carry a
/// `// no candidates:` comment naming where the contenders were lost.
#[doc(hidden)]
pub fn ambiguous_without_candidates(message: impl Into<String>) -> DefinitionLookupOutcome {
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
            message: message.into(),
        }],
    }
}

/// Build an outcome that carries a diagnostic and no definitions.
///
/// Ambiguity has one dedicated emitter each for the with-candidates and
/// without-candidates cases, so this generic constructor never answers
/// [`DefinitionLookupStatus::Ambiguous`]: an ambiguous answer that reaches a
/// caller through an unrelated status helper is the #1811 shape defect.
#[doc(hidden)]
pub fn diagnostic_outcome(
    status: DefinitionLookupStatus,
    kind: impl Into<String>,
    message: impl Into<String>,
) -> DefinitionLookupOutcome {
    diagnostic_outcome_with_claim(status, kind, message, None)
}

/// [`diagnostic_outcome`] plus the structured indexing claim (see
/// [`DefinitionLookupDiagnostic::claim`]).
fn diagnostic_outcome_with_claim(
    status: DefinitionLookupStatus,
    kind: impl Into<String>,
    message: impl Into<String>,
    claim: Option<UnindexedClaim>,
) -> DefinitionLookupOutcome {
    debug_assert!(
        status != DefinitionLookupStatus::Ambiguous,
        "ambiguity is emitted by `ambiguous_candidates_outcome` or `ambiguous_without_candidates`"
    );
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
        diagnostics: vec![DefinitionLookupDiagnostic {
            kind: kind.into(),
            message: message.into(),
            claim,
        }],
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9853: deterministic access denial must retain a replayable content proof"
    )]
    fn native_access_denial_is_a_deterministic_proof_stop() {
        use super::*;
        use brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop;
        use brokk_bifrost_store_api::resolution::{
            FrozenLabel, ResolutionIncompleteReason, SemanticId, SemanticLabel,
        };
        let semantic = SemanticId::for_test("denied member");
        let reason = ResolutionIncompleteReason::UnsupportedSemantic(semantic);
        let (class, read) = native_reason_class(
            &reason,
            |_| None,
            |id| {
                (id == semantic)
                    .then_some(SemanticLabel::Frozen(FrozenLabel::CandidateAccessDenied))
            },
        );
        assert!(matches!(class, ReasonClass::Content));
        assert!(matches!(
            read,
            QueryReadIncomplete::ProofStopped {
                stop: ProofStop::Content("candidate-access-denied"),
                ..
            }
        ));
        assert_eq!(read.execution_cause(), None);
        assert!(read.has_stable_replay_reason());
    }

    /// Shared call relations skips the external-callee hook only for answers
    /// whose resolver owns external proofs. Incumbent answers -- every Rust,
    /// Kotlin, Python, Scala and C# call today -- must keep reaching the hook,
    /// and only a native-selected resolver may own those proofs (#7630).
    #[test]
    fn only_native_selected_authorities_own_external_callee_proofs() {
        use super::DefinitionResolutionAuthority as Authority;
        assert!(!Authority::Incumbent.is_native_selected());
        assert!(!Authority::Incumbent.owns_external_callee_proofs());
        for authority in [Authority::NativeJavaSelected, Authority::NativeGoSelected] {
            assert!(authority.is_native_selected(), "{authority:?}");
            assert!(authority.owns_external_callee_proofs(), "{authority:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "c07560b28a25: cached target outcomes were omitted from retained-byte admission"
    )]
    fn call_target_lookup_outcome_retained_heap_counts_owned_data() {
        use super::*;
        use crate::analyzer::store::resolution_operation::native_units::{
            NativeInvocationShape, ProjectedNativeModelMemberSelection,
        };
        let mut kind = String::with_capacity(128);
        kind.push_str("source");
        let mut message = String::with_capacity(4096);
        message.push_str("a retained diagnostic");
        let minimum_text = kind.capacity() + message.capacity();
        let shapes = Vec::<NativeInvocationShape>::with_capacity(7);
        let shape_slots = shapes.capacity() * std::mem::size_of::<NativeInvocationShape>();
        let outcome = DefinitionLookupOutcome {
            selection_reason: None,
            selected_sites: Vec::new(),
            inventory_evidence: None,
            incomplete_evidence: None,
            modeled_definitions: Vec::new(),
            status: DefinitionLookupStatus::NoDefinition,
            reference: None,
            definitions: Vec::with_capacity(3),
            lexical_definition: None,
            diagnostics: vec![DefinitionLookupDiagnostic {
                kind,
                message,
                claim: None,
            }],
        };
        let mut resolution: DefinitionResolution = outcome.into();
        resolution.evidence.native_resolution = Some(Box::new(NativeResolutionCompletion {
            completion: brokk_bifrost_store_api::resolution::ResolutionCompletion::Complete,
            identities: Default::default(),
        }));
        resolution.evidence.model_member_selection =
            Some(Box::new(ProjectedNativeModelMemberSelection {
                undeclared_owner: None,
                outcome: None,
                identityless_shapes: shapes,
                native_target_count: 0,
                candidates: Vec::new(),
                complete: false,
            }));
        let mut target = CallTargetLookupOutcome::from_resolution(resolution);
        let before = target.retained_heap_bytes();
        assert!(
            before
                >= minimum_text + shape_slots + std::mem::size_of::<NativeResolutionCompletion>()
        );
        target.outcome.diagnostics[0].message.reserve(8192);
        assert!(
            target.retained_heap_bytes() >= before + 4096,
            "owned diagnostic capacity must remain part of the retained outcome"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18729: unavailable typed fact sessions were classified as frozen content"
    )]
    fn unavailable_typed_fact_session_prevents_dispatch_and_strict_reuse() {
        use crate::analyzer::read_ledger::DerivationExecutionCause;
        use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
        use brokk_bifrost_resolution_api::resolution::fact_source::TypedFactReadTerminal;
        use brokk_bifrost_resolution_api::resolution::selected_context::{
            ReasonDeterminism, SelectedContextIdentities,
        };
        use brokk_bifrost_store_api::resolution::{
            FrozenLabel, FrozenReason, ResolutionCompletion, SemanticId, SemanticLabel,
            UnlistedLabel,
        };
        let identities = SelectedContextIdentities::new();
        let session = ResolutionSession::unbounded();
        session.mark_store_failure();
        for (index, label) in [
            UnlistedLabel::JvmAliasSessionUnavailable,
            UnlistedLabel::GoStaticMemberSessionUnavailable,
        ]
        .into_iter()
        .enumerate()
        {
            let fallback = identities.named_unaudited_semantic(
                [10 + index as u8; 32],
                FrozenLabel::JvmAliasReadStopped,
                "unknown",
            );
            let unavailable =
                identities.named_unlisted_semantic([20 + index as u8; 32], label, "unavailable");
            let reason = TypedFactReadTerminal::Stopped.incomplete_reason(
                Some(&session),
                SemanticId::for_test("subject"),
                || panic!("unavailable must not mint the frozen fallback"),
                || unavailable,
            );
            let brokk_bifrost_store_api::resolution::ResolutionIncompleteReason::UnsupportedSemantic(semantic) = reason else { panic!("expected an unavailable reason") };
            let unknown = TypedFactReadTerminal::Stopped.incomplete_reason(
                None,
                SemanticId::for_test("subject"),
                || fallback,
                || panic!("unknown stop must not mint unavailable"),
            );
            assert_eq!(unknown, brokk_bifrost_store_api::resolution::ResolutionIncompleteReason::UnsupportedSemantic(fallback));
            assert_eq!(semantic, unavailable);
            assert!(matches!(
                identities.named_reason_determinism(semantic),
                Some(ReasonDeterminism::Unlisted)
            ));
            let evidence = super::DefinitionLookupEvidence {
                completion: ResolutionCompletion::incomplete([reason]),
                reasons: Vec::new(),
                snapshot_stops: Vec::new(),
                frozen_reasons: vec![FrozenReason {
                    semantic,
                    label: SemanticLabel::Unlisted,
                }],
            };
            assert_eq!(
                evidence.dispatch_execution_cause(),
                Some(DerivationExecutionCause::Provider)
            );
            assert_eq!(
                evidence.execution_cause(),
                Some(DerivationExecutionCause::Provider)
            );
        }
    }

    #[test]
    fn frozen_reason_classes_agree_at_all_entry_points() {
        use super::{DefinitionLookupEvidence, DefinitionLookupReason};
        use crate::analyzer::i_analyzer::QueryReadIncomplete as Read;
        use crate::analyzer::read_ledger::DerivationExecutionCause as Cause;
        use brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;
        use brokk_bifrost_core::analyzer::structural::resolution::{
            BoundaryStatus, ResolutionGapOrigin,
        };
        use brokk_bifrost_store_api::resolution::{
            BindingFragmentId, FrozenLabel, FrozenReason, PartialPathId,
            ResolutionCompletion as Completion, ResolutionIncompleteReason as Native, SemanticId,
            SemanticLabel,
        };

        // These exhaustive indices make a newly added reason require a table update.
        fn native_index(reason: &Native) -> usize {
            match reason {
                Native::Cancelled => 0,
                Native::CyclicExpansion(_) => 1,
                Native::CyclicPrefixDependency(_) => 2,
                Native::InconsistentPrecedence(_) => 3,
                Native::OpenBoundary { .. } => 4,
                Native::UnsupportedSemantic(_) => 5,
                Native::ReceiverBudgetExhausted(_) => 6,
                Native::TimeBudgetExceeded(_) => 7,
                Native::UnmountedFile { .. } => 8,
                Native::ReceiverSubclassObligation(_) => 9,
                Native::Unclassified(_) => 10,
                Native::OverlayFrontierUnknown(_) => 11,
                Native::InactiveCfgTarget(_) => 12,
                Native::StoredGap { .. } => 13,
                Native::RustUnownedReverseCaller(_) => 14,
                Native::ProviderPublicationChanged(_) => 15,
            }
        }
        fn definition_index(reason: &DefinitionLookupReason) -> usize {
            match reason {
                DefinitionLookupReason::UnprojectedDefinition { .. } => 0,
                DefinitionLookupReason::UnplacedDefinition => 1,
                DefinitionLookupReason::MacroExpansionContextRequired => 2,
                DefinitionLookupReason::UnknownActivation => 3,
                DefinitionLookupReason::MacroFragmentNoNamespace => 4,
                DefinitionLookupReason::MacroModuleHeadUnbound => 5,
                DefinitionLookupReason::UnprojectedTypeFrontier => 6,
                DefinitionLookupReason::ConsultedImportGap => 7,
                DefinitionLookupReason::SelectedGlobRouteMissing => 8,
                DefinitionLookupReason::UnprovedClosedWorld => 9,
                DefinitionLookupReason::LexicalBindingUnproven => 10,
                DefinitionLookupReason::Execution(_) => 11,
                DefinitionLookupReason::QueryRead { .. } => 12,
                DefinitionLookupReason::ReceiverPrefixBound => 13,
                DefinitionLookupReason::WorkspaceMethodRival => 14,
            }
        }
        let semantic = SemanticId::for_test("reason table");
        let certified = Read::ProofStopped {
            stop: ProofStop::Content("depth_limit"),
            scope: Read::GLOBAL_STOP,
        };
        let nondeterministic = ResolutionGapOrigin::MissingBinder;
        let deterministic =
            ResolutionGapOrigin::Extracted(ResolutionGapKind::UnsupportedLiteralReceiver);
        let rows = vec![
            (
                Native::Cancelled,
                Some(Cause::Cancelled),
                Some(Cause::Cancelled),
            ),
            (
                Native::CyclicExpansion(PartialPathId::for_test("cycle")),
                Some(Cause::Provider),
                None,
            ),
            (
                Native::CyclicPrefixDependency(semantic),
                Some(Cause::Provider),
                Some(Cause::Provider),
            ),
            (
                Native::InconsistentPrecedence(semantic),
                Some(Cause::Provider),
                None,
            ),
            (
                Native::UnsupportedSemantic(semantic),
                Some(Cause::Provider),
                Some(Cause::Provider),
            ),
            (
                Native::ReceiverBudgetExhausted(semantic),
                Some(Cause::Budget),
                Some(Cause::Budget),
            ),
            (
                Native::TimeBudgetExceeded(semantic),
                Some(Cause::Budget),
                Some(Cause::Budget),
            ),
            (
                Native::UnmountedFile {
                    fragment: BindingFragmentId::for_test("fragment"),
                },
                Some(Cause::Provider),
                None,
            ),
            (
                Native::ReceiverSubclassObligation(semantic),
                Some(Cause::Provider),
                None,
            ),
            (
                Native::Unclassified(semantic),
                Some(Cause::Provider),
                Some(Cause::Provider),
            ),
            (
                Native::OverlayFrontierUnknown(semantic),
                Some(Cause::Provider),
                None,
            ),
            (
                Native::InactiveCfgTarget(semantic),
                Some(Cause::Provider),
                None,
            ),
            (
                Native::StoredGap {
                    semantic,
                    origin: deterministic,
                },
                None,
                None,
            ),
            (
                Native::StoredGap {
                    semantic,
                    origin: nondeterministic,
                },
                Some(Cause::Provider),
                None,
            ),
            (Native::RustUnownedReverseCaller(semantic), None, None),
            (
                Native::ProviderPublicationChanged(semantic),
                Some(Cause::Snapshot),
                Some(Cause::Snapshot),
            ),
        ];
        let mut seen_native = [false; 16];
        let labels = [
            None,
            Some(SemanticLabel::Unlisted),
            Some(SemanticLabel::Frozen(FrozenLabel::ReceiverStepCycle)),
            Some(SemanticLabel::Unlabelled),
        ];
        for (reason, base_strict, base_dispatch) in rows.into_iter().chain(
            [
                BoundaryStatus::WorkspaceLocal,
                BoundaryStatus::ExternalIndexed,
                BoundaryStatus::ExternalDeclaredUnindexed,
                BoundaryStatus::ExternalUnknown,
            ]
            .into_iter()
            .map(|status| {
                (
                    Native::OpenBoundary {
                        semantic,
                        status,
                        provenance: None,
                    },
                    Some(Cause::Provider),
                    None,
                )
            }),
        ) {
            seen_native[native_index(&reason)] = true;
            for label in labels {
                for has_certificate in [false, true] {
                    let is_certifiable = matches!(
                        reason,
                        Native::UnsupportedSemantic(_)
                            | Native::ReceiverSubclassObligation(_)
                            | Native::StoredGap { .. }
                    );
                    let strict = if has_certificate && is_certifiable {
                        None
                    } else {
                        base_strict
                    };
                    let dispatch = if (has_certificate && is_certifiable)
                        || (matches!(reason, Native::UnsupportedSemantic(_))
                            && matches!(
                                label,
                                Some(SemanticLabel::Frozen(_) | SemanticLabel::Unlabelled)
                            )) {
                        None
                    } else {
                        base_dispatch
                    };
                    let completion = Completion::incomplete([reason]);
                    let evidence = DefinitionLookupEvidence {
                        completion: completion.clone(),
                        reasons: if has_certificate {
                            vec![DefinitionLookupReason::QueryRead {
                                semantic,
                                cause: certified.clone(),
                            }]
                        } else {
                            Vec::new()
                        },
                        snapshot_stops: Vec::new(),
                        frozen_reasons: label
                            .map(|label| vec![FrozenReason { semantic, label }])
                            .unwrap_or_default(),
                    };
                    assert_eq!(
                        evidence
                            .incomplete_reads()
                            .next()
                            .unwrap()
                            .execution_cause(),
                        strict,
                        "read: {reason:?}, {label:?}, certificate={has_certificate}"
                    );
                    assert_eq!(
                        evidence.execution_cause(),
                        strict,
                        "strict: {reason:?}, {label:?}, certificate={has_certificate}"
                    );
                    assert_eq!(
                        evidence.dispatch_execution_cause(),
                        dispatch,
                        "dispatch: {reason:?}, {label:?}, certificate={has_certificate}"
                    );
                    assert_eq!(
                        super::native_completion_execution_cause(
                            &completion,
                            |id| (has_certificate && id == semantic).then_some(&certified),
                            |id| if id == semantic { label } else { None }
                        ),
                        dispatch,
                        "completion: {reason:?}, {label:?}, certificate={has_certificate}"
                    );
                }
            }
        }
        assert!(seen_native.into_iter().all(|seen| seen));
        let mut rows = vec![
            (
                DefinitionLookupReason::UnprojectedDefinition {
                    target_files: Vec::new(),
                },
                None,
            ),
            (
                DefinitionLookupReason::UnplacedDefinition,
                Some(Cause::Provider),
            ),
            (
                DefinitionLookupReason::MacroExpansionContextRequired,
                Some(Cause::Provider),
            ),
            (
                DefinitionLookupReason::UnknownActivation,
                Some(Cause::Provider),
            ),
            (
                DefinitionLookupReason::MacroFragmentNoNamespace,
                Some(Cause::Provider),
            ),
            (
                DefinitionLookupReason::MacroModuleHeadUnbound,
                Some(Cause::Provider),
            ),
            (
                DefinitionLookupReason::UnprojectedTypeFrontier,
                Some(Cause::Provider),
            ),
            (
                DefinitionLookupReason::ConsultedImportGap,
                Some(Cause::Provider),
            ),
            (
                DefinitionLookupReason::SelectedGlobRouteMissing,
                Some(Cause::Provider),
            ),
            (
                DefinitionLookupReason::UnprovedClosedWorld,
                Some(Cause::Provider),
            ),
            (
                DefinitionLookupReason::LexicalBindingUnproven,
                Some(Cause::Provider),
            ),
            (DefinitionLookupReason::ReceiverPrefixBound, None),
            (DefinitionLookupReason::WorkspaceMethodRival, None),
            (
                DefinitionLookupReason::QueryRead {
                    semantic,
                    cause: certified.clone(),
                },
                None,
            ),
            (
                DefinitionLookupReason::QueryRead {
                    semantic,
                    cause: Read::ProofStopped {
                        stop: ProofStop::Content("unlisted_test_label"),
                        scope: Read::GLOBAL_STOP,
                    },
                },
                Some(Cause::Provider),
            ),
        ];
        for cause in [
            Cause::Cancelled,
            Cause::Budget,
            Cause::Snapshot,
            Cause::Provider,
        ] {
            rows.push((DefinitionLookupReason::Execution(cause), Some(cause)));
            rows.push((DefinitionLookupReason::QueryRead { semantic, cause: Read::ProofStopped { stop: ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::Incomplete, cause), scope: Read::GLOBAL_STOP } }, Some(cause)));
        }
        let mut seen_definition = [false; 15];
        for (reason, expected) in rows {
            seen_definition[definition_index(&reason)] = true;
            for label in labels {
                let evidence = DefinitionLookupEvidence {
                    completion: Completion::Complete,
                    reasons: vec![reason.clone()],
                    snapshot_stops: Vec::new(),
                    frozen_reasons: label
                        .map(|label| vec![FrozenReason { semantic, label }])
                        .unwrap_or_default(),
                };
                assert_eq!(
                    evidence
                        .incomplete_reads()
                        .next()
                        .unwrap()
                        .execution_cause(),
                    expected,
                    "read: {reason:?}, {label:?}"
                );
                assert_eq!(
                    evidence.execution_cause(),
                    expected,
                    "strict: {reason:?}, {label:?}"
                );
                assert_eq!(
                    evidence.dispatch_execution_cause(),
                    if matches!(definition_index(&reason), 1..=7 | 9..=10) {
                        None
                    } else {
                        expected
                    },
                    "dispatch: {reason:?}, {label:?}"
                );
                assert_eq!(
                    super::native_completion_execution_cause(
                        &evidence.completion,
                        |_| Some(&certified),
                        |_| label
                    ),
                    None,
                    "complete native: {reason:?}, {label:?}"
                );
            }
        }
        assert!(seen_definition.into_iter().all(|seen| seen));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12410: one certified native gap must not hide an uncertified sibling"
    )]
    fn native_gap_certificates_are_per_origin_and_never_snapshot_only() {
        use super::{DefinitionLookupEvidence, DefinitionLookupReason};
        use crate::analyzer::i_analyzer::QueryReadIncomplete;
        use crate::analyzer::read_ledger::DerivationExecutionCause as Cause;
        use brokk_bifrost_store_api::resolution::ResolutionCompletion;
        use brokk_bifrost_store_api::resolution::ResolutionIncompleteReason as Native;
        use brokk_bifrost_store_api::resolution::SemanticId;
        let first = SemanticId::for_test("certified origin");
        let second = SemanticId::for_test("uncertified sibling");
        let certificate = |semantic, reason| DefinitionLookupReason::QueryRead {
            semantic,
            cause: QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                    reason,
                ),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            },
        };
        let mut evidence = DefinitionLookupEvidence {
            completion: ResolutionCompletion::incomplete([
                Native::UnsupportedSemantic(first),
                Native::UnsupportedSemantic(second),
            ]),
            reasons: Vec::new(),
            snapshot_stops: vec![first, second],
            frozen_reasons: Vec::new(),
        };
        assert_eq!(evidence.execution_cause(), Some(Cause::Provider));
        evidence.reasons.push(certificate(first, "depth_limit"));
        assert_eq!(evidence.execution_cause(), Some(Cause::Provider));
        evidence
            .reasons
            .push(certificate(second, "not_a_registered_certificate"));
        assert_eq!(evidence.execution_cause(), Some(Cause::Provider));
        evidence.reasons.pop();
        evidence.reasons.push(certificate(second, "depth_limit"));
        assert_eq!(evidence.execution_cause(), None);
        evidence.completion = evidence
            .completion
            .combine(&ResolutionCompletion::incomplete([Native::Cancelled]));
        assert_eq!(evidence.execution_cause(), Some(Cause::Cancelled));
        evidence.completion =
            ResolutionCompletion::incomplete([Native::ReceiverBudgetExhausted(first)]);
        assert_eq!(evidence.execution_cause(), Some(Cause::Budget));
    }

    #[test]
    #[hardwon("#14199: projecting native reasons lost their individual read causes")]
    fn native_read_attribution_stays_with_its_own_reason() {
        use crate::analyzer::read_ledger::DerivationExecutionCause as Cause;
        use brokk_bifrost_store_api::resolution::ResolutionIncompleteReason as Native;
        use brokk_bifrost_store_api::resolution::SemanticId;

        let certified = SemanticId::for_test("certified call reason");
        let sibling = SemanticId::for_test("uncertified call reason");
        let content = QueryReadIncomplete::SemanticEvidenceGap("audited selected inputs".into());
        let reads = [
            Native::UnsupportedSemantic(certified),
            Native::UnsupportedSemantic(sibling),
        ]
        .iter()
        .map(|reason| {
            resolution_reason_incomplete_read(reason, |semantic| {
                (semantic == certified).then(|| content.clone())
            })
        })
        .collect::<Vec<_>>();
        assert_eq!(reads[0], content);
        assert_eq!(reads[1].execution_cause(), Some(Cause::Provider));

        for (reason, expected) in [
            (Native::Cancelled, Cause::Cancelled),
            (Native::ReceiverBudgetExhausted(certified), Cause::Budget),
            (Native::TimeBudgetExceeded(certified), Cause::Budget),
        ] {
            let read = resolution_reason_incomplete_read(&reason, |_| {
                panic!("an operational stop does not ask for a semantic certificate")
            });
            assert_eq!(read.execution_cause(), Some(expected));
        }

        let read =
            resolution_reason_incomplete_read(&Native::UnsupportedSemantic(certified), |_| {
                Some(QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                        "not_a_registered_certificate",
                    ),
                    scope: QueryReadIncomplete::GLOBAL_STOP,
                })
            });
        assert_eq!(read.execution_cause(), Some(Cause::Provider));
    }

    use super::*;

    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn setup_receipt_survives_an_empty_batch_and_replays_all_reasons() {
        use crate::analyzer::MultiAnalyzer;
        struct SetupGap;
        impl<'a> DefinitionBatchResolver<'a> for SetupGap {
            fn precompute(
                &mut self,
                analyzer: &dyn IAnalyzer,
                _context: &mut DefinitionBatchContext<'_, '_>,
                requests: &[DefinitionLookupRequest],
                _cancellation: Option<&CancellationToken>,
            ) {
                assert!(requests.is_empty());
                analyzer.record_query_incomplete(QueryReadIncomplete::ArtifactUnavailable(
                    "setup jar".into(),
                ));
                analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                    "setup index".into(),
                ));
            }
            fn resolve_definition_dispatch(
                &mut self,
                _analyzer: &'a dyn IAnalyzer,
                _token: QueryToken<'_>,
                _context: &mut DefinitionBatchContext<'a, '_>,
                _request: &DefinitionLookupRequest,
                _source: &Arc<str>,
                _tree: &Option<Tree>,
                _site: &ResolvedReferenceSite,
                _operation: Option<NavigationOperation>,
                _cancellation: Option<&CancellationToken>,
                _go_session: Option<&ResolutionSession>,
                _request_index: Option<usize>,
            ) -> std::ops::ControlFlow<DefinitionResolution, DefinitionResolution> {
                unreachable!("an empty batch has no per-request dispatch");
            }
        }
        let analyzer = MultiAnalyzer::default();
        let receipt = {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let mut context = DefinitionBatchContext::new(&analyzer, scope.token());
            let batch = resolve_call_target_requests_with_setup_receipt(
                &analyzer,
                scope.token(),
                &mut context,
                Vec::new(),
                None,
                Some(&mut SetupGap),
            );
            assert!(batch.outcomes.is_empty());
            assert!(batch.union_receipt.incomplete_reasons().is_empty());
            assert_eq!(
                batch.setup_receipt.incomplete_reasons(),
                scope.captured_read_incompleteness()
            );
            assert_eq!(batch.setup_receipt.incomplete_reasons().len(), 2);
            analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                "candidate only".into(),
            ));
            assert_eq!(batch.setup_receipt.incomplete_reasons().len(), 2);
            batch.setup_receipt
        };
        let replay = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        receipt.replay(&analyzer);
        assert_eq!(
            replay.captured_read_incompleteness(),
            receipt.incomplete_reasons()
        );
    }

    #[test]
    fn candidate_source_gap_does_not_enter_setup_receipt() {
        use std::collections::BTreeSet;
        struct MissingSource(crate::analyzer::TestProject);
        impl crate::analyzer::CodeUnitIndex for MissingSource {
            fn project(&self) -> &dyn crate::analyzer::Project {
                &self.0
            }
            fn languages(&self) -> BTreeSet<Language> {
                BTreeSet::from([Language::Java])
            }
            fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
                Box::new(std::iter::empty())
            }
            fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<CodeUnit> {
                BTreeSet::new()
            }
            fn enclosing_code_unit(
                &self,
                _: &ProjectFile,
                _: &crate::analyzer::Range,
            ) -> Option<CodeUnit> {
                None
            }
            fn enclosing_code_unit_for_lines(
                &self,
                _: &ProjectFile,
                _: usize,
                _: usize,
            ) -> Option<CodeUnit> {
                None
            }
            fn get_skeleton(&self, _: &CodeUnit) -> Option<String> {
                None
            }
            fn get_skeleton_header(&self, _: &CodeUnit) -> Option<String> {
                None
            }
            fn get_sources(&self, _: &CodeUnit, _: bool) -> BTreeSet<String> {
                BTreeSet::new()
            }
            fn indexed_source(&self, _: &ProjectFile) -> Option<String> {
                self.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                    "candidate source".into(),
                ));
                None
            }
        }
        impl IAnalyzer for MissingSource {
            fn record_query_incomplete(&self, reason: QueryReadIncomplete) {
                crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(reason);
            }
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
            fn find_nearest_declaration(
                &self,
                _: &ProjectFile,
                _: usize,
                _: usize,
                _: &str,
            ) -> Option<crate::analyzer::DeclarationInfo> {
                None
            }

            fn is_access_expression(&self, _: &ProjectFile, _: usize, _: usize) -> bool {
                false
            }
        }
        let analyzer = MissingSource(crate::analyzer::TestProject::new(
            std::env::temp_dir(),
            Language::Java,
        ));
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let mut context = DefinitionBatchContext::new(&analyzer, scope.token());
        let file = ProjectFile::new(std::env::temp_dir(), "10985-absent.java");
        let request = DefinitionLookupRequest {
            file,
            line: Some(1),
            column: Some(0),
            start_byte: Some(0),
            end_byte: Some(1),
        };
        let answer = resolve_call_target_requests_with_setup_receipt(
            &analyzer,
            scope.token(),
            &mut context,
            vec![request],
            None,
            None,
        );
        assert!(answer.setup_receipt.incomplete_reasons().is_empty());
        assert!(!answer.union_receipt.incomplete_reasons().is_empty());
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#4460: the closed-world guard downgraded structured generated-surface boundaries")]
    fn a_structured_generated_surface_is_an_explicit_closed_world_boundary() {
        assert_eq!(
            rust_closed_world_for_diagnostic_kind(
                RUST_UNSUPPORTED_GENERATED_SURFACE_BOUNDARY_DIAGNOSTIC_KIND,
            ),
            Some(RustClosedWorld::UnsupportedSurface)
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "#4460: an inactive cfg module route was downgraded to an actionable incomplete answer"
    )]
    fn an_inactive_cfg_placement_is_an_explicit_closed_world_boundary() {
        assert_eq!(
            rust_closed_world_for_diagnostic_kind("InactiveCfgPlacement"),
            Some(RustClosedWorld::InactiveSelection)
        );
    }
}

/// Exercise the real dispatch parser and resolver across a dependent-frame fault.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn assert_prepared_dispatch_recovers_from_frame_entry_error(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    artifact: Arc<crate::analyzer::semantic::SemanticArtifact>,
    call: &crate::analyzer::semantic::ir::artifact::CallSiteHandle,
) {
    use crate::analyzer::semantic::workspace_oracle::dispatch::test_support::dispatch_target_shape;
    use crate::analyzer::semantic::{
        DispatchOracle, SemanticBudget, SemanticProviderError, SemanticRequest,
    };
    use std::cell::Cell;

    const FAULT: &str = "#11612 injected dependent-frame entry failure";
    struct FrameFault<'a, 's> {
        real: Box<dyn DefinitionBatchResolver<'a> + 'a>,
        fail: &'s Cell<bool>,
        tree_seen: &'s Cell<bool>,
        frame_seen: &'s Cell<bool>,
    }
    impl<'a> DefinitionBatchResolver<'a> for FrameFault<'a, '_> {
        fn prepare_conversion_proofs(
            &mut self,
            _cancellation: &CancellationToken,
        ) -> crate::analyzer::store::Result<()> {
            Err(crate::analyzer::store::StoreError::new(
                "#14266 unneeded macro preparation must not run",
            ))
        }
        fn expand_imported_external_callee(
            &mut self,
            analyzer: &'a dyn IAnalyzer,
            file: &ProjectFile,
            callee_text: &str,
            site: Option<&crate::analyzer::languages::ExternalCalleeSite<'_>>,
        ) -> Result<
            Option<crate::analyzer::languages::ImportedExternalCallee>,
            crate::analyzer::read_ledger::DerivationExecutionCause,
        > {
            self.real
                .expand_imported_external_callee(analyzer, file, callee_text, site)
        }
        fn retain_file_operation(&mut self) {
            self.real.retain_file_operation();
        }
        fn release_file_operation(&mut self) {
            self.real.release_file_operation();
        }
        fn release_before_store_read(&mut self) {
            self.real.release_before_store_read();
        }
        fn enter_dependent_read_frame(
            &self,
        ) -> brokk_bifrost_store_api::error::Result<Option<OperationReadFrame<'_>>> {
            assert!(
                self.tree_seen.get(),
                "the actual parser tree must precede the fault"
            );
            if self.fail.get() {
                return Err(brokk_bifrost_store_api::error::StoreError::new(FAULT));
            }
            let frame = self.real.enter_dependent_read_frame()?;
            self.frame_seen.set(frame.is_some());
            Ok(frame)
        }
        fn precompute(
            &mut self,
            analyzer: &dyn IAnalyzer,
            context: &mut DefinitionBatchContext<'_, '_>,
            requests: &[DefinitionLookupRequest],
            cancellation: Option<&CancellationToken>,
        ) {
            self.real
                .precompute(analyzer, context, requests, cancellation);
        }
        fn resolve_definition_dispatch(
            &mut self,
            analyzer: &'a dyn IAnalyzer,
            token: QueryToken<'_>,
            context: &mut DefinitionBatchContext<'a, '_>,
            request: &DefinitionLookupRequest,
            source: &Arc<str>,
            tree: &Option<Tree>,
            site: &ResolvedReferenceSite,
            operation: Option<NavigationOperation>,
            cancellation: Option<&CancellationToken>,
            go_session: Option<&ResolutionSession>,
            request_index: Option<usize>,
        ) -> std::ops::ControlFlow<DefinitionResolution, DefinitionResolution> {
            assert!(!source.is_empty());
            assert!(
                tree.as_ref()
                    .is_some_and(|tree| tree.root_node().end_byte() == source.len())
            );
            self.tree_seen.set(true);
            self.real.resolve_definition_dispatch(
                analyzer,
                token,
                context,
                request,
                source,
                tree,
                site,
                operation,
                cancellation,
                go_session,
                request_index,
            )
        }
    }

    let cancellation = CancellationToken::default();
    let analyzer = workspace.analyzer();
    let real = language_support_for_hook(
        artifact.key().language().language(),
        "definition_batch_resolver",
    )
    .expect("registered real language hooks")
    .definition_batch_resolver(analyzer, Some(&cancellation))
    .expect("fixture must provide the real language batch resolver");
    let fail = Cell::new(true);
    let tree_seen = Cell::new(false);
    let frame_seen = Cell::new(false);
    let mut scalar = ScalarCallTargetSession {
        analyzer,
        resolver: Some(Box::new(FrameFault {
            real,
            fail: &fail,
            tree_seen: &tree_seen,
            frame_seen: &frame_seen,
        })),
        initialized: true,
        disabled: false,
        reset_stale_at_dormancy: false,
        resolver_wrapper: None,
        memos: None,
        language_carry: None,
    };
    scalar.resolver.as_mut().unwrap().retain_file_operation();
    let oracle = workspace.semantic_oracle_provider();
    let mut prepared = oracle.prepare_call_dispatch_session_retained_across_calls(artifact);
    let mut budget = SemanticBudget::default();
    assert!(!prepared.retains_exact_source());
    assert_eq!(prepared.retained_bytes(), 0);
    assert_eq!(budget.resident().source_bytes, 0);
    let mut limits = SemanticBudget::default().limits();
    limits.source_bytes = 1;
    let mut limited = SemanticBudget::new(limits).expect("positive source allowance");
    let capped = prepared
        .resolve_call_with_definition_session(
            call,
            &mut SemanticRequest::new(&mut limited, &cancellation),
            Some(&mut scalar),
            None,
            false,
        )
        .expect("source refusal must precede the injected preparation failure");
    assert!(matches!(
        capped,
        crate::analyzer::semantic::SemanticOutcome::ExceededBudget { .. }
    ));
    assert!(!tree_seen.get());
    assert!(!prepared.retains_exact_source());
    assert_eq!(prepared.retained_bytes(), 0);
    assert_eq!(limited.resident().source_bytes, 0);
    let error = prepared
        .resolve_call_with_definition_session(
            call,
            &mut SemanticRequest::new(&mut budget, &cancellation),
            Some(&mut scalar),
            None,
            false,
        )
        .expect_err("unused macro preparation must not preempt the frame failure after parsing");
    assert!(tree_seen.get());
    assert!(
        matches!(error, SemanticProviderError::Internal(ref message) if message.as_ref() == FAULT)
    );
    assert!(!prepared.retains_exact_source());
    assert_eq!(
        prepared.retained_bytes(),
        0,
        "unpaid syntax must be discarded"
    );
    assert_eq!(
        budget.resident().source_bytes,
        0,
        "discard must release the source hold"
    );
    fail.set(false);
    let recovered = prepared
        .resolve_call_with_definition_session(
            call,
            &mut SemanticRequest::new(&mut budget, &cancellation),
            Some(&mut scalar),
            None,
            false,
        )
        .expect("same prepared session and budget recover after the fault is cleared");
    assert!(
        frame_seen.get(),
        "recovery must enter a real dependent frame"
    );
    assert!(prepared.retains_exact_source());
    assert!(prepared.retained_bytes() > 0);
    assert!(budget.resident().source_bytes > 0);
    let recovered_value = recovered.available_value().expect("real dispatch answer");
    assert_eq!(recovered_value.candidates().len(), 1);
    let declaration = recovered_value.candidates()[0]
        .target()
        .semantics()
        .locator()
        .declaration();
    let [.., owner, method] = declaration.segments() else {
        panic!("expected the structured Concrete.run declaration: {declaration:?}");
    };
    use crate::analyzer::semantic::DeclarationSegmentKind;
    assert_eq!(owner.kind(), DeclarationSegmentKind::Type);
    assert_eq!(owner.name(), Some("Concrete"));
    assert_eq!(method.kind(), DeclarationSegmentKind::Method);
    assert_eq!(method.name(), Some("run"));
    let mut baseline_budget = SemanticBudget::default();
    let baseline = oracle
        .resolve_call(
            call,
            &mut SemanticRequest::new(&mut baseline_budget, &cancellation),
        )
        .expect("ordinary successful dispatch baseline");
    assert_eq!(
        dispatch_target_shape(&recovered),
        dispatch_target_shape(&baseline)
    );
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;

pub use brokk_bifrost_store_api::diagnostic_kinds::GO_LITERAL_OWNER_UNRESOLVED_DIAGNOSTIC_KIND;

#[cfg(test)]
mod tree_memo_input_tests {
    use super::*;
    use crate::analyzer::{MultiAnalyzer, capture_query_reads};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22647: each scalar admission recharged the supplied Rust primary syntax"
    )]
    fn scalar_memo_omits_only_the_supplied_rust_tree() {
        use brokk_bifrost_core::retention_budget::RetainedBytes;

        let analyzer = MultiAnalyzer::default();
        let scope = AnalyzerQueryScope::new(&analyzer);
        let file = ProjectFile::new(std::env::temp_dir(), "primary.rs");
        let other = ProjectFile::new(std::env::temp_dir(), "secondary.rs");
        let source = "pub fn primary() {}";
        let tree = parse_tree_for_language(&file, Language::Rust, source).unwrap();
        let secondary = parse_tree_for_language(&other, Language::Rust, "fn other() {}").unwrap();
        let mut batch = DefinitionBatchContext::new(&analyzer, scope.token());
        batch.primary_source_tree = Some((file.clone(), tree.clone()));
        let primary_key = (file.clone(), Language::Rust);
        let other_key = (other, Language::Rust);
        batch.trees.insert(primary_key.clone(), Some(tree.clone()));
        batch.trees.insert(other_key.clone(), Some(secondary));

        // Taking the memo via &mut self preserves LIFO drop order with nested
        // query scope guards installed after DefinitionBatchContext::read_scope.
        let cancellation = CancellationToken::new();
        let _deadline = AnalyzerQueryScope::with_cancellation(&analyzer, &cancellation);
        let mut memo = batch.take_scalar_memo(file.clone());
        assert!(!memo.trees.contains_key(&primary_key));
        assert!(memo.trees[&other_key].is_some());
        let exclusive = memo.retained_bytes();
        memo.trees.insert(primary_key, Some(tree.clone()));
        let tree_bytes =
            crate::analyzer::tree_sitter_analyzer::prepared_syntax_retained_bytes(source.len());
        assert!(memo.retained_bytes() >= exclusive + tree_bytes);
        drop(_deadline);
        drop(batch);

        let mut session = ScalarCallTargetSession::new(&analyzer);
        session.initialized = true;
        let (_, returned_memo) = session.resolve_with_memo(
            scope.token(),
            Vec::new(),
            file,
            Arc::from(source),
            &tree,
            Some(&cancellation),
            None,
        );
        assert!(returned_memo.is_some());
    }

    #[test]
    fn tree_parse_memo_hits_are_selected_by_the_exact_source() {
        let memo = TreeParseMemo::new();
        let analyzer = MultiAnalyzer::default();
        let file = ProjectFile::new(std::env::temp_dir(), "memo.py");
        let first = "value = 1\n";
        let (tree, reads) = capture_query_reads(&analyzer, || {
            memo.parse(first, |source| {
                parse_tree_for_language(&file, Language::Python, source)
            })
        });
        let tree = tree.expect("first source parses");
        let (hit, hit_reads) = capture_query_reads(&analyzer, || {
            memo.parse(first, |_| {
                panic!("an exact-source hit must reuse its parse")
            })
        });
        assert_eq!(
            tree.root_node().to_sexp(),
            hit.unwrap().root_node().to_sexp()
        );
        assert_eq!(reads.keys(), hit_reads.keys());
        let changed = memo
            .parse("def value():\n    return 1\n", |source| {
                parse_tree_for_language(&file, Language::Python, source)
            })
            .unwrap();
        assert_ne!(tree.root_node().to_sexp(), changed.root_node().to_sexp());
    }
}

// Exhaustive projected-outcome admission checks for the file-scoped point memo.
#[cfg(any(test, feature = "test-support"))]
mod native_point_identity {
    use super::*;
    use crate::analyzer::native_points::NativePointRegistryIndependent;
    macro_rules! fields {
        ($ty:ty, $($field:ident),+ $(,)?) => {
            impl NativePointRegistryIndependent for $ty {
                fn registry_independent(&self) -> bool {
                    let Self { $($field),+ } = self;
                    true $(&& $field.registry_independent())+
                }
            }
        };
    }
    fields!(
        DefinitionResolution,
        outcome,
        evidence,
        call_binding_discharge_digests
    );
    fields!(
        DefinitionLookupOutcome,
        selection_reason,
        selected_sites,
        inventory_evidence,
        incomplete_evidence,
        modeled_definitions,
        status,
        reference,
        definitions,
        lexical_definition,
        diagnostics
    );
    impl NativePointRegistryIndependent
        for brokk_bifrost_store_api::selection::ReferenceInventoryCompleteness
    {
        fn registry_independent(&self) -> bool {
            use brokk_bifrost_store_api::selection::ReferenceInventoryCompleteness;
            match self {
                ReferenceInventoryCompleteness::Certified
                | ReferenceInventoryCompleteness::Unavailable => true,
                ReferenceInventoryCompleteness::Incomplete(completion, _) => matches!(
                    completion,
                    brokk_bifrost_store_api::resolution::ResolutionCompletion::Complete
                ),
            }
        }
    }
    impl NativePointRegistryIndependent for DefinitionLookupEvidence {
        fn registry_independent(&self) -> bool {
            // Native reasons can carry identities owned by one selected operation.
            matches!(
                self.completion,
                brokk_bifrost_store_api::resolution::ResolutionCompletion::Complete
            )
        }
    }
    fields!(NavigationTarget, code_unit, declaration_range);
    fields!(DefinitionLookupDiagnostic, kind, message, claim);
    fields!(UnindexedClaim, kind, subjects, role);
    impl NativePointRegistryIndependent
        for crate::analyzer::semantic::call_binding::FixedArrayInvocation
    {
        fn registry_independent(&self) -> bool {
            true
        }
    }
    impl NativePointRegistryIndependent for CallEvidence {
        fn registry_independent(&self) -> bool {
            let Self {
                source_member_evidence,
                fixed_array_source,
                native_resolution,
                model_member_selection,
                authority,
                call_application,
                dispatch_extensibility,
                exact_external_call,
                external_callee_identity,
                selection_callable: _,
                binding_external_call,
                member_value_unproven: _,
            } = self;
            // NativeResolutionCompletion carries SelectedContextIdentities:
            // its query-local registry must never cross selected operations.
            // Java currently leaves this field None; only Go publishes it.
            native_resolution.is_none()
                && fixed_array_source
                    .as_ref()
                    .is_none_or(|(target, _)| target.registry_independent())
                && source_member_evidence.is_none()
                && model_member_selection.registry_independent()
                && authority.registry_independent()
                && call_application.registry_independent()
                && dispatch_extensibility.registry_independent()
                && exact_external_call.registry_independent()
                && binding_external_call.registry_independent()
                && external_callee_identity.registry_independent()
        }
    }
    fields!(
        brokk_bifrost_store::analyzer::store::resolution_operation::native_units::ProjectedNativeModelMemberSelection,
        native_target_count,
        candidates,
        complete,
        outcome,
        undeclared_owner,
        identityless_shapes
    );
    fields!(
        brokk_bifrost_store::analyzer::store::resolution_operation::native_units::NativeInvocationShape,
        parameter_count,
        variadic
    );
    impl NativePointRegistryIndependent
        for brokk_bifrost_store::analyzer::store::resolution_operation::native_units::NativeInvocationOutcome
    {
        fn registry_independent(&self) -> bool {
            use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::NativeInvocationContentCause;
            match self {
                Self::NoApplicable
                | Self::Ambiguous
                | Self::Unproven(NativeInvocationContentCause::OpenEvidence) => true,
            }
        }
    }
    fields!(
        brokk_bifrost_store::analyzer::store::resolution_operation::native_units::ProjectedNativeModelMember,
        member,
        declaration,
        owner,
        owner_path,
        receiver_owner,
        receiver_pointer_depth,
        receiver_addressable,
        receiver_runtime,
        receiver_proven,
        selected,
        selection_complete,
        abstract_owner,
        owner_path_members_exact,
        receiver_is_declaring_owner,
        complete,
        incomplete_reasons,
        rejected
    );
    fields!(
        ExactExternalCallProof,
        fixed_array_invocation,
        implicit_receiver,
        ruby_is_static,
        unadmitted_receiver_deref,
        receiver_adjustments,
        canonical_callee,
        call_application,
        dispatch_extensibility,
        declaration_is_abstract,
        declaration_only,
        parameter_count,
        source_jdk_artifact,
        python_runtime_artifact,
        python_formal_slots,
        python_model_manifest_sha256,
        external_member_identity,
        receiver_passing_record,
        type_argument_bindings,
        receiver_result_discharges
    );
    fields!(
        crate::analyzer::semantic::ReceiverOnlyRecord,
        pack_digest,
        record_id,
        mode
    );
    impl NativePointRegistryIndependent for crate::analyzer::semantic::ReceiverPassingMode {
        fn registry_independent(&self) -> bool {
            match self {
                Self::Shared | Self::Mutable | Self::Owned => true,
            }
        }
    }
    impl NativePointRegistryIndependent for crate::analyzer::semantic_model::ReceiverAdjustment {
        fn registry_independent(&self) -> bool {
            // This sealed key contains owned exact declaration strings and
            // summary-content identities, no selected-operation SemanticIds.
            // Its owning crate exhaustively accounts for every field.
            true
        }
    }
    impl NativePointRegistryIndependent for DefinitionLookupStatus {
        fn registry_independent(&self) -> bool {
            match self {
                Self::Resolved
                | Self::Unavailable
                | Self::Incomplete
                | Self::Cancelled
                | Self::NotAReference
                | Self::NoDefinition
                | Self::UnresolvableImportBoundary
                | Self::Ambiguous
                | Self::UnsupportedLanguage
                | Self::InvalidLocation
                | Self::NotFound
                | Self::ExceededBudget(_) => true,
            }
        }
    }
    impl NativePointRegistryIndependent for DefinitionResolutionAuthority {
        fn registry_independent(&self) -> bool {
            match self {
                Self::Incumbent | Self::NativeJavaSelected | Self::NativeGoSelected => true,
            }
        }
    }
    impl NativePointRegistryIndependent for CallApplicationKind {
        fn registry_independent(&self) -> bool {
            match self {
                Self::PackageFunction
                | Self::BoundReceiver
                | Self::ExtensionArgument
                | Self::ReceiverBindingUnknown
                | Self::Unknown => true,
            }
        }
    }
    impl NativePointRegistryIndependent for UnindexedClaimKind {
        fn registry_independent(&self) -> bool {
            match self {
                Self::ExternalBoundary | Self::ResolvedExternal | Self::UnindexedOwner => true,
            }
        }
    }
    impl NativePointRegistryIndependent for ClaimSubjectRole {
        fn registry_independent(&self) -> bool {
            match self {
                Self::Module | Self::Type | Self::Member | Self::Any => true,
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[path = "owner_memo_tests.rs"]
pub mod owner_memo_tests;

#[cfg(test)]
mod external_entitlement_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon(
        "#15892: external entitlements admit only UBI; inactive and unsupported retain NoDefinition"
    )]
    fn admits_status() {
        use RustClosedWorld::*;
        for proof in [
            ProvedExternalBoundary,
            ModelBackedExternal,
            ExactExternalCallable,
        ] {
            assert!(proof.admits(DefinitionLookupStatus::UnresolvableImportBoundary));
            assert!(!proof.admits(DefinitionLookupStatus::NoDefinition));
        }
        for proof in [InactiveSelection, UnsupportedSurface] {
            assert!(proof.admits(DefinitionLookupStatus::NoDefinition));
            assert!(proof.admits(DefinitionLookupStatus::UnresolvableImportBoundary));
        }
        let answer = boundary_unchecked(
            "unentitled".into(),
            UnindexedClaim::external_boundary("dep", ClaimSubjectRole::Any),
        );
        assert_eq!(
            hold_rust_answer_to_its_proof(answer).status,
            DefinitionLookupStatus::Incomplete
        );
    }
}
