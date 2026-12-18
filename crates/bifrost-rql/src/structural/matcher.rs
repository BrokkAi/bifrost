//! Pattern evaluation over one file's normalized facts.
//!
//! The matcher never sees JSON or grammar node names: patterns are the typed
//! IR from `query`, facts the arena from `facts`. Negative constraints
//! (`not_has`, `not_inside`) are evaluated here and only here — planners must
//! never prune on them.
//!
//! Recursion note: `eval_pattern` recurses over *pattern* nesting, which is
//! bounded by the query the caller wrote (and by serde_json's 128-level parse
//! limit), not by source file shape — the fact arena itself is walked with
//! loops and parent links.

use super::facts::{FileFacts, NormalizedNode, RoleTarget, Span};
use super::kinds::{NormalizedKind, Role};
use crate::analyzer::semantic::ContentIdentity;
use crate::analyzer::{ProjectFile, Range};
use crate::cancellation::CancellationToken;
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::analyzer::structural::provider::StructuralFactProvider;
use brokk_bifrost_core::analyzer::structural::facts::{ArgumentMode, operator_name};
use brokk_bifrost_core::analyzer::structural::kinds::{
    RoleCoverage, RoleCoverageGap, RoleCoverageGaps,
};
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
use brokk_bifrost_rql::{CodeQuerySeed, Pattern};
use brokk_bifrost_rql_api::structural::results::{
    CodeQueryDiagnosticCode, GapCapture, GapSite, GapSiteLocation,
};

/// The fact budget of [`match_query`], which runs outside any query execution.
#[cfg(any(test, feature = "test-support"))]
const MAX_PATTERN_EXAMINED_FACTS: u64 = 2_000_000;
pub(super) const MAX_RENDERED_CAPTURE_BYTES_PER_RESPONSE: usize = 16 * 1024 * 1024;
const MAX_EACH_CAPTURE_BYTES_PER_ROW: usize = 1024 * 1024;
/// Fixed charge per binding created under `each`, for its label and metadata,
/// added to the length of its copied text.
pub(super) const EACH_CAPTURE_BINDING_OVERHEAD_BYTES: usize = 64;
/// Bindings copied under `each`, so a test can see that an exhausted row
/// budget stops binding creation instead of only discarding the bindings.
#[cfg(test)]
pub(crate) static EACH_BINDINGS_BUILT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

/// Recorded callable-signature facts for one declaration range, looked up from
/// persisted `SignatureMetadata` rather than from FileFacts.
pub(crate) struct CallableSignatureFacts {
    pub modifiers_recorded: bool,
    pub visibility: Option<DeclaredVisibility>,
    pub parameter_types: Option<Vec<String>>,
}

/// Workspace-backed lookup from a callable fact's exact range to its recorded
/// signature metadata. Nested `:has` patterns use the same oracle as the root.
pub(crate) trait CallableSignatureOracle {
    fn lookup(&self, range: Range) -> Option<CallableSignatureFacts>;
    fn qualifying_type_matches(
        &self,
        _range: Range,
        _expected: &crate::query::InstantiatedType,
    ) -> Option<bool> {
        None
    }
}

/// Query-local lookup from a supported variable read to the exact normalized RHS
/// node of its unique direct function-local assignment guaranteed before this
/// read: scope-unconditional or an earlier statement in the identical immediate
/// suite. An empty slice is a proven absence of such a value; `None` means the
/// relation is incomplete.
pub(crate) trait LocalValueOracle {
    fn lookup(&self, range: Range) -> Option<&[u32]>;
}

/// Workspace-backed semantic owner lookup for declaration containment that
/// cannot be represented by one file's lexical fact parents. Rust impl blocks
/// use this path because the impl's type declaration is a separate syntax
/// tree node and can live in another file.
pub(crate) trait DeclarationOwnerOracle {
    /// `Some(false)` is a proven miss. `None` means several declarations
    /// share the declaration's range and their owners are not proven to be
    /// one declaration, so the containment answer is unknown.
    #[allow(clippy::too_many_arguments)]
    fn owner_matches(
        &self,
        declaration: Range,
        pattern: &Pattern,
        captures: &mut Vec<CaptureBinding>,
        examined_facts: &mut u64,
        incomplete: &CallableSignatureIncomplete,
        cancellation: Option<&CancellationToken>,
        max_examined_facts: u64,
    ) -> Option<bool>;
}

/// Resolution's answer for one selection whose call-ness depends on the
/// member it resolves to, such as Scala's parameterless `entry.getName`
/// (`LanguageKnowledge::resolution_decided_application`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectionApplication {
    /// The member resolves to a callable: the selection is a call site.
    Call,
    /// The member resolves to a non-callable: the selection is a field read.
    NotCall,
    /// Resolution did not decide, so neither answer is proven.
    Undecided,
}

/// One file's resolution-decided selections, keyed by `FieldAccess` fact id.
/// A fact absent from the map is not such a selection.
pub(crate) type SelectionApplications = crate::hash::HashMap<u32, SelectionApplication>;

/// Flags set when a callable-signature predicate cannot be answered because
/// the adapter did not record modifiers or parameter types.
#[derive(Debug)]
pub(crate) struct CountGap {
    pub owner: Range,
    pub role: Role,
    pub lower: usize,
    pub upper: Option<usize>,
    pub min: u32,
    pub max: Option<u32>,
    pub coverage: Option<RoleCoverage>,
}

#[derive(Clone, Copy)]
pub(crate) struct LiteralClassifier(pub &'static dyn StructuralSpec);

impl std::fmt::Debug for LiteralClassifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("StructuralSpec")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum MatcherGap {
    Visibility,
    ParameterTypes,
    DuplicateKey,
    StringValue,
    LocalValue,
    RoleTarget,
    Each,
    ArgumentMode,
    FactBudget,
    RoleCoverage,
    SelectionApplication,
    RoleAbsence,
    DeclarationOwner,
    LoopFrequency,
}

impl MatcherGap {
    fn diagnostic(self) -> (CodeQueryDiagnosticCode, &'static str) {
        use CodeQueryDiagnosticCode as Code;
        match self {
            Self::Visibility => (
                Code::UnsupportedStructuralFeature,
                "Callable visibility is unrecorded or unknown",
            ),
            Self::ParameterTypes => (
                Code::UnsupportedStructuralFeature,
                "Callable parameter types are unrecorded",
            ),
            Self::DuplicateKey => (
                Code::UnsupportedStructuralFeature,
                "Duplicate dictionary-key equality is unsupported",
            ),
            Self::StringValue => (
                Code::UnsupportedStructuralFeature,
                "Decoded string value is unrecorded",
            ),
            Self::LocalValue => (
                Code::UnsupportedStructuralFeature,
                "Local value could not be resolved",
            ),
            Self::RoleTarget => (
                Code::UnsupportedStructuralFeature,
                "Structural role target has no normalized fact",
            ),
            Self::Each => (
                Code::UnsupportedStructuralFeature,
                "Each subtree contains recovered syntax",
            ),
            Self::ArgumentMode => (
                Code::UnsupportedStructuralFeature,
                "Requested argument mode is unrecorded",
            ),
            Self::FactBudget => (
                Code::ExecutionBudgetExhausted,
                "Structural matching exceeded its execution budget",
            ),
            Self::RoleCoverage => (
                Code::StructuralRoleCoverageIncomplete,
                "Structural role coverage is incomplete",
            ),
            Self::SelectionApplication => (
                Code::UnsupportedStructuralFeature,
                "Member selection could not be classified as a call or field read",
            ),
            Self::LoopFrequency => (
                Code::UnsupportedStructuralFeature,
                "Loop child evaluation frequency is unrecorded",
            ),
            Self::RoleAbsence => (
                Code::UnsupportedStructuralFeature,
                "Structural role absence is uncertified",
            ),
            Self::DeclarationOwner => (
                Code::SemanticResultsOmitted,
                "Declarations sharing this range have no single proven owner",
            ),
        }
    }
}

type MatcherGapKey = (MatcherGap, usize, usize, usize);

/// One observation per flagged fact per candidate-file evaluation; the site is
/// the fact's own location, including nested owner reads.
pub(crate) struct CandidateGapSitesGuard<'a> {
    incomplete: &'a CallableSignatureIncomplete,
}

impl Drop for CandidateGapSitesGuard<'_> {
    fn drop(&mut self) {
        self.incomplete.gap_file.set(None);
        *self.incomplete.gap_sites.borrow_mut() = HashSet::new();
        *self.incomplete.gap_files.borrow_mut() = Vec::new();
    }
}

pub(crate) struct MatcherGapFileGuard<'a> {
    incomplete: &'a CallableSignatureIncomplete,
    previous: Option<usize>,
}

impl Drop for MatcherGapFileGuard<'_> {
    fn drop(&mut self) {
        self.incomplete.gap_file.set(self.previous);
    }
}

#[derive(Debug, Default)]
pub(crate) struct CallableSignatureIncomplete {
    gap_file: Cell<Option<usize>>,
    gap_files: RefCell<Vec<PathBuf>>,
    // A few fixed-size words per flagged fact in the candidate or owner files;
    // their resident facts are already charged to the scan's memory grant.
    gap_sites: RefCell<HashSet<MatcherGapKey>>,
    gap_sites_isolated: Cell<usize>,
    pub visibility_unrecorded: Cell<bool>,
    pub parameter_types_unrecorded: Cell<bool>,
    pub duplicate_dictionary_key_unrecorded: Cell<bool>,
    pub string_literal_value_unrecorded: Cell<bool>,
    pub local_value_unresolved: Cell<bool>,
    pub qualifying_type_unresolved: Cell<bool>,
    pub qualifying_type_sites: RefCell<Vec<FactMatch>>,
    pub role_target_unrecorded: Cell<bool>,
    pub loop_frequency_unrecorded: Cell<bool>,
    /// An `each` subtree holds recovered syntax, so its answer is incomplete.
    pub each_incomplete: Cell<bool>,
    pub argument_mode_unrecorded: Cell<bool>,
    /// A scoped probe encountered a previously recorded stop or exhausted a
    /// budget. Negation treats this as unknown, while the stop reason is sticky.
    probe_stopped: Cell<bool>,
    /// Seed-wide execution-budget status; predicate probes never roll it back.
    pub fact_budget_exhausted: Cell<bool>,
    pub fact_budget_refusal: Cell<Option<(u64, u64)>>,
    pub capture_budget_refusal: Cell<Option<(usize, usize, usize)>>,
    pub role_coverage_incomplete: Cell<bool>,
    pub selection_application_undecided: Cell<bool>,
    /// Several declarations share a member's exact range and their
    /// non-lexical owners are not proven to be one declaration.
    pub declaration_owner_ambiguous: Cell<bool>,
    /// A role whose absence needs certification was missing from a fact whose
    /// adapter does not certify it (`Role::absence_needs_certification`).
    pub role_absence_uncertified: Cell<bool>,
    /// An unsupported kind/role cannot prove a failed role predicate.
    pub kind_role_unavailable: Cell<bool>,
    pub supported_kind_roles: Cell<&'static [(NormalizedKind, Role)]>,
    kind_role_table: Cell<
        Option<&'static brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable>,
    >,
    legacy_kwarg_supported: Cell<bool>,
    pub supported_kind_operator_values: Cell<&'static [(NormalizedKind, &'static str)]>,
    negated_probe: Cell<bool>,
    pub provider_language: Cell<Option<crate::analyzer::Language>>,
    /// The roles the language of the facts being matched certifies; the scan
    /// sets it for each provider it visits.
    pub certified_roles: Cell<&'static [Role]>,
    /// Classifies string-literal spellings for the provider being scanned; the
    /// scan sets it. `None` leaves every value-less literal incomplete.
    pub literal_classifier: Cell<Option<LiteralClassifier>>,
    /// The roles behind `role_absence_uncertified`, for the diagnostic.
    pub uncertified_role_absences: RefCell<Vec<Role>>,
    pub role_coverage_gaps: RefCell<Vec<(Range, Role, Option<RoleCoverage>)>>,
    pub count_gaps: RefCell<Vec<CountGap>>,
    /// Set when `each` or `argument-mode` work observed cancellation. It is
    /// not an incompleteness flag: the caller abandons the plan instead of
    /// reporting a partial answer.
    pub cancelled: Cell<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MatcherStop {
    Running,
    ExaminedFacts,
    Cancelled,
}

#[derive(Clone, Copy)]
pub(crate) struct MatcherProviderCapabilities {
    language: crate::analyzer::Language,
    table: Option<&'static brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable>,
    pub(crate) legacy_kwarg_supported: bool,
    certified_roles: &'static [Role],
    pairs: &'static [(NormalizedKind, Role)],
    operator_values: &'static [(NormalizedKind, &'static str)],
    literal_classifier: Option<LiteralClassifier>,
}
impl MatcherProviderCapabilities {
    pub(crate) fn from_provider(
        provider: &dyn StructuralFactProvider,
        needs_legacy_kwarg: bool,
    ) -> Self {
        let table = provider.structural_kind_role_capabilities();
        Self {
            language: provider.structural_language(),
            table,
            legacy_kwarg_supported: table.is_some()
                || !needs_legacy_kwarg
                || provider.structural_supports_role(Role::Kwarg),
            certified_roles: provider.structural_certified_roles(),
            pairs: provider.structural_supported_kind_roles(),
            operator_values: provider.structural_supported_kind_operator_values(),
            literal_classifier: provider
                .structural_literal_classifier()
                .map(LiteralClassifier),
        }
    }
}

impl CallableSignatureIncomplete {
    pub(crate) fn stop_state(&self) -> MatcherStop {
        if self.cancelled.get() {
            MatcherStop::Cancelled
        } else if self.fact_budget_refusal.get().is_some() {
            MatcherStop::ExaminedFacts
        } else {
            MatcherStop::Running
        }
    }

    fn note_stopped_probe(&self) {
        self.probe_stopped.set(true);
        if self.stop_state() == MatcherStop::ExaminedFacts {
            self.fact_budget_exhausted.set(true);
        }
    }

    pub(crate) fn candidate_gap_sites(&self, file: &ProjectFile) -> CandidateGapSitesGuard<'_> {
        debug_assert!(self.gap_file.get().is_none());
        debug_assert!(self.gap_sites.borrow().is_empty());
        debug_assert!(self.gap_files.borrow().is_empty());
        self.gap_files
            .borrow_mut()
            .push(file.rel_path().to_path_buf());
        self.gap_file.set(Some(0));
        CandidateGapSitesGuard { incomplete: self }
    }

    pub(crate) fn gap_site_file(&self, file: &ProjectFile) -> MatcherGapFileGuard<'_> {
        let previous = self.gap_file.get();
        if previous.is_some() {
            let mut files = self.gap_files.borrow_mut();
            let index = files
                .iter()
                .position(|path| path == file.rel_path())
                .unwrap_or_else(|| {
                    files.push(file.rel_path().to_path_buf());
                    files.len() - 1
                });
            self.gap_file.set(Some(index));
        }
        MatcherGapFileGuard {
            incomplete: self,
            previous,
        }
    }

    fn record_gap(&self, flag: MatcherGap, facts: &FileFacts, span: Span) {
        if self.gap_sites_isolated.get() > 0 {
            return;
        }
        let Some(file_index) = self.gap_file.get() else {
            return;
        };
        if !self
            .gap_sites
            .borrow_mut()
            .insert((flag, file_index, span.start_byte, span.end_byte))
        {
            return;
        }
        let start = facts.line_of_byte(span.start_byte);
        let end_byte = if span.end_byte > span.start_byte {
            span.end_byte - 1
        } else {
            span.start_byte
        };
        let end = facts.line_of_byte(end_byte);
        let lines = u32::try_from(start).ok().zip(u32::try_from(end).ok());
        let location = GapSiteLocation::new(None, lines);
        let site = WorkspaceRelativePath::try_from_path(&self.gap_files.borrow()[file_index])
            .ok()
            .and_then(|path| GapSite::site(path, location, flag.diagnostic().1));
        GapCapture::record_gap_site(flag.diagnostic().0, site);
    }

    /// Configure the matcher from the provider whose facts it will inspect.
    #[allow(dead_code)] // Kept for callers that do not cache provider state.
    pub(crate) fn set_provider(&self, provider: &dyn StructuralFactProvider) {
        self.set_provider_capabilities(MatcherProviderCapabilities::from_provider(provider, true));
    }
    pub(crate) fn set_provider_capabilities(&self, caps: MatcherProviderCapabilities) {
        self.provider_language.set(Some(caps.language));
        self.kind_role_table.set(caps.table);
        self.legacy_kwarg_supported.set(caps.legacy_kwarg_supported);
        self.certified_roles.set(caps.certified_roles);
        self.supported_kind_roles.set(caps.pairs);
        self.supported_kind_operator_values
            .set(caps.operator_values);
        self.literal_classifier.set(caps.literal_classifier);
    }
    fn with_capability_view<T>(
        &self,
        f: impl FnOnce(&brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityView<'_>) -> T,
    ) -> T {
        let view = brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityView {
            language: self
                .provider_language
                .get()
                .unwrap_or(crate::analyzer::Language::None),
            reachable: &[],
            table: self.kind_role_table.get(),
            legacy_pairs: self.supported_kind_roles.get(),
            operator_values: self.supported_kind_operator_values.get(),
        };
        f(&view)
    }
    fn trusted_coverage(
        &self,
        facts: &super::facts::FileFacts,
        node: u32,
        role: Role,
    ) -> Option<RoleCoverage> {
        if let Some(table) = self.kind_role_table.get() {
            let fact = facts.node(node);
            if !table.role_coverage_certified_for_fact(fact.kind, fact.secondary_kind, role) {
                return None;
            }
        }
        facts.role_coverage(node, role)
    }

    fn kind_role_unavailable(&self, kind: NormalizedKind, role: Role) -> bool {
        self.with_capability_view(|view| !view.exact_owner_role_supported(kind, role, None))
    }

    pub(crate) fn kind_role_pattern_unavailable(
        &self,
        kind: NormalizedKind,
        role: Role,
        pattern: &Pattern,
    ) -> bool {
        self.with_capability_view(|view| {
            if view.exact_owner_role_supported(kind, role, None) {
                return false;
            }
            if role == Role::Operator && !self.negated_probe.get() {
                return !brokk_bifrost_rql_api::structural::capabilities::operator_pattern_supported_with(
                    pattern, |value| view.exact_owner_role_supported(kind, role, Some(value)),
                );
            }
            true
        })
    }

    fn fact_kind_role_unavailable(
        &self,
        fact: &super::facts::NormalizedNode,
        role: Role,
        selection_call: bool,
        pattern: Option<&Pattern>,
    ) -> bool {
        let unavailable = |kind| match pattern {
            Some(pattern) => self.kind_role_pattern_unavailable(kind, role, pattern),
            None => self.kind_role_unavailable(kind, role),
        };
        if self.kind_role_table.get().is_none() {
            return (role == Role::Kwarg
                && (fact.kinds().any(|kind| role.valid_for(kind)) || selection_call)
                && !self.legacy_kwarg_supported.get())
                || unavailable(fact.kind);
        }
        fact.kinds()
            .filter(|&kind| role.valid_for(kind))
            .any(unavailable)
            || (selection_call
                && (unavailable(NormalizedKind::Call)
                    || match role {
                        Role::Callee => {
                            self.kind_role_unavailable(NormalizedKind::FieldAccess, Role::Field)
                        }
                        Role::Receiver => {
                            self.kind_role_unavailable(NormalizedKind::FieldAccess, Role::Object)
                        }
                        _ => false,
                    }))
    }

    fn record_fact_budget(&self, consumed: u64, limit: u64) {
        self.fact_budget_exhausted.set(true);
        self.probe_stopped.set(true);
        if self.fact_budget_refusal.get().is_none() {
            self.fact_budget_refusal.set(Some((consumed, limit)));
        }
    }

    fn record_capture_budget(&self, consumed: usize, attempted: usize, limit: usize) {
        self.fact_budget_exhausted.set(true);
        self.probe_stopped.set(true);
        if self.capture_budget_refusal.get().is_none() {
            self.capture_budget_refusal
                .set(Some((consumed, attempted, limit)));
        }
    }

    fn flags(&self) -> [&Cell<bool>; 17] {
        let Self {
            gap_file: _,
            gap_files: _,
            gap_sites: _,
            gap_sites_isolated: _,
            visibility_unrecorded,
            parameter_types_unrecorded,
            duplicate_dictionary_key_unrecorded,
            string_literal_value_unrecorded,
            local_value_unresolved,
            qualifying_type_unresolved,
            qualifying_type_sites: _,
            role_target_unrecorded,
            loop_frequency_unrecorded,
            each_incomplete,
            argument_mode_unrecorded,
            probe_stopped,
            fact_budget_exhausted,
            fact_budget_refusal: _,
            capture_budget_refusal: _,
            role_coverage_incomplete,
            selection_application_undecided,
            declaration_owner_ambiguous,
            role_absence_uncertified,
            kind_role_unavailable,
            supported_kind_roles: _,
            kind_role_table: _,
            legacy_kwarg_supported: _,
            supported_kind_operator_values: _,
            negated_probe: _,
            provider_language: _,
            certified_roles: _,
            literal_classifier: _,
            uncertified_role_absences: _,
            role_coverage_gaps: _,
            count_gaps: _,
            cancelled: _,
        } = self;
        [
            visibility_unrecorded,
            parameter_types_unrecorded,
            duplicate_dictionary_key_unrecorded,
            string_literal_value_unrecorded,
            local_value_unresolved,
            qualifying_type_unresolved,
            role_target_unrecorded,
            loop_frequency_unrecorded,
            each_incomplete,
            argument_mode_unrecorded,
            probe_stopped,
            fact_budget_exhausted,
            role_coverage_incomplete,
            selection_application_undecided,
            declaration_owner_ambiguous,
            role_absence_uncertified,
            kind_role_unavailable,
        ]
    }

    // Unknown is not absence. Keep diagnostics sticky while withholding an
    // unproved positive from a negated predicate.
    fn negate(&self, evaluate: impl FnOnce() -> bool) -> bool {
        let flags = self.flags();
        // Isolate this probe so an earlier incomplete candidate cannot mask
        // the same missing capability on this candidate (or a nested not).
        let before = flags.map(|flag| flag.replace(false));
        let previous_negated = self.negated_probe.replace(true);
        let matched = if self.stop_state() == MatcherStop::Running {
            evaluate()
        } else {
            self.note_stopped_probe();
            false
        };
        self.negated_probe.set(previous_negated);
        let unknown = flags.iter().any(|flag| flag.get());
        for (flag, previous) in flags.into_iter().zip(before) {
            flag.set(flag.get() || previous);
        }
        !matched && !unknown
    }

    /// Isolate only the additive qualifying predicate. Other capability and
    /// execution-budget diagnostics remain attributed to their original cause.
    fn qualifying_probe(&self, evaluate: impl FnOnce() -> bool) -> (bool, bool) {
        if self.stop_state() != MatcherStop::Running {
            self.note_stopped_probe();
            return (false, false);
        }
        let previous = self.qualifying_type_unresolved.replace(false);
        let matched = evaluate();
        let unknown = self.qualifying_type_unresolved.replace(previous);
        (matched, unknown)
    }

    pub(crate) fn isolated(&self, evaluate: impl FnOnce() -> bool) -> (bool, bool) {
        let flags = self.flags();
        let before = flags.map(|flag| flag.replace(false));
        self.gap_sites_isolated
            .set(self.gap_sites_isolated.get() + 1);
        let role_gaps = self.role_coverage_gaps.borrow().len();
        let count_gaps = self.count_gaps.borrow().len();
        let uncertified = self.uncertified_role_absences.borrow().len();
        let fact_budget_was_refused = self.fact_budget_refusal.get().is_some();
        let matched = if self.stop_state() == MatcherStop::Running {
            evaluate()
        } else {
            self.note_stopped_probe();
            false
        };
        let unknown = flags.iter().any(|flag| flag.get());
        for (flag, previous) in flags.into_iter().zip(before) {
            flag.set(previous);
        }
        if fact_budget_was_refused || self.fact_budget_refusal.get().is_some() {
            self.fact_budget_exhausted.set(true);
        }
        self.gap_sites_isolated
            .set(self.gap_sites_isolated.get() - 1);
        self.role_coverage_gaps.borrow_mut().truncate(role_gaps);
        self.count_gaps.borrow_mut().truncate(count_gaps);
        self.uncertified_role_absences
            .borrow_mut()
            .truncate(uncertified);
        (matched, unknown)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CaptureBinding {
    pub name: String,
    pub span: Span,
    pub text: String,
    pub start_line: usize,
    pub start_column: usize,
    pub end_line: usize,
    pub end_column: usize,
    pub kind: Option<NormalizedKind>,
    pub source_identity: ContentIdentity,
    /// Facts-arena id of the captured node, when the capture bound a fact
    /// rather than a role target's raw span. Together with the file's
    /// `ContentIdentity` this is the AST identity occurrence rows join on.
    pub node: Option<u32>,
}

/// One match of the query's root pattern: the matched fact plus every capture
/// collected along the accepted pattern path, in pattern order.
#[derive(Debug, Clone)]
pub(crate) struct FactMatch {
    pub selected_pattern_source: super::search::SelectedPatternSourceEvidence,
    pub node: u32,
    pub captures: Arc<[CaptureBinding]>,
    /// A closed language relation may select a source span nested inside the
    /// normalized root fact. The root still owns matching, identity, and
    /// relational semantics; this optional span is only its reported source
    /// location.
    pub reported_range: Option<Range>,
    /// Set when the language relation that selected this match is a
    /// heuristic: the reason it may not hold. Never part of the match's
    /// identity.
    pub heuristic: Option<&'static str>,
}

impl FactMatch {
    /// Explicit and implicit native ranges name the same output location.
    pub(crate) fn effective_range(&self, facts: &FileFacts) -> Range {
        self.reported_range
            .unwrap_or_else(|| facts.node(self.node).range)
    }

    pub(crate) fn display_span(&self, facts: &FileFacts) -> Span {
        let range = self.effective_range(facts);
        Span {
            start_byte: range.start_byte,
            end_byte: range.end_byte,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CommentBlockMember {
    node: u32,
    span: Span,
}

#[derive(Debug, Default)]
struct CommentBlockRelation {
    members: Vec<CommentBlockMember>,
}

impl CommentBlockRelation {
    fn for_file(facts: &FileFacts, examined_facts: &mut u64) -> Self {
        let mut comments = facts
            .nodes()
            .iter()
            .enumerate()
            .filter(|(_, fact)| fact.kind == NormalizedKind::Comment)
            .map(|(node, fact)| {
                (
                    u32::try_from(node).expect("FileFacts node ids fit in u32"),
                    fact.span(),
                )
            })
            .collect::<Vec<_>>();
        comments.sort_unstable_by_key(|&(node, span)| (span.start_byte, span.end_byte, node));
        *examined_facts =
            examined_facts.saturating_add(u64::try_from(comments.len()).unwrap_or(u64::MAX));
        if comments.is_empty() {
            return Self::default();
        }

        let mut relation = Self {
            members: Vec::with_capacity(comments.len()),
        };
        let mut group_start = 0;
        for index in 1..=comments.len() {
            let connected = index < comments.len()
                && comment_tokens_are_consecutive(
                    facts.source(),
                    comments[index - 1].1,
                    comments[index].1,
                );
            if connected {
                continue;
            }
            let block_span = Span {
                start_byte: comments[group_start].1.start_byte,
                end_byte: comments[index - 1].1.end_byte,
            };
            relation
                .members
                .extend(
                    comments[group_start..index]
                        .iter()
                        .map(|&(node, _)| CommentBlockMember {
                            node,
                            span: block_span,
                        }),
                );
            group_start = index;
        }
        relation.members.sort_unstable_by_key(|member| member.node);
        relation
    }

    fn span_for(&self, node: u32) -> Option<Span> {
        self.members
            .binary_search_by_key(&node, |member| member.node)
            .ok()
            .map(|index| self.members[index].span)
    }
}

pub(super) fn comment_tokens_are_consecutive(source: &str, previous: Span, next: Span) -> bool {
    assert!(previous.end_byte <= next.start_byte);
    let gap = source
        .get(previous.end_byte..next.start_byte)
        .expect("comment spans must be UTF-8 aligned source ranges");
    gap.chars().all(char::is_whitespace) && gap.bytes().filter(|byte| *byte == b'\n').count() <= 1
}

/// Evaluate `query` against one file's facts, in source order, stopping after
/// `max_matches` hits. Callers pass one more than they can return so global
/// truncation stays detectable without collecting unbounded per-file results.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn match_query(
    query: &CodeQuerySeed,
    facts: &FileFacts,
    max_matches: usize,
) -> Vec<FactMatch> {
    let mut examined = 0u64;
    let incomplete = CallableSignatureIncomplete::default();
    match_query_candidates(
        query,
        facts,
        0..u32::try_from(facts.nodes().len()).expect("FileFacts node ids fit in u32"),
        max_matches,
        &mut examined,
        None,
        None,
        None,
        None,
        &incomplete,
        &[ArgumentMode::Plain, ArgumentMode::Spread],
        None,
        MAX_PATTERN_EXAMINED_FACTS,
        |_| true,
    )
}

/// The row's `each` capture charge. A rollback point restores both fields
/// together, so a discarded alternative neither keeps its bytes charged nor
/// leaves the budget marked exhausted for a later alternative.
#[derive(Clone, Copy, Default)]
struct EachCaptureBudget {
    bytes: usize,
    /// The charge reached the row cap: no more `each` descendants are tried.
    exhausted: bool,
}

struct PatternEvalContext<'a> {
    qualifying_type_requested: bool,
    examined_facts: &'a mut u64,
    oracle: Option<&'a dyn CallableSignatureOracle>,
    selection_applications: Option<&'a SelectionApplications>,
    local_value_oracle: Option<&'a dyn LocalValueOracle>,
    incomplete: &'a CallableSignatureIncomplete,
    comment_blocks: Option<&'a CommentBlockRelation>,
    recorded_argument_modes: &'a [ArgumentMode],
    each_budget: EachCaptureBudget,
    /// Captures the per-row budget refused so far. No rollback restores it,
    /// so an `each` walk can tell that a failed descendant met the cap even
    /// after the descendant's own rollback cleared `each_budget.exhausted`.
    capture_refusals: u64,
    /// The labels each `each` pattern exports, computed once per matcher call
    /// from the pattern alone and keyed by its address, which is stable while
    /// the query is borrowed.
    each_exports: crate::hash::HashMap<*const Pattern, Rc<std::collections::HashSet<String>>>,
    /// Two bits per containment slot and node, scoped to this file.
    containment_memo: Option<&'a mut ContainmentMemo>,
    containment_eligible: [bool; 4],
    /// Nesting depth of `each` patterns being evaluated; bindings are charged
    /// to `each_budget` only when it is nonzero.
    each_depth: usize,
    cancellation: Option<&'a CancellationToken>,
    max_examined_facts: u64,
}

const CONTAINMENT_MEMO_CAPACITY: usize = 256;

struct ContainmentMemo {
    nodes: [u32; CONTAINMENT_MEMO_CAPACITY],
    bits: [u8; CONTAINMENT_MEMO_CAPACITY],
    len: usize,
}

impl ContainmentMemo {
    fn new() -> Self {
        Self {
            nodes: [0; CONTAINMENT_MEMO_CAPACITY],
            bits: [0; CONTAINMENT_MEMO_CAPACITY],
            len: 0,
        }
    }

    fn prune_for_candidate(&mut self, facts: &FileFacts, id: u32) {
        let mut kept = 0;
        for index in 0..self.len {
            let node = self.nodes[index];
            if node < id && id < facts.subtree_end(node) {
                self.nodes[kept] = node;
                self.bits[kept] = self.bits[index];
                kept += 1;
            }
        }
        self.len = kept;
    }

    fn get(&self, node: u32, slot: ContainmentSlot) -> Option<bool> {
        let idx = self.nodes[..self.len].binary_search(&node).ok()?;
        match (self.bits[idx] >> ((slot as usize) * 2)) & 3 {
            0 => None,
            1 => Some(false),
            2 => Some(true),
            _ => unreachable!("invalid containment memo value"),
        }
    }

    fn insert(&mut self, node: u32, slot: ContainmentSlot, matched: bool) {
        let shift = (slot as usize) * 2;
        let value = if matched { 2u8 } else { 1u8 };
        match self.nodes[..self.len].binary_search(&node) {
            Ok(index) => self.bits[index] = (self.bits[index] & !(3 << shift)) | (value << shift),
            Err(pos) => {
                if pos == CONTAINMENT_MEMO_CAPACITY {
                    return;
                }
                let keep_end = self.len.min(CONTAINMENT_MEMO_CAPACITY - 1);
                self.nodes.copy_within(pos..keep_end, pos + 1);
                self.bits.copy_within(pos..keep_end, pos + 1);
                self.len = (self.len + 1).min(CONTAINMENT_MEMO_CAPACITY);
                self.nodes[pos] = node;
                self.bits[pos] = value << shift;
            }
        }
    }
}

#[derive(Clone, Copy)]
enum ContainmentSlot {
    Inside = 0,
    NotInside = 1,
    InsideDecl = 2,
    InsideIteration = 3,
}

fn containment_memo_eligible(pattern: &Pattern) -> bool {
    let mut pending = vec![pattern];
    while let Some(p) = pending.pop() {
        if p.capture.is_some()
            || p.each.is_some()
            || !p.visibility.is_empty()
            || p.parameter_type.is_some()
            || p.qualifying_type.is_some()
            || p.local_value.is_some()
        {
            return false;
        }
        pending.extend(p.nested_patterns());
    }
    true
}

/// `each` and `argument-mode` work polls cancellation once per this many units.
const CANCELLATION_POLL_INTERVAL: u64 = 256;

/// An `args` or `kwargs` sub-pattern that found no argument can still be
/// asking for a passing mode the adapter never records, even when the role has
/// no edge at all (PHP `f(...$a)` emits none). The absence then proves nothing.
fn flag_unrecorded_argument_modes(
    sub_pattern: &Pattern,
    facts: &FileFacts,
    span: Span,
    context: &PatternEvalContext<'_>,
) {
    let mut stack = vec![sub_pattern];
    while let Some(pattern) = stack.pop() {
        if pattern
            .argument_modes
            .iter()
            .any(|mode| !context.recorded_argument_modes.contains(mode))
        {
            context
                .incomplete
                .record_gap(MatcherGap::ArgumentMode, facts, span);
            context.incomplete.argument_mode_unrecorded.set(true);
            return;
        }
        stack.extend(pattern.nested_patterns());
    }
}

impl PatternEvalContext<'_> {
    /// Poll the token every `CANCELLATION_POLL_INTERVAL` units of new work and
    /// remember a cancellation so the candidate loop and the caller see it.
    fn cancelled_at(&self, work: u64) -> bool {
        if self.incomplete.cancelled.get() {
            self.incomplete.note_stopped_probe();
            return true;
        }
        if work.is_multiple_of(CANCELLATION_POLL_INTERVAL) && self.poll_cancellation() {
            return true;
        }
        false
    }

    fn poll_cancellation(&self) -> bool {
        if self.incomplete.cancelled.get() {
            self.incomplete.note_stopped_probe();
            return true;
        }
        if self
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.incomplete.cancelled.set(true);
            self.incomplete.note_stopped_probe();
            return true;
        }
        false
    }
}

fn charge_examined_fact(
    context: &mut PatternEvalContext<'_>,
    facts: &FileFacts,
    span: Span,
) -> bool {
    if context.incomplete.stop_state() != MatcherStop::Running {
        context.incomplete.note_stopped_probe();
        return false;
    }
    *context.examined_facts = context.examined_facts.saturating_add(1);
    if *context.examined_facts >= context.max_examined_facts {
        context
            .incomplete
            .record_gap(MatcherGap::FactBudget, facts, span);
        context
            .incomplete
            .record_fact_budget(*context.examined_facts, context.max_examined_facts);
        context.poll_cancellation();
        return false;
    }
    !context.cancelled_at(*context.examined_facts)
}

pub(crate) struct PatternEvalInputs<'a> {
    pub(crate) examined_facts: &'a mut u64,
    pub(crate) oracle: Option<&'a dyn CallableSignatureOracle>,
    pub(crate) selection_applications: Option<&'a SelectionApplications>,
    pub(crate) local_value_oracle: Option<&'a dyn LocalValueOracle>,
    pub(crate) incomplete: &'a CallableSignatureIncomplete,
    pub(crate) cancellation: Option<&'a CancellationToken>,
    pub(crate) max_examined_facts: u64,
    pub(crate) recorded_argument_modes: &'a [ArgumentMode],
}

/// Evaluate a sound candidate slice in source order. Candidate selection is
/// never authoritative: this invokes the exact same pattern and containment
/// verifier as the scan path.
/// `examined_facts` accumulates every fact node and role edge the verifier
/// evaluates, including containment ancestor probes and `has`/`not_has`
/// subtree walks; posting-based callers charge execution budget from it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn match_query_candidates(
    query: &CodeQuerySeed,
    facts: &FileFacts,
    candidates: impl IntoIterator<Item = u32>,
    max_matches: usize,
    examined_facts: &mut u64,
    oracle: Option<&dyn CallableSignatureOracle>,
    selection_applications: Option<&SelectionApplications>,
    local_value_oracle: Option<&dyn LocalValueOracle>,
    owner_oracle: Option<&dyn DeclarationOwnerOracle>,
    incomplete: &CallableSignatureIncomplete,
    recorded_argument_modes: &[ArgumentMode],
    cancellation: Option<&CancellationToken>,
    max_examined_facts: u64,
    mut admit: impl FnMut(&FactMatch) -> bool,
) -> Vec<FactMatch> {
    let candidates = candidates.into_iter();
    let mut matches = Vec::new();
    let comment_blocks = query
        .constrains_comment_block_text()
        .then(|| CommentBlockRelation::for_file(facts, examined_facts));
    let containment_eligible = [
        query.inside.as_ref().is_some_and(containment_memo_eligible),
        query
            .not_inside
            .as_ref()
            .is_some_and(containment_memo_eligible),
        query
            .inside_decl
            .as_ref()
            .is_some_and(containment_memo_eligible),
        query
            .inside_iteration
            .as_ref()
            .is_some_and(containment_memo_eligible),
    ];
    let mut containment_memo = ContainmentMemo::new();
    let mut context = PatternEvalContext {
        qualifying_type_requested: seed_constrains_qualifying_type(query),
        examined_facts,
        oracle,
        selection_applications,
        local_value_oracle,
        incomplete,
        comment_blocks: comment_blocks.as_ref(),
        recorded_argument_modes,
        each_budget: EachCaptureBudget::default(),
        capture_refusals: 0,
        each_exports: crate::hash::HashMap::default(),
        containment_memo: Some(&mut containment_memo),
        containment_eligible,
        each_depth: 0,
        cancellation,
        max_examined_facts,
    };
    let root_always_constrains_name = pattern_always_constrains_own_name(&query.root);
    let root_may_constrain_name =
        root_always_constrains_name || pattern_has_positive_own_name(&query.root);
    let mut previous = None;
    let mut refused = false;
    for id in candidates {
        // Only explicitly budgeted walks poll the token; ordinary matching
        // consumes the same cancellation checks it always did.
        if refused || context.incomplete.stop_state() != MatcherStop::Running {
            break;
        }
        debug_assert!((id as usize) < facts.nodes().len());
        debug_assert!(previous.is_none_or(|previous| previous < id));
        previous = Some(id);
        context
            .containment_memo
            .as_deref_mut()
            .expect("file memo")
            .prune_for_candidate(facts, id);
        if matches.len() >= max_matches {
            break;
        }
        let probe = context
            .qualifying_type_requested
            .then_some(context.incomplete);
        // When a multi-name binding is queried with a `:name` constraint (including
        // a mixed `any` where only a `:name`-constrained branch matches this node),
        // evaluate each bound name individually and report each matching name's
        // exact identifier span. Unfiltered queries, unconstrained `any` matches,
        // and single-name bindings evaluate once and report the whole binding span
        // (`reported_range: None`).
        let per_name_spans: Vec<Span> =
            if root_may_constrain_name && facts.node(id).has_multiple_names() {
                let needs_per_name = if root_always_constrains_name {
                    true
                } else {
                    let mut scratch_captures = Vec::new();
                    let previous_budget = context.each_budget;
                    context.each_budget = EachCaptureBudget::default();
                    let incomplete = context.incomplete;
                    let (matched_without_name, unknown) = incomplete.isolated(|| {
                        eval_same_node_pattern(
                            &query.root,
                            facts,
                            id,
                            NameMatchMode::RejectPositiveName,
                            &mut scratch_captures,
                            &mut context,
                        )
                    });
                    context.each_budget = previous_budget;
                    !(matched_without_name || unknown)
                };
                if needs_per_name {
                    facts.node(id).name_spans().collect()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
        let mut eval_one_site = |name_span: Option<Span>,
                                 context: &mut PatternEvalContext<'_>,
                                 matches: &mut Vec<FactMatch>,
                                 refused: &mut bool| {
            context.incomplete.qualifying_type_unresolved.set(false);
            let mut captures = Vec::new();
            context.each_budget = EachCaptureBudget::default();
            let name_mode = name_span.map_or(NameMatchMode::AnyName, |span| {
                NameMatchMode::Specific(span.text(facts.source()))
            });
            let (matched, mut unknown) = probe_candidate_constraint(probe, || {
                eval_same_node_pattern(&query.root, facts, id, name_mode, &mut captures, context)
            });
            if !matched {
                return;
            }
            let mut qualifying_unknown = unknown;
            if let Some(inside) = &query.inside {
                let (matched, undecided) = probe_candidate_constraint(probe, || {
                    eval_containment(
                        inside,
                        ContainmentSlot::Inside,
                        facts,
                        id,
                        &mut captures,
                        context,
                    )
                });
                if !matched {
                    return;
                }
                unknown |= undecided;
                qualifying_unknown |= undecided;
            }
            if let Some(inside_decl) = &query.inside_decl {
                let (matched, undecided) = probe_candidate_constraint(probe, || {
                    eval_declaration_containment(
                        inside_decl,
                        facts,
                        id,
                        &mut captures,
                        owner_oracle,
                        false,
                        context,
                    )
                });
                if !matched {
                    return;
                }
                unknown |= undecided;
                qualifying_unknown |= undecided;
            }
            let mut frequency_gap = false;
            if let Some(pattern) = &query.inside_iteration {
                let previous_frequency_gap =
                    context.incomplete.loop_frequency_unrecorded.replace(false);
                let (matched, undecided) = probe_candidate_constraint(probe, || {
                    eval_declaration_containment(
                        pattern,
                        facts,
                        id,
                        &mut captures,
                        owner_oracle,
                        true,
                        context,
                    )
                });
                frequency_gap = context
                    .incomplete
                    .loop_frequency_unrecorded
                    .replace(previous_frequency_gap);
                if !matched {
                    return;
                }
                unknown |= undecided;
                qualifying_unknown |= undecided && !frequency_gap;
            }
            if let Some(not_inside) = &query.not_inside {
                let mut discarded = Vec::new();
                let incomplete = context.incomplete;
                let previous_budget = context.each_budget;
                let (absent, undecided) = probe_candidate_constraint(probe, || {
                    incomplete.negate(|| {
                        eval_containment(
                            not_inside,
                            ContainmentSlot::NotInside,
                            facts,
                            id,
                            &mut discarded,
                            context,
                        )
                    })
                });
                context.each_budget = previous_budget;
                if !absent {
                    return;
                }
                unknown |= undecided;
                qualifying_unknown |= undecided;
            }
            if frequency_gap {
                context.incomplete.loop_frequency_unrecorded.set(true);
                context.incomplete.record_gap(
                    MatcherGap::LoopFrequency,
                    facts,
                    facts.node(id).span(),
                );
            }
            let reported_range = name_span.map(|span| facts.range_of_span(span));
            if unknown {
                if qualifying_unknown {
                    context
                        .incomplete
                        .qualifying_type_sites
                        .borrow_mut()
                        .push(FactMatch {
                            selected_pattern_source: Default::default(),
                            node: id,
                            captures: Default::default(),
                            reported_range,
                            heuristic: None,
                        });
                }
                return;
            }
            let matched = FactMatch {
                selected_pattern_source: Default::default(),
                node: id,
                captures: captures.into(),
                reported_range,
                heuristic: None,
            };
            if admit(&matched) {
                matches.push(matched);
            } else {
                *refused = true;
            }
        };
        if per_name_spans.is_empty() {
            eval_one_site(None, &mut context, &mut matches, &mut refused);
        } else {
            for span in per_name_spans {
                if refused
                    || context.incomplete.stop_state() != MatcherStop::Running
                    || matches.len() >= max_matches
                {
                    break;
                }
                eval_one_site(Some(span), &mut context, &mut matches, &mut refused);
            }
        }
    }
    matches
}

#[derive(Debug, Clone, Copy)]
enum NameMatchMode<'a> {
    /// Any bound name of the node may satisfy a `:name` predicate.
    AnyName,
    /// Only this specific bound name may satisfy a `:name` predicate.
    Specific(&'a str),
    /// Reject any positive `:name` predicate on this node (used to check
    /// whether a mixed `any` pattern matches without filtering by name).
    RejectPositiveName,
}

fn pattern_always_constrains_own_name(pattern: &Pattern) -> bool {
    pattern.name.is_some()
        || pattern.all.iter().any(pattern_always_constrains_own_name)
        || (!pattern.any.is_empty() && pattern.any.iter().all(pattern_always_constrains_own_name))
}

fn pattern_has_positive_own_name(pattern: &Pattern) -> bool {
    pattern.name.is_some()
        || pattern.all.iter().any(pattern_has_positive_own_name)
        || pattern.any.iter().any(pattern_has_positive_own_name)
}

fn seed_constrains_qualifying_type(seed: &CodeQuerySeed) -> bool {
    seed.inside_iteration.is_some()
        || std::iter::once(&seed.root)
            .chain(seed.inside.iter())
            .chain(seed.inside_decl.iter())
            .chain(seed.inside_iteration.iter())
            .chain(seed.not_inside.iter())
            .any(Pattern::constrains_qualifying_type)
}

/// For the new semantic predicate, Unknown is a provisional conjunction
/// operand; another proven false can still decide this candidate.
fn probe_candidate_constraint(
    incomplete: Option<&CallableSignatureIncomplete>,
    evaluate: impl FnOnce() -> bool,
) -> (bool, bool) {
    match incomplete {
        Some(incomplete) => {
            let (matched, unknown) = incomplete.qualifying_probe(evaluate);
            (matched || unknown, unknown)
        }
        None => (evaluate(), false),
    }
}

/// Whether choosing a different positive witness can change exported captures.
/// Predicate-only children (`not`, counts and local-value) keep their captures local.
fn pattern_exports_captures(pattern: &Pattern) -> bool {
    pattern.capture.is_some()
        || pattern.has.as_deref().is_some_and(pattern_exports_captures)
        || pattern
            .each
            .as_deref()
            .is_some_and(pattern_exports_captures)
        || pattern.all.iter().any(pattern_exports_captures)
        || pattern.any.iter().any(pattern_exports_captures)
        || Role::single_target_roles().iter().any(|role| {
            pattern
                .single_role_pattern(*role)
                .is_some_and(pattern_exports_captures)
        })
        || Role::list_target_roles().iter().any(|role| {
            pattern
                .list_role_patterns(*role)
                .iter()
                .any(pattern_exports_captures)
        })
        || pattern
            .kwargs
            .iter()
            .any(|(_, child)| pattern_exports_captures(child))
}

/// Existential relations discard qualifying uncertainty only when a candidate
/// proves the relation. Returning provisional true keeps Unknown available to
/// later conjunctions; the enclosing pattern withholds that candidate's row.
fn qualifying_any<'a, T>(
    incomplete: Option<&CallableSignatureIncomplete>,
    exports_captures: impl FnOnce() -> bool,
    candidates: impl IntoIterator<Item = T>,
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'a>,
    mut evaluate: impl FnMut(T, &mut Vec<CaptureBinding>, &mut PatternEvalContext<'a>) -> bool,
) -> bool {
    let Some(incomplete) = incomplete else {
        for candidate in candidates {
            if context.incomplete.stop_state() != MatcherStop::Running {
                context.incomplete.note_stopped_probe();
                break;
            }
            if evaluate(candidate, captures, context) {
                return true;
            }
        }
        return false;
    };
    let checkpoint = captures.len();
    let previous_budget = context.each_budget;
    let mut unknown = false;
    for candidate in candidates {
        if incomplete.stop_state() != MatcherStop::Running {
            incomplete.note_stopped_probe();
            break;
        }
        let (matched, undecided) =
            incomplete.qualifying_probe(|| evaluate(candidate, captures, context));
        if matched && !undecided {
            // An earlier possible witness wins if it resolves to true. Its
            // captures have not been proved equivalent to this later witness.
            if unknown && exports_captures() {
                incomplete.qualifying_type_unresolved.set(true);
                captures.truncate(checkpoint);
                context.each_budget = previous_budget;
            }
            return true;
        }
        unknown |= undecided;
    }
    if unknown {
        incomplete.qualifying_type_unresolved.set(true);
    }
    unknown
}

fn argument_mode_owner(kind: NormalizedKind) -> bool {
    kind.satisfies(NormalizedKind::Call) || kind == NormalizedKind::Decorator
}

/// Greedy subsequence scan under one interpretation of a qualifying unknown.
/// The known scan proves a complete witness; the possible scan preserves earlier
/// undecided positions when a later known position is needed by the next pattern.
fn ordered_role_scan(
    patterns: &[Pattern],
    targets: &[&RoleTarget],
    owner_kind: NormalizedKind,
    facts: &FileFacts,
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'_>,
    accepts: fn(bool, bool) -> bool,
) -> (Result<(), usize>, bool, bool) {
    let mut cursor = 0;
    let mut unknown = false;
    let mut capture_uncertain = false;
    for (pattern_index, pattern) in patterns.iter().enumerate() {
        let mut advanced = false;
        while let Some(target) = targets.get(cursor) {
            let index = cursor;
            cursor += 1;
            let incomplete = context.incomplete;
            let (matched, undecided) = if pattern.constrains_qualifying_type() {
                incomplete.qualifying_probe(|| {
                    eval_target(
                        pattern,
                        facts,
                        IndexedRoleTarget {
                            target,
                            owner_kind,
                            index: Some(index),
                            name: None,
                        },
                        captures,
                        context,
                    )
                })
            } else {
                (
                    eval_target(
                        pattern,
                        facts,
                        IndexedRoleTarget {
                            target,
                            owner_kind,
                            index: Some(index),
                            name: None,
                        },
                        captures,
                        context,
                    ),
                    false,
                )
            };
            unknown |= undecided;
            capture_uncertain |= undecided
                && patterns[pattern_index..]
                    .iter()
                    .any(pattern_exports_captures);
            if accepts(matched, undecided) {
                advanced = true;
                break;
            }
        }
        if !advanced {
            return (Err(pattern_index), unknown, capture_uncertain);
        }
    }
    (Ok(()), unknown, capture_uncertain)
}

fn ordered_roles_match(
    patterns: &[Pattern],
    targets: &[&RoleTarget],
    owner_kind: NormalizedKind,
    facts: &FileFacts,
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'_>,
) -> Result<(), usize> {
    let checkpoint = captures.len();
    let previous_budget = context.each_budget;
    let (matched, unknown, capture_uncertain) = ordered_role_scan(
        patterns,
        targets,
        owner_kind,
        facts,
        captures,
        context,
        |matched, unknown| matched && !unknown,
    );
    if matched.is_ok() || !unknown {
        if matched.is_ok() && capture_uncertain {
            context.incomplete.qualifying_type_unresolved.set(true);
            captures.truncate(checkpoint);
            context.each_budget = previous_budget;
        }
        return matched;
    }
    captures.truncate(checkpoint);
    context.each_budget = previous_budget;
    let (possible, _, _) = ordered_role_scan(
        patterns,
        targets,
        owner_kind,
        facts,
        captures,
        context,
        |matched, unknown| matched || unknown,
    );
    // A possible witness exports no captures; the enclosing candidate is withheld.
    captures.truncate(checkpoint);
    context.each_budget = previous_budget;
    if possible.is_ok() {
        context.incomplete.qualifying_type_unresolved.set(true);
    }
    possible
}

/// Does some strict ancestor of `node` match `pattern`? The nearest matching
/// ancestor wins (its captures are kept).
fn eval_containment_pattern(
    pattern: &Pattern,
    slot: ContainmentSlot,
    facts: &FileFacts,
    node: u32,
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'_>,
) -> bool {
    if context.incomplete.stop_state() != MatcherStop::Running {
        context.incomplete.note_stopped_probe();
        return false;
    }
    if context.each_depth != 0 || !context.containment_eligible[slot as usize] {
        return eval_pattern(pattern, facts, node, captures, context);
    }
    let cached = context
        .containment_memo
        .as_deref()
        .and_then(|memo| memo.get(node, slot));
    if let Some(matched) = cached {
        if *context.examined_facts >= context.max_examined_facts {
            context
                .incomplete
                .record_gap(MatcherGap::FactBudget, facts, facts.node(node).span());
            context
                .incomplete
                .record_fact_budget(*context.examined_facts, context.max_examined_facts);
            context.poll_cancellation();
            return false;
        }
        *context.examined_facts = context.examined_facts.saturating_add(1);
        if context.cancelled_at(*context.examined_facts) {
            return false;
        }
        return matched;
    }
    let incomplete = context.incomplete;
    let flags = incomplete.flags();
    let before = flags.map(|flag| flag.replace(false));
    let lengths = (
        incomplete.role_coverage_gaps.borrow().len(),
        incomplete.count_gaps.borrow().len(),
        incomplete.uncertified_role_absences.borrow().len(),
        incomplete.gap_files.borrow().len(),
        incomplete.gap_sites.borrow().len(),
        incomplete.qualifying_type_sites.borrow().len(),
    );
    let refusals = (
        incomplete.fact_budget_refusal.get(),
        incomplete.capture_budget_refusal.get(),
        context.capture_refusals,
    );
    let mut scratch = Vec::new();
    let matched = eval_pattern(pattern, facts, node, &mut scratch, context);
    assert!(
        scratch.is_empty(),
        "capture-free containment emitted a capture"
    );
    let any_flag = flags.iter().any(|flag| flag.get());
    for (flag, previous) in flags.iter().zip(before) {
        flag.set(flag.get() || previous);
    }
    if !any_flag
        && lengths
            == (
                incomplete.role_coverage_gaps.borrow().len(),
                incomplete.count_gaps.borrow().len(),
                incomplete.uncertified_role_absences.borrow().len(),
                incomplete.gap_files.borrow().len(),
                incomplete.gap_sites.borrow().len(),
                incomplete.qualifying_type_sites.borrow().len(),
            )
        && refusals
            == (
                incomplete.fact_budget_refusal.get(),
                incomplete.capture_budget_refusal.get(),
                context.capture_refusals,
            )
        && incomplete.stop_state() == MatcherStop::Running
        && incomplete.gap_sites_isolated.get() == 0
        && let Some(memo) = context.containment_memo.as_deref_mut()
    {
        memo.insert(node, slot, matched);
    }
    matched
}

fn eval_containment(
    pattern: &Pattern,
    slot: ContainmentSlot,
    facts: &FileFacts,
    node: u32,
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'_>,
) -> bool {
    let mut current = facts.node(node).parent;
    let ancestors = std::iter::from_fn(|| {
        let ancestor = current?;
        current = facts.node(ancestor).parent;
        Some(ancestor)
    });
    qualifying_any(
        pattern
            .constrains_qualifying_type()
            .then_some(context.incomplete),
        || pattern_exports_captures(pattern),
        ancestors,
        captures,
        context,
        |ancestor, captures, context| {
            eval_containment_pattern(pattern, slot, facts, ancestor, captures, context)
        },
    )
}

/// Does some strict ancestor of `node` match `pattern` before a non-matching
/// callable declaration boundary? A matching callable ancestor itself remains
/// visible, so direct contents of a function or lambda can select that owner.
fn eval_declaration_containment(
    pattern: &Pattern,
    facts: &FileFacts,
    node: u32,
    captures: &mut Vec<CaptureBinding>,
    owner_oracle: Option<&dyn DeclarationOwnerOracle>,
    iteration: bool,
    context: &mut PatternEvalContext<'_>,
) -> bool {
    let mut current = facts.node(node).parent;
    let mut boundary = false;
    let incomplete = context.incomplete;
    let ancestors = std::iter::from_fn(|| {
        if iteration && incomplete.stop_state() != MatcherStop::Running {
            incomplete.note_stopped_probe();
            return None;
        }
        let ancestor = current?;
        boundary = facts
            .node(ancestor)
            .kind
            .satisfies(NormalizedKind::Callable);
        current = if boundary {
            None
        } else {
            facts.node(ancestor).parent
        };
        Some(ancestor)
    });
    let missing_frequency = Cell::new(false);
    let matched = qualifying_any(
        (iteration || pattern.constrains_qualifying_type()).then_some(context.incomplete),
        || pattern_exports_captures(pattern),
        ancestors,
        captures,
        context,
        |ancestor, captures, context| {
            if !iteration {
                return eval_containment_pattern(
                    pattern,
                    ContainmentSlot::InsideDecl,
                    facts,
                    ancestor,
                    captures,
                    context,
                );
            }
            let site = facts.node(node).span();
            if !charge_examined_fact(context, facts, site) {
                return false;
            }
            if !facts.node(ancestor).kind.satisfies(NormalizedKind::Loop) {
                return false;
            }
            let mut role = None;
            for target in facts.roles(ancestor) {
                if !charge_examined_fact(context, facts, site) {
                    return false;
                }
                if matches!(target.role, Role::LoopPerIteration | Role::LoopOncePerEntry)
                    && target.span.start_byte <= site.start_byte
                    && target.span.end_byte >= site.end_byte
                    && role.is_none_or(|current: &RoleTarget| {
                        target.span.end_byte - target.span.start_byte
                            < current.span.end_byte - current.span.start_byte
                    })
                {
                    role = Some(target);
                }
            }
            if role.is_some_and(|target| target.role == Role::LoopOncePerEntry) {
                return false;
            }
            let checkpoint = captures.len();
            if !eval_containment_pattern(
                pattern,
                ContainmentSlot::InsideIteration,
                facts,
                ancestor,
                captures,
                context,
            ) {
                return false;
            }
            match role.map(|target| target.role) {
                Some(Role::LoopPerIteration) => true,
                None => {
                    captures.truncate(checkpoint);
                    missing_frequency.set(true);
                    context.incomplete.qualifying_type_unresolved.set(true);
                    false
                }
                _ => unreachable!(),
            }
        },
    );
    if missing_frequency.get() && context.incomplete.qualifying_type_unresolved.get() {
        context.incomplete.loop_frequency_unrecorded.set(true);
    }
    if matched {
        return true;
    }
    if boundary || iteration {
        return false;
    }
    let fact = facts.node(node);
    let Some(oracle) = owner_oracle else {
        return false;
    };
    match oracle.owner_matches(
        fact.range,
        pattern,
        captures,
        context.examined_facts,
        context.incomplete,
        context.cancellation,
        context.max_examined_facts,
    ) {
        Some(matched) => matched,
        None => {
            context
                .incomplete
                .record_gap(MatcherGap::DeclarationOwner, facts, fact.span());
            context.incomplete.declaration_owner_ambiguous.set(true);
            false
        }
    }
}

/// Evaluate one declaration pattern against a fact selected by a workspace
/// owner oracle. This deliberately reuses the exact verifier used for ordinary
/// lexical containment, including roles, descendants, signature predicates,
/// and captures.
pub(crate) fn match_owner_pattern(
    pattern: &Pattern,
    facts: &FileFacts,
    node: u32,
    captures: &mut Vec<CaptureBinding>,
    inputs: PatternEvalInputs<'_>,
) -> bool {
    match_owner_pattern_with_name(pattern, facts, node, None, captures, inputs)
}

pub(crate) fn match_owner_pattern_with_name(
    pattern: &Pattern,
    facts: &FileFacts,
    node: u32,
    name_override: Option<&str>,
    captures: &mut Vec<CaptureBinding>,
    inputs: PatternEvalInputs<'_>,
) -> bool {
    let comment_blocks = pattern
        .constrains_comment_block_text()
        .then(|| CommentBlockRelation::for_file(facts, inputs.examined_facts));
    let mut context = PatternEvalContext {
        qualifying_type_requested: pattern.constrains_qualifying_type(),
        examined_facts: inputs.examined_facts,
        oracle: inputs.oracle,
        selection_applications: inputs.selection_applications,
        local_value_oracle: inputs.local_value_oracle,
        incomplete: inputs.incomplete,
        comment_blocks: comment_blocks.as_ref(),
        recorded_argument_modes: inputs.recorded_argument_modes,
        each_budget: EachCaptureBudget::default(),
        capture_refusals: 0,
        each_exports: crate::hash::HashMap::default(),
        containment_memo: None,
        containment_eligible: [false; 4],
        each_depth: 0,
        cancellation: inputs.cancellation,
        max_examined_facts: inputs.max_examined_facts,
    };
    eval_same_node_pattern(
        pattern,
        facts,
        node,
        name_override.map_or(NameMatchMode::AnyName, NameMatchMode::Specific),
        captures,
        &mut context,
    )
}

/// Evaluate `pattern` against the fact `node`. On success the pattern's
/// captures (including nested ones) are appended to `captures`; on failure
/// `captures` is left exactly as it was.
fn eval_pattern(
    pattern: &Pattern,
    facts: &FileFacts,
    node: u32,
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'_>,
) -> bool {
    eval_same_node_pattern(
        pattern,
        facts,
        node,
        NameMatchMode::AnyName,
        captures,
        context,
    )
}

/// Run `evaluate`; on failure restore `captures` and the row's `each` capture
/// budget to their state before the call.
fn eval_with_rollback<'a>(
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'a>,
    evaluate: impl FnOnce(&mut Vec<CaptureBinding>, &mut PatternEvalContext<'a>) -> bool,
) -> bool {
    let checkpoint = captures.len();
    let previous_budget = context.each_budget;
    if !evaluate(captures, context) {
        captures.truncate(checkpoint);
        context.each_budget = previous_budget;
        return false;
    }
    true
}

/// Query-kind contract scope, not a completeness proof: outside it a role
/// constraint keeps its pre-flip semantics.
fn role_constrainable(fact: &NormalizedNode, role: Role) -> bool {
    fact.kinds().any(|kind| role.valid_for(kind))
}

fn eval_pattern_inner_with_name(
    pattern: &Pattern,
    facts: &FileFacts,
    node: u32,
    name_mode: NameMatchMode<'_>,
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'_>,
) -> bool {
    *context.examined_facts = context.examined_facts.saturating_add(1);
    let fact = facts.node(node);
    if let Some(modifier) = pattern.modifier
        && !fact
            .declaration_attributes
            .as_ref()
            .is_some_and(|attributes| {
                attributes
                    .modifiers
                    .iter()
                    .any(|word| word == modifier.label())
            })
    {
        return false;
    }
    if let Some(type_kind) = &pattern.type_kind
        && fact
            .declaration_attributes
            .as_ref()
            .and_then(|attributes| attributes.type_kind.as_ref())
            != Some(type_kind)
    {
        return false;
    }
    // A kind resolution has not decided keeps evaluating the rest of the
    // pattern: only a candidate that would otherwise match is reported as
    // incomplete, and it is withheld rather than matched.
    let mut undecided_kind = false;
    let mut undecided_selection_call = matches!(
        selection_application(context, node),
        Some(SelectionApplication::Undecided)
    ) && pattern.kinds.is_empty();
    if !pattern.kinds.is_empty() {
        let answers = pattern
            .kinds
            .iter()
            .map(|&kind| fact_matches_query_kind(facts, node, kind, context))
            .collect::<Vec<_>>();
        undecided_selection_call = matches!(
            selection_application(context, node),
            Some(SelectionApplication::Undecided)
        ) && answers.contains(&None);
        if !answers.contains(&Some(true)) {
            if !answers.contains(&None) {
                return false;
            }
            undecided_kind = true;
        }
    }
    // An undecided excluded kind excludes the candidate: withholding an
    // unproved positive is the negation's fail-closed answer.
    for &kind in &pattern.not_kinds {
        match fact_matches_query_kind(facts, node, kind, context) {
            Some(false) => {}
            Some(true) => return false,
            None => {
                context
                    .incomplete
                    .record_gap(MatcherGap::SelectionApplication, facts, fact.span());
                context.incomplete.selection_application_undecided.set(true);
                return false;
            }
        }
    }
    if let Some(predicate) = &pattern.name {
        // A spelled call answers to its derived callee name (`attr=`, `[]`);
        // a multi-name binding answers to any of its bound names via the
        // single `node_name_texts` owner unless `name_mode` narrows or rejects it.
        let matched = match name_mode {
            NameMatchMode::AnyName => facts
                .node_name_texts(node)
                .any(|name| predicate.matches(&name)),
            NameMatchMode::Specific(name) => predicate.matches(name),
            NameMatchMode::RejectPositiveName => false,
        };
        if !matched {
            return false;
        }
    }
    if let Some(value) = &pattern.string_value {
        if fact.kind != NormalizedKind::StringLiteral {
            context
                .incomplete
                .record_gap(MatcherGap::StringValue, facts, fact.span());
            context.incomplete.string_literal_value_unrecorded.set(true);
            return false;
        }
        let Some(actual) = fact.string_value.as_deref() else {
            // A character, byte or C-string literal has no string value by
            // construction, so it cannot satisfy a value predicate. Only a
            // literal that lacks a value for another reason is undecided.
            if !context
                .incomplete
                .literal_classifier
                .get()
                .is_some_and(|spec| {
                    spec.0
                        .string_literal_has_no_str_value(fact.span().text(facts.source()))
                })
            {
                context
                    .incomplete
                    .record_gap(MatcherGap::StringValue, facts, fact.span());
                context.incomplete.string_literal_value_unrecorded.set(true);
            }
            return false;
        };
        if !value.matches(actual) {
            return false;
        }
    }
    if let Some(predicate) = &pattern.text
        && !predicate.matches(fact.span().text(facts.source()))
    {
        return false;
    }
    if let Some(predicate) = &pattern.comment_block_text {
        if fact.kind != NormalizedKind::Comment {
            return false;
        }
        let Some(block_span) = context
            .comment_blocks
            .and_then(|relation| relation.span_for(node))
        else {
            return false;
        };
        if !predicate.matches(block_span.text(facts.source())) {
            return false;
        }
    }
    if let Some(expected) = pattern.boolean_value
        && fact.boolean_value != Some(expected)
    {
        return false;
    }
    if let Some(expected) = pattern.unsafe_context
        && fact.unsafe_context != Some(expected)
    {
        return false;
    }
    if let Some(expected) = pattern.is_async
        && fact.is_async != Some(expected)
    {
        return false;
    }
    if let Some(expected) = pattern.parenthesized
        && fact.parenthesized != Some(expected)
    {
        return false;
    }
    if let Some(expected) = &pattern.integer_value
        && fact
            .integer_literal_value
            .as_ref()
            .filter(|value| !value.negative)
            .and_then(|value| value.decimal.as_ref())
            != Some(expected)
    {
        return false;
    }
    if let Some(expected) = pattern.duplicate_key {
        if fact.kind != NormalizedKind::ObjectProperty {
            return false;
        }
        if let Some(parent) = fact.parent {
            for role in facts.roles(parent) {
                if role.role != Role::Element {
                    continue;
                }
                let Some(sibling) = role.node else {
                    continue;
                };
                if facts.node(sibling).kind == NormalizedKind::ObjectProperty
                    && facts.node(sibling).duplicate_key.is_none()
                {
                    context.incomplete.record_gap(
                        MatcherGap::DuplicateKey,
                        facts,
                        facts.node(sibling).span(),
                    );
                    context
                        .incomplete
                        .duplicate_dictionary_key_unrecorded
                        .set(true);
                }
            }
        }
        let Some(actual) = fact.duplicate_key else {
            context
                .incomplete
                .record_gap(MatcherGap::DuplicateKey, facts, fact.span());
            context
                .incomplete
                .duplicate_dictionary_key_unrecorded
                .set(true);
            return false;
        };
        if actual != expected {
            return false;
        }
    }
    if pattern.integer_has_any_bits.is_some()
        || pattern.integer_has_all_bits.is_some()
        || pattern.integer_has_no_bits.is_some()
    {
        let Some(value) = fact.integer_literal_value.as_ref() else {
            return false;
        };
        let low_bits = value.low_bits;
        if pattern
            .integer_has_any_bits
            .is_some_and(|mask| low_bits & mask == 0)
            || pattern
                .integer_has_all_bits
                .is_some_and(|mask| low_bits & mask != mask)
            || pattern
                .integer_has_no_bits
                .is_some_and(|mask| low_bits & mask != 0)
        {
            return false;
        }
    }
    if (pattern.assignment_target_kind.is_some()
        || pattern.assignment_value_kind.is_some()
        || pattern.assignment_target_unstarred_count.is_some()
        || pattern.assignment_value_unstarred_count.is_some()
        || pattern.assignment_target_starred.is_some()
        || pattern.assignment_value_starred.is_some()
        || pattern.assignment_unstarred_count_mismatch.is_some())
        && fact.assignment_shape.is_none()
    {
        return false;
    }
    if let Some(shape) = fact.assignment_shape
        && (pattern
            .assignment_target_kind
            .is_some_and(|expected| expected != shape.target_kind)
            || pattern
                .assignment_value_kind
                .is_some_and(|expected| expected != shape.value_kind)
            || pattern
                .assignment_target_unstarred_count
                .is_some_and(|expected| expected != shape.target_unstarred_count)
            || pattern
                .assignment_value_unstarred_count
                .is_some_and(|expected| expected != shape.value_unstarred_count)
            || pattern
                .assignment_target_starred
                .is_some_and(|expected| expected != shape.target_starred)
            || pattern
                .assignment_value_starred
                .is_some_and(|expected| expected != shape.value_starred)
            || pattern
                .assignment_unstarred_count_mismatch
                .is_some_and(|expected| {
                    expected != (shape.target_unstarred_count != shape.value_unstarred_count)
                }))
    {
        return false;
    }

    if let Some(negated) = &pattern.not {
        let checkpoint = captures.len();
        let previous_budget = context.each_budget;
        let incomplete = context.incomplete;
        let negated_mode = match name_mode {
            NameMatchMode::RejectPositiveName => NameMatchMode::AnyName,
            other => other,
        };
        let absent = if negated.constrains_qualifying_type() {
            let (absent, unknown) = incomplete.qualifying_probe(|| {
                incomplete.negate(|| {
                    eval_same_node_pattern(negated, facts, node, negated_mode, captures, context)
                })
            });
            if unknown {
                incomplete.qualifying_type_unresolved.set(true);
                true
            } else {
                absent
            }
        } else {
            incomplete.negate(|| {
                eval_pattern_inner_with_name(negated, facts, node, negated_mode, captures, context)
            })
        };
        captures.truncate(checkpoint);
        context.each_budget = previous_budget;
        if !absent {
            return false;
        }
    }
    if pattern.all.iter().any(Pattern::constrains_qualifying_type) {
        let mut unknown = false;
        for sub_pattern in &pattern.all {
            let incomplete = context.incomplete;
            let (matched, undecided) = incomplete.qualifying_probe(|| {
                eval_same_node_pattern(sub_pattern, facts, node, name_mode, captures, context)
            });
            if !matched && !undecided {
                return false;
            }
            unknown |= undecided;
        }
        if unknown {
            context.incomplete.qualifying_type_unresolved.set(true);
        }
    } else {
        for sub_pattern in &pattern.all {
            if !eval_same_node_pattern(sub_pattern, facts, node, name_mode, captures, context) {
                return false;
            }
        }
    }
    if !pattern.any.is_empty() {
        if pattern.any.iter().any(Pattern::constrains_qualifying_type) {
            let checkpoint = captures.len();
            let original_budget = context.each_budget;
            let mut matched = false;
            let mut unknown = false;
            let mut capture_uncertain = false;
            for sub_pattern in &pattern.any {
                captures.truncate(checkpoint);
                context.each_budget = original_budget;
                let incomplete = context.incomplete;
                let (accepted, undecided) = incomplete.qualifying_probe(|| {
                    eval_same_node_pattern(sub_pattern, facts, node, name_mode, captures, context)
                });
                if accepted && !undecided {
                    matched = true;
                    if capture_uncertain || (unknown && pattern_exports_captures(sub_pattern)) {
                        context.incomplete.qualifying_type_unresolved.set(true);
                        captures.truncate(checkpoint);
                        context.each_budget = original_budget;
                    }
                    break;
                }
                unknown |= undecided;
                capture_uncertain |= undecided && pattern_exports_captures(sub_pattern);
            }
            if !matched {
                captures.truncate(checkpoint);
                context.each_budget = original_budget;
                if !unknown {
                    return false;
                }
                context.incomplete.qualifying_type_unresolved.set(true);
            }
        } else if !pattern.any.iter().any(|sub_pattern| {
            eval_same_node_pattern(sub_pattern, facts, node, name_mode, captures, context)
        }) {
            return false;
        }
    }
    let roles = facts.roles(node);

    // Arity constrains the matched fact's positional-child count, read
    // straight from the already-extracted role edges -- no re-parse. On a
    // call that is the `Arg` edges; on a collection literal the `Element`
    // edges (#2647). No fact carries both families, so the union is
    // unambiguous, and a fact with neither has arity zero.
    if let Some(arity) = &pattern.arity {
        let positional = roles
            .iter()
            .filter(|target| matches!(target.role, Role::Arg | Role::Element))
            .count();
        if !arity.matches(positional) {
            return false;
        }
    }

    if !pattern.argument_modes.is_empty() {
        let mut matched = false;
        let mut owner = fact.parent;
        let mut parent = true;
        while let Some(id) = owner {
            if !charge_examined_fact(context, facts, fact.span()) {
                return false;
            }
            // An argument's path to its call crosses no statement, block,
            // declaration, callable or type, so past the parent (which may
            // own the node whatever its kind) such an ancestor ends the walk
            // without a match. A wrapper such as a keyword-argument node still
            // reaches its call.
            let ancestor = facts.node(id);
            if !parent
                && (ancestor.kind.is_statement_level()
                    || ancestor.kind == NormalizedKind::Block
                    || ancestor.satisfies_kind(NormalizedKind::Declaration))
            {
                break;
            }
            parent = false;
            let roles = facts.roles(id);
            let mut has_arguments = false;
            let mut owns_node = false;
            for target in roles {
                if !charge_examined_fact(context, facts, fact.span()) {
                    return false;
                }
                let argument = matches!(target.role, Role::Arg | Role::Kwarg);
                has_arguments |= argument;
                if target.node == Some(node) {
                    owns_node = true;
                    matched |= argument
                        && argument_mode_owner(ancestor.kind)
                        && pattern.argument_modes.contains(&target.mode);
                }
            }
            // The nearest ancestor with an edge to the node owns its role, and
            // the nearest argument owner decides whether it is an argument:
            // either ends the walk.
            if has_arguments || owns_node {
                break;
            }
            owner = facts.node(id).parent;
        }
        if !matched {
            if pattern
                .argument_modes
                .iter()
                .any(|mode| !context.recorded_argument_modes.contains(mode))
            {
                context
                    .incomplete
                    .record_gap(MatcherGap::ArgumentMode, facts, fact.span());
                context.incomplete.argument_mode_unrecorded.set(true);
            }
            return false;
        }
    }
    let selection_call = matches!(
        selection_application(context, node),
        Some(SelectionApplication::Call)
    ) || undecided_selection_call;
    let mut used_undecided_selection_call = false;
    if let Some(count) = &pattern.count {
        used_undecided_selection_call |=
            undecided_selection_call && count.role.valid_for(NormalizedKind::Call);
        let mut lower = 0usize;
        let mut unknown_children = 0usize;
        let mut other_unknown_children = 0usize;
        for (index, target) in roles
            .iter()
            .filter(|target| target.role == count.role)
            .enumerate()
        {
            // A count is a predicate: captures and incompleteness from each child
            // belong to that child, never to its siblings or the candidate. The
            // child starts from no captures, so a label the candidate already
            // bound is not an equality constraint on the child.
            let mut child_captures = Vec::new();
            let previous_budget = context.each_budget;
            let incomplete = context.incomplete;
            let mut qualifying_only = false;
            let (matched, unknown) = incomplete.isolated(|| {
                let matched = eval_target(
                    &count.pattern,
                    facts,
                    IndexedRoleTarget {
                        target,
                        owner_kind: fact.kind,
                        index: Some(index),
                        name: None,
                    },
                    &mut child_captures,
                    context,
                );
                qualifying_only = incomplete.qualifying_type_unresolved.get()
                    && incomplete.flags().into_iter().all(|flag| {
                        std::ptr::eq(flag, &incomplete.qualifying_type_unresolved) || !flag.get()
                    });
                matched
            });
            context.each_budget = previous_budget;
            if matched {
                lower += 1;
            } else if unknown {
                unknown_children += 1;
                other_unknown_children += usize::from(!qualifying_only);
            }
        }
        let coverage =
            if context
                .incomplete
                .fact_kind_role_unavailable(fact, count.role, selection_call, None)
            {
                None
            } else {
                context.incomplete.trusted_coverage(facts, node, count.role)
            };
        let upper =
            matches!(coverage, Some(RoleCoverage::Complete)).then_some(lower + unknown_children);
        let min = count.min as usize;
        let max = count.max.map(|max| max as usize);
        if upper.is_some_and(|upper| upper < min) || max.is_some_and(|max| lower > max) {
            return false;
        }
        if lower < min || max.is_some_and(|max| upper.is_none_or(|upper| upper > max)) {
            if matches!(coverage, Some(RoleCoverage::Complete)) && other_unknown_children == 0 {
                // Coverage and every other child capability are proved. Only
                // qualifying answers can change these bounds, so Boolean
                // composition may still decide this candidate.
                context.incomplete.qualifying_type_unresolved.set(true);
            } else {
                context
                    .incomplete
                    .record_gap(MatcherGap::RoleCoverage, facts, fact.span());
                context.incomplete.role_coverage_incomplete.set(true);
                context.incomplete.count_gaps.borrow_mut().push(CountGap {
                    owner: fact.range,
                    role: count.role,
                    lower,
                    upper,
                    min: count.min,
                    max: count.max,
                    coverage,
                });
                return false;
            }
        }
    }

    if !eval_callable_signature(pattern, facts, node, context.oracle, context.incomplete) {
        return false;
    }

    // Single-target roles: the first (typically only) edge of that role must
    // match the sub-pattern; a role constraint on a fact without that edge
    // fails.
    // A spelled call's callee answers to the call's derived callee name.
    let spelled_callee = facts.spelled_callee_name(node);
    for &role in Role::single_target_roles() {
        if let Some(sub_pattern) = pattern.single_role_pattern(role) {
            used_undecided_selection_call |=
                undecided_selection_call && role.valid_for(NormalizedKind::Call);
            let spelled_name = spelled_callee.as_deref().filter(|_| role == Role::Callee);
            let mut saw_target = false;
            let matched = qualifying_any(
                sub_pattern
                    .constrains_qualifying_type()
                    .then_some(context.incomplete),
                || pattern_exports_captures(sub_pattern),
                roles
                    .iter()
                    .filter(|target| target_has_role(target, role, selection_call)),
                captures,
                context,
                |target, captures, context| {
                    saw_target = true;
                    eval_target(
                        sub_pattern,
                        facts,
                        IndexedRoleTarget {
                            target,
                            owner_kind: fact.kind,
                            index: None,
                            name: spelled_name,
                        },
                        captures,
                        context,
                    )
                },
            );
            if !matched {
                if !saw_target || php_scalar_role_has_multiple_targets(fact.kind, role) {
                    mark_php_recovered_role_gap(facts, fact, role, context.incomplete);
                }
                if context.incomplete.fact_kind_role_unavailable(
                    fact,
                    role,
                    selection_call,
                    Some(sub_pattern),
                ) {
                    context.incomplete.kind_role_unavailable.set(true);
                }
                // A fact with no edge for a role proves the role absent only
                // when the adapter emits every edge of that role. A fact whose
                // own kind cannot carry the role (an identifier under a
                // pattern that also admits assignments) is a plain non-match.
                if role.absence_needs_certification()
                    && fact.kinds().any(|kind| role.valid_for(kind))
                    && !roles.iter().any(|target| target.role == role)
                    && fact
                        .kinds()
                        .filter(|&kind| role.valid_for(kind))
                        .any(|kind| {
                            !context.incomplete.with_capability_view(|view| {
                                view.exact_owner_absence_certified(
                                    kind,
                                    role,
                                    context.incomplete.certified_roles.get(),
                                )
                            })
                        })
                {
                    context
                        .incomplete
                        .record_gap(MatcherGap::RoleAbsence, facts, fact.span());
                    context.incomplete.role_absence_uncertified.set(true);
                    let mut absences = context.incomplete.uncertified_role_absences.borrow_mut();
                    if !absences.contains(&role) {
                        absences.push(role);
                    }
                }
                return false;
            }
        }
    }

    // List roles: the listed patterns must match distinct edges of that role
    // in source order, but not necessarily contiguously (greedy subsequence).
    // Arguments, collection elements, JSX attributes, and JSX children are all
    // spelled in order and a decorator list reads the same way, so one rule
    // serves every list role. Reading the roles from the registry rather than
    // naming them is what makes a new list role enforced on arrival: `args`
    // and `decorators` were once hand-written arms and `elements`,
    // `attributes`, and `children` were silently unverified (#2647).
    for &role in Role::list_target_roles() {
        let sub_patterns = pattern.list_role_patterns(role);
        if sub_patterns.is_empty() {
            continue;
        }
        used_undecided_selection_call |=
            undecided_selection_call && role.valid_for(NormalizedKind::Call);
        let targets: Vec<&RoleTarget> = roles.iter().filter(|target| target.role == role).collect();
        if let Err(failed) =
            ordered_roles_match(sub_patterns, &targets, fact.kind, facts, captures, context)
        {
            mark_php_recovered_role_gap(facts, fact, role, context.incomplete);
            if context
                .incomplete
                .fact_kind_role_unavailable(fact, role, selection_call, None)
            {
                context.incomplete.kind_role_unavailable.set(true);
            }
            if role == Role::Arg {
                flag_unrecorded_argument_modes(&sub_patterns[failed], facts, fact.span(), context);
            }
            if role.has_coverage() && role_constrainable(fact, role) {
                let coverage = context.incomplete.trusted_coverage(facts, node, role);
                if !matches!(coverage, Some(RoleCoverage::Complete)) {
                    context
                        .incomplete
                        .record_gap(MatcherGap::RoleCoverage, facts, fact.span());
                    context.incomplete.role_coverage_incomplete.set(true);
                    let gap = (facts.node(node).range, role, coverage);
                    let mut gaps = context.incomplete.role_coverage_gaps.borrow_mut();
                    if !gaps.contains(&gap) {
                        gaps.push(gap);
                    }
                }
            }
            return false;
        }
    }

    // Keyword args match by keyword name.
    for (keyword, value_pattern) in &pattern.kwargs {
        used_undecided_selection_call |= undecided_selection_call;
        let matched = qualifying_any(
            value_pattern
                .constrains_qualifying_type()
                .then_some(context.incomplete),
            || pattern_exports_captures(value_pattern),
            roles.iter().filter(|target| target.role == Role::Kwarg),
            captures,
            context,
            |target, captures, context| {
                target
                    .keyword
                    .is_some_and(|span| span.text(facts.source()) == keyword)
                    && eval_target(
                        value_pattern,
                        facts,
                        IndexedRoleTarget {
                            target,
                            owner_kind: fact.kind,
                            index: None,
                            name: None,
                        },
                        captures,
                        context,
                    )
            },
        );
        if !matched {
            if context.incomplete.fact_kind_role_unavailable(
                fact,
                Role::Kwarg,
                selection_call,
                None,
            ) {
                context.incomplete.kind_role_unavailable.set(true);
            }
            flag_unrecorded_argument_modes(value_pattern, facts, fact.span(), context);
            return false;
        }
    }

    if let Some(has) = &pattern.has
        && !some_descendant_matches(has, facts, node, captures, context)
    {
        return false;
    }
    if let Some(each) = &pattern.each {
        let mut matched = false;
        let mut unknown = false;
        if recovered_region_overlaps(facts, facts.node(node).span()) {
            context
                .incomplete
                .record_gap(MatcherGap::Each, facts, fact.span());
            context.incomplete.each_incomplete.set(true);
        }
        // Only the labels the child guarantees leave the `each`; a label
        // bound by some `any` alternatives alone is dropped, so no row
        // carries a capture that a match may lack.
        let exported = Rc::clone(
            context
                .each_exports
                .entry(std::ptr::from_ref(each.as_ref()))
                .or_insert_with(|| Rc::new(each.guaranteed_capture_names())),
        );
        context.each_depth += 1;
        for candidate in node..facts.subtree_end(node) {
            if context.incomplete.stop_state() != MatcherStop::Running {
                context.incomplete.note_stopped_probe();
                break;
            }
            if *context.examined_facts >= context.max_examined_facts {
                context
                    .incomplete
                    .record_gap(MatcherGap::FactBudget, facts, fact.span());
                context
                    .incomplete
                    .record_fact_budget(*context.examined_facts, context.max_examined_facts);
                break;
            }
            if context.each_budget.exhausted {
                context
                    .incomplete
                    .record_gap(MatcherGap::FactBudget, facts, fact.span());
                context.incomplete.fact_budget_exhausted.set(true);
                break;
            }
            if context.cancelled_at(u64::from(candidate - node)) {
                break;
            }
            let candidate_span = facts.node(candidate).span();
            if candidate_span.start_byte == candidate_span.end_byte {
                // A missing grammar token can be represented as an empty
                // normalized fact without a recovered-region row.
                context
                    .incomplete
                    .record_gap(MatcherGap::Each, facts, candidate_span);
                context.incomplete.each_incomplete.set(true);
                continue;
            }
            if facts.node(candidate).kind == NormalizedKind::SyntaxError {
                context
                    .incomplete
                    .record_gap(MatcherGap::Each, facts, candidate_span);
                context.incomplete.each_incomplete.set(true);
            }
            let mut child_captures = Vec::new();
            let previously_charged = context.each_budget.bytes;
            let previous_refusals = context.capture_refusals;
            let (child_matched, undecided) = if each.constrains_qualifying_type() {
                let incomplete = context.incomplete;
                incomplete.qualifying_probe(|| {
                    eval_pattern(each, facts, candidate, &mut child_captures, context)
                })
            } else {
                (
                    eval_pattern(each, facts, candidate, &mut child_captures, context),
                    false,
                )
            };
            unknown |= undecided;
            if child_matched && !undecided && !context.each_budget.exhausted {
                // Refund the charge of every binding the `each` does not export.
                child_captures.retain(|binding| {
                    let keep = exported.contains(&binding.name);
                    if !keep {
                        context.each_budget.bytes = context.each_budget.bytes.saturating_sub(
                            binding
                                .text
                                .len()
                                .saturating_add(EACH_CAPTURE_BINDING_OVERHEAD_BYTES),
                        );
                    }
                    keep
                });
                matched = true;
                captures.extend(child_captures);
            } else {
                // Drop this descendant's bindings, including nested `each`
                // charges. A descendant that failed after the cap refused one
                // of its captures may have failed only for the cap, and later
                // descendants would build and drop the same bindings again,
                // so the walk ends at the next candidate. An enclosing
                // rollback point clears the mark with the bytes.
                context.each_budget.bytes = previously_charged;
                if context.capture_refusals > previous_refusals {
                    context.each_budget.exhausted = true;
                }
            }
        }
        context.each_depth -= 1;
        if unknown {
            context.incomplete.qualifying_type_unresolved.set(true);
        }
        if context.incomplete.cancelled.get() || (!matched && !unknown) {
            return false;
        }
    }
    if let Some(not_has) = &pattern.not_has {
        let mut discarded = Vec::new();
        let previous_budget = context.each_budget;
        let incomplete = context.incomplete;
        let absent = if not_has.constrains_qualifying_type() {
            let (absent, unknown) = incomplete.qualifying_probe(|| {
                incomplete.negate(|| {
                    some_descendant_matches(not_has, facts, node, &mut discarded, context)
                })
            });
            if unknown {
                incomplete.qualifying_type_unresolved.set(true);
            }
            absent || unknown
        } else {
            incomplete
                .negate(|| some_descendant_matches(not_has, facts, node, &mut discarded, context))
        };
        context.each_budget = previous_budget;
        if !absent {
            return false;
        }
    }

    if let Some(value_pattern) = &pattern.local_value {
        if fact.kind != NormalizedKind::Identifier {
            return false;
        }
        let Some(oracle) = context.local_value_oracle else {
            context
                .incomplete
                .record_gap(MatcherGap::LocalValue, facts, fact.span());
            context.incomplete.local_value_unresolved.set(true);
            return false;
        };
        let Some(targets) = oracle.lookup(fact.range) else {
            context
                .incomplete
                .record_gap(MatcherGap::LocalValue, facts, fact.span());
            context.incomplete.local_value_unresolved.set(true);
            return false;
        };
        let previous_budget = context.each_budget;
        let matched = qualifying_any(
            value_pattern
                .constrains_qualifying_type()
                .then_some(context.incomplete),
            || false,
            targets.iter(),
            captures,
            context,
            |target, _, context| {
                let mut value_captures = Vec::new();
                eval_pattern(value_pattern, facts, *target, &mut value_captures, context)
            },
        );
        // The value captures are dropped even when the value matches.
        context.each_budget = previous_budget;
        if !matched {
            return false;
        }
    }

    if let Some(expected) = &pattern.qualifying_type {
        match context
            .oracle
            .and_then(|oracle| oracle.qualifying_type_matches(fact.range, expected))
        {
            Some(true) => {}
            Some(false) => return false,
            None => {
                context.incomplete.qualifying_type_unresolved.set(true);
            }
        }
    }

    if undecided_kind || used_undecided_selection_call {
        context
            .incomplete
            .record_gap(MatcherGap::SelectionApplication, facts, fact.span());
        context.incomplete.selection_application_undecided.set(true);
        return false;
    }
    if let Some(label) = &pattern.capture
        && !add_capture(
            label,
            fact.span(),
            Some(fact.kind),
            Some(node),
            facts,
            captures,
            context,
        )
    {
        return false;
    }
    true
}

/// Whether `node_id` is a `query_kind` fact; `None` when resolution has not
/// decided whether a resolution-decided selection is a call.
fn fact_matches_query_kind(
    facts: &FileFacts,
    node_id: u32,
    query_kind: NormalizedKind,
    context: &PatternEvalContext<'_>,
) -> Option<bool> {
    let fact = facts.node(node_id);
    if query_kind == NormalizedKind::Call
        && let Some(application) = selection_application(context, node_id)
    {
        return match application {
            SelectionApplication::Call => Some(true),
            SelectionApplication::NotCall => Some(false),
            SelectionApplication::Undecided => None,
        };
    }
    if fact.kind == NormalizedKind::ConcurrentSpawn
        && query_kind == NormalizedKind::Call
        && (node_id + 1..fact.subtree_end).any(|candidate_id| {
            let candidate = facts.node(candidate_id);
            candidate.parent == Some(node_id) && candidate.kind == NormalizedKind::Call
        })
    {
        // A Go `go_statement` wraps its actual call expression. Select the
        // child as the call site; the wrapper remains selectable as
        // `concurrent_spawn`.
        return Some(false);
    }
    Some(fact.satisfies_kind(query_kind))
}

fn selection_application(
    context: &PatternEvalContext<'_>,
    node: u32,
) -> Option<SelectionApplication> {
    context
        .selection_applications
        .and_then(|applications| applications.get(&node).copied())
}

/// Whether `target` fills `role` of the fact it belongs to. A selection that
/// resolution admits as a call reads its member as the callee and its object
/// as the receiver, as the same selection written with arguments does.
fn target_has_role(target: &RoleTarget, role: Role, selection_call: bool) -> bool {
    target.role == role
        || (selection_call
            && matches!(
                (target.role, role),
                (Role::Field, Role::Callee) | (Role::Object, Role::Receiver)
            ))
}

#[allow(clippy::too_many_arguments)]
fn eval_same_node_pattern(
    pattern: &Pattern,
    facts: &FileFacts,
    node: u32,
    name_mode: NameMatchMode<'_>,
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'_>,
) -> bool {
    if !context.qualifying_type_requested || !pattern.constrains_qualifying_type() {
        return eval_with_rollback(captures, context, |captures, context| {
            eval_pattern_inner_with_name(pattern, facts, node, name_mode, captures, context)
        });
    }
    let previous = context.incomplete.qualifying_type_unresolved.replace(false);
    eval_with_rollback(captures, context, |captures, context| {
        let matched =
            eval_pattern_inner_with_name(pattern, facts, node, name_mode, captures, context);
        let unknown = context.incomplete.qualifying_type_unresolved.get();
        context
            .incomplete
            .qualifying_type_unresolved
            .set(previous || (matched && unknown));
        matched && !unknown
    })
}

fn eval_callable_signature(
    pattern: &Pattern,
    facts: &FileFacts,
    node: u32,
    oracle: Option<&dyn CallableSignatureOracle>,
    incomplete: &CallableSignatureIncomplete,
) -> bool {
    let constrains_visibility = !pattern.visibility.is_empty();
    let constrains_parameter_type = pattern.parameter_type.is_some();
    if !constrains_visibility && !constrains_parameter_type {
        return true;
    }
    let fact = facts.node(node);
    if !fact.kind.satisfies(NormalizedKind::Callable) {
        return false;
    }
    let Some(oracle) = oracle else {
        if constrains_visibility {
            incomplete.record_gap(MatcherGap::Visibility, facts, fact.span());
            incomplete.visibility_unrecorded.set(true);
        }
        if constrains_parameter_type {
            incomplete.record_gap(MatcherGap::ParameterTypes, facts, fact.span());
            incomplete.parameter_types_unrecorded.set(true);
        }
        return false;
    };
    let span = fact.span();
    let Some(recorded) = oracle.lookup(Range {
        start_byte: span.start_byte,
        end_byte: span.end_byte,
        start_line: fact.range.start_line,
        end_line: fact.range.end_line,
    }) else {
        // No indexed declaration sits exactly on this callable fact, so nothing
        // recorded its signature. A lambda is the common case: it satisfies
        // Callable but has no declaration row. That is an unanswered constraint,
        // not a clean miss.
        if constrains_visibility {
            incomplete.record_gap(MatcherGap::Visibility, facts, fact.span());
            incomplete.visibility_unrecorded.set(true);
        }
        if constrains_parameter_type {
            incomplete.record_gap(MatcherGap::ParameterTypes, facts, fact.span());
            incomplete.parameter_types_unrecorded.set(true);
        }
        return false;
    };
    if constrains_visibility {
        if !recorded.modifiers_recorded {
            incomplete.record_gap(MatcherGap::Visibility, facts, fact.span());
            incomplete.visibility_unrecorded.set(true);
            return false;
        }
        let Some(visibility) = recorded.visibility else {
            incomplete.record_gap(MatcherGap::Visibility, facts, fact.span());
            incomplete.visibility_unrecorded.set(true);
            return false;
        };
        // `unknown` is the adapter's own statement that it read the
        // declaration and could not classify it, so a constraint on a concrete
        // label is unanswered rather than refuted: `unknown` is never equal to
        // `public`. Only a query that names `unknown` is answered by it.
        // Without this, an adapter that started recording modifiers (JS/TS,
        // Rust, and now Python) would turn every such constraint into a silent
        // clean miss.
        if visibility == DeclaredVisibility::Unknown
            && !pattern.visibility.contains(&DeclaredVisibility::Unknown)
        {
            incomplete.record_gap(MatcherGap::Visibility, facts, fact.span());
            incomplete.visibility_unrecorded.set(true);
            return false;
        }
        if !pattern.visibility.contains(&visibility) {
            return false;
        }
    }
    if let Some(predicate) = &pattern.parameter_type {
        let Some(types) = recorded.parameter_types.as_deref() else {
            incomplete.record_gap(MatcherGap::ParameterTypes, facts, fact.span());
            incomplete.parameter_types_unrecorded.set(true);
            return false;
        };
        if !types.iter().any(|spelling| predicate.matches(spelling)) {
            return false;
        }
    }
    true
}

// PHP's if grammar permits multiple elseif/else alternatives; case/default
// contain multiple statements; and a use declaration can import many clauses.
// Other scalar roles have at most one semantic target (some have multiple name
// edges for that same target), so an observed mismatch remains decisive.
fn php_scalar_role_has_multiple_targets(kind: NormalizedKind, role: Role) -> bool {
    matches!(
        (kind, role),
        (NormalizedKind::If, Role::Alternative)
            | (NormalizedKind::Case, Role::Body)
            | (NormalizedKind::Import, Role::Module)
    )
}

fn mark_php_recovered_role_gap(
    facts: &FileFacts,
    fact: &super::facts::NormalizedNode,
    role: Role,
    incomplete: &CallableSignatureIncomplete,
) {
    if incomplete.provider_language.get() != Some(crate::analyzer::Language::Php)
        || !fact.kinds().any(|kind| role.valid_for(kind))
        // PHP foreach never has a written condition, including during recovery.
        || (fact.kind == NormalizedKind::ForLoop && role == Role::Test)
        || !recovered_region_overlaps(facts, fact.span())
    {
        return;
    }
    incomplete.record_gap(MatcherGap::RoleCoverage, facts, fact.span());
    incomplete.role_coverage_incomplete.set(true);
    let gap = (
        fact.range,
        role,
        Some(RoleCoverage::Incomplete(RoleCoverageGaps::new(
            RoleCoverageGap::Recovery,
        ))),
    );
    let mut gaps = incomplete.role_coverage_gaps.borrow_mut();
    if !gaps.contains(&gap) {
        gaps.push(gap);
    }
}

// A zero-width region (an inserted missing token) touching either
// boundary belongs to the span too: it may close the quantified fact.
// The regions are in source order without overlaps, so a binary search
// finds the first one that does not end before the subtree, and at most
// the boundary regions after it fail the overlap test.
fn recovered_region_overlaps(facts: &FileFacts, span: Span) -> bool {
    let regions = facts.recovered_regions();
    let first = regions.partition_point(|region| region.range.end_byte < span.start_byte);
    regions[first..]
        .iter()
        .take_while(|region| region.range.start_byte <= span.end_byte)
        .any(|region| {
            let range = &region.range;
            if range.start_byte == range.end_byte {
                true
            } else {
                range.start_byte < span.end_byte && range.end_byte > span.start_byte
            }
        })
}

fn some_descendant_matches(
    pattern: &Pattern,
    facts: &FileFacts,
    node: u32,
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'_>,
) -> bool {
    // Facts are stored in pre-order with subtree intervals.
    let stopped = Cell::new(false);
    qualifying_any(
        pattern
            .constrains_qualifying_type()
            .then_some(context.incomplete),
        || pattern_exports_captures(pattern),
        ((node + 1)..facts.subtree_end(node)).take_while(|_| !stopped.get()),
        captures,
        context,
        |candidate, captures, context| {
            if context.incomplete.stop_state() != MatcherStop::Running {
                context.incomplete.note_stopped_probe();
                stopped.set(true);
                return false;
            }
            if context.each_depth > 0 {
                if *context.examined_facts >= context.max_examined_facts {
                    context.incomplete.record_gap(
                        MatcherGap::FactBudget,
                        facts,
                        facts.node(candidate).span(),
                    );
                    context
                        .incomplete
                        .record_fact_budget(*context.examined_facts, context.max_examined_facts);
                    stopped.set(true);
                    return false;
                }
                if context.cancelled_at(*context.examined_facts) {
                    stopped.set(true);
                    return false;
                }
            }
            eval_pattern(pattern, facts, candidate, captures, context)
        },
    )
}

/// Evaluate a sub-pattern against a role target. When the target is itself a
/// normalized fact, full pattern semantics apply to that fact while name
/// predicates prefer the role-derived name when present; otherwise only
/// name/text/capture and boolean combinations can be satisfied from the edge's
/// raw span and derived name. Kind-specific predicates are false on a target
/// without a normalized kind (string-value keeps its existing unrecorded-value
/// diagnostic). Predicates requiring unread structure below or around the
/// target report incomplete: has, not_has, local_value, arguments, keyword
/// arguments, and role constraints.
struct IndexedRoleTarget<'a> {
    target: &'a RoleTarget,
    owner_kind: NormalizedKind,
    index: Option<usize>,
    /// The name the target answers to when it is not its recorded name: the
    /// derived callee name of a spelled call's callee.
    name: Option<&'a str>,
}

fn eval_target(
    pattern: &Pattern,
    facts: &FileFacts,
    indexed: IndexedRoleTarget<'_>,
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'_>,
) -> bool {
    let IndexedRoleTarget {
        target,
        owner_kind,
        index,
        name,
    } = indexed;
    let name = if target.role == Role::Operator {
        Some(operator_name(
            target.canonical_operator.as_deref(),
            target.span.text(facts.source()),
        ))
    } else {
        name.or_else(|| target.name.map(|name| name.text(facts.source())))
    };
    eval_with_rollback(captures, context, |captures, context| {
        pattern.index.is_none_or(|expected| {
            index.is_some_and(|index| u32::try_from(index).ok() == Some(expected))
        }) && match target.node {
            Some(node) => eval_same_node_pattern(
                pattern,
                facts,
                node,
                name.map_or(NameMatchMode::AnyName, NameMatchMode::Specific),
                captures,
                context,
            ),
            None => eval_span_only(pattern, facts, target, owner_kind, name, captures, context),
        }
    })
}

fn eval_span_only(
    pattern: &Pattern,
    facts: &FileFacts,
    target: &RoleTarget,
    owner_kind: NormalizedKind,
    name: Option<&str>,
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'_>,
) -> bool {
    *context.examined_facts = context.examined_facts.saturating_add(1);
    // An un-normalized target has no fact kind: positive kind constraints
    // fail, while `not_kind` is vacuously satisfied (the target provably is
    // none of the normalized kinds).
    if pattern.string_value.is_some() {
        context
            .incomplete
            .record_gap(MatcherGap::StringValue, facts, target.span);
        context.incomplete.string_literal_value_unrecorded.set(true);
        return false;
    }
    if !pattern.kinds.is_empty() {
        return false;
    }
    if !pattern.argument_modes.is_empty()
        && (!argument_mode_owner(owner_kind)
            || !matches!(target.role, Role::Arg | Role::Kwarg)
            || !pattern.argument_modes.contains(&target.mode))
    {
        if pattern
            .argument_modes
            .iter()
            .any(|mode| !context.recorded_argument_modes.contains(mode))
        {
            context
                .incomplete
                .record_gap(MatcherGap::ArgumentMode, facts, target.span);
            context.incomplete.argument_mode_unrecorded.set(true);
        }
        return false;
    }
    if pattern.boolean_value.is_some()
        || pattern.string_value.is_some()
        || pattern.language_rule.is_some()
        || pattern.body_state.is_some()
        || pattern.body_owner.is_some()
        || pattern.is_async.is_some()
        || pattern.unsafe_context.is_some()
        || pattern.modifier.is_some()
        || pattern.type_kind.is_some()
        || pattern.parenthesized.is_some()
        || pattern.integer_value.is_some()
        || pattern.duplicate_key.is_some()
        || pattern.integer_has_any_bits.is_some()
        || pattern.integer_has_all_bits.is_some()
        || pattern.integer_has_no_bits.is_some()
        || pattern.assignment_target_kind.is_some()
        || pattern.assignment_value_kind.is_some()
        || pattern.assignment_target_unstarred_count.is_some()
        || pattern.assignment_value_unstarred_count.is_some()
        || pattern.assignment_target_starred.is_some()
        || pattern.assignment_value_starred.is_some()
        || pattern.assignment_unstarred_count_mismatch.is_some()
        || pattern.arity.is_some()
        || !pattern.visibility.is_empty()
        || pattern.parameter_type.is_some()
        || pattern.comment_block_text.is_some()
    {
        return false;
    }
    // These predicates need structure that a raw role span does not expose.
    // A count reads the target's own role children, which a span-only target
    // never recorded, so it is unknown rather than a proven miss (#9613).
    if pattern.has.is_some()
        || pattern.each.is_some()
        || pattern.count.is_some()
        || pattern.local_value.is_some()
        || pattern.not_has.is_some()
        || !pattern.args.is_empty()
        || !pattern.kwargs.is_empty()
        || pattern.has_role_constraints()
    {
        context
            .incomplete
            .record_gap(MatcherGap::RoleTarget, facts, target.span);
        context.incomplete.role_target_unrecorded.set(true);
        return false;
    }
    if let Some(negated) = &pattern.not {
        let checkpoint = captures.len();
        let previous_budget = context.each_budget;
        let incomplete = context.incomplete;
        let absent = incomplete
            .negate(|| eval_span_only(negated, facts, target, owner_kind, name, captures, context));
        captures.truncate(checkpoint);
        context.each_budget = previous_budget;
        if !absent {
            return false;
        }
    }
    for child in &pattern.all {
        if !eval_with_rollback(captures, context, |captures, context| {
            eval_span_only(child, facts, target, owner_kind, name, captures, context)
        }) {
            return false;
        }
    }
    if !pattern.any.is_empty()
        && !pattern.any.iter().any(|child| {
            eval_with_rollback(captures, context, |captures, context| {
                eval_span_only(child, facts, target, owner_kind, name, captures, context)
            })
        })
    {
        return false;
    }
    if !pattern.name_text_matches(name, target.span.text(facts.source())) {
        return false;
    }
    if let Some(label) = &pattern.capture
        && !add_capture(label, target.span, None, None, facts, captures, context)
    {
        return false;
    }
    true
}

fn add_capture(
    label: &str,
    span: Span,
    kind: Option<NormalizedKind>,
    node: Option<u32>,
    facts: &FileFacts,
    captures: &mut Vec<CaptureBinding>,
    context: &mut PatternEvalContext<'_>,
) -> bool {
    let text = span.text(facts.source());
    if captures
        .iter()
        .filter(|capture| capture.name == label)
        .any(|capture| capture.text != text)
    {
        return false;
    }
    if context.each_depth > 0 {
        // Charge before copying the text, so a child with many capture
        // predicates over a large node stops at the budget instead of
        // allocating every binding first.
        let charge = text
            .len()
            .saturating_add(EACH_CAPTURE_BINDING_OVERHEAD_BYTES);
        if context.each_budget.bytes.saturating_add(charge) > MAX_EACH_CAPTURE_BYTES_PER_ROW {
            context
                .incomplete
                .record_gap(MatcherGap::FactBudget, facts, span);
            context.incomplete.record_capture_budget(
                context.each_budget.bytes,
                context.each_budget.bytes.saturating_add(charge),
                MAX_EACH_CAPTURE_BYTES_PER_ROW,
            );
            context.each_budget.exhausted = true;
            context.capture_refusals += 1;
            return false;
        }
        context.each_budget.bytes += charge;
        #[cfg(test)]
        EACH_BINDINGS_BUILT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    let (start_line, start_column) = facts.line_column_of_byte(span.start_byte);
    let (end_line, end_column) = facts.line_column_of_byte(span.end_byte);
    captures.push(CaptureBinding {
        name: label.to_string(),
        span,
        text: text.to_string(),
        start_line,
        start_column,
        end_line,
        end_column,
        kind,
        source_identity: facts.source_identity(),
        node,
    });
    true
}

#[cfg(test)]
mod gap_site_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::source_facts::SourceFactRows;
    use brokk_bifrost_core::analyzer::structural::facts::StructuralFactRows;
    use brokk_bifrost_core::compact_graph::CompactRows;

    fn facts() -> FileFacts {
        FileFacts::from_source_and_rows(
            "first\nsecond\n".to_string(),
            SourceFactRows::default(),
            StructuralFactRows::new(
                Vec::new(),
                CompactRows::from_parts(vec![0], Vec::new()),
                CompactRows::from_parts(vec![0], Vec::new()),
                Vec::new(),
            ),
        )
    }

    fn nested_block_calls(depth: usize, calls: usize) -> FileFacts {
        nested_calls_with_ancestor(depth, calls, NormalizedKind::Block)
    }

    fn nested_calls_with_ancestor(
        depth: usize,
        calls: usize,
        ancestor_kind: NormalizedKind,
    ) -> FileFacts {
        nested_calls_with_coverage(depth, calls, ancestor_kind, None)
    }

    fn nested_calls_with_coverage(
        depth: usize,
        calls: usize,
        ancestor_kind: NormalizedKind,
        coverage: Option<Role>,
    ) -> FileFacts {
        use brokk_bifrost_core::analyzer::source_facts::{
            SourceOccurrence, SourceOccurrenceId, SourceOccurrenceProvenance,
        };
        use brokk_bifrost_core::analyzer::structural::facts::NormalizedNode;

        let total = depth + calls;
        let occurrences = (0..total)
            .map(|id| {
                let (start_byte, end_byte) = if id < depth { (0, total) } else { (id, id + 1) };
                SourceOccurrence {
                    range: Range {
                        start_byte,
                        end_byte,
                        start_line: 1,
                        end_line: 1,
                    },
                    provenance: SourceOccurrenceProvenance::PrimaryNode,
                }
            })
            .collect();
        let mut nodes = (0..depth)
            .map(|id| NormalizedNode {
                kind: ancestor_kind,
                secondary_kind: None,
                boolean_value: None,
                parent: id
                    .checked_sub(1)
                    .map(|parent| u32::try_from(parent).unwrap()),
                subtree_end: u32::try_from(total).unwrap(),
                occurrence: SourceOccurrenceId::new(u32::try_from(id).unwrap()),
                assignment_shape: None,
                parenthesized: None,
                integer_literal_value: None,
                duplicate_key: None,
                is_async: None,
                unsafe_context: None,
                declaration_attributes: None,
                string_value: None,
                construct: None,
                call_site: None,
                name: None,
                extra_names: Vec::new(),
            })
            .collect::<Vec<_>>();
        nodes.extend((0..calls).map(|offset| {
            let id = depth + offset;
            NormalizedNode {
                kind: NormalizedKind::Call,
                secondary_kind: None,
                boolean_value: None,
                parent: Some(u32::try_from(depth - 1).unwrap()),
                subtree_end: u32::try_from(total).unwrap(),
                occurrence: SourceOccurrenceId::new(u32::try_from(id).unwrap()),
                assignment_shape: None,
                parenthesized: None,
                integer_literal_value: None,
                duplicate_key: None,
                is_async: None,
                unsafe_context: None,
                declaration_attributes: None,
                string_value: None,
                construct: None,
                call_site: None,
                name: None,
                extra_names: Vec::new(),
            }
        }));
        FileFacts::from_source_and_rows(
            "x".repeat(total),
            SourceFactRows::new(occurrences, Vec::new()),
            StructuralFactRows::new(
                nodes,
                CompactRows::from_parts(vec![0; total + 1], Vec::new()),
                CompactRows::from_parts(vec![0; total + 1], Vec::new()),
                Vec::new(),
            )
            .with_coverage(
                coverage
                    .into_iter()
                    .map(|role| (0, role, RoleCoverage::Complete))
                    .collect(),
            ),
        )
    }

    fn nested_block_identifiers(depth: usize, multiple_names: bool) -> FileFacts {
        use brokk_bifrost_core::analyzer::source_facts::{
            SourceOccurrence, SourceOccurrenceId, SourceOccurrenceProvenance,
        };
        use brokk_bifrost_core::analyzer::structural::facts::NormalizedNode;

        let occurrence_count = depth + 1 + usize::from(multiple_names);
        let source = format!(
            "{}first{}",
            "x".repeat(depth),
            if multiple_names { "second" } else { "" }
        );
        let source_end = source.len();
        let occurrences = (0..occurrence_count)
            .map(|id| {
                let range = if id < depth {
                    Range {
                        start_byte: 0,
                        end_byte: source_end,
                        start_line: 1,
                        end_line: 1,
                    }
                } else if id == depth {
                    Range {
                        start_byte: depth,
                        end_byte: depth + "first".len(),
                        start_line: 1,
                        end_line: 1,
                    }
                } else {
                    Range {
                        start_byte: depth + "first".len(),
                        end_byte: source_end,
                        start_line: 1,
                        end_line: 1,
                    }
                };
                SourceOccurrence {
                    range,
                    provenance: SourceOccurrenceProvenance::PrimaryNode,
                }
            })
            .collect();
        let subtree_end = u32::try_from(depth + 1).unwrap();
        let mut nodes = (0..depth)
            .map(|id| NormalizedNode {
                kind: NormalizedKind::FieldAccess,
                secondary_kind: None,
                boolean_value: None,
                parent: id
                    .checked_sub(1)
                    .map(|parent| u32::try_from(parent).unwrap()),
                subtree_end,
                occurrence: SourceOccurrenceId::new(u32::try_from(id).unwrap()),
                assignment_shape: None,
                parenthesized: None,
                integer_literal_value: None,
                duplicate_key: None,
                is_async: None,
                unsafe_context: None,
                declaration_attributes: None,
                string_value: None,
                construct: None,
                call_site: None,
                name: None,
                extra_names: Vec::new(),
            })
            .collect::<Vec<_>>();
        nodes.push(NormalizedNode {
            kind: NormalizedKind::Identifier,
            secondary_kind: None,
            boolean_value: None,
            parent: depth
                .checked_sub(1)
                .map(|parent| u32::try_from(parent).unwrap()),
            subtree_end,
            occurrence: SourceOccurrenceId::new(u32::try_from(depth).unwrap()),
            assignment_shape: None,
            parenthesized: None,
            integer_literal_value: None,
            duplicate_key: None,
            is_async: None,
            unsafe_context: None,
            declaration_attributes: None,
            string_value: None,
            construct: None,
            call_site: None,
            name: Some(SourceOccurrenceId::new(u32::try_from(depth).unwrap())),
            extra_names: multiple_names
                .then(|| SourceOccurrenceId::new(u32::try_from(depth + 1).unwrap()))
                .into_iter()
                .collect(),
        });
        let node_count = nodes.len();
        FileFacts::from_source_and_rows(
            source,
            SourceFactRows::new(occurrences, Vec::new()),
            StructuralFactRows::new(
                nodes,
                CompactRows::from_parts(vec![0; node_count + 1], Vec::new()),
                CompactRows::from_parts(vec![0; node_count + 1], Vec::new()),
                Vec::new(),
            ),
        )
    }

    #[test]
    fn containment_memo_does_not_cache_incomplete_count() {
        use brokk_bifrost_rql_api::query::{CodeQuery, CodeQueryPlanSource};
        let facts = nested_calls_with_ancestor(1, 2, NormalizedKind::Class);
        let query =
            CodeQuery::from_sexp("(not-inside (class (count :members (method) :min 1)) (call))")
                .unwrap();
        let CodeQueryPlanSource::Seed(seed) = &query.plan.source else {
            panic!("expected seed")
        };
        let incomplete = CallableSignatureIncomplete::default();
        let mut examined = 0;
        let matches = match_query_candidates(
            seed,
            &facts,
            1..3,
            usize::MAX,
            &mut examined,
            None,
            None,
            None,
            None,
            &incomplete,
            &[],
            None,
            u64::MAX,
            |_| true,
        );
        assert!(matches.is_empty());
        assert_eq!(incomplete.count_gaps.borrow().len(), 2);
        assert!(incomplete.role_coverage_incomplete.get());
    }

    #[test]
    fn containment_memo_hit_respects_exact_fact_budget_under_negation() {
        use brokk_bifrost_rql_api::query::{CodeQuery, CodeQueryPlanSource};
        let facts = nested_block_calls(1, 2);
        let query = CodeQuery::from_sexp("(not-inside (function) (call))").unwrap();
        let CodeQueryPlanSource::Seed(seed) = &query.plan.source else {
            panic!("expected seed")
        };
        for (limit, expected, refused) in [(4, 2, false), (3, 1, true)] {
            let incomplete = CallableSignatureIncomplete::default();
            let mut examined = 0;
            let matches = match_query_candidates(
                seed,
                &facts,
                1..3,
                usize::MAX,
                &mut examined,
                None,
                None,
                None,
                None,
                &incomplete,
                &[],
                None,
                limit,
                |_| true,
            );
            assert_eq!(matches.len(), expected);
            assert_eq!(incomplete.fact_budget_refusal.get().is_some(), refused);
            assert_eq!(examined, if refused { 3 } else { 4 });
        }
    }

    #[test]
    fn containment_memo_deep_sibling_prunes_and_keeps_outer_slots() {
        use brokk_bifrost_core::analyzer::source_facts::{
            SourceOccurrence, SourceOccurrenceId, SourceOccurrenceProvenance,
        };
        use brokk_bifrost_core::analyzer::structural::facts::NormalizedNode;
        use brokk_bifrost_rql_api::query::{CodeQuery, CodeQueryPlanSource};
        const TOTAL: usize = 519;
        let occurrences = (0..TOTAL)
            .map(|id| SourceOccurrence {
                range: Range {
                    start_byte: id,
                    end_byte: id + 1,
                    start_line: 1,
                    end_line: 1,
                },
                provenance: SourceOccurrenceProvenance::PrimaryNode,
            })
            .collect();
        let nodes = (0..TOTAL)
            .map(|id| {
                let (parent, subtree_end) = match id {
                    0 => (None, TOTAL),
                    1 => (Some(0), 260),
                    2..=257 => (Some(id - 1), 260),
                    258..=259 => (Some(257), id + 1),
                    260 => (Some(0), TOTAL),
                    261..=516 => (Some(id - 1), TOTAL),
                    _ => (Some(516), id + 1),
                };
                NormalizedNode {
                    kind: if id == 1 {
                        NormalizedKind::Function
                    } else if matches!(id, 258 | 259 | 517 | 518) {
                        NormalizedKind::Call
                    } else {
                        NormalizedKind::Block
                    },
                    secondary_kind: None,
                    boolean_value: None,
                    parent: parent.map(|id| id as u32),
                    subtree_end: subtree_end as u32,
                    occurrence: SourceOccurrenceId::new(id as u32),
                    assignment_shape: None,
                    parenthesized: None,
                    integer_literal_value: None,
                    duplicate_key: None,
                    is_async: None,
                    unsafe_context: None,
                    declaration_attributes: None,
                    string_value: None,
                    construct: None,
                    call_site: None,
                    name: None,
                    extra_names: Vec::new(),
                }
            })
            .collect();
        let facts = FileFacts::from_source_and_rows(
            "x".repeat(TOTAL),
            SourceFactRows::new(occurrences, Vec::new()),
            StructuralFactRows::new(
                nodes,
                CompactRows::from_parts(vec![0; TOTAL + 1], Vec::new()),
                CompactRows::from_parts(vec![0; TOTAL + 1], Vec::new()),
                Vec::new(),
            ),
        );
        let mut memo = ContainmentMemo::new();
        for node in (0..258).rev() {
            memo.insert(node, ContainmentSlot::Inside, true);
            memo.insert(node, ContainmentSlot::NotInside, false);
        }
        assert_eq!(memo.len, CONTAINMENT_MEMO_CAPACITY);
        assert_eq!(memo.nodes[0], 0);
        assert_eq!(memo.nodes[255], 255);
        assert_eq!(memo.get(256, ContainmentSlot::Inside), None);
        memo.prune_for_candidate(&facts, 259);
        assert_eq!(memo.get(0, ContainmentSlot::Inside), Some(true));
        assert_eq!(memo.get(0, ContainmentSlot::NotInside), Some(false));
        assert_eq!(memo.get(256, ContainmentSlot::Inside), None);
        memo.prune_for_candidate(&facts, 517);
        assert_eq!(memo.len, 1);
        assert_eq!(memo.get(0, ContainmentSlot::Inside), Some(true));
        assert_eq!(memo.get(1, ContainmentSlot::Inside), None);
        memo.insert(260, ContainmentSlot::Inside, false);
        assert_eq!(memo.get(260, ContainmentSlot::Inside), Some(false));
        assert_eq!(memo.get(260, ContainmentSlot::NotInside), None);
        memo.insert(260, ContainmentSlot::NotInside, true);
        assert_eq!(memo.get(260, ContainmentSlot::Inside), Some(false));
        assert_eq!(memo.get(260, ContainmentSlot::NotInside), Some(true));
        for (source, expected) in [
            ("(inside (function) (call))", vec![258, 259]),
            ("(not-inside (function) (call))", vec![517, 518]),
            (
                "(inside (block) (not-inside (function) (call)))",
                vec![517, 518],
            ),
        ] {
            let query = CodeQuery::from_sexp(source).unwrap();
            let CodeQueryPlanSource::Seed(seed) = &query.plan.source else {
                panic!("expected seed")
            };
            let mut examined = 0;
            let incomplete = CallableSignatureIncomplete::default();
            let matches = match_query_candidates(
                seed,
                &facts,
                [258, 259, 517, 518],
                usize::MAX,
                &mut examined,
                None,
                None,
                None,
                None,
                &incomplete,
                &[],
                None,
                u64::MAX,
                |_| true,
            );
            assert_eq!(
                matches
                    .iter()
                    .map(|matched| matched.node)
                    .collect::<Vec<_>>(),
                expected,
                "{source}"
            );
            assert_eq!(incomplete.stop_state(), MatcherStop::Running);
        }
    }

    fn run_inside_iteration(
        facts: &FileFacts,
        budget: u64,
        cancellation: Option<&CancellationToken>,
        incomplete: &CallableSignatureIncomplete,
    ) -> u64 {
        use brokk_bifrost_rql_api::query::{CodeQuery, CodeQueryPlanSource};

        let query = CodeQuery::from_sexp("(inside-iteration (loop) (call))").unwrap();
        let CodeQueryPlanSource::Seed(seed) = &query.plan.source else {
            panic!("expected seed query")
        };
        let candidates = (300..facts.nodes().len()).map(|id| u32::try_from(id).unwrap());
        let mut examined_facts = 0;
        match_query_candidates(
            seed,
            facts,
            candidates,
            usize::MAX,
            &mut examined_facts,
            None,
            None,
            None,
            None,
            incomplete,
            &[],
            cancellation,
            budget,
            |_| true,
        );
        examined_facts
    }

    fn run_single_candidate_query(
        query_source: &str,
        facts: &FileFacts,
        candidate: u32,
        budget: u64,
    ) -> (Vec<FactMatch>, CallableSignatureIncomplete, u64) {
        use brokk_bifrost_rql_api::query::{CodeQuery, CodeQueryPlanSource};

        let query = CodeQuery::from_sexp(query_source).unwrap();
        let CodeQueryPlanSource::Seed(seed) = &query.plan.source else {
            panic!("expected seed query")
        };
        let incomplete = CallableSignatureIncomplete::default();
        let mut examined = 0;
        let matches = match_query_candidates(
            seed,
            facts,
            [candidate],
            usize::MAX,
            &mut examined,
            None,
            None,
            None,
            None,
            &incomplete,
            &[],
            None,
            budget,
            |_| true,
        );
        (matches, incomplete, examined)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "901867385890: inside-iteration containment walked ancestors and role edges without charging examined_facts or polling cancellation"
    )]
    fn inside_iteration_charges_deep_ancestor_walk_to_fact_budget() {
        let facts = nested_block_calls(300, 12);
        let incomplete = CallableSignatureIncomplete::default();
        let capture = GapCapture::enter_isolated(false);
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            "candidate.py",
        );
        let _candidate = incomplete.candidate_gap_sites(&file);
        let max_examined_facts = 100;
        let examined =
            run_inside_iteration(&facts, max_examined_facts, Some(&cancellation), &incomplete);
        assert!(incomplete.fact_budget_exhausted.get());
        assert!(incomplete.cancelled.get());
        assert!(examined >= max_examined_facts);
        assert!(examined <= max_examined_facts + 2);
        let gaps = capture.gap_sites().select(32).0;
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].occurrences, 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "901867385890: inside-iteration containment walked ancestors and role edges without charging examined_facts or polling cancellation"
    )]
    fn inside_iteration_polls_pre_cancelled_token_during_ancestor_walk() {
        let facts = nested_block_calls(300, 12);
        let incomplete = CallableSignatureIncomplete::default();
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let _ = run_inside_iteration(&facts, u64::MAX, Some(&cancellation), &incomplete);
        assert!(incomplete.cancelled.get());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "a5f92e3c58f0: isolated multi-name probe hid fact-budget exhaustion from the seed"
    )]
    fn isolated_multi_name_probe_keeps_budget_exhaustion_sticky() {
        let facts = nested_block_identifiers(300, true);
        let (matches, incomplete, examined) = run_single_candidate_query(
            r#"(identifier (or (identifier :argument-mode [plain]) (name "first")))"#,
            &facts,
            300,
            12,
        );

        assert!(!matches.is_empty());
        assert!(examined <= 20, "examined {examined}");
        assert!(incomplete.fact_budget_exhausted.get());
        assert_eq!(incomplete.stop_state(), MatcherStop::ExaminedFacts);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "a5f92e3c58f0: negation treated skipped argument-mode work as proof after budget exhaustion"
    )]
    fn any_alternative_negation_cannot_match_after_argument_mode_budget_stop() {
        let facts = nested_block_identifiers(300, false);
        let (matches, incomplete, examined) = run_single_candidate_query(
            r#"(identifier (or (identifier :argument-mode [plain]) (identifier :not (identifier :argument-mode [ref]))))"#,
            &facts,
            300,
            12,
        );

        assert!(matches.is_empty());
        assert!(examined <= 20);
        assert!(incomplete.fact_budget_exhausted.get());
        assert_eq!(incomplete.stop_state(), MatcherStop::ExaminedFacts);
    }

    #[test]
    fn candidate_dedup_and_later_candidate_observations() {
        let capture = GapCapture::enter_isolated(false);
        let incomplete = CallableSignatureIncomplete::default();
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            "candidate.rs",
        );
        let facts = facts();
        let span = Span {
            start_byte: 0,
            end_byte: 6,
        };
        {
            let _candidate = incomplete.candidate_gap_sites(&file);
            incomplete.record_gap(MatcherGap::Visibility, &facts, span);
            incomplete.record_gap(MatcherGap::Visibility, &facts, span);
        }
        let (items, omitted) = capture.gap_sites().select(32);
        assert_eq!(omitted, 0);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].occurrences, 1);
        match &items[0].site {
            GapSite::Site {
                location: Some(location),
                ..
            } => {
                assert_eq!((location.start_line, location.end_line), (Some(1), Some(1)));
            }
            other => panic!("unexpected site: {other:?}"),
        }
        {
            let _candidate = incomplete.candidate_gap_sites(&file);
            incomplete.record_gap(MatcherGap::Visibility, &facts, span);
        }
        assert_eq!(capture.gap_sites().select(32).0[0].occurrences, 2);
    }

    #[test]
    fn nested_owner_site_uses_owner_file_and_restores_candidate_file() {
        let capture = GapCapture::enter_isolated(false);
        let incomplete = CallableSignatureIncomplete::default();
        let candidate = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            "member.rs",
        );
        let owner = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            "owner.rs",
        );
        let facts = facts();
        let span = Span {
            start_byte: 6,
            end_byte: 12,
        };
        {
            let _candidate = incomplete.candidate_gap_sites(&candidate);
            {
                let _owner = incomplete.gap_site_file(&owner);
                incomplete.record_gap(MatcherGap::Visibility, &facts, span);
            }
            incomplete.record_gap(MatcherGap::Visibility, &facts, span);
        }
        let (items, omitted) = capture.gap_sites().select(32);
        assert_eq!(omitted, 0);
        let paths = items
            .iter()
            .map(|item| match &item.site {
                GapSite::Site {
                    file,
                    location: Some(location),
                    ..
                } => {
                    assert_eq!((location.start_line, location.end_line), (Some(2), Some(2)));
                    file.as_str()
                }
                other => panic!("unexpected site: {other:?}"),
            })
            .collect::<Vec<_>>();
        assert_eq!(paths, vec!["member.rs", "owner.rs"]);
    }

    #[test]
    fn excluded_candidate_discards_loop_frequency_gap() {
        use brokk_bifrost_core::analyzer::source_facts::{
            SourceOccurrence, SourceOccurrenceId, SourceOccurrenceProvenance,
        };
        use brokk_bifrost_core::analyzer::structural::facts::NormalizedNode;
        use brokk_bifrost_rql_api::query::{CodeQuery, CodeQueryPlanSource};

        let make_node = |kind, occurrence, parent, subtree_end| NormalizedNode {
            kind,
            secondary_kind: None,
            boolean_value: None,
            parenthesized: None,
            assignment_shape: None,
            integer_literal_value: None,
            duplicate_key: None,
            is_async: None,
            unsafe_context: None,
            declaration_attributes: None,
            string_value: None,
            construct: None,
            occurrence: SourceOccurrenceId::new(occurrence),
            parent,
            name: None,
            extra_names: Vec::new(),
            subtree_end,
            call_site: None,
        };
        let occurrences = [(0, 10), (3, 7)]
            .into_iter()
            .map(|(start_byte, end_byte)| SourceOccurrence {
                range: Range {
                    start_byte,
                    end_byte,
                    start_line: 1,
                    end_line: 1,
                },
                provenance: SourceOccurrenceProvenance::PrimaryNode,
            })
            .collect();
        let facts = FileFacts::from_source_and_rows(
            "0123456789".into(),
            SourceFactRows::new(occurrences, Vec::new()),
            StructuralFactRows::new(
                vec![
                    make_node(NormalizedKind::Loop, 0, None, 2),
                    make_node(NormalizedKind::Call, 1, Some(0), 2),
                ],
                CompactRows::from_parts(vec![0, 0, 0], Vec::new()),
                CompactRows::from_parts(vec![0, 0, 0], Vec::new()),
                Vec::new(),
            ),
        );
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            "candidate.rs",
        );
        for (query, expect_gap) in [
            ("(inside-iteration (loop) (call))", true),
            (
                "(not-inside (loop) (inside-iteration (loop) (call)))",
                false,
            ),
        ] {
            let query = CodeQuery::from_sexp(query).unwrap();
            let CodeQueryPlanSource::Seed(seed) = &query.plan.source else {
                panic!("seed")
            };
            let capture = GapCapture::enter_isolated(false);
            let incomplete = CallableSignatureIncomplete::default();
            let _candidate = incomplete.candidate_gap_sites(&file);
            let matches = match_query_candidates(
                seed,
                &facts,
                [1],
                10,
                &mut 0,
                None,
                None,
                None,
                None,
                &incomplete,
                &[],
                None,
                u64::MAX,
                |_| true,
            );
            assert!(matches.is_empty());
            assert_eq!(incomplete.loop_frequency_unrecorded.get(), expect_gap);
            assert_eq!(!capture.gap_sites().select(32).0.is_empty(), expect_gap);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21741: unsupported keyword negation must not produce a match"
    )]
    fn universal_keyword_negation_withholds_only_uncertified_misses() {
        use brokk_bifrost_core::analyzer::structural::kinds::KindRoleSupport;
        let facts = nested_calls_with_ancestor(1, 1, NormalizedKind::Block);
        let query = crate::structural::CodeQuery::from_json(&serde_json::json!({
            "match": { "kind": "call", "not": { "kind": "call", "kwargs": {"flag": {"name": "x"}} } }
        }))
        .unwrap();
        for supported in [false, true] {
            let incomplete = CallableSignatureIncomplete::default();
            let caps: &'static [(NormalizedKind, Role, KindRoleSupport)] = if supported {
                &[(NormalizedKind::Call, Role::Kwarg, KindRoleSupport::Total)]
            } else {
                &[]
            };
            incomplete.kind_role_table.set(Some(Box::leak(Box::new(
                brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable::new(caps),
            ))));
            let rows = match_query_candidates(
                query.seed().unwrap(),
                &facts,
                [1],
                10,
                &mut 0,
                None,
                None,
                None,
                None,
                &incomplete,
                &[],
                None,
                u64::MAX,
                |_| true,
            );
            assert_eq!(rows.len(), usize::from(supported));
            assert_eq!(incomplete.kind_role_unavailable.get(), !supported);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21741: only applicable fact kinds can certify persisted coverage"
    )]
    fn trusted_coverage_requires_all_applicable_fact_kinds() {
        use brokk_bifrost_core::analyzer::structural::code::VocabularyCode;
        use brokk_bifrost_core::analyzer::structural::kinds::KindRoleSupport;
        use brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable;
        let source = nested_calls_with_ancestor(1, 1, NormalizedKind::Assignment);
        let mut rows = source.persisted_rows().unwrap();
        rows.nodes[0].secondary_kind = Some(NormalizedKind::Declaration.code());
        rows.role_coverage.push((0, Role::Members.code(), 0, None));
        let facts = FileFacts::from_persisted_rows(source.source().into(), rows).unwrap();
        let incomplete = CallableSignatureIncomplete::default();
        static CHECKED: KindRoleCapabilityTable = KindRoleCapabilityTable::new(&[(
            NormalizedKind::Declaration,
            Role::Members,
            KindRoleSupport::CheckedPerFact,
        )]);
        static UNCOVERED: KindRoleCapabilityTable = KindRoleCapabilityTable::new(&[(
            NormalizedKind::ListLiteral,
            Role::Element,
            KindRoleSupport::EmittedWithoutCoverage,
        )]);
        incomplete.kind_role_table.set(Some(&CHECKED));
        assert_eq!(
            incomplete.trusted_coverage(&facts, 0, Role::Members),
            Some(RoleCoverage::Complete)
        );
        let invalid_owner =
            nested_calls_with_coverage(1, 1, NormalizedKind::Assignment, Some(Role::Element));
        assert_eq!(
            invalid_owner.role_coverage(0, Role::Element),
            Some(RoleCoverage::Complete)
        );
        assert_eq!(
            incomplete.trusted_coverage(&invalid_owner, 0, Role::Element),
            None
        );
        let list_source = nested_calls_with_ancestor(1, 1, NormalizedKind::ListLiteral);
        let mut list_rows = list_source.persisted_rows().unwrap();
        list_rows
            .role_coverage
            .push((0, Role::Element.code(), 0, None));
        let list_facts =
            FileFacts::from_persisted_rows(list_source.source().into(), list_rows).unwrap();
        incomplete.kind_role_table.set(Some(&UNCOVERED));
        assert_eq!(
            incomplete.trusted_coverage(&list_facts, 0, Role::Element),
            None
        );
    }

    #[test]
    fn selected_call_negation_needs_projected_field_capability() {
        use brokk_bifrost_core::analyzer::structural::kinds::KindRoleSupport;
        static CALLEE: &[(NormalizedKind, Role, KindRoleSupport)] = &[
            (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
            (
                NormalizedKind::FieldAccess,
                Role::Field,
                KindRoleSupport::Total,
            ),
        ];
        static RECEIVER: &[(NormalizedKind, Role, KindRoleSupport)] = &[
            (NormalizedKind::Call, Role::Receiver, KindRoleSupport::Total),
            (
                NormalizedKind::FieldAccess,
                Role::Object,
                KindRoleSupport::Total,
            ),
        ];
        let facts = nested_calls_with_ancestor(1, 1, NormalizedKind::FieldAccess);
        let applications = SelectionApplications::from_iter([(0, SelectionApplication::Call)]);
        for (role, all_caps) in [(Role::Callee, CALLEE), (Role::Receiver, RECEIVER)] {
            let query = crate::structural::CodeQuery::from_json(&serde_json::json!({
                "match": {"kind": "call", "not": {"kind": "call", (role.label()): {"name": "missing"}}}
            })).unwrap();
            for field_supported in [false, true] {
                let incomplete = CallableSignatureIncomplete::default();
                let caps = if field_supported {
                    all_caps
                } else {
                    &all_caps[..1]
                };
                incomplete.kind_role_table.set(Some(Box::leak(Box::new(
                    brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable::new(
                        caps,
                    ),
                ))));
                let rows = match_query_candidates(
                    query.seed().unwrap(),
                    &facts,
                    [0],
                    10,
                    &mut 0,
                    None,
                    Some(&applications),
                    None,
                    None,
                    &incomplete,
                    &[],
                    None,
                    u64::MAX,
                    |_| true,
                );
                assert_eq!(rows.len(), usize::from(field_supported), "{role:?}");
                assert_eq!(
                    incomplete.kind_role_unavailable.get(),
                    !field_supported,
                    "{role:?}"
                );
            }
        }
    }

    #[test]
    fn mixed_kind_undecided_selection_withholds_projected_calls() {
        use brokk_bifrost_core::analyzer::source_facts::{
            SourceOccurrence, SourceOccurrenceId, SourceOccurrenceProvenance,
        };
        use brokk_bifrost_core::analyzer::structural::facts::{
            NormalizedNode as RowNode, RoleTarget as RowTarget,
        };
        use brokk_bifrost_core::analyzer::structural::{
            kinds::KindRoleSupport, spec::KindRoleCapabilityTable,
        };
        let occurrences = vec![
            SourceOccurrence {
                range: Range {
                    start_byte: 0,
                    end_byte: 5,
                    start_line: 1,
                    end_line: 1,
                },
                provenance: SourceOccurrenceProvenance::PrimaryNode,
            },
            SourceOccurrence {
                range: Range {
                    start_byte: 2,
                    end_byte: 5,
                    start_line: 1,
                    end_line: 1,
                },
                provenance: SourceOccurrenceProvenance::PrimaryNode,
            },
        ];
        let node = RowNode {
            kind: NormalizedKind::FieldAccess,
            secondary_kind: None,
            boolean_value: None,
            parenthesized: None,
            assignment_shape: None,
            integer_literal_value: None,
            duplicate_key: None,
            is_async: None,
            unsafe_context: None,
            declaration_attributes: None,
            string_value: None,
            construct: None,
            occurrence: SourceOccurrenceId::new(0),
            parent: None,
            name: None,
            extra_names: vec![],
            subtree_end: 1,
            call_site: None,
        };
        let field = RowTarget {
            canonical_operator: None,
            role: Role::Field,
            mode: ArgumentMode::Plain,
            keyword: None,
            node: None,
            occurrence: SourceOccurrenceId::new(1),
            name: Some(SourceOccurrenceId::new(1)),
        };
        let facts = FileFacts::from_source_and_rows(
            "x.foo".into(),
            SourceFactRows::new(occurrences, vec![]),
            StructuralFactRows::new(
                vec![node],
                CompactRows::from_parts(vec![0, 1], vec![field]),
                CompactRows::from_parts(vec![0, 0], vec![]),
                vec![],
            ),
        );
        let applications = SelectionApplications::from_iter([(0, SelectionApplication::Undecided)]);
        let supported = const {
            &KindRoleCapabilityTable::new(&[
                (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
                (
                    NormalizedKind::FieldAccess,
                    Role::Field,
                    KindRoleSupport::Total,
                ),
            ])
        };
        let missing = const {
            &KindRoleCapabilityTable::new(&[(
                NormalizedKind::Call,
                Role::Callee,
                KindRoleSupport::Total,
            )])
        };
        let no_call = const {
            &KindRoleCapabilityTable::new(&[(
                NormalizedKind::FieldAccess,
                Role::Field,
                KindRoleSupport::Total,
            )])
        };
        for (pattern, table, expected_rows, expected_undecided, expected_unavailable) in [
            (
                serde_json::json!({"kind":["call","field_access"]}),
                supported,
                1,
                false,
                false,
            ),
            (
                serde_json::json!({"kind":["call","field_access"],"field":{"name":"foo"}}),
                supported,
                1,
                false,
                false,
            ),
            (
                serde_json::json!({"kind":["call","field_access"],"callee":{"name":"foo"}}),
                supported,
                0,
                true,
                false,
            ),
            (
                serde_json::json!({"kind":["call","field_access"],"not":{"kind":["call","field_access"],"callee":{"name":"foo"}}}),
                supported,
                0,
                true,
                false,
            ),
            (
                serde_json::json!({"kind":["call","field_access"],"not":{"kind":["call","field_access"],"callee":{"name":"bar"}}}),
                missing,
                0,
                false,
                true,
            ),
            (
                serde_json::json!({"kind":["call","field_access"],"not":{"kind":["call","field_access"],"callee":{"name":"bar"}}}),
                no_call,
                0,
                false,
                true,
            ),
        ] {
            let query =
                crate::structural::CodeQuery::from_json(&serde_json::json!({"match":pattern}))
                    .unwrap();
            let incomplete = CallableSignatureIncomplete::default();
            incomplete.kind_role_table.set(Some(table));
            let rows = match_query_candidates(
                query.seed().unwrap(),
                &facts,
                [0],
                10,
                &mut 0,
                None,
                Some(&applications),
                None,
                None,
                &incomplete,
                &[],
                None,
                u64::MAX,
                |_| true,
            );
            assert_eq!(rows.len(), expected_rows, "{pattern:?}");
            assert_eq!(
                incomplete.selection_application_undecided.get(),
                expected_undecided,
                "{pattern:?}"
            );
            assert_eq!(
                incomplete.kind_role_unavailable.get(),
                expected_unavailable,
                "{pattern:?}"
            );
        }
    }

    #[test]
    fn legacy_keyword_unavailability_only_applies_to_calls() {
        let incomplete = CallableSignatureIncomplete::default();
        let facts = nested_calls_with_ancestor(1, 1, NormalizedKind::Identifier);
        let owner = facts.node(0);
        assert!(!incomplete.fact_kind_role_unavailable(owner, Role::Kwarg, false, None));
        assert!(incomplete.fact_kind_role_unavailable(owner, Role::Kwarg, true, None));
    }

    #[test]
    fn universal_roles_check_secondary_and_selection_owners() {
        use brokk_bifrost_core::analyzer::structural::kinds::KindRoleSupport;
        static CAPS: &[(NormalizedKind, Role, KindRoleSupport)] = &[
            (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
            (
                NormalizedKind::FieldAccess,
                Role::Field,
                KindRoleSupport::Total,
            ),
        ];
        let incomplete = CallableSignatureIncomplete::default();
        incomplete.kind_role_table.set(Some(Box::leak(Box::new(
            brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable::new(CAPS),
        ))));
        let facts = nested_calls_with_ancestor(1, 1, NormalizedKind::Assignment);
        let mut owner = facts.node(0).clone();
        owner.secondary_kind = Some(NormalizedKind::Declaration);
        assert!(incomplete.fact_kind_role_unavailable(&owner, Role::Decorator, false, None));
        owner.kind = NormalizedKind::FieldAccess;
        owner.secondary_kind = None;
        assert!(!incomplete.fact_kind_role_unavailable(&owner, Role::Callee, true, None));
        assert!(incomplete.fact_kind_role_unavailable(&owner, Role::Receiver, true, None));
        incomplete.kind_role_table.set(Some(Box::leak(Box::new(
            brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable::new(
                &CAPS[..1],
            ),
        ))));
        assert!(incomplete.fact_kind_role_unavailable(&owner, Role::Callee, true, None));
    }

    #[test]
    fn isolated_probe_discards_transient_observations() {
        let capture = GapCapture::enter_isolated(false);
        let incomplete = CallableSignatureIncomplete::default();
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            "candidate.rs",
        );
        let facts = facts();
        {
            let _candidate = incomplete.candidate_gap_sites(&file);
            incomplete.isolated(|| {
                incomplete.record_gap(
                    MatcherGap::Visibility,
                    &facts,
                    Span {
                        start_byte: 0,
                        end_byte: 1,
                    },
                );
                incomplete.visibility_unrecorded.set(true);
                false
            });
        }
        assert!(capture.gap_sites().select(32).0.is_empty());
    }
}
