//! Language capability registry.
//!
//! Framework code (code that serves every language) reaches per-language behavior
//! through [`language_support`] instead of naming a language module or matching on
//! `Language` itself. The first lookup indexes the linked language table,
//! independently of which analyzers have been constructed.
//!
use crate::analyzer::common::language_for_target;
use crate::analyzer::structural::reference_edges::EdgeIncompleteReason;
use brokk_bifrost_core::analyzer::usages::inverted_edges::{
    DeclarationKinds, declaration_kind_index,
};
use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

use crate::analyzer::loop_facts::LoopSyntax;

/// Rust syntax certificates that exclude individual calls as direct self calls.
#[derive(Debug, Clone)]
pub struct RecursionCallExclusions {
    pub nonself_calls: Vec<crate::analyzer::semantic::CallSiteId>,
    pub self_value_open: bool,
}

/// Source certificates for a function-level self-recursion proof. Only exact
/// binding and syntax facts belong here; the shared consumer performs the proof.
#[derive(Debug, Clone)]
pub struct RecursionSyntaxFacts {
    /// A potential formal could not be certified or ruled out.
    pub incomplete_formals: bool,
    pub formals: Vec<RecursionFormal>,
    pub subjects: Vec<(
        crate::analyzer::semantic::ValueId,
        crate::analyzer::semantic::ValueId,
    )>,
    pub actuals: Vec<RecursionActual>,
    pub gaps: Vec<(crate::analyzer::semantic::SemanticGapId, RecursionCallGap)>,
}

#[derive(Debug, Clone, Copy)]
pub struct RecursionFormal {
    pub value: crate::analyzer::semantic::ValueId,
    pub ordinal: u32,
    pub signed: bool,
    pub bits: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct RecursionActual {
    pub call: crate::analyzer::semantic::CallSiteId,
    pub ordinal: u32,
    pub increment: RecursionIncrement,
}

#[derive(Debug, Clone, Copy)]
pub enum RecursionIncrement {
    Positive(u128),
    Mismatch,
    Unavailable,
}

#[derive(Debug, Clone, Copy)]
pub enum RecursionCallGap {
    Implicit,
    RefinedCall(crate::analyzer::semantic::CallSiteId),
    Unavailable,
}

use crate::analyzer::semantic::ids::LengthDelimitedDigest;
use crate::analyzer::semantic::ids::StableDigest;
use crate::analyzer::semantic::ids::WorkspaceRelativePath;

use crate::analyzer::semantic::BarrierObservation;
use crate::analyzer::semantic::FormalParameterPassingMode;
use crate::analyzer::semantic::ProcedureKind;
use crate::analyzer::semantic::SemanticLocator;
use crate::analyzer::semantic::SemanticProviderError;
use crate::analyzer::semantic::SemanticRequest;
use crate::analyzer::semantic::StablePackageValueScope;
use crate::analyzer::semantic::ValueTypeBarrierDecision;
use crate::analyzer::semantic::ValueTypeBarrierReason;
use crate::analyzer::semantic::ValueTypePredicate;

use crate::analyzer::store::LimitedQueryRows;
use crate::analyzer::store::resolution_operation::native_units::ProjectedNativeMemberContext;
use crate::analyzer::topology::{TopologyProvider, TopologySupport, WorkspaceTopology};

use crate::analyzer::usages::get_definition::BoundedResolution;
use crate::analyzer::usages::get_definition::DefinitionLookupOutcome;
use crate::analyzer::usages::get_definition::ExactExternalCallProof;

use crate::analyzer::usages::get_type::TypeLookupOutcome;

use crate::analyzer::usages::inverted_edges::JsTsScopedUsageEdges;
use crate::analyzer::usages::inverted_edges::RootedUsageEdges;
use crate::analyzer::usages::inverted_edges::UsageEdgeBuildResult;
use crate::analyzer::usages::inverted_edges::UsageEdgeWeights;
use crate::analyzer::usages::inverted_edges::UsageEdges;
use crate::analyzer::usages::inverted_edges::UsageEdgesCache;
use crate::analyzer::usages::inverted_edges::UsageNodeKey;

use crate::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use crate::analyzer::usages::receiver_analysis::ReceiverFacts;
use crate::analyzer::usages::receiver_analysis::ReceiverFileCtx;
use crate::analyzer::usages::receiver_analysis::ReceiverFileFacts;
use crate::analyzer::usages::receiver_analysis::ReceiverFileSetup;

use crate::analyzer::usages::receiver_sites::ReceiverSiteInputMode;

use crate::analyzer::usages::reference_site::ResolvedReferenceSite;

use crate::analyzer::usages::workspace_graph::UsageEcosystem;

use crate::analyzer::usages::GraphUsageAnalyzer;
use crate::analyzer::usages::UsageAnalyzer;
use crate::analyzer::usages::UsageHit;

use crate::analyzer::BoundedDefinitionLookup;
use crate::analyzer::CodeUnit;
use crate::analyzer::ForwardQueryProvider;
use crate::analyzer::IAnalyzer;
use crate::analyzer::Language;
use crate::analyzer::ProjectFile;
use crate::analyzer::Range;
use crate::analyzer::SignatureMetadata;
use crate::analyzer::resolve_analyzer;
use crate::analyzer::structural;
use brokk_bifrost_jvm::java::structural::JavaCallResultUse;

use crate::cancellation::CancellationToken;

use crate::hash::HashMap;
use crate::hash::HashSet;

use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

use brokk_bifrost_core::analyzer::fq_name::FqName;
use brokk_bifrost_core::analyzer::fq_name::SegmentKind;
use brokk_bifrost_core::analyzer::fq_name::joined_segments;
use brokk_bifrost_core::analyzer::fq_name::segment_interner;

use brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge;

use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::query_token::QueryToken;

use std::any::Any;

use std::collections::BTreeSet;

use std::sync::Arc;

/// One callable whose saved defaults can no longer be treated as immutable.
/// The function declaration's source start is unique within its portable path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct SavedDefaultFunction {
    path: WorkspaceRelativePath,
    declaration_start_byte: u32,
}

impl SavedDefaultFunction {
    #[doc(hidden)]
    pub fn new(path: WorkspaceRelativePath, declaration_start_byte: u32) -> Self {
        Self {
            path,
            declaration_start_byte,
        }
    }

    pub fn path(&self) -> &WorkspaceRelativePath {
        &self.path
    }

    pub fn declaration_start_byte(&self) -> u32 {
        self.declaration_start_byte
    }

    fn from_locator(locator: &SemanticLocator) -> Self {
        let segment = locator
            .declaration()
            .segments()
            .last()
            .expect("semantic declaration locators contain a segment");
        Self::new(locator.path().clone(), segment.anchor().span().start_byte())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum SavedDefaultKind {
    Positional,
    KeywordOnly,
}

/// Bounded evidence about which Python function defaults may have changed.
/// Exact receivers add only their function key to the affected set. Workspace
/// flags represent incomplete or exhausted evidence, including an incomplete
/// scan of functions that escape by value.
#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct SavedDefaultArgumentSafety {
    positional_workspace_open: bool,
    keyword_only_workspace_open: bool,
    positional_functions_open: HashSet<SavedDefaultFunction>,
    keyword_only_functions_open: HashSet<SavedDefaultFunction>,
    fact_fingerprint: Option<StableDigest>,
    // The survey's capture counted a read it could not name, so its Fact
    // cannot certify the value. Not part of either fingerprint (#22591).
    fact_withheld: bool,
    retention_charge: brokk_bifrost_core::retention_budget::LazyRetentionCharge,
}

impl brokk_bifrost_core::retention_budget::SelfCharged for SavedDefaultArgumentSafety {
    fn allocation_charge(&self) -> &brokk_bifrost_core::retention_budget::AllocationCharge {
        self.retention_charge.allocation_charge()
    }
}

impl SavedDefaultArgumentSafety {
    #[doc(hidden)]
    pub fn estimated_retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        let set_bytes = |set: &HashSet<SavedDefaultFunction>| {
            let table = if set.capacity() == 0 {
                0
            } else {
                allocation_size(
                    set.capacity()
                        .saturating_mul(std::mem::size_of::<SavedDefaultFunction>() + 1),
                )
            };
            let items: usize = set
                .iter()
                .map(|item| allocation_size(item.path.as_str().len()))
                .sum();
            table.saturating_add(items)
        };
        allocation_size(std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>())
            .saturating_add(set_bytes(&self.positional_functions_open))
            .saturating_add(set_bytes(&self.keyword_only_functions_open))
    }

    #[doc(hidden)]
    pub fn charge_to_budget(
        &self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> bool {
        self.retention_charge.ensure_charged(budget.owner_id(), || {
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                budget,
                self.estimated_retained_bytes(),
            )
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn workspace_is_open(&self, kind: SavedDefaultKind) -> bool {
        match kind {
            SavedDefaultKind::Positional => self.positional_workspace_open,
            SavedDefaultKind::KeywordOnly => self.keyword_only_workspace_open,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn function_is_open(
        &self,
        function: &SavedDefaultFunction,
        kind: SavedDefaultKind,
    ) -> bool {
        match kind {
            SavedDefaultKind::Positional => self.positional_functions_open.contains(function),
            SavedDefaultKind::KeywordOnly => self.keyword_only_functions_open.contains(function),
        }
    }

    #[doc(hidden)]
    pub fn mark_workspace_open(&mut self, kind: SavedDefaultKind) {
        self.fact_fingerprint = None;
        let (open, functions) = self.kind_evidence_mut(kind);
        *open = true;
        // Release the allocation, rather than retaining a redundant set.
        *functions = HashSet::default();
    }

    fn kind_evidence_mut(
        &mut self,
        kind: SavedDefaultKind,
    ) -> (&mut bool, &mut HashSet<SavedDefaultFunction>) {
        match kind {
            SavedDefaultKind::Positional => (
                &mut self.positional_workspace_open,
                &mut self.positional_functions_open,
            ),
            SavedDefaultKind::KeywordOnly => (
                &mut self.keyword_only_workspace_open,
                &mut self.keyword_only_functions_open,
            ),
        }
    }

    #[doc(hidden)]
    pub fn mark_function_open(
        &mut self,
        function: SavedDefaultFunction,
        kind: SavedDefaultKind,
        max_functions: usize,
    ) {
        self.fact_fingerprint = None;
        let (open, functions) = self.kind_evidence_mut(kind);
        if *open || functions.contains(&function) {
            return;
        }
        if functions.len() == max_functions {
            // #5112: bounded residency per the architecture guidance. Collapse
            // conservatively: every default of this kind becomes unavailable.
            self.mark_workspace_open(kind);
        } else {
            functions.insert(function);
        }
    }

    pub(crate) fn default_is_available(
        &self,
        locator: &SemanticLocator,
        passing_mode: FormalParameterPassingMode,
    ) -> bool {
        let function = SavedDefaultFunction::from_locator(locator);
        match passing_mode {
            FormalParameterPassingMode::NamedOnly => {
                !self.keyword_only_workspace_open
                    && !self.keyword_only_functions_open.contains(&function)
            }
            FormalParameterPassingMode::PositionalOnly
            | FormalParameterPassingMode::PositionalOrNamed => {
                !self.positional_workspace_open
                    && !self.positional_functions_open.contains(&function)
            }
        }
    }

    /// The bounded set that needs stable declaration identities for the Fact.
    pub fn open_functions(&self) -> impl Iterator<Item = &SavedDefaultFunction> {
        self.positional_functions_open
            .iter()
            .chain(&self.keyword_only_functions_open)
    }

    /// Complete the whole-value Fact once, after the bounded survey finishes.
    /// The callback translates source positions to structural identities.
    pub fn finalize_fact_fingerprint(
        &mut self,
        identity: impl Fn(&SavedDefaultFunction) -> Option<StableDigest>,
    ) -> Option<()> {
        let mut digest = LengthDelimitedDigest::new(b"bifrost-python-saved-default-fact/v1");
        digest.push(&[
            u8::from(self.positional_workspace_open),
            u8::from(self.keyword_only_workspace_open),
        ]);
        for (label, functions) in [
            (b"positional".as_slice(), &self.positional_functions_open),
            (
                b"keyword-only".as_slice(),
                &self.keyword_only_functions_open,
            ),
        ] {
            digest.push(label);
            let mut identities = functions
                .iter()
                .map(&identity)
                .collect::<Option<Vec<_>>>()?;
            identities.sort_unstable();
            for identity in identities {
                digest.push(identity.as_bytes());
            }
        }
        self.fact_fingerprint = Some(digest.finish());
        Some(())
    }

    pub fn fact_fingerprint(&self) -> StableDigest {
        self.fact_fingerprint
            .expect("saved-default Fact requires the complete survey")
    }

    /// Withhold the whole-value Fact: the survey's capture counted a read it
    /// could not name. The retained value still answers, but every read of it
    /// records that crossing again instead of certifying it (#22591).
    pub fn withhold_fact(&mut self) {
        self.fact_withheld = true;
    }

    /// The Fact digest a verifier may compare, or `None` when it is withheld.
    pub fn certified_fact_fingerprint(&self) -> Option<StableDigest> {
        (!self.fact_withheld).then(|| self.fact_fingerprint())
    }

    /// What every read of this value records: its whole-value Fact, or an
    /// unattributed read when the Fact is withheld.
    pub fn authority_inputs(&self) -> crate::analyzer::AuthorityInputs<'static> {
        match self.certified_fact_fingerprint() {
            Some(answer) => crate::analyzer::AuthorityInputs::Fact {
                language: Language::Python,
                subject: crate::analyzer::FactSubject::Whole,
                answer,
            },
            None => crate::analyzer::AuthorityInputs::Unnamed,
        }
    }

    pub fn fingerprint(&self) -> StableDigest {
        let mut digest = LengthDelimitedDigest::new(b"bifrost-python-saved-default-safety/v1");
        digest.push(&[
            u8::from(self.positional_workspace_open),
            u8::from(self.keyword_only_workspace_open),
        ]);
        for (label, functions) in [
            (b"positional".as_slice(), &self.positional_functions_open),
            (
                b"keyword-only".as_slice(),
                &self.keyword_only_functions_open,
            ),
        ] {
            digest.push(label);
            let mut functions = functions.iter().collect::<Vec<_>>();
            functions.sort_unstable();
            for function in functions {
                digest.push(function.path.as_str().as_bytes());
                digest.push(&function.declaration_start_byte.to_le_bytes());
            }
        }
        digest.finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum LocalDeclarationVisibility {
    Lexical,
    Hoisted,
}

#[doc(hidden)]
pub fn with_resolved_analyzer<T: Any, R>(
    analyzer: &dyn IAnalyzer,
    query: impl FnOnce(&T) -> R,
) -> Option<R> {
    resolve_analyzer::<T>(analyzer).map(query)
}

#[doc(hidden)]
pub enum ExternalTypeBoundaryEvidence {
    Unresolved,
    Indexed(Option<String>),
}

#[doc(hidden)]
pub fn classify_jvm_external_boundary_evidence(
    type_evidence: ExternalTypeBoundaryEvidence,
    resolve_member: impl FnOnce() -> Option<String>,
    declared_unindexed: impl FnOnce() -> bool,
) -> (structural::BoundaryStatus, Option<String>) {
    if let ExternalTypeBoundaryEvidence::Indexed(fqn) = type_evidence {
        return (structural::BoundaryStatus::ExternalIndexed, fqn);
    }
    if let Some(fqn) = resolve_member() {
        return (structural::BoundaryStatus::ExternalIndexed, Some(fqn));
    }
    if declared_unindexed() {
        return (structural::BoundaryStatus::ExternalDeclaredUnindexed, None);
    }
    (structural::BoundaryStatus::ExternalUnknown, None)
}

/// Interpret one already-extracted package spelling through the registered
/// language separator and preserve path packages as path segments.
#[doc(hidden)]
pub fn package_fq_name(language: Language, package: &str) -> FqName {
    let separator = language_knowledge(language)
        .expect("every indexed language has registered support")
        .package_separator();
    let kind = if language == Language::Go {
        SegmentKind::Path
    } else {
        SegmentKind::Package
    };
    let interner = segment_interner();
    let mut name = FqName::new();
    for segment in joined_segments(package, separator) {
        name.push(interner.intern(segment, kind));
    }
    name
}

#[derive(Clone, Copy, Debug)]
#[doc(hidden)]
pub struct LocalDeclarationBindingScope<'tree> {
    pub scope: tree_sitter::Node<'tree>,
    pub visibility: LocalDeclarationVisibility,
}

/// The binders a statement declares in a header outside its body block, and
/// the parts of the statement where they are visible. A JavaScript catch
/// parameter is visible in its catch body only. A Java try-with-resources
/// variable is visible in the resources after it and in the try block, and
/// not in the catch or finally blocks or after the statement.
///
/// The shared lexical lookup reports a header binder only through
/// [`LanguageSupport::scope_header`] of its statement, and never through an
/// ordinary scan of an enclosing block.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct ScopeHeader<'tree> {
    pub(crate) binders: Vec<HeaderBinder<'tree>>,
    pub(crate) body: tree_sitter::Node<'tree>,
    pub(crate) sequential_header: Option<tree_sitter::Node<'tree>>,
}

/// One binder of a [`ScopeHeader`].
#[derive(Clone, Copy, Debug)]
#[doc(hidden)]
pub struct HeaderBinder<'tree> {
    /// The node reported as the declaration. Its kind selects the declaration
    /// kind of the lexical answer.
    pub declaration: tree_sitter::Node<'tree>,
    /// The identifier or destructuring pattern whose binding leaves are the
    /// names this binder declares.
    pub pattern: tree_sitter::Node<'tree>,
}

impl<'tree> ScopeHeader<'tree> {
    /// `binders` are in source order, inside `statement`. Every binder is
    /// visible in `body`. When `sequential_header` is the child of
    /// `statement` that holds the binders, a binder is also visible in that
    /// child after its own declaration ends, so in the binders after it; with
    /// `None`, binders are visible in `body` only.
    pub fn new(
        statement: tree_sitter::Node<'tree>,
        binders: Vec<HeaderBinder<'tree>>,
        body: tree_sitter::Node<'tree>,
        sequential_header: Option<tree_sitter::Node<'tree>>,
    ) -> Self {
        debug_assert_eq!(body.parent(), Some(statement), "{statement:?} {body:?}");
        debug_assert!(
            sequential_header.is_none_or(|header| header.parent() == Some(statement)
                && header.id() != body.id()),
            "{statement:?} {sequential_header:?}"
        );
        debug_assert!(
            binders.iter().all(|binder| {
                statement
                    .byte_range()
                    .contains(&binder.declaration.start_byte())
                    && binder.declaration.start_byte() <= binder.pattern.start_byte()
                    && binder.pattern.end_byte() <= binder.declaration.end_byte()
            }) && binders.is_sorted_by_key(|binder| binder.pattern.start_byte()),
            "{statement:?} {binders:?}"
        );
        Self {
            binders,
            body,
            sequential_header,
        }
    }
}

/// Language-owned proof that a package-scope callable value keeps its
/// function-literal initializer at every reference.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct StablePackageFunctionValueProof {
    pub initializer_start: usize,
    pub initializer_end: usize,
    pub references: Vec<UsageHit>,
    pub scope: StablePackageValueScope,
}

/// Work charged by a language-owned bounded declaration lookup.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub enum PredeclaredBuiltinQueryStep {
    BeginLookup,
    VisitCandidate,
}

/// Physical source roles used by navigation after language-owned interpretation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum DeclarationNavigationRole {
    Declaration,
    Definition,
    Both,
    Unknown,
}

impl DeclarationNavigationRole {
    #[doc(hidden)]
    pub fn api_label(self) -> Option<&'static str> {
        match self {
            Self::Declaration => Some("declaration"),
            Self::Definition => Some("definition"),
            Self::Both | Self::Unknown => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
#[doc(hidden)]
pub struct DeclarationNavigationOccurrence {
    pub range: Range,
    pub role: DeclarationNavigationRole,
}
/// AST-level helper that returns the identifier introduced by one pattern node.
#[doc(hidden)]
pub type PatternBindingNameProvider =
    for<'tree> fn(tree_sitter::Node<'tree>) -> Option<tree_sitter::Node<'tree>>;

/// Pattern syntax admitted by query-local lexical lookup. This is separate
/// from pattern inventory: a language may inventory patterns while leaving
/// their lexical resolution incomplete.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct LexicalPatternBindings {
    /// Given a binder token, return its declaring pattern node.
    pub declaration_for_name:
        for<'tree> fn(tree_sitter::Node<'tree>) -> Option<tree_sitter::Node<'tree>>,
    pub is_scope: fn(&str) -> bool,
    /// Prove visibility at this reference. `None` withholds identity,
    /// including fallback to an outer binding.
    pub visible_at:
        for<'tree> fn(tree_sitter::Node<'tree>, tree_sitter::Node<'tree>) -> Option<bool>,
    /// Whether bindings may be visible beyond this pattern scope. The
    /// reference-sensitive visibility proof still decides each candidate.
    pub bindings_may_escape_scope: fn(&str) -> bool,
}

/// Syntax roles one language supplies for procedure-local source proofs:
/// statement-entry assessment and loop repetition. Both enumerate syntax
/// independently of the producer, so a statement or loop classified here
/// without matching producer evidence stays open.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct ProcedureSyntaxRoles {
    /// Classify an executable statement node; `None` for any other node.
    pub statement_kind: fn(tree_sitter::Node<'_>) -> Option<&'static str>,
    /// Classify a conditional loop whose repetition the loop proof can join
    /// to control flow. Iteration loops (for-each) are not classified.
    pub loop_site: for<'tree> fn(tree_sitter::Node<'tree>) -> Option<LoopSyntax<'tree>>,
    /// Optional source-aware loop classification for grammars whose loop
    /// syntax is encoded in a value-bearing AST field rather than a node kind.
    /// The ordinary hook remains the fast path for languages with structural
    /// loop node kinds.
    pub loop_site_with_source:
        Option<for<'tree> fn(tree_sitter::Node<'tree>, &str) -> Option<LoopSyntax<'tree>>>,
    /// Whether `node` is the syntax of a procedure of this kind.
    pub procedure_matches: fn(ProcedureKind, tree_sitter::Node<'_>) -> bool,
    /// Whether `node` starts code that belongs to another procedure.
    pub nested_procedure: fn(tree_sitter::Node<'_>) -> bool,
}

/// Language interpretation of an already-proven native member route.
#[doc(hidden)]
pub struct NativeMemberAttribution {
    #[doc(hidden)]
    pub dispatch_tier: structural::MemberDispatchTier,
    /// One edge kind per hop of the route's owner path, in route order.
    #[doc(hidden)]
    pub relations: Vec<structural::HierarchyRelation>,
    #[doc(hidden)]
    pub precedence_tier: structural::PrecedenceTier,
}

/// Direct owners are own members, longer routes are inherited, and type-qualified routes are static or companion.
pub fn supertype_member_attribution(
    context: &ProjectedNativeMemberContext,
) -> NativeMemberAttribution {
    use crate::analyzer::resolution::fact_resolution::FactMemberRouteKind;
    use crate::analyzer::structural::{HierarchyRelation, MemberDispatchTier, PrecedenceTier};

    let direct = context.owner_path.len() == 1;
    NativeMemberAttribution {
        dispatch_tier: if context.route_kind == FactMemberRouteKind::TypeQualified {
            MemberDispatchTier::StaticOrCompanion
        } else if direct {
            MemberDispatchTier::InherentOrDirect
        } else {
            MemberDispatchTier::InheritedOrPromoted
        },
        relations: vec![HierarchyRelation::Supertype; context.owner_path.len() - 1],
        precedence_tier: if direct {
            PrecedenceTier::OwnMember
        } else {
            PrecedenceTier::InheritedMember
        },
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub type AssignmentValueTypeSpelling = fn(
    &str,
    brokk_bifrost_store_api::resolution::ResolutionSlotValue,
    &mut Vec<crate::analyzer::usages::get_type::TypeLookupDiagnostic>,
) -> Option<String>;

#[doc(hidden)]
/// Ownership of the value returned by an exactly selected call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedCallResultOwnership {
    Move,
    Copy,
    Reference,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedIdentityConversion {
    Identity,
    Unknown,
}

/// Whether a call returns, unchanged, the object its receiver wraps.
///
/// This is an identity-preserving move of the receiver's Ok or Some payload,
/// not a value transfer: the result is the same object, so a consumer that
/// follows one owned object (a lock guard) may continue through the call.
/// `Unknown` is any call that might return a different object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverPayloadHop {
    Identity,
    Unknown,
}

/// How one field or static item stores its declared type, as far as lock
/// identity needs: a lock stored in place has an address that no other path
/// names; a shared handle, reference or raw pointer may be reached by another
/// path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockStorage {
    /// The declared type is a lock itself (`Mutex<T>`, `RwLock<T>`).
    InlineLock,
    /// A reference-counted handle (`Arc<T>`, `Rc<T>`, `Weak<T>`).
    SharedHandle,
    Reference,
    RawPointer,
    /// An owned value with no handle in between: a uniquely resolved local
    /// struct or enum, or a `Box`.
    Owned,
    /// Any other declared type, including an alias or an unresolved type.
    Other,
}

/// Result of inspecting one workspace callable's declared return type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockGuardReturn {
    NoGuard,
    Exclusive,
    Shared,
    /// Multiple modes, or a proven guard plus another unresolved field.
    GuardModeUnknown,
    Unproven,
}

/// A macro invocation span and the span of an argument's resolved binder.
pub type MacroBindingUse = ((usize, usize), Option<(usize, usize)>);

/// Name and enclosing declaration byte extents for a lock-bearing field.
pub type LockStorageDeclaration = ((usize, usize), (usize, usize));

/// The syntax facts of one source file that lockset analysis reads. Spans are
/// byte ranges of the file's source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockSyntaxFacts {
    /// Precomputed return classifications for callable spans in this source.
    pub guard_returns: Vec<((usize, usize), LockGuardReturn)>,
    /// Error-propagation expressions (`operand?`): each one extracts the
    /// success payload of its operand and keeps the object unchanged.
    pub error_propagation: Vec<(usize, usize)>,
    /// Structured address expressions and whether they can mutably borrow a binding.
    pub address_mutability: Vec<((usize, usize), bool)>,
    /// Structured casts whose target is a mutable raw pointer.
    pub mutable_raw_casts: Vec<(usize, usize)>,
    /// Macro invocation spans paired with structurally resolved binding spans.
    /// A missing binding span means the selected binder was not uniquely anchored.
    pub macro_binding_uses: Vec<MacroBindingUse>,
    /// The file's name-resolution index could not be built, so type and
    /// return classifications fail closed and a consumer reports the gap.
    pub index_unavailable: bool,
    /// The declared storage of each field or static item, keyed by the byte
    /// span of its name.
    pub storage: Vec<((usize, usize), LockStorage)>,
    /// Structured declaration-name and declaration extents for lock storage.
    pub storage_declarations: Vec<LockStorageDeclaration>,
    /// The declared storage of each parameter, receiver included, keyed by the
    /// byte span of the whole parameter node. A by-value receiver is classified
    /// by the type of its enclosing impl; a borrowed one is a `Reference`.
    pub parameters: Vec<((usize, usize), LockStorage)>,
}

/// Whether one exact allocation endpoint creates a fresh logical referent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshEndpoint {
    Proven,
    Unknown(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceCallableApplication {
    NoReceiver,
    JsArrow,
    JsOrdinaryFunction,
}

/// Selected declaration evidence for one syntax-derived Rust tuple binding.
/// The layout is part of the read receipt even when admission is rejected.
#[derive(Debug, Clone)]
pub struct SelectedTupleBindingReads {
    pub constructor: Option<String>,
    pub formal_constructor: Option<String>,
    pub selected_constructor: Option<String>,
    pub selected_pack_digest: Option<String>,
    pub selected_record_id: Option<String>,
    /// Written spelling, the import the file wrote (when it differs from the
    /// resolved route), the selected import route, then the declaration name,
    /// always last. The route is the entry before the declaration.
    pub import_chain: Vec<String>,
    /// Whether `import_chain` shows every hop the resolver followed. A name
    /// reached through a re-export in another module is not: the resolver
    /// reports only the final external route.
    pub import_route_complete: bool,
    pub model_set_hash: Option<String>,
    pub layout: Option<crate::analyzer::semantic_model::model::TupleFieldLayout>,
    pub layout_complete: bool,
}

#[derive(Debug, Clone)]
pub struct AdmittedTupleBinding {
    pub ordinal: u32,
    pub field_id: String,
    pub field_type: crate::analyzer::semantic_model::TypeRef,
    pub reads: SelectedTupleBindingReads,
}

/// Query-only geometry of a selected field source within a guarded pattern.
/// Concatenating the two paths must reproduce the candidate's recorded path.
/// In particular the root whole value need not be an instance of the selected
/// constructor. Neither path is an admitted value transfer.
#[derive(Debug, Clone)]
pub struct SelectedPatternSource {
    pub constructor: crate::analyzer::semantic::SourceSpan,
    pub field: crate::analyzer::semantic::SourceSpan,
    pub root_to_constructor: Box<[crate::analyzer::semantic::PatternProjectionStep]>,
    pub constructor_to_binding: Box<[crate::analyzer::semantic::PatternProjectionStep]>,
    pub binding: AdmittedTupleBinding,
}

/// Why a selected tuple admission produced no decision. Only `Cancelled`
/// means the run was interrupted; a limit names the bound that stopped this
/// one candidate, and the others are still decided on their own. An unproven
/// external root leaves the candidate undecided without claiming a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedBindingUnavailable {
    /// A visible glob or unexpanded macro could bind the external root.
    ExternalRootUnproven,
    Cancelled,
    /// An operational failure stopped syntax acquisition.
    Operational(
        brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause,
        &'static str,
    ),
    /// A limit stopped the candidate before its constructor was known to be an
    /// external declaration, so it may be an ordinary local pattern.
    LimitExceeded(&'static str),
    /// A limit stopped the candidate after its constructor resolved to an
    /// external declaration, so a pack could have admitted it.
    ExternalLimitExceeded(&'static str),
}

impl SelectedBindingUnavailable {
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::ExternalRootUnproven => {
                "external root may be bound by a visible glob or unexpanded macro"
            }
            Self::LimitExceeded(limit)
            | Self::ExternalLimitExceeded(limit)
            | Self::Operational(_, limit) => limit,
        }
    }
}

#[derive(Debug, Clone)]
pub enum SelectedTupleBinding {
    Admitted(AdmittedTupleBinding),
    /// The canonical field pattern is a source for this existing binding
    /// observation. This does not prove the root-to-binder value projection,
    /// binding ownership, or any gap discharge.
    Observed(SelectedPatternSource),
    Rejected {
        reason: &'static str,
        reads: SelectedTupleBindingReads,
    },
    Unavailable(SelectedBindingUnavailable),
}

/// Count the owned path slice and named selectors, excluding its slice handle.
pub(crate) fn retained_pattern_path(
    path: &[crate::analyzer::semantic::PatternProjectionStep],
    heap: &mut brokk_bifrost_store_api::cache_budget::RetainedHeap,
) {
    heap.slice(path);
    for step in path {
        if let crate::analyzer::semantic::PatternProjectionStep::Named(name) = step {
            heap.add_allocation(name.len());
        }
    }
}

impl SelectedTupleBinding {
    pub(crate) fn retained_heap(
        &self,
        heap: &mut brokk_bifrost_store_api::cache_budget::RetainedHeap,
    ) {
        let binding = match self {
            Self::Admitted(binding) => binding,
            Self::Observed(source) => {
                retained_pattern_path(&source.root_to_constructor, heap);
                retained_pattern_path(&source.constructor_to_binding, heap);
                &source.binding
            }
            Self::Rejected { reads, .. } => {
                reads.retained_heap(heap);
                return;
            }
            Self::Unavailable(_) => return,
        };
        heap.add_allocation(binding.field_id.capacity());
        crate::analyzer::store::semantic_composition::charge_type_refs(
            vec![&binding.field_type],
            heap,
        );
        binding.reads.retained_heap(heap);
    }
}

impl SelectedTupleBindingReads {
    fn retained_heap(&self, heap: &mut brokk_bifrost_store_api::cache_budget::RetainedHeap) {
        for value in [
            &self.constructor,
            &self.formal_constructor,
            &self.selected_constructor,
            &self.selected_pack_digest,
            &self.selected_record_id,
            &self.model_set_hash,
        ]
        .into_iter()
        .flatten()
        {
            heap.add_allocation(value.capacity());
        }
        heap.vec(&self.import_chain);
        for name in &self.import_chain {
            heap.add_allocation(name.capacity());
        }
        if let Some(layout) = &self.layout {
            heap.vec(&layout.fields);
            let mut types = Vec::new();
            for field in &layout.fields {
                if let crate::analyzer::semantic_model::model::TupleFieldSlot::Public {
                    id,
                    r#type,
                    ..
                } = field
                {
                    heap.add_allocation(id.capacity());
                    types.push(r#type);
                }
            }
            crate::analyzer::store::semantic_composition::charge_type_refs(types, heap);
        }
    }
}

/// Caller-owned language-specific state, valid for one prepared syntax tree.
#[derive(Default)]
pub struct MemberDeclarationMemo(Option<Box<dyn std::any::Any + Send + Sync>>);

impl MemberDeclarationMemo {
    pub fn get_or_insert<T: Default + Send + Sync + 'static>(&mut self) -> &mut T {
        self.0
            .get_or_insert_with(|| Box::<T>::default())
            .downcast_mut::<T>()
            .expect("member memo language must remain fixed")
    }
}

/// How a guarded alternate realizes one candidate invocation (#11251).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateMacroRealization {
    /// Runtime actuals realized by the guarded lowering, checked against the proven layout.
    RuntimeCall { runtime_argument_count: usize },
    /// Control flow and values; the alternate has no call for the invocation.
    Intrinsic,
    /// The same logical call, with a proof that the invocation introduces no items.
    LexicalNoItemsIntroduced,
}

/// A candidate selected structurally from a procedure's guarded alternate.
pub struct CandidateMacroInvocation {
    pub realization: CandidateMacroRealization,
    /// The base call the invocation replaces: the position-free identity that
    /// answers, digests and receipts use. Records nested in an opaque
    /// candidate's operands share their enclosing base call.
    pub region: crate::analyzer::semantic::CallSiteId,
    /// A lookup index into the source only; never part of a digest or receipt.
    pub anchor: crate::analyzer::semantic::CandidateAnchor,
}

/// Selected context for a batch of procedure-local admission proofs.
pub struct CandidateMacroAdmissionRequest<'a> {
    pub analyzer: &'a dyn IAnalyzer,
    pub token: QueryToken<'a>,
    pub file: &'a ProjectFile,
    pub head: &'a crate::analyzer::semantic::SemanticArtifactKey,
    pub procedure: crate::analyzer::semantic::ProcedureId,
    pub candidates: &'a [CandidateMacroInvocation],
    pub syntax: &'a brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    pub cancellation: &'a CancellationToken,
}

pub use crate::analyzer::semantic::service::CandidateMacroRefusal;

#[derive(Debug, Clone)]
pub enum CandidateMacroDecision {
    Admitted { package_identity_digest: [u8; 32] },
    Refused(CandidateMacroRefusal),
}

/// The receipt remains available to persisted consumers for direct forwarding.
#[derive(Debug, Clone)]
pub struct CandidateMacroAdmissionAnswer {
    pub region: crate::analyzer::semantic::CallSiteId,
    pub decision: CandidateMacroDecision,
    pub answer_digest: [u8; 32],
    pub reads: crate::analyzer::i_analyzer::QueryReadReceipt,
}

impl CandidateMacroAdmissionAnswer {
    pub fn new(
        region: crate::analyzer::semantic::CallSiteId,
        decision: CandidateMacroDecision,
        reads: crate::analyzer::i_analyzer::QueryReadReceipt,
    ) -> Self {
        let mut digest = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"candidate-macro-admission-answer:v1",
        );
        digest.value(format!("{decision:?}").as_bytes());
        Self {
            region,
            decision,
            answer_digest: digest.finish(),
            reads,
        }
    }
}

/// Whether a call receiver depends on an enclosing type parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverTypeParameterDependency {
    Yes,
    No,
    Unknown,
}

/// The formal shape of an external callable the language itself defines, so
/// that no semantic pack records it (#11325): positional formals without
/// names, defaults or variadics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntrinsicExternalSignature {
    /// Whether the callable takes a `self` receiver.
    pub receiver: bool,
    /// The parameter count, excluding the receiver.
    pub parameters: usize,
}

/// A language that records selected source membership must also replay it.
/// Acquisition is quiet: it borrows matching pinned evidence or refuses reuse.
pub trait SelectedSourceMembershipSupport: Send + Sync {
    fn replay(&self, analyzer: &dyn IAnalyzer, rel_path: &str) -> Option<StableDigest>;
}

/// The single owner used both to mint membership facts and to verify them.
pub(crate) fn selected_source_membership_support(
    language: Language,
) -> Option<&'static dyn SelectedSourceMembershipSupport> {
    language_support(language)?.selected_source_membership_support()
}

/// Generated functions a reference resolves to, or why their route failed.
pub type GeneratedFunctionResolution = Result<
    Vec<std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>>,
    brokk_bifrost_rust::graph_support::RustCargoRouteError,
>;

/// Selected C# compilation configurations; `None` when the selection is unavailable.
pub type CSharpUsageGraphSelection =
    Option<Vec<crate::analyzer::store::csharp_compilation::SelectedCSharpCompilationConfiguration>>;

pub use crate::analyzer::semantic::{PositionalWidth, default_positional_width};

/// Resolves a supplied set of imports using the workspace's language peers.
pub trait WorkspaceImportResolver {
    /// Resolve the complete file, allowing a language to preserve receipts
    /// owned by its whole-file import memo.
    fn resolve_file(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        imports: &[brokk_bifrost_core::analyzer::model::ImportInfo],
    ) -> brokk_bifrost_core::analyzer::capabilities::WorkspaceImportedUnits {
        self.resolve(token, file, imports)
    }

    fn resolve(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        imports: &[brokk_bifrost_core::analyzer::model::ImportInfo],
    ) -> brokk_bifrost_core::analyzer::capabilities::WorkspaceImportedUnits;
}

pub enum DirectoryLinkConfigTargets {
    Paths(std::sync::Arc<std::collections::BTreeSet<String>>),
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryLinkConfigScanCancelled;

/// The budget governing request resources tied to these snapshot caches.
#[doc(hidden)]
pub fn directory_link_retention_budget(
    caches: &crate::analyzer::AnalyzerSnapshotCaches,
) -> &brokk_bifrost_core::retention_budget::RetentionBudget {
    caches.retention_budget()
}

#[derive(Clone, Copy)]
pub struct FileInitializerCallBarriers {
    pub kinds: &'static [&'static str],
    pub additional_boundary: Option<fn(&str) -> bool>,
    pub allow_anonymous_class_arguments: bool,
    pub reject_first_class_callable: bool,
    pub reject_defined_operands: bool,
}

/// Prove executable file ownership from an exact whole call and its raw
/// ancestors. A wrong barrier table can only omit a caller; it cannot promote a
/// deferred call. PHP anonymous-class constructor arguments are the sole
/// crossing exception because their evaluation belongs to the enclosing file.
pub fn file_initializer_call_node_is_owned(
    language: Language,
    tree: &tree_sitter::Tree,
    call_range: Range,
    callee_range: Range,
    barriers: FileInitializerCallBarriers,
    cancellation: Option<&crate::cancellation::CancellationToken>,
) -> bool {
    use crate::analyzer::usages::get_definition::{ExactCallReference, exact_call_for_call};

    let root = tree.root_node();
    let expected_root = if language == Language::Python {
        "module"
    } else {
        "program"
    };
    if cancellation.is_some_and(crate::cancellation::CancellationToken::is_cancelled)
        || root.has_error()
        || root.kind() != expected_root
    {
        return false;
    }
    let Some(call) = exact_call_for_call(tree, language, &call_range) else {
        return false;
    };
    let ExactCallReference::Resolvable(reference) = call.reference else {
        return false;
    };
    // Tree-sitter uses zero-based lines while facts use one-based lines;
    // exact byte spans identify the same callee in both representations.
    if reference.start_byte != callee_range.start_byte
        || reference.end_byte != callee_range.end_byte
    {
        return false;
    }
    if barriers.reject_first_class_callable
        && call
            .node
            .child_by_field_name("arguments")
            // PHP object_creation_expression carries arguments as a named child.
            .or_else(|| {
                let mut cursor = call.node.walk();
                call.node
                    .named_children(&mut cursor)
                    .find(|child| child.kind() == "arguments")
            })
            .is_some_and(|arguments| {
                let mut cursor = arguments.walk();
                arguments
                    .named_children(&mut cursor)
                    .any(|argument| argument.kind() == "variadic_placeholder")
            })
    {
        return false;
    }
    let mut child = call.node;
    while let Some(parent) = child.parent() {
        if cancellation.is_some_and(crate::cancellation::CancellationToken::is_cancelled) {
            return false;
        }
        if parent.id() == root.id() {
            return true;
        }
        if barriers.allow_anonymous_class_arguments
            && parent.kind() == "anonymous_class"
            && child.kind() == "arguments"
        {
            child = parent;
            continue;
        }
        if barriers.kinds.contains(&parent.kind())
            || barriers
                .additional_boundary
                .is_some_and(|boundary| boundary(parent.kind()))
        {
            return false;
        }
        if barriers.reject_defined_operands
            && parent.kind() == "unary"
            && parent
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "defined?")
        {
            return false;
        }
        child = parent;
    }
    false
}

pub trait LanguageSupport: crate::analyzer::store::StoreLanguageSupport + Send + Sync {
    fn positional_width(
        &self,
        argument: &crate::analyzer::semantic::SemanticCallArgument,
        later_positional: bool,
    ) -> PositionalWidth {
        default_positional_width(argument, later_positional)
    }

    /// Whether this flow can preserve a sole call argument's result list.
    fn is_result_list_preserving_flow(
        &self,
        _effect: &crate::analyzer::semantic::SemanticEffect,
        _events: &[crate::analyzer::semantic::SemanticEvent],
        _target: &crate::analyzer::semantic::SemanticValueKind,
    ) -> bool {
        false
    }

    /// Exact source member's one dispatch domain, if the language can prove it.
    fn workspace_member_dispatch_domain(
        &self,
        _analyzer: &dyn IAnalyzer,
        _member: &CodeUnit,
        _cancellation: Option<&CancellationToken>,
    ) -> Option<bool> {
        None
    }

    /// Complete workspace owner/member domains. None means unsupported or open.
    fn workspace_member_domains(
        &self,
        _analyzer: &dyn IAnalyzer,
        _owner: &str,
        _member: &str,
        _cancellation: Option<&CancellationToken>,
    ) -> Option<crate::analyzer::semantic_model::RubyWorkspaceMemberDomains> {
        None
    }

    /// A selected operation's language-owned binary type prover, if any.
    fn binary_operation_type_provider(
        &self,
    ) -> Option<
        std::sync::Arc<dyn crate::analyzer::store::language_support::BinaryOperationTypeProvider>,
    > {
        None
    }
    /// A syntax-only adapter that reads declarations straight from a parsed
    /// file with no workspace analyzer. Only languages whose declaration
    /// identity is file-local provide one; the diff omit mode uses it.
    fn supports_light_adapter(&self) -> bool {
        false
    }

    fn light_adapter(
        &self,
    ) -> Option<Box<dyn crate::analyzer::tree_sitter_analyzer::LanguageAdapter>> {
        None
    }

    fn light_adapter_for_project(
        &self,
        _project: std::sync::Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
    ) -> Option<Box<dyn crate::analyzer::tree_sitter_analyzer::LanguageAdapter>> {
        self.light_adapter()
    }

    /// Whether an activated model symbol is a function a model rule generated
    /// for this language. Languages without generated functions answer false.
    fn is_generated_function(
        &self,
        _symbol: &crate::analyzer::semantic_model::SemanticModelSymbol,
    ) -> bool {
        false
    }

    /// Whether a model-only navigation probe can select this declaration
    /// without a language-specific receiver applicability proof.
    fn model_navigation_candidate_is_exact(
        &self,
        _analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
        _overlay: &crate::analyzer::semantic_model::overlay::SemanticModelOverlay,
        _symbol: &crate::analyzer::semantic_model::SemanticModelSymbol,
    ) -> bool {
        true
    }

    /// Applicability of an unselected modeled owner/member to a Rust call.
    fn model_name_only_target_applicability(
        &self,
        _analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
        _overlay: &crate::analyzer::semantic_model::overlay::SemanticModelOverlay,
        _target: &crate::analyzer::semantic::UnmaterializedExternalTarget,
    ) -> brokk_bifrost_resolution_api::active_models::RustExternalMemberApplicability {
        brokk_bifrost_resolution_api::active_models::RustExternalMemberApplicability::Unknown
    }

    /// Generated functions a reference may resolve to, from the activated
    /// overlay and the language's own scope rules. Languages without generated
    /// functions resolve none.
    fn resolve_generated_functions(
        &self,
        _analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
        _overlay: &crate::analyzer::semantic_model::overlay::SemanticModelOverlay,
        _file: &ProjectFile,
        _reference: &ResolvedReferenceSite,
    ) -> GeneratedFunctionResolution {
        Ok(Vec::new())
    }

    /// Names the external declaration that a finished lookup proves its
    /// reference binds, as a claim on one of the outcome's diagnostics. Only
    /// navigation asks: a language whose other consumers read these claims
    /// keeps the definition outcome itself unchanged.
    fn attach_navigation_claim(&self, _outcome: &mut DefinitionLookupOutcome) {}

    /// The one overlay symbol a source reference spelling `qualified_name` may
    /// name, applying the language's crate-root visibility rules. Languages
    /// without such an index answer `None`.
    fn overlay_referenceable_symbol(
        &self,
        _overlay: Option<&crate::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        _qualified_name: &str,
    ) -> Option<std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>> {
        None
    }

    /// The one overlay symbol a source import path with structured `segments`
    /// may name, delegating path-to-pack-name conversion and crate-root
    /// visibility rules to the language support.
    fn overlay_referenceable_symbol_for_segments(
        &self,
        _overlay: Option<&crate::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        _segments: &[String],
    ) -> Option<std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>> {
        None
    }

    /// Whether two files are one header and body pair of the same logical
    /// unit, judged from the include closure.
    fn header_body_files_are_related(
        &self,
        _analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        _left: &brokk_bifrost_core::analyzer::model::ProjectFile,
        _right: &brokk_bifrost_core::analyzer::model::ProjectFile,
    ) -> bool {
        false
    }

    /// Whether the candidate is the program's main entry point, decided from
    /// declaration metadata alone, so no unused-code report should list it.
    fn is_main_entry_point(
        &self,
        _analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
        _candidate: &brokk_bifrost_core::analyzer::model::CodeUnit,
    ) -> bool {
        false
    }

    /// Whether a function declaration is an entry point reachable without an
    /// in-workspace caller, given the caller-owned declaration syntax.
    fn is_implicit_entry_point_at_declaration(
        &self,
        _analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
        _candidate: &brokk_bifrost_core::analyzer::model::CodeUnit,
        _declaration: tree_sitter::Node<'_>,
        _source: &str,
    ) -> bool {
        false
    }

    /// Selected C# compilation configurations for a usage-graph tool result.
    /// Outer `None`: this analyzer has no C# support. Inner `None`: the C#
    /// selection is unavailable (a recorded store error), so the caller cannot
    /// state a configuration list.
    fn csharp_selected_usage_graph_configurations(
        &self,
        _analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
    ) -> Option<CSharpUsageGraphSelection> {
        None
    }

    /// Whether a declaration node carries the named modifier keyword.
    fn declaration_has_modifier(
        &self,
        _source: &str,
        _declaration: tree_sitter::Node<'_>,
        _modifier: &str,
    ) -> bool {
        false
    }

    /// Whether a declaration node carries an annotation with this simple name.
    fn declaration_has_annotation(
        &self,
        _declaration: tree_sitter::Node<'_>,
        _simple_name: &str,
        _source: &str,
    ) -> bool {
        false
    }

    /// Resolve a source token to the source-written macro formal or local.
    fn macro_lexical_definition(
        &self,
        _analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
        _file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        _root: tree_sitter::Node<'_>,
        _source: &str,
        _start_byte: usize,
        _end_byte: usize,
    ) -> Option<crate::analyzer::lexical_definitions::LexicalDefinition> {
        None
    }

    /// Enumerate structured macro lexical references in one admitted file.
    /// Callers own source and result budgets and keep cancellation reporting.
    fn macro_lexical_references(
        &self,
        _analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
        _file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        _root: tree_sitter::Node<'_>,
        _source: &str,
        _max_references: usize,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> brokk_bifrost_cpp::graph::resolver::MacroLexicalReferences {
        Default::default()
    }

    /// Files that can reach a macro: its defining file and its transitive
    /// importers.
    fn macro_lexical_candidate_files(
        &self,
        _analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
        _definition_file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        _cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Vec<brokk_bifrost_core::analyzer::model::ProjectFile> {
        Vec::new()
    }

    /// Prepare exact call spans from the caller's selected source tree.
    fn prepare_call_result_use(
        &self,
        _root: tree_sitter::Node<'_>,
        _source: &str,
    ) -> Option<Box<dyn crate::analyzer::usages::effects::PreparedCallResultUse>> {
        None
    }

    /// Classify the result use of a call whose syntax alone cannot decide it
    /// because it is the body of an expression lambda. `remaining_work` is the
    /// caller's traversal budget; `None` is an explicit missing proof (budget,
    /// cancellation, unresolved declaration, or an absent capability), never a
    /// retained-result verdict.
    #[allow(clippy::too_many_arguments)]
    fn java_expression_lambda_result_use(
        &self,
        _analyzer: &dyn IAnalyzer,
        _snapshot: Option<&crate::analyzer::semantic_model::ActiveSemanticModelSnapshot>,
        _file: &ProjectFile,
        _source: &str,
        _range: Range,
        _remaining_work: &mut usize,
        _cancellation: &CancellationToken,
    ) -> Option<JavaCallResultUse> {
        None
    }

    /// Whether exact syntax proves that `procedure` returns the struct that
    /// declares `field`, both in the file whose text is `source`.
    fn returns_field_owner(
        &self,
        _source: &str,
        _procedure: &SemanticLocator,
        _field: &SemanticLocator,
    ) -> bool {
        false
    }

    /// Scalar types that exact syntax establishes for a procedure's bindings,
    /// for languages whose declared-type vocabulary needs only the prepared
    /// syntax tree. `None` means this language derives them another way.
    fn declared_scalar_types(
        &self,
        _procedure: &crate::analyzer::semantic::ProcedureHandle,
        _prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    ) -> Option<
        Vec<(
            crate::analyzer::semantic::ValueId,
            crate::analyzer::declared_scalar::DeclaredScalarType,
        )>,
    > {
        None
    }

    /// Partition model declarations before application or overload filtering.
    /// Most languages have one owner-declared overload family for each key.
    fn model_callable_family_group(
        &self,
        _member: &crate::analyzer::semantic_model::MemberFact,
    ) -> crate::analyzer::semantic_model::SemanticModelCallableGroup {
        crate::analyzer::semantic_model::SemanticModelCallableGroup::Owner
    }

    /// Whether a member name in one owner denotes one runtime callable, so the
    /// overloads several packs declare for it describe that one callable and
    /// not distinct ones. Python is such a language: a typeshed `@overload` is
    /// a typing view of the one function an attribute holds. Languages with
    /// arity or type overloading keep distinct overloads distinct.
    fn member_name_is_one_runtime_callable(&self) -> bool {
        false
    }

    /// Nominate a declaration group for a qualified callable locator. This
    /// interprets a declaration name, independently of any call application.
    /// A nomination must occur among the locator's matched records.
    fn model_callable_locator_group(
        &self,
        _owner: &crate::analyzer::semantic_model::SemanticModelSymbol,
        _matched: &[std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>],
    ) -> Option<crate::analyzer::semantic_model::SemanticModelCallableGroup> {
        None
    }

    /// Select query-only payload relations using the active declaration provider.
    /// Blob lowering remains independent of the selected models.
    fn selected_payload_projection(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _procedure: &crate::analyzer::semantic::ProcedureHandle,
        _snapshot: Option<&crate::analyzer::semantic_model::ActiveSemanticModelSnapshot>,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            crate::analyzer::semantic::SelectedPayloadProjection,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        Ok(crate::analyzer::semantic::SemanticOutcome::Complete {
            value: Default::default(),
            work: Default::default(),
        })
    }

    /// The signature of an exact external callee whose formals the language
    /// defines, such as a trait item a compiler-implemented derive supplies.
    /// `None` leaves the formals to semantic packs.
    fn intrinsic_external_signature(
        &self,
        _callee: &crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity,
    ) -> Option<IntrinsicExternalSignature> {
        None
    }

    /// Interpret one admitted summary component using the language's ordinary
    /// field identity. Shared summary code owns path composition.
    fn summary_endpoint_projection_selector(
        &self,
        _procedure: &crate::analyzer::semantic::SemanticLocator,
        _step: &crate::analyzer::semantic::PatternProjectionStep,
    ) -> Option<crate::analyzer::semantic::partial_flow::HeapSelector> {
        None
    }

    /// Whether this adapter publishes guarded candidate-macro alternatives.
    fn publishes_candidate_macro_alternates(&self) -> bool {
        false
    }

    /// Reconstruct a request-local native file once; each target replays its
    /// preparation receipt independently under its own budget.
    fn ownership_file_base(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _base: &crate::analyzer::semantic::ProcedureHandle,
        _admitted: &crate::analyzer::semantic::service::SelectedProcedureHandle,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            Option<crate::analyzer::semantic::service::OwnershipFileBuild>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        Ok(crate::analyzer::semantic::SemanticOutcome::Complete {
            value: None,
            work: Default::default(),
        })
    }

    /// Build and admit a request-local ownership interpretation. Ordinary
    /// materialization and executable selection never call this boundary.
    /// None means the base procedure needs no language-owned refinement.
    /// Admit the already-frozen first target without rebuilding it.
    fn admit_ownership_procedure(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _base: &crate::analyzer::semantic::ProcedureHandle,
        _admitted: &crate::analyzer::semantic::service::SelectedProcedureHandle,
        _built: &crate::analyzer::semantic::service::OwnershipProcedureBuild,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            Option<crate::analyzer::semantic::service::OwnershipProcedureSelection>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        Ok(crate::analyzer::semantic::SemanticOutcome::Complete {
            value: None,
            work: Default::default(),
        })
    }

    fn ownership_procedure_interpretation(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _base: &crate::analyzer::semantic::ProcedureHandle,
        _admitted: &crate::analyzer::semantic::service::SelectedProcedureHandle,
        _shared: &crate::analyzer::semantic::service::OwnershipFileBase,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            Option<crate::analyzer::semantic::service::OwnershipProcedureSelection>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        Ok(crate::analyzer::semantic::SemanticOutcome::Complete {
            value: None,
            work: Default::default(),
        })
    }

    /// Cheap necessary condition for a executable refinement. This
    /// question grants no interpretation or certificate on its own.
    fn executable_procedure_may_refine(
        &self,
        _base: &crate::analyzer::semantic::ProcedureHandle,
    ) -> bool {
        false
    }

    /// Prepare a native file for a executable target. Refuse lexical
    /// guards before macro auditing or lowering; never build a lexical target.
    fn executable_file_base(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _base: &crate::analyzer::semantic::ProcedureHandle,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            Option<crate::analyzer::semantic::service::OwnershipFileBuild>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        Ok(crate::analyzer::semantic::SemanticOutcome::Complete {
            value: None,
            work: Default::default(),
        })
    }

    /// Build only a certified executable body. Semantic lack of a proof returns
    /// Complete(None) with its observed reasons; missing required evidence is
    /// Unknown, and cancellation/budget remain stopped outcomes.
    fn executable_procedure_interpretation(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _base: &crate::analyzer::semantic::ProcedureHandle,
        _shared: &crate::analyzer::semantic::service::OwnershipFileBase,
        _rules: &mut crate::analyzer::semantic::service::ExecutableRuleContext<'_>,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            Option<crate::analyzer::semantic::service::ExecutableProcedureBuild>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        Ok(crate::analyzer::semantic::SemanticOutcome::Complete {
            value: None,
            work: Default::default(),
        })
    }

    /// Return one ordered answer per candidate, including refusals and their reads.
    fn admit_candidate_macros(
        &self,
        context: CandidateMacroAdmissionRequest<'_>,
    ) -> Vec<CandidateMacroAdmissionAnswer> {
        context
            .candidates
            .iter()
            .map(|candidate| {
                let (_, reads) =
                    crate::analyzer::i_analyzer::QueryReadReceipt::capture(context.analyzer, || ());
                CandidateMacroAdmissionAnswer::new(
                    candidate.region,
                    CandidateMacroDecision::Refused(CandidateMacroRefusal::UnsupportedLanguage),
                    reads,
                )
            })
            .collect()
    }

    /// Semantic lowerer selected by this binary, independent of workspace files.
    fn policy_lowering_identity(
        &self,
        _models: Option<&crate::analyzer::semantic_model::ActiveSemanticModelSnapshot>,
    ) -> Option<crate::analyzer::semantic::service::SemanticAdapterIdentity> {
        None
    }
    fn register_derivation_kinds(
        &self,
        _derivations: &crate::analyzer::derivation_host::AnalyzerDerivations,
    ) {
    }
    /// Bind one guarded tuple-pattern field only after selected source and
    /// declaration evidence proves its exact public field identity.
    fn admit_selected_tuple_binding(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _procedure: &crate::analyzer::semantic::ProcedureHandle,
        _candidate: &crate::analyzer::semantic::GuardedPatternProjection,
        _snapshot: Option<&crate::analyzer::semantic_model::ActiveSemanticModelSnapshot>,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<SelectedTupleBinding, crate::analyzer::semantic::SemanticProviderError> {
        Ok(SelectedTupleBinding::Rejected {
            reason: "language has no selected tuple binding rule",
            reads: SelectedTupleBindingReads {
                import_route_complete: true,
                constructor: None,
                formal_constructor: None,
                selected_constructor: None,
                selected_pack_digest: None,
                selected_record_id: None,
                import_chain: Vec::new(),
                model_set_hash: None,
                layout: None,
                layout_complete: false,
            },
        })
    }
    /// Admit an exact field-pattern source using an existing guarded candidate.
    /// Grammar hooks must verify the selected field and both path segments
    /// against the source snapshot and the complete recorded projection path.
    fn admit_selected_pattern_source(
        &self,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        candidate: &crate::analyzer::semantic::GuardedPatternProjection,
        _field: std::ops::Range<usize>,
        snapshot: Option<&crate::analyzer::semantic_model::ActiveSemanticModelSnapshot>,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<SelectedTupleBinding, crate::analyzer::semantic::SemanticProviderError> {
        self.admit_selected_tuple_binding(workspace, procedure, candidate, snapshot, request)
    }
    /// The caller proves a unique Object row, exact source mapping, and a
    /// complete selected-callee flow before asking this language rule.
    fn fresh_logical_instance(
        &self,
        _node: tree_sitter::Node<'_>,
        _allocation: &crate::analyzer::semantic::AllocationSite,
        _artifact: &crate::analyzer::semantic::SemanticArtifact,
        _source: &str,
    ) -> FreshEndpoint {
        FreshEndpoint::Unknown("no fresh-endpoint rule for this language")
    }
    /// Prove that this exact evaluated call argument denotes the unchanged
    /// referent of one ordinary entry formal. None is an unknown origin.
    fn direct_formal_referent_at_call(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _caller: &crate::analyzer::semantic::ProcedureHandle,
        _call: &crate::analyzer::semantic::SemanticCallSite,
        _argument_ordinal: u32,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<Option<u32>, crate::analyzer::semantic::SemanticProviderError> {
        Ok(None)
    }

    fn admit_selected_external_binding(
        &self,
        _analyzer: &dyn IAnalyzer,
        _request: &crate::analyzer::store::resolution_operation::SelectedExternalBindingRequest<'_>,
        _cancellation: &CancellationToken,
    ) -> crate::analyzer::store::resolution_operation::SelectedExternalBindingRead {
        crate::analyzer::store::resolution_operation::SelectedExternalBindingRead::unavailable()
    }

    /// Classify the selected callee's result value, not the caller's actual.
    fn ownership_class_of_call_result(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _callee: &crate::analyzer::semantic::ProcedureHandle,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<SelectedCallResultOwnership, crate::analyzer::semantic::SemanticProviderError> {
        Ok(SelectedCallResultOwnership::Unknown)
    }

    /// Classify one formal's declared value type in its own selected
    /// procedure. The result is a type fact, not evidence of a transfer at a
    /// caller's actual-to-formal boundary.
    fn ownership_class_of_formal(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _callee: &crate::analyzer::semantic::ProcedureHandle,
        _formal: crate::analyzer::semantic::ProcedurePortKind,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Result<SelectedCallResultOwnership, crate::analyzer::semantic::SemanticProviderError> {
        Ok(SelectedCallResultOwnership::Unknown)
    }

    /// Whether this language answers
    /// [`crate::analyzer::semantic::ReceiverPassing`]: its resolver reports the
    /// selected member's declared receiver form
    /// ([`crate::analyzer::semantic::DeclaredReceiver`]) and its external
    /// members declare theirs. A language that does not answers
    /// `UnsupportedLanguage` for every call.
    fn declares_receiver_passing(&self) -> bool {
        false
    }

    /// The receiver form of the exact external member dispatch selected,
    /// read from the active semantic models by the selected record, never by
    /// name. An absent or unmodeled declaration is `UndeclaredReceiverMode`.
    fn declared_receiver_passing_of_external_member(
        &self,
        _analyzer: &dyn IAnalyzer,
        _target: &crate::analyzer::semantic::UnmaterializedExternalTarget,
        _receiver_only_record: Option<&crate::analyzer::semantic::ReceiverOnlyRecord>,
        _cancellation: &CancellationToken,
    ) -> crate::analyzer::semantic::ReceiverPassing {
        crate::analyzer::semantic::ReceiverPassing::Unknown(
            crate::analyzer::semantic::UnknownReceiverPassing::UnsupportedLanguage,
        )
    }

    /// A selected method's declared receiver is a direct pointer. Call-site
    /// preparation and selected-owner evidence are checked separately.
    fn selected_method_has_pointer_receiver(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _callee: &crate::analyzer::semantic::ProcedureHandle,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<bool, crate::analyzer::semantic::SemanticProviderError> {
        Ok(false)
    }

    /// Every local read is preceded on every path by an assignment in code
    /// accepted by the compiler (Rust's initialization check; Java JLS 16).
    /// Code with a definite-assignment error has no runtime behavior.
    fn locals_are_definitely_assigned(&self) -> bool {
        false
    }

    fn requires_selected_receiver_witness(&self) -> bool {
        false
    }

    /// Certify an ordinary by-value conversion between two independently
    /// selected formal annotations. False means no identity proof.
    fn identity_conversion_between_formals(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _source: &crate::analyzer::semantic::ProcedureHandle,
        _source_ordinal: u32,
        _target: &crate::analyzer::semantic::ProcedureHandle,
        _target_ordinal: u32,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<SelectedIdentityConversion, crate::analyzer::semantic::SemanticProviderError> {
        Ok(SelectedIdentityConversion::Unknown)
    }

    /// Certify a selected normal result's direct pointer category and its
    /// whole by-value transport to one selected destination formal.
    #[allow(clippy::too_many_arguments)]
    fn identity_conversion_from_call_result(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _source: &crate::analyzer::semantic::ProcedureHandle,
        _result_ordinal: u32,
        _target: &crate::analyzer::semantic::ProcedureHandle,
        _target_ordinal: u32,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Result<SelectedIdentityConversion, crate::analyzer::semantic::SemanticProviderError> {
        Ok(SelectedIdentityConversion::Unknown)
    }

    /// Prove that the value copied into a deferred capture has a static
    /// reference type at the capture site. `origin_result` is the selected
    /// producer call's normal result that reaches the captured value.
    fn captured_value_static_type_is_reference(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _procedure: &crate::analyzer::semantic::ProcedureHandle,
        _captured: crate::analyzer::semantic::ValueId,
        _origin_result: crate::analyzer::semantic::ValueId,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Result<bool, crate::analyzer::semantic::SemanticProviderError> {
        Ok(false)
    }

    /// Prove that one selected assignment conversion preserves Go value identity.
    #[allow(clippy::too_many_arguments)]
    fn assignment_conversion_preserves_identity(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _procedure: &crate::analyzer::semantic::ProcedureHandle,
        _converted: crate::analyzer::semantic::ValueId,
        _target: crate::analyzer::semantic::ValueId,
        _callee: &crate::analyzer::semantic::ProcedureHandle,
        _result_ordinal: u32,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Result<bool, crate::analyzer::semantic::SemanticProviderError> {
        Ok(false)
    }

    /// Certify both identity transport and Reference ownership of the exact
    /// selected formal from one joined modeled-result proof.
    fn identity_conversion_from_modeled_call_result(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _origin: &crate::analyzer::semantic::workspace_oracle::heap::ModeledFreshCallResultOrigin,
        _target: &crate::analyzer::semantic::ProcedureHandle,
        _target_ordinal: u32,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Result<SelectedIdentityConversion, crate::analyzer::semantic::SemanticProviderError> {
        Ok(SelectedIdentityConversion::Unknown)
    }

    /// True only when a resolved external acquiring member returns its owning RAII guard.
    fn lock_acquire_returns_guard(&self, _owner_fqn: &str, _member: &str) -> bool {
        false
    }

    /// True only when the certified owning acquisition can fail without a guard.
    fn lock_acquire_may_fail(&self, _owner_fqn: &str, _member: &str) -> bool {
        false
    }

    /// Whether a call to the resolved external member returns, unchanged, the
    /// object its receiver wraps. `owner_fqn` and `member` are the exact
    /// resolved callee. `first_argument_recovers_poison` is true when the
    /// call's first argument resolves exactly to the poison-recovery function;
    /// a call that takes any other function or closure may return a different
    /// object, so it is not a hop.
    fn call_result_is_receiver_payload(
        &self,
        _owner_fqn: &str,
        _member: &str,
        _first_argument_recovers_poison: bool,
    ) -> ReceiverPayloadHop {
        ReceiverPayloadHop::Unknown
    }

    /// Syntax facts for lockset analysis, charging traversal to the caller's ledger.
    /// The callback returns false when work is refused or cancelled.
    fn lock_syntax_facts(
        &self,
        _source: &str,
        _charge: &mut dyn FnMut(usize) -> bool,
    ) -> LockSyntaxFacts {
        LockSyntaxFacts::default()
    }

    /// Whether an unindexed enclosing unit can represent an executable file
    /// initializer in this file. The syntax proof is still required.
    fn allows_file_scope_caller_enclosing(
        &self,
        _file: &ProjectFile,
        _enclosing: &CodeUnit,
    ) -> bool {
        false
    }

    /// Prove that an exact call executes in the file initializer, not a nested
    /// declaration body. The default refuses every language.
    fn call_node_is_file_initializer_owned(
        &self,
        _tree: &tree_sitter::Tree,
        _call_range: Range,
        _callee_range: Range,
        _cancellation: Option<&crate::cancellation::CancellationToken>,
    ) -> bool {
        false
    }

    /// The native incoming-call reader can certify complete caller inventories.
    fn certifies_caller_inventory(&self) -> bool {
        false
    }

    /// Whether unresolved indirect calls may be closed from an exact local
    /// callable value without the language's declared-target proof.
    fn local_callable_dispatch(&self) -> bool {
        false
    }

    /// Whether field-loaded callable values use the open field dispatch path.
    fn field_callable_dispatch(&self) -> bool {
        false
    }

    /// Whether the exact call syntax invokes a callable value loaded from a field.
    fn field_callable_syntax(&self, _call: tree_sitter::Node<'_>) -> bool {
        false
    }

    /// Whether a local closure passed to a call with no candidate body may be
    /// entered as a possible execution of that call. The language must lower
    /// closure creations with exact capture bindings, so that entering the
    /// body from the call carries the values the creation captured.
    fn unmodeled_callback_entry(&self) -> bool {
        false
    }

    /// A runtime or test harness enters this declaration without a written
    /// call site. None means the language has no supported positive evidence.
    fn implicit_entry_point(
        &self,
        _analyzer: &dyn crate::analyzer::IAnalyzer,
        _candidate: &CodeUnit,
    ) -> Option<bool> {
        None
    }

    /// Proven language intrinsics. None leaves the ordinary unresolved boundary intact.
    fn intrinsic_call(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _call: &crate::analyzer::semantic::ir::CallSiteHandle,
    ) -> Result<
        Option<crate::analyzer::semantic::IntrinsicCall>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        Ok(None)
    }

    /// Whether the intrinsic's receiver identity is proven independently of
    /// inferred method-result types. False leaves receiver effects open.
    fn intrinsic_call_has_direct_receiver(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _call: &crate::analyzer::semantic::ir::CallSiteHandle,
    ) -> Result<bool, crate::analyzer::semantic::SemanticProviderError> {
        Ok(false)
    }

    /// Whether an exact external identity denotes an intrinsic format result.
    fn intrinsic_format_result(
        &self,
        _identity: &crate::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity,
    ) -> bool {
        false
    }

    /// Whether an exact external identity is a builtin whose proven boundary
    /// completes call-target coverage without a body to analyze.
    fn intrinsic_complete_target(
        &self,
        _identity: &crate::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity,
    ) -> bool {
        false
    }

    /// Present unresolved calls using exact call-site evidence.
    fn taint_uses_call_site_evidence(&self) -> bool {
        false
    }

    /// Whether shared lexical discovery may answer a local definition before
    /// the language's authoritative definition operation runs.
    fn lexical_definitions_are_authoritative(&self) -> bool {
        true
    }

    /// Whether this frontend can publish selected native content overlays.
    fn supports_selected_resolution_overlays(&self) -> bool {
        false
    }

    /// Select workspace-aware import resolution when peers are available.
    fn workspace_import_resolver<'a>(
        &self,
        _workspace: &'a crate::analyzer::multi_analyzer::MultiAnalyzer,
    ) -> Option<Box<dyn WorkspaceImportResolver + 'a>> {
        None
    }

    /// Workspace-aware ancestors; None keeps the delegate's own answer.
    fn workspace_direct_ancestors(
        &self,
        _workspace: &crate::analyzer::multi_analyzer::MultiAnalyzer,
        _token: QueryToken<'_>,
        _unit: &CodeUnit,
    ) -> Option<Vec<CodeUnit>> {
        None
    }

    /// The outer option selects the override; the inner option preserves cancellation.
    fn workspace_direct_ancestors_within(
        &self,
        _workspace: &crate::analyzer::multi_analyzer::MultiAnalyzer,
        _token: QueryToken<'_>,
        _unit: &CodeUnit,
        _scope: &crate::analyzer::DescendantIndexScope<'_>,
    ) -> Option<Option<Vec<CodeUnit>>> {
        None
    }

    /// Additional descendants contributed by another language's realm-aware index.
    fn workspace_additional_direct_descendants(
        &self,
        _workspace: &crate::analyzer::multi_analyzer::MultiAnalyzer,
        _token: QueryToken<'_>,
        _unit: &CodeUnit,
        _scope: &crate::analyzer::DescendantIndexScope<'_>,
    ) -> Result<
        brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer,
        brokk_bifrost_core::analyzer::capabilities::Cancelled,
    > {
        Ok(brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(Vec::new()))
    }

    /// Native definition route used without a rollout environment gate.
    fn default_definition_points(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        None
    }

    /// Native projection for definition-only requests when it differs from
    /// the ordinary language dispatch.
    fn definition_only_points(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        None
    }

    /// Optional bounded assignment-value probe owned by the language.
    #[cfg(any(test, feature = "test-support"))]
    fn probe_assignment_value(
        &self,
        _query: BoundedReceiverQuery<'_>,
        _request: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
        _cancellation: &crate::CancellationToken,
    ) -> Result<
        Option<
            crate::analyzer::usages::get_definition::BoundedResolution<
                crate::analyzer::native_points::NativeAssignmentValueProbe,
            >,
        >,
        String,
    > {
        Ok(None)
    }

    /// Render assignment-value type evidence, when plain spelling is insufficient.
    #[cfg(any(test, feature = "test-support"))]
    fn assignment_value_type_spelling(&self) -> Option<AssignmentValueTypeSpelling> {
        None
    }

    /// Prove exact external receiver identities using this language's type flow.
    fn exact_external_receiver_identities(
        &self,
        _workspace: &crate::analyzer::WorkspaceAnalyzer,
        _procedure: &crate::analyzer::semantic::ProcedureHandle,
        _call: &crate::analyzer::semantic::SemanticCallSite,
    ) -> Option<Vec<crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity>> {
        None
    }

    /// Select an effective external member under this language's inheritance rules.
    fn external_member_declaration(
        &self,
        _overlay: &crate::analyzer::semantic_model::SemanticModelOverlay,
        _owner_id: &str,
        _member: &str,
    ) -> Option<Arc<crate::analyzer::semantic_model::SemanticModelSymbol>> {
        None
    }

    /// Prove the external class produced by a constructor call.
    fn external_class_call_identity(
        &self,
        _workspace: &crate::analyzer::WorkspaceAnalyzer,
        _procedure: &crate::analyzer::semantic::ProcedureHandle,
        _call: &crate::analyzer::semantic::SemanticCallSite,
    ) -> Option<crate::analyzer::semantic::ClassIdentity> {
        None
    }

    /// A build ecosystem provider, registered even without source files of this language.
    fn build_model_provider(&self) -> Option<&'static dyn BuildModelProvider> {
        None
    }

    fn workspace_external_member_family(
        &self,
        _workspace: &crate::analyzer::multi_analyzer::MultiAnalyzer,
        _identity: &brokk_bifrost_jvm::realm::JvmExternalMemberIdentity,
        _max_visits: usize,
        _cancellation: Option<&crate::cancellation::CancellationToken>,
    ) -> crate::analyzer::usages::ExternalMemberFamilyAnswer {
        crate::analyzer::usages::ExternalMemberFamilyAnswer::unsupported()
    }

    /// Collect with the dispatcher's overlay and discovery evidence. None
    /// leaves diagnostics to the file's delegate.
    fn workspace_semantic_diagnostics(
        &self,
        _workspace: &crate::analyzer::multi_analyzer::MultiAnalyzer,
        _token: QueryToken<'_>,
        _file: &ProjectFile,
        _source: &str,
    ) -> Option<crate::analyzer::SemanticDiagnosticReport> {
        None
    }

    /// The language's canonical prepared source, including indexed declaration
    /// authority. Shared request holders must not substitute an exact-only parse.
    fn request_prepared_syntax(
        &self,
        _analyzer: &dyn IAnalyzer,
        _token: QueryToken<'_>,
        _file: &ProjectFile,
    ) -> Option<Arc<crate::analyzer::tree_sitter_analyzer::PreparedSyntaxTree>> {
        None
    }

    /// Calls structurally excluded as direct self calls, and any open use of
    /// the function as a value. Languages without a certificate stay open.
    #[allow(clippy::too_many_arguments)]
    fn self_recursion_call_exclusions(
        &self,
        _analyzer: &dyn IAnalyzer,
        _prepared: &crate::analyzer::tree_sitter_analyzer::PreparedSyntaxTree,
        _expected_source: &str,
        _procedure: &crate::analyzer::semantic::ProcedureHandle,
        _reserve_certificates: &mut dyn FnMut(usize) -> bool,
        _admit_work: &mut dyn FnMut(usize) -> bool,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Option<RecursionCallExclusions>, SemanticProviderError> {
        Ok(None)
    }

    /// Exact language syntax certificates for the shared recursion-bound proof.
    /// Languages without this hook cannot certify a bound.
    #[allow(clippy::too_many_arguments)]
    fn self_recursion_syntax(
        &self,
        _analyzer: &dyn IAnalyzer,
        _prepared: &crate::analyzer::tree_sitter_analyzer::PreparedSyntaxTree,
        _expected_source: &str,
        _procedure: &crate::analyzer::semantic::ProcedureHandle,
        _calls: &[crate::analyzer::semantic::CallSiteId],
        _reserve_certificates: &mut dyn FnMut(usize) -> bool,
        _admit_work: &mut dyn FnMut(usize) -> bool,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Option<RecursionSyntaxFacts>, SemanticProviderError> {
        Ok(None)
    }

    /// Native macro syntax supplied by the language for shared call consumers.
    /// The returned lease keeps its exact trees and inventories owner-budgeted.
    fn prepared_macro_source(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _cancellation: Option<&crate::CancellationToken>,
    ) -> Result<
        Option<
            brokk_bifrost_core::retention_budget::BudgetedValue<
                crate::analyzer::usages::prepared_macro_source::PreparedMacroSource,
            >,
        >,
        crate::analyzer::usages::prepared_macro_source::SourceCancelled,
    > {
        Ok(None)
    }

    /// Exact caller-owned source when the indexed source capability is absent.
    /// This backing stays current-only and cannot replace indexed authority.
    fn exact_macro_source(
        &self,
        _source: &Arc<str>,
        _tree: &tree_sitter::Tree,
        _cancellation: Option<&crate::CancellationToken>,
    ) -> Result<
        Option<
            brokk_bifrost_core::retention_budget::BudgetedValue<
                crate::analyzer::usages::prepared_macro_source::PreparedMacroSource,
            >,
        >,
        crate::analyzer::usages::prepared_macro_source::SourceCancelled,
    > {
        Ok(None)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn prepared_syntax_for_test(
        &self,
        _delegate: &crate::analyzer::multi_analyzer::AnalyzerDelegate,
        _file: &ProjectFile,
    ) -> Option<Arc<crate::analyzer::tree_sitter_analyzer::PreparedSyntaxTree>> {
        None
    }

    fn knowledge(&self) -> &'static dyn LanguageKnowledge;

    /// Select one grammar reference in a branch body. Shared code owns bounded
    /// traversal, lexical filtering, definition lookup and distinct-only proof.
    fn branch_body_reference_site(
        &self,
        _node: tree_sitter::Node<'_>,
        _source: &str,
    ) -> Option<structural::branch_relations::ReferenceSite> {
        None
    }

    /// Select one reference that can distinguish conditions. This never grants
    /// condition stability or equality from equal presentation targets.
    fn branch_condition_reference_site(
        &self,
        _node: tree_sitter::Node<'_>,
        _source: &str,
    ) -> Option<structural::branch_relations::ReferenceSite> {
        None
    }

    /// Current-object field grammar. Shared branch comparison admits equality
    /// only with an exact physical storage declaration for each reference.
    fn branch_current_object_fields(
        &self,
    ) -> Option<structural::branch_relations::BranchCurrentObjectFields> {
        None
    }

    /// Source syntax classification for a uniquely identified member declaration.
    /// Unknown facts remain None, including declarations supplied by packs.
    /// `regions` is the file's conditional-compilation evidence: the parsed tree
    /// shows one branch of an undecided chain, so a member the other branch
    /// could change must answer unknown.
    fn member_declaration_form(
        &self,
        _memo: &mut MemberDeclarationMemo,
        _node: tree_sitter::Node<'_>,
        _source: &str,
        _regions: &brokk_bifrost_core::analyzer::structural::conditional_regions::ConditionalRegions,
    ) -> (Option<&'static str>, Option<bool>) {
        (None, None)
    }

    /// Whether an equal receiver and member token determine the same lookup.
    fn identity_receiver_lookup(&self) -> structural::identity::ReceiverLookupPolicy {
        structural::identity::ReceiverLookupPolicy::ProofRequired
    }

    /// Grammar nodes whose children do not cover all of their text and whose
    /// uncovered text is literal content, such as Python's `string_content`,
    /// whose hidden fragments sit between its `escape_sequence` children.
    /// Identity compares that text together with the children.
    fn identity_literal_text_kinds(&self) -> &'static [&'static str] {
        &[]
    }

    /// Pairs of direct-child kinds that surround embedded code in a literal.
    /// Gaps between these delimiters are code formatting, not literal data;
    /// the expression children still compare structurally.
    fn identity_literal_code_delimiters(&self) -> &'static [(&'static str, &'static str)] {
        &[]
    }

    /// Nodes whose uncovered gaps each contain one hidden token surrounded by
    /// formatting whitespace. Identity compares trimmed text at each child
    /// index, ignoring gaps containing only whitespace.
    fn identity_token_gap_kinds(&self) -> &'static [&'static str] {
        &[]
    }

    /// The nearest scope that changes what `this` or `self` denotes. An
    /// anonymous or non-self-type owner blocks qualified-to-bare identity.
    fn identity_current_object_owner(
        &self,
        _node: tree_sitter::Node<'_>,
    ) -> Option<structural::identity::CurrentObjectOwner> {
        None
    }

    /// Whether this named member is declared as an instance member of the
    /// current type. A language may confirm this from its parsed declarations.
    fn identity_current_instance_member(
        &self,
        _member: tree_sitter::Node<'_>,
        _source: &str,
    ) -> bool {
        false
    }

    /// Grammar wrappers that contain exactly one expression with the same
    /// identity and binding as the wrapper itself.
    fn identity_transparent_wrapper_kinds(&self) -> &'static [&'static str] {
        &["parenthesized_expression"]
    }

    /// Parent kinds where a trailing comma after a named child is optional.
    fn identity_trailing_comma_kinds(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether this direct non-extra child is optional for structural identity.
    fn identity_optional_child(
        &self,
        _parent: tree_sitter::Node<'_>,
        _children: &[(Option<&'static str>, tree_sitter::Node<'_>)],
        _index: usize,
    ) -> bool {
        false
    }

    /// Whether a direct child wrapper carries meaning that removing it changes,
    /// such as parentheses ending an optional chain. Nested wrappers remain
    /// transparent because one wrapper preserves that meaning.
    /// Returns `None` if the bounded wrapper or spine scan exceeds its limit.
    fn identity_keeps_child_wrapper(&self, _node: tree_sitter::Node<'_>) -> Option<bool> {
        Some(false)
    }

    /// Whether a resolved target at this reference site denotes a conversion
    /// rather than a callable edge.
    fn call_relation_target_is_conversion(
        &self,
        _site_kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind,
        _namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
        _target: &CodeUnit,
    ) -> bool {
        false
    }

    fn build_analyzer(
        &self,
        project: Arc<dyn crate::analyzer::Project>,
        config: crate::analyzer::AnalyzerConfig,
        store_context: crate::analyzer::AnalyzerStoreContext,
        progress: Option<crate::analyzer::BuildProgress>,
    ) -> Result<
        crate::analyzer::multi_analyzer::AnalyzerDelegate,
        brokk_bifrost_store_api::error::StoreError,
    >;

    /// Whether a workspace path the listing omitted is one this language's own
    /// files could live at, so that a listing without it cannot prove the
    /// language's inventory complete (see [`omission_hides_source`]). The
    /// default is every path the language claims; a language whose certificate
    /// covers more names overrides it.
    fn is_listing_path(&self, path: &std::path::Path) -> bool {
        Language::from_path(path) == self.knowledge().language()
    }

    /// Existing listing, configuration, signature and dependency inputs read by this language.
    /// Union incremental-update and exact-byte capture hooks: some languages
    /// override the former more narrowly than the latter.
    fn default_reads_directory_link_entry(&self, file: &ProjectFile) -> bool {
        self.is_listing_path(file.rel_path())
            || self.is_configuration_input(file)
            || self.is_configuration_input_path(file.rel_path())
            || self.is_signature_input(file)
            || self.is_file_dependency_input(file.rel_path())
    }

    /// Additional normalized workspace-relative slash paths referenced by
    /// configuration that need coverage behind certified directory symlinks.
    fn directory_link_config_targets(
        &self,
        _analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
        _cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Result<std::sync::Arc<DirectoryLinkConfigTargets>, DirectoryLinkConfigScanCancelled> {
        static EMPTY: std::sync::OnceLock<std::sync::Arc<DirectoryLinkConfigTargets>> =
            std::sync::OnceLock::new();
        Ok(std::sync::Arc::clone(EMPTY.get_or_init(|| {
            std::sync::Arc::new(DirectoryLinkConfigTargets::Paths(std::sync::Arc::new(
                std::collections::BTreeSet::new(),
            )))
        })))
    }

    /// Whether an omitted entry behind a certified directory symlink may affect
    /// this language when present in the workspace. Defaults to `true` so new
    /// languages fail closed until arbitrary listing-backed lookups are audited.
    fn directory_link_entry_requires_coverage(&self, _file: &ProjectFile) -> bool {
        true
    }

    /// Inputs that cause a workspace delegate to receive an incremental update.
    fn is_configuration_input(&self, file: &ProjectFile) -> bool {
        self.is_configuration_input_path(file.rel_path())
    }

    /// Workspace signature files the language's adapter reads (see
    /// `WorkspaceSignatureProducer`); an edit to one is routed to the
    /// delegate as an incremental update.
    fn is_signature_input(&self, _file: &ProjectFile) -> bool {
        false
    }

    /// The workspace-relative directory that holds the signature input
    /// `file` and every sibling signature file it belongs with (Ruby's
    /// `sig/`), which a file watcher watches recursively.
    fn signature_input_root(&self, _file: &ProjectFile) -> Option<std::path::PathBuf> {
        None
    }

    fn workspace_member_owner_selections(
        &self,
        workspace: &crate::analyzer::multi_analyzer::MultiAnalyzer,
        member: &CodeUnit,
        receiver: brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape,
        concrete_self: Option<&crate::analyzer::usages::member_family::ResolvedMemberSelf>,
        call_site: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
    ) -> crate::analyzer::usages::member_family::MemberOwnerSelections {
        workspace
            .member_family_provider_for_code_unit(member)
            .map(|provider| {
                provider.member_owner_selections(member, receiver, concrete_self, call_site)
            })
            .unwrap_or_else(
                crate::analyzer::usages::member_family::MemberOwnerSelections::unsupported,
            )
    }

    fn workspace_member_family_capability(
        &self,
        workspace: &crate::analyzer::multi_analyzer::MultiAnalyzer,
        member: &CodeUnit,
    ) -> crate::analyzer::structural::resolution::MemberFamilyCapability {
        workspace
            .member_family_provider_for_code_unit(member)
            .map(|provider| provider.member_family_capability(member))
            .unwrap_or(crate::analyzer::structural::resolution::MemberFamilyCapability::Unsupported)
    }

    fn workspace_member_family(
        &self,
        workspace: &crate::analyzer::multi_analyzer::MultiAnalyzer,
        member: &CodeUnit,
        cancellation: Option<&CancellationToken>,
    ) -> crate::analyzer::usages::MemberFamilyAnswer {
        workspace
            .member_family_provider_for_code_unit(member)
            .map(|provider| provider.member_family(member, cancellation))
            .unwrap_or_else(crate::analyzer::usages::MemberFamilyAnswer::unsupported_answer)
    }

    /// Project a confirmed reverse site through the caller file's analyzer.
    /// Languages without a dedicated projection retain the supplied analyzer.
    #[cfg(any(test, feature = "test-support"))]
    fn selected_reverse_reference_file<'a>(
        &self,
        _analyzer: &'a dyn IAnalyzer,
        target_analyzer: &'a dyn IAnalyzer,
        file: &ProjectFile,
    ) -> brokk_bifrost_store_api::error::Result<
        structural::reference_edges::SelectedReferenceFileProjection<'a>,
    > {
        structural::reference_edges::SelectedReferenceFileProjection::new(
            target_analyzer,
            target_analyzer,
            file,
            |source| target_analyzer.indexed_source_matches(file, source),
        )
    }

    /// Prove that workspace writes and escapes cannot replace a module member.
    /// None means the bounded query did not complete or has no language proof.
    /// `keep_going` is a free stop check and must not charge work; the scan
    /// bounds its own work by its own selected inventory and `max_nodes`.
    fn workspace_module_member_mutation_free(
        &self,
        _analyzer: &dyn IAnalyzer,
        _module: &str,
        _member: &str,
        _max_nodes: usize,
        _keep_going: &dyn Fn() -> bool,
    ) -> Option<bool> {
        None
    }

    /// Interpret only the selected route; an absent route never acquires an owner.
    fn native_member_attribution(
        &self,
        _analyzer: &dyn IAnalyzer,
        _context: &crate::analyzer::store::resolution_operation::ProjectedNativeMemberContext,
        _outcome: structural::CandidateOutcome,
    ) -> Option<NativeMemberAttribution> {
        None
    }

    fn selected_graph_fallback_active(&self, _analyzer: &dyn IAnalyzer) -> bool {
        false
    }

    fn selected_graph_fallback_exclusion(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _modules: &[brokk_bifrost_go::packages::GoModuleRoot],
    ) -> Option<crate::analyzer::store::resolution_operation::graph_stage::GraphFileSkipReason>
    {
        None
    }

    /// Return the workspace-relative root of an unnamed module boundary that
    /// excludes this source file from language graph admission.
    fn unnamed_module_root_for_file(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
    ) -> Option<std::path::PathBuf> {
        None
    }

    /// Prove that an exact external field load has no unmodeled read behavior.
    fn external_field_read_discharges_gap(
        &self,
        _workspace: &super::WorkspaceAnalyzer,
        _procedure: &super::semantic::ProcedureHandle,
        _gap: &super::semantic::SemanticGap,
    ) -> bool {
        false
    }

    /// For each global location `procedure` names, whether no call with an
    /// unseen body can put caller data into it (#21675). An unmodeled call is
    /// assumed to write every other global, so the default proves nothing.
    ///
    /// A positive answer needs both halves: no reachable writer replaces the
    /// slot, and the value it holds cannot carry data written through it.
    fn call_unwritable_globals(
        &self,
        _workspace: &super::WorkspaceAnalyzer,
        _procedure: &super::semantic::ProcedureHandle,
        locations: &[&super::semantic::AbstractLocation],
        _cancellation: &CancellationToken,
    ) -> Vec<bool> {
        vec![false; locations.len()]
    }

    /// Whether a focused syntax node declares a name instead of referring to one.
    /// Native readers use this only when the producer has no reference at the point.
    fn native_non_reference_site(&self, _node: tree_sitter::Node<'_>) -> bool {
        false
    }

    /// Exact package identity published for an import by this language's
    /// activated semantic model. Framework callers supply the selected overlay
    /// so this lookup does not depend on a language delegate's local cache.
    fn modeled_external_package_identity(
        &self,
        _overlay: &crate::analyzer::semantic_model::SemanticModelOverlay,
        _import_path: &str,
    ) -> Option<ModeledExternalPackageIdentity> {
        None
    }

    /// Provider identities for external declaration inventories owned by this
    /// language's analyzer. Shared resolution gathers these through the
    /// registered language hooks instead of reaching into a language module.
    /// `models` is the operation's model authority; a hook gates against it
    /// and never reads the analyzer's own model snapshot (#14384).
    fn external_inventory_providers(
        &self,
        _analyzer: &dyn IAnalyzer,
        _models: &crate::analyzer::semantic_model::ResolvedActiveSemanticModels,
    ) -> Result<Vec<String>, brokk_bifrost_resolution_api::operation::services::ExternalInventoryStop>
    {
        Ok(Vec::new())
    }

    /// The qualified name that the one explicit, non-wildcard import visible
    /// at `reference` gives its spelling, so navigation can name the
    /// semantic-model symbol that import selects. `None` when the language has
    /// no such import rule or no single import applies.
    fn explicit_import_model_target(
        &self,
        _analyzer: &dyn IAnalyzer,
        _token: QueryToken<'_>,
        _file: &ProjectFile,
        _reference: &ResolvedReferenceSite,
    ) -> Option<String> {
        None
    }

    /// The qualified name this language's own packs give a hierarchy edge whose
    /// recorded target is a bare, unqualified spelling.
    ///
    /// A producer that records a supertype by source spelling leaves the
    /// enclosing module implicit: a legacy Python pack records
    /// `class Child(Base)` as `Base`, where `Base` means the base in the
    /// declaring declaration's own module. The rule is the language's, so
    /// shared overlay code asks here instead of naming the language module.
    /// `None` leaves the recorded spelling as the only candidate.
    fn qualified_hierarchy_target(
        &self,
        _declaring_locator_path: Option<&str>,
        _declaring_qualified_name: &str,
        _target: &str,
    ) -> Option<String> {
        None
    }

    /// Whether each caller site's blob can be compiled in the selected
    /// configuration. Only positive inactivity evidence excludes a site;
    /// languages without placement information keep every site.
    fn caller_sites_compiled(
        &self,
        _workspace: &crate::analyzer::WorkspaceAnalyzer,
        sites: &[crate::analyzer::usages::CallSite],
        _cancellation: &crate::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Vec<bool>> {
        Ok(vec![true; sites.len()])
    }

    /// Resolve only the callee ranges retained by a structural pipeline.
    /// Unsupported stores and languages leave the ordinary serial path in charge.
    fn prefetch_selected_call_targets(
        &self,
        _workspace: &crate::analyzer::WorkspaceAnalyzer,
        _files: &[(crate::analyzer::ProjectFile, Vec<crate::analyzer::Range>)],
        _cancellation: &crate::CancellationToken,
        _semantic_model_input: crate::analyzer::semantic_model::SemanticModelInput,
    ) -> Option<
        brokk_bifrost_store_api::error::Result<
            Vec<(
                crate::analyzer::ProjectFile,
                crate::analyzer::usages::call_relations::PrefetchedCallTargets,
            )>,
        >,
    > {
        None
    }

    /// Speculatively answer this language's own retained reverse call sites
    /// before the demanding walk asks for them. `sites` can hold several
    /// languages' sites, so an implementation answers only the ones its own
    /// language owns. `None` leaves the framework's ordinary demand path in
    /// charge, which is the only path a language without a selected native
    /// reverse operation has.
    fn prefetch_reverse_call_targets(
        &self,
        _workspace: &crate::analyzer::WorkspaceAnalyzer,
        _sites: &[crate::analyzer::usages::CallSite],
        _cancellation: &crate::CancellationToken,
        _semantic_model_input: crate::analyzer::semantic_model::SemanticModelInput,
    ) -> Option<
        brokk_bifrost_store_api::error::Result<
            crate::hash::HashMap<
                crate::analyzer::ProjectFile,
                crate::analyzer::usages::call_relations::PrefetchedCallFile,
            >,
        >,
    > {
        None
    }

    /// Demand an exact selected-artifact callable factory through the language
    /// adapter. Absence keeps ordinary external dispatch and its open boundary.
    fn materialize_callable_factory(
        &self,
        _oracle: &crate::analyzer::semantic::WorkspaceSemanticOracle<'_>,
        _call: &crate::analyzer::semantic::CallSiteHandle,
        _proof: &ExactExternalCallProof,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        Option<
            crate::analyzer::semantic::SemanticOutcome<crate::analyzer::semantic::DispatchResult>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        Ok(None)
    }

    /// The syntax roles procedure-local source proofs need for this language.
    /// `None` means the language's lowering does not author statement entries.
    fn procedure_syntax_roles(&self) -> Option<ProcedureSyntaxRoles> {
        None
    }

    /// The AST-level helper for extracting one pattern node's binding identifier.
    /// Shared analysis uses this for pattern bindings the generic lexical environment
    /// does not model.
    fn pattern_binding_name_provider(&self) -> Option<PatternBindingNameProvider> {
        None
    }

    /// Opt into pattern binding lookup, including expression-only scopes.
    fn lexical_pattern_bindings(&self) -> Option<LexicalPatternBindings> {
        None
    }

    /// The name universe this language's declarations belong to.
    ///
    /// The single owner of ecosystem knowledge: [`UsageEcosystem::of`] delegates here,
    /// and the edge-pass collector derives a pass's ecosystem from the supports that
    /// own it rather than asking the pass. A pass shared by several languages (JS/TS)
    /// requires those languages to agree here, which [`edge_passes`] asserts.
    fn ecosystem(&self) -> UsageEcosystem;

    /// Dependency pack discovery for the ecosystem's primary language.
    fn dependency_pack_resolver(
        &self,
    ) -> Option<&'static dyn crate::analyzer::semantic_model::DependencyResolver> {
        None
    }

    /// Reader-side input classification for immutable dependency images.
    fn is_file_dependency_input(&self, path: &std::path::Path) -> bool {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        self.dependency_pack_resolver()
            .is_some_and(|resolver| resolver.dependency_inputs().contains(&name))
    }

    /// Apply project-owned dependency toolchain selection before construction.
    fn configure_dependency_workspace(
        &self,
        _config: &mut crate::analyzer::AnalyzerConfig,
        _project: &dyn crate::analyzer::Project,
    ) -> Result<(), brokk_bifrost_store_api::error::StoreError> {
        Ok(())
    }

    /// Reconcile source-owned build membership after construction or a revision change.
    fn reconcile_workspace_build_context(
        &self,
        _workspace: &crate::analyzer::WorkspaceAnalyzer,
        _changed: Option<&std::collections::BTreeSet<crate::analyzer::ProjectFile>>,
    ) -> Result<
        crate::analyzer::read_verification::UpdateEffects,
        brokk_bifrost_store_api::error::StoreError,
    > {
        Ok(crate::analyzer::read_verification::UpdateEffects::Paths(
            Default::default(),
        ))
    }

    /// Republish tool-derived context after a live workspace snapshot update.
    /// Languages without external-tool context need no additional update step.
    fn refresh_updated_workspace_context(
        &self,
        _workspace: &crate::analyzer::WorkspaceAnalyzer,
        _changed_files: &std::collections::BTreeSet<crate::analyzer::ProjectFile>,
        _config: &crate::analyzer::AnalyzerConfig,
        _limits: &crate::analyzer::semantic_model::DependencyPackLimits,
        _cancellation: &crate::CancellationToken,
    ) -> Result<(), brokk_bifrost_store_api::error::StoreError> {
        Ok(())
    }

    /// Discover dependencies using the selected workspace snapshot when required.
    fn resolve_workspace_dependencies(
        &self,
        workspace: &crate::analyzer::WorkspaceAnalyzer,
        config: &crate::analyzer::AnalyzerConfig,
        limits: &crate::analyzer::semantic_model::DependencyPackLimits,
        cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::semantic_model::DependencyDiscoveryOutcome {
        // A workspace assembled without a build context has no store and no
        // retention budget; a zero-budget cache retains nothing, so every
        // digest is computed and nothing outlives this call.
        let digests = workspace.store().map_or_else(
            || {
                brokk_bifrost_core::content_digest::ContentDigestCache::new(
                    &brokk_bifrost_core::retention_budget::RetentionBudget::new(0),
                )
            },
            |store| store.content_digests(),
        );
        let project = match workspace.dependency_discovery_project() {
            Ok(project) => project,
            Err(_) => return crate::analyzer::semantic_model::DependencyDiscoveryOutcome::generation_listing_unavailable(cancellation),
        };
        let verifications = workspace.store().map_or_else(
            || std::sync::Arc::new(brokk_bifrost_core::analyzer::external_selection::ToolchainVerifications::default()),
            |store| store.toolchain_verifications(),
        );
        self.dependency_pack_resolver()
            .expect("dependency ecosystem resolver")
            .resolve(
                config,
                project.as_ref(),
                &digests,
                &verifications,
                limits,
                Some(cancellation),
            )
    }

    /// Whether `file` is the vendored copy of the dependency module that
    /// `evidence` activated a semantic model for: the same module at the same
    /// selected version (#11322). A qualified call locator then treats the
    /// file's declaration and the model's record for it as one callable.
    /// Code the workspace owns is never such a copy, even when a model names
    /// a declaration with the same qualified name.
    fn is_vendored_copy_of(
        &self,
        _project: &dyn crate::analyzer::Project,
        _file: &ProjectFile,
        _evidence: &crate::analyzer::semantic_model::SemanticModelMatchedEvidence,
        _record: &mut dyn FnMut(&brokk_bifrost_core::analyzer::project::IdentityWalkInput),
    ) -> bool {
        false
    }

    /// Bind prepared dependency artifacts to configured source toolchains.
    /// `host_root` is `Some(root)` for live-disk projects and hosted trees, or
    /// `None` for hostless tree projects (where relative `jdk_home` paths cannot
    /// resolve against disk).
    fn dependency_source_artifacts(
        &self,
        _config: &crate::analyzer::AnalyzerConfig,
        _host_root: Option<&std::path::Path>,
        _outcomes: &[crate::analyzer::workspace::DependencyPackEcosystemOutcome],
    ) -> Option<
        crate::hash::HashMap<
            std::path::PathBuf,
            crate::analyzer::semantic_model::SemanticModelActivationEvidence,
        >,
    > {
        None
    }

    /// Verify runtime dependency providers before their activation commits.
    fn prepare_dependency_runtime<'a>(
        &self,
        _workspace: &'a crate::analyzer::WorkspaceAnalyzer,
        _config: &crate::analyzer::AnalyzerConfig,
        _activation: &mut crate::analyzer::semantic_model::SemanticModelActivationRequest,
        _context: &crate::analyzer::workspace::DependencyPackWorkspaceContext<'_>,
    ) -> Result<
        Option<crate::analyzer::workspace::PreparedDependencyRuntime<'a>>,
        brokk_bifrost_store_api::error::StoreError,
    > {
        Ok(None)
    }

    /// Repair this language's persisted usage facts before queries need them.
    fn warm_usage_facts(&self, _analyzer: &dyn IAnalyzer) {}

    /// Whether usage queries can proceed without waiting for fact catch-up.
    fn usage_facts_ready(&self, _analyzer: &dyn IAnalyzer) -> bool {
        true
    }

    /// Whether usage fact catch-up has completed for the selected generation.
    fn usage_facts_warm(&self, _analyzer: &dyn IAnalyzer) -> bool {
        true
    }

    /// Return this language's own answer to "which files can hold a reference
    /// to `target`", seeded from `seed_files`. `None` leaves the framework's
    /// generic importer walk in charge; `Some` is complete for this language
    /// and replaces that walk.
    ///
    /// A language may narrow its reverse-import closure by any admission test
    /// it can prove from structure -- a file the closure reaches but whose
    /// syntax cannot spell `target` holds no reference to it, proven or
    /// unproven -- so the answer stays complete while the framework's file
    /// budget sees a set it can admit whole.
    fn referencing_candidate_files(
        &self,
        _analyzer: &dyn IAnalyzer,
        _target: &CodeUnit,
        _seed_files: &BTreeSet<ProjectFile>,
        _cancellation: Option<&CancellationToken>,
    ) -> Option<HashSet<ProjectFile>> {
        None
    }

    /// The one reference-analysis plugin serving both target-directed and
    /// whole-workspace workloads for this language.
    fn reference_usage_strategy(&self) -> &'static dyn GraphUsageAnalyzer;

    fn reference_graph_backend(&self) -> LanguageGraphBackend;

    #[allow(clippy::too_many_arguments)]
    fn definition_allocation_selector_method(
        &self,
        _analyzer: &dyn IAnalyzer,
        _token: QueryToken<'_>,
        _file: &ProjectFile,
        _source: &str,
        _root: tree_sitter::Node<'_>,
        _allocation: tree_sitter::Node<'_>,
        _member: &str,
        _byte: usize,
        budget: crate::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
        cancellation: Option<&CancellationToken>,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> crate::analyzer::usages::get_definition::BoundedResolution<Option<CodeUnit>> {
        crate::analyzer::usages::get_definition::ResolutionSession::bounded(budget, cancellation)
            .finish(None)
    }

    fn definition_declared_import_route(
        &self,
        _analyzer: &dyn crate::analyzer::IAnalyzer,
        _token: crate::analyzer::QueryToken<'_>,
        _file: &crate::analyzer::ProjectFile,
        _leading: &str,
        _evidence: &crate::analyzer::semantic_model::DependencyBoundaryEvidence,
    ) -> bool {
        false
    }

    #[cfg(any(test, feature = "test-support"))]
    fn trial_definition(
        &self,
        _query: BoundedReceiverQuery<'_>,
    ) -> Option<crate::analyzer::usages::get_definition::DefinitionResolution> {
        None
    }

    #[cfg(any(test, feature = "test-support"))]
    fn native_point_batch(
        &self,
        _analyzer: &dyn crate::analyzer::IAnalyzer,
        _file: crate::analyzer::ProjectFile,
        _source: std::sync::Arc<str>,
        _cancellation: Option<&CancellationToken>,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Option<crate::analyzer::native_points::NativePointBatch> {
        None
    }

    #[cfg(any(test, feature = "test-support"))]
    fn trial_definition_in_batch(
        &self,
        query: BoundedReceiverQuery<'_>,
        _batch: Option<&crate::analyzer::native_points::NativePointBatch>,
    ) -> Option<crate::analyzer::usages::get_definition::DefinitionResolution> {
        self.trial_definition(query)
    }

    #[allow(clippy::too_many_arguments)]
    fn definition_lexical_site<'a>(
        &self,
        _analyzer: &'a dyn crate::analyzer::IAnalyzer,
        _context: &mut crate::analyzer::usages::get_definition::DefinitionBatchContext<'a, '_>,
        _request: &crate::analyzer::usages::get_definition::DefinitionLookupRequest,
        _source: &str,
        _tree: Option<&tree_sitter::Tree>,
        site: crate::analyzer::usages::get_definition::ResolvedReferenceSite,
    ) -> std::ops::ControlFlow<
        crate::analyzer::usages::get_definition::DefinitionResolution,
        crate::analyzer::usages::get_definition::ResolvedReferenceSite,
    > {
        std::ops::ControlFlow::Continue(site)
    }

    #[allow(clippy::too_many_arguments)]
    fn definition_lexical_fallback(
        &self,
        _analyzer: &dyn crate::analyzer::IAnalyzer,
        _token: crate::analyzer::QueryToken<'_>,
        _file: &crate::analyzer::ProjectFile,
        _source: &str,
        _tree: &tree_sitter::Tree,
        _site: &crate::analyzer::usages::get_definition::ResolvedReferenceSite,
        _identifier: &str,
    ) -> Option<crate::analyzer::lexical_definitions::LexicalBindingResolution> {
        None
    }

    /// Optional split-receipt route; specialized navigation batches may refuse.
    fn resolve_call_targets_with_receipts(
        &self,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        token: crate::analyzer::QueryToken<'_>,
        requests: Vec<crate::analyzer::usages::get_definition::DefinitionLookupRequest>,
        file: crate::analyzer::ProjectFile,
        source: std::sync::Arc<str>,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<crate::analyzer::usages::get_definition::SplitCallTargetBatch> {
        crate::analyzer::usages::get_definition::resolve_generic_call_targets_with_receipts(
            analyzer,
            token,
            requests,
            file,
            source,
            cancellation,
        )
    }

    /// [`Self::resolve_definition_call_target_batch`] seeded with definition
    /// state carried from earlier lookups of one prepared dispatch session,
    /// returning the state to carry on. Only the generic driver can use a
    /// carry, so a language that overrides the batch above must override this
    /// too and hand the carry back untouched.
    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_call_target_batch_with_carry(
        &self,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        token: crate::analyzer::QueryToken<'_>,
        requests: Vec<crate::analyzer::usages::get_definition::DefinitionLookupRequest>,
        file: crate::analyzer::ProjectFile,
        source: std::sync::Arc<str>,
        primary_tree: Option<tree_sitter::Tree>,
        cancellation: Option<&crate::cancellation::CancellationToken>,
        carry: crate::analyzer::usages::get_definition::DefinitionLanguageCarry,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> (
        Vec<crate::analyzer::usages::get_definition::CallTargetLookupOutcome>,
        crate::analyzer::usages::get_definition::DefinitionLanguageCarry,
    ) {
        crate::analyzer::usages::get_definition::resolve_generic_call_target_batch_with_carry(
            analyzer,
            token,
            requests,
            file,
            source,
            primary_tree,
            cancellation,
            carry,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_call_target_batch(
        &self,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        token: crate::analyzer::QueryToken<'_>,
        requests: Vec<crate::analyzer::usages::get_definition::DefinitionLookupRequest>,
        file: crate::analyzer::ProjectFile,
        source: std::sync::Arc<str>,
        primary_tree: Option<tree_sitter::Tree>,
        preparation: Option<&crate::analyzer::usages::get_definition::PreparedDefinitionSource>,
        cancellation: Option<&crate::cancellation::CancellationToken>,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Vec<crate::analyzer::usages::get_definition::CallTargetLookupOutcome> {
        crate::analyzer::usages::get_definition::resolve_generic_call_target_batch(
            analyzer,
            token,
            requests,
            file,
            source,
            primary_tree,
            preparation,
            cancellation,
        )
    }

    fn definition_site_for_focus(
        &self,
        site: crate::analyzer::usages::get_definition::ResolvedReferenceSite,
        _tree: &tree_sitter::Tree,
        _source: &str,
        _start: Option<usize>,
        _end: Option<usize>,
    ) -> crate::analyzer::usages::get_definition::ResolvedReferenceSite {
        site
    }

    fn definition_navigation_selection(
        &self,
        _context: &mut crate::analyzer::usages::get_definition::DefinitionBatchContext<'_, '_>,
        _token: crate::analyzer::QueryToken<'_>,
        _file: &crate::analyzer::ProjectFile,
        _definitions: &[crate::analyzer::CodeUnit],
        _operation: crate::navigation::NavigationOperation,
    ) -> Option<crate::analyzer::usages::get_definition::DefinitionNavigationSelection> {
        None
    }

    fn definition_declaration_site_targets(
        &self,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        token: crate::analyzer::QueryToken<'_>,
        candidate: crate::analyzer::CodeUnit,
        operation: crate::navigation::NavigationOperation,
    ) -> Result<
        crate::analyzer::usages::get_definition::AssociatedNavigationTargets,
        brokk_bifrost_core::analyzer::capabilities::Cancelled,
    > {
        self.definition_associated_navigation_targets(analyzer, token, candidate, operation)
    }

    fn definition_associated_navigation_targets(
        &self,
        _analyzer: &dyn crate::analyzer::IAnalyzer,
        _token: crate::analyzer::QueryToken<'_>,
        candidate: crate::analyzer::CodeUnit,
        _operation: crate::navigation::NavigationOperation,
    ) -> Result<
        crate::analyzer::usages::get_definition::AssociatedNavigationTargets,
        brokk_bifrost_core::analyzer::capabilities::Cancelled,
    > {
        Ok(
            crate::analyzer::usages::get_definition::AssociatedNavigationTargets {
                targets: vec![crate::analyzer::usages::get_definition::NavigationTarget {
                    code_unit: candidate,
                    declaration_range: None,
                }],
                incomplete_reason: None,
                truncated: false,
                structure_unavailable: false,
                unproven_link_unit: false,
            },
        )
    }

    fn definition_value_identity(
        &self,
        _analyzer: &dyn crate::analyzer::IAnalyzer,
        _request: &crate::analyzer::usages::get_definition::DefinitionLookupRequest,
        _file: &crate::analyzer::ProjectFile,
        _source: &str,
        _cancellation: Option<&crate::cancellation::CancellationToken>,
    ) -> Result<
        Option<crate::analyzer::usages::get_definition::ResolvedValueIdentity>,
        crate::analyzer::read_ledger::DerivationExecutionCause,
    > {
        Ok(None)
    }

    /// Lookup only. Opt in when resident syntax is interchangeable with the
    /// ordinary definition parser and borrowing it records no additional reads.
    fn resident_prepared_definition_syntax(
        &self,
        _analyzer: &dyn crate::analyzer::IAnalyzer,
        _file: &crate::analyzer::ProjectFile,
        _language: crate::analyzer::Language,
        _source: &str,
    ) -> Option<Arc<crate::analyzer::tree_sitter_analyzer::PreparedSyntaxTree>> {
        None
    }

    /// A supplied `primary_tree` was parsed for this exact source using
    /// the ordinary file parser. Overrides that transform source must select
    /// their own tree rather than accepting it as their definition tree.
    #[allow(clippy::too_many_arguments)]
    fn definition_tree(
        &self,
        _analyzer: &dyn crate::analyzer::IAnalyzer,
        _token: crate::analyzer::QueryToken<'_>,
        file: &crate::analyzer::ProjectFile,
        language: crate::analyzer::Language,
        source: &str,
        primary_tree: Option<&tree_sitter::Tree>,
    ) -> Option<tree_sitter::Tree> {
        primary_tree.cloned().or_else(|| {
            crate::analyzer::usages::get_definition::parse_tree_for_language(file, language, source)
        })
    }

    fn definition_batch_resolver<'a>(
        &self,
        _analyzer: &'a dyn crate::analyzer::IAnalyzer,
        _cancellation: Option<&crate::cancellation::CancellationToken>,
    ) -> Option<Box<dyn crate::analyzer::usages::get_definition::DefinitionBatchResolver<'a> + 'a>>
    {
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_dispatch<'a>(
        &self,
        _analyzer: &'a dyn crate::analyzer::IAnalyzer,
        _token: crate::analyzer::QueryToken<'_>,
        _context: &mut crate::analyzer::usages::get_definition::DefinitionBatchContext<'a, '_>,
        _request: &crate::analyzer::usages::get_definition::DefinitionLookupRequest,
        _source: &std::sync::Arc<str>,
        _tree: &Option<tree_sitter::Tree>,
        _site: &crate::analyzer::usages::get_definition::ResolvedReferenceSite,
        _operation: Option<crate::navigation::NavigationOperation>,
        _cancellation: Option<&crate::cancellation::CancellationToken>,
        _go_session: Option<&crate::analyzer::usages::get_definition::ResolutionSession>,
    ) -> std::ops::ControlFlow<
        crate::analyzer::usages::get_definition::DefinitionResolution,
        crate::analyzer::usages::get_definition::DefinitionResolution,
    > {
        unreachable!("unsupported language handled before definition dispatch")
    }

    /// Whether this language's receiver typer honors a receiver hypothesis
    /// (`workspace_oracle::receiver_hypothesis`) and implements
    /// [`Self::receiver_class_of_expression`], so effect derivation can
    /// discharge a parameter-receiver call with the class a caller passes
    /// (#12968). Other languages skip those questions entirely.
    fn honors_receiver_hypotheses(&self) -> bool {
        false
    }

    /// Whether the argument spanning `span`, the unchanged value of one of
    /// the caller's own parameters, may carry on the receiver class the
    /// caller's context proves for that parameter: nothing between the
    /// caller's entry and this call can have changed what the class claims
    /// (#12968). `false` forwards nothing.
    fn argument_forwards_receiver_class(
        &self,
        _source: &str,
        _tree: &tree_sitter::Tree,
        _span: std::ops::Range<usize>,
    ) -> bool {
        false
    }

    /// The class the expression spanning `span` in `file` is proven to be an
    /// instance of, named in this language's own class vocabulary: the name a
    /// receiver hypothesis carries back to the same language's receiver
    /// typer (see `WorkspaceSemanticOracle::argument_classes`). A typer that
    /// honors a hypothesis consults
    /// `workspace_oracle::receiver_hypothesis` before typing a call's
    /// receiver. `None` proves nothing.
    fn receiver_class_of_expression(
        &self,
        _analyzer: &dyn crate::analyzer::IAnalyzer,
        _file: &ProjectFile,
        _source: &str,
        _tree: &tree_sitter::Tree,
        _span: std::ops::Range<usize>,
        _cancellation: Option<&crate::cancellation::CancellationToken>,
    ) -> Option<Box<str>> {
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn analyze_receiver_query(
        &self,
        _service: &crate::analyzer::usages::receiver_query::ReceiverQueryService<'_>,
        _operation: crate::analyzer::usages::receiver_query::ReceiverQueryOperation,
        _file: &ProjectFile,
        _range: crate::analyzer::Range,
        _input: crate::analyzer::usages::receiver_query::ReceiverQueryInput,
        _ledger: &mut crate::analyzer::usages::receiver_query::ReceiverWorkLedger,
        _cancellation: Option<&crate::CancellationToken>,
        _indexed_source: Option<String>,
    ) -> Option<
        Result<
            crate::analyzer::usages::receiver_query::ReceiverQueryReport,
            crate::analyzer::usages::receiver_query::ReceiverQueryError,
        >,
    > {
        None
    }

    fn call_reference_candidate_override(&self, _node: tree_sitter::Node<'_>) -> Option<bool> {
        None
    }

    fn definition_call_reference_candidate(&self, _node: tree_sitter::Node<'_>) -> bool {
        false
    }

    fn definition_call_callee<'tree>(
        &self,
        _node: tree_sitter::Node<'tree>,
    ) -> Option<tree_sitter::Node<'tree>> {
        None
    }

    fn definition_call_signature_context(
        &self,
        _node: tree_sitter::Node<'_>,
        _byte_offset: usize,
    ) -> Option<crate::analyzer::usages::get_definition::call_sites::CallSignatureContext> {
        None
    }

    fn definition_nested_callable(&self, _node: tree_sitter::Node<'_>) -> bool {
        false
    }

    fn definition_boundary_evidence(
        &self,
        _analyzer: &dyn crate::analyzer::IAnalyzer,
        _token: crate::analyzer::QueryToken<'_>,
        _file: &crate::analyzer::ProjectFile,
        _name: &str,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Option<(
        crate::analyzer::structural::resolution::BoundaryStatus,
        Option<String>,
    )> {
        None
    }

    /// Boundary evidence for the canonical name of a callee that a resolver
    /// already resolved, as opposed to a spelling written in `file`.
    ///
    /// The two differ in what may shadow them: a spelling is read through the
    /// file's own scope, so a type named like its first segment obscures it,
    /// while a canonical name is absolute. A language whose ladder reads
    /// canonical names differently overrides this; the default reads the name
    /// as a spelling.
    fn definition_boundary_evidence_for_resolved_callee(
        &self,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        token: crate::analyzer::QueryToken<'_>,
        file: &crate::analyzer::ProjectFile,
        canonical_callee: &str,
        reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Option<(
        crate::analyzer::structural::resolution::BoundaryStatus,
        Option<String>,
    )> {
        self.definition_boundary_evidence(analyzer, token, file, canonical_callee, reuse)
    }

    fn allocation_binds_by_reference_at_offset(
        &self,
        _file: &ProjectFile,
        _source: &str,
        _offset: usize,
    ) -> Option<bool> {
        None
    }

    fn allocation_boxes_reference_payload_at_offset(
        &self,
        _file: &ProjectFile,
        _source: &str,
        _offset: usize,
    ) -> Option<bool> {
        None
    }

    fn result_binds_by_reference_at_ordinal(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _source: &str,
        _declaration: &CodeUnit,
        _ordinal: usize,
    ) -> Option<bool> {
        None
    }

    fn parameter_binds_by_reference_at_span(
        &self,
        _file: &ProjectFile,
        _source: &str,
        _start: usize,
        _end: usize,
        _ordinal: usize,
    ) -> Option<bool> {
        None
    }

    fn parameter_preserves_backing_at_span(
        &self,
        _file: &ProjectFile,
        _source: &str,
        _start: usize,
        _end: usize,
        _ordinal: usize,
    ) -> Option<bool> {
        None
    }

    fn parameter_boxes_reference_payload_at_span(
        &self,
        _file: &ProjectFile,
        _source: &str,
        _start: usize,
        _end: usize,
        _ordinal: usize,
    ) -> Option<bool> {
        None
    }

    fn parameter_is_reference_free_at_ordinal(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _source: &str,
        _declaration: &CodeUnit,
        _ordinal: usize,
    ) -> Option<bool> {
        None
    }

    fn modeled_method_selection_at_offset(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _source: &str,
        _offset: usize,
    ) -> Option<String> {
        None
    }

    fn lexical_binding_repeats_at_offset(
        &self,
        _file: &ProjectFile,
        _source: &str,
        _offset: usize,
    ) -> Option<bool> {
        None
    }

    fn declaration_site_at_offset(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _source: &str,
        _offset: usize,
    ) -> Option<CodeUnit> {
        None
    }

    fn navigation_declaration_site_at_offset(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _source: &str,
        _offset: usize,
    ) -> Option<CodeUnit> {
        None
    }

    fn reference_plugin(&self) -> ReferenceLanguagePlugin {
        ReferenceLanguagePlugin {
            strategy: self.reference_usage_strategy(),
            graph: self.reference_graph_backend(),
        }
    }

    fn dispatch_special_call_site(
        &self,
        request: crate::analyzer::usages::call_relations::CallDispatchLanguageRequest<'_>,
    ) -> Option<crate::analyzer::usages::call_relations::CallDispatchLookup> {
        self.call_relation_provider()?
            .dispatch_special_call_site(request)
    }

    fn call_relation_provider(
        &self,
    ) -> Option<&'static dyn crate::analyzer::usages::call_relations::CallRelationProvider> {
        None
    }

    /// Refine legacy incoming hits whose graph does placement by owner, name
    /// and call shape without argument types, so a hit can sit under the
    /// wrong overload. C# matches
    /// ordinary/generic arity before bucketing hits under the requested target.
    /// Java's legacy graph also matches owner and arity; Kotlin uses FQN and
    /// accepted arities; Scala adds call-list, named-argument and literal checks
    /// but does not fully type non-literal arguments. Their opt-ins remain
    /// separate changes requiring language-specific proof, cache and CPU checks.
    /// A false default preserves existing authority, not a claim of exactness.
    /// External static-owner normalization (`csharp_normalized_static_owner`)
    /// is separate from source overload selection. Native call-relation
    /// providers bypass this legacy projection.
    fn refine_legacy_incoming_overload_families(&self) -> bool {
        false
    }

    /// Prove whether this receiver type depends on an enclosing type parameter.
    /// Missing type evidence remains unknown.
    fn receiver_type_parameter_dependency(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _receiver: Range,
    ) -> ReceiverTypeParameterDependency {
        ReceiverTypeParameterDependency::Unknown
    }

    fn rename_provider(&self) -> Option<&'static dyn crate::analyzer::rename::RenameProvider> {
        None
    }

    /// The builder of this language's whole-workspace selected inverse
    /// reference index, or `None` when the language has no selected resolution
    /// engine and its inverse edges are derived one declaration at a time.
    ///
    /// Registering a provider makes the selected index this language's only
    /// inverse-edge authority for RQL `edges_of` and the policy edge asserts,
    /// so those consumers report a build refusal as an incomplete inverse
    /// axis rather than deriving the same question by the other route.
    fn selected_inverse_reference_provider(
        &self,
    ) -> Option<
        &'static dyn crate::analyzer::structural::reference_edges::SelectedInverseReferenceProvider,
    > {
        None
    }

    /// This language's analyzer inside `analyzer`, viewed as a forward-query provider.
    /// Each support owns the downcast to its own concrete analyzer; `None` means the
    /// workspace does not analyze this language, which callers treat as an empty result
    /// rather than a failure.
    fn forward_query_provider<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
    ) -> Option<&'a dyn ForwardQueryProvider>;

    /// Whether written call arguments enumerate the values that will bind.
    /// Languages with implicit argument expansion withhold completeness until
    /// the query has proved that no unrepresented values are being passed.
    fn call_argument_partition_is_complete(
        &self,
        _analyzer: &dyn IAnalyzer,
        _shape: &crate::analyzer::usages::call_shape::CallShapeReport,
        _cancellation: Option<&crate::analyzer::semantic::CancellationToken>,
    ) -> bool {
        true
    }

    /// Language-owned producer for resolver-proven actual-to-formal call
    /// conversion facts. The shared call-conversion relation supplies the
    /// exact call/signature/actual/formal join and invokes this capability for
    /// owner applicability and AST-backed type proof.
    /// Project a proved static call qualifier. Unsupported receiver forms
    /// remain unknown when a query explicitly requests this capability.
    fn call_qualifying_type(
        &self,
        _analyzer: &dyn IAnalyzer,
        _sources: &crate::analyzer::usages::call_conversion::CallConversionCache,
        _file: &ProjectFile,
        _source: &str,
        _call: tree_sitter::Node<'_>,
    ) -> Result<
        Option<crate::analyzer::usages::call_conversion::RustQualifyingTypeProof>,
        crate::analyzer::usages::call_conversion::ConversionUnknown,
    > {
        Err(crate::analyzer::usages::call_conversion::ConversionUnknown::UnsupportedConversion)
    }

    fn call_argument_conversion_prover(
        &self,
    ) -> Option<&'static dyn crate::analyzer::usages::call_conversion::CallArgumentConversionProver>
    {
        None
    }

    /// Whether `static_class_argument_conversion` for this formal class can
    /// depend on the actual's class. When false, the binding assembly does
    /// not resolve the actual's call-result origin, which costs a dispatch,
    /// so the conversion for such a formal must not distinguish actuals.
    fn static_class_conversion_needs_actual(
        &self,
        _formal: crate::analyzer::semantic::StaticTypeClass,
    ) -> bool {
        false
    }

    /// Query-time conversion proof from retained static IR classes. The
    /// structured value kind distinguishes untyped null from an unresolved
    /// source type without parsing source syntax at the binding boundary.
    fn static_class_argument_conversion(
        &self,
        _formal: crate::analyzer::semantic::StaticTypeClass,
        _actual: crate::analyzer::semantic::StaticTypeClass,
        _actual_kind: &crate::analyzer::semantic::SemanticValueKind,
    ) -> Option<
        Result<
            Option<crate::analyzer::semantic::ValueTransfer>,
            crate::analyzer::usages::call_conversion::ConversionUnknown,
        >,
    > {
        None
    }

    /// Bounded evidence about saved callable defaults. `None`
    /// leaves default-argument binding unproven because the language has no
    /// such capability or the analyzer is absent. Incomplete scans leave all
    /// defaults open.
    fn saved_default_argument_safety(
        &self,
        _analyzer: &dyn IAnalyzer,
    ) -> Option<Arc<SavedDefaultArgumentSafety>> {
        None
    }

    /// Record the owning language's selected build authority on this consumer.
    /// Recording may cover a superset of the question, never a subset. A hook
    /// requiring narrower recording must receive the question explicitly.
    fn record_selected_build_dependency(
        &self,
        _analyzer: &dyn IAnalyzer,
        _family: crate::analyzer::semantic::read_ledger::WorkspaceFactFamily,
        _snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        _base_profile: [u8; 32],
    ) -> brokk_bifrost_store_api::error::Result<()> {
        Err(brokk_bifrost_store_api::error::StoreError::new(
            "language has no selected build recorder",
        ))
    }

    /// Returning this capability admits both recording and quiet replay of
    /// selected-source membership. Unsupported languages retain raw path reads.
    fn selected_source_membership_support(&self) -> Option<&dyn SelectedSourceMembershipSupport> {
        None
    }

    /// The head's answer to one `WorkspaceFact` question about a workspace
    /// authority this language owns, as the digest the capture recorded.
    ///
    /// Read-set verification asks it again on the head and compares digests,
    /// so the answer must be computed the same way the recording site computed
    /// it. `None` means this language cannot answer the question, which
    /// invalidates the recorded key; that is the default for every family.
    fn workspace_fact_answer(
        &self,
        _analyzer: &dyn IAnalyzer,
        _family: crate::analyzer::semantic::read_ledger::WorkspaceFactFamily,
        _language: Language,
        _subject: &crate::analyzer::semantic::read_ledger::FactSubject,
    ) -> Option<crate::analyzer::semantic::ids::StableDigest> {
        None
    }

    /// The tree part of a `Split` workspace fact: what the analyzer's manifests
    /// declare, recorded beside an aggregate evaluation's read (#11607). Returned
    /// only when resolving it again reproduces `answer`.
    fn workspace_fact_basis(
        &self,
        _analyzer: &dyn IAnalyzer,
        _family: crate::analyzer::semantic::read_ledger::WorkspaceFactFamily,
        _language: Language,
        _subject: &crate::analyzer::semantic::read_ledger::FactSubject,
        _answer: crate::analyzer::semantic::ids::StableDigest,
    ) -> Option<brokk_bifrost_core::analyzer::external_selection::JvmDependencyBasis> {
        None
    }

    /// The answer of a `Split` workspace fact when its tree part is `basis` and
    /// the environment is the analyzer's, read from no manifest (#11607).
    fn workspace_fact_answer_under_basis(
        &self,
        _analyzer: &dyn IAnalyzer,
        _family: crate::analyzer::semantic::read_ledger::WorkspaceFactFamily,
        _language: Language,
        _subject: &crate::analyzer::semantic::read_ledger::FactSubject,
        _basis: &brokk_bifrost_core::analyzer::external_selection::JvmDependencyBasis,
    ) -> Option<crate::analyzer::semantic::ids::StableDigest> {
        None
    }

    /// Replay a language-owned lookup through the same reader that recorded it.
    /// None refuses reuse when the selected answer is unavailable or incomplete.
    fn replay_owned_lookup(
        &self,
        _head: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _kind: crate::analyzer::semantic::read_ledger::LookupKind,
        _question: &crate::analyzer::semantic::read_ledger::LookupQuestion,
        _row_budget: usize,
        _memo: &crate::analyzer::read_verification::OwnedLookupMemo,
    ) -> Option<StableDigest> {
        None
    }

    /// Prove the initializer and reference census for a package-scope
    /// callable value. `None` means the rule does not apply or its language
    /// analyzer is unavailable; `Some(Err(_))` preserves a structured reason
    /// why the proof could not be completed.
    fn stable_package_function_value_proof(
        &self,
        _analyzer: &dyn IAnalyzer,
        _variable: &CodeUnit,
        _declaring_source: &str,
    ) -> Option<Result<StablePackageFunctionValueProof, String>> {
        None
    }

    /// Whether a member-family edge can be a virtual-dispatch target for this
    /// language. The default keeps every proven edge; languages with narrower
    /// dispatch domains may reject it using their analyzer's structured facts.
    fn virtual_dispatch_target_is_applicable(
        &self,
        _analyzer: &dyn IAnalyzer,
        _declaration: &CodeUnit,
        _target_file: &ProjectFile,
    ) -> bool {
        true
    }

    /// Whether the bounded package declaration lookup proves that a
    /// predeclared builtin is or is not shadowed. `BeginLookup` is called only
    /// after the language analyzer is available; each candidate visit is
    /// separately budgeted and may be cancelled by the caller.
    fn predeclared_builtin_shadow_status_limited(
        &self,
        _analyzer: &dyn IAnalyzer,
        _relative_path: &str,
        _name: &str,
        _limit: usize,
        _query_step: &mut dyn FnMut(PredeclaredBuiltinQueryStep) -> bool,
    ) -> Option<bool> {
        None
    }

    /// Signature metadata this language's analyzer holds for `unit`, visiting at most
    /// `limit` rows. `None` means the workspace does not analyze this language, or the
    /// language keeps no signature metadata at all: Java, JavaScript and TypeScript
    /// answer `None` because their analyzers expose no such projection, and the receiver
    /// query charges both cases to the same budget limit.
    fn signature_metadata_limited(
        &self,
        _analyzer: &dyn IAnalyzer,
        _unit: &CodeUnit,
        _limit: usize,
    ) -> Option<LimitedQueryRows<SignatureMetadata>> {
        None
    }

    /// Whether `spelling`, read in `file`, resolves through this language's
    /// external declaration surface to a member proven both static and a
    /// compile-time constant (#2538).
    ///
    /// The workspace oracle uses this to discharge a `FieldMemory` gap for a
    /// read of an external constant: such a read cannot observe or produce a
    /// heap effect the gap would otherwise have to keep open. The default is
    /// `false` -- a language without a modeled external declaration surface,
    /// or whose analyzer is absent from this workspace, leaves the gap
    /// standing. An implementation must answer `true` only from proven
    /// declaration evidence, never from the spelling's shape.
    fn external_compile_time_constant_member(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _spelling: &str,
    ) -> bool {
        false
    }

    /// Whether an exact closed nominal receiver proof and a unique complete
    /// summary can close an external method body. Languages opt in only when
    /// the proven method set cannot acquire overrides.
    fn closed_receiver_summary_closes_external_body(&self) -> bool {
        false
    }

    /// Whether the external declaration surface proves `owner.member` is static.
    /// `None` means this language has no such proof or the analyzer is absent.
    fn external_member_is_static(
        &self,
        _analyzer: &dyn IAnalyzer,
        _packs: Option<Arc<crate::analyzer::semantic_model::SemanticModelOverlay>>,
        _owner: &str,
        _member: &str,
    ) -> Option<bool> {
        None
    }

    /// Whether the external declaration surface proves `owner` is sealed.
    /// `None` means this language has no such proof or the analyzer is absent.
    fn external_type_is_sealed(
        &self,
        _analyzer: &dyn IAnalyzer,
        _packs: Option<Arc<crate::analyzer::semantic_model::SemanticModelOverlay>>,
        _owner: &str,
    ) -> Option<bool> {
        None
    }

    /// Whether the call whose source mapping spans `call` in `source` provably
    /// cannot throw an exception the catch parameter whose name spans
    /// `catch_parameter` catches.
    ///
    /// The workspace oracle uses this to drop a lowered catch binding from
    /// that call's thrown value, so the parameter keeps the origins of the
    /// throws that can reach it. The default is `false`, which keeps every
    /// binding. An implementation must answer `true` only from the language's
    /// own exception typing rules, never from spelling.
    fn call_cannot_reach_catch_parameter(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _source: &Arc<str>,
        _call: std::ops::Range<usize>,
        _catch_parameter: std::ops::Range<usize>,
    ) -> bool {
        false
    }

    /// Whether [`Self::infeasible_control_edges`] can name an edge of
    /// `semantics`.
    ///
    /// The shared entry opens the procedure's syntax only when this answers
    /// `true`, so a language without a proof, or a procedure without a
    /// candidate edge, costs one scan of the artifact's rows at most. The
    /// answer reads the artifact alone.
    fn has_infeasible_control_edge_candidate(
        &self,
        _semantics: &crate::analyzer::semantic::ProcedureSemantics,
    ) -> bool {
        false
    }

    /// The control edges of `semantics` that no execution takes, in ascending
    /// order.
    ///
    /// `syntax` is the procedure's exact prepared tree in `file`. Lowering
    /// reads one file, so it keeps an edge wherever that file alone cannot
    /// rule it out; this hook names the edges that the language's own rules
    /// rule out once other workspace declarations are read. An implementation
    /// must name an edge only from those rules, never from spelling, and must
    /// leave an edge it cannot decide.
    ///
    /// The answer depends on the workspace, not on the procedure's content
    /// alone. The ICFG provider asks it for a query, which records what the
    /// implementation read; a product keyed by content must not consume it.
    fn infeasible_control_edges(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        _semantics: &crate::analyzer::semantic::ProcedureSemantics,
    ) -> Vec<crate::analyzer::semantic::ControlEdgeId> {
        Vec::new()
    }

    /// Whether every exception the protected region of the handler dispatcher
    /// `dispatcher` can raise enters one of its handlers.
    ///
    /// Lowering gives a `try` with handlers one dispatcher: a switch-case edge
    /// to each handler and one exceptional edge that rethrows out of the
    /// statement. Guarded paths read that exceptional successor as
    /// propagation out of the protected statement, so the hook lets a language
    /// whose clauses cover every exception resume in the handler instead. The
    /// default is `false`: without a proof the exception's continuation stays
    /// open.
    ///
    /// An implementation reads the dispatcher's exact syntax (see
    /// [`crate::analyzer::semantic::exact_dispatcher_node`]) and answers `true`
    /// only from the handler clauses and the language's own exception typing
    /// rules. An unresolved, filtered, or non-exhaustive handler type answers
    /// `false`. The answer may depend on the workspace, so only a caller that
    /// records its reads may consume it.
    fn handler_dispatcher_is_exhaustive(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        _semantics: &crate::analyzer::semantic::ProcedureSemantics,
        _dispatcher: crate::analyzer::semantic::ProgramPointId,
    ) -> bool {
        false
    }

    /// Prove the selected value gaps of one procedure using recorded resolution.
    /// The shared sweep memoizes the result for that procedure. Languages
    /// without a proof keep all Values gaps open by default.
    fn selected_value_gaps(
        &self,
        _workspace: &super::WorkspaceAnalyzer,
        _procedure: &super::semantic::ProcedureHandle,
        _file: &ProjectFile,
        _source: &Arc<str>,
        _request: &mut super::semantic::SemanticRequest<'_>,
    ) -> Result<Vec<super::semantic::SemanticGapId>, super::semantic::SemanticProviderError> {
        Ok(Vec::new())
    }

    /// The field- and index-memory identity gaps of `procedure` that the
    /// workspace resolver retires (#9402).
    ///
    /// Lowering is per file, so a member declared in another file leaves its
    /// location with an `Unknown` identity gap. An implementation retires
    /// such a gap only when every occurrence that shares the location's
    /// member identity resolves to one declaration and no occurrence with a
    /// different identity resolves to it, so a store and a load of the member
    /// in this procedure agree on one location. The default retires nothing.
    fn resolved_member_identity_gaps(
        &self,
        _workspace: &super::WorkspaceAnalyzer,
        _procedure: &super::semantic::ProcedureHandle,
        _file: &ProjectFile,
        _source: &Arc<str>,
    ) -> Vec<super::semantic::SemanticGapId> {
        Vec::new()
    }

    /// The allocation resource-lifetime gaps of `procedure` that the
    /// workspace resolver retires (#11428).
    ///
    /// Lowering is per file, so an allocation of a class declared in another
    /// file keeps an `Unknown` `ResourceManagement` gap at its call: the file
    /// cannot show whether releasing the object runs a destructor. An
    /// implementation retires such a gap only when the allocated class
    /// resolves to exactly one source declaration whose release provably runs
    /// no user code, and it reads every declaration through a funnel that
    /// records the read, so a kept answer misses when one of them changes.
    ///
    /// A retired gap answers its whole question, so the consumers on the
    /// taint path drop it: the value-flow gap sweep, call bindings, the ICFG
    /// exit profile and call transfers, and the taint composition's
    /// invocation inventory. Typestate and flow-state consumers do not ask
    /// yet, so they keep the gap open. The shared caller loads no source for
    /// this question, so the default reads nothing and retires nothing.
    ///
    /// An implementation charges every declaration its proof reads to the
    /// request budget. A refusal keeps the gap and surfaces as a request
    /// stop, so no fill stores the partial answer as a finished one.
    fn resolved_allocation_lifetime_gaps(
        &self,
        _workspace: &super::WorkspaceAnalyzer,
        _procedure: &super::semantic::ProcedureHandle,
        _request: &mut super::semantic::SemanticRequest<'_>,
    ) -> Vec<super::semantic::SemanticGapId> {
        Vec::new()
    }

    /// Whether every drop in the callable provably runs no user code.
    fn procedure_drops_run_no_user_code(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        _file: &ProjectFile,
        _source: &Arc<str>,
        _callable: std::ops::Range<usize>,
        _macro_proofs: Option<
            crate::analyzer::usages::call_conversion::NativeMacroProofSession<'_>,
        >,
    ) -> bool {
        false
    }

    /// Whether dropping the exact value mapped to `callable` in `source`
    /// provably runs no user code. Type nodes denote written formal types;
    /// binding nodes denote their binding type, and expressions their result.
    ///
    /// The workspace oracle uses this to discharge a gap whose declared
    /// obligation is `SemanticGapDischarge::InertDropGlue`. The default is
    /// `false`, which keeps every such gap. An implementation must answer
    /// `true` only from structured type evidence and resolver proof, never
    /// from spelling.
    fn value_drop_runs_no_user_code(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        _file: &ProjectFile,
        _source: &Arc<str>,
        _callable: std::ops::Range<usize>,
        _macro_proofs: Option<
            crate::analyzer::usages::call_conversion::NativeMacroProofSession<'_>,
        >,
    ) -> bool {
        false
    }

    /// Whether the residual of the exact try expression drops no user code.
    /// This question is distinct from the expression's successful value.
    fn try_residual_drop_runs_no_user_code(
        &self,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        _file: &ProjectFile,
        _source: &Arc<str>,
        _expression: std::ops::Range<usize>,
        _macro_proofs: Option<
            crate::analyzer::usages::call_conversion::NativeMacroProofSession<'_>,
        >,
    ) -> bool {
        false
    }

    /// Whether the residual conversion spanned by `conversion` in `source`
    /// provably runs no user code and cannot throw (#4967, #8299, #14261).
    ///
    /// The workspace oracle uses this to discharge a gap whose declared
    /// obligation is `SemanticGapDischarge::ResidualConversion`: in Rust the
    /// `?` operator's `From` conversion on the error path, in C# the implicit
    /// conversion of a typed local's initializer, in Java the caller-side
    /// conversion of a method-call result stored into a reference target.
    /// Java also needs the stronger property: a conversion whose declared
    /// type needs a runtime `checkcast` can throw `ClassCastException` after
    /// the callee returned, so an identity conversion that runs no operator
    /// is not enough. The default is `false`, which keeps every such gap. An
    /// implementation must answer `true` only from structured resolver proof,
    /// never from spelling.
    fn residual_conversion_runs_no_user_code(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _source: &Arc<str>,
        _conversion: std::ops::Range<usize>,
    ) -> bool {
        false
    }

    /// Whether initializing the type declared exactly at `class` in `file`
    /// provably runs no user code (#17208, #11246).
    ///
    /// Typestate call closure keeps a class-initialization gap for every call
    /// into another class that can start initialization. The default `false`
    /// keeps that gap. An implementation must answer `true` only from
    /// structured workspace facts, never from spelling.
    fn class_initialization_runs_no_user_code(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _source: &Arc<str>,
        _class: std::ops::Range<usize>,
    ) -> bool {
        false
    }

    /// Prove a typed conversion site retained by procedure coverage.
    fn coverage_residual_conversion_runs_no_user_code(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _source: &Arc<str>,
        _site: crate::analyzer::semantic::ResidualConversionSite,
    ) -> bool {
        false
    }

    /// Rendered signatures this language's analyzer holds for `unit`, visiting at most
    /// `limit` rows. `None` means the workspace does not analyze this language, or the
    /// language keeps no direct signature projection.
    fn signatures_limited(
        &self,
        _analyzer: &dyn IAnalyzer,
        _unit: &CodeUnit,
        _limit: usize,
    ) -> Option<LimitedQueryRows<String>> {
        None
    }

    /// Declaration ranges this language's analyzer holds for `unit`, visiting at most
    /// `limit` rows. No default: every registered language answers this, and a silent
    /// `None` would report every receiver in that language as budget-exceeded.
    fn declaration_ranges_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<Range>>;

    /// Canonical physical occurrences for navigation. Missing required evidence is
    /// `None`; languages without distinct physical roles expose unknown roles.
    fn declaration_navigation_occurrences(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
    ) -> Option<Vec<DeclarationNavigationOccurrence>> {
        Some(
            analyzer
                .ranges(unit)
                .into_iter()
                .map(|range| DeclarationNavigationOccurrence {
                    range,
                    role: DeclarationNavigationRole::Unknown,
                })
                .collect(),
        )
    }

    /// How dead-code analysis proves this language's candidates.
    fn dead_code(&self) -> DeadCodeSupport {
        DeadCodeSupport::default()
    }

    /// Report-local coverage, including language-owned exclusions from authoritative absence.
    /// The returned collections must not survive this report.
    fn dead_code_coverage(
        &self,
        _analyzer: &dyn IAnalyzer,
        _candidates: &[CodeUnit],
        _file_cap: usize,
    ) -> brokk_bifrost_store_api::error::Result<DeadCodeCoverage> {
        Ok(DeadCodeCoverage::default())
    }

    /// Whether this reason describes the report's stated certainty boundary rather
    /// than a missing reference. Reference-attributable losses must return false.
    fn dead_code_reason_is_scope(&self, _reason: &EdgeIncompleteReason) -> bool {
        false
    }

    /// Whether a semantic gap is already fully attributed by the graph's
    /// unresolved-name set. The consumer still vetoes every matching candidate.
    fn dead_code_reason_is_attributed(&self, _reason: &EdgeIncompleteReason) -> bool {
        false
    }

    /// Explicit caller inventory for precise dead-code proof when generic import
    /// discovery is not this language's native authority. A missing file budget
    /// still makes the proof inconclusive; this is never a fallback resolver.
    fn dead_code_reference_scope(&self, _analyzer: &dyn IAnalyzer) -> Option<HashSet<ProjectFile>> {
        None
    }

    /// Interpret precise-query coverage for this consumer without changing usages.
    fn dead_code_usage_result(&self, result: FuzzyResult) -> FuzzyResult {
        result
    }

    /// Source files in no selected build context; their references still veto dead code.
    fn dead_code_outside_build_files(
        &self,
        _analyzer: &dyn IAnalyzer,
    ) -> brokk_bifrost_store_api::error::Result<HashSet<ProjectFile>> {
        Ok(HashSet::default())
    }

    /// Whether a candidate requires the language's precise dead-code strategy.
    fn dead_code_needs_precise_scan(
        &self,
        _analyzer: &dyn IAnalyzer,
        _candidate: &CodeUnit,
    ) -> bool {
        false
    }

    /// Bounded structural receiver resolution, or `None` when receiver queries for this
    /// language take another route (Java runs a resolution session, JS/TS runs its own
    /// syntax-index path) or are unsupported entirely.
    ///
    /// This is the single owner of the structural-receiver capability: the receiver query
    /// gate admits exactly the languages that answer `Some` here, so an absent resolver
    /// yields the `receiver_analysis_language_unsupported` report rather than reaching a
    /// dispatch that cannot serve it.
    ///
    /// `get_type_by_location` dispatches through the same resolver (with its own, more
    /// generous budget), so one bounded core answers both the receiver query and the
    /// interactive type lookup; Java and JS/TS take their other routes there too.
    fn structural_receiver(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        None
    }

    /// Refine a selector call with the language's receiver method-set evidence.
    #[allow(clippy::too_many_arguments)]
    fn refine_selector_call_target(
        &self,
        _lookup: &mut crate::analyzer::usages::call_relations::CallDispatchLookup,
        _analyzer: &dyn IAnalyzer,
        _token: QueryToken<'_>,
        _file: &ProjectFile,
        _source: &str,
        _tree: &tree_sitter::Tree,
        _callee_range: &Range,
        _cancellation: Option<&CancellationToken>,
        _member_selection: Option<&crate::analyzer::semantic::DeferredMemberSelection>,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) {
    }

    /// Resolve an interactive type lookup through the language's existing bounded route.
    fn bounded_type_resolution(
        &self,
        _definitions: &crate::analyzer::AnalyzerDefinitionLookup<'_>,
        _language: Language,
        query: BoundedReceiverQuery<'_>,
    ) -> Option<BoundedResolution<TypeLookupOutcome>> {
        Some(self.structural_receiver()?.resolve_type_bounded(query))
    }

    /// Prepare syntax for interactive type lookup.
    fn parse_tree_for_type_lookup(
        &self,
        file: &ProjectFile,
        language: Language,
        source: &str,
    ) -> Option<tree_sitter::Tree> {
        crate::analyzer::usages::get_definition::parse_tree_for_language(file, language, source)
    }

    /// Open the optional state shared by structural receiver queries in one request.
    fn open_receiver_request<'a>(
        &self,
        _analyzer: &'a dyn IAnalyzer,
        _cancellation: &CancellationToken,
    ) -> Option<Box<dyn ReceiverRequest + 'a>> {
        None
    }

    /// Whether two callable declarations share this language's identity evidence.
    fn callable_definitions_share_identity_evidence(
        &self,
        _analyzer: &dyn IAnalyzer,
        _token: QueryToken<'_>,
        _target: &CodeUnit,
        _candidate: &CodeUnit,
    ) -> bool {
        false
    }

    /// Derive the rewrite domains this language declares for one file.
    fn rewrite_paths(
        &self,
        _analyzer: &dyn IAnalyzer,
        _token: QueryToken<'_>,
        _file: &ProjectFile,
        generation: u64,
        _request: &mut crate::analyzer::structural::rewrite_paths::RewritePathRequest<'_>,
    ) -> crate::analyzer::structural::rewrite_paths::FileRewritePaths {
        crate::analyzer::structural::rewrite_paths::FileRewritePaths::complete(
            Vec::new(),
            generation,
        )
    }

    /// Open one request-owned native operation and memo context, on demand.
    fn value_type_barrier_context<'a>(
        &self,
        _analyzer: &'a dyn IAnalyzer,
        _cancellation: &crate::CancellationToken,
    ) -> Result<
        Option<Box<dyn crate::analyzer::semantic::ValueTypeBarrierContext + 'a>>,
        SemanticProviderError,
    > {
        Ok(None)
    }

    /// Classify one value-type predicate using this language's type proofs.
    ///
    /// The caller owns the query budget, cancellation, and any memoization.
    /// Unsupported languages must remain undecided rather than silently
    /// claiming that their values cannot match a barrier.
    fn value_type_barrier(
        &self,
        _analyzer: &dyn IAnalyzer,
        _observation: &BarrierObservation,
        _predicate: ValueTypePredicate,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ValueTypeBarrierDecision, SemanticProviderError> {
        Ok(ValueTypeBarrierDecision::Undecided(
            ValueTypeBarrierReason::UnsupportedLanguage,
        ))
    }

    /// Resolve a declared carrier shape using the request-owned native context.
    /// Canonical names exclude generic arguments and come from structured identities.
    fn observed_value_type(
        &self,
        _analyzer: &dyn IAnalyzer,
        _observation: &BarrierObservation,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<crate::analyzer::semantic::ObservedValueType, SemanticProviderError> {
        Ok(crate::analyzer::semantic::ObservedValueType::Undecided(
            ValueTypeBarrierReason::UnsupportedLanguage,
        ))
    }

    /// The native row-backed point resolver of a language whose production
    /// routing has not flipped yet, reached only by the rollout probes. At the
    /// flip it becomes the language's `structural_receiver` and this returns
    /// `None` again.
    #[cfg(any(test, feature = "test-support"))]
    fn native_rollout_points(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        None
    }

    /// Class-set type-propagation adapter for this language, or `None` when the
    /// engine has no per-language facts for it. The default means class-set
    /// propagation reports `Unsupported` for this language: an absent adapter
    /// is an honest capability statement, never an empty class set.
    fn type_flow_adapter(&self) -> Option<&'static dyn crate::analyzer::semantic::TypeFlowAdapter> {
        None
    }

    /// Per-file setup and per-query factory for languages whose receiver analysis runs on
    /// their own syntax index instead of through [`StructuralReceiverResolver`].
    ///
    /// One accessor to a two-method trait rather than two capabilities, for the reason
    /// [`StructuralReceiverResolver`] is one trait: a language answering only half of it
    /// would strand the query between preparing a file and querying it.
    fn receiver_facts(&self) -> Option<&'static dyn ReceiverFactsFactory> {
        None
    }

    /// Candidate files this language contributes to a usage query beyond the generic
    /// import-graph and text-search routes. Consulted for default discovery and incomplete
    /// seed providers; a complete execution-scope provider is never augmented.
    fn candidate_augmentation(&self, _ctx: &CandidateCtx<'_>) -> Option<CandidateAugmentation> {
        None
    }

    /// Expand a source-level callee spelling to the external identity that semantic
    /// models publish, when this language can prove the expansion from structured
    /// language evidence. The default offers no expansion.
    ///
    /// The call site's parsed file and exact source are handed over for the same
    /// reason [`Self::single_segment_external_owner`] receives them: a language
    /// may have to ask a scope question about the evidence it expands from --
    /// Rust's import binder expands only while the path it binds has a root the
    /// workspace does not claim (#3484).
    fn expand_imported_external_callee(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _callee_text: &str,
        _site: Option<&ExternalCalleeSite<'_>>,
    ) -> Result<
        Option<ImportedExternalCallee>,
        crate::analyzer::read_ledger::DerivationExecutionCause,
    > {
        Ok(None)
    }

    /// The canonical owner a single-segment external callee publishes, or
    /// `None` when this owner names no external identity at all (#2598).
    ///
    /// Called only when [`Self::publishes_single_segment_external_owners`] is
    /// true and only after the callee has already failed to resolve, so the
    /// question is never "what does this name mean" but "does anything in this
    /// file already answer that". A language answers it from its own binding
    /// structure; there is no shared rule, because what may legally shadow a
    /// runtime global differs by language.
    ///
    /// Returning a *different* owner than `owner` is how a module binding
    /// publishes its module's identity rather than the local name a file
    /// happened to give it.
    ///
    /// `member` is the callee's own member name. An owner that is a shared
    /// mutable object publishes an identity for one member at a time, because
    /// the file may have replaced exactly that member (#3427).
    fn single_segment_external_owner(
        &self,
        _owner: &str,
        _member: &str,
        _site: &ExternalCalleeSite<'_>,
    ) -> Option<String> {
        None
    }

    /// Grammar nodes that own ordinary formal parameters. None retains the
    /// shared legacy grammar table for languages not yet providing this hook.
    fn formal_parameter_owner_kinds(&self) -> Option<&'static [&'static str]> {
        None
    }

    /// Structured formal declarations for a grammar that flattens parameters.
    /// None delegates to the shared grammar traversal; Some(None) is invalid syntax.
    fn formal_parameter_syntax<'tree>(
        &self,
        _list: tree_sitter::Node<'tree>,
        _step: &mut dyn FnMut() -> bool,
    ) -> Option<Option<Vec<crate::analyzer::lexical_definitions::ParameterSyntax<'tree>>>> {
        None
    }

    /// The syntax declaration supplying a callable's parameters. Most
    /// callables write their own list; compact forms may inherit an owner's.
    fn formal_parameter_source_owner<'tree>(
        &self,
        owner: tree_sitter::Node<'tree>,
        _scope_step: &mut dyn FnMut() -> bool,
    ) -> Option<tree_sitter::Node<'tree>> {
        Some(owner)
    }

    /// A type header can supply constructor formals without making them
    /// lexical parameters throughout the type's body.
    fn parameter_owner_has_lexical_bindings(&self, _owner: tree_sitter::Node<'_>) -> bool {
        true
    }

    /// A compiler-supplied callable may have exact formals without a written
    /// callable AST node. A language must prove its source member shape here.
    fn implicit_callable_parameter_layout(
        &self,
        _unit: &CodeUnit,
        _root: tree_sitter::Node<'_>,
        _source: &str,
        _range: &Range,
    ) -> Option<crate::analyzer::lexical_definitions::FormalParameterLayout> {
        None
    }

    /// Application form of an exact, source-selected local callable body.
    /// This does not certify that a particular call selects the body.
    fn source_callable_application(
        &self,
        _owner: tree_sitter::Node<'_>,
        _scope_step: &mut dyn FnMut() -> bool,
    ) -> Option<SourceCallableApplication> {
        None
    }

    /// Check that an exact lexical declaration initializes its named binder
    /// with the selected callable, using grammar fields rather than text.
    fn source_callable_initializer_matches(
        &self,
        _declaration: tree_sitter::Node<'_>,
        _name: &crate::analyzer::Range,
        _callable: &crate::analyzer::Range,
        _scope_step: &mut dyn FnMut() -> bool,
    ) -> bool {
        false
    }

    /// Whether a lexical definition may be resolved from the focused node at all. Rust
    /// says no for struct-field names, whose owning type -- not the enclosing scope --
    /// decides what they denote, so resolving them lexically would answer with the wrong
    /// binding rather than with none.
    fn focus_resolves_lexically(&self, _focus: tree_sitter::Node<'_>) -> bool {
        true
    }

    /// The syntax scope that owns a local declaration whose binding rules differ from
    /// ordinary source-order visibility. `None` keeps the framework's default rule that
    /// a local declaration is visible only after its declaration. JavaScript and
    /// TypeScript return their structured variable-binding scope and state whether the
    /// binding is lexical or hoisted.
    fn local_declaration_binding_scope<'tree>(
        &self,
        _node: tree_sitter::Node<'tree>,
    ) -> Option<LocalDeclarationBindingScope<'tree>> {
        None
    }

    /// The header binders of `statement` when it declares bindings outside its body
    /// block, such as a catch parameter or a try-with-resources variable. `None` for
    /// every other node. The default keeps the framework's scan of enclosing blocks,
    /// which reads a header declaration like any other local of that block.
    fn scope_header<'tree>(
        &self,
        _statement: tree_sitter::Node<'tree>,
    ) -> Option<ScopeHeader<'tree>> {
        None
    }

    /// Attach language-owned source scope to declarations emitted by semantic-model rules.
    /// A scope the analyzer cannot name is recorded on the current query, which
    /// refuses the overlay build. The default leaves generated symbols unchanged.
    fn bind_generated_symbols(
        &self,
        _analyzer: &dyn crate::analyzer::IAnalyzer,
        _file: &ProjectFile,
        _source: &str,
        _symbols: &mut [crate::analyzer::semantic_model::SemanticModelSymbol],
    ) {
    }
}

/// Identity of one whole-workspace edge resolver family.
///
/// Not one per `Language`: JavaScript and TypeScript are served by a single resolver and
/// report the same id, while Java, Scala and Kotlin run three distinct resolvers over one
/// shared candidate space. Framework collectors deduplicate by this id, so neither fact
/// has to be re-encoded at a consumer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum EdgePassId {
    Rust,
    Python,
    JsTs,
    Java,
    Scala,
    Kotlin,
    Go,
    CSharp,
    Cpp,
    Php,
    Ruby,
}

impl EdgePassId {
    /// Every pass, in the order framework collectors run them.
    ///
    /// Passes sharing an ecosystem are adjacent, which is load-bearing: the workspace
    /// graph reports the ecosystems it resolved by pushing one entry per pass and
    /// collapsing *consecutive* duplicates, so splitting the JVM trio apart would report
    /// `Jvm` three times.
    #[doc(hidden)]
    pub const ALL: [Self; 11] = [
        Self::Rust,
        Self::Python,
        Self::JsTs,
        Self::Java,
        Self::Scala,
        Self::Kotlin,
        Self::Go,
        Self::CSharp,
        Self::Cpp,
        Self::Php,
        Self::Ruby,
    ];

    /// Profiling-scope suffix naming this pass.
    #[doc(hidden)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::JsTs => "jsts",
            Self::Java => "java",
            Self::Scala => "scala",
            Self::Kotlin => "kotlin",
            Self::Go => "go",
            Self::CSharp => "csharp",
            Self::Cpp => "cpp",
            Self::Php => "php",
            Self::Ruby => "ruby",
        }
    }
}

/// One language family's whole-workspace `caller -> callee` scan.
///
/// Replaces the per-language `UsageEdgeResolver` uniformity contract, which had eleven
/// monomorphic implementations and no polymorphic use. What that trait documented and
/// this one enforces: every graph language builds its edges in a single inverted pass
/// over the workspace, borrowing its concrete analyzer once, rather than scanning each
/// symbol's candidate files.
///
/// The two methods are two *finalizations* of the same underlying scan, not two scans.
/// `edge_sites` keeps every call site's path and line; `edge_weights` keeps reference-kind
/// counts. Neither is reconstructible from the other, and each consumer calls only the one
/// it needs, so a language still scans exactly once per consumer.
#[doc(hidden)]
pub trait LanguageEdgePass: Send + Sync {
    fn id(&self) -> EdgePassId;

    /// Check input authority even when unavailable declarations leave no roots.
    /// None means no known failure (including an inapplicable language).
    ///
    /// `request_files` is the file set this request will resolve: the files a
    /// rooted request named, or every analyzable file when it named none. A
    /// pass whose authority is per file must answer about those files only, so
    /// a rooted request is never made unavailable by a file it never named and
    /// never pays a workspace-sized read for one.
    fn input_failure(
        &self,
        _analyzer: &dyn IAnalyzer,
        _request_files: &[ProjectFile],
    ) -> Option<LanguageEdgeFailure> {
        None
    }

    /// Sources this pass omits as explained exclusions while its input stays
    /// available: files that source admission refused, each with the recorded
    /// reason object as JSON text. A consumer names each one as partial
    /// coverage and never treats the missing references as proof of absence.
    ///
    /// There is no default. Source admission is shared by every tree-sitter
    /// language, so an empty default let a language silently report a refused
    /// caller as absent (#13870). Production passes answer through
    /// `TreeSitterAnalyzer::selected_graph_source_exclusions`.
    fn excluded_sources(
        &self,
        analyzer: &dyn IAnalyzer,
    ) -> brokk_bifrost_store_api::error::Result<Vec<(ProjectFile, String)>>;

    /// Whether an FQN-only edge can be a proven relation to a logical callable
    /// family even when no single physical overload is selected. Consumers
    /// retain every candidate endpoint and report the non-exact relation.
    fn permits_logical_family_targets(&self) -> bool {
        false
    }

    /// Location-bearing edges for the `usage_graph` consumer. `None` when the workspace
    /// does not analyze this pass's languages; the consumer records nothing and reports
    /// no diagnostic. An applicable pass that could not build reports `Unavailable`.
    fn edge_sites(&self, ctx: &EdgeSiteScanCtx<'_>) -> Option<LanguageEdgeSites>;

    /// Reference-kind counts for the workspace-graph consumer, in whichever node
    /// identity this pass keys by.
    fn edge_weights(&self, ctx: &EdgeWeightScanCtx<'_>) -> Option<LanguageEdgeWeights>;
}

/// One language family's semantic hooks behind [`ReferenceEngine`](crate::analyzer::usages::ReferenceEngine).
///
/// Planning, admission, traversal, cancellation, completeness and canonical
/// row formatting belong to the engine. This descriptor is deliberately only
/// the semantic plug point. Keeping the target resolver and file scanner in
/// one registered value prevents the two workloads from being wired through
/// unrelated registry paths again.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct ReferenceLanguagePlugin {
    strategy: &'static dyn GraphUsageAnalyzer,
    #[doc(hidden)]
    pub graph: LanguageGraphBackend,
}

impl ReferenceLanguagePlugin {
    pub(crate) const fn target_strategy(self) -> &'static dyn GraphUsageAnalyzer {
        self.strategy
    }
}

/// A pass has exactly one graph authority. Native endpoints retain declaration
/// identity instead of being converted back into legacy name-based edges.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub enum LanguageGraphBackend {
    Legacy(&'static dyn LanguageEdgePass),
    Native(&'static dyn NativeWorkspaceGraphProvider),
}

impl LanguageGraphBackend {
    #[doc(hidden)]
    pub fn id(self) -> EdgePassId {
        match self {
            Self::Legacy(pass) => pass.id(),
            Self::Native(provider) => provider.id(),
        }
    }

    /// The input-authority preflight of whichever backend holds this pass.
    ///
    /// Both graph consumers run this before building a catalog, because an
    /// unavailable declaration catalog is empty rather than absent: without the
    /// preflight a pass whose canonical facts could not be read reports a
    /// complete graph with no edges. The question is the backend's, not the
    /// legacy implementation's, so it is asked through the authority the
    /// language actually registered.
    #[doc(hidden)]
    pub fn input_failure(
        self,
        analyzer: &dyn IAnalyzer,
        request_files: &[ProjectFile],
    ) -> Option<LanguageEdgeFailure> {
        match self {
            Self::Legacy(pass) => pass.input_failure(analyzer, request_files),
            Self::Native(provider) => provider.input_failure(analyzer, request_files),
        }
    }

    /// The explained exclusions of whichever backend holds this pass. Every
    /// consumer that passes [`Self::input_failure`] and claims completeness
    /// must account for them.
    #[doc(hidden)]
    pub fn excluded_sources(
        self,
        analyzer: &dyn IAnalyzer,
    ) -> brokk_bifrost_store_api::error::Result<Vec<(ProjectFile, String)>> {
        match self {
            Self::Legacy(pass) => pass.excluded_sources(analyzer),
            Self::Native(provider) => provider.excluded_sources(analyzer),
        }
    }
}

/// Exact upward member relation used only by dead-code proof nomination.
/// The members an effective method overrides, nearest first, and the typed
/// stop reason when the relation is incomplete.
#[doc(hidden)]
pub type NativeOverrideChain = (Vec<CodeUnit>, Option<(&'static str, String)>);

#[doc(hidden)]
pub enum NativeMethodOverride {
    Overrides(CodeUnit),
    NoOverride,
    Incomplete {
        reason_kind: &'static str,
        reason: String,
    },
}

/// Why one site on a selected line has no proven answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum SelectedLineOpenReason {
    /// Nothing proves which function the call runs.
    UnprovenCallTarget,
    /// The reference may name a declaration that no row states.
    UnresolvedReference,
    /// The parser could not read this source, so a call here may be missing.
    SyntaxError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedLineOpenSite {
    pub file: ProjectFile,
    /// `None` for a stored reference without a source position.
    pub range: Option<Range>,
    pub reason: SelectedLineOpenReason,
}

/// The references that start on selected lines, projected without resolving
/// any other reference of their files.
#[doc(hidden)]
pub struct SelectedLineCallEdges {
    /// The projection's nodes and edges, reference count, skipped callers and
    /// input failures. Its forward completeness also counts references whose
    /// exact target lies outside the workspace; `open_sites` does not.
    pub graph: crate::analyzer::usages::workspace_graph::canonical_workspace_graph::SelectedWorkspaceUsageGraphProjection,
    /// The same edges, one row for each reference site.
    pub rows: Vec<structural::reference_edges::ReferenceEdgeRow>,
    pub open_sites: Vec<SelectedLineOpenSite>,
    /// False when the workspace listing omits sources of this language.
    pub source_listing_complete: bool,
}

#[doc(hidden)]
pub enum SelectedLineCallEdgesOutcome {
    Projected(Box<SelectedLineCallEdges>),
    Cancelled,
    Stale,
    Unavailable(String),
}

#[doc(hidden)]
pub trait NativeWorkspaceGraphProvider: Send + Sync {
    /// The references that start on the selected one-based lines, with every
    /// selected call whose target is not proven named as an open site.
    ///
    /// `None` when this provider has no selected-line projection; the consumer
    /// then resolves the lines another way.
    fn selected_line_call_edges(
        &self,
        _analyzer: &dyn IAnalyzer,
        _selected: &std::collections::BTreeMap<ProjectFile, std::collections::BTreeSet<usize>>,
        _cancellation: &CancellationToken,
    ) -> Option<brokk_bifrost_store_api::error::Result<SelectedLineCallEdgesOutcome>> {
        None
    }

    /// Publish what [`Self::selected_line_call_edges`] reads and nothing more.
    ///
    /// `None` when the full resolution preparation is what it reads.
    fn ensure_selected_lines(
        &self,
        _analyzer: &dyn IAnalyzer,
        _build: &CancellationToken,
        _wait: &CancellationToken,
    ) -> Option<brokk_bifrost_store_api::error::Result<crate::analyzer::ResolutionEnsureOutcome>>
    {
        None
    }

    fn method_override(
        &self,
        _analyzer: &dyn IAnalyzer,
        _method: &CodeUnit,
        _cancellation: &CancellationToken,
    ) -> NativeMethodOverride {
        NativeMethodOverride::Incomplete {
            reason_kind: "method_override_incomplete",
            reason: "override relation is not modeled by this provider".into(),
        }
    }

    /// Overridable workspace base members `method` overrides, nearest first,
    /// across every base the language hierarchy reaches.
    ///
    /// `method_override` names one parent (the first MRO match), which is
    /// sufficient for single-inheritance languages. A multiple-inheritance
    /// language overrides this to return every base declaration; `None` means
    /// the shared single-parent walk applies. A `Some` answer with a failure
    /// is a partial chain and stays incomplete.
    fn overridden_methods(
        &self,
        _analyzer: &dyn IAnalyzer,
        _method: &CodeUnit,
        _cancellation: &CancellationToken,
    ) -> Option<NativeOverrideChain> {
        None
    }

    /// Dead-code proofs can retain unproven override nominations without
    /// changing public reference answers or cached ranking graphs.
    fn project_dead_code(
        &self,
        analyzer: &dyn IAnalyzer,
        admitted_callers: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<
        crate::analyzer::usages::workspace_graph::SelectedWorkspaceUsageGraphProjectionOutcome,
    > {
        self.project(analyzer, admitted_callers, cancellation)
    }

    fn id(&self) -> EdgePassId;

    /// Check input authority even when unavailable declarations leave no roots.
    /// None means no known failure (including an inapplicable language).
    ///
    /// `request_files` carries the same contract as
    /// [`LanguageEdgePass::input_failure`]: it is the request's own file set,
    /// and a per-file authority answers about those files alone.
    fn input_failure(
        &self,
        _analyzer: &dyn IAnalyzer,
        _request_files: &[ProjectFile],
    ) -> Option<LanguageEdgeFailure> {
        None
    }

    /// Sources this provider omits as explained exclusions while its input stays
    /// available: files that source admission refused, each with the recorded
    /// reason object as JSON text. A consumer names each one as partial
    /// coverage and never treats the missing references as proof of absence.
    ///
    /// There is no default. Source admission is shared by every tree-sitter
    /// language, so an empty default let a language silently report a refused
    /// caller as absent (#13870). Production passes answer through
    /// `TreeSitterAnalyzer::selected_graph_source_exclusions`.
    fn excluded_sources(
        &self,
        analyzer: &dyn IAnalyzer,
    ) -> brokk_bifrost_store_api::error::Result<Vec<(ProjectFile, String)>>;

    /// The `callers` whose references this provider could resolve to a
    /// declaration in one of `targets`, in `callers` order.
    ///
    /// A consumer that only reads the edges into declarations of `targets`
    /// projects these callers instead of all of them: every caller left out
    /// is one whose edges it would discard. The default keeps every caller.
    fn callers_reaching(
        &self,
        _analyzer: &dyn IAnalyzer,
        callers: &[ProjectFile],
        _targets: &[ProjectFile],
        _cancellation: &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Vec<ProjectFile>> {
        Ok(callers.to_vec())
    }

    /// An empty caller slice admits no sources. Dependency definitions remain
    /// available, but only admitted callers may contribute outgoing edges.
    fn project(
        &self,
        analyzer: &dyn IAnalyzer,
        admitted_callers: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<
        crate::analyzer::usages::workspace_graph::SelectedWorkspaceUsageGraphProjectionOutcome,
    >;
}

/// Location-bearing edges in the node identity native to the language family.
/// Package-scoped languages use an FQN; module-scoped JS/TS retains the source
/// file so same-named exports never collapse at the plugin boundary.
#[doc(hidden)]
pub enum LanguageEdgeSites {
    Fqn(UsageEdges),
    Scoped(UsageEdges<UsageNodeKey>),
    // Preserved for edge passes that cannot build complete input; Go's retained legacy
    // test pass exercises it while production Go uses the typed native provider outcome.
    #[allow(dead_code)]
    Unavailable(LanguageEdgeFailure),
}

/// An applicable language pass could not obtain complete input facts. This is
/// different from an inapplicable pass or a complete graph with no edges.
#[derive(Debug)]
#[doc(hidden)]
pub struct LanguageEdgeFailure {
    pub reason: &'static str,
    pub files: Vec<ProjectFile>,
}

/// Reference-kind counts in this pass's node identity. JS/TS keys by `{file, fqn}` because
/// same-named exports in different modules are different declarations; every other pass
/// keys by fqn within its ecosystem.
#[doc(hidden)]
pub enum LanguageEdgeWeights {
    Fqn(UsageEdgeWeights),
    Scoped(JsTsScopedUsageEdges),
    // See `LanguageEdgeSites::Unavailable`.
    #[allow(dead_code)]
    Unavailable(LanguageEdgeFailure),
}

/// Inputs to a sites scan. `keep_file` drops out-of-scope caller files before parsing and
/// is called once per file, never per reference.
#[doc(hidden)]
pub struct EdgeSiteScanCtx<'a> {
    #[doc(hidden)]
    pub cancellation: &'a CancellationToken,
    #[doc(hidden)]
    pub analyzer: &'a dyn IAnalyzer,
    #[doc(hidden)]
    pub fqns: &'a HashSet<String>,
    #[doc(hidden)]
    pub scoped_callers: &'a HashSet<UsageNodeKey>,
    #[doc(hidden)]
    pub keep_file: &'a (dyn Fn(&ProjectFile) -> bool + Sync),
}

/// Inputs to a weights scan. Both node sets are supplied because the collector cannot know
/// which identity a pass keys by; a pass reads exactly one of them.
#[doc(hidden)]
pub struct EdgeWeightScanCtx<'a> {
    /// Kinds retained from the graph's indexed declaration inventory.
    pub declaration_kinds: &'a DeclarationKinds,
    /// Indexed units that supplied the graph's declaration inventory.
    pub declaration_units: &'a [&'a CodeUnit],
    #[doc(hidden)]
    pub analyzer: &'a dyn IAnalyzer,
    #[doc(hidden)]
    pub fqns: &'a HashSet<String>,
    #[doc(hidden)]
    pub scoped_nodes: &'a HashSet<UsageNodeKey>,
    #[doc(hidden)]
    pub keep_file: &'a (dyn Fn(&ProjectFile) -> bool + Sync),
}

#[doc(hidden)]
pub fn fqn_edge_sites(
    ctx: &EdgeSiteScanCtx<'_>,
    build: impl FnOnce(QueryToken<'_>) -> Option<RootedUsageEdges<String>>,
) -> Option<LanguageEdgeSites> {
    let scope = crate::analyzer::AnalyzerQueryScope::new(ctx.analyzer);
    resolved_fqn_edge_sites(ctx, build(scope.token()))
}

/// Resolve a rooted scan's name-only sites; see [`RootedUsageEdges::resolve`].
#[doc(hidden)]
pub fn resolved_fqn_edge_sites(
    ctx: &EdgeSiteScanCtx<'_>,
    rooted: Option<RootedUsageEdges<String>>,
) -> Option<LanguageEdgeSites> {
    rooted.map(|rooted| LanguageEdgeSites::Fqn(rooted.resolve(ctx.analyzer, ctx.cancellation)))
}

#[doc(hidden)]
pub fn fqn_edge_weights(
    ctx: &EdgeWeightScanCtx<'_>,
    build: impl FnOnce(QueryToken<'_>) -> Option<UsageEdgeWeights>,
) -> Option<LanguageEdgeWeights> {
    let scope = crate::analyzer::AnalyzerQueryScope::new(ctx.analyzer);
    build(scope.token()).map(LanguageEdgeWeights::Fqn)
}

/// One pass together with the ecosystem its owning supports agree on.
#[doc(hidden)]
pub struct EdgePassEntry {
    #[doc(hidden)]
    pub id: EdgePassId,
    #[doc(hidden)]
    pub ecosystem: UsageEcosystem,
    #[doc(hidden)]
    pub languages: Vec<Language>,
    #[doc(hidden)]
    pub backend: LanguageGraphBackend,
}

/// The graph authority every edge pass is registered with, as one digest.
///
/// Which implementation answers a language's reference, call, graph and
/// dead-code questions is an engine input exactly like the grammar it parses
/// with: two engines that disagree about it derive different answers from
/// identical bytes. Every identity that must not survive a per-language flip --
/// the workspace usage-graph cache key and the analysis epoch a recorded read
/// set carries -- folds this value, so a flip rotates them all and there is no
/// separate hand-bumped version to remember on the next one.
///
/// Derived from the live registry rather than from a constant, which is why
/// [`graph_authority_digest_of`] takes the passes: the production digest reads
/// [`edge_passes`], and a test can ask what the same registry would digest with
/// one language on the other authority.
#[doc(hidden)]
pub fn graph_authority_digest() -> StableDigest {
    static PRODUCTION: std::sync::OnceLock<StableDigest> = std::sync::OnceLock::new();
    *PRODUCTION.get_or_init(|| graph_authority_digest_of(&edge_passes()))
}

#[doc(hidden)]
pub fn graph_authority_digest_of(passes: &[EdgePassEntry]) -> StableDigest {
    let mut hasher = CanonicalHasher::new(GRAPH_AUTHORITY_DOMAIN);
    for entry in passes {
        hasher.field(
            entry.id.as_str(),
            match entry.backend {
                LanguageGraphBackend::Legacy(_) => b"legacy".as_slice(),
                LanguageGraphBackend::Native(_) => b"native".as_slice(),
            },
        );
    }
    StableDigest::from_array(hasher.finish())
}

/// Domain for [`graph_authority_digest`].
const GRAPH_AUTHORITY_DOMAIN: &[u8] = b"bifrost-language-graph-authority:v1";

/// Every active edge pass, deduplicated by [`EdgePassId`] and ordered by
/// [`EdgePassId::ALL`].
///
/// The shared half of both edge consumers: iterating supports directly would run the
/// JS/TS pass twice, and deduplicating by ecosystem would collapse the three JVM passes
/// into one even while they use distinct legacy authorities. Ecosystem selection,
/// node-set choice and result conversion stay with each
/// consumer, because those are where the two genuinely differ.
#[doc(hidden)]
pub fn edge_passes() -> Vec<EdgePassEntry> {
    let mut entries = Vec::with_capacity(EdgePassId::ALL.len());
    for id in EdgePassId::ALL {
        let mut entry: Option<EdgePassEntry> = None;
        for language in Language::ANALYZABLE {
            let support = language_support_for_hook(language, "reference_plugin")
                .expect("analyzable languages are registered");
            let backend = support.reference_plugin().graph;
            if backend.id() != id {
                continue;
            }
            match &mut entry {
                None => {
                    entry = Some(EdgePassEntry {
                        id,
                        ecosystem: support.ecosystem(),
                        languages: vec![language],
                        backend,
                    });
                }
                Some(entry) => {
                    assert_eq!(
                        entry.ecosystem,
                        support.ecosystem(),
                        "{language:?} shares edge pass {id:?} but disagrees on its ecosystem"
                    );
                    assert!(
                        matches!(
                            (entry.backend, backend),
                            (
                                LanguageGraphBackend::Legacy(_),
                                LanguageGraphBackend::Legacy(_)
                            ) | (
                                LanguageGraphBackend::Native(_),
                                LanguageGraphBackend::Native(_)
                            )
                        ),
                        "languages sharing a pass must share its graph authority"
                    );
                    entry.languages.push(language);
                }
            }
        }
        // A shared native provider can replace several legacy pass IDs.
        // Every language was checked above; an unused ordering slot needs no pass.
        if let Some(entry) = entry {
            entries.push(entry);
        }
    }
    entries
}

/// How dead-code analysis proves one language's candidates.
///
/// Two proofs, and a language may offer either, both, or neither. `strategy` is the
/// precise per-symbol scan; `bulk` is a whole-workspace edge build a bucket of candidates
/// is proven against at once. Absence is not "unimplemented" and is deliberately silent:
/// Python and C++ have no per-symbol strategy because their candidates are always proven
/// in bulk, and a candidate that reaches a path its language does not serve is skipped as
/// inconclusive.
#[derive(Clone, Copy, Default)]
#[doc(hidden)]
pub struct DeadCodeSupport {
    #[doc(hidden)]
    pub strategy: Option<&'static dyn UsageAnalyzer>,
    #[doc(hidden)]
    pub bulk: Option<&'static dyn DeadCodeBulkProof>,
}

/// Coverage retained for one dead-code report only.
#[derive(Default)]
pub struct DeadCodeCoverage {
    pub note: Option<String>,
    pub vetoes: HashMap<brokk_bifrost_core::analyzer::model::DeclarationId, String>,
    /// Candidate-specific, shared sets of additional precise caller files.
    pub name_reach: HashMap<
        brokk_bifrost_core::analyzer::model::DeclarationId,
        std::sync::Arc<HashSet<ProjectFile>>,
    >,
}

/// One language family's whole-workspace dead-code proof.
///
/// Deliberately not [`LanguageEdgePass`]. The dead-code builds diverge from the general
/// passes in ways a shared contract could only express as mode flags: Python resolves a
/// bounded target set through its cached builder, Scala uses its full builder with no file
/// predicate, Rust checks analyzer availability and measures its file cap off the
/// analyzer's own file list, and JS/TS needs per-node seed statuses the general weights
/// product does not carry. Each divergence stays inside the implementation that owns it.
#[doc(hidden)]
pub trait DeadCodeBulkProof: Send + Sync {
    /// Resolver-family identity, the same partition the edge passes use: candidates of
    /// languages served by one proof (JavaScript and TypeScript) share a bucket, while
    /// the JVM trio keep three.
    fn id(&self) -> EdgePassId;

    /// Whether `candidate` must take the per-symbol precise path instead of this proof.
    fn needs_precise_scan(&self, routing: DeadCodeRouting<'_>) -> bool;

    /// Whether a precise candidate may take the conservative report-local inbound
    /// preflight. This is restricted to a language whose precise overload scan
    /// cannot complete within the report budget and whose inbound graph is used
    /// only to establish inconclusive evidence. Other precise-path reasons and
    /// languages stay on their precise route.
    fn supports_precise_inbound_preflight(&self, _routing: DeadCodeRouting<'_>) -> bool {
        false
    }

    /// Whole-workspace facts this proof memoizes across the candidates of one report.
    /// The default serves proofs whose routing decision needs none.
    fn new_memo(&self) -> Box<dyn Any + Send> {
        Box::new(())
    }

    /// The file count and label this proof's cap diagnostics report, or the reason the
    /// proof cannot run at all.
    fn preflight(&self, analyzer: &dyn IAnalyzer) -> DeadCodeBulkPreflight;

    /// Resolve inbound edges for `candidates` over every declaration of this proof's
    /// languages as a possible caller.
    fn build(&self, analyzer: &dyn IAnalyzer, candidates: &[CodeUnit])
    -> Option<DeadCodeBulkEdges>;
}

#[doc(hidden)]
pub struct DeadCodeRouting<'a> {
    #[doc(hidden)]
    pub analyzer: &'a dyn IAnalyzer,
    #[doc(hidden)]
    pub candidate: &'a CodeUnit,
    #[doc(hidden)]
    pub file_cap: usize,
    /// The value [`DeadCodeBulkProof::new_memo`] produced for this bucket.
    #[doc(hidden)]
    pub memo: &'a mut dyn Any,
}

#[doc(hidden)]
pub enum DeadCodeBulkPreflight {
    /// Ready to build. `label` names the language family in cap diagnostics ("C++",
    /// "JS/TS"), and `files` is the count the cap is measured against, which is not
    /// always the project's analyzable-file count for one `Language`.
    Ready { label: &'static str, files: usize },
    /// The proof cannot run; every bucketed candidate is skipped with this reason.
    Unavailable(&'static str),
}

#[doc(hidden)]
pub enum DeadCodeBulkEdges {
    /// `Arc` rather than a bare value because Python's and Scala's builders hand back
    /// analyzer-cached graphs that outlive one report.
    Fqn(Arc<UsageEdges>),
    Scoped(JsTsScopedUsageEdges),
}

#[doc(hidden)]
pub fn build_fqn_dead_code_edges(
    analyzer: &dyn IAnalyzer,
    cache: &UsageEdgesCache,
    candidates: &[CodeUnit],
    build: impl FnOnce(QueryToken<'_>, &HashSet<String>) -> Option<UsageEdgeBuildResult<UsageEdges>>,
) -> Option<DeadCodeBulkEdges> {
    let callees = candidate_fqns(candidates);
    crate::analyzer::usages::inverted_edges::cached_dead_code_usage_edges(
        analyzer,
        cache,
        &callees,
        |token| build(token, &callees),
    )
    .map(DeadCodeBulkEdges::Fqn)
}

/// Every non-synthetic declaration of `language` that `is_caller` admits, plus the
/// candidates themselves. Bulk proofs need the whole workspace as possible callers while
/// resolving only their bounded candidate set, so the two sets differ.
#[doc(hidden)]
pub fn fqn_bulk_nodes(
    analyzer: &dyn IAnalyzer,
    language: Language,
    is_caller: impl Fn(&CodeUnit) -> bool,
    candidates: &[CodeUnit],
) -> HashSet<String> {
    fqn_bulk_declarations(analyzer, language, is_caller, candidates)
        .iter()
        .map(CodeUnit::fq_name)
        .collect()
}

fn fqn_bulk_declarations(
    analyzer: &dyn IAnalyzer,
    language: Language,
    is_caller: impl Fn(&CodeUnit) -> bool,
    candidates: &[CodeUnit],
) -> Vec<CodeUnit> {
    analyzer
        .all_declarations()
        .filter(|unit| {
            language_for_target(unit) == language && !unit.is_synthetic() && is_caller(unit)
        })
        .chain(candidates.iter().cloned())
        .collect()
}

#[doc(hidden)]
pub fn build_fqn_bulk_edges(
    analyzer: &dyn IAnalyzer,
    language: Language,
    candidates: &[CodeUnit],
    build_edges: impl FnOnce(
        &dyn IAnalyzer,
        &HashSet<String>,
        &DeclarationKinds,
        &[CodeUnit],
    ) -> Option<UsageEdges>,
) -> Option<DeadCodeBulkEdges> {
    let declarations = fqn_bulk_declarations(
        analyzer,
        language,
        |unit| unit.is_function() || unit.is_class(),
        candidates,
    );
    let nodes = declarations.iter().map(CodeUnit::fq_name).collect();
    let kinds = declaration_kind_index(&declarations);
    build_edges(analyzer, &nodes, &kinds, &declarations)
        .map(|edges| DeadCodeBulkEdges::Fqn(Arc::new(edges)))
}

#[doc(hidden)]
pub fn candidate_fqns(candidates: &[CodeUnit]) -> HashSet<String> {
    candidates.iter().map(CodeUnit::fq_name).collect()
}

#[doc(hidden)]
pub fn analyzable_file_count(analyzer: &dyn IAnalyzer, language: Language) -> usize {
    analyzer
        .project()
        .analyzable_files(language)
        .map_or(0, |files| files.len())
}

#[doc(hidden)]
pub fn ready_preflight(
    analyzer: &dyn IAnalyzer,
    language: Language,
    label: &'static str,
) -> DeadCodeBulkPreflight {
    DeadCodeBulkPreflight::Ready {
        label,
        files: analyzable_file_count(analyzer, language),
    }
}

/// Fq names declared more than once as a function in `language`. An overloaded name is
/// ambiguous to an fqn-keyed bulk proof, so the languages that can overload consult this
/// before admitting a candidate.
#[doc(hidden)]
pub fn overloaded_function_fqns(analyzer: &dyn IAnalyzer, language: Language) -> HashSet<String> {
    let mut counts: HashMap<String, usize> = HashMap::default();
    for declaration in analyzer.all_declarations().filter(|unit| {
        language_for_target(unit) == language && !unit.is_synthetic() && unit.is_function()
    }) {
        *counts.entry(declaration.fq_name()).or_default() += 1;
    }
    counts
        .into_iter()
        .filter_map(|(fqn, count)| (count > 1).then_some(fqn))
        .collect()
}

/// Whether one exact FQN has multiple non-synthetic function definitions in `language`.
///
/// Unlike [`overloaded_function_fqns`], this is candidate-local: the definition index is
/// queried for the requested name instead of scanning every declaration in the workspace.
/// That distinction matters when an FQN-keyed bulk graph is used to decide whether a
/// precise overload scan is required.
#[doc(hidden)]
pub fn fqn_has_multiple_function_definitions(
    analyzer: &dyn IAnalyzer,
    language: Language,
    fqn: &str,
) -> bool {
    analyzer
        .get_definitions(fqn)
        .into_iter()
        .filter(|definition| {
            language_for_target(definition) == language
                && !definition.is_synthetic()
                && definition.is_function()
        })
        .take(2)
        .count()
        > 1
}

/// Language-owned mutable state whose lifetime is one receiver-query request.
#[doc(hidden)]
pub trait ReceiverRequest {
    fn resolve_type(
        &mut self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<TypeLookupOutcome>;
    fn resolve_definition(
        &mut self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome>;
}

/// The pair of bounded resolvers a structural receiver query needs. One trait rather than
/// two independent capabilities: a language that can answer one and not the other would
/// leave the receiver query with half an implementation part-way through a report.
#[doc(hidden)]
pub trait StructuralReceiverResolver: Send + Sync {
    /// Resolve a language-specific structured member site before ordinary receiver selection.
    #[allow(clippy::too_many_arguments)]
    fn keyed_entry_member_targets(
        &self,
        _service: &crate::analyzer::usages::receiver_query::ReceiverQueryService<'_>,
        _analyzer: &dyn crate::analyzer::IAnalyzer,
        _file: &ProjectFile,
        _source: &str,
        _tree: &tree_sitter::Tree,
        _range: crate::analyzer::Range,
        _ledger: &mut crate::analyzer::usages::receiver_query::ReceiverWorkLedger,
        _cancellation: Option<&crate::CancellationToken>,
    ) -> Option<
        Result<
            crate::analyzer::usages::receiver_query::ReceiverQueryReport,
            crate::analyzer::usages::receiver_query::ReceiverQueryError,
        >,
    > {
        None
    }

    /// Whether this resolver consumes caller-owned selected-operation state
    /// shared by the bounded queries in one receiver request.
    fn reuses_request_scoped_native_points(&self) -> bool {
        false
    }

    /// Select the site for a captured member-target range. Most languages capture the
    /// receiver expression itself, while C# field/indexer matches capture the complete
    /// member-access expression and therefore need containing-site selection.
    fn member_target_input_mode(&self) -> ReceiverSiteInputMode {
        ReceiverSiteInputMode::Expression
    }

    fn resolve_type_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<TypeLookupOutcome>;

    fn resolve_definition_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome>;

    /// Definition projection for callers that cannot request call evidence.
    /// Languages without a distinct projection retain their normal dispatch.
    fn resolve_definition_only_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome> {
        self.resolve_definition_with_call_evidence_bounded(query)
            .map(|(outcome, _)| outcome)
    }

    /// Authority this route's answers carry, including stops.
    fn definition_authority(
        &self,
    ) -> crate::analyzer::usages::get_definition::DefinitionResolutionAuthority {
        crate::analyzer::usages::get_definition::DefinitionResolutionAuthority::Incumbent
    }

    fn resolve_definition_with_call_evidence_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<(
        DefinitionLookupOutcome,
        crate::analyzer::usages::get_definition::CallEvidence,
    )> {
        match self.resolve_definition_bounded(query) {
            BoundedResolution::Complete { value, work } => BoundedResolution::Complete {
                value: (value, Default::default()),
                work,
            },
            BoundedResolution::Exceeded { limit, work } => {
                BoundedResolution::Exceeded { limit, work }
            }
            BoundedResolution::Unavailable { reason, work } => {
                BoundedResolution::Unavailable { reason, work }
            }
            BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn resolve_definition_with_evidence_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<(DefinitionLookupOutcome, Option<ExactExternalCallProof>)> {
        match self.resolve_definition_bounded(query) {
            BoundedResolution::Complete { value, work } => BoundedResolution::Complete {
                value: (value, None),
                work,
            },
            BoundedResolution::Exceeded { limit, work } => {
                BoundedResolution::Exceeded { limit, work }
            }
            BoundedResolution::Unavailable { reason, work } => {
                BoundedResolution::Unavailable { reason, work }
            }
            BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
        }
    }
}

#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct BoundedReceiverQuery<'a> {
    #[doc(hidden)]
    pub analyzer: &'a dyn IAnalyzer,
    #[doc(hidden)]
    pub file: &'a ProjectFile,
    #[doc(hidden)]
    pub source: &'a str,
    #[doc(hidden)]
    pub tree: Option<&'a tree_sitter::Tree>,
    #[doc(hidden)]
    pub site: &'a ResolvedReferenceSite,
    #[doc(hidden)]
    pub budget: ReceiverAnalysisBudget,
    #[doc(hidden)]
    pub cancellation: Option<&'a CancellationToken>,
}

#[doc(hidden)]
pub fn with_bounded_receiver_query<R>(
    query: BoundedReceiverQuery<'_>,
    resolve: impl FnOnce(BoundedReceiverQuery<'_>, QueryToken<'_>) -> R,
) -> R {
    let scope = crate::analyzer::AnalyzerQueryScope::new(query.analyzer);
    resolve(query, scope.token())
}

/// Everything a per-query receiver-facts provider borrows. `'tree` is the prepared tree's
/// lifetime and `'a` the query's; both outlive the boxed provider.
///
/// This context and [`ReceiverFactsFactory`] stayed behind when the rest of the
/// receiver-facts vocabulary lowered to `brokk-bifrost-core`: `analyzer` is a full
/// `IAnalyzer` because the only implementer's provider hands it to
/// `get_definition::js_ts`'s candidate resolvers, which downcast through
/// `resolve_analyzer` (`cached_jsts_index`) and read `IAnalyzer::type_alias_provider`.
/// Narrowing it to `CodeUnitIndex` needs those resolvers relocated first.
#[doc(hidden)]
pub struct ReceiverFactContext<'a, 'tree> {
    #[doc(hidden)]
    pub analyzer: &'a dyn IAnalyzer,
    #[doc(hidden)]
    pub definitions: &'a dyn BoundedDefinitionLookup,
    #[doc(hidden)]
    pub language: Language,
    #[doc(hidden)]
    pub file: &'a ProjectFile,
    #[doc(hidden)]
    pub source: &'a str,
    #[doc(hidden)]
    pub root: tree_sitter::Node<'tree>,
    #[doc(hidden)]
    pub facts: &'a ReceiverFileFacts,
    /// The request's cancellation, polled by long provider walks.
    #[doc(hidden)]
    pub cancellation: Option<&'a brokk_bifrost_core::cancellation::CancellationToken>,
}

/// A language's own receiver analysis, resolving against a syntax index it builds rather
/// than against structural facts. JS/TS is the only implementer today.
#[doc(hidden)]
pub trait ReceiverFactsFactory: Send + Sync {
    fn prepare_file(&self, ctx: &ReceiverFileCtx<'_>) -> ReceiverFileSetup;

    /// One provider per bounded resolution query, never per node: it owns query-local
    /// caches, so its allocation is amortized over every node the query resolves.
    fn make_receiver_facts<'a, 'tree: 'a>(
        &self,
        ctx: ReceiverFactContext<'a, 'tree>,
    ) -> Box<dyn ReceiverFacts<'tree> + 'a>;
}

#[doc(hidden)]
pub struct CandidateCtx<'a> {
    #[doc(hidden)]
    pub analyzer: &'a dyn IAnalyzer,
    #[doc(hidden)]
    pub target: &'a CodeUnit,
    #[doc(hidden)]
    pub cancellation: &'a CancellationToken,
}

/// The file-scoped evidence [`LanguageSupport::single_segment_external_owner`]
/// may consult about one call site (#2598).
///
/// The classification stage already parsed the file to find the call, so the
/// tree and the exact source it was parsed from are handed over rather than
/// re-derived. `callee_start_byte` is the offset of the callee reference
/// itself, which is what a lexically scoped binding question has to be asked
/// at: the same name can be a parameter in one body and a free global three
/// lines later.
#[doc(hidden)]
pub struct ExternalCalleeSite<'a> {
    #[doc(hidden)]
    pub source: &'a str,
    #[doc(hidden)]
    pub tree: &'a tree_sitter::Tree,
    #[doc(hidden)]
    pub callee_start_byte: usize,
    /// File-wide evidence shared by every callee site classified in this file.
    #[doc(hidden)]
    pub file_evidence: &'a ExternalCalleeFileEvidence,
}

/// What [`LanguageSupport::expand_imported_external_callee`] proved about one
/// imported callee spelling.
///
/// The published text and the structured evidence are two spellings of one
/// callee, not two independent facts. A language that only expanded a spelling
/// publishes [`Self::text`]. A language whose resolver selected the callable
/// itself publishes [`Self::proven`], and the exact call proof and the
/// owner/member identity then travel together to the call boundary: a summary
/// is behavior attached to a callable, so text alone must not stand for the
/// declaration the summary describes (#3484).
#[doc(hidden)]
pub struct ImportedExternalCallee {
    /// The canonical callee text the boundary publishes, written with the
    /// language's own separator.
    pub(crate) canonical_callee: String,
    /// The exact declaration-side proof of the selected callable and its
    /// written call shape.
    #[doc(hidden)]
    pub exact_external_call: Option<ExactExternalCallProof>,
    /// The resolver-owned owner/member identity that exact proof names.
    #[doc(hidden)]
    pub external_callee_identity:
        Option<crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity>,
}

impl ImportedExternalCallee {
    #[doc(hidden)]
    /// An expansion whose language proved the callee text but no exact
    /// declaration-side call shape.
    pub fn text(canonical_callee: impl Into<String>) -> Self {
        Self {
            canonical_callee: canonical_callee.into(),
            exact_external_call: None,
            external_callee_identity: None,
        }
    }

    /// An expansion whose language selected the callable itself. The proof and
    /// the identity are two spellings of what it selected, so they are stored
    /// and published together.
    #[doc(hidden)]
    pub fn proven(
        proof: ExactExternalCallProof,
        identity: crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity,
    ) -> Self {
        Self {
            canonical_callee: proof.canonical_callee().to_owned(),
            exact_external_call: Some(proof),
            external_callee_identity: Some(identity),
        }
    }
}

/// The file-wide proofs [`LanguageSupport::single_segment_external_owner`]
/// reuses across one file's callee sites.
///
/// An owner rule can need evidence that walks the whole file: JavaScript must
/// prove the file writes nothing to the member it is about to publish (#3427).
/// Classification runs once per unresolved callee, so a file with many external
/// member calls would otherwise rewalk itself once per call. One value is built
/// per file and handed to each of its sites.
#[derive(Default)]
#[doc(hidden)]
pub struct ExternalCalleeFileEvidence {
    #[doc(hidden)]
    pub js_ts_module_member_writes: brokk_bifrost_js_ts::syntax::JsTsModuleMemberWriteMemo,
}

/// Extra candidate files for one query target, split by how the query's budgets treat them.
///
/// The split is behavior, not bookkeeping. `protected` joins the candidate set before the
/// finder takes its protected snapshot, so both the file-count and the source-byte budget
/// admit those files ahead of everything else. `supplemental` joins after the snapshot and
/// is therefore what either budget drops first -- which is what PHP's composer expansion
/// needs, since a single autoload-visible target pulls in every analyzed PHP file and would
/// otherwise displace the import-graph candidates that are far likelier to hold a usage.
#[derive(Default)]
#[doc(hidden)]
pub struct CandidateAugmentation {
    #[doc(hidden)]
    pub protected: HashSet<ProjectFile>,
    #[doc(hidden)]
    pub supplemental: HashSet<ProjectFile>,
}

impl CandidateAugmentation {
    #[doc(hidden)]
    pub fn protected(files: HashSet<ProjectFile>) -> Self {
        Self {
            protected: files,
            supplemental: HashSet::default(),
        }
    }

    #[doc(hidden)]
    pub fn supplemental(files: HashSet<ProjectFile>) -> Self {
        Self {
            protected: HashSet::default(),
            supplemental: files,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.protected.is_empty() && self.supplemental.is_empty()
    }
}

/// What `target`'s language adds to the default candidate route, or `None` when it adds
/// nothing.
///
/// A cancelled token skips the augmentation and leaves the query holding what it has
/// already accumulated: whether to abandon the query is the caller's decision, taken at the
/// cancellation check it runs next, and the two callers differ on it.
pub(crate) fn candidate_augmentation(ctx: &CandidateCtx<'_>) -> Option<CandidateAugmentation> {
    if ctx.cancellation.is_cancelled() {
        return None;
    }
    let augmentation =
        language_support_for_hook(language_for_target(ctx.target), "candidate_augmentation")?
            .candidate_augmentation(ctx)?;
    (!augmentation.is_empty()).then_some(augmentation)
}

/// The language of the analyzer that analyzes `file`, for a file of an
/// analyzed set: its extension's language, or for a file no extension claims
/// the one language that adopts such files by include inference (#1837). A
/// C++ include fragment such as `frag.inc` belongs to C++, whose structural
/// provider scans it. CLAIMS SEAM: see [`claim_inferring_languages`].
pub fn analyzed_file_language(file: &brokk_bifrost_core::analyzer::ProjectFile) -> Language {
    let language = crate::analyzer::common::language_for_file(file);
    if language != Language::None || !file.has_unclaimed_extension() {
        return language;
    }
    claim_inferring_languages()
        .first()
        .copied()
        .unwrap_or(Language::None)
}

/// The languages whose adapters adopt workspace files that no extension list
/// claims, by resolving their own sources' imports (#1837).
///
/// CLAIMS SEAM. This registry is the single-claimant premise every other part
/// of include-driven inference rests on: `storage_language_key_for_file` hands
/// the unclaimed-extension storage-key namespace to the asking adapter, and
/// `MultiAnalyzer::dispatch_language` routes an unclaimed-extension file to the
/// one language named here. Both are sound only while this list holds at most
/// one entry. Adding a second language means implementing the drop-and-report
/// rule stated on [`crate::analyzer::LanguageAdapter::infer_claimed_files`]:
/// a file two languages claim belongs to neither, and a diagnostic must name
/// both claimants.
#[doc(hidden)]
pub fn claim_inferring_languages() -> &'static [Language] {
    const LANGUAGES: &[Language] = &[Language::Cpp];
    debug_assert!(
        LANGUAGES.len() <= 1,
        "include-driven claim inference has no multi-claimant resolution yet, but the registry \
         lists {LANGUAGES:?}"
    );
    LANGUAGES
}

/// The language implementations linked into this binary.
#[doc(hidden)]
pub struct LanguageTable {
    supports: Box<[&'static dyn LanguageSupport]>,
}

impl LanguageTable {
    /// Construct the complete table for a production binary.
    pub fn complete(supports: Vec<&'static dyn LanguageSupport>) -> Self {
        let table = Self::partial_for_tests(supports);
        let installed: Vec<_> = table
            .supports
            .iter()
            .map(|support| support.knowledge().language())
            .collect();
        let missing: Vec<_> = Language::ANALYZABLE
            .iter()
            .copied()
            .filter(|language| !installed.contains(language))
            .collect();
        assert!(
            missing.is_empty(),
            "invalid language support table: missing {missing:?}, installed {installed:?}"
        );
        table
    }

    /// Construct a test table containing only the implementations available here.
    pub fn partial_for_tests(supports: Vec<&'static dyn LanguageSupport>) -> Self {
        let mut installed = Vec::new();
        let mut duplicates = Vec::new();
        for support in &supports {
            let language = support.knowledge().language();
            assert!(
                language_index(language).is_some(),
                "invalid language support table: unsupported {language:?}"
            );
            if installed.contains(&language) {
                duplicates.push(language);
            }
            installed.push(language);
        }
        assert!(
            duplicates.is_empty(),
            "invalid language support table: duplicates {duplicates:?}, installed {installed:?}"
        );
        Self {
            supports: supports.into_boxed_slice(),
        }
    }

    /// Upcast the same validated implementations for the lower store boundary.
    #[doc(hidden)]
    pub fn store_supports(&self) -> crate::analyzer::store::StoreLanguageTable {
        let mut table: crate::analyzer::store::StoreLanguageTable =
            [None; Language::ANALYZABLE.len()];
        for &support in &self.supports {
            let language = support.knowledge().language();
            let index = language_index(language).expect("validated language support");
            table[index] = Some(support as &dyn crate::analyzer::store::StoreLanguageSupport);
        }
        table
    }
}

// Production binaries link only the tools definition, complete by construction;
// cfg(test) stubs cannot reach a production binary.
unsafe extern "Rust" {
    safe fn __brokk_bifrost_language_supports_v1() -> &'static LanguageTable;
}

static LANGUAGE_SUPPORT: std::sync::OnceLock<
    [Option<&'static dyn LanguageSupport>; Language::ANALYZABLE.len()],
> = std::sync::OnceLock::new();

use crate::analyzer::store::language_support::language_index;

#[doc(hidden)]
pub fn language_support(language: Language) -> Option<&'static dyn LanguageSupport> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(support) = neutral_fixture::support(language) {
        return Some(support);
    }
    let index = language_index(language)?;
    let table = LANGUAGE_SUPPORT.get_or_init(|| {
        let mut table = [None; Language::ANALYZABLE.len()];
        for &support in &__brokk_bifrost_language_supports_v1().supports {
            let language = support.knowledge().language();
            let index = language_index(language).expect("validated language support");
            table[index] = Some(support);
        }
        table
    });
    table[index]
}

/// Resolve hook support, distinguishing an absent language from default hooks.
#[doc(hidden)]
pub fn language_support_for_hook(
    language: crate::analyzer::Language,
    hook: &str,
) -> Option<&'static dyn LanguageSupport> {
    if language == crate::analyzer::Language::None {
        return None;
    }
    Some(
        language_support(language)
            .unwrap_or_else(|| panic!("unregistered language {language:?} for hook {hook}")),
    )
}

/// Whether an omission keeps a listing from proving the inventory of source
/// files of `language` complete: the omission can hide a source of any language
/// (a directory the listing did not enter, an unreadable path, an unknown
/// cause), or it names a path this language's own files could live at (a file
/// symlink or a file a bounded image left out). A proof that belongs to one
/// language (the Rust listing certificate, a delegate's listing proof, the C#
/// guard) asks this question; [`omission_hides_workspace_source`] is its
/// workspace-level counterpart.
#[doc(hidden)]
pub fn omission_hides_source(
    language: Language,
    omission: &brokk_bifrost_core::analyzer::project::WorkspaceFileOmission,
) -> bool {
    brokk_bifrost_core::analyzer::project::omission_may_hide_source(omission.reason)
        || language_support(language).is_some_and(|support| support.is_listing_path(&omission.path))
}

/// Whether an omission keeps the whole-workspace source inventory from being
/// complete, given the languages the workspace holds (`present`). The inventory
/// spans every language, so an omitted file of ANY analyzable language is a
/// source the listing hid, present or not: a `.js` link in a TypeScript
/// workspace is a JavaScript source. A present language can additionally adopt
/// paths `Language::from_path` does not classify (C++ adopts files by include),
/// which its `is_listing_path` states, so that adoption applies only when the
/// language is present. The inventory and the identity fold read this one rule.
#[doc(hidden)]
pub fn omission_hides_workspace_source(
    present: impl IntoIterator<Item = Language>,
    omission: &brokk_bifrost_core::analyzer::project::WorkspaceFileOmission,
) -> bool {
    brokk_bifrost_core::analyzer::project::omission_may_hide_source(omission.reason)
        || Language::from_path(&omission.path) != Language::None
        || present.into_iter().any(|language| {
            language_support(language)
                .is_some_and(|support| support.is_listing_path(&omission.path))
        })
}

/// Whether `language` covers a known-path listing omission in a workspace
/// holding `present` languages: its listing rule claims the path, and the
/// language either owns the path by extension or is present (an adopting
/// language such as C++ claims arbitrary unclaimed paths only when present).
/// This is the per-language form of [`omission_hides_workspace_source`].
#[doc(hidden)]
pub fn omission_covers_workspace_language(
    language: Language,
    omission: &brokk_bifrost_core::analyzer::project::WorkspaceFileOmission,
    present: &std::collections::BTreeSet<Language>,
) -> bool {
    omission_hides_source(language, omission)
        && (Language::from_path(&omission.path) == language || present.contains(&language))
}

/// Whether a known-path listing omission is an input of some covering
/// language other than one of that language's own source files: a build or
/// project input (a C# MSBuild file, a Cargo manifest) or a path an adopting
/// language would take in through an include. Such an input can change which
/// sources a compilation holds or how they read, so its absence can change
/// rows of files anywhere in that language, not only at its own path.
#[doc(hidden)]
pub fn omission_is_language_wide_input(
    omission: &brokk_bifrost_core::analyzer::project::WorkspaceFileOmission,
    present: &std::collections::BTreeSet<Language>,
) -> bool {
    let by_path = Language::from_path(&omission.path);
    Language::ANALYZABLE.iter().copied().any(|language| {
        language != by_path && omission_covers_workspace_language(language, omission, present)
    })
}

/// A directory-link path can only be scoped when its language resolver
/// propagates refusal for a probe through the link. Scoped file sets refuse
/// omitted directory-link paths, but live and language-specific probes can
/// still lose refusal (#20799, #20800, #20801). Once those gaps are fixed,
/// this withholding can narrow back to per-path scoping.
pub fn omission_is_language_wide_for_hiding_source(
    omission: &brokk_bifrost_core::analyzer::project::WorkspaceFileOmission,
    via_symlink_dir: Option<&std::path::Path>,
    present: &std::collections::BTreeSet<Language>,
) -> bool {
    omission_is_language_wide_input(omission, present) || via_symlink_dir.is_some()
}

/// Whether a known-path listing omission names only native configuration
/// metadata for the languages the live selection holds: every present language
/// that claims the path reads it through the root build authority, and no
/// present language could treat it as source or an adopted input. The live
/// `--sources` subset drops such a supplied-but-unselected row; a revision
/// image keeps the row because its build authority cannot be assumed to serve
/// an omitted link.
#[doc(hidden)]
pub fn omission_is_native_build_input(
    omission: &brokk_bifrost_core::analyzer::project::WorkspaceFileOmission,
    present: &std::collections::BTreeSet<Language>,
) -> bool {
    !brokk_bifrost_core::analyzer::project::omission_may_hide_source(omission.reason)
        && present
            .iter()
            .copied()
            .filter(|&language| {
                language != Language::from_path(&omission.path)
                    && omission_covers_workspace_language(language, omission, present)
            })
            .all(|language| {
                crate::analyzer::store::WorkspaceConfigurationInput::is_native_input(
                    language,
                    &omission.path,
                )
            })
}

#[doc(hidden)]
pub use crate::analyzer::semantic::languages::{
    calls_external_declarations_of, language_knowledge,
};

/// Whether resolving a member selection decides if it is a call.
pub fn has_resolution_decided_applications(language: Language) -> bool {
    language_knowledge(language)
        .is_some_and(|knowledge| knowledge.has_resolution_decided_applications())
}

const ANALYZABLE_LANGUAGES: &[Language] = &[
    Language::Java,
    Language::Go,
    Language::Cpp,
    Language::JavaScript,
    Language::TypeScript,
    Language::Python,
    Language::Rust,
    Language::Php,
    Language::Scala,
    Language::CSharp,
    Language::Ruby,
    Language::Kotlin,
];

pub(crate) fn selected_external_inventory_providers(
    analyzer: &dyn IAnalyzer,
    models: &crate::analyzer::semantic_model::ResolvedActiveSemanticModels,
) -> Result<Vec<String>, brokk_bifrost_resolution_api::operation::services::ExternalInventoryStop> {
    let mut providers = Vec::new();
    for support in ANALYZABLE_LANGUAGES
        .iter()
        .filter_map(|&language| language_support(language))
    {
        providers.extend(support.external_inventory_providers(analyzer, models)?);
    }
    providers.sort_unstable();
    providers.dedup();
    Ok(providers)
}

/// Every build ecosystem that can derive project topology (#2448), in a stable
/// order.
///
/// Assembly, like `language_support` above: a provider knows one build model
/// and nothing outside its own module dispatches over build ecosystems. The
/// registry is keyed by ecosystem rather than by [`Language`] because one
/// build model serves several languages -- Java, Kotlin, and Scala share the
/// Maven reactor -- and because a workspace can carry build metadata for a
/// language it has no sources in yet.
fn build_model_providers() -> impl Iterator<Item = &'static dyn BuildModelProvider> {
    // Java support registers the shared JVM model once for all JVM languages.
    ANALYZABLE_LANGUAGES
        .iter()
        .filter_map(|&language| language_support(language))
        .filter_map(|support| support.build_model_provider())
}

/// One build ecosystem's reader of its own build files.
///
/// A provider is the only code that knows what its build files mean, so it
/// alone decides which axes it answers and what justifies each row. The
/// registry that names the providers is `build_model_providers`; nothing
/// else dispatches over ecosystems. The trait lives here rather than with the
/// topology vocabulary in `crate::analyzer::topology` because a provider reads
/// the analyzer, and the vocabulary sits below the analyzer in the crate
/// layering (#4452).
#[doc(hidden)]
pub trait BuildModelProvider: Send + Sync {
    fn provider(&self) -> TopologyProvider;
    /// The axes this provider answers from build evidence.
    fn support(&self) -> &'static TopologySupport;

    /// Read this workspace's build files. Must not run a build tool or open a
    /// network connection: a topology row is derived from checked-in build
    /// metadata alone, or from the analyzer's stored rows over it.
    ///
    /// `None` means the workspace holds neither a build file nor a source file
    /// of this ecosystem, so this build model has nothing to own and its
    /// absence is not missing evidence. A workspace with sources of the
    /// ecosystem and no readable build answers `Some` incomplete.
    fn topology(&self, analyzer: &dyn IAnalyzer) -> Option<WorkspaceTopology>;
}

/// The topology of the analyzed workspace as every registered build model
/// that applies to it declares it ([`WorkspaceTopology::fold`]).
pub fn workspace_topology(analyzer: &dyn IAnalyzer) -> WorkspaceTopology {
    WorkspaceTopology::fold_providers(build_model_providers().filter_map(|provider| {
        provider
            .topology(analyzer)
            .map(|topology| (provider.provider(), provider.support(), topology))
    }))
}

pub use brokk_bifrost_store_api::registry_vocabulary::{
    ModeledExternalPackageIdentity, TypeComponentProjection, TypeComponentSelection,
};

/// Implementations actually linked into this binary, including partial test tables.
#[doc(hidden)]
pub fn registered_language_supports() -> impl Iterator<Item = &'static dyn LanguageSupport> {
    __brokk_bifrost_language_supports_v1()
        .supports
        .iter()
        .copied()
}

/// Neutral hook support scoped to a shared-algorithm test's fixture.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod neutral_fixture {
    use super::*;
    use std::cell::RefCell;
    enum FixtureSupport {
        Neutral(Vec<Language>),
        Language(&'static dyn LanguageSupport),
    }
    thread_local! {
        static OVERLAYS: RefCell<Vec<FixtureSupport>> = const { RefCell::new(Vec::new()) };
    }
    struct NeutralFakeLanguageSupport;
    impl brokk_bifrost_store::analyzer::store::StoreLanguageSupport for NeutralFakeLanguageSupport {}
    impl LanguageSupport for NeutralFakeLanguageSupport {
        fn build_analyzer(
            &self,
            _project: Arc<dyn crate::analyzer::Project>,
            _config: crate::analyzer::AnalyzerConfig,
            _store_context: crate::analyzer::AnalyzerStoreContext,
            _progress: Option<crate::analyzer::BuildProgress>,
        ) -> Result<
            crate::analyzer::multi_analyzer::AnalyzerDelegate,
            brokk_bifrost_store_api::error::StoreError,
        > {
            unimplemented!("neutral rules fixtures do not build analyzers")
        }
        fn forward_query_provider<'a>(
            &self,
            _analyzer: &'a dyn IAnalyzer,
        ) -> Option<&'a dyn ForwardQueryProvider> {
            None
        }
        fn declaration_ranges_limited(
            &self,
            _analyzer: &dyn IAnalyzer,
            _unit: &CodeUnit,
            _limit: usize,
        ) -> Option<LimitedQueryRows<Range>> {
            None
        }
        fn knowledge(&self) -> &'static dyn LanguageKnowledge {
            unimplemented!("neutral rules fixtures do not supply language knowledge")
        }
        fn ecosystem(&self) -> UsageEcosystem {
            UsageEcosystem::Unknown
        }
        fn reference_usage_strategy(&self) -> &'static dyn GraphUsageAnalyzer {
            unimplemented!("neutral rules fixtures do not supply usage strategies")
        }
        fn reference_graph_backend(&self) -> LanguageGraphBackend {
            unimplemented!("neutral rules fixtures do not supply graph backends")
        }
    }
    pub struct NeutralRulesFixture {
        depth: usize,
        _store: brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::NeutralRulesFixture,
    }
    pub fn neutral_rules_fixture(languages: &[Language]) -> NeutralRulesFixture {
        let store =
            brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(
                languages,
            );
        let depth = OVERLAYS.with(|overlays| {
            let mut overlays = overlays.borrow_mut();
            overlays.push(FixtureSupport::Neutral(languages.to_vec()));
            overlays.len()
        });
        NeutralRulesFixture {
            depth,
            _store: store,
        }
    }
    /// A hand-written language fake with its own grammar-level knowledge.
    pub fn language_rules_fixture(support: &'static dyn LanguageSupport) -> NeutralRulesFixture {
        let store =
            brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
                support.knowledge().language(),
            ]);
        let depth = OVERLAYS.with(|overlays| {
            let mut overlays = overlays.borrow_mut();
            overlays.push(FixtureSupport::Language(support));
            overlays.len()
        });
        NeutralRulesFixture {
            depth,
            _store: store,
        }
    }
    impl Drop for NeutralRulesFixture {
        fn drop(&mut self) {
            OVERLAYS.with(|overlays| {
                let mut overlays = overlays.borrow_mut();
                assert_eq!(
                    overlays.len(),
                    self.depth,
                    "neutral fixture guards must drop in nesting order"
                );
                overlays.pop().expect("live neutral fixture overlay");
            });
        }
    }
    pub(super) fn support(language: Language) -> Option<&'static dyn LanguageSupport> {
        OVERLAYS.with(|overlays| {
            overlays
                .borrow()
                .iter()
                .rev()
                .find_map(|support| match support {
                    FixtureSupport::Neutral(languages) if languages.contains(&language) => {
                        Some(&NeutralFakeLanguageSupport as &dyn LanguageSupport)
                    }
                    FixtureSupport::Language(support)
                        if support.knowledge().language() == language =>
                    {
                        Some(*support)
                    }
                    _ => None,
                })
        })
    }
}
