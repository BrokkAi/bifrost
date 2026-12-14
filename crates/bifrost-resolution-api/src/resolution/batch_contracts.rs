use super::candidate_admission::{endpoint_is_balanced, identity_path};
use super::completion_ledger::*;
use super::completion_reasons::*;
use super::fact_source::{DeclarationAccessDecision, DeclarationAccessRow, SelectedTypedRow};
use super::local_identity::{ResolutionSemanticIdentity, SelectedResolutionMountOrdinal};
use super::model::*;
use super::query_dto::ResolutionQuery;
use super::query_dto::cancelled_completion;
use super::typed_lowering_dto::LoweredMemberOwnerProperty;
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use brokk_bifrost_core::hash::{HashMap, HashSet, map_with_capacity};
use brokk_bifrost_core::{CancellationToken, analyzer::Language};
use brokk_bifrost_store_api::error::{Result as StoreResult, StoreError};
use std::collections::{BTreeMap, BTreeSet};

use super::model::{BindingFragmentId, BindingNodeId, PartialPathId, SemanticId};
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionCallableReceiverOrigin, ResolutionNamespace, ResolutionSiteId, ResolutionSiteKind,
};

/// Immutable source-local identity and syntax for one reference occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FactReferenceSiteMetadata {
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
    site_kind: ResolutionSiteKind,
    start_byte: usize,
    end_byte: usize,
    unqualified: bool,
    reference_owner: Option<Option<SemanticId>>,
    go_spelling_namespace: Option<ResolutionNamespace>,
    go_package_qualifier: bool,
    callable_receiver_origin: Option<ResolutionCallableReceiverOrigin>,
}

impl FactReferenceSiteMetadata {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        site: ResolutionSiteId,
        namespace: ResolutionNamespace,
        site_kind: ResolutionSiteKind,
        start_byte: usize,
        end_byte: usize,
        unqualified: bool,
        reference_owner: Option<Option<SemanticId>>,
        callable_receiver_origin: Option<ResolutionCallableReceiverOrigin>,
    ) -> Self {
        assert!(
            start_byte <= end_byte,
            "reference site range must be ordered"
        );
        assert!(
            site_kind.permits_receiver_origin(callable_receiver_origin),
            "convention reference cannot have a super receiver"
        );
        assert!(
            callable_receiver_origin.is_none_or(|origin| {
                origin.is_reference_valid(namespace, site_kind, unqualified)
            }),
            "receiver origin requires a callable or field reference with matching qualification: {namespace:?}, {site_kind:?}, unqualified={unqualified}"
        );
        Self {
            site,
            namespace,
            site_kind,
            start_byte,
            end_byte,
            unqualified,
            reference_owner,
            go_spelling_namespace: None,
            go_package_qualifier: false,
            callable_receiver_origin,
        }
    }

    /// Fixture constructor for language hooks that classify reference
    /// metadata; production metadata comes only from recorded source rows.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_hook_test(
        namespace: ResolutionNamespace,
        site_kind: ResolutionSiteKind,
        unqualified: bool,
        callable_receiver_origin: Option<ResolutionCallableReceiverOrigin>,
    ) -> Self {
        Self::new(
            ResolutionSiteId::new(1),
            namespace,
            site_kind,
            0,
            1,
            unqualified,
            None,
            callable_receiver_origin,
        )
    }

    /// The requested namespace for a source-owned Go spelling-scope lookup.
    pub const fn go_spelling_namespace(self) -> Option<ResolutionNamespace> {
        self.go_spelling_namespace
    }

    pub fn with_go_spelling_namespace(mut self, namespace: Option<ResolutionNamespace>) -> Self {
        if let Some(namespace) = namespace {
            assert!(
                self.unqualified,
                "Go spelling admission requires a lexical reference"
            );
            assert!(matches!(
                namespace,
                ResolutionNamespace::Type
                    | ResolutionNamespace::Value
                    | ResolutionNamespace::Callable
                    | ResolutionNamespace::TypeOrValue
            ));
            assert_eq!(
                namespace, self.namespace,
                "Go spelling request must retain its source namespace"
            );
        }
        assert!(!self.go_package_qualifier || namespace == Some(ResolutionNamespace::TypeOrValue));
        self.go_spelling_namespace = namespace;
        self
    }

    /// True only for a positioned prefix linked by a structured Go root reference.
    pub const fn go_package_qualifier(self) -> bool {
        self.go_package_qualifier
    }

    pub fn with_go_package_qualifier(mut self, qualifier: bool) -> Self {
        assert!(!qualifier || self.go_spelling_namespace == Some(ResolutionNamespace::TypeOrValue));
        self.go_package_qualifier = qualifier;
        self
    }

    pub const fn site(self) -> ResolutionSiteId {
        self.site
    }

    pub const fn namespace(self) -> ResolutionNamespace {
        self.namespace
    }

    pub const fn site_kind(self) -> ResolutionSiteKind {
        self.site_kind
    }

    pub const fn is_callable_reference(self) -> bool {
        matches!(self.namespace, ResolutionNamespace::Callable)
            || matches!(self.site_kind, ResolutionSiteKind::CallableReference)
    }

    pub const fn start_byte(self) -> usize {
        self.start_byte
    }

    pub const fn end_byte(self) -> usize {
        self.end_byte
    }

    pub const fn unqualified(self) -> bool {
        self.unqualified
    }

    /// The source declaration containing this reference occurrence.
    ///
    /// `None` means the producer did not publish ownership. `Some(None)`
    /// explicitly names the file root, while `Some(Some(_))` names the
    /// containing declaration.
    pub const fn reference_owner(self) -> Option<Option<SemanticId>> {
        self.reference_owner
    }

    /// The producer's receiver identity for a callable or value member reference.
    pub const fn receiver_origin(self) -> Option<ResolutionCallableReceiverOrigin> {
        self.callable_receiver_origin
    }

    /// Receiver identity only when this site is a terminal callable reference.
    pub const fn callable_receiver_origin(self) -> Option<ResolutionCallableReceiverOrigin> {
        if matches!(self.namespace, ResolutionNamespace::Callable)
            && matches!(
                self.site_kind,
                ResolutionSiteKind::CallableReference
                    | ResolutionSiteKind::MemberReference
                    | ResolutionSiteKind::ConventionReference
            )
        {
            self.receiver_origin()
        } else {
            None
        }
    }
}

/// One reference's keyed lexical path endpoints in its selected fragment.
///
/// The path source returns local declaration identities and whether any path
/// reaches the universal root. Language code decides what a root demand means;
/// this read does not hydrate paths or retain them beyond the query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceLocalPathEvidence {
    metadata: FactReferenceSiteMetadata,
    local_definitions: Box<[SemanticId]>,
    definition_endpoints: Box<[(SemanticId, BindingNodeId)]>,
    /// Prefix bindings whose declaration ended before the candidate site.
    prefix_local_definitions: Box<[SemanticId]>,
    prefix_scope_spellings: Box<[(u32, String)]>,
    scope_endpoints: Box<[u32]>,
    lexical_scopes: Box<[(BindingNodeId, u32)]>,
    ordered_checkpoint_ancestry: Box<[(BindingNodeId, u32)]>,
    reaches_root: bool,
    reaches_package_root_scope: bool,
    local_bindings_certified: bool,
}

impl ReferenceLocalPathEvidence {
    pub fn new(
        metadata: FactReferenceSiteMetadata,
        local_definitions: Vec<SemanticId>,
        prefix_local_definitions: Vec<SemanticId>,
        prefix_scope_spellings: Vec<(u32, String)>,
        scope_endpoints: Vec<u32>,
        reaches_root: bool,
        reaches_package_root_scope: bool,
    ) -> Self {
        Self {
            metadata,
            local_definitions: local_definitions.into_boxed_slice(),
            definition_endpoints: Box::new([]),
            prefix_local_definitions: prefix_local_definitions.into_boxed_slice(),
            prefix_scope_spellings: prefix_scope_spellings.into_boxed_slice(),
            scope_endpoints: scope_endpoints.into_boxed_slice(),
            lexical_scopes: Box::new([]),
            ordered_checkpoint_ancestry: Box::new([]),
            reaches_root,
            reaches_package_root_scope,
            local_bindings_certified: true,
        }
    }

    pub fn with_local_bindings_certified(mut self, certified: bool) -> Self {
        self.local_bindings_certified = certified;
        self
    }

    pub fn with_definition_endpoints(
        mut self,
        endpoints: Vec<(SemanticId, BindingNodeId)>,
    ) -> Self {
        self.definition_endpoints = endpoints.into_boxed_slice();
        self
    }

    pub fn definition_endpoints(&self) -> &[(SemanticId, BindingNodeId)] {
        &self.definition_endpoints
    }

    pub fn with_lexical_scopes(mut self, scopes: Vec<(BindingNodeId, u32)>) -> Self {
        self.lexical_scopes = scopes.into_boxed_slice();
        self
    }

    pub fn lexical_scopes(&self) -> &[(BindingNodeId, u32)] {
        &self.lexical_scopes
    }

    pub fn with_ordered_checkpoint_ancestry(mut self, ancestry: Vec<(BindingNodeId, u32)>) -> Self {
        self.ordered_checkpoint_ancestry = ancestry.into_boxed_slice();
        self
    }

    pub fn ordered_checkpoint_ancestry(&self) -> &[(BindingNodeId, u32)] {
        &self.ordered_checkpoint_ancestry
    }

    /// The binding endpoint and its outward source chain. A missing endpoint
    /// or branching walk cannot prove lexical shadowing.
    pub fn binding_scope_coordinate(
        &self,
        endpoint: BindingNodeId,
    ) -> Option<super::precedence::BindingScopeCoordinate> {
        let chain = self.ordered_checkpoint_ancestry();
        let position = chain.iter().position(|(node, _)| *node == endpoint)?;
        if chain
            .windows(2)
            .any(|pair| pair[0].1 == pair[1].1 && pair[0].0 != pair[1].0)
        {
            return None;
        }
        Some(super::precedence::BindingScopeCoordinate {
            endpoint,
            outward: chain[position + 1..]
                .iter()
                .map(|(node, _)| *node)
                .collect(),
        })
    }

    pub const fn local_bindings_certified(&self) -> bool {
        self.local_bindings_certified
    }

    pub const fn metadata(&self) -> FactReferenceSiteMetadata {
        self.metadata
    }

    pub fn local_definitions(&self) -> &[SemanticId] {
        &self.local_definitions
    }

    pub fn prefix_local_definitions(&self) -> &[SemanticId] {
        &self.prefix_local_definitions
    }

    pub fn prefix_scope_spellings(&self) -> &[(u32, String)] {
        &self.prefix_scope_spellings
    }

    pub fn scope_endpoints(&self) -> &[u32] {
        &self.scope_endpoints
    }

    pub const fn reaches_root(&self) -> bool {
        self.reaches_root
    }

    /// Whether this reference's structured lexical path reaches the root
    /// scope recorded for its package-level references in this blob.
    pub const fn reaches_package_root_scope(&self) -> bool {
        self.reaches_package_root_scope
    }
}

/// Stable candidate key used across match and hydration phases.
///
/// `PartialPathId` is producer-global today. Retaining the owning fragment in
/// this identity makes the file-major access pattern explicit and prevents a
/// future SQL row number from becoming part of the semantic identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CandidatePathIdentity {
    fragment: BindingFragmentId,
    path: PartialPathId,
}

impl CandidatePathIdentity {
    pub const fn new(fragment: BindingFragmentId, path: PartialPathId) -> Self {
        Self { fragment, path }
    }

    pub const fn fragment(self) -> BindingFragmentId {
        self.fragment
    }

    pub const fn path(self) -> PartialPathId {
        self.path
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceSeed {
    language: brokk_bifrost_core::analyzer::Language,
    fragment: BindingFragmentId,
    query: ResolutionQuery,
    node: BindingNodeId,
    site_metadata: Option<FactReferenceSiteMetadata>,
    prefix_reference: Option<Option<SemanticId>>,
    completion: ResolutionCompletion,
}

/// One exact forward seed lookup result for a caller-owned query ordinal.
///
/// `None` is selected-context negative evidence only when the enclosing
/// [`ReferenceSeedReadOutcome`] is exhausted. Keeping the query beside the
/// optional seed lets the caller validate the full request/result bijection
/// before it groups affirmative seeds by their owning fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchReferenceSeed {
    request_ordinal: usize,
    query: ResolutionQuery,
    seed: Option<ReferenceSeed>,
}

impl BatchReferenceSeed {
    pub fn new(
        request_ordinal: usize,
        query: ResolutionQuery,
        seed: Option<ReferenceSeed>,
    ) -> Self {
        if let Some(seed) = &seed {
            assert_eq!(
                seed.query(),
                query,
                "a batch reference seed must answer its exact input query"
            );
        }
        Self {
            request_ordinal,
            query,
            seed,
        }
    }

    pub const fn request_ordinal(&self) -> usize {
        self.request_ordinal
    }

    pub const fn query(&self) -> ResolutionQuery {
        self.query
    }

    pub const fn seed(&self) -> Option<&ReferenceSeed> {
        self.seed.as_ref()
    }

    pub fn into_seed(self) -> Option<ReferenceSeed> {
        self.seed
    }
}

/// Whether one bounded plural forward-seed read proved its full relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceSeedReadTerminal {
    /// Every input query has exactly one affirmative or absent outcome.
    Exhausted,
    /// Cancellation won before atomic publication; no outcome row is usable.
    Cancelled,
}

/// Atomic result of one bounded plural forward-seed read.
///
/// On success, `rows` is the exact input-ordinal bijection and each affirmative
/// row owns its semantic completion. The aggregate evidence is therefore
/// neutral. On cancellation, `rows` is empty and `evidence` retains every
/// fully decoded source completion (or decoded child prefix) without adding a
/// second `Cancelled` operand. The explicit terminal carries that operational
/// fact, and the evaluator adds its ordinary cancellation reason once at its
/// publication boundary. This preserves a sole source completion box exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceSeedReadOutcome {
    rows: Box<[BatchReferenceSeed]>,
    terminal: ReferenceSeedReadTerminal,
    evidence: ResolutionCompletion,
}

impl ReferenceSeedReadOutcome {
    pub fn exhausted(rows: impl Into<Box<[BatchReferenceSeed]>>) -> Self {
        let rows = rows.into();
        for (request_ordinal, row) in rows.iter().enumerate() {
            assert_eq!(
                row.request_ordinal, request_ordinal,
                "exhausted reference seed rows must preserve every input ordinal"
            );
        }
        Self {
            rows,
            terminal: ReferenceSeedReadTerminal::Exhausted,
            evidence: ResolutionCompletion::Complete,
        }
    }

    pub fn cancelled(evidence: ResolutionCompletion) -> Self {
        Self {
            rows: Box::new([]),
            terminal: ReferenceSeedReadTerminal::Cancelled,
            evidence,
        }
    }

    pub fn rows(&self) -> &[BatchReferenceSeed] {
        &self.rows
    }

    pub const fn terminal(&self) -> ReferenceSeedReadTerminal {
        self.terminal
    }

    pub const fn evidence(&self) -> &ResolutionCompletion {
        &self.evidence
    }

    pub const fn is_exhausted(&self) -> bool {
        matches!(self.terminal, ReferenceSeedReadTerminal::Exhausted)
    }

    pub const fn is_cancelled(&self) -> bool {
        matches!(self.terminal, ReferenceSeedReadTerminal::Cancelled)
    }

    pub fn into_parts(
        self,
    ) -> (
        Box<[BatchReferenceSeed]>,
        ReferenceSeedReadTerminal,
        ResolutionCompletion,
    ) {
        (self.rows, self.terminal, self.evidence)
    }
}

impl ReferenceSeed {
    pub const fn new(
        fragment: BindingFragmentId,
        query: ResolutionQuery,
        node: BindingNodeId,
        completion: ResolutionCompletion,
    ) -> Self {
        Self::new_with_site_metadata(fragment, query, node, None, completion)
    }

    pub const fn new_with_site_metadata(
        fragment: BindingFragmentId,
        query: ResolutionQuery,
        node: BindingNodeId,
        site_metadata: Option<FactReferenceSiteMetadata>,
        completion: ResolutionCompletion,
    ) -> Self {
        Self {
            language: brokk_bifrost_core::analyzer::Language::None,
            fragment,
            query,
            node,
            site_metadata,
            prefix_reference: None,
            completion,
        }
    }

    /// Selected mount metadata, retained without another reader request.
    pub const fn with_language(mut self, language: brokk_bifrost_core::analyzer::Language) -> Self {
        self.language = language;
        self
    }

    pub const fn language(&self) -> brokk_bifrost_core::analyzer::Language {
        self.language
    }

    pub const fn fragment(&self) -> BindingFragmentId {
        self.fragment
    }

    pub const fn query(&self) -> ResolutionQuery {
        self.query
    }

    pub const fn reference(&self) -> SemanticId {
        self.query.reference()
    }

    pub const fn node(&self) -> BindingNodeId {
        self.node
    }

    pub const fn site_metadata(&self) -> Option<FactReferenceSiteMetadata> {
        self.site_metadata
    }

    pub const fn prefix_reference(&self) -> Option<Option<SemanticId>> {
        self.prefix_reference
    }

    pub const fn with_prefix_reference(
        mut self,
        prefix_reference: Option<Option<SemanticId>>,
    ) -> Self {
        self.prefix_reference = prefix_reference;
        self
    }

    /// The source declaration containing this reference occurrence.
    ///
    /// The outer option is `None` when the producer did not publish source
    /// ownership. `Some(None)` explicitly means the reference is outside any
    /// declaration, while `Some(Some(_))` names its containing definition.
    pub const fn reference_owner(&self) -> Option<Option<SemanticId>> {
        match self.site_metadata {
            Some(metadata) => metadata.reference_owner(),
            None => None,
        }
    }

    /// The source-syntax route that supplied a callable receiver.
    ///
    /// `None` means the producer did not publish receiver-origin metadata or
    /// this occurrence is not a callable reference. The origin is descriptive
    /// syntax only; selected binding and type facts determine whether an
    /// explicit expression denotes a type or a runtime value.
    pub const fn callable_receiver_origin(&self) -> Option<ResolutionCallableReceiverOrigin> {
        match self.site_metadata {
            Some(metadata) => metadata.callable_receiver_origin(),
            None => None,
        }
    }

    pub const fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }

    pub fn clone_with_poll<P>(&self, cancelled: &mut P) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        Some(Self {
            language: self.language,
            fragment: self.fragment,
            query: self.query,
            node: self.node,
            site_metadata: self.site_metadata,
            prefix_reference: self.prefix_reference,
            completion: clone_completion_with_poll(&self.completion, cancelled)?,
        })
    }
}

/// The identity of a transient starting alternative. Neither variant enters
/// a result or a fragment catalog; equality only orders this request's seeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeededPathKey {
    Derivation(DerivationKey),
    Identity {
        fragment: BindingFragmentId,
        reference: SemanticId,
        node: BindingNodeId,
    },
}

impl From<DerivationKey> for SeededPathKey {
    fn from(key: DerivationKey) -> Self {
        Self::Derivation(key)
    }
}

impl std::fmt::Display for SeededPathKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

/// One operation-local starting path for qualified or member lookup.
///
/// The typed key deduplicates alternatives only within this request. It is
/// never looked up in, hydrated from, or persisted to the fragment source.
/// Distinct alternatives need distinct keys; reusing one is accepted only
/// when it names the same path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeededPartialPath {
    key: SeededPathKey,
    path: PartialPath,
}

impl SeededPartialPath {
    pub fn new_with_poll<P>(
        key: impl Into<SeededPathKey>,
        path: PartialPath,
        cancelled: &mut P,
    ) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        Some(Self {
            key: key.into(),
            path: path.canonicalized_observations_with_poll(cancelled)?,
        })
    }

    pub const fn key(&self) -> SeededPathKey {
        self.key
    }

    pub const fn path(&self) -> &PartialPath {
        &self.path
    }
}

/// One source-issued reference plus all transient starting alternatives.
///
/// Construction closes the semantic contract before the engine sees the
/// request: every alternative begins at the source-issued reference node with
/// balanced stacks, and every path carries both its own and the source seed's
/// completeness evidence. Input order and repeated identical rows cannot
/// affect stitching order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeededReferenceRequest {
    seed: ReferenceSeed,
    alternatives: Box<[SeededPartialPath]>,
}

impl SeededReferenceRequest {
    pub fn new_with_poll<P>(
        seed: ReferenceSeed,
        alternatives: impl IntoIterator<Item = SeededPartialPath>,
        cancelled: &mut P,
    ) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        let mut canonical = BTreeMap::<SeededPathKey, SeededPartialPath>::new();
        let mut alternative_count = 0_usize;
        for mut alternative in alternatives {
            if cancelled() {
                return None;
            }
            alternative_count = alternative_count
                .checked_add(1)
                .expect("seeded alternative count must fit usize");
            assert_eq!(
                alternative.path().start().node(),
                seed.node(),
                "seeded path {} starts at {}, not source-issued reference node {}: {:?}",
                alternative.key(),
                alternative.path().start().node(),
                seed.node(),
                alternative.path()
            );
            assert!(
                endpoint_is_balanced(alternative.path().start()),
                "seeded path {} must start with balanced stacks: {:?}",
                alternative.key(),
                alternative.path().start()
            );
            alternative.path = alternative
                .path
                .with_seed_completion_with_poll(seed.completion(), cancelled)?;
            if let Some(existing) = canonical.get(&alternative.key()) {
                let equal = existing
                    .path()
                    .equals_with_poll(alternative.path(), cancelled)?;
                assert!(
                    equal,
                    "seeded path identity {} names conflicting canonical paths: {:?} and {:?}",
                    alternative.key(),
                    existing,
                    alternative
                );
            } else {
                canonical.insert(alternative.key(), alternative);
            }
        }
        assert!(
            alternative_count > 0,
            "a seeded reference request requires at least one alternative"
        );
        let mut alternatives = Vec::with_capacity(canonical.len());
        while let Some((_, alternative)) = canonical.pop_first() {
            if cancelled() {
                return None;
            }
            alternatives.push(alternative);
        }
        Some(Self {
            seed,
            alternatives: alternatives.into_boxed_slice(),
        })
    }

    pub fn equals_with_poll<P>(&self, other: &Self, cancelled: &mut P) -> Option<bool>
    where
        P: FnMut() -> bool,
    {
        if cancelled() {
            return None;
        }
        if self.seed.fragment != other.seed.fragment
            || self.seed.query != other.seed.query
            || self.seed.node != other.seed.node
            || self.seed.site_metadata != other.seed.site_metadata
            || self.alternatives.len() != other.alternatives.len()
            || !completion_values_equal_with_poll(
                self.seed.completion(),
                other.seed.completion(),
                cancelled,
            )?
        {
            return Some(false);
        }
        for (left, right) in self.alternatives.iter().zip(other.alternatives.iter()) {
            if cancelled() {
                return None;
            }
            if left.key != right.key || !left.path.equals_with_poll(&right.path, cancelled)? {
                return Some(false);
            }
        }
        Some(true)
    }

    pub fn identity_with_poll<P>(seed: ReferenceSeed, cancelled: &mut P) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        let path_id = identity_seed_path_id(&seed);
        let path = identity_path(seed.node());
        let path = SeededPartialPath::new_with_poll(path_id, path, cancelled)?;
        Self::new_with_poll(seed, [path], cancelled)
    }

    pub const fn seed(&self) -> &ReferenceSeed {
        &self.seed
    }

    pub fn alternatives(&self) -> &[SeededPartialPath] {
        &self.alternatives
    }
}

/// A reverse-classified reference whose source-issued seed must be recovered.
///
/// Reverse stitching may discover a reference semantic through more than one
/// path. The engine deduplicates those discoveries before constructing this
/// request. Its fields and constructor stay resolution-private so callers
/// cannot use this seam to forge a seed; a fragment source must verify the
/// semantic and expected endpoint against its selected immutable facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReverseReferenceSeedRequest {
    reference: SemanticId,
    expected_node: BindingNodeId,
}

impl ReverseReferenceSeedRequest {
    pub const fn new(reference: SemanticId, expected_node: BindingNodeId) -> Self {
        Self {
            reference,
            expected_node,
        }
    }

    pub const fn reference(self) -> SemanticId {
        self.reference
    }

    pub const fn expected_node(self) -> BindingNodeId {
        self.expected_node
    }
}

/// One bounded set of references owned by the same source fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceSeedBatch {
    fragment: BindingFragmentId,
    seeds: Box<[ReferenceSeed]>,
}

impl ReferenceSeedBatch {
    pub fn new(seeds: impl IntoIterator<Item = ReferenceSeed>) -> Self {
        Self::new_observing(seeds, || {})
    }

    pub fn new_observing(
        seeds: impl IntoIterator<Item = ReferenceSeed>,
        mut observe: impl FnMut(),
    ) -> Self {
        let mut canonical = BTreeMap::new();
        let mut fragment = None;
        let mut count = 0_usize;
        for seed in seeds {
            observe();
            count = count
                .checked_add(1)
                .expect("reference seed count must fit usize");
            assert!(
                count <= MAX_REFERENCE_SEEDS_PER_BATCH,
                "reference seed batch has {count} entries; maximum is {MAX_REFERENCE_SEEDS_PER_BATCH}"
            );
            let owner = *fragment.get_or_insert(seed.fragment());
            assert_eq!(
                seed.fragment(),
                owner,
                "a reference seed batch must have one owning fragment"
            );
            let reference = seed.reference();
            assert!(
                canonical.insert(reference, seed).is_none(),
                "a reference seed batch cannot contain duplicate semantic {reference:?}"
            );
        }
        let fragment = fragment.expect("a reference seed batch cannot be empty");
        let mut seeds = Vec::with_capacity(canonical.len());
        while let Some((_, seed)) = canonical.pop_first() {
            observe();
            seeds.push(seed);
        }
        Self {
            fragment,
            seeds: seeds.into_boxed_slice(),
        }
    }

    pub fn single(seed: ReferenceSeed) -> Self {
        Self::new([seed])
    }

    pub const fn fragment(&self) -> BindingFragmentId {
        self.fragment
    }

    pub fn seeds(&self) -> &[ReferenceSeed] {
        &self.seeds
    }

    pub fn len(&self) -> usize {
        self.seeds.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seeds.is_empty()
    }

    pub fn into_seeds(self) -> Box<[ReferenceSeed]> {
        self.seeds
    }
}

/// Endpoint lookup associated with one worklist state in the current level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchCandidateRequest {
    request_ordinal: usize,
    endpoint: EndpointSignature,
    kind: BatchCandidateRequestKind,
}

#[derive(Clone, Copy, Debug)]
pub struct OwnedBatchCandidateRequest<'a> {
    pub owner: SemanticId,
    pub request: &'a BatchCandidateRequest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BatchCandidateRequestKind {
    Endpoint,
    RootTerminalTargets {
        targets: Box<[SharedNameId]>,
        imports_only: bool,
    },
}

impl BatchCandidateRequest {
    pub fn new(request_ordinal: usize, endpoint: EndpointSignature) -> Self {
        Self {
            request_ordinal,
            endpoint,
            kind: BatchCandidateRequestKind::Endpoint,
        }
    }

    pub fn with_root_terminal_targets(
        request_ordinal: usize,
        endpoint: EndpointSignature,
        targets: impl Into<Box<[SharedNameId]>>,
    ) -> Self {
        assert_eq!(
            endpoint.node(),
            BindingNodeId::universal_root(),
            "root-terminal targets require the universal-root endpoint"
        );
        assert!(
            endpoint.scopes().fixed().is_empty() && endpoint.scopes().tail().is_none(),
            "root-terminal targets do not admit scope constraints"
        );
        Self {
            request_ordinal,
            endpoint,
            kind: BatchCandidateRequestKind::RootTerminalTargets {
                targets: targets.into(),
                imports_only: false,
            },
        }
    }

    pub fn with_root_import_terminal_targets(
        request_ordinal: usize,
        endpoint: EndpointSignature,
        targets: impl Into<Box<[SharedNameId]>>,
    ) -> Self {
        assert_eq!(
            endpoint.node(),
            BindingNodeId::universal_root(),
            "root-terminal targets require the universal-root endpoint"
        );
        assert!(
            endpoint.scopes().fixed().is_empty() && endpoint.scopes().tail().is_none(),
            "root-terminal targets do not admit scope constraints"
        );
        Self {
            request_ordinal,
            endpoint,
            kind: BatchCandidateRequestKind::RootTerminalTargets {
                targets: targets.into(),
                imports_only: true,
            },
        }
    }

    pub fn root_terminal_targets(&self) -> Option<&[SharedNameId]> {
        match &self.kind {
            BatchCandidateRequestKind::Endpoint => None,
            BatchCandidateRequestKind::RootTerminalTargets { targets, .. } => Some(targets),
        }
    }

    pub fn root_terminal_targets_are_imports(&self) -> bool {
        matches!(
            &self.kind,
            BatchCandidateRequestKind::RootTerminalTargets {
                imports_only: true,
                ..
            }
        )
    }

    pub fn uses_root_terminal_targets(&self) -> bool {
        matches!(
            &self.kind,
            BatchCandidateRequestKind::RootTerminalTargets { .. }
        )
    }

    pub const fn request_ordinal(&self) -> usize {
        self.request_ordinal
    }

    pub const fn endpoint(&self) -> &EndpointSignature {
        &self.endpoint
    }
}

/// A sound coarse match. Exact stack unification remains in Rust composition.
///
/// `request_ordinal` associates the row with one batch request; `candidate` is
/// its duplicate/conflict identity. Bounded sources may emit these rows in a
/// deterministic storage-cursor order unrelated to either opaque mounted ID.
/// Consumers restore canonical `(request_ordinal, candidate)` order only after
/// the source has exhausted the relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BatchCandidateMatch {
    candidate: CandidatePathIdentity,
    request_ordinal: usize,
}

/// Candidate rows plus unconditional operation evidence and branch-local
/// semantic coverage for each requested endpoint.
///
/// Operational read/decode failures remain [`StoreError`]. A semantic gap is
/// represented here even when the matching row set is empty. Source-wide and
/// direction-inventory evidence is unconditional; endpoint/keyed gaps describe
/// an omitted branch that may still lose to a higher-precedence affirmative.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchCandidateOutcome {
    matches: Vec<BatchCandidateMatch>,
    unconditional_completion: ResolutionCompletion,
    branch_completions: Box<[ResolutionCompletion]>,
}

/// The parts of a read's identity that belong to the selection rather than to
/// the reference it names.
///
/// A selected source answers under a selection, and two reads of one reference
/// under two selections are two different questions. These are the three
/// values that say which selection answered: its stage request identity, its
/// committed stage-content epoch, and which mounts the request may bind into.
/// The first two are what `candidate_coverage_fingerprint` already combines.
/// Mount identity is separate because every membership read joins
/// `temp.selected_resolution_scope_mounts`, and a forward Rust request narrows
/// that relation.
///
/// Two things are keyed by it: the seed-key profile's reads, and the
/// demanded-reference memo below. A source that cannot name its selection
/// returns `None` from
/// [`BatchResolutionFragmentSource::selection_authority`] and is memoized for
/// nothing, because no key it produced could ever be a miss.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SeedReadAuthority {
    /// `SelectedResolutionMountInventory`'s stage request identity.
    pub request: u64,
    /// Its committed stage-content epoch.
    pub content_epoch: u64,
    /// Which mounts the request may currently bind into.
    pub scope: [u8; 32],
}

/// One demanded reference's lexical answer, as a reuse would have to name it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct DemandedReferenceKey {
    reference: SemanticId,
    request: u64,
    content_epoch: u64,
    scope: [u8; 32],
}

impl DemandedReferenceKey {
    pub const fn new(reference: SemanticId, authority: SeedReadAuthority) -> Self {
        Self {
            reference,
            request: authority.request,
            content_epoch: authority.content_epoch,
            scope: authority.scope,
        }
    }
}

/// Coverage returned once after a bounded stream of candidate-match pages.
///
/// Match pages own only affirmative rows. This value owns the complete
/// operation-wide and request-local semantic coverage even when cancellation
/// or a visitor returning `false` stops row emission early. A source must not
/// truncate these boxes to the emitted row prefix. When the engine divides one
/// logical direction operation across several request pages or worklist
/// rounds, every live call must repeat the exact same unconditional box. That
/// box contributes once to each seed/target answer that issued any candidate
/// request, never once per request state; branch boxes remain state-local.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchCandidateCompletionOutcome {
    unconditional_completion: ResolutionCompletion,
    branch_completions: Box<[ResolutionCompletion]>,
}

impl BatchCandidateCompletionOutcome {
    pub fn new(
        request_count: usize,
        unconditional_completion: ResolutionCompletion,
        branch_completions: impl IntoIterator<Item = ResolutionCompletion>,
    ) -> Self {
        Self::new_observing(
            request_count,
            unconditional_completion,
            branch_completions,
            || {},
        )
    }

    pub fn new_observing(
        request_count: usize,
        unconditional_completion: ResolutionCompletion,
        branch_completions: impl IntoIterator<Item = ResolutionCompletion>,
        mut observe: impl FnMut(),
    ) -> Self {
        let mut canonical_branches = Vec::with_capacity(request_count);
        for completion in branch_completions {
            observe();
            if let ResolutionCompletion::Incomplete(reasons) = &completion {
                let mut poll = || {
                    observe();
                    false
                };
                let contains_cancelled = reasons
                    .contains_with_poll(&ResolutionIncompleteReason::Cancelled, &mut poll)
                    .expect("observational completion membership never aborts");
                assert!(
                    !contains_cancelled,
                    "candidate cancellation is unconditional operation evidence"
                );
            }
            canonical_branches.push(completion);
        }
        assert_eq!(
            canonical_branches.len(),
            request_count,
            "candidate outcome branch-completion count must equal request count"
        );
        Self {
            unconditional_completion,
            branch_completions: canonical_branches.into_boxed_slice(),
        }
    }

    pub fn unconditional_completion(&self) -> &ResolutionCompletion {
        &self.unconditional_completion
    }

    pub fn branch_completions(&self) -> &[ResolutionCompletion] {
        &self.branch_completions
    }

    pub fn into_parts(self) -> (ResolutionCompletion, Box<[ResolutionCompletion]>) {
        (self.unconditional_completion, self.branch_completions)
    }
}

/// Exact natural identity of one persisted reverse-candidate coverage gap.
///
/// The fragment remains part of the public identity even though current gap
/// digests include it. Persistent stores key the row by both columns, and an
/// operation must not use a gap selected from one fragment to suppress a row
/// owned by another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReverseCandidateGapIdentity {
    fragment: BindingFragmentId,
    gap_id: SemanticId,
}

impl ReverseCandidateGapIdentity {
    pub const fn new(fragment: BindingFragmentId, gap_id: SemanticId) -> Self {
        Self { fragment, gap_id }
    }

    pub const fn fragment(self) -> BindingFragmentId {
        self.fragment
    }

    pub const fn gap_id(self) -> SemanticId {
        self.gap_id
    }
}

/// One exact operation-local set of reverse-candidate gaps transferred to a
/// richer semantic overlay.
///
/// Preparation is lazy because a persistent source may not have decoded its
/// sparse reverse coverage yet. Once prepared, the plan is bound to the exact
/// canonical raw-coverage fingerprint. The plan intentionally is not Clone:
/// one top-level operation owns and reuses one instance across all of its
/// bounded raw reverse batches.
#[derive(Debug)]
pub struct ReverseCandidateGapExclusionPlan {
    identities: Box<[ReverseCandidateGapIdentity]>,
    prepared: Option<PreparedReverseCandidateGapExclusions>,
    composite_partitions: Option<Box<CompositeReverseCandidateGapExclusionPlans>>,
}

#[derive(Debug)]
struct CompositeReverseCandidateGapExclusionPlans {
    transient_fragments: Box<[BindingFragmentId]>,
    persisted: ReverseCandidateGapExclusionPlan,
    transient: ReverseCandidateGapExclusionPlan,
}

impl ReverseCandidateGapExclusionPlan {
    #[cfg(any(test, feature = "test-support"))]
    pub fn is_prepared(&self) -> bool {
        self.prepared.is_some()
    }
    pub fn new(identities: impl IntoIterator<Item = ReverseCandidateGapIdentity>) -> Self {
        Self {
            // Collection owns no semantic interpretation. Canonicalization,
            // deduplication, and validation happen under the operation token
            // in `prepare_for` before any prepared state is published.
            identities: identities.into_iter().collect(),
            prepared: None,
            composite_partitions: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.identities.is_empty()
    }

    pub fn identities(&self) -> &[ReverseCandidateGapIdentity] {
        &self.identities
    }

    #[doc(hidden)]
    pub fn needs_preparation_for_authority(&self, authority: [u8; 32]) -> StoreResult<bool> {
        if self.composite_partitions.is_some() {
            return Err(StoreError::new(
                "a composite reverse-gap exclusion plan cannot be rebound to one raw authority",
            ));
        }
        let Some(prepared) = &self.prepared else {
            return Ok(true);
        };
        if prepared.raw_fingerprint != ReverseCandidateGapCoverageKey::Authority(authority) {
            return Err(StoreError::new(
                "reverse candidate gap exclusion plan was prepared for different raw coverage",
            ));
        }
        Ok(false)
    }

    pub fn from_canonical_identities(identities: Box<[ReverseCandidateGapIdentity]>) -> Self {
        Self {
            identities,
            prepared: None,
            composite_partitions: None,
        }
    }

    pub fn partition_for_transient_fragments(
        &mut self,
        transient_fragments: &HashSet<BindingFragmentId>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<(&mut Self, &mut Self)>> {
        if self.prepared.is_some() {
            return Err(StoreError::new(
                "a raw reverse-gap exclusion plan cannot be rebound to composite authorities",
            ));
        }
        let mut canonical = BTreeSet::new();
        for &identity in self.identities.iter() {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            canonical.insert(identity);
        }
        let (persisted, transient): (Vec<_>, Vec<_>) = canonical
            .into_iter()
            .partition(|identity| !transient_fragments.contains(&identity.fragment()));
        let mut canonical_transient_fragments = Vec::with_capacity(transient_fragments.len());
        for &fragment in transient_fragments {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            canonical_transient_fragments.push(fragment);
        }
        canonical_transient_fragments.sort_unstable();
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if let Some(partitions) = self.composite_partitions.as_ref() {
            if partitions.transient_fragments.as_ref() != canonical_transient_fragments.as_slice()
                || partitions.persisted.identities.as_ref() != persisted.as_slice()
                || partitions.transient.identities.as_ref() != transient.as_slice()
            {
                return Err(StoreError::new(
                    "reverse-gap exclusion plan was partitioned for different selected authorities",
                ));
            }
        } else {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            self.composite_partitions =
                Some(Box::new(CompositeReverseCandidateGapExclusionPlans {
                    transient_fragments: canonical_transient_fragments.into_boxed_slice(),
                    persisted: Self::from_canonical_identities(persisted.into_boxed_slice()),
                    transient: Self::from_canonical_identities(transient.into_boxed_slice()),
                }));
        }
        let partitions = self
            .composite_partitions
            .as_deref_mut()
            .expect("composite reverse-gap partitions were installed above");
        Ok(Some((&mut partitions.persisted, &mut partitions.transient)))
    }

    pub fn is_prepared_or_empty(&self) -> bool {
        self.identities.is_empty() || self.prepared.is_some()
    }

    fn prepare_for(
        &mut self,
        coverage: ReverseCandidateGapCoverageView<'_>,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        if self.composite_partitions.is_some() {
            return Err(StoreError::new(
                "a composite reverse-gap exclusion plan cannot be prepared by one raw authority",
            ));
        }
        assert!(
            !self.identities.is_empty(),
            "an empty reverse-gap plan delegates to the raw source"
        );
        if let Some(prepared) = &self.prepared {
            if &prepared.raw_fingerprint != coverage.fingerprint {
                return Err(StoreError::new(
                    "reverse candidate gap exclusion plan was prepared for different raw coverage",
                ));
            }
            return Ok(true);
        }
        if cancellation.is_cancelled() {
            return Ok(false);
        }

        let mut canonical_identities = BTreeSet::new();
        for &identity in self.identities.iter() {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            canonical_identities.insert(identity);
        }

        let mut inventory = ReverseCandidateReasonDecrements::default();
        let mut endpoints: HashMap<BindingNodeId, ReverseCandidateEndpointReasonDecrements> =
            map_with_capacity(canonical_identities.len());
        for identity in canonical_identities {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let contribution = coverage.contribution(identity).ok_or_else(|| {
                StoreError::new(format!(
                    "selected reverse candidate coverage has no exact gap ({}, {})",
                    identity.fragment(),
                    identity.gap_id()
                ))
            })?;
            match contribution.location {
                ReverseCandidateGapLocation::Inventory => {
                    inventory.push(contribution.reason);
                }
                ReverseCandidateGapLocation::Endpoint { endpoint, lookup } => {
                    endpoints
                        .entry(endpoint)
                        .or_default()
                        .push(lookup, contribution.reason);
                }
            }
        }

        let filtered_inventory = if inventory.is_empty() {
            None
        } else {
            let Some(completion) = coverage
                .inventory
                .completion_after_excluding(&inventory.counts, cancellation)?
            else {
                return Ok(false);
            };
            Some(completion)
        };
        let mut filtered_endpoints = map_with_capacity(endpoints.len());
        for (endpoint, decrements) in endpoints {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let raw = coverage.endpoints.get(&endpoint).unwrap_or_else(|| {
                panic!("an indexed reverse gap contribution must have its endpoint bucket")
            });
            let Some(filtered) = raw.completion_after_excluding(decrements, cancellation)? else {
                return Ok(false);
            };
            assert!(
                filtered_endpoints.insert(endpoint, filtered).is_none(),
                "one reverse endpoint exclusion overlay is prepared once"
            );
        }
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let prepared = PreparedReverseCandidateGapExclusions {
            raw_fingerprint: coverage.fingerprint.clone(),
            inventory: filtered_inventory,
            endpoints: filtered_endpoints,
        };
        self.prepared = Some(prepared);
        Ok(true)
    }

    fn prepared_for<'plan>(
        &'plan self,
        coverage: ReverseCandidateGapCoverageView<'_>,
    ) -> StoreResult<&'plan PreparedReverseCandidateGapExclusions> {
        let prepared = self
            .prepared
            .as_ref()
            .expect("a reverse-gap plan is read only after successful preparation");
        if &prepared.raw_fingerprint != coverage.fingerprint {
            return Err(StoreError::new(
                "reverse candidate gap exclusion plan was prepared for different raw coverage",
            ));
        }
        Ok(prepared)
    }
}

impl Default for ReverseCandidateGapExclusionPlan {
    fn default() -> Self {
        Self::new([])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReverseCandidateGapLocation {
    Inventory,
    Endpoint {
        endpoint: BindingNodeId,
        lookup: Option<SemanticId>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct ReverseCandidateGapRow {
    #[doc(hidden)]
    pub identity: ReverseCandidateGapIdentity,
    location: ReverseCandidateGapLocation,
    reason: ResolutionIncompleteReason,
}

impl ReverseCandidateGapRow {
    pub fn location(&self) -> ReverseCandidateGapLocation {
        self.location
    }
    pub fn reason(&self) -> ResolutionIncompleteReason {
        self.reason
    }
    pub const fn new(
        identity: ReverseCandidateGapIdentity,
        location: ReverseCandidateGapLocation,
        reason: ResolutionIncompleteReason,
    ) -> Self {
        Self {
            identity,
            location,
            reason,
        }
    }

    #[doc(hidden)]
    pub const fn identity(self) -> ReverseCandidateGapIdentity {
        self.identity
    }
}

/// Equality authority for an operation's exclusion plan. Selected sources
/// already carry canonical inventory content; preload rows need only their
/// exact typed values. Sharing the immutable row key avoids copying it into
/// every borrowed coverage view and prepared exclusion plan.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReverseCandidateGapCoverageKey {
    Authority([u8; 32]),
    Rows(std::sync::Arc<[ReverseCandidateGapRow]>),
}

impl ReverseCandidateGapCoverageKey {
    fn estimated_retained_bytes(&self) -> usize {
        match self {
            Self::Authority(_) => 0,
            Self::Rows(rows) => rows
                .len()
                .saturating_mul(std::mem::size_of::<ReverseCandidateGapRow>()),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ReverseCandidateGapContribution {
    location: ReverseCandidateGapLocation,
    reason: ResolutionIncompleteReason,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct ReverseCandidateGapCoverage {
    fingerprint: ReverseCandidateGapCoverageKey,
    by_identity: HashMap<ReverseCandidateGapIdentity, ReverseCandidateGapContribution>,
    inventory: ReverseCandidateReasonBucket,
    endpoints: HashMap<BindingNodeId, ReverseCandidateEndpointReasonBuckets>,
}

impl ReverseCandidateReasonBucket {
    fn estimated_retained_bytes(&self) -> usize {
        let Self {
            counts,
            completion: _,
        } = self;
        brokk_bifrost_core::hash::btree_map_slot_bytes(counts)
    }
}

impl ReverseCandidateEndpointReasonBuckets {
    fn estimated_retained_bytes(&self) -> usize {
        let Self {
            unkeyed,
            all_keyed,
            by_lookup,
        } = self;
        super::add_estimated_map_values(
            unkeyed
                .estimated_retained_bytes()
                .saturating_add(all_keyed.estimated_retained_bytes())
                .saturating_add(brokk_bifrost_core::hash::map_slot_bytes(by_lookup)),
            by_lookup
                .values()
                .map(ReverseCandidateReasonBucket::estimated_retained_bytes),
        )
    }
}

impl ReverseCandidateGapCoverage {
    #[cfg(any(test, feature = "test-support"))]
    pub fn fingerprint(&self) -> &ReverseCandidateGapCoverageKey {
        &self.fingerprint
    }
    /// Conservative retained-byte estimate for cache admission. The fields are
    /// destructured exhaustively so a new one cannot silently leave the weight
    /// behind.
    pub fn estimated_retained_bytes(&self) -> usize {
        let Self {
            fingerprint,
            by_identity,
            inventory,
            endpoints,
        } = self;
        super::add_estimated_map_values(
            fingerprint
                .estimated_retained_bytes()
                .saturating_add(brokk_bifrost_core::hash::map_slot_bytes(by_identity))
                .saturating_add(inventory.estimated_retained_bytes())
                .saturating_add(brokk_bifrost_core::hash::map_slot_bytes(endpoints)),
            endpoints
                .values()
                .map(ReverseCandidateEndpointReasonBuckets::estimated_retained_bytes),
        )
    }

    pub fn empty() -> Self {
        ReverseCandidateGapCoverageBuilder::default()
            .finish(&CancellationToken::new())
            .expect("an empty reverse candidate coverage builder is valid")
            .0
    }

    fn view(&self) -> ReverseCandidateGapCoverageView<'_> {
        ReverseCandidateGapCoverageView {
            fingerprint: &self.fingerprint,
            by_identity: &self.by_identity,
            inventory_by_identity: &self.by_identity,
            inventory: &self.inventory,
            endpoints: &self.endpoints,
        }
    }

    pub fn contains_identity(&self, identity: ReverseCandidateGapIdentity) -> bool {
        self.by_identity.contains_key(&identity)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.by_identity.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.by_identity.is_empty()
    }

    /// Borrow a complete direction-wide inventory and request-local endpoint
    /// buckets from the same selected authority. Neither map is cloned.
    pub fn with_inventory<'coverage>(
        &'coverage self,
        inventory: &'coverage Self,
        cancellation: &CancellationToken,
    ) -> StoreResult<(ReverseCandidateGapCoverageView<'coverage>, bool)> {
        assert_eq!(
            self.fingerprint, inventory.fingerprint,
            "candidate inventory and endpoint buckets must share one selected authority"
        );
        assert!(
            inventory.endpoints.is_empty() && self.inventory.counts.is_empty(),
            "candidate coverage parts must partition inventory and endpoint rows"
        );
        let mut work = 0;
        let mut cancelled = false;
        for identity in self.by_identity.keys() {
            cancelled |= poll_reverse_candidate_gap_work(cancellation, &mut work);
            if inventory.by_identity.contains_key(identity) {
                return Err(StoreError::new(format!(
                    "duplicate selected reverse candidate gap ({}, {})",
                    identity.fragment(),
                    identity.gap_id()
                )));
            }
        }
        Ok((
            ReverseCandidateGapCoverageView {
                fingerprint: &self.fingerprint,
                by_identity: &self.by_identity,
                inventory_by_identity: &inventory.by_identity,
                inventory: &inventory.inventory,
                endpoints: &self.endpoints,
            },
            cancelled | cancellation.is_cancelled(),
        ))
    }

    pub fn inventory_completion(&self) -> &ResolutionCompletion {
        self.view().inventory_completion()
    }

    pub fn branch_completion_for_with_poll(
        &self,
        endpoint: &EndpointSignature,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> (ResolutionCompletion, bool) {
        self.view()
            .branch_completion_for_with_poll(endpoint, cancellation, work)
    }

    pub fn filtered_inventory_completion<'coverage>(
        &'coverage self,
        prepared: &'coverage ReverseCandidateGapExclusionPlan,
    ) -> StoreResult<&'coverage ResolutionCompletion> {
        self.view().filtered_inventory_completion(prepared)
    }

    pub fn filtered_branch_completion_for_with_poll(
        &self,
        endpoint: &EndpointSignature,
        prepared: &ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> StoreResult<(ResolutionCompletion, bool)> {
        self.view()
            .filtered_branch_completion_for_with_poll(endpoint, prepared, cancellation, work)
    }

    #[doc(hidden)]
    pub fn prepare_exclusions(
        &self,
        plan: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.view().prepare_exclusions(plan, cancellation)
    }
}

/// A borrowed raw coverage view. Endpoint slices carry their selected
/// authority, never a fingerprint derived from the local slice alone.
#[derive(Clone, Copy)]
pub struct ReverseCandidateGapCoverageView<'coverage> {
    fingerprint: &'coverage ReverseCandidateGapCoverageKey,
    by_identity: &'coverage HashMap<ReverseCandidateGapIdentity, ReverseCandidateGapContribution>,
    inventory_by_identity:
        &'coverage HashMap<ReverseCandidateGapIdentity, ReverseCandidateGapContribution>,
    inventory: &'coverage ReverseCandidateReasonBucket,
    endpoints: &'coverage HashMap<BindingNodeId, ReverseCandidateEndpointReasonBuckets>,
}

impl<'coverage> ReverseCandidateGapCoverageView<'coverage> {
    fn contribution(
        self,
        identity: ReverseCandidateGapIdentity,
    ) -> Option<&'coverage ReverseCandidateGapContribution> {
        self.by_identity
            .get(&identity)
            .or_else(|| self.inventory_by_identity.get(&identity))
    }

    pub fn inventory_completion(self) -> &'coverage ResolutionCompletion {
        &self.inventory.completion
    }

    pub fn branch_completion_for_with_poll(
        self,
        endpoint: &EndpointSignature,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> (ResolutionCompletion, bool) {
        let Some(local) = self.endpoints.get(&endpoint.node()) else {
            return (
                ResolutionCompletion::Complete,
                poll_reverse_candidate_gap_work(cancellation, work),
            );
        };
        local.completion_for_with_poll(endpoint, cancellation, work)
    }

    pub fn filtered_inventory_completion(
        self,
        prepared: &'coverage ReverseCandidateGapExclusionPlan,
    ) -> StoreResult<&'coverage ResolutionCompletion> {
        Ok(prepared
            .prepared_for(self)?
            .inventory
            .as_ref()
            .unwrap_or(&self.inventory.completion))
    }

    pub fn filtered_branch_completion_for_with_poll(
        self,
        endpoint: &EndpointSignature,
        prepared: &ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> StoreResult<(ResolutionCompletion, bool)> {
        let prepared = prepared.prepared_for(self)?;
        let Some(raw) = self.endpoints.get(&endpoint.node()) else {
            return Ok((
                ResolutionCompletion::Complete,
                poll_reverse_candidate_gap_work(cancellation, work),
            ));
        };
        let local = prepared.endpoints.get(&endpoint.node());
        Ok(raw.completion_for_with_overlay(endpoint, local, cancellation, work))
    }

    pub fn prepare_exclusions(
        self,
        plan: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        plan.prepare_for(self, cancellation)
    }
}
#[derive(Default)]
#[doc(hidden)]
pub struct ReverseCandidateGapCoverageBuilder {
    rows: BTreeMap<ReverseCandidateGapIdentity, ReverseCandidateGapRow>,
}

struct ReverseCandidateGapCoverageParts {
    by_identity: HashMap<ReverseCandidateGapIdentity, ReverseCandidateGapContribution>,
    inventory: ReverseCandidateReasonBucket,
    endpoints: HashMap<BindingNodeId, ReverseCandidateEndpointReasonBuckets>,
}

impl ReverseCandidateGapCoverageParts {
    fn with_fingerprint(
        self,
        fingerprint: ReverseCandidateGapCoverageKey,
    ) -> ReverseCandidateGapCoverage {
        ReverseCandidateGapCoverage {
            fingerprint,
            by_identity: self.by_identity,
            inventory: self.inventory,
            endpoints: self.endpoints,
        }
    }
}

impl ReverseCandidateGapCoverageBuilder {
    #[doc(hidden)]
    pub fn push(&mut self, row: ReverseCandidateGapRow) -> StoreResult<()> {
        assert_ne!(
            row.reason,
            ResolutionIncompleteReason::Cancelled,
            "persisted reverse candidate coverage cannot contain operation cancellation"
        );
        if self.rows.insert(row.identity, row).is_some() {
            return Err(StoreError::new(format!(
                "duplicate selected reverse candidate gap ({}, {})",
                row.identity.fragment(),
                row.identity.gap_id()
            )));
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn finish(
        self,
        cancellation: &CancellationToken,
    ) -> StoreResult<(ReverseCandidateGapCoverage, bool)> {
        let mut rows = Vec::with_capacity(self.rows.len());
        let (parts, cancelled) = self.aggregate(cancellation, |row| {
            #[cfg(any(test, feature = "test-support"))]
            REVERSE_CANDIDATE_GAP_KEY_ROWS.with(|count| count.set(count.get() + 1));
            rows.push(row);
        });
        Ok((
            parts.with_fingerprint(ReverseCandidateGapCoverageKey::Rows(rows.into())),
            cancelled,
        ))
    }

    pub fn finish_with_authority(
        self,
        authority: [u8; 32],
        cancellation: &CancellationToken,
    ) -> StoreResult<(ReverseCandidateGapCoverage, bool)> {
        let (parts, cancelled) = self.aggregate(cancellation, |_| {});
        Ok((
            parts.with_fingerprint(ReverseCandidateGapCoverageKey::Authority(authority)),
            cancelled,
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn finish_with_key(
        self,
        key: ReverseCandidateGapCoverageKey,
        cancellation: &CancellationToken,
    ) -> StoreResult<(ReverseCandidateGapCoverage, bool)> {
        let (parts, cancelled) = self.aggregate(cancellation, |_| {});
        Ok((parts.with_fingerprint(key), cancelled))
    }

    /// Aggregate every returned row even after cancellation so evidence is
    /// retained. The observer is only for callers constructing an exact row key;
    /// selected authorities already identify their immutable raw inventory.
    fn aggregate(
        self,
        cancellation: &CancellationToken,
        mut observe_row: impl FnMut(ReverseCandidateGapRow),
    ) -> (ReverseCandidateGapCoverageParts, bool) {
        let mut by_identity = map_with_capacity(self.rows.len());
        let mut inventory = ReverseCandidateReasonBucketBuilder::default();
        let mut endpoints: HashMap<BindingNodeId, ReverseCandidateEndpointReasonBucketBuilder> =
            map_with_capacity(self.rows.len());
        let mut work = 0_usize;
        let mut cancellation_observed = false;
        for (_, row) in self.rows {
            cancellation_observed |= poll_reverse_candidate_gap_work(cancellation, &mut work);
            assert!(
                by_identity
                    .insert(
                        row.identity,
                        ReverseCandidateGapContribution {
                            location: row.location,
                            reason: row.reason,
                        },
                    )
                    .is_none(),
                "the canonical reverse gap row map has unique identities"
            );
            observe_row(row);
            match row.location {
                ReverseCandidateGapLocation::Inventory => inventory.push(row.reason),
                ReverseCandidateGapLocation::Endpoint { endpoint, lookup } => {
                    endpoints
                        .entry(endpoint)
                        .or_default()
                        .push(lookup, row.reason);
                }
            }
        }
        let (inventory, observed) = inventory.finish(cancellation, &mut work);
        cancellation_observed |= observed;
        let mut finished_endpoints = map_with_capacity(endpoints.len());
        for (endpoint, local) in endpoints {
            cancellation_observed |= poll_reverse_candidate_gap_work(cancellation, &mut work);
            let (local, observed) = local.finish(cancellation, &mut work);
            cancellation_observed |= observed;
            assert!(
                finished_endpoints.insert(endpoint, local).is_none(),
                "one reverse candidate endpoint bucket is finished once"
            );
        }
        (
            ReverseCandidateGapCoverageParts {
                by_identity,
                inventory,
                endpoints: finished_endpoints,
            },
            cancellation_observed | cancellation.is_cancelled(),
        )
    }
}

#[derive(Debug, Clone)]
struct ReverseCandidateReasonBucket {
    counts: BTreeMap<ResolutionIncompleteReason, usize>,
    completion: ResolutionCompletion,
}

impl ReverseCandidateReasonBucket {
    fn completion_after_excluding(
        &self,
        excluded: &BTreeMap<ResolutionIncompleteReason, usize>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<ResolutionCompletion>> {
        let mut reasons = Vec::with_capacity(self.counts.len());
        for (&reason, &count) in &self.counts {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let removed = excluded.get(&reason).copied().unwrap_or_default();
            if removed > count {
                return Err(StoreError::new(format!(
                    "reverse candidate gap exclusion removes {removed} copies of {reason:?}, but raw coverage contains {count}"
                )));
            }
            if removed < count {
                reasons.push(reason);
            }
        }
        for reason in excluded.keys() {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if !self.counts.contains_key(reason) {
                return Err(StoreError::new(format!(
                    "reverse candidate gap exclusion names absent bucket reason {reason:?}"
                )));
            }
        }
        if reasons.is_empty() {
            return Ok(Some(ResolutionCompletion::Complete));
        }
        // The bucket keys are strictly sorted, so the retained reasons are
        // already canonical; build the base while still observing a stop.
        Ok(
            CompletionReasons::from_canonical_box_with_poll(
                reasons.into_boxed_slice(),
                &mut || cancellation.is_cancelled(),
            )
            .map(ResolutionCompletion::Incomplete),
        )
    }
}

#[derive(Default)]
struct ReverseCandidateReasonBucketBuilder {
    counts: BTreeMap<ResolutionIncompleteReason, usize>,
}

impl ReverseCandidateReasonBucketBuilder {
    fn push(&mut self, reason: ResolutionIncompleteReason) {
        self.counts
            .entry(reason)
            .and_modify(|count| {
                *count = count
                    .checked_add(1)
                    .expect("reverse candidate reason multiplicity must fit usize")
            })
            .or_insert(1);
    }

    fn finish(
        self,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> (ReverseCandidateReasonBucket, bool) {
        let mut reasons = Vec::with_capacity(self.counts.len());
        let mut cancellation_observed = false;
        for &reason in self.counts.keys() {
            cancellation_observed |= poll_reverse_candidate_gap_work(cancellation, work);
            reasons.push(reason);
        }
        let completion = if reasons.is_empty() {
            ResolutionCompletion::Complete
        } else {
            // The keys are already strictly sorted, so build the shared base
            // directly; its fingerprint pass charges the same work budget and
            // records cancellation while keeping the retained evidence.
            let reasons = CompletionReasons::from_canonical_box_with_poll(
                reasons.into_boxed_slice(),
                &mut || {
                    cancellation_observed |= poll_reverse_candidate_gap_work(cancellation, work);
                    false
                },
            )
            .expect("a poll that never cancels cannot cancel the base");
            ResolutionCompletion::Incomplete(reasons)
        };
        (
            ReverseCandidateReasonBucket {
                counts: self.counts,
                completion,
            },
            cancellation_observed,
        )
    }
}

#[derive(Debug, Clone)]
struct ReverseCandidateEndpointReasonBuckets {
    unkeyed: ReverseCandidateReasonBucket,
    all_keyed: ReverseCandidateReasonBucket,
    by_lookup: HashMap<SemanticId, ReverseCandidateReasonBucket>,
}

impl ReverseCandidateEndpointReasonBuckets {
    fn completion_for_with_poll(
        &self,
        endpoint: &EndpointSignature,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> (ResolutionCompletion, bool) {
        self.completion_for_with_overlay(endpoint, None, cancellation, work)
    }

    fn completion_for_with_overlay(
        &self,
        endpoint: &EndpointSignature,
        overlay: Option<&PreparedReverseCandidateEndpointBuckets>,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> (ResolutionCompletion, bool) {
        let unkeyed = overlay
            .and_then(|local| local.unkeyed.as_ref())
            .unwrap_or(&self.unkeyed.completion);
        let mut completion = BatchCompletionLedger::default();
        let mut cancellation_observed = completion.include(unkeyed, cancellation, work);
        if let Some(first) = endpoint.symbols().fixed().first() {
            let lookup = first.symbol();
            let keyed = overlay
                .and_then(|local| local.by_lookup.get(&lookup))
                .or_else(|| self.by_lookup.get(&lookup).map(|local| &local.completion));
            if let Some(keyed) = keyed {
                cancellation_observed |= completion.include(keyed, cancellation, work);
            }
        } else if endpoint.symbols().tail().is_some() {
            let all_keyed = overlay
                .and_then(|local| local.all_keyed.as_ref())
                .unwrap_or(&self.all_keyed.completion);
            cancellation_observed |= completion.include(all_keyed, cancellation, work);
        }
        let (completion, observed) = completion.finish_semantic(cancellation, work);
        (completion, cancellation_observed | observed)
    }

    fn completion_after_excluding(
        &self,
        excluded: ReverseCandidateEndpointReasonDecrements,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<PreparedReverseCandidateEndpointBuckets>> {
        let unkeyed = if excluded.unkeyed.is_empty() {
            None
        } else {
            let Some(completion) = self
                .unkeyed
                .completion_after_excluding(&excluded.unkeyed.counts, cancellation)?
            else {
                return Ok(None);
            };
            Some(completion)
        };
        let all_keyed = if excluded.all_keyed.is_empty() {
            None
        } else {
            let Some(completion) = self
                .all_keyed
                .completion_after_excluding(&excluded.all_keyed.counts, cancellation)?
            else {
                return Ok(None);
            };
            Some(completion)
        };
        let mut by_lookup = map_with_capacity(excluded.by_lookup.len());
        for (lookup, excluded) in excluded.by_lookup {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let raw = self.by_lookup.get(&lookup).unwrap_or_else(|| {
                panic!("an indexed reverse gap contribution must have its lookup bucket")
            });
            let Some(completion) =
                raw.completion_after_excluding(&excluded.counts, cancellation)?
            else {
                return Ok(None);
            };
            assert!(
                by_lookup.insert(lookup, completion).is_none(),
                "one reverse candidate lookup overlay is prepared once"
            );
        }
        Ok(Some(PreparedReverseCandidateEndpointBuckets {
            unkeyed,
            all_keyed,
            by_lookup,
        }))
    }
}

#[derive(Default)]
struct ReverseCandidateEndpointReasonBucketBuilder {
    unkeyed: ReverseCandidateReasonBucketBuilder,
    all_keyed: ReverseCandidateReasonBucketBuilder,
    by_lookup: HashMap<SemanticId, ReverseCandidateReasonBucketBuilder>,
}

impl ReverseCandidateEndpointReasonBucketBuilder {
    fn push(&mut self, lookup: Option<SemanticId>, reason: ResolutionIncompleteReason) {
        if let Some(lookup) = lookup {
            self.all_keyed.push(reason);
            self.by_lookup.entry(lookup).or_default().push(reason);
        } else {
            self.unkeyed.push(reason);
        }
    }

    fn finish(
        self,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> (ReverseCandidateEndpointReasonBuckets, bool) {
        let (unkeyed, mut cancellation_observed) = self.unkeyed.finish(cancellation, work);
        let (all_keyed, observed) = self.all_keyed.finish(cancellation, work);
        cancellation_observed |= observed;
        let mut by_lookup = map_with_capacity(self.by_lookup.len());
        for (lookup, local) in self.by_lookup {
            cancellation_observed |= poll_reverse_candidate_gap_work(cancellation, work);
            let (local, observed) = local.finish(cancellation, work);
            cancellation_observed |= observed;
            assert!(
                by_lookup.insert(lookup, local).is_none(),
                "one reverse candidate lookup bucket is finished once"
            );
        }
        (
            ReverseCandidateEndpointReasonBuckets {
                unkeyed,
                all_keyed,
                by_lookup,
            },
            cancellation_observed,
        )
    }
}

#[derive(Default)]
struct ReverseCandidateReasonDecrements {
    counts: BTreeMap<ResolutionIncompleteReason, usize>,
}

impl ReverseCandidateReasonDecrements {
    fn push(&mut self, reason: ResolutionIncompleteReason) {
        self.counts
            .entry(reason)
            .and_modify(|count| {
                *count = count
                    .checked_add(1)
                    .expect("reverse candidate exclusion multiplicity must fit usize")
            })
            .or_insert(1);
    }

    fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }
}

#[derive(Default)]
struct ReverseCandidateEndpointReasonDecrements {
    unkeyed: ReverseCandidateReasonDecrements,
    all_keyed: ReverseCandidateReasonDecrements,
    by_lookup: HashMap<SemanticId, ReverseCandidateReasonDecrements>,
}

impl ReverseCandidateEndpointReasonDecrements {
    fn push(&mut self, lookup: Option<SemanticId>, reason: ResolutionIncompleteReason) {
        if let Some(lookup) = lookup {
            self.all_keyed.push(reason);
            self.by_lookup.entry(lookup).or_default().push(reason);
        } else {
            self.unkeyed.push(reason);
        }
    }
}

#[derive(Debug)]
struct PreparedReverseCandidateGapExclusions {
    raw_fingerprint: ReverseCandidateGapCoverageKey,
    inventory: Option<ResolutionCompletion>,
    endpoints: HashMap<BindingNodeId, PreparedReverseCandidateEndpointBuckets>,
}

#[derive(Debug)]
struct PreparedReverseCandidateEndpointBuckets {
    unkeyed: Option<ResolutionCompletion>,
    all_keyed: Option<ResolutionCompletion>,
    by_lookup: HashMap<SemanticId, ResolutionCompletion>,
}

fn poll_reverse_candidate_gap_work(cancellation: &CancellationToken, work: &mut usize) -> bool {
    super::poll_resolution_work(cancellation, work)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    pub static REVERSE_CANDIDATE_GAP_KEY_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl BatchCandidateOutcome {
    pub fn new(
        request_count: usize,
        matches: Vec<BatchCandidateMatch>,
        unconditional_completion: ResolutionCompletion,
        branch_completions: impl IntoIterator<Item = ResolutionCompletion>,
    ) -> Self {
        Self::new_observing(
            request_count,
            matches,
            unconditional_completion,
            branch_completions,
            || {},
        )
    }

    pub fn new_observing(
        request_count: usize,
        matches: Vec<BatchCandidateMatch>,
        unconditional_completion: ResolutionCompletion,
        branch_completions: impl IntoIterator<Item = ResolutionCompletion>,
        observe: impl FnMut(),
    ) -> Self {
        let completion = BatchCandidateCompletionOutcome::new_observing(
            request_count,
            unconditional_completion,
            branch_completions,
            observe,
        );
        Self {
            matches,
            unconditional_completion: completion.unconditional_completion,
            branch_completions: completion.branch_completions,
        }
    }

    pub fn complete(request_count: usize, matches: Vec<BatchCandidateMatch>) -> Self {
        Self::new(
            request_count,
            matches,
            ResolutionCompletion::Complete,
            std::iter::repeat_n(ResolutionCompletion::Complete, request_count),
        )
    }

    pub fn matches(&self) -> &[BatchCandidateMatch] {
        &self.matches
    }

    pub fn unconditional_completion(&self) -> &ResolutionCompletion {
        &self.unconditional_completion
    }

    pub fn branch_completions(&self) -> &[ResolutionCompletion] {
        &self.branch_completions
    }

    pub fn into_parts(
        self,
    ) -> (
        Vec<BatchCandidateMatch>,
        ResolutionCompletion,
        Box<[ResolutionCompletion]>,
    ) {
        (
            self.matches,
            self.unconditional_completion,
            self.branch_completions,
        )
    }
}

/// Exact classification of one hydrated endpoint node, including the selected
/// typed owner when that node is a member-scope entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchEndpointClassification {
    node: BindingNodeId,
    reference: Option<SemanticId>,
    definition: Option<SemanticId>,
    member_scope_owner: Option<SemanticId>,
    go_definition_namespaces: Option<super::model::GoDefinitionNamespaces>,
}

/// Exact selected-node lookup result for one requested definition semantic.
///
/// A row is returned even when the selected context has no node for the
/// semantic. This keeps absence distinct from operational cancellation, which
/// may instead stop a batch before every requested row is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchDefinitionNode {
    definition: SemanticId,
    node: Option<BindingNodeId>,
}

impl BatchDefinitionNode {
    pub const fn new(definition: SemanticId, node: Option<BindingNodeId>) -> Self {
        Self { definition, node }
    }

    pub const fn definition(self) -> SemanticId {
        self.definition
    }

    pub const fn node(self) -> Option<BindingNodeId> {
        self.node
    }
}

impl BatchEndpointClassification {
    pub const fn new(
        node: BindingNodeId,
        reference: Option<SemanticId>,
        definition: Option<SemanticId>,
    ) -> Self {
        Self::new_with_member_scope_owner(node, reference, definition, None)
    }

    pub const fn new_with_member_scope_owner(
        node: BindingNodeId,
        reference: Option<SemanticId>,
        definition: Option<SemanticId>,
        member_scope_owner: Option<SemanticId>,
    ) -> Self {
        assert!(reference.is_none() || definition.is_none());
        assert!(
            member_scope_owner.is_none() || (reference.is_none() && definition.is_none()),
            "member-scope owner classification must be scope-only"
        );
        Self {
            node,
            reference,
            definition,
            member_scope_owner,
            go_definition_namespaces: None,
        }
    }

    pub const fn go_definition_namespaces(self) -> Option<super::model::GoDefinitionNamespaces> {
        self.go_definition_namespaces
    }

    pub const fn with_go_definition_namespaces(
        mut self,
        namespaces: Option<super::model::GoDefinitionNamespaces>,
    ) -> Self {
        assert!(
            namespaces.is_none() || self.definition.is_some(),
            "Go lexical namespace authority requires a definition endpoint"
        );
        self.go_definition_namespaces = namespaces;
        self
    }

    pub const fn node(self) -> BindingNodeId {
        self.node
    }

    pub const fn definition(self) -> Option<SemanticId> {
        self.definition
    }

    pub const fn reference(self) -> Option<SemanticId> {
        self.reference
    }

    pub const fn member_scope_owner(self) -> Option<SemanticId> {
        self.member_scope_owner
    }
}

impl BatchCandidateMatch {
    pub const fn new(candidate: CandidatePathIdentity, request_ordinal: usize) -> Self {
        Self {
            candidate,
            request_ordinal,
        }
    }

    pub const fn candidate(self) -> CandidatePathIdentity {
        self.candidate
    }

    pub const fn request_ordinal(self) -> usize {
        self.request_ordinal
    }
}

/// Exhaustive selected-source declaration presence for one JVM language root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JvmSelectedRootPresence {
    Ready(bool),
    NotReady,
}

impl JvmSelectedRootPresence {
    pub fn read_digest(self) -> brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest {
        use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
        let mut hash = CanonicalHasher::new(b"bifrost-jvm-selected-root-presence:v1");
        let state = match self {
            Self::Ready(true) => b"present".as_slice(),
            Self::Ready(false) => b"absent".as_slice(),
            Self::NotReady => b"undecided".as_slice(),
        };
        hash.field("state", state);
        brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest::from_array(hash.finish())
    }
}

/// Source-site provenance hydrated with one candidate row, never inferred
/// from route spelling, anchoring, or cache admission.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CandidatePathOrigin {
    pub role: Option<i64>,
    pub site_kind: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct HydratedCandidatePath {
    pub path: PartialPath,
    pub origin: CandidatePathOrigin,
}

/// A selected intrinsic candidate retains its lexical completion evidence.
#[derive(Clone, Debug)]
pub struct SelectedUniverseEntry {
    pub entry: super::universe::UniverseEntry,
    pub completion: ResolutionCompletion,
}

/// Batch read side for immutable resolution facts.
///
/// A source is the closed-world authority for one exact selected context. Seed
/// enumeration must visit every selected reference exactly once globally, in a
/// batch carrying its true owning fragment and node. If references, fragments,
/// or semantic coverage may be absent, the relevant seed, candidate outcome,
/// or final enumeration completion must carry that incompleteness; returning
/// [`ResolutionCompletion::Complete`] certifies that omission is impossible.
/// Candidate matches must be a sound superset for every request, classification
/// and hydration must return exact bijections for their requested identities,
/// and reverse seed issuance must recover the exact source-owned seed for every
/// request. Operational read and decode failures are [`StoreError`], never an
/// empty or incomplete semantic answer.
///
/// This contract is deliberately independent of the single-query compatibility
/// source. A persistent source must implement these bounded, completion-aware
/// reads directly; satisfying an older visitor API is neither required nor a
/// proof that empty SQL results are semantically complete. Do not implement a
/// direction flag: forward and reverse candidate indexes have different SQL
/// shapes.
pub trait BatchResolutionFragmentSource {
    /// The committed Go publication for a demanded binder's remote mount.
    /// None means no such publication is known, not proof of absence.
    fn go_import_publication(
        &self,
        _definition: SemanticId,
    ) -> StoreResult<Option<super::selected_context::GoRemoteImportPublication>> {
        Ok(None)
    }

    /// Whether a selected source declares the root. A source without an
    /// exhaustive selected inventory returns `NotReady`, which keeps the
    /// ordinary reference route.
    fn jvm_selected_root_presence(
        &self,
        root_fqn: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<JvmSelectedRootPresence>;
    /// Session supplied by an engine source wrapper to inventory consumers.
    /// Plain readers have none and never charge admission themselves.
    fn candidate_admission_session(&self) -> Option<&ResolutionSession> {
        None
    }

    /// Content behind one demanded runtime alias. Runtime ordinals and minted
    /// numbers must not enter a derived identity's hash preimage.
    fn identity_content_digest(
        &self,
        key: super::ResolutionIdentityDigestKey,
        _cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        #[cfg(any(test, feature = "test-support"))]
        {
            Ok(super::lexical_identity::fixture_names::identity_content_digest(key))
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            let _ = key;
            Ok(None)
        }
    }

    /// Content-only identity for retained proof observations across checkouts.
    fn proof_identity_content_digest(
        &self,
        key: super::ResolutionIdentityDigestKey,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        self.identity_content_digest(key, cancellation)
    }

    /// The selection this source is currently answering under.
    ///
    /// An answer read from this source is a function of the question and of
    /// this value, so a caller that wants to reuse an answer inside one
    /// operation keys it by both. `None` is the honest answer for a source
    /// that has no selection to name: it memoizes nothing rather than
    /// inventing an authority under which two different selections would
    /// collide.
    ///
    /// Deliberately without a default. A wrapper that forgot to forward it
    /// would answer `None` for a source that does have a selection, which does
    /// not fail, does not warn, and silently turns the memo off for every
    /// caller behind that wrapper. Requiring it makes the compiler ask each of
    /// this trait's implementations the question once.
    fn selection_authority(&self) -> Option<SeedReadAuthority>;

    /// Admission applies to reverse result sites, never to forward dependency
    /// resolution or intermediate import paths.
    fn admits_reverse_reference(&self, _reference: SemanticId) -> bool {
        true
    }

    /// Restrict source-owned inventory evidence to the reverse search domain.
    /// Evidence on an actually traversed path remains unchanged.
    fn scope_reverse_inventory_completion(
        &self,
        completion: &ResolutionCompletion,
    ) -> ResolutionCompletion {
        completion.clone()
    }

    /// Look up the unique selected seed for one reference semantic.
    ///
    /// Cancellation may stop the lookup without manufacturing an absent
    /// reference. The engine rechecks the token before interpreting `None`.
    fn reference_seed(
        &self,
        query: ResolutionQuery,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<ReferenceSeed>>;

    /// Recognize the generated token at [4][1] of an unqualified root path.
    /// A token is not a lexical prefix reference.
    fn root_reference_token(
        &self,
        _reference: SemanticId,
        _candidate: SemanticId,
        _cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        Ok(false)
    }

    /// Read one reference's local declaration endpoints and root reachability
    /// from its selected `resolution_paths` key. This language-neutral read is
    /// useful to request-local algorithms that can answer package/root names
    /// from a separate structured surface without hydrating the full path.
    fn reference_local_path_evidence(
        &self,
        _reference: SemanticId,
        _cancellation: &CancellationToken,
    ) -> StoreResult<Option<ReferenceLocalPathEvidence>> {
        Ok(None)
    }

    /// Selected namespace-provider languages. This fixed capability metadata
    /// performs no reads; an empty default keeps other languages unchanged.
    fn namespace_definition_languages(&self) -> Vec<brokk_bifrost_core::analyzer::Language> {
        Vec::new()
    }

    /// The language of a selected source identity (including a typed slot).
    fn semantic_language_of(
        &self,
        _identity: SemanticId,
        _cancellation: &CancellationToken,
    ) -> StoreResult<Option<brokk_bifrost_core::analyzer::Language>> {
        Ok(None)
    }

    /// The language universe entry that an unqualified reference's exact
    /// parser-derived spelling names, in its own language's table. The engine
    /// uses this only after all selected source scopes have been exhausted
    /// without a declaration. Sources without that syntax authority leave the
    /// universe lookup unavailable.
    fn universe_entry(
        &self,
        _reference: SemanticId,
        _namespace: ResolutionNamespace,
        _cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::universe::UniverseEntry>> {
        Ok(None)
    }

    /// A request-local language selection retains a universe candidate and its
    /// completion after reducing the relevant lexical cells. Unlike spelling
    /// lookup, this requires the exact reference's published scope selection.
    fn selected_universe_entry(
        &self,
        _reference: SemanticId,
        _cancellation: &CancellationToken,
    ) -> StoreResult<Option<SelectedUniverseEntry>> {
        Ok(None)
    }

    /// Resolve a shared-name digest to the identity used by this request.
    /// Missing store rows receive the request's ordinary ephemeral identity;
    /// no producer fact or persisted definition is created.
    fn intern_shared_name_digest(
        &self,
        _digest: [u8; 32],
        _cancellation: &CancellationToken,
    ) -> StoreResult<Option<SemanticId>> {
        Ok(None)
    }

    /// Read the known 32-byte digest for one selected shared semantic.
    /// Sources without shared-identity authority leave the answer unavailable.
    fn shared_name_digest_for_identity(
        &self,
        _identity: SemanticId,
        _cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        Ok(None)
    }

    /// The producer publishes complete component rows for direct structured
    /// type expressions (without requiring a generic substitution first).
    fn supports_direct_type_shapes(
        &self,
        _reference: SemanticId,
        _cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        Ok(false)
    }

    fn supports_exact_type_argument_links(
        &self,
        _reference: SemanticId,
        _cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        Ok(false)
    }

    fn supports_go_universe(&self) -> bool {
        false
    }

    /// Whether the selected Go caller package's file inventory is complete.
    /// This proves package-local placement boundaries closed for one request.
    fn go_package_inventory_complete(&self) -> Option<bool> {
        None
    }

    /// Whether a selected source fragment belongs to the caller's Go package
    /// under a complete package inventory.
    fn go_package_inventory_complete_for_fragment(&self, _fragment: BindingFragmentId) -> bool {
        false
    }

    /// Look up one bounded set of selected forward reference seeds.
    ///
    /// An exhausted result contains exactly one input-ordinal row for every
    /// query, including an explicit `None` when the selected context has no
    /// reference. A cancelled result contains no rows, so a caller cannot
    /// mistake an unread query for negative evidence, but retains all semantic
    /// evidence decoded before cancellation. Persistent and production preload
    /// sources must override this method with one bounded source read. This
    /// scalar compatibility default exists only for small hand-written sources.
    fn lookup_reference_seeds(
        &self,
        queries: &[ResolutionQuery],
        cancellation: &CancellationToken,
    ) -> StoreResult<ReferenceSeedReadOutcome> {
        assert!(
            queries.len() <= MAX_REFERENCE_SEEDS_PER_BATCH,
            "reference seed batch has {} queries; maximum is {MAX_REFERENCE_SEEDS_PER_BATCH}",
            queries.len()
        );
        if cancellation.is_cancelled() {
            return Ok(ReferenceSeedReadOutcome::cancelled(
                ResolutionCompletion::Complete,
            ));
        }

        let mut rows = Vec::with_capacity(queries.len());
        let mut evidence = BatchCompletionLedger::default();
        let mut work = 0_usize;
        for (request_ordinal, &query) in queries.iter().enumerate() {
            if cancellation.is_cancelled() {
                let (evidence, _) = evidence.finish_semantic(cancellation, &mut work);
                return Ok(ReferenceSeedReadOutcome::cancelled(evidence));
            }
            let seed = self.reference_seed(query, cancellation)?;
            let mut cancellation_observed = cancellation.is_cancelled();
            if let Some(seed) = &seed {
                cancellation_observed |=
                    evidence.include(seed.completion(), cancellation, &mut work);
            }
            if cancellation_observed || cancellation.is_cancelled() {
                let (evidence, _) = evidence.finish_semantic(cancellation, &mut work);
                return Ok(ReferenceSeedReadOutcome::cancelled(evidence));
            }
            rows.push(BatchReferenceSeed::new(request_ordinal, query, seed));
        }
        if cancellation.is_cancelled() {
            let (evidence, _) = evidence.finish_semantic(cancellation, &mut work);
            return Ok(ReferenceSeedReadOutcome::cancelled(evidence));
        }
        Ok(ReferenceSeedReadOutcome::exhausted(rows))
    }

    /// Look up the unique selected definition node for one semantic identity.
    ///
    /// This is the semantic-to-node seed for reverse traversal, not a candidate
    /// search. A source must reject duplicate selected definitions rather than
    /// choose one by row order. Cancellation may stop the lookup without
    /// manufacturing an absent definition; the engine rechecks the token before
    /// interpreting `None`.
    fn lookup_definition_node(
        &self,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<BindingNodeId>>;

    /// Look up one bounded set of selected definition nodes.
    ///
    /// With a live token, the returned rows are an exact semantic bijection
    /// with `definitions`; row order is immaterial. Cancellation may return a
    /// valid partial bijection. Persistent sources should override this method
    /// with one relational read. The compatibility default keeps hand-written
    /// sources source-compatible without weakening the bounded caller shape.
    fn lookup_definition_nodes(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<BatchDefinitionNode>> {
        assert!(
            definitions.len() <= MAX_REVERSE_TARGETS_PER_BATCH,
            "definition-node batch has {} entries; maximum is {MAX_REVERSE_TARGETS_PER_BATCH}",
            definitions.len()
        );
        let mut rows = Vec::with_capacity(definitions.len());
        for &definition in definitions {
            if cancellation.is_cancelled() {
                break;
            }
            let node = self.lookup_definition_node(definition, cancellation)?;
            if cancellation.is_cancelled() {
                break;
            }
            rows.push(BatchDefinitionNode::new(definition, node));
        }
        Ok(rows)
    }

    /// Issue exact seeds for one bounded set of reverse-classified references.
    ///
    /// The returned order is immaterial, but the result must contain exactly
    /// one source-issued seed for every request and no other seeds. The engine
    /// validates that bijection before it trusts fragment ownership or
    /// completeness carried by the seeds.
    fn issue_reverse_reference_seeds(
        &self,
        requests: &[ReverseReferenceSeedRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<ReferenceSeed>>;

    fn visit_reference_seed_batches(
        &self,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion>;

    /// Enumerate only admitted source fragments, retaining unrestricted lookup
    /// authority for definitions and dependencies outside that source domain.
    fn visit_reference_seed_batches_in_fragments(
        &self,
        fragments: &HashSet<BindingFragmentId>,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        let _ = (fragments, maximum_batch_size, cancellation, visitor);
        Err(StoreError::new(
            "source does not support scoped reference enumeration",
        ))
    }

    /// Read owners of admitted scope heads, retaining executable/type-body kind.
    /// Absence means this head has no published declaration owner. Sources that
    /// cannot answer must return an error, never certify an empty receiver chain.
    fn scope_owners_for_heads(
        &self,
        heads: &[BindingNodeId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<super::typed_lowering_dto::LoweredMemberScopeProperty>> {
        let _ = (heads, cancellation);
        Err(StoreError::new("source does not support scope-owner reads"))
    }

    fn classify_endpoint_nodes(
        &self,
        nodes: &[BindingNodeId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<BatchEndpointClassification>>;

    /// Classify through operation-owned membership reads when available.
    fn classify_endpoint_nodes_with_member_owners(
        &self,
        nodes: &[BindingNodeId],
        cancellation: &CancellationToken,
        _member_owners: &mut ClassificationMemberOwnerReader<'_>,
    ) -> StoreResult<Option<Vec<BatchEndpointClassification>>> {
        self.classify_endpoint_nodes(nodes, cancellation).map(Some)
    }

    fn match_forward_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome>;

    /// Visit forward matches in bounded output pages.
    ///
    /// Every page must contain `1..=MAX_SOURCE_ROWS_PER_BATCH` rows. The
    /// concatenated stream uses one deterministic, duplicate-free source
    /// cursor order; it is not ordered by opaque mounted runtime IDs. Request
    /// ordinals are local to `requests`. Returning `false` or observing
    /// cancellation may stop row emission, but the source must still return
    /// the full completion outcome for every request rather than coverage for
    /// only the emitted prefix. Consumers validate uniqueness and restore
    /// canonical mounted-ID order only after an exhausted read.
    ///
    /// This compatibility implementation materializes the legacy outcome and
    /// is intentionally not the preload or persistent-source hot path.
    fn visit_forward_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        let outcome = self.match_forward_candidates(requests, cancellation)?;
        visit_legacy_candidate_match_pages(outcome, requests.len(), cancellation, visitor)
    }

    /// Visit forward matches for a universal-root open-symbol request while
    /// permitting a source to return only the completion buckets consumed by
    /// the root stitcher. The default preserves the complete candidate
    /// contract for transient and preload sources.
    ///
    /// `mounts` names the only mounts whose halves the caller can use, and
    /// `None` says every selected mount's halves are usable. A persisted
    /// source probes exactly the named ones, so the read costs what the
    /// request asks for rather than what the selection holds. A source that
    /// keeps its whole fragment set in memory has nothing to seek and answers
    /// from all of it; the caller drops the rest.
    ///
    /// `None` is not a shorthand for the whole selection spelled out. A caller
    /// that means "every mount" must say so, because listing them is a vector
    /// whose length is the workspace, built once per read.
    fn visit_forward_root_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        _mounts: Option<&[SelectedResolutionMountOrdinal]>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_forward_candidate_match_pages(requests, cancellation, visitor)
    }

    /// Visit forward matches while capping each provider page for a caller
    /// that owns a tighter cooperative work limit.
    fn visit_forward_candidate_match_pages_limited(
        &self,
        requests: &[BatchCandidateRequest],
        maximum_page_rows: usize,
        _resolution_session: Option<&ResolutionSession>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        assert!((1..=MAX_SOURCE_ROWS_PER_BATCH).contains(&maximum_page_rows));
        self.visit_forward_candidate_match_pages(requests, cancellation, visitor)
    }

    fn match_reverse_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome>;

    /// Visit reverse matches in bounded output pages.
    ///
    /// This has the same ordering, completion-ownership, and compatibility
    /// guarantees as [`Self::visit_forward_candidate_match_pages`].
    fn visit_reverse_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        let outcome = self.match_reverse_candidates(requests, cancellation)?;
        visit_legacy_candidate_match_pages(outcome, requests.len(), cancellation, visitor)
    }

    /// Visit reverse matches for universal-root requests while permitting a
    /// source to return only the completion buckets consumed by the root
    /// stitcher. When present, `mounts` names the only selected mounts whose
    /// halves the caller can use and bounds the persisted read to those
    /// mounts. `None` leaves every selected mount available.
    fn visit_reverse_root_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        _mounts: Option<&[SelectedResolutionMountOrdinal]>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_reverse_candidate_match_pages(requests, cancellation, visitor)
    }

    /// Visit raw reverse matches while transferring an exact set of selected
    /// reverse-gap rows to a richer operation-local overlay.
    ///
    /// This is deliberately opt-in. Existing reverse methods remain the raw
    /// lexical contract and never inherit exclusions from an earlier call.
    /// Implementations that cannot validate exact `(fragment, gap_id)` rows
    /// fail closed for a nonempty plan instead of subtracting reason values.
    fn visit_reverse_candidate_match_pages_with_gap_exclusions_shared(
        &self,
        requests: &[BatchCandidateRequest],
        exclusions: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        if exclusions.is_empty() {
            return self.visit_reverse_candidate_match_pages(requests, cancellation, visitor);
        }
        if cancellation.is_cancelled() {
            return Ok(cancelled_candidate_completion_outcome(requests.len()));
        }
        Err(StoreError::new(
            "batch resolution source does not support exact reverse candidate gap exclusions",
        ))
    }

    fn visit_reverse_candidate_match_pages_with_gap_exclusions(
        &mut self,
        requests: &[BatchCandidateRequest],
        exclusions: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_reverse_candidate_match_pages_with_gap_exclusions_shared(
            requests,
            exclusions,
            cancellation,
            visitor,
        )
    }

    fn hydrate_candidate_paths(
        &self,
        candidates: &[CandidatePathIdentity],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<(CandidatePathIdentity, PartialPath)>>;

    fn hydrate_candidate_paths_with_origin(
        &self,
        candidates: &[CandidatePathIdentity],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<(CandidatePathIdentity, HydratedCandidatePath)>> {
        Ok(self
            .hydrate_candidate_paths(candidates, cancellation)?
            .into_iter()
            .map(|(identity, path)| {
                (
                    identity,
                    HydratedCandidatePath {
                        path,
                        origin: CandidatePathOrigin::default(),
                    },
                )
            })
            .collect())
    }

    /// Visit normalized immutable copy rules for one typed source slot.
    ///
    /// The returned completion describes semantic coverage of the selected
    /// source even when no rule row exists. Each visited rule carries its own
    /// row-local completion. Returning `Complete` with no rows therefore
    /// certifies a closed-world negative; a source with a selected-fragment gap
    /// must return that gap instead. The visitor may stop iteration by returning
    /// `false`; the batch engine uses that only for cooperative cancellation.
    fn visit_type_transfer_rules(
        &self,
        source_slot: SemanticId,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&TypeTransferRule) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion>;
}

/// Caller-owned membership reads for one endpoint classification.
/// `None` means that the operation stopped without publishing a partial result.
pub type ClassificationMemberOwnerReader<'a> = dyn FnMut(&[SemanticId]) -> StoreResult<Option<Vec<SelectedTypedRow<LoweredMemberOwnerProperty>>>>
    + 'a;

/// Hard upper bound on reference seeds sharing one lexical frame.
pub const MAX_REFERENCE_SEEDS_PER_BATCH: usize = 256;

/// Hard upper bound on definition seeds sharing one raw reverse traversal.
///
/// The fact-aware reverse executor uses a target batch only as an
/// operation-local narrowing step. Keeping the relation bounded makes the
/// later SQL shape explicit and prevents a selected workspace from becoming
/// one unbounded request rowset.
#[doc(hidden)]
pub const MAX_REVERSE_TARGETS_PER_BATCH: usize = 64;

/// Hard upper bound on one immutable candidate-source relation read.
///
/// A reverse target batch bounds semantic roots, not the number of paths in a
/// worklist level. Classifications, candidate matches, and hydrations are
/// therefore paged independently so a high-fanout level cannot become one
/// unbounded source request.
#[doc(hidden)]
pub const MAX_SOURCE_ROWS_PER_BATCH: usize = MAX_REFERENCE_SEEDS_PER_BATCH;

pub fn cancelled_candidate_completion_outcome(
    request_count: usize,
) -> BatchCandidateCompletionOutcome {
    BatchCandidateCompletionOutcome::new(
        request_count,
        cancelled_completion(),
        std::iter::repeat_n(ResolutionCompletion::Complete, request_count),
    )
}
pub fn visit_legacy_candidate_match_pages(
    outcome: BatchCandidateOutcome,
    request_count: usize,
    cancellation: &CancellationToken,
    visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
) -> StoreResult<BatchCandidateCompletionOutcome> {
    let (matches, unconditional_completion, branch_completions) = outcome.into_parts();
    let completion = BatchCandidateCompletionOutcome {
        unconditional_completion,
        branch_completions,
    };
    let mut canonical = BTreeSet::new();
    let mut work = 0_usize;
    let mut returned_evidence = CancellationEvidenceLedger::default();
    returned_evidence.include(
        completion.unconditional_completion(),
        cancellation,
        &mut work,
    );
    let mut cancelled = returned_evidence.cancellation_observed() || cancellation.is_cancelled();
    if !cancelled {
        for matched in matches {
            if poll_reverse_completion(cancellation, &mut work) {
                cancelled = true;
                break;
            }
            if matched.request_ordinal() >= request_count {
                return Err(StoreError::new(format!(
                    "candidate {:?} names invalid batch request {} of {}",
                    matched.candidate(),
                    matched.request_ordinal(),
                    request_count
                )));
            }
            let identity = (matched.request_ordinal(), matched.candidate());
            if !canonical.insert(identity) {
                return Err(StoreError::new(format!(
                    "legacy candidate adapter repeated natural identity {identity:?}"
                )));
            }
        }
    }
    if cancelled {
        return Ok(completion);
    }

    let mut page = Vec::with_capacity(MAX_SOURCE_ROWS_PER_BATCH);
    while let Some((request_ordinal, candidate)) = canonical.pop_first() {
        if poll_reverse_completion(cancellation, &mut work) {
            break;
        }
        page.push(BatchCandidateMatch::new(candidate, request_ordinal));
        if page.len() == MAX_SOURCE_ROWS_PER_BATCH {
            if !visitor(&page)? {
                return Ok(completion);
            }
            page.clear();
        }
    }
    if !page.is_empty() {
        let _ = visitor(&page)?;
    }
    Ok(completion)
}
pub fn identity_seed_path_id(seed: &ReferenceSeed) -> SeededPathKey {
    SeededPathKey::Identity {
        fragment: seed.fragment(),
        reference: seed.reference(),
        node: seed.node(),
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ReverseCandidateGapCoverageView<'_> {
    pub fn assert_borrows_parts(
        &self,
        inventory: &ReverseCandidateGapCoverage,
        endpoints: &ReverseCandidateGapCoverage,
    ) {
        assert!(std::ptr::eq(self.inventory, &inventory.inventory));
        assert!(std::ptr::eq(
            self.inventory_by_identity,
            &inventory.by_identity
        ));
        assert!(std::ptr::eq(self.endpoints, &endpoints.endpoints));
    }
}
#[cfg(any(test, feature = "test-support"))]
impl ReverseCandidateGapCoverage {
    pub fn assert_rows_and_inventory(
        &self,
        rows: &[ReverseCandidateGapRow],
        reason: ResolutionIncompleteReason,
        count: usize,
    ) {
        assert_eq!(self.by_identity.len(), rows.len());
        for row in rows {
            let contribution = &self.by_identity[&row.identity];
            assert_eq!(contribution.location, row.location);
            assert_eq!(contribution.reason, row.reason);
        }
        assert_eq!(self.inventory.counts[&reason], count);
    }
}

use super::batch_metrics::ResolutionBatchMetrics;
/// One canonical point answer within an atomically returned batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchedReferenceAnswer {
    reference: SemanticId,
    answer: ResolutionAnswer,
}

impl BatchedReferenceAnswer {
    pub fn new(reference: SemanticId, answer: ResolutionAnswer) -> Self {
        Self { reference, answer }
    }
    pub const fn reference(&self) -> SemanticId {
        self.reference
    }

    pub const fn answer(&self) -> &ResolutionAnswer {
        &self.answer
    }

    pub fn into_parts(self) -> (SemanticId, ResolutionAnswer) {
        (self.reference, self.answer)
    }
}

/// Atomically returned point answers and their operation-local work evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceBatchAnswer {
    answers: Box<[BatchedReferenceAnswer]>,
    completion: ResolutionCompletion,
    metrics: ResolutionBatchMetrics,
}

impl ReferenceBatchAnswer {
    pub fn answer_mut(&mut self, reference: SemanticId) -> Option<&mut ResolutionAnswer> {
        self.answers
            .binary_search_by_key(&reference, BatchedReferenceAnswer::reference)
            .ok()
            .map(|index| &mut self.answers[index].answer)
    }

    pub fn new(
        mut answers: Box<[BatchedReferenceAnswer]>,
        completion: ResolutionCompletion,
        metrics: ResolutionBatchMetrics,
    ) -> Self {
        if !answers
            .windows(2)
            .all(|pair| pair[0].reference() < pair[1].reference())
        {
            answers.sort_by_key(BatchedReferenceAnswer::reference);
            assert!(
                answers
                    .windows(2)
                    .all(|pair| pair[0].reference() < pair[1].reference()),
                "ReferenceBatchAnswer::new requires distinct reference IDs"
            );
        }
        Self {
            answers,
            completion,
            metrics,
        }
    }
    pub fn answers(&self) -> &[BatchedReferenceAnswer] {
        &self.answers
    }

    pub fn answer(&self, reference: SemanticId) -> Option<&ResolutionAnswer> {
        self.answers
            .binary_search_by_key(&reference, BatchedReferenceAnswer::reference)
            .ok()
            .map(|index| self.answers[index].answer())
    }

    pub fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }

    pub const fn metrics(&self) -> ResolutionBatchMetrics {
        self.metrics
    }

    pub fn into_parts(
        self,
    ) -> (
        Box<[BatchedReferenceAnswer]>,
        ResolutionCompletion,
        ResolutionBatchMetrics,
    ) {
        (self.answers, self.completion, self.metrics)
    }
}

/// Completion and work evidence from a fragment-major batch stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionBatchSummary {
    completion: ResolutionCompletion,
    metrics: ResolutionBatchMetrics,
}

impl ResolutionBatchSummary {
    pub fn new(completion: ResolutionCompletion, metrics: ResolutionBatchMetrics) -> Self {
        Self {
            completion,
            metrics,
        }
    }
    pub fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }

    pub const fn metrics(&self) -> ResolutionBatchMetrics {
        self.metrics
    }
}

impl BatchCandidateRequest {
    /// Whether one stored path endpoint can still unify with this request's.
    ///
    /// The index predicate in front of the full unification its callers run
    /// after hydration: it rejects only what cannot unify, and it decides the
    /// whole shared fixed prefix, not only its first cell. A row-backed
    /// candidate source can key a seek on the first cell alone
    /// (`resolution_paths_forward`), so it applies this to what the seek
    /// offers, exactly as the in-heap index does. Living here rather than in
    /// `engine.rs` is what lets one predicate serve both sources.
    #[doc(hidden)]
    pub fn admits_candidate(&self, offered: &EndpointSignature) -> bool {
        super::candidate_admission::endpoint_admits_candidate(self.endpoint(), offered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#15556: public batch construction must preserve binary-search lookup invariants")]
    fn reference_batch_answer_sorts_descending_inputs_for_both_lookups() {
        let references = [1, 2, 3].map(|index| SemanticId::local(0, index));
        let answers = references
            .iter()
            .rev()
            .map(|&reference| {
                BatchedReferenceAnswer::new(
                    reference,
                    ResolutionAnswer::new(
                        vec![reference],
                        Vec::new(),
                        ResolutionCompletion::Complete,
                    ),
                )
            })
            .collect();
        let mut batch = ReferenceBatchAnswer::new(
            answers,
            ResolutionCompletion::Complete,
            ResolutionBatchMetrics::default(),
        );
        assert_eq!(
            batch
                .answers()
                .iter()
                .map(BatchedReferenceAnswer::reference)
                .collect::<Vec<_>>(),
            references,
        );
        for reference in references {
            assert_eq!(batch.answer(reference).unwrap().targets(), &[reference]);
            *batch.answer_mut(reference).unwrap() =
                ResolutionAnswer::new(Vec::new(), Vec::new(), ResolutionCompletion::Complete);
            assert!(batch.answer(reference).unwrap().targets().is_empty());
        }
    }

    #[test]
    fn convention_reference_metadata_admits_callable_receiver_origin() {
        let explicit = FactReferenceSiteMetadata::new(
            ResolutionSiteId::new(1),
            ResolutionNamespace::Callable,
            ResolutionSiteKind::ConventionReference,
            0,
            1,
            false,
            None,
            Some(ResolutionCallableReceiverOrigin::CurrentInstance),
        );
        assert_eq!(
            explicit.site_kind(),
            ResolutionSiteKind::ConventionReference
        );
        assert!(explicit.is_callable_reference());
        assert_eq!(
            explicit.callable_receiver_origin(),
            Some(ResolutionCallableReceiverOrigin::CurrentInstance)
        );
        let implicit = FactReferenceSiteMetadata::new(
            ResolutionSiteId::new(1),
            ResolutionNamespace::Callable,
            ResolutionSiteKind::ConventionReference,
            0,
            1,
            true,
            None,
            Some(ResolutionCallableReceiverOrigin::Implicit),
        );
        assert_eq!(
            implicit.site_kind(),
            ResolutionSiteKind::ConventionReference
        );
        let unqualified_none = FactReferenceSiteMetadata::new(
            ResolutionSiteId::new(1),
            ResolutionNamespace::Callable,
            ResolutionSiteKind::ConventionReference,
            0,
            1,
            true,
            None,
            None,
        );
        assert_eq!(
            unqualified_none.site_kind(),
            ResolutionSiteKind::ConventionReference
        );
    }

    #[test]
    #[should_panic(expected = "convention reference cannot have a super receiver")]
    fn convention_reference_metadata_rejects_super_receiver() {
        FactReferenceSiteMetadata::new(
            ResolutionSiteId::new(1),
            ResolutionNamespace::Callable,
            ResolutionSiteKind::ConventionReference,
            0,
            1,
            false,
            None,
            Some(ResolutionCallableReceiverOrigin::Super),
        );
    }

    #[test]
    #[should_panic(expected = "receiver origin requires a callable or field reference")]
    fn convention_reference_value_metadata_rejects_receiver_origin() {
        let _ = FactReferenceSiteMetadata::new(
            ResolutionSiteId::new(1),
            ResolutionNamespace::Value,
            ResolutionSiteKind::ConventionReference,
            0,
            1,
            false,
            None,
            Some(ResolutionCallableReceiverOrigin::ExplicitExpression),
        );
    }

    #[test]
    #[hardwon("#15556: duplicate batch reference IDs must fail before binary-search lookup")]
    #[should_panic(expected = "ReferenceBatchAnswer::new requires distinct reference IDs")]
    fn reference_batch_answer_rejects_duplicate_references() {
        let answers = [2, 1, 2]
            .map(|index| {
                BatchedReferenceAnswer::new(
                    SemanticId::local(0, index),
                    ResolutionAnswer::new(Vec::new(), Vec::new(), ResolutionCompletion::Complete),
                )
            })
            .into();
        ReferenceBatchAnswer::new(
            answers,
            ResolutionCompletion::Complete,
            ResolutionBatchMetrics::default(),
        );
    }
}
