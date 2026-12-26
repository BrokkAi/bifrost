//! Bounded, file-major stitching over immutable fragment rows.
//!
//! This module is the batch seam for the preload checkpoint. Candidate
//! matching and path hydration are intentionally separate: a source first
//! returns globally keyed rows, then the engine hydrates each distinct path at
//! most once into an immutable operation-owned store. Frames retain admitted
//! identities; the store dies with the request.

pub use super::batch_contracts::*;
#[cfg(test)]
use brokk_bifrost_core::analyzer::type_layers::{LayerChange, TypeLayers};

use std::collections::{BTreeMap, BTreeSet};

use brokk_bifrost_core::analyzer::Language;
#[cfg(test)]
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionCallableReceiverOrigin, ResolutionNamespace, ResolutionSiteKind,
};
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::hash::{HashMap, HashSet, map_with_capacity};
use brokk_bifrost_store_api::error::{Result as StoreResult, StoreError};

#[cfg(test)]
use super::completion_reasons::{CompletionReasonUnion, CompletionReasons};
use super::engine::{
    CANCELLATION_QUANTUM, CompletedBinding, CompletedPath, IncompleteTerminalPath,
    ReferenceSearchAnswer, ResolutionQuery, apply_type_transfer_rules, cancelled_completion,
    classify_completed_binding, endpoint_is_balanced, identity_path,
    select_paths_with_cancellation_evidence, select_paths_with_lazy_access,
    select_paths_with_lazy_candidate_filter,
};
use super::fact_source::{DeclarationAccessDecision, DeclarationAccessRow, SelectedTypedRow};
use super::local_identity::{ResolutionSemanticIdentity, SelectedResolutionMountOrdinal};
use super::model::{
    BindingFragmentId, BindingNodeId, DerivationKey, EndpointSignature, PartialPath, PartialPathId,
    ResolutionAnswer, ResolutionCompletion, ResolutionIncompleteReason, SemanticId, SharedNameId,
    StackPattern, TypeTransferRule, TypedFrontierState,
};
use super::saturation::{CycleCompletenessCertifier, SaturationBranch, SaturationDecision};
use super::selected_context::SelectedContextOverlay;
use super::typed_fact_lowering::LoweredMemberOwnerProperty;

/// Access and membership reads borrow their operation only while invoked.
pub(super) trait BatchOperationReadProvider {
    fn selection_access(&mut self) -> Option<&mut dyn BatchSelectionAccess>;
    fn member_owners_for_definitions(
        &mut self,
        definitions: &[SemanticId],
    ) -> StoreResult<Option<Vec<SelectedTypedRow<LoweredMemberOwnerProperty>>>>;
    fn classify_rust_unseeded_reference(
        &mut self,
        _reference: SemanticId,
    ) -> StoreResult<Option<super::model::RustUnseededReferenceClassification>> {
        Ok(None)
    }
}

pub(super) trait BatchSelectionAccess {
    fn qualify_path(
        &mut self,
        reference: SemanticId,
        path: &mut super::PartialPath,
    ) -> StoreResult<Option<bool>>;

    fn prepare_candidates(
        &mut self,
        reference: SemanticId,
        definitions: &[SemanticId],
    ) -> StoreResult<Option<HashMap<SemanticId, DeclarationAccessRow>>>;

    fn lookup(
        &mut self,
        reference: SemanticId,
        definitions: &[SemanticId],
    ) -> StoreResult<Option<Vec<DeclarationAccessDecision>>>;
}

pub(super) fn classify_operation_endpoints<S: BatchResolutionFragmentSource + ?Sized>(
    source: &S,
    nodes: &[BindingNodeId],
    cancellation: &CancellationToken,
    provider: Option<&mut dyn BatchOperationReadProvider>,
) -> StoreResult<Option<Vec<BatchEndpointClassification>>> {
    if let Some(provider) = provider {
        source.classify_endpoint_nodes_with_member_owners(nodes, cancellation, &mut |definitions| {
            provider.member_owners_for_definitions(definitions)
        })
    } else {
        source
            .classify_endpoint_nodes(nodes, cancellation)
            .map(Some)
    }
}

pub use super::batch_contracts::CandidatePathIdentity;

pub use super::batch_contracts::{FactReferenceSiteMetadata, ReferenceLocalPathEvidence};

/// One reference and the already-enumerated node that starts its path.
/// Immutable candidate bodies retained by one operation identity domain.
/// Frames retain only admitted keys; no candidate reference survives a poll.
/// The store ends with its operation or with an independently numbered nested
/// evaluation, and publishing an existing key never replaces its value.
#[derive(Debug, Default)]
pub struct CandidatePathStore {
    paths: HashMap<CandidatePathIdentity, PartialPath>,
}

pub(super) enum CandidatePathStoreHandle<'a> {
    Owned(CandidatePathStore),
    Borrowed(&'a mut CandidatePathStore),
}

impl std::ops::Deref for CandidatePathStoreHandle<'_> {
    type Target = CandidatePathStore;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Owned(paths) => paths,
            Self::Borrowed(paths) => paths,
        }
    }
}

impl std::ops::DerefMut for CandidatePathStoreHandle<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Owned(paths) => paths,
            Self::Borrowed(paths) => paths,
        }
    }
}

impl CandidatePathStore {
    fn publish(&mut self, identity: CandidatePathIdentity, path: PartialPath) {
        use std::collections::hash_map::Entry;
        match self.paths.entry(identity) {
            Entry::Occupied(existing) => {
                debug_assert_eq!(
                    existing.get(),
                    &path,
                    "one candidate identity has immutable content"
                );
            }
            Entry::Vacant(entry) => {
                entry.insert(path);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithheldLexicalTargets {
    pub targets: Box<[SemanticId]>,
    pub reason: ResolutionIncompleteReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DemandedReferenceEntry {
    pub(super) answer: super::fact_resolution::AnswerEntry,
    pub(super) scope: Option<super::ClosedQueryScope>,
    pub(super) withheld: Option<WithheldLexicalTargets>,
    pub(super) consumed_walk: bool,
    pub(super) labelled_incomplete: bool,
}

/// Exhausted immutable endpoint artifacts and demanded answers retained by
/// their existing optional operation/request owner. Candidate bodies live in
/// the separate, mandatory CandidatePathStore, so uncached callers do not
/// enable answer memoization or owner-frontier charge deduplication.
///
/// Go point requests can share this cache within a caller file; their fresh
/// fact operations still own separate candidate stores. Every map is bounded
/// by the endpoints, nodes, references or owner frontiers that request touches.
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct ForwardCandidateArtifactCache {
    endpoint_matches: HashMap<EndpointSignature, CachedForwardEndpointMatch>,
    endpoint_classifications: HashMap<BindingNodeId, BatchEndpointClassification>,
    unconditional_completion: Option<ResolutionCompletion>,
    /// The exhausted lexical answer of one demanded reference under one
    /// selection authority. A second root task demanding the same reference
    /// takes this instead of starting a second arity-one forward batch for it,
    /// which is where the repeated seed reads, candidate reads, hydrations and
    /// typed reads of the graph route were going. Only complete, live answers
    /// are published here: see `retain_demanded_reference_answer`.
    demanded_reference_answers: HashMap<
        DemandedReferenceKey,
        super::query_obligations::ClosedQueryValue<DemandedReferenceEntry>,
    >,
    /// Finalizer payload from the current fill, including reads whose answer
    /// could not be retained by the demanded-reference memo.
    finalized_withheld: HashMap<DemandedReferenceKey, WithheldLexicalTargets>,
    /// Budget accounting shared by the type and member stages of one receiver
    /// query. The selected authority keeps unrelated frontiers distinct.
    expanded_owner_frontiers: HashSet<DemandedReferenceKey>,
    #[cfg(any(test, feature = "test-support"))]
    cache_hits: std::cell::Cell<usize>,
}

impl ForwardCandidateArtifactCache {
    pub(super) fn record_finalized_withheld(
        &mut self,
        key: DemandedReferenceKey,
        withheld: Option<&WithheldLexicalTargets>,
    ) {
        if let Some(withheld) = withheld {
            self.finalized_withheld.insert(key, withheld.clone());
        } else {
            self.finalized_withheld.remove(&key);
        }
    }

    pub(super) fn finalized_withheld(
        &self,
        key: &DemandedReferenceKey,
    ) -> Option<&WithheldLexicalTargets> {
        self.finalized_withheld.get(key)
    }
    #[doc(hidden)]
    pub fn reset_owner_expansions(&mut self) {
        self.expanded_owner_frontiers.clear();
    }

    pub(super) fn owner_frontier_expanded(&self, key: &DemandedReferenceKey) -> bool {
        self.expanded_owner_frontiers.contains(key)
    }

    pub(super) fn retain_owner_expansion(&mut self, key: DemandedReferenceKey) {
        self.expanded_owner_frontiers.insert(key);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn record_cache_hit(&self) {
        self.cache_hits.set(self.cache_hits.get() + 1);
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn cache_hit_count(&self) -> usize {
        self.cache_hits.get()
    }

    pub(super) fn demanded_reference_answer(
        &self,
        key: &DemandedReferenceKey,
        consumer: &mut super::QueryObligations,
    ) -> Option<&DemandedReferenceEntry> {
        Some(self.demanded_reference_answers.get(key)?.read(consumer))
    }
    pub(super) fn has_demanded_reference_answer(&self, key: &DemandedReferenceKey) -> bool {
        self.demanded_reference_answers.contains_key(key)
    }

    /// Publish one demanded reference's exhausted answer.
    ///
    /// The caller has already established that the answer is complete or
    /// finalizer-labelled incomplete and that
    /// its evaluation is live; this only refuses to overwrite, because one key
    /// has one answer and a second one would mean the key is not the whole
    /// identity of the question.
    pub(super) fn retain_demanded_reference_answer(
        &mut self,
        key: DemandedReferenceKey,
        finalized: super::fact_resolution::MemoizedLexicalAnswer,
        query_scope: Option<super::ClosedQueryScope>,
        obligations: super::QueryObligations,
    ) {
        // Ordinary route-discharge receipts are evaluator-local. This memo
        // carries only the immutable lexical value and its query scope/pending
        // assumptions, not whichever unrelated receipts its consumer held.
        let (answer, withheld, consumed_walk, labelled_incomplete) = finalized.into_parts();
        let mut entry = DemandedReferenceEntry {
            answer,
            scope: query_scope,
            withheld,
            consumed_walk,
            labelled_incomplete,
        };
        let mut scope = obligations;
        if let Some(existing) = self.demanded_reference_answers.get(&key) {
            let prior = existing.read(&mut scope);
            if let Some(prior_scope) = &prior.scope {
                entry
                    .scope
                    .get_or_insert_with(Default::default)
                    .merge(prior_scope.clone());
            }
            let mut comparable = prior.clone();
            if let Some(new_scope) = &entry.scope {
                comparable
                    .scope
                    .get_or_insert_with(Default::default)
                    .merge(new_scope.clone());
            }
            assert_eq!(
                comparable, entry,
                "one demanded reference key has one exhausted binding: {key:?}"
            );
        }
        let value = super::query_obligations::ClosedQueryValue::new(entry, scope);
        self.demanded_reference_answers.insert(key, value);
    }

    /// How many demanded-reference answers this operation retained, and an
    /// estimate of their structural payload bytes.
    ///
    /// Walks every entry, so the caller must only ask when an instrument is
    /// on. Charges each answer its key, inline footprint, targets, witnesses,
    /// witness steps and ordered lookup alternatives with endpoint stacks.
    /// Excludes allocator overhead and shared completion reason lists (the
    /// seed-key profile counts those separately for seeds).
    pub(super) fn demanded_reference_memo_size(&self) -> (usize, usize) {
        let mut bytes = 0_usize;
        let mut seen_evidence = HashSet::default();
        for (key, answer) in &self.demanded_reference_answers {
            // Instrumentation does not consume a binding, but uses the same
            // recording accessor with a local accounting scope.
            let mut scope = super::QueryObligations::empty();
            bytes += size_of_val(key)
                + answer
                    .read(&mut scope)
                    .answer
                    .structural_bytes(&mut seen_evidence);
        }
        (self.demanded_reference_answers.len(), bytes)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ForwardCandidateArtifactCache {
    pub(super) fn artifact_counts(
        &self,
        candidate_paths: &CandidatePathStore,
    ) -> (usize, usize, usize) {
        (
            self.endpoint_matches.len(),
            candidate_paths.paths.len(),
            self.endpoint_classifications.len(),
        )
    }

    pub(super) fn demanded_reference_entries(&self) -> usize {
        self.demanded_reference_answers.len()
    }
}

/// Report one operation's demanded-reference memo before it is dropped.
///
/// The operation itself has no other end-of-life hook, and the whole point of
/// the measurement is the size the memo reached, which only the drop knows.
/// With the instrument off this is one `OnceLock` load.
impl Drop for ForwardCandidateArtifactCache {
    fn drop(&mut self) {
        if !super::seed_key_profile::enabled() {
            return;
        }
        let (entries, bytes) = self.demanded_reference_memo_size();
        super::seed_key_profile::record_demanded_reference_memo(entries, bytes);
    }
}

#[derive(Debug)]
struct CachedForwardEndpointMatch {
    candidates: Box<[CandidatePathIdentity]>,
    branch_completion: ResolutionCompletion,
}

/// A borrowed view of one immutable SQL context and its explicit base source.
/// No candidate bodies or candidate index survive an individual read.
#[doc(hidden)]
pub struct SelectedContextPathFragmentSource<'a> {
    base: &'a dyn BatchResolutionFragmentSource,
    paths: &'a dyn super::SelectedContextPathSource,
    token: super::SelectedContextPathToken,
    session: Option<&'a ResolutionSession>,
    go_package_inventory_complete: Option<bool>,
    go_package_inventory_fragments: Option<&'a HashMap<BindingFragmentId, bool>>,
}

impl<'a> SelectedContextPathFragmentSource<'a> {
    #[doc(hidden)]
    pub fn new(
        base: &'a dyn BatchResolutionFragmentSource,
        paths: &'a dyn super::SelectedContextPathSource,
        token: super::SelectedContextPathToken,
        session: Option<&'a ResolutionSession>,
    ) -> Self {
        Self {
            base,
            paths,
            token,
            session,
            go_package_inventory_complete: None,
            go_package_inventory_fragments: None,
        }
    }

    pub fn with_go_package_inventory(
        mut self,
        complete: Option<bool>,
        fragments: &'a HashMap<BindingFragmentId, bool>,
    ) -> Self {
        self.go_package_inventory_complete = complete;
        self.go_package_inventory_fragments = Some(fragments);
        self
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        maximum_page_rows: usize,
        session: Option<&ResolutionSession>,
        cancellation: &CancellationToken,
        visit_base: impl FnOnce(
            &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
        ) -> StoreResult<BatchCandidateCompletionOutcome>,
        visit_additions: impl FnOnce(
            BatchCandidateCompletionOutcome,
            &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
        ) -> StoreResult<BatchCandidateCompletionOutcome>,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        assert_canonical_candidate_requests(requests);
        assert!((1..=MAX_SOURCE_ROWS_PER_BATCH).contains(&maximum_page_rows));
        let session = session.or(self.session);
        let mut publisher = BoundedCandidatePagePublisher::new(visitor, maximum_page_rows);
        let mut seen = HashSet::default();
        let mut work = 0;
        let mut cancelled = cancellation.is_cancelled();
        let mut completion = visit_base(&mut |page| {
            if publisher.stopped() {
                return Err(StoreError::new(
                    "base source emitted after context visitor stopped",
                ));
            }
            assert!(!page.is_empty() && page.len() <= MAX_SOURCE_ROWS_PER_BATCH);
            let candidates = page
                .iter()
                .map(|row| row.candidate())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            let Some(collisions) =
                self.paths
                    .hydrate_context_paths(self.token, &candidates, cancellation)?
            else {
                cancelled = true;
                return Ok(false);
            };
            if !collisions.is_empty() {
                return Err(StoreError::new(format!(
                    "selected context collides with base candidate paths: {collisions:?}"
                )));
            }
            for &row in page {
                if session.is_some_and(|session| !session.scope_step())
                    || poll_overlay_work(cancellation, &mut work)
                {
                    cancelled = true;
                    return Ok(false);
                }
                if row.request_ordinal() >= requests.len() || !seen.insert(row) {
                    return Err(StoreError::new(format!(
                        "invalid or repeated base candidate {row:?}"
                    )));
                }
                if !publisher.push(row, cancellation)? {
                    cancelled |= cancellation.is_cancelled();
                    return Ok(false);
                }
            }
            Ok(!publisher.stopped())
        })?;
        cancelled |= completion_contains_cancelled_with_poll(
            completion.unconditional_completion(),
            cancellation,
            &mut work,
        );
        if !publisher.stopped() && !cancelled {
            completion = visit_additions(completion, &mut |page| {
                // The SQL reader charges each offered addition once. Its one-row
                // internal pages feed this shared base/addition output buffer.
                for &row in page {
                    if row.request_ordinal() >= requests.len() || !seen.insert(row) {
                        return Err(StoreError::new(format!(
                            "invalid or repeated context candidate {row:?}"
                        )));
                    }
                    if !publisher.push(row, cancellation)? {
                        return Ok(false);
                    }
                }
                Ok(!publisher.stopped())
            })?;
            cancelled |= completion_contains_cancelled_with_poll(
                completion.unconditional_completion(),
                cancellation,
                &mut work,
            );
        }
        if !publisher.stopped() && !cancelled {
            publisher.finish(cancellation)?;
        }
        if cancelled || cancellation.is_cancelled() {
            Ok(include_overlay_candidate_cancellation(
                completion,
                cancellation,
                &mut work,
            ))
        } else {
            Ok(completion)
        }
    }
    fn materialize_forward_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        materialize_forward_candidate_pages(requests.len(), cancellation, |visitor| {
            self.visit_forward_candidate_match_pages(requests, cancellation, visitor)
        })
    }

    fn materialize_reverse_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        materialize_reverse_candidate_pages(requests.len(), cancellation, |visitor| {
            self.visit_reverse_candidate_match_pages(requests, cancellation, visitor)
        })
    }
}

impl BatchResolutionFragmentSource for SelectedContextPathFragmentSource<'_> {
    fn go_import_publication(
        &self,
        definition: SemanticId,
    ) -> StoreResult<Option<super::selected_context::GoRemoteImportPublication>> {
        self.base.go_import_publication(definition)
    }

    fn root_reference_token(
        &self,
        reference: SemanticId,
        candidate: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.base
            .root_reference_token(reference, candidate, cancellation)
    }

    fn jvm_selected_root_presence(
        &self,
        root_fqn: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<JvmSelectedRootPresence> {
        self.base.jvm_selected_root_presence(root_fqn, cancellation)
    }
    fn candidate_admission_session(&self) -> Option<&ResolutionSession> {
        self.session
            .or_else(|| self.base.candidate_admission_session())
    }

    fn proof_identity_content_digest(
        &self,
        key: super::ResolutionIdentityDigestKey,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        self.base.proof_identity_content_digest(key, cancellation)
    }

    fn identity_content_digest(
        &self,
        key: super::ResolutionIdentityDigestKey,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        self.base.identity_content_digest(key, cancellation)
    }

    /// The overlay adds paths to what the base answers; it does not change
    /// which selection answers, so the base names the authority.
    fn selection_authority(&self) -> Option<SeedReadAuthority> {
        self.base.selection_authority()
    }

    fn go_package_inventory_complete(&self) -> Option<bool> {
        self.go_package_inventory_complete
            .or_else(|| self.base.go_package_inventory_complete())
    }

    fn go_package_inventory_complete_for_fragment(&self, fragment: BindingFragmentId) -> bool {
        self.go_package_inventory_fragments
            .and_then(|fragments| fragments.get(&fragment).copied())
            .unwrap_or_else(|| {
                self.base
                    .go_package_inventory_complete_for_fragment(fragment)
            })
    }

    fn supports_direct_type_shapes(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.base
            .supports_direct_type_shapes(reference, cancellation)
    }

    fn supports_exact_type_argument_links(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.base
            .supports_exact_type_argument_links(reference, cancellation)
    }

    fn supports_go_universe(&self) -> bool {
        self.go_package_inventory_complete.is_some() || self.base.supports_go_universe()
    }

    fn namespace_definition_languages(&self) -> Vec<brokk_bifrost_core::analyzer::Language> {
        self.base.namespace_definition_languages()
    }

    fn semantic_language_of(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<brokk_bifrost_core::analyzer::Language>> {
        self.base.semantic_language_of(identity, cancellation)
    }

    fn universe_entry(
        &self,
        reference: SemanticId,
        namespace: ResolutionNamespace,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::universe::UniverseEntry>> {
        self.base.universe_entry(reference, namespace, cancellation)
    }

    fn selected_universe_entry(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SelectedUniverseEntry>> {
        self.base.selected_universe_entry(reference, cancellation)
    }

    fn intern_shared_name_digest(
        &self,
        digest: [u8; 32],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SemanticId>> {
        self.base.intern_shared_name_digest(digest, cancellation)
    }

    fn shared_name_digest_for_identity(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        self.base
            .shared_name_digest_for_identity(identity, cancellation)
    }
    fn admits_reverse_reference(&self, reference: SemanticId) -> bool {
        self.base.admits_reverse_reference(reference)
    }

    fn scope_reverse_inventory_completion(
        &self,
        completion: &ResolutionCompletion,
    ) -> ResolutionCompletion {
        self.base.scope_reverse_inventory_completion(completion)
    }

    fn reference_seed(
        &self,
        query: ResolutionQuery,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<ReferenceSeed>> {
        self.base.reference_seed(query, cancellation)
    }

    fn lookup_reference_seeds(
        &self,
        queries: &[ResolutionQuery],
        cancellation: &CancellationToken,
    ) -> StoreResult<ReferenceSeedReadOutcome> {
        self.base.lookup_reference_seeds(queries, cancellation)
    }

    fn lookup_definition_node(
        &self,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<BindingNodeId>> {
        super::lookup_definition_node(self.base, definition, cancellation)
    }

    fn lookup_definition_nodes(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<BatchDefinitionNode>> {
        self.base.lookup_definition_nodes(definitions, cancellation)
    }

    fn issue_reverse_reference_seeds(
        &self,
        requests: &[ReverseReferenceSeedRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<ReferenceSeed>> {
        self.base
            .issue_reverse_reference_seeds(requests, cancellation)
    }

    fn visit_reference_seed_batches(
        &self,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        self.base
            .visit_reference_seed_batches(maximum_batch_size, cancellation, visitor)
    }

    fn visit_reference_seed_batches_in_fragments(
        &self,
        fragments: &HashSet<BindingFragmentId>,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        self.base.visit_reference_seed_batches_in_fragments(
            fragments,
            maximum_batch_size,
            cancellation,
            visitor,
        )
    }

    fn visit_type_transfer_rules(
        &self,
        source_slot: SemanticId,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&TypeTransferRule) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        self.base
            .visit_type_transfer_rules(source_slot, cancellation, visitor)
    }

    fn scope_owners_for_heads(
        &self,
        heads: &[BindingNodeId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<super::typed_fact_lowering::LoweredMemberScopeProperty>> {
        self.base.scope_owners_for_heads(heads, cancellation)
    }

    fn classify_endpoint_nodes(
        &self,
        nodes: &[BindingNodeId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<BatchEndpointClassification>> {
        self.base.classify_endpoint_nodes(nodes, cancellation)
    }

    fn classify_endpoint_nodes_with_member_owners(
        &self,
        nodes: &[BindingNodeId],
        cancellation: &CancellationToken,
        member_owners: &mut ClassificationMemberOwnerReader<'_>,
    ) -> StoreResult<Option<Vec<BatchEndpointClassification>>> {
        self.base
            .classify_endpoint_nodes_with_member_owners(nodes, cancellation, member_owners)
    }

    fn match_forward_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        self.materialize_forward_candidates(requests, cancellation)
    }
    fn visit_forward_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_candidates(
            requests,
            MAX_SOURCE_ROWS_PER_BATCH,
            self.session,
            cancellation,
            |emit| {
                self.base
                    .visit_forward_candidate_match_pages(requests, cancellation, emit)
            },
            |completion, emit| {
                self.paths.visit_context_forward_additions(
                    self.token,
                    requests,
                    completion,
                    1,
                    cancellation,
                    self.session,
                    emit,
                )
            },
            visitor,
        )
    }
    fn visit_forward_root_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        mounts: Option<&[SelectedResolutionMountOrdinal]>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_candidates(
            requests,
            MAX_SOURCE_ROWS_PER_BATCH,
            self.session,
            cancellation,
            |emit| {
                self.base.visit_forward_root_candidate_match_pages(
                    requests,
                    mounts,
                    cancellation,
                    emit,
                )
            },
            |completion, emit| {
                self.paths.visit_context_forward_additions(
                    self.token,
                    requests,
                    completion,
                    1,
                    cancellation,
                    self.session,
                    emit,
                )
            },
            visitor,
        )
    }

    fn match_reverse_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        self.materialize_reverse_candidates(requests, cancellation)
    }
    fn visit_reverse_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_candidates(
            requests,
            MAX_SOURCE_ROWS_PER_BATCH,
            self.session,
            cancellation,
            |emit| {
                self.base
                    .visit_reverse_candidate_match_pages(requests, cancellation, emit)
            },
            |completion, emit| {
                self.paths.visit_context_reverse_additions(
                    self.token,
                    requests,
                    completion,
                    1,
                    cancellation,
                    self.session,
                    emit,
                )
            },
            visitor,
        )
    }
    fn visit_reverse_root_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        mounts: Option<&[SelectedResolutionMountOrdinal]>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_candidates(
            requests,
            MAX_SOURCE_ROWS_PER_BATCH,
            self.session,
            cancellation,
            |emit| {
                self.base.visit_reverse_root_candidate_match_pages(
                    requests,
                    mounts,
                    cancellation,
                    emit,
                )
            },
            |completion, emit| {
                self.paths.visit_context_reverse_additions(
                    self.token,
                    requests,
                    completion,
                    1,
                    cancellation,
                    self.session,
                    emit,
                )
            },
            visitor,
        )
    }

    fn visit_forward_candidate_match_pages_limited(
        &self,
        requests: &[BatchCandidateRequest],
        maximum_page_rows: usize,
        session: Option<&ResolutionSession>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        let session = session.or(self.session);
        self.visit_candidates(
            requests,
            maximum_page_rows,
            session,
            cancellation,
            |emit| {
                self.base.visit_forward_candidate_match_pages_limited(
                    requests,
                    maximum_page_rows,
                    session,
                    cancellation,
                    emit,
                )
            },
            |completion, emit| {
                self.paths.visit_context_forward_additions(
                    self.token,
                    requests,
                    completion,
                    1,
                    cancellation,
                    session,
                    emit,
                )
            },
            visitor,
        )
    }

    fn visit_reverse_candidate_match_pages_with_gap_exclusions_shared(
        &self,
        requests: &[BatchCandidateRequest],
        exclusions: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_candidates(
            requests,
            MAX_SOURCE_ROWS_PER_BATCH,
            self.session,
            cancellation,
            |emit| {
                self.base
                    .visit_reverse_candidate_match_pages_with_gap_exclusions_shared(
                        requests,
                        exclusions,
                        cancellation,
                        emit,
                    )
            },
            |completion, emit| {
                self.paths.visit_context_reverse_additions(
                    self.token,
                    requests,
                    completion,
                    1,
                    cancellation,
                    self.session,
                    emit,
                )
            },
            visitor,
        )
    }

    fn hydrate_candidate_paths(
        &self,
        candidates: &[CandidatePathIdentity],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<(CandidatePathIdentity, PartialPath)>> {
        Ok(self
            .hydrate_candidate_paths_with_origin(candidates, cancellation)?
            .into_iter()
            .map(|(id, row)| (id, row.path))
            .collect())
    }

    fn hydrate_candidate_paths_with_origin(
        &self,
        candidates: &[CandidatePathIdentity],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<(CandidatePathIdentity, HydratedCandidatePath)>> {
        assert!(candidates.len() <= MAX_SOURCE_ROWS_PER_BATCH);
        let requested = candidates.iter().copied().collect::<HashSet<_>>();
        if requested.len() != candidates.len() {
            return Err(StoreError::new(format!(
                "context hydration repeated input identities: {candidates:?}"
            )));
        }
        let Some(context_rows) =
            self.paths
                .hydrate_context_paths(self.token, candidates, cancellation)?
        else {
            return Ok(Vec::new());
        };
        let mut rows = BTreeMap::new();
        for (candidate, path) in context_rows {
            let path = HydratedCandidatePath {
                path,
                origin: CandidatePathOrigin::default(),
            };
            if !requested.contains(&candidate) || rows.insert(candidate, path).is_some() {
                return Err(StoreError::new(format!(
                    "context hydration returned foreign or duplicate identity {candidate:?}"
                )));
            }
        }
        let remaining = candidates
            .iter()
            .copied()
            .filter(|candidate| !rows.contains_key(candidate))
            .collect::<Vec<_>>();
        if !remaining.is_empty() {
            for (candidate, path) in self
                .base
                .hydrate_candidate_paths_with_origin(&remaining, cancellation)?
            {
                if !requested.contains(&candidate) || rows.insert(candidate, path).is_some() {
                    return Err(StoreError::new(format!(
                        "base hydration returned foreign or duplicate identity {candidate:?}"
                    )));
                }
            }
        }
        if !cancellation.is_cancelled() && rows.len() != candidates.len() {
            let missing = candidates
                .iter()
                .filter(|candidate| !rows.contains_key(candidate))
                .collect::<Vec<_>>();
            return Err(StoreError::new(format!(
                "context hydration omitted candidate identities: {missing:?}"
            )));
        }
        Ok(rows.into_iter().collect())
    }
}

/// Atomic result of adapting one selected-context delta to the batch source
/// contract.
///
/// Contextual reverse-inventory evidence remains separate from operational
/// cancellation. A point or broad operation must publish only the latter,
/// while a reverse operation combines the former exactly once at its top
/// level.
pub(super) enum SelectedContextOverlayFragmentSourceConstruction<'a> {
    Ready(Box<SelectedContextOverlayFragmentSource<'a>>),
    Cancelled {
        contextual_reverse_inventory_completion: ResolutionCompletion,
        cancellation_completion: ResolutionCompletion,
    },
}

/// Atomic result of validating and indexing one selected-context delta.
///
/// The ready blueprint is immutable and can open any number of operation-local
/// lexical sources. Contextual reverse-inventory evidence remains separate from
/// operational cancellation so a cancelled construction cannot publish a
/// partially indexed blueprint.
pub(super) enum SelectedContextOverlayFragmentSourceBlueprintConstruction {
    Ready(Box<SelectedContextOverlayFragmentSourceBlueprint>),
    Cancelled {
        contextual_reverse_inventory_completion: ResolutionCompletion,
        cancellation_completion: ResolutionCompletion,
    },
}

/// One immutable, validated selected-context overlay.
///
/// Candidate paths and their endpoint indexes are owned exactly once by this
/// blueprint. Each semantic operation borrows them through a freshly opened
/// [`SelectedContextOverlayFragmentSource`], which owns only its mutable reverse
/// gap exclusion preparation.
pub(super) struct SelectedContextOverlayFragmentSourceBlueprint {
    removed_candidate_paths: Box<[CandidatePathIdentity]>,
    removed_reverse_candidate_gaps: Box<[ReverseCandidateGapIdentity]>,
    added_candidate_paths: Box<[(CandidatePathIdentity, PartialPath)]>,
    boundary_nodes: Box<[BindingNodeId]>,
    external_definitions: HashMap<BindingNodeId, SemanticId>,
    callable_static_import_boundaries: Box<[BindingNodeId]>,
    shared_semantic_identities: Box<[ResolutionSemanticIdentity]>,
    added_forward: AddedCandidateIndex,
    added_reverse: AddedCandidateIndex,
    contextual_reverse_inventory_completion: ResolutionCompletion,
}

impl SelectedContextOverlayFragmentSourceBlueprint {
    /// Source-free external endpoints belong only to this query's replay paths.
    pub(super) fn with_external_definitions(
        mut self: Box<Self>,
        definitions: &HashMap<BindingNodeId, SemanticId>,
    ) -> Box<Self> {
        for (_, path) in &self.added_candidate_paths {
            let node = path.end().node();
            if let Some(&definition) = definitions.get(&node) {
                assert!(self.boundary_nodes.binary_search(&node).is_err());
                self.external_definitions.insert(node, definition);
            }
        }
        self
    }

    fn retain_base_candidate(&self, candidate: CandidatePathIdentity) -> StoreResult<bool> {
        if self
            .added_candidate_paths
            .binary_search_by_key(&candidate, |(identity, _)| *identity)
            .is_ok()
        {
            return Err(StoreError::new(format!(
                "base candidate source conflicts with selected-context path {candidate:?}"
            )));
        }
        Ok(self
            .removed_candidate_paths
            .binary_search(&candidate)
            .is_err())
    }

    pub(super) fn filter_base_candidate_for_demand(
        &self,
        candidate: CandidatePathIdentity,
    ) -> StoreResult<bool> {
        self.retain_base_candidate(candidate)
    }

    /// A removed path is removed in both directions, so reverse base rows are
    /// retained by the same rule. Reverse gap exclusions are a caller-owned
    /// plan applied by the base visitor, not a per-row predicate, so they are
    /// deliberately not consulted here.
    pub(super) fn filter_base_reverse_candidate_for_demand(
        &self,
        candidate: CandidatePathIdentity,
    ) -> StoreResult<bool> {
        self.filter_base_candidate_for_demand(candidate)
    }

    pub(super) fn from_selected_overlay(
        overlay: SelectedContextOverlay,
        cancellation: &CancellationToken,
    ) -> StoreResult<SelectedContextOverlayFragmentSourceBlueprintConstruction> {
        Self::from_selected_overlay_with_session(overlay, cancellation, None)
    }

    pub(super) fn from_selected_overlay_in_session(
        overlay: SelectedContextOverlay,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> StoreResult<SelectedContextOverlayFragmentSourceBlueprintConstruction> {
        Self::from_selected_overlay_with_session(overlay, cancellation, Some(session))
    }

    fn from_selected_overlay_with_session(
        overlay: SelectedContextOverlay,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
    ) -> StoreResult<SelectedContextOverlayFragmentSourceBlueprintConstruction> {
        let (
            removed_candidate_paths,
            removed_reverse_candidate_gaps,
            added_candidate_paths,
            boundary_nodes,
            callable_static_import_boundaries,
            shared_semantic_identities,
            contextual_reverse_inventory_completion,
        ) = overlay.into_parts();
        Self::from_context_parts(
            removed_candidate_paths,
            removed_reverse_candidate_gaps,
            added_candidate_paths,
            boundary_nodes,
            callable_static_import_boundaries,
            shared_semantic_identities,
            contextual_reverse_inventory_completion,
            cancellation,
            session,
        )
    }

    pub(super) fn from_parts(
        removed_candidate_paths: Box<[CandidatePathIdentity]>,
        removed_reverse_candidate_gaps: Box<[ReverseCandidateGapIdentity]>,
        added_candidate_paths: Box<[(CandidatePathIdentity, PartialPath)]>,
        boundary_nodes: Box<[BindingNodeId]>,
        callable_static_import_boundaries: Box<[BindingNodeId]>,
        contextual_reverse_inventory_completion: ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> StoreResult<SelectedContextOverlayFragmentSourceBlueprintConstruction> {
        Self::from_context_parts(
            removed_candidate_paths,
            removed_reverse_candidate_gaps,
            added_candidate_paths,
            boundary_nodes,
            callable_static_import_boundaries,
            Box::new([]),
            contextual_reverse_inventory_completion,
            cancellation,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_context_parts(
        removed_candidate_paths: Box<[CandidatePathIdentity]>,
        removed_reverse_candidate_gaps: Box<[ReverseCandidateGapIdentity]>,
        added_candidate_paths: Box<[(CandidatePathIdentity, PartialPath)]>,
        boundary_nodes: Box<[BindingNodeId]>,
        callable_static_import_boundaries: Box<[BindingNodeId]>,
        shared_semantic_identities: Box<[ResolutionSemanticIdentity]>,
        contextual_reverse_inventory_completion: ResolutionCompletion,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
    ) -> StoreResult<SelectedContextOverlayFragmentSourceBlueprintConstruction> {
        let cancelled = |contextual_reverse_inventory_completion| {
            SelectedContextOverlayFragmentSourceBlueprintConstruction::Cancelled {
                contextual_reverse_inventory_completion,
                cancellation_completion: cancelled_completion(),
            }
        };
        if cancellation.is_cancelled() {
            return Ok(cancelled(contextual_reverse_inventory_completion));
        }

        let mut work = 0_usize;
        let validation_work = removed_candidate_paths
            .len()
            .checked_add(removed_reverse_candidate_gaps.len())
            .and_then(|count| count.checked_add(boundary_nodes.len()))
            .and_then(|count| count.checked_add(callable_static_import_boundaries.len()))
            .and_then(|count| count.checked_add(shared_semantic_identities.len()))
            .expect("selected context validation work must fit usize");
        if session.is_some_and(|session| !(0..validation_work).all(|_| session.scope_step())) {
            return Ok(cancelled(contextual_reverse_inventory_completion));
        }
        if !validate_strict_overlay_order(
            "removed candidate path",
            &removed_candidate_paths,
            cancellation,
            &mut work,
        )? || !validate_strict_overlay_order(
            "removed reverse candidate gap",
            &removed_reverse_candidate_gaps,
            cancellation,
            &mut work,
        )? || !validate_strict_overlay_order(
            "generated boundary node",
            &boundary_nodes,
            cancellation,
            &mut work,
        )? || (!callable_static_import_boundaries.is_empty()
            && !validate_strict_overlay_order(
                "callable static-import boundary node",
                &callable_static_import_boundaries,
                cancellation,
                &mut work,
            )?)
        {
            return Ok(cancelled(contextual_reverse_inventory_completion));
        }
        if !shared_semantic_identities.is_empty()
            && !validate_strict_overlay_order(
                "shared semantic identity",
                &shared_semantic_identities,
                cancellation,
                &mut work,
            )?
        {
            return Ok(cancelled(contextual_reverse_inventory_completion));
        }
        for identity in &shared_semantic_identities {
            if session.is_some_and(|session| !session.scope_step()) {
                return Ok(cancelled(contextual_reverse_inventory_completion));
            }
            if poll_overlay_work(cancellation, &mut work) {
                return Ok(cancelled(contextual_reverse_inventory_completion));
            }
            if identity.space() != super::local_identity::ResolutionSemanticIdentitySpace::Shared {
                return Err(StoreError::new(format!(
                    "selected context semantic identity is not Shared: {identity:?}"
                )));
            }
        }

        for &boundary in callable_static_import_boundaries.iter() {
            if session.is_some_and(|session| !session.scope_step()) {
                return Ok(cancelled(contextual_reverse_inventory_completion));
            }
            if poll_overlay_work(cancellation, &mut work) {
                return Ok(cancelled(contextual_reverse_inventory_completion));
            }
            if boundary_nodes.binary_search(&boundary).is_err() {
                return Err(StoreError::new(format!(
                    "selected context callable static-import boundary is not a generated Java boundary node: {boundary:?}"
                )));
            }
        }

        let mut prior_added = None;
        for (candidate, _) in added_candidate_paths.iter() {
            if session.is_some_and(|session| !session.scope_step()) {
                return Ok(cancelled(contextual_reverse_inventory_completion));
            }
            if poll_overlay_work(cancellation, &mut work) {
                return Ok(cancelled(contextual_reverse_inventory_completion));
            }
            if prior_added.is_some_and(|prior| prior >= *candidate) {
                return Err(StoreError::new(format!(
                    "selected context overlay has noncanonical or duplicate added candidate path {candidate:?}"
                )));
            }
            if removed_candidate_paths.binary_search(candidate).is_ok() {
                return Err(StoreError::new(format!(
                    "selected context overlay both removes and adds candidate path {candidate:?}"
                )));
            }
            prior_added = Some(*candidate);
        }
        if let ResolutionCompletion::Incomplete(reasons) = &contextual_reverse_inventory_completion
        {
            let mut poll = || {
                if session.is_some_and(|session| !session.scope_step()) {
                    return true;
                }
                poll_overlay_work(cancellation, &mut work)
            };
            let Some(contains_cancelled) =
                reasons.contains_with_poll(&ResolutionIncompleteReason::Cancelled, &mut poll)
            else {
                return Ok(cancelled(contextual_reverse_inventory_completion));
            };
            if contains_cancelled {
                return Err(StoreError::new(
                    "selected contextual inventory contains operation-local cancellation",
                ));
            }
        }

        let mut added_forward = AddedCandidateIndex::with_capacity(added_candidate_paths.len());
        let mut added_reverse = AddedCandidateIndex::with_capacity(added_candidate_paths.len());
        for (candidate, path) in added_candidate_paths.iter() {
            if session.is_some_and(|session| !session.scope_step()) {
                return Ok(cancelled(contextual_reverse_inventory_completion));
            }
            if poll_overlay_work(cancellation, &mut work) {
                return Ok(cancelled(contextual_reverse_inventory_completion));
            }
            added_forward.insert(path.start(), *candidate);
            added_reverse.insert(path.end(), *candidate);
        }
        if cancellation.is_cancelled() {
            return Ok(cancelled(contextual_reverse_inventory_completion));
        }

        Ok(
            SelectedContextOverlayFragmentSourceBlueprintConstruction::Ready(Box::new(Self {
                removed_candidate_paths,
                removed_reverse_candidate_gaps,
                added_candidate_paths,
                boundary_nodes,
                external_definitions: HashMap::default(),
                callable_static_import_boundaries,
                shared_semantic_identities,
                added_forward,
                added_reverse,
                contextual_reverse_inventory_completion,
            })),
        )
    }

    /// Open one operation-local source over this immutable overlay.
    ///
    /// Opening does not clone candidate paths or completion evidence. Only the
    /// copy-sized reverse-gap identities are copied into the operation's fresh
    /// mutable exclusion plan.
    pub(super) fn open<'a>(
        &'a self,
        base: &'a dyn BatchResolutionFragmentSource,
    ) -> SelectedContextOverlayFragmentSource<'a> {
        SelectedContextOverlayFragmentSource::from_blueprint(
            base,
            SelectedContextOverlayFragmentSourceBlueprintStorage::Borrowed(self),
            None,
        )
    }

    pub(super) fn open_in_session<'a>(
        &'a self,
        base: &'a dyn BatchResolutionFragmentSource,
        session: &'a ResolutionSession,
    ) -> SelectedContextOverlayFragmentSource<'a> {
        SelectedContextOverlayFragmentSource::from_blueprint(
            base,
            SelectedContextOverlayFragmentSourceBlueprintStorage::Borrowed(self),
            Some(session),
        )
    }

    pub(super) const fn contextual_reverse_inventory_completion(&self) -> &ResolutionCompletion {
        &self.contextual_reverse_inventory_completion
    }

    pub(super) const fn boundary_nodes(&self) -> &[BindingNodeId] {
        &self.boundary_nodes
    }

    pub(super) const fn shared_semantic_identities(&self) -> &[ResolutionSemanticIdentity] {
        &self.shared_semantic_identities
    }

    /// Borrow already validated paths for test-only demanded relation identity
    /// checks and hydration. Candidate matching remains owned by this source.
    pub(super) fn added_candidate_paths(&self) -> &[(CandidatePathIdentity, PartialPath)] {
        &self.added_candidate_paths
    }

    /// Borrow the canonical selected callable static-import boundary set.
    pub(super) fn callable_static_import_boundaries(&self) -> &[BindingNodeId] {
        &self.callable_static_import_boundaries
    }

    pub(super) fn is_callable_static_import_boundary(&self, node: BindingNodeId) -> bool {
        self.callable_static_import_boundaries
            .binary_search(&node)
            .is_ok()
    }
}

enum SelectedContextOverlayFragmentSourceBlueprintStorage<'a> {
    Owned(Box<SelectedContextOverlayFragmentSourceBlueprint>),
    Borrowed(&'a SelectedContextOverlayFragmentSourceBlueprint),
}

impl SelectedContextOverlayFragmentSourceBlueprintStorage<'_> {
    fn get(&self) -> &SelectedContextOverlayFragmentSourceBlueprint {
        match self {
            Self::Owned(blueprint) => blueprint,
            Self::Borrowed(blueprint) => blueprint,
        }
    }
}

/// One operation-local lexical overlay over an immutable batch source.
///
/// The raw source remains independently usable and unchanged. This adapter
/// borrows a selected delta and its endpoint indexes from an immutable
/// blueprint. It never retains placement metadata or a selected contextual
/// catalog.
pub(super) struct SelectedContextOverlayFragmentSource<'a> {
    base: &'a dyn BatchResolutionFragmentSource,
    blueprint: SelectedContextOverlayFragmentSourceBlueprintStorage<'a>,
    resolution_session: Option<&'a ResolutionSession>,
    reverse_gap_exclusions: ReverseCandidateGapExclusionPlan,
}

impl<'a> SelectedContextOverlayFragmentSource<'a> {
    pub(super) fn from_selected_overlay(
        base: &'a dyn BatchResolutionFragmentSource,
        overlay: SelectedContextOverlay,
        cancellation: &CancellationToken,
    ) -> StoreResult<SelectedContextOverlayFragmentSourceConstruction<'a>> {
        let construction = SelectedContextOverlayFragmentSourceBlueprint::from_selected_overlay(
            overlay,
            cancellation,
        )?;
        Ok(Self::from_blueprint_construction(base, construction))
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        base: &'a dyn BatchResolutionFragmentSource,
        removed_candidate_paths: Box<[CandidatePathIdentity]>,
        removed_reverse_candidate_gaps: Box<[ReverseCandidateGapIdentity]>,
        added_candidate_paths: Box<[(CandidatePathIdentity, PartialPath)]>,
        boundary_nodes: Box<[BindingNodeId]>,
        callable_static_import_boundaries: Box<[BindingNodeId]>,
        contextual_reverse_inventory_completion: ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> StoreResult<SelectedContextOverlayFragmentSourceConstruction<'a>> {
        let construction = SelectedContextOverlayFragmentSourceBlueprint::from_parts(
            removed_candidate_paths,
            removed_reverse_candidate_gaps,
            added_candidate_paths,
            boundary_nodes,
            callable_static_import_boundaries,
            contextual_reverse_inventory_completion,
            cancellation,
        )?;
        Ok(Self::from_blueprint_construction(base, construction))
    }

    fn from_blueprint_construction(
        base: &'a dyn BatchResolutionFragmentSource,
        construction: SelectedContextOverlayFragmentSourceBlueprintConstruction,
    ) -> SelectedContextOverlayFragmentSourceConstruction<'a> {
        match construction {
            SelectedContextOverlayFragmentSourceBlueprintConstruction::Ready(blueprint) => {
                SelectedContextOverlayFragmentSourceConstruction::Ready(Box::new(
                    Self::from_blueprint(
                        base,
                        SelectedContextOverlayFragmentSourceBlueprintStorage::Owned(blueprint),
                        None,
                    ),
                ))
            }
            SelectedContextOverlayFragmentSourceBlueprintConstruction::Cancelled {
                contextual_reverse_inventory_completion,
                cancellation_completion,
            } => SelectedContextOverlayFragmentSourceConstruction::Cancelled {
                contextual_reverse_inventory_completion,
                cancellation_completion,
            },
        }
    }

    fn from_blueprint(
        base: &'a dyn BatchResolutionFragmentSource,
        blueprint: SelectedContextOverlayFragmentSourceBlueprintStorage<'a>,
        resolution_session: Option<&'a ResolutionSession>,
    ) -> Self {
        let reverse_gap_exclusions = ReverseCandidateGapExclusionPlan::from_canonical_identities(
            blueprint
                .get()
                .removed_reverse_candidate_gaps
                .to_vec()
                .into_boxed_slice(),
        );
        Self {
            base,
            blueprint,
            resolution_session,
            reverse_gap_exclusions,
        }
    }

    fn blueprint(&self) -> &SelectedContextOverlayFragmentSourceBlueprint {
        self.blueprint.get()
    }

    /// Reverse-only Java package inventory evidence. The adapter deliberately
    /// never injects this into a candidate batch; the top-level reverse
    /// operation combines it once with the filtered raw inventory.
    pub(super) fn contextual_reverse_inventory_completion(&self) -> &ResolutionCompletion {
        self.blueprint().contextual_reverse_inventory_completion()
    }

    fn removed_candidate(&self, candidate: CandidatePathIdentity) -> bool {
        self.blueprint()
            .removed_candidate_paths
            .binary_search(&candidate)
            .is_ok()
    }

    fn added_candidate_path(&self, candidate: CandidatePathIdentity) -> Option<&PartialPath> {
        let blueprint = self.blueprint();
        blueprint
            .added_candidate_paths
            .binary_search_by_key(&candidate, |(identity, _)| *identity)
            .ok()
            .map(|index| &blueprint.added_candidate_paths[index].1)
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_merged_candidate_match_pages(
        &self,
        added_index: &AddedCandidateIndex,
        requests: &[BatchCandidateRequest],
        maximum_page_rows: usize,
        resolution_session: Option<&ResolutionSession>,
        cancellation: &CancellationToken,
        visit_base: impl FnOnce(
            &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
        ) -> StoreResult<BatchCandidateCompletionOutcome>,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        assert_canonical_candidate_requests(requests);
        assert!((1..=MAX_SOURCE_ROWS_PER_BATCH).contains(&maximum_page_rows));
        let resolution_session = resolution_session.or(self.resolution_session);

        let mut work = 0_usize;
        let mut cancellation_observed = cancellation.is_cancelled();
        let mut seen = HashSet::default();
        let mut publisher = BoundedCandidatePagePublisher::new(visitor, maximum_page_rows);

        let completion = visit_base(&mut |page| {
            if publisher.stopped() {
                return Err(StoreError::new(
                    "base candidate source emitted rows after the overlay visitor stopped",
                ));
            }
            if page.is_empty() || page.len() > MAX_SOURCE_ROWS_PER_BATCH {
                return Err(StoreError::new(format!(
                    "base candidate source returned invalid output page length {}",
                    page.len()
                )));
            }
            for &matched in page {
                if resolution_session.is_some_and(|session| !session.scope_step()) {
                    cancellation_observed = true;
                    return Ok(false);
                }
                if poll_overlay_work(cancellation, &mut work) {
                    cancellation_observed = true;
                    return Ok(false);
                }
                let key = (matched.request_ordinal(), matched.candidate());
                if key.0 >= requests.len() {
                    return Err(StoreError::new(format!(
                        "base candidate {:?} names invalid request {} of {}",
                        key.1,
                        key.0,
                        requests.len()
                    )));
                }
                if !seen.insert(key) {
                    return Err(StoreError::new(format!(
                        "base candidate source repeated request {} candidate {:?}",
                        key.0, key.1
                    )));
                }
                if self.blueprint().retain_base_candidate(key.1)?
                    && !publisher.push(matched, cancellation)?
                {
                    cancellation_observed |= cancellation.is_cancelled();
                    return Ok(false);
                }
            }
            Ok(!publisher.stopped())
        })?;

        cancellation_observed |= completion_contains_cancelled_with_poll(
            completion.unconditional_completion(),
            cancellation,
            &mut work,
        );
        if !publisher.stopped() && !cancellation_observed {
            let mut cursor = AddedCandidateCursor::new(requests, added_index);
            while let Some((request_ordinal, candidate)) =
                cursor.next(cancellation, &mut work, &mut cancellation_observed)
            {
                if resolution_session.is_some_and(|session| !session.scope_step()) {
                    cancellation_observed = true;
                    break;
                }
                let key = (request_ordinal, candidate);
                if !seen.insert(key) {
                    return Err(StoreError::new(format!(
                        "selected context overlay repeated request {request_ordinal} candidate {candidate:?}"
                    )));
                }
                if !publisher.push(
                    BatchCandidateMatch::new(candidate, request_ordinal),
                    cancellation,
                )? {
                    cancellation_observed |= cancellation.is_cancelled();
                    break;
                }
            }
        }
        if !publisher.stopped() && !cancellation_observed {
            publisher.finish(cancellation)?;
            cancellation_observed |= cancellation.is_cancelled();
        }
        if cancellation_observed {
            Ok(include_overlay_candidate_cancellation(
                completion,
                cancellation,
                &mut work,
            ))
        } else {
            Ok(completion)
        }
    }

    /// Demand sources read base coverage for the entire request batch once,
    /// then page each immutable relation without reopening the base source.
    pub(super) fn visit_forward_additions_for_demand(
        &self,
        requests: &[BatchCandidateRequest],
        completion: BatchCandidateCompletionOutcome,
        maximum_page_rows: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        assert_eq!(completion.branch_completions().len(), requests.len());
        self.visit_merged_candidate_match_pages(
            &self.blueprint().added_forward,
            requests,
            maximum_page_rows,
            self.resolution_session,
            cancellation,
            |_| Ok(completion),
            visitor,
        )
    }

    /// Reverse mirror of `visit_forward_additions_for_demand`, over the
    /// overlay's `added_reverse` index. The base is not reopened: the caller
    /// already paid one whole-batch reverse visit and supplies its coverage.
    pub(super) fn visit_reverse_additions_for_demand(
        &self,
        requests: &[BatchCandidateRequest],
        completion: BatchCandidateCompletionOutcome,
        maximum_page_rows: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        assert_eq!(completion.branch_completions().len(), requests.len());
        self.visit_merged_candidate_match_pages(
            &self.blueprint().added_reverse,
            requests,
            maximum_page_rows,
            self.resolution_session,
            cancellation,
            |_| Ok(completion),
            visitor,
        )
    }

    fn materialize_forward_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        materialize_forward_candidate_pages(requests.len(), cancellation, |visitor| {
            self.visit_forward_candidate_match_pages(requests, cancellation, visitor)
        })
    }

    fn materialize_reverse_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        materialize_reverse_candidate_pages(requests.len(), cancellation, |visitor| {
            self.visit_reverse_candidate_match_pages(requests, cancellation, visitor)
        })
    }

    fn visit_reverse_candidate_match_pages_with_owned_exclusions(
        &self,
        requests: &[BatchCandidateRequest],
        exclusions: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_merged_candidate_match_pages(
            &self.blueprint().added_reverse,
            requests,
            MAX_SOURCE_ROWS_PER_BATCH,
            None,
            cancellation,
            |base_visitor| {
                self.base
                    .visit_reverse_candidate_match_pages_with_gap_exclusions_shared(
                        requests,
                        exclusions,
                        cancellation,
                        base_visitor,
                    )
            },
            visitor,
        )
    }
}

fn materialize_forward_candidate_pages(
    request_count: usize,
    cancellation: &CancellationToken,
    visit: impl FnOnce(
        &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome>,
) -> StoreResult<BatchCandidateOutcome> {
    let mut staged = Vec::new();
    let mut seen = HashSet::default();
    let mut work = 0_usize;
    let mut cancellation_observed = false;
    let mut completion = visit(&mut |page| {
        for &matched in page {
            if poll_overlay_work(cancellation, &mut work) {
                cancellation_observed = true;
                return Ok(false);
            }
            if !seen.insert(matched) {
                return Err(StoreError::new(format!(
                    "forward candidate source repeated one natural identity: {matched:?}"
                )));
            }
            staged.push(matched);
        }
        Ok(true)
    })?;
    cancellation_observed |= cancellation.is_cancelled();
    if cancellation_observed {
        staged.clear();
        completion = include_overlay_candidate_cancellation(completion, cancellation, &mut work);
    }
    materialize_overlay_candidate_outcome(
        request_count,
        staged,
        completion,
        cancellation,
        &mut work,
    )
}

fn validate_strict_overlay_order<T: Ord + std::fmt::Debug>(
    label: &str,
    values: &[T],
    cancellation: &CancellationToken,
    work: &mut usize,
) -> StoreResult<bool> {
    for pair in values.windows(2) {
        if poll_overlay_work(cancellation, work) {
            return Ok(false);
        }
        if pair[0] >= pair[1] {
            return Err(StoreError::new(format!(
                "selected context overlay has noncanonical or duplicate {label} {:?}",
                pair[1]
            )));
        }
    }
    Ok(!cancellation.is_cancelled())
}

fn poll_overlay_work(cancellation: &CancellationToken, work: &mut usize) -> bool {
    super::poll_resolution_work(cancellation, work)
}

fn assert_canonical_candidate_requests(requests: &[BatchCandidateRequest]) {
    assert!(
        requests.len() <= MAX_SOURCE_ROWS_PER_BATCH,
        "candidate request page has {} entries; maximum is {MAX_SOURCE_ROWS_PER_BATCH}",
        requests.len()
    );
    for (request_ordinal, request) in requests.iter().enumerate() {
        assert_eq!(
            request.request_ordinal(),
            request_ordinal,
            "candidate requests must use canonical local ordinals"
        );
    }
}

/// Coarse in-memory counterpart of the persisted universal-root first-symbol
/// probe. Every path remains in the node index for unkeyable requests. A
/// universal-root request with a fixed first symbol instead sees only the
/// equal-symbol bucket plus paths whose candidate endpoint has no fixed
/// symbol; exact stack composition filters the latter wildcard bucket.
struct AddedCandidateIndex {
    by_node: HashMap<BindingNodeId, Vec<CandidatePathIdentity>>,
    universal_root_by_first_symbol: HashMap<SemanticId, Vec<CandidatePathIdentity>>,
    universal_root_without_fixed_symbol: Vec<CandidatePathIdentity>,
}

impl AddedCandidateIndex {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            by_node: map_with_capacity(capacity),
            universal_root_by_first_symbol: map_with_capacity(capacity),
            universal_root_without_fixed_symbol: Vec::new(),
        }
    }

    fn insert(&mut self, endpoint: &EndpointSignature, candidate: CandidatePathIdentity) {
        self.by_node
            .entry(endpoint.node())
            .or_default()
            .push(candidate);
        if endpoint.node() != BindingNodeId::universal_root() {
            return;
        }
        match endpoint.symbols().fixed().first() {
            Some(first) => self
                .universal_root_by_first_symbol
                .entry(first.symbol())
                .or_default()
                .push(candidate),
            None => self.universal_root_without_fixed_symbol.push(candidate),
        }
    }

    fn candidates<'a>(&'a self, endpoint: &EndpointSignature) -> AddedCandidateSlices<'a> {
        if endpoint.node() == BindingNodeId::universal_root()
            && let Some(first) = endpoint.symbols().fixed().first()
        {
            return AddedCandidateSlices::Merged {
                keyed: self
                    .universal_root_by_first_symbol
                    .get(&first.symbol())
                    .map(Vec::as_slice)
                    .unwrap_or_default(),
                without_fixed: &self.universal_root_without_fixed_symbol,
            };
        }
        AddedCandidateSlices::One(
            self.by_node
                .get(&endpoint.node())
                .map(Vec::as_slice)
                .unwrap_or_default(),
        )
    }
}

enum AddedCandidateSlices<'a> {
    One(&'a [CandidatePathIdentity]),
    Merged {
        keyed: &'a [CandidatePathIdentity],
        without_fixed: &'a [CandidatePathIdentity],
    },
}

impl AddedCandidateSlices<'_> {
    fn next(
        &self,
        primary_ordinal: &mut usize,
        wildcard_ordinal: &mut usize,
    ) -> Option<CandidatePathIdentity> {
        match self {
            Self::One(candidates) => {
                let candidate = candidates.get(*primary_ordinal).copied();
                if candidate.is_some() {
                    *primary_ordinal += 1;
                }
                candidate
            }
            Self::Merged {
                keyed,
                without_fixed,
            } => match (
                keyed.get(*primary_ordinal).copied(),
                without_fixed.get(*wildcard_ordinal).copied(),
            ) {
                (Some(left), Some(right)) if left <= right => {
                    *primary_ordinal += 1;
                    Some(left)
                }
                (Some(_), Some(right)) => {
                    *wildcard_ordinal += 1;
                    Some(right)
                }
                (Some(left), None) => {
                    *primary_ordinal += 1;
                    Some(left)
                }
                (None, Some(right)) => {
                    *wildcard_ordinal += 1;
                    Some(right)
                }
                (None, None) => None,
            },
        }
    }
}

struct AddedCandidateCursor<'a> {
    requests: &'a [BatchCandidateRequest],
    index: &'a AddedCandidateIndex,
    request_ordinal: usize,
    primary_ordinal: usize,
    wildcard_ordinal: usize,
}

impl<'a> AddedCandidateCursor<'a> {
    const fn new(requests: &'a [BatchCandidateRequest], index: &'a AddedCandidateIndex) -> Self {
        Self {
            requests,
            index,
            request_ordinal: 0,
            primary_ordinal: 0,
            wildcard_ordinal: 0,
        }
    }

    fn next(
        &mut self,
        cancellation: &CancellationToken,
        work: &mut usize,
        cancellation_observed: &mut bool,
    ) -> Option<(usize, CandidatePathIdentity)> {
        while self.request_ordinal < self.requests.len() {
            if poll_overlay_work(cancellation, work) {
                *cancellation_observed = true;
                return None;
            }
            let candidates = self
                .index
                .candidates(self.requests[self.request_ordinal].endpoint());
            if let Some(candidate) =
                candidates.next(&mut self.primary_ordinal, &mut self.wildcard_ordinal)
            {
                return Some((self.request_ordinal, candidate));
            }
            self.request_ordinal += 1;
            self.primary_ordinal = 0;
            self.wildcard_ordinal = 0;
        }
        None
    }
}

struct BoundedCandidatePagePublisher<'a> {
    visitor: &'a mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    page: Vec<BatchCandidateMatch>,
    maximum_rows: usize,
    stopped: bool,
}

impl<'a> BoundedCandidatePagePublisher<'a> {
    fn new(
        visitor: &'a mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
        maximum_rows: usize,
    ) -> Self {
        assert!((1..=MAX_SOURCE_ROWS_PER_BATCH).contains(&maximum_rows));
        Self {
            visitor,
            page: Vec::with_capacity(maximum_rows),
            maximum_rows,
            stopped: false,
        }
    }

    fn push(
        &mut self,
        matched: BatchCandidateMatch,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        if self.stopped {
            return Err(StoreError::new(
                "candidate page publisher received a row after its visitor stopped",
            ));
        }
        if cancellation.is_cancelled() {
            self.page.clear();
            return Ok(false);
        }
        self.page.push(matched);
        if self.page.len() == self.maximum_rows {
            if cancellation.is_cancelled() {
                self.page.clear();
                return Ok(false);
            }
            self.stopped = !(self.visitor)(&self.page)?;
            self.page.clear();
        }
        Ok(!self.stopped)
    }

    fn finish(&mut self, cancellation: &CancellationToken) -> StoreResult<()> {
        if !self.page.is_empty() {
            if cancellation.is_cancelled() {
                self.page.clear();
                return Ok(());
            }
            self.stopped = !(self.visitor)(&self.page)?;
            self.page.clear();
        }
        Ok(())
    }

    const fn stopped(&self) -> bool {
        self.stopped
    }
}

pub(super) fn include_candidate_cancellation_with_poll(
    completion: BatchCandidateCompletionOutcome,
    cancellation: &CancellationToken,
    work: &mut usize,
    mut poll: impl FnMut(&mut usize) -> bool,
) -> BatchCandidateCompletionOutcome {
    let request_count = completion.branch_completions().len();
    let (unconditional_completion, branch_completions) = completion.into_parts();
    let mut evidence = CancellationEvidenceLedger::default();
    let _ = evidence.include(&unconditional_completion, cancellation, work);
    let (unconditional_completion, _) = evidence.finish(true, cancellation, work);
    BatchCandidateCompletionOutcome::new_observing(
        request_count,
        unconditional_completion,
        branch_completions,
        || {
            let _ = poll(work);
        },
    )
}

fn include_overlay_candidate_cancellation(
    completion: BatchCandidateCompletionOutcome,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> BatchCandidateCompletionOutcome {
    include_candidate_cancellation_with_poll(completion, cancellation, work, |work| {
        poll_overlay_work(cancellation, work)
    })
}

fn materialize_overlay_candidate_outcome(
    request_count: usize,
    staged: Vec<BatchCandidateMatch>,
    mut completion: BatchCandidateCompletionOutcome,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> StoreResult<BatchCandidateOutcome> {
    let mut canonical = BTreeSet::new();
    let mut cancellation_observed = completion_contains_cancelled_with_poll(
        completion.unconditional_completion(),
        cancellation,
        work,
    );
    if !cancellation_observed {
        for matched in staged {
            if poll_overlay_work(cancellation, work) {
                cancellation_observed = true;
                break;
            }
            assert!(
                canonical.insert((matched.request_ordinal(), matched.candidate())),
                "overlay candidate materialization received a duplicate after source validation"
            );
        }
    }
    let mut matches = Vec::with_capacity(canonical.len());
    while let Some((request_ordinal, candidate)) = canonical.pop_first() {
        if poll_overlay_work(cancellation, work) {
            cancellation_observed = true;
            break;
        }
        matches.push(BatchCandidateMatch::new(candidate, request_ordinal));
    }
    cancellation_observed |= cancellation.is_cancelled();
    if cancellation_observed {
        matches.clear();
        completion = include_overlay_candidate_cancellation(completion, cancellation, work);
    }
    let (unconditional_completion, branch_completions) = completion.into_parts();
    assert_eq!(
        branch_completions.len(),
        request_count,
        "overlay candidate completion must retain every request branch"
    );
    Ok(BatchCandidateOutcome::new(
        request_count,
        matches,
        unconditional_completion,
        branch_completions,
    ))
}

fn completion_contains_cancelled_with_poll(
    completion: &ResolutionCompletion,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> bool {
    let mut cancellation_observed = cancellation.is_cancelled();
    if let ResolutionCompletion::Incomplete(reasons) = completion {
        let mut poll = || {
            cancellation_observed |= poll_overlay_work(cancellation, work);
            false
        };
        let contains_cancelled = reasons
            .contains_with_poll(&ResolutionIncompleteReason::Cancelled, &mut poll)
            .expect("observational completion membership never aborts");
        cancellation_observed |= contains_cancelled;
    }
    cancellation_observed | cancellation.is_cancelled()
}

fn materialize_reverse_candidate_pages(
    request_count: usize,
    cancellation: &CancellationToken,
    visit_pages: impl FnOnce(
        &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome>,
) -> StoreResult<BatchCandidateOutcome> {
    let mut staged = Vec::new();
    let mut seen = HashSet::default();
    let mut work = 0_usize;
    let mut cancellation_observed = false;
    let mut completion = visit_pages(&mut |page| {
        for &matched in page {
            if poll_overlay_work(cancellation, &mut work) {
                cancellation_observed = true;
                return Ok(false);
            }
            if !seen.insert(matched) {
                return Err(StoreError::new(format!(
                    "reverse candidate source repeated one natural identity: {matched:?}"
                )));
            }
            staged.push(matched);
        }
        Ok(true)
    })?;
    cancellation_observed |= cancellation.is_cancelled();
    if cancellation_observed {
        staged.clear();
        completion = include_overlay_candidate_cancellation(completion, cancellation, &mut work);
    }
    materialize_overlay_candidate_outcome(
        request_count,
        staged,
        completion,
        cancellation,
        &mut work,
    )
}

type EndpointClassificationRead = StoreResult<Option<Vec<BatchEndpointClassification>>>;

impl SelectedContextOverlayFragmentSource<'_> {
    fn classify_overlay_endpoints(
        &self,
        nodes: &[BindingNodeId],
        cancellation: &CancellationToken,
        classify: &mut dyn FnMut(&[BindingNodeId]) -> EndpointClassificationRead,
    ) -> StoreResult<Option<Vec<BatchEndpointClassification>>> {
        assert!(
            nodes.len() <= MAX_SOURCE_ROWS_PER_BATCH,
            "endpoint classification page has {} entries; maximum is {MAX_SOURCE_ROWS_PER_BATCH}",
            nodes.len()
        );
        if cancellation.is_cancelled() {
            return Ok(Some(Vec::new()));
        }

        let mut work = 0_usize;
        let mut requested = HashSet::default();
        let mut delegated = Vec::with_capacity(nodes.len());
        let mut staged = BTreeMap::new();
        for &node in nodes {
            if poll_overlay_work(cancellation, &mut work) {
                return Ok(Some(staged.into_values().collect()));
            }
            if !requested.insert(node) {
                return Err(StoreError::new(format!(
                    "endpoint classification requests duplicate node {node}"
                )));
            }
            if let Some(&definition) = self.blueprint().external_definitions.get(&node) {
                staged.insert(
                    node,
                    BatchEndpointClassification::new(node, None, Some(definition)),
                );
            } else if self.blueprint().boundary_nodes.binary_search(&node).is_ok() {
                staged.insert(node, BatchEndpointClassification::new(node, None, None));
            } else {
                delegated.push(node);
            }
        }

        let base_rows = if delegated.is_empty() || cancellation.is_cancelled() {
            Vec::new()
        } else {
            let Some(rows) = classify(&delegated)? else {
                return Ok(None);
            };
            rows
        };
        let delegated: HashSet<_> = delegated.into_iter().collect();
        for row in base_rows {
            if !delegated.contains(&row.node()) {
                return Err(StoreError::new(format!(
                    "base endpoint classification returned foreign node {}",
                    row.node()
                )));
            }
            if staged.insert(row.node(), row).is_some() {
                return Err(StoreError::new(format!(
                    "base endpoint classification returned duplicate node {}",
                    row.node()
                )));
            }
        }
        if !cancellation.is_cancelled() && staged.len() != nodes.len() {
            let missing: Vec<_> = nodes
                .iter()
                .copied()
                .filter(|node| !staged.contains_key(node))
                .collect();
            return Err(StoreError::new(format!(
                "base endpoint classification omitted requested nodes {missing:?}"
            )));
        }

        let mut classified = Vec::with_capacity(staged.len());
        for &node in nodes {
            if poll_overlay_work(cancellation, &mut work) {
                break;
            }
            if let Some(row) = staged.remove(&node) {
                classified.push(row);
            }
        }
        Ok(Some(classified))
    }
}

impl BatchResolutionFragmentSource for SelectedContextOverlayFragmentSource<'_> {
    fn go_import_publication(
        &self,
        definition: SemanticId,
    ) -> StoreResult<Option<super::selected_context::GoRemoteImportPublication>> {
        self.base.go_import_publication(definition)
    }

    fn root_reference_token(
        &self,
        reference: SemanticId,
        candidate: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.base
            .root_reference_token(reference, candidate, cancellation)
    }

    fn jvm_selected_root_presence(
        &self,
        root_fqn: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<JvmSelectedRootPresence> {
        self.base.jvm_selected_root_presence(root_fqn, cancellation)
    }
    fn candidate_admission_session(&self) -> Option<&ResolutionSession> {
        self.resolution_session
            .or_else(|| self.base.candidate_admission_session())
    }

    fn proof_identity_content_digest(
        &self,
        key: super::ResolutionIdentityDigestKey,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        self.base.proof_identity_content_digest(key, cancellation)
    }

    fn identity_content_digest(
        &self,
        key: super::ResolutionIdentityDigestKey,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        self.base.identity_content_digest(key, cancellation)
    }

    /// As for the path overlay: the overlay rows belong to the base's
    /// selection and are visible for the length of one operation, so the
    /// base's authority is this source's.
    fn selection_authority(&self) -> Option<SeedReadAuthority> {
        self.base.selection_authority()
    }

    fn go_package_inventory_complete(&self) -> Option<bool> {
        self.base.go_package_inventory_complete()
    }

    fn go_package_inventory_complete_for_fragment(&self, fragment: BindingFragmentId) -> bool {
        self.base
            .go_package_inventory_complete_for_fragment(fragment)
    }

    fn namespace_definition_languages(&self) -> Vec<brokk_bifrost_core::analyzer::Language> {
        self.base.namespace_definition_languages()
    }

    fn semantic_language_of(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<brokk_bifrost_core::analyzer::Language>> {
        self.base.semantic_language_of(identity, cancellation)
    }

    fn universe_entry(
        &self,
        reference: SemanticId,
        namespace: ResolutionNamespace,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::universe::UniverseEntry>> {
        self.base.universe_entry(reference, namespace, cancellation)
    }

    fn selected_universe_entry(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SelectedUniverseEntry>> {
        self.base.selected_universe_entry(reference, cancellation)
    }

    fn intern_shared_name_digest(
        &self,
        digest: [u8; 32],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SemanticId>> {
        self.base.intern_shared_name_digest(digest, cancellation)
    }

    fn shared_name_digest_for_identity(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        self.base
            .shared_name_digest_for_identity(identity, cancellation)
    }

    fn supports_direct_type_shapes(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.base
            .supports_direct_type_shapes(reference, cancellation)
    }

    fn supports_exact_type_argument_links(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.base
            .supports_exact_type_argument_links(reference, cancellation)
    }

    fn supports_go_universe(&self) -> bool {
        self.base.supports_go_universe()
    }

    fn admits_reverse_reference(&self, reference: SemanticId) -> bool {
        self.base.admits_reverse_reference(reference)
    }

    fn scope_reverse_inventory_completion(
        &self,
        completion: &ResolutionCompletion,
    ) -> ResolutionCompletion {
        self.base.scope_reverse_inventory_completion(completion)
    }

    fn reference_seed(
        &self,
        query: ResolutionQuery,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<ReferenceSeed>> {
        self.base.reference_seed(query, cancellation)
    }

    fn lookup_reference_seeds(
        &self,
        queries: &[ResolutionQuery],
        cancellation: &CancellationToken,
    ) -> StoreResult<ReferenceSeedReadOutcome> {
        self.base.lookup_reference_seeds(queries, cancellation)
    }

    fn lookup_definition_node(
        &self,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<BindingNodeId>> {
        super::lookup_definition_node(self.base, definition, cancellation)
    }

    fn lookup_definition_nodes(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<BatchDefinitionNode>> {
        self.base.lookup_definition_nodes(definitions, cancellation)
    }

    fn issue_reverse_reference_seeds(
        &self,
        requests: &[ReverseReferenceSeedRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<ReferenceSeed>> {
        self.base
            .issue_reverse_reference_seeds(requests, cancellation)
    }

    fn visit_reference_seed_batches(
        &self,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        self.base
            .visit_reference_seed_batches(maximum_batch_size, cancellation, visitor)
    }

    fn visit_reference_seed_batches_in_fragments(
        &self,
        fragments: &HashSet<BindingFragmentId>,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        self.base.visit_reference_seed_batches_in_fragments(
            fragments,
            maximum_batch_size,
            cancellation,
            visitor,
        )
    }

    fn scope_owners_for_heads(
        &self,
        heads: &[BindingNodeId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<super::typed_fact_lowering::LoweredMemberScopeProperty>> {
        self.base.scope_owners_for_heads(heads, cancellation)
    }

    fn classify_endpoint_nodes(
        &self,
        nodes: &[BindingNodeId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<BatchEndpointClassification>> {
        self.classify_overlay_endpoints(nodes, cancellation, &mut |nodes| {
            self.base
                .classify_endpoint_nodes(nodes, cancellation)
                .map(Some)
        })
        .map(Option::unwrap_or_default)
    }

    fn classify_endpoint_nodes_with_member_owners(
        &self,
        nodes: &[BindingNodeId],
        cancellation: &CancellationToken,
        member_owners: &mut ClassificationMemberOwnerReader<'_>,
    ) -> StoreResult<Option<Vec<BatchEndpointClassification>>> {
        self.classify_overlay_endpoints(nodes, cancellation, &mut |nodes| {
            self.base
                .classify_endpoint_nodes_with_member_owners(nodes, cancellation, member_owners)
        })
    }

    fn match_forward_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        self.materialize_forward_candidates(requests, cancellation)
    }

    fn visit_forward_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_merged_candidate_match_pages(
            &self.blueprint().added_forward,
            requests,
            MAX_SOURCE_ROWS_PER_BATCH,
            None,
            cancellation,
            |base_visitor| {
                self.base
                    .visit_forward_candidate_match_pages(requests, cancellation, base_visitor)
            },
            visitor,
        )
    }

    fn visit_forward_candidate_match_pages_limited(
        &self,
        requests: &[BatchCandidateRequest],
        maximum_page_rows: usize,
        resolution_session: Option<&ResolutionSession>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_merged_candidate_match_pages(
            &self.blueprint().added_forward,
            requests,
            maximum_page_rows,
            resolution_session,
            cancellation,
            |base_visitor| {
                self.base.visit_forward_candidate_match_pages_limited(
                    requests,
                    maximum_page_rows,
                    resolution_session,
                    cancellation,
                    base_visitor,
                )
            },
            visitor,
        )
    }

    fn match_reverse_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        self.materialize_reverse_candidates(requests, cancellation)
    }

    fn visit_reverse_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        let mut exclusions = ReverseCandidateGapExclusionPlan::from_canonical_identities(
            self.blueprint()
                .removed_reverse_candidate_gaps
                .to_vec()
                .into_boxed_slice(),
        );
        self.visit_reverse_candidate_match_pages_with_owned_exclusions(
            requests,
            &mut exclusions,
            cancellation,
            visitor,
        )
    }

    fn visit_reverse_candidate_match_pages_with_gap_exclusions(
        &mut self,
        requests: &[BatchCandidateRequest],
        exclusions: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        if !exclusions.is_empty() && !cancellation.is_cancelled() {
            return Err(StoreError::new(
                "selected context overlay does not compose a second nonempty reverse-gap exclusion plan",
            ));
        }
        let mut owned_exclusions = std::mem::take(&mut self.reverse_gap_exclusions);
        let result = self.visit_reverse_candidate_match_pages_with_owned_exclusions(
            requests,
            &mut owned_exclusions,
            cancellation,
            visitor,
        );
        self.reverse_gap_exclusions = owned_exclusions;
        result
    }

    fn hydrate_candidate_paths(
        &self,
        candidates: &[CandidatePathIdentity],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<(CandidatePathIdentity, PartialPath)>> {
        Ok(self
            .hydrate_candidate_paths_with_origin(candidates, cancellation)?
            .into_iter()
            .map(|(id, row)| (id, row.path))
            .collect())
    }

    fn hydrate_candidate_paths_with_origin(
        &self,
        candidates: &[CandidatePathIdentity],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<(CandidatePathIdentity, HydratedCandidatePath)>> {
        assert!(
            candidates.len() <= MAX_SOURCE_ROWS_PER_BATCH,
            "candidate hydration page has {} entries; maximum is {MAX_SOURCE_ROWS_PER_BATCH}",
            candidates.len()
        );
        if cancellation.is_cancelled() {
            return Ok(Vec::new());
        }

        let mut work = 0_usize;
        let mut requested = HashSet::default();
        let mut delegated = Vec::with_capacity(candidates.len());
        let mut hydrated = BTreeMap::new();
        for &candidate in candidates {
            if poll_overlay_work(cancellation, &mut work) {
                return Ok(hydrated.into_iter().collect());
            }
            if !requested.insert(candidate) {
                return Err(StoreError::new(format!(
                    "candidate hydration requests duplicate identity {candidate:?}"
                )));
            }
            if self.removed_candidate(candidate) {
                return Err(StoreError::new(format!(
                    "candidate hydration requested selected-context-removed identity {candidate:?}"
                )));
            }
            let Some(path) = self.added_candidate_path(candidate) else {
                delegated.push(candidate);
                continue;
            };
            let mut clone_cancelled = false;
            let cloned = path.clone_with_poll(&mut || {
                clone_cancelled |= poll_overlay_work(cancellation, &mut work);
                clone_cancelled
            });
            let Some(cloned) = cloned else {
                return Ok(hydrated.into_iter().collect());
            };
            assert!(
                hydrated
                    .insert(
                        candidate,
                        HydratedCandidatePath {
                            path: cloned,
                            origin: CandidatePathOrigin::default(),
                        }
                    )
                    .is_none(),
                "one selected-context candidate is hydrated once per request page"
            );
            if cancellation.is_cancelled() {
                return Ok(hydrated.into_iter().collect());
            }
        }

        let base_rows = if delegated.is_empty() || cancellation.is_cancelled() {
            Vec::new()
        } else {
            self.base
                .hydrate_candidate_paths_with_origin(&delegated, cancellation)?
        };
        let delegated: HashSet<_> = delegated.into_iter().collect();
        for (candidate, path) in base_rows {
            if self.removed_candidate(candidate) {
                return Err(StoreError::new(format!(
                    "base hydration returned selected-context-removed identity {candidate:?}"
                )));
            }
            if self.added_candidate_path(candidate).is_some() {
                return Err(StoreError::new(format!(
                    "base hydration conflicts with selected-context identity {candidate:?}"
                )));
            }
            if !delegated.contains(&candidate) {
                return Err(StoreError::new(format!(
                    "base hydration returned foreign identity {candidate:?}"
                )));
            }
            if hydrated.insert(candidate, path).is_some() {
                return Err(StoreError::new(format!(
                    "base hydration returned duplicate identity {candidate:?}"
                )));
            }
        }
        if !cancellation.is_cancelled() && hydrated.len() != candidates.len() {
            let missing: Vec<_> = candidates
                .iter()
                .copied()
                .filter(|candidate| !hydrated.contains_key(candidate))
                .collect();
            return Err(StoreError::new(format!(
                "base hydration omitted requested candidate identities {missing:?}"
            )));
        }
        Ok(hydrated.into_iter().collect())
    }

    fn visit_type_transfer_rules(
        &self,
        source_slot: SemanticId,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&TypeTransferRule) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        self.base
            .visit_type_transfer_rules(source_slot, cancellation, visitor)
    }
}

fn terminal_on_error<T>(result: StoreResult<T>, terminal: &mut bool) -> StoreResult<T> {
    if result.is_err() {
        *terminal = true;
    }
    result
}

/// Adapt the old materialized candidate result to the bounded output contract.
///
/// This exists only for hand-written and not-yet-migrated sources. New sources
/// must implement the visitor seam directly so a single high-fanout endpoint
/// cannot allocate an unbounded returned row vector.
pub use super::batch_metrics::ResolutionBatchMetrics;

#[derive(Debug)]
struct BatchWorkPath {
    seed: usize,
    path: PartialPath,
    saturation: SaturationBranch,
}

/// The namespace in which a seed's unqualified spelling may name a language
/// universe entry once every selected source scope has been exhausted. Go
/// states its spelling namespace explicitly; any other language's unqualified
/// type reference may name a universe type, and the source decides from the
/// reference's own language whether its table has that spelling.
///
/// Seed-wide completion includes obligations outside lexical name lookup,
/// such as call applicability and reverse inventory. Universe lookup is
/// allowed only after the selected source scopes are exhausted without an
/// incomplete scope search.
fn universe_seed_namespace(seed: &ReferenceSeed) -> Option<ResolutionNamespace> {
    let metadata = seed.site_metadata()?;
    if !metadata.unqualified() || metadata.go_package_qualifier() {
        return None;
    }
    metadata.go_spelling_namespace().or_else(|| {
        (metadata.namespace() == ResolutionNamespace::Type
            && metadata.site_kind() == ResolutionSiteKind::TypeReference)
            .then_some(ResolutionNamespace::Type)
    })
}

#[derive(Debug)]
struct SeedState {
    language: brokk_bifrost_core::analyzer::Language,
    reference: SemanticId,
    go_spelling_namespace: Option<ResolutionNamespace>,
    go_package_qualifier: bool,
    universe_namespace: Option<ResolutionNamespace>,
    rust_root_classification_candidate: bool,
    completed: Vec<CompletedPath>,
    terminals: Vec<IncompleteTerminalPath>,
    incomplete_scope_search: bool,
    completion: BatchCompletionLedger,
    observed_completion: CancellationEvidenceLedger,
    certifier: CycleCompletenessCertifier,
}

#[derive(Debug)]
struct PreparedSeed {
    reference: SemanticId,
    completion: BatchCompletionLedger,
    observed_completion: CancellationEvidenceLedger,
}

struct InitializedSeededBatch {
    metrics: ResolutionBatchMetrics,
    completion_work: usize,
    frontier: Vec<BatchWorkPath>,
    seeds: Vec<SeedState>,
    endpoint_definitions:
        HashMap<BindingNodeId, Option<(SemanticId, Option<super::model::GoDefinitionNamespaces>)>>,
    cancelled: bool,
}

enum SeededBatchInitialization {
    Ready(InitializedSeededBatch),
    Cancelled(ReferenceBatchAnswer),
}

// Opt-in execution protocol only. The eager production driver below remains
// independent. This frame handles lexical path cycles, not dynamic dependencies
// between evaluator tasks; those require an operation-owned scheduler.
pub(super) struct DemandForwardBatchFrame {
    initialized: InitializedSeededBatch,
    admitted: HashSet<CandidatePathIdentity>,
    accounted_hydrated_completions: HashSet<(usize, CandidatePathIdentity)>,
    candidate_completion: OperationCandidateCompletionLedger,
    round: Option<DemandForwardRound>,
    terminal: bool,
    allowed_targets: Option<HashSet<SemanticId>>,
}

struct DemandForwardRound {
    expandable: Vec<BatchWorkPath>,
    expandable_seed_indices: Vec<usize>,
    terminalized: HashSet<usize>,
    matches: Vec<BatchCandidateMatch>,
    request_base: usize,
    request_page: Vec<BatchCandidateRequest>,
}

pub(super) enum DemandForwardBatchStart {
    Running(Box<DemandForwardBatchFrame>),
    Ready(ReferenceBatchAnswer),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DemandForwardReadiness {
    /// Every exact endpoint in this page has an exhausted, immutable candidate
    /// relation under the operation's fixed selected authority. All discovered
    /// prefix dependencies have terminal FULL evaluator answers. The provider
    /// must not close a dynamic dependency SCC until its joint closure is
    /// certified; this prototype does not provide that scheduler.
    ///
    /// Discovering disjoint keys does not invalidate closed keys. Reopening a
    /// closed key is invalid prototype execution, not semantic incompleteness:
    /// flushing the cache cannot retract paths/certificates already consumed by
    /// a frame. Do not return Ready for a partial candidate snapshot.
    Ready,
    AwaitingDependencies,
}

pub(super) enum DemandForwardBatchPoll {
    Continue,
    AwaitingDependencies,
    Ready(ReferenceBatchAnswer),
}

impl DemandForwardBatchFrame {
    #[cfg(test)]
    pub(super) fn pending_relation_for_test(
        reference: SemanticId,
        endpoint: EndpointSignature,
    ) -> Self {
        let path = PartialPath::new(
            endpoint.clone(),
            endpoint.clone(),
            [],
            [],
            ResolutionCompletion::Complete,
        );
        Self {
            initialized: InitializedSeededBatch {
                metrics: ResolutionBatchMetrics::default(),
                completion_work: 0,
                frontier: Vec::new(),
                seeds: vec![SeedState {
                    language: brokk_bifrost_core::analyzer::Language::None,
                    reference,
                    go_spelling_namespace: None,
                    go_package_qualifier: false,
                    universe_namespace: None,
                    rust_root_classification_candidate: false,
                    completed: Vec::new(),
                    terminals: Vec::new(),
                    incomplete_scope_search: false,
                    completion: BatchCompletionLedger::default(),
                    observed_completion: CancellationEvidenceLedger::default(),
                    certifier: CycleCompletenessCertifier::new(&path),
                }],
                endpoint_definitions: HashMap::default(),
                cancelled: false,
            },
            admitted: HashSet::default(),
            accounted_hydrated_completions: HashSet::default(),
            candidate_completion: OperationCandidateCompletionLedger::new(1),
            round: Some(DemandForwardRound {
                expandable: vec![BatchWorkPath {
                    seed: 0,
                    path,
                    saturation: SaturationBranch::default(),
                }],
                expandable_seed_indices: vec![0],
                terminalized: HashSet::default(),
                matches: Vec::new(),
                request_base: 0,
                request_page: vec![BatchCandidateRequest::new(0, endpoint)],
            }),
            terminal: false,
            allowed_targets: None,
        }
    }
    /// Restrict this query's eventual lexical selection without reconstructing
    /// source precedence. Only the implicit-receiver overlay uses this filter;
    /// its contextual declaration access still runs in the typed refinement.
    pub(super) fn allow_only_targets(&mut self, targets: HashSet<SemanticId>) {
        assert!(
            !self.terminal,
            "a terminal forward frame cannot be filtered"
        );
        assert!(
            self.allowed_targets.replace(targets).is_none(),
            "one query-local target filter"
        );
    }

    /// Preserve the ordinary root-batch admission schedule before suspension.
    pub(super) fn start_reference_batch<S: BatchResolutionFragmentSource + ?Sized>(
        engine: &BatchResolutionEngine<'_, S>,
        batch: &ReferenceSeedBatch,
        cancellation: &CancellationToken,
    ) -> DemandForwardBatchStart {
        if !engine.charge_scope_steps(batch.len()) {
            let mut work = 0_usize;
            let (prepared, _) =
                prepare_reference_seed_completions(batch.seeds(), cancellation, &mut work);
            return DemandForwardBatchStart::Ready(cancelled_prepared_seed_answers(
                prepared,
                ResolutionBatchMetrics::for_batch(batch.len()),
                cancellation,
                &mut work,
            ));
        }
        Self::start_seeds(engine, batch.seeds(), cancellation)
    }

    /// Start one frame over seeds the caller has already read and charged.
    ///
    /// A root batch charges its seeds when it starts. Demanded references are
    /// charged one step each before their plural seed read, as the scalar
    /// read they replace was, so this admits them without a second charge.
    /// The seeds may come from several fragments: the frame answers each seed
    /// on its own, and nothing it reads is keyed by the fragment.
    pub(super) fn start_seeds<S: BatchResolutionFragmentSource + ?Sized>(
        engine: &BatchResolutionEngine<'_, S>,
        seeds: &[ReferenceSeed],
        cancellation: &CancellationToken,
    ) -> DemandForwardBatchStart {
        assert!(
            !seeds.is_empty(),
            "a forward frame starts with at least one seed"
        );
        assert!(
            seeds.len() <= MAX_REFERENCE_SEEDS_PER_BATCH,
            "a forward frame has {} seeds; maximum is {MAX_REFERENCE_SEEDS_PER_BATCH}",
            seeds.len()
        );
        let mut work = 0_usize;
        let (prepared, mut cancelled) =
            prepare_reference_seed_completions(seeds, cancellation, &mut work);
        let mut requests = Vec::with_capacity(seeds.len());
        if !cancelled {
            for seed in seeds {
                let seed =
                    seed.clone_with_poll(&mut || poll_reverse_completion(cancellation, &mut work));
                let Some(seed) = seed else {
                    cancelled = true;
                    break;
                };
                let request = SeededReferenceRequest::identity_with_poll(seed, &mut || {
                    poll_reverse_completion(cancellation, &mut work)
                });
                let Some(request) = request else {
                    cancelled = true;
                    break;
                };
                requests.push(request);
            }
        }
        if cancelled || cancellation.is_cancelled() {
            return DemandForwardBatchStart::Ready(cancelled_prepared_seed_answers(
                prepared,
                ResolutionBatchMetrics::for_batch(seeds.len()),
                cancellation,
                &mut work,
            ));
        }
        Self::start(engine, &requests, cancellation)
    }

    /// Preserve the ordinary non-root query's seed read and its own admission
    /// charge. In particular, do not route through root-batch normalization.
    ///
    /// Production reads demanded references' seeds in plural and starts them
    /// with `start_seeds`; this one-reference form remains the frame's parity
    /// check against the eager scalar query.
    #[cfg(test)]
    pub(super) fn start_query<S: BatchResolutionFragmentSource + ?Sized>(
        engine: &BatchResolutionEngine<'_, S>,
        query: ResolutionQuery,
        cancellation: &CancellationToken,
    ) -> StoreResult<DemandForwardBatchStart> {
        let ready = |answer: ResolutionAnswer| {
            let completion = answer.completion().clone();
            DemandForwardBatchStart::Ready(ReferenceBatchAnswer::new(
                Box::new([BatchedReferenceAnswer::new(query.reference(), answer)]),
                completion,
                ResolutionBatchMetrics::default(),
            ))
        };
        if cancellation.is_cancelled() {
            return Ok(ready(empty_answer(cancelled_completion())));
        }
        if !engine.charge_scope_steps(1) {
            return Ok(ready(empty_answer(cancelled_completion())));
        }
        let seed = engine.source().reference_seed(query, cancellation)?;
        let Some(seed) = seed else {
            return Ok(ready(if cancellation.is_cancelled() {
                empty_answer(cancelled_completion())
            } else {
                empty_answer(ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(query.reference()),
                ]))
            }));
        };
        let mut work = 0_usize;
        let mut completion = BatchCompletionLedger::default();
        let cancelled = completion.include(seed.completion(), cancellation, &mut work);
        if cancelled || cancellation.is_cancelled() {
            let (completion, _) = completion.finish(cancellation, &mut work);
            return Ok(ready(empty_answer(completion)));
        }
        let request = SeededReferenceRequest::identity_with_poll(seed, &mut || {
            poll_reverse_completion(cancellation, &mut work)
        });
        let Some(request) = request else {
            let (completion, _) = completion.finish(cancellation, &mut work);
            return Ok(ready(empty_answer(completion)));
        };
        Ok(Self::start(
            engine,
            std::slice::from_ref(&request),
            cancellation,
        ))
    }

    pub(super) fn start<S: BatchResolutionFragmentSource + ?Sized>(
        engine: &BatchResolutionEngine<'_, S>,
        requests: &[SeededReferenceRequest],
        cancellation: &CancellationToken,
    ) -> DemandForwardBatchStart {
        match engine.initialize_seeded_reference_batch(requests, cancellation) {
            SeededBatchInitialization::Cancelled(answer) => DemandForwardBatchStart::Ready(answer),
            SeededBatchInitialization::Ready(initialized) => {
                let seed_count = initialized.seeds.len();
                DemandForwardBatchStart::Running(Box::new(Self {
                    initialized,
                    admitted: HashSet::default(),
                    accounted_hydrated_completions: HashSet::default(),
                    candidate_completion: OperationCandidateCompletionLedger::new(seed_count),
                    round: None,
                    allowed_targets: None,
                    terminal: false,
                }))
            }
        }
    }

    // Ordinals are local to this exact bounded page. The full endpoint (node,
    // symbol stack and scope stack) is retained, not an initial-name demand.
    pub(super) fn pending_requests(&self) -> &[BatchCandidateRequest] {
        self.round
            .as_ref()
            .map_or(&[], |round| round.request_page.as_slice())
    }

    /// The reference whose path asks for this pending request's endpoint.
    pub(super) fn pending_request_reference(&self, request: &BatchCandidateRequest) -> SemanticId {
        let round = self
            .round
            .as_ref()
            .expect("a pending request belongs to the active round");
        assert!(
            round.request_page.contains(request),
            "a pending request belongs to the current page: {request:?}"
        );
        let state = &round.expandable[round.request_base + request.request_ordinal()];
        self.initialized.seeds[state.seed].reference
    }

    /// Stop an operation-owned task without changing its caller's token or
    /// reading a pending candidate relation. Returned evidence survives even
    /// when the scheduler's shared work budget, rather than the token, stopped.
    pub(super) fn cancel(mut self, candidate_paths: &CandidatePathStore) -> ReferenceBatchAnswer {
        assert!(
            !self.terminal,
            "a terminal forward frame cannot be cancelled"
        );
        let cancellation = CancellationToken::new();
        self.retain_pending_completions(candidate_paths, &cancellation);
        select_seed_answers(
            self.initialized.seeds,
            self.initialized.metrics,
            &cancellation,
            true,
            &mut self.initialized.completion_work,
            None,
            None,
        )
        .expect("selection without a declaration access source is infallible")
    }

    fn retain_pending_completions(
        &mut self,
        candidate_paths: &CandidatePathStore,
        cancellation: &CancellationToken,
    ) {
        if let Some(round) = &self.round {
            include_forward_matched_hydrated_completions_after_cancellation(
                &mut self.initialized.seeds,
                &round.expandable,
                &round.matches,
                &self.admitted,
                &candidate_paths.paths,
                &mut self.accounted_hydrated_completions,
                cancellation,
                &mut self.initialized.completion_work,
            );
        }
    }

    /// Abandon an unresolved dependency without selecting partial paths or
    /// manufacturing cancellation evidence for the rest of the operation.
    pub(super) fn abandon(
        mut self,
        candidate_paths: &CandidatePathStore,
        cancellation: &CancellationToken,
    ) -> (ResolutionCompletion, ResolutionBatchMetrics) {
        assert!(
            !self.terminal,
            "a terminal forward frame cannot be abandoned"
        );
        self.retain_pending_completions(candidate_paths, cancellation);
        let mut evidence = CancellationEvidenceLedger::default();
        for seed in self.initialized.seeds {
            let (completion, _) = seed
                .completion
                .finish_semantic(cancellation, &mut self.initialized.completion_work);
            evidence.include(
                &completion,
                cancellation,
                &mut self.initialized.completion_work,
            );
            evidence.absorb(
                seed.observed_completion,
                cancellation,
                &mut self.initialized.completion_work,
            );
        }
        let (completion, _) =
            evidence.finish(false, cancellation, &mut self.initialized.completion_work);
        (completion, self.initialized.metrics)
    }

    // Reborrow the SAME operation's source, work session and artifact cache.
    // Nothing is borrowed across polls, so the scheduler can move the frame.
    pub(super) fn poll<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &BatchResolutionEngine<'_, S>,
        artifact_cache: Option<&mut ForwardCandidateArtifactCache>,
        candidate_paths: &mut CandidatePathStore,
        cancellation: &CancellationToken,
        readiness: &mut impl FnMut(
            &[OwnedBatchCandidateRequest<'_>],
        ) -> StoreResult<DemandForwardReadiness>,
    ) -> StoreResult<DemandForwardBatchPoll> {
        self.poll_with_selection_access(
            engine,
            artifact_cache,
            candidate_paths,
            cancellation,
            None,
            readiness,
        )
    }

    pub(super) fn poll_with_selection_access<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &BatchResolutionEngine<'_, S>,
        artifact_cache: Option<&mut ForwardCandidateArtifactCache>,
        candidate_paths: &mut CandidatePathStore,
        cancellation: &CancellationToken,
        read_provider: Option<&mut dyn BatchOperationReadProvider>,
        readiness: &mut impl FnMut(
            &[OwnedBatchCandidateRequest<'_>],
        ) -> StoreResult<DemandForwardReadiness>,
    ) -> StoreResult<DemandForwardBatchPoll> {
        assert!(!self.terminal, "a terminal forward frame cannot be resumed");
        let result = self.poll_active(
            engine,
            artifact_cache,
            candidate_paths,
            cancellation,
            read_provider,
            readiness,
        );
        terminal_on_error(result, &mut self.terminal)
    }

    fn poll_active<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &BatchResolutionEngine<'_, S>,
        mut artifact_cache: Option<&mut ForwardCandidateArtifactCache>,
        candidate_paths: &mut CandidatePathStore,
        cancellation: &CancellationToken,
        mut read_provider: Option<&mut dyn BatchOperationReadProvider>,
        readiness: &mut impl FnMut(
            &[OwnedBatchCandidateRequest<'_>],
        ) -> StoreResult<DemandForwardReadiness>,
    ) -> StoreResult<DemandForwardBatchPoll> {
        if self.initialized.cancelled || cancellation.is_cancelled() {
            self.initialized.cancelled = true;
            return self.finish(engine, cancellation, read_provider, candidate_paths);
        }
        if self.round.is_none() {
            if self.initialized.frontier.is_empty() {
                return self.finish(engine, cancellation, read_provider, candidate_paths);
            }
            self.round = self.prepare_round(
                engine,
                artifact_cache.as_deref_mut(),
                cancellation,
                read_provider
                    .as_mut()
                    .map(|provider| &mut **provider as &mut dyn BatchOperationReadProvider),
            )?;
            if self.initialized.cancelled {
                return self.finish(engine, cancellation, read_provider, candidate_paths);
            }
            return Ok(DemandForwardBatchPoll::Continue);
        }
        let round = self.round.as_ref().expect("the round is active");
        if round.request_base == round.expandable.len() {
            let round = self.round.take().expect("the round is active");
            self.finish_round(engine, round, candidate_paths, cancellation)?;
            if self.initialized.cancelled || self.initialized.frontier.is_empty() {
                return self.finish(engine, cancellation, read_provider, candidate_paths);
            }
            return Ok(DemandForwardBatchPoll::Continue);
        }
        if !self.fill_request_page(cancellation) {
            return self.finish(engine, cancellation, read_provider, candidate_paths);
        }
        let round = self.round.as_ref().expect("the round is active");
        // This gate precedes the ENTIRE artifact read, including cache-hit
        // evidence replay and exhausted-negative endpoint-cache publication.
        let owned = round
            .request_page
            .iter()
            .map(|request| OwnedBatchCandidateRequest {
                owner: self.pending_request_reference(request),
                request,
            })
            .collect::<Vec<_>>();
        let ready = readiness(&owned)?;
        if cancellation.is_cancelled() {
            self.initialized.cancelled = true;
            return self.finish(engine, cancellation, read_provider, candidate_paths);
        }
        if ready == DemandForwardReadiness::AwaitingDependencies {
            return Ok(DemandForwardBatchPoll::AwaitingDependencies);
        }
        self.read_page(engine, artifact_cache, cancellation)?;
        if self.initialized.cancelled {
            return self.finish(engine, cancellation, read_provider, candidate_paths);
        }
        let round = self.round.as_mut().expect("read page retains its round");
        round.request_base += round.request_page.len();
        round.request_page.clear();
        Ok(DemandForwardBatchPoll::Continue)
    }

    /// Build the page of endpoint keys this frame reads next.
    ///
    /// Returns false when building it observed cancellation, which latches
    /// the frame exactly as the inline page fill did.
    fn fill_request_page(&mut self, cancellation: &CancellationToken) -> bool {
        let Self {
            initialized, round, ..
        } = self;
        let Some(round) = round.as_mut() else {
            return true;
        };
        if round.request_base == round.expandable.len() || !round.request_page.is_empty() {
            return true;
        }
        let end = (round.request_base + MAX_SOURCE_ROWS_PER_BATCH).min(round.expandable.len());
        for (ordinal, state) in round.expandable[round.request_base..end].iter().enumerate() {
            let endpoint = state.path.end().clone_with_poll(&mut || {
                poll_reverse_completion(cancellation, &mut initialized.completion_work)
            });
            let Some(endpoint) = endpoint else {
                initialized.cancelled = true;
                return false;
            };
            round
                .request_page
                .push(BatchCandidateRequest::new(ordinal, endpoint));
        }
        true
    }

    /// The endpoint keys this frame asks the source for on its next poll.
    ///
    /// A scheduler round calls this on every frame it is about to poll so one
    /// candidate-match statement can carry the whole round's keys. Building
    /// the page is exactly the work the frame's own poll does, and the page
    /// the poll then reads is this one, so a frame the round leaves out is
    /// unaffected. Readiness is still the caller's per-frame decision.
    pub(super) fn round_request_page(
        &mut self,
        cancellation: &CancellationToken,
    ) -> &[BatchCandidateRequest] {
        if self.terminal || self.initialized.cancelled || cancellation.is_cancelled() {
            return &[];
        }
        if !self.fill_request_page(cancellation) {
            return &[];
        }
        self.pending_requests()
    }

    /// The endpoint nodes this frame classifies on its next poll.
    ///
    /// Empty unless the next poll prepares a round; the nodes the operation
    /// already classified are left out, because the frame takes those from the
    /// artifact cache without a statement.
    pub(super) fn round_endpoint_classifications(
        &self,
        artifact_cache: &ForwardCandidateArtifactCache,
        nodes: &mut Vec<BindingNodeId>,
    ) {
        if self.terminal || self.initialized.cancelled || self.round.is_some() {
            return;
        }
        for state in &self.initialized.frontier {
            let node = state.path.end().node();
            if !self.initialized.endpoint_definitions.contains_key(&node)
                && !artifact_cache.endpoint_classifications.contains_key(&node)
            {
                nodes.push(node);
            }
        }
    }

    /// The candidate paths this frame hydrates on its next poll.
    ///
    /// Empty unless the next poll finishes the round; the paths this frame's
    /// membership set or the operation's store already holds are left out.
    pub(super) fn round_candidate_hydrations(
        &self,
        candidate_paths: &CandidatePathStore,
        candidates: &mut Vec<CandidatePathIdentity>,
    ) {
        if self.terminal || self.initialized.cancelled {
            return;
        }
        let Some(round) = &self.round else {
            return;
        };
        if round.request_base != round.expandable.len() {
            return;
        }
        for matched in &round.matches {
            let candidate = matched.candidate();
            if !self.admitted.contains(&candidate)
                && !candidate_paths.paths.contains_key(&candidate)
            {
                candidates.push(candidate);
            }
        }
    }

    fn finish<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &BatchResolutionEngine<'_, S>,
        cancellation: &CancellationToken,
        read_provider: Option<&mut dyn BatchOperationReadProvider>,
        candidate_paths: &CandidatePathStore,
    ) -> StoreResult<DemandForwardBatchPoll> {
        if self.initialized.cancelled
            && let Some(round) = &self.round
        {
            include_forward_matched_hydrated_completions_after_cancellation(
                &mut self.initialized.seeds,
                &round.expandable,
                &round.matches,
                &self.admitted,
                &candidate_paths.paths,
                &mut self.accounted_hydrated_completions,
                cancellation,
                &mut self.initialized.completion_work,
            );
        }
        self.terminal = true;
        Ok(DemandForwardBatchPoll::Ready(
            engine.finish_seeded_reference_batch(
                std::mem::take(&mut self.initialized.seeds),
                self.initialized.metrics,
                cancellation,
                self.initialized.cancelled,
                self.initialized.completion_work,
                read_provider,
                self.allowed_targets.as_ref(),
            )?,
        ))
    }

    fn prepare_round<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &BatchResolutionEngine<'_, S>,
        mut artifact_cache: Option<&mut ForwardCandidateArtifactCache>,
        cancellation: &CancellationToken,
        mut provider: Option<&mut dyn BatchOperationReadProvider>,
    ) -> StoreResult<Option<DemandForwardRound>> {
        let InitializedSeededBatch {
            metrics,
            completion_work,
            frontier,
            seeds,
            endpoint_definitions,
            cancelled,
        } = &mut self.initialized;
        if cancellation.is_cancelled() {
            *cancelled = true;
            return Ok(None);
        }
        if !engine.charge_round_step() {
            *cancelled = true;
            return Ok(None);
        }
        metrics.add_worklist_rounds(1);
        metrics.observe_peak_frontier_paths(frontier.len());
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "resolution::lexical_round references={:?} round={} frontier_paths={}",
                seeds.iter().map(|seed| seed.reference).collect::<Vec<_>>(),
                metrics.worklist_rounds(),
                frontier.len(),
            )
        });

        let current = std::mem::take(frontier);
        let mut unclassified = BTreeSet::new();
        for state in &current {
            if poll_reverse_completion(cancellation, completion_work) {
                *cancelled = true;
                break;
            }
            let node = state.path.end().node();
            if !endpoint_definitions.contains_key(&node) {
                unclassified.insert(node);
            }
        }
        if *cancelled {
            return Ok(None);
        }
        let mut to_classify = Vec::with_capacity(unclassified.len());
        while let Some(node) = unclassified.pop_first() {
            if poll_reverse_completion(cancellation, completion_work) {
                *cancelled = true;
                break;
            }
            to_classify.push(node);
        }
        if *cancelled {
            return Ok(None);
        }
        if !to_classify.is_empty() {
            if !engine.charge_scope_steps(to_classify.len()) {
                *cancelled = true;
                return Ok(None);
            }
            let mut missing = Vec::new();
            if let Some(cache) = artifact_cache.as_deref() {
                for &node in &to_classify {
                    if poll_reverse_completion(cancellation, completion_work) {
                        *cancelled = true;
                        break;
                    }
                    if let Some(&classification) = cache.endpoint_classifications.get(&node) {
                        #[cfg(any(test, feature = "test-support"))]
                        cache.record_cache_hit();
                        assert!(
                            endpoint_definitions
                                .insert(
                                    classification.node(),
                                    classification.definition().map(|target| (
                                        target,
                                        classification.go_definition_namespaces()
                                    ))
                                )
                                .is_none(),
                            "an endpoint is classified at most once per batch"
                        );
                        metrics.add_distinct_endpoint_classifications(1);
                    } else {
                        missing.push(node);
                    }
                }
            } else {
                missing = to_classify;
            }
            if *cancelled {
                return Ok(None);
            }
            for requested in missing.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
                let Some(classified) = classify_operation_endpoints(
                    engine.source(),
                    requested,
                    cancellation,
                    provider
                        .as_mut()
                        .map(|provider| &mut **provider as &mut dyn BatchOperationReadProvider),
                )?
                else {
                    *cancelled = true;
                    break;
                };
                if cancellation.is_cancelled() {
                    *cancelled = true;
                    break;
                }
                let Some(classified) = align_endpoint_classifications_with_poll(
                    requested,
                    classified,
                    cancellation,
                    completion_work,
                )?
                else {
                    *cancelled = true;
                    break;
                };
                if let Some(cache) = artifact_cache.as_deref_mut() {
                    if cancellation.is_cancelled() {
                        *cancelled = true;
                        break;
                    }
                    for &classification in &classified {
                        if let Some(previous) = cache
                            .endpoint_classifications
                            .insert(classification.node(), classification)
                        {
                            assert_eq!(
                                previous, classification,
                                "one endpoint node has one immutable selected classification"
                            );
                        }
                    }
                }
                for classification in classified {
                    if poll_reverse_completion(cancellation, completion_work) {
                        *cancelled = true;
                        break;
                    }
                    assert!(
                        endpoint_definitions
                            .insert(
                                classification.node(),
                                classification.definition().map(|target| (
                                    target,
                                    classification.go_definition_namespaces()
                                ))
                            )
                            .is_none(),
                        "an endpoint is classified at most once per batch"
                    );
                    metrics.add_distinct_endpoint_classifications(1);
                }
                if *cancelled {
                    break;
                }
            }
            if *cancelled {
                return Ok(None);
            }
            metrics.observe_peak_classified_endpoints(endpoint_definitions.len());
        }

        let mut expandable = Vec::with_capacity(current.len());
        let mut expandable_seed_indices = Vec::with_capacity(current.len());
        for state in current {
            if poll_reverse_completion(cancellation, completion_work) {
                *cancelled = true;
                break;
            }
            let BatchWorkPath {
                seed: seed_index,
                path,
                saturation,
            } = state;
            if endpoint_is_balanced(path.end())
                && let Some((target, namespaces)) = endpoint_definitions
                    .get(&path.end().node())
                    .copied()
                    .flatten()
            {
                let seed = &mut seeds[seed_index];
                match classify_completed_binding(
                    seed.go_spelling_namespace,
                    seed.go_package_qualifier,
                    namespaces,
                    target,
                    path,
                ) {
                    CompletedBinding::Complete(candidate) => seed.completed.push(candidate),
                    CompletedBinding::Incomplete(terminal) => {
                        seed.incomplete_scope_search = true;
                        seed.terminals.push(terminal);
                    }
                    CompletedBinding::Ignored(path) => {
                        expandable_seed_indices.push(seed_index);
                        expandable.push(BatchWorkPath {
                            seed: seed_index,
                            path,
                            saturation,
                        });
                    }
                }
            } else {
                expandable_seed_indices.push(seed_index);
                expandable.push(BatchWorkPath {
                    seed: seed_index,
                    path,
                    saturation,
                });
            }
        }
        if *cancelled {
            return Ok(None);
        }
        if expandable.is_empty() {
            return Ok(None);
        }

        Ok(Some(DemandForwardRound {
            expandable,
            expandable_seed_indices,
            terminalized: HashSet::default(),
            matches: Vec::new(),
            request_base: 0,
            request_page: Vec::new(),
        }))
    }

    fn read_page<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &BatchResolutionEngine<'_, S>,
        artifact_cache: Option<&mut ForwardCandidateArtifactCache>,
        cancellation: &CancellationToken,
    ) -> StoreResult<()> {
        let InitializedSeededBatch {
            completion_work,
            seeds,
            cancelled,
            ..
        } = &mut self.initialized;
        let candidate_completion = &mut self.candidate_completion;
        let round = self.round.as_mut().expect("read page has a prepared round");
        let DemandForwardRound {
            expandable,
            terminalized,
            matches,
            request_base,
            request_page,
            ..
        } = round;
        let request_base = *request_base;
        let state_page = &expandable[request_base..request_base + request_page.len()];
        let (page_matches, unconditional_completion, branch_completions) =
            read_forward_candidate_artifacts(
                engine.source(),
                artifact_cache,
                request_page,
                cancellation,
                engine.resolution_session,
                completion_work,
                cancelled,
            )?;
        for matched in page_matches {
            if poll_reverse_completion(cancellation, completion_work) {
                *cancelled = true;
                break;
            }
            matches.push(BatchCandidateMatch::new(
                matched.candidate(),
                request_base + matched.request_ordinal(),
            ));
        }
        let (newly_accounted_seeds, completion_cancelled) = candidate_completion.observe(
            "forward",
            unconditional_completion,
            state_page.iter().map(|state| state.seed),
            cancellation,
            completion_work,
        )?;
        *cancelled |= completion_cancelled;
        for seed_index in newly_accounted_seeds {
            *cancelled |= seeds[seed_index].completion.include(
                candidate_completion.semantic_completion(),
                cancellation,
                completion_work,
            );
        }
        let mut pending_terminals = Vec::new();
        for (page_ordinal, branch_completion) in branch_completions.iter().enumerate() {
            let request_ordinal = request_base + page_ordinal;
            let state = &expandable[request_ordinal];
            let seed = &mut seeds[state.seed];
            if matches!(branch_completion, ResolutionCompletion::Incomplete(_)) {
                // Preserve exactly the operand the former terminal
                // path contributed to cancellation evidence before any
                // cancellable path clone or canonicalization.
                let mut terminal_completion = BatchCompletionLedger::default();
                *cancelled |= terminal_completion.include(
                    state.path.completion(),
                    cancellation,
                    completion_work,
                );
                *cancelled |=
                    terminal_completion.include(branch_completion, cancellation, completion_work);
                let (terminal_completion, terminal_cancelled) =
                    terminal_completion.finish_semantic(cancellation, completion_work);
                *cancelled |= terminal_cancelled;
                *cancelled |= seed.observed_completion.include(
                    &terminal_completion,
                    cancellation,
                    completion_work,
                );
                pending_terminals.push((request_ordinal, page_ordinal));
            }
        }
        if cancellation.is_cancelled() {
            *cancelled = true;
        }
        if *cancelled {
            return Ok(());
        }
        for (request_ordinal, page_ordinal) in pending_terminals {
            let state = &expandable[request_ordinal];
            let branch_completion = &branch_completions[page_ordinal];
            let terminal_path = state
                .path
                .clone_with_poll(&mut || poll_reverse_completion(cancellation, completion_work));
            let Some(terminal_path) = terminal_path else {
                *cancelled = true;
                break;
            };
            let terminal_path = terminal_path
                .with_additional_completion_with_poll(branch_completion, &mut || {
                    poll_reverse_completion(cancellation, completion_work)
                });
            let Some(terminal_path) = terminal_path else {
                *cancelled = true;
                break;
            };
            seeds[state.seed]
                .terminals
                .push(IncompleteTerminalPath::new(terminal_path));
            terminalized.insert(request_ordinal);
        }
        if *cancelled {
            return Ok(());
        }
        if *cancelled || cancellation.is_cancelled() {
            *cancelled = true;
            return Ok(());
        }

        Ok(())
    }

    fn finish_round<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &BatchResolutionEngine<'_, S>,
        round: DemandForwardRound,
        candidate_paths: &mut CandidatePathStore,
        cancellation: &CancellationToken,
    ) -> StoreResult<()> {
        let InitializedSeededBatch {
            metrics,
            completion_work,
            frontier,
            seeds,
            cancelled,
            ..
        } = &mut self.initialized;
        let admitted = &mut self.admitted;
        let accounted_hydrated_completions = &mut self.accounted_hydrated_completions;
        let DemandForwardRound {
            expandable,
            expandable_seed_indices,
            terminalized,
            matches,
            ..
        } = round;
        let hydration_request = engine.prepare_forward_hydration(
            ForwardHydrationContext {
                metrics,
                completion_work,
                seeds,
                expandable: &expandable,
                matches: &matches,
                admitted,
                candidate_paths,
                accounted_completions: accounted_hydrated_completions,
                cancelled,
            },
            cancellation,
        );
        if *cancelled {
            return Ok(());
        }
        engine.hydrate_forward_candidates(
            ForwardHydrationContext {
                metrics,
                completion_work,
                seeds,
                expandable: &expandable,
                matches: &matches,
                admitted,
                candidate_paths,
                accounted_completions: accounted_hydrated_completions,
                cancelled,
            },
            &hydration_request,
            cancellation,
        )?;
        if *cancelled {
            return Ok(());
        }
        // Each page is canonicalized request-major, and page bases are
        // increasing, so concatenating pages already restores the exact
        // state-major composition order without an unbounded final sort.
        let mut has_successor = HashSet::default();
        for matched in &matches {
            metrics.add_composition_attempts(1);
            if poll_reverse_completion(cancellation, completion_work) {
                *cancelled = true;
                break;
            }
            debug_assert!(
                admitted.contains(&matched.candidate()),
                "composition requires frame admission"
            );
            let parent = &expandable[matched.request_ordinal()];
            let candidate = candidate_paths
                .paths
                .get(&matched.candidate())
                .ok_or_else(|| {
                    StoreError::new(format!(
                        "candidate {:?} was matched but not hydrated",
                        matched.candidate()
                    ))
                })?;
            // Admission is per request/path pair, including already hydrated paths.
            match super::engine::admit_candidate_pair(
                engine.resolution_session,
                parent.path.end(),
                candidate.start(),
            ) {
                Some(true) => {}
                Some(false) => continue,
                None => {
                    *cancelled = true;
                    break;
                }
            }
            let composition = parent.path.concatenate_with_poll(candidate, &mut || {
                poll_reverse_completion(cancellation, completion_work)
            });
            let path = match composition {
                None => {
                    *cancelled = true;
                    break;
                }
                Some(Ok(path)) => {
                    metrics.add_successful_stitches(1);
                    path
                }
                Some(Err(_)) => continue,
            };
            let path = path.canonicalized_observations_with_poll(&mut || {
                poll_reverse_completion(cancellation, completion_work)
            });
            let Some(path) = path else {
                *cancelled = true;
                break;
            };
            let seed = &mut seeds[parent.seed];
            if accounted_hydrated_completions.insert((parent.seed, matched.candidate())) {
                *cancelled |= seed.observed_completion.include(
                    path.completion(),
                    cancellation,
                    completion_work,
                );
            }
            if *cancelled {
                break;
            }
            let decision = seed.certifier.admit_with_poll(
                &parent.saturation,
                matched.candidate().path(),
                &path,
                &mut || poll_reverse_completion(cancellation, completion_work),
            );
            let Some(decision) = decision else {
                *cancelled = true;
                break;
            };
            match decision {
                SaturationDecision::Expand(saturation) => {
                    has_successor.insert(matched.request_ordinal());
                    frontier.push(BatchWorkPath {
                        seed: parent.seed,
                        path,
                        saturation,
                    });
                }
                SaturationDecision::Subsumed => {
                    has_successor.insert(matched.request_ordinal());
                }
                SaturationDecision::Uncertified(gap) => {
                    seed.incomplete_scope_search = true;
                    has_successor.insert(matched.request_ordinal());
                    let reason = ResolutionIncompleteReason::CyclicExpansion(gap.transition());
                    seed.observed_completion.include_reason(reason);
                    let completion = ResolutionCompletion::incomplete([reason]);
                    let path = path.with_additional_completion_with_poll(&completion, &mut || {
                        poll_reverse_completion(cancellation, completion_work)
                    });
                    let Some(path) = path else {
                        *cancelled = true;
                        break;
                    };
                    seed.terminals.push(IncompleteTerminalPath::new(path));
                }
            }
        }
        if cancellation.is_cancelled() {
            *cancelled = true;
        }
        if *cancelled {
            include_forward_matched_hydrated_completions_after_cancellation(
                seeds,
                &expandable,
                &matches,
                admitted,
                &candidate_paths.paths,
                accounted_hydrated_completions,
                cancellation,
                completion_work,
            );
            return Ok(());
        }
        for (request_ordinal, state) in expandable.into_iter().enumerate() {
            if poll_reverse_completion(cancellation, completion_work) {
                *cancelled = true;
                break;
            }
            if !has_successor.contains(&request_ordinal)
                && !terminalized.contains(&request_ordinal)
                && matches!(state.path.completion(), ResolutionCompletion::Incomplete(_))
            {
                seeds[state.seed]
                    .terminals
                    .push(IncompleteTerminalPath::new(state.path));
            }
        }
        if *cancelled {
            include_forward_hydrated_completions_for_seed_indices_after_cancellation(
                seeds,
                &expandable_seed_indices,
                &matches,
                admitted,
                &candidate_paths.paths,
                accounted_hydrated_completions,
                cancellation,
                completion_work,
            );
            return Ok(());
        }
        Ok(())
    }
}

struct ForwardHydrationRequest {
    candidates: Vec<CandidatePathIdentity>,
    seed_owners: HashMap<CandidatePathIdentity, (HashSet<usize>, Vec<usize>)>,
}

struct ForwardHydrationContext<'a> {
    metrics: &'a mut ResolutionBatchMetrics,
    completion_work: &'a mut usize,
    seeds: &'a mut [SeedState],
    expandable: &'a [BatchWorkPath],
    matches: &'a [BatchCandidateMatch],
    admitted: &'a mut HashSet<CandidatePathIdentity>,
    candidate_paths: &'a mut CandidatePathStore,
    accounted_completions: &'a mut HashSet<(usize, CandidatePathIdentity)>,
    cancelled: &'a mut bool,
}

#[derive(Debug)]
struct ReverseWorkPath {
    target: usize,
    path: PartialPath,
    saturation: SaturationBranch,
}

#[derive(Debug)]
struct ReverseTargetState {
    completion: BatchCompletionLedger,
    certifier: CycleCompletenessCertifier,
}

struct InitializedReverseCandidateBatch {
    targets: Vec<ReverseTargetState>,
    frontier: Vec<ReverseWorkPath>,
}

enum ReverseCandidateInitialization {
    Ready(InitializedReverseCandidateBatch),
    Cancelled(ReverseCandidateBatch),
}

// Raw reverse counterpart to the forward protocol. This owns one exact target
// batch and exclusion authority; it does not schedule dynamic task SCCs.
pub(super) struct ExperimentalReverseBatchFrame {
    definitions: Vec<(SemanticId, BindingNodeId)>,
    exclusions: ReverseCandidateGapExclusionPlan,
    reverse_target: Option<SemanticId>,
    finalization: ReverseCandidateFinalization,
    frontier: Vec<ReverseWorkPath>,
    frontier_observations: usize,
    endpoint_classifications: HashMap<BindingNodeId, BatchEndpointClassification>,
    arena: HashMap<CandidatePathIdentity, PartialPath>,
    frontier_ids_by_key: HashMap<ReverseFrontierKey, Vec<usize>>,
    lexical_frontier_ids_by_key: HashMap<ReverseFrontierKey, Vec<usize>>,
    accounted_hydrated_completions: HashSet<(usize, CandidatePathIdentity)>,
    candidate_completion: OperationCandidateCompletionLedger,
    round: Option<ExperimentalReverseRound>,
    terminal: bool,
}

struct ExperimentalReverseRound {
    expandable: Vec<ReverseWorkPath>,
    matches: Vec<BatchCandidateMatch>,
    request_base: usize,
    request_page: Vec<BatchCandidateRequest>,
    request_targets: Vec<usize>,
}

/// A readiness key includes direction, exact endpoint, target membership and
/// exclusion authority. Page-local ordinals alone are not global identities.
pub(super) struct ExperimentalReverseCandidatePage<'a> {
    pub(super) requests: &'a [BatchCandidateRequest],
    pub(super) target_indices: &'a [usize],
    pub(super) definitions: &'a [(SemanticId, BindingNodeId)],
    pub(super) exclusions: &'a ReverseCandidateGapExclusionPlan,
}

pub(super) enum ExperimentalReverseBatchStart {
    Running(Box<ExperimentalReverseBatchFrame>),
    Ready(ReverseCandidateBatch),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ExperimentalReverseReadiness {
    /// Exhaustive immutable coverage for these exact reverse keys. As with
    /// forward readiness, a closed key cannot later gain dependencies; dynamic
    /// dependency SCCs need joint closure before this permit can be returned.
    Ready,
    AwaitingDependencies,
}

pub(super) enum ExperimentalReverseBatchPoll {
    Continue,
    AwaitingDependencies,
    Ready(ReverseCandidateBatch),
}

impl ExperimentalReverseBatchFrame {
    pub(super) fn start<S: BatchResolutionFragmentSource + ?Sized>(
        engine: &BatchResolutionEngine<'_, S>,
        definitions: Vec<(SemanticId, BindingNodeId)>,
        exclusions: ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
    ) -> ExperimentalReverseBatchStart {
        let InitializedReverseCandidateBatch { targets, frontier } =
            match BatchResolutionEngine::<S>::initialize_reverse_candidate_batch(
                &definitions,
                cancellation,
            ) {
                ReverseCandidateInitialization::Ready(initialized) => initialized,
                ReverseCandidateInitialization::Cancelled(answer) => {
                    return ExperimentalReverseBatchStart::Ready(answer);
                }
            };
        let capacity = definitions.len().saturating_mul(4);
        let candidate_completion = OperationCandidateCompletionLedger::new(targets.len());
        ExperimentalReverseBatchStart::Running(Box::new(Self {
            definitions,
            exclusions,
            reverse_target: engine.reverse_target,
            finalization: ReverseCandidateFinalization {
                targets,
                candidates: Vec::new(),
                frontiers: Vec::new(),
                lexical_frontiers: Vec::new(),
                composition_attempts: 0,
                completion_work: 0,
                cancelled: false,
            },
            frontier,
            frontier_observations: 0,
            endpoint_classifications: map_with_capacity(capacity),
            arena: map_with_capacity(capacity),
            frontier_ids_by_key: map_with_capacity(capacity),
            lexical_frontier_ids_by_key: map_with_capacity(capacity),
            accounted_hydrated_completions: HashSet::default(),
            candidate_completion,
            round: None,
            terminal: false,
        }))
    }

    pub(super) fn pending_requests(&self) -> &[BatchCandidateRequest] {
        self.round
            .as_ref()
            .map_or(&[], |round| round.request_page.as_slice())
    }

    pub(super) fn pending_page(&self) -> ExperimentalReverseCandidatePage<'_> {
        ExperimentalReverseCandidatePage {
            requests: self.pending_requests(),
            target_indices: self
                .round
                .as_ref()
                .map_or(&[], |round| round.request_targets.as_slice()),
            definitions: &self.definitions,
            exclusions: &self.exclusions,
        }
    }

    // Reborrow the same selected source/work session on every poll. Exclusive
    // source wrappers retain their own read caches; the readiness gate precedes
    // their complete reverse-candidate entry point, not just its visitor.
    #[cfg(test)]
    pub(super) fn poll<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &mut BatchResolutionEngine<'_, S>,
        cancellation: &CancellationToken,
        readiness: &mut impl FnMut(
            ExperimentalReverseCandidatePage<'_>,
        ) -> StoreResult<ExperimentalReverseReadiness>,
    ) -> StoreResult<ExperimentalReverseBatchPoll> {
        self.poll_with_reads(engine, cancellation, None, readiness)
    }

    pub(super) fn poll_with_member_owners<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &mut BatchResolutionEngine<'_, S>,
        cancellation: &CancellationToken,
        member_owners: &mut ClassificationMemberOwnerReader<'_>,
        readiness: &mut impl FnMut(
            ExperimentalReverseCandidatePage<'_>,
        ) -> StoreResult<ExperimentalReverseReadiness>,
    ) -> StoreResult<ExperimentalReverseBatchPoll> {
        self.poll_with_reads(engine, cancellation, Some(member_owners), readiness)
    }

    fn poll_with_reads<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &mut BatchResolutionEngine<'_, S>,
        cancellation: &CancellationToken,
        member_owners: Option<&mut ClassificationMemberOwnerReader<'_>>,
        readiness: &mut impl FnMut(
            ExperimentalReverseCandidatePage<'_>,
        ) -> StoreResult<ExperimentalReverseReadiness>,
    ) -> StoreResult<ExperimentalReverseBatchPoll> {
        assert!(!self.terminal, "a terminal reverse frame cannot resume");
        assert_eq!(
            self.reverse_target, engine.reverse_target,
            "a reverse frame retains its exact target admission authority"
        );
        let result = self.poll_active(engine, cancellation, member_owners, readiness);
        terminal_on_error(result, &mut self.terminal)
    }

    fn poll_active<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &mut BatchResolutionEngine<'_, S>,
        cancellation: &CancellationToken,
        member_owners: Option<&mut ClassificationMemberOwnerReader<'_>>,
        readiness: &mut impl FnMut(
            ExperimentalReverseCandidatePage<'_>,
        ) -> StoreResult<ExperimentalReverseReadiness>,
    ) -> StoreResult<ExperimentalReverseBatchPoll> {
        if self.finalization.cancelled || cancellation.is_cancelled() {
            self.finalization.cancelled = true;
            return self.finish::<S>(cancellation);
        }
        if self.round.is_none() {
            if self.frontier.is_empty() {
                return self.finish::<S>(cancellation);
            }
            self.round = self.prepare_round(engine, cancellation, member_owners)?;
            if self.finalization.cancelled {
                return self.finish::<S>(cancellation);
            }
            return Ok(ExperimentalReverseBatchPoll::Continue);
        }
        let round = self.round.as_mut().expect("active reverse round");
        if round.request_base == round.expandable.len() {
            let round = self.round.take().expect("active reverse round");
            self.finish_round(engine, round, cancellation)?;
            if self.finalization.cancelled || self.frontier.is_empty() {
                return self.finish::<S>(cancellation);
            }
            return Ok(ExperimentalReverseBatchPoll::Continue);
        }
        if round.request_page.is_empty() {
            let end = (round.request_base + MAX_SOURCE_ROWS_PER_BATCH).min(round.expandable.len());
            for (ordinal, state) in round.expandable[round.request_base..end].iter().enumerate() {
                let endpoint = state.path.start().clone_with_poll(&mut || {
                    self.frontier_observations = self
                        .frontier_observations
                        .checked_add(1)
                        .expect("reverse request clone work must fit usize");
                    self.frontier_observations
                        .is_multiple_of(CANCELLATION_QUANTUM)
                        && cancellation.is_cancelled()
                });
                let Some(endpoint) = endpoint else {
                    self.finalization.cancelled = true;
                    return self.finish::<S>(cancellation);
                };
                round
                    .request_page
                    .push(BatchCandidateRequest::new(ordinal, endpoint));
                round.request_targets.push(state.target);
            }
        }
        let ready = readiness(self.pending_page())?;
        if cancellation.is_cancelled() {
            self.finalization.cancelled = true;
            return self.finish::<S>(cancellation);
        }
        if ready == ExperimentalReverseReadiness::AwaitingDependencies {
            return Ok(ExperimentalReverseBatchPoll::AwaitingDependencies);
        }
        self.read_page(engine, cancellation)?;
        if self.finalization.cancelled {
            return self.finish::<S>(cancellation);
        }
        let round = self.round.as_mut().expect("read retains reverse round");
        round.request_base += round.request_page.len();
        round.request_page.clear();
        round.request_targets.clear();
        Ok(ExperimentalReverseBatchPoll::Continue)
    }

    fn finish<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        cancellation: &CancellationToken,
    ) -> StoreResult<ExperimentalReverseBatchPoll> {
        let state = &mut self.finalization;
        if state.cancelled
            && let Some(round) = &self.round
        {
            include_matched_hydrated_completions_after_cancellation(
                &mut state.targets,
                &round.expandable,
                &round.matches,
                &self.arena,
                &mut self.accounted_hydrated_completions,
                cancellation,
                &mut state.composition_attempts,
            );
        }
        self.terminal = true;
        BatchResolutionEngine::<S>::finish_reverse_candidate_batch(
            ReverseCandidateFinalization {
                targets: std::mem::take(&mut state.targets),
                candidates: std::mem::take(&mut state.candidates),
                frontiers: std::mem::take(&mut state.frontiers),
                lexical_frontiers: std::mem::take(&mut state.lexical_frontiers),
                completion_work: state.completion_work,
                composition_attempts: state.composition_attempts,
                cancelled: state.cancelled,
            },
            cancellation,
        )
        .map(ExperimentalReverseBatchPoll::Ready)
    }

    fn prepare_round<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &BatchResolutionEngine<'_, S>,
        cancellation: &CancellationToken,
        member_owners: Option<&mut ClassificationMemberOwnerReader<'_>>,
    ) -> StoreResult<Option<ExperimentalReverseRound>> {
        let ReverseCandidateFinalization {
            targets,
            candidates,
            frontiers,
            lexical_frontiers,
            completion_work,
            cancelled,
            ..
        } = &mut self.finalization;
        let definitions = self.definitions.as_slice();
        let frontier = &mut self.frontier;
        let endpoint_classifications = &mut self.endpoint_classifications;
        let frontier_ids_by_key = &mut self.frontier_ids_by_key;
        let lexical_frontier_ids_by_key = &mut self.lexical_frontier_ids_by_key;
        let frontier_observations = &mut self.frontier_observations;
        let current = std::mem::take(frontier);
        engine.classify_reverse_frontiers(
            ReverseFrontierContext {
                definitions,
                current: &current,
                endpoint_classifications,
                frontiers,
                frontier_ids_by_key,
                lexical_frontiers,
                lexical_frontier_ids_by_key,
                cancellation,
                observations: frontier_observations,
                cancelled,
            },
            member_owners,
        )?;
        if *cancelled {
            return Ok(None);
        }
        let mut expandable = Vec::with_capacity(current.len());
        for state in current {
            // Match the established sequential completion fold: a path
            // admitted for expansion contributes once when composed and
            // once when its next worklist state is processed. The second
            // operand deliberately canonicalizes a publicly constructible
            // noncanonical box, while a Subsumed/Uncertified path remains
            // a sole operand.
            *cancelled |= targets[state.target].completion.include(
                state.path.completion(),
                cancellation,
                completion_work,
            );
            let classification = endpoint_classifications
                .get(&state.path.start().node())
                .copied()
                .expect("every current reverse endpoint was classified");
            if endpoint_is_balanced(state.path.start())
                && let Some(reference) = classification.reference()
            {
                if engine.reverse_target == Some(definitions[state.target].0)
                    && !engine.source().admits_reverse_reference(reference)
                {
                    continue;
                }
                candidates.push(ReverseCandidateReference {
                    target: state.target,
                    reference,
                    node: state.path.start().node(),
                });
            } else {
                expandable.push(state);
            }
        }
        if *cancelled {
            return Ok(None);
        }
        if expandable.is_empty() {
            return Ok(None);
        }

        Ok(Some(ExperimentalReverseRound {
            expandable,
            matches: Vec::new(),
            request_base: 0,
            request_page: Vec::new(),
            request_targets: Vec::new(),
        }))
    }

    fn read_page<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &mut BatchResolutionEngine<'_, S>,
        cancellation: &CancellationToken,
    ) -> StoreResult<()> {
        let ReverseCandidateFinalization {
            targets,
            composition_attempts,
            completion_work,
            cancelled,
            ..
        } = &mut self.finalization;
        let exclusions = &mut self.exclusions;
        let candidate_completion = &mut self.candidate_completion;
        let ExperimentalReverseRound {
            expandable,
            matches,
            request_base,
            request_page,
            ..
        } = self.round.as_mut().expect("prepared reverse page");
        let request_base = *request_base;
        let state_page = &expandable[request_base..request_base + request_page.len()];
        *cancelled |= !super::engine::charge_candidate_requests(
            engine.resolution_session,
            request_page.len(),
        );
        let mut seen_page_matches = HashSet::default();
        let outcome = engine
            .source
            .visit_reverse_candidate_match_pages_with_gap_exclusions(
                request_page,
                exclusions,
                cancellation,
                &mut |page| {
                    append_streamed_candidate_match_page(
                        matches,
                        page,
                        request_base,
                        state_page.len(),
                        &mut seen_page_matches,
                        cancellation,
                        composition_attempts,
                        cancelled,
                    )
                },
            )?;
        let (unconditional_completion, branch_completions) = outcome.into_parts();
        let (newly_accounted_targets, completion_cancelled) = candidate_completion.observe(
            "reverse",
            unconditional_completion,
            state_page.iter().map(|state| state.target),
            cancellation,
            completion_work,
        )?;
        *cancelled |= completion_cancelled;
        for target_index in newly_accounted_targets {
            let inventory_completion = engine
                .source()
                .scope_reverse_inventory_completion(candidate_completion.semantic_completion());
            *cancelled |= targets[target_index].completion.include(
                &inventory_completion,
                cancellation,
                completion_work,
            );
        }
        for (page_ordinal, branch_completion) in branch_completions.iter().enumerate() {
            let request_ordinal = request_base + page_ordinal;
            let target = expandable[request_ordinal].target;
            *cancelled |= targets[target].completion.include(
                branch_completion,
                cancellation,
                completion_work,
            );
        }
        if cancellation.is_cancelled() {
            *cancelled = true;
        }
        if *cancelled {
            return Ok(());
        }
        if *cancelled || cancellation.is_cancelled() {
            *cancelled = true;
            return Ok(());
        }

        Ok(())
    }

    fn finish_round<S: BatchResolutionFragmentSource + ?Sized>(
        &mut self,
        engine: &BatchResolutionEngine<'_, S>,
        round: ExperimentalReverseRound,
        cancellation: &CancellationToken,
    ) -> StoreResult<()> {
        let ReverseCandidateFinalization {
            targets,
            composition_attempts,
            completion_work,
            cancelled,
            ..
        } = &mut self.finalization;
        let frontier = &mut self.frontier;
        let arena = &mut self.arena;
        let accounted_hydrated_completions = &mut self.accounted_hydrated_completions;
        let ExperimentalReverseRound {
            expandable,
            mut matches,
            ..
        } = round;
        if !canonicalize_streamed_candidate_matches(
            &mut matches,
            cancellation,
            composition_attempts,
        )? {
            *cancelled = true;
            include_matched_hydrated_completions_after_cancellation(
                targets,
                &expandable,
                &matches,
                arena,
                accounted_hydrated_completions,
                cancellation,
                composition_attempts,
            );
            return Ok(());
        }

        let mut hydration_set = BTreeSet::new();
        for matched in &matches {
            if poll_reverse_completion(cancellation, composition_attempts) {
                *cancelled = true;
                break;
            }
            if !arena.contains_key(&matched.candidate()) {
                hydration_set.insert(matched.candidate());
            }
        }
        if *cancelled {
            include_matched_hydrated_completions_after_cancellation(
                targets,
                &expandable,
                &matches,
                arena,
                accounted_hydrated_completions,
                cancellation,
                composition_attempts,
            );
            return Ok(());
        }
        let mut to_hydrate = Vec::with_capacity(hydration_set.len());
        while let Some(candidate) = hydration_set.pop_first() {
            if poll_reverse_completion(cancellation, composition_attempts) {
                *cancelled = true;
                break;
            }
            to_hydrate.push(candidate);
        }
        if *cancelled {
            include_matched_hydrated_completions_after_cancellation(
                targets,
                &expandable,
                &matches,
                arena,
                accounted_hydrated_completions,
                cancellation,
                composition_attempts,
            );
            return Ok(());
        }
        if !to_hydrate.is_empty() {
            for requested in to_hydrate.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
                let hydrated = engine
                    .source()
                    .hydrate_candidate_paths(requested, cancellation)?;
                let mut hydration_cancelled = cancellation.is_cancelled();
                if !hydration_cancelled {
                    hydration_cancelled = validate_hydration_with_poll(
                        requested,
                        &hydrated,
                        cancellation,
                        composition_attempts,
                    )?
                    .is_none();
                }
                if hydration_cancelled {
                    include_returned_hydrated_completions_after_cancellation(
                        targets,
                        &expandable,
                        &matches,
                        &hydrated,
                        accounted_hydrated_completions,
                        cancellation,
                        composition_attempts,
                    );
                    include_matched_hydrated_completions_after_cancellation(
                        targets,
                        &expandable,
                        &matches,
                        arena,
                        accounted_hydrated_completions,
                        cancellation,
                        composition_attempts,
                    );
                    *cancelled = true;
                    break;
                }
                for (identity, path) in hydrated {
                    hydration_cancelled |=
                        poll_reverse_completion(cancellation, composition_attempts);
                    assert!(
                        arena.insert(identity, path).is_none(),
                        "a reverse candidate path is hydrated at most once per operation"
                    );
                }
                hydration_cancelled |= cancellation.is_cancelled();
                if hydration_cancelled {
                    include_matched_hydrated_completions_after_cancellation(
                        targets,
                        &expandable,
                        &matches,
                        arena,
                        accounted_hydrated_completions,
                        cancellation,
                        composition_attempts,
                    );
                    *cancelled = true;
                    break;
                }
            }
            if *cancelled {
                return Ok(());
            }
        }

        for matched in &matches {
            *composition_attempts += 1;
            if composition_attempts.is_multiple_of(CANCELLATION_QUANTUM)
                && cancellation.is_cancelled()
            {
                *cancelled = true;
                break;
            }
            let parent = &expandable[matched.request_ordinal()];
            let candidate = arena.get(&matched.candidate()).ok_or_else(|| {
                StoreError::new(format!(
                    "reverse candidate {:?} was matched but not hydrated",
                    matched.candidate()
                ))
            })?;
            // Admission is per request/path pair, including already hydrated paths.
            match super::engine::admit_candidate_pair(
                engine.resolution_session,
                parent.path.start(),
                candidate.end(),
            ) {
                Some(true) => {}
                Some(false) => continue,
                None => {
                    *cancelled = true;
                    break;
                }
            }
            let composition = candidate.concatenate_with_poll(&parent.path, &mut || {
                *composition_attempts = composition_attempts
                    .checked_add(1)
                    .expect("reverse path composition work must fit usize");
                composition_attempts.is_multiple_of(CANCELLATION_QUANTUM)
                    && cancellation.is_cancelled()
            });
            let path = match composition {
                None => {
                    *cancelled = true;
                    break;
                }
                Some(Ok(path)) => path,
                Some(Err(_)) => continue,
            };
            let Some(path) = path.canonicalized_observations_with_poll(&mut || {
                *composition_attempts = composition_attempts
                    .checked_add(1)
                    .expect("reverse observation canonicalization work must fit usize");
                composition_attempts.is_multiple_of(CANCELLATION_QUANTUM)
                    && cancellation.is_cancelled()
            }) else {
                *cancelled = true;
                break;
            };
            let target = &mut targets[parent.target];
            *cancelled |=
                target
                    .completion
                    .include(path.completion(), cancellation, completion_work);
            accounted_hydrated_completions.insert((parent.target, matched.candidate()));
            if *cancelled {
                break;
            }
            let decision = target.certifier.admit_with_poll(
                &parent.saturation,
                matched.candidate().path(),
                &path,
                &mut || {
                    *composition_attempts = composition_attempts
                        .checked_add(1)
                        .expect("reverse cycle certification work must fit usize");
                    composition_attempts.is_multiple_of(CANCELLATION_QUANTUM)
                        && cancellation.is_cancelled()
                },
            );
            let Some(decision) = decision else {
                *cancelled = true;
                break;
            };
            match decision {
                SaturationDecision::Expand(saturation) => frontier.push(ReverseWorkPath {
                    target: parent.target,
                    path,
                    saturation,
                }),
                SaturationDecision::Subsumed => {}
                SaturationDecision::Uncertified(gap) => {
                    target
                        .completion
                        .include_reason(ResolutionIncompleteReason::CyclicExpansion(
                            gap.transition(),
                        ));
                }
            }
        }
        if cancellation.is_cancelled() {
            *cancelled = true;
        }
        if *cancelled {
            include_matched_hydrated_completions_after_cancellation(
                targets,
                &expandable,
                &matches,
                arena,
                accounted_hydrated_completions,
                cancellation,
                composition_attempts,
            );
            return Ok(());
        }
        Ok(())
    }
}

struct ReverseFrontierContext<'a> {
    definitions: &'a [(SemanticId, BindingNodeId)],
    current: &'a [ReverseWorkPath],
    endpoint_classifications: &'a mut HashMap<BindingNodeId, BatchEndpointClassification>,
    frontiers: &'a mut Vec<ReverseCandidateFrontier>,
    frontier_ids_by_key: &'a mut HashMap<ReverseFrontierKey, Vec<usize>>,
    lexical_frontiers: &'a mut Vec<ReverseCandidateLexicalFrontier>,
    lexical_frontier_ids_by_key: &'a mut HashMap<ReverseFrontierKey, Vec<usize>>,
    cancellation: &'a CancellationToken,
    observations: &'a mut usize,
    cancelled: &'a mut bool,
}

struct ReverseCandidateFinalization {
    candidates: Vec<ReverseCandidateReference>,
    frontiers: Vec<ReverseCandidateFrontier>,
    lexical_frontiers: Vec<ReverseCandidateLexicalFrontier>,
    targets: Vec<ReverseTargetState>,
    completion_work: usize,
    composition_attempts: usize,
    cancelled: bool,
}

/// One candidate direction's operation-wide completion and per-answer owners.
///
/// A source repeats `BatchCandidateCompletionOutcome::unconditional_completion`
/// for every bounded request page. That repetition is a consistency check, not
/// another semantic operand: one answer may have many expandable states, and
/// the same state family may span several source pages or worklist rounds. The
/// first exact semantic box is therefore retained once and attached once to
/// each seed/target that actually entered candidate matching.
///
/// Operational cancellation is allowed to augment a later returned box with
/// `Cancelled`. Source adapters canonicalize such a union, so that cancelled
/// repetition is compared by its non-cancellation reason set. Every live
/// repetition remains byte-for-byte exact; a disagreement is a store contract
/// failure and cannot publish a partial answer.
#[derive(Debug)]
struct OperationCandidateCompletionLedger {
    semantic_completion: Option<ResolutionCompletion>,
    accounted_answers: Vec<bool>,
}

impl OperationCandidateCompletionLedger {
    fn new(answer_count: usize) -> Self {
        Self {
            semantic_completion: None,
            accounted_answers: vec![false; answer_count],
        }
    }

    fn observe(
        &mut self,
        direction: &'static str,
        returned: ResolutionCompletion,
        answer_indices: impl IntoIterator<Item = usize>,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> StoreResult<(Vec<usize>, bool)> {
        let (semantic, returned_cancelled, mut cancellation_observed) =
            split_candidate_unconditional_completion(returned, cancellation, work);
        if let Some(first) = &self.semantic_completion {
            let (consistent, observed) = if returned_cancelled {
                candidate_completion_reason_sets_equal(first, &semantic, cancellation, work)
            } else {
                candidate_completions_exactly_equal(first, &semantic, cancellation, work)
            };
            cancellation_observed |= observed;
            if !consistent {
                return Err(StoreError::new(format!(
                    "{direction} candidate source returned conflicting operation-wide unconditional completions: first {first:?}, repeated {semantic:?}, repeated_cancelled={returned_cancelled}"
                )));
            }
        } else {
            self.semantic_completion = Some(semantic);
        }

        let mut newly_accounted = Vec::new();
        for answer_index in answer_indices {
            cancellation_observed |= poll_reverse_completion(cancellation, work);
            assert!(
                answer_index < self.accounted_answers.len(),
                "{direction} candidate completion owner {answer_index} exceeds answer count {}",
                self.accounted_answers.len()
            );
            if !self.accounted_answers[answer_index] {
                self.accounted_answers[answer_index] = true;
                newly_accounted.push(answer_index);
            }
        }
        cancellation_observed |= cancellation.is_cancelled();
        Ok((newly_accounted, cancellation_observed))
    }

    fn semantic_completion(&self) -> &ResolutionCompletion {
        self.semantic_completion
            .as_ref()
            .expect("candidate completion is available after one observation")
    }
}

fn split_candidate_unconditional_completion(
    completion: ResolutionCompletion,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> (ResolutionCompletion, bool, bool) {
    let mut cancellation_observed = cancellation.is_cancelled();
    cancellation_observed |= poll_reverse_completion(cancellation, work);
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return (
            ResolutionCompletion::Complete,
            false,
            cancellation_observed | cancellation.is_cancelled(),
        );
    };

    let mut poll = || {
        cancellation_observed |= poll_reverse_completion(cancellation, work);
        false
    };
    let returned_cancelled = reasons
        .contains_with_poll(&ResolutionIncompleteReason::Cancelled, &mut poll)
        .expect("observational completion membership never aborts evidence retention");
    if !returned_cancelled {
        return (
            ResolutionCompletion::Incomplete(reasons),
            false,
            cancellation_observed | cancellation.is_cancelled(),
        );
    }
    let filtered = reasons
        .without_reasons_with_poll([ResolutionIncompleteReason::Cancelled], &mut poll)
        .expect("observational completion filtering never aborts evidence retention");
    let semantic = filtered
        .map(ResolutionCompletion::Incomplete)
        .unwrap_or(ResolutionCompletion::Complete);
    (semantic, true, true)
}

fn candidate_completions_exactly_equal(
    left: &ResolutionCompletion,
    right: &ResolutionCompletion,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> (bool, bool) {
    let mut cancellation_observed = cancellation.is_cancelled();
    cancellation_observed |= poll_reverse_completion(cancellation, work);
    let equal = match (left, right) {
        (ResolutionCompletion::Complete, ResolutionCompletion::Complete) => true,
        (ResolutionCompletion::Incomplete(left), ResolutionCompletion::Incomplete(right)) => {
            let mut poll = || {
                cancellation_observed |= poll_reverse_completion(cancellation, work);
                false
            };
            left.equals_with_poll(right, &mut poll)
                .expect("observational completion equality polling never aborts")
        }
        (ResolutionCompletion::Complete, ResolutionCompletion::Incomplete(reasons))
        | (ResolutionCompletion::Incomplete(reasons), ResolutionCompletion::Complete) => {
            let completion = ResolutionCompletion::Incomplete(reasons.clone());
            let _ = observational_clone_completion(
                &completion,
                cancellation,
                work,
                &mut cancellation_observed,
            );

            false
        }
    };
    (equal, cancellation_observed | cancellation.is_cancelled())
}

fn candidate_completion_reason_sets_equal(
    left: &ResolutionCompletion,
    right: &ResolutionCompletion,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> (bool, bool) {
    for completion in [left, right] {
        assert!(
            !completion.contains_reason(ResolutionIncompleteReason::Cancelled),
            "candidate semantic completion must exclude operational cancellation"
        );
    }
    candidate_completions_exactly_equal(left, right, cancellation, work)
}

/// Exact operation-local semantic completion for one batch result.
///
/// Source and path completions may own arbitrarily many reasons. Shared bases
/// retain returned evidence while observational polling covers their handles
/// and sparse deltas; cancellation cannot truncate returned semantic evidence.
///
/// The reasons follow `ExactCompletionAccumulator`'s union, polled
/// observationally so it never aborts. `cancellation_observed` is separate
/// from the reasons on purpose: the token can be seen cancelled while only
/// complete operands were included, and `finish` then adds `Cancelled`.
pub(super) use super::completion_ledger::*;

/// A reverse-generated reference and the target traversal that reached it.
///
/// The public operation has one target today. Keeping the target ordinal on
/// candidate references lets a future multi-target operation deduplicate the
/// forward validation by reference without losing target membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ReverseCandidateReference {
    target: usize,
    reference: SemanticId,
    node: BindingNodeId,
}

impl ReverseCandidateReference {
    pub(super) const fn target(self) -> usize {
        self.target
    }

    pub(super) const fn reference(self) -> SemanticId {
        self.reference
    }

    pub(super) const fn node(self) -> BindingNodeId {
        self.node
    }
}

/// One exact reverse path at a source-classified member-scope endpoint where a
/// typed seeded route may join.
///
/// Only the full start signature is retained. Raw target completion is
/// accumulated separately, and both outer endpoints are balanced, so typed
/// narrowing needs only the exact middle-endpoint stack unification. Raw
/// reverse traversal keeps expanding after emitting this row.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct ReverseCandidateFrontier {
    target: usize,
    owner: SemanticId,
    start: EndpointSignature,
}

impl ReverseCandidateFrontier {
    pub(super) const fn target(&self) -> usize {
        self.target
    }

    pub(super) const fn owner(&self) -> SemanticId {
        self.owner
    }

    pub(super) const fn start(&self) -> &EndpointSignature {
        &self.start
    }

    pub(super) fn into_parts(self) -> (usize, SemanticId, EndpointSignature) {
        (self.target, self.owner, self.start)
    }
}

/// A raw reverse continuation without a typed member owner. This is an exact
/// source-coordinate completion seam, not a typed member candidate. Lexical
/// expansion continues normally after retaining its full endpoint signature.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct ReverseCandidateLexicalFrontier {
    target: usize,
    start: EndpointSignature,
}

impl ReverseCandidateLexicalFrontier {
    #[cfg(test)]
    pub(super) const fn target(&self) -> usize {
        self.target
    }

    #[cfg(test)]
    pub(super) const fn start(&self) -> &EndpointSignature {
        &self.start
    }

    pub(super) fn into_parts(self) -> (usize, EndpointSignature) {
        (self.target, self.start)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReverseFrontierKey {
    target: usize,
    endpoint: super::model::AlphaEndpointKey,
}

fn reverse_frontier_key_with_poll<P>(
    target: usize,
    endpoint: &EndpointSignature,
    cancelled: &mut P,
) -> Option<ReverseFrontierKey>
where
    P: FnMut() -> bool,
{
    Some(ReverseFrontierKey {
        target,
        endpoint: super::model::endpoint_alpha_key_with_poll(endpoint, cancelled)?,
    })
}

fn include_matched_hydrated_completions_after_cancellation(
    targets: &mut [ReverseTargetState],
    expandable: &[ReverseWorkPath],
    matches: &[BatchCandidateMatch],
    arena: &brokk_bifrost_core::hash::HashMap<CandidatePathIdentity, PartialPath>,
    accounted: &mut brokk_bifrost_core::hash::HashSet<(usize, CandidatePathIdentity)>,
    cancellation: &CancellationToken,
    work: &mut usize,
) {
    for matched in matches {
        *work = work
            .checked_add(1)
            .expect("cancelled hydrated-match merge work must fit usize");
        if work.is_multiple_of(CANCELLATION_QUANTUM) {
            let _ = cancellation.is_cancelled();
        }
        if matched.request_ordinal() >= expandable.len() {
            // Cancellation evidence wins over malformed unpublished match
            // rows, but cleanup must never index an unvalidated ordinal.
            continue;
        }
        let target = expandable[matched.request_ordinal()].target;
        let key = (target, matched.candidate());
        if accounted.contains(&key) {
            continue;
        }
        let Some(candidate) = arena.get(&matched.candidate()) else {
            continue;
        };
        let _ = targets[target]
            .completion
            .include(candidate.completion(), cancellation, work);
        accounted.insert(key);
    }
}

fn include_returned_hydrated_completions_after_cancellation(
    targets: &mut [ReverseTargetState],
    expandable: &[ReverseWorkPath],
    matches: &[BatchCandidateMatch],
    hydrated: &[(CandidatePathIdentity, PartialPath)],
    accounted: &mut brokk_bifrost_core::hash::HashSet<(usize, CandidatePathIdentity)>,
    cancellation: &CancellationToken,
    work: &mut usize,
) {
    for (identity, candidate) in hydrated {
        for matched in matches {
            let _ = poll_reverse_completion(cancellation, work);
            if matched.candidate() != *identity {
                continue;
            }
            let target = expandable[matched.request_ordinal()].target;
            if accounted.insert((target, *identity)) {
                let _ =
                    targets[target]
                        .completion
                        .include(candidate.completion(), cancellation, work);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn include_forward_matched_hydrated_completions_after_cancellation(
    seeds: &mut [SeedState],
    expandable: &[BatchWorkPath],
    matches: &[BatchCandidateMatch],
    admitted: &HashSet<CandidatePathIdentity>,
    arena: &brokk_bifrost_core::hash::HashMap<CandidatePathIdentity, PartialPath>,
    accounted: &mut brokk_bifrost_core::hash::HashSet<(usize, CandidatePathIdentity)>,
    cancellation: &CancellationToken,
    work: &mut usize,
) {
    for matched in matches {
        let _ = poll_reverse_completion(cancellation, work);
        if matched.request_ordinal() >= expandable.len() {
            continue;
        }
        let seed = expandable[matched.request_ordinal()].seed;
        let key = (seed, matched.candidate());
        if accounted.contains(&key) {
            continue;
        }
        if !admitted.contains(&matched.candidate()) {
            continue;
        }
        let candidate = arena
            .get(&matched.candidate())
            .expect("an admitted candidate remains in its operation store");
        let _ = seeds[seed]
            .observed_completion
            .include(candidate.completion(), cancellation, work);
        accounted.insert(key);
    }
}

fn include_forward_returned_hydrated_completions_after_cancellation(
    seeds: &mut [SeedState],
    expandable: &[BatchWorkPath],
    matches: &[BatchCandidateMatch],
    hydrated: &[(CandidatePathIdentity, PartialPath)],
    accounted: &mut brokk_bifrost_core::hash::HashSet<(usize, CandidatePathIdentity)>,
    cancellation: &CancellationToken,
    work: &mut usize,
) {
    for (identity, candidate) in hydrated {
        for matched in matches {
            let _ = poll_reverse_completion(cancellation, work);
            if matched.request_ordinal() >= expandable.len() || matched.candidate() != *identity {
                continue;
            }
            let seed = expandable[matched.request_ordinal()].seed;
            if accounted.insert((seed, *identity)) {
                let _ = seeds[seed].observed_completion.include(
                    candidate.completion(),
                    cancellation,
                    work,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn include_forward_hydrated_completions_for_seed_indices_after_cancellation(
    seeds: &mut [SeedState],
    request_seed_indices: &[usize],
    matches: &[BatchCandidateMatch],
    admitted: &HashSet<CandidatePathIdentity>,
    arena: &brokk_bifrost_core::hash::HashMap<CandidatePathIdentity, PartialPath>,
    accounted: &mut brokk_bifrost_core::hash::HashSet<(usize, CandidatePathIdentity)>,
    cancellation: &CancellationToken,
    work: &mut usize,
) {
    for matched in matches {
        let _ = poll_reverse_completion(cancellation, work);
        let Some(&seed) = request_seed_indices.get(matched.request_ordinal()) else {
            continue;
        };
        let key = (seed, matched.candidate());
        if accounted.contains(&key) {
            continue;
        }
        if !admitted.contains(&matched.candidate()) {
            continue;
        }
        let candidate = arena
            .get(&matched.candidate())
            .expect("an admitted candidate remains in its operation store");
        let _ = seeds[seed]
            .observed_completion
            .include(candidate.completion(), cancellation, work);
        accounted.insert(key);
    }
}

fn canonicalize_reverse_candidates(
    candidates: Vec<ReverseCandidateReference>,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> StoreResult<Option<Vec<ReverseCandidateReference>>> {
    let mut candidate_nodes = map_with_capacity(candidates.len());
    let mut canonical = BTreeSet::new();
    for candidate in candidates {
        *work = work
            .checked_add(1)
            .expect("reverse candidate canonicalization work must fit usize");
        if (*work).is_multiple_of(CANCELLATION_QUANTUM) && cancellation.is_cancelled() {
            return Ok(None);
        }
        if let Some(existing) = candidate_nodes.get(&candidate.reference) {
            if *existing != candidate.node {
                return Err(StoreError::new(format!(
                    "reverse candidate semantic {} names multiple endpoint nodes: {} and {}",
                    candidate.reference, existing, candidate.node
                )));
            }
        } else {
            candidate_nodes.insert(candidate.reference, candidate.node);
        }
        canonical.insert(candidate);
    }

    let mut candidates = Vec::with_capacity(canonical.len());
    while let Some(candidate) = canonical.pop_first() {
        *work = work
            .checked_add(1)
            .expect("reverse candidate publication work must fit usize");
        if (*work).is_multiple_of(CANCELLATION_QUANTUM) && cancellation.is_cancelled() {
            return Ok(None);
        }
        candidates.push(candidate);
    }
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    Ok(Some(candidates))
}

#[allow(clippy::too_many_arguments)]
fn append_streamed_candidate_match_page(
    matches: &mut Vec<BatchCandidateMatch>,
    page: &[BatchCandidateMatch],
    request_base: usize,
    request_count: usize,
    seen: &mut HashSet<(usize, CandidatePathIdentity)>,
    cancellation: &CancellationToken,
    work: &mut usize,
    cancellation_observed: &mut bool,
) -> StoreResult<bool> {
    if page.is_empty() || page.len() > MAX_SOURCE_ROWS_PER_BATCH {
        return Err(StoreError::new(format!(
            "candidate match page has {} rows; expected 1..={MAX_SOURCE_ROWS_PER_BATCH}",
            page.len()
        )));
    }
    for &matched in page {
        *cancellation_observed |= poll_reverse_completion(cancellation, work);
        if matched.request_ordinal() >= request_count {
            if *cancellation_observed || cancellation.is_cancelled() {
                continue;
            }
            return Err(StoreError::new(format!(
                "candidate {:?} names invalid batch request {} of {}",
                matched.candidate(),
                matched.request_ordinal(),
                request_count
            )));
        }
        let key = (matched.request_ordinal(), matched.candidate());
        if !*cancellation_observed && !seen.insert(key) {
            return Err(StoreError::new(format!(
                "candidate match pages repeated natural identity {key:?}"
            )));
        }
        matches.push(BatchCandidateMatch::new(
            matched.candidate(),
            request_base + matched.request_ordinal(),
        ));
    }
    *cancellation_observed |= cancellation.is_cancelled();
    Ok(!*cancellation_observed)
}

fn canonicalize_streamed_candidate_matches(
    matches: &mut Vec<BatchCandidateMatch>,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> StoreResult<bool> {
    let mut canonical = BTreeSet::new();
    for &matched in matches.iter() {
        if poll_reverse_completion(cancellation, work) {
            return Ok(false);
        }
        let identity = (matched.request_ordinal(), matched.candidate());
        if !canonical.insert(identity) {
            return Err(StoreError::new(format!(
                "candidate matches repeated natural identity {identity:?}"
            )));
        }
    }

    let mut ordered = Vec::with_capacity(canonical.len());
    while let Some((request_ordinal, candidate)) = canonical.pop_first() {
        if poll_reverse_completion(cancellation, work) {
            return Ok(false);
        }
        ordered.push(BatchCandidateMatch::new(candidate, request_ordinal));
    }
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    *matches = ordered;
    Ok(true)
}

fn copy_returned_completion(
    completion: &ResolutionCompletion,
    cancellation: &CancellationToken,
    resolution_session: Option<&ResolutionSession>,
    work: &mut usize,
    cancelled: &mut bool,
) -> ResolutionCompletion {
    if let ResolutionCompletion::Incomplete(reasons) = completion {
        for _ in 0..reasons.clone_work_len() {
            if resolution_session.is_some_and(|session| !session.scope_step()) {
                *cancelled = true;
                break;
            }
        }
    }
    let mut ledger = BatchCompletionLedger::default();
    *cancelled |= ledger.include(completion, cancellation, work);
    let (completion, observed) = ledger.finish_semantic(cancellation, work);
    *cancelled |= observed;
    completion
}

fn returned_completion_observes_cancellation(
    completion: &ResolutionCompletion,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> bool {
    let mut observed = cancellation.is_cancelled();
    observed |= poll_reverse_completion(cancellation, work);
    if let ResolutionCompletion::Incomplete(reasons) = completion {
        let mut poll = || {
            observed |= poll_reverse_completion(cancellation, work);
            false
        };
        let contains_cancelled = reasons
            .contains_with_poll(&ResolutionIncompleteReason::Cancelled, &mut poll)
            .expect("observational completion membership never aborts");
        observed |= contains_cancelled;
    }
    observed | cancellation.is_cancelled()
}

pub(super) fn read_forward_candidate_artifacts<S: BatchResolutionFragmentSource + ?Sized>(
    source: &S,
    artifact_cache: Option<&mut ForwardCandidateArtifactCache>,
    requests: &[BatchCandidateRequest],
    cancellation: &CancellationToken,
    resolution_session: Option<&ResolutionSession>,
    work: &mut usize,
    cancelled: &mut bool,
) -> StoreResult<(
    Vec<BatchCandidateMatch>,
    ResolutionCompletion,
    Box<[ResolutionCompletion]>,
)> {
    *cancelled |= !super::engine::charge_candidate_requests(resolution_session, requests.len());
    let mut candidates_by_request = vec![Vec::new(); requests.len()];
    let mut branch_completions = vec![None; requests.len()];
    let mut hit_requests = Vec::new();
    let mut missing = Vec::new();
    let mut missing_to_requests = Vec::<Vec<usize>>::new();
    let mut missing_by_endpoint = HashMap::<EndpointSignature, usize>::default();
    let mut unconditional = None;

    if let Some(cache) = artifact_cache.as_deref() {
        if let Some(cached) = cache.unconditional_completion.as_ref() {
            unconditional = Some(copy_returned_completion(
                cached,
                cancellation,
                resolution_session,
                work,
                cancelled,
            ));
        }
        for (request_ordinal, request) in requests.iter().enumerate() {
            *cancelled |= poll_reverse_completion(cancellation, work);
            if let Some(cached) = cache.endpoint_matches.get(request.endpoint()) {
                #[cfg(any(test, feature = "test-support"))]
                cache.record_cache_hit();
                // A cache hit is an already returned immutable source
                // operand. Retain its entire branch box before any
                // cancellable candidate replay so an interrupted hit cannot
                // substitute `Complete` for evidence that crossed the source
                // boundary in an earlier round.
                let branch_completion = copy_returned_completion(
                    &cached.branch_completion,
                    cancellation,
                    resolution_session,
                    work,
                    cancelled,
                );
                branch_completions[request_ordinal] = Some(branch_completion);
                if !*cancelled {
                    hit_requests.push(request_ordinal);
                }
            } else {
                if *cancelled {
                    continue;
                }
                let Some(endpoint) = request
                    .endpoint()
                    .clone_with_poll(&mut || poll_reverse_completion(cancellation, work))
                else {
                    *cancelled = true;
                    continue;
                };
                if let Some(&missing_ordinal) = missing_by_endpoint.get(&endpoint) {
                    missing_to_requests[missing_ordinal].push(request_ordinal);
                } else {
                    let Some(endpoint_key) = endpoint
                        .clone_with_poll(&mut || poll_reverse_completion(cancellation, work))
                    else {
                        *cancelled = true;
                        continue;
                    };
                    let missing_ordinal = missing.len();
                    assert!(
                        missing_by_endpoint
                            .insert(endpoint_key, missing_ordinal)
                            .is_none()
                    );
                    missing_to_requests.push(vec![request_ordinal]);
                    missing.push(BatchCandidateRequest::new(missing_ordinal, endpoint));
                }
            }
        }
    } else {
        for (request_ordinal, request) in requests.iter().enumerate() {
            if poll_reverse_completion(cancellation, work) {
                *cancelled = true;
                break;
            }
            let Some(endpoint) = request
                .endpoint()
                .clone_with_poll(&mut || poll_reverse_completion(cancellation, work))
            else {
                *cancelled = true;
                break;
            };
            if let Some(&missing_ordinal) = missing_by_endpoint.get(&endpoint) {
                missing_to_requests[missing_ordinal].push(request_ordinal);
            } else {
                let Some(endpoint_key) =
                    endpoint.clone_with_poll(&mut || poll_reverse_completion(cancellation, work))
                else {
                    *cancelled = true;
                    break;
                };
                let missing_ordinal = missing.len();
                assert!(
                    missing_by_endpoint
                        .insert(endpoint_key, missing_ordinal)
                        .is_none()
                );
                missing_to_requests.push(vec![request_ordinal]);
                missing.push(BatchCandidateRequest::new(missing_ordinal, endpoint));
            }
        }
    }

    // Every hit branch and the source-wide cached operand are retained above.
    // Candidate identities may now be replayed without risking evidence loss
    // if cancellation wins partway through an arbitrarily wide match list.
    if !*cancelled && let Some(cache) = artifact_cache.as_deref() {
        for &request_ordinal in &hit_requests {
            let cached = cache
                .endpoint_matches
                .get(requests[request_ordinal].endpoint())
                .expect("a classified cache hit remains immutable for the operation");
            for &candidate in cached.candidates.iter() {
                if resolution_session.is_some_and(|session| !session.scope_step()) {
                    *cancelled = true;
                    break;
                }
                if poll_reverse_completion(cancellation, work) {
                    *cancelled = true;
                    break;
                }
                candidates_by_request[request_ordinal].push(candidate);
            }
            if *cancelled {
                break;
            }
        }
    }
    if *cancelled {
        return Ok((
            Vec::new(),
            unconditional.unwrap_or(ResolutionCompletion::Complete),
            branch_completions
                .into_iter()
                .map(|completion| completion.unwrap_or(ResolutionCompletion::Complete))
                .collect(),
        ));
    }

    let mut source_matches = Vec::new();
    let mut source_unconditional = None;
    let mut source_branches: Box<[ResolutionCompletion]> = Box::new([]);
    if !missing.is_empty() {
        let mut seen_page_matches = HashSet::default();
        let maximum_page_rows = resolution_session.map_or(MAX_SOURCE_ROWS_PER_BATCH, |session| {
            session
                .scope_lookahead_limit()
                .clamp(1, MAX_SOURCE_ROWS_PER_BATCH)
        });
        let outcome = source.visit_forward_candidate_match_pages_limited(
            &missing,
            maximum_page_rows,
            resolution_session,
            cancellation,
            &mut |page| {
                if resolution_session
                    .is_some_and(|session| page.iter().any(|_| !session.scope_step()))
                {
                    *cancelled = true;
                    return Ok(false);
                }
                append_streamed_candidate_match_page(
                    &mut source_matches,
                    page,
                    0,
                    missing.len(),
                    &mut seen_page_matches,
                    cancellation,
                    work,
                    cancelled,
                )
            },
        )?;
        let (returned_unconditional, branches) = outcome.into_parts();
        source_branches = branches;
        assert_eq!(source_branches.len(), missing.len());

        // The completion outcome is atomic even if row visitation stopped.
        // Drain every returned box in full before touching affirmative rows.
        // Cancellation is observational during these copies: it suppresses
        // rows/cache publication but cannot truncate returned evidence.
        let copied_unconditional = copy_returned_completion(
            &returned_unconditional,
            cancellation,
            resolution_session,
            work,
            cancelled,
        );
        for (missing_ordinal, request_ordinals) in missing_to_requests.iter().enumerate() {
            for &request_ordinal in request_ordinals {
                let branch_completion = copy_returned_completion(
                    &source_branches[missing_ordinal],
                    cancellation,
                    resolution_session,
                    work,
                    cancelled,
                );
                branch_completions[request_ordinal] = Some(branch_completion);
            }
        }

        if let Some(cached) = unconditional.take() {
            assert_candidate_unconditional_completions_agree(
                &cached,
                &copied_unconditional,
                cancellation,
                resolution_session,
                work,
                cancelled,
            )?;
        }
        unconditional = Some(copied_unconditional);
        source_unconditional = Some(returned_unconditional);

        if !*cancelled
            && !canonicalize_streamed_candidate_matches(&mut source_matches, cancellation, work)?
        {
            *cancelled = true;
        }
        if !*cancelled {
            for matched in &source_matches {
                if poll_reverse_completion(cancellation, work) {
                    *cancelled = true;
                    break;
                }
                for &request_ordinal in &missing_to_requests[matched.request_ordinal()] {
                    if poll_reverse_completion(cancellation, work) {
                        *cancelled = true;
                        break;
                    }
                    candidates_by_request[request_ordinal].push(matched.candidate());
                }
                if *cancelled {
                    break;
                }
            }
        }
    }

    let unconditional = unconditional.unwrap_or_else(|| {
        assert!(
            requests.is_empty(),
            "cached forward endpoint matches require cached unconditional evidence"
        );
        ResolutionCompletion::Complete
    });

    if !*cancelled
        && !cancellation.is_cancelled()
        && !missing.is_empty()
        && artifact_cache.is_some()
    {
        let mut staged = Vec::with_capacity(missing.len());
        for (missing_ordinal, request) in missing.iter().enumerate() {
            if poll_reverse_completion(cancellation, work) {
                *cancelled = true;
                break;
            }
            let request_ordinal = missing_to_requests[missing_ordinal][0];
            let Some(endpoint) = request
                .endpoint()
                .clone_with_poll(&mut || poll_reverse_completion(cancellation, work))
            else {
                *cancelled = true;
                break;
            };
            let mut candidates = Vec::with_capacity(candidates_by_request[request_ordinal].len());
            for &candidate in &candidates_by_request[request_ordinal] {
                if poll_reverse_completion(cancellation, work) {
                    *cancelled = true;
                    break;
                }
                candidates.push(candidate);
            }
            if *cancelled {
                break;
            }
            let branch_completion = copy_returned_completion(
                &source_branches[missing_ordinal],
                cancellation,
                resolution_session,
                work,
                cancelled,
            );
            if *cancelled {
                break;
            }
            staged.push((
                endpoint,
                CachedForwardEndpointMatch {
                    candidates: candidates.into_boxed_slice(),
                    branch_completion,
                },
            ));
        }
        if !*cancelled
            && !cancellation.is_cancelled()
            && let Some(cache) = artifact_cache
        {
            if cache.unconditional_completion.is_none() {
                cache.unconditional_completion = source_unconditional;
            }
            for (endpoint, cached) in staged {
                assert!(
                    cache.endpoint_matches.insert(endpoint, cached).is_none(),
                    "one missing endpoint artifact is published once"
                );
            }
        }
    }
    *cancelled |= cancellation.is_cancelled();

    if *cancelled {
        return Ok((
            Vec::new(),
            unconditional,
            branch_completions
                .into_iter()
                .map(|completion| completion.unwrap_or(ResolutionCompletion::Complete))
                .collect(),
        ));
    }

    let mut matches = Vec::new();
    for (request_ordinal, candidates) in candidates_by_request.into_iter().enumerate() {
        for candidate in candidates {
            if poll_reverse_completion(cancellation, work) {
                *cancelled = true;
                break;
            }
            matches.push(BatchCandidateMatch::new(candidate, request_ordinal));
        }
        if *cancelled {
            break;
        }
    }
    let branches = branch_completions
        .into_iter()
        .map(|completion| {
            completion.unwrap_or_else(|| {
                assert!(
                    *cancelled,
                    "a live candidate request has one branch completion"
                );
                ResolutionCompletion::Complete
            })
        })
        .collect::<Vec<_>>()
        .into_boxed_slice();
    Ok((matches, unconditional, branches))
}

/// One operation-local forward candidate source returns one unconditional
/// completion for every read it answers.
///
/// The source-wide completion is one stable operand across pages and worklist
/// rounds. A cancelled repeat may add only the operational `Cancelled` marker
/// and may canonicalize its semantic reasons; validate that identity without
/// short-circuiting on the token.
fn assert_candidate_unconditional_completions_agree(
    cached: &ResolutionCompletion,
    returned: &ResolutionCompletion,
    cancellation: &CancellationToken,
    resolution_session: Option<&ResolutionSession>,
    work: &mut usize,
    cancelled: &mut bool,
) -> StoreResult<()> {
    let cached_for_comparison =
        copy_returned_completion(cached, cancellation, resolution_session, work, cancelled);
    let returned_for_comparison =
        copy_returned_completion(returned, cancellation, resolution_session, work, cancelled);
    let (cached_semantic, cached_returned_cancelled, cached_observed) =
        split_candidate_unconditional_completion(cached_for_comparison, cancellation, work);
    let (returned_semantic, returned_cancelled, returned_observed) =
        split_candidate_unconditional_completion(returned_for_comparison, cancellation, work);
    *cancelled |= cached_observed | returned_observed;
    assert!(
        !cached_returned_cancelled,
        "cancelled candidate outcomes are never published in the artifact cache"
    );
    let (consistent, comparison_observed) = if returned_cancelled {
        candidate_completion_reason_sets_equal(
            &cached_semantic,
            &returned_semantic,
            cancellation,
            work,
        )
    } else {
        candidate_completions_exactly_equal(
            &cached_semantic,
            &returned_semantic,
            cancellation,
            work,
        )
    };
    *cancelled |= comparison_observed;
    if !consistent {
        return Err(StoreError::new(format!(
            "one operation-local forward candidate source returned conflicting unconditional completions: cached {cached_semantic:?}, repeated {returned_semantic:?}, repeated_cancelled={returned_cancelled}"
        )));
    }
    Ok(())
}

/// Read one scheduler round's union of endpoint keys in one statement set.
///
/// Every frame of a round asks the same statement for its own one or two
/// keys, so the round's whole width is spent one key at a time. This issues
/// that statement once for the union and publishes the rows to the operation's
/// artifact cache, which is where each frame's own poll then finds its own
/// keys. The frame keeps its readiness gate, its per-key scope charges and its
/// cancellation retention: only the statement is shared, and no frame's answer
/// is built from another frame's rows.
///
/// Nothing here charges the session. The frames charge for the keys they
/// contributed when they replay them, so a merged round costs the budget
/// exactly what the same frames cost unmerged.
///
/// Fewer than two distinct missing keys is not a round to merge: the one frame
/// that wants the key would pay for the statement anyway, and reading it here
/// would only move its charge from its own returned rows to a cache replay.
///
/// Retention: the union, the returned rows and the staged entries live for
/// this call. What outlives it is the operation's artifact cache, which
/// already held exactly these artifacts for its own lifetime.
pub(super) fn prefetch_forward_candidate_artifacts<S: BatchResolutionFragmentSource + ?Sized>(
    source: &S,
    artifact_cache: &mut ForwardCandidateArtifactCache,
    endpoints: Vec<EndpointSignature>,
    maximum_page_rows: usize,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> StoreResult<()> {
    let mut seen = HashSet::default();
    let mut distinct = Vec::new();
    for endpoint in endpoints {
        if artifact_cache.endpoint_matches.contains_key(&endpoint) {
            continue;
        }
        let Some(key) =
            endpoint.clone_with_poll(&mut || poll_reverse_completion(cancellation, work))
        else {
            return Ok(());
        };
        if !seen.insert(key) {
            continue;
        }
        distinct.push(endpoint);
    }
    if distinct.len() < 2 {
        return Ok(());
    }

    // The source answers one keyed request set per statement, so a union wider
    // than one batch is read in batch-sized request sets. Each is still the
    // whole round's keys for those endpoints instead of one key per frame.
    for group in distinct.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
        let mut missing = Vec::with_capacity(group.len());
        for endpoint in group {
            let Some(endpoint) =
                endpoint.clone_with_poll(&mut || poll_reverse_completion(cancellation, work))
            else {
                return Ok(());
            };
            missing.push(BatchCandidateRequest::new(missing.len(), endpoint));
        }
        let mut cancelled = false;
        let mut matches = Vec::new();
        let mut seen_page_matches = HashSet::default();
        let outcome = source.visit_forward_candidate_match_pages_limited(
            &missing,
            maximum_page_rows,
            None,
            cancellation,
            &mut |page| {
                append_streamed_candidate_match_page(
                    &mut matches,
                    page,
                    0,
                    missing.len(),
                    &mut seen_page_matches,
                    cancellation,
                    work,
                    &mut cancelled,
                )
            },
        )?;
        let (unconditional, branches) = outcome.into_parts();
        assert_eq!(branches.len(), missing.len());
        // A cancelled read publishes nothing. Its evidence is not lost: every
        // frame that wanted one of these keys still reads it itself, under its
        // own cancellation retention, and observes the same source.
        if cancelled || cancellation.is_cancelled() {
            return Ok(());
        }
        if !canonicalize_streamed_candidate_matches(&mut matches, cancellation, work)? {
            return Ok(());
        }

        let mut candidates_by_request = vec![Vec::new(); missing.len()];
        for matched in &matches {
            if poll_reverse_completion(cancellation, work) {
                return Ok(());
            }
            candidates_by_request[matched.request_ordinal()].push(matched.candidate());
        }
        let mut staged = Vec::with_capacity(missing.len());
        for (ordinal, request) in missing.iter().enumerate() {
            let Some(endpoint) = request
                .endpoint()
                .clone_with_poll(&mut || poll_reverse_completion(cancellation, work))
            else {
                return Ok(());
            };
            let branch_completion = copy_returned_completion(
                &branches[ordinal],
                cancellation,
                None,
                work,
                &mut cancelled,
            );
            if cancelled {
                return Ok(());
            }
            staged.push((
                endpoint,
                CachedForwardEndpointMatch {
                    candidates: std::mem::take(&mut candidates_by_request[ordinal])
                        .into_boxed_slice(),
                    branch_completion,
                },
            ));
        }
        if let Some(cached) = artifact_cache.unconditional_completion.as_ref() {
            assert_candidate_unconditional_completions_agree(
                cached,
                &unconditional,
                cancellation,
                None,
                work,
                &mut cancelled,
            )?;
        }
        if cancelled || cancellation.is_cancelled() {
            return Ok(());
        }
        if artifact_cache.unconditional_completion.is_none() {
            artifact_cache.unconditional_completion = Some(unconditional);
        }
        for (endpoint, cached) in staged {
            assert!(
                artifact_cache
                    .endpoint_matches
                    .insert(endpoint, cached)
                    .is_none(),
                "one missing endpoint artifact is published once"
            );
        }
    }
    Ok(())
}

/// Classify one scheduler round's union of endpoint nodes in one statement
/// set. Same contract as [`prefetch_forward_candidate_artifacts`]: publish to
/// the operation's artifact cache, charge nothing, publish nothing on cancellation.
pub(super) fn prefetch_endpoint_classifications<S: BatchResolutionFragmentSource + ?Sized>(
    source: &S,
    artifact_cache: &mut ForwardCandidateArtifactCache,
    nodes: &[BindingNodeId],
    cancellation: &CancellationToken,
    work: &mut usize,
    member_owners: &mut ClassificationMemberOwnerReader<'_>,
) -> StoreResult<()> {
    let mut unclassified = BTreeSet::new();
    for &node in nodes {
        if !artifact_cache.endpoint_classifications.contains_key(&node) {
            unclassified.insert(node);
        }
    }
    if unclassified.len() < 2 {
        return Ok(());
    }
    let missing = unclassified.into_iter().collect::<Vec<_>>();
    for requested in missing.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
        let Some(classified) = source.classify_endpoint_nodes_with_member_owners(
            requested,
            cancellation,
            member_owners,
        )?
        else {
            return Ok(());
        };
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let Some(classified) =
            align_endpoint_classifications_with_poll(requested, classified, cancellation, work)?
        else {
            return Ok(());
        };
        for classification in classified {
            if let Some(previous) = artifact_cache
                .endpoint_classifications
                .insert(classification.node(), classification)
            {
                assert_eq!(
                    previous, classification,
                    "one endpoint node has one immutable selected classification"
                );
            }
        }
    }
    Ok(())
}

/// Hydrate one scheduler round's union of candidate paths in one statement
/// set. Same contract as [`prefetch_forward_candidate_artifacts`]: publish to
/// the operation's candidate store, charge nothing, publish nothing on cancellation.
pub(super) fn prefetch_candidate_hydrations<S: BatchResolutionFragmentSource + ?Sized>(
    source: &S,
    candidate_paths: &mut CandidatePathStore,
    candidates: &[CandidatePathIdentity],
    cancellation: &CancellationToken,
    work: &mut usize,
) -> StoreResult<()> {
    let mut unhydrated = BTreeSet::new();
    for &candidate in candidates {
        if !candidate_paths.paths.contains_key(&candidate) {
            unhydrated.insert(candidate);
        }
    }
    if unhydrated.len() < 2 {
        return Ok(());
    }
    let missing = unhydrated.into_iter().collect::<Vec<_>>();
    for requested in missing.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
        let hydrated = source.hydrate_candidate_paths(requested, cancellation)?;
        if cancellation.is_cancelled()
            || validate_hydration_with_poll(requested, &hydrated, cancellation, work)?.is_none()
        {
            return Ok(());
        }
        let mut observed = false;
        for (_, path) in &hydrated {
            observed |=
                returned_completion_observes_cancellation(path.completion(), cancellation, work);
        }
        if observed || cancellation.is_cancelled() {
            return Ok(());
        }
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "resolution::hydration_measure_store_installs count={}",
                hydrated.len()
            )
        });
        for (identity, path) in hydrated {
            candidate_paths.publish(identity, path);
        }
    }
    Ok(())
}

fn align_endpoint_classifications_with_poll(
    requested: &[BindingNodeId],
    classified: Vec<BatchEndpointClassification>,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> StoreResult<Option<Vec<BatchEndpointClassification>>> {
    let mut by_node = BTreeMap::new();
    for classification in classified {
        if poll_reverse_completion(cancellation, work) {
            return Ok(None);
        }
        if by_node
            .insert(classification.node(), classification)
            .is_some()
        {
            return Err(StoreError::new(format!(
                "endpoint classification returned duplicate node {}",
                classification.node()
            )));
        }
    }

    let mut aligned = Vec::with_capacity(requested.len());
    for &node in requested {
        if poll_reverse_completion(cancellation, work) {
            return Ok(None);
        }
        let Some(classification) = by_node.remove(&node) else {
            return Err(StoreError::new(format!(
                "endpoint classification omitted requested node {node}; unrequested rows: {:?}",
                by_node.keys().collect::<Vec<_>>()
            )));
        };
        aligned.push(classification);
    }
    if !by_node.is_empty() {
        return Err(StoreError::new(format!(
            "endpoint classification returned unrequested rows: {:?}",
            by_node.keys().collect::<Vec<_>>()
        )));
    }
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    Ok(Some(aligned))
}

fn validate_hydration_with_poll(
    requested: &[CandidatePathIdentity],
    hydrated: &[(CandidatePathIdentity, PartialPath)],
    cancellation: &CancellationToken,
    work: &mut usize,
) -> StoreResult<Option<()>> {
    let mut returned = BTreeSet::new();
    for (identity, _) in hydrated {
        if poll_reverse_completion(cancellation, work) {
            return Ok(None);
        }
        if !returned.insert(*identity) {
            return Err(StoreError::new(format!(
                "candidate hydration returned duplicate identity {identity:?}"
            )));
        }
    }
    for identity in requested {
        if poll_reverse_completion(cancellation, work) {
            return Ok(None);
        }
        if !returned.remove(identity) {
            return Err(StoreError::new(format!(
                "candidate hydration omitted requested identity {identity:?}; unrequested rows: {returned:?}"
            )));
        }
    }
    if !returned.is_empty() {
        return Err(StoreError::new(format!(
            "candidate hydration returned unrequested identities: {returned:?}"
        )));
    }
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    Ok(Some(()))
}

/// Read exact immutable candidate paths through the operation-owned candidate
/// store without retaining a stitched answer. Every cached or source-returned
/// path completion is copied into the returned cancellation ledger before a
/// cancellable body clone or validation step. Cache publication is therefore
/// exhausted and atomic, while cancellation can discard all affirmative rows
/// without losing evidence that already crossed the source boundary.
pub(super) fn read_hydrated_candidate_artifacts<S: BatchResolutionFragmentSource + ?Sized>(
    source: &S,
    candidate_paths: &mut CandidatePathStore,
    requested: &[CandidatePathIdentity],
    cancellation: &CancellationToken,
    work: &mut usize,
    cancelled: &mut bool,
) -> StoreResult<(
    Vec<(CandidatePathIdentity, PartialPath)>,
    CancellationEvidenceLedger,
)> {
    assert!(
        requested.windows(2).all(|pair| pair[0] < pair[1]),
        "cached candidate hydration requests are strictly canonical"
    );
    let mut evidence = CancellationEvidenceLedger::default();
    let mut hits = Vec::new();
    let mut missing = Vec::new();
    for &identity in requested {
        *cancelled |= poll_reverse_completion(cancellation, work);
        if let Some(path) = candidate_paths.paths.get(&identity) {
            evidence.include(path.completion(), cancellation, work);
            hits.push(identity);
        } else if !*cancelled {
            missing.push(identity);
        }
    }
    *cancelled |= evidence.cancellation_observed() | cancellation.is_cancelled();
    if *cancelled {
        return Ok((Vec::new(), evidence));
    }

    let mut paths = BTreeMap::new();
    for identity in hits {
        let cached = candidate_paths
            .paths
            .get(&identity)
            .expect("a classified hydration hit remains immutable");
        let Some(path) =
            cached.clone_with_poll(&mut || poll_reverse_completion(cancellation, work))
        else {
            *cancelled = true;
            break;
        };
        assert!(paths.insert(identity, path).is_none());
    }
    if *cancelled || cancellation.is_cancelled() {
        *cancelled = true;
        return Ok((Vec::new(), evidence));
    }

    for chunk in missing.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
        if poll_reverse_completion(cancellation, work) {
            *cancelled = true;
            break;
        }
        let hydrated = source.hydrate_candidate_paths(chunk, cancellation)?;
        for (_, path) in &hydrated {
            evidence.include(path.completion(), cancellation, work);
        }
        *cancelled |= evidence.cancellation_observed() | cancellation.is_cancelled();
        if *cancelled {
            break;
        }
        let Some(()) = validate_hydration_with_poll(chunk, &hydrated, cancellation, work)? else {
            *cancelled = true;
            break;
        };
        let mut staged_cache = Vec::with_capacity(hydrated.len());
        for (identity, path) in &hydrated {
            let Some(path) =
                path.clone_with_poll(&mut || poll_reverse_completion(cancellation, work))
            else {
                *cancelled = true;
                break;
            };
            staged_cache.push((*identity, path));
        }
        if *cancelled || cancellation.is_cancelled() {
            *cancelled = true;
            break;
        }
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "resolution::hydration_measure_store_installs count={}",
                staged_cache.len()
            )
        });
        for (identity, path) in staged_cache {
            candidate_paths.publish(identity, path);
        }
        for (identity, path) in hydrated {
            assert!(
                paths.insert(identity, path).is_none(),
                "one requested candidate path is returned once"
            );
        }
    }
    *cancelled |= cancellation.is_cancelled();
    if *cancelled {
        return Ok((Vec::new(), evidence));
    }

    let mut aligned = Vec::with_capacity(requested.len());
    for identity in requested {
        if poll_reverse_completion(cancellation, work) {
            *cancelled = true;
            break;
        }
        aligned.push((
            *identity,
            paths
                .remove(identity)
                .expect("every requested candidate path was hydrated"),
        ));
    }
    assert!(
        *cancelled || paths.is_empty(),
        "candidate hydration returned no unrequested paths"
    );
    if *cancelled || cancellation.is_cancelled() {
        *cancelled = true;
        aligned.clear();
    }
    Ok((aligned, evidence))
}

/// Read exact endpoint-node classifications through the same producer-owned
/// artifact cache. Classifications carry no semantic completion operand, so a
/// cancelled read simply publishes no rows and no cache entry.
pub(super) fn read_endpoint_classification_artifacts<S: BatchResolutionFragmentSource + ?Sized>(
    source: &S,
    cache: &mut ForwardCandidateArtifactCache,
    requested: &[BindingNodeId],
    cancellation: &CancellationToken,
    work: &mut usize,
    cancelled: &mut bool,
    member_owners: &mut ClassificationMemberOwnerReader<'_>,
) -> StoreResult<Vec<BatchEndpointClassification>> {
    assert!(
        requested.windows(2).all(|pair| pair[0] < pair[1]),
        "cached endpoint classification requests are strictly canonical"
    );
    let mut classifications = BTreeMap::new();
    let mut missing = Vec::new();
    for &node in requested {
        *cancelled |= poll_reverse_completion(cancellation, work);
        if let Some(&classification) = cache.endpoint_classifications.get(&node) {
            #[cfg(any(test, feature = "test-support"))]
            cache.record_cache_hit();
            assert!(classifications.insert(node, classification).is_none());
        } else if !*cancelled {
            missing.push(node);
        }
    }
    if *cancelled || cancellation.is_cancelled() {
        *cancelled = true;
        return Ok(Vec::new());
    }

    for chunk in missing.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
        if poll_reverse_completion(cancellation, work) {
            *cancelled = true;
            break;
        }
        let Some(returned) = source.classify_endpoint_nodes_with_member_owners(
            chunk,
            cancellation,
            member_owners,
        )?
        else {
            *cancelled = true;
            break;
        };
        if cancellation.is_cancelled() {
            *cancelled = true;
            break;
        }
        let Some(aligned) =
            align_endpoint_classifications_with_poll(chunk, returned, cancellation, work)?
        else {
            *cancelled = true;
            break;
        };
        for &classification in &aligned {
            assert!(
                cache
                    .endpoint_classifications
                    .insert(classification.node(), classification)
                    .is_none(),
                "one missing endpoint classification is published once"
            );
        }
        for classification in aligned {
            assert!(
                classifications
                    .insert(classification.node(), classification)
                    .is_none(),
                "one requested endpoint node is classified once"
            );
        }
    }
    *cancelled |= cancellation.is_cancelled();
    if *cancelled {
        return Ok(Vec::new());
    }

    let mut aligned = Vec::with_capacity(requested.len());
    for &node in requested {
        if poll_reverse_completion(cancellation, work) {
            *cancelled = true;
            break;
        }
        aligned.push(
            classifications
                .remove(&node)
                .expect("every requested endpoint node was classified"),
        );
    }
    assert!(
        *cancelled || classifications.is_empty(),
        "endpoint classification returned no unrequested rows"
    );
    if *cancelled || cancellation.is_cancelled() {
        *cancelled = true;
        aligned.clear();
    }
    Ok(aligned)
}

#[derive(Debug)]
pub(super) struct ReverseCandidateBatch {
    candidates: Vec<ReverseCandidateReference>,
    frontiers: Vec<ReverseCandidateFrontier>,
    lexical_frontiers: Vec<ReverseCandidateLexicalFrontier>,
    completions: Box<[ResolutionCompletion]>,
}

impl ReverseCandidateBatch {
    pub(super) fn into_parts(
        self,
    ) -> (
        Vec<ReverseCandidateReference>,
        Vec<ReverseCandidateFrontier>,
        Vec<ReverseCandidateLexicalFrontier>,
        Box<[ResolutionCompletion]>,
    ) {
        (
            self.candidates,
            self.frontiers,
            self.lexical_frontiers,
            self.completions,
        )
    }
}

/// Level-synchronous batch stitcher.
///
/// Each round completes or matches every current frontier state, performs one
/// fragment-major bulk hydration barrier, then composes the next level. No
/// result callback runs during these phases, so cancellation or a source error
/// cannot externally publish a prefix of the batch.
enum BatchResolutionEngineSource<'a, S: BatchResolutionFragmentSource + ?Sized> {
    Shared(&'a S),
    Exclusive(&'a mut S),
}

impl<S: BatchResolutionFragmentSource + ?Sized> BatchResolutionEngineSource<'_, S> {
    fn shared(&self) -> &S {
        match self {
            Self::Shared(source) => source,
            Self::Exclusive(source) => source,
        }
    }

    fn visit_reverse_candidate_match_pages_with_gap_exclusions(
        &mut self,
        requests: &[BatchCandidateRequest],
        exclusions: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        match self {
            Self::Shared(source) => source
                .visit_reverse_candidate_match_pages_with_gap_exclusions_shared(
                    requests,
                    exclusions,
                    cancellation,
                    visitor,
                ),
            Self::Exclusive(source) => source
                .visit_reverse_candidate_match_pages_with_gap_exclusions(
                    requests,
                    exclusions,
                    cancellation,
                    visitor,
                ),
        }
    }
}

pub struct BatchResolutionEngine<'a, S: BatchResolutionFragmentSource + ?Sized> {
    source: BatchResolutionEngineSource<'a, S>,
    resolution_session: Option<&'a ResolutionSession>,
    reverse_target: Option<SemanticId>,
}

impl<'a, S: BatchResolutionFragmentSource + ?Sized> BatchResolutionEngine<'a, S> {
    const fn with_source(source: BatchResolutionEngineSource<'a, S>) -> Self {
        Self {
            source,
            resolution_session: None,
            reverse_target: None,
        }
    }

    pub const fn new(source: &'a S) -> Self {
        Self::with_source(BatchResolutionEngineSource::Shared(source))
    }

    pub const fn new_exclusive(source: &'a mut S) -> Self {
        Self::with_source(BatchResolutionEngineSource::Exclusive(source))
    }

    pub const fn maybe_bounded(source: &'a S, session: Option<&'a ResolutionSession>) -> Self {
        Self {
            source: BatchResolutionEngineSource::Shared(source),
            resolution_session: session,
            reverse_target: None,
        }
    }

    pub(super) fn for_reverse_target(mut self, target: SemanticId) -> Self {
        self.reverse_target = Some(target);
        self
    }

    fn source(&self) -> &S {
        self.source.shared()
    }

    fn charge_scope_steps(&self, count: usize) -> bool {
        self.resolution_session
            .is_none_or(|session| session.scope_steps(count))
    }

    fn charge_round_step(&self) -> bool {
        super::charge_round_step(self.resolution_session)
    }

    /// Resolve one reference through the exact arity-one batch path.
    pub fn resolve_reference(
        &self,
        query: ResolutionQuery,
        cancellation: &CancellationToken,
    ) -> StoreResult<ResolutionAnswer> {
        self.resolve_reference_with_artifact_cache_and_metrics(
            query,
            cancellation,
            None,
            &mut CandidatePathStore::default(),
            None,
        )
        .map(|(answer, _)| answer)
    }

    #[cfg(test)]
    pub(super) fn resolve_reference_cached_with_metrics(
        &self,
        query: ResolutionQuery,
        cancellation: &CancellationToken,
        cache: &mut ForwardCandidateArtifactCache,
        candidate_paths: &mut CandidatePathStore,
    ) -> StoreResult<(ResolutionAnswer, ResolutionBatchMetrics)> {
        self.resolve_reference_with_artifact_cache_and_metrics(
            query,
            cancellation,
            Some(cache),
            candidate_paths,
            None,
        )
    }

    pub(super) fn resolve_reference_with_artifact_cache_and_metrics(
        &self,
        query: ResolutionQuery,
        cancellation: &CancellationToken,
        cache: Option<&mut ForwardCandidateArtifactCache>,
        candidate_paths: &mut CandidatePathStore,
        read_provider: Option<&mut dyn BatchOperationReadProvider>,
    ) -> StoreResult<(ResolutionAnswer, ResolutionBatchMetrics)> {
        if cancellation.is_cancelled() {
            return Ok((
                empty_answer(cancelled_completion()),
                ResolutionBatchMetrics::default(),
            ));
        }
        if !self.charge_scope_steps(1) {
            return Ok((
                empty_answer(cancelled_completion()),
                ResolutionBatchMetrics::default(),
            ));
        }
        let seed = self.source().reference_seed(query, cancellation)?;
        let Some(seed) = seed else {
            return Ok((
                if cancellation.is_cancelled() {
                    empty_answer(cancelled_completion())
                } else {
                    empty_answer(ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(query.reference()),
                    ]))
                },
                ResolutionBatchMetrics::default(),
            ));
        };
        let mut work = 0_usize;
        let mut completion = BatchCompletionLedger::default();
        let cancelled = completion.include(seed.completion(), cancellation, &mut work);
        if cancelled || cancellation.is_cancelled() {
            let (completion, _) = completion.finish(cancellation, &mut work);
            return Ok((empty_answer(completion), ResolutionBatchMetrics::default()));
        }
        let request = SeededReferenceRequest::identity_with_poll(seed, &mut || {
            poll_reverse_completion(cancellation, &mut work)
        });
        let Some(request) = request else {
            let (completion, _) = completion.finish(cancellation, &mut work);
            return Ok((empty_answer(completion), ResolutionBatchMetrics::default()));
        };
        self.resolve_seeded_reference_with_artifact_cache_and_metrics(
            &request,
            cancellation,
            cache,
            candidate_paths,
            read_provider,
        )
    }

    /// Resolve one reference from caller-supplied operation-local paths.
    ///
    /// All alternatives share one saturation quotient, completed-path set,
    /// and final precedence selection. Resolving each path independently and
    /// unioning the answers would make cross-owner shadowing impossible and is
    /// deliberately not an implementation of this operation.
    pub fn resolve_seeded_reference(
        &self,
        request: &SeededReferenceRequest,
        cancellation: &CancellationToken,
    ) -> StoreResult<ResolutionAnswer> {
        self.resolve_seeded_reference_with_metrics(request, cancellation)
            .map(|(answer, _)| answer)
    }

    pub(super) fn resolve_seeded_reference_with_metrics(
        &self,
        request: &SeededReferenceRequest,
        cancellation: &CancellationToken,
    ) -> StoreResult<(ResolutionAnswer, ResolutionBatchMetrics)> {
        self.resolve_seeded_reference_with_artifact_cache_and_metrics(
            request,
            cancellation,
            None,
            &mut CandidatePathStore::default(),
            None,
        )
    }

    #[cfg(test)]
    pub(super) fn resolve_seeded_reference_cached(
        &self,
        request: &SeededReferenceRequest,
        cancellation: &CancellationToken,
        cache: &mut ForwardCandidateArtifactCache,
        candidate_paths: &mut CandidatePathStore,
    ) -> StoreResult<ResolutionAnswer> {
        self.resolve_seeded_reference_cached_with_metrics(
            request,
            cancellation,
            cache,
            candidate_paths,
        )
        .map(|(answer, _)| answer)
    }

    #[cfg(test)]
    pub(super) fn resolve_seeded_reference_cached_with_metrics(
        &self,
        request: &SeededReferenceRequest,
        cancellation: &CancellationToken,
        cache: &mut ForwardCandidateArtifactCache,
        candidate_paths: &mut CandidatePathStore,
    ) -> StoreResult<(ResolutionAnswer, ResolutionBatchMetrics)> {
        self.resolve_seeded_reference_with_artifact_cache_and_metrics(
            request,
            cancellation,
            Some(cache),
            candidate_paths,
            None,
        )
    }

    pub(super) fn resolve_seeded_reference_with_artifact_cache_and_metrics(
        &self,
        request: &SeededReferenceRequest,
        cancellation: &CancellationToken,
        cache: Option<&mut ForwardCandidateArtifactCache>,
        candidate_paths: &mut CandidatePathStore,
        read_provider: Option<&mut dyn BatchOperationReadProvider>,
    ) -> StoreResult<(ResolutionAnswer, ResolutionBatchMetrics)> {
        let batch = self.resolve_seeded_reference_requests_with_selection_access(
            std::slice::from_ref(request),
            cancellation,
            cache,
            candidate_paths,
            read_provider,
        )?;
        assert_eq!(
            batch.answers().len(),
            1,
            "an arity-one seeded batch must return exactly one answer"
        );
        let (answers, _, metrics) = batch.into_parts();
        let mut answers = answers.into_vec();
        Ok((
            answers
                .pop()
                .expect("an arity-one seeded batch has one asserted answer")
                .into_parts()
                .1,
            metrics,
        ))
    }

    /// Resolve one same-fragment seed batch with a single bounded arena.
    pub fn resolve_reference_batch(
        &self,
        batch: &ReferenceSeedBatch,
        cancellation: &CancellationToken,
    ) -> StoreResult<ReferenceBatchAnswer> {
        self.resolve_reference_batch_with_artifact_cache(
            batch,
            cancellation,
            None,
            &mut CandidatePathStore::default(),
            None,
        )
    }

    pub(super) fn resolve_reference_batch_with_artifact_cache(
        &self,
        batch: &ReferenceSeedBatch,
        cancellation: &CancellationToken,
        cache: Option<&mut ForwardCandidateArtifactCache>,
        candidate_paths: &mut CandidatePathStore,
        read_provider: Option<&mut dyn BatchOperationReadProvider>,
    ) -> StoreResult<ReferenceBatchAnswer> {
        let mut work = 0_usize;
        let (prepared, mut cancelled) =
            prepare_reference_seed_completions(batch.seeds(), cancellation, &mut work);
        if !self.charge_scope_steps(batch.len()) {
            return Ok(cancelled_prepared_seed_answers(
                prepared,
                ResolutionBatchMetrics::for_batch(batch.len()),
                cancellation,
                &mut work,
            ));
        }
        let mut requests = Vec::with_capacity(batch.len());
        if !cancelled {
            for seed in batch.seeds() {
                let seed =
                    seed.clone_with_poll(&mut || poll_reverse_completion(cancellation, &mut work));
                let Some(seed) = seed else {
                    cancelled = true;
                    break;
                };
                let request = SeededReferenceRequest::identity_with_poll(seed, &mut || {
                    poll_reverse_completion(cancellation, &mut work)
                });
                let Some(request) = request else {
                    cancelled = true;
                    break;
                };
                requests.push(request);
            }
        }
        if cancelled || cancellation.is_cancelled() {
            return Ok(cancelled_prepared_seed_answers(
                prepared,
                ResolutionBatchMetrics::for_batch(batch.len()),
                cancellation,
                &mut work,
            ));
        }
        self.resolve_seeded_reference_requests_with_selection_access(
            &requests,
            cancellation,
            cache,
            candidate_paths,
            read_provider,
        )
    }

    /// Resolve an operation-owned seed batch without cloning its seed rows.
    pub(super) fn resolve_owned_reference_batch(
        &self,
        batch: ReferenceSeedBatch,
        cancellation: &CancellationToken,
    ) -> StoreResult<ReferenceBatchAnswer> {
        self.resolve_owned_reference_batch_with_artifact_cache(
            batch,
            cancellation,
            None,
            &mut CandidatePathStore::default(),
            None,
        )
    }

    pub(super) fn resolve_owned_reference_batch_with_artifact_cache(
        &self,
        batch: ReferenceSeedBatch,
        cancellation: &CancellationToken,
        cache: Option<&mut ForwardCandidateArtifactCache>,
        candidate_paths: &mut CandidatePathStore,
        read_provider: Option<&mut dyn BatchOperationReadProvider>,
    ) -> StoreResult<ReferenceBatchAnswer> {
        let seeds = batch.into_seeds().into_vec();
        let seed_count = seeds.len();
        let mut work = 0_usize;
        let (prepared, mut cancelled) =
            prepare_reference_seed_completions(&seeds, cancellation, &mut work);
        if !self.charge_scope_steps(seed_count) {
            return Ok(cancelled_prepared_seed_answers(
                prepared,
                ResolutionBatchMetrics::for_batch(seed_count),
                cancellation,
                &mut work,
            ));
        }
        let mut requests = Vec::with_capacity(seeds.len());
        if !cancelled {
            for seed in seeds {
                let request = SeededReferenceRequest::identity_with_poll(seed, &mut || {
                    poll_reverse_completion(cancellation, &mut work)
                });
                let Some(request) = request else {
                    cancelled = true;
                    break;
                };
                requests.push(request);
            }
        }
        if cancelled || cancellation.is_cancelled() {
            return Ok(cancelled_prepared_seed_answers(
                prepared,
                ResolutionBatchMetrics::for_batch(seed_count),
                cancellation,
                &mut work,
            ));
        }
        self.resolve_seeded_reference_requests_with_selection_access(
            &requests,
            cancellation,
            cache,
            candidate_paths,
            read_provider,
        )
    }

    fn initialize_seeded_reference_batch(
        &self,
        requests: &[SeededReferenceRequest],
        cancellation: &CancellationToken,
    ) -> SeededBatchInitialization {
        let metrics = ResolutionBatchMetrics::for_batch(requests.len());
        if cancellation.is_cancelled() {
            return SeededBatchInitialization::Cancelled(cancelled_seeded_answers(
                requests,
                metrics,
                cancellation,
            ));
        }

        // Retain every caller/source-owned completion box before structural
        // initialization, so cancellation cannot lose a later request's
        // already-returned evidence.
        let mut completion_work = 0_usize;
        let mut cancelled = false;
        let mut prepared = Vec::with_capacity(requests.len());
        for request in requests {
            cancelled |= poll_reverse_completion(cancellation, &mut completion_work);
            let (seed, seed_cancelled) =
                prepare_seed_for_batch(request, cancellation, &mut completion_work);
            cancelled |= seed_cancelled;
            prepared.push(seed);
        }
        if cancelled || cancellation.is_cancelled() {
            return SeededBatchInitialization::Cancelled(cancelled_prepared_seed_answers(
                prepared,
                metrics,
                cancellation,
                &mut completion_work,
            ));
        }

        let mut frontier = Vec::new();
        let mut certifiers = Vec::with_capacity(requests.len());
        let mut endpoint_definitions = map_with_capacity(requests.len().saturating_mul(4));
        for (seed_index, request) in requests.iter().enumerate() {
            if poll_reverse_completion(cancellation, &mut completion_work) {
                cancelled = true;
                break;
            }
            let reference_seed = request.seed();
            assert!(
                endpoint_definitions
                    .insert(reference_seed.node(), None)
                    .is_none(),
                "a reference batch cannot contain two semantics for node {}",
                reference_seed.node()
            );
            let certifier = CycleCompletenessCertifier::from_initial_paths_with_poll(
                request.alternatives().iter().map(SeededPartialPath::path),
                &mut || poll_reverse_completion(cancellation, &mut completion_work),
            );
            let Some(certifier) = certifier else {
                cancelled = true;
                break;
            };
            certifiers.push(certifier);
            for alternative in request.alternatives() {
                let path = alternative.path().clone_with_poll(&mut || {
                    poll_reverse_completion(cancellation, &mut completion_work)
                });
                let Some(path) = path else {
                    cancelled = true;
                    break;
                };
                frontier.push(BatchWorkPath {
                    seed: seed_index,
                    path,
                    saturation: SaturationBranch::default(),
                });
            }
            if cancelled {
                break;
            }
        }
        if cancelled || cancellation.is_cancelled() {
            return SeededBatchInitialization::Cancelled(cancelled_prepared_seed_answers(
                prepared,
                metrics,
                cancellation,
                &mut completion_work,
            ));
        }
        assert_eq!(certifiers.len(), prepared.len());
        let mut seeds = Vec::with_capacity(prepared.len());
        for ((prepared, certifier), request) in prepared.into_iter().zip(certifiers).zip(requests) {
            cancelled |= poll_reverse_completion(cancellation, &mut completion_work);
            seeds.push(SeedState {
                language: request.seed().language(),
                reference: prepared.reference,
                go_spelling_namespace: request
                    .seed()
                    .site_metadata()
                    .and_then(FactReferenceSiteMetadata::go_spelling_namespace),
                go_package_qualifier: request
                    .seed()
                    .site_metadata()
                    .is_some_and(FactReferenceSiteMetadata::go_package_qualifier),
                universe_namespace: universe_seed_namespace(request.seed()),
                rust_root_classification_candidate: request.seed().language()
                    == brokk_bifrost_core::analyzer::Language::Rust
                    && request.seed().site_metadata().is_none_or(|meta| {
                        matches!(
                            meta.site_kind(),
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::ImportDeclaration
                                | brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::TypeReference
                        )
                    }),
                completed: Vec::new(),
                terminals: Vec::new(),
                incomplete_scope_search: false,
                completion: prepared.completion,
                observed_completion: prepared.observed_completion,
                certifier,
            });
        }

        SeededBatchInitialization::Ready(InitializedSeededBatch {
            metrics,
            completion_work,
            frontier,
            seeds,
            endpoint_definitions,
            cancelled,
        })
    }

    fn retain_forward_hydration_cancellation(
        context: &mut ForwardHydrationContext<'_>,
        cancellation: &CancellationToken,
    ) {
        include_forward_matched_hydrated_completions_after_cancellation(
            context.seeds,
            context.expandable,
            context.matches,
            context.admitted,
            &context.candidate_paths.paths,
            context.accounted_completions,
            cancellation,
            context.completion_work,
        );
    }

    fn prepare_forward_hydration(
        &self,
        mut context: ForwardHydrationContext<'_>,
        cancellation: &CancellationToken,
    ) -> ForwardHydrationRequest {
        context
            .metrics
            .add_distinct_candidate_matches(context.matches.len());
        context
            .metrics
            .observe_peak_candidate_matches(context.matches.len());

        let mut hydration_set = BTreeSet::new();
        for matched in context.matches {
            if poll_reverse_completion(cancellation, context.completion_work) {
                *context.cancelled = true;
                break;
            }
            if !context.admitted.contains(&matched.candidate()) {
                hydration_set.insert(matched.candidate());
            }
        }
        if *context.cancelled {
            Self::retain_forward_hydration_cancellation(&mut context, cancellation);
            return ForwardHydrationRequest {
                candidates: Vec::new(),
                seed_owners: HashMap::default(),
            };
        }

        let mut seed_owners =
            HashMap::<CandidatePathIdentity, (HashSet<usize>, Vec<usize>)>::default();
        {
            // Candidate rows are canonical request-major. This linear owner
            // index avoids rescanning the full relation per hydrated path.
            for matched in context.matches {
                if poll_reverse_completion(cancellation, context.completion_work) {
                    *context.cancelled = true;
                    break;
                }
                let seed = context.expandable[matched.request_ordinal()].seed;
                let (seen, owners) = seed_owners
                    .entry(matched.candidate())
                    .or_insert_with(|| (HashSet::default(), Vec::new()));
                if seen.insert(seed) {
                    owners.push(seed);
                }
            }
        }
        if *context.cancelled {
            Self::retain_forward_hydration_cancellation(&mut context, cancellation);
            return ForwardHydrationRequest {
                candidates: Vec::new(),
                seed_owners,
            };
        }

        let mut candidates = Vec::with_capacity(hydration_set.len());
        while let Some(candidate) = hydration_set.pop_first() {
            if poll_reverse_completion(cancellation, context.completion_work) {
                *context.cancelled = true;
                break;
            }
            candidates.push(candidate);
        }
        if *context.cancelled {
            Self::retain_forward_hydration_cancellation(&mut context, cancellation);
        }
        ForwardHydrationRequest {
            candidates,
            seed_owners,
        }
    }

    fn hydrate_forward_candidates(
        &self,
        mut context: ForwardHydrationContext<'_>,
        request: &ForwardHydrationRequest,
        cancellation: &CancellationToken,
    ) -> StoreResult<()> {
        let measurement_initial_installations = context.metrics.distinct_path_hydrations();
        if request.candidates.is_empty() {
            return Ok(());
        }
        if !self.charge_scope_steps(request.candidates.len()) {
            *context.cancelled = true;
            Self::retain_forward_hydration_cancellation(&mut context, cancellation);
            return Ok(());
        }
        let mut missing = Vec::new();
        let mut hits = Vec::new();
        for &identity in &request.candidates {
            *context.cancelled |= poll_reverse_completion(cancellation, context.completion_work);
            if let Some(path) = context.candidate_paths.paths.get(&identity) {
                *context.cancelled |= returned_completion_observes_cancellation(
                    path.completion(),
                    cancellation,
                    context.completion_work,
                );
                hits.push(identity);
            } else if !*context.cancelled {
                missing.push(identity);
            }
        }
        if !*context.cancelled {
            for &identity in &hits {
                *context.cancelled |=
                    poll_reverse_completion(cancellation, context.completion_work);
                if *context.cancelled {
                    break;
                }
                assert!(
                    context.admitted.insert(identity),
                    "one candidate is admitted once per frame"
                );
                context.metrics.add_distinct_path_hydrations(1);
            }
        }
        if *context.cancelled {
            for identity in hits {
                let path = &context.candidate_paths.paths[&identity];
                for &seed in &request.seed_owners[&identity].1 {
                    let _ = poll_reverse_completion(cancellation, context.completion_work);
                    if context.accounted_completions.insert((seed, identity)) {
                        let _ = context.seeds[seed].observed_completion.include(
                            path.completion(),
                            cancellation,
                            context.completion_work,
                        );
                    }
                }
            }
            Self::retain_forward_hydration_cancellation(&mut context, cancellation);
            return Ok(());
        }
        for requested in missing.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
            let hydrated = self
                .source()
                .hydrate_candidate_paths(requested, cancellation)?;
            let mut cancelled = cancellation.is_cancelled();
            if !cancelled {
                cancelled = validate_hydration_with_poll(
                    requested,
                    &hydrated,
                    cancellation,
                    context.completion_work,
                )?
                .is_none();
            }
            for (_, path) in &hydrated {
                cancelled |= returned_completion_observes_cancellation(
                    path.completion(),
                    cancellation,
                    context.completion_work,
                );
            }
            if cancelled || cancellation.is_cancelled() {
                include_forward_returned_hydrated_completions_after_cancellation(
                    context.seeds,
                    context.expandable,
                    context.matches,
                    &hydrated,
                    context.accounted_completions,
                    cancellation,
                    context.completion_work,
                );
                Self::retain_forward_hydration_cancellation(&mut context, cancellation);
                *context.cancelled = true;
                break;
            }
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "resolution::hydration_measure_store_installs count={}",
                    hydrated.len()
                )
            });
            for (identity, path) in hydrated {
                cancelled |= poll_reverse_completion(cancellation, context.completion_work);
                context.candidate_paths.publish(identity, path);
                assert!(
                    context.admitted.insert(identity),
                    "one candidate is admitted once per frame"
                );
                context.metrics.add_distinct_path_hydrations(1);
            }
            if cancelled || cancellation.is_cancelled() {
                Self::retain_forward_hydration_cancellation(&mut context, cancellation);
                *context.cancelled = true;
                break;
            }
        }
        if !*context.cancelled {
            context
                .metrics
                .observe_peak_hydrated_paths(context.admitted.len());
        }
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "resolution::hydration_measure_admissions installations={} frame_clones={}",
                context.metrics.distinct_path_hydrations() - measurement_initial_installations,
                0,
            )
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_seeded_reference_batch<'r, 't>(
        &self,
        seeds: Vec<SeedState>,
        metrics: ResolutionBatchMetrics,
        cancellation: &CancellationToken,
        mut cancelled: bool,
        mut completion_work: usize,
        mut read_provider: Option<&'r mut (dyn BatchOperationReadProvider + 't)>,
        allowed_targets: Option<&HashSet<SemanticId>>,
    ) -> StoreResult<ReferenceBatchAnswer> {
        cancelled |= cancellation.is_cancelled();
        let universe_candidates = if cancelled {
            Vec::new()
        } else {
            seeds
                .iter()
                .map(|seed| {
                    (
                        seed.reference,
                        seed.language,
                        seed.universe_namespace,
                        seed.completed.is_empty() && !seed.incomplete_scope_search,
                        seed.rust_root_classification_candidate,
                    )
                })
                .collect::<Vec<_>>()
        };
        let mut answer = select_seed_answers(
            seeds,
            metrics,
            cancellation,
            cancelled,
            &mut completion_work,
            read_provider.as_deref_mut(),
            allowed_targets,
        )?;
        if !cancelled {
            for (
                reference,
                language,
                namespace,
                exhausted_source_search,
                rust_root_classification_candidate,
            ) in universe_candidates
            {
                if cancellation.is_cancelled() {
                    cancelled = true;
                    break;
                }
                let Some(resolved) = answer.answer_mut(reference) else {
                    continue;
                };
                // A selected certificate proves the full language lookup,
                // including absence in every selected source scope. It can
                // discharge provisional source-path incompleteness: a universe
                // name has no source declaration to complete such a path.
                // Raw inventory candidates rejected by selection do not defeat
                // that proof. Spelling-only fallback still requires complete
                // source search with no completed source candidate.
                if !resolved.targets().is_empty() {
                    continue;
                }
                if let Some(selected) =
                    selected_universe_binding(self.source(), language, reference, cancellation)?
                {
                    if allowed_targets.is_none_or(|allowed| {
                        selected
                            .targets()
                            .iter()
                            .all(|target| allowed.contains(target))
                    }) {
                        *resolved = selected;
                    }
                    continue;
                }
                if !exhausted_source_search {
                    continue;
                }
                let entry = match namespace {
                    Some(namespace) => {
                        self.source()
                            .universe_entry(reference, namespace, cancellation)?
                    }
                    None => None,
                };
                if let Some(entry) = entry
                    && let Some(target) = self.source().intern_shared_name_digest(
                        super::universe::identity_digest(entry),
                        cancellation,
                    )?
                {
                    *resolved = ResolutionAnswer::new(
                        vec![target],
                        Vec::new(),
                        ResolutionCompletion::Complete,
                    );
                    continue;
                }
                if rust_root_classification_candidate
                    && resolved.completion() == &ResolutionCompletion::Complete
                    && let Some(provider) = read_provider.as_deref_mut()
                    && let Some(classification) =
                        provider.classify_rust_unseeded_reference(reference)?
                {
                    use super::model::{
                        LexicalChoiceCoverage, ResolutionIncompleteReason,
                        RustUnseededReferenceClassification,
                    };
                    match classification {
                        RustUnseededReferenceClassification::ExternDependencyOrSysroot => {
                            let reason = ResolutionIncompleteReason::OpenBoundary {
                                semantic: reference,
                                status: brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus::ExternalDeclaredUnindexed,
                             provenance: None,};
                            *resolved = ResolutionAnswer::new(
                                Vec::new(),
                                Vec::new(),
                                ResolutionCompletion::incomplete([reason]),
                            )
                            .with_lexical_choice_coverage(
                                LexicalChoiceCoverage::Unknown(Box::new([reason])),
                            );
                        }
                        RustUnseededReferenceClassification::ExternUnknown => {
                            let reason = ResolutionIncompleteReason::OpenBoundary {
                                semantic: reference,
                                status:
                                    brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus::ExternalUnknown,
                             provenance: None,};
                            *resolved = ResolutionAnswer::new(
                                Vec::new(),
                                Vec::new(),
                                ResolutionCompletion::incomplete([reason]),
                            )
                            .with_lexical_choice_coverage(
                                LexicalChoiceCoverage::Unknown(Box::new([reason])),
                            );
                        }
                        RustUnseededReferenceClassification::Unclassified => {
                            let reason = ResolutionIncompleteReason::UnsupportedSemantic(reference);
                            *resolved = ResolutionAnswer::new(
                                Vec::new(),
                                Vec::new(),
                                ResolutionCompletion::incomplete([reason]),
                            )
                            .with_lexical_choice_coverage(
                                LexicalChoiceCoverage::Unknown(Box::new([reason])),
                            );
                        }
                        RustUnseededReferenceClassification::WorkspaceCrate { .. }
                        | RustUnseededReferenceClassification::MacroDeclaredModule
                        | RustUnseededReferenceClassification::OtherTargetDependency
                        | RustUnseededReferenceClassification::LocalItem => {}
                        RustUnseededReferenceClassification::PackDeclaredExtern { root } => {
                            // The pack layer answers this root. The answer stays
                            // complete and carries the classification as typed
                            // evidence, so no consumer reads it as an untyped
                            // empty answer.
                            *resolved = resolved.clone().with_lexical_choice_coverage(
                                LexicalChoiceCoverage::PackDeclared(Box::new([root])),
                            );
                        }
                    }
                }
            }
        }
        if cancellation.is_cancelled() || cancelled {
            answer = mark_batch_cancelled(answer, cancellation, &mut completion_work);
        }
        Ok(answer)
    }

    fn resolve_seeded_reference_requests(
        &self,
        requests: &[SeededReferenceRequest],
        cancellation: &CancellationToken,
        artifact_cache: Option<&mut ForwardCandidateArtifactCache>,
        candidate_paths: &mut CandidatePathStore,
    ) -> StoreResult<ReferenceBatchAnswer> {
        self.resolve_seeded_reference_requests_with_selection_access(
            requests,
            cancellation,
            artifact_cache,
            candidate_paths,
            None,
        )
    }

    fn resolve_seeded_reference_requests_with_selection_access(
        &self,
        requests: &[SeededReferenceRequest],
        cancellation: &CancellationToken,
        mut artifact_cache: Option<&mut ForwardCandidateArtifactCache>,
        candidate_paths: &mut CandidatePathStore,
        mut read_provider: Option<&mut dyn BatchOperationReadProvider>,
    ) -> StoreResult<ReferenceBatchAnswer> {
        let InitializedSeededBatch {
            mut metrics,
            mut completion_work,
            mut frontier,
            mut seeds,
            mut endpoint_definitions,
            mut cancelled,
        } = match self.initialize_seeded_reference_batch(requests, cancellation) {
            SeededBatchInitialization::Ready(initialized) => initialized,
            SeededBatchInitialization::Cancelled(answer) => return Ok(answer),
        };
        let mut admitted = HashSet::default();
        let mut accounted_hydrated_completions = brokk_bifrost_core::hash::HashSet::default();
        let mut candidate_completion = OperationCandidateCompletionLedger::new(seeds.len());
        while !cancelled && !frontier.is_empty() {
            if cancellation.is_cancelled() {
                cancelled = true;
                break;
            }
            if !self.charge_round_step() {
                cancelled = true;
                break;
            }
            metrics.add_worklist_rounds(1);
            metrics.observe_peak_frontier_paths(frontier.len());
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "resolution::eager_lexical_round references={:?} round={} frontier_paths={}",
                    seeds.iter().map(|seed| seed.reference).collect::<Vec<_>>(),
                    metrics.worklist_rounds(),
                    frontier.len(),
                )
            });

            let current = std::mem::take(&mut frontier);
            let mut unclassified = BTreeSet::new();
            for state in &current {
                if poll_reverse_completion(cancellation, &mut completion_work) {
                    cancelled = true;
                    break;
                }
                let node = state.path.end().node();
                if !endpoint_definitions.contains_key(&node) {
                    unclassified.insert(node);
                }
            }
            if cancelled {
                break;
            }
            let mut to_classify = Vec::with_capacity(unclassified.len());
            while let Some(node) = unclassified.pop_first() {
                if poll_reverse_completion(cancellation, &mut completion_work) {
                    cancelled = true;
                    break;
                }
                to_classify.push(node);
            }
            if cancelled {
                break;
            }
            if !to_classify.is_empty() {
                if !self.charge_scope_steps(to_classify.len()) {
                    cancelled = true;
                    break;
                }
                let mut missing = Vec::new();
                if let Some(cache) = artifact_cache.as_deref() {
                    for &node in &to_classify {
                        if poll_reverse_completion(cancellation, &mut completion_work) {
                            cancelled = true;
                            break;
                        }
                        if let Some(&classification) = cache.endpoint_classifications.get(&node) {
                            #[cfg(any(test, feature = "test-support"))]
                            cache.record_cache_hit();
                            assert!(
                                endpoint_definitions
                                    .insert(
                                        classification.node(),
                                        classification.definition().map(|target| (
                                            target,
                                            classification.go_definition_namespaces()
                                        ))
                                    )
                                    .is_none(),
                                "an endpoint is classified at most once per batch"
                            );
                            metrics.add_distinct_endpoint_classifications(1);
                        } else {
                            missing.push(node);
                        }
                    }
                } else {
                    missing = to_classify;
                }
                if cancelled {
                    break;
                }
                for requested in missing.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
                    let Some(classified) = classify_operation_endpoints(
                        self.source(),
                        requested,
                        cancellation,
                        read_provider
                            .as_mut()
                            .map(|provider| &mut **provider as &mut dyn BatchOperationReadProvider),
                    )?
                    else {
                        cancelled = true;
                        break;
                    };
                    if cancellation.is_cancelled() {
                        cancelled = true;
                        break;
                    }
                    let Some(classified) = align_endpoint_classifications_with_poll(
                        requested,
                        classified,
                        cancellation,
                        &mut completion_work,
                    )?
                    else {
                        cancelled = true;
                        break;
                    };
                    if let Some(cache) = artifact_cache.as_deref_mut() {
                        if cancellation.is_cancelled() {
                            cancelled = true;
                            break;
                        }
                        for &classification in &classified {
                            if let Some(previous) = cache
                                .endpoint_classifications
                                .insert(classification.node(), classification)
                            {
                                assert_eq!(
                                    previous, classification,
                                    "one endpoint node has one immutable selected classification"
                                );
                            }
                        }
                    }
                    for classification in classified {
                        if poll_reverse_completion(cancellation, &mut completion_work) {
                            cancelled = true;
                            break;
                        }
                        assert!(
                            endpoint_definitions
                                .insert(
                                    classification.node(),
                                    classification.definition().map(|target| (
                                        target,
                                        classification.go_definition_namespaces()
                                    ))
                                )
                                .is_none(),
                            "an endpoint is classified at most once per batch"
                        );
                        metrics.add_distinct_endpoint_classifications(1);
                    }
                    if cancelled {
                        break;
                    }
                }
                if cancelled {
                    break;
                }
                metrics.observe_peak_classified_endpoints(endpoint_definitions.len());
            }

            let mut expandable = Vec::with_capacity(current.len());
            let mut expandable_seed_indices = Vec::with_capacity(current.len());
            for state in current {
                if poll_reverse_completion(cancellation, &mut completion_work) {
                    cancelled = true;
                    break;
                }
                let BatchWorkPath {
                    seed: seed_index,
                    path,
                    saturation,
                } = state;
                if endpoint_is_balanced(path.end())
                    && let Some((target, namespaces)) = endpoint_definitions
                        .get(&path.end().node())
                        .copied()
                        .flatten()
                {
                    let seed = &mut seeds[seed_index];
                    match classify_completed_binding(
                        seed.go_spelling_namespace,
                        seed.go_package_qualifier,
                        namespaces,
                        target,
                        path,
                    ) {
                        CompletedBinding::Complete(candidate) => seed.completed.push(candidate),
                        CompletedBinding::Incomplete(terminal) => {
                            seed.incomplete_scope_search = true;
                            seed.terminals.push(terminal);
                        }
                        CompletedBinding::Ignored(path) => {
                            expandable_seed_indices.push(seed_index);
                            expandable.push(BatchWorkPath {
                                seed: seed_index,
                                path,
                                saturation,
                            });
                        }
                    }
                } else {
                    expandable_seed_indices.push(seed_index);
                    expandable.push(BatchWorkPath {
                        seed: seed_index,
                        path,
                        saturation,
                    });
                }
            }
            if cancelled {
                break;
            }
            if expandable.is_empty() {
                continue;
            }

            let mut terminalized = HashSet::default();
            let mut matches = Vec::new();
            for (page_index, state_page) in expandable.chunks(MAX_SOURCE_ROWS_PER_BATCH).enumerate()
            {
                let request_base = page_index * MAX_SOURCE_ROWS_PER_BATCH;
                let mut request_page = Vec::with_capacity(state_page.len());
                for (request_ordinal, state) in state_page.iter().enumerate() {
                    let endpoint = state.path.end().clone_with_poll(&mut || {
                        poll_reverse_completion(cancellation, &mut completion_work)
                    });
                    let Some(endpoint) = endpoint else {
                        cancelled = true;
                        break;
                    };
                    request_page.push(BatchCandidateRequest::new(request_ordinal, endpoint));
                }
                if cancelled {
                    break;
                }
                let (page_matches, unconditional_completion, branch_completions) =
                    read_forward_candidate_artifacts(
                        self.source(),
                        artifact_cache.as_deref_mut(),
                        &request_page,
                        cancellation,
                        self.resolution_session,
                        &mut completion_work,
                        &mut cancelled,
                    )?;
                for matched in page_matches {
                    if poll_reverse_completion(cancellation, &mut completion_work) {
                        cancelled = true;
                        break;
                    }
                    matches.push(BatchCandidateMatch::new(
                        matched.candidate(),
                        request_base + matched.request_ordinal(),
                    ));
                }
                let (newly_accounted_seeds, completion_cancelled) = candidate_completion.observe(
                    "forward",
                    unconditional_completion,
                    state_page.iter().map(|state| state.seed),
                    cancellation,
                    &mut completion_work,
                )?;
                cancelled |= completion_cancelled;
                for seed_index in newly_accounted_seeds {
                    cancelled |= seeds[seed_index].completion.include(
                        candidate_completion.semantic_completion(),
                        cancellation,
                        &mut completion_work,
                    );
                }
                let mut pending_terminals = Vec::new();
                for (page_ordinal, branch_completion) in branch_completions.iter().enumerate() {
                    let request_ordinal = request_base + page_ordinal;
                    let state = &expandable[request_ordinal];
                    let seed = &mut seeds[state.seed];
                    if matches!(branch_completion, ResolutionCompletion::Incomplete(_)) {
                        // Preserve exactly the operand the former terminal
                        // path contributed to cancellation evidence before any
                        // cancellable path clone or canonicalization.
                        let mut terminal_completion = BatchCompletionLedger::default();
                        cancelled |= terminal_completion.include(
                            state.path.completion(),
                            cancellation,
                            &mut completion_work,
                        );
                        cancelled |= terminal_completion.include(
                            branch_completion,
                            cancellation,
                            &mut completion_work,
                        );
                        let (terminal_completion, terminal_cancelled) =
                            terminal_completion.finish_semantic(cancellation, &mut completion_work);
                        cancelled |= terminal_cancelled;
                        cancelled |= seed.observed_completion.include(
                            &terminal_completion,
                            cancellation,
                            &mut completion_work,
                        );
                        pending_terminals.push((request_ordinal, page_ordinal));
                    }
                }
                if cancellation.is_cancelled() {
                    cancelled = true;
                }
                if cancelled {
                    break;
                }
                for (request_ordinal, page_ordinal) in pending_terminals {
                    let state = &expandable[request_ordinal];
                    let branch_completion = &branch_completions[page_ordinal];
                    let terminal_path = state.path.clone_with_poll(&mut || {
                        poll_reverse_completion(cancellation, &mut completion_work)
                    });
                    let Some(terminal_path) = terminal_path else {
                        cancelled = true;
                        break;
                    };
                    let terminal_path = terminal_path
                        .with_additional_completion_with_poll(branch_completion, &mut || {
                            poll_reverse_completion(cancellation, &mut completion_work)
                        });
                    let Some(terminal_path) = terminal_path else {
                        cancelled = true;
                        break;
                    };
                    seeds[state.seed]
                        .terminals
                        .push(IncompleteTerminalPath::new(terminal_path));
                    terminalized.insert(request_ordinal);
                }
                if cancelled {
                    break;
                }
                if cancelled || cancellation.is_cancelled() {
                    cancelled = true;
                    break;
                }
            }
            if cancelled {
                include_forward_matched_hydrated_completions_after_cancellation(
                    &mut seeds,
                    &expandable,
                    &matches,
                    &admitted,
                    &candidate_paths.paths,
                    &mut accounted_hydrated_completions,
                    cancellation,
                    &mut completion_work,
                );
                break;
            }
            let hydration_request = self.prepare_forward_hydration(
                ForwardHydrationContext {
                    metrics: &mut metrics,
                    completion_work: &mut completion_work,
                    seeds: &mut seeds,
                    expandable: &expandable,
                    matches: &matches,
                    admitted: &mut admitted,
                    candidate_paths,
                    accounted_completions: &mut accounted_hydrated_completions,
                    cancelled: &mut cancelled,
                },
                cancellation,
            );
            if cancelled {
                break;
            }
            self.hydrate_forward_candidates(
                ForwardHydrationContext {
                    metrics: &mut metrics,
                    completion_work: &mut completion_work,
                    seeds: &mut seeds,
                    expandable: &expandable,
                    matches: &matches,
                    admitted: &mut admitted,
                    candidate_paths,
                    accounted_completions: &mut accounted_hydrated_completions,
                    cancelled: &mut cancelled,
                },
                &hydration_request,
                cancellation,
            )?;
            if cancelled {
                break;
            }
            // Each page is canonicalized request-major, and page bases are
            // increasing, so concatenating pages already restores the exact
            // state-major composition order without an unbounded final sort.
            let mut has_successor = HashSet::default();
            for matched in &matches {
                metrics.add_composition_attempts(1);
                if poll_reverse_completion(cancellation, &mut completion_work) {
                    cancelled = true;
                    break;
                }
                debug_assert!(
                    admitted.contains(&matched.candidate()),
                    "composition requires frame admission"
                );
                let parent = &expandable[matched.request_ordinal()];
                let candidate =
                    candidate_paths
                        .paths
                        .get(&matched.candidate())
                        .ok_or_else(|| {
                            StoreError::new(format!(
                                "candidate {:?} was matched but not hydrated",
                                matched.candidate()
                            ))
                        })?;
                // Admission is per request/path pair, including already hydrated paths.
                match super::engine::admit_candidate_pair(
                    self.resolution_session,
                    parent.path.end(),
                    candidate.start(),
                ) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => {
                        cancelled = true;
                        break;
                    }
                }
                let composition = parent.path.concatenate_with_poll(candidate, &mut || {
                    poll_reverse_completion(cancellation, &mut completion_work)
                });
                let path = match composition {
                    None => {
                        cancelled = true;
                        break;
                    }
                    Some(Ok(path)) => {
                        metrics.add_successful_stitches(1);
                        path
                    }
                    Some(Err(_)) => continue,
                };
                let path = path.canonicalized_observations_with_poll(&mut || {
                    poll_reverse_completion(cancellation, &mut completion_work)
                });
                let Some(path) = path else {
                    cancelled = true;
                    break;
                };
                let seed = &mut seeds[parent.seed];
                if accounted_hydrated_completions.insert((parent.seed, matched.candidate())) {
                    cancelled |= seed.observed_completion.include(
                        path.completion(),
                        cancellation,
                        &mut completion_work,
                    );
                }
                if cancelled {
                    break;
                }
                let decision = seed.certifier.admit_with_poll(
                    &parent.saturation,
                    matched.candidate().path(),
                    &path,
                    &mut || poll_reverse_completion(cancellation, &mut completion_work),
                );
                let Some(decision) = decision else {
                    cancelled = true;
                    break;
                };
                match decision {
                    SaturationDecision::Expand(saturation) => {
                        has_successor.insert(matched.request_ordinal());
                        frontier.push(BatchWorkPath {
                            seed: parent.seed,
                            path,
                            saturation,
                        });
                    }
                    SaturationDecision::Subsumed => {
                        has_successor.insert(matched.request_ordinal());
                    }
                    SaturationDecision::Uncertified(gap) => {
                        seed.incomplete_scope_search = true;
                        has_successor.insert(matched.request_ordinal());
                        let reason = ResolutionIncompleteReason::CyclicExpansion(gap.transition());
                        seed.observed_completion.include_reason(reason);
                        let completion = ResolutionCompletion::incomplete([reason]);
                        let path = path
                            .with_additional_completion_with_poll(&completion, &mut || {
                                poll_reverse_completion(cancellation, &mut completion_work)
                            });
                        let Some(path) = path else {
                            cancelled = true;
                            break;
                        };
                        seed.terminals.push(IncompleteTerminalPath::new(path));
                    }
                }
            }
            if cancellation.is_cancelled() {
                cancelled = true;
            }
            if cancelled {
                include_forward_matched_hydrated_completions_after_cancellation(
                    &mut seeds,
                    &expandable,
                    &matches,
                    &admitted,
                    &candidate_paths.paths,
                    &mut accounted_hydrated_completions,
                    cancellation,
                    &mut completion_work,
                );
                break;
            }
            for (request_ordinal, state) in expandable.into_iter().enumerate() {
                if poll_reverse_completion(cancellation, &mut completion_work) {
                    cancelled = true;
                    break;
                }
                if !has_successor.contains(&request_ordinal)
                    && !terminalized.contains(&request_ordinal)
                    && matches!(state.path.completion(), ResolutionCompletion::Incomplete(_))
                {
                    seeds[state.seed]
                        .terminals
                        .push(IncompleteTerminalPath::new(state.path));
                }
            }
            if cancelled {
                include_forward_hydrated_completions_for_seed_indices_after_cancellation(
                    &mut seeds,
                    &expandable_seed_indices,
                    &matches,
                    &admitted,
                    &candidate_paths.paths,
                    &mut accounted_hydrated_completions,
                    cancellation,
                    &mut completion_work,
                );
                break;
            }
        }

        self.finish_seeded_reference_batch(
            seeds,
            metrics,
            cancellation,
            cancelled,
            completion_work,
            read_provider,
            None,
        )
    }

    /// Advance one typed frontier through normalized file-local copy rules.
    ///
    /// The source is visited iteratively and the operation returns atomically.
    /// Incoming, selected-source, and row-local completeness evidence is
    /// propagated to every returned alternative. If cancellation is observed,
    /// partially visited alternatives are discarded so callers cannot publish a
    /// prefix as the complete set of possible transfers.
    pub fn transfer_types(
        &self,
        state: &TypedFrontierState,
        cancellation: &CancellationToken,
    ) -> StoreResult<(Vec<TypedFrontierState>, ResolutionCompletion)> {
        super::engine::transfer_types_with_source(state, cancellation, |visitor| {
            self.source()
                .visit_type_transfer_rules(state.slot(), cancellation, visitor)
        })
    }

    /// Find exact references to one definition.
    ///
    /// Reverse stitching is deliberately only a candidate generator. Every
    /// distinct generated reference is issued again by the source, grouped
    /// into bounded fragment-major batches, and resolved forward exactly once.
    /// A reference is returned only when full forward shadow selection retains
    /// `definition` as a target.
    pub fn references_to(
        &mut self,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<ReferenceSearchAnswer> {
        if cancellation.is_cancelled() {
            return Ok(ReferenceSearchAnswer::empty(cancelled_completion()));
        }
        let Some(definition_node) = self
            .source()
            .lookup_definition_node(definition, cancellation)?
        else {
            let completion = if cancellation.is_cancelled() {
                cancelled_completion()
            } else {
                ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                    definition,
                )])
            };
            return Ok(ReferenceSearchAnswer::empty(completion));
        };
        if cancellation.is_cancelled() {
            return Ok(ReferenceSearchAnswer::empty(cancelled_completion()));
        }

        let reverse =
            self.reverse_candidate_references(&[(definition, definition_node)], cancellation)?;
        assert_eq!(
            reverse.completions.len(),
            1,
            "a single-target reverse query must have one completion"
        );
        let mut work = 0_usize;
        let mut completion = BatchCompletionLedger::default();
        let mut returned_evidence = CancellationEvidenceLedger::default();
        let mut reverse_completions = reverse.completions.into_vec();
        let reverse_completion = reverse_completions
            .pop()
            .expect("a single-target reverse completion was just asserted");
        completion.include(&reverse_completion, cancellation, &mut work);
        returned_evidence.include(&reverse_completion, cancellation, &mut work);
        if completion.cancellation_observed()
            || returned_evidence.cancellation_observed()
            || cancellation.is_cancelled()
        {
            let completion = finish_cancelled_reference_search_completion(
                completion,
                returned_evidence,
                cancellation,
                &mut work,
            );
            return Ok(ReferenceSearchAnswer::empty(completion));
        }

        let mut candidate_nodes = BTreeMap::new();
        for candidate in reverse.candidates {
            returned_evidence.observe_row(cancellation, &mut work);
            if returned_evidence.cancellation_observed() || cancellation.is_cancelled() {
                let completion = finish_cancelled_reference_search_completion(
                    completion,
                    returned_evidence,
                    cancellation,
                    &mut work,
                );
                return Ok(ReferenceSearchAnswer::empty(completion));
            }
            assert_eq!(
                candidate.target, 0,
                "a single-target reverse query cannot produce another target ordinal"
            );
            if let Some(existing) = candidate_nodes.insert(candidate.reference, candidate.node)
                && existing != candidate.node
            {
                return Err(StoreError::new(format!(
                    "reverse candidate semantic {} names multiple endpoint nodes: {} and {}",
                    candidate.reference, existing, candidate.node
                )));
            }
        }
        let mut seeds = BTreeMap::new();
        while !candidate_nodes.is_empty() {
            let mut requests = Vec::with_capacity(MAX_REFERENCE_SEEDS_PER_BATCH);
            while requests.len() < MAX_REFERENCE_SEEDS_PER_BATCH {
                let Some((reference, node)) = candidate_nodes.pop_first() else {
                    break;
                };
                returned_evidence.observe_row(cancellation, &mut work);
                if returned_evidence.cancellation_observed() || cancellation.is_cancelled() {
                    let completion = finish_cancelled_reference_search_completion(
                        completion,
                        returned_evidence,
                        cancellation,
                        &mut work,
                    );
                    return Ok(ReferenceSearchAnswer::empty(completion));
                }
                requests.push(ReverseReferenceSeedRequest::new(reference, node));
            }
            let issued = self
                .source()
                .issue_reverse_reference_seeds(&requests, cancellation)?;
            for seed in &issued {
                returned_evidence.include(seed.completion(), cancellation, &mut work);
            }
            if returned_evidence.cancellation_observed() || cancellation.is_cancelled() {
                let completion = finish_cancelled_reference_search_completion(
                    completion,
                    returned_evidence,
                    cancellation,
                    &mut work,
                );
                return Ok(ReferenceSearchAnswer::empty(completion));
            }
            validate_reverse_reference_seeds(&requests, &issued)?;
            for seed in issued {
                returned_evidence.observe_row(cancellation, &mut work);
                let key = (seed.fragment(), seed.reference(), seed.node());
                assert!(
                    seeds.insert(key, seed).is_none(),
                    "one exact seed per reverse candidate is required"
                );
            }
        }

        let mut references = BTreeSet::new();
        let mut witness_groups = HashMap::default();
        while let Some((&(fragment, _, _), _)) = seeds.first_key_value() {
            let mut batch_seeds = Vec::with_capacity(MAX_REFERENCE_SEEDS_PER_BATCH);
            while batch_seeds.len() < MAX_REFERENCE_SEEDS_PER_BATCH
                && seeds
                    .first_key_value()
                    .is_some_and(|(&(next_fragment, _, _), _)| next_fragment == fragment)
            {
                let (_, seed) = seeds
                    .pop_first()
                    .expect("the observed fragment seed must remain available");
                batch_seeds.push(seed);
            }
            let answer = self.resolve_owned_reference_batch(
                ReferenceSeedBatch::new(batch_seeds),
                cancellation,
            )?;
            let (answers, batch_completion, _) = answer.into_parts();
            completion.include(&batch_completion, cancellation, &mut work);
            returned_evidence.include(&batch_completion, cancellation, &mut work);
            for answer in &answers {
                returned_evidence.observe_row(cancellation, &mut work);
                returned_evidence.include(answer.answer().completion(), cancellation, &mut work);
                for witness in answer.answer().witnesses() {
                    returned_evidence.observe_row(cancellation, &mut work);
                    returned_evidence.include(witness.completion(), cancellation, &mut work);
                }
            }
            if completion.cancellation_observed()
                || returned_evidence.cancellation_observed()
                || cancellation.is_cancelled()
            {
                let completion = finish_cancelled_reference_search_completion(
                    completion,
                    returned_evidence,
                    cancellation,
                    &mut work,
                );
                return Ok(ReferenceSearchAnswer::empty(completion));
            }

            for answer in answers.into_vec() {
                let (reference, answer) = answer.into_parts();
                let (targets, witnesses, _) = answer.into_parts();
                let mut contains_definition = false;
                for target in targets {
                    returned_evidence.observe_row(cancellation, &mut work);
                    if returned_evidence.cancellation_observed() || cancellation.is_cancelled() {
                        let completion = finish_cancelled_reference_search_completion(
                            completion,
                            returned_evidence,
                            cancellation,
                            &mut work,
                        );
                        return Ok(ReferenceSearchAnswer::empty(completion));
                    }
                    if target == definition {
                        contains_definition = true;
                        break;
                    }
                }
                if !contains_definition {
                    continue;
                }
                assert!(
                    references.insert(reference),
                    "a reverse candidate is forward-validated exactly once"
                );
                let mut selected_witnesses = Vec::new();
                for witness in witnesses {
                    returned_evidence.observe_row(cancellation, &mut work);
                    if returned_evidence.cancellation_observed() || cancellation.is_cancelled() {
                        let completion = finish_cancelled_reference_search_completion(
                            completion,
                            returned_evidence,
                            cancellation,
                            &mut work,
                        );
                        return Ok(ReferenceSearchAnswer::empty(completion));
                    }
                    if witness.target() == definition {
                        selected_witnesses.push(witness);
                    }
                }
                assert!(
                    !selected_witnesses.is_empty(),
                    "selected reference {reference} has no witness for definition {definition}"
                );
                assert!(
                    witness_groups
                        .insert(reference, selected_witnesses)
                        .is_none(),
                    "one witness group is retained per selected reference"
                );
            }
        }

        let mut published_references = Vec::with_capacity(references.len());
        let mut published_witnesses = Vec::new();
        for reference in references {
            returned_evidence.observe_row(cancellation, &mut work);
            if returned_evidence.cancellation_observed() || cancellation.is_cancelled() {
                let completion = finish_cancelled_reference_search_completion(
                    completion,
                    returned_evidence,
                    cancellation,
                    &mut work,
                );
                return Ok(ReferenceSearchAnswer::empty(completion));
            }
            published_references.push(reference);
            let witnesses = witness_groups
                .remove(&reference)
                .expect("each selected reference owns one witness group");
            for witness in witnesses {
                returned_evidence.observe_row(cancellation, &mut work);
                if returned_evidence.cancellation_observed() || cancellation.is_cancelled() {
                    let completion = finish_cancelled_reference_search_completion(
                        completion,
                        returned_evidence,
                        cancellation,
                        &mut work,
                    );
                    return Ok(ReferenceSearchAnswer::empty(completion));
                }
                published_witnesses.push(witness);
            }
        }
        assert!(
            witness_groups.is_empty(),
            "every selected witness group must be published exactly once"
        );
        let (completion, completion_cancelled) =
            completion.finish_semantic(cancellation, &mut work);
        if completion_cancelled
            || returned_evidence.cancellation_observed()
            || cancellation.is_cancelled()
        {
            returned_evidence.include(&completion, cancellation, &mut work);
            let completion = returned_evidence.finish(true, cancellation, &mut work).0;
            return Ok(ReferenceSearchAnswer::empty(completion));
        }
        let answer =
            ReferenceSearchAnswer::new(published_references, published_witnesses, completion);
        if cancellation.is_cancelled() {
            returned_evidence.include(answer.completion(), cancellation, &mut work);
            let completion = returned_evidence.finish(true, cancellation, &mut work).0;
            return Ok(ReferenceSearchAnswer::empty(completion));
        }
        Ok(answer)
    }

    fn classify_reverse_frontiers(
        &self,
        context: ReverseFrontierContext<'_>,
        mut member_owners: Option<&mut ClassificationMemberOwnerReader<'_>>,
    ) -> StoreResult<()> {
        let ReverseFrontierContext {
            definitions,
            current,
            endpoint_classifications,
            frontiers,
            frontier_ids_by_key,
            lexical_frontiers,
            lexical_frontier_ids_by_key,
            cancellation,
            observations,
            cancelled,
        } = context;
        let universal_root = BindingNodeId::universal_root();
        let mut unclassified = BTreeSet::new();
        for state in current {
            if poll_reverse_completion(cancellation, observations) {
                *cancelled = true;
                break;
            }
            let node = state.path.start().node();
            if !endpoint_classifications.contains_key(&node) {
                unclassified.insert(node);
            }
        }
        if *cancelled {
            return Ok(());
        }
        let mut to_classify = Vec::with_capacity(unclassified.len());
        while let Some(node) = unclassified.pop_first() {
            if poll_reverse_completion(cancellation, observations) {
                *cancelled = true;
                break;
            }
            to_classify.push(node);
        }
        if *cancelled {
            return Ok(());
        }
        for requested in to_classify.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
            let classified = if let Some(reader) = member_owners.as_deref_mut() {
                let Some(rows) = self.source().classify_endpoint_nodes_with_member_owners(
                    requested,
                    cancellation,
                    reader,
                )?
                else {
                    *cancelled = true;
                    break;
                };
                rows
            } else {
                self.source()
                    .classify_endpoint_nodes(requested, cancellation)?
            };
            if cancellation.is_cancelled() {
                *cancelled = true;
                break;
            }
            let Some(classified) = align_endpoint_classifications_with_poll(
                requested,
                classified,
                cancellation,
                observations,
            )?
            else {
                *cancelled = true;
                break;
            };
            for classification in classified {
                if poll_reverse_completion(cancellation, observations) {
                    *cancelled = true;
                    break;
                }
                assert!(
                    endpoint_classifications
                        .insert(classification.node(), classification)
                        .is_none(),
                    "a reverse endpoint is classified at most once per operation"
                );
            }
            if *cancelled {
                break;
            }
        }
        if *cancelled {
            return Ok(());
        }

        // Observe every source-classified member-entry endpoint before lexical
        // expansion. The full start signature is the route-composition key;
        // precedence and witnesses do not affect typed-seed unification.
        for state in current {
            let classification = endpoint_classifications
                .get(&state.path.start().node())
                .copied()
                .expect("every current reverse endpoint was classified");
            if let Some(owner) = classification.member_scope_owner() {
                assert!(
                    endpoint_is_balanced(state.path.end()),
                    "a classified reverse member frontier must retain the balanced target endpoint"
                );
                assert_eq!(
                    state.path.end().node(),
                    definitions[state.target].1,
                    "a classified reverse member frontier must end at its scheduled target node"
                );
                // Non-identity paths recorded their completion before cycle
                // certification. Repeating it here would canonicalize a sole
                // public noncanonical operand.
                let mut clone_cancelled = || {
                    *observations = observations
                        .checked_add(1)
                        .expect("reverse frontier clone work must fit usize");
                    observations.is_multiple_of(CANCELLATION_QUANTUM) && cancellation.is_cancelled()
                };
                let Some(key) = reverse_frontier_key_with_poll(
                    state.target,
                    state.path.start(),
                    &mut clone_cancelled,
                ) else {
                    *cancelled = true;
                    break;
                };
                let mut duplicate = false;
                if let Some(frontier_ids) = frontier_ids_by_key.get(&key) {
                    for &frontier_id in frontier_ids {
                        if clone_cancelled() {
                            *cancelled = true;
                            break;
                        }
                        let Some(equal) = frontiers[frontier_id]
                            .start
                            .equals_with_poll(state.path.start(), &mut clone_cancelled)
                        else {
                            *cancelled = true;
                            break;
                        };
                        if equal {
                            assert_eq!(
                                frontiers[frontier_id].owner, owner,
                                "one endpoint classification must have one exact member-scope owner"
                            );
                            duplicate = true;
                            break;
                        }
                    }
                }
                if *cancelled {
                    break;
                }
                if !duplicate {
                    let Some(start) = state.path.start().clone_with_poll(&mut clone_cancelled)
                    else {
                        *cancelled = true;
                        break;
                    };
                    let frontier_id = frontiers.len();
                    frontiers.push(ReverseCandidateFrontier {
                        target: state.target,
                        owner,
                        start,
                    });
                    frontier_ids_by_key
                        .entry(key)
                        .or_default()
                        .push(frontier_id);
                }
            } else if state.path.start().node() != universal_root
                && classification.reference().is_none()
                && classification.definition().is_none()
                && (!state.path.start().symbols().fixed().is_empty()
                    || state.path.start().symbols().tail().is_some())
            {
                assert!(endpoint_is_balanced(state.path.end()));
                assert_eq!(state.path.end().node(), definitions[state.target].1);
                let mut clone_cancelled = || {
                    *observations = observations
                        .checked_add(1)
                        .expect("reverse lexical frontier clone work must fit usize");
                    observations.is_multiple_of(CANCELLATION_QUANTUM) && cancellation.is_cancelled()
                };
                let Some(key) = reverse_frontier_key_with_poll(
                    state.target,
                    state.path.start(),
                    &mut clone_cancelled,
                ) else {
                    *cancelled = true;
                    break;
                };
                let mut duplicate = false;
                if let Some(frontier_ids) = lexical_frontier_ids_by_key.get(&key) {
                    for &frontier_id in frontier_ids {
                        if clone_cancelled() {
                            *cancelled = true;
                            break;
                        }
                        let Some(equal) = lexical_frontiers[frontier_id]
                            .start
                            .equals_with_poll(state.path.start(), &mut clone_cancelled)
                        else {
                            *cancelled = true;
                            break;
                        };
                        if equal {
                            duplicate = true;
                            break;
                        }
                    }
                }
                if *cancelled {
                    break;
                }
                if !duplicate {
                    let Some(start) = state.path.start().clone_with_poll(&mut clone_cancelled)
                    else {
                        *cancelled = true;
                        break;
                    };
                    let frontier_id = lexical_frontiers.len();
                    lexical_frontiers.push(ReverseCandidateLexicalFrontier {
                        target: state.target,
                        start,
                    });
                    lexical_frontier_ids_by_key
                        .entry(key)
                        .or_default()
                        .push(frontier_id);
                }
            }
            if *cancelled {
                break;
            }
        }
        Ok(())
    }

    fn initialize_reverse_candidate_batch(
        definitions: &[(SemanticId, BindingNodeId)],
        cancellation: &CancellationToken,
    ) -> ReverseCandidateInitialization {
        assert!(
            !definitions.is_empty(),
            "a reverse candidate batch must contain at least one target"
        );
        assert!(
            definitions.len() <= MAX_REVERSE_TARGETS_PER_BATCH,
            "a reverse candidate batch has {} targets; maximum is {MAX_REVERSE_TARGETS_PER_BATCH}",
            definitions.len()
        );
        for (left_index, &(left_definition, left_node)) in definitions.iter().enumerate() {
            for &(right_definition, right_node) in &definitions[left_index + 1..] {
                assert_ne!(
                    left_definition, right_definition,
                    "a raw reverse batch must not schedule one definition twice"
                );
                assert_ne!(
                    left_node, right_node,
                    "distinct raw reverse definitions must name distinct selected nodes"
                );
            }
        }
        if cancellation.is_cancelled() {
            return ReverseCandidateInitialization::Cancelled(ReverseCandidateBatch {
                candidates: Vec::new(),
                frontiers: Vec::new(),
                lexical_frontiers: Vec::new(),
                completions: std::iter::repeat_n(cancelled_completion(), definitions.len())
                    .collect(),
            });
        }

        let mut targets = Vec::with_capacity(definitions.len());
        let mut frontier = Vec::with_capacity(definitions.len());
        for (target, &(_definition, node)) in definitions.iter().enumerate() {
            let seed = identity_path(node);
            targets.push(ReverseTargetState {
                completion: BatchCompletionLedger::default(),
                certifier: CycleCompletenessCertifier::new(&seed),
            });
            frontier.push(ReverseWorkPath {
                target,
                path: seed,
                saturation: SaturationBranch::default(),
            });
        }
        ReverseCandidateInitialization::Ready(InitializedReverseCandidateBatch {
            targets,
            frontier,
        })
    }

    fn finish_reverse_candidate_batch(
        mut finalization: ReverseCandidateFinalization,
        cancellation: &CancellationToken,
    ) -> StoreResult<ReverseCandidateBatch> {
        finalization.cancelled |= cancellation.is_cancelled();
        if finalization.cancelled {
            finalization.frontiers.clear();
            finalization.lexical_frontiers.clear();
            finalization.candidates.clear();
            for target in &mut finalization.targets {
                target
                    .completion
                    .include_reason(ResolutionIncompleteReason::Cancelled);
            }
        }

        if !finalization.cancelled {
            match canonicalize_reverse_candidates(
                std::mem::take(&mut finalization.candidates),
                cancellation,
                &mut finalization.composition_attempts,
            )? {
                Some(canonical) => finalization.candidates = canonical,
                None => finalization.cancelled = true,
            }
        }
        finalization.cancelled |= cancellation.is_cancelled();
        if finalization.cancelled {
            finalization.candidates.clear();
            finalization.frontiers.clear();
            finalization.lexical_frontiers.clear();
            for target in &mut finalization.targets {
                target
                    .completion
                    .include_reason(ResolutionIncompleteReason::Cancelled);
            }
        }

        let mut finish_observed_cancellation = false;
        let mut completions = Vec::with_capacity(finalization.targets.len());
        for target in finalization.targets {
            let (completion, observed_cancellation) = target
                .completion
                .finish(cancellation, &mut finalization.completion_work);
            finish_observed_cancellation |= observed_cancellation;
            completions.push(completion);
        }
        if finish_observed_cancellation || cancellation.is_cancelled() {
            finalization.candidates.clear();
            finalization.frontiers.clear();
            finalization.lexical_frontiers.clear();
            for completion in &mut completions {
                include_cancelled_in_finished_completion(
                    completion,
                    cancellation,
                    &mut finalization.completion_work,
                );
            }
        }
        // Cover cancellation arriving after the last canonical reason drain
        // but before the batch is moved to its caller.
        if cancellation.is_cancelled() {
            finalization.candidates.clear();
            finalization.frontiers.clear();
            finalization.lexical_frontiers.clear();
            for completion in &mut completions {
                include_cancelled_in_finished_completion(
                    completion,
                    cancellation,
                    &mut finalization.completion_work,
                );
            }
        }
        Ok(ReverseCandidateBatch {
            candidates: finalization.candidates,
            frontiers: finalization.frontiers,
            lexical_frontiers: finalization.lexical_frontiers,
            completions: completions.into_boxed_slice(),
        })
    }

    pub(super) fn reverse_candidate_references(
        &mut self,
        definitions: &[(SemanticId, BindingNodeId)],
        cancellation: &CancellationToken,
    ) -> StoreResult<ReverseCandidateBatch> {
        let mut exclusions = ReverseCandidateGapExclusionPlan::default();
        self.reverse_candidate_references_with_gap_exclusions(
            definitions,
            &mut exclusions,
            cancellation,
        )
    }

    pub(super) fn reverse_candidate_references_with_gap_exclusions(
        &mut self,
        definitions: &[(SemanticId, BindingNodeId)],
        exclusions: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
    ) -> StoreResult<ReverseCandidateBatch> {
        self.reverse_candidate_references_with_reads(definitions, exclusions, cancellation, None)
    }

    pub(super) fn reverse_candidate_references_with_member_owners(
        &mut self,
        definitions: &[(SemanticId, BindingNodeId)],
        cancellation: &CancellationToken,
        member_owners: &mut ClassificationMemberOwnerReader<'_>,
    ) -> StoreResult<ReverseCandidateBatch> {
        self.reverse_candidate_references_with_reads(
            definitions,
            &mut ReverseCandidateGapExclusionPlan::default(),
            cancellation,
            Some(member_owners),
        )
    }

    fn reverse_candidate_references_with_reads(
        &mut self,
        definitions: &[(SemanticId, BindingNodeId)],
        exclusions: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
        mut member_owners: Option<&mut ClassificationMemberOwnerReader<'_>>,
    ) -> StoreResult<ReverseCandidateBatch> {
        let InitializedReverseCandidateBatch {
            mut targets,
            mut frontier,
        } = match Self::initialize_reverse_candidate_batch(definitions, cancellation) {
            ReverseCandidateInitialization::Ready(initialized) => initialized,
            ReverseCandidateInitialization::Cancelled(answer) => return Ok(answer),
        };
        let mut frontier_observations = 0_usize;
        let mut endpoint_classifications = map_with_capacity(definitions.len().saturating_mul(4));
        let mut arena = map_with_capacity(definitions.len().saturating_mul(4));
        let mut candidates = Vec::new();
        let mut frontiers: Vec<ReverseCandidateFrontier> = Vec::new();
        let mut frontier_ids_by_key: HashMap<ReverseFrontierKey, Vec<usize>> =
            map_with_capacity(definitions.len().saturating_mul(4));
        let mut lexical_frontiers = Vec::new();
        let mut lexical_frontier_ids_by_key =
            map_with_capacity(definitions.len().saturating_mul(4));
        let mut composition_attempts = 0_usize;
        let mut completion_work = 0_usize;
        let mut accounted_hydrated_completions = brokk_bifrost_core::hash::HashSet::default();
        let mut candidate_completion = OperationCandidateCompletionLedger::new(targets.len());
        let mut cancelled = false;
        while !frontier.is_empty() {
            if cancellation.is_cancelled() {
                cancelled = true;
                break;
            }

            let current = std::mem::take(&mut frontier);
            self.classify_reverse_frontiers(
                ReverseFrontierContext {
                    definitions,
                    current: &current,
                    endpoint_classifications: &mut endpoint_classifications,
                    frontiers: &mut frontiers,
                    frontier_ids_by_key: &mut frontier_ids_by_key,
                    lexical_frontiers: &mut lexical_frontiers,
                    lexical_frontier_ids_by_key: &mut lexical_frontier_ids_by_key,
                    cancellation,
                    observations: &mut frontier_observations,
                    cancelled: &mut cancelled,
                },
                member_owners
                    .as_mut()
                    .map(|reader| &mut **reader as &mut ClassificationMemberOwnerReader<'_>),
            )?;
            if cancelled {
                break;
            }
            let mut expandable = Vec::with_capacity(current.len());
            for state in current {
                // Match the established sequential completion fold: a path
                // admitted for expansion contributes once when composed and
                // once when its next worklist state is processed. The second
                // operand deliberately canonicalizes a publicly constructible
                // noncanonical box, while a Subsumed/Uncertified path remains
                // a sole operand.
                cancelled |= targets[state.target].completion.include(
                    state.path.completion(),
                    cancellation,
                    &mut completion_work,
                );
                let classification = endpoint_classifications
                    .get(&state.path.start().node())
                    .copied()
                    .expect("every current reverse endpoint was classified");
                if endpoint_is_balanced(state.path.start())
                    && let Some(reference) = classification.reference()
                {
                    if self.reverse_target == Some(definitions[state.target].0)
                        && !self.source().admits_reverse_reference(reference)
                    {
                        continue;
                    }
                    candidates.push(ReverseCandidateReference {
                        target: state.target,
                        reference,
                        node: state.path.start().node(),
                    });
                } else {
                    expandable.push(state);
                }
            }
            if cancelled {
                break;
            }
            if expandable.is_empty() {
                continue;
            }

            let mut matches = Vec::new();
            for (page_index, state_page) in expandable.chunks(MAX_SOURCE_ROWS_PER_BATCH).enumerate()
            {
                let request_base = page_index * MAX_SOURCE_ROWS_PER_BATCH;
                let mut request_page = Vec::with_capacity(state_page.len());
                for (request_ordinal, state) in state_page.iter().enumerate() {
                    let mut clone_cancelled = || {
                        frontier_observations = frontier_observations
                            .checked_add(1)
                            .expect("reverse request clone work must fit usize");
                        frontier_observations.is_multiple_of(CANCELLATION_QUANTUM)
                            && cancellation.is_cancelled()
                    };
                    let Some(endpoint) = state.path.start().clone_with_poll(&mut clone_cancelled)
                    else {
                        cancelled = true;
                        break;
                    };
                    request_page.push(BatchCandidateRequest::new(request_ordinal, endpoint));
                }
                if cancelled {
                    break;
                }
                cancelled |= !super::engine::charge_candidate_requests(
                    self.resolution_session,
                    request_page.len(),
                );
                let mut seen_page_matches = HashSet::default();
                let outcome = self
                    .source
                    .visit_reverse_candidate_match_pages_with_gap_exclusions(
                        &request_page,
                        exclusions,
                        cancellation,
                        &mut |page| {
                            append_streamed_candidate_match_page(
                                &mut matches,
                                page,
                                request_base,
                                state_page.len(),
                                &mut seen_page_matches,
                                cancellation,
                                &mut composition_attempts,
                                &mut cancelled,
                            )
                        },
                    )?;
                let (unconditional_completion, branch_completions) = outcome.into_parts();
                let (newly_accounted_targets, completion_cancelled) = candidate_completion
                    .observe(
                        "reverse",
                        unconditional_completion,
                        state_page.iter().map(|state| state.target),
                        cancellation,
                        &mut completion_work,
                    )?;
                cancelled |= completion_cancelled;
                for target_index in newly_accounted_targets {
                    let inventory_completion = self.source().scope_reverse_inventory_completion(
                        candidate_completion.semantic_completion(),
                    );
                    cancelled |= targets[target_index].completion.include(
                        &inventory_completion,
                        cancellation,
                        &mut completion_work,
                    );
                }
                for (page_ordinal, branch_completion) in branch_completions.iter().enumerate() {
                    let request_ordinal = request_base + page_ordinal;
                    let target = expandable[request_ordinal].target;
                    cancelled |= targets[target].completion.include(
                        branch_completion,
                        cancellation,
                        &mut completion_work,
                    );
                }
                if cancellation.is_cancelled() {
                    cancelled = true;
                }
                if cancelled {
                    break;
                }
                if cancelled || cancellation.is_cancelled() {
                    cancelled = true;
                    break;
                }
            }
            if cancelled {
                include_matched_hydrated_completions_after_cancellation(
                    &mut targets,
                    &expandable,
                    &matches,
                    &arena,
                    &mut accounted_hydrated_completions,
                    cancellation,
                    &mut composition_attempts,
                );
                break;
            }

            if !canonicalize_streamed_candidate_matches(
                &mut matches,
                cancellation,
                &mut composition_attempts,
            )? {
                cancelled = true;
                include_matched_hydrated_completions_after_cancellation(
                    &mut targets,
                    &expandable,
                    &matches,
                    &arena,
                    &mut accounted_hydrated_completions,
                    cancellation,
                    &mut composition_attempts,
                );
                break;
            }

            let mut hydration_set = BTreeSet::new();
            for matched in &matches {
                if poll_reverse_completion(cancellation, &mut composition_attempts) {
                    cancelled = true;
                    break;
                }
                if !arena.contains_key(&matched.candidate()) {
                    hydration_set.insert(matched.candidate());
                }
            }
            if cancelled {
                include_matched_hydrated_completions_after_cancellation(
                    &mut targets,
                    &expandable,
                    &matches,
                    &arena,
                    &mut accounted_hydrated_completions,
                    cancellation,
                    &mut composition_attempts,
                );
                break;
            }
            let mut to_hydrate = Vec::with_capacity(hydration_set.len());
            while let Some(candidate) = hydration_set.pop_first() {
                if poll_reverse_completion(cancellation, &mut composition_attempts) {
                    cancelled = true;
                    break;
                }
                to_hydrate.push(candidate);
            }
            if cancelled {
                include_matched_hydrated_completions_after_cancellation(
                    &mut targets,
                    &expandable,
                    &matches,
                    &arena,
                    &mut accounted_hydrated_completions,
                    cancellation,
                    &mut composition_attempts,
                );
                break;
            }
            if !to_hydrate.is_empty() {
                for requested in to_hydrate.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
                    let hydrated = self
                        .source()
                        .hydrate_candidate_paths(requested, cancellation)?;
                    let mut hydration_cancelled = cancellation.is_cancelled();
                    if !hydration_cancelled {
                        hydration_cancelled = validate_hydration_with_poll(
                            requested,
                            &hydrated,
                            cancellation,
                            &mut composition_attempts,
                        )?
                        .is_none();
                    }
                    if hydration_cancelled {
                        include_returned_hydrated_completions_after_cancellation(
                            &mut targets,
                            &expandable,
                            &matches,
                            &hydrated,
                            &mut accounted_hydrated_completions,
                            cancellation,
                            &mut composition_attempts,
                        );
                        include_matched_hydrated_completions_after_cancellation(
                            &mut targets,
                            &expandable,
                            &matches,
                            &arena,
                            &mut accounted_hydrated_completions,
                            cancellation,
                            &mut composition_attempts,
                        );
                        cancelled = true;
                        break;
                    }
                    for (identity, path) in hydrated {
                        hydration_cancelled |=
                            poll_reverse_completion(cancellation, &mut composition_attempts);
                        assert!(
                            arena.insert(identity, path).is_none(),
                            "a reverse candidate path is hydrated at most once per operation"
                        );
                    }
                    hydration_cancelled |= cancellation.is_cancelled();
                    if hydration_cancelled {
                        include_matched_hydrated_completions_after_cancellation(
                            &mut targets,
                            &expandable,
                            &matches,
                            &arena,
                            &mut accounted_hydrated_completions,
                            cancellation,
                            &mut composition_attempts,
                        );
                        cancelled = true;
                        break;
                    }
                }
                if cancelled {
                    break;
                }
            }

            for matched in &matches {
                composition_attempts += 1;
                if composition_attempts.is_multiple_of(CANCELLATION_QUANTUM)
                    && cancellation.is_cancelled()
                {
                    cancelled = true;
                    break;
                }
                let parent = &expandable[matched.request_ordinal()];
                let candidate = arena.get(&matched.candidate()).ok_or_else(|| {
                    StoreError::new(format!(
                        "reverse candidate {:?} was matched but not hydrated",
                        matched.candidate()
                    ))
                })?;
                // Admission is per request/path pair, including already hydrated paths.
                match super::engine::admit_candidate_pair(
                    self.resolution_session,
                    parent.path.start(),
                    candidate.end(),
                ) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => {
                        cancelled = true;
                        break;
                    }
                }
                let composition = candidate.concatenate_with_poll(&parent.path, &mut || {
                    composition_attempts = composition_attempts
                        .checked_add(1)
                        .expect("reverse path composition work must fit usize");
                    composition_attempts.is_multiple_of(CANCELLATION_QUANTUM)
                        && cancellation.is_cancelled()
                });
                let path = match composition {
                    None => {
                        cancelled = true;
                        break;
                    }
                    Some(Ok(path)) => path,
                    Some(Err(_)) => continue,
                };
                let Some(path) = path.canonicalized_observations_with_poll(&mut || {
                    composition_attempts = composition_attempts
                        .checked_add(1)
                        .expect("reverse observation canonicalization work must fit usize");
                    composition_attempts.is_multiple_of(CANCELLATION_QUANTUM)
                        && cancellation.is_cancelled()
                }) else {
                    cancelled = true;
                    break;
                };
                let target = &mut targets[parent.target];
                cancelled |= target.completion.include(
                    path.completion(),
                    cancellation,
                    &mut completion_work,
                );
                accounted_hydrated_completions.insert((parent.target, matched.candidate()));
                if cancelled {
                    break;
                }
                let decision = target.certifier.admit_with_poll(
                    &parent.saturation,
                    matched.candidate().path(),
                    &path,
                    &mut || {
                        composition_attempts = composition_attempts
                            .checked_add(1)
                            .expect("reverse cycle certification work must fit usize");
                        composition_attempts.is_multiple_of(CANCELLATION_QUANTUM)
                            && cancellation.is_cancelled()
                    },
                );
                let Some(decision) = decision else {
                    cancelled = true;
                    break;
                };
                match decision {
                    SaturationDecision::Expand(saturation) => frontier.push(ReverseWorkPath {
                        target: parent.target,
                        path,
                        saturation,
                    }),
                    SaturationDecision::Subsumed => {}
                    SaturationDecision::Uncertified(gap) => {
                        target.completion.include_reason(
                            ResolutionIncompleteReason::CyclicExpansion(gap.transition()),
                        );
                    }
                }
            }
            if cancellation.is_cancelled() {
                cancelled = true;
            }
            if cancelled {
                include_matched_hydrated_completions_after_cancellation(
                    &mut targets,
                    &expandable,
                    &matches,
                    &arena,
                    &mut accounted_hydrated_completions,
                    cancellation,
                    &mut composition_attempts,
                );
                break;
            }
        }

        Self::finish_reverse_candidate_batch(
            ReverseCandidateFinalization {
                candidates,
                frontiers,
                lexical_frontiers,
                targets,
                completion_work,
                composition_attempts,
                cancelled,
            },
            cancellation,
        )
    }

    /// Resolve every reference in deterministic fragment-major chunks.
    ///
    /// A visitor sees a batch only after all of its source calls, compositions,
    /// and shadow selection succeed. The callback is a staging boundary: it
    /// must not make results durable until this method returns successfully and
    /// its summary is acceptable to the consumer. The next batch is not
    /// started until the callback returns, so broad traversal retains neither
    /// every reference seed, a workspace graph, nor a whole-workspace answer
    /// list.
    /// This batch engine does not apply JVM prefix coverage. Product surfaces
    /// use the fact evaluator for that protection.
    pub fn stream_all_reference_batches(
        &self,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&ReferenceBatchAnswer) -> StoreResult<()>,
    ) -> StoreResult<ResolutionBatchSummary> {
        assert!(
            (1..=MAX_REFERENCE_SEEDS_PER_BATCH).contains(&maximum_batch_size),
            "reference batch size must be in 1..={MAX_REFERENCE_SEEDS_PER_BATCH}"
        );
        let mut completion = BatchCompletionLedger::default();
        let mut returned_evidence = CancellationEvidenceLedger::default();
        let mut work = 0_usize;
        let mut metrics = ResolutionBatchMetrics::default();
        let enumeration_completion = self.source().visit_reference_seed_batches(
            maximum_batch_size,
            cancellation,
            &mut |batch| {
                for seed in batch.seeds() {
                    returned_evidence.include(seed.completion(), cancellation, &mut work);
                }
                if returned_evidence.cancellation_observed() || cancellation.is_cancelled() {
                    return Ok(false);
                }
                let answer = self.resolve_reference_batch(batch, cancellation)?;
                completion.include(answer.completion(), cancellation, &mut work);
                returned_evidence.include(answer.completion(), cancellation, &mut work);
                for item in answer.answers() {
                    returned_evidence.observe_row(cancellation, &mut work);
                    returned_evidence.include(item.answer().completion(), cancellation, &mut work);
                    for witness in item.answer().witnesses() {
                        returned_evidence.observe_row(cancellation, &mut work);
                        returned_evidence.include(witness.completion(), cancellation, &mut work);
                    }
                }
                if completion.cancellation_observed()
                    || returned_evidence.cancellation_observed()
                    || cancellation.is_cancelled()
                {
                    return Ok(false);
                }
                metrics.accumulate(answer.metrics());
                visitor(&answer)?;
                returned_evidence.observe_row(cancellation, &mut work);
                if returned_evidence.cancellation_observed() || cancellation.is_cancelled() {
                    return Ok(false);
                }
                Ok(true)
            },
        )?;
        completion.include(&enumeration_completion, cancellation, &mut work);
        returned_evidence.include(&enumeration_completion, cancellation, &mut work);
        let semantic_cancelled = completion.cancellation_observed();
        let (semantic_completion, finish_cancelled) =
            completion.finish_semantic(cancellation, &mut work);
        let completion = if semantic_cancelled
            || finish_cancelled
            || returned_evidence.cancellation_observed()
            || cancellation.is_cancelled()
        {
            returned_evidence.include(&semantic_completion, cancellation, &mut work);
            returned_evidence.finish(true, cancellation, &mut work).0
        } else {
            semantic_completion
        };
        Ok(ResolutionBatchSummary::new(completion, metrics))
    }
}

pub(super) fn validate_reverse_reference_seeds(
    requested: &[ReverseReferenceSeedRequest],
    issued: &[ReferenceSeed],
) -> StoreResult<()> {
    let mut expected = requested
        .iter()
        .map(|request| (request.reference(), request.expected_node()))
        .collect::<Vec<_>>();
    expected.sort_unstable();
    let mut returned = issued
        .iter()
        .map(|seed| (seed.reference(), seed.node()))
        .collect::<Vec<_>>();
    returned.sort_unstable();
    if returned != expected {
        return Err(StoreError::new(format!(
            "reverse reference seed mismatch: requested {expected:?}, returned {returned:?}"
        )));
    }
    Ok(())
}

fn prepare_reference_seed_completions(
    seeds: &[ReferenceSeed],
    cancellation: &CancellationToken,
    work: &mut usize,
) -> (Vec<PreparedSeed>, bool) {
    let mut cancelled = cancellation.is_cancelled();
    let mut prepared = Vec::with_capacity(seeds.len());
    for seed in seeds {
        cancelled |= poll_reverse_completion(cancellation, work);
        let mut completion = BatchCompletionLedger::default();
        cancelled |= completion.include(seed.completion(), cancellation, work);
        prepared.push(PreparedSeed {
            reference: seed.reference(),
            completion,
            observed_completion: CancellationEvidenceLedger::default(),
        });
    }
    (prepared, cancelled || cancellation.is_cancelled())
}

fn select_seed_answers<'r, 't>(
    seeds: Vec<SeedState>,
    metrics: ResolutionBatchMetrics,
    cancellation: &CancellationToken,
    force_cancelled: bool,
    completion_work: &mut usize,
    mut read_provider: Option<&'r mut (dyn BatchOperationReadProvider + 't)>,
    allowed_targets: Option<&HashSet<SemanticId>>,
) -> StoreResult<ReferenceBatchAnswer> {
    let mut answers = Vec::with_capacity(seeds.len());
    let mut batch_completion = BatchCompletionLedger::default();
    let mut cancelled = force_cancelled | cancellation.is_cancelled();
    for mut seed in seeds {
        let selection_rules = super::precedence::rules_for_language(seed.language);
        cancelled |= poll_reverse_completion(cancellation, completion_work);
        let (completion, observed_completion, completion_cancelled) = finish_seed_completions(
            seed.completion,
            seed.observed_completion,
            cancelled,
            cancellation,
            completion_work,
        );
        let reference = seed.reference;
        let mut access = read_provider
            .as_mut()
            .and_then(|provider| provider.selection_access());
        if let Some(access) = access.as_deref_mut() {
            let definitions = seed
                .completed
                .iter()
                .map(|candidate| candidate.target)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            let decisions = access.prepare_candidates(reference, &definitions)?;
            if decisions.is_none() {
                cancelled = true;
            }
            let decisions = decisions.unwrap_or_default();
            let mut retained = Vec::with_capacity(seed.completed.len());
            for mut candidate in seed.completed {
                if let Some(row) = decisions.get(&candidate.target) {
                    match row.decision {
                        DeclarationAccessDecision::Denied => continue,
                        DeclarationAccessDecision::Unknown => {
                            candidate.definitive_cutoff = false;
                            let reason = row
                                .activation_reason
                                .expect("uncertain candidate admission supplies its normal reason");
                            candidate.path = candidate.path.with_additional_completion(
                                &ResolutionCompletion::incomplete([
                                    ResolutionIncompleteReason::UnsupportedSemantic(reason),
                                ]),
                            );
                        }
                        _ => {}
                    }
                }

                match access.qualify_path(reference, &mut candidate.path)? {
                    Some(true) => retained.push(candidate),
                    Some(false) => {}
                    None => {
                        cancelled = true;
                        retained.push(candidate);
                    }
                }
            }
            seed.completed = retained;
            let mut retained = Vec::with_capacity(seed.terminals.len());
            for terminal in seed.terminals {
                let mut path = terminal.path().clone();
                match access.qualify_path(reference, &mut path)? {
                    Some(true) => retained.push(super::engine::IncompleteTerminalPath::new(path)),
                    Some(false) => {}
                    None => {
                        cancelled = true;
                        retained.push(terminal);
                    }
                }
            }
            seed.terminals = retained;
        }
        let answer = if let Some(allowed) = allowed_targets {
            assert!(
                access.is_none(),
                "receiver overlay access is refined after selection"
            );
            super::engine::select_paths_with_lazy_candidate_filter_using_rules(
                reference,
                seed.completed,
                seed.terminals,
                completion,
                observed_completion,
                selection_rules,
                cancellation,
                &mut |_, targets| {
                    Ok(Some(
                        targets
                            .iter()
                            .copied()
                            .filter(|target| !allowed.contains(target))
                            .collect(),
                    ))
                },
            )?
        } else if let Some(access) = access {
            super::engine::select_paths_with_lazy_access_using_rules(
                reference,
                seed.completed,
                seed.terminals,
                completion,
                observed_completion,
                selection_rules,
                cancellation,
                &mut |reference, definitions| access.lookup(reference, definitions),
            )?
        } else {
            super::engine::select_paths_with_rules(
                reference,
                &seed.completed,
                &seed.terminals,
                completion,
                observed_completion,
                selection_rules,
                cancellation,
            )
        };
        debug_assert!(
            !completion_cancelled
                || matches!(
                    answer.completion(),
                    ResolutionCompletion::Incomplete(reasons)
                        if reasons.contains(&ResolutionIncompleteReason::Cancelled)
                ),
            "an observed seed cancellation must reach the selector fallback"
        );
        cancelled |= completion_cancelled;
        cancelled |= batch_completion.include(answer.completion(), cancellation, completion_work);
        answers.push(BatchedReferenceAnswer::new(seed.reference, answer));
    }
    let (answers, ordering_cancelled) =
        canonicalize_batch_answers(answers, cancellation, completion_work);
    cancelled |= ordering_cancelled | cancellation.is_cancelled();
    let (completion, completion_cancelled) = batch_completion.finish(cancellation, completion_work);
    cancelled |= completion_cancelled | cancellation.is_cancelled();
    let answer = ReferenceBatchAnswer::new(answers.into_boxed_slice(), completion, metrics);
    Ok(if cancelled {
        mark_batch_cancelled(answer, cancellation, completion_work)
    } else {
        answer
    })
}

fn finish_seed_completions(
    completion: BatchCompletionLedger,
    observed_completion: CancellationEvidenceLedger,
    force_cancelled: bool,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> (ResolutionCompletion, ResolutionCompletion, bool) {
    let (completion, completion_cancelled) = completion.finish_semantic(cancellation, work);
    let (observed_completion, observed_cancelled) =
        observed_completion.finish(force_cancelled || completion_cancelled, cancellation, work);
    let cancelled = force_cancelled
        || completion_cancelled
        || observed_cancelled
        || cancellation.is_cancelled();
    (completion, observed_completion, cancelled)
}

fn canonicalize_batch_answers(
    answers: Vec<BatchedReferenceAnswer>,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> (Vec<BatchedReferenceAnswer>, bool) {
    let mut cancelled = cancellation.is_cancelled();
    let mut canonical = BTreeMap::new();
    for answer in answers {
        cancelled |= poll_reverse_completion(cancellation, work);
        let reference = answer.reference();
        assert!(
            canonical.insert(reference, answer).is_none(),
            "a seeded batch cannot contain duplicate reference {reference:?}"
        );
    }
    let mut answers = Vec::with_capacity(canonical.len());
    while let Some((_, answer)) = canonical.pop_first() {
        cancelled |= poll_reverse_completion(cancellation, work);
        answers.push(answer);
    }
    (answers, cancelled | cancellation.is_cancelled())
}

fn mark_batch_cancelled(
    answer: ReferenceBatchAnswer,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> ReferenceBatchAnswer {
    let (entries, answer_completion, metrics) = answer.into_parts();
    let mut answers = Vec::with_capacity(entries.len());
    for entry in entries.into_vec() {
        let (reference, entry_answer) = entry.into_parts();
        let _ = poll_reverse_completion(cancellation, work);
        let (targets, witnesses, completion) = entry_answer.into_parts();
        let mut cancelled_completion = BatchCompletionLedger::default();
        let _ = cancelled_completion.include(&completion, cancellation, work);
        cancelled_completion.include_reason(ResolutionIncompleteReason::Cancelled);
        let (completion, _) = cancelled_completion.finish(cancellation, work);
        answers.push(BatchedReferenceAnswer::new(
            reference,
            ResolutionAnswer::new(targets, witnesses, completion).with_lexical_choice_coverage(
                super::model::LexicalChoiceCoverage::Unknown(Box::new([
                    ResolutionIncompleteReason::Cancelled,
                ])),
            ),
        ));
    }
    let mut cancelled_completion = BatchCompletionLedger::default();
    let _ = cancelled_completion.include(&answer_completion, cancellation, work);
    cancelled_completion.include_reason(ResolutionIncompleteReason::Cancelled);
    let (completion, _) = cancelled_completion.finish(cancellation, work);
    ReferenceBatchAnswer::new(answers.into_boxed_slice(), completion, metrics)
}

fn cancelled_seeded_answers(
    requests: &[SeededReferenceRequest],
    metrics: ResolutionBatchMetrics,
    cancellation: &CancellationToken,
) -> ReferenceBatchAnswer {
    let mut work = 0_usize;
    let prepared = requests
        .iter()
        .map(|request| prepare_seed_for_batch(request, cancellation, &mut work).0)
        .collect();
    cancelled_prepared_seed_answers(prepared, metrics, cancellation, &mut work)
}

fn prepare_seed_for_batch(
    request: &SeededReferenceRequest,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> (PreparedSeed, bool) {
    let mut completion = BatchCompletionLedger::default();
    let mut cancelled = completion.include(request.seed().completion(), cancellation, work);
    let mut observed_completion = CancellationEvidenceLedger::default();
    for alternative in request.alternatives() {
        cancelled |=
            observed_completion.include(alternative.path().completion(), cancellation, work);
    }
    (
        PreparedSeed {
            reference: request.seed().reference(),
            completion,
            observed_completion,
        },
        cancelled,
    )
}

fn cancelled_prepared_seed_answers(
    prepared: Vec<PreparedSeed>,
    metrics: ResolutionBatchMetrics,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> ReferenceBatchAnswer {
    let mut batch_completion = BatchCompletionLedger::default();
    let mut answers = Vec::with_capacity(prepared.len());
    for seed in prepared {
        let (request_completion, observed_completion, _) = finish_seed_completions(
            seed.completion,
            seed.observed_completion,
            true,
            cancellation,
            work,
        );
        let mut cancelled_evidence = CancellationEvidenceLedger::default();
        let _ = cancelled_evidence.include(&request_completion, cancellation, work);
        let _ = cancelled_evidence.include(&observed_completion, cancellation, work);
        let (request_completion, _) = cancelled_evidence.finish(true, cancellation, work);
        let _ = batch_completion.include(&request_completion, cancellation, work);
        answers.push(BatchedReferenceAnswer::new(
            seed.reference,
            empty_answer(request_completion),
        ));
    }
    let (answers, _) = canonicalize_batch_answers(answers, cancellation, work);
    let (completion, _) = batch_completion.finish(cancellation, work);
    ReferenceBatchAnswer::new(answers.into_boxed_slice(), completion, metrics)
}

fn empty_answer(completion: ResolutionCompletion) -> ResolutionAnswer {
    ResolutionAnswer::new(Vec::new(), Vec::new(), completion)
}

fn finish_cancelled_reference_search_completion(
    completion: BatchCompletionLedger,
    mut returned_evidence: CancellationEvidenceLedger,
    cancellation: &CancellationToken,
    work: &mut usize,
) -> ResolutionCompletion {
    let (semantic, _) = completion.finish_semantic(cancellation, work);
    returned_evidence.include(&semantic, cancellation, work);
    returned_evidence.finish(true, cancellation, work).0
}

/// Materialize a complete selected lexical proof without inventing a source
/// declaration. Both forward paths and terminal demand roots use this selector.
pub(super) fn selected_universe_binding(
    source: &(impl BatchResolutionFragmentSource + ?Sized),
    language: brokk_bifrost_core::analyzer::Language,
    reference: SemanticId,
    cancellation: &CancellationToken,
) -> StoreResult<Option<ResolutionAnswer>> {
    if !super::universe::requires_selected_scope(language) {
        return Ok(None);
    }
    let Some(selected) = source.selected_universe_entry(reference, cancellation)? else {
        return Ok(None);
    };
    let Some(target) = source.intern_shared_name_digest(
        super::universe::identity_digest(selected.entry),
        cancellation,
    )?
    else {
        return Ok(None);
    };
    Ok((!cancellation.is_cancelled())
        .then(|| ResolutionAnswer::new(vec![target], Vec::new(), selected.completion)))
}

#[cfg(test)]
mod tests {
    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;

    use crate::resolution::test_support::{fragment, node, semantic};
    use std::cell::{Cell, RefCell};

    use super::super::engine::{PreloadedFragment, PreloadedFragmentSource};
    use super::super::model::{
        BindingNodeId, BindingNodeKind, PrecedenceStep, ResolutionSlotValue, ResolutionTypeRef,
        StackPattern, StackVariableId, TypeTransferValueTransform, WitnessStep,
    };
    use super::super::partial_path_id_for_test as path_id;
    use super::super::runtime_type_for_test as runtime_type;
    use super::*;
    use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
        ReceiverAnalysisBudget, ReceiverAnalysisWork, ReceiverBudgetLimit,
    };
    use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

    /// One seeded alternative's derivation key, from a label. A seeded key
    /// names no mount and no catalog entry, so a fixture only needs two
    /// labels to give two keys.
    fn derivation_key(value: &str) -> DerivationKey {
        let mut hasher = CanonicalHasher::new(b"bifrost-fixture-derivation-key:v1");
        hasher.field("label", value.as_bytes());
        DerivationKey::new(hasher.finish())
    }

    fn seeded_partial_path(key: DerivationKey, path: PartialPath) -> SeededPartialPath {
        SeededPartialPath::new_with_poll(key, path, &mut || false)
            .expect("live test seeded-path construction completes")
    }

    fn seeded_reference_request(
        seed: ReferenceSeed,
        alternatives: impl IntoIterator<Item = SeededPartialPath>,
    ) -> SeededReferenceRequest {
        SeededReferenceRequest::new_with_poll(seed, alternatives, &mut || false)
            .expect("live test seeded-request construction completes")
    }

    fn endpoint(node: BindingNodeId) -> EndpointSignature {
        EndpointSignature::new(
            node,
            StackPattern::closed(Vec::new()),
            StackPattern::closed(Vec::new()),
        )
    }

    fn symbol_endpoint(
        node: BindingNodeId,
        symbols: impl Into<Box<[SemanticId]>>,
    ) -> EndpointSignature {
        EndpointSignature::new(
            node,
            StackPattern::closed(symbols),
            StackPattern::closed(Vec::new()),
        )
    }

    fn open_symbol_endpoint(
        node: BindingNodeId,
        symbols: impl Into<Box<[SemanticId]>>,
        tail: &str,
    ) -> EndpointSignature {
        EndpointSignature::new(
            node,
            StackPattern::open(symbols, StackVariableId::for_test(tail)),
            StackPattern::closed(Vec::new()),
        )
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#5076: alpha-renamed binder numbers entered reverse-frontier keys")]
    fn reverse_frontier_keys_follow_alpha_normalized_binder_relationships() {
        use super::super::model::PartialScopedSymbol;
        let boundary = node("alpha-frontier-boundary");
        let name = semantic("alpha-frontier-name");
        let make = |first, second, shared| {
            let start = EndpointSignature::new_scoped(
                boundary,
                StackPattern::closed([
                    PartialScopedSymbol::scoped(name, StackPattern::open([], first)),
                    PartialScopedSymbol::scoped(name, StackPattern::open([], second)),
                ]),
                StackPattern::open([], if shared { first } else { second }),
            );
            PartialPath::new(
                start,
                endpoint(boundary),
                [],
                [],
                ResolutionCompletion::Complete,
            )
        };
        // The second path allocates its binders in the opposite numeric order.
        let left = make(
            StackVariableId::operation_local(10),
            StackVariableId::operation_local(11),
            true,
        );
        let renamed = make(
            StackVariableId::operation_local(91),
            StackVariableId::operation_local(80),
            true,
        );
        let different = make(
            StackVariableId::operation_local(91),
            StackVariableId::operation_local(80),
            false,
        );
        let key = |path: &PartialPath| {
            reverse_frontier_key_with_poll(0, path.start(), &mut || false).unwrap()
        };
        assert_eq!(key(&left), key(&renamed));
        assert_ne!(key(&left), key(&different));
    }

    fn path(
        start: BindingNodeId,
        end: BindingNodeId,
        completion: ResolutionCompletion,
    ) -> PartialPath {
        PartialPath::new(
            endpoint(start),
            endpoint(end),
            Vec::new(),
            [WitnessStep::Node(end)],
            completion,
        )
    }

    fn ranked_path(
        start: BindingNodeId,
        end: BindingNodeId,
        choice: SemanticId,
        tier: PrecedenceTier,
    ) -> PartialPath {
        PartialPath::new(
            endpoint(start),
            endpoint(end),
            [PrecedenceStep {
                tier,
                ordinal: 0,
                semantic: choice,
            }],
            [WitnessStep::Node(end)],
            ResolutionCompletion::Complete,
        )
    }

    struct SharedFixture {
        source: PreloadedFragmentSource,
        first_fragment: BindingFragmentId,
        first_reference: SemanticId,
        second_reference: SemanticId,
        third_reference: SemanticId,
        target: SemanticId,
        first_node: BindingNodeId,
        target_node: BindingNodeId,
        first_entry: CandidatePathIdentity,
        shared_exit: CandidatePathIdentity,
    }

    fn shared_fixture(reverse_rows: bool) -> SharedFixture {
        let first_fragment = fragment("batch-fragment-a");
        let second_fragment = fragment("batch-fragment-b");
        let first_reference = semantic("batch-reference-a");
        let second_reference = semantic("batch-reference-b");
        let third_reference = semantic("batch-reference-c");
        let target = semantic("batch-target");
        let first_node = node("batch-reference-node-a");
        let second_node = node("batch-reference-node-b");
        let third_node = node("batch-reference-node-c");
        let seam = node("batch-shared-seam");
        let target_node = node("batch-target-node");
        let first_entry_id = path_id("batch-entry-a");
        let second_entry_id = path_id("batch-entry-b");
        let third_entry_id = path_id("batch-entry-c");
        let shared_exit_id = path_id("batch-shared-exit");

        let mut first_paths = vec![
            (
                first_entry_id,
                path(first_node, seam, ResolutionCompletion::Complete),
            ),
            (
                second_entry_id,
                path(second_node, seam, ResolutionCompletion::Complete),
            ),
        ];
        let mut second_paths = vec![
            (
                third_entry_id,
                path(third_node, target_node, ResolutionCompletion::Complete),
            ),
            (
                shared_exit_id,
                path(seam, target_node, ResolutionCompletion::Complete),
            ),
        ];
        if reverse_rows {
            first_paths.reverse();
            second_paths.reverse();
        }
        let mut fragments = vec![
            PreloadedFragment::new(
                first_fragment,
                [
                    (first_node, BindingNodeKind::Reference(first_reference)),
                    (second_node, BindingNodeKind::Reference(second_reference)),
                ],
                first_paths,
            ),
            PreloadedFragment::new(
                second_fragment,
                [
                    (third_node, BindingNodeKind::Reference(third_reference)),
                    (target_node, BindingNodeKind::Definition(target)),
                ],
                second_paths,
            ),
        ];
        if reverse_rows {
            fragments.reverse();
        }
        SharedFixture {
            source: PreloadedFragmentSource::from_fragments_with_boundaries([seam], fragments),
            first_fragment,
            first_reference,
            second_reference,
            third_reference,
            target,
            first_node,
            target_node,
            first_entry: CandidatePathIdentity::new(first_fragment, first_entry_id),
            shared_exit: CandidatePathIdentity::new(second_fragment, shared_exit_id),
        }
    }

    struct SeededFixture {
        source: PreloadedFragmentSource,
        owner: BindingFragmentId,
        reference: SemanticId,
        reference_node: BindingNodeId,
        first_owner: BindingNodeId,
        second_owner: BindingNodeId,
        first_target: SemanticId,
        second_target: SemanticId,
    }

    fn seeded_fixture(second_tier: PrecedenceTier) -> SeededFixture {
        let owner = fragment("seeded-fragment");
        let reference = semantic("seeded-reference");
        let first_target = semantic("seeded-first-target");
        let second_target = semantic("seeded-second-target");
        let choice = semantic("seeded-owner-choice");
        let reference_node = node("seeded-reference-node");
        let first_owner = node("seeded-first-owner");
        let second_owner = node("seeded-second-owner");
        let first_target_node = node("seeded-first-target-node");
        let second_target_node = node("seeded-second-target-node");
        let source = PreloadedFragmentSource::from_fragments_with_boundaries(
            [first_owner, second_owner],
            [PreloadedFragment::new(
                owner,
                [
                    (reference_node, BindingNodeKind::Reference(reference)),
                    (first_target_node, BindingNodeKind::Definition(first_target)),
                    (
                        second_target_node,
                        BindingNodeKind::Definition(second_target),
                    ),
                ],
                [
                    (
                        path_id("seeded-first-candidate"),
                        ranked_path(
                            first_owner,
                            first_target_node,
                            choice,
                            PrecedenceTier::LexicalBinding,
                        ),
                    ),
                    (
                        path_id("seeded-second-candidate"),
                        ranked_path(second_owner, second_target_node, choice, second_tier),
                    ),
                ],
            )],
        );
        SeededFixture {
            source,
            owner,
            reference,
            reference_node,
            first_owner,
            second_owner,
            first_target,
            second_target,
        }
    }

    fn seeded_alternatives(fixture: &SeededFixture) -> [SeededPartialPath; 2] {
        [
            seeded_partial_path(
                derivation_key("seeded-first-owner-alternative"),
                path(
                    fixture.reference_node,
                    fixture.first_owner,
                    ResolutionCompletion::Complete,
                ),
            ),
            seeded_partial_path(
                derivation_key("seeded-second-owner-alternative"),
                path(
                    fixture.reference_node,
                    fixture.second_owner,
                    ResolutionCompletion::Complete,
                ),
            ),
        ]
    }

    fn collect_reference_batches(
        source: &PreloadedFragmentSource,
        maximum_batch_size: usize,
    ) -> (Vec<BatchedReferenceAnswer>, ResolutionBatchSummary) {
        let mut answers = Vec::new();
        let summary = BatchResolutionEngine::new(source)
            .stream_all_reference_batches(
                maximum_batch_size,
                &CancellationToken::new(),
                &mut |batch| {
                    answers.extend_from_slice(batch.answers());
                    Ok(())
                },
            )
            .expect("preloaded batch source is infallible");
        answers.sort_unstable_by_key(BatchedReferenceAnswer::reference);
        assert!(
            answers
                .windows(2)
                .all(|pair| pair[0].reference() != pair[1].reference()),
            "preloaded reference enumeration is globally unique"
        );
        (answers, summary)
    }

    fn reference_seed(source: &PreloadedFragmentSource, query: ResolutionQuery) -> ReferenceSeed {
        source
            .reference_seed(query, &CancellationToken::new())
            .expect("preloaded seed lookup is infallible")
            .expect("fixture reference has a seed")
    }

    #[test]
    #[hardwon("#9002: the bulk seed path dropped language and prefix")]
    fn bulk_jvm_seeds_match_point_lookup_and_keep_continuation_target() {
        use brokk_bifrost_core::analyzer::Language;

        let owner = fragment("bulk-jvm-prefix-fragment");
        let head = semantic("bulk-jvm-head");
        let continuation = semantic("bulk-jvm-continuation");
        let unpublished = semantic("bulk-jvm-unpublished");
        let missing = semantic("bulk-jvm-missing");
        let target = semantic("bulk-jvm-target");
        let head_node = node("bulk-jvm-head-node");
        let continuation_node = node("bulk-jvm-continuation-node");
        let unpublished_node = node("bulk-jvm-unpublished-node");
        let target_node = node("bulk-jvm-target-node");
        let source = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            owner,
            [
                (head_node, BindingNodeKind::Reference(head)),
                (continuation_node, BindingNodeKind::Reference(continuation)),
                (unpublished_node, BindingNodeKind::Reference(unpublished)),
                (target_node, BindingNodeKind::Definition(target)),
            ],
            [(
                path_id("bulk-jvm-continuation-path"),
                path(
                    continuation_node,
                    target_node,
                    ResolutionCompletion::Complete,
                ),
            )],
        )
        .with_reference_seed_data(vec![
            (head, Language::Java, Some(None)),
            (continuation, Language::Java, Some(Some(head))),
            (unpublished, Language::Java, None),
        ])]);

        let cancellation = CancellationToken::new();
        let mut bulk_seeds = Vec::new();
        source
            .visit_reference_seed_batches(2, &cancellation, &mut |batch| {
                bulk_seeds.extend_from_slice(batch.seeds());
                Ok(true)
            })
            .expect("preloaded bulk seed read is infallible");
        assert_eq!(bulk_seeds.len(), 3);
        for seed in &bulk_seeds {
            assert_eq!(
                seed,
                &reference_seed(&source, ResolutionQuery::new(seed.reference())),
                "bulk and point seeds must agree on source metadata and completion"
            );
            assert_eq!(seed.language(), Language::Java);
        }
        assert_eq!(
            bulk_seeds
                .iter()
                .find(|seed| seed.reference() == head)
                .unwrap()
                .prefix_reference(),
            Some(None),
        );
        assert_eq!(
            bulk_seeds
                .iter()
                .find(|seed| seed.reference() == continuation)
                .unwrap()
                .prefix_reference(),
            Some(Some(head)),
        );
        assert_eq!(
            bulk_seeds
                .iter()
                .find(|seed| seed.reference() == unpublished)
                .unwrap()
                .prefix_reference(),
            None,
        );
        assert!(
            source
                .reference_seed(ResolutionQuery::new(missing), &cancellation)
                .unwrap()
                .is_none()
        );
        let (answers, _) = collect_reference_batches(&source, 2);
        assert_eq!(
            answers
                .iter()
                .find(|item| item.reference() == continuation)
                .unwrap()
                .answer()
                .targets(),
            &[target],
        );
    }

    #[cfg(test)]
    #[test]
    fn seeded_answer_is_invariant_to_alternative_order() {
        let fixture = seeded_fixture(PrecedenceTier::ExplicitImport);
        let seed = reference_seed(&fixture.source, ResolutionQuery::new(fixture.reference));
        let forward = seeded_reference_request(seed.clone(), seeded_alternatives(&fixture));
        let mut reversed = seeded_alternatives(&fixture);
        reversed.reverse();
        let reversed = seeded_reference_request(seed, reversed);
        let engine = BatchResolutionEngine::new(&fixture.source);

        let forward = engine
            .resolve_seeded_reference(&forward, &CancellationToken::new())
            .expect("preloaded seeded lookup is infallible");
        let reversed = engine
            .resolve_seeded_reference(&reversed, &CancellationToken::new())
            .expect("preloaded seeded lookup is infallible");

        assert_eq!(reversed, forward);
    }

    #[cfg(test)]
    #[test]
    fn forward_and_reverse_matching_are_distinct_fragment_major_queries() {
        let fixture = shared_fixture(false);
        let cancellation = CancellationToken::new();
        let forward = fixture
            .source
            .match_forward_candidates(
                &[BatchCandidateRequest::new(0, endpoint(fixture.first_node))],
                &cancellation,
            )
            .expect("preloaded forward match is infallible");
        let reverse = fixture
            .source
            .match_reverse_candidates(
                &[BatchCandidateRequest::new(0, endpoint(fixture.target_node))],
                &cancellation,
            )
            .expect("preloaded reverse match is infallible");

        assert_eq!(forward.matches()[0].candidate(), fixture.first_entry);
        assert!(
            reverse
                .matches()
                .iter()
                .any(|matched| matched.candidate() == fixture.shared_exit)
        );
        assert!(!reverse.matches().contains(&forward.matches()[0]));
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TestFault {
        None,
        CancelOnReferenceSeedWithGap,
        CancelFirstReferenceSeedWithNoncanonicalGap,
        ReferenceSeedWithCancelledEvidence,
        CancelOnHydration,
        FailOnForwardMatch,
        FailOnSecondForwardMatch,
        FailOnSecondReverseMatch,
        EnumerationGapWithoutSeeds,
        EmptyForwardMatchWithGap,
        CancelOnForwardMatchWithGap,
        ForwardMatchWithGap,
        EmptyReverseMatchWithGap,
        CancelOnReverseMatchWithGap,
        ReverseMatchWithGap,
        ReverseMatchWithCancelledEvidence,
        EmptyTypeTransferWithGap,
        MissingReverseSeed,
        WrongReverseSeedSemantic,
        WrongReverseSeedNode,
        ReverseSeedOrder,
        CancelOnReverseSeedIssueWithGap,
        CancelAfterMemberScopeClassification,
        CancelAfterFirstForwardMatchPage,
        CancelAfterFirstReverseMatchPage,
        ReverseForwardCandidateStream,
        ReverseReverseCandidateStream,
        DuplicateForwardCandidate,
        DuplicateReverseCandidate,
    }

    #[test]
    #[hardwon("#5658: non-opted-in universe requests must not call an uncounted proof hook")]
    fn default_language_does_not_call_selected_universe_hook() {
        let inner = PreloadedFragmentSource::from_fragments([]);
        let source = FaultingSource::new(&inner, TestFault::None);
        for language in [
            brokk_bifrost_core::analyzer::Language::Rust,
            brokk_bifrost_core::analyzer::Language::Go,
            brokk_bifrost_core::analyzer::Language::Java,
            brokk_bifrost_core::analyzer::Language::Kotlin,
            brokk_bifrost_core::analyzer::Language::Scala,
        ] {
            assert!(
                selected_universe_binding(
                    &source,
                    language,
                    semantic("universe-no-call"),
                    &CancellationToken::new()
                )
                .unwrap()
                .is_none()
            );
        }
    }

    struct FaultingSource<'a> {
        inner: &'a PreloadedFragmentSource,
        fault: TestFault,
        forward_matches: Cell<usize>,
        reverse_matches: Cell<usize>,
        reference_seeds: Cell<usize>,
        reverse_seed_batches: Cell<usize>,
        reverse_seed_batch_sizes: RefCell<Vec<usize>>,
        reverse_seed_requests: RefCell<Vec<ReverseReferenceSeedRequest>>,
        hydrated_candidates: RefCell<Vec<CandidatePathIdentity>>,
        classified_batch_sizes: RefCell<Vec<usize>>,
        forward_match_batch_sizes: RefCell<Vec<usize>>,
        reverse_match_batch_sizes: RefCell<Vec<usize>>,
        forward_match_output_page_sizes: RefCell<Vec<usize>>,
        reverse_match_output_page_sizes: RefCell<Vec<usize>>,
        hydration_batch_sizes: RefCell<Vec<usize>>,
    }

    impl<'a> FaultingSource<'a> {
        fn new(inner: &'a PreloadedFragmentSource, fault: TestFault) -> Self {
            Self {
                inner,
                fault,
                forward_matches: Cell::new(0),
                reverse_matches: Cell::new(0),
                reference_seeds: Cell::new(0),
                reverse_seed_batches: Cell::new(0),
                reverse_seed_batch_sizes: RefCell::new(Vec::new()),
                reverse_seed_requests: RefCell::new(Vec::new()),
                hydrated_candidates: RefCell::new(Vec::new()),
                classified_batch_sizes: RefCell::new(Vec::new()),
                forward_match_batch_sizes: RefCell::new(Vec::new()),
                reverse_match_batch_sizes: RefCell::new(Vec::new()),
                forward_match_output_page_sizes: RefCell::new(Vec::new()),
                reverse_match_output_page_sizes: RefCell::new(Vec::new()),
                hydration_batch_sizes: RefCell::new(Vec::new()),
            }
        }
    }

    impl BatchResolutionFragmentSource for FaultingSource<'_> {
        fn jvm_selected_root_presence(
            &self,
            _root_fqn: &str,
            _cancellation: &CancellationToken,
        ) -> StoreResult<JvmSelectedRootPresence> {
            Ok(JvmSelectedRootPresence::NotReady)
        }
        fn selected_universe_entry(
            &self,
            _reference: SemanticId,
            _cancellation: &CancellationToken,
        ) -> StoreResult<Option<SelectedUniverseEntry>> {
            panic!("a non-opted-in request must not call the selected universe hook")
        }

        fn selection_authority(&self) -> Option<SeedReadAuthority> {
            None
        }

        fn reference_seed(
            &self,
            query: ResolutionQuery,
            cancellation: &CancellationToken,
        ) -> StoreResult<Option<ReferenceSeed>> {
            self.reference_seeds.set(self.reference_seeds.get() + 1);
            let seed = self.inner.reference_seed(query, cancellation)?;
            if self.fault == TestFault::CancelOnReferenceSeedWithGap {
                let seed = seed.map(|seed| {
                    ReferenceSeed::new(
                        seed.fragment(),
                        seed.query(),
                        seed.node(),
                        seed.completion()
                            .combine(&ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                                    "cancelled-reference-seed-gap",
                                )),
                            ])),
                    )
                });
                cancellation.cancel();
                return Ok(seed);
            }
            if self.fault == TestFault::CancelFirstReferenceSeedWithNoncanonicalGap
                && self.reference_seeds.get() == 1
            {
                let high = ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                    "plural-reference-seed-noncanonical-high",
                ));
                let low = ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                    "plural-reference-seed-noncanonical-low",
                ));
                let seed = seed.map(|seed| {
                    ReferenceSeed::new(
                        seed.fragment(),
                        seed.query(),
                        seed.node(),
                        ResolutionCompletion::Incomplete(
                            vec![high, low, high].into_boxed_slice().into(),
                        ),
                    )
                });
                cancellation.cancel();
                return Ok(seed);
            }
            if self.fault == TestFault::ReferenceSeedWithCancelledEvidence {
                return Ok(seed.map(|seed| {
                    ReferenceSeed::new(
                        seed.fragment(),
                        seed.query(),
                        seed.node(),
                        seed.completion()
                            .combine(&ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                                    "returned-cancelled-reference-seed-gap",
                                )),
                                ResolutionIncompleteReason::Cancelled,
                            ])),
                    )
                }));
            }
            Ok(seed)
        }

        fn lookup_definition_node(
            &self,
            definition: SemanticId,
            cancellation: &CancellationToken,
        ) -> StoreResult<Option<BindingNodeId>> {
            self.inner.lookup_definition_node(definition, cancellation)
        }

        fn issue_reverse_reference_seeds(
            &self,
            requests: &[ReverseReferenceSeedRequest],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<ReferenceSeed>> {
            self.reverse_seed_batches
                .set(self.reverse_seed_batches.get() + 1);
            self.reverse_seed_batch_sizes
                .borrow_mut()
                .push(requests.len());
            self.reverse_seed_requests
                .borrow_mut()
                .extend_from_slice(requests);
            let mut seeds = self
                .inner
                .issue_reverse_reference_seeds(requests, cancellation)?;
            match self.fault {
                TestFault::MissingReverseSeed => {
                    seeds.pop();
                }
                TestFault::WrongReverseSeedSemantic if !seeds.is_empty() => {
                    let fragment = seeds[0].fragment();
                    let node = seeds[0].node();
                    let completion = seeds[0].completion().clone();
                    seeds[0] = ReferenceSeed::new(
                        fragment,
                        ResolutionQuery::new(semantic("wrong-issued-reference")),
                        node,
                        completion,
                    );
                }
                TestFault::WrongReverseSeedNode if !seeds.is_empty() => {
                    let fragment = seeds[0].fragment();
                    let query = seeds[0].query();
                    let completion = seeds[0].completion().clone();
                    seeds[0] = ReferenceSeed::new(
                        fragment,
                        query,
                        node("wrong-issued-reference-node"),
                        completion,
                    );
                }
                TestFault::ReverseSeedOrder => seeds.reverse(),
                _ => {}
            }
            if self.fault == TestFault::CancelOnReverseSeedIssueWithGap {
                for seed in &mut seeds {
                    *seed = ReferenceSeed::new(
                        seed.fragment(),
                        seed.query(),
                        seed.node(),
                        seed.completion()
                            .combine(&ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                                    "cancelled-reverse-seed-gap",
                                )),
                            ])),
                    );
                }
                cancellation.cancel();
            }
            Ok(seeds)
        }

        fn visit_reference_seed_batches(
            &self,
            maximum_batch_size: usize,
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
        ) -> StoreResult<ResolutionCompletion> {
            if self.fault == TestFault::EnumerationGapWithoutSeeds {
                return Ok(ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                        "enumeration-coverage-gap",
                    )),
                ]));
            }
            self.inner
                .visit_reference_seed_batches(maximum_batch_size, cancellation, visitor)
        }

        fn scope_owners_for_heads(
            &self,
            heads: &[BindingNodeId],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<super::super::typed_fact_lowering::LoweredMemberScopeProperty>>
        {
            self.inner.scope_owners_for_heads(heads, cancellation)
        }

        fn classify_endpoint_nodes(
            &self,
            nodes: &[BindingNodeId],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<BatchEndpointClassification>> {
            self.classified_batch_sizes.borrow_mut().push(nodes.len());
            let classified = self.inner.classify_endpoint_nodes(nodes, cancellation)?;
            if self.fault == TestFault::CancelAfterMemberScopeClassification
                && classified
                    .iter()
                    .any(|row| row.member_scope_owner().is_some())
            {
                cancellation.cancel();
            }
            Ok(classified)
        }

        fn match_forward_candidates(
            &self,
            requests: &[BatchCandidateRequest],
            cancellation: &CancellationToken,
        ) -> StoreResult<BatchCandidateOutcome> {
            let call = self.forward_matches.get() + 1;
            self.forward_matches.set(call);
            self.forward_match_batch_sizes
                .borrow_mut()
                .push(requests.len());
            if self.fault == TestFault::FailOnForwardMatch {
                return Err(StoreError::new("injected seeded source failure"));
            }
            if self.fault == TestFault::FailOnSecondForwardMatch && call == 2 {
                return Err(StoreError::new("injected second-level source failure"));
            }
            if matches!(
                self.fault,
                TestFault::EmptyForwardMatchWithGap | TestFault::CancelOnForwardMatchWithGap
            ) {
                let completion = ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                        "candidate-coverage-gap",
                    )),
                ]);
                if self.fault == TestFault::CancelOnForwardMatchWithGap {
                    cancellation.cancel();
                }
                return Ok(BatchCandidateOutcome::new(
                    requests.len(),
                    Vec::new(),
                    ResolutionCompletion::Complete,
                    std::iter::repeat_n(completion, requests.len()),
                ));
            }
            let outcome = self
                .inner
                .match_forward_candidates(requests, cancellation)?;
            if self.fault == TestFault::ForwardMatchWithGap {
                let gap = ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                        "candidate-sibling-gap",
                    )),
                ]);
                let (matches, unconditional_completion, branch_completions) = outcome.into_parts();
                return Ok(BatchCandidateOutcome::new(
                    requests.len(),
                    matches,
                    unconditional_completion,
                    branch_completions
                        .into_vec()
                        .into_iter()
                        .map(|completion| completion.combine(&gap)),
                ));
            }
            Ok(outcome)
        }

        fn match_reverse_candidates(
            &self,
            requests: &[BatchCandidateRequest],
            cancellation: &CancellationToken,
        ) -> StoreResult<BatchCandidateOutcome> {
            let call = self.reverse_matches.get() + 1;
            self.reverse_matches.set(call);
            self.reverse_match_batch_sizes
                .borrow_mut()
                .push(requests.len());
            if self.fault == TestFault::FailOnSecondReverseMatch && call == 2 {
                return Err(StoreError::new(
                    "injected second-level reverse source failure",
                ));
            }
            if matches!(
                self.fault,
                TestFault::EmptyReverseMatchWithGap | TestFault::CancelOnReverseMatchWithGap
            ) {
                let completion = ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                        "reverse-candidate-coverage-gap",
                    )),
                ]);
                if self.fault == TestFault::CancelOnReverseMatchWithGap {
                    cancellation.cancel();
                }
                return Ok(BatchCandidateOutcome::new(
                    requests.len(),
                    Vec::new(),
                    ResolutionCompletion::Complete,
                    std::iter::repeat_n(completion, requests.len()),
                ));
            }
            let outcome = self
                .inner
                .match_reverse_candidates(requests, cancellation)?;
            if self.fault == TestFault::ReverseMatchWithCancelledEvidence {
                let (matches, _, branch_completions) = outcome.into_parts();
                return Ok(BatchCandidateOutcome::new(
                    requests.len(),
                    matches,
                    cancelled_completion(),
                    branch_completions,
                ));
            }
            if self.fault == TestFault::ReverseMatchWithGap {
                let gap = ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                        "reverse-candidate-sibling-gap",
                    )),
                ]);
                let (matches, unconditional_completion, branch_completions) = outcome.into_parts();
                return Ok(BatchCandidateOutcome::new(
                    requests.len(),
                    matches,
                    unconditional_completion,
                    branch_completions
                        .into_vec()
                        .into_iter()
                        .map(|completion| completion.combine(&gap)),
                ));
            }
            Ok(outcome)
        }

        fn visit_forward_candidate_match_pages(
            &self,
            requests: &[BatchCandidateRequest],
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
        ) -> StoreResult<BatchCandidateCompletionOutcome> {
            if matches!(
                self.fault,
                TestFault::ReverseForwardCandidateStream | TestFault::DuplicateForwardCandidate
            ) {
                self.forward_matches.set(self.forward_matches.get() + 1);
                self.forward_match_batch_sizes
                    .borrow_mut()
                    .push(requests.len());
                let mut rows = Vec::new();
                let outcome = self.inner.visit_forward_candidate_match_pages(
                    requests,
                    cancellation,
                    &mut |page| {
                        rows.extend_from_slice(page);
                        Ok(true)
                    },
                )?;
                if self.fault == TestFault::ReverseForwardCandidateStream {
                    rows.reverse();
                } else if let Some(&first) = rows.first() {
                    rows.push(first);
                }
                for page in rows.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
                    self.forward_match_output_page_sizes
                        .borrow_mut()
                        .push(page.len());
                    if !visitor(page)? {
                        break;
                    }
                }
                return Ok(outcome);
            }
            if self.fault == TestFault::CancelAfterFirstForwardMatchPage {
                self.forward_matches.set(self.forward_matches.get() + 1);
                self.forward_match_batch_sizes
                    .borrow_mut()
                    .push(requests.len());
                let mut first = true;
                return self.inner.visit_forward_candidate_match_pages(
                    requests,
                    cancellation,
                    &mut |page| {
                        self.forward_match_output_page_sizes
                            .borrow_mut()
                            .push(page.len());
                        let keep_going = visitor(page)?;
                        if first {
                            first = false;
                            cancellation.cancel();
                            return Ok(false);
                        }
                        Ok(keep_going)
                    },
                );
            }
            if self.fault != TestFault::None {
                let outcome = self.match_forward_candidates(requests, cancellation)?;
                return visit_legacy_candidate_match_pages(
                    outcome,
                    requests.len(),
                    cancellation,
                    visitor,
                );
            }
            self.forward_matches.set(self.forward_matches.get() + 1);
            self.forward_match_batch_sizes
                .borrow_mut()
                .push(requests.len());
            self.inner
                .visit_forward_candidate_match_pages(requests, cancellation, &mut |page| {
                    self.forward_match_output_page_sizes
                        .borrow_mut()
                        .push(page.len());
                    visitor(page)
                })
        }

        fn visit_reverse_candidate_match_pages(
            &self,
            requests: &[BatchCandidateRequest],
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
        ) -> StoreResult<BatchCandidateCompletionOutcome> {
            if matches!(
                self.fault,
                TestFault::ReverseReverseCandidateStream | TestFault::DuplicateReverseCandidate
            ) {
                self.reverse_matches.set(self.reverse_matches.get() + 1);
                self.reverse_match_batch_sizes
                    .borrow_mut()
                    .push(requests.len());
                let mut rows = Vec::new();
                let outcome = self.inner.visit_reverse_candidate_match_pages(
                    requests,
                    cancellation,
                    &mut |page| {
                        rows.extend_from_slice(page);
                        Ok(true)
                    },
                )?;
                if self.fault == TestFault::ReverseReverseCandidateStream {
                    rows.reverse();
                } else if let Some(&first) = rows.first() {
                    rows.push(first);
                }
                for page in rows.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
                    self.reverse_match_output_page_sizes
                        .borrow_mut()
                        .push(page.len());
                    if !visitor(page)? {
                        break;
                    }
                }
                return Ok(outcome);
            }
            if self.fault == TestFault::CancelAfterFirstReverseMatchPage {
                self.reverse_matches.set(self.reverse_matches.get() + 1);
                self.reverse_match_batch_sizes
                    .borrow_mut()
                    .push(requests.len());
                let mut first = true;
                return self.inner.visit_reverse_candidate_match_pages(
                    requests,
                    cancellation,
                    &mut |page| {
                        self.reverse_match_output_page_sizes
                            .borrow_mut()
                            .push(page.len());
                        let keep_going = visitor(page)?;
                        if first {
                            first = false;
                            cancellation.cancel();
                            return Ok(false);
                        }
                        Ok(keep_going)
                    },
                );
            }
            if self.fault != TestFault::None {
                let outcome = self.match_reverse_candidates(requests, cancellation)?;
                return visit_legacy_candidate_match_pages(
                    outcome,
                    requests.len(),
                    cancellation,
                    visitor,
                );
            }
            self.reverse_matches.set(self.reverse_matches.get() + 1);
            self.reverse_match_batch_sizes
                .borrow_mut()
                .push(requests.len());
            self.inner
                .visit_reverse_candidate_match_pages(requests, cancellation, &mut |page| {
                    self.reverse_match_output_page_sizes
                        .borrow_mut()
                        .push(page.len());
                    visitor(page)
                })
        }

        fn hydrate_candidate_paths(
            &self,
            candidates: &[CandidatePathIdentity],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<(CandidatePathIdentity, PartialPath)>> {
            self.hydration_batch_sizes
                .borrow_mut()
                .push(candidates.len());
            let hydrated = self
                .inner
                .hydrate_candidate_paths(candidates, cancellation)?;
            self.hydrated_candidates
                .borrow_mut()
                .extend(candidates.iter().copied());
            if self.fault == TestFault::CancelOnHydration {
                cancellation.cancel();
            }
            Ok(hydrated)
        }

        fn visit_type_transfer_rules(
            &self,
            source_slot: SemanticId,
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&TypeTransferRule) -> StoreResult<bool>,
        ) -> StoreResult<ResolutionCompletion> {
            if self.fault == TestFault::EmptyTypeTransferWithGap {
                return Ok(ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                        "type-transfer-coverage-gap",
                    )),
                ]));
            }
            self.inner
                .visit_type_transfer_rules(source_slot, cancellation, visitor)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TestCandidateDirection {
        Forward,
        Reverse,
    }

    struct RepeatingUnconditionalSource<'a> {
        inner: &'a PreloadedFragmentSource,
        direction: TestCandidateDirection,
        completion: ResolutionCompletion,
        calls: Cell<usize>,
        request_batch_sizes: RefCell<Vec<usize>>,
        conflict_on_call: Cell<Option<usize>>,
        conflicting_completion: Option<ResolutionCompletion>,
        cancel_on_call: Cell<Option<usize>>,
    }

    impl<'a> RepeatingUnconditionalSource<'a> {
        fn new(
            inner: &'a PreloadedFragmentSource,
            direction: TestCandidateDirection,
            completion: ResolutionCompletion,
        ) -> Self {
            Self {
                inner,
                direction,
                completion,
                calls: Cell::new(0),
                request_batch_sizes: RefCell::new(Vec::new()),
                conflict_on_call: Cell::new(None),
                conflicting_completion: None,
                cancel_on_call: Cell::new(None),
            }
        }

        fn with_one_conflict(mut self, call: usize, completion: ResolutionCompletion) -> Self {
            assert!(call > 0, "a candidate call ordinal is one-based");
            self.conflict_on_call.set(Some(call));
            self.conflicting_completion = Some(completion);
            self
        }

        fn with_one_cancellation(self, call: usize) -> Self {
            assert!(call > 0, "a candidate call ordinal is one-based");
            self.cancel_on_call.set(Some(call));
            self
        }

        fn replace_completion(
            &self,
            requests: &[BatchCandidateRequest],
            returned: BatchCandidateCompletionOutcome,
            cancellation: &CancellationToken,
        ) -> BatchCandidateCompletionOutcome {
            let call = self
                .calls
                .get()
                .checked_add(1)
                .expect("test candidate call count must fit usize");
            self.calls.set(call);
            self.request_batch_sizes.borrow_mut().push(requests.len());
            let (_, branches) = returned.into_parts();
            let mut completion = if self.conflict_on_call.get() == Some(call) {
                self.conflict_on_call.set(None);
                self.conflicting_completion
                    .clone()
                    .expect("a configured conflict has a completion")
            } else {
                self.completion.clone()
            };
            if self.cancel_on_call.get() == Some(call) {
                self.cancel_on_call.set(None);
                cancellation.cancel();
                completion = completion.combine(&cancelled_completion());
            }
            BatchCandidateCompletionOutcome::new(requests.len(), completion, branches)
        }
    }

    impl BatchResolutionFragmentSource for RepeatingUnconditionalSource<'_> {
        fn jvm_selected_root_presence(
            &self,
            _root_fqn: &str,
            _cancellation: &CancellationToken,
        ) -> StoreResult<JvmSelectedRootPresence> {
            Ok(JvmSelectedRootPresence::NotReady)
        }
        fn selection_authority(&self) -> Option<SeedReadAuthority> {
            None
        }

        fn reference_seed(
            &self,
            query: ResolutionQuery,
            cancellation: &CancellationToken,
        ) -> StoreResult<Option<ReferenceSeed>> {
            self.inner.reference_seed(query, cancellation)
        }

        fn lookup_definition_node(
            &self,
            definition: SemanticId,
            cancellation: &CancellationToken,
        ) -> StoreResult<Option<BindingNodeId>> {
            self.inner.lookup_definition_node(definition, cancellation)
        }

        fn issue_reverse_reference_seeds(
            &self,
            requests: &[ReverseReferenceSeedRequest],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<ReferenceSeed>> {
            self.inner
                .issue_reverse_reference_seeds(requests, cancellation)
        }

        fn visit_reference_seed_batches(
            &self,
            maximum_batch_size: usize,
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
        ) -> StoreResult<ResolutionCompletion> {
            self.inner
                .visit_reference_seed_batches(maximum_batch_size, cancellation, visitor)
        }

        fn scope_owners_for_heads(
            &self,
            heads: &[BindingNodeId],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<super::super::typed_fact_lowering::LoweredMemberScopeProperty>>
        {
            self.inner.scope_owners_for_heads(heads, cancellation)
        }

        fn classify_endpoint_nodes(
            &self,
            nodes: &[BindingNodeId],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<BatchEndpointClassification>> {
            self.inner.classify_endpoint_nodes(nodes, cancellation)
        }

        fn match_forward_candidates(
            &self,
            requests: &[BatchCandidateRequest],
            cancellation: &CancellationToken,
        ) -> StoreResult<BatchCandidateOutcome> {
            self.inner.match_forward_candidates(requests, cancellation)
        }

        fn visit_forward_candidate_match_pages(
            &self,
            requests: &[BatchCandidateRequest],
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
        ) -> StoreResult<BatchCandidateCompletionOutcome> {
            let returned =
                self.inner
                    .visit_forward_candidate_match_pages(requests, cancellation, visitor)?;
            Ok(if self.direction == TestCandidateDirection::Forward {
                self.replace_completion(requests, returned, cancellation)
            } else {
                returned
            })
        }

        fn match_reverse_candidates(
            &self,
            requests: &[BatchCandidateRequest],
            cancellation: &CancellationToken,
        ) -> StoreResult<BatchCandidateOutcome> {
            self.inner.match_reverse_candidates(requests, cancellation)
        }

        fn visit_reverse_candidate_match_pages(
            &self,
            requests: &[BatchCandidateRequest],
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
        ) -> StoreResult<BatchCandidateCompletionOutcome> {
            let returned =
                self.inner
                    .visit_reverse_candidate_match_pages(requests, cancellation, visitor)?;
            Ok(if self.direction == TestCandidateDirection::Reverse {
                self.replace_completion(requests, returned, cancellation)
            } else {
                returned
            })
        }

        fn hydrate_candidate_paths(
            &self,
            candidates: &[CandidatePathIdentity],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<(CandidatePathIdentity, PartialPath)>> {
            self.inner.hydrate_candidate_paths(candidates, cancellation)
        }

        fn visit_type_transfer_rules(
            &self,
            source_slot: SemanticId,
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&TypeTransferRule) -> StoreResult<bool>,
        ) -> StoreResult<ResolutionCompletion> {
            self.inner
                .visit_type_transfer_rules(source_slot, cancellation, visitor)
        }
    }

    fn noncanonical_candidate_completion(label: &str) -> ResolutionCompletion {
        let high =
            ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!("{label}-high")));
        let low =
            ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!("{label}-low")));
        ResolutionCompletion::Incomplete(vec![high, low, high].into_boxed_slice().into())
    }

    fn drive_experimental_forward<S: BatchResolutionFragmentSource + ?Sized>(
        engine: &BatchResolutionEngine<'_, S>,
        requests: &[SeededReferenceRequest],
        cache: &mut ForwardCandidateArtifactCache,
        candidate_paths: &mut CandidatePathStore,
        cancellation: &CancellationToken,
    ) -> StoreResult<ReferenceBatchAnswer> {
        drive_experimental_forward_start(
            engine,
            DemandForwardBatchFrame::start(engine, requests, cancellation),
            cache,
            candidate_paths,
            cancellation,
        )
    }

    fn drive_experimental_reverse<S: BatchResolutionFragmentSource + ?Sized>(
        engine: &mut BatchResolutionEngine<'_, S>,
        definitions: &[(SemanticId, BindingNodeId)],
        exclusions: ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
    ) -> StoreResult<ReverseCandidateBatch> {
        let mut frame = match ExperimentalReverseBatchFrame::start(
            engine,
            definitions.to_vec(),
            exclusions,
            cancellation,
        ) {
            ExperimentalReverseBatchStart::Running(frame) => frame,
            ExperimentalReverseBatchStart::Ready(answer) => return Ok(answer),
        };
        for _ in 0..10_000 {
            match frame.poll(engine, cancellation, &mut |_| {
                Ok(ExperimentalReverseReadiness::AwaitingDependencies)
            })? {
                ExperimentalReverseBatchPoll::Ready(answer) => return Ok(answer),
                ExperimentalReverseBatchPoll::Continue => continue,
                ExperimentalReverseBatchPoll::AwaitingDependencies => {}
            }
            let requests = frame.pending_requests().to_vec();
            let targets = frame.pending_page().target_indices.to_vec();
            let exclusions = frame.pending_page().exclusions.identities().to_vec();
            assert!(!requests.is_empty());
            assert!(requests.len() <= MAX_SOURCE_ROWS_PER_BATCH);
            assert_eq!(requests.len(), targets.len());
            let retained_work = (
                frame.frontier_observations,
                frame.finalization.completion_work,
                frame.finalization.composition_attempts,
                frame.arena.len(),
            );
            for _ in 0..3 {
                let mut tasks = vec![frame];
                frame = tasks.pop().unwrap();
                assert!(matches!(
                    frame.poll(engine, cancellation, &mut |page| {
                        assert_eq!(page.requests, requests);
                        assert_eq!(page.target_indices, targets);
                        assert_eq!(page.definitions, definitions);
                        assert_eq!(page.exclusions.identities(), exclusions);
                        Ok(ExperimentalReverseReadiness::AwaitingDependencies)
                    })?,
                    ExperimentalReverseBatchPoll::AwaitingDependencies
                ));
                assert_eq!(
                    (
                        frame.frontier_observations,
                        frame.finalization.completion_work,
                        frame.finalization.composition_attempts,
                        frame.arena.len(),
                    ),
                    retained_work,
                    "pending relations do not replay work or hydrate candidates"
                );
            }
            match frame.poll(engine, cancellation, &mut |page| {
                assert_eq!(page.requests, requests);
                Ok(ExperimentalReverseReadiness::Ready)
            })? {
                ExperimentalReverseBatchPoll::Ready(answer) => return Ok(answer),
                ExperimentalReverseBatchPoll::Continue => {}
                ExperimentalReverseBatchPoll::AwaitingDependencies => panic!("ready reverse page"),
            }
        }
        panic!("finite reverse fixture exceeded its driver guard");
    }

    fn drive_experimental_forward_start<S: BatchResolutionFragmentSource + ?Sized>(
        engine: &BatchResolutionEngine<'_, S>,
        start: DemandForwardBatchStart,
        cache: &mut ForwardCandidateArtifactCache,
        candidate_paths: &mut CandidatePathStore,
        cancellation: &CancellationToken,
    ) -> StoreResult<ReferenceBatchAnswer> {
        let mut frame = match start {
            DemandForwardBatchStart::Running(frame) => frame,
            DemandForwardBatchStart::Ready(answer) => return Ok(answer),
        };
        for _ in 0..10_000 {
            match frame.poll(
                engine,
                Some(&mut *cache),
                candidate_paths,
                cancellation,
                &mut |_| Ok(DemandForwardReadiness::AwaitingDependencies),
            )? {
                DemandForwardBatchPoll::Ready(answer) => return Ok(answer),
                DemandForwardBatchPoll::Continue => continue,
                DemandForwardBatchPoll::AwaitingDependencies => {}
            }
            let pending = frame.pending_requests().to_vec();
            assert!(!pending.is_empty());
            assert!(pending.len() <= MAX_SOURCE_ROWS_PER_BATCH);
            assert!(
                pending
                    .iter()
                    .enumerate()
                    .all(|(ordinal, request)| request.request_ordinal() == ordinal)
            );
            let metrics = frame.initialized.metrics;
            let completion_work = frame.initialized.completion_work;
            let cache_counts = cache.artifact_counts(candidate_paths);
            let charged = engine
                .resolution_session
                .map(|session| session.finish(()).work());
            for _ in 0..3 {
                // Move the entire task while no engine/cache borrow is held.
                let mut arena = vec![frame];
                frame = arena.pop().unwrap();
                assert!(matches!(
                    frame.poll(
                        engine,
                        Some(&mut *cache),
                        candidate_paths,
                        cancellation,
                        &mut |requests| {
                            assert_eq!(
                                requests
                                    .iter()
                                    .map(|owned| owned.request)
                                    .collect::<Vec<_>>(),
                                pending.iter().collect::<Vec<_>>()
                            );
                            Ok(DemandForwardReadiness::AwaitingDependencies)
                        }
                    )?,
                    DemandForwardBatchPoll::AwaitingDependencies
                ));
                assert_eq!(frame.pending_requests(), pending);
                assert_eq!(frame.initialized.metrics, metrics);
                assert_eq!(frame.initialized.completion_work, completion_work);
                assert_eq!(cache.artifact_counts(candidate_paths), cache_counts);
                assert_eq!(
                    engine
                        .resolution_session
                        .map(|session| session.finish(()).work()),
                    charged
                );
            }
            match frame.poll(
                engine,
                Some(&mut *cache),
                candidate_paths,
                cancellation,
                &mut |requests| {
                    assert_eq!(
                        requests
                            .iter()
                            .map(|owned| owned.request)
                            .collect::<Vec<_>>(),
                        pending.iter().collect::<Vec<_>>()
                    );
                    Ok(DemandForwardReadiness::Ready)
                },
            )? {
                DemandForwardBatchPoll::Ready(answer) => return Ok(answer),
                DemandForwardBatchPoll::Continue => {}
                DemandForwardBatchPoll::AwaitingDependencies => {
                    panic!("ready page cannot await")
                }
            }
        }
        panic!("finite fixture exceeded its driver guard");
    }

    fn paged_seeded_request_fixture() -> (PreloadedFragmentSource, SeededReferenceRequest) {
        let owner = fragment("operation-unconditional-paged-owner");
        let reference = semantic("operation-unconditional-paged-reference");
        let reference_node = node("operation-unconditional-paged-reference-node");
        let mut boundaries = Vec::with_capacity(MAX_SOURCE_ROWS_PER_BATCH + 1);
        let mut alternatives = Vec::with_capacity(MAX_SOURCE_ROWS_PER_BATCH + 1);
        for ordinal in 0..=MAX_SOURCE_ROWS_PER_BATCH {
            let boundary = node(&format!("operation-unconditional-boundary-{ordinal}"));
            boundaries.push(boundary);
            let lookup = semantic(&format!("operation-unconditional-lookup-{ordinal}"));
            alternatives.push(seeded_partial_path(
                derivation_key(&format!("operation-unconditional-seed-path-{ordinal}")),
                PartialPath::new(
                    endpoint(reference_node),
                    EndpointSignature::new(
                        boundary,
                        StackPattern::closed([lookup]),
                        StackPattern::closed(Vec::new()),
                    ),
                    Vec::new(),
                    [WitnessStep::Node(boundary)],
                    ResolutionCompletion::Complete,
                ),
            ));
        }
        let source = PreloadedFragmentSource::from_fragments_with_boundaries(
            boundaries,
            [PreloadedFragment::new(
                owner,
                [(reference_node, BindingNodeKind::Reference(reference))],
                [],
            )],
        );
        let seed = reference_seed(&source, ResolutionQuery::new(reference));
        let request = seeded_reference_request(seed, alternatives);
        (source, request)
    }

    #[cfg(test)]
    #[test]
    fn conflicting_unconditional_completion_fails_closed_across_pages_and_rounds() {
        let stable = noncanonical_candidate_completion("conflict-stable");
        let conflicting = noncanonical_candidate_completion("conflict-different");

        let (paged_inner, paged_request) = paged_seeded_request_fixture();
        let paged = RepeatingUnconditionalSource::new(
            &paged_inner,
            TestCandidateDirection::Forward,
            stable.clone(),
        )
        .with_one_conflict(2, conflicting.clone());
        let page_error = BatchResolutionEngine::new(&paged)
            .resolve_seeded_reference(&paged_request, &CancellationToken::new())
            .expect_err("a page-local source conflict must fail closed");
        assert!(
            page_error
                .to_string()
                .contains("conflicting operation-wide unconditional completions"),
            "unexpected page conflict: {page_error}"
        );

        let round_fixture = shared_fixture(false);
        let rounds = RepeatingUnconditionalSource::new(
            &round_fixture.source,
            TestCandidateDirection::Forward,
            stable.clone(),
        )
        .with_one_conflict(2, conflicting);
        let query = ResolutionQuery::new(round_fixture.first_reference);
        let round_error = BatchResolutionEngine::new(&rounds)
            .resolve_reference(query, &CancellationToken::new())
            .expect_err("a later-round source conflict must fail closed");
        assert!(
            round_error
                .to_string()
                .contains("conflicting operation-wide unconditional completions"),
            "unexpected round conflict: {round_error}"
        );

        let retried = BatchResolutionEngine::new(&rounds)
            .resolve_reference(query, &CancellationToken::new())
            .expect("a failed operation cannot poison a fresh retry");
        assert_eq!(retried.targets(), &[round_fixture.target]);
        assert_eq!(retried.completion(), &stable);
    }
    #[cfg(test)]
    #[test]
    fn empty_candidate_match_with_gap_cannot_prove_a_negative() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(&fixture.source, TestFault::EmptyForwardMatchWithGap);

        let answer = BatchResolutionEngine::new(&source)
            .resolve_reference(
                ResolutionQuery::new(fixture.first_reference),
                &CancellationToken::new(),
            )
            .expect("semantic candidate gaps are typed incompleteness");

        assert!(answer.targets().is_empty());
        assert!(matches!(
            answer.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(
                    semantic("candidate-coverage-gap")
                ))
        ));
    }

    #[cfg(test)]
    #[test]
    fn preloaded_plural_reference_seed_lookup_preserves_ordinals_and_explicit_absence() {
        let fixture = shared_fixture(false);
        let absent = semantic("plural-reference-seed-absent");
        let queries = [
            ResolutionQuery::new(fixture.second_reference),
            ResolutionQuery::new(absent),
            ResolutionQuery::new(fixture.first_reference),
        ];

        let outcome = fixture
            .source
            .lookup_reference_seeds(&queries, &CancellationToken::new())
            .expect("the preload plural seed source is infallible");
        assert_eq!(outcome.terminal(), ReferenceSeedReadTerminal::Exhausted);
        assert_eq!(outcome.evidence(), &ResolutionCompletion::Complete);
        assert_eq!(outcome.rows().len(), queries.len());
        for (request_ordinal, (query, row)) in queries.into_iter().zip(outcome.rows()).enumerate() {
            assert_eq!(row.request_ordinal(), request_ordinal);
            assert_eq!(row.query(), query);
            assert_eq!(
                row.seed().map(ReferenceSeed::query),
                (query.reference() != absent).then_some(query)
            );
        }

        let too_many = std::iter::repeat_n(
            ResolutionQuery::new(fixture.first_reference),
            MAX_REFERENCE_SEEDS_PER_BATCH + 1,
        )
        .collect::<Vec<_>>();
        assert!(
            std::panic::catch_unwind(|| {
                let _ = fixture
                    .source
                    .lookup_reference_seeds(&too_many, &CancellationToken::new());
            })
            .is_err(),
            "the plural preload source must enforce the public 256-query bound"
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "642ad0d8ecd4: universal-root rewrite tokens were misclassified as lexical frontiers"
    )]
    fn raw_reverse_universal_root_tokens_are_not_lexical_lookup_frontiers() {
        let owner = fragment("root-token-not-lookup-owner");
        let reference = semantic("root-token-not-lookup-reference");
        let reference_node = node("root-token-not-lookup-reference");
        let target = semantic("root-token-not-lookup-target");
        let target_node = node("root-token-not-lookup-target");
        let scope = node("root-token-not-lookup-scope");
        let lookup = semantic("root-token-not-lookup-source-demand");
        let token = semantic("root-token-not-lookup-export-rewrite");
        let root = BindingNodeId::universal_root();
        let source_start = symbol_endpoint(scope, [lookup]);
        let root_start = symbol_endpoint(root, [token]);
        let make_path = |start, end| {
            PartialPath::new(
                start,
                end,
                Vec::new(),
                Vec::new(),
                ResolutionCompletion::Complete,
            )
        };
        let source = PreloadedFragmentSource::from_fragments_with_boundaries(
            [root],
            [PreloadedFragment::new(
                owner,
                [
                    (reference_node, BindingNodeKind::Reference(reference)),
                    (scope, BindingNodeKind::Scope),
                    (target_node, BindingNodeKind::Definition(target)),
                ],
                [
                    (
                        path_id("root-token-reference"),
                        make_path(endpoint(reference_node), source_start.clone()),
                    ),
                    (
                        path_id("root-token-export"),
                        make_path(source_start.clone(), root_start.clone()),
                    ),
                    (
                        path_id("root-token-definition"),
                        make_path(root_start, endpoint(target_node)),
                    ),
                ],
            )],
        );
        let raw = BatchResolutionEngine::new(&source)
            .reverse_candidate_references(&[(target, target_node)], &CancellationToken::new())
            .expect("root rewrite traversal does not require interpreting its token as a lookup");
        assert!(raw.frontiers.is_empty());
        assert_eq!(raw.lexical_frontiers.len(), 1);
        assert_eq!(raw.lexical_frontiers[0].start(), &source_start);
        assert_eq!(raw.candidates.len(), 1);
        assert_eq!(raw.candidates[0].reference(), reference);
        assert_eq!(raw.completions.as_ref(), &[ResolutionCompletion::Complete]);
    }

    #[cfg(test)]
    #[test]
    #[hardwon("fcf9dc6460a0: untyped lexical reverse continuation frontiers were dropped")]
    fn raw_reverse_lexical_frontiers_preserve_alias_stacks_and_target_identity() {
        let owner = fragment("lexical-frontier-alias-owner");
        let reference = semantic("lexical-frontier-reference");
        let reference_node = node("lexical-frontier-reference");
        let alias_head = node("lexical-frontier-alias-head");
        let direct_head = node("lexical-frontier-direct-head");
        let alias = semantic("lexical-frontier-alias-lookup");
        let direct = semantic("lexical-frontier-direct-lookup");
        let suffix = semantic("lexical-frontier-qualified-suffix");
        let targets = [
            (
                semantic("lexical-frontier-target-a"),
                node("lexical-frontier-target-a"),
            ),
            (
                semantic("lexical-frontier-target-b"),
                node("lexical-frontier-target-b"),
            ),
        ];
        let endpoint = |head, symbols: Vec<SemanticId>| {
            EndpointSignature::new(
                head,
                StackPattern::closed(symbols),
                StackPattern::closed(Vec::new()),
            )
        };
        let alias_start = endpoint(alias_head, vec![alias, suffix]);
        let direct_start = endpoint(direct_head, vec![direct, suffix]);
        let make_path = |start, end| {
            PartialPath::new(
                start,
                end,
                Vec::new(),
                Vec::new(),
                ResolutionCompletion::Complete,
            )
        };
        let mut nodes = vec![
            (reference_node, BindingNodeKind::Reference(reference)),
            (alias_head, BindingNodeKind::Scope),
            (direct_head, BindingNodeKind::Scope),
        ];
        nodes.extend(targets.map(|(semantic, node)| (node, BindingNodeKind::Definition(semantic))));
        let mut paths = vec![
            (
                path_id("lexical-frontier-entry"),
                make_path(endpoint(reference_node, Vec::new()), alias_start.clone()),
            ),
            (
                path_id("lexical-frontier-rename"),
                make_path(alias_start.clone(), direct_start.clone()),
            ),
        ];
        for (index, (_, target_node)) in targets.iter().enumerate() {
            for duplicate in 0..2 {
                paths.push((
                    PartialPathId::for_test(format!("lexical-frontier-exit-{index}-{duplicate}")),
                    make_path(direct_start.clone(), endpoint(*target_node, Vec::new())),
                ));
            }
        }
        for reverse_order in [false, true] {
            let mut paths = paths.clone();
            let mut requested = targets;
            if reverse_order {
                paths.reverse();
                requested.reverse();
            }
            let source = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
                owner,
                nodes.clone(),
                paths,
            )]);
            let raw = BatchResolutionEngine::new(&source)
                .reverse_candidate_references(&requested, &CancellationToken::new())
                .expect("untyped lexical scopes remain observable reverse continuations");
            assert!(
                raw.frontiers.is_empty(),
                "ordinary scopes must not acquire fake typed owners"
            );
            let actual = raw
                .lexical_frontiers
                .iter()
                .map(|frontier| (requested[frontier.target()].0, frontier.start().clone()))
                .collect::<brokk_bifrost_core::hash::HashSet<_>>();
            let expected = targets
                .into_iter()
                .flat_map(|(target, _)| {
                    [
                        (target, alias_start.clone()),
                        (target, direct_start.clone()),
                    ]
                })
                .collect::<brokk_bifrost_core::hash::HashSet<_>>();
            assert_eq!(actual, expected);
            assert_eq!(
                raw.lexical_frontiers.len(),
                expected.len(),
                "convergent exits retain one exact target/signature frontier"
            );
            assert_eq!(
                raw.candidates.len(),
                2,
                "retaining lexical frontiers must not stop raw expansion"
            );
            assert_eq!(
                raw.candidates
                    .iter()
                    .map(|candidate| requested[candidate.target()].0)
                    .collect::<BTreeSet<_>>(),
                targets
                    .map(|(target, _)| target)
                    .into_iter()
                    .collect::<BTreeSet<_>>(),
            );
            for candidate in &raw.candidates {
                assert_eq!(candidate.reference(), reference);
                assert_eq!(candidate.node(), reference_node);
            }
            assert_eq!(
                raw.completions.as_ref(),
                &[
                    ResolutionCompletion::Complete,
                    ResolutionCompletion::Complete
                ]
            );
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("fcf9dc6460a0: cancellation published a partial lexical reverse frontier")]
    fn raw_reverse_lexical_open_frontier_is_atomic_with_returned_evidence() {
        let owner = fragment("lexical-frontier-open-owner");
        let target = semantic("lexical-frontier-open-target");
        let target_node = node("lexical-frontier-open-target");
        let head = node("lexical-frontier-open-head");
        let gap = semantic("lexical-frontier-open-gap");
        let start = EndpointSignature::new(
            head,
            StackPattern::open(
                Vec::new(),
                StackVariableId::for_test("lexical-frontier-open-symbols"),
            ),
            StackPattern::closed(Vec::new()),
        );
        let exit = PartialPath::new(
            start.clone(),
            identity_path(target_node).end().clone(),
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                gap,
            )]),
        );
        let source = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            owner,
            [
                (head, BindingNodeKind::Scope),
                (target_node, BindingNodeKind::Definition(target)),
            ],
            [(path_id("lexical-frontier-open-exit"), exit)],
        )]);
        let raw = BatchResolutionEngine::new(&source)
            .reverse_candidate_references(&[(target, target_node)], &CancellationToken::new())
            .expect("variable-only lexical continuations are retained");
        assert!(raw.frontiers.is_empty());
        assert_eq!(raw.lexical_frontiers.len(), 1);
        assert_eq!(raw.lexical_frontiers[0].start(), &start);
        assert!(
            raw.completions[0]
                .contains_reason(ResolutionIncompleteReason::UnsupportedSemantic(gap))
        );

        // Cancel after a real lexical frontier and its source evidence have
        // been collected, at the atomic publication boundary.
        let cancellation = CancellationToken::new();
        let mut completion = BatchCompletionLedger::default();
        let mut work = 0;
        assert!(!completion.include(&raw.completions[0], &cancellation, &mut work));
        cancellation.cancel();
        let cancelled =
            BatchResolutionEngine::<PreloadedFragmentSource>::finish_reverse_candidate_batch(
                ReverseCandidateFinalization {
                    candidates: raw.candidates,
                    frontiers: raw.frontiers,
                    lexical_frontiers: raw.lexical_frontiers,
                    targets: vec![ReverseTargetState {
                        completion,
                        certifier: CycleCompletenessCertifier::new(&identity_path(target_node)),
                    }],
                    completion_work: work,
                    composition_attempts: 0,
                    cancelled: false,
                },
                &cancellation,
            )
            .expect(
                "late cancellation preserves source evidence without publishing a frontier prefix",
            );
        assert!(cancelled.candidates.is_empty());
        assert!(cancelled.frontiers.is_empty());
        assert!(cancelled.lexical_frontiers.is_empty());
        assert!(cancelled.completions[0].contains_reason(ResolutionIncompleteReason::Cancelled));
        assert!(
            cancelled.completions[0]
                .contains_reason(ResolutionIncompleteReason::UnsupportedSemantic(gap))
        );
    }

    #[cfg(test)]
    #[test]
    fn reverse_candidates_are_forward_validated_once_and_shadowed_false_positives_are_removed() {
        let owner = fragment("reverse-shadow-fragment");
        let reference = semantic("reverse-shadow-reference");
        let local = semantic("reverse-shadow-local");
        let imported = semantic("reverse-shadow-imported");
        let choice = semantic("reverse-shadow-choice");
        let reference_node = node("reverse-shadow-reference-node");
        let local_node = node("reverse-shadow-local-node");
        let imported_node = node("reverse-shadow-imported-node");
        let source = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            owner,
            [
                (reference_node, BindingNodeKind::Reference(reference)),
                (local_node, BindingNodeKind::Definition(local)),
                (imported_node, BindingNodeKind::Definition(imported)),
            ],
            [
                (
                    path_id("reverse-shadow-local-path"),
                    ranked_path(
                        reference_node,
                        local_node,
                        choice,
                        PrecedenceTier::LexicalBinding,
                    ),
                ),
                (
                    path_id("reverse-shadow-imported-path"),
                    ranked_path(
                        reference_node,
                        imported_node,
                        choice,
                        PrecedenceTier::ExplicitImport,
                    ),
                ),
            ],
        )]);
        let recording = FaultingSource::new(&source, TestFault::None);

        let answer = BatchResolutionEngine::new(&recording)
            .references_to(imported, &CancellationToken::new())
            .expect("preloaded batch source is infallible");

        assert!(answer.references().is_empty());
        assert!(answer.witnesses().is_empty());
        assert_eq!(answer.completion(), &ResolutionCompletion::Complete);
        assert_eq!(recording.reference_seeds.get(), 0);
        assert_eq!(recording.reverse_seed_batches.get(), 1);
        assert_eq!(recording.reverse_seed_requests.borrow().len(), 1);
    }

    struct JavaOverlayLawSource {
        inner: PreloadedFragmentSource,
        reverse_gaps: Box<[(ReverseCandidateGapIdentity, ResolutionIncompleteReason)]>,
        raw_reverse_visits: Cell<usize>,
        filtered_reverse_visits: Cell<usize>,
        manual_forward_matches: Option<Box<[BatchCandidateMatch]>>,
        ignore_forward_stop: bool,
        forward_completion: ResolutionCompletion,
        foreign_hydration: Option<(CandidatePathIdentity, PartialPath)>,
    }

    impl JavaOverlayLawSource {
        fn new(inner: PreloadedFragmentSource) -> Self {
            Self {
                inner,
                reverse_gaps: Box::new([]),
                raw_reverse_visits: Cell::new(0),
                filtered_reverse_visits: Cell::new(0),
                manual_forward_matches: None,
                ignore_forward_stop: false,
                forward_completion: ResolutionCompletion::Complete,
                foreign_hydration: None,
            }
        }

        fn with_reverse_gaps(
            mut self,
            gaps: impl IntoIterator<Item = (ReverseCandidateGapIdentity, ResolutionIncompleteReason)>,
        ) -> Self {
            self.reverse_gaps = gaps.into_iter().collect();
            self
        }

        fn with_manual_forward_matches(
            mut self,
            matches: impl IntoIterator<Item = BatchCandidateMatch>,
            ignore_stop: bool,
        ) -> Self {
            self.manual_forward_matches = Some(matches.into_iter().collect());
            self.ignore_forward_stop = ignore_stop;
            self
        }

        fn with_forward_completion(mut self, completion: ResolutionCompletion) -> Self {
            self.forward_completion = completion;
            self
        }

        fn with_foreign_hydration(
            mut self,
            candidate: CandidatePathIdentity,
            path: PartialPath,
        ) -> Self {
            self.foreign_hydration = Some((candidate, path));
            self
        }

        fn add_forward_completion(
            &self,
            outcome: BatchCandidateCompletionOutcome,
        ) -> BatchCandidateCompletionOutcome {
            let request_count = outcome.branch_completions().len();
            let (unconditional, branches) = outcome.into_parts();
            BatchCandidateCompletionOutcome::new(
                request_count,
                unconditional.combine(&self.forward_completion),
                branches,
            )
        }

        fn add_reverse_gap_completion(
            &self,
            outcome: BatchCandidateCompletionOutcome,
            exclusions: Option<&ReverseCandidateGapExclusionPlan>,
            cancellation: &CancellationToken,
        ) -> StoreResult<BatchCandidateCompletionOutcome> {
            let mut excluded = BTreeSet::new();
            if let Some(exclusions) = exclusions {
                for &identity in exclusions.identities().iter() {
                    if !self
                        .reverse_gaps
                        .iter()
                        .any(|(candidate, _)| *candidate == identity)
                    {
                        return Err(StoreError::new(format!(
                            "selected reverse candidate coverage has no exact gap ({}, {})",
                            identity.fragment(),
                            identity.gap_id()
                        )));
                    }
                    excluded.insert(identity);
                }
            }
            let mut reasons = BTreeSet::new();
            for &(identity, reason) in self.reverse_gaps.iter() {
                if !excluded.contains(&identity) {
                    reasons.insert(reason);
                }
            }
            let gap_completion = if reasons.is_empty() {
                ResolutionCompletion::Complete
            } else {
                ResolutionCompletion::Incomplete(reasons.into_iter().collect::<Vec<_>>().into())
            };
            let request_count = outcome.branch_completions().len();
            let (unconditional, branches) = outcome.into_parts();
            let mut unconditional = unconditional.combine(&gap_completion);
            if cancellation.is_cancelled() {
                unconditional = unconditional.combine(&cancelled_completion());
            }
            Ok(BatchCandidateCompletionOutcome::new(
                request_count,
                unconditional,
                branches,
            ))
        }
    }

    impl BatchResolutionFragmentSource for JavaOverlayLawSource {
        fn jvm_selected_root_presence(
            &self,
            _root_fqn: &str,
            _cancellation: &CancellationToken,
        ) -> StoreResult<JvmSelectedRootPresence> {
            Ok(JvmSelectedRootPresence::NotReady)
        }
        fn selection_authority(&self) -> Option<SeedReadAuthority> {
            None
        }

        fn reference_seed(
            &self,
            query: ResolutionQuery,
            cancellation: &CancellationToken,
        ) -> StoreResult<Option<ReferenceSeed>> {
            self.inner.reference_seed(query, cancellation)
        }

        fn lookup_definition_node(
            &self,
            definition: SemanticId,
            cancellation: &CancellationToken,
        ) -> StoreResult<Option<BindingNodeId>> {
            self.inner.lookup_definition_node(definition, cancellation)
        }

        fn lookup_definition_nodes(
            &self,
            definitions: &[SemanticId],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<BatchDefinitionNode>> {
            self.inner
                .lookup_definition_nodes(definitions, cancellation)
        }

        fn issue_reverse_reference_seeds(
            &self,
            requests: &[ReverseReferenceSeedRequest],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<ReferenceSeed>> {
            self.inner
                .issue_reverse_reference_seeds(requests, cancellation)
        }

        fn visit_reference_seed_batches(
            &self,
            maximum_batch_size: usize,
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
        ) -> StoreResult<ResolutionCompletion> {
            self.inner
                .visit_reference_seed_batches(maximum_batch_size, cancellation, visitor)
        }

        fn scope_owners_for_heads(
            &self,
            heads: &[BindingNodeId],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<super::super::typed_fact_lowering::LoweredMemberScopeProperty>>
        {
            self.inner.scope_owners_for_heads(heads, cancellation)
        }

        fn classify_endpoint_nodes(
            &self,
            nodes: &[BindingNodeId],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<BatchEndpointClassification>> {
            self.inner.classify_endpoint_nodes(nodes, cancellation)
        }

        fn match_forward_candidates(
            &self,
            requests: &[BatchCandidateRequest],
            cancellation: &CancellationToken,
        ) -> StoreResult<BatchCandidateOutcome> {
            if let Some(matches) = &self.manual_forward_matches {
                let unconditional = if cancellation.is_cancelled() {
                    self.forward_completion.combine(&cancelled_completion())
                } else {
                    self.forward_completion.clone()
                };
                return Ok(BatchCandidateOutcome::new(
                    requests.len(),
                    matches.to_vec(),
                    unconditional,
                    std::iter::repeat_n(ResolutionCompletion::Complete, requests.len()),
                ));
            }
            let outcome = self
                .inner
                .match_forward_candidates(requests, cancellation)?;
            let (matches, unconditional, branches) = outcome.into_parts();
            Ok(BatchCandidateOutcome::new(
                requests.len(),
                matches,
                unconditional.combine(&self.forward_completion),
                branches,
            ))
        }

        fn visit_forward_candidate_match_pages(
            &self,
            requests: &[BatchCandidateRequest],
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
        ) -> StoreResult<BatchCandidateCompletionOutcome> {
            if let Some(matches) = &self.manual_forward_matches {
                for page in matches.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
                    let keep_going = visitor(page)?;
                    if !keep_going && !self.ignore_forward_stop {
                        break;
                    }
                }
                return Ok(BatchCandidateCompletionOutcome::new(
                    requests.len(),
                    self.forward_completion.clone(),
                    std::iter::repeat_n(ResolutionCompletion::Complete, requests.len()),
                ));
            }
            let outcome =
                self.inner
                    .visit_forward_candidate_match_pages(requests, cancellation, visitor)?;
            Ok(self.add_forward_completion(outcome))
        }

        fn match_reverse_candidates(
            &self,
            requests: &[BatchCandidateRequest],
            cancellation: &CancellationToken,
        ) -> StoreResult<BatchCandidateOutcome> {
            self.inner.match_reverse_candidates(requests, cancellation)
        }

        fn visit_reverse_candidate_match_pages(
            &self,
            requests: &[BatchCandidateRequest],
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
        ) -> StoreResult<BatchCandidateCompletionOutcome> {
            self.raw_reverse_visits
                .set(self.raw_reverse_visits.get() + 1);
            let outcome =
                self.inner
                    .visit_reverse_candidate_match_pages(requests, cancellation, visitor)?;
            self.add_reverse_gap_completion(outcome, None, cancellation)
        }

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
            self.filtered_reverse_visits
                .set(self.filtered_reverse_visits.get() + 1);
            let outcome =
                self.inner
                    .visit_reverse_candidate_match_pages(requests, cancellation, visitor)?;
            self.add_reverse_gap_completion(outcome, Some(exclusions), cancellation)
        }

        fn hydrate_candidate_paths(
            &self,
            candidates: &[CandidatePathIdentity],
            cancellation: &CancellationToken,
        ) -> StoreResult<Vec<(CandidatePathIdentity, PartialPath)>> {
            let mut hydrated = self
                .inner
                .hydrate_candidate_paths(candidates, cancellation)?;
            if let Some(foreign) = &self.foreign_hydration {
                hydrated.push(foreign.clone());
            }
            Ok(hydrated)
        }

        fn visit_type_transfer_rules(
            &self,
            source_slot: SemanticId,
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&TypeTransferRule) -> StoreResult<bool>,
        ) -> StoreResult<ResolutionCompletion> {
            self.inner
                .visit_type_transfer_rules(source_slot, cancellation, visitor)
        }
    }

    fn ready_java_overlay<'a>(
        base: &'a dyn BatchResolutionFragmentSource,
        mut removed_paths: Vec<CandidatePathIdentity>,
        mut removed_gaps: Vec<ReverseCandidateGapIdentity>,
        mut added_paths: Vec<(CandidatePathIdentity, PartialPath)>,
        mut boundaries: Vec<BindingNodeId>,
        contextual_completion: ResolutionCompletion,
    ) -> SelectedContextOverlayFragmentSource<'a> {
        removed_paths.sort_unstable();
        removed_gaps.sort_unstable();
        added_paths.sort_unstable_by_key(|(candidate, _)| *candidate);
        boundaries.sort_unstable();
        match SelectedContextOverlayFragmentSource::from_parts(
            base,
            removed_paths.into_boxed_slice(),
            removed_gaps.into_boxed_slice(),
            added_paths.into_boxed_slice(),
            boundaries.into_boxed_slice(),
            Box::new([]),
            contextual_completion,
            &CancellationToken::new(),
        )
        .expect("test Java overlay is structurally valid")
        {
            SelectedContextOverlayFragmentSourceConstruction::Ready(source) => *source,
            SelectedContextOverlayFragmentSourceConstruction::Cancelled { .. } => {
                panic!("a live Java overlay construction cannot cancel")
            }
        }
    }

    fn visit_forward_overlay_pages(
        source: &dyn BatchResolutionFragmentSource,
        requests: &[BatchCandidateRequest],
    ) -> StoreResult<(
        Vec<BatchCandidateMatch>,
        BatchCandidateCompletionOutcome,
        Vec<usize>,
    )> {
        let mut matches = Vec::new();
        let mut pages = Vec::new();
        let completion = source.visit_forward_candidate_match_pages(
            requests,
            &CancellationToken::new(),
            &mut |page| {
                pages.push(page.len());
                matches.extend_from_slice(page);
                Ok(true)
            },
        )?;
        Ok((matches, completion, pages))
    }

    fn visit_reverse_overlay_pages(
        source: &dyn BatchResolutionFragmentSource,
        requests: &[BatchCandidateRequest],
    ) -> StoreResult<(Vec<BatchCandidateMatch>, BatchCandidateCompletionOutcome)> {
        let mut matches = Vec::new();
        let completion = source.visit_reverse_candidate_match_pages(
            requests,
            &CancellationToken::new(),
            &mut |page| {
                matches.extend_from_slice(page);
                Ok(true)
            },
        )?;
        Ok((matches, completion))
    }

    fn root_index_path(
        owner: BindingFragmentId,
        label: &str,
        start: EndpointSignature,
        end: EndpointSignature,
    ) -> (CandidatePathIdentity, PartialPath) {
        let id = path_id(label);
        (
            CandidatePathIdentity::new(owner, id),
            PartialPath::new(
                start,
                end,
                Vec::new(),
                Vec::new(),
                ResolutionCompletion::Complete,
            ),
        )
    }

    #[cfg(test)]
    #[test]
    fn selected_context_root_index_keeps_keys_and_wildcards_disjoint_in_both_directions() {
        let owner = fragment("selected-context-root-key-owner");
        let key = semantic("selected-context-root-key");
        let other = semantic("selected-context-root-other-key");
        let local = node("selected-context-root-key-local");
        let forward_keyed = root_index_path(
            owner,
            "selected-context-forward-keyed",
            symbol_endpoint(BindingNodeId::universal_root(), [key]),
            endpoint(local),
        );
        let forward_other = root_index_path(
            owner,
            "selected-context-forward-other",
            symbol_endpoint(BindingNodeId::universal_root(), [other]),
            endpoint(local),
        );
        let forward_wildcard = root_index_path(
            owner,
            "selected-context-forward-wildcard",
            open_symbol_endpoint(
                BindingNodeId::universal_root(),
                Vec::new(),
                "selected-context-forward-wildcard-tail",
            ),
            endpoint(local),
        );
        let reverse_keyed = root_index_path(
            owner,
            "selected-context-reverse-keyed",
            endpoint(local),
            symbol_endpoint(BindingNodeId::universal_root(), [key]),
        );
        let reverse_other = root_index_path(
            owner,
            "selected-context-reverse-other",
            endpoint(local),
            symbol_endpoint(BindingNodeId::universal_root(), [other]),
        );
        let reverse_wildcard = root_index_path(
            owner,
            "selected-context-reverse-wildcard",
            endpoint(local),
            open_symbol_endpoint(
                BindingNodeId::universal_root(),
                Vec::new(),
                "selected-context-reverse-wildcard-tail",
            ),
        );
        let expected_forward = BTreeSet::from([forward_keyed.0, forward_wildcard.0]);
        let expected_reverse = BTreeSet::from([reverse_keyed.0, reverse_wildcard.0]);
        let base = PreloadedFragmentSource::default();
        let overlay = ready_java_overlay(
            &base,
            Vec::new(),
            Vec::new(),
            vec![
                forward_keyed,
                forward_other,
                forward_wildcard,
                reverse_keyed,
                reverse_other,
                reverse_wildcard,
            ],
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        let request = [BatchCandidateRequest::new(
            0,
            symbol_endpoint(BindingNodeId::universal_root(), [key]),
        )];

        let (forward, _, _) = visit_forward_overlay_pages(&overlay, &request)
            .expect("forward selected-context root key read");
        assert_eq!(
            forward
                .iter()
                .map(|matched| matched.candidate())
                .collect::<BTreeSet<_>>(),
            expected_forward
        );
        let (reverse, _) = visit_reverse_overlay_pages(&overlay, &request)
            .expect("reverse selected-context root key read");
        assert_eq!(
            reverse
                .iter()
                .map(|matched| matched.candidate())
                .collect::<BTreeSet<_>>(),
            expected_reverse
        );
    }

    #[cfg(test)]
    #[test]
    fn java_overlay_preserves_raw_identity_and_exact_path_gap_and_generated_parity() {
        let first_fragment = fragment("java-overlay-first-fragment");
        let second_fragment = fragment("java-overlay-second-fragment");
        let start = node("java-overlay-start");
        let end = node("java-overlay-end");
        let generated = node("java-overlay-generated-boundary");
        let shared_path_id = path_id("java-overlay-shared-path-id");
        let removed = CandidatePathIdentity::new(first_fragment, shared_path_id);
        let other_fragment_sibling = CandidatePathIdentity::new(
            second_fragment,
            path_id("java-overlay-other-fragment-path"),
        );
        let retained =
            CandidatePathIdentity::new(first_fragment, path_id("java-overlay-retained-path"));
        let added = CandidatePathIdentity::new(first_fragment, path_id("java-overlay-added-path"));
        let inner = PreloadedFragmentSource::from_fragments_with_boundaries(
            [start, end],
            [
                PreloadedFragment::new(
                    first_fragment,
                    [],
                    [
                        (
                            removed.path(),
                            path(start, end, ResolutionCompletion::Complete),
                        ),
                        (
                            retained.path(),
                            path(start, end, ResolutionCompletion::Complete),
                        ),
                    ],
                ),
                PreloadedFragment::new(
                    second_fragment,
                    [],
                    [(
                        other_fragment_sibling.path(),
                        path(start, end, ResolutionCompletion::Complete),
                    )],
                ),
            ],
        );
        let shared_reason = semantic("java-overlay-shared-gap-reason");
        let first_gap =
            ReverseCandidateGapIdentity::new(first_fragment, semantic("java-overlay-first-gap"));
        let second_gap =
            ReverseCandidateGapIdentity::new(first_fragment, semantic("java-overlay-second-gap"));
        let base = JavaOverlayLawSource::new(inner).with_reverse_gaps([
            (
                first_gap,
                ResolutionIncompleteReason::UnsupportedSemantic(shared_reason),
            ),
            (
                second_gap,
                ResolutionIncompleteReason::UnsupportedSemantic(shared_reason),
            ),
        ]);
        let raw_request = [BatchCandidateRequest::new(0, endpoint(end))];
        let raw_before =
            visit_reverse_overlay_pages(&base, &raw_request).expect("raw reverse source is valid");
        let contextual_reason = semantic("java-overlay-contextual-reason");
        let mut overlay = ready_java_overlay(
            &base,
            vec![removed],
            vec![first_gap],
            vec![(
                added,
                path(start, generated, ResolutionCompletion::Complete),
            )],
            vec![generated],
            ResolutionCompletion::Incomplete(
                vec![ResolutionIncompleteReason::UnsupportedSemantic(
                    contextual_reason,
                )]
                .into_boxed_slice()
                .into(),
            ),
        );

        let forward = overlay
            .match_forward_candidates(
                &[BatchCandidateRequest::new(0, endpoint(start))],
                &CancellationToken::new(),
            )
            .expect("overlay forward candidates are valid");
        let forward_candidates: BTreeSet<_> = forward
            .matches()
            .iter()
            .map(|matched| matched.candidate())
            .collect();
        assert_eq!(
            forward_candidates,
            BTreeSet::from([other_fragment_sibling, retained, added])
        );

        let reverse_requests = [
            BatchCandidateRequest::new(0, endpoint(end)),
            BatchCandidateRequest::new(1, endpoint(generated)),
        ];
        let mut reverse_matches = Vec::new();
        let reverse_completion = overlay
            .visit_reverse_candidate_match_pages_with_gap_exclusions(
                &reverse_requests,
                &mut ReverseCandidateGapExclusionPlan::default(),
                &CancellationToken::new(),
                &mut |page| {
                    reverse_matches.extend_from_slice(page);
                    Ok(true)
                },
            )
            .expect("overlay reverse candidates are valid");
        assert_eq!(
            reverse_matches
                .iter()
                .map(|matched| (matched.request_ordinal(), matched.candidate()))
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([(0, other_fragment_sibling), (0, retained), (1, added)])
        );
        assert!(
            reverse_completion
                .unconditional_completion()
                .contains_reason(ResolutionIncompleteReason::UnsupportedSemantic(
                    shared_reason
                )),
            "excluding one exact gap must retain its same-reason sibling"
        );
        assert!(
            !reverse_completion
                .unconditional_completion()
                .contains_reason(ResolutionIncompleteReason::UnsupportedSemantic(
                    contextual_reason
                ))
        );
        assert_eq!(
            overlay.contextual_reverse_inventory_completion(),
            &ResolutionCompletion::Incomplete(
                vec![ResolutionIncompleteReason::UnsupportedSemantic(
                    contextual_reason
                )]
                .into_boxed_slice()
                .into()
            )
        );

        let hydrated = overlay
            .hydrate_candidate_paths(&[other_fragment_sibling, added], &CancellationToken::new())
            .expect("overlay hydrates base and added identities exactly");
        assert_eq!(
            hydrated
                .iter()
                .map(|(candidate, _)| *candidate)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([other_fragment_sibling, added])
        );
        assert_eq!(
            hydrated
                .iter()
                .find(|(candidate, _)| *candidate == added)
                .expect("added path is hydrated locally")
                .1
                .end()
                .node(),
            generated
        );
        assert!(
            overlay
                .hydrate_candidate_paths(&[removed], &CancellationToken::new())
                .expect_err("a removed exact identity cannot be hydrated")
                .to_string()
                .contains("selected-context-removed")
        );
        let classified = overlay
            .classify_endpoint_nodes(&[end, generated], &CancellationToken::new())
            .expect("generated root classification composes with raw classification");
        assert_eq!(classified.len(), 2);
        assert_eq!(
            classified[1],
            BatchEndpointClassification::new(generated, None, None)
        );

        let raw_after = visit_reverse_overlay_pages(&base, &raw_request)
            .expect("overlay calls do not mutate the raw source");
        assert_eq!(raw_after, raw_before);
        assert_eq!(base.filtered_reverse_visits.get(), 1);
        assert_eq!(base.raw_reverse_visits.get(), 2);
    }

    #[cfg(test)]
    #[test]
    fn borrowed_inventory_coverage_matches_joint_exact_multiset_accounting() {
        let live = CancellationToken::new();
        let owner = fragment("borrowed-gap-owner");
        let boundary = node("borrowed-gap-boundary");
        let lookup = semantic("borrowed-gap-lookup");
        let reason =
            ResolutionIncompleteReason::UnsupportedSemantic(semantic("borrowed-gap-reason"));
        let rows = (0..4)
            .map(|index| {
                ReverseCandidateGapRow::new(
                    ReverseCandidateGapIdentity::new(
                        owner,
                        semantic(&format!("borrowed-gap-{index}")),
                    ),
                    if index < 2 {
                        ReverseCandidateGapLocation::Inventory
                    } else {
                        ReverseCandidateGapLocation::Endpoint {
                            endpoint: boundary,
                            lookup: Some(lookup),
                        }
                    },
                    reason,
                )
            })
            .collect::<Vec<_>>();
        let build = |rows: &[ReverseCandidateGapRow]| {
            let mut builder = ReverseCandidateGapCoverageBuilder::default();
            for &row in rows {
                builder.push(row).unwrap();
            }
            builder
        };
        let joint = build(&rows).finish(&live).unwrap().0;
        let inventory = build(&rows[..2])
            .finish_with_key(joint.fingerprint().clone(), &live)
            .unwrap()
            .0;
        let endpoints = build(&rows[2..])
            .finish_with_key(joint.fingerprint().clone(), &live)
            .unwrap()
            .0;
        let (split, cancelled) = endpoints.with_inventory(&inventory, &live).unwrap();
        assert!(!cancelled);
        split.assert_borrows_parts(&inventory, &endpoints);
        for excluded in [
            vec![rows[0].identity, rows[2].identity],
            rows.iter().map(|row| row.identity).collect(),
        ] {
            let mut joint_plan = ReverseCandidateGapExclusionPlan::new(excluded.clone());
            let mut split_plan = ReverseCandidateGapExclusionPlan::new(excluded.clone());
            assert!(joint.prepare_exclusions(&mut joint_plan, &live).unwrap());
            assert!(split.prepare_exclusions(&mut split_plan, &live).unwrap());
            let expected = if excluded.len() == 4 {
                ResolutionCompletion::Complete
            } else {
                ResolutionCompletion::incomplete([reason])
            };
            assert_eq!(
                split.filtered_inventory_completion(&split_plan).unwrap(),
                &expected
            );
            assert_eq!(
                split.filtered_inventory_completion(&split_plan).unwrap(),
                joint.filtered_inventory_completion(&joint_plan).unwrap()
            );
            for (request, expected_branch) in [
                (symbol_endpoint(boundary, vec![lookup]), expected),
                (endpoint(boundary), ResolutionCompletion::Complete),
                (
                    symbol_endpoint(boundary, vec![semantic("other-lookup")]),
                    ResolutionCompletion::Complete,
                ),
            ] {
                let split_result = split
                    .filtered_branch_completion_for_with_poll(&request, &split_plan, &live, &mut 0)
                    .unwrap();
                assert_eq!(split_result, (expected_branch, false));
                assert_eq!(
                    split_result,
                    joint
                        .filtered_branch_completion_for_with_poll(
                            &request,
                            &joint_plan,
                            &live,
                            &mut 0
                        )
                        .unwrap()
                );
            }
        }
        let duplicate = [ReverseCandidateGapRow::new(
            rows[0].identity,
            rows[2].location(),
            reason,
        )];
        let duplicate = build(&duplicate)
            .finish_with_key(joint.fingerprint().clone(), &live)
            .unwrap()
            .0;
        assert!(
            duplicate
                .with_inventory(&inventory, &live)
                .err()
                .unwrap()
                .to_string()
                .contains("duplicate selected reverse candidate gap")
        );
    }

    fn borrowed_inventory_coverage_rejects_another_selected_authority() {
        let live = CancellationToken::new();
        let inventory = ReverseCandidateGapCoverageBuilder::default()
            .finish_with_authority([1; 32], &live)
            .unwrap()
            .0;
        let endpoints = ReverseCandidateGapCoverageBuilder::default()
            .finish_with_authority([2; 32], &live)
            .unwrap()
            .0;
        endpoints.with_inventory(&inventory, &live).unwrap();
    }

    #[cfg(test)]
    #[test]
    #[hardwon("843612333323: authority-backed gap finalization hashed every row unnecessarily")]
    fn authority_gap_finalization_preserves_evidence_and_polls_without_copying_row_keys() {
        let owner = fragment("authority-gap-owner");
        let boundary = node("authority-gap-boundary");
        let lookup = semantic("authority-gap-lookup");
        let inventory_reason =
            ResolutionIncompleteReason::UnsupportedSemantic(semantic("inventory-gap"));
        let endpoint_reason =
            ResolutionIncompleteReason::UnsupportedSemantic(semantic("endpoint-gap"));
        let rows = (0..515)
            .map(|index| {
                let (location, reason) = match index {
                    512 => (
                        ReverseCandidateGapLocation::Endpoint {
                            endpoint: boundary,
                            lookup: None,
                        },
                        endpoint_reason,
                    ),
                    513.. => (
                        ReverseCandidateGapLocation::Endpoint {
                            endpoint: boundary,
                            lookup: Some(lookup),
                        },
                        endpoint_reason,
                    ),
                    _ => (ReverseCandidateGapLocation::Inventory, inventory_reason),
                };
                ReverseCandidateGapRow::new(
                    ReverseCandidateGapIdentity::new(owner, semantic(&format!("gap-{index}"))),
                    location,
                    reason,
                )
            })
            .collect::<Vec<_>>();
        let build = || {
            let mut builder = ReverseCandidateGapCoverageBuilder::default();
            for &row in &rows {
                builder.push(row).unwrap();
            }
            builder
        };
        let live = CancellationToken::new();
        for checks in [1, 2, 4, 64] {
            REVERSE_CANDIDATE_GAP_KEY_ROWS.with(|count| count.set(0));
            let (hashed, hashed_cancelled) = build()
                .finish(&CancellationToken::cancel_after_checks_for_test(checks))
                .unwrap();
            assert_eq!(REVERSE_CANDIDATE_GAP_KEY_ROWS.with(Cell::get), rows.len());
            REVERSE_CANDIDATE_GAP_KEY_ROWS.with(|count| count.set(0));
            let (authorized, authorized_cancelled) = build()
                .finish_with_key(
                    hashed.fingerprint().clone(),
                    &CancellationToken::cancel_after_checks_for_test(checks),
                )
                .unwrap();
            assert_eq!(REVERSE_CANDIDATE_GAP_KEY_ROWS.with(Cell::get), 0);
            assert_eq!(hashed_cancelled, authorized_cancelled);
            assert_eq!(hashed.fingerprint(), authorized.fingerprint());
            for coverage in [&hashed, &authorized] {
                coverage.assert_rows_and_inventory(&rows, inventory_reason, 512);
                assert_eq!(
                    coverage.inventory_completion(),
                    &ResolutionCompletion::Incomplete(vec![inventory_reason].into())
                );
                let branch = symbol_endpoint(boundary, vec![lookup]);
                let mut work = 0;
                assert_eq!(
                    coverage.branch_completion_for_with_poll(&branch, &live, &mut work),
                    (
                        ResolutionCompletion::Incomplete(vec![endpoint_reason].into()),
                        false
                    )
                );
                // Removing one of several equal reasons cannot erase its siblings.
                let mut partial = ReverseCandidateGapExclusionPlan::new([
                    rows[0].identity,
                    rows[512].identity,
                    rows[513].identity,
                ]);
                assert!(coverage.prepare_exclusions(&mut partial, &live).unwrap());
                assert_eq!(
                    coverage.filtered_inventory_completion(&partial).unwrap(),
                    coverage.inventory_completion()
                );
                assert_eq!(
                    coverage
                        .filtered_branch_completion_for_with_poll(
                            &branch, &partial, &live, &mut work
                        )
                        .unwrap(),
                    (
                        ResolutionCompletion::Incomplete(vec![endpoint_reason].into()),
                        false
                    )
                );
                let mut all =
                    ReverseCandidateGapExclusionPlan::new(rows.iter().map(|row| row.identity));
                assert!(coverage.prepare_exclusions(&mut all, &live).unwrap());
                assert_eq!(
                    coverage.filtered_inventory_completion(&all).unwrap(),
                    &ResolutionCompletion::Complete
                );
                assert_eq!(
                    coverage
                        .filtered_branch_completion_for_with_poll(&branch, &all, &live, &mut work)
                        .unwrap(),
                    (ResolutionCompletion::Complete, false)
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn polled_seeded_request_matches_public_canonicalization_and_cancels_inside_one_path() {
        let fixture = seeded_fixture(PrecedenceTier::ExplicitImport);
        let first_reason =
            ResolutionIncompleteReason::UnsupportedSemantic(semantic("seeded-request-gap-b"));
        let second_reason =
            ResolutionIncompleteReason::UnsupportedSemantic(semantic("seeded-request-gap-a"));
        let seed = ReferenceSeed::new(
            fixture.owner,
            ResolutionQuery::new(fixture.reference),
            fixture.reference_node,
            ResolutionCompletion::Incomplete(
                vec![first_reason, second_reason, first_reason]
                    .into_boxed_slice()
                    .into(),
            ),
        );
        let first = seeded_partial_path(
            derivation_key("polled-seeded-request-first"),
            path(
                fixture.reference_node,
                fixture.first_owner,
                ResolutionCompletion::Complete,
            ),
        );
        let second = seeded_partial_path(
            derivation_key("polled-seeded-request-second"),
            path(
                fixture.reference_node,
                fixture.second_owner,
                ResolutionCompletion::Incomplete(
                    vec![second_reason, first_reason, second_reason]
                        .into_boxed_slice()
                        .into(),
                ),
            ),
        );
        let alternatives = vec![second, first.clone(), first];
        let expected = seeded_reference_request(seed.clone(), alternatives.clone());
        let actual = SeededReferenceRequest::new_with_poll(seed, alternatives, &mut || false)
            .expect("uncancelled seeded-request construction completes");
        assert_eq!(actual, expected);

        let large_completion = crate::resolution::test_sparse_completion(
            (0_u64..=CANCELLATION_QUANTUM as u64)
                .map(|ordinal| {
                    ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                        ordinal.to_le_bytes(),
                    ))
                })
                .collect::<Vec<_>>(),
        );
        let seed = ReferenceSeed::new(
            fixture.owner,
            ResolutionQuery::new(fixture.reference),
            fixture.reference_node,
            ResolutionCompletion::Complete,
        );
        let alternative = seeded_partial_path(
            derivation_key("polled-seeded-request-large"),
            path(
                fixture.reference_node,
                fixture.first_owner,
                large_completion,
            ),
        );
        let mut polls = 0_usize;
        assert!(
            SeededReferenceRequest::new_with_poll(seed, [alternative], &mut || {
                polls += 1;
                polls > CANCELLATION_QUANTUM
            })
            .is_none()
        );
        assert!(polls > CANCELLATION_QUANTUM);
    }

    #[cfg(test)]
    #[test]
    fn seeded_request_rejects_conflicting_reuse_of_an_identity() {
        let fixture = seeded_fixture(PrecedenceTier::ExplicitImport);
        let seed = reference_seed(&fixture.source, ResolutionQuery::new(fixture.reference));
        let shared_id = derivation_key("conflicting-seed-id");
        let alternatives = [
            seeded_partial_path(
                shared_id,
                path(
                    fixture.reference_node,
                    fixture.first_owner,
                    ResolutionCompletion::Complete,
                ),
            ),
            seeded_partial_path(
                shared_id,
                path(
                    fixture.reference_node,
                    fixture.second_owner,
                    ResolutionCompletion::Complete,
                ),
            ),
        ];

        assert!(std::panic::catch_unwind(|| seeded_reference_request(seed, alternatives)).is_err());
    }

    #[cfg(test)]
    #[test]
    fn seeded_paths_combine_source_and_alternative_incompleteness() {
        let fixture = seeded_fixture(PrecedenceTier::ExplicitImport);
        let source_gap = semantic("seeded-source-gap");
        let path_gap = semantic("seeded-path-gap");
        let seed = ReferenceSeed::new(
            fixture.owner,
            ResolutionQuery::new(fixture.reference),
            fixture.reference_node,
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                source_gap,
            )]),
        );
        let alternative = seeded_partial_path(
            derivation_key("incomplete-seeded-alternative"),
            path(
                fixture.reference_node,
                fixture.first_owner,
                ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(path_gap),
                ]),
            ),
        );
        let request = seeded_reference_request(seed, [alternative]);
        let ResolutionCompletion::Incomplete(request_reasons) =
            request.alternatives()[0].path().completion()
        else {
            panic!("the normalized seed path must retain both gaps");
        };
        assert!(
            request_reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(source_gap))
        );
        assert!(
            request_reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(path_gap))
        );

        let answer = BatchResolutionEngine::new(&fixture.source)
            .resolve_seeded_reference(&request, &CancellationToken::new())
            .expect("semantic gaps are typed evidence");

        assert_eq!(answer.targets(), &[fixture.first_target]);
        let ResolutionCompletion::Incomplete(answer_reasons) = answer.completion() else {
            panic!("the seeded answer must retain both gaps");
        };
        assert!(
            answer_reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(source_gap))
        );
        assert!(
            answer_reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(path_gap))
        );
    }

    #[cfg(test)]
    #[test]
    fn explicit_identity_seed_equals_point_and_batch_specializations() {
        let fixture = shared_fixture(false);
        let query = ResolutionQuery::new(fixture.first_reference);
        let seed = reference_seed(&fixture.source, query);
        let request = seeded_reference_request(
            seed.clone(),
            [seeded_partial_path(
                derivation_key("explicit-identity-seed"),
                identity_path(seed.node()),
            )],
        );
        let engine = BatchResolutionEngine::new(&fixture.source);

        let explicit = engine
            .resolve_seeded_reference(&request, &CancellationToken::new())
            .expect("preloaded seeded lookup is infallible");
        let point = engine
            .resolve_reference(query, &CancellationToken::new())
            .expect("preloaded point lookup is infallible");
        let batch = engine
            .resolve_reference_batch(&ReferenceSeedBatch::single(seed), &CancellationToken::new())
            .expect("preloaded batch lookup is infallible");

        assert_eq!(explicit, point);
        assert_eq!(batch.answer(query.reference()), Some(&explicit));
    }

    #[cfg(test)]
    #[test]
    fn row_order_and_reference_chunking_do_not_change_answers() {
        let forward = shared_fixture(false);
        let reversed = shared_fixture(true);
        let (one_at_a_time, one_summary) = collect_reference_batches(&forward.source, 1);
        let (two_at_a_time, two_summary) = collect_reference_batches(&forward.source, 2);
        let (reversed_rows, reversed_summary) = collect_reference_batches(&reversed.source, 2);

        assert_eq!(one_at_a_time, two_at_a_time);
        assert_eq!(two_at_a_time, reversed_rows);
        assert_eq!(one_summary.completion(), &ResolutionCompletion::Complete);
        assert_eq!(two_summary.completion(), &ResolutionCompletion::Complete);
        assert_eq!(
            reversed_summary.completion(),
            &ResolutionCompletion::Complete
        );
        assert_eq!(two_summary.metrics().reference_seeds(), 3);
        assert_eq!(two_summary.metrics().batches(), 2);
        assert_eq!(
            two_at_a_time
                .binary_search_by_key(&forward.third_reference, BatchedReferenceAnswer::reference,)
                .ok()
                .map(|index| two_at_a_time[index].answer())
                .unwrap()
                .targets(),
            &[forward.target]
        );
    }

    #[cfg(test)]
    #[test]
    fn experimental_reverse_frame_matches_eager_reads_results_and_cancellation() {
        let fixture = shared_fixture(false);
        let definitions = [(fixture.target, fixture.target_node)];
        for fault in [
            TestFault::None,
            TestFault::ReverseMatchWithGap,
            TestFault::CancelOnReverseMatchWithGap,
            TestFault::ReverseMatchWithCancelledEvidence,
            TestFault::CancelOnHydration,
            TestFault::ReverseReverseCandidateStream,
        ] {
            let eager_source = FaultingSource::new(&fixture.source, fault);
            let frame_source = FaultingSource::new(&fixture.source, fault);
            let eager_token = CancellationToken::new();
            let frame_token = CancellationToken::new();
            let eager = BatchResolutionEngine::new(&eager_source)
                .reverse_candidate_references(&definitions, &eager_token)
                .unwrap();
            let actual = drive_experimental_reverse(
                &mut BatchResolutionEngine::new(&frame_source),
                &definitions,
                ReverseCandidateGapExclusionPlan::default(),
                &frame_token,
            )
            .unwrap();
            assert_eq!(actual.into_parts(), eager.into_parts(), "fault: {fault:?}");
            assert_eq!(frame_token.is_cancelled(), eager_token.is_cancelled());
            assert_eq!(
                *frame_source.reverse_match_batch_sizes.borrow(),
                *eager_source.reverse_match_batch_sizes.borrow()
            );
            assert_eq!(
                *frame_source.classified_batch_sizes.borrow(),
                *eager_source.classified_batch_sizes.borrow()
            );
            assert_eq!(
                *frame_source.hydrated_candidates.borrow(),
                *eager_source.hydrated_candidates.borrow()
            );
            assert_eq!(
                *frame_source.hydration_batch_sizes.borrow(),
                *eager_source.hydration_batch_sizes.borrow()
            );
        }
        let source = FaultingSource::new(&fixture.source, TestFault::FailOnSecondReverseMatch);
        let error = drive_experimental_reverse(
            &mut BatchResolutionEngine::new(&source),
            &definitions,
            ReverseCandidateGapExclusionPlan::default(),
            &CancellationToken::new(),
        )
        .expect_err("a later reverse read failure publishes no answer");
        assert!(
            error
                .to_string()
                .contains("second-level reverse source failure")
        );
    }

    #[cfg(test)]
    #[test]
    fn experimental_reverse_frame_retains_exact_gap_exclusion_authority() {
        let fixture = shared_fixture(false);
        let excluded = ReverseCandidateGapIdentity::new(
            fixture.first_fragment,
            semantic("experimental-reverse-excluded-gap"),
        );
        let retained = ReverseCandidateGapIdentity::new(
            fixture.first_fragment,
            semantic("experimental-reverse-retained-gap"),
        );
        let excluded_reason = ResolutionIncompleteReason::UnsupportedSemantic(excluded.gap_id());
        let retained_reason = ResolutionIncompleteReason::UnsupportedSemantic(retained.gap_id());
        let source = JavaOverlayLawSource::new(fixture.source)
            .with_reverse_gaps([(excluded, excluded_reason), (retained, retained_reason)]);
        let definitions = [(fixture.target, fixture.target_node)];
        let cancellation = CancellationToken::new();
        let eager = BatchResolutionEngine::new(&source)
            .reverse_candidate_references_with_gap_exclusions(
                &definitions,
                &mut ReverseCandidateGapExclusionPlan::new([excluded]),
                &cancellation,
            )
            .unwrap();
        let read_count = source.filtered_reverse_visits.get();
        let actual = drive_experimental_reverse(
            &mut BatchResolutionEngine::new(&source),
            &definitions,
            ReverseCandidateGapExclusionPlan::new([excluded]),
            &cancellation,
        )
        .unwrap();
        assert!(!actual.candidates.is_empty());
        assert!(actual.completions[0].contains_reason(retained_reason));
        assert!(!actual.completions[0].contains_reason(excluded_reason));
        assert_eq!(actual.into_parts(), eager.into_parts());
        assert_eq!(source.filtered_reverse_visits.get(), 2 * read_count);
        assert_eq!(source.raw_reverse_visits.get(), 0);
    }

    #[cfg(test)]
    #[test]
    fn experimental_reverse_pending_later_page_retains_evidence_and_target_membership() {
        let target = semantic("experimental-paged-reverse-target");
        let target_node = node("experimental-paged-reverse-target-node");
        let disjoint = semantic("experimental-paged-reverse-disjoint-target");
        let disjoint_node = node("experimental-paged-reverse-disjoint-node");
        let boundaries = (0..=MAX_SOURCE_ROWS_PER_BATCH)
            .map(|ordinal| node(&format!("experimental-paged-reverse-boundary-{ordinal}")))
            .collect::<Vec<_>>();
        let inner = PreloadedFragmentSource::from_fragments_with_boundaries(
            boundaries.iter().copied(),
            [PreloadedFragment::new(
                fragment("experimental-paged-reverse-owner"),
                [
                    (target_node, BindingNodeKind::Definition(target)),
                    (disjoint_node, BindingNodeKind::Definition(disjoint)),
                ],
                boundaries.iter().enumerate().map(|(ordinal, &boundary)| {
                    (
                        path_id(&format!("experimental-paged-reverse-path-{ordinal}")),
                        path(boundary, target_node, ResolutionCompletion::Complete),
                    )
                }),
            )],
        );
        let gap = noncanonical_candidate_completion("experimental-reverse-prior-page-gap");
        let source =
            RepeatingUnconditionalSource::new(&inner, TestCandidateDirection::Reverse, gap.clone());
        let definitions = [(target, target_node), (disjoint, disjoint_node)];
        let cancellation = CancellationToken::new();
        let mut engine = BatchResolutionEngine::new(&source);
        let ExperimentalReverseBatchStart::Running(mut frame) =
            ExperimentalReverseBatchFrame::start(
                &engine,
                definitions.to_vec(),
                ReverseCandidateGapExclusionPlan::default(),
                &cancellation,
            )
        else {
            panic!("live reverse frame");
        };
        for _ in 0..10 {
            let result = frame
                .poll(&mut engine, &cancellation, &mut |page| {
                    assert_eq!(page.definitions, definitions);
                    assert_eq!(page.requests.len(), page.target_indices.len());
                    Ok(ExperimentalReverseReadiness::AwaitingDependencies)
                })
                .unwrap();
            if matches!(result, ExperimentalReverseBatchPoll::AwaitingDependencies) {
                break;
            }
            assert!(matches!(result, ExperimentalReverseBatchPoll::Continue));
        }
        assert_eq!(
            source.calls.get(),
            0,
            "suspension precedes the whole source read"
        );
        assert_eq!(frame.pending_page().target_indices, &[0, 1]);
        for _ in 0..10 {
            let result = frame
                .poll(&mut engine, &cancellation, &mut |_| {
                    Ok(if source.calls.get() < 2 {
                        ExperimentalReverseReadiness::Ready
                    } else {
                        ExperimentalReverseReadiness::AwaitingDependencies
                    })
                })
                .unwrap();
            if matches!(result, ExperimentalReverseBatchPoll::AwaitingDependencies) {
                break;
            }
            assert!(matches!(result, ExperimentalReverseBatchPoll::Continue));
        }
        assert_eq!(source.calls.get(), 2);
        assert_eq!(
            source.request_batch_sizes.borrow().as_slice(),
            &[2, MAX_SOURCE_ROWS_PER_BATCH]
        );
        assert_eq!(frame.pending_requests().len(), 1);
        assert_eq!(frame.pending_page().target_indices, &[0]);
        cancellation.cancel();
        let ExperimentalReverseBatchPoll::Ready(answer) = frame
            .poll(&mut engine, &cancellation, &mut |_| {
                panic!("cancelled frame must not discover or read its pending relation")
            })
            .unwrap()
        else {
            panic!("cancellation is terminal");
        };
        assert_eq!(source.calls.get(), 2);
        assert!(answer.candidates.is_empty());
        assert!(answer.frontiers.is_empty());
        assert!(answer.lexical_frontiers.is_empty());
        for completion in &answer.completions {
            assert_eq!(completion, &gap.combine(&cancelled_completion()));
        }
        let retry = CancellationToken::new();
        let eager = engine
            .reverse_candidate_references(&definitions, &retry)
            .unwrap();
        let actual = drive_experimental_reverse(
            &mut engine,
            &definitions,
            ReverseCandidateGapExclusionPlan::default(),
            &retry,
        )
        .unwrap();
        assert_eq!(actual.into_parts(), eager.into_parts());
    }

    #[cfg(test)]
    #[test]
    fn experimental_ordinary_starts_match_their_distinct_eager_admission_schedules() {
        let fixture = shared_fixture(false);
        let batch = ReferenceSeedBatch::new(
            [fixture.first_reference, fixture.second_reference]
                .map(|reference| reference_seed(&fixture.source, ResolutionQuery::new(reference))),
        );
        {
            let budget = ReceiverAnalysisBudget::default();
            let cancellation = CancellationToken::new();
            let eager_session = ResolutionSession::bounded(budget, Some(&cancellation));
            let frame_session = ResolutionSession::bounded(budget, Some(&cancellation));
            let eager_engine =
                BatchResolutionEngine::maybe_bounded(&fixture.source, Some(&eager_session));
            let frame_engine =
                BatchResolutionEngine::maybe_bounded(&fixture.source, Some(&frame_session));
            let eager = eager_engine
                .resolve_reference_batch_with_artifact_cache(
                    &batch,
                    &cancellation,
                    Some(&mut ForwardCandidateArtifactCache::default()),
                    &mut CandidatePathStore::default(),
                    None,
                )
                .unwrap();
            let actual = drive_experimental_forward_start(
                &frame_engine,
                DemandForwardBatchFrame::start_reference_batch(
                    &frame_engine,
                    &batch,
                    &cancellation,
                ),
                &mut ForwardCandidateArtifactCache::default(),
                &mut CandidatePathStore::default(),
                &cancellation,
            )
            .unwrap();
            assert_eq!(actual, eager);
            assert_eq!(
                frame_session.finish(()).work(),
                eager_session.finish(()).work()
            );

            for reference in [
                fixture.first_reference,
                semantic("absent-experimental-query"),
            ] {
                let query = ResolutionQuery::new(reference);
                let eager_source = FaultingSource::new(&fixture.source, TestFault::None);
                let frame_source = FaultingSource::new(&fixture.source, TestFault::None);
                let eager_session = ResolutionSession::bounded(budget, Some(&cancellation));
                let frame_session = ResolutionSession::bounded(budget, Some(&cancellation));
                let eager_engine =
                    BatchResolutionEngine::maybe_bounded(&eager_source, Some(&eager_session));
                let frame_engine =
                    BatchResolutionEngine::maybe_bounded(&frame_source, Some(&frame_session));
                let (eager, metrics) = eager_engine
                    .resolve_reference_cached_with_metrics(
                        query,
                        &cancellation,
                        &mut ForwardCandidateArtifactCache::default(),
                        &mut CandidatePathStore::default(),
                    )
                    .unwrap();
                let actual = drive_experimental_forward_start(
                    &frame_engine,
                    DemandForwardBatchFrame::start_query(&frame_engine, query, &cancellation)
                        .unwrap(),
                    &mut ForwardCandidateArtifactCache::default(),
                    &mut CandidatePathStore::default(),
                    &cancellation,
                )
                .unwrap();
                assert_eq!(actual.answer(reference), Some(&eager));
                assert_eq!(actual.metrics(), metrics);
                assert_eq!(
                    frame_session.finish(()).work(),
                    eager_session.finish(()).work()
                );
                assert_eq!(
                    frame_source.reference_seeds.get(),
                    eager_source.reference_seeds.get()
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn experimental_disjoint_demands_do_not_reopen_closed_endpoint_relations() {
        let fixture = shared_fixture(false);
        let eager_source = FaultingSource::new(&fixture.source, TestFault::None);
        let frame_source = FaultingSource::new(&fixture.source, TestFault::None);
        let cancellation = CancellationToken::new();
        let eager_session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let frame_session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let eager_engine =
            BatchResolutionEngine::maybe_bounded(&eager_source, Some(&eager_session));
        let frame_engine =
            BatchResolutionEngine::maybe_bounded(&frame_source, Some(&frame_session));
        let mut eager_cache_paths = CandidatePathStore::default();
        let mut eager_cache = ForwardCandidateArtifactCache::default();
        let mut frame_cache_paths = CandidatePathStore::default();
        let mut frame_cache = ForwardCandidateArtifactCache::default();
        let mut first_closed = HashMap::default();
        for (round, reference) in [
            fixture.first_reference,
            fixture.third_reference,
            fixture.first_reference,
        ]
        .into_iter()
        .enumerate()
        {
            let query = ResolutionQuery::new(reference);
            let reads_before = frame_source.forward_matches.get();
            let hydrated_before = frame_source.hydrated_candidates.borrow().len();
            let (eager, metrics) = eager_engine
                .resolve_reference_cached_with_metrics(
                    query,
                    &cancellation,
                    &mut eager_cache,
                    &mut eager_cache_paths,
                )
                .unwrap();
            let actual = drive_experimental_forward_start(
                &frame_engine,
                DemandForwardBatchFrame::start_query(&frame_engine, query, &cancellation).unwrap(),
                &mut frame_cache,
                &mut frame_cache_paths,
                &cancellation,
            )
            .unwrap();
            assert_eq!(actual.answer(reference), Some(&eager));
            assert_eq!(actual.metrics(), metrics);
            assert_eq!(
                frame_session.finish(()).work(),
                eager_session.finish(()).work()
            );
            assert_eq!(
                frame_source.forward_matches.get(),
                eager_source.forward_matches.get()
            );
            if round == 0 {
                first_closed = frame_cache
                    .endpoint_matches
                    .iter()
                    .map(|(key, value)| {
                        (
                            key.clone(),
                            (value.candidates.clone(), value.branch_completion.clone()),
                        )
                    })
                    .collect::<HashMap<_, _>>();
                assert!(!first_closed.is_empty());
            } else {
                for (key, (candidates, completion)) in &first_closed {
                    let retained = &frame_cache.endpoint_matches[key];
                    assert_eq!(&retained.candidates, candidates);
                    assert_eq!(&retained.branch_completion, completion);
                }
            }
            if round == 1 {
                assert!(
                    frame_source.forward_matches.get() > reads_before,
                    "a newly demanded disjoint endpoint must read its own relation"
                );
            }
            if round == 2 {
                assert_eq!(
                    frame_source.forward_matches.get(),
                    reads_before,
                    "new disjoint demands do not invalidate the earlier closed key"
                );
                assert_eq!(
                    frame_source.hydrated_candidates.borrow().len(),
                    hydrated_before
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn experimental_forward_frame_matches_eager_reads_work_and_warm_artifacts() {
        for tier in [
            PrecedenceTier::LexicalBinding,
            PrecedenceTier::PackageOrModule,
        ] {
            let fixture = seeded_fixture(tier);
            let seed = reference_seed(&fixture.source, ResolutionQuery::new(fixture.reference));
            let requests = [seeded_reference_request(
                seed,
                seeded_alternatives(&fixture),
            )];
            let eager_source = FaultingSource::new(&fixture.source, TestFault::None);
            let frame_source = FaultingSource::new(&fixture.source, TestFault::None);
            let mut eager_cache_paths = CandidatePathStore::default();
            let mut eager_cache = ForwardCandidateArtifactCache::default();
            let mut frame_cache_paths = CandidatePathStore::default();
            let mut frame_cache = ForwardCandidateArtifactCache::default();
            for _ in 0..2 {
                let cancellation = CancellationToken::new();
                let eager_session = ResolutionSession::bounded(
                    ReceiverAnalysisBudget::default(),
                    Some(&cancellation),
                );
                let frame_session = ResolutionSession::bounded(
                    ReceiverAnalysisBudget::default(),
                    Some(&cancellation),
                );
                let eager =
                    BatchResolutionEngine::maybe_bounded(&eager_source, Some(&eager_session))
                        .resolve_seeded_reference_requests(
                            &requests,
                            &cancellation,
                            Some(&mut eager_cache),
                            &mut eager_cache_paths,
                        )
                        .unwrap();
                let actual = drive_experimental_forward(
                    &BatchResolutionEngine::maybe_bounded(&frame_source, Some(&frame_session)),
                    &requests,
                    &mut frame_cache,
                    &mut frame_cache_paths,
                    &cancellation,
                )
                .unwrap();
                assert_eq!(actual, eager);
                assert_eq!(
                    frame_session.finish(()).work(),
                    eager_session.finish(()).work()
                );
                assert_eq!(
                    frame_source.forward_matches.get(),
                    eager_source.forward_matches.get()
                );
                assert_eq!(
                    *frame_source.forward_match_batch_sizes.borrow(),
                    *eager_source.forward_match_batch_sizes.borrow()
                );
                assert_eq!(
                    *frame_source.classified_batch_sizes.borrow(),
                    *eager_source.classified_batch_sizes.borrow()
                );
                assert_eq!(
                    *frame_source.hydrated_candidates.borrow(),
                    *eager_source.hydrated_candidates.borrow()
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn experimental_forward_frame_preserves_exact_and_one_short_budgets() {
        let fixture = shared_fixture(false);
        let requests = [SeededReferenceRequest::identity_with_poll(
            reference_seed(
                &fixture.source,
                ResolutionQuery::new(fixture.first_reference),
            ),
            &mut || false,
        )
        .unwrap()];
        let cancellation = CancellationToken::new();
        let baseline_session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let baseline =
            BatchResolutionEngine::maybe_bounded(&fixture.source, Some(&baseline_session))
                .resolve_seeded_reference_requests(
                    &requests,
                    &cancellation,
                    Some(&mut ForwardCandidateArtifactCache::default()),
                    &mut CandidatePathStore::default(),
                )
                .unwrap();
        let work = baseline_session.finish(()).work();
        assert!(work.scope_nodes > 0 && work.resolution_rounds > 0);
        let total = work.charged_total();
        for total_limit in [total, total - 1, 0] {
            let budget = ReceiverAnalysisBudget::default();
            let eager_session = ResolutionSession::bounded_with_total_work(
                budget,
                total_limit,
                Some(&cancellation),
            );
            let frame_session = ResolutionSession::bounded_with_total_work(
                budget,
                total_limit,
                Some(&cancellation),
            );
            let eager = BatchResolutionEngine::maybe_bounded(&fixture.source, Some(&eager_session))
                .resolve_seeded_reference_requests(
                    &requests,
                    &cancellation,
                    Some(&mut ForwardCandidateArtifactCache::default()),
                    &mut CandidatePathStore::default(),
                )
                .unwrap();
            let actual = drive_experimental_forward(
                &BatchResolutionEngine::maybe_bounded(&fixture.source, Some(&frame_session)),
                &requests,
                &mut ForwardCandidateArtifactCache::default(),
                &mut CandidatePathStore::default(),
                &cancellation,
            )
            .unwrap();
            assert_eq!(actual, eager);
            assert_eq!(
                frame_session.finish(()).work(),
                eager_session.finish(()).work()
            );
            if total_limit == total {
                assert_eq!(actual, baseline);
                assert!(matches!(
                    frame_session.finish(()),
                    BoundedResolution::Complete { .. }
                ));
            } else {
                assert!(
                    actual
                        .answers()
                        .iter()
                        .all(|answer| answer.answer().targets().is_empty())
                );
                assert!(matches!(
                    frame_session.finish(()),
                    BoundedResolution::Exceeded {
                        limit: ReceiverBudgetLimit::TotalWork,
                        ..
                    }
                ));
            }
        }
        assert!(!cancellation.is_cancelled());
    }

    #[test]
    #[hardwon(
        "#5658: abandoning a member prerequisite poisoned later lookups with fabricated cancellation"
    )]
    fn abandoned_forward_prerequisite_retains_evidence_without_cancellation_or_reads() {
        for cancelled in [false, true] {
            let (inner, request) = paged_seeded_request_fixture();
            let gap = noncanonical_candidate_completion("abandoned-member-prerequisite");
            let source = RepeatingUnconditionalSource::new(
                &inner,
                TestCandidateDirection::Forward,
                gap.clone(),
            );
            let engine = BatchResolutionEngine::new(&source);
            let cancellation = CancellationToken::new();
            let DemandForwardBatchStart::Running(mut frame) =
                DemandForwardBatchFrame::start(&engine, &[request], &cancellation)
            else {
                panic!("live frame")
            };
            let mut paths = CandidatePathStore::default();
            let mut cache = ForwardCandidateArtifactCache::default();
            for _ in 0..10 {
                let polled = frame
                    .poll(
                        &engine,
                        Some(&mut cache),
                        &mut paths,
                        &cancellation,
                        &mut |_| {
                            Ok(if source.calls.get() == 0 {
                                DemandForwardReadiness::Ready
                            } else {
                                DemandForwardReadiness::AwaitingDependencies
                            })
                        },
                    )
                    .unwrap();
                if matches!(polled, DemandForwardBatchPoll::AwaitingDependencies) {
                    break;
                }
                assert!(matches!(polled, DemandForwardBatchPoll::Continue));
            }
            assert_eq!(source.calls.get(), 1);
            let pending = frame.pending_requests()[0].endpoint().clone();
            assert!(!cache.endpoint_matches.contains_key(&pending));
            if cancelled {
                cancellation.cancel();
            }
            let (completion, _) = frame.abandon(&paths, &cancellation);
            assert_eq!(source.calls.get(), 1, "abandon performs no candidate read");
            assert!(!cache.endpoint_matches.contains_key(&pending));
            let ResolutionCompletion::Incomplete(reasons) = gap else {
                unreachable!()
            };
            for reason in reasons.iter() {
                assert!(completion.contains_reason(*reason));
            }
            assert_eq!(
                completion.contains_reason(ResolutionIncompleteReason::Cancelled),
                cancelled
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn experimental_forward_pending_later_page_retains_evidence_without_negative_cache() {
        let (inner, request) = paged_seeded_request_fixture();
        let gap = noncanonical_candidate_completion("frame-previous-page-gap");
        let source =
            RepeatingUnconditionalSource::new(&inner, TestCandidateDirection::Forward, gap.clone());
        let requests = [request];
        let cancellation = CancellationToken::new();
        let engine = BatchResolutionEngine::new(&source);
        let DemandForwardBatchStart::Running(mut frame) =
            DemandForwardBatchFrame::start(&engine, &requests, &cancellation)
        else {
            panic!("live frame");
        };
        let mut cache_paths = CandidatePathStore::default();
        let mut cache = ForwardCandidateArtifactCache::default();
        assert!(matches!(
            frame
                .poll(
                    &engine,
                    Some(&mut cache),
                    &mut cache_paths,
                    &cancellation,
                    &mut |_| {
                        panic!("round preparation does not enter the candidate readiness gate")
                    }
                )
                .unwrap(),
            DemandForwardBatchPoll::Continue
        ));
        assert!(matches!(
            frame
                .poll(
                    &engine,
                    Some(&mut cache),
                    &mut cache_paths,
                    &cancellation,
                    &mut |_| { Ok(DemandForwardReadiness::AwaitingDependencies) }
                )
                .unwrap(),
            DemandForwardBatchPoll::AwaitingDependencies
        ));
        assert_eq!(
            source.calls.get(),
            0,
            "first suspension precedes all candidate reads"
        );
        assert!(
            cache.endpoint_matches.is_empty(),
            "pending is not negative coverage"
        );
        assert_eq!(frame.pending_requests().len(), MAX_SOURCE_ROWS_PER_BATCH);
        for _ in 0..10 {
            let polled = frame
                .poll(
                    &engine,
                    Some(&mut cache),
                    &mut cache_paths,
                    &cancellation,
                    &mut |_| {
                        Ok(if source.calls.get() == 0 {
                            DemandForwardReadiness::Ready
                        } else {
                            DemandForwardReadiness::AwaitingDependencies
                        })
                    },
                )
                .unwrap();
            if matches!(polled, DemandForwardBatchPoll::AwaitingDependencies) {
                break;
            }
            assert!(matches!(polled, DemandForwardBatchPoll::Continue));
        }
        assert_eq!(source.calls.get(), 1);
        assert_eq!(frame.pending_requests().len(), 1);
        assert_eq!(cache.endpoint_matches.len(), MAX_SOURCE_ROWS_PER_BATCH);
        let pending = frame.pending_requests()[0].endpoint().clone();
        assert!(!cache.endpoint_matches.contains_key(&pending));
        let metrics = frame.initialized.metrics;
        let answer = frame.cancel(&cache_paths);
        assert!(!cancellation.is_cancelled());
        assert_eq!(answer.metrics(), metrics);
        assert_eq!(source.calls.get(), 1);
        assert!(!cache.endpoint_matches.contains_key(&pending));
        assert!(
            answer
                .answers()
                .iter()
                .all(|answer| answer.answer().targets().is_empty())
        );
        let expected = gap.combine(&cancelled_completion());
        assert_eq!(answer.completion(), &expected);

        // The independent eager oracle starts with an unopened cache. A fresh
        // resumed driver reads both exact pages, not a poisoned empty relation.
        let retry_token = CancellationToken::new();
        let eager = engine
            .resolve_seeded_reference_requests(
                &requests,
                &retry_token,
                Some(&mut ForwardCandidateArtifactCache::default()),
                &mut CandidatePathStore::default(),
            )
            .unwrap();
        let retry = drive_experimental_forward(
            &engine,
            &requests,
            &mut ForwardCandidateArtifactCache::default(),
            &mut CandidatePathStore::default(),
            &retry_token,
        )
        .unwrap();
        assert_eq!(retry, eager);
    }

    #[cfg(test)]
    #[test]
    fn experimental_forward_frame_retains_cancelled_source_evidence_and_errors() {
        let fixture = shared_fixture(false);
        let requests = [SeededReferenceRequest::identity_with_poll(
            reference_seed(
                &fixture.source,
                ResolutionQuery::new(fixture.first_reference),
            ),
            &mut || false,
        )
        .unwrap()];
        for fault in [
            TestFault::CancelOnForwardMatchWithGap,
            TestFault::CancelOnHydration,
        ] {
            let eager_source = FaultingSource::new(&fixture.source, fault);
            let frame_source = FaultingSource::new(&fixture.source, fault);
            let eager = BatchResolutionEngine::new(&eager_source)
                .resolve_seeded_reference_requests(
                    &requests,
                    &CancellationToken::new(),
                    Some(&mut ForwardCandidateArtifactCache::default()),
                    &mut CandidatePathStore::default(),
                )
                .unwrap();
            let actual = drive_experimental_forward(
                &BatchResolutionEngine::new(&frame_source),
                &requests,
                &mut ForwardCandidateArtifactCache::default(),
                &mut CandidatePathStore::default(),
                &CancellationToken::new(),
            )
            .unwrap();
            assert_eq!(actual, eager);
            assert!(
                actual
                    .answers()
                    .iter()
                    .all(|answer| answer.answer().targets().is_empty())
            );
            assert!(
                matches!(actual.completion(), ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::Cancelled))
            );
        }
        let source = FaultingSource::new(&fixture.source, TestFault::FailOnSecondForwardMatch);
        let error = drive_experimental_forward(
            &BatchResolutionEngine::new(&source),
            &requests,
            &mut ForwardCandidateArtifactCache::default(),
            &mut CandidatePathStore::default(),
            &CancellationToken::new(),
        )
        .expect_err("a later source failure publishes no partial answer");
        assert!(
            error
                .to_string()
                .contains("injected second-level source failure")
        );
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let source = FaultingSource::new(&fixture.source, TestFault::None);
        let answer = drive_experimental_forward(
            &BatchResolutionEngine::new(&source),
            &requests,
            &mut ForwardCandidateArtifactCache::default(),
            &mut CandidatePathStore::default(),
            &cancellation,
        )
        .unwrap();
        assert!(
            answer
                .answers()
                .iter()
                .all(|answer| answer.answer().targets().is_empty())
        );
        assert_eq!(source.forward_matches.get(), 0);
        assert!(source.classified_batch_sizes.borrow().is_empty());
    }

    #[cfg(test)]
    #[test]
    fn experimental_forward_frame_preserves_lexical_cycle_certificate() {
        let reference = semantic("frame-cycle-reference");
        let target = semantic("frame-cycle-target");
        let start = node("frame-cycle-start");
        let seam = node("frame-cycle-seam");
        let end = node("frame-cycle-end");
        let source = PreloadedFragmentSource::from_fragments_with_boundaries(
            [seam],
            [PreloadedFragment::new(
                fragment("frame-cycle-fragment"),
                [
                    (start, BindingNodeKind::Reference(reference)),
                    (end, BindingNodeKind::Definition(target)),
                ],
                [
                    (
                        path_id("frame-cycle-entry"),
                        path(start, seam, ResolutionCompletion::Complete),
                    ),
                    (
                        path_id("frame-cycle-loop"),
                        path(seam, seam, ResolutionCompletion::Complete),
                    ),
                    (
                        path_id("frame-cycle-exit"),
                        path(seam, end, ResolutionCompletion::Complete),
                    ),
                ],
            )],
        );
        let requests = [SeededReferenceRequest::identity_with_poll(
            reference_seed(&source, ResolutionQuery::new(reference)),
            &mut || false,
        )
        .unwrap()];
        let cancellation = CancellationToken::new();
        let engine = BatchResolutionEngine::new(&source);
        let eager = engine
            .resolve_seeded_reference_requests(
                &requests,
                &cancellation,
                Some(&mut ForwardCandidateArtifactCache::default()),
                &mut CandidatePathStore::default(),
            )
            .unwrap();
        let actual = drive_experimental_forward(
            &engine,
            &requests,
            &mut ForwardCandidateArtifactCache::default(),
            &mut CandidatePathStore::default(),
            &cancellation,
        )
        .unwrap();
        assert_eq!(actual, eager);
        assert_eq!(actual.answer(reference).unwrap().targets(), &[target]);
        assert_eq!(actual.completion(), &ResolutionCompletion::Complete);

        let definitions = [(target, end)];
        let mut engine = BatchResolutionEngine::new(&source);
        let eager = engine
            .reverse_candidate_references(&definitions, &cancellation)
            .unwrap();
        let actual = drive_experimental_reverse(
            &mut engine,
            &definitions,
            ReverseCandidateGapExclusionPlan::default(),
            &cancellation,
        )
        .unwrap();
        assert_eq!(actual.candidates.len(), 1);
        assert_eq!(actual.candidates[0].reference(), reference);
        assert_eq!(
            actual.completions.as_ref(),
            &[ResolutionCompletion::Complete]
        );
        assert_eq!(actual.into_parts(), eager.into_parts());
    }

    #[cfg(test)]
    #[test]
    fn forward_unconditional_completion_is_owned_once_across_one_seed_shapes() {
        let fixture = seeded_fixture(PrecedenceTier::LexicalBinding);
        let expected = noncanonical_candidate_completion("one-seed-many-shapes");
        let source = RepeatingUnconditionalSource::new(
            &fixture.source,
            TestCandidateDirection::Forward,
            expected.clone(),
        );
        let seed = reference_seed(&fixture.source, ResolutionQuery::new(fixture.reference));
        let request = seeded_reference_request(seed, seeded_alternatives(&fixture));

        let answer = BatchResolutionEngine::new(&source)
            .resolve_seeded_reference(&request, &CancellationToken::new())
            .expect("repeated operation completion is consistent");

        let mut expected_targets = vec![fixture.first_target, fixture.second_target];
        expected_targets.sort_unstable();
        assert_eq!(answer.targets(), expected_targets);
        assert_eq!(answer.completion(), &expected);
        assert_eq!(source.calls.get(), 1);
        assert_eq!(source.request_batch_sizes.borrow().as_slice(), &[2]);
    }

    #[cfg(test)]
    #[test]
    fn forward_unconditional_completion_is_once_per_seed_across_shared_rounds() {
        let fixture = shared_fixture(false);
        let expected = noncanonical_candidate_completion("many-seeds-shared-rounds");
        let source = RepeatingUnconditionalSource::new(
            &fixture.source,
            TestCandidateDirection::Forward,
            expected.clone(),
        );
        let batch = ReferenceSeedBatch::new(
            [fixture.first_reference, fixture.second_reference]
                .map(ResolutionQuery::new)
                .map(|query| reference_seed(&fixture.source, query)),
        );

        let answer = BatchResolutionEngine::new(&source)
            .resolve_reference_batch(&batch, &CancellationToken::new())
            .expect("repeated operation completion is consistent");

        for reference in [fixture.first_reference, fixture.second_reference] {
            let answer = answer.answer(reference).expect("the seed has an answer");
            assert_eq!(answer.targets(), &[fixture.target]);
            assert_eq!(answer.completion(), &expected);
        }
        assert_eq!(source.calls.get(), 2);
        assert_eq!(
            source.request_batch_sizes.borrow().as_slice(),
            &[2, 1],
            "the second worklist round hash-conses both seeds onto one exact shared endpoint request"
        );
    }

    #[cfg(test)]
    #[test]
    fn forward_unconditional_completion_is_owned_once_across_request_pages() {
        let (inner, request) = paged_seeded_request_fixture();
        let expected = noncanonical_candidate_completion("one-seed-many-pages");
        let source = RepeatingUnconditionalSource::new(
            &inner,
            TestCandidateDirection::Forward,
            expected.clone(),
        );

        let answer = BatchResolutionEngine::new(&source)
            .resolve_seeded_reference(&request, &CancellationToken::new())
            .expect("repeated operation completion is consistent");

        assert!(answer.targets().is_empty());
        assert_eq!(answer.completion(), &expected);
        assert_eq!(source.calls.get(), 2);
        assert_eq!(
            source.request_batch_sizes.borrow().as_slice(),
            &[MAX_SOURCE_ROWS_PER_BATCH, 1]
        );
    }

    #[cfg(test)]
    #[test]
    fn legacy_candidate_adapter_rejects_duplicate_natural_identities() {
        let matched = BatchCandidateMatch::new(
            CandidatePathIdentity::new(
                fragment("legacy-adapter-duplicate-owner"),
                path_id("legacy-adapter-duplicate-path"),
            ),
            0,
        );
        let outcome = BatchCandidateOutcome::new(
            1,
            vec![matched, matched],
            ResolutionCompletion::Complete,
            [ResolutionCompletion::Complete],
        );

        let error =
            visit_legacy_candidate_match_pages(outcome, 1, &CancellationToken::new(), &mut |_| {
                Ok(true)
            })
            .expect_err("the legacy adapter must not silently deduplicate source rows");
        assert!(error.to_string().contains("repeated natural identity"));
    }

    #[cfg(test)]
    #[test]
    fn reverse_unconditional_completion_is_owned_once_across_states_and_rounds() {
        let fixture = shared_fixture(false);
        let expected = noncanonical_candidate_completion("reverse-many-states-rounds");
        let source = RepeatingUnconditionalSource::new(
            &fixture.source,
            TestCandidateDirection::Reverse,
            expected.clone(),
        );

        let answer = BatchResolutionEngine::new(&source)
            .references_to(fixture.target, &CancellationToken::new())
            .expect("repeated reverse operation completion is consistent");

        let mut expected_references = vec![
            fixture.first_reference,
            fixture.second_reference,
            fixture.third_reference,
        ];
        expected_references.sort_unstable();
        assert_eq!(answer.references(), expected_references);
        assert_eq!(answer.completion(), &expected);
        assert_eq!(source.calls.get(), 2);
        assert_eq!(source.request_batch_sizes.borrow().as_slice(), &[1, 1]);
    }

    #[cfg(test)]
    #[test]
    #[hardwon("4b236ebcae98: a cancelled lookup poisoned warmed candidate state for a fresh retry")]
    fn unconditional_completion_survives_cancellation_and_fresh_retry() {
        let fixture = shared_fixture(false);
        let expected = noncanonical_candidate_completion("cancelled-operation-global");
        let source = RepeatingUnconditionalSource::new(
            &fixture.source,
            TestCandidateDirection::Forward,
            expected.clone(),
        )
        .with_one_cancellation(2);
        let query = ResolutionQuery::new(fixture.first_reference);
        let cancelled = BatchResolutionEngine::new(&source)
            .resolve_reference(query, &CancellationToken::new())
            .expect("cancellation is semantic evidence, not a store failure");

        assert!(cancelled.targets().is_empty());
        let ResolutionCompletion::Incomplete(cancelled_reasons) = cancelled.completion() else {
            panic!("a cancelled operation must remain incomplete");
        };
        assert!(cancelled_reasons.contains(&ResolutionIncompleteReason::Cancelled));
        let ResolutionCompletion::Incomplete(expected_reasons) = &expected else {
            unreachable!("the fixture completion is incomplete");
        };
        for reason in expected_reasons.iter() {
            assert!(cancelled_reasons.contains(reason));
        }

        let retried = BatchResolutionEngine::new(&source)
            .resolve_reference(query, &CancellationToken::new())
            .expect("a cancelled operation cannot poison a fresh retry");
        assert_eq!(retried.targets(), &[fixture.target]);
        assert_eq!(retried.completion(), &expected);
    }

    #[cfg(test)]
    #[test]
    fn forward_candidate_artifact_cache_is_atomic_and_retains_exact_hit_evidence() {
        let inner = PreloadedFragmentSource::new([], []);
        let unconditional = noncanonical_candidate_completion("artifact-unconditional");
        let hit_branch = noncanonical_candidate_completion("artifact-hit-branch");
        let source = RepeatingUnconditionalSource::new(
            &inner,
            TestCandidateDirection::Forward,
            unconditional.clone(),
        )
        .with_one_cancellation(1);
        let hit_endpoint = endpoint(node("artifact-hit-endpoint"));
        let miss_endpoint = endpoint(node("artifact-miss-endpoint"));
        let requests = [
            BatchCandidateRequest::new(0, hit_endpoint.clone()),
            BatchCandidateRequest::new(1, miss_endpoint.clone()),
        ];
        let cache_paths = CandidatePathStore::default();
        let mut cache = ForwardCandidateArtifactCache {
            endpoint_matches: HashMap::from_iter([(
                hit_endpoint,
                CachedForwardEndpointMatch {
                    candidates: Box::new([]),
                    branch_completion: hit_branch.clone(),
                },
            )]),
            endpoint_classifications: HashMap::default(),
            unconditional_completion: Some(unconditional.clone()),
            demanded_reference_answers: HashMap::default(),
            finalized_withheld: HashMap::default(),
            expanded_owner_frontiers: HashSet::default(),
            cache_hits: std::cell::Cell::new(0),
        };

        let cancelled_token = CancellationToken::new();
        let mut work = 0_usize;
        let mut cancelled = false;
        let (matches, cancelled_unconditional, cancelled_branches) =
            read_forward_candidate_artifacts(
                &source,
                Some(&mut cache),
                &requests,
                &cancelled_token,
                None,
                &mut work,
                &mut cancelled,
            )
            .expect("a cancelled cache miss is semantic evidence");
        assert!(cancelled);
        assert!(matches.is_empty());
        let ResolutionCompletion::Incomplete(cancelled_reasons) = cancelled_unconditional else {
            panic!("the scripted source adds cancellation to its raw unconditional box");
        };
        assert!(cancelled_reasons.contains(&ResolutionIncompleteReason::Cancelled));
        let ResolutionCompletion::Incomplete(unconditional_reasons) = &unconditional else {
            unreachable!("the injected unconditional box is incomplete");
        };
        for reason in unconditional_reasons.iter() {
            assert!(cancelled_reasons.contains(reason));
        }
        assert_eq!(cancelled_branches[0], hit_branch);
        assert_eq!(cancelled_branches[1], ResolutionCompletion::Complete);
        assert_eq!(cache.artifact_counts(&cache_paths), (1, 0, 0));

        let retry_token = CancellationToken::new();
        let mut retry_work = 0_usize;
        let mut retry_cancelled = false;
        let (retry_matches, retry_unconditional, retry_branches) =
            read_forward_candidate_artifacts(
                &source,
                Some(&mut cache),
                &requests,
                &retry_token,
                None,
                &mut retry_work,
                &mut retry_cancelled,
            )
            .expect("a fresh retry publishes the fully exhausted miss");
        assert!(!retry_cancelled);
        assert!(retry_matches.is_empty());
        assert_eq!(retry_unconditional, unconditional);
        assert_eq!(retry_branches[0], hit_branch);
        assert_eq!(retry_branches[1], ResolutionCompletion::Complete);
        assert_eq!(cache.artifact_counts(&cache_paths), (2, 0, 0));
        assert_eq!(source.calls.get(), 2);

        let mut hit_work = 0_usize;
        let mut hit_cancelled = false;
        let (hit_matches, hit_unconditional, hit_branches) = read_forward_candidate_artifacts(
            &source,
            Some(&mut cache),
            &requests,
            &CancellationToken::new(),
            None,
            &mut hit_work,
            &mut hit_cancelled,
        )
        .expect("an all-hit replay is source-free");
        assert!(!hit_cancelled);
        assert!(hit_matches.is_empty());
        assert_eq!(hit_unconditional, unconditional);
        assert_eq!(hit_branches[0], hit_branch);
        assert_eq!(hit_branches[1], ResolutionCompletion::Complete);
        assert_eq!(
            source.calls.get(),
            2,
            "all-hit replay performs no source read"
        );
    }

    #[cfg(test)]
    #[test]
    fn bounded_forward_candidate_pages_and_cache_hits_stop_before_publication() {
        // #5671: charge site moved to engine admission; delta = rows the seek over-includes.
        let fixture = shared_fixture(false);
        let requests = [BatchCandidateRequest::new(0, endpoint(fixture.first_node))];
        let cache_paths = CandidatePathStore::default();
        let mut cache = ForwardCandidateArtifactCache::default();
        let caller = CancellationToken::new();
        let stopped_session = ResolutionSession::bounded_with_total_work(
            ReceiverAnalysisBudget::default(),
            0,
            Some(&caller),
        );
        let mut work = 0_usize;
        let mut cancelled = false;
        let (matches, _, _) = read_forward_candidate_artifacts(
            &fixture.source,
            Some(&mut cache),
            &requests,
            stopped_session.cancellation().expect("bounded token"),
            Some(&stopped_session),
            &mut work,
            &mut cancelled,
        )
        .expect("a bounded candidate stop is not a source failure");
        assert!(cancelled);
        assert!(matches.is_empty());
        assert_eq!(cache.artifact_counts(&cache_paths), (0, 0, 0));
        assert!(!caller.is_cancelled());
        assert!(matches!(
            stopped_session.finish(()),
            BoundedResolution::Exceeded {
                limit: ReceiverBudgetLimit::TotalWork,
                work: ReceiverAnalysisWork {
                    setup_nodes: 0,
                    summary_expansions: 0,
                    scope_nodes: 0,
                    resolution_rounds: 0,
                    hierarchy_order_steps: 0,
                },
            }
        ));

        let exact_session = ResolutionSession::bounded_with_total_work(
            ReceiverAnalysisBudget::default(),
            3,
            Some(&caller),
        );
        let mut exact_work = 0_usize;
        let mut exact_cancelled = false;
        let (exact_matches, _, _) = read_forward_candidate_artifacts(
            &fixture.source,
            Some(&mut cache),
            &requests,
            exact_session.cancellation().expect("bounded token"),
            Some(&exact_session),
            &mut exact_work,
            &mut exact_cancelled,
        )
        .expect("an exact candidate budget retries from an empty cache");
        assert!(!exact_cancelled);
        assert_eq!(exact_matches.len(), 1);
        assert_eq!(cache.artifact_counts(&cache_paths), (1, 0, 0));
        assert!(matches!(
            exact_session.finish(()),
            BoundedResolution::Complete {
                work: ReceiverAnalysisWork {
                    setup_nodes: 0,
                    summary_expansions: 0,
                    scope_nodes: 3,
                    resolution_rounds: 0,
                    hierarchy_order_steps: 0,
                },
                ..
            }
        ));

        let warm_session = ResolutionSession::bounded_with_total_work(
            ReceiverAnalysisBudget::default(),
            2,
            Some(&caller),
        );
        let mut warm_work = 0_usize;
        let mut warm_cancelled = false;
        let (warm_matches, _, _) = read_forward_candidate_artifacts(
            &fixture.source,
            Some(&mut cache),
            &requests,
            warm_session.cancellation().expect("bounded token"),
            Some(&warm_session),
            &mut warm_work,
            &mut warm_cancelled,
        )
        .expect("a warm exact candidate budget replays one cache row");
        assert!(!warm_cancelled);
        assert_eq!(warm_matches, exact_matches);
        assert!(matches!(
            warm_session.finish(()),
            BoundedResolution::Complete {
                work: ReceiverAnalysisWork {
                    setup_nodes: 0,
                    summary_expansions: 0,
                    scope_nodes: 2,
                    resolution_rounds: 0,
                    hierarchy_order_steps: 0,
                },
                ..
            }
        ));
    }

    #[cfg(test)]
    #[test]
    fn bounded_cached_candidate_completion_charges_before_evidence_copy() {
        // #5671: charge site moved to engine admission; delta = rows the seek over-includes.
        let source = PreloadedFragmentSource::new([], []);
        let endpoint = endpoint(node("bounded-completion-endpoint"));
        let completion = noncanonical_candidate_completion("bounded-completion");
        let cache_paths = CandidatePathStore::default();
        let mut cache = ForwardCandidateArtifactCache {
            endpoint_matches: HashMap::from_iter([(
                endpoint.clone(),
                CachedForwardEndpointMatch {
                    candidates: Box::new([]),
                    branch_completion: ResolutionCompletion::Complete,
                },
            )]),
            endpoint_classifications: HashMap::default(),
            unconditional_completion: Some(completion.clone()),
            demanded_reference_answers: HashMap::default(),
            finalized_withheld: HashMap::default(),
            expanded_owner_frontiers: HashSet::default(),
            cache_hits: std::cell::Cell::new(0),
        };
        let requests = [BatchCandidateRequest::new(0, endpoint)];
        let caller = CancellationToken::new();

        let stopped = ResolutionSession::bounded_with_total_work(
            ReceiverAnalysisBudget::default(),
            1,
            Some(&caller),
        );
        let mut work = 0_usize;
        let mut cancelled = false;
        let (matches, returned, branches) = read_forward_candidate_artifacts(
            &source,
            Some(&mut cache),
            &requests,
            stopped.cancellation().expect("bounded token"),
            Some(&stopped),
            &mut work,
            &mut cancelled,
        )
        .expect("completion budget stop is not a source failure");
        assert!(cancelled);
        assert!(matches.is_empty());
        assert_eq!(returned, completion);
        assert_eq!(branches.as_ref(), &[ResolutionCompletion::Complete]);
        assert_eq!(cache.artifact_counts(&cache_paths), (1, 0, 0));
        assert!(!caller.is_cancelled());
        assert!(matches!(
            stopped.finish(()),
            BoundedResolution::Exceeded {
                limit: ReceiverBudgetLimit::TotalWork,
                work: ReceiverAnalysisWork {
                    setup_nodes: 0,
                    summary_expansions: 0,
                    scope_nodes: 1,
                    resolution_rounds: 0,
                    hierarchy_order_steps: 0,
                },
            }
        ));

        let exact = ResolutionSession::bounded_with_total_work(
            ReceiverAnalysisBudget::default(),
            2,
            Some(&caller),
        );
        let mut retry_work = 0_usize;
        let mut retry_cancelled = false;
        let (retry_matches, retry_completion, retry_branches) = read_forward_candidate_artifacts(
            &source,
            Some(&mut cache),
            &requests,
            exact.cancellation().expect("bounded token"),
            Some(&exact),
            &mut retry_work,
            &mut retry_cancelled,
        )
        .expect("exact completion budget retries the unchanged cache");
        assert!(!retry_cancelled);
        assert!(retry_matches.is_empty());
        assert_eq!(retry_completion, completion);
        assert_eq!(retry_branches.as_ref(), &[ResolutionCompletion::Complete]);
        assert!(matches!(
            exact.finish(()),
            BoundedResolution::Complete {
                work: ReceiverAnalysisWork {
                    setup_nodes: 0,
                    summary_expansions: 0,
                    scope_nodes: 2,
                    resolution_rounds: 0,
                    hierarchy_order_steps: 0,
                },
                ..
            }
        ));
    }

    #[cfg(test)]
    #[test]
    fn cached_candidate_hit_cancellation_drains_every_noncanonical_branch_box() {
        let inner = PreloadedFragmentSource::new([], []);
        let unconditional = noncanonical_candidate_completion("hit-drain-unconditional");
        let first_branch = noncanonical_candidate_completion("hit-drain-first");
        let second_branch = noncanonical_candidate_completion("hit-drain-second");
        let first_endpoint = endpoint(node("hit-drain-first-endpoint"));
        let second_endpoint = endpoint(node("hit-drain-second-endpoint"));
        let mut cache = ForwardCandidateArtifactCache {
            endpoint_matches: HashMap::from_iter([
                (
                    first_endpoint.clone(),
                    CachedForwardEndpointMatch {
                        candidates: Box::new([]),
                        branch_completion: first_branch.clone(),
                    },
                ),
                (
                    second_endpoint.clone(),
                    CachedForwardEndpointMatch {
                        candidates: Box::new([]),
                        branch_completion: second_branch.clone(),
                    },
                ),
            ]),
            endpoint_classifications: HashMap::default(),
            unconditional_completion: Some(unconditional.clone()),
            demanded_reference_answers: HashMap::default(),
            finalized_withheld: HashMap::default(),
            expanded_owner_frontiers: HashSet::default(),
            cache_hits: std::cell::Cell::new(0),
        };
        let requests = [
            BatchCandidateRequest::new(0, first_endpoint),
            BatchCandidateRequest::new(1, second_endpoint),
        ];

        let mut observed_cancellation = false;
        for checks in 1..=24 {
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let mut work = 0_usize;
            let mut cancelled = false;
            let (matches, returned_unconditional, branches) = read_forward_candidate_artifacts(
                &inner,
                Some(&mut cache),
                &requests,
                &cancellation,
                None,
                &mut work,
                &mut cancelled,
            )
            .expect("cache-hit cancellation has no source failure");
            if !cancelled {
                continue;
            }
            observed_cancellation = true;
            assert!(matches.is_empty());
            assert_eq!(returned_unconditional, unconditional);
            assert_eq!(branches[0], first_branch);
            assert_eq!(branches[1], second_branch);
        }
        assert!(
            observed_cancellation,
            "the threshold sweep must interrupt cache-hit completion replay"
        );
    }

    #[cfg(test)]
    #[test]
    fn cached_candidate_composition_cancellation_retains_the_full_raw_path_box() {
        let fixture = seeded_fixture(PrecedenceTier::LexicalBinding);
        let seed = reference_seed(&fixture.source, ResolutionQuery::new(fixture.reference));
        let request = seeded_reference_request(seed, [seeded_alternatives(&fixture)[0].clone()]);
        let source = FaultingSource::new(&fixture.source, TestFault::None);
        let mut cache_paths = CandidatePathStore::default();
        let mut cache = ForwardCandidateArtifactCache::default();
        let engine = BatchResolutionEngine::new(&source);

        let warmed = engine
            .resolve_seeded_reference_cached(
                &request,
                &CancellationToken::new(),
                &mut cache,
                &mut cache_paths,
            )
            .expect("the initial producer stitch warms every immutable artifact");
        assert_eq!(warmed.targets(), &[fixture.first_target]);
        {
            assert_eq!(cache.artifact_counts(&cache_paths), (1, 1, 2));
            assert_eq!(
                cache.endpoint_classifications[&fixture.first_owner],
                BatchEndpointClassification::new(fixture.first_owner, None, None),
                "the seeded alternative's boundary endpoint is classified once"
            );
            let target_classifications = cache
                .endpoint_classifications
                .values()
                .filter(|classification| classification.definition() == Some(fixture.first_target))
                .count();
            assert_eq!(
                target_classifications, 1,
                "the hydrated candidate's definition endpoint is classified once"
            );
        }
        let source_counts = (
            source.forward_matches.get(),
            source.hydrated_candidates.borrow().len(),
            source.classified_batch_sizes.borrow().len(),
        );

        // Find a token budget that is strictly larger than every check in the
        // short all-hit replay. Start a separate store with more than that
        // many cancellation quanta of witness steps, so the same budget
        // expires during composition. The earlier domain has no live frame;
        // no installed entry is changed while its domain is in use.
        let mut short_hit_budget = None;
        for checks in 1..=4096 {
            let answer = engine
                .resolve_seeded_reference_cached(
                    &request,
                    &CancellationToken::cancel_after_checks_for_test(checks),
                    &mut cache,
                    &mut cache_paths,
                )
                .expect("cache-hit cancellation is semantic control flow");
            if !answer
                .completion()
                .contains_reason(ResolutionIncompleteReason::Cancelled)
            {
                short_hit_budget = Some(checks);
                break;
            }
        }
        let short_hit_budget =
            short_hit_budget.expect("the bounded short cache-hit replay completes");
        assert_eq!(
            (
                source.forward_matches.get(),
                source.hydrated_candidates.borrow().len(),
                source.classified_batch_sizes.borrow().len(),
            ),
            source_counts,
            "calibrating cache hits performs no source work"
        );

        let path_gap = noncanonical_candidate_completion("cached-hydration-clone-gap");
        let long_witness_count = short_hit_budget
            .checked_add(1)
            .and_then(|checks| checks.checked_mul(CANCELLATION_QUANTUM))
            .and_then(|iterations| iterations.checked_mul(2))
            .expect("the bounded cache-hit clone witness count must fit usize");
        let (candidate, long_path) = {
            let (&candidate, cached) = cache_paths
                .paths
                .iter()
                .next()
                .expect("the warm stitch cached one hydrated path");
            let witnesses = (0..long_witness_count)
                .map(|ordinal| {
                    WitnessStep::Node(node(&format!("cached-hydration-clone-witness-{ordinal}")))
                })
                .collect::<Vec<_>>();
            (
                candidate,
                PartialPath::new(
                    cached.start().clone(),
                    cached.end().clone(),
                    cached.precedence().to_vec(),
                    witnesses,
                    path_gap.clone(),
                ),
            )
        };
        cache_paths = CandidatePathStore {
            paths: [(candidate, long_path.clone())].into_iter().collect(),
        };

        let cancelled = engine
            .resolve_seeded_reference_cached(
                &request,
                &CancellationToken::cancel_after_checks_for_test(short_hit_budget),
                &mut cache,
                &mut cache_paths,
            )
            .expect("interrupted candidate composition is semantic control flow");
        assert!(cancelled.targets().is_empty());
        assert!(cancelled.witnesses().is_empty());
        assert!(
            cancelled
                .completion()
                .contains_reason(ResolutionIncompleteReason::Cancelled)
        );
        let ResolutionCompletion::Incomplete(path_reasons) = &path_gap else {
            unreachable!("the injected path completion is incomplete")
        };
        for reason in path_reasons.iter() {
            assert!(
                cancelled.completion().contains_reason(*reason),
                "interrupted composition retains the complete cached raw path operand"
            );
        }
        assert_eq!(cache_paths.paths[&candidate], long_path);
        assert_eq!(cache.artifact_counts(&cache_paths), (1, 1, 2));
        assert_eq!(
            (
                source.forward_matches.get(),
                source.hydrated_candidates.borrow().len(),
                source.classified_batch_sizes.borrow().len(),
            ),
            source_counts,
            "an interrupted cache hit performs no source call"
        );

        let retried = engine
            .resolve_seeded_reference_cached(
                &request,
                &CancellationToken::new(),
                &mut cache,
                &mut cache_paths,
            )
            .expect("a fresh cache-hit retry is exact");
        assert_eq!(retried.targets(), &[fixture.first_target]);
        assert_eq!(retried.completion(), &path_gap);
        assert_eq!(cache_paths.paths[&candidate], long_path);
        assert_eq!(
            (
                source.forward_matches.get(),
                source.hydrated_candidates.borrow().len(),
                source.classified_batch_sizes.borrow().len(),
            ),
            source_counts,
            "the fresh retry also remains source-free"
        );
    }

    #[cfg(test)]
    #[test]
    fn typed_transfer_propagates_coverage() {
        let source_slot = semantic("batch-type-source");
        let first_slot = semantic("batch-type-first");
        let second_slot = semantic("batch-type-second");
        let row_gap = semantic("batch-type-row-gap");
        let source = PreloadedFragmentSource::new([], []).with_type_transfer_rules([
            (
                source_slot,
                TypeTransferRule::new(
                    semantic("batch-copy-rule"),
                    first_slot,
                    LayerChange::NONE,
                    TypeTransferValueTransform::Preserve,
                    ResolutionCompletion::Complete,
                ),
            ),
            (
                source_slot,
                TypeTransferRule::new(
                    semantic("batch-address-rule"),
                    second_slot,
                    LayerChange::push(TypeLayers::pointers(2)),
                    TypeTransferValueTransform::Preserve,
                    ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(row_gap),
                    ]),
                ),
            ),
        ]);
        let incoming_gap = semantic("batch-type-incoming-gap");
        let state = TypedFrontierState::new(
            source_slot,
            [
                ResolutionSlotValue::type_object(ResolutionTypeRef::new(semantic("Receiver"), 0)),
                ResolutionSlotValue::runtime(ResolutionTypeRef::new(semantic("Receiver"), 1), true),
            ],
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                incoming_gap,
            )]),
        );
        let cancellation = CancellationToken::new();

        let batched = BatchResolutionEngine::new(&source)
            .transfer_types(&state, &cancellation)
            .expect("preloaded batch transfer is infallible");

        assert!(batched.0.iter().all(|alternative| matches!(
            alternative.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(incoming_gap))
        )));
        let first = batched
            .0
            .iter()
            .find(|alternative| alternative.slot() == first_slot)
            .expect("first copy-rule alternative");
        assert!(matches!(
            first.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if !reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(row_gap))
        ));
        let second = batched
            .0
            .iter()
            .find(|alternative| alternative.slot() == second_slot)
            .expect("second copy-rule alternative");
        assert!(matches!(
            second.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(row_gap))
        ));
        assert!(matches!(
            batched.1,
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(row_gap))
        ));
    }

    #[cfg(test)]
    #[test]
    fn empty_typed_transfer_retains_source_coverage_gap() {
        let source = PreloadedFragmentSource::default();
        let faulting = FaultingSource::new(&source, TestFault::EmptyTypeTransferWithGap);
        let state = TypedFrontierState::new(
            semantic("empty-batch-type-source"),
            [runtime_type("Receiver")],
            ResolutionCompletion::Complete,
        );

        let (alternatives, completion) = BatchResolutionEngine::new(&faulting)
            .transfer_types(&state, &CancellationToken::new())
            .expect("coverage gap is semantic evidence");

        assert!(alternatives.is_empty());
        assert!(matches!(
            completion,
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(
                    semantic("type-transfer-coverage-gap")
                ))
        ));
    }

    #[cfg(test)]
    #[test]
    fn typed_transfer_cancellation_discards_partial_alternatives() {
        let source_slot = semantic("cancelled-batch-type-source");
        let incoming_gap = semantic("cancelled-batch-incoming-gap");
        let rule_gap = semantic("cancelled-batch-rule-gap");
        let source =
            PreloadedFragmentSource::new([], []).with_type_transfer_rules((0..64).map(|ordinal| {
                (
                    source_slot,
                    TypeTransferRule::new(
                        semantic(&format!("cancelled-rule-{ordinal}")),
                        semantic(&format!("cancelled-target-{ordinal}")),
                        LayerChange::NONE,
                        TypeTransferValueTransform::Preserve,
                        if ordinal == 0 {
                            ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(rule_gap),
                            ])
                        } else {
                            ResolutionCompletion::Complete
                        },
                    ),
                )
            }));
        let state = TypedFrontierState::new(
            source_slot,
            [runtime_type("Receiver")],
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                incoming_gap,
            )]),
        );
        let cancellation = CancellationToken::cancel_after_checks_for_test(3);

        let (alternatives, completion) = BatchResolutionEngine::new(&source)
            .transfer_types(&state, &cancellation)
            .expect("cancellation is semantic incompleteness");

        assert!(alternatives.is_empty());
        assert!(matches!(
            completion,
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::Cancelled)
                    && reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(incoming_gap))
                    && reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(rule_gap))
        ));
    }

    #[cfg(test)]
    #[test]
    fn cancellation_discards_the_level_and_cannot_publish_a_complete_negative() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(&fixture.source, TestFault::CancelOnHydration);
        let batch = ReferenceSeedBatch::new(
            [fixture.first_reference, fixture.second_reference]
                .map(ResolutionQuery::new)
                .map(|query| reference_seed(&fixture.source, query)),
        );

        let answer = BatchResolutionEngine::new(&source)
            .resolve_reference_batch(&batch, &CancellationToken::new())
            .expect("cancellation is a typed incomplete result");

        assert_eq!(answer.answers().len(), 2);
        assert!(answer.answers().iter().all(|entry| {
            entry.answer().targets().is_empty()
                && matches!(
                    entry.answer().completion(),
                    ResolutionCompletion::Incomplete(reasons)
                        if reasons.contains(&ResolutionIncompleteReason::Cancelled)
                )
        }));
        assert!(matches!(
            answer.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::Cancelled)
        ));
    }

    #[cfg(test)]
    #[test]
    fn seeded_cancellation_discards_all_owner_alternatives_atomically() {
        let fixture = seeded_fixture(PrecedenceTier::ExplicitImport);
        let source = FaultingSource::new(&fixture.source, TestFault::CancelOnHydration);
        let seed = reference_seed(&fixture.source, ResolutionQuery::new(fixture.reference));
        let request = seeded_reference_request(seed, seeded_alternatives(&fixture));
        let cancellation = CancellationToken::new();

        let answer = BatchResolutionEngine::new(&source)
            .resolve_seeded_reference(&request, &cancellation)
            .expect("cancellation is typed incompleteness");

        assert!(answer.targets().is_empty());
        assert!(answer.witnesses().is_empty());
        assert!(matches!(
            answer.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::Cancelled)
        ));
    }

    #[cfg(test)]
    #[test]
    fn seeded_initialization_cancellation_drains_every_alternative_completion() {
        let fixture = seeded_fixture(PrecedenceTier::ExplicitImport);
        let source = FaultingSource::new(&fixture.source, TestFault::None);
        let seed = reference_seed(&fixture.source, ResolutionQuery::new(fixture.reference));
        let alternatives = (0..=CANCELLATION_QUANTUM)
            .map(|ordinal| {
                let reason = ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!(
                    "seeded-initialization-gap-{ordinal}"
                )));
                seeded_partial_path(
                    derivation_key(&format!("seeded-initialization-path-{ordinal}")),
                    path(
                        fixture.reference_node,
                        fixture.first_owner,
                        ResolutionCompletion::incomplete([reason]),
                    ),
                )
            })
            .collect::<Vec<_>>();
        let request = seeded_reference_request(seed, alternatives);
        // The initial boundary remains live. Cancellation is first observed
        // while retaining the already-owned alternative completion boxes.
        let cancellation = CancellationToken::cancel_after_checks_for_test(2);

        let answer = BatchResolutionEngine::new(&source)
            .resolve_seeded_reference(&request, &cancellation)
            .expect("seed initialization cancellation is typed incompleteness");

        assert!(answer.targets().is_empty());
        assert!(answer.witnesses().is_empty());
        assert_eq!(source.forward_matches.get(), 0);
        let ResolutionCompletion::Incomplete(reasons) = answer.completion() else {
            panic!("cancelled seed initialization must be incomplete");
        };
        assert!(reasons.contains(&ResolutionIncompleteReason::Cancelled));
        for ordinal in 0..=CANCELLATION_QUANTUM {
            assert!(
                reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                    &format!("seeded-initialization-gap-{ordinal}")
                )))
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn seeded_source_error_returns_no_publishable_answer() {
        let fixture = seeded_fixture(PrecedenceTier::ExplicitImport);
        let source = FaultingSource::new(&fixture.source, TestFault::FailOnForwardMatch);
        let seed = reference_seed(&fixture.source, ResolutionQuery::new(fixture.reference));
        let request = seeded_reference_request(seed, seeded_alternatives(&fixture));

        let result = BatchResolutionEngine::new(&source)
            .resolve_seeded_reference(&request, &CancellationToken::new());

        let error = result.expect_err("a source failure must fail the whole seeded operation");
        assert!(error.to_string().contains("injected seeded source failure"));
        assert_eq!(source.forward_matches.get(), 1);
        assert!(source.hydrated_candidates.borrow().is_empty());
    }

    #[cfg(test)]
    #[test]
    fn source_error_after_a_completed_level_returns_no_publishable_batch() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(&fixture.source, TestFault::FailOnSecondForwardMatch);
        let batch = ReferenceSeedBatch::new(
            [fixture.first_reference, fixture.second_reference]
                .map(ResolutionQuery::new)
                .map(|query| reference_seed(&fixture.source, query)),
        );

        let result = BatchResolutionEngine::new(&source)
            .resolve_reference_batch(&batch, &CancellationToken::new());

        assert!(result.is_err());
        assert_eq!(source.forward_matches.get(), 2);
    }

    #[cfg(test)]
    #[test]
    fn semantic_incompleteness_propagates_through_batch_selection() {
        let owner = fragment("incomplete-fragment");
        let reference = semantic("incomplete-reference");
        let target = semantic("incomplete-target");
        let gap = semantic("incomplete-gap");
        let reference_node = node("incomplete-reference-node");
        let target_node = node("incomplete-target-node");
        let source = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            owner,
            [
                (reference_node, BindingNodeKind::Reference(reference)),
                (target_node, BindingNodeKind::Definition(target)),
            ],
            [(
                path_id("incomplete-path"),
                path(
                    reference_node,
                    target_node,
                    ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(gap),
                    ]),
                ),
            )],
        )]);

        let answer = BatchResolutionEngine::new(&source)
            .resolve_reference_batch(
                &ReferenceSeedBatch::single(ReferenceSeed::new(
                    owner,
                    ResolutionQuery::new(reference),
                    reference_node,
                    ResolutionCompletion::Complete,
                )),
                &CancellationToken::new(),
            )
            .expect("preloaded batch source is infallible");

        assert_eq!(answer.answer(reference).unwrap().targets(), &[target]);
        assert!(matches!(
            answer.answer(reference).unwrap().completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(gap))
        ));
        assert_eq!(
            answer.completion(),
            answer.answer(reference).unwrap().completion()
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("34a9dc50d012: a chosen route must discharge only the losing branch gap")]
    fn higher_ranked_seed_route_discharges_an_endpoint_sibling_gap() {
        let owner = fragment("endpoint-terminal-fragment");
        let reference = semantic("endpoint-terminal-reference");
        let target = semantic("endpoint-terminal-target");
        let choice = semantic("endpoint-terminal-choice");
        let reference_node = node("endpoint-terminal-reference-node");
        let target_node = node("endpoint-terminal-target-node");
        let incomplete_endpoint = node("endpoint-terminal-incomplete-endpoint");
        let source = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            owner,
            [
                (reference_node, BindingNodeKind::Reference(reference)),
                (target_node, BindingNodeKind::Definition(target)),
                (incomplete_endpoint, BindingNodeKind::Scope),
            ],
            [],
        )]);
        let faulting = FaultingSource::new(&source, TestFault::ForwardMatchWithGap);
        let seed = reference_seed(&source, ResolutionQuery::new(reference));
        let request = seeded_reference_request(
            seed,
            [
                seeded_partial_path(
                    derivation_key("endpoint-terminal-winning-route"),
                    ranked_path(
                        reference_node,
                        target_node,
                        choice,
                        PrecedenceTier::LexicalBinding,
                    ),
                ),
                seeded_partial_path(
                    derivation_key("endpoint-terminal-losing-route"),
                    ranked_path(
                        reference_node,
                        incomplete_endpoint,
                        choice,
                        PrecedenceTier::ExplicitImport,
                    ),
                ),
            ],
        );

        let answer = BatchResolutionEngine::new(&faulting)
            .resolve_seeded_reference(&request, &CancellationToken::new())
            .expect("faulting preload source is infallible");

        assert_eq!(answer.targets(), &[target]);
        assert_eq!(answer.completion(), &ResolutionCompletion::Complete);
    }

    #[cfg(test)]
    #[test]
    #[hardwon("34a9dc50d012: batch and point APIs disagreed on a losing terminal gap")]
    fn batch_discharges_a_losing_terminal_gap() {
        let owner = fragment("terminal-parity-fragment");
        let reference = semantic("terminal-parity-reference");
        let target = semantic("terminal-parity-target");
        let choice = semantic("terminal-parity-choice");
        let gap = semantic("terminal-parity-gap");
        let reference_node = node("terminal-parity-reference-node");
        let target_node = node("terminal-parity-target-node");
        let dead_end = node("terminal-parity-dead-end");
        let losing = ranked_path(
            reference_node,
            dead_end,
            choice,
            PrecedenceTier::ExplicitImport,
        )
        .with_additional_completion(&ResolutionCompletion::incomplete([
            ResolutionIncompleteReason::UnsupportedSemantic(gap),
        ]));
        let source = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            owner,
            [
                (reference_node, BindingNodeKind::Reference(reference)),
                (target_node, BindingNodeKind::Definition(target)),
                (dead_end, BindingNodeKind::Scope),
            ],
            [
                (
                    path_id("terminal-parity-winner"),
                    ranked_path(
                        reference_node,
                        target_node,
                        choice,
                        PrecedenceTier::LexicalBinding,
                    ),
                ),
                (path_id("terminal-parity-loser"), losing),
            ],
        )]);
        let cancellation = CancellationToken::new();

        let batch = BatchResolutionEngine::new(&source)
            .resolve_reference(ResolutionQuery::new(reference), &cancellation)
            .expect("preloaded batch source is infallible");

        assert_eq!(batch.targets(), &[target]);
        assert_eq!(batch.completion(), &ResolutionCompletion::Complete);
    }

    #[cfg(test)]
    #[test]
    fn zero_seed_enumeration_gap_makes_broad_summary_incomplete() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(&fixture.source, TestFault::EnumerationGapWithoutSeeds);
        let mut staged_batches = 0;

        let summary = BatchResolutionEngine::new(&source)
            .stream_all_reference_batches(
                MAX_REFERENCE_SEEDS_PER_BATCH,
                &CancellationToken::new(),
                &mut |_| {
                    staged_batches += 1;
                    Ok(())
                },
            )
            .expect("semantic enumeration gaps are typed incompleteness");

        assert_eq!(staged_batches, 0);
        assert!(matches!(
            summary.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(
                    semantic("enumeration-coverage-gap")
                ))
        ));
    }

    #[cfg(test)]
    #[test]
    fn forward_match_cancellation_preserves_returned_gap_evidence() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(&fixture.source, TestFault::CancelOnForwardMatchWithGap);

        let answer = BatchResolutionEngine::new(&source)
            .resolve_reference(
                ResolutionQuery::new(fixture.first_reference),
                &CancellationToken::new(),
            )
            .expect("cancellation and semantic gaps are typed incompleteness");

        assert!(answer.targets().is_empty());
        assert!(matches!(
            answer.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::Cancelled)
                    && reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(
                        semantic("candidate-coverage-gap")
                    ))
        ));
    }

    #[cfg(test)]
    #[test]
    fn reference_seed_cancellation_preserves_returned_gap_evidence() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(&fixture.source, TestFault::CancelOnReferenceSeedWithGap);

        let answer = BatchResolutionEngine::new(&source)
            .resolve_reference(
                ResolutionQuery::new(fixture.first_reference),
                &CancellationToken::new(),
            )
            .expect("seed cancellation and gaps are typed incompleteness");

        assert!(answer.targets().is_empty());
        assert!(matches!(
            answer.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::Cancelled)
                    && reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(
                        semantic("cancelled-reference-seed-gap")
                    ))
        ));
    }

    #[cfg(test)]
    #[test]
    fn plural_reference_seed_default_is_atomic_and_preserves_a_sole_source_box() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(
            &fixture.source,
            TestFault::CancelFirstReferenceSeedWithNoncanonicalGap,
        );
        let queries = [
            ResolutionQuery::new(fixture.first_reference),
            ResolutionQuery::new(fixture.second_reference),
        ];
        let high = ResolutionIncompleteReason::UnsupportedSemantic(semantic(
            "plural-reference-seed-noncanonical-high",
        ));
        let low = ResolutionIncompleteReason::UnsupportedSemantic(semantic(
            "plural-reference-seed-noncanonical-low",
        ));
        let exact =
            ResolutionCompletion::Incomplete(vec![high, low, high].into_boxed_slice().into());

        let cancelled = source
            .lookup_reference_seeds(&queries, &CancellationToken::new())
            .expect("the compatibility plural seed source is infallible");
        assert_eq!(cancelled.terminal(), ReferenceSeedReadTerminal::Cancelled);
        assert!(cancelled.rows().is_empty());
        assert_eq!(cancelled.evidence(), &exact);
        assert_eq!(
            source.reference_seeds.get(),
            1,
            "cancellation must suppress the entire remaining scalar prefix"
        );

        let retry = source
            .lookup_reference_seeds(&queries, &CancellationToken::new())
            .expect("a fresh token retries the same immutable source");
        assert_eq!(retry.terminal(), ReferenceSeedReadTerminal::Exhausted);
        assert_eq!(retry.evidence(), &ResolutionCompletion::Complete);
        assert_eq!(retry.rows().len(), queries.len());
        for (request_ordinal, (query, row)) in queries.into_iter().zip(retry.rows()).enumerate() {
            assert_eq!(row.request_ordinal(), request_ordinal);
            assert_eq!(row.query(), query);
            assert_eq!(row.seed().map(ReferenceSeed::query), Some(query));
        }
    }

    #[cfg(test)]
    #[test]
    fn returned_seed_cancelled_evidence_stops_before_path_construction() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(
            &fixture.source,
            TestFault::ReferenceSeedWithCancelledEvidence,
        );
        let cancellation = CancellationToken::new();

        let answer = BatchResolutionEngine::new(&source)
            .resolve_reference(ResolutionQuery::new(fixture.first_reference), &cancellation)
            .expect("source-returned cancellation is typed incompleteness");

        assert!(
            !cancellation.is_cancelled(),
            "the source leaves the token live"
        );
        assert!(answer.targets().is_empty());
        assert!(answer.witnesses().is_empty());
        assert_eq!(source.forward_matches.get(), 0);
        assert!(matches!(
            answer.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::Cancelled)
                    && reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(
                        semantic("returned-cancelled-reference-seed-gap")
                    ))
        ));
    }

    #[cfg(test)]
    #[test]
    fn raw_reverse_pages_every_high_fanout_source_relation_without_changing_rows() {
        fn source(reverse_rows: bool) -> (PreloadedFragmentSource, SemanticId, BindingNodeId) {
            let owner = fragment("raw-reverse-paged-source");
            let target = semantic("raw-reverse-paged-target");
            let target_node = node("raw-reverse-paged-target-node");
            let mut nodes = vec![(target_node, BindingNodeKind::Definition(target))];
            let mut paths = Vec::new();
            for ordinal in 0..=MAX_SOURCE_ROWS_PER_BATCH {
                let reference = semantic(&format!("raw-reverse-paged-reference-{ordinal}"));
                let reference_node = node(&format!("raw-reverse-paged-reference-node-{ordinal}"));
                let seam = node(&format!("raw-reverse-paged-seam-{ordinal}"));
                nodes.push((reference_node, BindingNodeKind::Reference(reference)));
                nodes.push((seam, BindingNodeKind::Scope));
                paths.push((
                    path_id(&format!("raw-reverse-paged-entry-{ordinal}")),
                    path(reference_node, seam, ResolutionCompletion::Complete),
                ));
                paths.push((
                    path_id(&format!("raw-reverse-paged-exit-{ordinal}")),
                    path(seam, target_node, ResolutionCompletion::Complete),
                ));
            }
            if reverse_rows {
                paths.reverse();
            }
            (
                PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
                    owner, nodes, paths,
                )]),
                target,
                target_node,
            )
        }

        let (ordered_source, target, target_node) = source(false);
        let recording = FaultingSource::new(&ordered_source, TestFault::None);
        let ordered = BatchResolutionEngine::new(&recording)
            .reverse_candidate_references(&[(target, target_node)], &CancellationToken::new())
            .expect("preloaded raw reverse reads are infallible")
            .into_parts();
        let storage_order =
            FaultingSource::new(&ordered_source, TestFault::ReverseReverseCandidateStream);
        let storage_order = BatchResolutionEngine::new(&storage_order)
            .reverse_candidate_references(&[(target, target_node)], &CancellationToken::new())
            .expect("reverse storage-cursor order is immaterial")
            .into_parts();
        assert_eq!(ordered, storage_order);

        let duplicate = FaultingSource::new(&ordered_source, TestFault::DuplicateReverseCandidate);
        let duplicate = BatchResolutionEngine::new(&duplicate)
            .reverse_candidate_references(&[(target, target_node)], &CancellationToken::new())
            .expect_err("duplicate reverse candidate identities must fail closed");
        assert!(duplicate.to_string().contains("repeated natural identity"));

        let (reversed, reversed_target, reversed_target_node) = source(true);
        let reversed = BatchResolutionEngine::new(&reversed)
            .reverse_candidate_references(
                &[(reversed_target, reversed_target_node)],
                &CancellationToken::new(),
            )
            .expect("reordered preloaded raw reverse reads are infallible")
            .into_parts();

        assert_eq!(ordered, reversed);
        assert_eq!(ordered.0.len(), MAX_SOURCE_ROWS_PER_BATCH + 1);
        assert!(ordered.1.is_empty());
        assert_eq!(ordered.3.as_ref(), &[ResolutionCompletion::Complete]);
        for sizes in [
            &recording.classified_batch_sizes,
            &recording.reverse_match_batch_sizes,
            &recording.hydration_batch_sizes,
        ] {
            assert!(
                sizes
                    .borrow()
                    .iter()
                    .all(|&size| size <= MAX_SOURCE_ROWS_PER_BATCH),
                "every source page must respect the explicit row cap: {:?}",
                sizes.borrow()
            );
            assert!(
                sizes.borrow().contains(&MAX_SOURCE_ROWS_PER_BATCH),
                "the law must exercise one full source page: {:?}",
                sizes.borrow()
            );
        }
        assert!(
            recording.classified_batch_sizes.borrow().contains(&1),
            "the final classification page must contain the fanout remainder"
        );
        assert!(
            recording.reverse_match_batch_sizes.borrow().contains(&1),
            "the reverse matcher must receive the one-endpoint fanout request"
        );
        assert!(
            recording
                .reverse_match_output_page_sizes
                .borrow()
                .iter()
                .all(|&size| (1..=MAX_SOURCE_ROWS_PER_BATCH).contains(&size)),
            "every returned reverse match page must respect the row cap: {:?}",
            recording.reverse_match_output_page_sizes.borrow()
        );
        assert!(
            recording
                .reverse_match_output_page_sizes
                .borrow()
                .contains(&MAX_SOURCE_ROWS_PER_BATCH),
            "one endpoint must emit one full reverse output page"
        );
        assert!(
            recording
                .reverse_match_output_page_sizes
                .borrow()
                .contains(&1),
            "one endpoint must emit the reverse output remainder"
        );
        assert!(
            recording.hydration_batch_sizes.borrow().contains(&1),
            "the final hydration page must contain the fanout remainder"
        );
    }

    #[cfg(test)]
    #[test]
    fn forward_pages_every_high_fanout_source_relation_without_changing_answer() {
        fn source(reverse_rows: bool) -> (PreloadedFragmentSource, SemanticId) {
            let owner = fragment("forward-paged-source");
            let reference = semantic("forward-paged-reference");
            let reference_node = node("forward-paged-reference-node");
            let mut nodes = vec![(reference_node, BindingNodeKind::Reference(reference))];
            let mut paths = Vec::new();
            for ordinal in 0..=MAX_SOURCE_ROWS_PER_BATCH {
                let seam = node(&format!("forward-paged-seam-{ordinal}"));
                let target = semantic(&format!("forward-paged-target-{ordinal}"));
                let target_node = node(&format!("forward-paged-target-node-{ordinal}"));
                nodes.push((seam, BindingNodeKind::Scope));
                nodes.push((target_node, BindingNodeKind::Definition(target)));
                paths.push((
                    path_id(&format!("forward-paged-entry-{ordinal}")),
                    path(reference_node, seam, ResolutionCompletion::Complete),
                ));
                paths.push((
                    path_id(&format!("forward-paged-exit-{ordinal}")),
                    path(seam, target_node, ResolutionCompletion::Complete),
                ));
            }
            if reverse_rows {
                paths.reverse();
            }
            (
                PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
                    owner, nodes, paths,
                )]),
                reference,
            )
        }

        let (ordered_source, reference) = source(false);
        let recording = FaultingSource::new(&ordered_source, TestFault::None);
        let ordered = BatchResolutionEngine::new(&recording)
            .resolve_reference(ResolutionQuery::new(reference), &CancellationToken::new())
            .expect("preloaded forward reads are infallible");
        let storage_order =
            FaultingSource::new(&ordered_source, TestFault::ReverseForwardCandidateStream);
        let storage_order = BatchResolutionEngine::new(&storage_order)
            .resolve_reference(ResolutionQuery::new(reference), &CancellationToken::new())
            .expect("forward storage-cursor order is immaterial");
        assert_eq!(ordered, storage_order);

        let duplicate = FaultingSource::new(&ordered_source, TestFault::DuplicateForwardCandidate);
        let duplicate = BatchResolutionEngine::new(&duplicate)
            .resolve_reference(ResolutionQuery::new(reference), &CancellationToken::new())
            .expect_err("duplicate forward candidate identities must fail closed");
        assert!(duplicate.to_string().contains("repeated natural identity"));

        let (reversed, reversed_reference) = source(true);
        let reversed = BatchResolutionEngine::new(&reversed)
            .resolve_reference(
                ResolutionQuery::new(reversed_reference),
                &CancellationToken::new(),
            )
            .expect("reordered preloaded forward reads are infallible");

        assert_eq!(ordered, reversed);
        assert_eq!(ordered.targets().len(), MAX_SOURCE_ROWS_PER_BATCH + 1);
        assert_eq!(ordered.completion(), &ResolutionCompletion::Complete);
        for sizes in [
            &recording.classified_batch_sizes,
            &recording.forward_match_batch_sizes,
            &recording.hydration_batch_sizes,
        ] {
            assert!(
                sizes
                    .borrow()
                    .iter()
                    .all(|&size| size <= MAX_SOURCE_ROWS_PER_BATCH),
                "every forward source page must respect the explicit row cap: {:?}",
                sizes.borrow()
            );
            assert!(
                sizes.borrow().contains(&MAX_SOURCE_ROWS_PER_BATCH),
                "the law must exercise one full forward source page: {:?}",
                sizes.borrow()
            );
            assert!(
                sizes.borrow().contains(&1),
                "the law must exercise the forward page remainder: {:?}",
                sizes.borrow()
            );
        }
        assert!(
            recording
                .forward_match_output_page_sizes
                .borrow()
                .iter()
                .all(|&size| (1..=MAX_SOURCE_ROWS_PER_BATCH).contains(&size)),
            "every returned forward match page must respect the row cap: {:?}",
            recording.forward_match_output_page_sizes.borrow()
        );
        assert!(
            recording
                .forward_match_output_page_sizes
                .borrow()
                .contains(&MAX_SOURCE_ROWS_PER_BATCH),
            "one endpoint must emit one full forward output page"
        );
        assert!(
            recording
                .forward_match_output_page_sizes
                .borrow()
                .contains(&1),
            "one endpoint must emit the forward output remainder"
        );
    }

    #[cfg(test)]
    #[test]
    fn cancellation_after_one_high_fanout_match_page_is_atomic_in_both_directions() {
        let forward_fragment = fragment("forward-output-page-cancellation");
        let forward_reference = semantic("forward-output-page-cancellation-reference");
        let forward_reference_node = node("forward-output-page-cancellation-reference-node");
        let mut forward_nodes = vec![(
            forward_reference_node,
            BindingNodeKind::Reference(forward_reference),
        )];
        let mut forward_paths = Vec::new();
        for ordinal in 0..=MAX_SOURCE_ROWS_PER_BATCH {
            let target = semantic(&format!(
                "forward-output-page-cancellation-target-{ordinal}"
            ));
            let target_node = node(&format!(
                "forward-output-page-cancellation-target-node-{ordinal}"
            ));
            forward_nodes.push((target_node, BindingNodeKind::Definition(target)));
            forward_paths.push((
                path_id(&format!("forward-output-page-cancellation-path-{ordinal}")),
                path(
                    forward_reference_node,
                    target_node,
                    ResolutionCompletion::Complete,
                ),
            ));
        }
        let forward_source = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            forward_fragment,
            forward_nodes,
            forward_paths,
        )]);
        let forward =
            FaultingSource::new(&forward_source, TestFault::CancelAfterFirstForwardMatchPage);
        let forward_answer = BatchResolutionEngine::new(&forward)
            .resolve_reference(
                ResolutionQuery::new(forward_reference),
                &CancellationToken::new(),
            )
            .expect("cancelled preloaded forward output paging is infallible");
        assert!(forward_answer.targets().is_empty());
        assert!(forward_answer.witnesses().is_empty());
        assert!(
            forward_answer
                .completion()
                .contains_reason(ResolutionIncompleteReason::Cancelled)
        );
        assert_eq!(
            forward.forward_match_output_page_sizes.borrow().as_slice(),
            &[MAX_SOURCE_ROWS_PER_BATCH]
        );

        let reverse_fragment = fragment("reverse-output-page-cancellation");
        let reverse_target = semantic("reverse-output-page-cancellation-target");
        let reverse_target_node = node("reverse-output-page-cancellation-target-node");
        let mut reverse_nodes = vec![(
            reverse_target_node,
            BindingNodeKind::Definition(reverse_target),
        )];
        let mut reverse_paths = Vec::new();
        for ordinal in 0..=MAX_SOURCE_ROWS_PER_BATCH {
            let reference = semantic(&format!(
                "reverse-output-page-cancellation-reference-{ordinal}"
            ));
            let reference_node = node(&format!(
                "reverse-output-page-cancellation-reference-node-{ordinal}"
            ));
            reverse_nodes.push((reference_node, BindingNodeKind::Reference(reference)));
            reverse_paths.push((
                path_id(&format!("reverse-output-page-cancellation-path-{ordinal}")),
                path(
                    reference_node,
                    reverse_target_node,
                    ResolutionCompletion::Complete,
                ),
            ));
        }
        let reverse_source = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            reverse_fragment,
            reverse_nodes,
            reverse_paths,
        )]);
        let reverse =
            FaultingSource::new(&reverse_source, TestFault::CancelAfterFirstReverseMatchPage);
        let reverse_answer = BatchResolutionEngine::new(&reverse)
            .reverse_candidate_references(
                &[(reverse_target, reverse_target_node)],
                &CancellationToken::new(),
            )
            .expect("cancelled preloaded reverse output paging is infallible");
        assert!(reverse_answer.candidates.is_empty());
        assert!(reverse_answer.frontiers.is_empty());
        assert!(
            reverse_answer.completions[0].contains_reason(ResolutionIncompleteReason::Cancelled)
        );
        assert_eq!(
            reverse.reverse_match_output_page_sizes.borrow().as_slice(),
            &[MAX_SOURCE_ROWS_PER_BATCH]
        );
    }

    #[cfg(test)]
    #[test]
    fn reverse_seed_result_order_does_not_change_forward_validation() {
        let fixture = shared_fixture(false);
        let reordered = FaultingSource::new(&fixture.source, TestFault::ReverseSeedOrder);
        let cancellation = CancellationToken::new();

        let expected = BatchResolutionEngine::new(&fixture.source)
            .references_to(fixture.target, &cancellation)
            .expect("preloaded batch source is infallible");
        let actual = BatchResolutionEngine::new(&reordered)
            .references_to(fixture.target, &cancellation)
            .expect("reordered bulk seed issuance remains valid");

        assert_eq!(actual, expected);
        assert_eq!(reordered.reference_seeds.get(), 0);
        assert_eq!(reordered.reverse_seed_batches.get(), 1);
        assert_eq!(reordered.reverse_seed_batch_sizes.borrow().as_slice(), &[3]);
    }

    #[cfg(test)]
    #[test]
    fn reverse_seed_issuance_is_bounded_before_fragment_major_validation() {
        let owner = fragment("reverse-seed-bound-fragment");
        let target = semantic("reverse-seed-bound-target");
        let target_node = node("reverse-seed-bound-target-node");
        let mut nodes = vec![(target_node, BindingNodeKind::Definition(target))];
        let mut paths = Vec::new();
        let mut expected = Vec::new();
        for ordinal in 0..=MAX_REFERENCE_SEEDS_PER_BATCH {
            let reference = semantic(&format!("reverse-seed-bound-reference-{ordinal}"));
            let reference_node = node(&format!("reverse-seed-bound-node-{ordinal}"));
            nodes.push((reference_node, BindingNodeKind::Reference(reference)));
            paths.push((
                path_id(&format!("reverse-seed-bound-path-{ordinal}")),
                path(reference_node, target_node, ResolutionCompletion::Complete),
            ));
            expected.push(reference);
        }
        expected.sort_unstable();
        let source =
            PreloadedFragmentSource::from_fragments([PreloadedFragment::new(owner, nodes, paths)]);
        let recording = FaultingSource::new(&source, TestFault::None);

        let answer = BatchResolutionEngine::new(&recording)
            .references_to(target, &CancellationToken::new())
            .expect("bounded preloaded seed issuance is infallible");

        assert_eq!(answer.references(), expected);
        assert_eq!(recording.reference_seeds.get(), 0);
        assert_eq!(recording.reverse_seed_batches.get(), 2);
        assert_eq!(
            recording.reverse_seed_batch_sizes.borrow().as_slice(),
            &[MAX_REFERENCE_SEEDS_PER_BATCH, 1]
        );
        assert_eq!(
            recording.reverse_seed_requests.borrow().len(),
            MAX_REFERENCE_SEEDS_PER_BATCH + 1
        );
    }

    #[cfg(test)]
    #[test]
    fn reverse_seed_issuance_rejects_missing_or_mismatched_rows_atomically() {
        let fixture = shared_fixture(false);

        for fault in [
            TestFault::MissingReverseSeed,
            TestFault::WrongReverseSeedSemantic,
            TestFault::WrongReverseSeedNode,
        ] {
            let source = FaultingSource::new(&fixture.source, fault);
            let result = BatchResolutionEngine::new(&source)
                .references_to(fixture.target, &CancellationToken::new());

            let error = result.expect_err("invalid bulk seed issuance must fail closed");
            assert!(
                error
                    .to_string()
                    .contains("reverse reference seed mismatch"),
                "unexpected error for {fault:?}: {error}"
            );
            assert_eq!(source.reference_seeds.get(), 0);
            assert_eq!(source.reverse_seed_batches.get(), 1);
            assert_eq!(source.forward_matches.get(), 0);
        }
    }

    #[cfg(test)]
    #[test]
    fn reverse_completion_ledger_preserves_one_sided_public_shape() {
        let first =
            ResolutionIncompleteReason::UnsupportedSemantic(semantic("reverse-ledger-gap-b"));
        let second =
            ResolutionIncompleteReason::UnsupportedSemantic(semantic("reverse-ledger-gap-a"));
        let noncanonical =
            ResolutionCompletion::Incomplete(vec![first, second, first].into_boxed_slice().into());
        let cancellation = CancellationToken::new();

        let mut sole = BatchCompletionLedger::default();
        let mut work = 0;
        assert!(!sole.include(&noncanonical, &cancellation, &mut work));
        let (completion, observed_cancellation) = sole.finish(&cancellation, &mut work);
        assert!(!observed_cancellation);
        assert_eq!(completion, noncanonical);

        let additional = ResolutionCompletion::Incomplete(vec![second].into_boxed_slice().into());
        let mut union = BatchCompletionLedger::default();
        assert!(!union.include(&noncanonical, &cancellation, &mut work));
        assert!(!union.include(&additional, &cancellation, &mut work));
        let (completion, observed_cancellation) = union.finish(&cancellation, &mut work);
        assert!(!observed_cancellation);
        assert_eq!(completion, noncanonical.combine(&additional));
    }

    #[cfg(test)]
    #[test]
    #[hardwon("a78df7b079f7: common gap evidence was recopied for every sparse answer")]
    fn reverse_completion_ledger_shares_common_evidence_across_sparse_answers() {
        let answers = 64;
        let deltas = (0..answers)
            .map(|ordinal| {
                ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!(
                    "reverse-ledger-delta-{ordinal}"
                )))
            })
            .collect::<Vec<_>>();
        let mut work_by_size = Vec::new();
        for count in [8, 512, 4_096] {
            let raw = ResolutionCompletion::incomplete((0..count).map(|ordinal| {
                ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!(
                    "reverse-ledger-common-{ordinal}"
                )))
            }));
            let ResolutionCompletion::Incomplete(raw) = raw else {
                unreachable!("the common ledger fixture is incomplete")
            };
            let cancellation = CancellationToken::new();
            let mut promotion_work = 0;
            let common = raw
                .clone_with_poll(&mut || {
                    promotion_work += 1;
                    false
                })
                .unwrap();
            assert_eq!(promotion_work, 1);
            let mut work = 0;
            let mut ledger = BatchCompletionLedger::default();
            for &delta in &deltas {
                let mut local =
                    CompletionReasonUnion::from_shared_with_poll(&common, &mut || false).unwrap();
                local
                    .include_reason_with_poll(delta, &mut || false)
                    .unwrap();
                let local = local.finish_with_poll(&mut || false).unwrap();
                assert!(!ledger.include(
                    &ResolutionCompletion::Incomplete(local),
                    &cancellation,
                    &mut work,
                ));
            }
            let (actual, observed) = ledger.finish(&cancellation, &mut work);
            assert!(!observed);
            let expected = ResolutionCompletion::incomplete(
                common.iter().copied().chain(deltas.iter().copied()),
            );
            assert_eq!(actual, expected);
            assert!(matches!(actual, ResolutionCompletion::Incomplete(_)));
            work_by_size.push(work);
        }
        // Promotion is linear once. Repeated unions copy sparse local deltas
        // and perform logarithmic cancellation membership probes, not base walks.
        assert!(
            work_by_size[2] <= work_by_size[0] * 2,
            "512-fold common-base growth must not multiply per-answer work: {work_by_size:?}"
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("a73bf54202d6: each reverse state rebuilt the growing completion delta prefix")]
    fn reverse_completion_ledger_growing_shared_deltas_do_not_rebuild_prior_operands() {
        let base = ResolutionCompletion::incomplete((0..64).map(|index| {
            ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!(
                "reverse-growing-common-{index}"
            )))
        }));
        let ResolutionCompletion::Incomplete(base_reasons) = &base else {
            unreachable!()
        };
        let shared = base_reasons.clone_with_poll(&mut || false).unwrap();
        let mut work_by_size = Vec::new();
        for count in [64, 256, 1_024] {
            let cancellation = CancellationToken::new();
            let mut ledger = BatchCompletionLedger::default();
            let mut work = 0;
            let mut expected = base_reasons.iter().copied().collect::<BTreeSet<_>>();
            for index in 0..count {
                let reason = ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!(
                    "reverse-growing-delta-{index}"
                )));
                expected.insert(reason);
                let operand = if index % 2 == 0 {
                    ResolutionCompletion::Incomplete(
                        shared.union(&CompletionReasons::from(vec![reason])),
                    )
                } else {
                    // Exercise the live diagnostic's factored/raw path. The
                    // repeated raw reason must not re-copy all earlier gaps.
                    ResolutionCompletion::Incomplete(vec![reason, reason].into())
                };
                assert!(!ledger.include(&operand, &cancellation, &mut work));
            }
            let (actual, cancelled) = ledger.finish(&cancellation, &mut work);
            assert!(!cancelled);
            assert_eq!(actual, ResolutionCompletion::incomplete(expected));
            assert!(matches!(actual, ResolutionCompletion::Incomplete(_)));
            work_by_size.push(work);
        }
        for pair in work_by_size.windows(2) {
            assert!(
                pair[1] <= pair[0] * 5,
                "fourfold input growth must not rebuild a quadratic prefix: {work_by_size:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("a73bf54202d6: cancellation lost evidence from mixed shared and raw operands")]
    fn reverse_completion_ledger_mixed_shared_operands_preserve_full_cancelled_evidence() {
        let reasons = (0..32)
            .map(|index| {
                ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!(
                    "reverse-mixed-base-{index}"
                )))
            })
            .collect::<Vec<_>>();
        let shared = CompletionReasons::from(reasons.clone())
            .clone_with_poll(&mut || false)
            .unwrap();
        let excluded = shared.without_reasons([reasons[0], reasons[1]]).unwrap();
        let independent = CompletionReasons::from(vec![reasons[1], reasons[2], reasons[3]])
            .clone_with_poll(&mut || false)
            .unwrap();
        let final_reason =
            ResolutionIncompleteReason::UnsupportedSemantic(semantic("reverse-mixed-last-gap"));
        let operands = [
            ResolutionCompletion::Incomplete(vec![reasons[0], reasons[0], final_reason].into()),
            ResolutionCompletion::Complete,
            ResolutionCompletion::Incomplete(excluded),
            ResolutionCompletion::Incomplete(independent),
            ResolutionCompletion::Incomplete(vec![final_reason, reasons[0]].into()),
        ];
        for reversed in [false, true] {
            // Zero means a live token; thresholds exercise observation during
            // conversion, shared inclusion and final draining. Even after stop
            // all operands already returned by the source remain evidence.
            for checks in [0, 1, 3, 8, 16] {
                let cancellation = if checks == 0 {
                    CancellationToken::new()
                } else {
                    CancellationToken::cancel_after_checks_for_test(checks)
                };
                let mut ledger = BatchCompletionLedger::default();
                let mut work = 0;
                let mut expected = BTreeSet::new();
                for index in 0..operands.len() {
                    let operand = &operands[if reversed {
                        operands.len() - 1 - index
                    } else {
                        index
                    }];
                    if let ResolutionCompletion::Incomplete(reasons) = operand {
                        expected.extend(reasons.iter().copied());
                    }
                    ledger.include(operand, &cancellation, &mut work);
                }
                let (actual, observed) = ledger.finish(&cancellation, &mut work);
                if observed {
                    expected.insert(ResolutionIncompleteReason::Cancelled);
                }
                if checks == 0 {
                    assert!(!observed);
                } else if checks == 1 {
                    assert!(observed);
                }
                assert_eq!(actual, ResolutionCompletion::incomplete(expected));
                assert!(actual.contains_reason(final_reason));
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("81bb278c4b0f: shared reasons could be flattened or lost based on operand order")]
    fn shared_completion_ledgers_observe_cancelled_in_either_operand_order() {
        let raw = ResolutionCompletion::incomplete((0..4_096).map(|index| {
            ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!(
                "shared-cancelled-ledger-{index}"
            )))
        }));
        let ResolutionCompletion::Incomplete(reasons) = &raw else {
            unreachable!()
        };
        let shared =
            ResolutionCompletion::Incomplete(reasons.clone_with_poll(&mut || false).unwrap());
        let cancelled =
            ResolutionCompletion::Incomplete(vec![ResolutionIncompleteReason::Cancelled; 3].into());
        let expected = raw.combine(&cancelled);
        for operands in [[&shared, &cancelled], [&cancelled, &shared]] {
            let cancellation = CancellationToken::new();
            let mut work = 0;
            let mut semantic = BatchCompletionLedger::default();
            let mut evidence = CancellationEvidenceLedger::default();
            for operand in operands {
                semantic.include(operand, &cancellation, &mut work);
                evidence.include(operand, &cancellation, &mut work);
            }
            let (actual, observed) = semantic.finish(&cancellation, &mut work);
            assert!(observed);
            assert_eq!(actual, expected);
            let (actual, observed) = evidence.finish(false, &cancellation, &mut work);
            assert!(observed);
            assert_eq!(actual, expected);
            assert!(
                work < 200,
                "literal cancellation must not force a common-base scan: {work}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("1eb352c13c3e: sparse cancellation additions rescanned the growing prefix")]
    fn cancellation_evidence_union_scales_with_distinct_sparse_additions() {
        fn expected(addition_count: usize) -> ResolutionCompletion {
            ResolutionCompletion::incomplete(
                (0..64)
                    .map(|index| {
                        ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!(
                            "cancel-evidence-common-{index}"
                        )))
                    })
                    .chain((0..addition_count).map(|index| {
                        ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!(
                            "cancel-evidence-addition-{index}"
                        )))
                    })),
            )
        }

        fn run(addition_count: usize) -> (ResolutionCompletion, usize, bool) {
            let common = ResolutionCompletion::Incomplete(
                CompletionReasons::from(
                    (0..64)
                        .map(|index| {
                            ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!(
                                "cancel-evidence-common-{index}"
                            )))
                        })
                        .collect::<Vec<_>>(),
                )
                .clone_with_poll(&mut || false)
                .expect("the common source evidence is nonempty"),
            );
            let ResolutionCompletion::Incomplete(common) = &common else {
                unreachable!("the common source evidence is incomplete")
            };
            let cancellation = CancellationToken::new();
            let mut ledger = CancellationEvidenceLedger::default();
            let mut work = 0_usize;
            for index in 0..addition_count {
                let addition = ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!(
                    "cancel-evidence-addition-{index}"
                )));
                let local = common.union(&CompletionReasons::from(vec![addition]));
                assert!(!ledger.include(
                    &ResolutionCompletion::Incomplete(local),
                    &cancellation,
                    &mut work,
                ));
            }
            let (completion, observed) = ledger.finish(false, &cancellation, &mut work);
            (completion, work, observed)
        }

        let (small, small_work, small_observed) = run(16);
        let (large, large_work, large_observed) = run(256);
        assert!(!small_observed && !large_observed);
        assert_eq!(small, expected(16));
        assert_eq!(large, expected(256));
        let ResolutionCompletion::Incomplete(large_reasons) = &large else {
            unreachable!("the distinct-addition evidence remains incomplete")
        };
        assert_eq!(large_reasons.len(), 320);
        assert!(
            large_work <= small_work.saturating_mul(24),
            "distinct sparse additions must not rescan the accumulated prefix: small={small_work}, large={large_work}"
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("1eb352c13c3e: absorbing mixed evidence lost raw reasons after cancellation")]
    fn cancellation_evidence_absorb_preserves_mixed_shared_raw_and_cancelled_reasons() {
        let common = ResolutionCompletion::incomplete([
            ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                "cancel-evidence-absorb-common-a",
            )),
            ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                "cancel-evidence-absorb-common-b",
            )),
        ]);
        let ResolutionCompletion::Incomplete(common) = common else {
            unreachable!("the common source evidence is incomplete")
        };
        let common = common
            .clone_with_poll(&mut || false)
            .expect("the common source evidence is nonempty");
        let shared_reason = ResolutionIncompleteReason::UnsupportedSemantic(semantic(
            "cancel-evidence-absorb-shared",
        ));
        let raw_reason =
            ResolutionIncompleteReason::UnsupportedSemantic(semantic("cancel-evidence-absorb-raw"));
        let cancellation = CancellationToken::new();
        let mut work = 0_usize;
        let mut left = CancellationEvidenceLedger::default();
        let left_completion = ResolutionCompletion::Incomplete(
            common.union(&CompletionReasons::from(vec![shared_reason])),
        );
        assert!(!left.include(&left_completion, &cancellation, &mut work));

        let mut right = CancellationEvidenceLedger::default();
        let right_completion = ResolutionCompletion::incomplete([raw_reason]);
        assert!(!right.include(&right_completion, &cancellation, &mut work));
        left.absorb(right, &cancellation, &mut work);

        let mut empty = CancellationEvidenceLedger::default();
        let empty_completion = ResolutionCompletion::Complete;
        assert!(!empty.include(&empty_completion, &cancellation, &mut work));
        left.absorb(empty, &cancellation, &mut work);

        left.include_reason(ResolutionIncompleteReason::Cancelled);
        let (actual, observed) = left.finish(false, &cancellation, &mut work);
        assert!(observed);
        assert_eq!(
            actual,
            ResolutionCompletion::incomplete(common.iter().copied().chain([
                shared_reason,
                raw_reason,
                ResolutionIncompleteReason::Cancelled
            ]),)
        );
    }

    #[cfg(test)]
    #[test]
    fn reverse_cancellation_accounts_each_hydrated_candidate_completion_once() {
        let target_node = node("reverse-accounted-empty-target");
        let candidate_node = node("reverse-accounted-empty-candidate");
        let candidate_identity = CandidatePathIdentity::new(
            fragment("reverse-accounted-empty-fragment"),
            path_id("reverse-accounted-empty-path"),
        );
        let candidate = PartialPath::new(
            endpoint(candidate_node),
            endpoint(target_node),
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        let seed = identity_path(target_node);
        let expandable = [ReverseWorkPath {
            target: 0,
            path: seed.clone(),
            saturation: SaturationBranch::default(),
        }];
        let matches = [BatchCandidateMatch::new(candidate_identity, 0)];
        let mut arena = brokk_bifrost_core::hash::HashMap::default();
        arena.insert(candidate_identity, candidate);

        // A successful composition has already folded the candidate's empty
        // completion through the composed path before certification can
        // observe cancellation. Cleanup must not add that operand again.
        let cancellation = CancellationToken::new();
        let mut targets = [ReverseTargetState {
            completion: BatchCompletionLedger::default(),
            certifier: CycleCompletenessCertifier::new(&seed),
        }];
        let mut work = 0;
        assert!(!targets[0].completion.include(
            arena[&candidate_identity].completion(),
            &cancellation,
            &mut work,
        ));
        let mut accounted = [(0, candidate_identity)].into_iter().collect();
        cancellation.cancel();
        include_matched_hydrated_completions_after_cancellation(
            &mut targets,
            &expandable,
            &matches,
            &arena,
            &mut accounted,
            &cancellation,
            &mut work,
        );
        targets[0]
            .completion
            .include_reason(ResolutionIncompleteReason::Cancelled);
        let (completion, cancellation_observed) =
            std::mem::take(&mut targets[0].completion).finish(&cancellation, &mut work);
        assert!(cancellation_observed);
        assert_eq!(completion, cancelled_completion());

        // A returned row never reached by composition still contributes its
        // empty box exactly once before cancellation is combined with it.
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let mut targets = [ReverseTargetState {
            completion: BatchCompletionLedger::default(),
            certifier: CycleCompletenessCertifier::new(&seed),
        }];
        let mut accounted = brokk_bifrost_core::hash::HashSet::default();
        let mut work = 0;
        include_matched_hydrated_completions_after_cancellation(
            &mut targets,
            &expandable,
            &matches,
            &arena,
            &mut accounted,
            &cancellation,
            &mut work,
        );
        assert_eq!(accounted, [(0, candidate_identity)].into_iter().collect());
        targets[0]
            .completion
            .include_reason(ResolutionIncompleteReason::Cancelled);
        let (completion, cancellation_observed) =
            std::mem::take(&mut targets[0].completion).finish(&cancellation, &mut work);
        assert!(cancellation_observed);
        assert_eq!(completion, cancelled_completion());
    }

    #[cfg(test)]
    #[test]
    fn reverse_post_match_cancelled_cleanup_retains_valid_cached_candidate_evidence() {
        let target_node = node("reverse-post-match-cancelled-target");
        let candidate_identity = CandidatePathIdentity::new(
            fragment("reverse-post-match-cancelled-fragment"),
            path_id("reverse-post-match-cancelled-path"),
        );
        let candidate_gap = semantic("reverse-post-match-cached-candidate-gap");
        let source_gap = semantic("reverse-post-match-source-gap");
        let candidate = PartialPath::new(
            endpoint(node("reverse-post-match-cancelled-candidate")),
            endpoint(target_node),
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                candidate_gap,
            )]),
        );
        let seed = identity_path(target_node);
        let expandable = [ReverseWorkPath {
            target: 0,
            path: seed.clone(),
            saturation: SaturationBranch::default(),
        }];
        let matches = [
            BatchCandidateMatch::new(candidate_identity, 0),
            BatchCandidateMatch::new(candidate_identity, usize::MAX),
        ];
        let mut arena = brokk_bifrost_core::hash::HashMap::default();
        arena.insert(candidate_identity, candidate);
        let cancellation = CancellationToken::new();
        let mut targets = [ReverseTargetState {
            completion: BatchCompletionLedger::default(),
            certifier: CycleCompletenessCertifier::new(&seed),
        }];
        let mut work = 0;
        assert!(targets[0].completion.include(
            &ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(source_gap),
                ResolutionIncompleteReason::Cancelled,
            ]),
            &cancellation,
            &mut work,
        ));
        let mut accounted = brokk_bifrost_core::hash::HashSet::default();

        include_matched_hydrated_completions_after_cancellation(
            &mut targets,
            &expandable,
            &matches,
            &arena,
            &mut accounted,
            &cancellation,
            &mut work,
        );
        targets[0]
            .completion
            .include_reason(ResolutionIncompleteReason::Cancelled);
        let (completion, cancellation_observed) =
            std::mem::take(&mut targets[0].completion).finish(&cancellation, &mut work);

        assert!(cancellation_observed);
        assert_eq!(accounted, [(0, candidate_identity)].into_iter().collect());
        assert!(completion.contains_reason(ResolutionIncompleteReason::Cancelled));
        assert!(
            completion.contains_reason(ResolutionIncompleteReason::UnsupportedSemantic(source_gap))
        );
        assert!(
            completion.contains_reason(ResolutionIncompleteReason::UnsupportedSemantic(
                candidate_gap
            ))
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "a78df7b079f7: shared candidate completion dropped source-returned cancellation with a live token"
    )]
    fn source_returned_reverse_cancelled_evidence_is_atomic_with_a_live_token() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(
            &fixture.source,
            TestFault::ReverseMatchWithCancelledEvidence,
        );
        let cancellation = CancellationToken::new();

        let raw = BatchResolutionEngine::new(&source)
            .reverse_candidate_references(&[(fixture.target, fixture.target_node)], &cancellation)
            .expect("source-returned cancellation is semantic operation evidence");

        assert!(!cancellation.is_cancelled());
        assert!(raw.candidates.is_empty());
        assert!(raw.frontiers.is_empty());
        assert!(
            raw.completions[0].contains_reason(ResolutionIncompleteReason::Cancelled),
            "returned Cancelled evidence must suppress every unpublished reverse row"
        );
    }

    #[cfg(test)]
    #[test]
    fn reverse_member_frontier_classification_cancellation_is_atomic() {
        let fragment = fragment("reverse-frontier-classification-cancellation-fragment");
        let target = semantic("reverse-frontier-classification-cancellation-target");
        let target_node = node("reverse-frontier-classification-cancellation-target-node");
        let scope_head = node("reverse-frontier-classification-cancellation-head");
        let owner = semantic("reverse-frontier-classification-cancellation-owner");
        let path_gap = semantic("reverse-frontier-classification-cancellation-gap");
        let mut source = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            fragment,
            [
                (scope_head, BindingNodeKind::Scope),
                (target_node, BindingNodeKind::Definition(target)),
            ],
            [(
                path_id("reverse-frontier-classification-cancellation-path"),
                path(
                    scope_head,
                    target_node,
                    ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(path_gap),
                    ]),
                ),
            )],
        )]);
        source.install_member_scope_owners([(scope_head, owner)]);
        let faulting =
            FaultingSource::new(&source, TestFault::CancelAfterMemberScopeClassification);
        let cancellation = CancellationToken::new();

        let raw = BatchResolutionEngine::new(&faulting)
            .reverse_candidate_references(&[(target, target_node)], &cancellation)
            .expect("source-returned endpoint cancellation is operational");

        assert!(cancellation.is_cancelled());
        assert!(raw.candidates.is_empty());
        assert!(raw.frontiers.is_empty());
        assert!(raw.completions[0].contains_reason(ResolutionIncompleteReason::Cancelled));
        assert!(
            raw.completions[0]
                .contains_reason(ResolutionIncompleteReason::UnsupportedSemantic(path_gap))
        );
    }

    #[cfg(test)]
    #[test]
    fn raw_reverse_classified_frontier_preserves_open_stack_unification() {
        let fragment_owner = fragment("reverse-open-observer-fragment");
        let member_owner = semantic("reverse-open-observer-member-owner");
        let target = semantic("reverse-open-observer-target");
        let target_node = node("reverse-open-observer-target-node");
        let seam = node("reverse-open-observer-seam");
        let reference_node = node("reverse-open-observer-reference-node");
        let lookup = semantic("reverse-open-observer-lookup");
        let variable = StackVariableId::for_test("reverse-open-observer-variable");
        let open_exit = PartialPath::new(
            EndpointSignature::new(
                seam,
                StackPattern::open(Vec::new(), variable),
                StackPattern::closed(Vec::new()),
            ),
            EndpointSignature::new(
                target_node,
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            Vec::new(),
            [WitnessStep::Node(target_node)],
            ResolutionCompletion::Complete,
        );
        let mut source = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            fragment_owner,
            [
                (seam, BindingNodeKind::Scope),
                (target_node, BindingNodeKind::Definition(target)),
            ],
            [(path_id("reverse-open-observer-exit"), open_exit)],
        )]);
        source.install_member_scope_owners([(seam, member_owner)]);

        let raw = BatchResolutionEngine::new(&source)
            .reverse_candidate_references(&[(target, target_node)], &CancellationToken::new())
            .expect("preloaded reverse source is infallible");
        assert_eq!(raw.frontiers.len(), 1);
        assert_eq!(raw.frontiers[0].owner(), member_owner);
        assert!(raw.frontiers[0].start().symbols().tail().is_some());

        let seeded = PartialPath::new(
            EndpointSignature::new(
                reference_node,
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            EndpointSignature::new(
                seam,
                StackPattern::closed([lookup]),
                StackPattern::closed(Vec::new()),
            ),
            Vec::new(),
            [WitnessStep::Node(seam)],
            ResolutionCompletion::Complete,
        );
        assert!(
            seeded
                .end()
                .can_concatenate_with_poll(raw.frontiers[0].start(), &mut || false,)
                .expect("uncancelled endpoint compatibility completes")
                .is_ok(),
            "typed reverse must use full stack unification, not endpoint equality"
        );
    }

    #[cfg(test)]
    #[test]
    fn raw_reverse_large_composition_cancels_atomically_and_retains_returned_gap() {
        const STRUCTURAL_CHECKPOINTS: usize = 8;
        const CANCEL_DURING_COMPOSITION_CHECK: usize = 39;

        let owner = fragment("reverse-large-composition-fragment");
        let target = semantic("reverse-large-composition-target");
        let target_node = node("reverse-large-composition-target-node");
        let seam = node("reverse-large-composition-seam");
        let candidate_id = path_id("reverse-large-composition-candidate");
        let path_gap = semantic("reverse-large-composition-path-gap");
        let candidate = PartialPath::new(
            endpoint(seam),
            endpoint(target_node),
            Vec::new(),
            std::iter::repeat_n(
                WitnessStep::Node(seam),
                CANCELLATION_QUANTUM * STRUCTURAL_CHECKPOINTS + 1,
            )
            .collect::<Vec<_>>(),
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                path_gap,
            )]),
        );
        let source = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            owner,
            [
                (seam, BindingNodeKind::Scope),
                (target_node, BindingNodeKind::Definition(target)),
            ],
            [(candidate_id, candidate)],
        )]);
        let faulting = FaultingSource::new(&source, TestFault::ReverseMatchWithGap);
        // Twenty-four fixed-shape checks reach hydration. Its eight witness
        // clone checkpoints and the three validation/arena checks complete
        // first; check 39 is then the fourth checkpoint inside the single
        // candidate/path composition, with several structural checkpoints on
        // either side of it rather than a one-check boundary dependency.
        let cancellation =
            CancellationToken::cancel_after_checks_for_test(CANCEL_DURING_COMPOSITION_CHECK);

        let raw = BatchResolutionEngine::new(&faulting)
            .reverse_candidate_references(&[(target, target_node)], &cancellation)
            .expect("preloaded reverse source is infallible");

        assert!(raw.candidates.is_empty());
        assert!(raw.frontiers.is_empty());
        assert_eq!(
            faulting.hydrated_candidates.borrow().as_slice(),
            &[CandidatePathIdentity::new(owner, candidate_id)],
            "cancellation must occur after hydration, inside structural composition"
        );
        assert!(raw.completions[0].contains_reason(
            ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                "reverse-candidate-sibling-gap"
            ))
        ));
        assert!(
            raw.completions[0]
                .contains_reason(ResolutionIncompleteReason::UnsupportedSemantic(path_gap))
        );
        assert!(
            raw.completions[0].contains_reason(ResolutionIncompleteReason::Cancelled),
            "a cancelled structural composition must never publish a partial frontier"
        );
    }

    #[cfg(test)]
    #[test]
    fn raw_reverse_final_candidate_canonicalization_is_cancellation_atomic() {
        let mut rows = (0..=CANCELLATION_QUANTUM)
            .map(|ordinal| ReverseCandidateReference {
                target: 0,
                reference: semantic(&format!("reverse-final-candidate-{ordinal}")),
                node: node(&format!("reverse-final-candidate-node-{ordinal}")),
            })
            .collect::<Vec<_>>();
        rows.reverse();
        let cancellation = CancellationToken::cancel_after_checks_for_test(1);
        let mut work = 0;

        let canonical = canonicalize_reverse_candidates(rows, &cancellation, &mut work)
            .expect("fixed-size reverse candidate rows are valid");

        assert!(canonical.is_none());
        assert!(cancellation.is_cancelled());
        assert!(
            work >= CANCELLATION_QUANTUM,
            "cancellation must be polled within the one large final canonicalization"
        );
    }

    #[cfg(test)]
    #[test]
    fn reverse_zero_match_gap_cannot_prove_a_negative() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(&fixture.source, TestFault::EmptyReverseMatchWithGap);

        let answer = BatchResolutionEngine::new(&source)
            .references_to(fixture.target, &CancellationToken::new())
            .expect("semantic reverse gaps are typed incompleteness");

        assert!(answer.references().is_empty());
        assert!(answer.witnesses().is_empty());
        assert!(matches!(
            answer.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(
                    semantic("reverse-candidate-coverage-gap")
                ))
        ));
        assert_eq!(source.reference_seeds.get(), 0);
        assert_eq!(source.reverse_seed_batches.get(), 0);
    }

    #[cfg(test)]
    #[test]
    fn reverse_match_cancellation_preserves_returned_gap_evidence() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(&fixture.source, TestFault::CancelOnReverseMatchWithGap);

        let answer = BatchResolutionEngine::new(&source)
            .references_to(fixture.target, &CancellationToken::new())
            .expect("reverse cancellation and gaps are typed incompleteness");

        assert!(answer.references().is_empty());
        assert!(matches!(
            answer.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::Cancelled)
                    && reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(
                        semantic("reverse-candidate-coverage-gap")
                    ))
        ));
    }

    #[cfg(test)]
    #[test]
    fn reverse_seed_cancellation_preserves_returned_gap_evidence() {
        let fixture = shared_fixture(false);
        let source =
            FaultingSource::new(&fixture.source, TestFault::CancelOnReverseSeedIssueWithGap);

        let answer = BatchResolutionEngine::new(&source)
            .references_to(fixture.target, &CancellationToken::new())
            .expect("reverse seed cancellation and gaps are typed incompleteness");

        assert!(answer.references().is_empty());
        assert!(matches!(
            answer.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::Cancelled)
                    && reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(
                        semantic("cancelled-reverse-seed-gap")
                    ))
        ));
        assert_eq!(source.reverse_seed_batches.get(), 1);
    }

    #[cfg(test)]
    #[test]
    fn reverse_cancellation_cannot_publish_a_complete_negative() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(&fixture.source, TestFault::CancelOnHydration);
        let cancellation = CancellationToken::new();

        let answer = BatchResolutionEngine::new(&source)
            .references_to(fixture.target, &cancellation)
            .expect("reverse cancellation is typed incompleteness");

        assert!(answer.references().is_empty());
        assert!(answer.witnesses().is_empty());
        assert!(matches!(
            answer.completion(),
            ResolutionCompletion::Incomplete(reasons)
                if reasons.contains(&ResolutionIncompleteReason::Cancelled)
        ));
        assert_eq!(source.reference_seeds.get(), 0);
        assert_eq!(source.reverse_seed_batches.get(), 0);
    }

    #[cfg(test)]
    #[test]
    fn reverse_source_error_returns_no_forward_validated_answer() {
        let fixture = shared_fixture(false);
        let source = FaultingSource::new(&fixture.source, TestFault::FailOnSecondReverseMatch);

        let result = BatchResolutionEngine::new(&source)
            .references_to(fixture.target, &CancellationToken::new());

        assert!(result.is_err());
        assert_eq!(source.reverse_matches.get(), 2);
        assert_eq!(source.reference_seeds.get(), 0);
        assert_eq!(source.reverse_seed_batches.get(), 0);
    }

    #[cfg(test)]
    #[test]
    fn successful_stitches_exclude_incompatible_coarse_matches() {
        let owner = fragment("successful-stitch-owner");
        let reference = semantic("successful-stitch-reference");
        let target = semantic("successful-stitch-target");
        let reference_node = node("successful-stitch-reference-node");
        let target_node = node("successful-stitch-target-node");
        let compatible_id = path_id("successful-stitch-compatible");
        let incompatible_id = path_id("successful-stitch-incompatible");
        let compatible = path(reference_node, target_node, ResolutionCompletion::Complete);
        let incompatible = PartialPath::new(
            EndpointSignature::new(
                reference_node,
                StackPattern::closed([semantic("successful-stitch-unexpected-symbol")]),
                StackPattern::closed(Vec::new()),
            ),
            endpoint(target_node),
            Vec::new(),
            [WitnessStep::Node(target_node)],
            ResolutionCompletion::Complete,
        );
        let inner = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            owner,
            [
                (reference_node, BindingNodeKind::Reference(reference)),
                (target_node, BindingNodeKind::Definition(target)),
            ],
            [(compatible_id, compatible), (incompatible_id, incompatible)],
        )]);
        let source = JavaOverlayLawSource::new(inner).with_manual_forward_matches(
            [compatible_id, incompatible_id]
                .map(|path| BatchCandidateMatch::new(CandidatePathIdentity::new(owner, path), 0)),
            false,
        );
        let seed = source
            .reference_seed(ResolutionQuery::new(reference), &CancellationToken::new())
            .expect("manual coarse-match seed lookup is infallible")
            .expect("manual coarse-match fixture has one reference seed");

        let answer = BatchResolutionEngine::new(&source)
            .resolve_reference_batch(&ReferenceSeedBatch::single(seed), &CancellationToken::new())
            .expect("manual coarse matches resolve");

        assert_eq!(answer.metrics().distinct_candidate_matches(), 2);
        assert_eq!(answer.metrics().distinct_path_hydrations(), 2);
        assert_eq!(answer.metrics().composition_attempts(), 2);
        assert_eq!(answer.metrics().successful_stitches(), 1);
        assert_eq!(answer.answer(reference).unwrap().targets(), &[target]);
    }

    #[cfg(test)]
    #[test]
    fn selected_context_root_index_pages_zero_one_and_batch_boundaries() {
        let owner = fragment("selected-context-root-index-owner");
        let key = semantic("selected-context-root-index-key");
        let end = node("selected-context-root-index-end");
        let base = PreloadedFragmentSource::default();

        for (count, expected_pages) in [
            (0_usize, Vec::new()),
            (1, vec![1]),
            (MAX_SOURCE_ROWS_PER_BATCH, vec![MAX_SOURCE_ROWS_PER_BATCH]),
            (
                MAX_SOURCE_ROWS_PER_BATCH + 1,
                vec![MAX_SOURCE_ROWS_PER_BATCH, 1],
            ),
        ] {
            let added = (0..count)
                .map(|ordinal| {
                    root_index_path(
                        owner,
                        &format!("selected-context-root-index-{count}-{ordinal}"),
                        symbol_endpoint(BindingNodeId::universal_root(), [key]),
                        endpoint(end),
                    )
                })
                .collect();
            let overlay = ready_java_overlay(
                &base,
                Vec::new(),
                Vec::new(),
                added,
                Vec::new(),
                ResolutionCompletion::Complete,
            );
            let request = [BatchCandidateRequest::new(
                0,
                symbol_endpoint(BindingNodeId::universal_root(), [key]),
            )];
            let (matches, completion, pages) = visit_forward_overlay_pages(&overlay, &request)
                .expect("selected-context root pages are valid");
            assert_eq!(matches.len(), count);
            assert_eq!(pages, expected_pages);
            assert_eq!(
                completion.unconditional_completion(),
                &ResolutionCompletion::Complete
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn selected_context_root_index_honors_stop_and_cancellation() {
        let owner = fragment("selected-context-root-stop-owner");
        let key = semantic("selected-context-root-stop-key");
        let end = node("selected-context-root-stop-end");
        let added = (0..=MAX_SOURCE_ROWS_PER_BATCH)
            .map(|ordinal| {
                root_index_path(
                    owner,
                    &format!("selected-context-root-stop-{ordinal}"),
                    symbol_endpoint(BindingNodeId::universal_root(), [key]),
                    endpoint(end),
                )
            })
            .collect();
        let base = PreloadedFragmentSource::default();
        let overlay = ready_java_overlay(
            &base,
            Vec::new(),
            Vec::new(),
            added,
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        let request = [BatchCandidateRequest::new(
            0,
            symbol_endpoint(BindingNodeId::universal_root(), [key]),
        )];
        let mut pages = Vec::new();
        let completion = overlay
            .visit_forward_candidate_match_pages(&request, &CancellationToken::new(), &mut |page| {
                pages.push(page.len());
                Ok(false)
            })
            .expect("selected-context root visitor stop");
        assert_eq!(pages, vec![MAX_SOURCE_ROWS_PER_BATCH]);
        assert_eq!(
            completion.unconditional_completion(),
            &ResolutionCompletion::Complete
        );

        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let mut cancelled_rows = Vec::new();
        let completion = overlay
            .visit_forward_candidate_match_pages(&request, &cancellation, &mut |page| {
                cancelled_rows.extend_from_slice(page);
                Ok(true)
            })
            .expect("selected-context root cancellation is semantic");
        assert!(cancelled_rows.is_empty());
        assert!(
            completion
                .unconditional_completion()
                .contains_reason(ResolutionIncompleteReason::Cancelled)
        );
    }

    #[cfg(test)]
    #[test]
    fn java_overlay_blueprint_reuses_immutable_state_and_opens_fresh_exclusions() {
        let owner = fragment("java-overlay-blueprint-owner");
        let start = node("java-overlay-blueprint-start");
        let end = node("java-overlay-blueprint-end");
        let added = CandidatePathIdentity::new(owner, path_id("java-overlay-blueprint-added-path"));
        let gap =
            ReverseCandidateGapIdentity::new(owner, semantic("java-overlay-blueprint-reverse-gap"));
        let contextual_reason = ResolutionIncompleteReason::UnsupportedSemantic(semantic(
            "java-overlay-blueprint-contextual-gap",
        ));
        let construction = SelectedContextOverlayFragmentSourceBlueprint::from_parts(
            Box::new([]),
            Box::new([gap]),
            Box::new([(added, path(start, end, ResolutionCompletion::Complete))]),
            Box::new([end]),
            Box::new([end]),
            ResolutionCompletion::Incomplete(vec![contextual_reason].into()),
            &CancellationToken::new(),
        )
        .expect("test Java overlay blueprint is structurally valid");
        let SelectedContextOverlayFragmentSourceBlueprintConstruction::Ready(blueprint) =
            construction
        else {
            panic!("a live Java overlay blueprint construction cannot cancel")
        };
        let base = PreloadedFragmentSource::default();
        let mut first = blueprint.open(&base);
        let second = blueprint.open(&base);

        assert_eq!(blueprint.callable_static_import_boundaries(), &[end]);
        assert!(blueprint.is_callable_static_import_boundary(end));
        assert!(!blueprint.is_callable_static_import_boundary(start));

        assert!(std::ptr::eq(
            first
                .added_candidate_path(added)
                .expect("the first source borrows the added path"),
            second
                .added_candidate_path(added)
                .expect("the second source borrows the added path"),
        ));
        assert!(std::ptr::eq(
            first.contextual_reverse_inventory_completion(),
            second.contextual_reverse_inventory_completion(),
        ));

        let mut coverage = ReverseCandidateGapCoverageBuilder::default();
        coverage
            .push(ReverseCandidateGapRow::new(
                gap,
                ReverseCandidateGapLocation::Inventory,
                ResolutionIncompleteReason::UnsupportedSemantic(semantic(
                    "java-overlay-blueprint-raw-gap",
                )),
            ))
            .expect("the exact reverse gap is unique");
        let (coverage, cancellation_observed) = coverage
            .finish(&CancellationToken::new())
            .expect("the exact reverse coverage is valid");
        assert!(!cancellation_observed);
        assert!(
            coverage
                .prepare_exclusions(&mut first.reverse_gap_exclusions, &CancellationToken::new(),)
                .expect("the first operation prepares its exact exclusions")
        );
        assert!(first.reverse_gap_exclusions.is_prepared());
        assert!(!second.reverse_gap_exclusions.is_prepared());
    }

    #[cfg(test)]
    #[test]
    fn java_overlay_delegates_nonplacement_source_contracts_exactly() {
        let fixture = shared_fixture(false);
        let overlay = ready_java_overlay(
            &fixture.source,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        let query = ResolutionQuery::new(fixture.first_reference);
        assert_eq!(
            overlay
                .reference_seed(query, &CancellationToken::new())
                .expect("overlay seed delegation is valid"),
            fixture
                .source
                .reference_seed(query, &CancellationToken::new())
                .expect("raw seed lookup is valid")
        );
        assert_eq!(
            overlay
                .lookup_definition_node(fixture.target, &CancellationToken::new())
                .expect("overlay definition delegation is valid"),
            fixture
                .source
                .lookup_definition_node(fixture.target, &CancellationToken::new())
                .expect("raw definition lookup is valid")
        );
        assert_eq!(
            overlay
                .lookup_definition_nodes(&[fixture.target], &CancellationToken::new())
                .expect("overlay batched definition delegation is valid"),
            fixture
                .source
                .lookup_definition_nodes(&[fixture.target], &CancellationToken::new())
                .expect("raw batched definition lookup is valid")
        );
        let seed_request = [ReverseReferenceSeedRequest::new(
            fixture.first_reference,
            fixture.first_node,
        )];
        assert_eq!(
            overlay
                .issue_reverse_reference_seeds(&seed_request, &CancellationToken::new())
                .expect("overlay reverse seed delegation is valid"),
            fixture
                .source
                .issue_reverse_reference_seeds(&seed_request, &CancellationToken::new())
                .expect("raw reverse seed issuance is valid")
        );

        let mut raw_seeds = Vec::new();
        let raw_enumeration = fixture
            .source
            .visit_reference_seed_batches(
                MAX_REFERENCE_SEEDS_PER_BATCH,
                &CancellationToken::new(),
                &mut |batch| {
                    raw_seeds.extend_from_slice(batch.seeds());
                    Ok(true)
                },
            )
            .expect("raw seed enumeration is valid");
        let mut overlay_seeds = Vec::new();
        let overlay_enumeration = overlay
            .visit_reference_seed_batches(
                MAX_REFERENCE_SEEDS_PER_BATCH,
                &CancellationToken::new(),
                &mut |batch| {
                    overlay_seeds.extend_from_slice(batch.seeds());
                    Ok(true)
                },
            )
            .expect("overlay seed enumeration delegation is valid");
        assert_eq!(overlay_seeds, raw_seeds);
        assert_eq!(overlay_enumeration, raw_enumeration);
        assert_eq!(
            overlay
                .classify_endpoint_nodes(&[fixture.target_node], &CancellationToken::new())
                .expect("overlay raw-node classification delegation is valid"),
            fixture
                .source
                .classify_endpoint_nodes(&[fixture.target_node], &CancellationToken::new())
                .expect("raw node classification is valid")
        );

        let slot = semantic("java-overlay-delegated-type-slot");
        let mut raw_rules = Vec::new();
        let raw_type_completion = fixture
            .source
            .visit_type_transfer_rules(slot, &CancellationToken::new(), &mut |rule| {
                raw_rules.push(rule.clone());
                Ok(true)
            })
            .expect("raw type transfer visit is valid");
        let mut overlay_rules = Vec::new();
        let overlay_type_completion = overlay
            .visit_type_transfer_rules(slot, &CancellationToken::new(), &mut |rule| {
                overlay_rules.push(rule.clone());
                Ok(true)
            })
            .expect("overlay type transfer delegation is valid");
        assert_eq!(overlay_rules, raw_rules);
        assert_eq!(overlay_type_completion, raw_type_completion);
    }

    #[cfg(test)]
    #[test]
    fn java_overlay_preserves_bounded_storage_pages_and_canonicalizes_after_exhaustion() {
        let owner = fragment("java-overlay-page-owner");
        let start = node("java-overlay-page-start");
        let end = node("java-overlay-page-end");
        let base_paths: Vec<_> = (0..300)
            .map(|ordinal| {
                (
                    path_id(&format!("java-overlay-base-page-{ordinal}")),
                    path(start, end, ResolutionCompletion::Complete),
                )
            })
            .collect();
        let mut expected = base_paths
            .iter()
            .map(|(path, _)| CandidatePathIdentity::new(owner, *path))
            .collect::<BTreeSet<_>>();
        let inner = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            owner,
            [
                (start, BindingNodeKind::Scope),
                (end, BindingNodeKind::Scope),
            ],
            base_paths,
        )]);
        let base = JavaOverlayLawSource::new(inner);
        let added: Vec<_> = (0..300)
            .map(|ordinal| {
                (
                    CandidatePathIdentity::new(
                        owner,
                        path_id(&format!("java-overlay-added-page-{ordinal}")),
                    ),
                    path(start, end, ResolutionCompletion::Complete),
                )
            })
            .collect();
        expected.extend(added.iter().map(|(candidate, _)| *candidate));
        let overlay = ready_java_overlay(
            &base,
            Vec::new(),
            Vec::new(),
            added,
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        let (matches, completion, pages) = visit_forward_overlay_pages(
            &overlay,
            &[BatchCandidateRequest::new(0, endpoint(start))],
        )
        .expect("bounded overlay storage stream is valid");

        assert_eq!(matches.len(), 600);
        assert!(pages.iter().all(|&page| (1..=256).contains(&page)));
        assert_eq!(
            matches
                .iter()
                .map(|matched| matched.candidate())
                .collect::<BTreeSet<_>>(),
            expected
        );
        assert_eq!(
            completion.unconditional_completion(),
            &ResolutionCompletion::Complete
        );

        let materialized = overlay
            .match_forward_candidates(
                &[BatchCandidateRequest::new(0, endpoint(start))],
                &CancellationToken::new(),
            )
            .expect("an exhausted overlay stream materializes canonically");
        assert_eq!(materialized.matches().len(), 600);
        assert!(materialized.matches().windows(2).all(|pair| {
            (pair[0].request_ordinal(), pair[0].candidate())
                < (pair[1].request_ordinal(), pair[1].candidate())
        }));
    }

    #[cfg(test)]
    #[test]
    fn java_overlay_accepts_reversed_base_storage_order_with_an_interleaved_added_identity() {
        let owner = fragment("java-overlay-interleaved-owner");
        let start = node("java-overlay-interleaved-start");
        let end = node("java-overlay-interleaved-end");
        let mut identities = [
            CandidatePathIdentity::new(owner, path_id("java-overlay-interleaved-a")),
            CandidatePathIdentity::new(owner, path_id("java-overlay-interleaved-b")),
            CandidatePathIdentity::new(owner, path_id("java-overlay-interleaved-c")),
        ];
        identities.sort_unstable();
        let [low, added, high] = identities;
        let base = JavaOverlayLawSource::new(PreloadedFragmentSource::default())
            .with_manual_forward_matches(
                [
                    BatchCandidateMatch::new(high, 0),
                    BatchCandidateMatch::new(low, 0),
                ],
                false,
            );
        let overlay = ready_java_overlay(
            &base,
            Vec::new(),
            Vec::new(),
            vec![(added, path(start, end, ResolutionCompletion::Complete))],
            vec![end],
            ResolutionCompletion::Complete,
        );
        let request = [BatchCandidateRequest::new(0, endpoint(start))];

        let (storage_rows, _, _) = visit_forward_overlay_pages(&overlay, &request)
            .expect("reversed base storage order is a valid overlay input");
        assert_eq!(
            storage_rows
                .iter()
                .map(|matched| matched.candidate())
                .collect::<Vec<_>>(),
            vec![high, low, added]
        );

        let materialized = overlay
            .match_forward_candidates(&request, &CancellationToken::new())
            .expect("the exhausted overlay canonicalizes base and added rows together");
        assert_eq!(
            materialized
                .matches()
                .iter()
                .map(|matched| matched.candidate())
                .collect::<Vec<_>>(),
            vec![low, added, high]
        );
    }

    #[cfg(test)]
    #[test]
    fn java_overlay_rejects_base_emission_after_downstream_stop() {
        let owner = fragment("java-overlay-stop-owner");
        let start = node("java-overlay-stop-start");
        let end = node("java-overlay-stop-end");
        let matches = (0..512).map(|ordinal| {
            BatchCandidateMatch::new(
                CandidatePathIdentity::new(
                    owner,
                    path_id(&format!("java-overlay-stop-path-{ordinal}")),
                ),
                0,
            )
        });
        let base = JavaOverlayLawSource::new(PreloadedFragmentSource::default())
            .with_manual_forward_matches(matches, true);
        let overlay = ready_java_overlay(
            &base,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        let mut callback_count = 0_usize;
        let error = overlay
            .visit_forward_candidate_match_pages(
                &[BatchCandidateRequest::new(0, endpoint(start))],
                &CancellationToken::new(),
                &mut |_| {
                    callback_count += 1;
                    Ok(false)
                },
            )
            .expect_err("a base that ignores stop must fail closed");
        assert_eq!(callback_count, 1);
        assert!(
            error
                .to_string()
                .contains("after the overlay visitor stopped")
        );
        let _ = end;
    }

    #[cfg(test)]
    #[test]
    fn java_overlay_materialized_forward_and_reverse_cancellation_is_atomic() {
        let owner = fragment("java-overlay-materialized-owner");
        let start = node("java-overlay-materialized-start");
        let end = node("java-overlay-materialized-end");
        let added: Vec<_> = (0..64)
            .map(|ordinal| {
                (
                    CandidatePathIdentity::new(
                        owner,
                        path_id(&format!("java-overlay-materialized-{ordinal}")),
                    ),
                    path(start, end, ResolutionCompletion::Complete),
                )
            })
            .collect();
        let forward_reason = ResolutionIncompleteReason::UnsupportedSemantic(semantic(
            "java-overlay-materialized-forward-evidence",
        ));
        let reverse_reason = ResolutionIncompleteReason::UnsupportedSemantic(semantic(
            "java-overlay-materialized-reverse-evidence",
        ));
        let base = JavaOverlayLawSource::new(PreloadedFragmentSource::default())
            .with_forward_completion(ResolutionCompletion::Incomplete(
                vec![forward_reason].into_boxed_slice().into(),
            ))
            .with_reverse_gaps([(
                ReverseCandidateGapIdentity::new(
                    owner,
                    semantic("java-overlay-materialized-reverse-gap"),
                ),
                reverse_reason,
            )]);
        let overlay = ready_java_overlay(
            &base,
            Vec::new(),
            Vec::new(),
            added,
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        let forward_request = [BatchCandidateRequest::new(0, endpoint(start))];
        let reverse_request = [BatchCandidateRequest::new(0, endpoint(end))];

        for (label, reverse) in [("forward", false), ("reverse", true)] {
            let mut saw_complete = false;
            let mut saw_cancelled = false;
            for checks in 1..512 {
                let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
                let outcome = if reverse {
                    overlay.match_reverse_candidates(&reverse_request, &cancellation)
                } else {
                    overlay.match_forward_candidates(&forward_request, &cancellation)
                }
                .expect("materialized overlay cancellation is semantic");
                let cancelled = outcome
                    .unconditional_completion()
                    .contains_reason(ResolutionIncompleteReason::Cancelled);
                if cancelled {
                    saw_cancelled = true;
                    assert!(
                        outcome.matches().is_empty(),
                        "{label} cancellation must not publish a materialized prefix at threshold {checks}"
                    );
                    assert!(
                        outcome
                            .unconditional_completion()
                            .contains_reason(if reverse {
                                reverse_reason
                            } else {
                                forward_reason
                            }),
                        "{label} cancellation must retain source evidence at threshold {checks}"
                    );
                } else {
                    saw_complete = true;
                    assert_eq!(
                        outcome.matches().len(),
                        64,
                        "{label} live materialization must remain exact at threshold {checks}"
                    );
                }
            }
            assert!(saw_complete && saw_cancelled);
        }
    }

    #[cfg(test)]
    #[test]
    fn java_overlay_polls_large_completion_after_downstream_stop() {
        let owner = fragment("java-overlay-stop-completion-owner");
        let start = node("java-overlay-stop-completion-start");
        let matches = (0..256).map(|ordinal| {
            BatchCandidateMatch::new(
                CandidatePathIdentity::new(
                    owner,
                    path_id(&format!("java-overlay-stop-completion-path-{ordinal}")),
                ),
                0,
            )
        });
        let reasons = (0..1_024)
            .map(|ordinal| {
                ResolutionIncompleteReason::UnsupportedSemantic(semantic(&format!(
                    "java-overlay-stop-completion-reason-{ordinal}"
                )))
            })
            .collect::<BTreeSet<_>>();
        let base = JavaOverlayLawSource::new(PreloadedFragmentSource::default())
            .with_manual_forward_matches(matches, false)
            .with_forward_completion(ResolutionCompletion::Incomplete(
                reasons.into_iter().collect::<Vec<_>>().into(),
            ));
        let overlay = ready_java_overlay(
            &base,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        let request = [BatchCandidateRequest::new(0, endpoint(start))];
        let mut found_scan_threshold = false;
        for checks in 250..700 {
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let mut callbacks = 0_usize;
            let completion = overlay
                .visit_forward_candidate_match_pages(&request, &cancellation, &mut |_| {
                    callbacks += 1;
                    Ok(false)
                })
                .expect("stopped overlay completion scan is semantic");
            if callbacks == 1
                && completion
                    .unconditional_completion()
                    .contains_reason(ResolutionIncompleteReason::Cancelled)
            {
                found_scan_threshold = true;
                break;
            }
        }
        assert!(
            found_scan_threshold,
            "a threshold must cancel during the polled large completion scan after stop"
        );
    }

    #[cfg(test)]
    #[test]
    fn java_overlay_construction_cancellation_retains_separate_context_and_retries() {
        let base = JavaOverlayLawSource::new(PreloadedFragmentSource::default());
        let contextual_reason = ResolutionIncompleteReason::UnsupportedSemantic(semantic(
            "java-overlay-construction-context",
        ));
        let contextual =
            ResolutionCompletion::Incomplete(vec![contextual_reason].into_boxed_slice().into());
        let immediate_cancellation = CancellationToken::new();
        immediate_cancellation.cancel();
        let immediately_cancelled = SelectedContextOverlayFragmentSource::from_parts(
            &base,
            Box::new([]),
            Box::new([]),
            Box::new([]),
            Box::new([]),
            Box::new([]),
            contextual.clone(),
            &immediate_cancellation,
        )
        .expect("immediate construction cancellation is semantic");
        match immediately_cancelled {
            SelectedContextOverlayFragmentSourceConstruction::Cancelled {
                contextual_reverse_inventory_completion,
                cancellation_completion,
            } => {
                assert_eq!(contextual_reverse_inventory_completion, contextual);
                assert_eq!(cancellation_completion, cancelled_completion());
                assert!(!cancellation_completion.contains_reason(contextual_reason));
            }
            SelectedContextOverlayFragmentSourceConstruction::Ready(_) => {
                panic!("an already-cancelled construction cannot publish a source")
            }
        }

        let cancelled = SelectedContextOverlayFragmentSource::from_parts(
            &base,
            Box::new([]),
            Box::new([]),
            Box::new([]),
            Box::new([]),
            Box::new([]),
            contextual.clone(),
            &CancellationToken::cancel_after_checks_for_test(5),
        )
        .expect("construction cancellation is semantic");
        match cancelled {
            SelectedContextOverlayFragmentSourceConstruction::Cancelled {
                contextual_reverse_inventory_completion,
                cancellation_completion,
            } => {
                assert_eq!(contextual_reverse_inventory_completion, contextual);
                assert_eq!(cancellation_completion, cancelled_completion());
                assert!(!cancellation_completion.contains_reason(contextual_reason));
            }
            SelectedContextOverlayFragmentSourceConstruction::Ready(_) => {
                panic!("the final pre-publication token gate must cancel")
            }
        }

        let retry = SelectedContextOverlayFragmentSource::from_parts(
            &base,
            Box::new([]),
            Box::new([]),
            Box::new([]),
            Box::new([]),
            Box::new([]),
            contextual.clone(),
            &CancellationToken::new(),
        )
        .expect("a fresh token retries construction");
        match retry {
            SelectedContextOverlayFragmentSourceConstruction::Ready(source) => {
                assert_eq!(
                    source.contextual_reverse_inventory_completion(),
                    &contextual
                );
            }
            SelectedContextOverlayFragmentSourceConstruction::Cancelled { .. } => {
                panic!("a fresh construction cannot inherit cancellation")
            }
        }

        let after_final_gate = SelectedContextOverlayFragmentSource::from_parts(
            &base,
            Box::new([]),
            Box::new([]),
            Box::new([]),
            Box::new([]),
            Box::new([]),
            contextual,
            &CancellationToken::cancel_after_checks_for_test(6),
        )
        .expect("Ready publication after the final gate is O(1)");
        assert!(matches!(
            after_final_gate,
            SelectedContextOverlayFragmentSourceConstruction::Ready(_)
        ));
    }

    #[cfg(test)]
    #[test]
    fn java_overlay_conflicts_and_foreign_identities_fail_closed() {
        let owner = fragment("java-overlay-conflict-owner");
        let start = node("java-overlay-conflict-start");
        let end = node("java-overlay-conflict-end");
        let identity = CandidatePathIdentity::new(owner, path_id("java-overlay-conflict-path"));
        let inner = PreloadedFragmentSource::from_fragments([PreloadedFragment::new(
            owner,
            [
                (start, BindingNodeKind::Scope),
                (end, BindingNodeKind::Scope),
            ],
            [(
                identity.path(),
                path(start, end, ResolutionCompletion::Complete),
            )],
        )]);
        let base = JavaOverlayLawSource::new(inner);
        let overlay = ready_java_overlay(
            &base,
            Vec::new(),
            Vec::new(),
            vec![(identity, path(start, end, ResolutionCompletion::Complete))],
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        assert!(
            overlay
                .visit_forward_candidate_match_pages(
                    &[BatchCandidateRequest::new(0, endpoint(start))],
                    &CancellationToken::new(),
                    &mut |_| Ok(true),
                )
                .expect_err("base/add identity conflicts fail closed")
                .to_string()
                .contains("conflicts with selected-context")
        );

        let foreign = CandidatePathIdentity::new(
            fragment("java-overlay-foreign-owner"),
            path_id("java-overlay-foreign-path"),
        );
        let base = JavaOverlayLawSource::new(PreloadedFragmentSource::from_fragments([
            PreloadedFragment::new(
                owner,
                [
                    (start, BindingNodeKind::Scope),
                    (end, BindingNodeKind::Scope),
                ],
                [(
                    identity.path(),
                    path(start, end, ResolutionCompletion::Complete),
                )],
            ),
        ]))
        .with_foreign_hydration(foreign, path(start, end, ResolutionCompletion::Complete));
        let overlay = ready_java_overlay(
            &base,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        assert!(
            overlay
                .hydrate_candidate_paths(&[identity], &CancellationToken::new())
                .expect_err("foreign base hydration fails closed")
                .to_string()
                .contains("foreign identity")
        );

        let malformed = SelectedContextOverlayFragmentSource::from_parts(
            &base,
            Box::new([identity, identity]),
            Box::new([]),
            Box::new([]),
            Box::new([]),
            Box::new([]),
            ResolutionCompletion::Complete,
            &CancellationToken::new(),
        );
        let Err(malformed) = malformed else {
            panic!("duplicate exact removals must fail closed")
        };
        assert!(
            malformed
                .to_string()
                .contains("duplicate removed candidate path")
        );
    }
}
