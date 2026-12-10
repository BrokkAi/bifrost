//! Native Rust qualified-route prefix evidence.
//!
//! A bare `prefix::member` route is admitted to selected continuation only
//! after the positioned prefix reference has gone through the common lexical
//! Type graph. This module keeps the small operation-local contract shared by
//! the selected Rust operation and its summary adapter; it does not inspect
//! source text or choose a module by spelling.

use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

use crate::CancellationToken;
use crate::analyzer::resolution::{
    BatchResolutionFragmentSource, BindingNodeId, FactResolutionAnswer,
    MAX_REFERENCE_SEEDS_PER_BATCH, ResolutionAnswer, ResolutionBatchMetrics, ResolutionCompletion,
    ResolutionIncompleteReason, SelectedFactOperationBlueprint, SelectedRootPathHalf,
    SelectedTypedFactSource, SemanticId,
};
use crate::analyzer::store::Result as StoreResult;
use crate::analyzer::store::language_support::SelectedExternalRouteCoverage as Coverage;

/// The structured prefix metadata attached to one selected root reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RustQualifiedPrefix {
    pub(crate) reference: SemanticId,
    pub(crate) lexical_scope_head: BindingNodeId,
    pub(crate) route: Box<[SemanticId]>,
}

/// Prefix binding evidence retained independently of selected continuation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RustQualifiedPrefixResolution {
    pub(crate) targets: Box<[SemanticId]>,
    pub(crate) completion: ResolutionCompletion,
    /// Only terminals owned by this prefix, never its ancestor obligations.
    pub(crate) direct_route_boundaries: Box<[SemanticId]>,
    pub(crate) direct_route_coverage: Coverage,
}

pub(crate) fn rust_qualified_prefix(half: &SelectedRootPathHalf) -> Option<RustQualifiedPrefix> {
    let SelectedRootPathHalf::Reference {
        prefix_reference: Some(reference),
        lexical_scope_head: Some(lexical_scope_head),
        route,
        ..
    } = half
    else {
        return None;
    };
    Some(RustQualifiedPrefix {
        reference: *reference,
        lexical_scope_head: *lexical_scope_head,
        route: route.clone(),
    })
}

/// One continuation's owned route alternatives plus whether all lexical
/// terminals supplied ownership. Unknown alternatives remain an obligation.
pub(super) struct RustExternalRouteContinuation {
    pub paths: Vec<Vec<String>>,
    pub coverage: Coverage,
}

impl RustQualifiedPrefixResolution {
    // Live callers consume terminal parent answers only: the shared scheduler
    // commits the parent's associations inside poll_close before publishing its
    // answer or waking a child. Preliminary preparation uses lexical_only below;
    // AlreadyReady immutable base answers can honestly lack a direct owner.
    fn from_binding(
        binding: &ResolutionAnswer,
        identities: &crate::analyzer::resolution::SelectedContextIdentities,
    ) -> Self {
        let mut direct_route_boundaries = Vec::new();
        let mut coverage = Coverage::Incomplete;
        if let Some(endpoints) = binding.unresolved_lookup_endpoints() {
            coverage = Coverage::KnownComplete;
            for endpoint in endpoints {
                let boundary = crate::analyzer::resolution::selected_context::ExternalTypeRouteOwner::from_terminal(endpoint)
                    .and_then(|owner| identities.external_type_route_boundary(owner));
                match boundary {
                    Some((boundary, recorded)) => {
                        direct_route_boundaries.push(boundary);
                        // Registration alone cannot erase an earlier partial read.
                        coverage = coverage.join(recorded);
                    }
                    None => coverage = Coverage::Incomplete,
                }
            }
        }
        direct_route_boundaries.sort_unstable();
        direct_route_boundaries.dedup();
        if direct_route_boundaries.is_empty() {
            coverage = Coverage::Incomplete;
        }
        Self {
            direct_route_boundaries: direct_route_boundaries.into_boxed_slice(),
            direct_route_coverage: coverage,
            targets: binding.targets().to_vec().into_boxed_slice(),
            // Module continuation consumes declaration identity, not a nominal
            // runtime type projection. The canonical module-edge join below
            // separately rejects type parameters and other nonmodule targets.
            completion: binding.completion().clone(),
        }
    }

    // Preliminary context preparation has no demand publication yet. Its
    // lexical answer must not create an absorbing negative association (B2).
    fn lexical_only(binding: &ResolutionAnswer) -> Self {
        Self {
            targets: binding.targets().to_vec().into_boxed_slice(),
            completion: binding.completion().clone(),
            direct_route_boundaries: Box::new([]),
            direct_route_coverage: Coverage::Unrecorded,
        }
    }

    /// The prefix has external evidence, but its workspace routes are open.
    /// This supports incomplete route metadata without classifying any path
    /// as a proved external continuation.
    pub(super) fn external_with_missing_root_coverage(
        &self,
        identities: &crate::analyzer::resolution::SelectedContextIdentities,
    ) -> bool {
        use crate::analyzer::structural::BoundaryStatus;

        let ResolutionCompletion::Incomplete(reasons) = &self.completion else {
            return false;
        };
        if !self.targets.is_empty() {
            return false;
        }
        let mut external = false;
        let mut missing_coverage = false;
        for reason in reasons.iter() {
            match reason {
                ResolutionIncompleteReason::OpenBoundary {
                    status: BoundaryStatus::ExternalDeclaredUnindexed,
                    ..
                } => external = true,
                ResolutionIncompleteReason::OpenBoundary {
                    semantic,
                    status: BoundaryStatus::WorkspaceLocal,
                    ..
                } if identities.named_reason(*semantic).is_some_and(|(name, _)| {
                    name == super::rust_crate_context::ROOT_ROUTE_COVERAGE_UNAVAILABLE
                }) =>
                {
                    missing_coverage = true
                }
                _ => return false,
            }
        }
        external && missing_coverage
    }

    pub(super) fn continue_external_routes(
        &self,
        identities: &crate::analyzer::resolution::SelectedContextIdentities,
        route: &[crate::analyzer::resolution::ResolutionLookupSemanticRecipe],
        terminal: &str,
    ) -> RustExternalRouteContinuation {
        let mut paths = Vec::new();
        let mut coverage = self.direct_route_coverage;
        for &boundary in &self.direct_route_boundaries {
            let owned = identities.external_type_import_routes(boundary);
            coverage = coverage.join(owned.coverage);
            if owned.paths.is_empty() {
                coverage = Coverage::Incomplete;
            }
            for path in owned.paths {
                if path.is_empty() {
                    coverage = Coverage::Incomplete;
                } else {
                    paths.push(path);
                }
            }
        }
        for path in &mut paths {
            path.extend(route.iter().map(|segment| segment.spelling().to_owned()));
            path.push(terminal.to_owned());
        }
        RustExternalRouteContinuation { paths, coverage }
    }
}

impl super::demand_closure::ContextAssociation {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn record_rust_for_test(
        &self,
        identities: &crate::analyzer::resolution::SelectedContextIdentities,
    ) {
        self.record_rust(identities);
    }

    /// Rust commits its direct associations once at the shared publication
    /// point; inherited inventory causes only register boundary paths.
    pub(super) fn record_rust(
        &self,
        identities: &crate::analyzer::resolution::SelectedContextIdentities,
    ) {
        match self {
            Self::ExternalTypeImport {
                lookup,
                boundary,
                paths,
                coverage,
            } => {
                let owner =
                    crate::analyzer::resolution::selected_context::ExternalTypeRouteOwner::new(
                        *lookup, *boundary,
                    );
                identities.record_rust_external_type_route(owner, paths.iter().cloned(), *coverage)
            }
            Self::PreludeReference {
                reference,
                boundary,
            } => identities.record_rust_prelude_reference(*reference, *boundary),
        }
    }
}

/// Classify the answer for a positioned Rust route prefix.
///
/// The caller obtains `answer` by resolving the canonical prefix semantic in
/// the selected native graph. A Type namespace is an invariant of the Rust
/// producer/fact lowerer; assert it here so a summary adapter cannot silently
/// reinterpret a value or const-generic binding as a module route.
pub(crate) fn resolve_rust_type_prefix(
    answer: &FactResolutionAnswer,
    identities: &crate::analyzer::resolution::SelectedContextIdentities,
) -> RustQualifiedPrefixResolution {
    let metadata = answer
        .site_metadata()
        .expect("native Rust prefix resolution retains site metadata");
    assert_eq!(
        metadata.namespace(),
        ResolutionNamespace::Type,
        "native Rust bare-route prefix must resolve in the Type namespace"
    );
    RustQualifiedPrefixResolution::from_binding(answer.binding(), identities)
}

/// Completion-only eligibility, reused at the original import read owner.
/// Honest external boundaries are represented obligations; every other typed
/// gap remains independent uncertainty even if a later lexical arm rewrites it.
pub(super) fn external_route_obligations_represented(completion: &ResolutionCompletion) -> bool {
    match completion {
        ResolutionCompletion::Complete => true,
        ResolutionCompletion::Incomplete(reasons) => reasons.iter().all(|reason| {
            matches!(
                reason,
                ResolutionIncompleteReason::OpenBoundary {
                    status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed
                        | crate::analyzer::structural::BoundaryStatus::ExternalUnknown,
                    ..
                }
            )
        }),
    }
}

/// Whether a resolved route prefix left the indexed workspace.
///
/// The prefix named no target, and the only thing it did answer is either a
/// finished selection or the external boundary itself. Both mean the same
/// thing to the terminal below it: the module this path passes through is not
/// in the index, so the terminal is beyond a boundary rather than absent from
/// a world the route proved.
///
/// The second arm is the one that was missing. `use std::path::Path;` claims
/// `ExternalDeclaredUnindexed` on the import, so the `Path` prefix of
/// `Path::new` answers that boundary rather than `Complete`; the terminal then
/// restated the same question as two coarse `UnsupportedSemantic` reasons,
/// which is what defeated the all-boundary predicate in
/// `rust/native_points.rs` and made an import-bound external callee answer
/// `incomplete` instead of `unresolvable_import_boundary` (#2596). A boundary
/// is the whole answer wherever the route establishes it, not only where this
/// half is the one that claims it.
pub(crate) fn rust_prefix_left_the_workspace(resolved: &RustQualifiedPrefixResolution) -> bool {
    resolved.targets.is_empty() && external_route_obligations_represented(&resolved.completion)
}

/// One evaluation's Rust prefix resolutions, keyed by the reference site each
/// was evaluated for. The session and non-session entry points return the same
/// shape, so it is named once here.
pub(crate) type RustPrefixResolutionBatch = Box<[(SemanticId, RustQualifiedPrefixResolution)]>;

/// Resolve every demanded bare-route prefix against one immutable selected
/// blueprint. The source and typed adapters are shared for the whole batch;
/// no route spelling is consulted while deciding whether a prefix is a Type.
pub(crate) fn resolve_rust_type_prefixes(
    blueprint: &SelectedFactOperationBlueprint,
    source: &dyn BatchResolutionFragmentSource,
    paths: &dyn crate::analyzer::resolution::SelectedContextPathSource,
    typed: &dyn SelectedTypedFactSource,
    _identities: &crate::analyzer::resolution::SelectedContextIdentities,
    prefixes: &[RustQualifiedPrefix],
    cancellation: &CancellationToken,
) -> StoreResult<Option<RustPrefixResolutionBatch>> {
    let mut references = prefixes
        .iter()
        .map(|prefix| prefix.reference)
        .collect::<Vec<_>>();
    references.sort_unstable();
    references.dedup();
    let trace = crate::profiling::enabled();
    if trace {
        crate::profiling::note(format!(
            "selected Rust prefix root count={}",
            references.len()
        ));
    }
    let session = ResolutionSession::unbounded();
    blueprint.with_forward_operation_in_session(
        source,
        paths,
        typed,
        &crate::analyzer::resolution::fact_resolution::NOOP_LEXICAL_ANSWER_FINALIZER,
        cancellation,
        &session,
        |operation| {
            let mut resolutions = Vec::with_capacity(references.len());
            for (ordinal, references) in
                references.chunks(MAX_REFERENCE_SEEDS_PER_BATCH).enumerate()
            {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                // Keep startup samples and bounded progress intervals even
                // when a workspace contains hundreds of thousands of roots.
                let sample = trace && (ordinal.is_power_of_two() || ordinal % 16 == 0);
                let timing = sample.then(|| {
                    crate::profiling::scope(format!("rust_selected::prefix_batch::{ordinal}"))
                });
                let mut metrics = ResolutionBatchMetrics::default();
                let batch = operation.resolve_references_with_metrics(references, &mut metrics)?;
                if sample {
                    crate::profiling::note(format!("prefix batch {ordinal}: {metrics:?}"));
                }
                drop(timing);
                if batch
                    .completion()
                    .contains_reason(ResolutionIncompleteReason::Cancelled)
                {
                    return Ok(None);
                }
                for answer in batch.answers() {
                    resolutions.push((
                        answer.reference(),
                        RustQualifiedPrefixResolution::lexical_only(answer.answer().binding()),
                    ));
                }
            }
            Ok(Some(resolutions.into_boxed_slice()))
        },
    )
}

/// Rust schedules only positioned Type prefixes with a lexical scope witness.
/// The shared frame owns task deduplication and keeps each source-half incidence.
pub(super) fn rust_prefix_operands(
    frame: &super::demand_closure::RootFrame,
    caller: super::demand_closure::EnvironmentId,
) -> Vec<super::demand_closure::PrefixOperand> {
    use super::demand_closure::{HalfId, PrefixKey, PrefixOperand};
    frame
        .halves
        .iter()
        .enumerate()
        .filter_map(|(index, half)| {
            rust_qualified_prefix(half).map(|prefix| PrefixOperand {
                key: PrefixKey {
                    reference: prefix.reference,
                    environment: caller,
                },
                source_halves: Box::new([HalfId(index)]),
            })
        })
        .collect()
}

#[cfg(test)]
mod route_ownership_tests {
    use super::super::demand_closure::ContextAssociation;
    use super::*;
    use crate::analyzer::resolution::selected_context::ExternalTypeRouteOwner;
    use crate::analyzer::resolution::{
        EndpointSignature, SelectedContextIdentities, SharedNameId, StackPattern,
    };
    use brokk_bifrost_test_macros::hardwon;

    fn terminal(lookup: SemanticId, token: SemanticId) -> EndpointSignature {
        EndpointSignature::new(
            BindingNodeId::universal_root(),
            StackPattern::closed([lookup, token]),
            StackPattern::closed([]),
        )
    }

    fn associate(
        identities: &SelectedContextIdentities,
        lookup: SemanticId,
        boundary: SemanticId,
        path: &[&str],
    ) {
        ContextAssociation::ExternalTypeImport {
            coverage: Coverage::KnownComplete,
            lookup,
            boundary,
            paths: vec![path.iter().map(|part| (*part).to_owned()).collect()],
        }
        .record_rust(identities);
    }

    #[test]
    #[hardwon(
        "#14063: continuation extended ancestor obligations as competing routes and skipped boxed"
    )]
    fn prefix_routes_distinguish_identical_ancestor_and_direct_paths() {
        let lookup = SemanticId::shared_name(SharedNameId::interned(1));
        let other_lookup = SemanticId::shared_name(SharedNameId::interned(2));
        let direct = SemanticId::local(1, 100);
        let alternative = SemanticId::local(1, 101);
        let ancestor = SemanticId::local(1, 102);
        let cause = |semantic| ResolutionIncompleteReason::OpenBoundary {
            semantic,
            status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
            provenance: None,
        };
        let completion = ResolutionCompletion::incomplete([cause(direct), cause(ancestor)]);
        let identities = SelectedContextIdentities::new();
        associate(&identities, lookup, direct, &["alloc", "boxed"]);
        associate(&identities, other_lookup, ancestor, &["alloc"]);
        let binding = ResolutionAnswer::new(Vec::new(), Vec::new(), completion.clone())
            .with_unresolved_lookup_endpoints_for_test(vec![terminal(lookup, direct)]);
        let prefix = RustQualifiedPrefixResolution::from_binding(&binding, &identities);
        let continued = prefix.continue_external_routes(&identities, &[], "Box");
        assert_eq!(continued.paths, [vec!["alloc", "boxed", "Box"]]);
        assert_eq!(continued.coverage, Coverage::KnownComplete);
        assert_eq!(
            prefix.completion, completion,
            "ancestor obligations stay intact"
        );

        // The SAME short string is now a genuine second lexical terminal for
        // this prefix. It must survive; no longest-path/wrapper-name filter.
        associate(&identities, lookup, alternative, &["alloc"]);
        let alternatives = ResolutionAnswer::new(Vec::new(), Vec::new(), completion.clone())
            .with_unresolved_lookup_endpoints_for_test(vec![
                terminal(lookup, direct),
                terminal(lookup, alternative),
            ]);
        let prefix = RustQualifiedPrefixResolution::from_binding(&alternatives, &identities);
        let continued = prefix.continue_external_routes(&identities, &[], "Box");
        assert_eq!(
            continued.paths,
            [vec!["alloc", "boxed", "Box"], vec!["alloc", "Box"]]
        );
        assert_eq!(
            continued.coverage,
            Coverage::KnownComplete,
            "both real routes have owners"
        );
        assert_eq!(prefix.completion, completion);

        // Depth four continues the actual intermediate terminal, without
        // extending the still-carried ancestor a second time.
        let inner = SemanticId::local(1, 104);
        associate(&identities, lookup, inner, &["alloc", "boxed", "inner"]);
        let deep = ResolutionAnswer::new(Vec::new(), Vec::new(), completion.clone())
            .with_unresolved_lookup_endpoints_for_test(vec![terminal(lookup, inner)]);
        let prefix = RustQualifiedPrefixResolution::from_binding(&deep, &identities);
        let continued = prefix.continue_external_routes(&identities, &[], "Box");
        assert_eq!(continued.paths, [vec!["alloc", "boxed", "inner", "Box"]]);
        assert_eq!(prefix.completion, completion);

        // A missing owner does not borrow the ancestor's path or erase a
        // known route. Its typed unknown cannot be discharged as a wrapper.
        let missing = SemanticId::local(1, 105);
        let partial = ResolutionAnswer::new(Vec::new(), Vec::new(), completion)
            .with_unresolved_lookup_endpoints_for_test(vec![
                terminal(lookup, direct),
                terminal(lookup, missing),
            ]);
        let prefix = RustQualifiedPrefixResolution::from_binding(&partial, &identities);
        let continued = prefix.continue_external_routes(&identities, &[], "Box");
        assert_eq!(continued.paths, [vec!["alloc", "boxed", "Box"]]);
        assert_eq!(continued.coverage, Coverage::Incomplete);
        let absent = RustQualifiedPrefixResolution::from_binding(
            &ResolutionAnswer::new(Vec::new(), Vec::new(), ResolutionCompletion::Complete)
                .with_unresolved_lookup_endpoints_for_test(vec![terminal(lookup, missing)]),
            &identities,
        )
        .continue_external_routes(&identities, &[], "Box");
        assert!(absent.paths.is_empty());
        assert_eq!(absent.coverage, Coverage::Incomplete);

        let empty = SemanticId::local(1, 106);
        associate(&identities, lookup, empty, &[]);
        let unknown = RustQualifiedPrefixResolution::from_binding(
            &ResolutionAnswer::new(Vec::new(), Vec::new(), ResolutionCompletion::Complete)
                .with_unresolved_lookup_endpoints_for_test(vec![terminal(lookup, empty)]),
            &identities,
        )
        .continue_external_routes(&identities, &[], "Box");
        assert!(
            unknown.paths.is_empty(),
            "unknown is not a root from which to synthesize Box"
        );
        assert_eq!(unknown.coverage, Coverage::Incomplete);

        // Isolated request copies preserve the index with its paths; a new
        // operation/reopen starts without either and cannot borrow authority.
        let isolated = identities.isolated_clone();
        assert_eq!(
            isolated.external_type_route_boundary(ExternalTypeRouteOwner::new(lookup, direct)),
            Some((direct, Coverage::KnownComplete))
        );
        assert_eq!(
            SelectedContextIdentities::new()
                .external_type_route_boundary(ExternalTypeRouteOwner::new(lookup, direct)),
            None
        );

        // Even a registered pair is not a root terminal in another node or
        // when token/lookup kinds are exchanged.
        let wrong_node = EndpointSignature::new(
            BindingNodeId::local(1, 1),
            StackPattern::closed([lookup, direct]),
            StackPattern::closed([]),
        );
        assert!(ExternalTypeRouteOwner::from_terminal(&wrong_node).is_none());
        assert!(ExternalTypeRouteOwner::from_terminal(&terminal(direct, lookup)).is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14063: partial route alternatives disappeared across association publication"
    )]
    fn association_coverage_is_monotone_and_preliminary_reads_publish_nothing() {
        let lookup = SemanticId::shared_name(SharedNameId::interned(5));
        let token = SemanticId::local(1, 120);
        let binding = ResolutionAnswer::new(Vec::new(), Vec::new(), ResolutionCompletion::Complete)
            .with_unresolved_lookup_endpoints_for_test(vec![terminal(lookup, token)]);
        for incomplete_first in [false, true] {
            let identities = SelectedContextIdentities::new();
            let preliminary = RustQualifiedPrefixResolution::lexical_only(&binding);
            assert_eq!(preliminary.direct_route_coverage, Coverage::Unrecorded);
            assert_eq!(preliminary.completion, *binding.completion());
            assert_eq!(
                identities.external_type_import_routes(token).coverage,
                Coverage::Unrecorded
            );
            // An immutable AlreadyReady/base terminal can have no association:
            // its final metadata is unknown, not a pending manufactured path.
            let base = RustQualifiedPrefixResolution::from_binding(&binding, &identities);
            assert_eq!(base.direct_route_coverage, Coverage::Incomplete);
            assert_eq!(
                identities.external_type_import_routes(token).coverage,
                Coverage::Unrecorded,
                "reading a terminal alone is not a publication"
            );
            let commit = |coverage, path: &[&str]| {
                ContextAssociation::ExternalTypeImport {
                    lookup,
                    boundary: token,
                    coverage,
                    paths: if path.is_empty() {
                        Vec::new()
                    } else {
                        vec![path.iter().map(|s| (*s).to_owned()).collect()]
                    },
                }
                .record_rust(&identities)
            };
            if incomplete_first {
                commit(Coverage::Incomplete, &[]);
            }
            commit(Coverage::KnownComplete, &["std", "boxed", "Box"]);
            if !incomplete_first {
                commit(Coverage::Incomplete, &[]);
            }
            commit(Coverage::KnownComplete, &["alloc", "boxed", "Box"]);
            identities.record_rust_external_type_import_paths(
                token,
                [vec!["std".into(), "boxed".into(), "Box".into()]],
            );
            let row = identities.external_type_import_routes(token);
            assert_eq!(row.coverage, Coverage::Incomplete);
            assert_eq!(
                row.paths,
                [vec!["alloc", "boxed", "Box"], vec!["std", "boxed", "Box"]]
            );
            let continued = RustQualifiedPrefixResolution::from_binding(&binding, &identities)
                .continue_external_routes(&identities, &[], "payload");
            assert_eq!(continued.coverage, Coverage::Incomplete);
            assert_eq!(
                continued.paths.len(),
                2,
                "all actual positive alternatives survive"
            );
            assert_eq!(
                identities
                    .isolated_clone()
                    .external_type_import_routes(token),
                row
            );
            let restored = SelectedContextIdentities::new();
            restored.copy_from_empty(&identities.isolated_clone());
            assert_eq!(restored.external_type_import_routes(token), row);
            assert_eq!(
                SelectedContextIdentities::new()
                    .external_type_import_routes(token)
                    .coverage,
                Coverage::Unrecorded
            );
        }
    }
}
