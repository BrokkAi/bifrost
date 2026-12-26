//! JVM source contexts admitted only when a selected endpoint reaches them.
use super::demand::{
    ClosedForwardSource, ClosedRelations, LanguageContextPreparation, LanguageRootDiscovery,
};
use super::demand_closure::{
    BaseEligibility, ClosureWitness, Read, context_publishable_qualifier_completion,
};
use super::imports::{
    ImportBindingRules, ImportTokenMetadata, authored_reference_local_path_evidence,
    import_bindings_for_lookup,
};
use super::jvm_context::{
    JVM_IMPORT_MEMBER_ACCESS_GAP, JvmImportContext, JvmImportContextGap,
    assert_compatible_scoped_gap_reasons, jvm_implicit_package_gap_kind,
    jvm_implicit_provider_gap_root, jvm_prefix_defers_member_selection,
};
use super::package_context::SelectedPackageRows;
use super::*;
use crate::analyzer::resolution::DemandRelationKey;
use crate::analyzer::resolution::fact_resolution::demand_scheduler::{
    ExternalNominalAuthority, SelectedExternalOwner, SelectedExternalOwnerSelection,
};
use crate::analyzer::resolution::selected_context::SelectedJavaTypeNameWinner;
use crate::analyzer::resolution::{
    BindingOrigin, DemandMemberSelection, DemandMemberSelectionRequest,
    DemandSelectedOverlayBlueprint, EndpointSignature, FactResolutionAnswer,
    JvmImplicitRootProvider, LoweringGapOrigin, SelectedResolutionMountContext,
    binding_origin_rank, language_implicit_root_providers,
    language_implicit_root_providers_in_namespace,
};
use crate::analyzer::resolution::{
    CanonicalIdentityDescriptor, CanonicalIdentityPart, DemandReferenceKey,
};
use brokk_bifrost_core::analyzer::resolution_facts::{
    BindingProjectionKind, ResolutionGapKind, ResolutionRootImportKind, ResolutionSiteId,
};

/// The identity of a test cancellation token to cancel when a prepared
/// provider frame is about to read its lookup recipe; 0 means unarmed.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub static CANCEL_AT_PROVIDER_FRAME_LOOKUP_FOR_TEST: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn register_scoped_gap_identities(
    mut context: SelectedResolutionContextSet,
    gaps: &[JvmImportContextGap],
) -> SelectedResolutionContextSet {
    let mut registered: HashMap<SemanticId, &JvmImportContextGap> = HashMap::default();
    for gap in gaps {
        if let Some(previous) = registered.insert(gap.reason, gap) {
            assert_compatible_scoped_gap_reasons(previous, gap);
        } else {
            context = context.with_context_owned_gap_identity(gap.reason);
        }
    }
    context
}

pub(in crate::analyzer) fn jvm_root_import_origin(
    language: Language,
    kind: ResolutionRootImportKind,
) -> BindingOrigin {
    nominal_rules::nominal_language_rules(language)
        .expect("caller belongs to a nominal family")
        .root_import_origin(kind)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// JVM import order is origin rank before lexical depth.
pub(super) struct JvmBindingPrecedence {
    pub(super) rank: u32,
    pub(super) depth: u32,
}

#[derive(Clone, Debug)]
enum JvmBindingSourceScope {
    Lexical(crate::analyzer::resolution::precedence::BindingScopeCoordinate),
    ImplicitRoot,
}

#[derive(Clone, Debug)]
struct JvmBindingCandidate {
    precedence: JvmBindingPrecedence,
    source_scope: Option<JvmBindingSourceScope>,
}

fn jvm_candidate_shadows(
    language: Language,
    left: &JvmBindingCandidate,
    right: &JvmBindingCandidate,
) -> bool {
    use crate::analyzer::resolution::precedence::{BindingScopeRelation, Shadowing};
    if language == Language::Java
        && left.precedence.rank == right.precedence.rank
        && Some(left.precedence.rank)
            == binding_origin_rank(language, BindingOrigin::OnDemandImport)
    {
        return false;
    }
    if language != Language::Scala {
        return (left.precedence.rank, left.precedence.depth)
            < (right.precedence.rank, right.precedence.depth);
    }
    let relation = match (&left.source_scope, &right.source_scope) {
        (
            Some(JvmBindingSourceScope::Lexical(left)),
            Some(JvmBindingSourceScope::Lexical(right)),
        ) => left.relative_to(right),
        (Some(JvmBindingSourceScope::Lexical(_)), Some(JvmBindingSourceScope::ImplicitRoot)) => {
            BindingScopeRelation::Inner
        }
        (Some(JvmBindingSourceScope::ImplicitRoot), Some(JvmBindingSourceScope::Lexical(_))) => {
            BindingScopeRelation::Outer
        }
        (Some(JvmBindingSourceScope::ImplicitRoot), Some(JvmBindingSourceScope::ImplicitRoot)) => {
            return (left.precedence.rank, left.precedence.depth)
                < (right.precedence.rank, right.precedence.depth);
        }
        _ => BindingScopeRelation::Unrelated,
    };
    jvm_shadowing_rules(language).shadows(left.precedence.rank, right.precedence.rank, relation)
        == Shadowing::Shadows
}

fn retain_nondominated(
    language: Language,
    candidates: &mut Vec<JvmBindingCandidate>,
    candidate: JvmBindingCandidate,
) {
    if candidates
        .iter()
        .any(|other| jvm_candidate_shadows(language, other, &candidate))
    {
        return;
    }
    candidates.retain(|other| !jvm_candidate_shadows(language, &candidate, other));
    candidates.push(candidate);
}

fn retain_source_scope_candidates(
    language: Language,
    candidates: &mut Vec<JvmBindingCandidate>,
    precedence: JvmBindingPrecedence,
    source_scopes: &[Option<JvmBindingSourceScope>],
) {
    if source_scopes.is_empty() {
        retain_nondominated(
            language,
            candidates,
            JvmBindingCandidate {
                precedence,
                source_scope: None,
            },
        );
    } else {
        for source_scope in source_scopes {
            retain_nondominated(
                language,
                candidates,
                JvmBindingCandidate {
                    precedence,
                    source_scope: source_scope.clone(),
                },
            );
        }
    }
}

pub(super) type JvmImportBinding = super::imports::ImportBinding<JvmBindingPrecedence>;

pub(super) fn jvm_shadowing_rules(
    language: Language,
) -> &'static dyn crate::analyzer::resolution::precedence::PrecedenceRules {
    use crate::analyzer::resolution::precedence::{
        JAVA_PRECEDENCE_RULES, KOTLIN_PRECEDENCE_RULES, SCALA_PRECEDENCE_RULES,
    };
    match language {
        Language::Java => JAVA_PRECEDENCE_RULES,
        Language::Kotlin => KOTLIN_PRECEDENCE_RULES,
        Language::Scala => SCALA_PRECEDENCE_RULES,
        _ => unreachable!("JVM shadowing requires a JVM language: {language:?}"),
    }
}

pub(super) fn jvm_import_binding_shadows(
    language: Language,
    left: &JvmImportBinding,
    right: &JvmImportBinding,
) -> bool {
    use crate::analyzer::resolution::precedence::{BindingScopeRelation, Shadowing};
    let relation = match (&left.coordinate, &right.coordinate) {
        (Some(left), Some(right)) => left.relative_to(right),
        _ => BindingScopeRelation::Unrelated,
    };
    match jvm_shadowing_rules(language).shadows(
        left.precedence.rank,
        right.precedence.rank,
        relation,
    ) {
        Shadowing::Shadows => true,
        Shadowing::Shadowed => false,
        Shadowing::Incomparable => {
            // The default JVM policy retains its old rank-then-depth order.
            // Scala's equal-rank scopes are a partial order instead.
            language != Language::Scala
                && !(language == Language::Java
                    && Some(left.precedence.rank)
                        == binding_origin_rank(language, BindingOrigin::OnDemandImport))
                && left.precedence.rank == right.precedence.rank
                && left.precedence.depth < right.precedence.depth
        }
    }
}

pub(super) struct JvmImportBindingRules<'a, 'store, 'input>(
    &'a SelectedResolutionOperation<'store, 'input>,
);

impl ImportBindingRules for JvmImportBindingRules<'_, '_, '_> {
    type Precedence = JvmBindingPrecedence;

    fn competes_with_local_definition(&self, language: Language) -> bool {
        language == Language::Scala
    }

    fn token_metadata(
        &self,
        blob: i64,
        mount: SelectedResolutionMountOrdinal,
        token: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<std::sync::Arc<ImportTokenMetadata>>> {
        self.0
            .import_token_metadata(blob, mount, token, cancellation)
    }

    fn binder_rank(&self, language: Language, metadata: &ImportTokenMetadata) -> Option<u32> {
        let wildcard = metadata
            .selector
            .as_ref()
            .is_some_and(|selector| selector.source_name.is_none())
            || metadata.route.as_ref().is_some_and(|route| {
                matches!(
                    route.kind,
                    super::imports::SelectedImportRouteKind::TypeOnDemand
                        | super::imports::SelectedImportRouteKind::StaticOnDemand
                )
            });
        let origin = jvm_root_import_origin(
            language,
            if wildcard {
                ResolutionRootImportKind::Glob
            } else {
                ResolutionRootImportKind::Named
            },
        );
        binding_origin_rank(language, origin)
    }

    fn precedence(&self, depth: u32, rank: u32) -> Self::Precedence {
        JvmBindingPrecedence { rank, depth }
    }
}

pub(super) fn jvm_import_bindings_for_lookup(
    operation: &SelectedResolutionOperation<'_, '_>,
    mount: SelectedResolutionMountOrdinal,
    lookup: &ResolutionLookupSemanticRecipe,
    cancellation: &CancellationToken,
) -> Result<Option<Vec<JvmImportBinding>>> {
    let Some(bindings) = import_bindings_for_lookup(
        &operation.ready,
        &JvmImportBindingRules(operation),
        mount,
        lookup,
        cancellation,
    )?
    else {
        return Ok(None);
    };
    operation.profile_jvm_read("import_bound_references", (lookup, &bindings));
    Ok(Some(bindings))
}

#[cfg(test)]
mod import_precedence_tests {
    use super::super::imports::sort_import_bindings;
    use super::*;

    #[test]
    fn jvm_import_bindings_dedup_by_source_identity() {
        let reference = SemanticId::local(0, 1);
        let named_deep = JvmBindingPrecedence { rank: 1, depth: 8 };
        let named_shallow = JvmBindingPrecedence { rank: 1, depth: 0 };
        let wildcard_shallow = JvmBindingPrecedence { rank: 2, depth: 0 };
        let mut bindings = vec![
            JvmImportBinding {
                reference,
                token: SemanticId::local(0, 9),
                precedence: named_deep,
                endpoint: BindingNodeId::local(0, 9),
                coordinate: None,
            },
            JvmImportBinding {
                reference,
                token: SemanticId::local(0, 3),
                precedence: wildcard_shallow,
                endpoint: BindingNodeId::local(0, 3),
                coordinate: None,
            },
            JvmImportBinding {
                reference,
                token: SemanticId::local(0, 5),
                precedence: named_deep,
                endpoint: BindingNodeId::local(0, 5),
                coordinate: None,
            },
            JvmImportBinding {
                reference,
                token: SemanticId::local(0, 5),
                precedence: named_deep,
                endpoint: BindingNodeId::local(0, 5),
                coordinate: None,
            },
            // Precedence is data for selection, not a sorting key.
            JvmImportBinding {
                reference,
                token: SemanticId::local(0, 7),
                precedence: named_shallow,
                endpoint: BindingNodeId::local(0, 7),
                coordinate: None,
            },
        ];

        sort_import_bindings(&mut bindings);

        assert_eq!(
            bindings
                .iter()
                .map(|binding| (binding.precedence, binding.token))
                .collect::<Vec<_>>(),
            [
                (wildcard_shallow, SemanticId::local(0, 3)),
                (named_deep, SemanticId::local(0, 5)),
                (named_shallow, SemanticId::local(0, 7)),
                (named_deep, SemanticId::local(0, 9)),
            ]
        );
    }
}

struct JvmSourceDemand {
    language: Language,
    mount: SelectedResolutionMountOrdinal,
    lookup: SemanticId,
    qualified: Option<SelectedRootPathHalf>,
    qualified_completion: Option<ResolutionCompletion>,
    caller_scoped_source: Option<JvmCallerScopedSource>,
    caller_gap_reasons: Vec<ResolutionIncompleteReason>,
    pending_query_obligations:
        Vec<crate::analyzer::resolution::query_obligations::PendingQueryObligation>,
    caller_discharged_provider_reasons: BTreeSet<SemanticId>,
    caller_positive_binding_providers: BTreeMap<SemanticId, BTreeSet<SemanticId>>,
    import_qualifiers: Option<(SelectedRootPathHalf, Box<[SemanticId]>)>,
}

impl JvmSourceDemand {
    #[cfg(any(test, feature = "test-support"))]
    fn route_kind(&self) -> &'static str {
        if self.import_qualifiers.is_some() {
            return "scala-import-qualifiers";
        }
        match self.qualified.as_ref() {
            Some(SelectedRootPathHalf::Reference {
                prefix_reference: Some(_),
                ..
            }) => "positioned-prefix",
            Some(SelectedRootPathHalf::Reference {
                owner_continued: true,
                ..
            }) => "owner-continuation",
            Some(SelectedRootPathHalf::Reference {
                anchor: ResolutionRootImportAnchor::Absolute,
                ..
            }) => "absolute-package",
            Some(_) => "lexical-qualified",
            None => match self.caller_scoped_source {
                Some(JvmCallerScopedSource::Import { .. }) => "import-context",
                Some(JvmCallerScopedSource::ImplicitRootReference { .. }) => "unqualified-context",
                None => "provider-context",
            },
        }
    }
}

#[derive(Clone, Copy)]
enum JvmCallerScopedSource {
    Import {
        token: SemanticId,
        demand: SemanticId,
    },
    ImplicitRootReference {
        token: SemanticId,
        demand: SemanticId,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct JvmPreparedNameKey {
    lookup: SemanticId,
    scope: [u8; 32],
    stage_epoch: (u64, u64),
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct JvmCallerContextKey {
    name: String,
    scope: [u8; 32],
    stage_epoch: (u64, u64),
}

type JvmContextDelta = (
    DemandSelectedOverlayBlueprint,
    Vec<(CandidatePathIdentity, PartialPath)>,
);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct JvmProviderRegistrationKey {
    mount: SelectedResolutionMountOrdinal,
    scope: [u8; 32],
    stage_epoch: (u64, u64),
}

pub(super) type JvmContextRegistrationMemo =
    super::context_preparation::ContextRegistrationMemo<JvmProviderRegistrationKey>;

struct JvmPreparedNameContext {
    blueprint: SelectedFactOperationBlueprint,
    scoped_gaps: Vec<JvmImportContextGap>,
}

struct JvmPreparedContext {
    contexts: RefCell<HashMap<JvmPreparedNameKey, JvmPreparedNameContext>>,
}

struct JvmProviderRoot {
    discharges: Option<DemandClosureDischarges>,
    alternatives: Vec<super::demand_closure::PositionedRouteAlternative>,
    retired_import_reasons: BTreeSet<SemanticId>,
}

enum JvmPendingRegistration {
    Caller(JvmCallerContextKey),
    Provider(JvmPreparedNameKey, Vec<JvmImportContextGap>),
}

// Keep prepared contexts inline; registered publications need no payload.
#[allow(clippy::large_enum_variant)]
enum JvmNamePublication {
    Prepared(SelectedResolutionContextSet),
    Registered,
}

enum JvmNameContextKey {
    Caller(JvmCallerContextKey),
    Provider {
        context: super::demand_closure::ContextId,
        name: JvmPreparedNameKey,
    },
}

struct JvmDemandState<'a, 'store, 'input> {
    rules: &'static dyn nominal_rules::NominalLanguageRules,
    family: &'static dyn nominal_rules::NominalPackageRules,
    operation: &'a SelectedResolutionOperation<'store, 'input>,
    base: &'a dyn BatchResolutionFragmentSource,
    initial: crate::analyzer::resolution::SelectedContextPathToken,
    arena: &'a RefCell<ClosedRelations>,
    session: &'a ResolutionSession,
    cancellation: &'a CancellationToken,
    caller: SelectedResolutionMountOrdinal,
    // Whole-file consumers supply their existing import proof. A point
    // context may admit additional names, but must not reopen that proof.
    whole_file_import_gaps: Option<&'a [JvmImportContextGap]>,
    caller_scoped_gaps: Option<Vec<JvmImportContextGap>>,
    caller_context_lookups: HashSet<(String, (u64, u64))>,
    caller_registered_contexts: HashMap<JvmCallerContextKey, SelectedFactOperationBlueprint>,
    import_bindings: RefCell<
        HashMap<
            (
                SelectedResolutionMountOrdinal,
                ResolutionLookupSemanticRecipe,
            ),
            Vec<JvmImportBinding>,
        >,
    >,
    selected_import_gap: Option<(SemanticId, SemanticId)>,
    pending_registration: Option<JvmPendingRegistration>,
}

impl JvmDemandState<'_, '_, '_> {
    fn selected_external_owner_authority(
        &self,
        owner: SemanticId,
    ) -> Result<Option<ExternalNominalAuthority>> {
        let Some(coordinates) = self
            .operation
            .ready
            .context_identities
            .external_owner_identity(owner)
        else {
            return Ok(None);
        };
        Ok(Some(
            crate::analyzer::resolution::fact_resolution::demand_scheduler::jvm_external_nominal_authority(
                &coordinates.provider_id,
                coordinates.provider_id.as_ref() != "jvm-intrinsic"
                    && self.operation.jvm_external_type_is_indexed(&coordinates)?,
            ),
        ))
    }

    fn jvm_import_bindings_for_lookup(
        &self,
        mount: SelectedResolutionMountOrdinal,
        lookup: &ResolutionLookupSemanticRecipe,
    ) -> Result<Option<Vec<JvmImportBinding>>> {
        if self.cancellation.is_cancelled() {
            return Ok(None);
        }
        let key = (mount, lookup.clone());
        if let Some(bindings) = self.import_bindings.borrow().get(&key) {
            return Ok(Some(bindings.clone()));
        }
        // A file's prepared context owns this answer per lookup, and a
        // restored snapshot carries it to the request's other point
        // operations. Without it every operation walked every root import half
        // of the file once per lookup (#14711).
        let record = self
            .operation
            .ready
            .inventory
            .mount_record_by_ordinal(mount)?;
        let prepared = self.operation.jvm_prepared_file_context(
            record.semantic_language(),
            record.persisted_relative_path(),
        );
        let bindings = match prepared {
            Some(prepared) => {
                let semantic = lookup.semantic(&self.operation.ready.shared_names());
                let Some(bindings) = self.operation.jvm_on_demand_bindings(
                    &prepared,
                    semantic,
                    lookup,
                    self.cancellation,
                )?
                else {
                    return Ok(None);
                };
                bindings.to_vec()
            }
            None => {
                let Some(bindings) = jvm_import_bindings_for_lookup(
                    self.operation,
                    mount,
                    lookup,
                    self.cancellation,
                )?
                else {
                    return Ok(None);
                };
                bindings
            }
        };
        if self.cancellation.is_cancelled() {
            return Ok(None);
        }
        self.import_bindings
            .borrow_mut()
            .insert(key, bindings.clone());
        Ok(Some(bindings))
    }

    fn context_key(&self, question: &JvmSourceDemand) -> Option<SelectedResolutionMountOrdinal> {
        (question.mount != self.caller && question.qualified.is_none()).then_some(question.mount)
    }

    fn prepare_context(
        &mut self,
        key: &SelectedResolutionMountOrdinal,
        question: &JvmSourceDemand,
    ) -> Result<LanguageContextPreparation<JvmPreparedContext>> {
        assert_eq!(*key, question.mount);
        assert!(question.qualified.is_none());
        if self.cancellation.is_cancelled() {
            return Ok(LanguageContextPreparation::Cancelled(cancelled_completion()));
        }
        Ok(LanguageContextPreparation::Ready {
            // Keep provider-file contexts lazy until the scheduler closes this
            // root. Registering them during discovery changes the candidate
            // source seen by other roots discovered in the same scheduler pass.
            data: JvmPreparedContext {
                contexts: RefCell::new(HashMap::default()),
            },
            completion: ResolutionCompletion::Complete,
        })
    }

    fn scala_import_discharges(source: &JvmSourceDemand) -> DemandClosureDischarges {
        // Retire only this import's provisional inventory gaps. In particular,
        // never retire operation-owned hierarchy or applicability evidence.
        DemandClosureDischarges::exact(source.caller_gap_reasons.iter().filter_map(|reason| {
            match reason {
                ResolutionIncompleteReason::UnsupportedSemantic(reason) => Some(*reason),
                _ => None,
            }
        }))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn scala_import_member_request(
        &self,
        source: &JvmSourceDemand,
        values: &[ResolutionSlotValue],
    ) -> Result<Option<(DemandMemberSelectionRequest, ResolutionLookupSemanticRecipe)>> {
        let (half, qualifiers) = source
            .import_qualifiers
            .as_ref()
            .expect("selected import qualifier");
        let SelectedRootPathHalf::Import {
            identity,
            token,
            demand,
            ..
        } = half
        else {
            unreachable!("selected member import");
        };
        let Some(recipes) =
            self.operation
                .jvm_lookup_recipes(identity.fragment(), [*demand], self.cancellation)?
        else {
            return Ok(None);
        };
        let recipe = recipes.first().expect("import demand recipe");
        if !matches!(
            recipe.namespace(),
            ResolutionNamespace::Type | ResolutionNamespace::Value | ResolutionNamespace::Callable
        ) {
            return Ok(None);
        }

        let member_namespace = if recipe.namespace() == ResolutionNamespace::Callable {
            ResolutionNamespace::Value
        } else {
            recipe.namespace()
        };
        let ordinal = SelectedResolutionMountOrdinal::new(identity.fragment().ordinal());
        let record = self
            .operation
            .ready
            .inventory
            .mount_record_by_ordinal(ordinal)?;
        let selector = super::imports::selected_import_selector(
            self.operation.ready.inventory.connection(),
            record.blob_id(),
            *token,
        )?;
        let authored_name = selector
            .as_ref()
            .and_then(|selector| selector.source_name.as_deref())
            .unwrap_or(recipe.spelling());
        let lookup =
            ResolutionLookupSemanticRecipe::new(Language::Scala, member_namespace, authored_name)
                .semantic(&self.operation.ready.shared_names());
        Ok(Some((
            DemandMemberSelectionRequest {
                policy: &crate::analyzer::resolution::DEFAULT_HIERARCHY_POLICY,
                order: Some(crate::analyzer::resolution::HierarchyOrderRequest {
                    policy: &super::jvm_hierarchy_order::JVM_DECLARED_ORDER,
                    start_after: None,
                }),
                reference: *qualifiers
                    .first()
                    .expect("a selected owner has positioned inputs"),
                values: values.to_vec(),
                lookup,
                namespace: recipe.namespace(),
                language: Language::Scala,
            },
            ResolutionLookupSemanticRecipe::new(Language::Scala, recipe.namespace(), authored_name),
        )))
    }

    fn source_demand(&self, endpoint: &EndpointSignature) -> Result<Option<JvmSourceDemand>> {
        let lexical = self.operation.ready.lexical_source();
        let symbols = endpoint.symbols().fixed();
        // Package source paths protect their domain, source token and lookup.
        // The local token is only a seek hint: selected package rows must prove
        // all three fields before it authorizes a file context.
        if endpoint.scopes().fixed().is_empty() && symbols.len() >= 3 {
            let token = symbols[1].symbol();
            let mount = match lexical.semantic_provenance(token, self.cancellation)? {
                Some(SelectedSemanticProvenance::FragmentLocal(provenance)) => {
                    Some(provenance.mount())
                }
                Some(SelectedSemanticProvenance::Stage(provenance)) => Some(provenance.mount()),
                Some(SelectedSemanticProvenance::Shared(_)) | None => None,
            };
            if let Some(mount) = mount {
                let record = self
                    .operation
                    .mount_table()
                    .mount_by_ordinal(mount.ordinal())?;
                if self.family.admits(record.semantic_language()) {
                    let SelectedPackageRows::Ready(references) =
                        self.operation.ready.selected_package_reference_for_token(
                            mount.ordinal(),
                            token,
                            self.cancellation,
                        )?
                    else {
                        return Ok(None);
                    };
                    for reference in references {
                        if self.cancellation.is_cancelled() || !self.session.scope_step() {
                            return Ok(None);
                        }
                        if reference.token == token
                            && reference.domain == symbols[0].symbol()
                            && reference.lookup == symbols[2].symbol()
                        {
                            // This selected package reference proves the local
                            // source token's mount. Other mounts cannot carry a
                            // source half for that exact token.
                            let root_half = super::source_demand::root_source_half(
                                &self.operation.ready,
                                self.base,
                                endpoint,
                                Some(&[mount.ordinal()]),
                                self.session,
                                self.cancellation,
                            )?;
                            if let Some(source) = root_half {
                                let qualified = matches!(
                                    &source.half,
                                    SelectedRootPathHalf::Reference {
                                        prefix_reference: Some(_),
                                        ..
                                    } | SelectedRootPathHalf::Reference {
                                        owner_continued: true,
                                        ..
                                    } | SelectedRootPathHalf::Reference {
                                        anchor: ResolutionRootImportAnchor::Absolute,
                                        ..
                                    }
                                );
                                if qualified {
                                    return self.source_demand_from_root(source);
                                }
                            }
                            // A package reference still depends on its caller's
                            // import inventories when it has no owner continuation.
                            let caller_scoped_source =
                                (!language_implicit_root_providers_in_namespace(
                                    record.semantic_language(),
                                    reference.namespace,
                                )
                                .is_empty())
                                .then_some(JvmCallerScopedSource::ImplicitRootReference {
                                    token: reference.token,
                                    demand: reference.lookup,
                                });
                            return Ok(Some(JvmSourceDemand {
                                language: record.semantic_language(),
                                mount: mount.ordinal(),
                                lookup: reference.lookup,
                                qualified: None,
                                qualified_completion: None,
                                caller_scoped_source,
                                caller_gap_reasons: Vec::new(),
                                pending_query_obligations: Vec::new(),
                                caller_discharged_provider_reasons: BTreeSet::new(),
                                caller_positive_binding_providers: BTreeMap::new(),
                                import_qualifiers: None,
                            }));
                        }
                    }
                }
            }
        }

        let root_half = super::source_demand::root_source_half(
            &self.operation.ready,
            self.base,
            endpoint,
            None,
            self.session,
            self.cancellation,
        )?;
        match root_half {
            Some(source) => self.source_demand_from_root(source),
            None => Ok(None),
        }
    }

    fn source_demand_from_root(
        &self,
        source: super::source_demand::SelectedRootSource,
    ) -> Result<Option<JvmSourceDemand>> {
        let Some(mount) = self
            .operation
            .mount_table()
            .mount_for_fragment(source.key.fragment)?
            .filter(|mount| self.family.admits(mount.semantic_language()))
        else {
            return Ok(None);
        };
        let source_language = mount.semantic_language();
        let import_qualifiers = if nominal_rules::nominal_language_rules(source_language)
            .expect("source belongs to a nominal family")
            .lexical_import_anchors()
            .contains(&ResolutionRootImportAnchor::Lexical)
        {
            self.operation
                .scala_import_qualifiers(&source.half, self.cancellation)?
                .map(|qualifiers| (source.half.clone(), qualifiers.into_boxed_slice()))
        } else {
            None
        };
        let caller_scoped_source = match &source.half {
            SelectedRootPathHalf::Import { token, demand, .. } => {
                Some(JvmCallerScopedSource::Import {
                    token: *token,
                    demand: *demand,
                })
            }
            SelectedRootPathHalf::Reference {
                token,
                demand,
                prefix_reference: None,
                owner_continued: false,
                anchor: ResolutionRootImportAnchor::Lexical,
                ..
            } if !language_implicit_root_providers(source_language).is_empty() => {
                Some(JvmCallerScopedSource::ImplicitRootReference {
                    token: *token,
                    demand: *demand,
                })
            }
            SelectedRootPathHalf::Reference { .. } | SelectedRootPathHalf::Export { .. } => None,
        };
        let qualified = match &source.half {
            SelectedRootPathHalf::Reference {
                prefix_reference,
                owner_continued,
                anchor,
                ..
            } => {
                prefix_reference.is_some()
                    || *owner_continued
                    || *anchor == ResolutionRootImportAnchor::Absolute
            }
            _ => false,
        };
        let lookup = match &source.half {
            SelectedRootPathHalf::Import { demand, .. }
            | SelectedRootPathHalf::Reference { demand, .. } => *demand,
            SelectedRootPathHalf::Export { .. } => {
                unreachable!("a demanded root has a source lookup")
            }
        };
        Ok(Some(JvmSourceDemand {
            language: source_language,
            mount: mount.ordinal(),
            lookup,
            qualified: qualified.then_some(source.half),
            qualified_completion: qualified.then_some(source.completion),
            caller_scoped_source,
            caller_gap_reasons: Vec::new(),
            pending_query_obligations: Vec::new(),
            caller_discharged_provider_reasons: BTreeSet::new(),
            caller_positive_binding_providers: BTreeMap::new(),
            import_qualifiers,
        }))
    }

    fn caller_import_gaps(&self) -> &[JvmImportContextGap] {
        self.whole_file_import_gaps.unwrap_or_else(|| {
            self.caller_scoped_gaps
                .as_deref()
                .expect("caller import gaps were loaded")
        })
    }

    // Compare providers only after an actual binding with complete inventory
    // has been proved. An empty provider set never shadows an unavailable one.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn complete_binding_origins(
        &self,
        context: &SelectedResolutionContextSet,
        source: &JvmSourceDemand,
        tokens: &[SemanticId],
        lookup: &ResolutionLookupSemanticRecipe,
    ) -> Result<Vec<JvmBindingCandidate>> {
        use crate::analyzer::resolution::TypedFactPageVisitor;
        let mount = self
            .operation
            .mount_table()
            .mount_by_ordinal(source.mount)?;
        let language = mount.semantic_language();
        let (roots, packages) = context.qualified_reference_bridges(
            mount.fragment(),
            tokens,
            std::slice::from_ref(lookup),
            &self.operation.ready.shared_names(),
        );
        self.operation.profile_jvm_read(
            "binding_precedence_inputs",
            (lookup, tokens, &roots, &packages),
        );
        let Some(import_bindings) = self.jvm_import_bindings_for_lookup(source.mount, lookup)?
        else {
            return Ok(Vec::new());
        };
        let mut candidates = Vec::new();
        // Read the selected reference/declaration packages, including staged
        // source, rather than infer a provider from a spelling or a file path.
        let mut references = Vec::new();
        let mut package_depth = u32::MAX;
        let mut source_scopes = Vec::new();
        for &token in tokens {
            let SelectedPackageRows::Ready(rows) = self
                .operation
                .ready
                .selected_package_reference_for_token(source.mount, token, self.cancellation)?
            else {
                return Ok(Vec::new());
            };
            for row in rows {
                let Some(evidence) = authored_reference_local_path_evidence(
                    &self.operation.ready,
                    row.reference,
                    self.cancellation,
                )?
                else {
                    continue;
                };
                package_depth = package_depth.min(
                    evidence
                        .lexical_scopes()
                        .iter()
                        .filter(|(node, _)| *node == row.root_scope)
                        .map(|(_, depth)| *depth)
                        .min()
                        .unwrap_or(u32::MAX),
                );
                source_scopes.push(
                    evidence
                        .binding_scope_coordinate(row.root_scope)
                        .map(JvmBindingSourceScope::Lexical),
                );
                references.push(row.reference);
            }
        }
        references.sort_unstable();
        references.dedup();
        for reference in &references {
            if let Some(precedence) = self
                .operation
                .jvm_on_demand_type_ranks
                .borrow()
                .get(reference)
                .copied()
            {
                let source_scope = (precedence.rank
                    == binding_origin_rank(language, BindingOrigin::DefaultImport)
                        .unwrap_or(u32::MAX))
                .then_some(JvmBindingSourceScope::ImplicitRoot);
                retain_nondominated(
                    language,
                    &mut candidates,
                    JvmBindingCandidate {
                        precedence,
                        source_scope,
                    },
                );
            }
        }
        let glob_rank = binding_origin_rank(
            language,
            jvm_root_import_origin(language, ResolutionRootImportKind::Glob),
        );
        for binding in &import_bindings {
            let selected_reference = references.contains(&binding.reference)
                || matches!(source.caller_scoped_source, Some(JvmCallerScopedSource::Import { token, .. }) if token == binding.token);
            if selected_reference
                && self
                    .operation
                    .ready
                    .context_identities
                    .jvm_external_provider_type_identity_for_reference(
                        crate::analyzer::resolution::ExternalOwnerLanguage::Jvm,
                        binding.reference,
                    )
                    .and_then(|identity| {
                        self.operation
                            .ready
                            .context_identities
                            .external_owner_identity(identity)
                    })
                    .is_some_and(|owner| {
                        // This proves existence only. Accessibility, member and
                        // hierarchy completeness, and binding ownership (#8997)
                        // retain their existing gates.
                        Some(binding.precedence.rank) != glob_rank || owner.is_provider_declared()
                    })
            {
                retain_nondominated(
                    language,
                    &mut candidates,
                    JvmBindingCandidate {
                        precedence: binding.precedence,
                        source_scope: binding
                            .coordinate
                            .clone()
                            .map(JvmBindingSourceScope::Lexical),
                    },
                );
            }
        }
        for bridge in &roots {
            if bridge.binding_origin_rank().is_none() {
                continue;
            }
            for binding in import_bindings.iter().filter(|binding| {
                binding.token == bridge.source_import_token()
                    && references.contains(&binding.reference)
            }) {
                retain_nondominated(
                    language,
                    &mut candidates,
                    JvmBindingCandidate {
                        precedence: binding.precedence,
                        source_scope: binding
                            .coordinate
                            .clone()
                            .map(JvmBindingSourceScope::Lexical),
                    },
                );
            }
        }
        let package_bindings = packages.iter().filter(|bridge| {
            matches!(
                lookup.namespace(),
                ResolutionNamespace::Type | ResolutionNamespace::TypeOrValue
            ) || *bridge.completion() == ResolutionCompletion::Complete
        });
        for rank in package_bindings
            .clone()
            .filter_map(|bridge| bridge.binding_origin_rank())
        {
            retain_source_scope_candidates(
                language,
                &mut candidates,
                JvmBindingPrecedence {
                    depth: package_depth,
                    rank,
                },
                &source_scopes,
            );
        }
        let mut definitions = package_bindings
            .filter_map(|bridge| bridge.binding_definition())
            .collect::<Vec<_>>();
        definitions.sort_unstable();
        definitions.dedup();
        if !references.is_empty() && !definitions.is_empty() {
            let mut semantics = references.clone();
            for nodes in definitions.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
                semantics.extend(
                    self.operation
                        .ready
                        .lexical_source()
                        .classify_endpoint_nodes(nodes, self.cancellation)?
                        .into_iter()
                        .filter_map(|row| row.definition()),
                );
            }
            semantics.sort_unstable();
            semantics.dedup();
            let mut endpoints = Vec::new();
            for semantics in semantics.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
                let Some(rows) = self
                    .operation
                    .ready
                    .typed_source()
                    .jvm_access_endpoints(semantics, self.cancellation)?
                else {
                    return Ok(Vec::new());
                };
                endpoints.extend(rows);
            }
            self.operation.profile_jvm_read(
                "binding_precedence_packages",
                (&references, &definitions, &endpoints),
            );
            let source_packages = endpoints
                .iter()
                .filter(|row| references.contains(&row.semantic))
                .map(|row| &row.package)
                .collect::<Vec<_>>();
            for target in endpoints
                .iter()
                .filter(|row| !references.contains(&row.semantic))
            {
                let same_package = source_packages
                    .iter()
                    .any(|package| **package == target.package);
                let default_package = target.package.as_ref().is_some_and(|package| {
                    brokk_bifrost_jvm::intrinsics::language_has_implicit_package(language, package)
                });
                let package_rank = if same_package {
                    binding_origin_rank(language, BindingOrigin::SamePackage).or_else(|| {
                        binding_origin_rank(language, BindingOrigin::OtherCompilationUnitPackage)
                    })
                } else if default_package {
                    binding_origin_rank(language, BindingOrigin::DefaultImport)
                } else {
                    None
                };
                if let Some(rank) = package_rank {
                    if Some(rank) == binding_origin_rank(language, BindingOrigin::DefaultImport) {
                        retain_nondominated(
                            language,
                            &mut candidates,
                            JvmBindingCandidate {
                                precedence: JvmBindingPrecedence {
                                    depth: package_depth,
                                    rank,
                                },
                                source_scope: Some(JvmBindingSourceScope::ImplicitRoot),
                            },
                        );
                    } else {
                        retain_source_scope_candidates(
                            language,
                            &mut candidates,
                            JvmBindingPrecedence {
                                depth: package_depth,
                                rank,
                            },
                            &source_scopes,
                        );
                    }
                }
            }
        }
        let semantic = lookup.semantic(&self.operation.ready.shared_names());
        let SelectedPackageRows::Ready(members) = self.operation.jvm_package_members_for_lookup(
            source.mount,
            semantic,
            self.cancellation,
        )?
        else {
            return Ok(Vec::new());
        };
        if !members.is_empty() {
            let local = binding_origin_rank(
                mount.semantic_language(),
                BindingOrigin::SameCompilationUnitPackage,
            );
            if let Some(rank) = local {
                retain_source_scope_candidates(
                    language,
                    &mut candidates,
                    JvmBindingPrecedence {
                        depth: package_depth,
                        rank,
                    },
                    &source_scopes,
                );
            }
        }
        let typed = self.operation.ready.typed_source();
        let mut qualifier_slots = Vec::new();
        for chunk in references.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
            let read = typed.visit_binding_projection_pages_for_references(
                TypedFactRequest::new(chunk),
                self.cancellation,
                &mut TypedFactPageVisitor::new(&mut |page| {
                    qualifier_slots.extend(page.iter().map(|row| row.row().output_slot()));
                    Ok(true)
                }),
            )?;
            if !read.is_exhausted() || read.evidence() != &ResolutionCompletion::Complete {
                return Ok(candidates);
            }
        }
        qualifier_slots.sort_unstable();
        qualifier_slots.dedup();
        let mut type_qualifier = false;
        for chunk in qualifier_slots.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
            let read = typed.visit_qualified_route_pages_for_qualifier_slots(
                TypedFactRequest::new(chunk),
                self.cancellation,
                &mut TypedFactPageVisitor::new(&mut |page| {
                    type_qualifier |= page.iter().any(|route| {
                        matches!(
                            route.row().namespace(),
                            ResolutionNamespace::Type | ResolutionNamespace::TypeOrValue
                        )
                    });
                    Ok(true)
                }),
            )?;
            if !read.is_exhausted() || read.evidence() != &ResolutionCompletion::Complete {
                return Ok(candidates);
            }
        }
        if type_qualifier
            && matches!(
                lookup.namespace(),
                ResolutionNamespace::Type | ResolutionNamespace::TypeOrValue
            )
            && let Some(origin_rank) =
                binding_origin_rank(mount.semantic_language(), BindingOrigin::RootPackage)
        {
            let package_present: bool = self.operation.ready.inventory.connection().query_row(
                self.family.package_prefix_presence_sql(),
                [lookup.spelling()],
                |row| row.get(0),
            )?;
            if package_present {
                // A qualified package prefix is a positive binding in the
                // workspace root, outside lexical scopes and before implicit imports.
                retain_nondominated(
                    language,
                    &mut candidates,
                    JvmBindingCandidate {
                        precedence: JvmBindingPrecedence {
                            depth: u32::MAX - 1,
                            rank: origin_rank,
                        },
                        source_scope: Some(JvmBindingSourceScope::ImplicitRoot),
                    },
                );
            }
        }
        Ok(candidates)
    }

    fn complete_external_type_receiver(
        &self,
        reference: SemanticId,
        reads: &dyn super::demand_closure::PollDemandReads,
    ) -> Result<Option<bool>> {
        use crate::analyzer::resolution::{TypedFactPageVisitor, TypedFactRequest};
        use brokk_bifrost_core::analyzer::resolution_facts::BindingProjectionKind;
        let typed = self.operation.ready.typed_source();
        let mut qualifier_slots = Vec::new();
        let routes = typed.visit_qualified_route_pages_for_references(
            TypedFactRequest::new(&[reference]),
            self.cancellation,
            &mut TypedFactPageVisitor::new(&mut |page| {
                qualifier_slots.extend(page.iter().map(|route| route.row().qualifier_slot()));
                Ok(true)
            }),
        )?;
        qualifier_slots.sort_unstable();
        qualifier_slots.dedup();
        self.operation.profile_jvm_read(
            "binding_receiver_routes",
            (reference, &qualifier_slots, &routes),
        );
        if !routes.is_exhausted()
            || routes.evidence() != &ResolutionCompletion::Complete
            || qualifier_slots.len() != 1
        {
            return Ok(Some(false));
        }
        let mut receivers = Vec::new();
        let projections = typed.visit_binding_projection_pages_for_outputs(
            TypedFactRequest::new(&qualifier_slots),
            self.cancellation,
            &mut TypedFactPageVisitor::new(&mut |page| {
                receivers.extend(
                    page.iter()
                        .filter(|row| {
                            matches!(
                                row.row().kind(),
                                BindingProjectionKind::TargetTypeIdentity
                                    | BindingProjectionKind::TargetNominalTypeIdentity
                                    | BindingProjectionKind::TargetTypeOrDeclaredValueType
                            )
                        })
                        .map(|row| row.row().reference()),
                );
                Ok(true)
            }),
        )?;
        receivers.sort_unstable();
        receivers.dedup();
        self.operation.profile_jvm_read(
            "binding_receiver_projections",
            (reference, &receivers, &projections),
        );
        if !projections.is_exhausted()
            || projections.evidence() != &ResolutionCompletion::Complete
            || receivers.len() != 1
        {
            return Ok(Some(false));
        }
        let receiver = receivers[0];
        let Some(local) = authored_reference_local_path_evidence(
            &self.operation.ready,
            receiver,
            self.cancellation,
        )?
        else {
            return Ok(Some(false));
        };
        if !local.local_definitions().is_empty() {
            return Ok(Some(false));
        }
        let identities = &self.operation.ready.context_identities;
        self.operation.profile_jvm_read(
            "binding_receiver_identity",
            (
                reference,
                receiver,
                identities.jvm_external_provider_type_identity_for_reference(
                    crate::analyzer::resolution::ExternalOwnerLanguage::Jvm,
                    receiver,
                ),
            ),
        );
        let Some(owner) = identities.jvm_external_provider_type_identity_for_reference(
            crate::analyzer::resolution::ExternalOwnerLanguage::Jvm,
            receiver,
        ) else {
            return Ok(Some(false));
        };
        if identities.external_owner_identity(owner).is_none() {
            return Ok(Some(false));
        }
        let mut complete = false;
        let scope = reads.visit_member_scopes_by_definition(&[owner], &mut |row| {
            complete |= row.row().external_coverage().is_some_and(|coverage| {
                // A flattened name closure cannot prove the absence of
                // a runtime singleton or companion declaration.
                !coverage.member_names_only
                    && coverage.callables_complete
                    && coverage.values_complete
                    && coverage.types_complete
                    && coverage.supertypes_complete
            });
            Ok(true)
        })?;
        let mut runtime_type_value = false;
        let members = reads.visit_member_owners_by_owner(&[owner], &mut |row| {
            runtime_type_value |=
                matches!(row.row().kind(),
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind::NestedType
                | brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind::Field);
            Ok(true)
        })?;
        use crate::analyzer::resolution::DemandOwnerRead;
        // A session read stopped by cancellation or the scope budget proves
        // nothing; report it so discovery stops instead of keeping the gaps.
        if matches!(scope, DemandOwnerRead::Cancelled(_))
            || matches!(members, DemandOwnerRead::Cancelled(_))
        {
            return Ok(None);
        }
        // The external inventory, not an empty source-only companion read,
        // proves there is no runtime singleton/companion receiver here.
        let result = complete
            && matches!(
                scope,
                DemandOwnerRead::Exhausted {
                    completion: ResolutionCompletion::Complete,
                    ..
                }
            )
            && !runtime_type_value
            && matches!(
                members,
                DemandOwnerRead::Exhausted {
                    completion: ResolutionCompletion::Complete,
                    ..
                }
            );
        self.operation.profile_jvm_read(
            "binding_precedence_type_receiver",
            (reference, receiver, owner, result),
        );
        Ok(Some(result))
    }

    fn discharged_provider_reasons(
        &self,
        mount: SelectedResolutionMountOrdinal,
        gaps: &[JvmImportContextGap],
        lookup: &ResolutionLookupSemanticRecipe,
        source_tokens: &[SemanticId],
        complete_bindings: &[JvmBindingCandidate],
        reads: &dyn super::demand_closure::PollDemandReads,
    ) -> Result<Option<BTreeSet<SemanticId>>> {
        let language = self
            .operation
            .mount_table()
            .mount_by_ordinal(mount)?
            .semantic_language();
        // A complete name inventory proves this exact provider cannot supply
        // an absent spelling, even without a binding. A present spelling can
        // still be discharged below by a stronger positive binding; inventory
        // presence does not override the language's binding-origin ranks.
        let mut completed_provider_reasons = gaps
            .iter()
            .filter_map(|gap| {
                jvm_implicit_provider_gap_root(language, gap)?;
                let provider = gap.owner.as_deref()?;
                // The compiler's default-name census does not enumerate a partial pack.
                if gap.kind
                    == brokk_bifrost_store_api::resolution::FrozenLabel::JvmPackPackageMemberOpen
                        .label()
                {
                    return None;
                }
                if gap.boundary_status
                    == Some(crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed)
                    && brokk_bifrost_jvm::intrinsics::default_provider_excludes_name(
                        language,
                        provider,
                        gap.lookup.spelling(),
                    )
                {
                    return Some(gap.reason);
                }
                let entry = crate::analyzer::resolution::universe_lookup(
                    language,
                    gap.lookup.namespace(),
                    gap.lookup.spelling(),
                )?;
                let (provider, _) = entry.identity_spelling.rsplit_once('.')?;
                (jvm_implicit_provider_gap_root(language, gap).is_some()
                    && gap.owner.as_deref() == Some(provider))
                .then_some(gap.reason)
            })
            .collect::<BTreeSet<_>>();
        let lexical = self.operation.ready.lexical_source();
        let type_alternatives = gaps
            .iter()
            .filter(|gap| {
                jvm_implicit_provider_gap_root(language, gap).is_some()
                    && matches!(
                        gap.lookup.namespace(),
                        ResolutionNamespace::Type
                            | ResolutionNamespace::Callable
                            | ResolutionNamespace::Value
                    )
            })
            .filter_map(|gap| gap.source_reference)
            .collect::<BTreeSet<_>>();
        for reference in type_alternatives {
            let Some(seed) =
                lexical.reference_seed(ResolutionQuery::new(reference), self.cancellation)?
            else {
                continue;
            };
            // A qualified call can search imported extension callables, but its
            // type alternative belongs to the receiver, not to global imports.
            if seed.site_metadata().is_some_and(|metadata| {
                !metadata.unqualified() && metadata.namespace() == ResolutionNamespace::Callable
            }) {
                let Some(type_receiver) = self.complete_external_type_receiver(reference, reads)?
                else {
                    return Ok(None);
                };
                completed_provider_reasons.extend(
                    gaps.iter()
                        .filter(|gap| {
                            gap.source_reference == Some(reference)
                                && jvm_implicit_provider_gap_root(language, gap).is_some()
                                && (gap.lookup.namespace() == ResolutionNamespace::Type
                                    || type_receiver)
                        })
                        .map(|gap| gap.reason),
                );
                if type_receiver {
                    let member_lookups = gaps
                        .iter()
                        .filter(|gap| gap.source_reference == Some(reference))
                        .map(|gap| gap.lookup.spelling())
                        .collect::<BTreeSet<_>>();
                    for gap in gaps.iter().filter(|gap| {
                        gap.source_reference.is_none()
                            && member_lookups.contains(gap.lookup.spelling())
                            && jvm_implicit_provider_gap_root(language, gap).is_none()
                    }) {
                        let Some(bindings) =
                            self.jvm_import_bindings_for_lookup(mount, &gap.lookup)?
                        else {
                            return Ok(Some(BTreeSet::new()));
                        };
                        // A model-owner reason may have several import
                        // attachments. Discharge it only when none of those
                        // attachments can bind this member.
                        if !bindings.iter().any(|binding| binding.token == gap.source_token)
                            && (gap.kind
                                != brokk_bifrost_store_api::resolution::FrozenLabel::JvmModelDeclaredImport.label()
                                || gaps.iter().filter(|other| other.reason == gap.reason).all(|other| {
                                    !bindings.iter().any(|binding| binding.token == other.source_token)
                                }))
                        {
                            completed_provider_reasons.insert(gap.reason);
                        }
                    }
                }
            }
        }
        if complete_bindings.is_empty() {
            return Ok(Some(completed_provider_reasons));
        }
        let mut source_references = BTreeSet::new();
        for &token in source_tokens {
            let SelectedPackageRows::Ready(rows) = self
                .operation
                .ready
                .selected_package_reference_for_token(mount, token, self.cancellation)?
            else {
                return Ok(Some(BTreeSet::new()));
            };
            source_references.extend(rows.into_iter().map(|row| row.reference));
        }
        let mut import_bindings = HashMap::default();
        for gap in gaps
            .iter()
            .filter(|gap| jvm_implicit_provider_gap_root(language, gap).is_none())
        {
            if import_bindings.contains_key(&gap.lookup) {
                continue;
            }
            let Some(bindings) = self.jvm_import_bindings_for_lookup(mount, &gap.lookup)? else {
                return Ok(Some(BTreeSet::new()));
            };
            import_bindings.insert(gap.lookup.clone(), bindings);
        }
        Ok(Some(
            gaps.iter()
                .filter(|gap| gap.lookup.spelling() == lookup.spelling())
                .filter(|gap| {
                    gap.source_reference.map_or_else(
                        || source_tokens.contains(&gap.source_token),
                        |reference| source_references.contains(&reference),
                    )
                })
                .filter_map(|gap| {
                    let providers =
                        if let Some((_, depth)) = jvm_implicit_provider_gap_root(language, gap) {
                            // The open root keeps its own implicit-root precedence, so
                            // only a binding from a stronger root discharges it. A
                            // binding from the same root (Predef's `Map` alias to an
                            // unindexed owner) or a weaker one leaves it open.
                            binding_origin_rank(language, BindingOrigin::DefaultImport)
                                .map(|rank| JvmBindingCandidate {
                                    precedence: JvmBindingPrecedence { depth, rank },
                                    source_scope: Some(JvmBindingSourceScope::ImplicitRoot),
                                })
                                .into_iter()
                                .collect::<Vec<_>>()
                        } else {
                            import_bindings
                                .get(&gap.lookup)
                                .into_iter()
                                .flatten()
                                .filter(|binding| {
                                    binding.token == gap.source_token
                                        && gap
                                            .source_reference
                                            .is_none_or(|reference| reference == binding.reference)
                                })
                                .map(|binding| JvmBindingCandidate {
                                    precedence: binding.precedence,
                                    source_scope: binding
                                        .coordinate
                                        .clone()
                                        .map(JvmBindingSourceScope::Lexical),
                                })
                                .collect::<Vec<_>>()
                        };
                    // Every possible provider must be shadowed. Equal rank alone
                    // cannot prove absence from a split package.
                    (!providers.is_empty()
                        && providers.iter().all(|provider| {
                            complete_bindings.iter().any(|binding| {
                                if language == Language::Scala {
                                    jvm_candidate_shadows(language, binding, provider)
                                } else {
                                    binding.precedence.rank < provider.precedence.rank
                                }
                            })
                        }))
                    .then_some(gap.reason)
                })
                .chain(completed_provider_reasons)
                .collect::<BTreeSet<_>>(),
        ))
    }

    fn caller_scoped_gap_reasons(
        &mut self,
        source: &mut JvmSourceDemand,
        reads: &dyn super::demand_closure::PollDemandReads,
    ) -> Result<Option<Vec<ResolutionIncompleteReason>>> {
        let Some(caller_source) = source.caller_scoped_source else {
            return Ok(Some(Vec::new()));
        };
        let (source_token, demand, implicit_root_reference) = match caller_source {
            JvmCallerScopedSource::Import { token, demand } => (token, demand, false),
            JvmCallerScopedSource::ImplicitRootReference { token, demand } => (token, demand, true),
        };

        let source_mount = self
            .operation
            .mount_table()
            .mount_by_ordinal(source.mount)?;
        let Some(mut recipes) = self.operation.jvm_lookup_recipes(
            source_mount.fragment(),
            [demand],
            self.cancellation,
        )?
        else {
            return Ok(None);
        };
        let root_lookup = recipes
            .pop()
            .expect("a selected caller import demand has one lookup recipe");
        let Some((context, context_gaps)) =
            self.file_context(self.caller, root_lookup.spelling())?
        else {
            return Ok(None);
        };
        let complete_bindings = if context_gaps.is_empty() {
            Vec::new()
        } else {
            self.complete_binding_origins(&context, source, &[source_token], &root_lookup)?
        };
        let Some(shadowed) = self.discharged_provider_reasons(
            self.caller,
            &context_gaps,
            &root_lookup,
            &[source_token],
            &complete_bindings,
            reads,
        )?
        else {
            return Ok(None);
        };
        // A local candidate is not a successful binding yet: constructor and
        // receiver refinement can still reject it. Keep its provider evidence
        // open until the shared final-answer phase sees this exact target.
        let language = source_mount.semantic_language();
        if let (Some(local_rank), Some(default_rank)) = (
            binding_origin_rank(language, BindingOrigin::LocalOrInherited),
            binding_origin_rank(language, BindingOrigin::DefaultImport),
        ) && local_rank < default_rank
        {
            let SelectedPackageRows::Ready(rows) =
                self.operation.ready.selected_package_reference_for_token(
                    source.mount,
                    source_token,
                    self.cancellation,
                )?
            else {
                return Ok(None);
            };
            // A package-demand token is shared by references with the same
            // lookup. Context gaps retain only a representative reference, so
            // match the token's full selected reference set, not that one site.
            // The proof still applies only if the final answer selects the
            // exact local target below.
            let source_references = rows
                .iter()
                .map(|row| row.reference)
                .collect::<BTreeSet<_>>();
            for row in rows {
                let Some(local) = authored_reference_local_path_evidence(
                    &self.operation.ready,
                    row.reference,
                    self.cancellation,
                )?
                else {
                    continue;
                };
                if local.local_bindings_certified()
                    && let [target] = local.local_definitions()
                {
                    source
                        .caller_positive_binding_providers
                        .entry(*target)
                        .or_default()
                        .extend(
                            context_gaps
                                .iter()
                                .filter(|gap| {
                                    gap.lookup.spelling() == root_lookup.spelling()
                                        && gap.source_reference.is_some_and(|reference| {
                                            source_references.contains(&reference)
                                        })
                                        && jvm_implicit_provider_gap_root(language, gap).is_some()
                                })
                                .map(|gap| gap.reason),
                        );
                }
            }
        }
        source.caller_discharged_provider_reasons = shadowed.clone();
        self.operation.profile_jvm_read(
            "binding_precedence_result",
            (
                &root_lookup,
                source_token,
                &complete_bindings,
                &context_gaps,
                &shadowed,
            ),
        );
        let context_key = (
            root_lookup.spelling().to_owned(),
            self.operation.ready.inventory.staged_read_epoch(),
        );
        if self.whole_file_import_gaps.is_none()
            && !self.caller_context_lookups.contains(&context_key)
        {
            let language = self
                .operation
                .mount_table()
                .mount_by_ordinal(self.caller)?
                .semantic_language();
            let gaps = if !language_implicit_root_providers(language).is_empty()
                || (self.rules.has_context_import_inventory() && !implicit_root_reference)
            {
                context_gaps
            } else {
                Vec::new()
            };
            let accumulated = self.caller_scoped_gaps.get_or_insert_with(Vec::new);
            accumulated.extend(gaps);
            accumulated.sort_by(|left, right| {
                (&left.lookup, left.reason).cmp(&(&right.lookup, right.reason))
            });
            accumulated.dedup();
            self.caller_context_lookups.insert(context_key);
        }

        let language = source_mount.semantic_language();
        let scala_callable_value_alias = language_implicit_root_providers(language)
            .contains(&JvmImplicitRootProvider::ScalaPredef)
            && root_lookup.namespace() == ResolutionNamespace::Value;
        let reasons = self
            .caller_import_gaps()
            .iter()
            .filter(|gap| {
                if shadowed.contains(&gap.reason) {
                    return false;
                }
                if jvm_implicit_package_gap_kind(gap.kind)
                    && language_implicit_root_providers_in_namespace(
                        language,
                        gap.lookup.namespace(),
                    )
                    .is_empty()
                {
                    return false;
                }
                if gap.source_token != source_token {
                    return false;
                }
                if self.selected_import_gap == Some((source_token, gap.reason)) {
                    return false;
                }
                gap.lookup == root_lookup
                    // A bare Scala `def` reference is read in the Value
                    // namespace, while its imported declaration is Callable.
                    // Keep that unresolved import open across this one token.
                    || (scala_callable_value_alias
                        && gap.lookup.namespace() == ResolutionNamespace::Callable
                        && root_lookup.spelling() == gap.lookup.spelling())
            })
            .filter_map(|gap| {
                if let Some(obligation) = self
                    .operation
                    .jvm_acquisition_obligations
                    .borrow()
                    .get(&gap.reason)
                    .cloned()
                {
                    let pending =
                        crate::analyzer::resolution::query_obligations::PendingQueryObligation {
                            reason: gap.reason,
                            obligation,
                            target_reference: gap.source_reference,
                        };
                    assert!(
                        pending.target_reference.is_some(),
                        "JVM acquisition obligations are occurrence-local"
                    );
                    if !source.pending_query_obligations.contains(&pending) {
                        source.pending_query_obligations.push(pending);
                    }
                }
                if gap.kind == "jvm-default-import-package-open" {
                    let pending =
                        crate::analyzer::resolution::query_obligations::PendingQueryObligation {
                            reason: gap.reason,
                            target_reference: None,
                            obligation: crate::analyzer::resolution::QueryObligation::new(
                                gap.kind,
                                gap.owner.clone().expect("default import package owner"),
                                "unacquired",
                            ),
                        };
                    if !source.pending_query_obligations.contains(&pending) {
                        source.pending_query_obligations.push(pending);
                    }
                }
                match gap.boundary_status {
                    Some(status) => Some(ResolutionIncompleteReason::OpenBoundary {
                        semantic: gap.reason,
                        status,
                        provenance: None,
                    }),
                    None if !implicit_root_reference => {
                        Some(ResolutionIncompleteReason::UnsupportedSemantic(gap.reason))
                    }
                    None => None,
                }
            })
            .collect();
        let mut reasons: Vec<ResolutionIncompleteReason> = reasons;
        for gap in self.caller_import_gaps().iter().filter(|gap| {
            gap.kind == "jvm-pack-package-member"
                && gap.source_token == source_token
                && gap.lookup == root_lookup
                && !shadowed.contains(&gap.reason)
        }) {
            if let ResolutionCompletion::Incomplete(pack_reasons) = &gap.pack_completion {
                reasons.extend(pack_reasons.iter().copied());
            }
        }
        Ok(Some(reasons))
    }
}

/// Evidence for how a qualified JVM prefix is interpreted.
#[derive(Clone, Debug)]
enum JvmPackagePrefix {
    /// The selected package or type interpretation is positive. Its lexical
    /// tail stopped only at caller-owned structural gaps or operation-local
    /// placeholders, which this closure can retire.
    Witness(Vec<SemanticId>),
    /// Some other reason (hierarchy, visibility, activation, a foreign
    /// fragment) keeps the type interpretation open, so the qualified route
    /// keeps the prefix completion.
    Retained(ResolutionCompletion),
}

#[derive(Clone, Debug)]
struct JvmPrefixEvidence {
    route: JvmPackagePrefix,
    export: Option<JvmPackagePrefix>,
}

fn completion_without_unsupported_semantics(
    completion: &ResolutionCompletion,
    retired: &[SemanticId],
) -> ResolutionCompletion {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return completion.clone();
    };
    let retired = retired.iter().copied().collect::<BTreeSet<_>>();
    let retained = reasons
        .iter()
        .filter(|reason| {
            !matches!(
                reason,
                ResolutionIncompleteReason::UnsupportedSemantic(semantic)
                    if retired.contains(semantic)
            )
        })
        .copied()
        .collect::<Vec<_>>();
    if retained.is_empty() {
        ResolutionCompletion::Complete
    } else {
        ResolutionCompletion::incomplete(retained)
    }
}

impl JvmDemandState<'_, '_, '_> {
    fn discover_source(
        &mut self,
        endpoint: &EndpointSignature,
        reads: &dyn super::demand_closure::PollDemandReads,
    ) -> Result<LanguageRootDiscovery<JvmSourceDemand>> {
        if let Some(retained) = self.arena.borrow().registered_endpoint(endpoint) {
            return Ok(LanguageRootDiscovery::AlreadyReady {
                completion: retained.completion.clone(),
            });
        }
        if endpoint.node() != BindingNodeId::universal_root() {
            return Ok(LanguageRootDiscovery::AlreadyReady {
                completion: ResolutionCompletion::Complete,
            });
        }
        let source = self.source_demand(endpoint)?;
        if self.cancellation.is_cancelled() || !self.session.observe_cancellation() {
            return Ok(LanguageRootDiscovery::Cancelled(cancelled_completion()));
        }
        let Some(mut source) = source else {
            self.arena
                .borrow_mut()
                .base_ready
                .insert(DemandRelationKey::caller(endpoint.clone()));
            return Ok(LanguageRootDiscovery::AlreadyReady {
                completion: ResolutionCompletion::Complete,
            });
        };
        let mut completion = ResolutionCompletion::Complete;
        if source.mount == self.caller && source.qualified.is_none() {
            let Some(reasons) = self.caller_scoped_gap_reasons(&mut source, reads)? else {
                return Ok(LanguageRootDiscovery::Cancelled(cancelled_completion()));
            };
            if source.import_qualifiers.is_none() {
                self.arena
                    .borrow_mut()
                    .base_ready
                    .insert(DemandRelationKey::caller(endpoint.clone()));
            }
            if self.whole_file_import_gaps.is_some()
                && reasons.is_empty()
                && source.import_qualifiers.is_none()
            {
                return Ok(LanguageRootDiscovery::AlreadyReady {
                    completion: ResolutionCompletion::Complete,
                });
            }
            // Point contexts still need other caller names even when there is
            // no gap; discover them for closure-time delta publication.
            if !reasons.is_empty() {
                completion = ResolutionCompletion::incomplete(reasons.iter().copied());
            }
            source.caller_gap_reasons = reasons;
        }
        Ok(LanguageRootDiscovery::Ready {
            question: source,
            completion,
        })
    }

    fn selected_member_request(
        &self,
        source: &JvmSourceDemand,
        inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
    ) -> Result<Option<(DemandMemberSelectionRequest, ResolutionLookupSemanticRecipe)>> {
        (|| -> Result<Option<(DemandMemberSelectionRequest, ResolutionLookupSemanticRecipe)>> {
            let Some((_, qualifiers)) = &source.import_qualifiers else {
                return Ok(None);
            };
            let Some(values) = self.scala_import_projected_values(qualifiers, inputs) else {
                return Ok(None);
            };
            let owner = values
                .first()
                .expect("projected values are nonempty")
                .ty()
                .identity();
            if values.iter().any(|value| value.ty().identity() != owner) {
                return Ok(None);
            }
            for value in values {
                if let ResolutionSlotValue::TypeObject(ty, _) = value
                    && !self.operation.jvm_scala_object_definition(ty.identity())?
                {
                    return Ok(None);
                }
            }
            self.scala_import_member_request(source, values)
        })()
    }

    fn caller_gap_completion(source: &JvmSourceDemand) -> ResolutionCompletion {
        if source.caller_gap_reasons.is_empty() {
            ResolutionCompletion::Complete
        } else {
            ResolutionCompletion::incomplete(source.caller_gap_reasons.iter().copied())
        }
    }

    fn caller_gap_witness(source: &JvmSourceDemand) -> ClosureWitness {
        ClosureWitness {
            pending_query_obligations: source.pending_query_obligations.clone(),
            discharged_provider_reasons: source.caller_discharged_provider_reasons.clone(),
            positive_binding_providers: source.caller_positive_binding_providers.clone(),
        }
    }

    fn caller_gap_authority(
        &self,
        _frame: &super::demand_closure::RootFrame,
        source: &JvmSourceDemand,
    ) -> Result<Read<Option<DemandClosureDischarges>>> {
        let mut discharges = match source.caller_scoped_source {
            Some(JvmCallerScopedSource::Import { token, demand })
            | Some(JvmCallerScopedSource::ImplicitRootReference { token, demand }) => {
                let source_mount = self
                    .operation
                    .mount_table()
                    .mount_by_ordinal(source.mount)?;
                let Some(mut recipes) = self.operation.jvm_lookup_recipes(
                    source_mount.fragment(),
                    [demand],
                    self.cancellation,
                )?
                else {
                    return Ok(Read::Cancelled(cancelled_completion()));
                };
                let root_lookup = recipes
                    .pop()
                    .expect("a selected caller import demand has one lookup recipe");
                let matching = self
                    .caller_import_gaps()
                    .iter()
                    .filter(|gap| gap.source_token == token && gap.lookup == root_lookup)
                    .collect::<Vec<_>>();
                let identities = matching
                    .iter()
                    .filter(|_| {
                        matches!(
                            source.caller_scoped_source,
                            Some(JvmCallerScopedSource::Import { .. })
                        )
                    })
                    .filter_map(|gap| gap.nominal_type_identity)
                    .collect::<Vec<_>>();
                assert!(
                    identities.len() <= 1,
                    "one selected JVM import token has at most one unindexed nominal type"
                );
                let mut targets = identities.into_iter().collect::<BTreeSet<_>>();
                let positive = matching
                    .iter()
                    .filter(|gap| {
                        !gap.external_member_targets.is_empty()
                            && !source
                                .caller_discharged_provider_reasons
                                .contains(&gap.reason)
                    })
                    .collect::<Vec<_>>();
                for gap in &positive {
                    targets.extend(gap.external_member_targets.iter().copied());
                }
                // #9783: caller discharges bypass route reduction, so they
                // cannot certify an external owner.
                (!targets.is_empty()).then(|| {
                    DemandClosureDischarges::with_operation_local_placeholders([])
                        .with_selected_targets(targets)
                })
            }
            None => None,
        };
        if !source.caller_discharged_provider_reasons.is_empty() {
            discharges
                .get_or_insert_with(DemandClosureDischarges::default)
                .merge(
                    DemandClosureDischarges::default().with_discharged_provider_reasons(
                        source.caller_discharged_provider_reasons.iter().copied(),
                    ),
                );
        }
        if !source.caller_positive_binding_providers.is_empty() {
            discharges
                .get_or_insert_with(DemandClosureDischarges::default)
                .positive_binding_providers = source.caller_positive_binding_providers.clone();
        }
        Ok(Read::ready(discharges))
    }

    fn caller_name_context(
        &mut self,
        source: &JvmSourceDemand,
    ) -> Result<Option<(JvmCallerContextKey, JvmNamePublication)>> {
        let mount = source.mount;
        let caller_mount = self.operation.mount_table().mount_by_ordinal(mount)?;
        let Some(mut recipes) = self.operation.jvm_lookup_recipes(
            caller_mount.fragment(),
            [source.lookup],
            self.cancellation,
        )?
        else {
            return Ok(None);
        };
        let recipe = recipes.pop().expect("one caller root lookup");
        let key = JvmCallerContextKey {
            name: recipe.spelling().to_owned(),
            scope: self.operation.ready.inventory.scope_identity(),
            stage_epoch: self.operation.ready.inventory.staged_read_epoch(),
        };
        let publication = if self.caller_registered_contexts.contains_key(&key) {
            JvmNamePublication::Registered
        } else {
            let Some((context, _)) = self.file_context(mount, recipe.spelling())? else {
                return Ok(None);
            };
            self.pending_registration = Some(JvmPendingRegistration::Caller(key.clone()));
            JvmNamePublication::Prepared(context)
        };
        Ok(Some((key, publication)))
    }

    fn provider_name_context(
        &mut self,
        endpoint: &EndpointSignature,
        source: &JvmSourceDemand,
        context: &JvmPreparedContext,
    ) -> Result<Option<(JvmPreparedNameKey, JvmNamePublication, ResolutionCompletion)>> {
        let mount = source.mount;
        let source_mount = self.operation.mount_table().mount_by_ordinal(mount)?;
        let lookup = source.lookup;
        let mut evidence = ResolutionCompletion::Complete;
        let key = JvmPreparedNameKey {
            lookup,
            scope: self.operation.ready.inventory.scope_identity(),
            stage_epoch: self.operation.ready.inventory.staged_read_epoch(),
        };
        let cached = context.contexts.borrow();
        let (preparation, scoped_gaps) = if let Some(cached) = cached.get(&key) {
            (JvmNamePublication::Registered, cached.scoped_gaps.clone())
        } else {
            let Some(mut recipes) = self.operation.jvm_lookup_recipes(
                source_mount.fragment(),
                [lookup],
                self.cancellation,
            )?
            else {
                return Ok(None);
            };
            let recipe = recipes.pop().expect("one demanded file lookup");
            let Some((file_context, scoped_gaps)) = self.file_context(mount, recipe.spelling())?
            else {
                return Ok(None);
            };
            let file_context = register_scoped_gap_identities(file_context, &scoped_gaps);
            self.pending_registration =
                Some(JvmPendingRegistration::Provider(key, scoped_gaps.clone()));
            (JvmNamePublication::Prepared(file_context), scoped_gaps)
        };
        for gap in scoped_gaps {
            let lookup = gap.lookup.semantic(&self.operation.ready.shared_names());
            if endpoint
                .symbols()
                .fixed()
                .iter()
                .any(|symbol| symbol.symbol() == lookup)
            {
                let reason = gap.boundary_status.map_or(
                    ResolutionIncompleteReason::UnsupportedSemantic(gap.reason),
                    |status| ResolutionIncompleteReason::OpenBoundary {
                        semantic: gap.reason,
                        status,
                        provenance: None,
                    },
                );
                evidence = evidence.combine(&ResolutionCompletion::incomplete([reason]));
            }
        }
        Ok(Some((key, preparation, evidence)))
    }

    fn remember_registration(
        &mut self,
        context: Option<&JvmPreparedContext>,
        blueprint: &SelectedFactOperationBlueprint,
    ) {
        match self.pending_registration.take() {
            Some(JvmPendingRegistration::Caller(key)) => {
                self.caller_registered_contexts
                    .insert(key, blueprint.clone());
            }
            Some(JvmPendingRegistration::Provider(key, scoped_gaps)) => {
                context
                    .expect("provider context was prepared")
                    .contexts
                    .borrow_mut()
                    .insert(
                        key,
                        JvmPreparedNameContext {
                            blueprint: blueprint.clone(),
                            scoped_gaps,
                        },
                    );
            }
            None => {}
        }
    }
}

/// The type evidence of an exact Java expression head; see
/// `java_expression_type_head`.
struct JavaExpressionTypeHead {
    completion: ResolutionCompletion,
    unproven: bool,
}

impl JvmDemandState<'_, '_, '_> {
    fn jvm_source_reference_semantic(
        &self,
        source_reference: BindingNodeId,
    ) -> Result<Option<SemanticId>> {
        let classifications = self
            .operation
            .ready
            .lexical_source()
            .classify_endpoint_nodes(&[source_reference], self.cancellation)?;
        Ok(classifications
            .iter()
            .find(|classification| classification.node() == source_reference)
            .and_then(|classification| classification.reference()))
    }

    fn jvm_root_reference_evidence(
        &self,
        language: Language,
        fragment: BindingFragmentId,
        source_reference: BindingNodeId,
        completion: &ResolutionCompletion,
    ) -> Result<Option<(SemanticId, Vec<SemanticId>, ResolutionCompletion)>> {
        let classifications = self
            .operation
            .ready
            .lexical_source()
            .classify_endpoint_nodes(&[source_reference], self.cancellation)?;
        let Some(reference) = classifications
            .iter()
            .find(|classification| classification.node() == source_reference)
            .and_then(|classification| classification.reference())
        else {
            return Ok(None);
        };
        assert_eq!(
            reference.ordinal(),
            Some(fragment.ordinal()),
            "a selected Scala root reference belongs to its source fragment"
        );
        assert_eq!(
            reference.local_key(),
            source_reference.local_key(),
            "a selected Scala root reference keeps its source site identity"
        );
        let source_site = ResolutionSiteId::new(
            reference
                .local_key()
                .expect("a selected Scala reference has a local site"),
        );
        let mut observed = completion.clone();
        let mut type_references = BTreeSet::from([reference]);
        if jvm_prefix_defers_member_selection(language) {
            // A selected qualified type proves the package/type alternatives
            // along its structured qualifier chain, even though those gaps
            // are also copied onto the terminal's typed frontier.
            let typed = self.operation.ready.typed_source();
            let mut pending = vec![reference];
            let mut slots = BTreeSet::new();
            while let Some(current) = pending.pop() {
                let mut qualifiers = Vec::new();
                let mut current_slots = Vec::new();
                let read = typed.visit_binding_projection_pages_for_references(
                    TypedFactRequest::new(&[current]),
                    self.cancellation,
                    &mut FactPageVisitor::new(&mut |page| {
                        current_slots.extend(
                            page.iter()
                                .map(|row| row.row())
                                .filter(|row| {
                                    matches!(
                                        row.kind(),
                                        BindingProjectionKind::TargetTypeIdentity
                                            | BindingProjectionKind::TargetNominalTypeIdentity
                                    )
                                })
                                .map(|row| row.output_slot()),
                        );
                        Ok(true)
                    }),
                )?;
                if !read.is_exhausted() || read.evidence() != &ResolutionCompletion::Complete {
                    return Ok(None);
                }
                if current_slots.is_empty() {
                    continue;
                }
                slots.extend(current_slots);
                let read = typed.visit_qualified_route_pages_for_references(
                    TypedFactRequest::new(&[current]),
                    self.cancellation,
                    &mut FactPageVisitor::new(&mut |page| {
                        qualifiers.extend(page.iter().map(|row| row.row().qualifier_slot()));
                        Ok(true)
                    }),
                )?;
                if !read.is_exhausted() || read.evidence() != &ResolutionCompletion::Complete {
                    return Ok(None);
                }
                qualifiers.sort_unstable();
                qualifiers.dedup();
                for chunk in qualifiers.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
                    let read = typed.visit_binding_projection_pages_for_outputs(
                        TypedFactRequest::new(chunk),
                        self.cancellation,
                        &mut FactPageVisitor::new(&mut |page| {
                            for row in page {
                                let row = row.row();
                                if matches!(
                                    row.kind(),
                                    BindingProjectionKind::TargetTypeIdentity
                                        | BindingProjectionKind::TargetNominalTypeIdentity
                                ) && type_references.insert(row.reference())
                                {
                                    pending.push(row.reference());
                                }
                            }
                            Ok(true)
                        }),
                    )?;
                    if !read.is_exhausted() || read.evidence() != &ResolutionCompletion::Complete {
                        return Ok(None);
                    }
                }
                if self.cancellation.is_cancelled() {
                    return Ok(None);
                }
            }
            let slots = slots.into_iter().collect::<Vec<_>>();
            for chunk in slots.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
                let read = typed.visit_type_frontier_completion_pages(
                    TypedFactRequest::new(chunk),
                    self.cancellation,
                    &mut FactPageVisitor::new(&mut |page| {
                        for row in page {
                            observed = observed.combine(row.completion());
                        }
                        Ok(true)
                    }),
                )?;
                if !read.is_exhausted() || read.evidence() != &ResolutionCompletion::Complete {
                    return Ok(None);
                }
            }
        }
        let ResolutionCompletion::Incomplete(reasons) = &observed else {
            return Ok(Some((reference, Vec::new(), completion.clone())));
        };
        let semantics = reasons
            .iter()
            .filter_map(|reason| match reason {
                ResolutionIncompleteReason::UnsupportedSemantic(semantic)
                    if !semantic.is_operation_local() =>
                {
                    Some(*semantic)
                }
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        let mut provenance = Vec::new();
        for chunk in semantics
            .iter()
            .copied()
            .collect::<Vec<_>>()
            .chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH)
        {
            let outcome = self
                .operation
                .ready
                .typed_source()
                .visit_gap_reason_provenance_pages_for_reasons(
                    TypedFactRequest::new(chunk),
                    self.cancellation,
                    &mut FactPageVisitor::new(&mut |page| {
                        provenance.extend_from_slice(page);
                        Ok(true)
                    }),
                )?;
            if !outcome.is_exhausted() || self.cancellation.is_cancelled() {
                return Ok(None);
            }
        }
        let mut retired = Vec::new();
        for semantic in semantics {
            let matching = provenance
                .iter()
                .filter(|row| row.reason() == semantic)
                .collect::<Vec<_>>();
            let [row] = matching.as_slice() else {
                continue;
            };
            if row.fragment() == fragment
                && ((row.source_site() != source_site
                    && jvm_prefix_defers_member_selection(language)
                    && row.origin()
                        == LoweringGapOrigin::Extracted(ResolutionGapKind::AmbiguousQualifiedType)
                    && type_references.contains(
                        &crate::analyzer::resolution::fact_lowering::site_semantic(
                            fragment,
                            row.source_site(),
                        ),
                    ))
                    || (row.source_site() == source_site
                        && crate::analyzer::resolution::jvm_terminal_type_gap_origin_is_safe(
                            language,
                            row.fragment(),
                            row.source_site(),
                            row.origin(),
                            reference,
                        )))
            {
                retired.push(semantic);
            }
        }
        Ok(Some((
            reference,
            retired.clone(),
            completion_without_unsupported_semantics(completion, &retired),
        )))
    }

    fn jvm_type_prefix_targets(
        &self,
        reference: SemanticId,
        answer: &FactResolutionAnswer,
        language: Language,
    ) -> Option<Vec<SemanticId>> {
        let values = self.jvm_prefix_projected_values(reference, answer, language)?;
        let rules = nominal_rules::nominal_language_rules(language)
            .expect("caller belongs to a nominal family");
        let type_targets = values
            .iter()
            .map(|value| value.ty().identity())
            .collect::<BTreeSet<_>>();
        let binding_targets = answer
            .binding()
            .targets()
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        (rules.has_projected_value_qualifiers() || type_targets == binding_targets)
            .then(|| type_targets.into_iter().collect())
    }

    fn scala_import_projected_values<'answer>(
        &self,
        qualifiers: &[SemanticId],
        inputs: &[(DemandReferenceKey, &'answer FactResolutionAnswer)],
    ) -> Option<&'answer [ResolutionSlotValue]> {
        assert_eq!(
            qualifiers.len(),
            inputs.len(),
            "all qualifier views finish: {qualifiers:?}, {inputs:?}"
        );
        let (&qualifier, &(_, answer)) = qualifiers.first().zip(inputs.first())?;
        assert_eq!(inputs[0].0, DemandReferenceKey::caller(qualifier));
        let values = self.jvm_prefix_projected_values(qualifier, answer, Language::Scala)?;
        for (&qualifier, &(reference, answer)) in qualifiers.iter().zip(inputs).skip(1) {
            assert_eq!(reference, DemandReferenceKey::caller(qualifier));
            if self.jvm_prefix_projected_values(qualifier, answer, Language::Scala)? != values {
                return None;
            }
        }
        Some(values)
    }

    fn jvm_prefix_projected_values<'answer>(
        &self,
        reference: SemanticId,
        answer: &'answer FactResolutionAnswer,
        language: Language,
    ) -> Option<&'answer [ResolutionSlotValue]> {
        let rules = nominal_rules::nominal_language_rules(language)
            .expect("caller belongs to a nominal family");
        let mut projections = answer.projections().iter().filter(|projection| {
            projection.reference() == reference
                && rules
                    .qualifier_projection_kinds()
                    .contains(&projection.kind())
        });
        let projection = projections.next()?;
        if projections.next().is_some() {
            return None;
        }
        let frontier = answer
            .projected_frontiers()
            .iter()
            .find(|frontier| frontier.slot() == projection.output_slot())?;
        let values = frontier.possible_values();
        if values.is_empty()
            || values.iter().any(|value| {
                value.ty().indirection() != 0
                    || (!rules.has_projected_value_qualifiers()
                        && !matches!(value, ResolutionSlotValue::TypeObject(_, _)))
            })
        {
            return None;
        }
        Some(values)
    }

    fn java_expression_prefix_values<'answer>(
        &self,
        reference: SemanticId,
        answer: &'answer FactResolutionAnswer,
    ) -> Option<&'answer [ResolutionSlotValue]> {
        let metadata = answer.site_metadata()?;
        if metadata.site_kind() != ResolutionSiteKind::ValueReference
            || metadata.namespace() != ResolutionNamespace::TypeOrValue
            || !metadata.unqualified()
            || answer.binding().targets().len() != 1
            || answer.completion() != &ResolutionCompletion::Complete
        {
            return None;
        }
        let mut projections = answer.projections().iter().filter(|projection| {
            projection.reference() == reference
                && projection.kind() == BindingProjectionKind::TargetTypeOrDeclaredValueType
        });
        let projection = projections.next()?;
        if projections.next().is_some() {
            return None;
        }
        let values = answer
            .projected_frontiers()
            .iter()
            .find(|frontier| frontier.slot() == projection.output_slot())?
            .possible_values();
        (!values.is_empty()
            && values.iter().all(|value| {
                value.ty().indirection() == 0
                    && matches!(value, ResolutionSlotValue::Runtime { .. })
            }))
        .then_some(values)
    }

    /// The evidence of an exact Java expression head that a selected type
    /// projection binds even without a binding target. Any TypeObject vetoes a
    /// package reading. `unproven` marks a shape outside the admitted single
    /// zero-indirection TypeObject whose completion is otherwise Complete.
    fn java_expression_type_head(
        &self,
        reference: SemanticId,
        answer: &FactResolutionAnswer,
    ) -> Option<JavaExpressionTypeHead> {
        let metadata = answer.site_metadata()?;
        if metadata.site_kind() != ResolutionSiteKind::ValueReference
            || metadata.namespace() != ResolutionNamespace::TypeOrValue
            || !metadata.unqualified()
            || !answer.binding().targets().is_empty()
        {
            return None;
        }
        let mut completion = answer.completion().clone();
        let mut type_object_seen = false;
        let mut projection_count = 0;
        let mut exact_singleton = false;
        for projection in answer.projections().iter().filter(|projection| {
            projection.reference() == reference
                && projection.kind() == BindingProjectionKind::TargetTypeOrDeclaredValueType
        }) {
            projection_count += 1;
            let Some(frontier) = answer
                .projected_frontiers()
                .iter()
                .find(|frontier| frontier.slot() == projection.output_slot())
            else {
                continue;
            };
            completion = completion.combine(frontier.completion());
            if frontier
                .possible_values()
                .iter()
                .any(|value| matches!(value, ResolutionSlotValue::TypeObject(_, _)))
            {
                type_object_seen = true;
                exact_singleton = projection_count == 1
                    && frontier.possible_values().len() == 1
                    && frontier.possible_values()[0].ty().indirection() == 0;
            }
        }
        type_object_seen.then(|| JavaExpressionTypeHead {
            unproven: completion == ResolutionCompletion::Complete
                && !(projection_count == 1 && exact_singleton),
            completion,
        })
    }

    /// A content gap for an expression head whose type evidence is not one
    /// supported TypeObject. It records no lookup and no retirement route.
    fn java_expression_prefix_unproven_reason(&self, reference: SemanticId) -> Result<SemanticId> {
        let mut descriptor =
            CanonicalIdentityDescriptor::new(b"bifrost-jvm-expression-prefix-unproven:v1", |key| {
                self.operation
                    .ready
                    .identity_content_digest(key, self.cancellation)
            });
        descriptor.field("head", CanonicalIdentityPart::identity(reference))?;
        Ok(self
            .operation
            .ready
            .context_identities
            .named_unaudited_semantic(
                descriptor.finish(),
                brokk_bifrost_store_api::resolution::FrozenLabel::JvmExpressionPrefixUnproven,
                "Java expression prefix has non-unique or unsupported type evidence",
            ))
    }

    /// A selected JVM type prefix can retire only its own unsupported
    /// receiver and compilation-unit placement gaps, and its own qualified-name
    /// ambiguity where the language ranks a lexical type above a package. A
    /// typed projection or an exact selected import bridge must establish the
    /// prefix's type targets before those gaps can be retired.
    fn jvm_type_prefix_evidence(
        &self,
        language: Language,
        caller: BindingFragmentId,
        reference: SemanticId,
        selected_type_targets: &[SemanticId],
        completion: &ResolutionCompletion,
    ) -> Result<Option<JvmPackagePrefix>> {
        if selected_type_targets.is_empty() {
            return Ok(Some(JvmPackagePrefix::Retained(completion.clone())));
        }

        let ResolutionCompletion::Incomplete(reasons) = completion else {
            unreachable!("the complete type-prefix path is handled before provenance lookup")
        };
        let mut semantics = Vec::new();
        for reason in reasons.iter() {
            let ResolutionIncompleteReason::UnsupportedSemantic(semantic) = reason else {
                return Ok(Some(JvmPackagePrefix::Retained(completion.clone())));
            };
            semantics.push(*semantic);
        }
        if semantics.is_empty() {
            return Ok(Some(JvmPackagePrefix::Retained(completion.clone())));
        }

        let mut provenance = Vec::new();
        for chunk in semantics.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
            let outcome = self
                .operation
                .ready
                .typed_source()
                .visit_gap_reason_provenance_pages_for_reasons(
                    TypedFactRequest::new(chunk),
                    self.cancellation,
                    &mut FactPageVisitor::new(&mut |page| {
                        provenance.extend_from_slice(page);
                        Ok(true)
                    }),
                )?;
            if !outcome.is_exhausted() {
                return Ok(None);
            }
        }
        let mut retired = BTreeSet::new();
        for row in &provenance {
            if row.fragment() != caller
                || !crate::analyzer::resolution::jvm_type_prefix_gap_origin_is_safe(
                    language,
                    row.fragment(),
                    row.source_site(),
                    row.origin(),
                    reference,
                )
                || !retired.insert(row.reason())
            {
                return Ok(Some(JvmPackagePrefix::Retained(completion.clone())));
            }
        }
        if provenance.len() != retired.len()
            || semantics
                .iter()
                .any(|semantic| !retired.contains(semantic) && !semantic.is_operation_local())
        {
            return Ok(Some(JvmPackagePrefix::Retained(completion.clone())));
        }
        Ok(Some(JvmPackagePrefix::Witness(semantics)))
    }
}

impl JvmDemandState<'_, '_, '_> {
    /// Decision recorded in the JVM rollout plan (2026-09-29).
    fn jvm_package_prefix_evidence(
        &self,
        caller: BindingFragmentId,
        completion: &ResolutionCompletion,
    ) -> Result<Option<JvmPackagePrefix>> {
        let ResolutionCompletion::Incomplete(reasons) = completion else {
            return Ok(Some(JvmPackagePrefix::Witness(Vec::new())));
        };
        let mut semantics = Vec::new();
        for reason in reasons.iter() {
            let ResolutionIncompleteReason::UnsupportedSemantic(semantic) = reason else {
                return Ok(Some(JvmPackagePrefix::Retained(completion.clone())));
            };
            semantics.push(*semantic);
        }
        let mut provenance = Vec::new();
        for chunk in semantics.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
            let outcome = self
                .operation
                .ready
                .typed_source()
                .visit_gap_reason_provenance_pages_for_reasons(
                    TypedFactRequest::new(chunk),
                    self.cancellation,
                    &mut FactPageVisitor::new(&mut |page| {
                        provenance.extend_from_slice(page);
                        Ok(true)
                    }),
                )?;
            if !outcome.is_exhausted() {
                return Ok(None);
            }
        }
        let owned_reasons = provenance
            .iter()
            .filter(|row| {
                row.fragment() == caller
                    && matches!(
                        row.origin(),
                        LoweringGapOrigin::Extracted(
                            ResolutionGapKind::UnsupportedPlacementBoundary
                                | ResolutionGapKind::AmbiguousQualifiedType
                        )
                    )
            })
            .map(|row| row.reason())
            .collect::<HashSet<_>>();
        let package_witness = provenance.len() == owned_reasons.len()
            && semantics
                .iter()
                .all(|semantic| owned_reasons.contains(semantic) || semantic.is_operation_local());
        Ok(Some(if package_witness {
            JvmPackagePrefix::Witness(semantics)
        } else {
            JvmPackagePrefix::Retained(completion.clone())
        }))
    }

    // A selected package-prefix carrier and a complete terminal member read
    // can settle the raw qualified-reference gap for that exact terminal site.
    // Other lowering gaps still need their own producer certificates.
    fn jvm_selected_package_terminal_reasons(
        &self,
        fragment: BindingFragmentId,
        reference: SemanticId,
        reasons: &[SemanticId],
    ) -> Result<Option<Vec<SemanticId>>> {
        let mut provenance = Vec::new();
        for chunk in reasons.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
            let outcome = self
                .operation
                .ready
                .typed_source()
                .visit_gap_reason_provenance_pages_for_reasons(
                    TypedFactRequest::new(chunk),
                    self.cancellation,
                    &mut FactPageVisitor::new(&mut |page| {
                        provenance.extend_from_slice(page);
                        Ok(true)
                    }),
                )?;
            if !outcome.is_exhausted() || self.cancellation.is_cancelled() {
                return Ok(None);
            }
        }
        let site = ResolutionSiteId::new(
            reference
                .local_key()
                .expect("selected terminal has a local site"),
        );
        Ok(Some(
            reasons
                .iter()
                .copied()
                .filter(|reason| {
                    matches!(
                        provenance
                            .iter()
                            .filter(|row| row.reason() == *reason)
                            .collect::<Vec<_>>()
                            .as_slice(),
                        [row] if row.fragment() == fragment
                            && row.source_site() == site
                            && row.origin() == LoweringGapOrigin::QualifiedReference
                    )
                })
                .collect(),
        ))
    }
}

pub use brokk_bifrost_resolution::operation::stage::JvmForwardOperationContext;

impl SelectedResolutionOperation<'_, '_> {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_jvm_finalized_forward_operation_for_test<T>(
        &self,
        context: JvmForwardOperationContext<'_>,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<T> {
        self.with_jvm_forward_operation_for_test(context, run)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_jvm_forward_operation_for_test<T>(
        &self,
        context: JvmForwardOperationContext<'_>,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<T> {
        self.with_jvm_forward_operation(
            context.storage_language,
            super::concrete_fact_blueprint(context.blueprint)?,
            context.lexical,
            context.typed,
            context.caller_path,
            Some(context.import_gaps),
            context.cancellation,
            context.session,
            None,
            run,
        )
    }

    #[doc(hidden)]
    pub fn stage_jvm_reference_batches(
        &self,
        context: JvmForwardOperationContext<'_>,
        maximum_batch_size: usize,
        sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary> {
        self.with_jvm_forward_operation(
            context.storage_language,
            super::concrete_fact_blueprint(context.blueprint)?,
            context.lexical,
            context.typed,
            context.caller_path,
            Some(context.import_gaps),
            context.cancellation,
            context.session,
            None,
            |operation| operation.stage_all_reference_batches(maximum_batch_size, sink),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn with_jvm_forward_operation<T>(
        &self,
        caller_language: &str,
        blueprint: &SelectedFactOperationBlueprint,
        lexical: &dyn BatchResolutionFragmentSource,
        typed: &dyn SelectedTypedFactSource,
        caller_path: &str,
        whole_file_import_gaps: Option<&[JvmImportContextGap]>,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        selected_import_gap: Option<(SemanticId, SemanticId)>,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<T> {
        let caller = self
            .mount_table()
            .mount_for_path(caller_language, caller_path)?
            .expect("located JVM reference has a selected caller mount");
        let rules = nominal_rules::nominal_language_rules(caller.semantic_language())
            .expect("caller belongs to a nominal family");
        let family = rules.family();
        let caller = caller.ordinal();
        self.profile_jvm_read(
            "demand_provider",
            (caller_language, caller_path, selected_import_gap),
        );
        let paths = self.ready.lexical_source();
        let base = blueprint.path_fragment_source(lexical, &paths, None);
        let arena = RefCell::new(ClosedRelations::default());
        let source = ClosedForwardSource::new(
            &base,
            &paths,
            &arena,
            session,
            crate::analyzer::resolution::CALLER_ENVIRONMENT,
        );
        let language = JvmDemandState {
            rules,
            family,
            operation: self,
            base: lexical,
            initial: blueprint.context_token(),
            arena: &arena,
            session,
            cancellation,
            caller,
            whole_file_import_gaps,
            caller_scoped_gaps: None,
            caller_context_lookups: HashSet::default(),
            caller_registered_contexts: HashMap::default(),
            import_bindings: RefCell::default(),
            selected_import_gap,
            pending_registration: None,
        };
        let finalizer = super::jvm_context::JvmLexicalAnswerFinalizer { operation: self };
        self.with_shared_forward_operation(
            JvmRules::new(language),
            &arena,
            &paths,
            &source,
            blueprint,
            lexical,
            typed,
            &finalizer,
            Some(&self.jvm_context_blueprints),
            cancellation,
            session,
            None,
            run,
        )
    }
}

impl JvmDemandState<'_, '_, '_> {
    fn file_context(
        &self,
        mount: SelectedResolutionMountOrdinal,
        lookup: &str,
    ) -> Result<Option<(SelectedResolutionContextSet, Vec<JvmImportContextGap>)>> {
        self.operation
            .profile_jvm_read("demand_file_context", mount);
        let record = self
            .operation
            .ready
            .inventory
            .mount_record_by_ordinal(mount)?;
        assert!(self.family.admits(record.semantic_language()));
        match self.operation.jvm_import_context_for_name(
            record.semantic_language(),
            record.persisted_relative_path(),
            lookup,
            self.cancellation,
        )? {
            JvmImportContext::Ready {
                context,
                scoped_gaps,
                ..
            } => Ok(Some((*context, scoped_gaps))),
            JvmImportContext::Cancelled => Ok(None),
            JvmImportContext::Unavailable => Err(StoreError::new(
                "selected JVM provider context became unavailable".to_owned(),
            )),
        }
    }

    fn context_delta(
        &self,
        token: crate::analyzer::resolution::SelectedContextPathToken,
    ) -> Result<Option<JvmContextDelta>> {
        let paths = self.operation.ready.lexical_source();
        let Some((_, candidates)) =
            DemandSelectedOverlayBlueprint::delta(token, &paths, self.initial, self.cancellation)?
        else {
            return Ok(None);
        };
        let Some(delta) = super::super::resolution_stage::SelectedResolutionStage::new(
            &self.operation.ready.inventory,
        )
        .publish_context_delta(token, self.initial, self.cancellation)?
        else {
            return Ok(None);
        };
        Ok(Some((
            DemandSelectedOverlayBlueprint::new(delta),
            candidates,
        )))
    }

    /// Charge one prepared JVM provider context's new cells against its
    /// provider ledger, once per request.
    fn register_provider_blueprint(
        &self,
        mount: SelectedResolutionMountOrdinal,
        blueprint: &SelectedFactOperationBlueprint,
    ) -> Result<ContextRegistrationOutcome> {
        let key = JvmProviderRegistrationKey {
            mount,
            scope: self.operation.ready.inventory.scope_identity(),
            stage_epoch: self.operation.ready.inventory.staged_read_epoch(),
        };
        self.operation
            .jvm_context_registrations
            .borrow_mut()
            .register(key, blueprint, |cells| {
                self.operation.ready.register_context_cells_in_session(
                    blueprint,
                    cells,
                    self.cancellation,
                    self.session,
                )
            })
    }
}

// Discovery and provider preparation retain their existing authority. Source
// member continuations and production closure use the shared scheduler.
struct JvmRules<'a, 'store, 'input> {
    state: JvmDemandState<'a, 'store, 'input>,
    sources: HashMap<EndpointSignature, JvmSourceDemand>,
    contexts: Vec<SelectedResolutionMountOrdinal>,
    prepared: HashMap<super::demand_closure::ContextId, JvmPreparedContext>,
    provider_roots: HashMap<crate::analyzer::resolution::DemandRelationKey, Read<JvmProviderRoot>>,
    source_roots: HashMap<EndpointSignature, JvmSourceState>,
    prefix_evidence: RefCell<HashMap<DemandReferenceKey, JvmPrefixEvidence>>,
}

impl<'a, 'store, 'input> JvmRules<'a, 'store, 'input> {
    fn new(state: JvmDemandState<'a, 'store, 'input>) -> Self {
        Self {
            state,
            sources: HashMap::default(),
            contexts: Vec::new(),
            prepared: HashMap::default(),
            provider_roots: HashMap::default(),
            source_roots: HashMap::default(),
            prefix_evidence: RefCell::new(HashMap::default()),
        }
    }

    fn java_provider_frame_alternatives(
        &self,
        frame: &super::demand_closure::RootFrame,
        source: &JvmSourceDemand,
    ) -> Result<
        Option<(
            Vec<super::demand_closure::PositionedRouteAlternative>,
            BTreeSet<SemanticId>,
        )>,
    > {
        // These provider-frame references have no selected terminal target;
        // their route evidence cannot certify a definition owner.
        use super::demand_closure::{
            PositionedRouteAlternative, PositionedRouteOutcome, PositiveRouteSupport,
            RouteAlternativeOwner, RouteAlternativePosition, RouteLocation, RouteOpenOutcome,
        };
        use super::jvm_context::JvmPackageOutcome;

        // #8487 Part 1 has Java source evidence only. Peer-provider evidence
        // and Java competing projection belong to Part 2.
        if source.language != Language::Java
            || source.mount != self.state.caller
            || !self.state.operation.jvm_external_provider_ids()?.is_empty()
        {
            return Ok(Some((Vec::new(), BTreeSet::new())));
        }
        let symbols = frame.endpoint.symbols().fixed();
        let Some(source_token) = symbols.get(1).map(|symbol| symbol.symbol()) else {
            return Ok(Some((Vec::new(), BTreeSet::new())));
        };
        let mount = self
            .state
            .operation
            .mount_table()
            .mount_by_ordinal(source.mount)?;
        let Some(mut recipes) = self.state.operation.jvm_lookup_recipes(
            mount.fragment(),
            [source.lookup],
            self.state.cancellation,
        )?
        else {
            return Ok(None);
        };
        let lookup = recipes.pop().expect("one selected JVM lookup");
        let Some((evidence, same_package)) = self.state.operation.java_on_demand_package_evidence(
            mount.persisted_relative_path(),
            &lookup,
            self.state.cancellation,
        )?
        else {
            return Ok(None);
        };
        if same_package || evidence.is_empty() {
            return Ok(Some((Vec::new(), BTreeSet::new())));
        }
        let SelectedPackageRows::Ready(rows) = self
            .state
            .operation
            .ready
            .selected_package_reference_for_token(
                source.mount,
                source_token,
                self.state.cancellation,
            )?
        else {
            return Ok(None);
        };
        let references = rows
            .iter()
            .filter(|row| row.token == source_token && row.lookup == source.lookup)
            .map(|row| row.reference)
            .collect::<BTreeSet<_>>();
        if references.is_empty() {
            return Ok(Some((Vec::new(), BTreeSet::new())));
        }
        let Some(bindings) = self
            .state
            .jvm_import_bindings_for_lookup(source.mount, &lookup)?
        else {
            return Ok(None);
        };
        // The local-path proof is per reference, not per import receipt.
        let mut locally_defined = HashMap::default();
        for &reference in &references {
            let Some(local) = authored_reference_local_path_evidence(
                &self.state.operation.ready,
                reference,
                self.state.cancellation,
            )?
            else {
                return Ok(None);
            };
            locally_defined.insert(reference, !local.local_definitions().is_empty());
        }
        let mut alternatives = Vec::new();
        let mut retired_import_reasons = BTreeSet::new();
        for receipt in evidence {
            if receipt.import_identity.fragment() != mount.fragment() {
                continue;
            }
            let mut selected_tier = None;
            for reference in &references {
                if self.state.cancellation.is_cancelled() {
                    return Ok(None);
                }
                if locally_defined[reference] {
                    selected_tier = None;
                    break;
                }
                let chosen = bindings
                    .iter()
                    .filter(|binding| {
                        binding.reference == *reference && binding.token == receipt.import_token
                    })
                    .filter(|binding| {
                        !bindings.iter().any(|other| {
                            other.reference == *reference
                                && other.precedence.rank < binding.precedence.rank
                        })
                    })
                    .map(|binding| binding.precedence.rank as usize)
                    .min();
                let Some(tier) = chosen else {
                    selected_tier = None;
                    break;
                };
                selected_tier =
                    Some(selected_tier.map_or(tier, |current: usize| current.min(tier)));
            }
            let Some(tier) = selected_tier else {
                continue;
            };
            let position = RouteAlternativePosition {
                owner: RouteAlternativeOwner::ProviderFrame(frame.relation.clone()),
                consumed_prefix_segments: 0,
                start_step: 0,
                namespace: lookup.namespace(),
                qualifier: RouteLocation::Container {
                    unit: source.mount.get() as i64,
                    container: receipt.package.clone(),
                },
                name: lookup.spelling().to_owned(),
            };
            let bridge_complete = receipt.published_bridge.as_ref().is_some_and(|bridge| {
                bridge.source_fragment() == mount.fragment()
                    && bridge.source_import_token() == receipt.import_token
                    && bridge.source_demand() == &lookup
                    && bridge.target_definition().is_some()
                    && bridge.completion() == &ResolutionCompletion::Complete
            });
            let outcome = self
                .state
                .operation
                .classify_java_on_demand_package(&receipt);
            if let Some(reason) = self.state.operation.java_on_demand_route_gap_reason(
                mount.persisted_relative_path(),
                &receipt,
                self.state.cancellation,
            )? {
                retired_import_reasons.insert(reason);
            }
            let push_open = |alternatives: &mut Vec<PositionedRouteAlternative>,
                             kind: brokk_bifrost_store_api::resolution::FrozenLabel,
                             detail: String,
                             obligation: Option<crate::analyzer::resolution::QueryObligation>|
             -> Result<()> {
                let mut descriptor = CanonicalIdentityDescriptor::new(
                    b"bifrost-jvm-provider-frame-package-outcome:v1",
                    |key| {
                        self.state
                            .operation
                            .ready
                            .identity_content_digest(key, self.state.cancellation)
                    },
                );
                descriptor.field(
                    "source-token",
                    CanonicalIdentityPart::identity(source_token),
                )?;
                descriptor.field(
                    "import-token",
                    CanonicalIdentityPart::identity(receipt.import_token),
                )?;
                descriptor.field(
                    "package",
                    CanonicalIdentityPart::Content(receipt.package.as_bytes()),
                )?;
                descriptor.field(
                    "lookup",
                    CanonicalIdentityPart::Content(&lookup.name_digest()),
                )?;
                descriptor.field(
                    "scope",
                    CanonicalIdentityPart::Content(
                        &self.state.operation.ready.inventory.scope_identity(),
                    ),
                )?;
                descriptor.field("environment", CanonicalIdentityPart::Content(b"caller"))?;
                descriptor.field(
                    "kind",
                    CanonicalIdentityPart::Content(kind.label().as_bytes()),
                )?;
                let reason = self
                    .state
                    .operation
                    .ready
                    .context_identities
                    .named_unaudited_semantic(descriptor.finish(), kind, &detail);
                self.state
                    .operation
                    .ready
                    .context_identities
                    .record_named_reason_lookup(
                        reason,
                        mount.fragment(),
                        lookup.semantic(&self.state.operation.ready.shared_names()),
                    );
                alternatives.push(PositionedRouteAlternative {
                    position: position.clone(),
                    tier,
                    outcome: PositionedRouteOutcome::OpenEmpty(RouteOpenOutcome {
                        reducible: obligation.is_none(),
                        reason: ResolutionIncompleteReason::OpenBoundary {
                            semantic: reason,
                            status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                         provenance: None,},
                        pending: obligation.map(|obligation| crate::analyzer::resolution::query_obligations::PendingQueryObligation { reason, obligation, target_reference: None }),
                    }),
                });
                Ok(())
            };
            match outcome {
                JvmPackageOutcome::ProvenEmpty => alternatives.push(PositionedRouteAlternative {
                    position,
                    tier,
                    outcome: PositionedRouteOutcome::Closed,
                }),
                JvmPackageOutcome::Unacquired => push_open(
                    &mut alternatives,
                    brokk_bifrost_store_api::resolution::FrozenLabel::JvmPackageProviderUnacquired,
                    "unacquired".to_owned(),
                    Some(crate::analyzer::resolution::QueryObligation::new(
                        "jvm-package-provider-unacquired",
                        format!("{}.{}", receipt.package, lookup.spelling()),
                        "unacquired",
                    )),
                )?,
                JvmPackageOutcome::Partial(reasons) => push_open(
                    &mut alternatives,
                    brokk_bifrost_store_api::resolution::FrozenLabel::JvmPackageProviderPartial,
                    format!("{reasons:?}"),
                    None,
                )?,
                JvmPackageOutcome::Exports { partial } => {
                    alternatives.push(PositionedRouteAlternative {
                        position: position.clone(),
                        tier,
                        outcome: PositionedRouteOutcome::Supported(PositiveRouteSupport::Exports {
                            complete: bridge_complete && partial.is_empty(),
                        }),
                    });
                    if !partial.is_empty() {
                        push_open(
                            &mut alternatives,
                            brokk_bifrost_store_api::resolution::FrozenLabel::JvmPackageProviderPartial,
                            format!("{partial:?}"),
                            None,
                        )?;
                    }
                }
                JvmPackageOutcome::Intrinsic => alternatives.push(PositionedRouteAlternative {
                    position,
                    tier,
                    outcome: PositionedRouteOutcome::Supported(PositiveRouteSupport::Intrinsic),
                }),
                JvmPackageOutcome::ExternalOwner { .. } => {
                    unreachable!("Part 1 has no external provider")
                }
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        if std::env::var_os("BIFROST_TEST_JAVA_PENDING_FRAME_REASONS").is_some() {
            for alternative in &alternatives {
                if let PositionedRouteOutcome::OpenEmpty(open) = &alternative.outcome
                    && let Some(pending) = &open.pending
                {
                    PENDING_FRAME_REASONS
                        .lock()
                        .unwrap()
                        .push((pending.obligation.subject.clone(), pending.reason));
                }
            }
        }
        Ok(Some((alternatives, retired_import_reasons)))
    }
}

#[cfg(any(test, feature = "test-support"))]
static PENDING_FRAME_REASONS: std::sync::Mutex<Vec<(String, SemanticId)>> =
    std::sync::Mutex::new(Vec::new());

/// Test-only receipt from real Java provider-frame preparation.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_java_pending_frame_reasons() -> Vec<(String, SemanticId)> {
    std::mem::take(&mut *PENDING_FRAME_REASONS.lock().unwrap())
}

impl<'store, 'input> super::demand_closure::DemandRules for JvmRules<'_, 'store, 'input> {
    fn source_prefix_namespace(
        &self,
        half: &SelectedRootPathHalf,
    ) -> Result<Option<ResolutionNamespace>> {
        self.state.operation.jvm_source_prefix_namespace(half)
    }

    type Placement = ();
    type Target = JvmSourceTarget;
    type Member = ();
    type Provider = SemanticId;
    type MemberRow = crate::analyzer::resolution::LoweredMemberOwnerProperty;
    type PlacementObservations = crate::analyzer::store::resolution_operation::demand_closure::CollectedPlacementObservations;
    // JVM source routes never publish a ranked lexical tier; their binding
    // candidates are compared separately by the language shadowing policy.
    type Rank = ();
    type Half<'b>
        = JvmHalfRows<'b, 'store, 'input>
    where
        Self: 'b;
    type PreparationKey = JvmNameContextKey;
    type Certificate = ();

    fn admit_endpoint(
        &mut self,
        endpoint: &EndpointSignature,
        _: Option<&ResolutionCompletion>,
        _reads: &dyn super::demand_closure::PollDemandReads,
    ) -> Result<Read<super::demand_closure::EndpointAdmission>> {
        use super::demand_closure::{Admission, ContextId, EndpointAdmission, RootFrame};
        self.state
            .operation
            .profile_jvm_read("discover_root", (self.state.caller, endpoint));
        // Reuse the existing discovery and JVM reason minting. Its outer
        // scope-step is supplied once by SharedDemand, not charged again here.
        Ok(match self.state.discover_source(endpoint, _reads)? {
            LanguageRootDiscovery::Ready {
                question,
                completion,
            } => {
                let halves = question
                    .import_qualifiers
                    .as_ref()
                    .map(|(half, _)| vec![half.clone()])
                    .or_else(|| question.qualified.as_ref().map(|half| vec![half.clone()]))
                    .unwrap_or_default();
                let key = self.state.context_key(&question).map(|mount| {
                    let index = self
                        .contexts
                        .iter()
                        .position(|existing| *existing == mount)
                        .unwrap_or_else(|| {
                            self.contexts.push(mount);
                            self.contexts.len() - 1
                        });
                    ContextId(index)
                });
                let frame = RootFrame {
                    query_obligations: crate::analyzer::resolution::QueryObligations::empty(),
                    endpoint: endpoint.clone(),
                    relation: crate::analyzer::resolution::DemandRelationKey::caller(
                        endpoint.clone(),
                    ),
                    sources: Box::new([]),
                    halves,
                    context: key,
                    operands: Box::new([]),
                    resolved_prefixes: Vec::new(),
                    completion: completion.clone(),
                };
                // A cancelled preparation may retry discovery in this request.
                self.sources.insert(endpoint.clone(), question);
                Read::ready(EndpointAdmission::Context(Admission::SourceOwned(frame)))
            }
            LanguageRootDiscovery::AlreadyReady { completion } => {
                Read::ready(EndpointAdmission::Ready(completion))
            }
            LanguageRootDiscovery::Unavailable { reason, completion } => {
                Read::Unavailable { reason, completion }
            }
            LanguageRootDiscovery::Cancelled(completion) => Read::Cancelled(completion),
        })
    }
    fn describe_source(
        &mut self,
        _: &EndpointSignature,
        _: Option<super::source_demand::SourceDemandKey>,
        _: Vec<SelectedRootPathHalf>,
        _: ResolutionCompletion,
    ) -> Result<Read<super::demand_closure::Admission>> {
        unreachable!("JVM admission retains its structured discovered question")
    }
    fn derive_context(
        &mut self,
        key: super::demand_closure::ContextId,
        frame: &super::demand_closure::RootFrame,
    ) -> Result<Read<Option<SelectedResolutionContextSet>>> {
        let source = &self.sources[&frame.endpoint];
        Ok(match self.state.prepare_context(&self.contexts[key.0], source)? {
            LanguageContextPreparation::Ready { data, completion } => {
                assert!(self.prepared.insert(key, data).is_none());
                Read::Ready { value: None, completion }
            }
            LanguageContextPreparation::Cancelled(completion) => Read::Cancelled(completion),
            LanguageContextPreparation::Unavailable(completion) => Read::Unavailable {
                reason: crate::analyzer::resolution::DemandRootUnavailableReason::IncompletePreparation, completion },
        })
    }
    fn resolve_prefix_operands(
        &mut self,
        _: &mut super::demand_closure::RootFrame,
        _: Option<&SelectedResolutionContextSet>,
    ) -> Result<Read<Vec<super::demand_closure::ResolvedPrefixOperand>>> {
        if self.state.cancellation.is_cancelled() {
            Ok(Read::Cancelled(cancelled_completion()))
        } else {
            Ok(Read::ready(Vec::new()))
        }
    }
    fn prefix_operands(
        &self,
        frame: &super::demand_closure::RootFrame,
        caller: super::demand_closure::EnvironmentId,
    ) -> Vec<super::demand_closure::PrefixOperand> {
        use super::demand_closure::{HalfId, PrefixOperand};
        let source = &self.sources[&frame.endpoint];
        let Some((_, references)) = &source.import_qualifiers else {
            return super::demand_closure::default_prefix_operands(frame, caller);
        };
        references
            .iter()
            .map(|&reference| PrefixOperand {
                key: DemandReferenceKey {
                    reference,
                    environment: caller,
                },
                source_halves: Box::new([HalfId(0)]),
            })
            .collect()
    }
    fn half_rows<'b>(
        &'b self,
        source: &'b super::demand_closure::SourceHalf,
        frame: &'b super::demand_closure::RootFrame,
        _: &'b crate::analyzer::store::resolution_lexical::NodeSourceScopes,
        _: &'b dyn super::demand_closure::HalfSource,
        _: &[(DemandReferenceKey, &FactResolutionAnswer)],

        _reads: &'b dyn super::demand_closure::PollDemandReads,
    ) -> Result<super::demand_closure::HalfRowsOutcome<Self::Half<'b>>> {
        assert!(
            self.source_roots.contains_key(&frame.endpoint),
            "only admitted source roots enter source rows"
        );
        let state = self
            .source_roots
            .get(&frame.endpoint)
            .expect("source state retained across waits");
        Ok(super::demand_closure::HalfRowsOutcome::Rows(JvmHalfRows {
            rules: self,
            source,
            state,
            language: state.reader.language,
        }))
    }
    fn bridge_material(
        &self,
        frame: &super::demand_closure::RootFrame,
        _: &SelectedRootPathHalf,
        export: &SelectedRootPathHalf,
        _: &ResolutionLookupSemanticRecipe,
        _: Language,
    ) -> Result<super::demand_closure::BridgeMaterial> {
        let SelectedRootPathHalf::Export {
            identity,
            token,
            demand,
            definition,
            ..
        } = export
        else {
            unreachable!("canonical export material");
        };
        let key = super::demand_closure::ExportAuthority {
            fragment: identity.fragment(),
            token: *token,
            demand: *demand,
            definition: *definition,
        };
        Ok(self.source_roots[&frame.endpoint]
            .material
            .borrow()
            .get(&key)
            .expect("selected package export retains access material")
            .clone())
    }
    fn provider_preparation(
        &mut self,
        frame: &super::demand_closure::RootFrame,
        inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
    ) -> Result<Option<super::demand_closure::ProviderPreparation<Self::PreparationKey>>> {
        // Position typed owners before any source traversal. The retained
        // projection and completion are owned facts; resumes never reread them.
        let source = &self.sources[&frame.endpoint];
        let language = self
            .state
            .operation
            .mount_table()
            .mount_by_ordinal(source.mount)?
            .semantic_language();
        let source_half = source
            .qualified
            .as_ref()
            .or_else(|| source.import_qualifiers.as_ref().map(|(half, _)| half));
        let mut reader = source_half
            .map(|half| self.state.operation.jvm_source_reader_context(half))
            .transpose()?;
        if let Some(origin) = nominal_rules::nominal_language_rules(language)
            .expect("caller belongs to a nominal family")
            .lexical_import_head_origin()
            && let Some(SelectedRootPathHalf::Reference {
                source_reference, ..
            }) = &source.qualified
        {
            let Some(import_head) = self
                .state
                .operation
                .jvm_lexical_route_head(*source_reference, self.state.cancellation)?
            else {
                return Ok(Some(
                    super::demand_closure::ProviderPreparation::Unavailable(cancelled_completion()),
                ));
            };
            if import_head {
                reader
                    .as_mut()
                    .expect("source reader prepared")
                    .package_origin_rank = binding_origin_rank(language, origin);
            }
        }
        let member_start = if let Some((request, lookup)) =
            self.state.selected_member_request(source, inputs)?
        {
            Some(JvmSourceStart::Members {
                reference: request.reference,
                values: request.values,
                authored_lookup: Some(lookup),
            })
        } else if let Some((_, qualifiers)) = &source.import_qualifiers {
            if let Some(values) = self.state.scala_import_projected_values(qualifiers, inputs) {
                let owners = values
                    .iter()
                    .map(|value| value.ty().identity())
                    .collect::<BTreeSet<_>>();
                if inputs.iter().all(|(_, answer)| {
                    answer.completion() == &ResolutionCompletion::Complete
                            // The qualifier may expose a companion class and
                            // singleton as two exact owners. Search both only
                            // when the binding and projection agree exactly.
                            && answer.binding().targets().iter().copied().collect::<BTreeSet<_>>()
                                == owners
                }) {
                    self.state.scala_import_member_request(source, values)?.map(
                        |(request, lookup)| JvmSourceStart::Members {
                            reference: request.reference,
                            values: request.values,
                            authored_lookup: Some(lookup),
                        },
                    )
                } else {
                    None
                }
            } else {
                None
            }
        } else if let Some(SelectedRootPathHalf::Reference {
            prefix_reference: Some(prefix),
            ..
        }) = &source.qualified
        {
            assert_eq!(inputs.len(), 1, "one positioned JVM prefix");
            assert_eq!(inputs[0].0, DemandReferenceKey::caller(*prefix));
            let answer = inputs[0].1;
            if nominal_rules::nominal_language_rules(language)
                .expect("caller belongs to a nominal family")
                .expression_prefix_members()
            {
                self.state
                    .java_expression_prefix_values(*prefix, answer)
                    .is_none()
                    .then(|| {
                        self.state
                            .jvm_type_prefix_targets(*prefix, answer, language)
                            .filter(|owners| !owners.is_empty())
                            .map(|_| JvmSourceStart::Members {
                                reference: *prefix,
                                authored_lookup: None,
                                values: self
                                    .state
                                    .jvm_prefix_projected_values(*prefix, answer, language)
                                    .expect("validated owner projection retains its exact values")
                                    .to_vec(),
                            })
                    })
                    .flatten()
            } else {
                self.state
                    .jvm_type_prefix_targets(*prefix, answer, language)
                    .filter(|owners| !owners.is_empty())
                    .map(|_| JvmSourceStart::Members {
                        reference: *prefix,
                        authored_lookup: None,
                        values: self
                            .state
                            .jvm_prefix_projected_values(*prefix, answer, language)
                            .expect("validated owner projection retains its exact values")
                            .to_vec(),
                    })
            }
        } else {
            None
        };
        let prefix_completions = inputs
            .iter()
            .map(|&(key, answer)| {
                self.raw_prefix_completion(
                    &frame.endpoint,
                    super::demand_closure::PrefixAnswer { key, answer },
                )
            })
            .collect::<Vec<_>>();
        let terminal_evidence = if let Some(SelectedRootPathHalf::Reference {
            identity,
            source_reference,
            prefix_reference,
            owner_continued,
            anchor,
            ..
        }) = &source.qualified
            && (member_start.is_some()
                || (jvm_prefix_defers_member_selection(language) && prefix_reference.is_some())
                || (prefix_reference.is_none()
                    && *owner_continued
                    && *anchor == ResolutionRootImportAnchor::Lexical))
        {
            let observed = source
                .qualified_completion
                .as_ref()
                .expect("qualified source keeps terminal evidence");
            self.state.jvm_root_reference_evidence(
                language,
                identity.fragment(),
                *source_reference,
                observed,
            )?
        } else {
            None
        };
        let mut terminal_reasons = terminal_evidence
            .as_ref()
            .map(|(_, retired, _)| retired.clone())
            .unwrap_or_default();
        if let Some(start) = member_start {
            let mut completion =
                ResolutionCompletion::combine_all_with_poll(prefix_completions.iter(), &mut || {
                    self.state.cancellation.is_cancelled()
                })
                .unwrap_or_else(cancelled_completion);
            let mut discharges = if source.import_qualifiers.is_some() {
                JvmDemandState::scala_import_discharges(source)
            } else {
                DemandClosureDischarges::default()
            };
            if let Some(SelectedRootPathHalf::Reference {
                prefix_reference: Some(prefix),
                ..
            }) = &source.qualified
                && let evidence = self
                    .prefix_evidence
                    .borrow()
                    .get(&DemandReferenceKey::caller(*prefix))
                    .expect("prefix normalization precedes source preparation")
                    .clone()
                && let JvmPackagePrefix::Witness(retired) = &evidence.route
            {
                completion = completion_without_unsupported_semantics(&completion, retired);
                let mut local =
                    DemandClosureDischarges::with_operation_local_placeholders(retired.clone());
                if let Some(JvmPackagePrefix::Witness(export_retired)) = &evidence.export {
                    local = local.for_prefix(*prefix, export_retired.clone(), true);
                }
                discharges.merge(local);
            }
            self.source_roots.insert(
                frame.endpoint.clone(),
                JvmSourceState::new(
                    start,
                    completion,
                    discharges,
                    reader.expect("source reader prepared"),
                    terminal_reasons,
                ),
            );
            return Ok(None);
        }
        // Every qualified source half enters the shared route frontier. A
        // selected value with no type projection retains an unresolved start;
        // it cannot be reinterpreted as a package of the same spelling.
        if let Some(SelectedRootPathHalf::Reference {
            prefix_reference,
            owner_continued,
            anchor,
            ..
        }) = &source.qualified
        {
            let mut completion =
                ResolutionCompletion::combine_all_with_poll(prefix_completions.iter(), &mut || {
                    self.state.cancellation.is_cancelled()
                })
                .unwrap_or_else(cancelled_completion);
            let mut discharges = DemandClosureDischarges::default();
            let mut alias_provider_reasons = Vec::new();
            let start = if let Some(prefix) = prefix_reference {
                let answer = inputs[0].1;
                let expression_type = nominal_rules::nominal_language_rules(language)
                    .expect("caller belongs to a nominal family")
                    .expression_prefix_members()
                    .then(|| self.state.java_expression_type_head(*prefix, answer))
                    .flatten();
                if !answer.binding().targets().is_empty() || expression_type.is_some() {
                    if let Some(head) = expression_type {
                        completion = completion.combine(&head.completion);
                        if head.unproven {
                            let reason =
                                self.state.java_expression_prefix_unproven_reason(*prefix)?;
                            completion = completion.combine(&ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(reason),
                            ]));
                        }
                    }
                    JvmSourceStart::Unresolved(Some(*prefix))
                } else {
                    // SLS 2.13 chapter 9 and section 3.1: a package is a
                    // stable-identifier prefix in the term namespace. Only a
                    // qualified path may continue through this container.
                    let SelectedRootPathHalf::Reference {
                        identity, route, ..
                    } = source
                        .qualified
                        .as_ref()
                        .expect("positioned prefix belongs to a qualified reference")
                    else {
                        unreachable!("positioned prefix is a reference")
                    };
                    let first = *route.first().expect("positioned prefix has a route");
                    let Some(recipes) = self.state.operation.jvm_lookup_recipes(
                        identity.fragment(),
                        [first],
                        self.state.cancellation,
                    )?
                    else {
                        return Ok(Some(
                            super::demand_closure::ProviderPreparation::Unavailable(
                                cancelled_completion(),
                            ),
                        ));
                    };
                    let spelling = recipes[0].spelling();
                    let Some(local) = authored_reference_local_path_evidence(
                        &self.state.operation.ready,
                        *prefix,
                        self.state.cancellation,
                    )?
                    else {
                        return Ok(Some(
                            super::demand_closure::ProviderPreparation::Unavailable(
                                cancelled_completion(),
                            ),
                        ));
                    };
                    let mut selected_alias = None;
                    let mut ambiguous_import = !local.local_bindings_certified();
                    let mut package_alias_binding_seen = false;
                    let mut package_alias_route_open = false;
                    if local.local_definitions().is_empty() && !ambiguous_import {
                        let record = self
                            .state
                            .operation
                            .ready
                            .inventory
                            .mount_record_by_ordinal(source.mount)?;
                        let mut bindings: Vec<(Option<ResolutionSiteId>, JvmImportBinding)> =
                            Vec::new();
                        for namespace in [ResolutionNamespace::Type, ResolutionNamespace::Value] {
                            let lookup =
                                ResolutionLookupSemanticRecipe::new(language, namespace, spelling);
                            let Some(rows) = self
                                .state
                                .jvm_import_bindings_for_lookup(source.mount, &lookup)?
                            else {
                                return Ok(Some(
                                    super::demand_closure::ProviderPreparation::Unavailable(
                                        cancelled_completion(),
                                    ),
                                ));
                            };
                            for row in rows.into_iter().filter(|row| row.reference == *prefix) {
                                let Some(metadata) = self.state.operation.import_token_metadata(
                                    record.blob_id(),
                                    source.mount,
                                    row.token,
                                    self.state.cancellation,
                                )?
                                else {
                                    return Ok(Some(
                                        super::demand_closure::ProviderPreparation::Unavailable(
                                            cancelled_completion(),
                                        ),
                                    ));
                                };
                                let site =
                                    metadata.route.as_ref().and_then(|route| route.source_site);
                                if let Some((_, prior)) =
                                    bindings.iter().find(|(prior_site, prior)| {
                                        site.is_some_and(|site| *prior_site == Some(site))
                                            || prior.token == row.token
                                    })
                                {
                                    ambiguous_import |= prior.precedence != row.precedence
                                        || prior.coordinate != row.coordinate;
                                } else {
                                    bindings.push((site, row));
                                }
                            }
                        }
                        let winners = bindings
                            .iter()
                            .filter(|candidate| {
                                !bindings.iter().any(|other| {
                                    other.1.token != candidate.1.token
                                        && jvm_import_binding_shadows(
                                            language,
                                            &other.1,
                                            &candidate.1,
                                        )
                                })
                            })
                            .collect::<Vec<_>>();
                        ambiguous_import |= winners.len() > 1;
                        let package_lookup = ResolutionLookupSemanticRecipe::new(
                            language,
                            ResolutionNamespace::Package,
                            spelling,
                        )
                        .semantic(&self.state.operation.ready.shared_names());
                        for binding in &winners {
                            let Some(site) = binding.0 else {
                                continue;
                            };
                            match self.state.operation.jvm_selected_package_alias_for_site(
                                source.mount,
                                site,
                                package_lookup,
                                self.state.cancellation,
                            )? {
                                Read::Ready {
                                    value,
                                    completion: selected_completion,
                                } => {
                                    completion = completion.combine(&selected_completion);
                                    package_alias_binding_seen |= value.is_some();
                                    package_alias_route_open |=
                                        selected_completion != ResolutionCompletion::Complete;
                                    if winners.len() == 1 && !ambiguous_import {
                                        selected_alias = value;
                                    }
                                }
                                Read::Cancelled(selected_completion)
                                | Read::Unavailable {
                                    completion: selected_completion,
                                    ..
                                } => {
                                    return Ok(Some(
                                        super::demand_closure::ProviderPreparation::Unavailable(
                                            selected_completion,
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                    let evidence = self
                        .prefix_evidence
                        .borrow()
                        .get(&DemandReferenceKey::caller(*prefix))
                        .expect("prefix normalization precedes source preparation")
                        .clone();
                    if let JvmPackagePrefix::Witness(retired) = &evidence.route {
                        discharges = DemandClosureDischarges::with_operation_local_placeholders(
                            retired.clone(),
                        );
                        if let Some(JvmPackagePrefix::Witness(export_retired)) = &evidence.export {
                            discharges =
                                discharges.for_prefix(*prefix, export_retired.clone(), true);
                        }
                    }
                    // #7869: this route walks the prefix positions itself.
                    // Their outcomes belong to this reference, not its qualifier.
                    if let Some(alias) = selected_alias {
                        let mut unsupported = Vec::new();
                        let mut provider_reasons = Vec::new();
                        let mut retained = ResolutionCompletion::Complete;
                        if let ResolutionCompletion::Incomplete(reasons) =
                            answer.binding().completion()
                        {
                            for reason in reasons.iter() {
                                match reason {
                                    ResolutionIncompleteReason::UnsupportedSemantic(semantic) => {
                                        unsupported.push(*semantic);
                                    }
                                    ResolutionIncompleteReason::OpenBoundary { semantic, status , ..}
                                        if *status == crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed => {
                                        provider_reasons.push(*semantic);
                                    }
                                    other => retained = retained.combine(&ResolutionCompletion::incomplete([*other])),
                                }
                            }
                        }
                        let unsupported_completion = if unsupported.is_empty() {
                            ResolutionCompletion::Complete
                        } else {
                            ResolutionCompletion::incomplete(
                                unsupported
                                    .iter()
                                    .copied()
                                    .map(ResolutionIncompleteReason::UnsupportedSemantic),
                            )
                        };
                        match self.state.jvm_package_prefix_evidence(
                            identity.fragment(),
                            &unsupported_completion,
                        )? {
                            Some(JvmPackagePrefix::Witness(retired)) => {
                                discharges.merge(
                                    DemandClosureDischarges::with_operation_local_placeholders(
                                        retired.clone(),
                                    )
                                    .for_prefix(*prefix, retired, true),
                                );
                            }
                            Some(JvmPackagePrefix::Retained(incomplete)) => {
                                retained = retained.combine(&incomplete);
                            }
                            None => {
                                return Ok(Some(
                                    super::demand_closure::ProviderPreparation::Unavailable(
                                        cancelled_completion(),
                                    ),
                                ));
                            }
                        }
                        alias_provider_reasons = provider_reasons.clone();
                        let SelectedRootPathHalf::Reference {
                            source_reference, ..
                        } = source
                            .qualified
                            .as_ref()
                            .expect("selected package prefix is a reference")
                        else {
                            unreachable!("selected package prefix is a reference")
                        };
                        let observed = source
                            .qualified_completion
                            .as_ref()
                            .expect("qualified source keeps terminal evidence");
                        let Some((terminal_reference, retired, normalized)) =
                            self.state.jvm_root_reference_evidence(
                                language,
                                identity.fragment(),
                                *source_reference,
                                observed,
                            )?
                        else {
                            return Ok(Some(
                                super::demand_closure::ProviderPreparation::Unavailable(
                                    cancelled_completion(),
                                ),
                            ));
                        };
                        terminal_reasons = retired;
                        let normalized =
                            completion_without_unsupported_semantics(&normalized, &unsupported);
                        let terminal_unsupported = match &normalized {
                            ResolutionCompletion::Complete => Vec::new(),
                            ResolutionCompletion::Incomplete(reasons) => reasons
                                .iter()
                                .filter_map(|reason| match reason {
                                    ResolutionIncompleteReason::UnsupportedSemantic(semantic) => {
                                        Some(*semantic)
                                    }
                                    _ => None,
                                })
                                .collect::<Vec<_>>(),
                        };
                        let terminal_prefix_completion = ResolutionCompletion::incomplete(
                            terminal_unsupported
                                .iter()
                                .copied()
                                .map(ResolutionIncompleteReason::UnsupportedSemantic),
                        );
                        if let Some(JvmPackagePrefix::Witness(retired)) =
                            self.state.jvm_package_prefix_evidence(
                                identity.fragment(),
                                &terminal_prefix_completion,
                            )?
                        {
                            discharges.merge(
                                DemandClosureDischarges::with_operation_local_placeholders(
                                    retired.clone(),
                                ),
                            );
                            terminal_reasons.extend(retired);
                        }
                        let Some(qualified_reasons) =
                            self.state.jvm_selected_package_terminal_reasons(
                                identity.fragment(),
                                terminal_reference,
                                &terminal_unsupported,
                            )?
                        else {
                            return Ok(Some(
                                super::demand_closure::ProviderPreparation::Unavailable(
                                    cancelled_completion(),
                                ),
                            ));
                        };
                        discharges.merge(
                            DemandClosureDischarges::with_operation_local_placeholders(
                                qualified_reasons.clone(),
                            ),
                        );
                        terminal_reasons.extend(qualified_reasons);
                        let normalized = completion_without_unsupported_semantics(
                            &normalized,
                            &terminal_reasons,
                        );
                        if let ResolutionCompletion::Incomplete(reasons) = normalized {
                            for reason in reasons.iter() {
                                if !matches!(reason,
                                    ResolutionIncompleteReason::OpenBoundary { semantic, status , ..}
                                        if provider_reasons.contains(semantic)
                                            && *status == crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed
                                ) {
                                    retained = retained
                                        .combine(&ResolutionCompletion::incomplete([*reason]));
                                }
                            }
                        }
                        completion = retained;
                        JvmSourceStart::SelectedPackageAlias {
                            reference: *prefix,
                            container: alias.container,
                        }
                    } else if (ambiguous_import && package_alias_binding_seen)
                        || package_alias_route_open
                    {
                        JvmSourceStart::Unresolved(Some(*prefix))
                    } else {
                        completion = ResolutionCompletion::Complete;
                        JvmSourceStart::PositionedPackage(*prefix)
                    }
                }
            } else {
                if *owner_continued && *anchor == ResolutionRootImportAnchor::Lexical {
                    let observed = source
                        .qualified_completion
                        .as_ref()
                        .expect("owner head retains its source completion");
                    if let Some((reference, retired, normalized)) = terminal_evidence {
                        completion = normalized;
                        discharges.merge(
                            DemandClosureDischarges::with_operation_local_placeholders(
                                retired.clone(),
                            )
                            .for_prefix(reference, retired, true),
                        );
                    } else {
                        completion = observed.clone();
                    }
                }
                JvmSourceStart::Absolute
            };
            let mut state = JvmSourceState::new(
                start,
                completion,
                discharges,
                reader.expect("source reader prepared"),
                terminal_reasons,
            );
            state.alias_provider_reasons = alias_provider_reasons;
            if matches!(state.start, JvmSourceStart::Unresolved(_)) {
                state.authority.get_mut().complete = false;
            }
            self.source_roots.insert(frame.endpoint.clone(), state);
            return Ok(None);
        }
        if let Some((half, qualifiers)) = &source.import_qualifiers {
            let SelectedRootPathHalf::Import { token, .. } = half else {
                unreachable!("Scala selected import");
            };
            let completion =
                ResolutionCompletion::combine_all_with_poll(prefix_completions.iter(), &mut || {
                    self.state.cancellation.is_cancelled()
                })
                .unwrap_or_else(cancelled_completion);
            // A proved package import still owns a source half. Publish its
            // selected named bindings instead of retaining a name-limited base.
            if !inputs.is_empty()
                && inputs.iter().all(|(key, answer)| {
                    answer.binding().targets().is_empty()
                        && matches!(
                            self.prefix_evidence.borrow().get(key),
                            Some(JvmPrefixEvidence {
                                route: JvmPackagePrefix::Witness(_),
                                ..
                            })
                        )
                })
            {
                let Some(mut recipes) = self.state.operation.jvm_lookup_recipes(
                    self.state
                        .operation
                        .mount_table()
                        .mount_by_ordinal(source.mount)?
                        .fragment(),
                    [source.lookup],
                    self.state.cancellation,
                )?
                else {
                    return Ok(Some(
                        super::demand_closure::ProviderPreparation::Unavailable(
                            cancelled_completion(),
                        ),
                    ));
                };
                let lookup = recipes.pop().expect("one import lookup");
                let Some((mut context, gaps)) =
                    self.state.file_context(source.mount, lookup.spelling())?
                else {
                    return Ok(Some(
                        super::demand_closure::ProviderPreparation::Unavailable(
                            cancelled_completion(),
                        ),
                    ));
                };
                let mut completion = completion;
                let mut discharges = JvmDemandState::scala_import_discharges(source);
                for (key, _) in inputs {
                    let evidence = self.prefix_evidence.borrow().get(key).cloned();
                    if let Some(JvmPrefixEvidence {
                        route: JvmPackagePrefix::Witness(retired),
                        export,
                    }) = evidence
                    {
                        completion =
                            completion_without_unsupported_semantics(&completion, &retired);
                        let mut local =
                            DemandClosureDischarges::with_operation_local_placeholders(retired);
                        if let Some(JvmPackagePrefix::Witness(export_retired)) = export {
                            local = local.for_prefix(key.reference, export_retired, true);
                        }
                        discharges.merge(local);
                    }
                }
                context = register_scoped_gap_identities(context, &gaps);
                for gap in gaps {
                    if gap.lookup == lookup
                        && (gap.kind != JVM_IMPORT_MEMBER_ACCESS_GAP || gap.source_token == *token)
                    {
                        completion = completion.combine(&ResolutionCompletion::incomplete([gap
                            .boundary_status
                            .map_or(
                                ResolutionIncompleteReason::UnsupportedSemantic(gap.reason),
                                |status| ResolutionIncompleteReason::OpenBoundary {
                                    semantic: gap.reason,
                                    status,
                                    provenance: None,
                                },
                            )]));
                    }
                }
                let bindings: Vec<_> = context
                    .root_bridges()
                    .iter()
                    .filter(|bridge| {
                        bridge.source_fragment().ordinal() == source.mount.get()
                            && bridge.source_import_token() == *token
                            && bridge.source_demand() == &lookup
                    })
                    .cloned()
                    .collect();
                for bridge in &bindings {
                    completion = completion.combine(bridge.completion());
                }
                let package_alias =
                    match self.state.operation.jvm_selected_package_alias_for_import(
                        source.mount,
                        *token,
                        source.lookup,
                        self.state.cancellation,
                    )? {
                        Read::Ready {
                            value,
                            completion: alias_completion,
                        } => {
                            completion = completion.combine(&alias_completion);
                            value
                        }
                        Read::Cancelled(completion) | Read::Unavailable { completion, .. } => {
                            return Ok(Some(
                                super::demand_closure::ProviderPreparation::Unavailable(completion),
                            ));
                        }
                    };
                let mut state = JvmSourceState::new(
                    JvmSourceStart::NamedImport,
                    completion,
                    discharges,
                    reader.expect("import reader prepared"),
                    terminal_reasons,
                );
                state.named_import = Some(JvmNamedImport {
                    context: context.without_root_bridges(),
                    bindings,
                    package_alias,
                });
                self.source_roots.insert(frame.endpoint.clone(), state);
                return Ok(None);
            }
            let reason = self.state.operation.scala_import_owner_gap(
                half,
                qualifiers.first().copied().unwrap_or(*token),
                self.state.cancellation,
            )?;
            let mut state = JvmSourceState::new(
                JvmSourceStart::Unresolved(None),
                // Retain the qualifier's context-owned inventory boundaries
                // through this dead-end bridge. Its operation-local support
                // reads remain in the operation answer, never in the context.
                context_publishable_qualifier_completion(&completion).combine(
                    &ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(reason),
                    ]),
                ),
                JvmDemandState::scala_import_discharges(source),
                reader.expect("import reader prepared"),
                terminal_reasons,
            );
            state.authority.get_mut().complete = false;
            self.source_roots.insert(frame.endpoint.clone(), state);
            return Ok(None);
        }
        assert!(
            frame.halves.is_empty(),
            "provider-only roots have no source half"
        );
        assert!(
            inputs.is_empty(),
            "provider-only roots have no prefix inputs"
        );
        self.state.pending_registration = None;
        self.provider_roots.insert(
            frame.relation.clone(),
            Read::Cancelled(cancelled_completion()),
        );
        if source.mount == self.state.caller && self.state.whole_file_import_gaps.is_some() {
            let Read::Ready {
                value: discharges, ..
            } = self.state.caller_gap_authority(frame, source)?
            else {
                return Ok(Some(
                    super::demand_closure::ProviderPreparation::Unavailable(cancelled_completion()),
                ));
            };
            let Some((alternatives, retired_import_reasons)) =
                self.java_provider_frame_alternatives(frame, source)?
            else {
                return Ok(Some(
                    super::demand_closure::ProviderPreparation::Unavailable(cancelled_completion()),
                ));
            };
            self.provider_roots.insert(
                frame.relation.clone(),
                Read::ready(JvmProviderRoot {
                    discharges,
                    alternatives,
                    retired_import_reasons,
                }),
            );
            let completion = JvmDemandState::caller_gap_completion(source);
            return Ok(Some(
                super::demand_closure::ProviderPreparation::RetainBase {
                    completion: completion.clone(),
                    endpoint_completion: Some(completion),
                },
            ));
        }
        let (key, publication, gaps, discharges, endpoint_completion) = if source.mount
            == self.state.caller
        {
            let Some((key, publication)) = self.state.caller_name_context(source)? else {
                return Ok(Some(
                    super::demand_closure::ProviderPreparation::Unavailable(cancelled_completion()),
                ));
            };
            let Read::Ready {
                value: discharges, ..
            } = self.state.caller_gap_authority(frame, source)?
            else {
                return Ok(Some(
                    super::demand_closure::ProviderPreparation::Unavailable(cancelled_completion()),
                ));
            };
            let completion = JvmDemandState::caller_gap_completion(source);
            (
                JvmNameContextKey::Caller(key),
                publication,
                completion.clone(),
                discharges,
                Some(completion),
            )
        } else {
            let context_id = frame.context.expect("provider file has a prepared context");
            let context = &self.prepared[&context_id];
            let Some((name, publication, completion)) =
                self.state
                    .provider_name_context(&frame.endpoint, source, context)?
            else {
                return Ok(Some(
                    super::demand_closure::ProviderPreparation::Unavailable(cancelled_completion()),
                ));
            };
            (
                JvmNameContextKey::Provider {
                    context: context_id,
                    name,
                },
                publication,
                completion,
                None,
                None,
            )
        };
        // Route-specific completion belongs to this prepared source. Inventory
        // completion stays on the blueprint returned by prepared_publication.
        let completion = gaps;
        if let JvmNamePublication::Prepared(contexts) = publication {
            let Some(blueprint) = self.state.operation.publish_provider_context(
                contexts,
                self.state.cancellation,
                self.state.session,
                |blueprint| {
                    self.state
                        .register_provider_blueprint(source.mount, blueprint)
                },
            )?
            else {
                return Ok(Some(
                    super::demand_closure::ProviderPreparation::Unavailable(cancelled_completion()),
                ));
            };
            self.state.remember_registration(
                frame
                    .context
                    .and_then(|context| self.prepared.get(&context)),
                &blueprint,
            );
        }
        let Some((alternatives, retired_import_reasons)) =
            self.java_provider_frame_alternatives(frame, source)?
        else {
            return Ok(Some(
                super::demand_closure::ProviderPreparation::Unavailable(cancelled_completion()),
            ));
        };
        self.provider_roots.insert(
            frame.relation.clone(),
            Read::ready(JvmProviderRoot {
                discharges,
                alternatives,
                retired_import_reasons,
            }),
        );
        Ok(Some(super::demand_closure::ProviderPreparation::Prepared {
            key,
            completion,
            endpoint_completion,
        }))
    }

    fn prepared_publication(
        &self,
        key: &Self::PreparationKey,
    ) -> Result<SelectedFactOperationBlueprint> {
        Ok(match key {
            JvmNameContextKey::Caller(key) => self.state.caller_registered_contexts[key].clone(),
            JvmNameContextKey::Provider { context, name } => {
                self.prepared[context].contexts.borrow()[name]
                    .blueprint
                    .clone()
            }
        })
    }

    fn publication_context(
        &self,
        frame: &super::demand_closure::RootFrame,
        ready: &ReadySelectedResolution<'_, '_>,
        inventory: &ResolutionCompletion,
    ) -> Result<SelectedResolutionContextSet> {
        let source = &self.sources[&frame.endpoint];
        let mount = self
            .state
            .operation
            .mount_table()
            .mount_by_ordinal(source.mount)?;
        let context = SelectedResolutionContextSet::new(
            ready.context_identities.clone(),
            vec![SelectedResolutionMountContext::new(
                source.mount,
                mount.fragment(),
                mount.semantic_language(),
                Vec::new(),
                inventory.clone(),
            )?],
            self.state.operation.mount_table().mount_count(),
            &selected_mount_lookup(self.state.operation.mount_table()),
        )?;
        let Some(named) = self
            .source_roots
            .get(&frame.endpoint)
            .and_then(|state| state.named_import.as_ref())
        else {
            return Ok(context);
        };
        match context.clone().merge(
            named.context.clone(),
            self.state.cancellation,
            &selected_mount_lookup(self.state.operation.mount_table()),
        )? {
            Some(merged) => Ok(merged),
            None => {
                // Publication validates cancellation before installing rows.
                // Keep its inventory evidence valid even on the cancelled path.
                debug_assert!(self.state.cancellation.is_cancelled());
                Ok(context)
            }
        }
    }
    fn closure_witness(
        &mut self,
        frame: &super::demand_closure::RootFrame,
        _: &super::demand_closure::PrefixAnswers<'_>,
        _: Option<&DemandMemberSelection>,
    ) -> Result<Read<ClosureWitness>> {
        if let Some(Read::Cancelled(completion)) = self.provider_roots.get(&frame.relation) {
            return Ok(Read::Cancelled(completion.clone()));
        }
        Ok(Read::ready(JvmDemandState::caller_gap_witness(
            &self.sources[&frame.endpoint],
        )))
    }

    fn closure_policy(
        &self,
        frame: &super::demand_closure::RootFrame,
        facts: &super::demand_closure::ClosureFacts<'_>,
    ) -> Result<Read<super::demand_closure::ClosurePolicy>> {
        if self.source_roots.contains_key(&frame.endpoint) {
            let state = &self.source_roots[&frame.endpoint];
            let mut member_completion = ResolutionCompletion::Complete;
            if !facts.visit_member_reads(
                &mut || self.state.cancellation.is_cancelled(),
                &mut |read| {
                    member_completion = member_completion.combine(&read.completion);
                    Ok(())
                },
            )? {
                return Ok(Read::Cancelled(cancelled_completion()));
            }
            let member_completion = completion_without_unsupported_semantics(
                &member_completion,
                &state.terminal_reasons,
            );
            if member_completion != ResolutionCompletion::Complete
                && self.sources[&frame.endpoint].import_qualifiers.is_some()
            {
                return Ok(Read::Unavailable {
                    reason: crate::analyzer::resolution::DemandRootUnavailableReason::IncompletePreparation,
                    completion: member_completion,
                });
            }
            // An open member inventory is a closed, incomplete root, not a
            // failed preparation. Publish its evidence without claiming absence.
            let authority = state.authority.borrow();
            // The start's prefix is a location, not discharge authority.
            // Only the selected-answer proof retained in state.discharges can
            // authorize retiring its provisional or operation-local reasons.
            let mut exact = DemandClosureDischarges::default();
            let [half] = facts.halves else {
                unreachable!("a JVM source root owns one half");
            };
            // An empty member inventory from another file cannot certify the
            // qualified route's absence. A selected external member is a
            // positive answer, not an empty one.
            let mut empty_authority = true;
            if half.selected_targets.is_empty()
                && authority.external_nominal.is_none()
                && let JvmSourceStart::Members { values, .. } = &state.start
            {
                for value in values {
                    empty_authority &= self
                        .state
                        .operation
                        .jvm_source_owner_is_in_caller_file(&state.reader, value.ty().identity())?;
                }
            }
            let complete = authority.complete
                && (facts.positioned_absence_closed
                    || !half.selected_targets.is_empty()
                    || authority.external_nominal.is_some())
                && empty_authority
                && member_completion == ResolutionCompletion::Complete
                && completion_without_unsupported_semantics(
                    &state.completion,
                    &state.terminal_reasons,
                ) == ResolutionCompletion::Complete;
            // A proved Java prefix classifies the qualified name even when
            // its member hierarchy is open. Retire only that name's own gap
            // before publishing the route.
            if jvm_prefix_defers_member_selection(state.reader.language)
                && matches!(&state.start, JvmSourceStart::Members { values, .. } if values.len() == 1)
                && state.completion == ResolutionCompletion::Complete
            {
                exact.merge(DemandClosureDischarges::exact(
                    state.terminal_reasons.iter().copied(),
                ));
            }
            // A declaration-backed external package route settles Java's
            // package-or-type alternative without claiming source navigation
            // targets or closing its member inventory.
            if complete
                && jvm_prefix_defers_member_selection(state.reader.language)
                && authority.external_nominal.is_some()
            {
                // Carry the positive declaration identity through the existing
                // selected-route channel. A boolean nominal marker cannot
                // authorize retiring gaps on an answer without source targets.
                exact.merge(with_jvm_selected_targets(
                    DemandClosureDischarges::exact(state.terminal_reasons.iter().copied()),
                    &half.selected_targets,
                    authority.external_nominal,
                ));
            }
            // Typed owner-member selection remains deferred for Java. A
            // package route with every positioned alternative closed has no
            // owner-member interpretation left to resolve: its ProvenEmpty
            // inventory may retire the provisional qualified-name gaps too.
            // Unacquired and Partial reads keep positioned_absence_closed false.
            let closed_package_absence = facts.positioned_absence_closed
                && half.selected_targets.is_empty()
                && authority.external_nominal.is_none()
                && !half.keeps_complete_terminal
                && !half.deferred_member_selection
                && matches!(
                    state.start,
                    JvmSourceStart::Absolute
                        | JvmSourceStart::PositionedPackage(_)
                        | JvmSourceStart::SelectedPackageAlias { .. }
                );
            if complete
                && (!jvm_prefix_defers_member_selection(state.reader.language)
                    || closed_package_absence)
            {
                if authority.prefix.is_none() {
                    exact.merge(DemandClosureDischarges::with_operation_local_placeholders(
                        [],
                    ));
                }
                exact.merge(DemandClosureDischarges::with_operation_local_placeholders(
                    state.terminal_reasons.iter().copied(),
                ));
                exact = with_jvm_selected_targets(
                    exact,
                    &half.selected_targets,
                    authority.external_nominal,
                );
            }
            exact.merge(state.discharges.clone());
            if complete {
                for certificate in &half.selected_external_owners {
                    if exact
                        .selected_targets
                        .as_ref()
                        .is_some_and(|targets| targets.contains(&certificate.owner))
                    {
                        exact = exact.with_selected_external_owner(certificate.clone());
                    }
                }
            }
            if complete && matches!(state.start, JvmSourceStart::SelectedPackageAlias { .. }) {
                for target in &half.selected_targets {
                    exact
                        .positive_binding_providers
                        .entry(*target)
                        .or_default()
                        .extend(state.alias_provider_reasons.iter().copied());
                }
            }
            let preserve_discharges = complete || exact != DemandClosureDischarges::default();
            let mut policy = super::demand_closure::ClosurePolicy::new(
                member_completion,
                // Named import publication is a delta against the initial
                // context. Keep identical canonical base bindings that the
                // delta deliberately omits, alongside newly published rows.
                if self.sources[&frame.endpoint].import_qualifiers.is_some()
                    && state.named_import.is_none()
                {
                    BaseEligibility::Exclude
                } else {
                    BaseEligibility::Retain
                },
                exact,
                Box::new([]),
            );
            if preserve_discharges {
                policy.preserve_discharge_record();
            }
            return Ok(Read::ready(policy));
        }
        let Read::Ready { value: root, .. } = self
            .provider_roots
            .get(&frame.relation)
            .expect("prepared provider authority")
        else {
            unreachable!("the closure witness rejects cancelled preparation");
        };
        let mut exact = root.discharges.clone().unwrap_or_default();
        exact.reasons.extend(&root.retired_import_reasons);
        exact.discharged_provider_reasons = facts.witness.discharged_provider_reasons.clone();
        exact.positive_binding_providers = facts.witness.positive_binding_providers.clone();
        let mut query_scope = crate::analyzer::resolution::ClosedQueryScope {
            query_obligations: crate::analyzer::resolution::QueryObligations::empty(),
            pending_query_obligations: facts.witness.pending_query_obligations.clone(),
            ..Default::default()
        };
        let frame_owner =
            super::demand_closure::RouteAlternativeOwner::ProviderFrame(frame.relation.clone());
        let mut positioned_completion = ResolutionCompletion::Complete;
        let mut absence_closed = true;
        let source = &self.sources[&frame.endpoint];
        #[cfg(any(test, feature = "test-support"))]
        if CANCEL_AT_PROVIDER_FRAME_LOOKUP_FOR_TEST
            .compare_exchange(
                self.state.cancellation.identity(),
                0,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
        {
            self.state.cancellation.cancel();
        }
        let Some(lookup) = self.state.operation.jvm_lookup_recipes(
            self.state
                .operation
                .mount_table()
                .mount_by_ordinal(source.mount)?
                .fragment(),
            [source.lookup],
            self.state.cancellation,
        )?
        else {
            return Ok(Read::Cancelled(cancelled_completion()));
        };
        let terminal = lookup.first().expect("one provider lookup");
        let keeps_terminal = super::demand_closure::route_keeps_complete_terminal(
            None,
            Some(super::demand_closure::FrameTerminalEvidence {
                owner: &frame_owner,
                alternatives: &root.alternatives,
                namespace: terminal.namespace(),
                name: terminal.spelling(),
            }),
            None,
        );
        if !root.alternatives.is_empty() {
            use super::demand_closure::{PositionedRouteOutcome, PositiveRouteSupport};
            let mut proof =
                crate::analyzer::resolution::fact_resolution::demand_scheduler::TerminalProof {
                    support: keeps_terminal,
                    ..Default::default()
                };
            for alternative in &root.alternatives {
                if alternative.position.owner != frame_owner
                    || alternative.position.consumed_prefix_segments != 0
                    || alternative.position.namespace != terminal.namespace()
                    || alternative.position.name != terminal.spelling()
                {
                    continue;
                }
                if let PositionedRouteOutcome::Supported(PositiveRouteSupport::Intrinsic) =
                    alternative.outcome
                {
                    proof.language = true;
                }
            }
            query_scope.terminal_referents.insert(frame_owner, proof);
        }
        super::demand_closure::reduce_positioned_alternatives(
            root.alternatives.clone(),
            &mut positioned_completion,
            &mut query_scope,
            &mut absence_closed,
            keeps_terminal,
        );
        let mut policy = super::demand_closure::ClosurePolicy::new(
            positioned_completion,
            BaseEligibility::Retain,
            exact,
            Box::new([]),
        );
        policy = policy.with_query_scope(query_scope);
        if root.discharges.is_some() {
            policy.preserve_discharge_record();
        }
        Ok(Read::ready(policy))
    }
    fn raw_prefix_completion(
        &self,
        endpoint: &EndpointSignature,
        prefix: super::demand_closure::PrefixAnswer<'_>,
    ) -> ResolutionCompletion {
        let Some(source) = self.sources.get(endpoint) else {
            return prefix.answer.completion().clone();
        };
        if source.qualified.is_none() && source.import_qualifiers.is_none() {
            return prefix.answer.completion().clone();
        }
        if nominal_rules::nominal_language_rules(source.language)
            .expect("caller belongs to a nominal family")
            .expression_prefix_members()
            && let Some(head) = self
                .state
                .java_expression_type_head(prefix.key.reference, prefix.answer)
        {
            return head.completion;
        }
        // #7869: a selected start consumes that selection's validity. A
        // package start re-walks the qualifier positions and owns their reads.
        // A selected value without a type projection stays an unresolved
        // selected start; it never becomes a same-spelled package.
        let selected_start = !prefix.answer.binding().targets().is_empty()
            || self
                .state
                .jvm_type_prefix_targets(prefix.key.reference, prefix.answer, source.language)
                .is_some_and(|owners| !owners.is_empty());
        let ResolutionCompletion::Incomplete(reasons) = prefix.answer.completion() else {
            return ResolutionCompletion::Complete;
        };
        reasons
            .iter()
            .filter(|reason| {
                match reason {
                    ResolutionIncompleteReason::OpenBoundary { semantic, .. }
                    | ResolutionIncompleteReason::UnsupportedSemantic(semantic) => {
                        // Generic provisional reasons must reach the existing
                        // normalizer so it records their discharge evidence.
                        // Only positioned provider reasons follow #7869's
                        // walked-position/selected-start ownership rule.
                        match self
                            .state
                            .operation
                            .ready
                            .context_identities
                            .named_reason(*semantic)
                        {
                            Some(("jvm-package-provider-unacquired", _)) => false,
                            Some(("jvm-package-provider-partial", _)) => selected_start,
                            _ => true,
                        }
                    }
                    // Resource stops and cyclic execution remain request evidence.
                    _ => true,
                }
            })
            .fold(ResolutionCompletion::Complete, |completion, reason| {
                completion.combine(&ResolutionCompletion::incomplete([*reason]))
            })
    }
    fn prefix_completion(
        &self,
        prefix: super::demand_closure::PrefixCompletionInput<'_>,
    ) -> Result<Option<ResolutionCompletion>> {
        if prefix.raw == &ResolutionCompletion::Complete
            && prefix.selected.completion() == &ResolutionCompletion::Complete
        {
            self.prefix_evidence.borrow_mut().insert(
                prefix.key,
                JvmPrefixEvidence {
                    route: JvmPackagePrefix::Witness(Vec::new()),
                    export: Some(JvmPackagePrefix::Witness(Vec::new())),
                },
            );
            return Ok(Some(ResolutionCompletion::Complete));
        }
        let reference = prefix.key.reference;
        let Some(ordinal) = reference.ordinal() else {
            self.prefix_evidence.borrow_mut().insert(
                prefix.key,
                JvmPrefixEvidence {
                    route: JvmPackagePrefix::Retained(prefix.selected.completion().clone()),
                    export: None,
                },
            );
            return Ok(Some(prefix.raw.clone()));
        };
        let mount = self
            .state
            .operation
            .mount_table()
            .mount_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
        let owners = self
            .state
            .jvm_type_prefix_targets(reference, prefix.selected, mount.semantic_language())
            .filter(|owners| !owners.is_empty());
        let expression_type = nominal_rules::nominal_language_rules(mount.semantic_language())
            .expect("caller belongs to a nominal family")
            .expression_prefix_members()
            && self
                .state
                .java_expression_type_head(reference, prefix.selected)
                .is_some();
        let normalize = |completion: &ResolutionCompletion| -> Result<Option<JvmPackagePrefix>> {
            if completion == &ResolutionCompletion::Complete {
                return Ok(Some(JvmPackagePrefix::Witness(Vec::new())));
            }
            if let Some(owners) = &owners {
                self.state.jvm_type_prefix_evidence(
                    mount.semantic_language(),
                    mount.fragment(),
                    reference,
                    owners,
                    completion,
                )
            } else if prefix.selected.binding().targets().is_empty() && !expression_type {
                self.state
                    .jvm_package_prefix_evidence(mount.fragment(), completion)
            } else {
                Ok(Some(JvmPackagePrefix::Retained(completion.clone())))
            }
        };
        let Some(raw_evidence) = normalize(prefix.raw)? else {
            return Ok(None);
        };
        // The shared driver normalizes only this reference's raw reasons.
        // Discharge authority still depends on the whole selected answer,
        // including foreign inventory gaps.
        let selected_completion = self.raw_prefix_completion(
            prefix.endpoint,
            super::demand_closure::PrefixAnswer {
                key: prefix.key,
                answer: prefix.selected,
            },
        );
        let selected_evidence = if prefix.raw == &selected_completion {
            raw_evidence.clone()
        } else {
            let Some(evidence) = normalize(&selected_completion)? else {
                return Ok(None);
            };
            evidence
        };
        // The route may discard provider openings because it re-walks their
        // positions. Only the prefix's own unfiltered selected answer can
        // authorize exporting a discharge to that prefix reference.
        let export_evidence = if prefix.selected.completion() == prefix.raw {
            Some(raw_evidence.clone())
        } else if prefix.selected.completion() == &selected_completion {
            Some(selected_evidence.clone())
        } else {
            normalize(prefix.selected.completion())?
        };
        let completion = match raw_evidence {
            JvmPackagePrefix::Witness(retired) => {
                completion_without_unsupported_semantics(prefix.raw, &retired)
            }
            JvmPackagePrefix::Retained(completion) => completion,
        };
        self.prefix_evidence.borrow_mut().insert(
            prefix.key,
            JvmPrefixEvidence {
                route: selected_evidence,
                export: export_evidence,
            },
        );
        Ok(Some(completion))
    }
    fn register_publication(
        &mut self,
        frame: &super::demand_closure::RootFrame,
        ready: &ReadySelectedResolution<'_, '_>,
        registration: &SelectedFactOperationBlueprint,
        session: &ResolutionSession,
        cancellation: &CancellationToken,
    ) -> Result<ContextRegistrationOutcome> {
        // The shared closer runs over this operation's own request state.
        debug_assert!(
            std::ptr::eq(ready, &self.state.operation.ready)
                && std::ptr::eq(session, self.state.session)
                && std::ptr::eq(cancellation, self.state.cancellation)
        );
        let result = self
            .state
            .register_provider_blueprint(self.sources[&frame.endpoint].mount, registration)?;
        if !matches!(result, ContextRegistrationOutcome::Cancelled) {
            self.state.remember_registration(
                frame.context.and_then(|key| self.prepared.get(&key)),
                registration,
            );
        }
        Ok(result)
    }
    fn publication_delta(
        &mut self,
        frame: &super::demand_closure::RootFrame,
        registration: &SelectedFactOperationBlueprint,
        _: &dyn crate::analyzer::resolution::SelectedContextPathSource,
        _: &CancellationToken,
    ) -> Result<Read<super::demand_closure::PublicationDelta>> {
        let delta = self.state.context_delta(registration.context_token())?;
        let source = &self.sources[&frame.endpoint];
        if delta.is_some()
            && (source.mount != self.state.caller || source.qualified.is_some())
            && !super::demand_closure::closer_step(
                self.state.session,
                self.state.cancellation,
                super::demand_closure::CloserWork::CompletionPacking,
            )
        {
            return Ok(Read::Cancelled(cancelled_completion()));
        }
        Ok(match delta {
            Some((relation, paths)) => {
                Read::ready(super::demand_closure::PublicationDelta { relation, paths })
            }
            None => Read::Cancelled(cancelled_completion()),
        })
    }
}

// Shared-only real-producer fixture and lifecycle support.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod shared_contract;

// A nominal declaration is a positive target even without source export rows.
// Keep selection assembly common while callers retain their own gap proof kind.
fn with_jvm_selected_targets(
    discharges: DemandClosureDischarges,
    source_targets: &BTreeSet<SemanticId>,
    external_nominal: Option<SemanticId>,
) -> DemandClosureDischarges {
    debug_assert!(
        external_nominal.is_none() || source_targets.is_empty(),
        "a package route names an external owner only when no source export matched"
    );
    let selected = source_targets
        .iter()
        .copied()
        .chain(external_nominal)
        .collect::<BTreeSet<_>>();
    if selected.is_empty() {
        discharges.with_authoritative_empty_result()
    } else {
        discharges.with_selected_targets(selected)
    }
}

#[derive(Default)]
struct JvmSourceAuthority {
    complete: bool,
    prefix: Option<SemanticId>,
    external_nominal: Option<SemanticId>,
}

struct JvmNamedImport {
    context: SelectedResolutionContextSet,
    bindings: Vec<crate::analyzer::resolution::SelectedRootBridgeDescriptor>,
    package_alias: Option<super::jvm_context::JvmSelectedPackageAlias>,
}

#[derive(Clone)]
enum JvmSourceTarget {
    Route(super::demand_closure::WalkCursor<super::demand_closure::ClosureTag>),
    Import(usize),
    PackageAlias(super::jvm_context::JvmSelectedPackageAlias),
}

struct JvmSourceState {
    reader: super::jvm_context::JvmSourceReaderContext,
    named_import: Option<JvmNamedImport>,
    start: JvmSourceStart,
    completion: ResolutionCompletion,
    discharges: DemandClosureDischarges,
    terminal_reasons: Vec<SemanticId>,
    alias_provider_reasons: Vec<SemanticId>,
    authority: RefCell<JvmSourceAuthority>,
    material: RefCell<
        HashMap<super::demand_closure::ExportAuthority, super::demand_closure::BridgeMaterial>,
    >,
    observations: RefCell<Vec<crate::analyzer::resolution::HierarchyProviderObservation>>,
    positioned_alternatives: RefCell<Vec<super::demand_closure::PositionedRouteAlternative>>,
}
impl JvmSourceState {
    fn new(
        start: JvmSourceStart,
        completion: ResolutionCompletion,
        discharges: DemandClosureDischarges,
        reader: super::jvm_context::JvmSourceReaderContext,
        terminal_reasons: Vec<SemanticId>,
    ) -> Self {
        let prefix = start.prefix();
        Self {
            reader,
            named_import: None,
            start,
            completion,
            discharges,
            terminal_reasons,
            alias_provider_reasons: Vec::new(),
            authority: RefCell::new(JvmSourceAuthority {
                complete: true,
                prefix,
                external_nominal: None,
            }),
            material: RefCell::new(HashMap::default()),
            observations: RefCell::new(Vec::new()),
            positioned_alternatives: RefCell::new(Vec::new()),
        }
    }
}

#[derive(Clone)]
enum JvmSourceStart {
    Absolute,
    NamedImport,
    PositionedPackage(SemanticId),
    SelectedPackageAlias {
        reference: SemanticId,
        container: String,
    },
    Members {
        reference: SemanticId,
        values: Vec<ResolutionSlotValue>,
        authored_lookup: Option<ResolutionLookupSemanticRecipe>,
    },
    Unresolved(Option<SemanticId>),
}
impl JvmSourceStart {
    fn prefix(&self) -> Option<SemanticId> {
        match self {
            Self::Absolute | Self::NamedImport => None,
            Self::Unresolved(prefix) => *prefix,
            Self::PositionedPackage(reference)
            | Self::SelectedPackageAlias { reference, .. }
            | Self::Members { reference, .. } => Some(*reference),
        }
    }
}

// Cheap source view reconstructed from owned inputs after each scheduler wait.
struct JvmHalfRows<'a, 'store, 'input> {
    rules: &'a JvmRules<'a, 'store, 'input>,
    source: &'a super::demand_closure::SourceHalf,
    language: Language,
    state: &'a JvmSourceState,
}

impl JvmHalfRows<'_, '_, '_> {
    fn member_lookup<'a>(
        &'a self,
        route: &'a super::demand_closure::MemberRouteContext<'_, ()>,
    ) -> &'a ResolutionLookupSemanticRecipe {
        if route.position == super::demand_closure::MemberRoutePosition::Terminal
            && let JvmSourceStart::Members {
                authored_lookup: Some(lookup),
                ..
            } = &self.state.start
        {
            lookup
        } else {
            route.lookup
        }
    }

    fn retain_package_outcome(
        &self,
        cursor: &super::demand_closure::WalkCursor<super::demand_closure::ClosureTag>,
        lookup: &ResolutionLookupSemanticRecipe,
        tier: usize,
        outcome: &super::jvm_context::JvmPackageOutcome,
    ) -> Result<()> {
        use super::demand_closure::{
            PositionedRouteAlternative, PositionedRouteOutcome, PositiveRouteSupport,
            RouteAlternativePosition,
        };
        use super::jvm_context::JvmPackageOutcome;
        let super::demand_closure::RouteLocation::Container {
            container: package, ..
        } = &cursor.location
        else {
            unreachable!("package provider reads have container cursors");
        };
        let outcome = match outcome {
            JvmPackageOutcome::Exports { partial } => {
                // Exported candidates still own their existing access evidence.
                // A partial successful inventory keeps the old authority fold.
                self.state.authority.borrow_mut().complete &= partial.is_empty();
                PositionedRouteOutcome::Supported(PositiveRouteSupport::Exports {
                    complete: partial.is_empty(),
                })
            }
            JvmPackageOutcome::ExternalOwner {
                completion,
                authority,
                owner,
            } => {
                self.state.authority.borrow_mut().complete &=
                    *completion == ResolutionCompletion::Complete;
                let certificate = if *completion == ResolutionCompletion::Complete
                    && lookup.namespace() == ResolutionNamespace::Type
                    && let Some(reference) = self
                        .rules
                        .state
                        .jvm_source_reference_semantic(self.state.reader.source_reference)?
                    && self
                        .rules
                        .state
                        .operation
                        .ready
                        .context_identities
                        .java_type_name_owner(reference)
                        .is_none_or(|selected| {
                            matches!(&selected.winner, SelectedJavaTypeNameWinner::OnDemand { fqn, .. }
                                if selected.owner == *owner
                                    && self.rules.state.operation.ready.context_identities
                                        .external_owner_identity(*owner)
                                        .is_some_and(|identity| fqn.as_ref() == identity.owner_fqn.as_ref()))
                        })
                    && let Some(owner_authority) =
                        self.rules.state.selected_external_owner_authority(*owner)?
                {
                    Some(SelectedExternalOwner {
                        reference,
                        owner: *owner,
                        authority: owner_authority,
                        selection: SelectedExternalOwnerSelection::Jvm {
                            route: super::demand_closure::RouteAlternativeOwner::Half(cursor.tag.0),
                            import_token: None,
                        },
                    })
                } else {
                    None
                };
                PositionedRouteOutcome::Supported(PositiveRouteSupport::ExternalOwner {
                    complete: *completion == ResolutionCompletion::Complete,
                    authority: *authority,
                    certificate,
                })
            }
            JvmPackageOutcome::ProvenEmpty => PositionedRouteOutcome::Closed,
            JvmPackageOutcome::Intrinsic => {
                PositionedRouteOutcome::Supported(PositiveRouteSupport::Intrinsic)
            }
            JvmPackageOutcome::Partial(reasons)
                if reasons.iter().any(|reason| {
                    matches!(
                        reason,
                        super::jvm_context::JvmPackagePartialReason::UnknownUnitPackage
                    )
                }) =>
            {
                let mut outcome = self.package_open_outcome(
                    cursor,
                    lookup,
                    brokk_bifrost_store_api::resolution::FrozenLabel::JvmUnitPackageUnknown,
                    "unknown unit package",
                    None,
                )?;
                if let super::demand_closure::PositionedRouteOutcome::OpenEmpty(ref mut opening) =
                    outcome
                {
                    // A competing provider cannot establish missing source-unit metadata.
                    opening.reducible = false;
                }
                outcome
            }
            JvmPackageOutcome::Partial(reasons) => self.package_open_outcome(
                cursor,
                lookup,
                brokk_bifrost_store_api::resolution::FrozenLabel::JvmPackageProviderPartial,
                &format!("{reasons:?}"),
                None,
            )?,
            JvmPackageOutcome::Unacquired => self.package_open_outcome(
                cursor,
                lookup,
                brokk_bifrost_store_api::resolution::FrozenLabel::JvmPackageProviderUnacquired,
                "unacquired",
                Some(crate::analyzer::resolution::QueryObligation::new(
                    "jvm-package-provider-unacquired",
                    format!("{package}.{}", lookup.spelling()),
                    "unacquired",
                )),
            )?,
        };
        self.state
            .positioned_alternatives
            .borrow_mut()
            .push(PositionedRouteAlternative {
                position: RouteAlternativePosition {
                    owner: super::demand_closure::RouteAlternativeOwner::Half(cursor.tag.0),
                    consumed_prefix_segments: cursor.consumed_prefix_segments,
                    start_step: cursor.start_step,
                    namespace: lookup.namespace(),
                    qualifier: cursor.location.clone(),
                    name: lookup.spelling().to_owned(),
                },
                tier,
                outcome,
            });
        Ok(())
    }

    fn package_open_outcome(
        &self,
        cursor: &super::demand_closure::WalkCursor<super::demand_closure::ClosureTag>,
        lookup: &ResolutionLookupSemanticRecipe,
        kind: brokk_bifrost_store_api::resolution::FrozenLabel,
        detail: &str,
        obligation: Option<crate::analyzer::resolution::QueryObligation>,
    ) -> Result<super::demand_closure::PositionedRouteOutcome> {
        let operation = self.rules.state.operation;
        let mut descriptor =
            CanonicalIdentityDescriptor::new(b"bifrost-jvm-positioned-package-outcome:v1", |key| {
                operation
                    .ready
                    .identity_content_digest(key, self.rules.state.cancellation)
            });
        descriptor.field(
            "source-token",
            CanonicalIdentityPart::identity(self.source.token),
        )?;
        descriptor.field(
            "kind",
            CanonicalIdentityPart::Content(kind.label().as_bytes()),
        )?;
        if let super::demand_closure::RouteLocation::Container { container, .. } = &cursor.location
        {
            descriptor.field(
                "package",
                CanonicalIdentityPart::Content(container.as_bytes()),
            )?;
        }
        descriptor.field(
            "lookup",
            CanonicalIdentityPart::Content(&lookup.name_digest()),
        )?;
        descriptor.field(
            "consumed",
            CanonicalIdentityPart::Content(&(cursor.consumed_prefix_segments as u64).to_le_bytes()),
        )?;
        descriptor.field(
            "start",
            CanonicalIdentityPart::Content(&(cursor.start_step as u64).to_le_bytes()),
        )?;
        let reason = operation.ready.context_identities.named_unaudited_semantic(
            descriptor.finish(),
            kind,
            detail,
        );
        operation
            .ready
            .context_identities
            .record_named_reason_lookup(
                reason,
                self.source.identity.fragment(),
                lookup.semantic(&operation.ready.shared_names()),
            );
        Ok(super::demand_closure::PositionedRouteOutcome::OpenEmpty(
            super::demand_closure::RouteOpenOutcome {
                reducible: true,
                reason: ResolutionIncompleteReason::OpenBoundary {
                    semantic: reason,
                    status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                    provenance: None,
                },
                pending: obligation.map(|obligation| {
                    crate::analyzer::resolution::query_obligations::PendingQueryObligation {
                        reason,
                        obligation,
                        target_reference: None,
                    }
                }),
            },
        ))
    }

    fn import_material(
        &self,
        bridge: &crate::analyzer::resolution::SelectedRootBridgeDescriptor,
    ) -> Result<super::demand_closure::BridgeMaterial> {
        let context = &self
            .state
            .named_import
            .as_ref()
            .expect("named import binding")
            .context;
        Ok(super::demand_closure::BridgeMaterial {
            source_language: bridge.source_language(),
            target_language: bridge.target_language(),
            precedence: bridge.precedence(),
            candidate_origin_rank: bridge.candidate_origin_rank(),
            target_definition: bridge.target_definition(),
            cross_language_evidence: bridge.jvm_evidence(),
            callable_import: bridge
                .callable_import_boundary(
                    &context.identity_space(),
                    &self.rules.state.operation.ready.lexical_source(),
                    self.rules.state.cancellation,
                )?
                .map(|_| bridge.source_import_token()),
        })
    }
    fn owner_request(
        &self,
        location: &super::demand_closure::RouteLocation,
        lookup: &ResolutionLookupSemanticRecipe,
    ) -> Option<DemandMemberSelectionRequest> {
        let super::demand_closure::RouteLocation::Owner { definition, .. } = location else {
            return None;
        };
        Some(self.selection_request(
            self.source.prefix.unwrap_or(self.source.token),
            vec![ResolutionSlotValue::type_object(
                crate::analyzer::resolution::ResolutionTypeRef::new(*definition, 0),
            )],
            lookup,
        ))
    }
    // A Scala qualifier in a type path can be a singleton term or a nested
    // type. Value member selection includes Scala's declared NestedType alias.
    fn qualifier_lookup(
        &self,
        lookup: &ResolutionLookupSemanticRecipe,
    ) -> ResolutionLookupSemanticRecipe {
        let rules = nominal_rules::nominal_language_rules(self.language)
            .expect("caller belongs to a nominal family");
        let namespace = rules.qualifier_namespace(lookup.namespace());
        if namespace == lookup.namespace() {
            lookup.clone()
        } else {
            ResolutionLookupSemanticRecipe::new(rules.language(), namespace, lookup.spelling())
        }
    }

    fn selection_request(
        &self,
        reference: SemanticId,
        values: Vec<ResolutionSlotValue>,
        lookup: &ResolutionLookupSemanticRecipe,
    ) -> DemandMemberSelectionRequest {
        let namespace = nominal_rules::nominal_language_rules(self.language)
            .expect("caller belongs to a nominal family")
            .selection_namespace(lookup.namespace());
        DemandMemberSelectionRequest {
            policy: &crate::analyzer::resolution::DEFAULT_HIERARCHY_POLICY,
            order: Some(crate::analyzer::resolution::HierarchyOrderRequest {
                policy: &super::jvm_hierarchy_order::JVM_DECLARED_ORDER,
                start_after: None,
            }),
            reference,
            values,
            lookup: ResolutionLookupSemanticRecipe::new(
                self.language,
                namespace,
                lookup.spelling(),
            )
            .semantic(&self.rules.state.operation.ready.shared_names()),
            namespace: lookup.namespace(),
            language: self.language,
        }
    }
}

impl super::demand_closure::RouteRules<super::demand_closure::ClosureTag>
    for JvmHalfRows<'_, '_, '_>
{
    fn member_request(
        &self,
        cursor: &super::demand_closure::WalkCursor<super::demand_closure::ClosureTag>,
        lookup: &ResolutionLookupSemanticRecipe,
    ) -> Result<Read<Option<DemandMemberSelectionRequest>>> {
        Ok(Read::ready(self.owner_request(
            &cursor.location,
            &self.qualifier_lookup(lookup),
        )))
    }
    fn route_tier(
        &self,
        cursor: &super::demand_closure::WalkCursor<super::demand_closure::ClosureTag>,
        segment: &ResolutionLookupSemanticRecipe,
        tier: usize,
    ) -> Result<Option<super::demand_closure::RouteEdgeTier>> {
        if tier != 0 {
            return Ok(None);
        }
        let super::demand_closure::RouteLocation::Container { unit, container } = &cursor.location
        else {
            unreachable!("owner routes yield a member request before route tiers");
        };
        if segment.namespace() != ResolutionNamespace::Package {
            let Some(rows) = self.rules.state.operation.jvm_pure_package_exports(
                self.source,
                segment,
                container,
                &self.state.reader,
                &self.state.completion,
                self.rules.state.cancellation,
            )?
            else {
                return Ok(None);
            };
            self.state
                .observations
                .borrow_mut()
                .extend(rows.observations);
            self.retain_package_outcome(cursor, segment, tier, &rows.outcome)?;
            let external_owner = match rows.outcome {
                super::jvm_context::JvmPackageOutcome::ExternalOwner { owner, .. } => Some(owner),
                _ => None,
            };
            if !rows.exports.is_empty() || external_owner.is_some() {
                return Ok(Some(super::demand_closure::RouteEdgeTier {
                    edges: rows
                        .exports
                        .into_iter()
                        .map(|row| row.declaration)
                        .chain(external_owner)
                        .map(|definition| super::demand_closure::RouteLocation::Owner {
                            definition,
                            scope: None,
                        })
                        .collect(),
                    ..Default::default()
                }));
            }
        }
        let package = if container.is_empty() {
            segment.spelling().to_owned()
        } else {
            format!("{container}.{}", segment.spelling())
        };
        Ok(Some(super::demand_closure::RouteEdgeTier {
            edges: vec![super::demand_closure::RouteLocation::Container {
                unit: *unit,
                container: package,
            }],
            ..Default::default()
        }))
    }
    fn dead_end(
        &self,
        _: &super::demand_closure::WalkCursor<super::demand_closure::ClosureTag>,
        _: &ResolutionLookupSemanticRecipe,
    ) -> Result<ResolutionCompletion> {
        Ok(ResolutionCompletion::Complete)
    }
}
impl super::demand_closure::HalfRules for JvmHalfRows<'_, '_, '_> {
    type MemberRow = crate::analyzer::resolution::LoweredMemberOwnerProperty;
    type Rank = ();
    type Provider = SemanticId;
    type LexicalTiers =
        std::iter::Empty<super::demand_closure::LexicalStartTier<Self::Rank, Self::Provider>>;
    type Placement = ();
    type Target = JvmSourceTarget;
    type Member = ();
    fn source_import_targets(&self, _: &()) -> Result<Read<Option<Vec<Self::Target>>>> {
        Ok(Read::ready(self.state.named_import.as_ref().map(|named| {
            let mut targets = named
                .bindings
                .iter()
                .enumerate()
                .filter(|(_, bridge)| bridge.target_definition().is_some())
                .map(|(index, _)| JvmSourceTarget::Import(index))
                .collect::<Vec<_>>();
            targets.extend(
                named
                    .package_alias
                    .iter()
                    .cloned()
                    .map(JvmSourceTarget::PackageAlias),
            );
            targets
        })))
    }
    fn proven_targets(
        &self,
        _: &(),
        target: &Self::Target,
        _: &ResolutionCompletion,
    ) -> Result<Read<Vec<super::demand_closure::ProvenTarget>>> {
        let JvmSourceTarget::Import(index) = target else {
            return Ok(Read::ready(Vec::new()));
        };
        let bridge = &self
            .state
            .named_import
            .as_ref()
            .expect("named import target")
            .bindings[*index];
        if !bridge.is_member_target() {
            return Ok(Read::ready(Vec::new()));
        }
        Ok(Read::ready(vec![super::demand_closure::ProvenTarget {
            target: super::demand_closure::SelectedMemberTarget {
                fragment: bridge.target_fragment(),
                token: bridge.target_export_token(),
                definition: bridge
                    .target_definition()
                    .expect("selected import definition"),
                lookup: bridge.target_demand().clone(),
                completion: bridge.completion().clone(),
            },
            material: self.import_material(bridge)?,
        }]))
    }
    fn source_endpoint_completion(
        &self,
        _: &super::demand_closure::SourceHalf,
        endpoint: &EndpointSignature,
        _: &ReadySelectedResolution<'_, '_>,
    ) -> Option<ResolutionCompletion> {
        self.state.named_import.as_ref()?;
        let source = &self.rules.sources[endpoint];
        (!source.caller_gap_reasons.is_empty())
            .then(|| JvmDemandState::caller_gap_completion(source))
    }
    fn initial_completion(&self) -> ResolutionCompletion {
        self.state.completion.clone()
    }
    fn provider_observations(
        &self,
    ) -> Result<Read<Vec<crate::analyzer::resolution::HierarchyProviderObservation>>> {
        let mut observations = std::mem::take(&mut *self.state.observations.borrow_mut());
        observations.append(&mut *self.state.reader.observations.borrow_mut());
        Ok(Read::ready(observations))
    }
    fn terminal_member_request(
        &self,
        _: &(),
        target: &super::demand_closure::SourceTargetContext<'_, Self::Rank>,
    ) -> Result<Read<Option<DemandMemberSelectionRequest>>> {
        Ok(Read::ready(
            self.owner_request(&target.cursor.location, target.lookup),
        ))
    }
    fn member_rows(
        &self,
        _: &(),
        route: &super::demand_closure::MemberRouteContext<'_, Self::Rank>,
        owner: SemanticId,
    ) -> Result<Read<Vec<Self::MemberRow>>> {
        let Some(read) = self.rules.state.operation.jvm_source_member_rows(
            owner,
            route,
            self.member_lookup(route),
            self.source.token,
            self.rules.state.cancellation,
        )?
        else {
            return Ok(Read::Cancelled(cancelled_completion()));
        };
        let completion = read.observation.completion.clone();
        self.state.authority.borrow_mut().complete &= read.observation.inventory_complete
            == Some(true)
            && completion == ResolutionCompletion::Complete;
        self.state.observations.borrow_mut().push(read.observation);
        Ok(Read::Ready {
            value: read.rows,
            completion,
        })
    }
    fn member_target(
        &self,
        _: &(),
        route: &super::demand_closure::MemberRouteContext<'_, Self::Rank>,
        row: &Self::MemberRow,
    ) -> Result<Read<Option<super::demand_closure::SelectedMemberRouteTarget>>> {
        // An external member has no source declaration to navigate to. At the
        // terminal it is the route's positive nominal target, as an external
        // owner is at a package route's terminal: typed member resolution
        // keeps member, dispatch and absence authority. A language that defers
        // terminal member selection to typed resolution (Java) never names
        // the member on this route.
        if row.definition().ordinal().is_none()
            && route.position == super::demand_closure::MemberRoutePosition::Terminal
            && !jvm_prefix_defers_member_selection(self.state.reader.language)
        {
            if !self.rules.state.operation.jvm_member_row_selected(
                self.state.reader.language,
                route,
                self.member_lookup(route),
                row,
            )? {
                return Ok(Read::ready(None));
            }
            let mut authority = self.state.authority.borrow_mut();
            if authority
                .external_nominal
                .is_none_or(|selected| selected == row.definition())
            {
                authority.external_nominal = Some(row.definition());
                return Ok(Read::Ready {
                    value: None,
                    completion: route.selection.completion.clone(),
                });
            }
            // Several external members (overloads) leave the terminal to
            // typed member resolution; the route cannot name one of them.
            authority.complete = false;
            return Ok(Read::ready(None));
        }
        let target = self.rules.state.operation.jvm_source_member_target(
            self.source,
            &self.state.reader,
            route,
            self.member_lookup(route),
            row,
            self.rules.state.cancellation,
        )?;
        if let Read::Ready { completion, .. } = &target {
            let mut authority = self.state.authority.borrow_mut();
            authority.complete &=
                completion_without_unsupported_semantics(completion, &self.state.terminal_reasons)
                    == ResolutionCompletion::Complete;
        }
        Ok(target)
    }
    fn language(&self) -> Language {
        self.language
    }
    fn placements(&mut self) -> Vec<()> {
        vec![()]
    }
    fn placement(
        &self,
        _: &(),
        tag: super::demand_closure::ClosureTag,
    ) -> Option<super::demand_closure::PlacementFacts<Self::Target>> {
        Some(super::demand_closure::PlacementFacts {
            tag,
            completion: ResolutionCompletion::Complete,
            targets: Vec::new(),
            members: Vec::new(),
        })
    }
    fn root_starts(
        &mut self,
        _: &(),
        facts: &mut super::demand_closure::PlacementFacts<Self::Target>,
    ) -> Result<Vec<super::demand_closure::PlacementStart<(), Self::Rank>>> {
        use super::demand_closure::{PlacementStart, RouteLocation, WalkCursor};
        if let JvmSourceStart::Members {
            reference,
            values,
            authored_lookup,
        } = &self.state.start
        {
            // The selected lexical prefix consumes the first route segment;
            // any remaining segments still belong to the shared route driver.
            let consumed = if self.source.is_import {
                // Import qualifier views already select the complete owner.
                self.source.route.len()
            } else {
                usize::from(!self.source.route.is_empty())
            };
            let (position, lookup) = if let Some(segment) = self.source.route.get(consumed) {
                (super::demand_closure::MemberRoutePosition::Segment, segment)
            } else {
                (
                    super::demand_closure::MemberRoutePosition::Terminal,
                    authored_lookup.as_ref().unwrap_or(&self.source.demand),
                )
            };
            let lookup = if position == super::demand_closure::MemberRoutePosition::Segment {
                self.qualifier_lookup(lookup)
            } else {
                lookup.clone()
            };
            return Ok(vec![PlacementStart::MemberRequest {
                position,
                cursor: WalkCursor {
                    tag: facts.tag,
                    location: RouteLocation::Owner {
                        definition: values
                            .first()
                            .expect("selected owner projection is nonempty")
                            .ty()
                            .identity(),
                        scope: None,
                    },
                    consumed_prefix_segments: consumed,
                    start_step: consumed,
                    namespace: self.source.demand.namespace(),
                },
                request: self.selection_request(*reference, values.clone(), &lookup),
                anchor: self.source.anchor,
                rank: None,
                scope: None,
            }]);
        }
        if matches!(self.state.start, JvmSourceStart::Unresolved(_)) {
            return Ok(Vec::new());
        }
        let (package, consumed) =
            if let JvmSourceStart::SelectedPackageAlias { container, .. } = &self.state.start {
                (container.as_str(), 1)
            } else if matches!(self.state.start, JvmSourceStart::PositionedPackage(_)) {
                // The positioned prefix was already classified as a package. Do
                // not search root exports for an unrelated type of that spelling.
                (
                    self.source
                        .route
                        .first()
                        .expect("positioned package has a route prefix")
                        .spelling(),
                    1,
                )
            } else if self.source.route.is_empty() {
                let Some(package) = nominal_rules::nominal_language_rules(self.language)
                    .expect("caller belongs to a nominal family")
                    .empty_route_package(self.state.reader.package.as_deref())
                else {
                    self.state.authority.borrow_mut().complete = false;
                    return Ok(Vec::new());
                };
                (package, 0)
            } else {
                ("", 0)
            };
        Ok(vec![PlacementStart::Route {
            cursor: WalkCursor {
                tag: facts.tag,
                location: RouteLocation::Container {
                    unit: 0,
                    container: package.to_owned(),
                },
                consumed_prefix_segments: consumed,
                start_step: consumed,
                namespace: self.source.demand.namespace(),
            },
            anchor: self.source.anchor,
            // Package-only starts carry no proven binding origin.
            rank: None,
            scope: None,
        }])
    }
    fn route_rules<'a>(
        &'a self,
        _: &'a (),
        _: ResolutionRootImportAnchor,
        _: &'a [ResolutionLookupSemanticRecipe],
    ) -> impl super::demand_closure::RouteRules<super::demand_closure::ClosureTag> + 'a {
        self
    }
    fn positioned_route_target(
        &self,
        cursor: &super::demand_closure::WalkCursor<super::demand_closure::ClosureTag>,
        _: Option<&Self::Rank>,
        _: Option<ResolutionScopeId>,
    ) -> Self::Target {
        JvmSourceTarget::Route(cursor.clone())
    }
    fn take_positioned_alternatives(
        &self,
    ) -> Vec<super::demand_closure::PositionedRouteAlternative> {
        std::mem::take(&mut *self.state.positioned_alternatives.borrow_mut())
    }
    fn target_location(&self, target: &Self::Target) -> super::demand_closure::RouteLocation {
        match target {
            JvmSourceTarget::Route(cursor) => cursor.location.clone(),
            JvmSourceTarget::PackageAlias(alias) => {
                super::demand_closure::RouteLocation::Container {
                    unit: 0,
                    container: alias.container.clone(),
                }
            }
            JvmSourceTarget::Import(index) => {
                let bridge = &self
                    .state
                    .named_import
                    .as_ref()
                    .expect("named import target")
                    .bindings[*index];
                let definition = bridge
                    .target_definition()
                    .expect("selected import definition");
                super::demand_closure::RouteLocation::Owner {
                    definition: SemanticId::local(
                        definition.ordinal().expect("mounted import definition"),
                        definition.local_key().expect("local import definition"),
                    ),
                    scope: None,
                }
            }
        }
    }
    fn exports(
        &self,
        _: &(),
        target: Self::Target,
        completion: &ResolutionCompletion,
    ) -> Result<Option<super::demand_closure::ExportHydration>> {
        if let JvmSourceTarget::PackageAlias(_) = target {
            // A selected package is a route coordinate, not an exported CodeUnit.
            return Ok(Some(super::demand_closure::ExportHydration {
                exports: Vec::new(),
                blockers: Vec::new(),
                unstaged: ResolutionCompletion::Complete,
                coverage: Default::default(),
            }));
        }
        if let JvmSourceTarget::Import(index) = target {
            let bridge = &self
                .state
                .named_import
                .as_ref()
                .expect("named import target")
                .bindings[index];
            if bridge.is_member_target() {
                return Ok(Some(super::demand_closure::ExportHydration {
                    exports: Vec::new(),
                    blockers: Vec::new(),
                    unstaged: ResolutionCompletion::Complete,
                    coverage: Default::default(),
                }));
            }
            let Some(inventory) = self.rules.state.operation.jvm_root_exports(
                SelectedResolutionMountOrdinal::new(bridge.target_fragment().ordinal()),
                self.rules.state.cancellation,
            )?
            else {
                return Ok(None);
            };
            if !inventory.outcome.is_exhausted() {
                return Ok(None);
            }
            let export = inventory.halves.iter().find(|half| matches!(half,
                SelectedRootPathHalf::Export { token, definition, demand, .. }
                if *token == bridge.target_export_token()
                    && Some(*definition) == bridge.target_definition()
                    && *demand == bridge.target_demand().semantic(&self.rules.state.operation.ready.shared_names())
            )).expect("named import retains its canonical export").clone();
            let SelectedRootPathHalf::Export {
                identity,
                token,
                demand,
                definition,
                ..
            } = &export
            else {
                unreachable!("canonical export");
            };
            self.state.material.borrow_mut().insert(
                super::demand_closure::ExportAuthority {
                    fragment: identity.fragment(),
                    token: *token,
                    demand: *demand,
                    definition: *definition,
                },
                self.import_material(bridge)?,
            );
            return Ok(Some(super::demand_closure::ExportHydration {
                exports: vec![(
                    export,
                    bridge.target_demand().clone(),
                    bridge.completion().clone(),
                )],
                blockers: Vec::new(),
                unstaged: ResolutionCompletion::Complete,
                coverage: Default::default(),
            }));
        }
        let JvmSourceTarget::Route(cursor) = target else {
            unreachable!("import target handled above");
        };
        let super::demand_closure::RouteLocation::Container { container, .. } = &cursor.location
        else {
            panic!("pure package target reached member boundary");
        };
        let Some(rows) = self.rules.state.operation.jvm_pure_package_exports(
            self.source,
            &self.source.demand,
            container,
            &self.state.reader,
            completion,
            self.rules.state.cancellation,
        )?
        else {
            return Ok(None);
        };
        self.state
            .observations
            .borrow_mut()
            .extend(rows.observations);
        self.retain_package_outcome(&cursor, &self.source.demand, 0, &rows.outcome)?;
        let mut authority = self.state.authority.borrow_mut();
        if let super::jvm_context::JvmPackageOutcome::ExternalOwner { owner, .. } = rows.outcome {
            assert!(
                authority
                    .external_nominal
                    .is_none_or(|selected| selected == owner),
                "one qualified package route selects one external type identity"
            );
            authority.external_nominal = Some(owner);
        }
        let mut exports = Vec::new();
        for row in rows.exports {
            let SelectedRootPathHalf::Export {
                identity,
                token,
                demand,
                definition,
                ..
            } = &row.export
            else {
                unreachable!("package reader returns exports");
            };
            self.state.material.borrow_mut().insert(
                super::demand_closure::ExportAuthority {
                    fragment: identity.fragment(),
                    token: *token,
                    demand: *demand,
                    definition: *definition,
                },
                row.material,
            );
            exports.push((row.export, row.lookup, row.completion));
        }
        Ok(Some(super::demand_closure::ExportHydration {
            exports,
            blockers: Vec::new(),
            unstaged: ResolutionCompletion::Complete,
            coverage: Default::default(),
        }))
    }
    fn empty_target(&self, _: &(), _: &Self::Target) -> Result<ResolutionCompletion> {
        Ok(ResolutionCompletion::Complete)
    }
}
