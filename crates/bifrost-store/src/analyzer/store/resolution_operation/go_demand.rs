//! Go qualified-import bridges admitted only when a root endpoint asks for
//! its positioned lexical prefix.

#[cfg(any(test, feature = "test-support"))]
use super::demand::LanguageRootDiscovery;
use super::demand::{ClosedForwardSource, ClosedRelations, LanguageContextPreparation};
use super::go_named::{
    GoDemandContext, GoPreparedImportContext, GoPreparedImportContextOutcome,
    NAMED_IMPORT_TARGET_MOUNTS,
};
use super::*;
use crate::analyzer::resolution::DemandReferenceKey;
use crate::analyzer::resolution::DemandRelationKey;
use crate::analyzer::resolution::{
    DemandRootUnavailableReason, EndpointSignature, LoweringGapOrigin,
    SelectedResolutionMountContext,
};
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;

#[doc(hidden)]
#[derive(Debug)]
pub enum GoForwardStop {
    Cancelled(ResolutionCompletion),
    Unavailable,
}

#[cfg(any(test, feature = "test-support"))]
static GO_UNPROVIDED_MEMBER_PROBE: std::sync::Mutex<Option<Vec<(String, bool)>>> =
    std::sync::Mutex::new(None);

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn start_go_unprovided_member_probe_for_test() {
    *GO_UNPROVIDED_MEMBER_PROBE.lock().unwrap() = Some(Vec::new());
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_go_unprovided_member_probe_for_test() -> Vec<(String, bool)> {
    GO_UNPROVIDED_MEMBER_PROBE
        .lock()
        .unwrap()
        .take()
        .expect("Go unprovided-member probe started")
}

pub(crate) use crate::analyzer::resolution::go_external_authority::{
    GoExternalTypeWitness, GoTerminalAuthority, GoTerminalDemand,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct GoSelectionReceipt {
    relation: DemandRelationKey,
    half: super::demand_closure::HalfId,
    mount: SelectedResolutionMountOrdinal,
    source_node: BindingNodeId,
    targets: Box<[SemanticId]>,
    completion: ResolutionCompletion,
    epoch: u64,
}

/// Which selection produced each external-owner slot, for one operation.
/// A close attempt retires its relation's earlier receipts, so an occurrence
/// can certify only while the attempt that recorded it is current and
/// finalized.
#[derive(Default)]
struct GoReceiptStore {
    attempt_epochs: HashMap<DemandRelationKey, u64>,
    receipts: HashMap<(SemanticId, SemanticId), Vec<GoSelectionReceipt>>,
    /// The slots each relation's current attempt recorded, so a new attempt
    /// retires its own receipts without scanning every other relation's.
    recorded: HashMap<DemandRelationKey, Vec<(SemanticId, SemanticId)>>,
}

impl GoReceiptStore {
    fn begin_attempt(&mut self, relation: &DemandRelationKey, epoch: u64) {
        self.attempt_epochs.insert(relation.clone(), epoch);
        for key in self.recorded.remove(relation).unwrap_or_default() {
            let Some(occurrences) = self.receipts.get_mut(&key) else {
                continue;
            };
            occurrences.retain(|receipt| receipt.relation != *relation);
            if occurrences.is_empty() {
                self.receipts.remove(&key);
            }
        }
    }

    fn attempt_epoch(&self, relation: &DemandRelationKey) -> u64 {
        *self
            .attempt_epochs
            .get(relation)
            .expect("Go terminal runs inside a close attempt")
    }

    fn record(&mut self, key: (SemanticId, SemanticId), receipt: GoSelectionReceipt) {
        self.recorded
            .entry(receipt.relation.clone())
            .or_default()
            .push(key);
        self.receipts.entry(key).or_default().push(receipt);
    }

    /// The selection that currently produces this slot, when every current
    /// occurrence agrees on it exactly.
    fn current(
        &self,
        key: (SemanticId, SemanticId),
        retained: &dyn super::demand::RetainedFrame,
    ) -> Option<&GoSelectionReceipt> {
        let mut current = self
            .receipts
            .get(&key)?
            .iter()
            .filter(|receipt| retained.attempt_is_current(&receipt.relation, receipt.epoch));
        let receipt = current.next()?;
        current.all(|other| other == receipt).then_some(receipt)
    }
}

/// A provider owns registration independently of the name currently demanded.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct GoProviderRegistrationKey {
    context_id: i64,
    mount: SelectedResolutionMountOrdinal,
    source_role: String,
    world: Option<crate::analyzer::resolution::go_external_authority::GoBuildWorld>,
    package_id: Option<i64>,
    scope: [u8; 32],
    stage_epoch: (u64, u64),
}

pub(super) type GoContextRegistrationMemo =
    super::context_preparation::ContextRegistrationMemo<GoProviderRegistrationKey>;

#[derive(Clone)]
struct GoSourceDemand {
    mount: SelectedResolutionMountOrdinal,
    root_semantic: SemanticId,
    source_role: Option<String>,
    qualified: Option<SelectedRootPathHalf>,
}

struct GoPreparedDemandContext {
    preparation: super::go_named::GoPreparedContextKey,
    blueprint: SelectedFactOperationBlueprint,
    demand: GoDemandContext,
    completion: ResolutionCompletion,
    inventory: super::go_context::GoPackageInventoryState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GoRemoteRootExpansion {
    FollowDemandedMounts,
    CallerContextOnly,
}

pub use brokk_bifrost_resolution::operation::stage::GoForwardOperationContext;

struct GoSourceRoleEntry {
    role: String,
    preparation_proof: Option<(super::go_named::GoPreparedContextKey, bool)>,
}

/// A derived preparation key with the scope and staged epochs it was
/// derived under; see the lookup in `with_go_forward_operation_inner`.
type GoImportLookupKeyMemo = HashMap<
    SemanticId,
    (
        [u8; 32],
        (u64, u64),
        Option<super::go_named::GoPreparedContextKey>,
    ),
>;

struct GoDemandState<'a, 'store, 'input> {
    operation: &'a SelectedResolutionOperation<'store, 'input>,
    base: &'a dyn BatchResolutionFragmentSource,
    arena: &'a RefCell<ClosedRelations>,
    go_import_publications: &'a RefCell<
        HashMap<
            super::go_named::GoPreparedContextKey,
            Option<crate::analyzer::resolution::selected_context::GoRemoteImportPublication>,
        >,
    >,
    base_go_imports:
        std::sync::Arc<crate::analyzer::resolution::selected_context::GoImportPublication>,
    session: &'a ResolutionSession,
    cancellation: &'a CancellationToken,
    demand: GoDemandContext,
    caller: SelectedResolutionMountOrdinal,
    caller_role: String,
    remote_root_expansion: GoRemoteRootExpansion,
    package_mounts: HashMap<i64, Vec<SelectedResolutionMountOrdinal>>,
    package_inventories: HashSet<i64>,
    export_index:
        HashMap<SelectedResolutionMountOrdinal, HashMap<SemanticId, Vec<SelectedRootPathHalf>>>,
    source_roles: HashMap<SelectedResolutionMountOrdinal, GoSourceRoleEntry>,
    base_context_mounts: HashSet<SelectedResolutionMountOrdinal>,
    receipts: GoReceiptStore,
}

impl<'store, 'input> GoDemandState<'_, 'store, 'input> {
    fn prepare_file_context(
        &mut self,
        key: &(SelectedResolutionMountOrdinal, String),
        question: &GoSourceDemand,
    ) -> Result<LanguageContextPreparation<GoPreparedDemandContext>> {
        assert_eq!(question.mount, key.0);
        assert_eq!(question.source_role.as_deref(), Some(key.1.as_str()));
        if self.cancellation.is_cancelled() || !self.session.scope_step() {
            return Ok(LanguageContextPreparation::Cancelled(cancelled_completion()));
        }
        let record = self
            .operation
            .ready
            .inventory
            .mount_record_by_ordinal(key.0)?;
        let preparation = self.operation.go_file_preparation_key(
            self.demand.context_id,
            key.0,
            record.persisted_relative_path(),
            &key.1,
        );
        let prepared = match self.operation.go_file_import_context_with_role(
            self.demand.context_id,
            record.persisted_relative_path(),
            &key.1,
            self.cancellation,
        )? {
            GoPreparedImportContextOutcome::Ready(prepared) => *prepared,
            GoPreparedImportContextOutcome::Unavailable => {
                return Ok(LanguageContextPreparation::Unavailable(
                    ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(question.root_semantic),
                    ]),
                ));
            }
            GoPreparedImportContextOutcome::Cancelled => {
                return Ok(LanguageContextPreparation::Cancelled(cancelled_completion()));
            }
        };
        let GoPreparedImportContext {
            context,
            demand,
            blueprint: candidate,
            package_inventory,
            ..
        } = prepared;
        let completion = context.inventory_completion().clone();
        assert_eq!(
            demand.context_completions.get(&key.0),
            Some(&completion),
            "one prepared Go file context has one matching completion"
        );
        let cached = self
            .operation
            .reusable_go_blueprint_for_key(
                &preparation,
                candidate.as_ref(),
                &context,
                &package_inventory,
            )
            .map(|handle| {
                super::concrete_fact_blueprint(handle.as_ref())
                    .expect("validated Go blueprint")
                    .clone()
            });
        let (blueprint, publication_context) = if let Some(blueprint) = cached {
            let validation = context.validate_exact_mounts_in_session(
                self.operation.mount_table().mount_count(),
                &super::selected_mount_lookup(self.operation.mount_table()),
                self.cancellation,
                self.session,
            )?;
            if !matches!(
                validation,
                super::SelectedResolutionContextValidationOutcome::Ready(_)
            ) || matches!(
                self.register_blueprint(&blueprint, key.0, &key.1)?,
                ContextRegistrationOutcome::Cancelled
            ) {
                return Ok(LanguageContextPreparation::Cancelled(cancelled_completion()));
            }
            (blueprint, None)
        } else {
            let Some(blueprint) = self.operation.publish_provider_context(
                context.clone(),
                self.cancellation,
                self.session,
                |blueprint| self.register_blueprint(blueprint, key.0, &key.1),
            )?
            else {
                return Ok(LanguageContextPreparation::Cancelled(cancelled_completion()));
            };
            (blueprint, Some(context))
        };
        if self.cancellation.is_cancelled() || self.session.is_stopped() {
            return Ok(LanguageContextPreparation::Cancelled(cancelled_completion()));
        }
        if let Some(context) = publication_context {
            self.operation.record_go_published_blueprint(
                preparation.clone(),
                std::sync::Arc::new(blueprint.clone()),
                context,
                package_inventory.clone(),
            );
        }
        // Go attaches inventory completion only to roots whose binding uses
        // that file's package/import context. The adapter decides that after
        // resolving a qualified prefix.
        Ok(LanguageContextPreparation::Ready {
            data: GoPreparedDemandContext {
                preparation,
                blueprint,
                demand,
                completion,
                inventory: package_inventory,
            },
            completion: ResolutionCompletion::Complete,
        })
    }

    fn source_role_for_mount(
        &mut self,
        mount: SelectedResolutionMountOrdinal,
    ) -> Result<Option<String>> {
        if mount == self.caller {
            return Ok(None);
        }
        if let Some(entry) = self.source_roles.get(&mount) {
            return Ok(Some(entry.role.clone()));
        }
        // An ignored row identifies a point caller's production package, but
        // does not authorize remote source admission or a root certificate.
        let role = match self.operation.go_source_role_for_mount_read(
            self.demand.context_id,
            mount,
            self.cancellation,
        ) {
            Ok(role) => role.filter(|role| role != "ignored"),
            Err(super::go_world::GoReadError::Cancelled) => {
                return Err(StoreError::cancelled("Go source role read cancelled"));
            }
            Err(super::go_world::GoReadError::Store(error)) => return Err(error),
        };
        if let Some(role) = &role {
            self.source_roles.insert(
                mount,
                GoSourceRoleEntry {
                    role: role.clone(),
                    preparation_proof: None,
                },
            );
        }
        Ok(role)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn source_context_is_proven(
        &mut self,
        mount: SelectedResolutionMountOrdinal,
        role: &str,
    ) -> Result<Option<bool>> {
        let record = self
            .operation
            .ready
            .inventory
            .mount_record_by_ordinal(mount)?;
        let key = self.operation.go_file_preparation_key(
            self.demand.context_id,
            mount,
            record.persisted_relative_path(),
            role,
        );
        if let Some((authority, proven)) = &self
            .source_roles
            .get(&mount)
            .expect("preparation follows selected source-role discovery")
            .preparation_proof
            && authority == &key
        {
            return Ok(Some(*proven));
        }
        let world = self
            .operation
            .ready
            .go_definition_contexts
            .borrow()
            .active_world
            .clone();
        if let Some(world) = world.filter(|world| {
            matches!(
                world.world,
                crate::analyzer::resolution::go_external_authority::GoBuildWorld::Test { .. }
            )
        }) {
            use crate::analyzer::resolution::go_external_authority::GoDeclaringPackage;
            let (declaring, _) = go_read_or!(
                self.operation
                    .ready
                    .go_world_mount(&world, mount.get(), self.cancellation),
                None
            );
            let GoDeclaringPackage::Selected(package_id) = declaring else {
                return Ok(Some(false));
            };
            self.operation.ready.record_go_world_scope();
            let proven = world.complete_package_members(package_id).is_some();
            self.source_roles
                .get_mut(&mount)
                .expect("selected source-role entry remains live")
                .preparation_proof = Some((key, proven));
            return Ok(Some(proven));
        }
        let Some(selection) = go_read_or!(
            self.operation
                .go_context_selection(self.demand.context_id, role, self.cancellation),
            None
        ) else {
            return Ok(Some(false));
        };
        let connection = self.operation.ready.inventory.connection();
        let Some(members) =
            super::super::resolution_typed::go_members::package_member_sources_in_context(
                connection,
                selection.identity.revision,
                mount,
                selection.identity.context_id,
                self.operation
                    .ready
                    .go_active_package
                    .get()
                    .map(|(_, package, role)| (package, role)),
                record.persisted_relative_path(),
                self.cancellation,
            )?
        else {
            return Ok(None);
        };
        // Only the package of the operation's own sources has a frontier in
        // its base context. A context prepared for an uncertain sibling there
        // would close that frontier as certain, so it needs the full placement
        // proof. A foreign package reached through an import has no base paths
        // to retain: refusing its context withholds every reference that
        // routes through it, such as a member promoted through a struct
        // declared in a build-constrained file. Its prepared context carries
        // its own inventory completion onto the import route instead.
        let shares_base_package = members.iter().flatten().any(|member| {
            let member = SelectedResolutionMountOrdinal::new(
                member
                    .ordinal()
                    .expect("a mounted package member has an ordinal"),
            );
            member == self.caller || self.base_context_mounts.contains(&member)
        });
        let proven = if members.is_empty() || shares_base_package {
            let Some(proven) =
                super::super::resolution_typed::go_members::package_placement_is_proven(
                    connection,
                    &selection.identity,
                    &members,
                    self.cancellation,
                )?
            else {
                return Ok(None);
            };
            proven
        } else {
            true
        };
        self.source_roles
            .get_mut(&mount)
            .expect("selected source-role entry remains live")
            .preparation_proof = Some((key, proven));
        Ok(Some(proven))
    }

    fn has_package_reference(
        &mut self,
        mount: SelectedResolutionMountOrdinal,
        token: SemanticId,
        domain: SemanticId,
        lookup: SemanticId,
    ) -> Result<bool> {
        Ok(matches!(
            self.operation.has_package_reference(
                mount,
                token,
                domain,
                lookup,
                self.cancellation
            )?,
            super::package_context::SelectedPackageRows::Ready(true)
        ))
    }

    fn package_source_demand(
        &mut self,
        endpoint: &EndpointSignature,
    ) -> Result<Option<GoSourceDemand>> {
        let lexical = self.operation.ready.lexical_source();
        let symbols = endpoint.symbols().fixed();
        // Same-package bridges carry the source reference token, package
        // domain, and lookup as their three-symbol route. Verify all three
        // against the mount's selected package-reference rows before opening
        // that file's import context, as the JVM provider does.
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
                let mount = mount.ordinal();
                let record = self.operation.mount_table().mount_by_ordinal(mount)?;
                if record.semantic_language() == Language::Go
                    && self.has_package_reference(
                        mount,
                        token,
                        symbols[0].symbol(),
                        symbols[2].symbol(),
                    )?
                {
                    let source_role = self.source_role_for_mount(mount)?;
                    let root_semantic = endpoint
                        .symbols()
                        .fixed()
                        .first()
                        .expect("a Go same-package root has a symbol")
                        .symbol();
                    return Ok(Some(GoSourceDemand {
                        mount,
                        root_semantic,
                        source_role,
                        qualified: None,
                    }));
                }
            }
        }
        Ok(None)
    }

    /// Resolve a remote file's one-segment Go prefix in that file's context.
    /// The scheduler's base context belongs to the queried file, so it cannot
    /// answer an import name owned by a newly reached file until that file's
    /// prepared context is installed here.
    fn resolve_prefix_in_file_context(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        prefix: SemanticId,
    ) -> Result<Option<FactResolutionAnswer>> {
        if self.cancellation.is_cancelled() || !self.session.scope_step() {
            return Ok(None);
        }
        let persisted_lexical = self.operation.ready.lexical_source();
        let typed = self.operation.ready.typed_source();
        let mut answer = None;
        blueprint.with_forward_operation_in_session(
            self.base,
            &persisted_lexical,
            &typed,
            &crate::analyzer::resolution::fact_resolution::NOOP_LEXICAL_ANSWER_FINALIZER,
            self.cancellation,
            self.session,
            |operation| {
                answer = Some(operation.resolve_reference_with_metrics(
                    prefix,
                    &mut ResolutionBatchMetrics::default(),
                )?);
                Ok(())
            },
        )?;
        Ok(answer)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn package_provider_mounts(
        &mut self,
        package: i64,
    ) -> Result<Option<Vec<SelectedResolutionMountOrdinal>>> {
        if let Some(mounts) = self.package_mounts.get(&package) {
            return Ok(Some(mounts.clone()));
        }
        let connection = self.operation.ready.inventory.connection();
        let mut statement = connection.prepare_cached(NAMED_IMPORT_TARGET_MOUNTS)?;
        let mut rows = statement.query(rusqlite::params![self.demand.context_id, package])?;
        let mut mounts = Vec::new();
        while let Some(row) = rows.next()? {
            if self.cancellation.is_cancelled() || !self.session.scope_step() {
                return Ok(None);
            }
            mounts.push(SelectedResolutionMountOrdinal::new(row.get(0)?));
        }
        self.package_mounts.insert(package, mounts.clone());
        Ok(Some(mounts))
    }

    fn root_source_mount_scope(
        &mut self,
        endpoints: &[EndpointSignature],
    ) -> Result<super::demand_closure::SourceScope> {
        use super::demand_closure::SourceScope;
        if self.remote_root_expansion != GoRemoteRootExpansion::CallerContextOnly
            || !endpoints.iter().any(|endpoint| {
                endpoint.node() == BindingNodeId::universal_root()
                    && endpoint.scopes().fixed().is_empty()
            })
        {
            return Ok(SourceScope::DemandedMounts);
        }

        let mut mounts = self.base_context_mounts.clone();
        mounts.insert(self.caller);
        let packages = self
            .demand
            .import_packages
            .iter()
            .filter_map(|((source, _), package)| mounts.contains(source).then_some(*package))
            .collect::<HashSet<_>>();
        provider_scope(
            mounts,
            packages
                .into_iter()
                .map(|package| self.package_provider_mounts(package)),
        )
    }
}

pub(super) fn provider_scope(
    mut mounts: HashSet<SelectedResolutionMountOrdinal>,
    providers: impl Iterator<Item = Result<Option<Vec<SelectedResolutionMountOrdinal>>>>,
) -> Result<super::demand_closure::SourceScope> {
    use super::demand_closure::SourceScope;
    for read in providers {
        let Some(providers) = read? else {
            return Ok(SourceScope::Cancelled(cancelled_completion()));
        };
        mounts.extend(providers);
    }
    Ok(SourceScope::Mounts(mounts.into_iter().collect()))
}

impl<'store, 'input> GoDemandState<'_, 'store, 'input> {
    fn export_halves(
        &mut self,
        mount: SelectedResolutionMountOrdinal,
        demand: SemanticId,
    ) -> Result<Option<Vec<SelectedRootPathHalf>>> {
        if !self.export_index.contains_key(&mount) {
            let lexical = self.operation.ready.lexical_source();
            let identities = self.operation.ready.context_identities.clone();
            let mut by_demand = HashMap::<SemanticId, Vec<SelectedRootPathHalf>>::default();
            let mut stopped = false;
            let outcome = visit_selected_root_export_half_pages(
                &identities,
                &lexical,
                &lexical,
                Some(&[mount]),
                self.cancellation,
                &mut FactPageVisitor::new(&mut |page| {
                    for half in page {
                        if !self.session.scope_step() {
                            stopped = true;
                            return Ok(false);
                        }
                        let SelectedRootPathHalf::Export { demand, .. } = half else {
                            unreachable!("export-only visitor")
                        };
                        by_demand.entry(*demand).or_default().push((*half).clone());
                    }
                    Ok(true)
                }),
            )?;
            if stopped || !outcome.is_exhausted() {
                return Ok(None);
            }
            self.export_index.insert(mount, by_demand);
        }
        Ok(Some(
            self.export_index
                .get(&mount)
                .expect("Go provider export index was inserted")
                .get(&demand)
                .cloned()
                .unwrap_or_default(),
        ))
    }

    fn register_blueprint(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        mount: SelectedResolutionMountOrdinal,
        source_role: &str,
    ) -> Result<ContextRegistrationOutcome> {
        let (world, package_id) = go_read_or!(
            self.operation
                .go_world_witness(self.demand.context_id, mount, self.cancellation),
            ContextRegistrationOutcome::Cancelled
        );
        let key = GoProviderRegistrationKey {
            context_id: self.demand.context_id,
            mount,
            source_role: source_role.to_owned(),
            world,
            package_id,
            scope: self.operation.ready.inventory.scope_identity(),
            stage_epoch: self.operation.ready.inventory.staged_read_epoch(),
        };
        let outcome = self
            .operation
            .go_context_registrations
            .borrow_mut()
            .register(key, blueprint, |cells| {
                let outcome = self.operation.ready.register_context_cells_in_session(
                    blueprint,
                    cells,
                    self.cancellation,
                    self.session,
                )?;
                Ok(outcome)
            })?;
        Ok(outcome)
    }

    fn go_import_prefix_discharges(
        &self,
        caller: BindingFragmentId,
        completion: &ResolutionCompletion,
        import_bindings: &HashSet<SemanticId>,
    ) -> Result<Option<Vec<SemanticId>>> {
        let ResolutionCompletion::Incomplete(reasons) = completion else {
            return Ok(Some(Vec::new()));
        };
        let semantics = reasons
            .iter()
            .map(|reason| match reason {
                ResolutionIncompleteReason::UnsupportedSemantic(semantic) => Some(*semantic),
                _ => None,
            })
            .collect::<Option<Vec<_>>>();
        let Some(semantics) = semantics else {
            return Ok(Some(Vec::new()));
        };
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
        // The one-segment TypeOrValue prefix evaluator can mint operation-local
        // placeholders for its type/value interpretation of a package name.
        // A complete import binding proves that interpretation is a package.
        Ok(Some(
            if provenance.len() == owned_reasons.len()
                && semantics.iter().all(|semantic| {
                    import_bindings.contains(semantic)
                        || semantic.is_operation_local()
                        || owned_reasons.contains(semantic)
                })
            {
                semantics
            } else {
                Vec::new()
            },
        ))
    }
}

/// Go's discovery, package and evidence rules for the shared closer.
struct GoRules<'a, 'request, 'store, 'input> {
    language: &'a mut GoDemandState<'request, 'store, 'input>,
    contexts: Vec<(SelectedResolutionMountOrdinal, String)>,
    preparation: Option<super::go_named::GoPreparedContextKey>,
    prepared: HashMap<super::demand_closure::ContextId, GoPreparedDemandContext>,
}

impl GoRules<'_, '_, '_, '_> {
    /// The only selector of the demand that a terminal's provider rows read:
    /// the frame's prepared source context, or else the operation's own caller
    /// demand.
    fn terminal_demand(
        &self,
        frame: &super::demand_closure::RootFrame,
    ) -> (GoTerminalDemand, &GoDemandContext) {
        match frame.context.and_then(|key| self.prepared.get(&key)) {
            Some(prepared) => (
                GoTerminalDemand::Prepared(prepared.preparation.clone()),
                &prepared.demand,
            ),
            None => (
                GoTerminalDemand::Caller {
                    context_id: self.language.demand.context_id,
                    caller: self.language.caller,
                    preparation: self.preparation.clone(),
                },
                &self.language.demand,
            ),
        }
    }

    /// The current authority of `binder` at `source_mount` for this frame's
    /// terminal, built from the same selector as the provider rows. `None`
    /// when that demand models no import for the binder or no model authority
    /// is active, so nothing can validate.
    pub(super) fn terminal_authority(
        &self,
        frame: &super::demand_closure::RootFrame,
        source_mount: SelectedResolutionMountOrdinal,
        binder: SemanticId,
    ) -> Option<GoTerminalAuthority> {
        let (demand, context) = self.terminal_demand(frame);
        let binder_import = context
            .modeled_imports
            .get(&(source_mount, binder))?
            .clone();
        let ready = &self.language.operation.ready;
        let models = ready.model_authority()?;
        Some(GoTerminalAuthority {
            demand,
            binder_import,
            active_model_set_hash: models.active_model_set_hash().to_owned(),
            seed_authority: ready.inventory.seed_read_authority(),
        })
    }

    fn source(&self, frame: &super::demand_closure::RootFrame) -> Result<GoSourceDemand> {
        let qualified = frame.halves.first().cloned();
        let mount = if let Some(SelectedRootPathHalf::Reference { identity, .. }) = &qualified {
            self.language
                .operation
                .mount_table()
                .mount_for_fragment(identity.fragment())?
                .expect("a positioned Go source has a selected mount")
                .ordinal()
        } else {
            self.contexts[frame
                .context
                .expect("a context-only root has a certified source")
                .0]
                .0
        };
        Ok(GoSourceDemand {
            mount,
            root_semantic: frame
                .endpoint
                .symbols()
                .fixed()
                .first()
                .expect("Go source root symbol")
                .symbol(),
            source_role: frame.context.map(|key| self.contexts[key.0].1.clone()),
            qualified,
        })
    }

    fn prefix_answer<'a>(
        &self,
        frame: &'a super::demand_closure::RootFrame,
        half: super::demand_closure::HalfId,
        answers: &super::demand_closure::PrefixAnswers<'a>,
    ) -> &'a FactResolutionAnswer {
        if let Some(resolved) = frame
            .resolved_prefixes
            .iter()
            .find(|resolved| resolved.operand.source_halves.contains(&half))
        {
            return &resolved.answer;
        }
        let operand = frame
            .operands
            .iter()
            .find(|operand| operand.source_halves.contains(&half))
            .expect("every Go qualified half has a prefix operand");
        answers
            .entries
            .iter()
            .find(|entry| entry.key == operand.key)
            .expect("caller prefix operands form an exact answer bijection")
            .answer
    }

    /// Go's remote-environment prefix hook. A Go prefix can name a package
    /// in a remote source environment (a module cache or vendor tree,
    /// prepared as an overlay), and the nested evaluator resolves it inside
    /// that environment's prepared context. The shared scheduler evaluates
    /// prefixes only in the caller's environment. Moving remote environments
    /// into it needs a stable owner outside the request for dynamically
    /// prepared overlays, which the shared code does not have, so this stays
    /// a Go hook until a second language needs remote environments (#5658).
    /// The nested evaluator keeps its existing source envelope. No remote task
    /// is scheduled and no caller answer with substituted metadata is built.
    fn resolve_go_remote_environment_prefixes(
        &mut self,
        frame: &mut super::demand_closure::RootFrame,
    ) -> Result<super::demand_closure::Read<Vec<super::demand_closure::ResolvedPrefixOperand>>>
    {
        use super::demand_closure::{HalfId, PrefixOperand, Read, ResolvedPrefixOperand};
        if self.language.cancellation.is_cancelled() || !self.language.session.scope_step() {
            return Ok(Read::Cancelled(cancelled_completion()));
        }
        let Some(context) = frame.context.and_then(|key| self.prepared.get(&key)) else {
            return Ok(Read::ready(Vec::new()));
        };
        if frame.halves.is_empty() {
            return Ok(Read::Ready {
                value: Vec::new(),
                completion: context.completion.clone(),
            });
        }
        let mut resolved = Vec::<ResolvedPrefixOperand>::new();
        let mut completion = ResolutionCompletion::Complete;
        for (index, half) in frame.halves.iter().enumerate() {
            let SelectedRootPathHalf::Reference {
                prefix_reference: Some(prefix),
                route,
                ..
            } = half
            else {
                unreachable!("Go qualified demand has a positioned reference")
            };
            assert!(
                route.is_empty(),
                "Go package qualifier has exactly one prefix segment"
            );
            let key = DemandReferenceKey::caller(*prefix);
            if let Some(existing) = resolved
                .iter_mut()
                .find(|resolved| resolved.operand.key == key)
            {
                let mut halves = existing.operand.source_halves.to_vec();
                halves.push(HalfId(index));
                existing.operand.source_halves = halves.into_boxed_slice();
                continue;
            }
            let Some(answer) = self
                .language
                .resolve_prefix_in_file_context(&context.blueprint, *prefix)?
            else {
                return Ok(Read::Cancelled(cancelled_completion()));
            };
            if answer
                .completion()
                .contains_reason(ResolutionIncompleteReason::Cancelled)
            {
                return Ok(Read::Cancelled(answer.completion().clone()));
            }
            // A remote file's context completion becomes visible precisely
            // when this original binding witnesses its import package.
            let mount = self.contexts[frame.context.unwrap().0].0;
            if answer.binding().targets().iter().any(|target| {
                context
                    .demand
                    .import_packages
                    .contains_key(&(mount, *target))
            }) {
                completion = completion.combine(&context.completion);
            }
            resolved.push(ResolvedPrefixOperand {
                operand: PrefixOperand {
                    key,
                    source_halves: Box::new([HalfId(index)]),
                },
                answer,
            });
        }
        Ok(Read::Ready {
            value: resolved,
            completion,
        })
    }

    fn certify(
        &mut self,
        endpoint: &EndpointSignature,
        source: GoSourceDemand,
        halves: Vec<SelectedRootPathHalf>,
    ) -> Result<super::demand_closure::Read<super::demand_closure::Admission>> {
        use super::demand_closure::{
            Admission, BaseEligibility, ContextId, Read, RootFrame, RootSource,
        };
        let language = &self.language;
        if source.mount == language.caller && source.qualified.is_none()
            || source.mount != language.caller
                && (source.qualified.is_none()
                    && language.base_context_mounts.contains(&source.mount)
                    || language.remote_root_expansion == GoRemoteRootExpansion::CallerContextOnly
                        && !language.base_context_mounts.contains(&source.mount))
        {
            return Ok(Read::ready(Admission::BaseOwned {
                completion: ResolutionCompletion::Complete,
                base: BaseEligibility::Retain,
            }));
        }
        if source.mount != language.caller && source.source_role.is_none() {
            return Ok(Read::ready(Admission::Unavailable {
                reason: DemandRootUnavailableReason::IncompletePreparation,
                completion: ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(source.root_semantic),
                ]),
            }));
        }
        if let Some(role) = &source.source_role {
            let Some(proven) = self.language.source_context_is_proven(source.mount, role)? else {
                return Ok(Read::Cancelled(cancelled_completion()));
            };
            if !proven {
                // The selected source still owns its partial base paths. A new
                // context must not close its uncertain package frontier.
                return Ok(Read::ready(Admission::BaseOwned {
                    completion: ResolutionCompletion::Complete,
                    base: BaseEligibility::Retain,
                }));
            }
        }
        let context = source.source_role.map(|role| {
            let key = (source.mount, role);
            let index = self
                .contexts
                .iter()
                .position(|previous| previous == &key)
                .unwrap_or_else(|| {
                    self.contexts.push(key);
                    self.contexts.len() - 1
                });
            ContextId(index)
        });
        let mut frame = if let Some(half) = &source.qualified {
            let SelectedRootPathHalf::Reference {
                identity,
                token,
                demand,
                ..
            } = half
            else {
                unreachable!("Go qualified roots have reference halves")
            };
            RootFrame::positioned(
                endpoint,
                super::source_demand::SourceDemandKey {
                    fragment: identity.fragment(),
                    token: *token,
                    demand: *demand,
                },
                halves,
            )
        } else {
            RootFrame {
                query_obligations: crate::analyzer::resolution::QueryObligations::empty(),
                endpoint: endpoint.clone(),
                relation: crate::analyzer::resolution::DemandRelationKey::caller(endpoint.clone()),
                sources: Box::new([RootSource::Context(
                    context.expect("a remote context has a certified role"),
                )]),
                halves: Vec::new(),
                context: None,
                operands: Box::new([]),
                resolved_prefixes: Vec::new(),
                completion: ResolutionCompletion::Complete,
            }
        };
        frame.context = context;
        Ok(Read::ready(Admission::SourceOwned(frame)))
    }
}

struct GoPublicationCertificate<'a, 'store, 'input> {
    operation: &'a SelectedResolutionOperation<'store, 'input>,
    inventory: super::go_context::GoPackageInventoryState,
    go_import_publications: &'a RefCell<
        HashMap<
            super::go_named::GoPreparedContextKey,
            Option<crate::analyzer::resolution::selected_context::GoRemoteImportPublication>,
        >,
    >,
    key: super::go_named::GoPreparedContextKey,
    is_base_mount: bool,
    imports: crate::analyzer::resolution::selected_context::GoRemoteImportPublication,
}
impl super::demand_closure::PublicationCertificate for GoPublicationCertificate<'_, '_, '_> {
    fn publish(self) {
        // go_demand.rs:1015-1026 admits base file scopes as BaseOwned; :1423-1459 gives qualified roots Rows, not certificates.
        assert!(
            !self.is_base_mount,
            "a base Go mount cannot commit a remote file-context certificate"
        );
        self.operation
            .record_go_package_inventory_state(&self.inventory);
        let mut publications = self.go_import_publications.borrow_mut();
        match publications.entry(self.key) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(Some(self.imports));
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if entry
                    .get()
                    .as_ref()
                    .is_some_and(|previous| previous != &self.imports)
                {
                    entry.insert(None);
                }
            }
        }
    }
}

impl<'request, 'store, 'input> super::demand_closure::DemandRules
    for GoRules<'_, 'request, 'store, 'input>
{
    fn certify_external_owner(
        &self,
        reference: SemanticId,
        slot: SemanticId,
        semantic: SemanticId,
        kind: Option<crate::analyzer::semantic_model::overlay::SemanticModelSymbolKind>,
        retained: &dyn super::demand::RetainedFrame,
    ) -> Option<crate::analyzer::resolution::selected_context::ValidatedOwner> {
        let receipt = self
            .language
            .receipts
            .current((reference, slot), retained)?;
        let (frame, _, _) = retained.retained_frame_and_attempt(&receipt.relation)?;
        let half = frame.halves.get(receipt.half.0)?;
        let SelectedRootPathHalf::Reference {
            source_reference, ..
        } = half
        else {
            return None;
        };
        if *source_reference != receipt.source_node {
            return None;
        }
        let [binder] = receipt.targets.as_ref() else {
            return None;
        };
        if receipt.completion != ResolutionCompletion::Complete {
            return None;
        }
        let current = self.terminal_authority(frame, receipt.mount, *binder)?;
        let owner = self
            .language
            .operation
            .ready
            .context_identities
            .validated_external_owner(&(reference, slot, *binder), &current)?;
        (owner.semantic == semantic && kind.is_none_or(|kind| owner.declaration_kind == kind))
            .then_some(owner)
    }
    fn begin_close_attempt(&mut self, relation: &DemandRelationKey, epoch: u64) {
        self.language.receipts.begin_attempt(relation, epoch);
    }
    type Placement = ();
    type Target = ();
    type Member = ();
    type Provider = ();
    type MemberRow = ();
    type PlacementObservations =
        crate::analyzer::store::resolution_operation::demand_closure::EmptyPlacementObservations;
    type Rank = ();
    type Half<'a>
        = super::demand_closure::EmptyHalf
    where
        Self: 'a;
    type PreparationKey = super::demand_closure::ContextId;
    type Certificate = GoPublicationCertificate<'request, 'store, 'input>;

    fn prepared_publication(
        &self,
        key: &Self::PreparationKey,
    ) -> Result<SelectedFactOperationBlueprint> {
        #[cfg(any(test, feature = "test-support"))]
        GO_PUBLICATION_CALLS.with(|count| count.set(count.get() + 1));
        #[cfg(any(test, feature = "test-support"))]
        if GO_INVALIDATE_AT_PUBLICATION.with(|flag| flag.replace(false)) {
            self.language.operation.record_go_package_inventory_state(
                &super::go_context::GoPackageInventoryState {
                    complete: false,
                    fragments: [(BindingFragmentId::at_ordinal(1_000_000), false)]
                        .into_iter()
                        .collect(),
                },
            );
            GO_PUBLICATION_INVALIDATIONS.with(|count| count.set(count.get() + 1));
        }
        Ok(self
            .prepared
            .get(key)
            .expect("a promised ready Go preparation remains in GoRules")
            .blueprint
            .clone())
    }

    fn closure_policy(
        &self,
        frame: &super::demand_closure::RootFrame,
        facts: &super::demand_closure::ClosureFacts<'_>,
    ) -> Result<super::demand_closure::Read<super::demand_closure::ClosurePolicy>> {
        use super::demand_closure::{BaseEligibility, ClosurePolicy, Read};

        let mut discharges = None;
        for half in facts.halves {
            let answer = self.prefix_answer(frame, half.half, &facts.prefixes);
            let source = self.source(frame)?;
            let (_, demand) = self.terminal_demand(frame);
            let bindings: HashSet<_> = answer
                .binding()
                .targets()
                .iter()
                .filter(|target| {
                    demand
                        .import_packages
                        .contains_key(&(source.mount, **target))
                })
                .copied()
                .collect();
            if !bindings.is_empty()
                && answer.binding().completion() == &ResolutionCompletion::Complete
            {
                let SelectedRootPathHalf::Reference { identity, .. } = &frame.halves[half.half.0]
                else {
                    unreachable!("Go package prefix belongs to a reference")
                };
                let Some(retired) = self.language.go_import_prefix_discharges(
                    identity.fragment(),
                    answer.completion(),
                    &bindings,
                )?
                else {
                    return Ok(Read::Cancelled(cancelled_completion()));
                };
                // Go has one positioned source. Exact provenance comes from the
                // original answer, including operation-local prefix placeholders.
                assert_eq!(facts.halves.len(), 1);
                discharges = Some(DemandClosureDischarges::exact(retired));
            }
        }
        let preserve_record = discharges.is_some();
        let mut policy = ClosurePolicy::new(
            ResolutionCompletion::Complete,
            BaseEligibility::Retain,
            discharges.unwrap_or_default(),
            Box::new([]),
        );
        if preserve_record {
            policy.preserve_discharge_record();
        }
        Ok(Read::ready(policy))
    }

    fn raw_prefix_completion(
        &self,
        _: &EndpointSignature,
        prefix: super::demand_closure::PrefixAnswer<'_>,
    ) -> ResolutionCompletion {
        prefix.answer.binding().completion().clone()
    }

    fn derive_context(
        &mut self,
        key: super::demand_closure::ContextId,
        frame: &super::demand_closure::RootFrame,
    ) -> Result<super::demand_closure::Read<Option<SelectedResolutionContextSet>>> {
        use super::demand_closure::Read;
        let source = self.source(frame)?;
        let context_key = self.contexts[key.0].clone();
        match self.language.prepare_file_context(&context_key, &source)? {
            LanguageContextPreparation::Ready { data, completion } => {
                self.prepared.insert(key, data);
                Ok(Read::Ready {
                    value: None,
                    completion,
                })
            }
            LanguageContextPreparation::Unavailable(completion) => Ok(Read::Unavailable {
                reason: DemandRootUnavailableReason::IncompletePreparation,
                completion,
            }),
            LanguageContextPreparation::Cancelled(completion) => Ok(Read::Cancelled(completion)),
        }
    }

    fn resolve_prefix_operands(
        &mut self,
        frame: &mut super::demand_closure::RootFrame,
        _context: Option<&SelectedResolutionContextSet>,
    ) -> Result<super::demand_closure::Read<Vec<super::demand_closure::ResolvedPrefixOperand>>>
    {
        self.resolve_go_remote_environment_prefixes(frame)
    }

    fn publication_context(
        &self,
        frame: &super::demand_closure::RootFrame,
        ready: &ReadySelectedResolution<'_, '_>,
        inventory: &ResolutionCompletion,
    ) -> Result<SelectedResolutionContextSet> {
        let source = self.source(frame)?;
        let mount = self
            .language
            .operation
            .mount_table()
            .mount_by_ordinal(source.mount)?;
        let SelectedRootPathHalf::Reference { identity, .. } = &frame.halves[0] else {
            unreachable!("a Go bridge starts at its positioned reference")
        };
        assert_eq!(mount.fragment(), identity.fragment());
        SelectedResolutionContextSet::new(
            ready.context_identities.clone(),
            vec![SelectedResolutionMountContext::new(
                source.mount,
                mount.fragment(),
                Language::Go,
                Vec::new(),
                inventory.clone(),
            )?],
            self.language.operation.mount_table().mount_count(),
            &selected_mount_lookup(self.language.operation.mount_table()),
        )
    }

    fn register_publication(
        &mut self,
        frame: &super::demand_closure::RootFrame,
        _ready: &ReadySelectedResolution<'_, '_>,
        registration: &SelectedFactOperationBlueprint,
        _session: &ResolutionSession,
        _cancellation: &CancellationToken,
    ) -> Result<ContextRegistrationOutcome> {
        let source = self.source(frame)?;
        if self.language.cancellation.is_cancelled() {
            return Ok(ContextRegistrationOutcome::Cancelled);
        }
        let role = if source.mount == self.language.caller {
            self.language.caller_role.as_str()
        } else {
            source
                .source_role
                .as_deref()
                .expect("certified remote Go publication carries its source role")
        };
        self.language
            .register_blueprint(registration, source.mount, role)
    }

    fn publication(
        &self,
        key: Option<&Self::PreparationKey>,
        registration: SelectedFactOperationBlueprint,
    ) -> super::demand_closure::PublicationMaterial<Self::Certificate> {
        let Some(key) = key else {
            return super::demand_closure::PublicationMaterial {
                registration,
                certificate: None,
            };
        };
        let demand = self
            .prepared
            .get(key)
            .expect("a promised ready Go preparation remains in GoRules");
        let prep_key = &demand.preparation;
        let imports = crate::analyzer::resolution::selected_context::GoRemoteImportPublication {
            imports: std::sync::Arc::clone(registration.go_import_publication()),
            completion: demand.completion.clone(),
        };
        super::demand_closure::PublicationMaterial {
            registration,
            certificate: Some(GoPublicationCertificate {
                operation: self.language.operation,
                inventory: demand.inventory.clone(),
                go_import_publications: self.language.go_import_publications,
                key: prep_key.clone(),
                is_base_mount: self
                    .language
                    .base_context_mounts
                    .contains(&prep_key.caller_mount),
                imports,
            }),
        }
    }

    fn provider_preparation(
        &mut self,
        frame: &super::demand_closure::RootFrame,
        inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
    ) -> Result<Option<super::demand_closure::ProviderPreparation<Self::PreparationKey>>> {
        use super::demand_closure::ProviderPreparation;
        let source = self.source(frame)?;
        let prepared = frame.context.and_then(|key| self.prepared.get(&key));
        if frame.halves.is_empty() {
            assert!(inputs.is_empty(), "a file context has no prefix");
            assert!(self.preparation.is_none());
            let Some((context_id, prepared)) = frame
                .context
                .and_then(|id| self.prepared.get(&id).map(|prepared| (id, prepared)))
            else {
                return Ok(Some(ProviderPreparation::Unavailable(
                    ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(source.root_semantic),
                    ]),
                )));
            };
            return Ok(Some(ProviderPreparation::Prepared {
                completion: prepared.completion.clone(),
                key: context_id,
                endpoint_completion: None,
            }));
        }
        if source.mount != self.language.caller && prepared.is_none() {
            return Ok(Some(ProviderPreparation::Unavailable(
                ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(source.root_semantic),
                ]),
            )));
        }
        Ok(Some(ProviderPreparation::Rows {
            mount: source.mount,
        }))
    }

    fn provider_rows(
        &mut self,
        frame: &super::demand_closure::RootFrame,
        half_id: super::demand_closure::HalfId,
        source_mount: SelectedResolutionMountOrdinal,
        answers: &super::demand_closure::PrefixAnswers<'_>,
    ) -> Result<super::demand_closure::Read<super::demand_closure::ProviderRows>> {
        use super::demand_closure::{ProviderRows, Read};
        let prepared = frame.context.and_then(|key| self.prepared.get(&key));
        // Provider rows and closure policy read the terminal's demand through
        // the same selector, so a recorded owner's authority is the one used.
        let (_, selected_demand) = self.terminal_demand(frame);
        let half = &frame.halves[half_id.0];
        let SelectedRootPathHalf::Reference {
            identity,
            source_reference,
            prefix_reference: Some(_),
            demand,
            route: segments,
            ..
        } = half
        else {
            unreachable!("a Go qualified demand is a positioned reference")
        };
        assert!(
            segments.is_empty(),
            "Go package qualifier has one prefix segment"
        );
        let answer = self.prefix_answer(frame, half_id, answers);
        assert_eq!(
            answer
                .site_metadata()
                .expect("positioned Go prefix metadata")
                .namespace(),
            ResolutionNamespace::TypeOrValue
        );
        let packages = &selected_demand.import_packages;
        let package_targets: Vec<_> = answer
            .binding()
            .targets()
            .iter()
            .filter_map(|target| {
                packages
                    .get(&(source_mount, *target))
                    .map(|package| (*target, *package))
            })
            .collect();
        let binding = answer.binding().completion().clone();
        let imported = answer.binding().targets().iter().any(|binder| {
            packages.contains_key(&(source_mount, *binder))
                || selected_demand
                    .modeled_imports
                    .contains_key(&(source_mount, *binder))
                || prepared
                    .map_or(&self.language.base_go_imports, |context| {
                        context.blueprint.go_import_publication()
                    })
                    .contains_key(binder)
        });
        // A missing binder is a proved non-import only when all local import
        // names are known. An unresolved unaliased provider may use another
        // package clause than its presumed path basename.
        let retained_binding_completion = if imported {
            Some(binding.clone())
        } else if binding == ResolutionCompletion::Complete
            && !answer.binding().targets().is_empty()
        {
            // A complete declaration binding shadows any file-scope import,
            // even one whose provider has not established its package name.
            None
        } else {
            let Some(names) = selected_demand.import_name_completions.get(&source_mount) else {
                return Err(StoreError::new("Go import-name inventory is unavailable"));
            };
            (names != &ResolutionCompletion::Complete).then(|| binding.combine(names))
        };
        let context_completion = prepared
            .map(|prepared| prepared.completion.clone())
            .or_else(|| {
                self.language
                    .demand
                    .context_completions
                    .get(&source_mount)
                    .cloned()
            })
            .expect("Go qualified source has a prepared context completion");
        let Some(recipe) = super::demand_closure::export_recipe(
            &self.language.operation.ready,
            identity.fragment(),
            *demand,
            self.language.cancellation,
            self.language.session,
        )?
        else {
            return Ok(Read::Cancelled(cancelled_completion()));
        };
        let mut endpoint_completion = None;
        let import_gap_only = matches!(&binding, ResolutionCompletion::Incomplete(reasons)
            if reasons.iter().all(|reason| matches!(reason,
                ResolutionIncompleteReason::UnsupportedSemantic(id)
                    if self.language.operation.ready.context_identities.named_reason(*id)
                        .is_some_and(|(name, _)| name == super::GO_IMPORT_INCOMPLETE))));
        // A source-less qualifier names an imported package that no indexed
        // source declares: a GoTool-admitted import, or an import with no
        // source package whose binders external authority admits or whose
        // only gap is the unconfirmed import itself. A qualifier that names no
        // import, or a local declaration that shadows one, is not one. GoTool
        // package rows retain durable package IDs even without indexed source;
        // the import authority admits that tag only when the selected provider
        // has no source declarations.
        let targets = answer.binding().targets();
        let modeled = |binder: &SemanticId| {
            selected_demand
                .modeled_imports
                .get(&(source_mount, *binder))
        };
        let source_less = !targets.is_empty()
            && (targets.iter().any(|binder| {
                modeled(binder).is_some_and(|provider| {
                    matches!(
                        &provider.provenance,
                        super::go_named::GoExternalPackageProvenance::GoTool { .. }
                    )
                })
            }) || (package_targets.is_empty()
                && (import_gap_only || targets.iter().all(|binder| modeled(binder).is_some()))));
        // Only the active packs can declare a source-less package's member. They
        // are asked when the binding is complete or lacks only the import's
        // confirmation; any other binding gap keeps the answer open on its own.
        let pack_member =
            source_less && (binding == ResolutionCompletion::Complete || import_gap_only);
        let mut supplied = false;
        // Without selected models no pack can declare the name.
        let mut undeclared = self.language.operation.ready.model_authority().is_none();
        let mut selected_owner = None;
        // The import names the package. Which authority confirmed it does not
        // limit which active packs may declare the member.
        let package = if pack_member && let [binder] = targets {
            if import_gap_only {
                // An incomplete import may still identify one modeled package.
                let paths = answer
                    .projected_frontiers()
                    .iter()
                    .flat_map(|state| state.unindexed_external())
                    .filter(|frontier| frontier.member.is_none())
                    .map(|frontier| &frontier.provider_path)
                    .collect::<BTreeSet<_>>();
                paths
                    .first()
                    .filter(|_| paths.len() == 1 && frame.halves.len() == 1)
                    .map(|path| path.to_string())
            } else {
                let provider =
                    modeled(binder).expect("a complete source-less import has a modeled provider");
                Some(provider.import_path.to_string())
            }
        } else {
            None
        };
        if let Some(path) = &package
            && let Some(authority) = self.language.operation.ready.model_authority()
            && let Some(models) = authority.active_models()
        {
            // A stop keeps the import's keyed incompleteness.
            let stopped = || Read::Cancelled(binding.combine(&cancelled_completion()));
            if self.language.cancellation.is_cancelled() || !self.language.session.scope_step() {
                return Ok(stopped());
            }
            let Some(declaration) = self
                .language
                .operation
                .ready
                .typed_source()
                .read_go_package_declaration(
                    path,
                    recipe.spelling(),
                    &models.model_provider_selection(),
                    self.language.cancellation,
                )?
            else {
                return Ok(stopped());
            };
            use super::super::resolution_typed::GoPackageDeclaration;
            supplied = matches!(
                declaration,
                GoPackageDeclaration::Type(_) | GoPackageDeclaration::Function(..)
            );
            undeclared = matches!(declaration, GoPackageDeclaration::Undeclared);
            // Only a unique Type terminal establishes nominal identity, and
            // only a complete import may record a witness.
            if recipe.namespace() == ResolutionNamespace::Type
                && let GoPackageDeclaration::Type(owner) = declaration
            {
                selected_owner = Some(owner);
            }
        }
        // Witnesses wait for the provider's final completion: later export
        // reads may stop, and the combined context completion may be open.
        let mut pending_witnesses = Vec::new();
        let mut pending_receipts = Vec::new();
        let undeclared_type =
            package.filter(|_| recipe.namespace() == ResolutionNamespace::Type && undeclared);
        let type_projection = if selected_owner.is_some() || undeclared_type.is_some() {
            use crate::analyzer::resolution::{TypedFactPageVisitor, TypedFactRequest};
            use brokk_bifrost_core::analyzer::resolution_facts::BindingProjectionKind;
            let lexical = self.language.operation.ready.lexical_source();
            let classifications = lexical
                .classify_endpoint_nodes(&[*source_reference], self.language.cancellation)?;
            if self.language.cancellation.is_cancelled() {
                return Ok(Read::Cancelled(cancelled_completion()));
            }
            let reference = classifications
                .iter()
                .find(|classification| classification.node() == *source_reference)
                .and_then(|classification| classification.reference())
                .ok_or_else(|| StoreError::corrupt(format!(
                    "qualified Go reference {source_reference:?} has no semantic identity: {classifications:?}"
                )))?;
            let mut slots = Vec::new();
            let read = self
                .language
                .operation
                .ready
                .typed_source()
                .visit_binding_projection_pages_for_references(
                    TypedFactRequest::new(&[reference]),
                    self.language.cancellation,
                    &mut TypedFactPageVisitor::new(&mut |page| {
                        slots.extend(
                            page.iter()
                                .filter(|row| {
                                    matches!(
                                        row.row().kind(),
                                        BindingProjectionKind::TargetTypeIdentity
                                            | BindingProjectionKind::TargetNominalTypeIdentity
                                    )
                                })
                                .map(|row| row.row().output_slot()),
                        );
                        Ok(true)
                    }),
                )?;
            if read.is_cancelled() || self.language.cancellation.is_cancelled() {
                return Ok(Read::Cancelled(read.evidence().clone()));
            }
            // The visitor never stops early, so only cancellation ends the read
            // before it is exhausted.
            assert!(read.is_exhausted(), "{read:?}");
            Some((
                reference,
                slots,
                read.evidence() == &ResolutionCompletion::Complete,
            ))
        } else {
            None
        };
        let witnessable = !import_gap_only;
        if let Some((owner, declaration)) =
            selected_owner.map(|selected| (selected.member, selected.declaration))
            && let [binder] = answer.binding().targets()
            && let Some((reference, slots, true)) = &type_projection
            && !slots.is_empty()
        {
            use crate::analyzer::resolution::{ExternalOwnerIdentity, ExternalOwnerLanguage};
            let owner_provider = owner.provider.clone();
            let qualified_name = declaration.qualified_name.clone();
            let kind = declaration.kind;
            let identities = &self.language.operation.ready.context_identities;
            let external = identities.external_owner_semantic_for_language(
                ExternalOwnerLanguage::Go,
                &ExternalOwnerIdentity {
                    provider_id: Arc::from(owner.provider.pack_digest),
                    owner_fqn: Arc::from(declaration.qualified_name),
                },
                &self.language.operation.ready.shared_names(),
            );
            // Retaining the base must retain this import's keyed gap as
            // well as its stable nominal identity. Complete imports do
            // not add an endpoint receipt.
            if binding != ResolutionCompletion::Complete {
                endpoint_completion = Some(binding.clone());
            }
            for slot in slots {
                identities.record_jvm_external_provider_type_identity(
                    ExternalOwnerLanguage::Go,
                    *reference,
                    *slot,
                    external,
                    *binder,
                );
                // Every external-owner identity for this slot originates here.
                // The signature leaf only certifies these identities.
                if binding == ResolutionCompletion::Complete {
                    pending_receipts.push((
                        (*reference, *slot),
                        GoSelectionReceipt {
                            relation: frame.relation.clone(),
                            half: half_id,
                            mount: source_mount,
                            source_node: *source_reference,
                            targets: answer.binding().targets().to_vec().into_boxed_slice(),
                            completion: answer.binding().completion().clone(),
                            epoch: self.language.receipts.attempt_epoch(&frame.relation),
                        },
                    ));
                }
                if witnessable
                    && binding == ResolutionCompletion::Complete
                    && let Some(authority) = self.terminal_authority(frame, source_mount, *binder)
                {
                    pending_witnesses.push((
                        (*reference, *slot, *binder),
                        GoExternalTypeWitness {
                            source_node: *source_reference,
                            owner_semantic: external,
                            owner_provider: owner_provider.clone(),
                            qualified_name: qualified_name.clone(),
                            kind,
                            authority,
                        },
                    ));
                }
            }
        }
        let witness = !package_targets.is_empty();
        let mut exports = Vec::new();
        let mut matching_mounts = Vec::new();
        for (_, package) in package_targets {
            if self.language.cancellation.is_cancelled() || !self.language.session.scope_step() {
                return Ok(Read::Cancelled(cancelled_completion()));
            }
            let Some(mounts) = self.language.package_provider_mounts(package)? else {
                return Ok(Read::Cancelled(cancelled_completion()));
            };
            for mount in mounts {
                if self.language.cancellation.is_cancelled() || !self.language.session.scope_step()
                {
                    return Ok(Read::Cancelled(cancelled_completion()));
                }
                let Some(rows) = self.language.export_halves(mount, *demand)? else {
                    return Ok(Read::Cancelled(cancelled_completion()));
                };
                if !rows.is_empty() && self.language.source_role_for_mount(mount)?.is_none() {
                    if self.language.cancellation.is_cancelled() {
                        return Ok(Read::Cancelled(cancelled_completion()));
                    }
                    return Ok(Read::Unavailable {
                        reason: DemandRootUnavailableReason::MissingSourceProvenance,
                        completion: ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::UnsupportedSemantic(*demand),
                        ]),
                    });
                }
                if !rows.is_empty() && !self.language.package_inventories.contains(&package) {
                    let record = self
                        .language
                        .operation
                        .ready
                        .inventory
                        .mount_record_by_ordinal(mount)?;
                    let Some(selected) = self
                        .language
                        .operation
                        .go_package_inventory_for_selected_package(
                            self.language.demand.context_id,
                            package,
                            &record,
                            self.language.cancellation,
                        )?
                    else {
                        return Ok(Read::Cancelled(cancelled_completion()));
                    };
                    self.language
                        .operation
                        .record_go_package_inventory_state(&selected.inventory);
                    assert!(self.language.package_inventories.insert(package));
                }
                // A constrained file in this package affects only names it exports.
                if !rows.is_empty()
                    && self
                        .language
                        .operation
                        .go_is_inventory_package(self.language.demand.context_id, package)
                {
                    matching_mounts.push(mount);
                }
                exports.extend(rows);
            }
        }
        // A package without source declarations has no export rows, so an
        // empty export set proves nothing. Unless one active declaration
        // provider supplies the member, whatever its kind, the answer stays
        // open.
        let unprovided_reason = (pack_member && exports.is_empty() && !supplied)
        .then(|| {
            self.language
                .operation
                .ready
                .context_identities
                .named_unaudited_semantic(
                    CanonicalHasher::new(b"go-external-member-unprovided:v1").finish(),
                    brokk_bifrost_store_api::resolution::FrozenLabel::GoExternalMemberUnprovided,
                    "no active declaration provider supplies a unique nominal type or function for this Go package member",
                )
        });
        // The written type still has a name. This identity says who owns a
        // receiver of the type, not that the type exists or what it declares, so
        // it leaves the answer open and records no witness. Packs that disagree
        // about the name, or could not be read, name no owner.
        if unprovided_reason.is_some()
            && let Some(path) = undeclared_type
            && let [binder] = answer.binding().targets()
            && let Some((reference, slots, true)) = &type_projection
        {
            use crate::analyzer::resolution::{ExternalOwnerIdentity, ExternalOwnerLanguage};
            let identities = &self.language.operation.ready.context_identities;
            let external = identities.external_owner_semantic_for_language(
                ExternalOwnerLanguage::Go,
                &ExternalOwnerIdentity {
                    provider_id: Arc::from(ExternalOwnerIdentity::UNINDEXED_IMPORT_PROVIDER),
                    owner_fqn: Arc::from(format!("{path}.{}", recipe.spelling())),
                },
                &self.language.operation.ready.shared_names(),
            );
            for slot in slots {
                identities.record_jvm_external_provider_type_identity(
                    ExternalOwnerLanguage::Go,
                    *reference,
                    *slot,
                    external,
                    *binder,
                );
            }
        }
        let completion = if let Some(reason) = unprovided_reason {
            binding.combine(&ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(reason),
            ]))
        } else if exports.is_empty() {
            binding.clone()
        } else {
            let Some(gaps) = self.language.operation.go_candidate_gaps(
                self.language.demand.context_id,
                &matching_mounts,
                self.language.cancellation,
            )?
            else {
                return Ok(Read::Cancelled(cancelled_completion()));
            };
            if gaps.is_empty() {
                binding.combine(&context_completion)
            } else {
                let completions = [&binding, &context_completion]
                    .into_iter()
                    .chain(matching_mounts.iter().filter_map(|mount| gaps.get(mount)));
                let Some(combined) =
                    ResolutionCompletion::combine_all_with_poll(completions, &mut || {
                        self.language.cancellation.is_cancelled()
                    })
                else {
                    return Ok(Read::Cancelled(cancelled_completion()));
                };
                combined
            }
        };
        // Retain the actual import's obligation, or the inability to exclude
        // an import with an unknown local name. Proved non-imports keep the
        // base's existing discharge policy; provisional gaps do not key them.
        let completion = if exports.is_empty()
            && let Some(binding) = retained_binding_completion
        {
            let completion = completion.combine(&binding);
            if completion != ResolutionCompletion::Complete {
                endpoint_completion = Some(completion.clone());
            }
            completion
        } else {
            completion
        };
        #[cfg(any(test, feature = "test-support"))]
        if unprovided_reason.is_some()
            && let Some(records) = GO_UNPROVIDED_MEMBER_PROBE.lock().unwrap().as_mut()
        {
            let carries = |completion: &ResolutionCompletion| {
                unprovided_reason.is_some_and(|reason| {
                    matches!(completion, ResolutionCompletion::Incomplete(reasons)
                        if reasons.contains(&ResolutionIncompleteReason::UnsupportedSemantic(reason)))
                })
            };
            // A retained base answers later reads from its keyed endpoint
            // evidence, so the reason must reach both carriers.
            let has_reason =
                carries(&completion) && endpoint_completion.as_ref().is_some_and(carries);
            records.push((
                format!(
                    "{} {:?}: {completion:?}",
                    recipe.spelling(),
                    recipe.namespace()
                ),
                has_reason,
            ));
        }
        if completion == ResolutionCompletion::Complete {
            for (key, receipt) in pending_receipts {
                self.language.receipts.record(key, receipt);
            }
            let identities = &self.language.operation.ready.context_identities;
            for ((reference, slot, binder), witness) in pending_witnesses {
                identities.record_go_external_type_witness(reference, slot, binder, witness);
            }
        }
        Ok(Read::ready(ProviderRows {
            endpoint_completion,
            language: Language::Go,
            exports,
            recipe,
            binding,
            context_completion,
            witness,
            completion,
        }))
    }

    fn admit_endpoint(
        &mut self,
        endpoint: &EndpointSignature,
        retained_completion: Option<&ResolutionCompletion>,
        _reads: &dyn super::demand_closure::PollDemandReads,
    ) -> Result<super::demand_closure::Read<super::demand_closure::EndpointAdmission>> {
        use super::demand_closure::{EndpointAdmission, Read};

        let language = &self.language;
        if let Some(completion) = retained_completion {
            return Ok(Read::ready(EndpointAdmission::Ready(completion.clone())));
        }
        let local = endpoint.node() != BindingNodeId::universal_root()
            && endpoint.node().ordinal().is_none_or(|ordinal| {
                let mount = SelectedResolutionMountOrdinal::new(ordinal);
                mount == language.caller
                    || language.base_context_mounts.contains(&mount)
                    || language.remote_root_expansion == GoRemoteRootExpansion::CallerContextOnly
            });
        if local {
            return Ok(Read::ready(EndpointAdmission::Ready(
                ResolutionCompletion::Complete,
            )));
        }
        if endpoint.node() == BindingNodeId::universal_root()
            && endpoint.symbols().fixed().is_empty()
        {
            return Ok(Read::ready(EndpointAdmission::Context(
                super::demand_closure::Admission::BaseOwned {
                    completion: ResolutionCompletion::Complete,
                    base: super::demand_closure::BaseEligibility::Retain,
                },
            )));
        }
        Ok(Read::ready(EndpointAdmission::Discover))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn discovery_scope(
        &mut self,
        endpoint: &EndpointSignature,
    ) -> Result<super::demand_closure::SourceScope> {
        use super::demand_closure::SourceScope;
        let mut mounts = match self
            .language
            .root_source_mount_scope(std::slice::from_ref(endpoint))?
        {
            SourceScope::Mounts(mounts) => mounts.into_vec(),
            scope => return Ok(scope),
        };
        if self.language.cancellation.is_cancelled() || self.language.session.is_stopped() {
            return Ok(SourceScope::Cancelled(cancelled_completion()));
        }
        // External tests are separate selected units in the same package
        // directory. A reverse bound includes both roles without conflating
        // their context identities or inferring a package from its spelling.
        let connection = self.language.operation.ready.inventory.connection();
        let mut statement = connection.prepare_cached(&GO_INTERVAL_DISCOVERY_SCOPE_0_SQL)?;
        // Add role peers only for the admitted base contexts.
        let encoded = serde_json::json!(
            self.language
                .base_context_mounts
                .iter()
                .chain(std::iter::once(&self.language.caller))
                .map(|mount| mount.get())
                .collect::<Vec<_>>()
        )
        .to_string();
        let mut rows =
            statement.query(rusqlite::params![self.language.demand.context_id, encoded])?;
        while let Some(row) = rows.next()? {
            if self.language.cancellation.is_cancelled() || !self.language.session.scope_step() {
                return Ok(SourceScope::Cancelled(cancelled_completion()));
            }
            mounts.push(SelectedResolutionMountOrdinal::new(row.get(0)?));
        }
        mounts.sort_unstable();
        mounts.dedup();
        Ok(SourceScope::Mounts(mounts.into_boxed_slice()))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn describe_source(
        &mut self,
        endpoint: &EndpointSignature,
        _source: Option<super::source_demand::SourceDemandKey>,
        halves: Vec<SelectedRootPathHalf>,
        _completion: ResolutionCompletion,
    ) -> Result<super::demand_closure::Read<super::demand_closure::Admission>> {
        use super::demand_closure::{Admission, BaseEligibility, Read};
        if endpoint.node() != BindingNodeId::universal_root() {
            // A mounted endpoint proves the file, but selected import and role
            // rows must still certify its context. This read does not evaluate.
            let mount = SelectedResolutionMountOrdinal::new(
                endpoint
                    .node()
                    .ordinal()
                    .expect("unmounted endpoints were admitted without discovery"),
            );
            let language = &mut self.language;
            let record = language.operation.mount_table().mount_by_ordinal(mount)?;
            if record.semantic_language() == Language::Go {
                let local_key = endpoint.node().local_key().expect("mounted file scope key");
                let imports: bool = language.operation.ready.inventory.connection().prepare_cached("SELECT EXISTS(
                       SELECT 1 FROM temp.selected_resolution_mounts mounted
                       JOIN main.resolution_go_package_imports imports ON imports.blob_id=mounted.blob_id
                       WHERE mounted.mount_ordinal=?1 AND imports.file_scope_key=?2 AND imports.kind='named'
                       UNION ALL
                       SELECT 1 FROM temp.selected_resolution_stage_go_package_imports
                       WHERE host_ordinal=?1 AND file_scope_key=?3 AND kind='named')")?.query_row(
                    rusqlite::params![mount.get(), local_key, crate::analyzer::store::resolution_stage::codec::encode_node(endpoint.node())], |row| row.get(0),
                )?;
                if let Some(symbol) = endpoint.symbols().fixed().first().filter(|_| imports) {
                    let source_role = language.source_role_for_mount(mount)?;
                    return self.certify(
                        endpoint,
                        GoSourceDemand {
                            mount,
                            root_semantic: symbol.symbol(),
                            source_role,
                            qualified: None,
                        },
                        Vec::new(),
                    );
                }
            }
        } else {
            for half in &halves {
                if let SelectedRootPathHalf::Reference {
                    identity,
                    prefix_reference,
                    ..
                } = half
                    && let Some(mount) = self
                        .language
                        .operation
                        .mount_table()
                        .mount_for_fragment(identity.fragment())?
                        .filter(|mount| mount.semantic_language() == Language::Go)
                {
                    let source_role = self.language.source_role_for_mount(mount.ordinal())?;
                    let source = GoSourceDemand {
                        mount: mount.ordinal(),
                        root_semantic: endpoint
                            .symbols()
                            .fixed()
                            .first()
                            .expect("Go root symbol")
                            .symbol(),
                        source_role,
                        qualified: prefix_reference.is_some().then(|| half.clone()),
                    };
                    return self.certify(endpoint, source, halves);
                }
            }
            if let Some(source) = self.language.package_source_demand(endpoint)? {
                return self.certify(endpoint, source, Vec::new());
            }
        }
        Ok(Read::ready(Admission::BaseOwned {
            completion: ResolutionCompletion::Complete,
            base: BaseEligibility::Retain,
        }))
    }
}

impl SelectedResolutionOperation<'_, '_> {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_resolve_reference_in_caller_for_test(
        &self,
        context_id: i64,
        caller_path: &str,
        start: usize,
        end: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<SemanticId>>> {
        let Some(reference) = self.go_point_reference_at(caller_path, start, end, cancellation)?
        else {
            return Ok(None);
        };
        let GoPreparedImportContextOutcome::Ready(prepared) =
            self.go_file_import_context(context_id, caller_path, cancellation)?
        else {
            return Ok(None);
        };
        let SelectedResolutionContextValidationOutcome::Ready(context) = self.prepare_context(
            prepared.context,
            cancellation,
            &SelectedResolutionContextMetrics,
        )?
        else {
            return Ok(None);
        };
        let ConcreteFactOperationBlueprintConstruction::Ready(blueprint) =
            self.ready.collect_blueprint(context, cancellation)?
        else {
            return Ok(None);
        };
        let lexical = self.ready.lexical_source();
        let typed = self.ready.typed_source();
        let session = ResolutionSession::unbounded();
        self.with_go_forward_operation(
            GoForwardOperationContext {
                blueprint: &blueprint,
                demand: prepared.demand,
                caller_path,
                lexical: &lexical,
                typed: &typed,
                cancellation,
                session: &session,
            },
            None,
            |forward| {
                Ok(Some(
                    forward
                        .resolve_reference_with_metrics(
                            reference,
                            &mut ResolutionBatchMetrics::default(),
                        )?
                        .binding()
                        .targets()
                        .to_vec(),
                ))
            },
        )
        .map(|flow| flow.continue_value().flatten())
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_prepare_provider_for_test(
        &self,
        context_id: i64,
        caller_path: &str,
        provider_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<i64>> {
        let caller = self
            .mount_table()
            .mount_for_path("go", caller_path)?
            .expect("caller")
            .ordinal();
        let provider = self
            .mount_table()
            .mount_for_path("go", provider_path)?
            .expect("provider")
            .ordinal();
        let Some(role) = go_read_or!(
            self.go_source_role_for_mount_read(context_id, provider, cancellation),
            None
        ) else {
            return Ok(None);
        };
        let session = ResolutionSession::unbounded();
        let arena = RefCell::new(ClosedRelations::default());
        let publications = RefCell::new(HashMap::default());
        let paths = self.ready.lexical_source();
        let mut language = GoDemandState {
            operation: self,
            base: &paths,
            arena: &arena,
            go_import_publications: &publications,
            base_go_imports: Default::default(),
            session: &session,
            cancellation,
            demand: GoDemandContext {
                context_id,
                world: None,
                caller_package_id: None,
                import_packages: HashMap::default(),
                context_completions: HashMap::default(),
                import_name_completions: HashMap::default(),
                modeled_imports: HashMap::default(),
            },
            caller,
            caller_role: "go".to_owned(),
            remote_root_expansion: GoRemoteRootExpansion::CallerContextOnly,
            package_mounts: HashMap::default(),
            package_inventories: HashSet::default(),
            export_index: HashMap::default(),
            source_roles: HashMap::default(),
            base_context_mounts: HashSet::default(),
            receipts: GoReceiptStore::default(),
        };
        let question = GoSourceDemand {
            mount: provider,
            root_semantic: SemanticId::for_test(b"go-blueprint-provider"),
            source_role: Some(role.clone()),
            qualified: None,
        };
        Ok(
            match language.prepare_file_context(&(provider, role), &question)? {
                LanguageContextPreparation::Ready { data, .. } => {
                    Some(data.blueprint.context_token().get())
                }
                LanguageContextPreparation::Cancelled(_)
                | LanguageContextPreparation::Unavailable(_) => None,
            },
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn assert_go_demand_deadline_at_preparation_boundary_for_test(
        &self,
        context_id: i64,
        caller_path: &str,
    ) -> Result<()> {
        let caller = self
            .mount_table()
            .mount_for_path("go", caller_path)?
            .unwrap()
            .ordinal();
        let role = self
            .go_source_role_for_mount_read(context_id, caller, &CancellationToken::new())
            .expect("live test source-role read")
            .unwrap();
        let preparation = self.go_file_preparation_key(context_id, caller, caller_path, &role);
        assert!(self.go_prepared_contexts.get(&preparation).is_none());
        // The first soft-deadline observation is the request memo's final
        // admission check. Hard cancellation stays false throughout this demand.
        let cancellation = CancellationToken::soft_deadline_after_checks_for_test(1);
        let session = ResolutionSession::unbounded();
        let arena = RefCell::new(ClosedRelations::default());
        let go_import_publications = RefCell::new(HashMap::default());
        let paths = self.ready.lexical_source();
        let mut language = GoDemandState {
            operation: self,
            base: &paths,
            arena: &arena,
            go_import_publications: &go_import_publications,
            base_go_imports: Default::default(),
            session: &session,
            cancellation: &cancellation,
            demand: GoDemandContext {
                context_id,
                world: None,
                caller_package_id: None,
                import_packages: HashMap::default(),
                context_completions: HashMap::default(),
                import_name_completions: HashMap::default(),
                modeled_imports: HashMap::default(),
            },
            caller,
            caller_role: "go".to_owned(),
            remote_root_expansion: GoRemoteRootExpansion::CallerContextOnly,
            package_mounts: HashMap::default(),
            package_inventories: HashSet::default(),
            export_index: HashMap::default(),
            source_roles: HashMap::default(),
            base_context_mounts: HashSet::default(),
            receipts: GoReceiptStore::default(),
        };
        let question = GoSourceDemand {
            mount: caller,
            root_semantic: SemanticId::for_test(b"11234-go-deadline-at-admission"),
            source_role: Some(role.clone()),
            qualified: None,
        };
        let result = language.prepare_file_context(&(caller, role), &question)?;
        assert!(
            matches!(result, LanguageContextPreparation::Cancelled(_)),
            "an unadmitted Go preparation cannot promise Ready"
        );
        assert!(!cancellation.is_cancelled());
        assert!(cancellation.soft_deadline_passed());
        assert!(self.go_prepared_contexts.get(&preparation).is_none());
        Ok(())
    }

    #[doc(hidden)]
    pub fn stage_go_reference_batches(
        &self,
        context: GoForwardOperationContext<'_>,
        maximum_batch_size: usize,
        stager: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary> {
        let mut staged_batches = 0usize;
        let mut staged_references = 0usize;
        let mut staged_completion = ResolutionCompletion::Complete;
        let mut completed_summary: Option<FactResolutionBatchSummary> = None;
        match self.with_go_forward_operation(context, None, |operation| {
            let staged =
                operation.stage_all_reference_batches(maximum_batch_size, &mut |batch| {
                    stager(batch)?;
                    staged_references = staged_references
                        .checked_add(batch.answers().len())
                        .expect("staged reference count must fit usize");
                    staged_batches = staged_batches
                        .checked_add(1)
                        .expect("staged batch count must fit usize");
                    staged_completion = staged_completion.combine(batch.completion());
                    Ok(())
                })?;
            completed_summary = Some(staged.clone());
            Ok(staged)
        })? {
            std::ops::ControlFlow::Continue(summary) => Ok(summary),
            std::ops::ControlFlow::Break(GoForwardStop::Cancelled(completion)) => {
                if let Some(mut staged) = completed_summary {
                    staged.include_completion(&completion);
                    staged.reference_enumeration_completion =
                        staged.reference_enumeration_completion.combine(&completion);
                    return Ok(staged);
                }
                let mut summary = FactResolutionBatchSummary::empty();
                summary.batch_count = staged_batches;
                summary.reference_count = staged_references;
                summary.completion = staged_completion.combine(&completion);
                summary.reference_enumeration_completion = completion;
                Ok(summary)
            }
            std::ops::ControlFlow::Break(GoForwardStop::Unavailable) => {
                let reason = self.ready.context_identities.named_unaudited_semantic(
                    CanonicalHasher::new(b"21396-go-forward-admission-unavailable").finish(),
                    brokk_bifrost_store_api::resolution::FrozenLabel::GoFileBuildSelectionUnavailable,
                    "Go forward admission unavailable",
                );
                let incomplete = ResolutionCompletion::incomplete([
                    crate::analyzer::resolution::ResolutionIncompleteReason::UnsupportedSemantic(
                        reason,
                    ),
                ]);
                let mut summary = FactResolutionBatchSummary::empty();
                summary.completion = incomplete.clone();
                summary.reference_enumeration_completion = incomplete;
                Ok(summary)
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn assert_go_settled_readmission_for_test(
        &self,
        demand: GoDemandContext,
        caller_path: &str,
    ) -> Result<()> {
        use super::demand::{DemandLanguage, LanguageClosure};
        use super::demand_closure::{SharedDemand, discover_root};
        use crate::analyzer::resolution::{ResolutionIncompleteReason, StackPattern};
        let cancellation = CancellationToken::new();
        let session = ResolutionSession::unbounded();
        let arena = RefCell::new(ClosedRelations::default());
        let go_import_publications = RefCell::new(HashMap::default());
        let paths = self.ready.lexical_source();
        let caller = self
            .mount_table()
            .mount_for_path("go", caller_path)?
            .unwrap()
            .ordinal();
        let reason = self.ready.context_identities.named_unaudited_semantic(
            CanonicalHasher::new(b"7868-go-settled-readmission").finish(),
            brokk_bifrost_store_api::resolution::FrozenLabel::Issue7868GoSettledReadmission,
            "unavailable Go root",
        );
        let completion =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                reason,
            )]);
        let endpoint = EndpointSignature::new(
            BindingNodeId::universal_root(),
            StackPattern::closed([]),
            StackPattern::closed([]),
        );
        let mut language = GoDemandState {
            operation: self,
            base: &paths,
            arena: &arena,
            go_import_publications: &go_import_publications,
            base_go_imports: Default::default(),
            session: &session,
            cancellation: &cancellation,
            demand,
            caller,
            caller_role: "go".to_owned(),
            remote_root_expansion: GoRemoteRootExpansion::CallerContextOnly,
            package_mounts: HashMap::default(),
            package_inventories: HashSet::default(),
            export_index: HashMap::default(),
            source_roles: HashMap::default(),
            base_context_mounts: HashSet::default(),
            receipts: GoReceiptStore::default(),
        };
        let mut shared = SharedDemand {
            source_closures: HashMap::default(),
            rules: GoRules {
                language: &mut language,
                contexts: Vec::new(),
                preparation: None,
                prepared: HashMap::default(),
            },
            arena: &arena,
            paths: &paths,
            ready: &self.ready,
            projection_memo: None,
            base: &paths,
            session: &session,
            cancellation: &cancellation,
            completion: &ResolutionCompletion::Complete,
        };
        shared.finalize_closure(&endpoint, LanguageClosure::settled(completion.clone()))?;
        assert_eq!(
            arena
                .borrow()
                .registered_endpoint(&endpoint)
                .unwrap()
                .completion,
            completion
        );
        let LanguageRootDiscovery::AlreadyReady {
            completion: admitted,
        } = discover_root(
            &mut shared,
            &endpoint,
            &super::demand_closure::UnusedDemandReads,
        )?
        else {
            panic!("settled endpoint is readable")
        };
        assert_eq!(
            admitted, completion,
            "Go readmission retains settled reasons"
        );
        Ok(())
    }

    #[doc(hidden)]
    pub fn with_go_forward_operation<T>(
        &self,
        context: GoForwardOperationContext<'_>,
        artifacts: Option<&mut crate::analyzer::resolution::ForwardCandidateArtifactCache>,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<std::ops::ControlFlow<GoForwardStop, T>> {
        self.with_go_forward_operation_inner(
            context,
            artifacts,
            GoRemoteRootExpansion::FollowDemandedMounts,
            run,
        )
    }

    pub(super) fn with_go_reverse_confirmation_operation<T>(
        &self,
        context: GoForwardOperationContext<'_>,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<std::ops::ControlFlow<GoForwardStop, T>> {
        self.with_go_forward_operation_inner(
            context,
            None,
            GoRemoteRootExpansion::CallerContextOnly,
            run,
        )
    }

    fn with_go_forward_operation_inner<T>(
        &self,
        context: GoForwardOperationContext<'_>,
        artifacts: Option<&mut crate::analyzer::resolution::ForwardCandidateArtifactCache>,
        remote_root_expansion: GoRemoteRootExpansion,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<std::ops::ControlFlow<GoForwardStop, T>> {
        let effective = self.go_effective_cancellation(context.cancellation);
        if effective.is_cancelled() {
            return Ok(std::ops::ControlFlow::Break(GoForwardStop::Cancelled(
                crate::analyzer::resolution::cancelled_completion(),
            )));
        }
        let GoForwardOperationContext {
            blueprint,
            demand,
            caller_path,
            lexical,
            typed,
            session,
            ..
        } = context;
        let context = GoForwardOperationContext {
            blueprint,
            demand,
            caller_path,
            lexical,
            typed,
            session,
            cancellation: &effective,
        };
        self.with_go_forward_operation_inner_effective(
            context,
            artifacts,
            remote_root_expansion,
            run,
        )
    }

    pub(super) fn with_go_forward_operation_effective<T>(
        &self,
        context: GoForwardOperationContext<'_>,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<std::ops::ControlFlow<GoForwardStop, T>> {
        self.with_go_forward_operation_inner_effective(
            context,
            None,
            GoRemoteRootExpansion::FollowDemandedMounts,
            run,
        )
    }

    pub(super) fn with_go_reverse_confirmation_operation_effective<T>(
        &self,
        context: GoForwardOperationContext<'_>,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<std::ops::ControlFlow<GoForwardStop, T>> {
        self.with_go_forward_operation_inner_effective(
            context,
            None,
            GoRemoteRootExpansion::CallerContextOnly,
            run,
        )
    }

    fn with_go_forward_operation_inner_effective<T>(
        &self,
        mut context: GoForwardOperationContext<'_>,
        artifacts: Option<&mut crate::analyzer::resolution::ForwardCandidateArtifactCache>,
        remote_root_expansion: GoRemoteRootExpansion,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<std::ops::ControlFlow<GoForwardStop, T>> {
        let effective = context.cancellation;
        if effective.is_cancelled() {
            return Ok(std::ops::ControlFlow::Break(GoForwardStop::Cancelled(
                crate::analyzer::resolution::cancelled_completion(),
            )));
        }
        let Some(caller) = go_read_or!(
            self.go_mount_for_path(context.caller_path, effective),
            std::ops::ControlFlow::Break(GoForwardStop::Cancelled(cancelled_completion()))
        ) else {
            return Ok(std::ops::ControlFlow::Break(GoForwardStop::Unavailable));
        };
        assert_eq!(caller.semantic_language(), Language::Go);
        let paths = self.ready.lexical_source();
        let base = super::concrete_fact_blueprint(context.blueprint)?.path_fragment_source(
            context.lexical,
            &paths,
            Some(context.session),
        );
        let arena = RefCell::new(ClosedRelations::default());
        let go_import_publications = RefCell::new(HashMap::default());
        // Derived preparation keys, tagged with the scope and staged epochs
        // they were derived under. Both can advance while this operation
        // runs (stage commits, scope narrowing), and the key embeds them,
        // so an entry is reused only while both are unchanged. The
        // publication value itself is never memoized: it is read from
        // go_import_publications on every lookup, so certificates published
        // later in the request are still seen.
        let go_import_lookup_keys: RefCell<GoImportLookupKeyMemo> =
            RefCell::new(HashMap::default());
        let context_id = context.demand.context_id;
        let base_mounts = context
            .demand
            .context_completions
            .keys()
            .copied()
            .collect::<HashSet<_>>();
        let lookup = |definition: SemanticId| {
            if context.cancellation.is_cancelled() {
                return Err(StoreError::cancelled("Go forward lookup cancelled"));
            }
            let Some(ordinal) = definition.ordinal() else {
                return Ok(None);
            };
            let mount = SelectedResolutionMountOrdinal::new(ordinal);
            if base_mounts.contains(&mount) {
                return Ok(None);
            }
            let derivation = (
                self.ready.inventory.scope_identity(),
                self.ready.inventory.staged_read_epoch(),
            );
            let key = {
                let cached = go_import_lookup_keys
                    .borrow()
                    .get(&definition)
                    .filter(|(scope, epoch, _)| (*scope, *epoch) == derivation)
                    .map(|(_, _, key)| key.clone());
                match cached {
                    Some(key) => key,
                    None => {
                        let derived: Option<super::go_named::GoPreparedContextKey> =
                            (|| -> Result<Option<super::go_named::GoPreparedContextKey>> {
                                let Some(role) = (match self.go_source_role_for_mount_read(
                                    context_id,
                                    mount,
                                    context.cancellation,
                                ) {
                                    Ok(role) => role,
                                    Err(super::go_world::GoReadError::Cancelled) => {
                                        return Err(StoreError::cancelled("Go lookup cancelled"));
                                    }
                                    Err(super::go_world::GoReadError::Store(error)) => {
                                        return Err(error);
                                    }
                                }) else {
                                    return Ok(None);
                                };
                                let record = self.ready.inventory.mount_record_by_ordinal(mount)?;
                                Ok(Some(self.go_file_preparation_key(
                                    context_id,
                                    mount,
                                    record.persisted_relative_path(),
                                    &role,
                                )))
                            })()?;
                        if context.cancellation.is_cancelled() {
                            return Err(StoreError::cancelled("Go forward lookup cancelled"));
                        }
                        go_import_lookup_keys
                            .borrow_mut()
                            .insert(definition, (derivation.0, derivation.1, derived.clone()));
                        derived
                    }
                }
            };
            let Some(key) = key else {
                return Ok(None);
            };
            Ok(go_import_publications.borrow().get(&key).cloned().flatten())
        };
        let caller_record = self
            .ready
            .inventory
            .mount_record_by_ordinal(caller.ordinal())?;
        let Some(caller_version) = go_read_or!(
            self.ready.go_placement_version(&caller_record, effective),
            std::ops::ControlFlow::Break(GoForwardStop::Cancelled(cancelled_completion()))
        ) else {
            return Ok(std::ops::ControlFlow::Break(GoForwardStop::Unavailable));
        };
        let existing_world = self
            .ready
            .go_definition_contexts
            .borrow()
            .active_world
            .clone();
        let caller_role = go_read_or!(
            self.go_source_role_for_mount_read(
                context.demand.context_id,
                caller.ordinal(),
                context.cancellation,
            ),
            std::ops::ControlFlow::Break(GoForwardStop::Cancelled(
                crate::analyzer::resolution::cancelled_completion()
            ))
        );
        let admission = if let Some(role) = caller_role.as_deref() {
            self.go_caller_admission(
                context.demand.context_id,
                caller.ordinal(),
                caller_version,
                role,
                context.cancellation,
            )?
        } else {
            super::go_named::GoCallerAdmission::Unavailable
        };
        let static_role = match caller_role.as_deref() {
            Some("go") => Some("go"),
            Some("cgo") => Some("cgo"),
            Some("test") => Some("test"),
            Some("xtest") => Some("xtest"),
            _ => None,
        };
        let (caller_package, selected_world, partial) = match admission {
            super::go_named::GoCallerAdmission::Placed {
                package_id,
                selection,
                ..
            } => (Some((package_id, static_role)), Some(selection), false),
            super::go_named::GoCallerAdmission::PartialInventoryTest { package_id }
            | super::go_named::GoCallerAdmission::IgnoredCaller { package_id } => {
                (Some((package_id, static_role)), None, true)
            }
            super::go_named::GoCallerAdmission::Unavailable => {
                return Ok(std::ops::ControlFlow::Break(GoForwardStop::Unavailable));
            }
            super::go_named::GoCallerAdmission::Cancelled => {
                return Ok(std::ops::ControlFlow::Break(GoForwardStop::Cancelled(
                    crate::analyzer::resolution::cancelled_completion(),
                )));
            }
        };
        if effective.is_cancelled() {
            return Ok(std::ops::ControlFlow::Break(GoForwardStop::Cancelled(
                crate::analyzer::resolution::cancelled_completion(),
            )));
        }
        context.demand.world = selected_world.as_ref().map(|world| world.world);
        context.demand.caller_package_id = selected_world
            .as_ref()
            .and(caller_package.map(|(package, _)| package));
        let _partial_guard = partial.then(|| {
            self.enter_go_partial_inventory_scope(
                context.demand.context_id,
                caller_package.expect("partial caller has package").0,
                caller.ordinal(),
            )
        });
        let _world_guard = if existing_world.is_none() {
            selected_world.map(|world| self.enter_go_world(world))
        } else {
            None
        };
        struct ActivePackageGuard<'a> {
            slot: &'a std::cell::Cell<Option<(i64, i64, Option<&'static str>)>>,
            previous: Option<(i64, i64, Option<&'static str>)>,
        }
        impl Drop for ActivePackageGuard<'_> {
            fn drop(&mut self) {
                self.slot.set(self.previous);
            }
        }
        let _active_package = ActivePackageGuard {
            slot: &self.ready.go_active_package,
            previous: self.ready.go_active_package.replace(
                caller_package.map(|(package, role)| (context.demand.context_id, package, role)),
            ),
        };
        let source = ClosedForwardSource::new(
            &base,
            &paths,
            &arena,
            context.session,
            crate::analyzer::resolution::CALLER_ENVIRONMENT,
        )
        .with_go_import_lookup(&lookup)
        .with_package_inventory_rows(
            &self.ready.go_package_inventory_complete,
            &self.ready.go_package_inventory_fragments,
        );
        let base_context_mounts = context.demand.context_completions.keys().copied().collect();
        let mut language = GoDemandState {
            operation: self,
            base: context.lexical,
            arena: &arena,
            go_import_publications: &go_import_publications,
            base_go_imports: std::sync::Arc::clone(
                super::concrete_fact_blueprint(context.blueprint)?.go_import_publication(),
            ),
            session: context.session,
            cancellation: context.cancellation,
            demand: context.demand,
            caller: caller.ordinal(),
            caller_role: caller_role.expect("admitted Go caller has a role"),
            remote_root_expansion,
            package_mounts: HashMap::default(),
            package_inventories: HashSet::default(),
            export_index: HashMap::default(),
            source_roles: HashMap::default(),
            base_context_mounts,
            receipts: GoReceiptStore::default(),
        };
        // The caller-file artifact cache has no build-world key. Keep its
        // existing production reuse, but never admit test or unknown worlds.
        let artifacts = if matches!(
            language.demand.world,
            Some(crate::analyzer::resolution::go_external_authority::GoBuildWorld::Production)
        ) {
            artifacts
        } else {
            None
        };
        let blueprint = super::concrete_fact_blueprint(context.blueprint)?;
        let mut result = None;
        let stopped = context
            .session
            .with_call_cancellation(effective, || {
                result = Some(self.with_shared_forward_operation(
                    GoRules {
                        language: &mut language,
                        contexts: Vec::new(),
                        preparation: None,
                        prepared: HashMap::default(),
                    },
                    &arena,
                    &paths,
                    &source,
                    blueprint,
                    context.lexical,
                    context.typed,
                    &crate::analyzer::resolution::fact_resolution::NOOP_LEXICAL_ANSWER_FINALIZER,
                    None,
                    context.cancellation,
                    context.session,
                    artifacts,
                    run,
                ));
            })
            .is_err();
        let value = match result.expect("forward callback was executed") {
            Ok(value) => value,
            Err(error) if error.is_cancelled() => {
                return Ok(std::ops::ControlFlow::Break(GoForwardStop::Cancelled(
                    crate::analyzer::resolution::cancelled_completion(),
                )));
            }
            Err(error) => return Err(error),
        };
        if stopped || effective.is_cancelled() {
            return Ok(std::ops::ControlFlow::Break(GoForwardStop::Cancelled(
                crate::analyzer::resolution::cancelled_completion(),
            )));
        }
        Ok(std::ops::ControlFlow::Continue(value))
    }
}

pub(crate) static GO_INTERVAL_DISCOVERY_SCOPE_0_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"WITH directories AS (
               SELECT DISTINCT package.provider_directory
               FROM temp.selected_resolution_mounts mounted
               JOIN ({}) source USING(file_version_id)
               JOIN main.go_package_instances package
                 ON package.context_id=source.context_id AND package.package_id=source.package_id
               WHERE source.context_id=?1 AND mounted.mount_ordinal IN (SELECT value FROM json_each(?2))
             )
             SELECT DISTINCT mounted.mount_ordinal
             FROM directories
             JOIN main.go_package_instances package USING(provider_directory)
             JOIN temp.selected_go_context_source_files source
               ON source.context_id=package.context_id AND source.package_id=package.package_id
             JOIN temp.selected_resolution_mounts mounted USING(file_version_id)
             JOIN temp.selected_resolution_scope_mounts selected USING(mount_ordinal)
             WHERE package.context_id=?1 AND source.source_role IN ('go','xtest')"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

#[cfg(test)]
mod receipt_currency_tests {
    use super::super::demand::{
        DemandLanguage, DemandProvider, LanguageClosure, LanguageContextPreparation,
        LanguagePrefixInputs, LanguageRootDiscovery,
    };
    use super::*;
    use crate::analyzer::resolution::{
        BindingNodeId, CloseContinuationId, CloseProgress, CloseResume, DemandMemberSelection,
        DemandRootDiscovery, DemandRootProvider, HierarchyProvenanceView, RootClosure,
        StackPattern,
    };
    use std::cell::RefCell;
    use std::rc::Rc;

    /// Stands in for the Go terminal: each close attempt may record one
    /// receipt into the real receipt store, as the terminal does once its
    /// prefix binding and final completion are Complete.
    struct ReceiptLanguage {
        store: Rc<RefCell<GoReceiptStore>>,
        switches: Rc<RefCell<Switches>>,
        attempt: Option<DemandRelationKey>,
        key: (SemanticId, SemanticId),
    }

    /// What the next close attempt does; shared with the test.
    struct Switches {
        /// The binder this attempt's terminal selects, or None when its
        /// binding is not uniquely Complete and so it records nothing.
        records: Option<SemanticId>,
        yield_first: bool,
        fail_finalize: bool,
    }

    impl ReceiptLanguage {
        fn record_receipt(&mut self) {
            let (Some(relation), Some(binder)) = (&self.attempt, self.switches.borrow().records)
            else {
                return;
            };
            let epoch = self.store.borrow().attempt_epoch(relation);
            let receipt = GoSelectionReceipt {
                relation: relation.clone(),
                half: super::super::demand_closure::HalfId(0),
                mount: SelectedResolutionMountOrdinal::new(1),
                source_node: BindingNodeId::universal_root(),
                targets: Box::new([binder]),
                completion: ResolutionCompletion::Complete,
                epoch,
            };
            self.store.borrow_mut().record(self.key, receipt);
        }
    }

    impl DemandLanguage for ReceiptLanguage {
        fn begin_close_attempt(&mut self, relation: &DemandRelationKey, epoch: u64) {
            self.attempt = Some(relation.clone());
            self.store.borrow_mut().begin_attempt(relation, epoch);
        }
        fn finalize_closure(
            &mut self,
            _endpoint: &EndpointSignature,
            closure: LanguageClosure,
        ) -> Result<LanguageClosure> {
            if self.switches.borrow().fail_finalize {
                return Err(StoreError::new("test finalization failure"));
            }
            Ok(closure)
        }
        fn root_has_receipt(&self, _: &EndpointSignature) -> bool {
            true
        }
        // The provider's own yield path: this attempt records, then suspends.
        #[allow(clippy::too_many_arguments)]
        fn poll_close_root(
            &mut self,
            endpoint: &EndpointSignature,
            question: &Self::RootQuestion,
            context: Option<&Self::ContextData>,
            inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
            _initial_members: Option<&DemandMemberSelection>,
            _member_completion: &ResolutionCompletion,
            provenance: HierarchyProvenanceView<'_>,
            _resume: CloseResume<'_>,

            _reads: &mut dyn crate::analyzer::resolution::DemandFactReads,
        ) -> Result<CloseProgress<LanguageClosure>> {
            let yields = std::mem::take(&mut self.switches.borrow_mut().yield_first);
            if yields {
                self.record_receipt();
                return Ok(CloseProgress::Reference {
                    continuation: CloseContinuationId::issue(provenance),
                    key: DemandReferenceKey::caller(self.key.0),
                    completion: ResolutionCompletion::Complete,
                });
            }
            Ok(CloseProgress::Ready(
                self.close_root(endpoint, question, context, inputs, _reads)?,
            ))
        }
        type RootQuestion = ();
        type ContextKey = ();
        type ContextData = ();
        fn discover_root(
            &mut self,
            _endpoint: &EndpointSignature,
            _reads: &dyn super::demand_closure::PollDemandReads,
        ) -> Result<LanguageRootDiscovery<Self::RootQuestion>> {
            Ok(LanguageRootDiscovery::Ready {
                question: (),
                completion: ResolutionCompletion::Complete,
            })
        }
        fn context_key(&self, _question: &Self::RootQuestion) -> Option<Self::ContextKey> {
            None
        }
        fn prepare_context(
            &mut self,
            _key: &Self::ContextKey,
            _question: &Self::RootQuestion,
        ) -> Result<LanguageContextPreparation<Self::ContextData>> {
            unreachable!("the fixture root needs no context")
        }
        fn prefix_inputs(
            &mut self,
            _question: &mut Self::RootQuestion,
            _context: Option<&Self::ContextData>,
        ) -> Result<LanguagePrefixInputs> {
            Ok(LanguagePrefixInputs {
                references: Vec::new(),
                completion: ResolutionCompletion::Complete,
            })
        }
        fn close_root(
            &mut self,
            _endpoint: &EndpointSignature,
            _question: &Self::RootQuestion,
            _context: Option<&Self::ContextData>,
            _inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],

            _reads: &mut dyn crate::analyzer::resolution::DemandFactReads,
        ) -> Result<LanguageClosure> {
            self.record_receipt();
            Ok(LanguageClosure {
                outcome: RootClosure::Published(ResolutionCompletion::Complete),
                query_scope: None,
                discharges: None,
            })
        }
    }

    fn relation(name: &str) -> DemandRelationKey {
        DemandRelationKey::caller(EndpointSignature::new(
            BindingNodeId::universal_root(),
            StackPattern::closed([SemanticId::for_test(name)]),
            StackPattern::closed(Vec::<BindingNodeId>::new()),
        ))
    }

    /// The binder that currently certifies `key`, if any.
    fn certified(
        provider: &DemandProvider<ReceiptLanguage>,
        store: &Rc<RefCell<GoReceiptStore>>,
        key: (SemanticId, SemanticId),
    ) -> Option<Box<[SemanticId]>> {
        store
            .borrow()
            .current(key, provider)
            .map(|receipt| receipt.targets.clone())
    }

    /// One receipt certifies only while the attempt that recorded it is the
    /// relation's current, successfully finalized attempt, and only when every
    /// current occurrence agrees.
    #[test]
    fn go_receipt_currency_follows_the_close_attempt_lifecycle() {
        let key = (
            SemanticId::for_test("reader-type-reference"),
            SemanticId::for_test("reader-type-slot"),
        );
        let (first, second) = (
            SemanticId::for_test("io-import"),
            SemanticId::for_test("other-import"),
        );
        let store = Rc::new(RefCell::new(GoReceiptStore::default()));
        let switches = Rc::new(RefCell::new(Switches {
            records: Some(first),
            yield_first: false,
            fail_finalize: false,
        }));
        let (a, b) = (relation("currency-a"), relation("currency-b"));
        let mut provider = DemandProvider::new(ReceiptLanguage {
            store: Rc::clone(&store),
            switches: Rc::clone(&switches),
            attempt: None,
            key,
        });
        let complete = ResolutionCompletion::Complete;
        for relation in [&a, &b] {
            assert!(matches!(
                provider.discover(relation, &mut crate::analyzer::store::resolution_operation::demand_closure::UnusedDemandReads).unwrap(),
                DemandRootDiscovery::Ready(_)
            ));
        }
        // (g) No receipt certifies nothing.
        assert_eq!(certified(&provider, &store, key), None);

        // A finalized attempt certifies its receipt.
        provider
            .close_with_member_completion(&a, &[], &complete, &mut crate::analyzer::store::resolution_operation::demand_closure::UnusedDemandReads)
            .unwrap();
        assert_eq!(
            certified(&provider, &store, key).as_deref(),
            Some(&[first][..])
        );

        // (b) A repeat close with the same answer stays certifiable: the
        // earlier occurrence is retired, not left to conflict.
        provider
            .close_with_member_completion(&a, &[], &complete, &mut crate::analyzer::store::resolution_operation::demand_closure::UnusedDemandReads)
            .unwrap();
        assert_eq!(
            certified(&provider, &store, key).as_deref(),
            Some(&[first][..])
        );
        assert_eq!(store.borrow().receipts[&key].len(), 1);

        // (c) A changed Complete answer certifies only the new binder.
        switches.borrow_mut().records = Some(second);
        provider
            .close_with_member_completion(&a, &[], &complete, &mut crate::analyzer::store::resolution_operation::demand_closure::UnusedDemandReads)
            .unwrap();
        assert_eq!(
            certified(&provider, &store, key).as_deref(),
            Some(&[second][..])
        );

        // (d) Complete turning into incomplete or no answer records nothing,
        // and the earlier receipt no longer certifies.
        switches.borrow_mut().records = None;
        provider
            .close_with_member_completion(&a, &[], &complete, &mut crate::analyzer::store::resolution_operation::demand_closure::UnusedDemandReads)
            .unwrap();
        assert_eq!(certified(&provider, &store, key), None);

        // (e) A receipt from an attempt that yielded never certifies, even
        // after a later attempt for the relation completes.
        switches.borrow_mut().records = Some(first);
        switches.borrow_mut().yield_first = true;
        let yielded =
            crate::analyzer::resolution::fact_resolution::with_empty_hierarchy_view_for_test(
                |view| provider.poll_close(&a, &[], None, &complete, view, CloseResume::Start, &mut crate::analyzer::store::resolution_operation::demand_closure::UnusedDemandReads),
            )
            .unwrap();
        assert!(matches!(yielded, CloseProgress::Reference { .. }));
        assert_eq!(certified(&provider, &store, key), None);
        switches.borrow_mut().records = None;
        let resumed =
            crate::analyzer::resolution::fact_resolution::with_empty_hierarchy_view_for_test(
                |view| provider.poll_close(&a, &[], None, &complete, view, CloseResume::Start, &mut crate::analyzer::store::resolution_operation::demand_closure::UnusedDemandReads),
            )
            .unwrap();
        assert!(matches!(resumed, CloseProgress::Ready(_)));
        assert_eq!(certified(&provider, &store, key), None);

        // (f) An error after the terminal recorded, but before finalization
        // succeeded, leaves the attempt uncertifiable.
        switches.borrow_mut().records = Some(first);
        switches.borrow_mut().fail_finalize = true;
        assert!(
            provider
                .close_with_member_completion(&a, &[], &complete, &mut crate::analyzer::store::resolution_operation::demand_closure::UnusedDemandReads)
                .is_err()
        );
        assert_eq!(certified(&provider, &store, key), None);
        switches.borrow_mut().fail_finalize = false;

        // (f) Cancelling a suspended attempt after its receipt does the same.
        switches.borrow_mut().yield_first = true;
        crate::analyzer::resolution::fact_resolution::with_empty_hierarchy_view_for_test(|view| {
            provider.poll_close(&a, &[], None, &complete, view, CloseResume::Start, &mut crate::analyzer::store::resolution_operation::demand_closure::UnusedDemandReads)
        })
        .unwrap();
        provider.cancel_close(&a);
        assert_eq!(certified(&provider, &store, key), None);

        // (g) Two current occurrences from different relations conflict, even
        // with the same binder.
        provider
            .close_with_member_completion(&a, &[], &complete, &mut crate::analyzer::store::resolution_operation::demand_closure::UnusedDemandReads)
            .unwrap();
        assert_eq!(
            certified(&provider, &store, key).as_deref(),
            Some(&[first][..])
        );
        provider
            .close_with_member_completion(&b, &[], &complete, &mut crate::analyzer::store::resolution_operation::demand_closure::UnusedDemandReads)
            .unwrap();
        assert_eq!(certified(&provider, &store, key), None);
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static GO_INVALIDATE_AT_PUBLICATION: Cell<bool> = const { Cell::new(false) };
    static GO_PUBLICATION_INVALIDATIONS: Cell<usize> = const { Cell::new(0) };
    static GO_PUBLICATION_CALLS: Cell<usize> = const { Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn invalidate_go_at_publication_for_test() {
    GO_INVALIDATE_AT_PUBLICATION.with(|flag| flag.set(true));
    GO_PUBLICATION_INVALIDATIONS.with(|count| count.set(0));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn go_publication_invalidations_for_test() -> usize {
    GO_INVALIDATE_AT_PUBLICATION.with(|flag| flag.set(false));
    GO_PUBLICATION_INVALIDATIONS.with(|count| count.replace(0))
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_go_prepared_publication_calls_for_test() -> usize {
    GO_PUBLICATION_CALLS.with(|count| count.replace(0))
}
