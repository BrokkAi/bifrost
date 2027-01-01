//! File-local Go import bindings from selected source and package authority.

#[cfg(any(test, feature = "test-support"))]
use super::go_context::GoPackageInventoryState;
use super::go_context::{GoContextSelection, GoDotImportContext};
use super::placement_access::read_placement_rows;
use super::*;
use crate::analyzer::resolution::go_external_authority::GoBuildWorld;
use crate::analyzer::resolution::selected_context::PreparedContextSnapshot;
use crate::analyzer::resolution::{
    LoweredGoPackageImport, SelectedGoImportBindingDescriptor, SharedNameInterner,
};
use crate::analyzer::store::resolution_stage::codec;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionGoPackageImportKind, ResolutionNamespace, ResolutionSiteId,
};

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static GO_IMPORT_CANCEL_STAGE: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    static GO_IMPORT_CANCEL_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static GO_IMPORT_MODEL_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static GO_IMPORT_CANCEL_TOKEN: std::cell::RefCell<Option<CancellationToken>> = const { std::cell::RefCell::new(None) };
}

/// Arm a selected-read cancellation at an import witness (1) or nested unresolved read (2).
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn arm_go_import_cancel_for_test(stage: u8, token: CancellationToken) {
    assert!(stage == 1 || stage == 2);
    GO_IMPORT_CANCEL_STAGE.set(stage);
    GO_IMPORT_CANCEL_HITS.set(0);
    GO_IMPORT_MODEL_HITS.set(0);
    GO_IMPORT_CANCEL_TOKEN.with(|slot| *slot.borrow_mut() = Some(token));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn go_import_cancel_hits_for_test() -> usize {
    GO_IMPORT_CANCEL_HITS.get()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn go_import_model_hits_for_test() -> usize {
    GO_IMPORT_MODEL_HITS.get()
}

pub(super) enum GoCallerAdmission {
    Placed {
        world: crate::analyzer::resolution::go_external_authority::GoBuildWorld,
        package_id: i64,
        selection: std::sync::Arc<super::go_world::GoBuildWorldSelection>,
    },
    PartialInventoryTest {
        package_id: i64,
    },
    IgnoredCaller {
        package_id: i64,
    },
    Unavailable,
    Cancelled,
}

pub(super) type GoSourceRoleReadKey = (
    i64,
    SelectedResolutionMountOrdinal,
    [u8; 32],
    (u64, u64),
    Option<crate::analyzer::resolution::go_external_authority::GoBuildWorld>,
    Option<i64>,
);

pub use brokk_bifrost_resolution::operation::stage::{GoDemandContext, GoPackageStageUnit};

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct GoPreparedContextCacheKey {
    kind: GoPreparedContextKind,
    stage: GoPreparationStage,
    routing_digest: [u8; 32],
    publication: super::super::GoContextIdentity,
    caller_mount: SelectedResolutionMountOrdinal,
    caller_path: String,
    source_role: String,
    world: Option<crate::analyzer::resolution::go_external_authority::GoBuildWorld>,
    caller_package_id: Option<i64>,
    derivation_identity: [u8; 32],
    active_model_set_hash: Option<String>,
}

pub use brokk_bifrost_resolution::operation::go::GoPreparedImportContext;

type GoBlueprintHandle =
    crate::analyzer::resolution::snapshot_api::SelectedFactResolutionBlueprintHandle;

struct GoPublishedBlueprint {
    handle: GoBlueprintHandle,
    context: SelectedResolutionContextSet,
    package_inventory: go_context::GoPackageInventoryState,
    estimated_bytes: usize,
}

impl GoPublishedBlueprint {
    fn estimate_bytes(
        key: &GoPreparedContextKey,
        blueprint: &SelectedFactOperationBlueprint,
        context: &SelectedResolutionContextSet,
        inventory: &go_context::GoPackageInventoryState,
    ) -> usize {
        let mut heap = brokk_bifrost_store_api::cache_budget::RetainedHeap::allocated();
        heap.add(std::mem::size_of::<GoPreparedContextKey>() + std::mem::size_of::<Self>());
        if key.caller_path.capacity() != 0 {
            heap.add_allocation(key.caller_path.capacity());
        }
        if key.source_role.capacity() != 0 {
            heap.add_allocation(key.source_role.capacity());
        }
        heap.add_allocation(
            std::mem::size_of::<SelectedFactOperationBlueprint>()
                + 2 * std::mem::size_of::<usize>(),
        );
        blueprint.charge_owned_retained(&mut heap);
        context.charge_owned_retained(&mut heap);
        heap.add(context.identity_space().owned_heap_bytes());
        heap.map(&inventory.fragments);
        heap.total()
    }
}

type GoWitnessGeneration = ([u8; 32], (u64, u64), u64, u64);

#[cfg(any(test, feature = "test-support"))]
thread_local! { static GO_IMPORT_BATCH_READS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) }; }

#[derive(Default)]
pub(super) struct GoPreparedContextMemo {
    inner: super::context_preparation::RequestContextMemo<
        GoPreparedContextKey,
        GoPreparedImportContext,
    >,
    inventory_revision: Cell<u64>,
    witness_generation: Cell<Option<GoWitnessGeneration>>,
    published_blueprints: RefCell<
        super::super::selected_read_memo::ExactReadMemo<GoPreparedContextKey, GoPublishedBlueprint>,
    >,
}
impl std::ops::Deref for GoPreparedContextMemo {
    type Target = super::context_preparation::RequestContextMemo<
        GoPreparedContextKey,
        GoPreparedImportContext,
    >;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}
impl GoPreparedContextMemo {
    pub(super) fn invalidate_blueprint_witnesses(&self) {
        self.inventory_revision
            .set(self.inventory_revision.get().wrapping_add(1));
        self.witness_generation.set(None);
        let mut memo = self.published_blueprints.borrow_mut();
        *memo = memo.empty_with_same_caps();
    }
    pub(super) fn clear(&self) {
        self.inner.clear();
        self.invalidate_blueprint_witnesses();
    }
    pub(super) fn is_empty(&self) -> bool {
        self.inner.is_empty() && self.published_blueprints.borrow().is_empty()
    }
    fn sync_witness_generation(&self, generation: GoWitnessGeneration) {
        if self.witness_generation.get() != Some(generation) {
            let mut memo = self.published_blueprints.borrow_mut();
            *memo = memo.empty_with_same_caps();
            self.witness_generation.set(Some(generation));
        }
    }
}
impl SelectedResolutionOperation<'_, '_> {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_blueprint_handle_for_test(
        &self,
        context_id: i64,
        path: &str,
    ) -> Result<
        Option<crate::analyzer::resolution::snapshot_api::SelectedFactResolutionBlueprintHandle>,
    > {
        let cancellation = CancellationToken::new();
        let mount = self
            .mount_table()
            .mount_for_path("go", path)?
            .expect("selected Go file");
        let role = self
            .go_source_role_for_mount(context_id, mount.ordinal(), &cancellation)?
            .expect("Go file role");
        let key = self.go_file_preparation_key(context_id, mount.ordinal(), path, &role);
        Ok(self
            .go_prepared_contexts
            .published_blueprints
            .borrow()
            .get(&key)
            .map(|entry| std::sync::Arc::clone(&entry.handle)))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_blueprint_byte_cap_for_test(&self, bytes: usize) {
        *self.go_prepared_contexts.published_blueprints.borrow_mut() =
            super::super::selected_read_memo::ExactReadMemo::with_caps(8192, bytes);
        self.go_prepared_contexts.witness_generation.set(None);
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_inventory_shape_for_test(&self) -> (Option<bool>, usize) {
        (
            *self.ready.go_package_inventory_complete.borrow(),
            self.ready.go_package_inventory_fragments.borrow().len(),
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_blueprint_state_for_test(
        &self,
        context_id: i64,
        path: &str,
    ) -> Result<(Option<i64>, usize, usize)> {
        let cancellation = CancellationToken::new();
        let mount = self
            .mount_table()
            .mount_for_path("go", path)?
            .expect("selected Go file");
        let role = self
            .go_source_role_for_mount(context_id, mount.ordinal(), &cancellation)?
            .expect("Go file role");
        let key = self.go_file_preparation_key(context_id, mount.ordinal(), path, &role);
        assert!(
            self.go_prepared_contexts
                .inspect(&key, |prepared| prepared.blueprint.is_none())
                .unwrap_or(true)
        );
        let memo = self.go_prepared_contexts.published_blueprints.borrow();
        let token = memo
            .get(&key)
            .map(|entry| entry.handle.context_token().get());
        let witnesses = memo.len();
        let published = self.ready.inventory.published_context_token_count();
        Ok((token, witnesses, published))
    }

    fn current_go_blueprint_witness_generation(&self) -> GoWitnessGeneration {
        (
            self.ready.inventory.scope_identity(),
            self.ready.inventory.staged_read_epoch(),
            self.ready.inventory.published_context_invalidation_epoch(),
            self.go_prepared_contexts.inventory_revision.get(),
        )
    }

    pub(super) fn reusable_go_blueprint_for_key(
        &self,
        key: &GoPreparedContextKey,
        explicit_candidate: Option<&GoBlueprintHandle>,
        context: &SelectedResolutionContextSet,
        inventory: &go_context::GoPackageInventoryState,
    ) -> Option<GoBlueprintHandle> {
        let generation = self.current_go_blueprint_witness_generation();
        if self.go_prepared_contexts.witness_generation.get() != Some(generation) {
            self.go_prepared_contexts
                .sync_witness_generation(generation);
            return None;
        }
        let mut memo = self.go_prepared_contexts.published_blueprints.borrow_mut();
        let entry = memo.get(key)?;
        if explicit_candidate
            .is_some_and(|candidate| !std::sync::Arc::ptr_eq(candidate, &entry.handle))
        {
            return None;
        }
        let blueprint = concrete_fact_blueprint(entry.handle.as_ref()).ok()?;
        if !blueprint.shares_selected_demand_state(&self.ready.operation_demand_state) {
            return None;
        }
        if !self
            .ready
            .inventory
            .has_published_context(blueprint.context_token())
        {
            let bytes = entry.estimated_bytes;
            memo.remove_weighed(key, bytes);
            return None;
        }
        if !context.same_publication_inputs(&entry.context)
            || inventory.complete != entry.package_inventory.complete
            || inventory.fragments != entry.package_inventory.fragments
        {
            return None;
        }
        Some(std::sync::Arc::clone(&entry.handle))
    }

    pub(super) fn record_go_published_blueprint(
        &self,
        key: GoPreparedContextKey,
        handle: GoBlueprintHandle,
        context: SelectedResolutionContextSet,
        package_inventory: go_context::GoPackageInventoryState,
    ) -> bool {
        self.go_prepared_contexts
            .sync_witness_generation(self.current_go_blueprint_witness_generation());
        let Ok(blueprint) = concrete_fact_blueprint(handle.as_ref()) else {
            return false;
        };
        let estimated_bytes =
            GoPublishedBlueprint::estimate_bytes(&key, blueprint, &context, &package_inventory);
        let entry = GoPublishedBlueprint {
            handle,
            context,
            package_inventory,
            estimated_bytes,
        };
        let mut memo = self.go_prepared_contexts.published_blueprints.borrow_mut();
        if let Some(bytes) = memo.get(&key).map(|old| old.estimated_bytes) {
            memo.remove_weighed(&key, bytes);
        }
        memo.insert_bounded_weighed(key, entry, estimated_bytes)
    }
}

pub use crate::analyzer::resolution::go_external_authority::{
    GoExternalPackageProvenance, GoSelectedExternalImport,
};
pub(crate) use crate::analyzer::resolution::go_external_authority::{
    GoPreparationStage, GoPreparedContextKey, GoPreparedContextKind,
};

/// Go retains the shared envelope in the existing store cache.
pub(crate) type GoPreparedImportContextSnapshot = PreparedContextSnapshot<GoPreparedImportContext>;

#[cfg(any(test, feature = "test-support"))]
impl SelectedResolutionOperation<'_, '_> {
    /// Compare independently derived stages on a real selected fixture.
    #[doc(hidden)]
    pub fn assert_go_import_stages_equivalent_for_test(
        &self,
        context_id: i64,
        path: &str,
        role: &str,
        cancellation: &CancellationToken,
    ) {
        let selection = self
            .go_context_selection(context_id, role, cancellation)
            .unwrap()
            .unwrap();
        let derive = |stage| {
            let GoPreparedImportContextOutcome::Ready(prepared) = self
                .go_import_binding_context_for_selection(
                    context_id,
                    path,
                    role,
                    &selection,
                    stage,
                    cancellation,
                )
                .unwrap()
            else {
                panic!("fixture preparation must complete")
            };
            prepared
        };
        let base = derive(GoPreparationStage::ImportBase);
        let full = derive(GoPreparationStage::Full);
        assert_eq!(base.demand.context_id, full.demand.context_id);
        assert_eq!(base.demand.import_packages, full.demand.import_packages);
        assert_eq!(base.demand.modeled_imports, full.demand.modeled_imports);
        assert_eq!(
            base.demand.context_completions,
            full.demand.context_completions
        );
        assert_eq!(
            base.demand.import_name_completions,
            full.demand.import_name_completions
        );
        let inputs = |context: SelectedResolutionContextSet| {
            let SelectedResolutionContextValidationOutcome::Ready(inputs) = context
                .validate_exact_mounts(
                    self.mount_table().mount_count(),
                    &selected_mount_lookup(self.mount_table()),
                    cancellation,
                )
                .unwrap()
            else {
                panic!("fixture context validates")
            };
            inputs.into_parts()
        };
        let base_inputs = inputs(base.context.clone());
        let full_inputs = inputs(full.context.clone());
        assert_eq!(base_inputs.0, full_inputs.0, "dot-import root bridges");
        assert_eq!(base_inputs.1, full_inputs.1, "inventory completion");
        assert_eq!(base_inputs.3, full_inputs.3, "context-owned gaps");
        assert!(
            base_inputs.5.is_empty(),
            "ImportBase has no package bridges"
        );
        assert_eq!(base_inputs.6, full_inputs.6, "named import bindings");
        assert_eq!(base_inputs.7, full_inputs.7, "callable import boundaries");
        assert_eq!(
            format!("{:?}", base.diagnostic_view),
            format!("{:?}", full.diagnostic_view)
        );
        assert_eq!(
            base.package_inventory.complete,
            full.package_inventory.complete
        );
        assert_eq!(
            base.package_inventory.fragments,
            full.package_inventory.fragments
        );
        assert_eq!(
            format!("{:?}", base.source_import_refusals),
            format!("{:?}", full.source_import_refusals)
        );
    }

    /// Exercise the request-only mint boundary before preparing another file.
    #[doc(hidden)]
    pub fn mint_go_external_owner_for_test(&self) -> SemanticId {
        use crate::analyzer::resolution::{ExternalOwnerIdentity, ExternalOwnerLanguage};
        let identities = &self.ready.context_identities;
        let identity = identities.external_owner_semantic_for_language(
            ExternalOwnerLanguage::Go,
            &ExternalOwnerIdentity {
                provider_id: Arc::from("test-model-provider"),
                owner_fqn: Arc::from("example.test/model.Owner"),
            },
            &self.ready.shared_names(),
        );
        identities.record_jvm_external_provider_type_identity(
            ExternalOwnerLanguage::Go,
            identity,
            identity,
            identity,
            identity,
        );
        assert!(!identities.is_jvm_external_type_identity(identity));
        assert_eq!(
            identities.jvm_external_provider_type_identity_for_reference(
                ExternalOwnerLanguage::Jvm,
                identity
            ),
            None
        );
        assert_eq!(
            identities.jvm_external_provider_type_identity_for_reference(
                ExternalOwnerLanguage::Go,
                identity
            ),
            Some(identity)
        );
        identity
    }
}

pub use brokk_bifrost_resolution::operation::go::GoImportDiagnosticView;

pub use brokk_bifrost_resolution::operation::go::GoSourceAuthorityGap;

pub use brokk_bifrost_resolution::operation::go::GoImportDiagnosticBinding;

pub use brokk_bifrost_resolution::operation::go::GoSelectedImportNamespace;

pub use brokk_bifrost_resolution::operation::go::GoSelectedImportNamespaceProvider;

trait RestoredForRequest {
    fn restored_for_request(
        &self,
        identities: &SelectedContextIdentities,
        names: &dyn SharedNameInterner,
    ) -> Result<GoPreparedImportContext>;
}

impl RestoredForRequest for GoPreparedImportContextSnapshot {
    fn restored_for_request(
        &self,
        identities: &SelectedContextIdentities,
        names: &dyn SharedNameInterner,
    ) -> Result<GoPreparedImportContext> {
        self.restore(identities, names, |_| Ok(()))
    }
}

pub use brokk_bifrost_resolution::operation::go::GoPreparedImportContextOutcome;

pub(crate) static SELECTED_EXTERNAL_IMPORTS: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        format!(
            r#"
SELECT imports.source_spelling,target.tool_import_path,target.package_name,
       target.provider_kind,target.provider_module_path,target.provider_module_version
FROM ({}) caller
JOIN main.go_package_instances importer
  ON importer.context_id=caller.context_id AND importer.package_id=caller.package_id
 AND ((?3 IS NOT NULL AND caller.package_id=?3)
   OR (?3 IS NULL AND ((caller.source_role='go' AND importer.for_test='')
   OR (caller.source_role IN ('test','xtest') AND importer.for_test<>'')
   OR (caller.source_role IN ('test','xtest') AND importer.provider_provenance='source_inventory'))))
JOIN main.go_package_imports imports
  ON imports.context_id=caller.context_id
 AND imports.importer_package_id=caller.package_id
 AND imports.import_role=caller.source_role
JOIN main.go_package_instances target
  ON target.context_id=imports.context_id AND target.package_id=imports.target_package_id
WHERE caller.context_id=?1 AND caller.file_version_id=?2
  AND imports.complete=1 AND target.complete=1
  AND target.provider_kind IN ('standard','module')
  AND NOT EXISTS (SELECT 1 FROM temp.selected_go_context_source_files files
                  WHERE files.package_id=target.package_id AND files.source_role<>'ignored')
ORDER BY imports.source_spelling,target.tool_import_path
"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    },
);

pub(crate) static SELECTED_UNRESOLVED_IMPORTS: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"
SELECT DISTINCT imports.source_spelling
FROM ({}) caller
JOIN main.go_package_instances importer
  ON importer.context_id=caller.context_id AND importer.package_id=caller.package_id
 AND ((?3 IS NOT NULL AND caller.package_id=?3)
   OR (?3 IS NULL AND ((caller.source_role='go' AND importer.for_test='')
   OR (caller.source_role IN ('test','xtest') AND importer.for_test<>'')
   OR (caller.source_role IN ('test','xtest') AND importer.provider_provenance='source_inventory'))))
JOIN main.go_package_imports imports
  ON imports.context_id=caller.context_id
 AND imports.importer_package_id=caller.package_id
 AND imports.import_role=caller.source_role
WHERE caller.context_id=?1 AND caller.file_version_id=?2
  AND imports.target_package_id IS NULL AND imports.complete=0
  AND NOT EXISTS (
    SELECT 1 FROM main.go_package_instances exact
    WHERE exact.context_id=caller.context_id
      AND exact.tool_import_path=imports.source_spelling
  )
ORDER BY imports.source_spelling
"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

pub(crate) static SELECTED_IMPORT_CONTEXT_FILES: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"
WITH RECURSIVE reachable(package_id) AS (
  SELECT caller.package_id
  FROM ({}) caller
  WHERE caller.context_id=?1 AND caller.file_version_id=?2 AND caller.source_role<>'ignored'
  UNION
  SELECT imports.target_package_id
  FROM reachable
  JOIN main.go_package_imports imports
    ON imports.context_id=?1 AND imports.importer_package_id=reachable.package_id
  WHERE imports.complete=1 AND imports.target_package_id IS NOT NULL
), source_files(file_version_id, rel_path, source_role) AS (
  SELECT DISTINCT source.file_version_id, files.rel_path, source.source_role
  FROM reachable
  JOIN temp.selected_go_context_source_files source
    ON source.context_id=?1 AND source.package_id=reachable.package_id
  JOIN main.go_package_instances package
    ON package.context_id=source.context_id AND package.package_id=source.package_id
  JOIN main.workspace_file_versions files
    ON files.file_version_id=source.file_version_id
  WHERE source.source_role<>'ignored' AND (source.file_version_id=?2 OR source.source_role='go'
     OR (source.source_role='test' AND package.for_test<>''))
)
SELECT rel_path, source_role FROM (
  SELECT source_files.rel_path, source_files.source_role
  FROM source_files
  JOIN temp.selected_resolution_mounts mounted
    ON mounted.file_version_id=source_files.file_version_id
  JOIN temp.selected_resolution_scope_mounts selected
    ON selected.mount_ordinal=mounted.mount_ordinal
  UNION
  SELECT source_files.rel_path, source_files.source_role
  FROM source_files
  JOIN temp.selected_go_transient_placements placed
    ON placed.file_version_id=source_files.file_version_id
  JOIN temp.selected_resolution_scope_mounts selected
    ON selected.mount_ordinal=placed.mount_ordinal
)
ORDER BY rel_path, source_role
"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

pub(crate) static CALLER_SOURCE_ROLE: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"
SELECT caller.source_role
FROM ({}) caller
CROSS JOIN main.go_package_instances package
  ON package.context_id=caller.context_id AND package.package_id=caller.package_id
WHERE caller.context_id=?1 AND caller.file_version_id=?2
 AND ((caller.source_role='go' AND package.for_test='')
   OR (caller.source_role='ignored' AND package.for_test='' AND NOT EXISTS (
       SELECT 1 FROM main.go_package_files participating
       WHERE participating.package_id=caller.package_id
         AND participating.rel_path=caller.rel_path AND participating.source_role<>'ignored'
   ))
   OR (caller.source_role IN ('test','xtest') AND package.for_test<>'')
   OR (caller.source_role='test' AND package.for_test='' AND package.complete=0
       AND NOT EXISTS(
         SELECT 1
         FROM ({}) selected_test
         JOIN main.go_package_instances selected_package
           ON selected_package.context_id=selected_test.context_id
          AND selected_package.package_id=selected_test.package_id
         WHERE selected_test.context_id=caller.context_id
           AND selected_test.file_version_id=caller.file_version_id
           AND selected_test.source_role='test'
           AND selected_package.for_test<>''
       ))
   OR (caller.source_role IN ('test','xtest') AND package.provider_provenance='source_inventory'))
"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str(),
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

// Import bindings of every listed mount, one statement for the whole request.
// `?1` is a JSON array of mount ordinals. The scope-mount join keeps the read
// inside the request closure, and the last column names the mount a row
// belongs to.
pub(in crate::analyzer::store) const ORDINARY_IMPORT_BINDINGS: &str = r#"
SELECT p.definition_key,p.source_site,p.file_scope_key,p.spelling_choice_key,
       p.start_byte,p.end_byte,p.kind,i.import_id,selected.mount_ordinal
FROM json_each(?1) requested
CROSS JOIN temp.selected_resolution_scope_mounts selected ON selected.mount_ordinal=requested.value
JOIN temp.selected_resolution_mounts mounted ON mounted.mount_ordinal=selected.mount_ordinal
JOIN main.resolution_go_package_imports p ON p.blob_id=mounted.blob_id
LEFT JOIN main.source_imports i ON i.blob_id=p.blob_id
 AND i.declaration_start_byte=p.start_byte AND i.declaration_end_byte=p.end_byte
"#;

pub(in crate::analyzer::store) const STAGED_IMPORT_BINDINGS: &str = r#"
SELECT p.definition_key,p.source_site,p.file_scope_key,p.spelling_choice_key,
       p.start_byte,p.end_byte,p.kind,i.import_id,selected.mount_ordinal
FROM json_each(?1) requested
CROSS JOIN temp.selected_resolution_scope_mounts selected ON selected.mount_ordinal=requested.value
JOIN temp.selected_resolution_mounts mounted ON mounted.mount_ordinal=selected.mount_ordinal
JOIN temp.selected_resolution_stage_go_package_imports p ON p.host_ordinal=selected.mount_ordinal
LEFT JOIN main.source_imports i ON i.blob_id=mounted.blob_id
 AND i.declaration_start_byte=p.start_byte AND i.declaration_end_byte=p.end_byte
"#;

// Every source import of every listed file, joined to the selected package
// import row of that spelling and to the provider package. `?1` is the Go
// context and `?2` a JSON array of `[mount_ordinal, file_version_id,
// source_role]` triples. The import spelling is the source import's path
// segments joined by `/`, read from `source_import_segments`. The caller
// package is the one the exact selected placement admits (the CALLER_PACKAGE
// predicate in go_same_package.rs), so a file version placed in several
// packages does not mix their imports. A package's other imports are never
// read: the join starts from the file's own source imports. An import without
// a provider yields NULL provider columns. Every join is a CROSS JOIN so the
// planner keeps the request list outermost; without that, it starts from the
// context's packages and probes the list per package. The segment subquery
// orders by `ordinal` on the primary key, which needs no sort.
#[doc(hidden)]
pub static GO_FILE_IMPORT_ROWS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        r#"
SELECT requested.value ->> 0, imports.source_spelling, imports.complete,
       json(imports.gaps), NULLIF(target.package_name,''), target.package_id,
       mounted.semantic_language, requested.value ->> 1, requested.value ->> 2,
       EXISTS(SELECT 1 FROM temp.selected_go_context_source_files provider
              WHERE provider.context_id=target.context_id
                AND provider.package_id=target.package_id
                AND (provider.source_role='go'
                     OR (provider.source_role='test' AND target.for_test<>''))),
       target.tool_import_path, target.provider_kind,
       target.provider_module_path, target.provider_module_version, target.complete,
       (SELECT anchor.package_name
        FROM temp.selected_go_context_source_files provider
        JOIN main.workspace_file_anchor_rows anchor ON anchor.file_version_id=provider.file_version_id
          AND anchor.anchor_kind='own_module' AND anchor.anchor_pop=0
        WHERE provider.context_id=target.context_id AND provider.package_id=target.package_id
          AND (provider.source_role='go'
               OR (provider.source_role='test' AND target.for_test<>''))
        LIMIT 1), requested.key
FROM json_each(?2) requested
CROSS JOIN temp.selected_resolution_mounts mounted ON mounted.mount_ordinal=requested.value ->> 0
CROSS JOIN ({}) caller
  ON caller.context_id=?1 AND caller.file_version_id=requested.value ->> 1
 AND caller.source_role=requested.value ->> 2
JOIN main.go_package_instances package
  ON package.context_id=caller.context_id AND package.package_id=caller.package_id
 AND ((requested.value ->> 3 IS NOT NULL AND package.package_id=requested.value ->> 3)
   OR (requested.value ->> 3 IS NULL AND ((caller.source_role='go' AND package.for_test='')
   OR (caller.source_role IN ('test','xtest') AND package.for_test<>'')
   OR (caller.source_role='test' AND package.for_test='' AND package.complete=0
       AND NOT EXISTS(
         SELECT 1
         FROM ({}) selected_test
         JOIN main.go_package_instances selected_package
           ON selected_package.context_id=selected_test.context_id
          AND selected_package.package_id=selected_test.package_id
         WHERE selected_test.context_id=caller.context_id
           AND selected_test.file_version_id=caller.file_version_id
           AND selected_test.source_role='test'
           AND selected_package.for_test<>''
       ))
   OR (caller.source_role IN ('test','xtest') AND package.provider_provenance='source_inventory'))))
CROSS JOIN main.source_imports i ON i.blob_id=mounted.blob_id
CROSS JOIN main.go_package_imports imports
  ON imports.context_id=caller.context_id AND imports.importer_package_id=caller.package_id
 AND imports.import_role=caller.source_role
 AND imports.source_spelling=(
   SELECT group_concat(segment, '/')
   FROM (SELECT segment.segment FROM main.source_import_segments segment
         WHERE segment.blob_id=i.blob_id AND segment.import_id=i.import_id
         ORDER BY segment.ordinal))
LEFT JOIN main.go_package_instances target
  ON target.context_id=imports.context_id AND target.package_id=imports.target_package_id
"#,
        super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str(),
        super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
    )
});

// Which of the listed mounts import a package with the `.` alias. `?1` is a
// JSON array of mount ordinals. Only a dot import publishes a root import path
// (a named import binds through `go_package_imports`), so a file without one
// has no root import halves to read.
pub(in crate::analyzer::store) const GO_DOT_IMPORT_MOUNTS: &str = r#"
SELECT DISTINCT requested.value
FROM json_each(?1) requested
CROSS JOIN temp.selected_resolution_mounts mounted ON mounted.mount_ordinal=requested.value
CROSS JOIN main.source_imports i ON i.blob_id=mounted.blob_id
WHERE i.alias='.'
"#;

/// One selected import row of a Go file: its publication completeness and the
/// selected provider package.
#[derive(Clone)]
pub(super) struct GoFileImportRow {
    pub(super) complete: bool,
    pub(super) gaps: String,
    pub(super) source_refusal: Option<super::super::go_package_context::GoSourceImportRefusal>,
    /// A missing or nameless tool provider has no authoritative package clause.
    pub(super) package_name: Option<String>,
    /// A nonempty tool name alone cannot certify an incomplete provider.
    pub(super) package_name_complete: bool,
    /// Retained as provider evidence even when its package clause is unknown.
    pub(super) package_id: Option<i64>,
    pub(super) modeled_provider: Option<GoSelectedExternalImport>,
    /// Selected package files can supply native member declarations.
    pub(super) has_source_declarations: bool,
    pub(super) provider_path: Option<String>,
}

/// Syntax inputs of one mounted Go file. Neither bindings nor dot aliases
/// depend on the selected Go package context.
#[derive(Clone, Default)]
struct GoMountImportInputs {
    bindings: BTreeMap<SemanticId, GoImportBindingRow>,
    has_dot_import: bool,
}

/// Selected import rows bind context, file version and role in addition to mount.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct GoImportAuthority {
    mount: u32,
    context_id: i64,
    file_version: i64,
    source_role: String,
    world: Option<brokk_bifrost_resolution::resolution::go_external_authority::GoBuildWorld>,
    package_id: Option<i64>,
}

impl GoImportAuthority {
    pub(super) fn new(
        mount: SelectedResolutionMountOrdinal,
        context_id: i64,
        file_version: i64,
        source_role: &str,
        witness: (
            Option<brokk_bifrost_resolution::resolution::go_external_authority::GoBuildWorld>,
            Option<i64>,
        ),
    ) -> Self {
        Self {
            mount: mount.get(),
            context_id,
            file_version,
            source_role: source_role.to_owned(),
            world: witness.0,
            package_id: witness.1,
        }
    }
}

#[derive(Clone)]
struct GoSelectedImportInputs {
    authority: GoImportAuthority,
    imports: HashMap<String, GoFileImportRow>,
}

/// Import inputs prepared by one operation, dropped with that operation.
/// Syntax rows use the immutable mount (including its blob and staged facts).
/// Selected package rows use the full SQL authority: mount, context, version,
/// and role. Scope, staged facts and the captured model overlay belong to this
/// operation. Size is bounded by the files times contexts/roles this request
/// prepares, never an independently populated workspace index.
#[derive(Default)]
#[doc(hidden)]
pub struct GoImportInputCache {
    mounts: HashMap<u32, GoMountImportInputs>,
    selected: HashMap<GoImportAuthority, GoSelectedImportInputs>,
}

#[cfg(any(test, feature = "test-support"))]
impl GoImportInputCache {
    #[doc(hidden)]
    pub fn len(&self) -> usize {
        self.mounts.len()
    }

    #[doc(hidden)]
    pub fn is_empty(&self) -> bool {
        self.mounts.is_empty() && self.selected.is_empty()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct GoImportBindingRow {
    metadata: LoweredGoPackageImport,
    source_import: usize,
}

impl GoImportBindingRow {
    fn source(
        row: &rusqlite::Row<'_>,
        definition: SemanticId,
        file_scope: BindingNodeId,
        spelling_choice: SemanticId,
    ) -> Result<Self> {
        Ok(Self {
            metadata: LoweredGoPackageImport {
                definition,
                source_site: ResolutionSiteId::new(row.get(1)?),
                file_scope,
                spelling_choice,
                start_byte: row.get(4)?,
                end_byte: row.get(5)?,
                kind: ResolutionGoPackageImportKind::from_label(&row.get::<_, String>(6)?)
                    .ok_or_else(|| StoreError::corrupt("invalid Go import kind"))?,
            },
            source_import: row.get::<_, Option<usize>>(7)?.ok_or_else(|| {
                StoreError::corrupt("Go import metadata lacks exact sealed source import span")
            })?,
        })
    }

    fn ordinary(row: &rusqlite::Row<'_>) -> Result<Self> {
        let ordinal: u32 = row.get(8)?;
        Self::source(
            row,
            SemanticId::local(ordinal, row.get(0)?),
            BindingNodeId::local(ordinal, row.get(2)?),
            SemanticId::local(ordinal, row.get(3)?),
        )
    }

    fn staged(row: &rusqlite::Row<'_>) -> Result<Self> {
        Self::source(
            row,
            codec::decode_semantic(row.get(0)?),
            codec::decode_node(row.get(2)?),
            codec::decode_semantic(row.get(3)?),
        )
    }
}

impl SelectedResolutionOperation<'_, '_> {
    /// Overlay authority precedes missing durable import authority, like
    /// `model_declared_jvm_owner` in the JVM context. The registered language
    /// hook supplies the package clause name and provider identity; no basename
    /// is evidence.
    /// Typed durable provider rows are deferred until a typed reader needs them.
    fn model_declared_go_package(
        &self,
        language: Language,
        import_path: &str,
    ) -> Option<GoSelectedExternalImport> {
        let overlay = self.ready.model_authority()?;
        let identity = overlay.modeled_external_package_identity(language, import_path)?;
        Some(GoSelectedExternalImport {
            source_spelling: import_path.to_owned(),
            import_path: import_path.to_owned(),
            package_name: identity.package_name,
            provenance: GoExternalPackageProvenance::SemanticModel {
                symbol_id: identity.symbol_id,
                pack_id: identity.pack_id,
                pack_digest: identity.pack_digest,
                record_id: identity.record_id,
            },
        })
    }

    /// Return this caller's complete, source-less standard/dependency import
    /// targets. The vector is request-owned and bounded by this file's imports.
    #[doc(hidden)]
    pub fn go_selected_external_imports(
        &self,
        context_id: i64,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Vec<GoSelectedExternalImport>> {
        let effective = self.go_effective_cancellation(cancellation);
        match self.go_selected_external_imports_read(context_id, caller_path, &effective) {
            Ok(imports) => Ok(imports),
            Err(super::go_world::GoReadError::Cancelled) => {
                Err(StoreError::cancelled("Go import read cancelled"))
            }
            Err(super::go_world::GoReadError::Store(error)) => Err(error),
        }
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_selected_external_imports_read(
        &self,
        context_id: i64,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Vec<GoSelectedExternalImport>, super::go_world::GoReadError> {
        if cancellation.is_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        let Some(source) = self.go_mount_for_path(caller_path, cancellation)? else {
            if cancellation.is_cancelled() {
                return Err(super::go_world::GoReadError::Cancelled);
            }
            return Ok(Vec::new());
        };
        let record = self
            .ready
            .inventory
            .mount_record_by_ordinal(source.ordinal())?;
        let Some(version) = self.ready.go_placement_version(&record, cancellation)? else {
            if cancellation.is_cancelled() {
                return Err(super::go_world::GoReadError::Cancelled);
            }
            return Ok(Vec::new());
        };
        let connection = self.ready.inventory.connection();
        let mut statement = connection
            .prepare_cached(&SELECTED_EXTERNAL_IMPORTS)
            .map_err(StoreError::from)?;
        #[cfg(any(test, feature = "test-support"))]
        if GO_IMPORT_CANCEL_STAGE.get() == 1 {
            GO_IMPORT_CANCEL_STAGE.set(0);
            GO_IMPORT_CANCEL_HITS.set(GO_IMPORT_CANCEL_HITS.get() + 1);
            GO_IMPORT_CANCEL_TOKEN.with(|slot| {
                slot.borrow_mut()
                    .take()
                    .expect("armed import token")
                    .cancel()
            });
        }
        let (world, package) = self.go_world_witness(context_id, source.ordinal(), cancellation)?;
        let package = world.map(|_| package.unwrap_or(-1));
        let mut rows = statement
            .query(rusqlite::params![context_id, version, package])
            .map_err(StoreError::from)?;
        let mut imports = Vec::new();
        while let Some(row) = rows.next().map_err(StoreError::from)? {
            if cancellation.is_cancelled() {
                return Err(super::go_world::GoReadError::Cancelled);
            }
            imports.push(GoSelectedExternalImport {
                source_spelling: row.get(0).map_err(StoreError::from)?,
                import_path: row.get(1).map_err(StoreError::from)?,
                package_name: row.get(2).map_err(StoreError::from)?,
                provenance: GoExternalPackageProvenance::GoTool {
                    provider_kind: row.get(3).map_err(StoreError::from)?,
                    module_path: row.get(4).map_err(StoreError::from)?,
                    module_version: row.get(5).map_err(StoreError::from)?,
                },
            });
        }
        drop(rows);
        drop(statement);
        if cancellation.is_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        if self.ready.model_authority().is_none() {
            return Ok(imports);
        }
        #[cfg(any(test, feature = "test-support"))]
        if GO_IMPORT_CANCEL_STAGE.get() == 2 && !imports.is_empty() {
            GO_IMPORT_CANCEL_STAGE.set(3);
        }
        for spelling in
            self.go_selected_unresolved_imports_read(context_id, caller_path, cancellation)?
        {
            if cancellation.is_cancelled() {
                return Err(super::go_world::GoReadError::Cancelled);
            }
            #[cfg(any(test, feature = "test-support"))]
            GO_IMPORT_MODEL_HITS.set(GO_IMPORT_MODEL_HITS.get() + 1);
            if let Some(provider) =
                self.model_declared_go_package(source.semantic_language(), &spelling)
            {
                imports.push(provider);
            }
        }
        if cancellation.is_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        Ok(imports)
    }

    /// Return only exact unresolved import spellings from this selected
    /// source file. A caller may match these to a semantic model by exact
    /// import path; no path-derived package name is supplied here.
    #[doc(hidden)]
    pub fn go_selected_unresolved_imports(
        &self,
        context_id: i64,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Vec<String>> {
        let effective = self.go_effective_cancellation(cancellation);
        match self.go_selected_unresolved_imports_read(context_id, caller_path, &effective) {
            Ok(imports) => Ok(imports),
            Err(super::go_world::GoReadError::Cancelled) => {
                Err(StoreError::cancelled("Go import read cancelled"))
            }
            Err(super::go_world::GoReadError::Store(error)) => Err(error),
        }
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_selected_unresolved_imports_read(
        &self,
        context_id: i64,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Vec<String>, super::go_world::GoReadError> {
        if cancellation.is_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        let Some(source) = self.go_mount_for_path(caller_path, cancellation)? else {
            if cancellation.is_cancelled() {
                return Err(super::go_world::GoReadError::Cancelled);
            }
            return Ok(Vec::new());
        };
        let record = self
            .ready
            .inventory
            .mount_record_by_ordinal(source.ordinal())?;
        let Some(version) = self.ready.go_placement_version(&record, cancellation)? else {
            if cancellation.is_cancelled() {
                return Err(super::go_world::GoReadError::Cancelled);
            }
            return Ok(Vec::new());
        };
        let connection = self.ready.inventory.connection();
        let mut statement = connection
            .prepare_cached(&SELECTED_UNRESOLVED_IMPORTS)
            .map_err(StoreError::from)?;
        #[cfg(any(test, feature = "test-support"))]
        if GO_IMPORT_CANCEL_STAGE.get() == 3 {
            GO_IMPORT_CANCEL_STAGE.set(0);
            GO_IMPORT_CANCEL_HITS.set(GO_IMPORT_CANCEL_HITS.get() + 1);
            GO_IMPORT_CANCEL_TOKEN.with(|slot| {
                slot.borrow_mut()
                    .take()
                    .expect("armed import token")
                    .cancel()
            });
        }
        let (world, package) = self.go_world_witness(context_id, source.ordinal(), cancellation)?;
        let package = world.map(|_| package.unwrap_or(-1));
        let mut rows = statement
            .query(rusqlite::params![context_id, version, package])
            .map_err(StoreError::from)?;
        let mut imports = Vec::new();
        while let Some(row) = rows.next().map_err(StoreError::from)? {
            if cancellation.is_cancelled() {
                return Err(super::go_world::GoReadError::Cancelled);
            }
            imports.push(row.get(0).map_err(StoreError::from)?);
        }
        if cancellation.is_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        Ok(imports)
    }

    /// Project the same cached file context used by ordinary native requests.
    #[doc(hidden)]
    pub fn go_import_diagnostic_view(
        &self,
        context_id: i64,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<GoImportDiagnosticView>> {
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go import diagnostics cancelled"));
        }
        let Some(source) = go_read_or_error!(self.go_mount_for_path(path, cancellation)) else {
            return Ok(None);
        };
        let Some(role) = go_read_or_error!(self.go_source_role_for_mount_read(
            context_id,
            source.ordinal(),
            cancellation
        )) else {
            return Ok(None);
        };
        let prepared = match self.go_file_import_context_at_stage(
            context_id,
            path,
            &role,
            GoPreparationStage::ImportBase,
            cancellation,
        )? {
            GoPreparedImportContextOutcome::Ready(prepared) => prepared,
            GoPreparedImportContextOutcome::Unavailable => return Ok(None),
            GoPreparedImportContextOutcome::Cancelled => {
                return Err(StoreError::cancelled("Go import diagnostics cancelled"));
            }
        };
        Ok(Some(
            prepared
                .diagnostic_view
                .expect("file preparation retains diagnostic authority"),
        ))
    }

    /// Prepare only this file's package and import context. Other Go files are
    /// admitted by the demand provider when resolution reaches their mounts.
    #[doc(hidden)]
    pub fn go_file_import_context(
        &self,
        context_id: i64,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<GoPreparedImportContextOutcome> {
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        if cancellation.is_cancelled() {
            return Ok(GoPreparedImportContextOutcome::Cancelled);
        }
        let Some(source) = go_read_or!(
            self.go_mount_for_path(path, cancellation),
            GoPreparedImportContextOutcome::Cancelled
        ) else {
            return Ok(GoPreparedImportContextOutcome::Unavailable);
        };
        let Some(source_role) = go_read_or!(
            self.go_source_role_for_mount_read(context_id, source.ordinal(), cancellation),
            GoPreparedImportContextOutcome::Cancelled
        ) else {
            return Ok(GoPreparedImportContextOutcome::Unavailable);
        };
        self.go_file_import_context_with_role(context_id, path, &source_role, cancellation)
    }

    pub fn go_source_role_for_mount(
        &self,
        context_id: i64,
        mount: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>> {
        match self.go_source_role_for_mount_read(context_id, mount, cancellation) {
            Ok(role) => Ok(role),
            Err(super::go_world::GoReadError::Cancelled) => {
                Err(StoreError::cancelled("Go source role read cancelled"))
            }
            Err(super::go_world::GoReadError::Store(error)) => Err(error),
        }
    }

    pub(super) fn go_source_role_for_mount_read(
        &self,
        context_id: i64,
        mount: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<String>, super::go_world::GoReadError> {
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        let active_world = self
            .ready
            .go_definition_contexts
            .borrow()
            .active_world
            .clone();
        if let Some(world) = active_world {
            if world.context_id != context_id {
                return Ok(None);
            }
            let (_, placement) = self
                .ready
                .go_world_mount(&world, mount.get(), cancellation)?;
            return Ok(placement.map(|placement| placement.source_role));
        }
        let (world, package) = self.go_world_witness(context_id, mount, cancellation)?;
        let key = (
            context_id,
            mount,
            self.ready.inventory.scope_identity(),
            self.ready.inventory.staged_read_epoch(),
            world,
            package,
        );
        if let Some(role) = self.go_source_roles.borrow().get(&key).cloned() {
            let witnessed = role.as_ref().is_none_or(|role| {
                self.ready
                    .go_definition_contexts
                    .borrow()
                    .top_level_worlds
                    .contains_key(&(
                        context_id,
                        mount.get(),
                        role.clone(),
                        self.ready.inventory.scope_identity(),
                        self.ready.inventory.staged_read_epoch(),
                    ))
            });
            if witnessed {
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Err(super::go_world::GoReadError::Cancelled);
                }
                return Ok(role);
            }
        }
        let record = self.ready.inventory.mount_record_by_ordinal(mount)?;
        assert_eq!(record.semantic_language(), Language::Go);
        let Some(version) = self
            .ready
            .go_placement_version(&record, &self.go_effective_cancellation(cancellation))?
        else {
            return Ok(None);
        };
        let roles = read_placement_rows(
            &self.ready.inventory,
            CALLER_SOURCE_ROLE.as_str(),
            rusqlite::params![context_id, version],
            |row: &rusqlite::Row<'_>| {
                let role: String = row.get(0)?;
                Ok(role)
            },
        )?;
        let mut source_role = None;
        for role in roles {
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Err(super::go_world::GoReadError::Cancelled);
            }
            if source_role
                .as_ref()
                .is_some_and(|previous| previous != &role)
            {
                return Ok(None);
            }
            source_role = Some(role);
        }
        if let Some(role) = source_role.as_deref() {
            let admission =
                self.go_caller_admission(context_id, mount, version, role, cancellation)?;
            let (world, package_id) = match admission {
                GoCallerAdmission::Placed {
                    world, package_id, ..
                } => (world, package_id),
                GoCallerAdmission::Cancelled => {
                    return Err(super::go_world::GoReadError::Cancelled);
                }
                GoCallerAdmission::PartialInventoryTest { .. }
                | GoCallerAdmission::IgnoredCaller { .. } => {
                    if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled()
                    {
                        return Err(super::go_world::GoReadError::Cancelled);
                    }
                    self.go_source_roles
                        .borrow_mut()
                        .insert_bounded(key, source_role.clone());
                    return Ok(source_role);
                }
                GoCallerAdmission::Unavailable => {
                    if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled()
                    {
                        return Err(super::go_world::GoReadError::Cancelled);
                    }
                    return Ok(source_role);
                }
            };
            let witness_key = (
                context_id,
                mount.get(),
                role.to_owned(),
                self.ready.inventory.scope_identity(),
                self.ready.inventory.staged_read_epoch(),
            );
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Err(super::go_world::GoReadError::Cancelled);
            }
            let mut memo = self.ready.go_definition_contexts.borrow_mut();
            if memo.top_level_worlds.len() >= 4096 {
                memo.top_level_worlds.clear();
            }
            memo.top_level_worlds
                .insert(witness_key, (world, package_id));
        }
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        self.go_source_roles
            .borrow_mut()
            .insert_bounded(key, source_role.clone());
        Ok(source_role)
    }

    /// Q2 uses the nearest structurally selected module root, including when
    /// no package row was published for this particular file.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_graph_file_exclusion_for_domain(
        &self,
        base: &[u8; 32],
        path: &str,
        placement_context: Option<i64>,
        module_dir: Option<&std::path::Path>,
        module_path: Option<&str>,
        cancellation: &CancellationToken,
    ) -> Result<super::graph_stage::GraphFileSkipReason> {
        use super::graph_stage::GraphFileSkipReason;
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        Self::check_graph_exclusion(cancellation)?;
        let Some(snapshot) = self.captured_input.snapshots().get("go") else {
            return Ok(GraphFileSkipReason::Unplaced);
        };
        let dir = module_dir.map(selected_path_key);
        let domain = self
            .ready
            .inventory
            .connection()
            .prepare_cached(DOMAIN_FOR_MODULE_SQL)?
            .query_row(
                rusqlite::params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    snapshot.revision,
                    base,
                    super::super::go_package_context::derivation_identity(),
                    dir
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                    ))
                },
            )
            .optional()?;
        Self::check_graph_exclusion(cancellation)?;
        if let Some((context_id, domain_dir, gowork_path, error)) = domain {
            go_read_or_error!(self.go_context_selection(context_id, "go", cancellation));
            Self::check_graph_exclusion(cancellation)?;
            if let Some(message) = error {
                return Ok(GraphFileSkipReason::DomainDiscoveryFailed {
                    domain_dir,
                    gowork_path,
                    message,
                });
            }
            return self.go_graph_file_exclusion(context_id, path, module_path, cancellation);
        }
        // Source-only inventory intentionally has no named-domain rows.
        // Its recorded path still supplies placement/overlay evidence.
        if let Some(context_id) = placement_context {
            return self.go_graph_file_exclusion(context_id, path, module_path, cancellation);
        }
        Ok(
            module_path.map_or(GraphFileSkipReason::Unplaced, |module_path| {
                GraphFileSkipReason::OutsideSelectedModules {
                    module_path: module_path.to_owned(),
                }
            }),
        )
    }

    fn check_graph_exclusion(cancellation: &CancellationToken) -> Result<()> {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go graph exclusion cancelled"));
        }
        Ok(())
    }

    /// Classify an absent selected placement using publication evidence only.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_graph_file_exclusion(
        &self,
        context_id: i64,
        path: &str,
        module_path: Option<&str>,
        cancellation: &CancellationToken,
    ) -> Result<super::graph_stage::GraphFileSkipReason> {
        use super::graph_stage::GraphFileSkipReason;
        let connection = self.ready.inventory.connection();
        let version =
            if let Some(mount) = go_read_or_error!(self.go_mount_for_path(path, cancellation)) {
                let record = self
                    .ready
                    .inventory
                    .mount_record_by_ordinal(mount.ordinal())?;
                go_read_or_error!(self.ready.go_placement_version(&record, cancellation))
            } else {
                // Exclusion evidence does not require a resolution bundle. Bind an
                // unmounted persisted source to this operation's exact revision;
                // an overlay must prove its placement through the mounted branch.
                connection
                    .prepare_cached(
                        "SELECT file.file_version_id FROM main.workspace_file_versions file
                 JOIN temp.selected_workspace_revisions selected
                   ON selected.workspace_id=file.workspace_id AND selected.lang=file.lang
                  AND selected.generation=file.generation
                 WHERE file.lang='go' AND file.rel_path=?1 AND file.input_kind='source'
                   AND file.valid_from<=selected.revision
                   AND (file.valid_until IS NULL OR selected.revision<file.valid_until)
                   AND NOT EXISTS(SELECT 1 FROM temp.selected_resolution_overlay_masks mask
                     WHERE mask.storage_language='go' AND mask.persisted_relative_path=?1)",
                    )?
                    .query_row([path], |row| row.get(0))
                    .optional()?
            };
        #[cfg(test)]
        super::go_world::cancel_at("graph");
        Self::check_graph_exclusion(cancellation)?;
        let Some(version) = version else {
            return Ok(GraphFileSkipReason::Unplaced);
        };
        let ignored: bool = connection
            .prepare_cached(GO_INTERVAL_GO_GRAPH_FILE_EXCLUSION_0_SQL.as_str())?
            .query_row(rusqlite::params![context_id, version], |row| row.get(0))?;
        Self::check_graph_exclusion(cancellation)?;
        if ignored {
            return Ok(GraphFileSkipReason::ExcludedBuildSelection);
        }
        let inventory: bool = connection
            .prepare_cached(GO_INTERVAL_GO_GRAPH_FILE_EXCLUSION_1_SQL.as_str())?
            .query_row([version], |row| row.get(0))?;
        Self::check_graph_exclusion(cancellation)?;
        if let Some(module_path) = module_path.filter(|_| inventory) {
            let selected: bool = connection.prepare_cached("SELECT EXISTS(SELECT 1 FROM main.go_package_instances
                 WHERE context_id=?1 AND provider_module_path=?2 AND provider_provenance='go_tool')")?.query_row(
                rusqlite::params![context_id, module_path], |row| row.get(0),
            )?;
            Self::check_graph_exclusion(cancellation)?;
            if !selected {
                return Ok(GraphFileSkipReason::OutsideSelectedModules {
                    module_path: module_path.to_owned(),
                });
            }
        }
        Ok(GraphFileSkipReason::Unplaced)
    }

    pub(super) fn go_caller_admission(
        &self,
        context_id: i64,
        mount: SelectedResolutionMountOrdinal,
        version: i64,
        role: &str,
        cancellation: &CancellationToken,
    ) -> Result<GoCallerAdmission> {
        use crate::analyzer::store::selected_read::queries::go::GoWorldPackageDetails;
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Ok(GoCallerAdmission::Cancelled);
        }
        let active = self
            .ready
            .go_definition_contexts
            .borrow()
            .active_world
            .clone();
        if let Some(selection) = active {
            if role == "ignored" || selection.context_id != context_id {
                return Ok(GoCallerAdmission::Unavailable);
            }
            let (_, placement) = go_read_or!(
                self.ready
                    .go_world_mount(&selection, mount.get(), cancellation),
                GoCallerAdmission::Cancelled
            );
            if let Some(placement) = placement
                && placement.source_role == role
                && placement.file_version_id == Some(version)
            {
                return Ok(GoCallerAdmission::Placed {
                    world: selection.world,
                    package_id: placement.package_id,
                    selection,
                });
            }
            return Ok(if cancellation.is_cancelled() {
                GoCallerAdmission::Cancelled
            } else {
                GoCallerAdmission::Unavailable
            });
        }
        if matches!(role, "go" | "cgo") {
            let (_, placement) = go_read_or!(
                self.ready
                    .go_production_mount(context_id, mount.get(), cancellation),
                GoCallerAdmission::Cancelled
            );
            if let Some(placement) = placement
                && placement.source_role == role
                && placement.file_version_id == Some(version)
            {
                let Some(selection) = go_read_or!(
                    self.select_go_world(context_id, GoBuildWorld::Production, cancellation),
                    GoCallerAdmission::Cancelled
                ) else {
                    return Ok(GoCallerAdmission::Cancelled);
                };
                return Ok(GoCallerAdmission::Placed {
                    world: GoBuildWorld::Production,
                    package_id: placement.package_id,
                    selection,
                });
            }
            return Ok(if cancellation.is_cancelled() {
                GoCallerAdmission::Cancelled
            } else {
                GoCallerAdmission::Unavailable
            });
        }
        let Some(package_id) = go_read_or!(
            self.go_selected_package_id(context_id, version, role, cancellation),
            GoCallerAdmission::Cancelled
        ) else {
            return Ok(GoCallerAdmission::Unavailable);
        };
        let details = go_read_or!(
            self.ready
                .go_selection::<GoWorldPackageDetails>(&(context_id, package_id), cancellation),
            GoCallerAdmission::Cancelled
        );
        let [(_, _, for_test, _, _, provenance, complete)] = details.as_slice() else {
            return Ok(GoCallerAdmission::Unavailable);
        };
        if for_test.is_empty() && role == "ignored" {
            // An excluded test file belongs to a test build (internal or
            // external) that the production package alone cannot stand in
            // for (#20492).
            let record = self.ready.inventory.mount_record_by_ordinal(mount)?;
            if record.persisted_relative_path().ends_with("_test.go") {
                return Ok(GoCallerAdmission::Unavailable);
            }
            return Ok(GoCallerAdmission::IgnoredCaller { package_id });
        }
        if for_test.is_empty()
            && matches!(role, "test" | "xtest")
            && (provenance == "source_inventory" || (role == "test" && !complete))
        {
            return Ok(GoCallerAdmission::PartialInventoryTest { package_id });
        }
        let world = if for_test.is_empty() {
            GoBuildWorld::Production
        } else {
            let anchors = go_read_or!(self.ready.go_selection::<crate::analyzer::store::selected_read::queries::go::GoWorldAnchorPoint>(&(context_id, for_test.clone()), cancellation), GoCallerAdmission::Cancelled);
            let [(anchor, kind)] = anchors.as_slice() else {
                return Ok(GoCallerAdmission::Unavailable);
            };
            if kind != "workspace" {
                return Ok(GoCallerAdmission::Unavailable);
            }
            GoBuildWorld::Test {
                tested_ordinary_package_id: *anchor,
            }
        };
        let Some(selection) = go_read_or!(
            self.select_go_world(context_id, world, cancellation),
            GoCallerAdmission::Cancelled
        ) else {
            return Ok(GoCallerAdmission::Unavailable);
        };
        let (_, placement) = go_read_or!(
            self.ready
                .go_world_mount(&selection, mount.get(), cancellation),
            GoCallerAdmission::Cancelled
        );
        if placement.is_some_and(|p| p.package_id == package_id && p.source_role == role) {
            Ok(GoCallerAdmission::Placed {
                world,
                package_id,
                selection,
            })
        } else {
            Ok(GoCallerAdmission::Unavailable)
        }
    }

    #[doc(hidden)]
    pub fn go_package_stage_unit_for_path(
        &self,
        context_id: i64,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<GoPackageStageUnit>> {
        match self.go_package_stage_unit_for_path_read(context_id, path, cancellation) {
            Ok(value) => Ok(value),
            Err(super::go_world::GoReadError::Cancelled) => {
                Err(StoreError::cancelled("Go package stage was cancelled"))
            }
            Err(super::go_world::GoReadError::Store(error)) => Err(error),
        }
    }

    pub(super) fn go_package_stage_unit_for_path_read(
        &self,
        context_id: i64,
        path: &str,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<GoPackageStageUnit>, super::go_world::GoReadError> {
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        let Some(source) = self.go_mount_for_path(path, cancellation)? else {
            return Ok(None);
        };
        let Some(source_role) =
            self.go_source_role_for_mount_read(context_id, source.ordinal(), cancellation)?
        else {
            return Ok(None);
        };
        let record = self
            .ready
            .inventory
            .mount_record_by_ordinal(source.ordinal())?;
        let Some(version) = self
            .ready
            .go_placement_version(&record, &self.go_effective_cancellation(cancellation))?
        else {
            return Ok(None);
        };
        let (package_id, world) = match self.go_caller_admission(
            context_id,
            source.ordinal(),
            version,
            &source_role,
            cancellation,
        )? {
            GoCallerAdmission::Placed {
                package_id, world, ..
            } => (package_id, Some(world)),
            GoCallerAdmission::PartialInventoryTest { package_id }
            | GoCallerAdmission::IgnoredCaller { package_id } => (package_id, None),
            GoCallerAdmission::Unavailable => return Ok(None),
            GoCallerAdmission::Cancelled => return Err(super::go_world::GoReadError::Cancelled),
        };
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        Ok(Some(GoPackageStageUnit {
            context_id,
            package_id,
            world,
            source_role,
        }))
    }

    pub(super) fn go_file_preparation_key(
        &self,
        context_id: i64,
        caller_mount: SelectedResolutionMountOrdinal,
        path: &str,
        source_role: &str,
    ) -> GoPreparedContextKey {
        let active_world = self
            .ready
            .go_definition_contexts
            .borrow()
            .active_world
            .clone();
        let (mut world, mut caller_package_id) = if let Some(active_world) =
            active_world.filter(|world| world.context_id == context_id)
        {
            let package = if matches!(
                active_world.world,
                crate::analyzer::resolution::go_external_authority::GoBuildWorld::Production
            ) {
                let key = (
                    (
                        context_id,
                        active_world.world,
                        self.ready.inventory.scope_identity(),
                        self.ready.inventory.staged_read_epoch(),
                    ),
                    caller_mount.get(),
                );
                self.ready
                    .go_definition_contexts
                    .borrow()
                    .production_placements
                    .get(&key)
                    .and_then(|(_, placement)| placement.as_ref())
                    .map(|placement| placement.package_id)
            } else {
                active_world
                    .placement(caller_mount.get())
                    .map(|placement| placement.package_id)
            };
            (Some(active_world.world), package)
        } else {
            (None, None)
        };
        if caller_package_id.is_none() {
            let key = (
                context_id,
                caller_mount.get(),
                source_role.to_owned(),
                self.ready.inventory.scope_identity(),
                self.ready.inventory.staged_read_epoch(),
            );
            if let Some((selected_world, package)) = self
                .ready
                .go_definition_contexts
                .borrow()
                .top_level_worlds
                .get(&key)
                && world.is_none_or(|active| active == *selected_world)
            {
                world = Some(*selected_world);
                caller_package_id = Some(*package);
            }
        }
        GoPreparedContextKey {
            kind: GoPreparedContextKind::File,
            stage: GoPreparationStage::Full,
            context_id,
            world,
            caller_package_id,
            caller_mount,
            caller_path: path.to_owned(),
            source_role: source_role.to_owned(),
            scope: self.ready.inventory.scope_identity(),
            stage_epoch: self.ready.inventory.staged_read_epoch(),
        }
    }

    #[doc(hidden)]
    pub fn go_file_import_context_with_role(
        &self,
        context_id: i64,
        path: &str,
        source_role: &str,
        cancellation: &CancellationToken,
    ) -> Result<GoPreparedImportContextOutcome> {
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        let outcome = self.go_file_import_context_at_stage(
            context_id,
            path,
            source_role,
            GoPreparationStage::Full,
            cancellation,
        )?;
        if let GoPreparedImportContextOutcome::Ready(prepared) = &outcome {
            assert_eq!(prepared.stage, GoPreparationStage::Full);
        }
        Ok(outcome)
    }

    // Only this module can request ImportBase. Resolution entry points always
    // request Full and never receive a base product from either memo or cache.
    fn go_file_import_context_at_stage(
        &self,
        context_id: i64,
        path: &str,
        source_role: &str,
        stage: GoPreparationStage,
        cancellation: &CancellationToken,
    ) -> Result<GoPreparedImportContextOutcome> {
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Ok(GoPreparedImportContextOutcome::Cancelled);
        }
        let Some(source) = go_read_or!(
            self.go_mount_for_path(path, cancellation),
            GoPreparedImportContextOutcome::Cancelled
        ) else {
            return Ok(GoPreparedImportContextOutcome::Unavailable);
        };
        assert_eq!(source.semantic_language(), Language::Go);
        let record = self
            .ready
            .inventory
            .mount_record_by_ordinal(source.ordinal())?;
        let Some(version) = go_read_or!(
            self.ready.go_placement_version(&record, cancellation),
            GoPreparedImportContextOutcome::Cancelled
        ) else {
            return Ok(GoPreparedImportContextOutcome::Unavailable);
        };
        let active = self
            .ready
            .go_definition_contexts
            .borrow()
            .active_world
            .is_some();
        let mut partial_guard = None;
        let _world_guard = match self.go_caller_admission(
            context_id,
            source.ordinal(),
            version,
            source_role,
            cancellation,
        )? {
            GoCallerAdmission::Placed {
                world,
                package_id,
                selection,
            } => {
                if active {
                    None
                } else {
                    let witness_key = (
                        context_id,
                        source.ordinal().get(),
                        source_role.to_owned(),
                        self.ready.inventory.scope_identity(),
                        self.ready.inventory.staged_read_epoch(),
                    );
                    let mut memo = self.ready.go_definition_contexts.borrow_mut();
                    if memo.top_level_worlds.len() >= 4096 {
                        memo.top_level_worlds.clear();
                    }
                    memo.top_level_worlds
                        .insert(witness_key, (world, package_id));
                    drop(memo);
                    Some(self.enter_go_world(selection))
                }
            }
            GoCallerAdmission::PartialInventoryTest { package_id }
            | GoCallerAdmission::IgnoredCaller { package_id } => {
                partial_guard = Some(self.enter_go_partial_inventory_scope(
                    context_id,
                    package_id,
                    source.ordinal(),
                ));
                None
            }
            GoCallerAdmission::Unavailable => {
                return Ok(GoPreparedImportContextOutcome::Unavailable);
            }
            GoCallerAdmission::Cancelled => return Ok(GoPreparedImportContextOutcome::Cancelled),
        };
        let _partial_guard = partial_guard;
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Ok(GoPreparedImportContextOutcome::Cancelled);
        }
        let mut key = self.go_file_preparation_key(context_id, source.ordinal(), path, source_role);
        if stage == GoPreparationStage::ImportBase
            && let Some(full) = self.go_prepared_contexts.get(&key)
        {
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Ok(GoPreparedImportContextOutcome::Cancelled);
            }
            assert_eq!(full.stage, GoPreparationStage::Full);
            self.record_go_package_inventory_state(&full.package_inventory);
            return Ok(GoPreparedImportContextOutcome::Ready(Box::new(full)));
        }
        key.stage = stage;
        // Keep non-ready outcomes outside the memo. Snapshots are separately
        // admitted; request preparation checks cancellation and deadline again
        // before inserting its completed value into the request memo.
        let mut outcome = GoPreparedImportContextOutcome::Unavailable;
        let mut inventory_recorded = false;
        let prepared = self.go_prepared_contexts.prepare(key, cancellation, || {
            let selection = match self.go_context_selection(context_id, source_role, cancellation) {
                Ok(Some(selection)) => selection,
                Ok(None) => return Ok(None),
                Err(super::go_world::GoReadError::Cancelled) => {
                    outcome = GoPreparedImportContextOutcome::Cancelled;
                    return Ok(None);
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            };
            let (world, caller_package_id) =
                match self.go_world_witness(context_id, source.ordinal(), cancellation) {
                    Ok(witness) => witness,
                    Err(super::go_world::GoReadError::Cancelled) => {
                        outcome = GoPreparedImportContextOutcome::Cancelled;
                        return Ok(None);
                    }
                    Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                };
            let cache_key = GoPreparedContextCacheKey {
                kind: GoPreparedContextKind::File,
                stage,
                routing_digest: self.ready.inventory.routing_digest(),
                publication: selection.identity.clone(),
                caller_mount: source.ordinal(),
                caller_path: path.to_owned(),
                source_role: source_role.to_owned(),
                world,
                caller_package_id,
                derivation_identity: super::super::go_package_context::derivation_identity(),
                active_model_set_hash: self
                    .ready
                    .model_authority()
                    .map(|overlay| overlay.active_model_set_hash().to_owned()),
            };
            let cached = self
                .ready
                .context_identities
                .is_empty()
                .then(|| {
                    let budget = &self.ready.store.cache_budget;
                    if stage == GoPreparationStage::ImportBase {
                        let mut full_key = cache_key.clone();
                        full_key.stage = GoPreparationStage::Full;
                        if let Some(full) = budget.go_prepared_context(&full_key) {
                            return Some(full);
                        }
                    }
                    budget.go_prepared_context(&cache_key)
                })
                .flatten();
            if let Some(cached) = cached {
                return Ok(Some(cached.restored_for_request(
                    &self.ready.context_identities,
                    &self.ready.shared_names(),
                )?));
            }
            // A cached file context is read only into an empty identity table
            // (the lookup above). Its snapshot would also carry the request's
            // other identities. Publish only a context built from an empty table.
            let publishable = self.ready.context_identities.is_empty();
            match self.go_import_binding_context_for_selection(
                context_id,
                path,
                source_role,
                &selection,
                stage,
                cancellation,
            )? {
                GoPreparedImportContextOutcome::Ready(context) => {
                    // The derivation already observed its inventory certificate.
                    // Memo and snapshot hits must replay it below instead.
                    inventory_recorded = true;
                    if publishable
                        && let Some(snapshot) =
                            context.cache_snapshot(&self.ready.lexical_source(), cancellation)?
                    {
                        self.ready
                            .store
                            .cache_budget
                            .insert_go_prepared_context(cache_key, snapshot);
                    }
                    Ok(Some(*context))
                }
                not_ready => {
                    outcome = not_ready;
                    Ok(None)
                }
            }
        })?;
        if let Some(context) = prepared {
            // prepare can return a completed value without admitting it.
            // Ready consumers attach projections to the admitted memo entry.
            if cancellation.is_cancelled()
                || self.ready.inventory.selected_read_cancelled()
                || cancellation.soft_deadline_passed()
            {
                return Ok(GoPreparedImportContextOutcome::Cancelled);
            }
            if !inventory_recorded {
                self.record_go_package_inventory_state(&context.package_inventory);
            }
            return Ok(GoPreparedImportContextOutcome::Ready(Box::new(context)));
        }
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Ok(GoPreparedImportContextOutcome::Cancelled);
        }
        Ok(outcome)
    }

    pub(super) fn go_import_inputs_loaded(&self, authority: &GoImportAuthority) -> bool {
        self.go_import_inputs
            .borrow()
            .selected
            .contains_key(authority)
    }

    /// Whether a loaded mount has a dot import.
    pub(super) fn go_mount_has_dot_import(&self, mount: SelectedResolutionMountOrdinal) -> bool {
        self.go_import_inputs
            .borrow()
            .mounts
            .get(&mount.get())
            .is_some_and(|inputs| inputs.has_dot_import)
    }

    /// The selected import row of a loaded mount for one source spelling.
    pub(super) fn go_import_row(
        &self,
        authority: &GoImportAuthority,
        spelling: &str,
    ) -> Option<GoFileImportRow> {
        self.go_import_inputs
            .borrow()
            .selected
            .get(authority)
            .and_then(|inputs| {
                debug_assert_eq!(&inputs.authority, authority);
                inputs.imports.get(spelling).cloned()
            })
    }

    /// Read the import bindings and selected import rows of every listed Go
    /// file in one statement each and keep them for the rest of this
    /// operation. A request that prepares many Go files calls this once before
    /// its per-file loop; a single file is the one-element batch. Returns false
    /// when cancelled.
    pub(crate) fn prefetch_go_import_inputs(
        &self,
        context_id: i64,
        files: &[(&str, &str)],
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        let mut pending = Vec::new();
        for &(path, source_role) in files {
            let Some(source) = go_read_or!(self.go_mount_for_path(path, cancellation), false)
            else {
                continue;
            };
            let record = self
                .ready
                .inventory
                .mount_record_by_ordinal(source.ordinal())?;
            if let Some(version) = go_read_or!(
                self.ready.go_placement_version(&record, cancellation),
                false
            ) {
                let witness = match self.go_caller_admission(
                    context_id,
                    source.ordinal(),
                    version,
                    source_role,
                    cancellation,
                )? {
                    GoCallerAdmission::Placed {
                        world, package_id, ..
                    } => (Some(world), Some(package_id)),
                    GoCallerAdmission::Cancelled => return Ok(false),
                    GoCallerAdmission::PartialInventoryTest { .. }
                    | GoCallerAdmission::IgnoredCaller { .. } => (None, None),
                    GoCallerAdmission::Unavailable => continue,
                };
                let authority = GoImportAuthority::new(
                    source.ordinal(),
                    context_id,
                    version,
                    source_role,
                    witness,
                );
                if !self.go_import_inputs_loaded(&authority) {
                    pending.push((source.ordinal(), version, source_role, authority));
                }
            }
        }
        self.load_go_import_inputs(context_id, &pending, cancellation)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_prefetch_import_inputs_for_test(
        &self,
        context_id: i64,
        files: &[(&str, &str)],
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        self.prefetch_go_import_inputs(context_id, files, cancellation)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_prefetch_import_inputs_in_world_for_test(
        &self,
        context_id: i64,
        world: brokk_bifrost_resolution::resolution::go_external_authority::GoBuildWorld,
        files: &[(&str, &str)],
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        let Some(selection) =
            go_read_or!(self.select_go_world(context_id, world, cancellation), false)
        else {
            return Ok(false);
        };
        let _guard = self.enter_go_world(selection);
        self.prefetch_go_import_inputs(context_id, files, cancellation)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_file_import_context_in_world_for_test(
        &self,
        context_id: i64,
        world: brokk_bifrost_resolution::resolution::go_external_authority::GoBuildWorld,
        path: &str,
        role: &str,
        cancellation: &CancellationToken,
    ) -> Result<GoPreparedImportContextOutcome> {
        let Some(selection) = go_read_or!(
            self.select_go_world(context_id, world, cancellation),
            GoPreparedImportContextOutcome::Cancelled
        ) else {
            return Ok(GoPreparedImportContextOutcome::Unavailable);
        };
        let _guard = self.enter_go_world(selection);
        self.go_file_import_context_with_role(context_id, path, role, cancellation)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reset_go_import_batch_reads_for_test(&self) {
        GO_IMPORT_BATCH_READS.with(|reads| reads.set((0, 0)));
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_import_batch_reads_for_test(&self) -> (usize, usize) {
        GO_IMPORT_BATCH_READS.with(|reads| reads.get())
    }

    /// One statement for the bindings of all listed mounts (staged rows first,
    /// then ordinary rows, as the single-file reader merged them) and one for
    /// their selected import rows.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(super) fn load_go_import_inputs(
        &self,
        context_id: i64,
        files: &[(SelectedResolutionMountOrdinal, i64, &str, GoImportAuthority)],
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        if files.is_empty() {
            return Ok(
                !cancellation.is_cancelled() && !self.ready.inventory.selected_read_cancelled()
            );
        }
        let connection = self.ready.inventory.connection();
        let syntax_files: Vec<_> = files
            .iter()
            .filter(|(mount, _, _, _)| {
                !self
                    .go_import_inputs
                    .borrow()
                    .mounts
                    .contains_key(&mount.get())
            })
            .collect();
        let mut loaded: HashMap<u32, GoMountImportInputs> = syntax_files
            .iter()
            .map(|(mount, _, _, _)| (mount.get(), GoMountImportInputs::default()))
            .collect();
        let mounts = serde_json::to_string(
            &syntax_files
                .iter()
                .map(|(mount, _, _, _)| mount.get())
                .collect::<Vec<_>>(),
        )
        .map_err(|error| StoreError::new(format!("Go mount request is not JSON: {error}")))?;
        let stopped =
            || cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled();
        let staged = !syntax_files.is_empty()
            && !self.ready.inventory.stage_family_is_empty(
                super::super::resolution_stage::StageFamily::GoPackageImports,
            )?;
        if stopped() {
            return Ok(false);
        }
        if staged {
            let mut statement = connection.prepare_cached(STAGED_IMPORT_BINDINGS)?;
            let mut rows = statement.query([&mounts])?;
            while let Some(row) = rows.next()? {
                if stopped() {
                    return Ok(false);
                }
                let fact = GoImportBindingRow::staged(row)?;
                let inputs = loaded
                    .get_mut(&row.get::<_, u32>(8)?)
                    .expect("Go import binding row names a requested mount");
                if inputs
                    .bindings
                    .insert(fact.metadata.definition, fact)
                    .is_some_and(|prior| prior != fact)
                {
                    return Err(StoreError::corrupt(
                        "contradictory staged Go import binding metadata",
                    ));
                }
            }
            drop(rows);
            drop(statement);
        }
        if stopped() {
            return Ok(false);
        }
        if !syntax_files.is_empty() {
            let mut statement = connection.prepare_cached(ORDINARY_IMPORT_BINDINGS)?;
            let mut rows = statement.query([&mounts])?;
            while let Some(row) = rows.next()? {
                if stopped() {
                    return Ok(false);
                }
                let fact = GoImportBindingRow::ordinary(row)?;
                loaded
                    .get_mut(&row.get::<_, u32>(8)?)
                    .expect("Go import binding row names a requested mount")
                    .bindings
                    .entry(fact.metadata.definition)
                    .or_insert(fact);
            }
            drop(rows);
            drop(statement);
        }
        #[cfg(test)]
        super::go_world::cancel_at("imports");
        if stopped() {
            return Ok(false);
        }
        let mut selected: HashMap<_, _> = files
            .iter()
            .map(|(_, _, _, authority)| {
                (
                    authority.clone(),
                    GoSelectedImportInputs {
                        authority: authority.clone(),
                        imports: HashMap::default(),
                    },
                )
            })
            .collect();
        let requested = serde_json::to_string(
            &files
                .iter()
                .map(|(mount, version, role, authority)| {
                    (
                        mount.get(),
                        version,
                        role,
                        authority.world.map(|_| authority.package_id.unwrap_or(-1)),
                    )
                })
                .collect::<Vec<_>>(),
        )
        .map_err(|error| StoreError::new(format!("Go file request is not JSON: {error}")))?;
        #[cfg(any(test, feature = "test-support"))]
        GO_IMPORT_BATCH_READS.with(|reads| {
            let (batch, singleton) = reads.get();
            reads.set((batch + 1, singleton + usize::from(files.len() == 1)));
        });
        let mut statement = connection.prepare_cached(&GO_FILE_IMPORT_ROWS)?;
        let mut rows = statement.query(rusqlite::params![context_id, requested])?;
        while let Some(row) = rows.next()? {
            if stopped() {
                return Ok(false);
            }
            let mount: u32 = row.get(0)?;
            let package_name: Option<String> = row.get(4)?;
            let package_id: Option<i64> = row.get(5)?;
            let spelling: String = row.get(1)?;
            let language_label: String = row.get(6)?;
            let language = Language::from_config_label(&language_label).ok_or_else(|| {
                StoreError::corrupt(format!("unknown selected language {language_label:?}"))
            })?;
            let has_source_declarations: bool = row.get(9)?;
            // Read the same canonical source anchor as SOURCE_INVENTORY_SQL,
            // restricted to this already-selected provider's admitted source.
            // ForTest names the tested package even on copied dependencies,
            // and opaque tool ImportPath suffixes are never source FQN prefixes.
            let provider_path: Option<String> = if has_source_declarations {
                row.get::<_, Option<String>>(15)?
                    .filter(|path| !path.is_empty())
            } else {
                row.get(10)?
            };
            let provider_kind: Option<String> = row.get(11)?;
            let modeled_provider = if package_name.is_none() {
                self.model_declared_go_package(language, &spelling)
            } else if !has_source_declarations
                && row.get::<_, bool>(2)?
                && row.get::<_, Option<bool>>(14)? == Some(true)
                && provider_kind
                    .as_deref()
                    .is_some_and(|kind| matches!(kind, "standard" | "module"))
            {
                Some(GoSelectedExternalImport {
                    source_spelling: spelling.clone(),
                    import_path: row.get(10)?,
                    package_name: package_name.clone().expect("confirmed package name"),
                    provenance: GoExternalPackageProvenance::GoTool {
                        provider_kind: provider_kind.expect("confirmed tool provider"),
                        module_path: row.get(12)?,
                        module_version: row.get(13)?,
                    },
                })
            } else {
                None
            };
            let gaps: String = row.get(3)?;
            let gap_values: Vec<serde_json::Value> = serde_json::from_str(&gaps)
                .map_err(|error| StoreError::new(format!("invalid Go import gaps: {error}")))?;
            let source_refusal: Option<super::super::go_package_context::GoSourceImportRefusal> =
                gap_values
                    .into_iter()
                    .find_map(|gap| {
                        (gap["code"] == "incomplete_import_provider" && gap["evidence"].is_object())
                            .then(|| serde_json::from_value(gap["evidence"].clone()))
                    })
                    .transpose()
                    .map_err(|error| {
                        StoreError::new(format!("invalid Go source import refusal: {error}"))
                    })?;
            if let Some(refusal) = &source_refusal {
                use super::super::go_package_context::GoSourceImportRefusalReason;
                let valid = match refusal.reason {
                    GoSourceImportRefusalReason::RelativeImportInModuleMode => {
                        refusal.module_manifest.is_some()
                    }
                    GoSourceImportRefusalReason::RelativeImportOutsideWorkspace => {
                        refusal.directory.is_none()
                    }
                    GoSourceImportRefusalReason::SourcePackageDirectoryUnavailable
                    | GoSourceImportRefusalReason::ConflictingSourcePackageNames => {
                        refusal.directory.is_some()
                    }
                };
                if !valid {
                    return Err(StoreError::new(format!(
                        "invalid Go source import refusal fields: {refusal:?}"
                    )));
                }
            }
            let request_index: usize = row.get(16)?;
            let authority = &files
                .get(request_index)
                .ok_or_else(|| StoreError::corrupt("invalid Go import request index"))?
                .3;
            if authority.mount != mount {
                return Err(StoreError::corrupt("Go import request mount mismatch"));
            }
            selected
                .get_mut(authority)
                .expect("Go import row names a requested authority")
                .imports
                .insert(
                    spelling,
                    GoFileImportRow {
                        complete: modeled_provider.is_some() || row.get::<_, bool>(2)?,
                        gaps,
                        source_refusal,
                        package_name,
                        package_name_complete: row.get::<_, Option<bool>>(14)? == Some(true),
                        package_id,
                        modeled_provider,
                        has_source_declarations,
                        provider_path,
                    },
                );
        }
        drop(rows);
        drop(statement);
        if stopped() {
            return Ok(false);
        }
        if !syntax_files.is_empty() {
            let mut statement = connection.prepare_cached(GO_DOT_IMPORT_MOUNTS)?;
            let mut rows = statement.query([&mounts])?;
            while let Some(row) = rows.next()? {
                if stopped() {
                    return Ok(false);
                }
                loaded
                    .get_mut(&row.get::<_, u32>(0)?)
                    .expect("Go dot import row names a requested mount")
                    .has_dot_import = true;
            }
            drop(rows);
            drop(statement);
        }
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Ok(false);
        }
        let mut cache = self.go_import_inputs.borrow_mut();
        cache.mounts.extend(loaded);
        cache.selected.extend(selected);
        Ok(true)
    }

    fn go_import_diagnostic_binding(
        &self,
        local_name: &str,
        source_spelling: String,
        provider: Option<&GoFileImportRow>,
        completion: ResolutionCompletion,
    ) -> GoImportDiagnosticBinding {
        let identities = &self.ready.context_identities;
        // Ready Go import completions contain only canonical named reasons;
        // assert_go_snapshot_safe checks that every reason is context-local.
        let completion_display =
            crate::analyzer::resolution::model::content_ordered_completion_debug(
                &completion,
                |key| {
                    let number = key
                        .context_number()
                        .expect("Go import diagnostics name context-local reasons");
                    identities
                        .content_digest(number)
                        .expect("Go reason has canonical content")
                },
            );
        let mut named = match &completion {
            ResolutionCompletion::Complete => Vec::new(),
            ResolutionCompletion::Incomplete(reasons) => reasons
                .iter()
                .filter_map(|reason| {
                    let ResolutionIncompleteReason::UnsupportedSemantic(id) = reason else {
                        return None;
                    };
                    let number = id
                        .operation_local_number()
                        .expect("Go named reason has number")
                        & !crate::analyzer::resolution::model::CONTEXT_OPERATION_BASE;
                    let digest = identities
                        .content_digest(number)
                        .expect("Go named reason has content");
                    identities
                        .named_reason(*id)
                        .map(|details| (digest, details))
                })
                .collect(),
        };
        named.sort_unstable_by(|left, right| {
            left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1))
        });
        let named_reasons = named.into_iter().map(|(_, details)| details).collect();
        GoImportDiagnosticBinding {
            local_name: local_name.into(),
            source_spelling,
            provider_package_id: provider.and_then(|row| row.package_id),
            provider_path: provider.and_then(|row| {
                row.provider_path
                    .clone()
                    .or_else(|| row.modeled_provider.as_ref().map(|p| p.import_path.clone()))
            }),
            has_source_declarations: provider.is_some_and(|row| row.has_source_declarations),
            completion,
            completion_display,
            named_reasons,
        }
    }

    /// Bind explicit aliases and selected canonical package names in this file.
    /// Positioned prefixes are answered later by the demand-root provider.
    /// Package bindings never establish a nominal receiver type.
    #[doc(hidden)]
    pub fn go_import_binding_context(
        &self,
        context_id: i64,
        caller_path: &str,
        source_role: &str,
        cancellation: &CancellationToken,
    ) -> Result<GoPreparedImportContextOutcome> {
        if cancellation.is_cancelled() {
            return Ok(GoPreparedImportContextOutcome::Cancelled);
        }
        let Some(selection) = go_read_or!(
            self.go_context_selection(context_id, source_role, cancellation),
            GoPreparedImportContextOutcome::Cancelled
        ) else {
            return Ok(GoPreparedImportContextOutcome::Unavailable);
        };
        self.go_import_binding_context_for_selection(
            context_id,
            caller_path,
            source_role,
            &selection,
            GoPreparationStage::Full,
            cancellation,
        )
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_import_binding_context_for_selection(
        &self,
        context_id: i64,
        caller_path: &str,
        source_role: &str,
        selection: &GoContextSelection,
        stage: GoPreparationStage,
        cancellation: &CancellationToken,
    ) -> Result<GoPreparedImportContextOutcome> {
        let package_context = match stage {
            GoPreparationStage::Full => self.go_package_context_for_selection(
                context_id,
                caller_path,
                source_role,
                selection,
                cancellation,
            )?,
            GoPreparationStage::ImportBase => self.go_dot_import_context_for_selection(
                context_id,
                caller_path,
                source_role,
                selection,
                cancellation,
            )?,
        };
        let (context, package_inventory) = match package_context {
            GoDotImportContext::Ready { context, inventory } => (context, inventory),
            GoDotImportContext::Unavailable => {
                return Ok(GoPreparedImportContextOutcome::Unavailable);
            }
            GoDotImportContext::Cancelled => {
                return Ok(GoPreparedImportContextOutcome::Cancelled);
            }
        };
        let source = go_read_or!(
            self.go_mount_for_path(caller_path, cancellation),
            GoPreparedImportContextOutcome::Cancelled
        )
        .expect("package context validated its caller mount");
        let record = self
            .ready
            .inventory
            .mount_record_by_ordinal(source.ordinal())?;
        let connection = self.ready.inventory.connection();
        let version = go_read_or!(
            self.ready.go_placement_version(&record, cancellation),
            GoPreparedImportContextOutcome::Cancelled
        )
        .expect("package context requires a selected placement");
        let witness = go_read_or!(
            self.go_world_witness(context_id, source.ordinal(), cancellation),
            GoPreparedImportContextOutcome::Cancelled
        );
        let authority =
            GoImportAuthority::new(source.ordinal(), context_id, version, source_role, witness);
        if !self.go_import_inputs_loaded(&authority)
            && !self.load_go_import_inputs(
                context_id,
                &[(source.ordinal(), version, source_role, authority.clone())],
                cancellation,
            )?
        {
            return Ok(GoPreparedImportContextOutcome::Cancelled);
        }
        let cache = self.go_import_inputs.borrow();
        let inputs = cache
            .mounts
            .get(&source.ordinal().get())
            .expect("Go syntax inputs were loaded for the caller mount")
            .clone();
        let selected = cache
            .selected
            .get(&authority)
            .expect("Go import inputs were loaded for the caller authority");
        debug_assert_eq!(selected.authority, authority);
        let selected = selected.clone();
        drop(cache);
        let Some(imports) =
            super::super::source_facts::read_source_imports(connection, record.blob_id(), &|| {
                !cancellation.is_cancelled()
            })?
        else {
            return Ok(GoPreparedImportContextOutcome::Cancelled);
        };
        let names = self.ready.shared_names();
        let lexical = self.ready.lexical_source();
        let completion = context.inventory_completion().clone();
        let gaps: Vec<serde_json::Value> = serde_json::from_str(&selection.evidence)
            .map_err(|error| StoreError::corrupt(format!("invalid Go context gaps: {error}")))?;
        let mut diagnostic_view = GoImportDiagnosticView::default();
        for gap in gaps {
            if let Some(
                code @ ("missing_source_package_authority" | "unavailable_source_publication"),
            ) = gap.get("code").and_then(serde_json::Value::as_str)
            {
                let file = gap
                    .get("evidence")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        StoreError::corrupt("Go source authority gap has no file evidence")
                    })?;
                diagnostic_view
                    .source_authority_gaps
                    .push(GoSourceAuthorityGap {
                        code: code.into(),
                        file: file.into(),
                    });
            }
        }
        // Dot and blank imports do not create lexical binding descriptors, but
        // their selected provider authority is still diagnostic input.
        for import in &imports {
            let Some(alias @ ("." | "_")) = import.alias.as_deref() else {
                continue;
            };
            let Some(path) = &import.path else {
                continue;
            };
            let spelling = path.segments.join("/");
            let provider = selected.imports.get(&spelling);
            let import_completion = self.go_import_completion_for(
                context_id,
                version,
                source_role,
                &spelling,
                provider,
                &completion,
            );
            diagnostic_view
                .bindings
                .push(self.go_import_diagnostic_binding(
                    alias,
                    spelling,
                    provider,
                    import_completion,
                ));
        }
        let mut bindings = Vec::new();
        let mut import_packages = HashMap::default();
        let mut modeled_imports = HashMap::default();
        // The strict source-import publication was read above. Every ordinary
        // import must have a native binder before absence can prove NotImport.
        let covered_imports: HashSet<_> = inputs
            .bindings
            .values()
            .map(|row| row.source_import)
            .collect();
        if imports.iter().enumerate().any(|(index, import)| {
            !matches!(import.alias.as_deref(), Some("_" | "."))
                && (!covered_imports.contains(&index) || import.path.is_none())
        }) {
            return Ok(GoPreparedImportContextOutcome::Unavailable);
        }
        let mut import_name_completion = ResolutionCompletion::Complete;
        for row in inputs.bindings.into_values() {
            if cancellation.is_cancelled() {
                return Ok(GoPreparedImportContextOutcome::Cancelled);
            }
            if row.metadata.kind == ResolutionGoPackageImportKind::Blank {
                continue;
            }
            let import = imports.get(row.source_import).ok_or_else(|| {
                StoreError::corrupt("Go import metadata names absent source import")
            })?;
            let Some(path) = &import.path else {
                return Err(StoreError::corrupt(
                    "Go package import has no structured source path",
                ));
            };
            let spelling = path.segments.join("/");
            let selected = selected.imports.get(&spelling);
            let import_completion = self.go_import_completion_for(
                context_id,
                version,
                source_role,
                &spelling,
                selected,
                &completion,
            );
            let package_name = selected.and_then(|row| row.package_name.as_deref());
            let package_id = selected.and_then(|row| row.package_id);
            let modeled_provider = selected.and_then(|row| row.modeled_provider.as_ref());
            let presumed =
                import.alias.is_none() && package_name.is_none() && modeled_provider.is_none();
            let Some(name) = import
                .alias
                .as_deref()
                .or(package_name)
                .or(modeled_provider.map(|provider| provider.package_name.as_str()))
                .or_else(|| {
                    presumed
                        .then(|| path.segments.last().map(String::as_str))
                        .flatten()
                })
            else {
                continue;
            };
            if presumed {
                assert!(
                    !matches!(import_completion, ResolutionCompletion::Complete),
                    "a presumed binder requires an unresolved provider"
                );
            }
            // An incomplete provider can retain a nonempty tool package name.
            // Only provider completeness certifies that name; importer errors
            // do not weaken a fully known provider's declared name.
            if import.alias.is_none()
                && (presumed
                    || (package_name.is_some()
                        && !selected.is_some_and(|row| row.package_name_complete))
                    || (modeled_provider.is_some()
                        && import_completion != ResolutionCompletion::Complete))
            {
                assert_ne!(
                    import_completion,
                    ResolutionCompletion::Complete,
                    "an unproved import name has an existing provider obligation"
                );
                import_name_completion = import_name_completion.combine(&import_completion);
            }
            diagnostic_view
                .bindings
                .push(self.go_import_diagnostic_binding(
                    name,
                    spelling.clone(),
                    selected,
                    import_completion.clone(),
                ));
            let Some(definition_node) =
                lexical.lookup_definition_node(row.metadata.definition, cancellation)?
            else {
                if cancellation.is_cancelled() {
                    return Ok(GoPreparedImportContextOutcome::Cancelled);
                }
                return Err(StoreError::corrupt(
                    "Go import metadata has no selected definition node",
                ));
            };
            if package_name.is_some() {
                import_packages.insert(
                    (source.ordinal(), row.metadata.definition),
                    package_id.expect("a durable package clause has a provider row"),
                );
            }
            if let Some(provider) = modeled_provider {
                modeled_imports.insert(
                    (source.ordinal(), row.metadata.definition),
                    provider.clone(),
                );
            }
            let binding = SelectedGoImportBindingDescriptor::new(
                source.fragment(),
                &row.metadata,
                definition_node,
                ResolutionLookupSemanticRecipe::new(
                    Language::Go,
                    ResolutionNamespace::Package,
                    name,
                )
                .semantic(&names),
                import_completion,
            );
            bindings.push(
                if !selected.is_some_and(|row| row.has_source_declarations) {
                    binding.with_unindexed_provider(spelling.into(), package_id)
                } else {
                    binding
                },
            );
        }
        let mounts = self.mount_table();
        let Some(context) = context.extend_go_import_bindings(
            bindings,
            cancellation,
            &selected_mount_lookup(mounts),
        )?
        else {
            return Ok(GoPreparedImportContextOutcome::Cancelled);
        };
        let (world, caller_package_id) = go_read_or!(
            self.go_world_witness(context_id, source.ordinal(), cancellation),
            GoPreparedImportContextOutcome::Cancelled
        );
        let demand = GoDemandContext {
            context_id,
            world,
            caller_package_id,
            import_packages,
            modeled_imports,
            import_name_completions: HashMap::from_iter([(
                source.ordinal(),
                import_name_completion,
            )]),
            context_completions: HashMap::from_iter([(
                source.ordinal(),
                context.inventory_completion().clone(),
            )]),
        };
        self.record_go_package_inventory_state(&package_inventory);
        Ok(GoPreparedImportContextOutcome::Ready(Box::new(
            GoPreparedImportContext {
                stage,
                context,
                demand,
                source_import_refusals: selected
                    .imports
                    .values()
                    .filter_map(|row| row.source_refusal.clone())
                    .collect(),
                package_inventory,
                blueprint: None,
                diagnostic_view: Some(diagnostic_view),
            },
        )))
    }

    /// Test-only oracle for the historical eager qualified-prefix compiler.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_eager_import_binding_context(
        &self,
        context_id: i64,
        caller_path: &str,
        source_role: &str,
        cancellation: &CancellationToken,
    ) -> Result<GoDotImportContext> {
        let prepared = match self.go_import_binding_context(
            context_id,
            caller_path,
            source_role,
            cancellation,
        )? {
            GoPreparedImportContextOutcome::Ready(prepared) => prepared,
            GoPreparedImportContextOutcome::Unavailable => {
                return Ok(GoDotImportContext::Unavailable);
            }
            GoPreparedImportContextOutcome::Cancelled => {
                return Ok(GoDotImportContext::Cancelled);
            }
        };
        let source = self
            .mount_table()
            .mount_for_path("go", caller_path)?
            .expect("prepared Go context has a selected source mount");
        let providers = prepared
            .demand
            .import_packages
            .iter()
            .filter_map(|((mount, semantic), package)| {
                (*mount == source.ordinal()).then_some((*semantic, *package))
            })
            .collect::<HashMap<_, _>>();
        self.go_eager_qualified_import_context(
            prepared.context,
            source.ordinal(),
            context_id,
            &providers,
            prepared.package_inventory,
            cancellation,
            &ResolutionSession::unbounded(),
        )
    }

    /// Authorize package exports only through definitions actually reached by
    /// the positioned lexical prefix. Local values and types remain blockers.
    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::too_many_arguments)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn go_eager_qualified_import_context(
        &self,
        context: SelectedResolutionContextSet,
        source: SelectedResolutionMountOrdinal,
        context_id: i64,
        providers: &HashMap<SemanticId, i64>,
        inventory: GoPackageInventoryState,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoDotImportContext> {
        let lexical = self.ready.lexical_source();
        let identities = self.ready.context_identities.clone();
        let mut halves = Vec::new();
        let outcome = visit_selected_root_import_half_pages(
            &identities,
            &lexical,
            &lexical,
            Some(&[source]),
            cancellation,
            &mut FactPageVisitor::new(&mut |page| {
                halves.extend(
                    page.iter()
                        .filter(|half| {
                            matches!(
                                half,
                                SelectedRootPathHalf::Reference {
                                    prefix_reference: Some(_),
                                    ..
                                }
                            )
                        })
                        .cloned(),
                );
                Ok(true)
            }),
        )?;
        if outcome.is_cancelled() {
            return Ok(GoDotImportContext::Cancelled);
        }
        if halves.is_empty() {
            return Ok(GoDotImportContext::Ready { context, inventory });
        }
        let mut references = halves
            .iter()
            .map(|half| match half {
                SelectedRootPathHalf::Reference {
                    prefix_reference: Some(reference),
                    route,
                    ..
                } => {
                    assert!(
                        route.is_empty(),
                        "Go package qualifier has exactly one prefix segment"
                    );
                    *reference
                }
                _ => unreachable!("qualified reference filter"),
            })
            .collect::<Vec<_>>();
        references.sort_unstable();
        references.dedup();
        let Some(blueprint) = self.prepare_prefix_blueprint(context.clone(), cancellation)? else {
            return Ok(GoDotImportContext::Cancelled);
        };
        let typed = self.ready.typed_source();
        let resolutions = blueprint.with_forward_operation_in_session(
            &lexical,
            &lexical,
            &typed,
            &crate::analyzer::resolution::fact_resolution::NOOP_LEXICAL_ANSWER_FINALIZER,
            cancellation,
            session,
            |operation| {
                let mut resolutions = HashMap::default();
                for references in references.chunks(MAX_REFERENCE_SEEDS_PER_BATCH) {
                    let batch = operation.resolve_references_with_metrics(
                        references,
                        &mut ResolutionBatchMetrics::default(),
                    )?;
                    if cancellation.is_cancelled()
                        || batch
                            .completion()
                            .contains_reason(ResolutionIncompleteReason::Cancelled)
                    {
                        return Ok(None);
                    }
                    for answer in batch.answers() {
                        let binding = answer.answer().binding();
                        assert_eq!(
                            answer
                                .answer()
                                .site_metadata()
                                .expect("positioned Go prefix metadata")
                                .namespace(),
                            ResolutionNamespace::TypeOrValue
                        );
                        resolutions.insert(
                            answer.reference(),
                            (binding.targets().to_vec(), binding.completion().clone()),
                        );
                    }
                }
                Ok(Some(resolutions))
            },
        )?;
        let Some(resolutions) = resolutions else {
            return Ok(GoDotImportContext::Cancelled);
        };
        let mut bridges = Vec::new();
        for half in halves {
            let SelectedRootPathHalf::Reference {
                identity,
                prefix_reference: Some(prefix),
                token,
                anchor,
                anchor_semantic,
                demand,
                ..
            } = half
            else {
                unreachable!("qualified reference filter")
            };
            let (targets, completion) = resolutions
                .get(&prefix)
                .expect("every requested prefix has an answer");
            let SelectedLookupRecipeReadOutcome::Ready(recipes) = lexical.lookup_semantic_recipes(
                &[SelectedLookupRecipeRequest {
                    fragment: identity.fragment(),
                    semantic: demand,
                }],
                cancellation,
                None,
            )?
            else {
                return Ok(GoDotImportContext::Cancelled);
            };
            let recipe =
                recipes.into_iter().next().flatten().ok_or_else(|| {
                    StoreError::corrupt("Go qualified demand lacks lookup recipe")
                })?;
            for target in targets {
                let Some(package) = providers.get(target) else {
                    continue;
                };
                let connection = self.ready.inventory.connection();
                let mut statement = connection.prepare_cached(NAMED_IMPORT_TARGET_MOUNTS)?;
                let mut rows = statement.query(rusqlite::params![context_id, package])?;
                while let Some(row) = rows.next()? {
                    if cancellation.is_cancelled() {
                        return Ok(GoDotImportContext::Cancelled);
                    }
                    let ordinal = SelectedResolutionMountOrdinal::new(row.get(0)?);
                    let outcome = visit_selected_root_export_half_pages(
                        &identities,
                        &lexical,
                        &lexical,
                        Some(&[ordinal]),
                        cancellation,
                        &mut FactPageVisitor::new(&mut |page| {
                            for export in page {
                                let SelectedRootPathHalf::Export {
                                    identity: target,
                                    token: export_token,
                                    demand: export_demand,
                                    ..
                                } = export
                                else {
                                    unreachable!("export-only visitor")
                                };
                                if *export_demand == demand {
                                    bridges.push(SelectedRootBridgeDescriptor::from_selected_path_tokens_with_prefix(
                                        identity.fragment(), Language::Go, token, anchor, anchor_semantic,
                                        target.fragment(), Language::Go, *export_token, prefix,
                                        Vec::new(), recipe.clone(), recipe.clone(),
                                        completion.combine(context.inventory_completion()),
                                    ).with_selected_export(&self.ready.shared_names(), export));
                                }
                            }
                            Ok(true)
                        }),
                    )?;
                    if outcome.is_cancelled() {
                        return Ok(GoDotImportContext::Cancelled);
                    }
                }
            }
        }
        let mounts = self.mount_table();
        Ok(
            match context.extend_root_bridges(
                bridges,
                cancellation,
                None,
                &selected_mount_lookup(mounts),
            )? {
                Some(context) => GoDotImportContext::Ready { context, inventory },
                None => GoDotImportContext::Cancelled,
            },
        )
    }
}

pub(crate) const NAMED_IMPORT_TARGET_MOUNTS: &str = r#"
SELECT mounted.mount_ordinal
FROM temp.selected_go_context_source_files provider
JOIN main.go_package_instances package ON package.context_id=provider.context_id AND package.package_id=provider.package_id
JOIN temp.selected_resolution_mounts mounted ON mounted.file_version_id=provider.file_version_id
JOIN temp.selected_resolution_scope_mounts selected ON selected.mount_ordinal=mounted.mount_ordinal
WHERE provider.context_id=?1 AND provider.package_id=?2
 AND (provider.source_role='go' OR (provider.source_role='test' AND package.for_test<>''))
 AND mounted.storage_language='go'
UNION ALL
SELECT placed.mount_ordinal
FROM temp.selected_go_context_source_files provider
JOIN main.go_package_instances package ON package.context_id=provider.context_id AND package.package_id=provider.package_id
JOIN temp.selected_go_transient_placements placed ON placed.file_version_id=provider.file_version_id
JOIN temp.selected_resolution_scope_mounts selected ON selected.mount_ordinal=placed.mount_ordinal
WHERE provider.context_id=?1 AND provider.package_id=?2
 AND (provider.source_role='go' OR (provider.source_role='test' AND package.for_test<>''))
"#;

pub(crate) static GO_INTERVAL_GO_GRAPH_FILE_EXCLUSION_0_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"SELECT EXISTS(SELECT 1 FROM ({})
             WHERE context_id=?1 AND file_version_id=?2 AND source_role='ignored')"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

pub(crate) static GO_INTERVAL_GO_GRAPH_FILE_EXCLUSION_1_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"SELECT EXISTS(SELECT 1 FROM ({}) source
             JOIN main.go_package_instances package USING(package_id)
             JOIN main.go_context_publications publication ON publication.context_id=source.context_id
             JOIN main.go_context_selections selection ON selection.selection_id=publication.selection_id
             JOIN temp.selected_workspace_revisions selected
               ON selected.workspace_id=selection.workspace_id AND selected.lang=selection.lang
              AND selected.generation=selection.generation
              AND publication.valid_from<=selected.revision AND (publication.valid_until IS NULL OR selected.revision<publication.valid_until)
             WHERE source.file_version_id=?1 AND package.provider_provenance='source_inventory')"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

pub(crate) const DOMAIN_FOR_MODULE_SQL: &str = r#"
SELECT c.context_id, s.domain_dir, s.gowork_path,
       (SELECT json_extract(gap.value, '$.evidence') FROM json_each(c.gaps) gap
        WHERE json_extract(gap.value, '$.code')='domain_discovery_failed' LIMIT 1)
FROM go_context_domain_modules m
JOIN go_context_publications c ON c.context_id=m.context_id
JOIN go_context_selections s ON s.selection_id=c.selection_id
WHERE m.module_dir=?6 AND s.workspace_id=?1 AND s.lang='go' AND s.generation=?2
  AND s.base_profile_digest=?4 AND s.derivation_identity=?5
  AND c.valid_from<=?3 AND (c.valid_until IS NULL OR ?3<c.valid_until)
"#;

impl super::super::cache_budget::RetainedBytes for GoPreparedContextCacheKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + brokk_bifrost_core::allocation_size::allocation_size(self.caller_path.capacity())
            + brokk_bifrost_core::allocation_size::allocation_size(self.source_role.capacity())
            + self.active_model_set_hash.as_ref().map_or(0, |value| {
                brokk_bifrost_core::allocation_size::allocation_size(value.capacity())
            })
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use crate::analyzer::resolution::local_identity::PerRequestSharedNames;
    use crate::analyzer::resolution::{ExternalOwnerIdentity, ExternalOwnerLanguage};
    use crate::analyzer::semantic_model::{ModelProvider, ModelSymbolRef};

    #[test]
    fn go_external_type_witness_validates_only_under_its_exact_authority() {
        use super::super::go_demand::{
            GoExternalTypeWitness, GoTerminalAuthority, GoTerminalDemand,
        };
        use crate::analyzer::semantic_model::overlay::SemanticModelSymbolKind;

        let names = PerRequestSharedNames::new();
        let identities = SelectedContextIdentities::new();
        let external = identities.external_owner_semantic_for_language(
            ExternalOwnerLanguage::Go,
            &ExternalOwnerIdentity {
                provider_id: std::sync::Arc::from("pack-digest"),
                owner_fqn: std::sync::Arc::from("net.Addr"),
            },
            &names,
        );
        let reference = SemanticId::for_test(b"go-addr-reference");
        let slot = SemanticId::for_test(b"go-addr-slot");
        let binder = SemanticId::for_test(b"go-net-binder");
        let import = |pack_digest: &str| GoSelectedExternalImport {
            source_spelling: "net".into(),
            import_path: "net".into(),
            package_name: "net".into(),
            provenance: GoExternalPackageProvenance::SemanticModel {
                symbol_id: "package.net".into(),
                pack_id: "go-net".into(),
                pack_digest: pack_digest.into(),
                record_id: "net".into(),
            },
        };
        let seed = crate::analyzer::resolution::SeedReadAuthority {
            request: 7,
            content_epoch: 11,
            scope: [3; 32],
        };
        // The qualified root in the caller's own file has no source context,
        // so its provider rows read the operation's caller demand.
        let caller = GoTerminalAuthority {
            demand: GoTerminalDemand::Caller {
                context_id: 1,
                caller: SelectedResolutionMountOrdinal::new(1),
                preparation: None,
            },
            binder_import: import("pack-digest"),
            active_model_set_hash: "models-a".into(),
            seed_authority: seed,
        };
        identities.record_go_external_type_witness(
            reference,
            slot,
            binder,
            GoExternalTypeWitness {
                source_node: BindingNodeId::local(1, 1),
                owner_semantic: external,
                owner_provider: ModelProvider {
                    pack_id: "go-net".into(),
                    pack_version: "1.0.0".into(),
                    pack_digest: "pack-digest".into(),
                },
                qualified_name: "net.Addr".into(),
                kind: SemanticModelSymbolKind::Interface,
                authority: caller.clone(),
            },
        );
        let key = (reference, slot, binder);
        let owner = identities
            .validated_external_owner(&key, &caller)
            .expect("the caller-demand witness validates under its own authority");
        assert_eq!(owner.semantic, external);
        assert_eq!(owner.reference, reference);

        let other_models = GoTerminalAuthority {
            active_model_set_hash: "models-b".into(),
            ..caller.clone()
        };
        assert_eq!(
            identities.validated_external_owner(&key, &other_models),
            None
        );
        let prepared = GoTerminalAuthority {
            demand: GoTerminalDemand::Prepared(GoPreparedContextKey {
                kind: GoPreparedContextKind::File,
                stage: GoPreparationStage::Full,
                context_id: 1,
                world: None,
                caller_package_id: None,
                caller_mount: SelectedResolutionMountOrdinal::new(1),
                caller_path: "net.go".into(),
                source_role: "go".into(),
                scope: seed.scope,
                stage_epoch: (seed.content_epoch, 0),
            }),
            ..caller.clone()
        };
        assert_eq!(identities.validated_external_owner(&key, &prepared), None);
        // The same question selected again under another authority keeps its
        // own witness; each validates only under its own authority.
        identities.record_go_external_type_witness(
            reference,
            slot,
            binder,
            GoExternalTypeWitness {
                source_node: BindingNodeId::local(1, 1),
                owner_semantic: external,
                owner_provider: ModelProvider {
                    pack_id: "go-net".into(),
                    pack_version: "1.0.0".into(),
                    pack_digest: "pack-digest".into(),
                },
                qualified_name: "net.Addr".into(),
                kind: SemanticModelSymbolKind::Interface,
                authority: prepared.clone(),
            },
        );
        assert_eq!(
            identities
                .validated_external_owner(&key, &prepared)
                .map(|owner| owner.authority),
            Some(prepared.clone())
        );
        assert_eq!(
            identities
                .validated_external_owner(&key, &caller)
                .map(|owner| owner.authority),
            Some(caller.clone())
        );
        let other_import = GoTerminalAuthority {
            binder_import: import("other-digest"),
            ..caller.clone()
        };
        assert_eq!(
            identities.validated_external_owner(&key, &other_import),
            None
        );
        let other_binder = (reference, slot, SemanticId::for_test(b"go-other-binder"));
        assert_eq!(
            identities.validated_external_owner(&other_binder, &caller),
            None
        );
    }

    fn snapshot(identities: SelectedContextIdentities) -> GoPreparedImportContextSnapshot {
        GoPreparedImportContextSnapshot {
            payload: GoPreparedImportContext {
                stage: GoPreparationStage::Full,
                context: SelectedResolutionContextSet::new(identities, Vec::new(), 0, &|_| {
                    Ok(None)
                })
                .unwrap(),
                demand: GoDemandContext {
                    context_id: 1,
                    world: None,
                    caller_package_id: None,
                    import_packages: HashMap::default(),
                    context_completions: HashMap::default(),
                    import_name_completions: HashMap::default(),
                    modeled_imports: HashMap::default(),
                },
                source_import_refusals: Vec::new(),
                package_inventory: GoPackageInventoryState::default(),
                blueprint: None,
                diagnostic_view: None,
            },
            shared_names: HashMap::default(),
        }
    }

    #[test]
    #[should_panic(expected = "diagnostic snapshot retains only canonical named reasons")]
    fn prepared_context_snapshot_rejects_unregistered_diagnostic_identity() {
        let mut cached = snapshot(SelectedContextIdentities::new());
        cached.payload.diagnostic_view = Some(GoImportDiagnosticView {
            bindings: vec![GoImportDiagnosticBinding {
                local_name: "missing".into(),
                source_spelling: "example.test/missing".into(),
                provider_package_id: None,
                provider_path: None,
                has_source_declarations: false,
                completion: ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::context_local(1)),
                ]),
                completion_display: String::new(),
                named_reasons: Vec::new(),
            }],
            source_authority_gaps: Vec::new(),
        });
        let _prepared = cached.restored_for_request(
            &SelectedContextIdentities::new(),
            &PerRequestSharedNames::new(),
        );
    }

    #[test]
    #[should_panic(
        expected = "external provider type identities cannot enter a prepared-context snapshot"
    )]
    fn prepared_context_snapshot_rejects_go_provider_boundary() {
        let names = PerRequestSharedNames::new();
        let identities = SelectedContextIdentities::new();
        let identity = SemanticId::shared_name(names.intern([1; 32]));
        identities.record_jvm_external_provider_type_identity(
            ExternalOwnerLanguage::Go,
            identity,
            identity,
            identity,
            identity,
        );
        let _prepared =
            snapshot(identities).restored_for_request(&SelectedContextIdentities::new(), &names);
    }

    #[test]
    #[should_panic(expected = "external owners cannot enter a prepared-context snapshot")]
    fn prepared_context_snapshot_rejects_go_external_owner() {
        let names = PerRequestSharedNames::new();
        let identities = SelectedContextIdentities::new();
        identities.external_owner_semantic_for_language(
            ExternalOwnerLanguage::Go,
            &ExternalOwnerIdentity {
                provider_id: Arc::from("test-provider"),
                owner_fqn: Arc::from("example.test/Owner"),
            },
            &names,
        );
        let _prepared =
            snapshot(identities).restored_for_request(&SelectedContextIdentities::new(), &names);
    }

    /// A kind outside the Go allow-list, here a JVM owner, is refused in
    /// release builds too, not only by a debug assertion.
    #[test]
    #[should_panic(expected = "external owners cannot enter a prepared-context snapshot")]
    fn prepared_context_snapshot_rejects_identity_outside_go_allow_list() {
        let names = PerRequestSharedNames::new();
        let identities = SelectedContextIdentities::new();
        identities.external_owner_semantic_for_language(
            ExternalOwnerLanguage::Jvm,
            &ExternalOwnerIdentity {
                provider_id: Arc::from("test-provider"),
                owner_fqn: Arc::from("example.Owner"),
            },
            &names,
        );
        let _prepared =
            snapshot(identities).restored_for_request(&SelectedContextIdentities::new(), &names);
    }

    #[test]
    #[should_panic(expected = "model member tokens cannot enter a prepared-context snapshot")]
    fn prepared_context_snapshot_rejects_model_member_token() {
        let names = PerRequestSharedNames::new();
        let identities = SelectedContextIdentities::new();
        let member = ModelSymbolRef {
            symbol_id: "owner.method".into(),
            provider: ModelProvider {
                pack_id: "test-pack".into(),
                pack_version: "1".into(),
                pack_digest: "digest".into(),
            },
        };
        let token = identities.model_member_semantic(&member, &names);
        assert_eq!(identities.model_member_identity(token), Some(member));
        let isolated = identities.isolated_clone();
        let restored = SelectedContextIdentities::new();
        restored.copy_from_empty(&isolated);
        assert!(!restored.is_empty());
        let _prepared =
            snapshot(restored).restored_for_request(&SelectedContextIdentities::new(), &names);
    }
}

#[cfg(test)]
mod blueprint_witness_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: post-guard Go preparation retains its blueprint authority"
    )]
    fn go_blueprint_witness_rejects_changed_inventory_and_dead_tokens() {
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let cancellation = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "go",
                Language::Go,
            ),
        ];
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture opens")
        };
        let context = operation
            .empty_contexts(&ResolutionCompletion::Complete)
            .unwrap();
        let inventory = GoPackageInventoryState::default();
        let session = ResolutionSession::unbounded();
        let publish = || {
            operation
                .publish_provider_context(context.clone(), &cancellation, &session, |_| {
                    Ok(ContextRegistrationOutcome::Ready)
                })
                .unwrap()
                .unwrap()
        };
        operation.record_go_package_inventory_state(&inventory);
        use crate::analyzer::resolution::go_external_authority::{
            GoBuildWorld, GoDeclaringPackage, GoWorldPlacement,
        };
        let mount = SelectedResolutionMountOrdinal::new(0);
        let scope = operation.ready.inventory.scope_identity();
        let epoch = operation.ready.inventory.staged_read_epoch();
        let world = operation
            .select_go_world(1, GoBuildWorld::Production, &cancellation)
            .unwrap()
            .unwrap();
        let placement = GoWorldPlacement {
            world: GoBuildWorld::Production,
            context_id: 1,
            package_id: 7,
            mount,
            file_version_id: Some(9),
            source_role: "go".into(),
        };
        {
            let mut memo = operation.ready.go_definition_contexts.borrow_mut();
            memo.production_placements.insert(
                ((1, GoBuildWorld::Production, scope, epoch), 0),
                (GoDeclaringPackage::Selected(7), Some(placement)),
            );
            memo.top_level_worlds.insert(
                (1, 0, "go".into(), scope, epoch),
                (GoBuildWorld::Production, 7),
            );
        }
        let guarded_key = {
            let _guard = operation.enter_go_world(world);
            operation.go_file_preparation_key(1, mount, "fixture.go", "go")
        };
        let key = operation.go_file_preparation_key(1, mount, "fixture.go", "go");
        assert_eq!(key, guarded_key);
        assert_eq!(key.world, Some(GoBuildWorld::Production));
        assert_eq!(key.caller_package_id, Some(7));
        operation.go_prepared_contexts.admit(
            key.clone(),
            GoPreparedImportContext {
                stage: GoPreparationStage::Full,
                context: context.clone(),
                demand: GoDemandContext {
                    context_id: 1,
                    world: None,
                    caller_package_id: None,
                    import_packages: HashMap::default(),
                    context_completions: HashMap::default(),
                    import_name_completions: HashMap::default(),
                    modeled_imports: HashMap::default(),
                },
                source_import_refusals: Vec::new(),
                package_inventory: inventory.clone(),
                blueprint: None,
                diagnostic_view: None,
            },
        );
        let make_handle = || -> GoBlueprintHandle { std::sync::Arc::new(publish()) };
        operation.record_go_package_inventory_state(&inventory);
        let first = make_handle();
        let weak = std::sync::Arc::downgrade(&first);
        assert!(operation.record_go_published_blueprint(
            key.clone(),
            first,
            context.clone(),
            inventory.clone()
        ));
        let bytes = operation
            .go_prepared_contexts
            .published_blueprints
            .borrow()
            .get(&key)
            .unwrap()
            .estimated_bytes;
        assert_eq!(
            operation
                .go_prepared_contexts
                .published_blueprints
                .borrow()
                .weighed_bytes(),
            bytes
        );
        let mut direct_key = key.clone();
        direct_key.caller_path.push_str("-other");
        let direct = make_handle();
        let direct_weak = std::sync::Arc::downgrade(&direct);
        assert!(operation.record_go_published_blueprint(
            direct_key.clone(),
            direct,
            context.clone(),
            inventory.clone()
        ));
        {
            let mut memo = operation
                .go_prepared_contexts
                .published_blueprints
                .borrow_mut();
            let direct_bytes = memo.get(&direct_key).unwrap().estimated_bytes;
            memo.remove_weighed(&direct_key, direct_bytes);
            assert_eq!(memo.weighed_bytes(), bytes);
        }
        assert!(direct_weak.upgrade().is_none());
        assert!(
            operation
                .go_prepared_contexts
                .inspect(&key, |prepared| prepared.blueprint.is_none())
                .unwrap()
        );
        assert!(
            operation
                .reusable_go_blueprint_for_key(&key, None, &context, &inventory)
                .is_some()
        );
        let foreign = make_handle();
        assert!(
            operation
                .reusable_go_blueprint_for_key(&key, Some(&foreign), &context, &inventory)
                .is_none()
        );
        drop(foreign);
        operation.record_go_package_inventory_state(&inventory);
        assert!(
            operation
                .reusable_go_blueprint_for_key(&key, None, &context, &inventory)
                .is_some()
        );
        let different = context
            .clone()
            .with_identity_space(SelectedContextIdentities::new());
        assert!(
            operation
                .reusable_go_blueprint_for_key(&key, None, &different, &inventory)
                .is_none()
        );
        operation.record_go_package_inventory_state(&GoPackageInventoryState {
            complete: true,
            fragments: [(BindingFragmentId::at_ordinal(0), true)]
                .into_iter()
                .collect(),
        });
        assert!(weak.upgrade().is_none());
        let small = make_handle();
        let limit = GoPublishedBlueprint::estimate_bytes(
            &key,
            concrete_fact_blueprint(small.as_ref()).unwrap(),
            &context,
            &inventory,
        );
        *operation
            .go_prepared_contexts
            .published_blueprints
            .borrow_mut() =
            super::super::super::selected_read_memo::ExactReadMemo::with_caps(8, limit);
        operation.go_prepared_contexts.witness_generation.set(None);
        let small_weak = std::sync::Arc::downgrade(&small);
        assert!(operation.record_go_published_blueprint(
            key.clone(),
            small,
            context.clone(),
            inventory.clone()
        ));
        let mut large_context = context.clone();
        large_context.mounts = vec![
                crate::analyzer::resolution::SelectedResolutionMountContext::new(
                    SelectedResolutionMountOrdinal::new(0),
                    BindingFragmentId::at_ordinal(0),
                    Language::Go,
                    Vec::new(),
                    ResolutionCompletion::Complete,
                )
                .unwrap();
                256
            ]
        .into_boxed_slice();
        let large = make_handle();
        let large_weak = std::sync::Arc::downgrade(&large);
        assert!(!operation.record_go_published_blueprint(
            key.clone(),
            large,
            large_context,
            inventory.clone()
        ));
        assert!(small_weak.upgrade().is_none());
        assert!(large_weak.upgrade().is_none());
        assert_eq!(
            operation
                .go_prepared_contexts
                .published_blueprints
                .borrow()
                .weighed_bytes(),
            0
        );
        assert_eq!(
            operation
                .go_prepared_contexts
                .published_blueprints
                .borrow()
                .weighed_bytes(),
            0
        );
        assert!(
            operation
                .reusable_go_blueprint_for_key(&key, None, &context, &inventory)
                .is_none()
        );
        let next = make_handle();
        let weak = std::sync::Arc::downgrade(&next);
        assert!(operation.record_go_published_blueprint(
            key.clone(),
            next,
            context.clone(),
            inventory.clone()
        ));
        let mut generation = operation.current_go_blueprint_witness_generation();
        generation.0[0] ^= 1;
        operation
            .go_prepared_contexts
            .witness_generation
            .set(Some(generation));
        assert!(
            operation
                .reusable_go_blueprint_for_key(&key, None, &context, &inventory)
                .is_none()
        );
        assert!(weak.upgrade().is_none());
        assert_eq!(
            operation
                .go_prepared_contexts
                .published_blueprints
                .borrow()
                .weighed_bytes(),
            0
        );
        let removable = make_handle();
        let removable_weak = std::sync::Arc::downgrade(&removable);
        assert!(operation.record_go_published_blueprint(
            key.clone(),
            removable,
            context.clone(),
            inventory.clone()
        ));
        {
            let mut memo = operation
                .go_prepared_contexts
                .published_blueprints
                .borrow_mut();
            let bytes = memo.get(&key).unwrap().estimated_bytes;
            memo.remove_weighed(&key, bytes);
            assert_eq!(memo.weighed_bytes(), 0);
        }
        assert!(removable_weak.upgrade().is_none());
        let old = make_handle();
        let weak = std::sync::Arc::downgrade(&old);
        assert!(operation.record_go_published_blueprint(
            key.clone(),
            old,
            context.clone(),
            inventory.clone()
        ));
        let new = make_handle();
        assert!(operation.record_go_published_blueprint(
            key.clone(),
            new,
            context.clone(),
            inventory.clone()
        ));
        assert!(weak.upgrade().is_none());
        let bytes = operation
            .go_prepared_contexts
            .published_blueprints
            .borrow()
            .get(&key)
            .unwrap()
            .estimated_bytes;
        assert_eq!(
            operation
                .go_prepared_contexts
                .published_blueprints
                .borrow()
                .weighed_bytes(),
            bytes
        );
        let cached_weak = {
            let memo = operation.go_prepared_contexts.published_blueprints.borrow();
            std::sync::Arc::downgrade(&memo.get(&key).unwrap().handle)
        };
        let token_epoch = operation
            .ready
            .inventory
            .published_context_invalidation_epoch();
        operation
            .ready
            .inventory
            .retain_published_context_tokens_at_most(0);
        assert_ne!(
            token_epoch,
            operation
                .ready
                .inventory
                .published_context_invalidation_epoch()
        );
        // Exercise the dead-token removal even when a stale generation tag is
        // forced current; normal rollback reaches the generation reset first.
        operation
            .go_prepared_contexts
            .witness_generation
            .set(Some(operation.current_go_blueprint_witness_generation()));
        assert!(
            operation
                .reusable_go_blueprint_for_key(&key, None, &context, &inventory)
                .is_none()
        );
        assert_eq!(
            operation
                .go_prepared_contexts
                .published_blueprints
                .borrow()
                .weighed_bytes(),
            0
        );
        assert!(cached_weak.upgrade().is_none());
        *operation
            .go_prepared_contexts
            .published_blueprints
            .borrow_mut() = super::super::super::selected_read_memo::ExactReadMemo::with_caps(8, 0);
        operation
            .go_prepared_contexts
            .invalidate_blueprint_witnesses();
        let refused = make_handle();
        let weak = std::sync::Arc::downgrade(&refused);
        assert!(!operation.record_go_published_blueprint(
            key.clone(),
            refused,
            context.clone(),
            inventory.clone()
        ));
        assert!(weak.upgrade().is_none());
        assert_eq!(
            operation
                .go_prepared_contexts
                .published_blueprints
                .borrow()
                .weighed_bytes(),
            0
        );
        operation
            .go_prepared_contexts
            .invalidate_blueprint_witnesses();
        let refused_again = make_handle();
        let weak = std::sync::Arc::downgrade(&refused_again);
        assert!(!operation.record_go_published_blueprint(
            key.clone(),
            refused_again,
            context.clone(),
            inventory.clone()
        ));
        assert!(weak.upgrade().is_none());
    }
}
