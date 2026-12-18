//! Whole-operation selected resolution over persisted and transient facts.
//!
//! This owner assembles one immutable native attempt, drops every borrowing
//! source/session, and then revalidates both the retained database inventory
//! and the live overlay generation before authorizing publication. It holds no
//! lease after return: `Current` is authorization at that final boundary, not
//! a long transaction or workspace lock.

pub use brokk_bifrost_resolution::operation::rust::{
    LocatedRustReferenceAnswers, SelectedNamedReason, SelectedNamedReasons,
    SelectedReferenceSearchAnswer, SelectedReferenceSourceSite, SelectedRustBindingDefinition,
    SelectedRustBindingDefinitionOutcome, SelectedRustBindingDefinitionUnitsOutcome,
    SelectedRustBindingOwner, SelectedRustBindingSite, SelectedRustBindingWorld,
    SelectedRustCallerReferenceOutcome, SelectedRustDefinitionSemanticOutcome,
    SelectedRustFileContextOutcome, SelectedRustGapFrontier, SelectedRustGapFrontierKind,
    SelectedRustMacroAnchor, SelectedRustMacroExpansionGap, SelectedRustMemberAttribution,
    SelectedRustMemberReach, SelectedRustReferenceAnswer, SelectedRustRowBindingCandidatesOutcome,
    SelectedRustSourceDefinition, SelectedRustSourceDefinitionProjection,
    SelectedRustTypeProjection,
};
use brokk_bifrost_rust::cfg::RustMacroDefinitionOutcome;
use brokk_bifrost_store_api::selection::run_selected_resolution_legacy;

pub use rust_crate_rows::RustAbsoluteRoot;

mod services;
pub(in crate::analyzer::store) use services::{
    selected_jvm_declaration_owner, selected_jvm_declaration_owner_with_memo_proof,
};
pub(in crate::analyzer::store) mod python_models;
pub(crate) use services::ReceiverProofBridge;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use services::UnrecordedSelectedServices;
pub use services::{
    ConfigurationCertificate, ModelRuntimeBases, SelectedAnalyzerServices,
    SelectedClassificationModels, SelectedExternalBindingRead, SelectedExternalBindingRequest,
    SelectedMacroFrontierReads, SelectedModelAuthority, SelectedSourceFileCertificate,
    SelectedSourceMembershipRecord, SelectedSourceMembershipRecording,
};

#[doc(hidden)]
pub mod go_context;
#[doc(hidden)]
pub mod go_hierarchy;
pub use go_context::{GO_EXTERNAL_MEMBER_UNPROVIDED, GO_IMPORT_INCOMPLETE};
#[doc(hidden)]
pub mod go_named;
pub(crate) use go_named::GoPreparedImportContext;

#[doc(hidden)]
pub use go_named::GoPreparedImportContextOutcome;

#[doc(hidden)]
pub mod go_demand;
use go_demand::GoForwardOperationContext;

mod csharp_access;
pub(crate) mod declaration_access;
#[doc(hidden)]
pub mod go_method_family;
#[doc(hidden)]
pub mod go_receiver_anchor;
#[doc(hidden)]
pub mod go_reverse_rows;
#[doc(hidden)]
pub mod go_same_package;
mod java_access;
#[doc(hidden)]
pub mod jvm_context;
// Integration slice S-I connects this walk to selected JVM operations.
#[expect(dead_code)]
mod inherited_member_walk;

fn missing_read_reuse_authority(context: &str) -> StoreError {
    StoreError::new(format!("{context} read reuse authority is unavailable"))
}

#[doc(hidden)]
pub mod direct_supertypes;
mod java_qualified_super;
#[doc(hidden)]
pub mod jvm_demand;
pub mod jvm_direct_supertypes;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod jvm_gap_reader;
mod jvm_hierarchy_order;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod jvm_reverse_rows;
#[cfg(any(test, feature = "test-support"))]
pub mod nominal_reverse;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod nominal_reverse_rows;
pub(in crate::analyzer) mod nominal_rules;
pub(in crate::analyzer::store) mod python_demand;
#[doc(hidden)]
pub use python_demand::{
    PythonDefinitionAnswer, PythonExternalSelectionState, PythonSelectedExternalImport,
    PythonSelectedImportBoundary,
};
mod python_hierarchy;
#[path = "resolution_operation/python_demand/lexical.rs"]
pub(crate) mod python_lexical;
#[doc(hidden)]
pub use python_hierarchy::{
    PythonClassHierarchy, PythonHierarchyOwner, PythonHierarchyRead, python_model_c3,
};
mod python_members;
#[cfg(any(test, feature = "test-support"))]
pub(super) use python_members::operations::{
    PYTHON_STRUCTURAL_IMPORT_CONTAINERS_SQL, PYTHON_STRUCTURAL_IMPORTED_BUILTINS_SQL,
    PYTHON_STRUCTURAL_IMPORTED_CELLS_SQL,
};
/// Exercise the real wrapper-head entry using a selected source token and its
/// request association owner. The controlled answer is a single external head;
/// production semantic-language dispatch, session adapter and Rust hook run.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn wrapper_head_coverage_for_test(
    ready: &ReadySelectedResolution<'_, '_>,
    boundary: SemanticId,
    cancellation: &CancellationToken,
) -> Result<
    Option<(
        Vec<crate::analyzer::resolution::selected_type_reads::WrapperPayloadProjection>,
        bool,
        crate::analyzer::resolution::ResolutionCompletion,
    )>,
> {
    crate::analyzer::resolution::fact_resolution::wrapper_head_coverage_for_sources_for_test(
        &ready.lexical_source(),
        &ready.typed_source(),
        ready.context_identities.clone(),
        boundary,
        cancellation,
    )
}
#[cfg(any(test, feature = "test-support"))]
pub use python_hierarchy::take_decorator_identity_count_for_test;
#[doc(hidden)]
pub use python_members::operations::PythonMutationQuery;
#[cfg(any(test, feature = "test-support"))]
pub use python_members::operations::take_python_mutation_query_count_for_test;
#[doc(hidden)]
pub mod python_reverse;
#[doc(hidden)]
pub mod source_demand;

#[doc(hidden)]
pub use jvm_context::JvmImportContext;
#[doc(hidden)]
pub use jvm_context::JvmImportContextGap;

#[doc(hidden)]
pub mod native_units;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use native_units::SelectedNativeAssignmentValue;

#[doc(hidden)]
pub use native_units::ExternalOwnerDefinitionAuthority;
#[doc(hidden)]
pub use native_units::NativeExternalMemberTarget;
#[doc(hidden)]
pub use native_units::ProjectedNativeMemberContext;
#[doc(hidden)]
pub use native_units::SelectedNativeDefinition;
#[doc(hidden)]
pub use native_units::SelectedNativeDefinitions;
#[doc(hidden)]
pub use native_units::SelectedNativeNamedArgument;
#[doc(hidden)]
pub use native_units::SelectedNativeReferenceTypes;
#[doc(hidden)]
pub use native_units::SelectedNativeReferenceUnits;
#[doc(hidden)]
pub use native_units::SelectedNativeTypes;

enum NativeLanguageDemand<'a> {
    None,
    Go {
        demand: Box<go_named::GoDemandContext>,
        receiver_overlay: Option<crate::analyzer::resolution::SelectedReceiverSlotOverride>,
        blueprint: Option<
            crate::analyzer::resolution::snapshot_api::SelectedFactResolutionBlueprintHandle,
        >,
        package_inventory: Box<go_context::GoPackageInventoryState>,
    },
    Python {
        environment: &'a super::python_unit_summaries::PythonSelectedEnvironment,
    },
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TEXTUAL_HAZARD_QUERY_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_textual_hazard_query_count() -> usize {
    TEXTUAL_HAZARD_QUERY_COUNT.with(|count| count.replace(0))
}

pub(super) struct NativeReferenceQuery<'a> {
    context: SelectedResolutionContextSet,
    locator: &'a SelectedSemanticLocator,
    cancellation: &'a CancellationToken,
    context_metrics: &'a mut SelectedResolutionContextMetrics,
    session: &'a ResolutionSession,
    artifacts: Option<&'a mut crate::analyzer::resolution::ForwardCandidateArtifactCache>,
    language_demand: NativeLanguageDemand<'a>,
    selected_import_gap: Option<(SemanticId, SemanticId)>,
    query_result_slot: Option<SemanticId>,
    point_metrics: Option<&'a mut ResolutionBatchMetrics>,
}

#[doc(hidden)]
mod package_bridges;
pub mod package_context;
use package_context::PackageReferenceReadKey;

#[doc(hidden)]
pub mod rust_crate_access;
pub(crate) use rust_crate_access::RustBlobActivity;

#[cfg(test)]
mod jsonb_corrupt_misc_tests;
mod root_bridges;
pub mod rust_closure_literals;
#[doc(hidden)]
pub mod rust_crate_context;
pub(super) mod rust_derive_helpers;
pub mod rust_function_shapes;
pub mod rust_macro_types;
pub(super) mod rust_textual_macro {
    //! The selected forward textual-macro walk, shared by dispatch and identity.
    use super::*;

    // Forward-only: macro_use is an import, not an expansion. Module descent
    // already visits its children. Exclude a start only when every recorded
    // effective path is macro_use; mixed cfg_attr paths remain hazards.
    // Published macro_use prelude bindings already answer closed extern-crate
    // export absence; those imports are not expansion hazards.
    pub(crate) const HAZARDS_SQL: &str = concat!(
        "WITH hazard_contexts AS (
          SELECT blob_id, occurrence_id, expanding_attribute_starts FROM source_rust_item_contexts
          WHERE blob_id=?1
        ),", include_str!("resolution_operation/rust_textual_macro_hazards.sql"),
        ", boundary_events AS (
          SELECT boundary.start_byte, NOT (boundary.kind=2 AND
                EXISTS (SELECT 1 FROM source_rust_macro_attributes AS attribute
                        WHERE attribute.blob_id=boundary.blob_id AND attribute.boundary_ordinal=boundary.ordinal)
                AND NOT EXISTS (
                  SELECT 1 FROM source_rust_macro_attributes AS attribute
                  WHERE attribute.blob_id=boundary.blob_id AND attribute.boundary_ordinal=boundary.ordinal
                  AND NOT ((SELECT count(*) FROM source_rust_macro_attribute_paths AS path
                            WHERE path.attribute_id=attribute.id)=1
                           AND EXISTS (SELECT 1 FROM source_rust_macro_attribute_paths AS path
                                       WHERE path.attribute_id=attribute.id AND path.ordinal=0 AND path.segment='macro_use'))
                )
              ) AS non_macro_use
          FROM source_rust_impl_census_boundaries AS boundary WHERE boundary.blob_id=?1
        ), hazard_events(context, start_byte, is_attribute, is_hazard, has_boundary, non_macro_use) AS (
          SELECT context, start_byte, is_attribute, 1, 0, 0 FROM hazards
          UNION ALL
          SELECT NULL, start_byte, 1, 0, 1, non_macro_use FROM boundary_events
        ), classified_hazards AS (
          SELECT context, start_byte, is_attribute, is_hazard,
            MAX(has_boundary) OVER (PARTITION BY start_byte) AS has_boundary,
            MAX(non_macro_use) OVER (PARTITION BY start_byte) AS non_macro_use
          FROM hazard_events
        ), forward_hazards(context, start_byte) AS (
          SELECT context, start_byte FROM classified_hazards
          WHERE is_hazard=1 AND (is_attribute=0 OR has_boundary=0 OR non_macro_use=1)
        )
        SELECT context.start_byte, context.end_byte, forward_hazards.start_byte
        FROM forward_hazards CROSS JOIN source_rust_item_contexts AS context
        ON context.blob_id=?1 AND context.occurrence_id=forward_hazards.context"
    );

    pub(super) struct Lookup<'a, 'conn, 'charge> {
        inventory: &'a SelectedResolutionMountInventory<'conn>,
        memo: &'a std::cell::RefCell<SelectedTextualMacroWalkMemo>,
        charge: std::cell::RefCell<&'charge mut dyn FnMut(usize) -> bool>,
    }
    impl<'a, 'conn, 'charge> Lookup<'a, 'conn, 'charge> {
        pub(super) fn new(
            inventory: &'a SelectedResolutionMountInventory<'conn>,
            memo: &'a std::cell::RefCell<SelectedTextualMacroWalkMemo>,
            charge: &'charge mut dyn FnMut(usize) -> bool,
        ) -> Self {
            Self {
                inventory,
                memo,
                charge: std::cell::RefCell::new(charge),
            }
        }
        fn admit(&self, count: usize) -> Result<()> {
            if (self.charge.borrow_mut())(count) {
                Ok(())
            } else {
                Err(StoreError::cancelled(
                    "selected textual macro read cancelled",
                ))
            }
        }
        /// Only route/include inputs, shared with this operation's module walks.
        ///
        /// The module walk reads the caller's facts once per macro invocation in
        /// it and every module it climbs through once per invocation as well. On
        /// tract that was 60,450 executions of the three usage-fact statements in
        /// one 40-request arm. The result of the read belongs to the request, so
        /// the request holds it.
        fn selected_rust_module_walk_facts_shared(
            &self,
            file: &Path,
            cancellation: &CancellationToken,
        ) -> Result<Option<Arc<SelectedMacroUsageFacts>>> {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            // A previously loaded full bundle contains the same immutable walk
            // projection, so there is no reason to hydrate it a second time.
            if let Some(facts) = self.memo.borrow().overlay_sources.get(file).cloned() {
                return Ok(facts);
            }
            let recorded = self.memo.borrow().sources.get(file).cloned();
            if let Some(shared) = recorded {
                return Ok(shared);
            }
            let shared = self.read_selected_rust_module_walk_facts(file, cancellation)?;
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            self.memo
                .borrow_mut()
                .insert_walk_source(file.to_path_buf(), shared.clone());
            Ok(shared)
        }

        #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
        pub(super) fn read_selected_rust_module_walk_facts(
            &self,
            file: &Path,
            cancellation: &CancellationToken,
        ) -> Result<Option<Arc<SelectedMacroUsageFacts>>> {
            let _snapshot = self.inventory.source_fact_read_lease()?;
            super::super::with_source_read_snapshot(self.inventory.connection(), || {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                self.admit(1)?;
                let Some(mount) = self
                    .inventory
                    .mount_record_for_path("rust", &selected_path_key(file))?
                else {
                    return Ok(None);
                };
                let facts = super::super::read_rust_module_walk_facts_with_progress(
                    self.inventory.connection(),
                    &super::super::BlobKey::unvaried(mount.blob_oid(), "rust"),
                    &mut |count| self.admit(count),
                )?;
                facts
                    .map(|facts| {
                        SelectedMacroUsageFacts::read(
                            facts,
                            self.inventory,
                            self.inventory.connection(),
                            file,
                            &mut |count| self.admit(count),
                        )
                    })
                    .transpose()
            })
        }

        fn module_macro_use_activation(
            &self,
            file: &Path,
            facts: &SelectedMacroUsageFacts,
            declaration: SourceDeclarationId,
            cancellation: &CancellationToken,
        ) -> Result<Option<brokk_bifrost_rust::selected_context::RustSelectedActivation>> {
            use brokk_bifrost_rust::selected_context::RustSelectedActivation as Activation;
            match facts.macro_use_condition(declaration) {
                Some(None) => Ok(Some(Activation::Inactive)),
                Some(Some(brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Always)) => {
                    Ok(Some(Activation::Active))
                }
                Some(Some(condition)) => {
                    self.rust_cfg_activation_for_caller(file, condition, cancellation)
                }
                None => Ok(Some(Activation::Unknown)),
            }
        }

        /// The module walk itself: the `macro_rules!` named `name` that is textually
        /// visible at `invocation_start` of `caller`, without the imported-macro
        /// fallback.
        ///
        /// Every frame this walk finishes is recorded for the request, so the next
        /// invocation in the same file climbs the same ancestry for free. A walk
        /// that breaks an import cycle records nothing: where such a walk enters
        /// the cycle decides which member is answered `None`, so its frames are
        /// not a property of the question alone.
        #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
        pub(super) fn select_visible_textual_macro(
            &self,
            caller: &Path,
            invocation_start: usize,
            name: &str,
            cancellation: &CancellationToken,
        ) -> Result<
            RustSelectedBuildOutcome<RustMacroDefinitionOutcome<(PathBuf, SourceDeclarationId)>>,
        > {
            // A subtree probe does not inherit a parent file's macro: it asks
            // what this module can actually export through macro_use.
            type Query = (PathBuf, usize, PathBuf, bool);
            type Definition = (PathBuf, SourceDeclarationId);
            type Rank = (usize, std::cmp::Reverse<usize>);
            enum Frame {
                Visit(Query),
                Finish {
                    query: Query,
                    local: Vec<(Rank, Definition)>,
                    hazard_visible: bool,
                    imported: Vec<(Rank, Query, bool, bool)>,
                    parents: Vec<Option<Query>>,
                },
            }

            let initial = (
                caller.to_path_buf(),
                invocation_start,
                caller.to_path_buf(),
                false,
            );
            let mut pending = vec![Frame::Visit(initial.clone())];
            let mut active = BTreeSet::new();
            let mut answers = BTreeMap::<Query, RustMacroDefinitionOutcome<Definition>>::new();
            let mut broke_a_cycle = false;
            while let Some(frame) = pending.pop() {
                if cancellation.is_cancelled() {
                    return Ok(RustSelectedBuildOutcome::Stopped);
                }
                match frame {
                    Frame::Visit(query) => {
                        if answers.contains_key(&query) {
                            continue;
                        }
                        let recorded = self
                            .memo
                            .borrow()
                            .visible
                            .get(&(
                                query.2.clone(),
                                query.3,
                                (name.to_owned(), query.0.clone(), query.1),
                            ))
                            .cloned();
                        if let Some(answer) = recorded {
                            answers.insert(query, answer);
                            continue;
                        }
                        if !active.insert(query.clone()) {
                            broke_a_cycle = true;
                            answers.insert(
                                query,
                                RustMacroDefinitionOutcome::Missing {
                                    hazard_visible: false,
                                },
                            );
                            continue;
                        }
                        let (file, position, origin, subtree_only) = &query;
                        let Some(facts) =
                            self.selected_rust_module_walk_facts_shared(file, cancellation)?
                        else {
                            answers.insert(
                                query.clone(),
                                RustMacroDefinitionOutcome::Missing {
                                    hazard_visible: false,
                                },
                            );
                            active.remove(&query);
                            continue;
                        };
                        let root = facts.module_routes.scopes.first();
                        let scope_visible = |start, end| {
                            start <= *position
                                && (*position < end
                                    || root.is_some_and(|root| {
                                        *position == root.body_end
                                            && start == root.body_start
                                            && end == root.body_end
                                    }))
                        };
                        let hazard_visible = facts
                            .textual_hazards
                            .visible(*position, root.map(|root| (root.body_start, root.body_end)));
                        let mut local = Vec::new();
                        for definition in &facts.module_routes.item_macros {
                            if definition.name == name
                                && definition.visible_after <= *position
                                && scope_visible(definition.scope_start, definition.scope_end)
                            {
                                local.push((
                                    (
                                        definition.scope_end - definition.scope_start,
                                        std::cmp::Reverse(definition.visible_after),
                                    ),
                                    (file.clone(), definition.declaration),
                                ));
                            }
                        }

                        let file_string =
                            crate::path_utils::normalize_pattern(&file.to_string_lossy());
                        let connection = self.inventory.connection();
                        let parents = if *subtree_only {
                            Vec::new()
                        } else {
                            self.selected_macro_walk_parents(
                                &crate::path_utils::normalize_pattern(&origin.to_string_lossy()),
                                &file_string,
                            )?
                            .into_iter()
                            .map(|parent| {
                                parent
                                    .map(|(file, position)| (file, position, origin.clone(), false))
                            })
                            .collect::<Vec<_>>()
                        };

                        let mut imported = Vec::new();
                        for scope in &facts.module_routes.scopes {
                            let Some(parent) = scope.parent else {
                                continue;
                            };
                            let owner = &facts.module_routes.scopes[parent];
                            if scope.body_end <= *position
                                && owner.body_start <= *position
                                && (*position < owner.body_end
                                    || root.is_some_and(|root| {
                                        *position == root.body_end
                                            && owner.body_start == root.body_start
                                            && owner.body_end == root.body_end
                                    }))
                            {
                                let declaration = scope
                                    .declaration
                                    .expect("inline module has a source declaration");
                                match self.module_macro_use_activation(file, &facts, declaration, cancellation)? {
                                    Some(brokk_bifrost_rust::selected_context::RustSelectedActivation::Inactive) => continue,
                                    Some(brokk_bifrost_rust::selected_context::RustSelectedActivation::Active) => (),
                                    Some(brokk_bifrost_rust::selected_context::RustSelectedActivation::Unknown) => return Ok(RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::UnprovenActivation)),
                                    None => return Ok(RustSelectedBuildOutcome::Stopped),
                                }
                                imported.push((
                                    (
                                        owner.body_end - owner.body_start,
                                        std::cmp::Reverse(scope.body_end),
                                    ),
                                    (
                                        file.clone(),
                                        scope.body_end.saturating_sub(1),
                                        origin.clone(),
                                        *subtree_only,
                                    ),
                                    false,
                                    false,
                                ));
                            }
                        }
                        for route in &facts.module_routes.routes {
                            let owner = &facts.module_routes.scopes[route.scope];
                            if route.declaration_end > *position
                                || owner.body_start > *position
                                || (*position >= owner.body_end
                                    && !root.is_some_and(|root| {
                                        *position == root.body_end
                                            && owner.body_start == root.body_start
                                            && owner.body_end == root.body_end
                                    }))
                            {
                                continue;
                            }
                            let possible = match self.module_macro_use_activation(file, &facts, route.declaration, cancellation)? {
                                Some(brokk_bifrost_rust::selected_context::RustSelectedActivation::Inactive) => continue,
                                Some(brokk_bifrost_rust::selected_context::RustSelectedActivation::Active) => false,
                                Some(brokk_bifrost_rust::selected_context::RustSelectedActivation::Unknown) => true,
                                None => return Ok(RustSelectedBuildOutcome::Stopped),
                            };
                            self.admit(1)?;
                            let child_rows = connection
                                .prepare_cached(rust_crate_context::MACRO_WALK_CHILD_MODULE_FILES)?
                                .query_map(
                                    rusqlite::params![
                                        file_string,
                                        route.module_name,
                                        owner.declaration.map(|declaration| declaration.get()),
                                        possible || *subtree_only
                                    ],
                                    |row| {
                                        Ok((
                                            row.get::<_, Option<String>>(0)?,
                                            row.get::<_, bool>(1)?,
                                        ))
                                    },
                                )?
                                .collect::<rusqlite::Result<Vec<_>>>()?;
                            let mut children = BTreeMap::new();
                            for (child, opaque) in child_rows {
                                children
                                    .entry(child)
                                    .and_modify(|known| *known |= opaque)
                                    .or_insert(opaque);
                            }
                            // A missing declaring placement, missing child, or
                            // distinct target placements cannot prove one route.
                            if children.len() != 1 || children.contains_key(&None) {
                                return Ok(RustSelectedBuildOutcome::Ready(
                                    RustMacroDefinitionOutcome::UnprovenActivation,
                                ));
                            }
                            for (child, opaque) in children {
                                let child = child.expect("missing child was rejected");
                                let child = PathBuf::from(child);
                                let child_facts = self
                                    .selected_rust_module_walk_facts_shared(&child, cancellation)?;
                                let Some(target) = child_facts
                                    .as_ref()
                                    .and_then(|facts| facts.module_routes.scopes.first())
                                else {
                                    return Ok(RustSelectedBuildOutcome::Ready(
                                        RustMacroDefinitionOutcome::UnprovenActivation,
                                    ));
                                };
                                imported.push((
                                    (
                                        owner.body_end - owner.body_start,
                                        std::cmp::Reverse(route.declaration_end),
                                    ),
                                    (
                                        child.clone(),
                                        target.body_end,
                                        child,
                                        possible || *subtree_only,
                                    ),
                                    possible,
                                    opaque,
                                ));
                            }
                        }
                        for edge in &facts.include_edges {
                            if edge.include_start >= *position {
                                continue;
                            }
                            let Some(owner) = facts
                                .module_routes
                                .scopes
                                .iter()
                                .filter(|scope| {
                                    scope.body_start <= edge.include_start
                                        && edge.include_start < scope.body_end
                                })
                                .min_by_key(|scope| scope.body_end - scope.body_start)
                            else {
                                continue;
                            };
                            if *position >= owner.body_end
                                && !root.is_some_and(|root| {
                                    *position == root.body_end
                                        && owner.body_start == root.body_start
                                        && owner.body_end == root.body_end
                                })
                            {
                                continue;
                            }
                            self.admit(1)?;
                            let included = connection
                                .prepare_cached(rust_crate_context::MACRO_INCLUDED_FILE)?
                                .query_map(
                                    rusqlite::params![file_string, edge.relative_path],
                                    |row| row.get::<_, String>(0),
                                )?
                                .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                            for included in included {
                                let included = PathBuf::from(included);
                                let included_facts = self.selected_rust_module_walk_facts_shared(
                                    &included,
                                    cancellation,
                                )?;
                                let Some(target) = included_facts
                                    .as_ref()
                                    .and_then(|facts| facts.module_routes.scopes.first())
                                else {
                                    continue;
                                };
                                imported.push((
                                    (
                                        owner.body_end - owner.body_start,
                                        std::cmp::Reverse(edge.include_start),
                                    ),
                                    (included.clone(), target.body_end, included, *subtree_only),
                                    false,
                                    false,
                                ));
                            }
                        }

                        // The files this module brings into scope are visited
                        // next, and each climbs to its own parents; read all of
                        // their ancestries in one statement. The parents' own are
                        // already held: this file's ancestry read included them.
                        let imported_files = imported
                            .iter()
                            .map(|(_, (_, _, origin, _), _, _)| {
                                crate::path_utils::normalize_pattern(&origin.to_string_lossy())
                            })
                            .collect::<Vec<_>>();
                        self.read_selected_macro_walk_ancestry(
                            &imported_files
                                .iter()
                                .map(String::as_str)
                                .collect::<Vec<_>>(),
                        )?;
                        let dependencies = imported
                            .iter()
                            .map(|(_, query, _, _)| query.clone())
                            .chain(parents.iter().flatten().cloned())
                            .collect::<Vec<_>>();
                        pending.push(Frame::Finish {
                            query,
                            local,
                            hazard_visible,
                            imported,
                            parents,
                        });
                        pending.extend(dependencies.into_iter().map(Frame::Visit));
                    }
                    Frame::Finish {
                        query,
                        mut local,
                        mut hazard_visible,
                        imported,
                        parents,
                    } => {
                        let mut candidates = Vec::new();
                        for (rank, dependency, possible, opaque) in imported {
                            match answers.get(&dependency) {
                                Some(RustMacroDefinitionOutcome::Resolved(definition)) => {
                                    if possible {
                                        candidates.push((rank, Some(definition.clone()), brokk_bifrost_rust::selected_context::RustSelectedActivation::Unknown));
                                    } else {
                                        local.push((rank, definition.clone()));
                                    }
                                }
                                Some(
                                    RustMacroDefinitionOutcome::UnprovenActivation
                                    | RustMacroDefinitionOutcome::Ambiguous,
                                ) => {
                                    candidates.push((rank, None, brokk_bifrost_rust::selected_context::RustSelectedActivation::Unknown));
                                }
                                Some(RustMacroDefinitionOutcome::Missing {
                                    hazard_visible: visible,
                                }) => {
                                    hazard_visible |= visible;
                                    if opaque {
                                        candidates.push((
                                            rank,
                                            None,
                                            brokk_bifrost_rust::selected_context::RustSelectedActivation::Unknown,
                                        ));
                                    }
                                }
                                None if opaque => {
                                    candidates.push((
                                        rank,
                                        None,
                                        brokk_bifrost_rust::selected_context::RustSelectedActivation::Unknown,
                                    ));
                                }
                                None => {}
                            }
                        }
                        local.sort();
                        for (rank, (file, declaration)) in local {
                            self.admit(1)?;
                            let capsule = self
                                .inventory
                                .mount_record_for_path("rust", &selected_path_key(&file))?
                                .expect("visible macro has a selected capsule");
                            self.admit(1)?;
                            let encoded: String = self.inventory.connection().prepare_cached(
                            "SELECT cfg_condition FROM source_rust_declaration_properties WHERE blob_id=?1 AND declaration_id=?2"
                        )?.query_row(rusqlite::params![capsule.blob_id(), declaration.get()], |row| row.get(0))?;
                            let condition =
                            brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition(
                                &encoded,
                            )
                            .ok_or_else(|| {
                                StoreError::corrupt(format!("invalid macro cfg: {encoded:?}"))
                            })?;
                            let Some(activation) = self.rust_cfg_activation_for_caller(
                                &file,
                                &condition,
                                cancellation,
                            )?
                            else {
                                return Ok(RustSelectedBuildOutcome::Stopped);
                            };
                            candidates.push((rank, Some((file, declaration)), activation));
                        }
                        candidates.sort_by_key(|candidate| candidate.0);
                        for parent in parents.iter().flatten() {
                            if let Some(RustMacroDefinitionOutcome::Missing {
                                hazard_visible: visible,
                            }) = answers.get(parent)
                            {
                                hazard_visible |= visible;
                            }
                        }
                        let mut selected = match brokk_bifrost_rust::cfg::select_textual_macro(
                            &candidates,
                            |candidate| candidate.2,
                        ) {
                            RustMacroDefinitionOutcome::Resolved((rank, definition, _)) => {
                                use brokk_bifrost_rust::selected_context::RustSelectedActivation;
                                let peers =
                                    candidates.iter().filter(|candidate| candidate.0 == *rank);
                                if peers
                                    .clone()
                                    .any(|candidate| candidate.2 == RustSelectedActivation::Unknown)
                                {
                                    RustMacroDefinitionOutcome::UnprovenActivation
                                } else if peers
                                    .filter(|candidate| {
                                        candidate.2 == RustSelectedActivation::Active
                                    })
                                    .any(|candidate| &candidate.1 != definition)
                                {
                                    RustMacroDefinitionOutcome::Ambiguous
                                } else {
                                    RustMacroDefinitionOutcome::Resolved(
                                        definition
                                            .clone()
                                            .expect("active macro candidate has a declaration"),
                                    )
                                }
                            }
                            RustMacroDefinitionOutcome::UnprovenActivation => {
                                RustMacroDefinitionOutcome::UnprovenActivation
                            }
                            RustMacroDefinitionOutcome::Ambiguous => {
                                RustMacroDefinitionOutcome::Ambiguous
                            }
                            RustMacroDefinitionOutcome::Missing { .. } => {
                                let missing = RustMacroDefinitionOutcome::Missing {
                                    hazard_visible: false,
                                };
                                let candidates = parents
                                    .iter()
                                    .filter_map(|parent| match parent {
                                        Some(parent) => answers.get(parent),
                                        None => Some(&missing),
                                    })
                                    .collect::<Vec<_>>();
                                if candidates.iter().any(|candidate| {
                                    matches!(
                                        candidate,
                                        RustMacroDefinitionOutcome::UnprovenActivation
                                            | RustMacroDefinitionOutcome::Ambiguous
                                    )
                                }) {
                                    RustMacroDefinitionOutcome::UnprovenActivation
                                } else if let Some(first) = candidates.first().filter(|first| {
                                    candidates.iter().all(|candidate| {
                                        candidate == *first
                                            || matches!(
                                                (candidate, *first),
                                                (
                                                    RustMacroDefinitionOutcome::Missing { .. },
                                                    RustMacroDefinitionOutcome::Missing { .. }
                                                )
                                            )
                                    })
                                }) {
                                    (*first).clone()
                                } else if candidates.is_empty() {
                                    RustMacroDefinitionOutcome::Missing {
                                        hazard_visible: false,
                                    }
                                } else {
                                    // Distinct parents are distinct selected
                                    // Cargo placements. Missing in one cannot
                                    // erase a visible definition in another.
                                    RustMacroDefinitionOutcome::UnprovenActivation
                                }
                            }
                        };
                        if let RustMacroDefinitionOutcome::Missing {
                            hazard_visible: visible,
                        } = &mut selected
                        {
                            *visible |= hazard_visible;
                        }
                        active.remove(&query);
                        answers.insert(query, selected);
                    }
                }
            }
            let selected =
                answers
                    .get(&initial)
                    .cloned()
                    .unwrap_or(RustMacroDefinitionOutcome::Missing {
                        hazard_visible: false,
                    });
            if !broke_a_cycle {
                let mut memo = self.memo.borrow_mut();
                for (query, answer) in answers {
                    memo.insert_visible(
                        (query.2, query.3, (name.to_owned(), query.0, query.1)),
                        answer,
                    );
                }
            }
            Ok(RustSelectedBuildOutcome::Ready(selected))
        }
        /// Parents reached from `origin` in its selected summary placements.
        /// One read holds the whole ancestry for this seed; recursively reached
        /// files are not complete snapshots for a later direct lookup.
        fn selected_macro_walk_parents(
            &self,
            origin: &str,
            file: &str,
        ) -> Result<Vec<Option<(PathBuf, usize)>>> {
            self.read_selected_macro_walk_ancestry(&[origin])?;
            Ok(self.memo.borrow().parents[origin][file].clone())
        }

        /// Read each missing seed's complete ancestry in one batch. SQL retains
        /// the seed identity: a climb is restricted to its originating summary,
        /// so a reached ancestor can have additional placements when asked as a
        /// seed itself. Such a direct question must issue its own read.
        #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
        fn read_selected_macro_walk_ancestry(&self, files: &[&str]) -> Result<()> {
            let missing = {
                let memo = self.memo.borrow();
                files
                    .iter()
                    .copied()
                    .filter(|file| !memo.parents.contains_key(*file))
                    .collect::<BTreeSet<_>>()
            };
            if missing.is_empty() {
                return Ok(());
            }
            let requested = serde_json::to_string(&missing).expect("file paths serialize");
            self.admit(1)?;
            let edges = self
                .inventory
                .connection()
                .prepare_cached(rust_crate_context::MACRO_WALK_ANCESTRY)?
                .query_map([&requested], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, usize>(2)?,
                        row.get::<_, bool>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut reached = missing
                .into_iter()
                .map(|file| {
                    (
                        file.to_owned(),
                        [(file.to_owned(), Vec::new())].into_iter().collect(),
                    )
                })
                .collect::<HashMap<String, SelectedMacroWalkAncestry>>();
            for (child, parent, position, has_root_placement, origin) in edges {
                let ancestry = reached.get_mut(&origin).expect("requested ancestry seed");
                ancestry.entry(parent.clone()).or_default();
                let parents = ancestry.entry(child).or_default();
                if has_root_placement {
                    parents.push(None);
                }
                parents.push(Some((PathBuf::from(parent), position)));
            }
            let mut memo = self.memo.borrow_mut();
            for (origin, mut ancestry) in reached {
                for parents in ancestry.values_mut() {
                    parents.sort_unstable();
                    parents.dedup();
                }
                memo.insert_parents(origin, ancestry);
            }
            Ok(())
        }

        #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
        pub(crate) fn rust_cfg_activation_for_caller(
            &self,
            caller: &Path,
            condition: &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
            cancellation: &CancellationToken,
        ) -> Result<Option<brokk_bifrost_rust::selected_context::RustSelectedActivation>> {
            use brokk_bifrost_rust::selected_context::RustSelectedActivation;
            let mut activation = None;
            for key in rust_crate_context::file_crates_and_mount(
                self.inventory,
                caller,
                cancellation,
                &mut |n| self.admit(n),
            )?
            .0
            {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                self.admit(1)?;
                let atoms: String = self
                    .inventory
                    .connection()
                    .prepare_cached(rust_crate_context::CFG)?
                    .query_row([key.as_slice()], |row| row.get(0))?;
                let atoms = serde_json::from_str(&atoms)
                    .map_err(|error| StoreError::corrupt(error.to_string()))?;
                let selected = brokk_bifrost_rust::cfg::crate_activation(&atoms, condition);
                if activation.is_some_and(|previous| previous != selected) {
                    return Ok(Some(RustSelectedActivation::Unknown));
                }
                activation = Some(selected);
            }
            Ok((!cancellation.is_cancelled())
                .then_some(activation.unwrap_or(RustSelectedActivation::Unknown)))
        }
    }
    #[cfg(test)]
    mod ancestry_tests {
        use super::*;
        use brokk_bifrost_test_macros::hardwon;
        use rusqlite::params;

        #[test]
        fn forward_hazards_exclude_only_all_macro_use_boundaries() {
            let conn = rusqlite::Connection::open_in_memory().unwrap();
            conn.execute_batch("CREATE TABLE source_rust_item_contexts(blob_id,occurrence_id,start_byte,end_byte,expanding_attribute_starts);
                CREATE TABLE source_rust_item_macro_expansions(blob_id,context_occurrence_id,invocation_start_byte);
                CREATE INDEX source_rust_item_macro_expansions_fk_context_occurrence_id ON source_rust_item_macro_expansions(blob_id,context_occurrence_id);
                CREATE TABLE source_rust_impl_census_boundaries(blob_id,ordinal,kind,start_byte);
                CREATE TABLE source_rust_macro_attributes(id,blob_id,boundary_ordinal);
                CREATE TABLE source_rust_macro_attribute_paths(attribute_id,ordinal,segment);
                INSERT INTO source_rust_item_contexts VALUES(1,1,0,100,'[10,20,30,40,50,60,70]');
                INSERT INTO source_rust_item_macro_expansions VALUES(1,1,10);
                INSERT INTO source_rust_impl_census_boundaries VALUES(1,1,2,10),(1,2,2,20),(1,3,1,20),(1,4,2,40),(1,5,0,50),(1,6,2,60),(1,7,2,70),(2,1,1,10);
                INSERT INTO source_rust_macro_attributes VALUES(1,1,1),(2,1,2),(3,1,4),(4,1,5),(5,1,7),(6,1,7);
                INSERT INTO source_rust_macro_attribute_paths VALUES(1,0,'macro_use'),(2,0,'macro_use'),(3,0,'macro_use'),(3,1,'other'),(4,0,'macro_use'),(5,0,'macro_use'),(6,0,'macro_use');").unwrap();
            let mut rows = conn
                .prepare(HAZARDS_SQL)
                .unwrap()
                .query_map([1], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            rows.sort();
            assert_eq!(rows, [10, 20, 30, 40, 50, 60].map(|start| (0, 100, start)));
        }

        #[test]
        #[hardwon(
            "#14266: a descendant's ancestry walk cached a shared file's partial parents as complete"
        )]
        #[hardwon("#16007: root witnesses must belong to the origin's target")]
        #[expect(clippy::disallowed_methods, reason = "#12820: non-answer test fixture")]
        fn descendant_ancestry_does_not_complete_a_shared_file() {
            use crate::analyzer::store::resolution_selection::{
                SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
            };
            let (store, workspace, snapshots) =
                crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture_in_language(
                    crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(), Language::Rust,
                );
            store.conn.execute(|conn| {
                let _fixture = crate::analyzer::store::sealed_families::Fixture::new(conn);
                let blob: i64 = conn.query_row("SELECT id FROM blobs WHERE lang='rust'", [], |row| row.get(0)).unwrap();
            conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,1,0,0,0,0,0,0,0,1,0,'building')", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES(?1,1,0,0,0,0,2,4,0,1,1,1,1,0,0,1)", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_module_scopes VALUES(?1,0,NULL,NULL,'',1,NULL)", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_module_inventory VALUES(?1,0,0,NULL,'')", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_item_syntax VALUES(?1,0,0)", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_item_contexts VALUES(?1,0,0,NULL,NULL,0,0,0,0,NULL)", [blob]).unwrap();
            conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [blob]).unwrap();
                for summary in [1_i64, 2, 3] {
                    let digest = [summary as u8; 32];
                    conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(?1,'rust','rust_crate',?2,?2,'fixture',?2,1,?2,'complete')", params![summary, digest]).unwrap();
                    for (ordinal, path, container, parent) in [
                        (0, match summary { 1 => "p1.rs", 2 => "shared.rs", _ => "d.rs" }, "", None),
                        (1, "shared.rs", "crate::shared", Some("")),
                        (2, "d.rs", "crate::shared::d", Some("crate::shared")),
                    ] {
                        if summary != 1 && ordinal != 0 { continue; }
                        conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(?1,?2,?3,?4,'source')", params![summary,ordinal,blob,path]).unwrap();
                        conn.execute("INSERT INTO resolution_unit_summary_containers VALUES(?1,?2,?3)", params![summary,container,parent]).unwrap();
                        conn.execute("INSERT INTO resolution_unit_summary_placements VALUES(?1,?2,?3,NULL)", params![summary,container,ordinal]).unwrap();
                        conn.execute("INSERT INTO rust_resolution_unit_summary_placement_attributes_surface(summary_id,container_path,member_ordinal,placement,source_kind) VALUES(?1,?2,?3,?4,'declared')", params![summary,container,ordinal,if ordinal==0 { "root" } else { "mod_declaration" }]).unwrap();
                    }
                }
            });
            let inventory = match store
                .open_selected_resolution_mount_inventory(
                    &workspace,
                    &snapshots,
                    &[SelectedResolutionLanguage::new("rust", Language::Rust)],
                    &[],
                    &CancellationToken::new(),
                )
                .unwrap()
            {
                SelectedResolutionMountInventoryOutcome::Ready(inventory) => inventory,
                SelectedResolutionMountInventoryOutcome::Unavailable(reason) => {
                    panic!("unavailable: {reason:?}")
                }
                SelectedResolutionMountInventoryOutcome::Stale(reason) => {
                    panic!("stale: {reason:?}")
                }
                SelectedResolutionMountInventoryOutcome::Cancelled => panic!("cancelled"),
            };
            let conn = inventory.connection();
            // Stage the exact selected edges independently of Cargo discovery:
            // D belongs to S1 and S3, where it is a root. Shared belongs to
            // S1 and S2, where it is a root. S2 does not contain D.
            crate::analyzer::store::resolution_selection::drop_selected_mount_guards_for_test(conn)
                .unwrap();
            conn.execute_batch("DROP TABLE temp.selected_resolution_mounts;
                CREATE TEMP TABLE selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path);
                INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path)
                SELECT row_number() OVER(),blob_id,'rust',rel_path FROM main.resolution_unit_summary_members GROUP BY rel_path;
                DROP VIEW selected_unit_member_blobs;
                CREATE TEMP TABLE selected_unit_member_blobs AS SELECT summary_id,member_ordinal,blob_id FROM main.resolution_unit_summary_members;
                DROP TABLE selected_rust_unit_summaries;
                CREATE TEMP TABLE selected_rust_unit_summaries AS SELECT summary_id FROM main.resolution_unit_summaries;
                DROP VIEW rust_unit_summary_placements;
                CREATE TEMP TABLE rust_unit_summary_placements AS SELECT summary_id,member_ordinal,module_path,source_kind,CASE module_path WHEN 'crate' THEN NULL WHEN 'crate::shared' THEN 'crate' ELSE 'crate::shared' END AS parent_module_path FROM main.rust_resolution_unit_summary_placement_attributes_surface;
                CREATE TEMP TABLE rust_module_routes(blob_id,module_name,declaration_start);
                INSERT INTO rust_module_routes SELECT id,'shared',10 FROM main.blobs WHERE lang='rust';
                INSERT INTO rust_module_routes SELECT id,'d',20 FROM main.blobs WHERE lang='rust';").unwrap();
            let memo = RefCell::new(SelectedTextualMacroWalkMemo::default());
            let reads = std::cell::Cell::new(0);
            let mut charge = |n| {
                reads.set(reads.get() + n);
                true
            };
            let lookup = Lookup::new(&inventory, &memo, &mut charge);
            assert_eq!(
                lookup.selected_macro_walk_parents("d.rs", "d.rs").unwrap(),
                vec![None, Some((PathBuf::from("shared.rs"), 20))],
                "the origin root in S3 remains a witness when climbing through S1"
            );
            assert_eq!(
                memo.borrow().parents["d.rs"]["shared.rs"],
                vec![Some((PathBuf::from("p1.rs"), 10))],
                "descendant read is restricted to S1"
            );
            assert_eq!(
                lookup
                    .selected_macro_walk_parents("shared.rs", "shared.rs")
                    .unwrap(),
                vec![None, Some((PathBuf::from("p1.rs"), 10))]
            );
            lookup
                .selected_macro_walk_parents("shared.rs", "shared.rs")
                .unwrap();
            assert_eq!(reads.get(), 2, "one ancestry statement per direct seed");
            let memo = memo.borrow();
            assert_eq!(
                memo.allocated_bytes,
                brokk_bifrost_core::hash::map_slot_bytes(&memo.parents)
                    + memo
                        .parents
                        .iter()
                        .map(
                            |(origin, ancestry)| SelectedTextualMacroWalkMemo::ancestry_bytes(
                                origin, ancestry
                            )
                        )
                        .sum::<usize>(),
                "both complete snapshots charge every owned allocation"
            );
        }
    }
}
pub use super::resolution_stage::SelectedResolutionStageOutcome;

use crate::analyzer::resolution::SeamProfiled;

mod context_preparation;
#[cfg(any(test, feature = "test-support"))]
pub mod csharp_demand;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod csharp_imports;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod csharp_namespaces;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod csharp_parts;
#[doc(hidden)]
pub mod demand;
#[doc(hidden)]
pub mod demand_closure;
mod file_context;
#[doc(hidden)]
pub use file_context::{ContextBlueprintMemo, FileContextPeerMemoGuard};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod csharp_units;
mod go_api_impl;
#[doc(hidden)]
pub mod graph_stage;
#[doc(hidden)]
pub mod imports;
mod jvm_api_impl;
pub(crate) mod member_access;
mod operation_api_impl;
pub use brokk_bifrost_resolution::operation::go::{GoSelectedOperation, GoSelectedOperationExt};
mod python_api_impl;
mod rust_api_impl;
pub use brokk_bifrost_resolution::operation::{
    JvmSelectedOperation, JvmSelectedOperationExt, PythonSelectedOperation,
    PythonSelectedOperationExt, RustSelectedOperation, RustSelectedOperationExt, SelectedOperation,
    SelectedOperationExt,
};
mod placement_access;
#[path = "reverse.rs"]
#[doc(hidden)]
pub mod reverse;
#[path = "reverse_candidates.rs"]
#[doc(hidden)]
pub mod reverse_candidates;
#[path = "reverse_nomination.rs"]
#[doc(hidden)]
pub mod reverse_nomination;
mod unit_access;

pub(crate) use reverse_candidates::REVERSE_CANDIDATE_KEYS_DDL;

#[cfg(any(test, feature = "test-support"))]
pub(crate) use reverse_candidates::REVERSE_CANDIDATE_KEYS_CLEAR_SQL;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use reverse_candidates::REVERSE_CANDIDATE_KEYS_INSERT_SQL;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use reverse_candidates::REVERSE_CANDIDATES_SQL;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use reverse_candidates::{REVERSE_LOOKUP_IDENTITY_ARM_SQL, reverse_candidates_sql};

#[doc(hidden)]
pub mod rust_crate_rows;
#[doc(hidden)]
pub mod rust_demand;
#[cfg(any(test, feature = "test-support"))]
mod rust_request_path_equivalence;
use demand::ClosedForwardSource;
use demand::ClosedRelations;
use demand::DemandProvider;

use rust_demand::forward::ForwardProvider;
use rust_demand::forward::PreparedForwardSource;
use rust_demand::forward::RustDemandPreparation;

#[doc(hidden)]
pub mod rust_forward;
mod rust_prefix;
#[doc(hidden)]
pub mod rust_privacy;
mod rust_reads;
pub(super) mod rust_reason_identity;
#[doc(hidden)]
pub mod rust_reverse;
#[doc(hidden)]
pub mod rust_reverse_rows;
use rust_prefix::RustPrefixResolutionBatch;

pub(crate) use rust_prefix::resolve_rust_type_prefixes;
pub(crate) use rust_prefix::rust_qualified_prefix;

pub(crate) use rust_reverse_rows::RustReverseConfirmation;

// The planner-statistics pin that shares this builder with the bounded reader
// lives in a test-support module, so the re-export follows that gate.
#[cfg(any(test, feature = "test-support"))]
pub(crate) use rust_privacy::selected_rust_declaration_authority_sql;

pub(crate) use rust_privacy::RustSelectedDeclarationAuthorityFact;
pub(crate) use rust_privacy::read_selected_rust_declaration_authority_with_cancellation;

pub(crate) use rust_reverse::ReferenceOmission;
pub(crate) use rust_reverse::ReferenceResolution;
pub(crate) use rust_reverse::RustReverseRequest;
pub(crate) use rust_reverse::SelectedRustReverseBatchOutcome;
pub(crate) use rust_reverse::SelectedRustReverseQueries;
pub(crate) use rust_reverse::SelectedRustTargetReferences;

use std::cell::Cell;
use std::cell::OnceCell;
use std::cell::RefCell;

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use std::path::Path;
use std::path::PathBuf;

use std::rc::Rc;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::Language;

use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::sorted_json::{key_sorted_json, key_sorted_json_or_text};

use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;

use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportAnchor;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind;

use brokk_bifrost_core::analyzer::rust_facts;

use brokk_bifrost_core::analyzer::rust_facts::RustDeclarationPropertyFact;
use brokk_bifrost_core::analyzer::rust_facts::RustImportTargetFact;
use brokk_bifrost_core::analyzer::rust_facts::RustMacroUseForm;
use brokk_bifrost_core::analyzer::rust_facts::RustSourceContextKind;
use brokk_bifrost_core::analyzer::rust_facts::RustUsageFacts;

use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
use brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId;
use brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
    ReceiverAnalysisBudget, ReceiverAnalysisWork, ReceiverBudgetLimit,
};

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

use brokk_bifrost_rust::selected_context::RustSelectedBuildOutcome;
use brokk_bifrost_rust::selected_context::RustSelectedContext;
use brokk_bifrost_rust::selected_context::RustSelectedContextGap;
use brokk_bifrost_rust::selected_context::RustSelectedDeclarationAuthority;
use brokk_bifrost_rust::selected_context::RustSelectedDependencyEdge;
use brokk_bifrost_rust::selected_context::RustSelectedRootBridge;
use brokk_bifrost_rust::selected_context::RustSelectedRootBridgeTopology;
use brokk_bifrost_rust::selected_context::RustSelectedRootRoute;
use brokk_bifrost_rust::selected_context::RustSelectedTargetMembership;

use rusqlite::OptionalExtension;

use crate::CancellationToken;

use crate::analyzer::resolution::lexical_definition::LexicalDefinition;

use crate::analyzer::resolution::SUPPLEMENTAL_LOCAL_KEY_BASE;

use crate::analyzer::resolution::BatchResolutionFragmentSource;
use crate::analyzer::resolution::BindingFragmentId;
use crate::analyzer::resolution::BindingNodeId;
use crate::analyzer::resolution::BindingNodeKind;
use crate::analyzer::resolution::CandidatePathIdentity;
use crate::analyzer::resolution::DemandClosureDischarges;
use crate::analyzer::resolution::FactDemandResolution;
use crate::analyzer::resolution::FactPageVisitor;
use crate::analyzer::resolution::FactProjectedTypeNodeForm;
use crate::analyzer::resolution::FactReferenceBatchAnswer;
use crate::analyzer::resolution::FactReferenceSiteMetadata;
use crate::analyzer::resolution::FactResolutionAnswer;
use crate::analyzer::resolution::FactResolutionBatchSummary;
use crate::analyzer::resolution::FactReverseResolutionMetrics;
use crate::analyzer::resolution::ForwardOperationArtifactContext;
use crate::analyzer::resolution::LoweredRustDeclarationAuthority;
use crate::analyzer::resolution::LoweredRustReferenceContext;
use crate::analyzer::resolution::LoweredSemanticRole;
use crate::analyzer::resolution::MAX_REFERENCE_SEEDS_PER_BATCH;
use crate::analyzer::resolution::MAX_SOURCE_ROWS_PER_BATCH;
use crate::analyzer::resolution::MAX_TYPED_FACT_REQUESTS_PER_BATCH;
use crate::analyzer::resolution::PartialPath;
use crate::analyzer::resolution::ReferenceSearchAnswer;
use crate::analyzer::resolution::ResolutionBatchMetrics;
use crate::analyzer::resolution::ResolutionCompletion;
use crate::analyzer::resolution::ResolutionIncompleteReason;
use crate::analyzer::resolution::ResolutionLocalKey;
use crate::analyzer::resolution::ResolutionLookupSemanticRecipe;
use crate::analyzer::resolution::ResolutionQuery;
use crate::analyzer::resolution::ResolutionSemanticIdentity;
use crate::analyzer::resolution::ResolutionSlotValue;
use crate::analyzer::resolution::RustDeclarationContextSource;
use crate::analyzer::resolution::RustReferenceContextSource;
use crate::analyzer::resolution::SelectedContextIdentities;
use crate::analyzer::resolution::SelectedFactOperationBlueprint;
use crate::analyzer::resolution::SelectedResolutionContextInputs;
use crate::analyzer::resolution::SelectedResolutionContextSet;
use crate::analyzer::resolution::SelectedResolutionContextValidationOutcome;
use crate::analyzer::resolution::SelectedResolutionMountContext;
use crate::analyzer::resolution::SelectedResolutionMountOrdinal;
use crate::analyzer::resolution::SelectedRootBridgeDescriptor;
use crate::analyzer::resolution::SelectedRootPathHalf;
use crate::analyzer::resolution::SelectedSemanticLocator;
use crate::analyzer::resolution::SelectedSemanticMount;
use crate::analyzer::resolution::SelectedSemanticProvenance;
use crate::analyzer::resolution::SelectedTypedFactSource;
use crate::analyzer::resolution::SelectedTypedRow;
use crate::analyzer::resolution::SemanticId;
use crate::analyzer::resolution::TypedFactRequest;
use crate::analyzer::resolution::cancelled_completion;
use crate::analyzer::resolution::classify_selected_root_path_half;
use crate::analyzer::resolution::language_identity_domain;
use crate::analyzer::resolution::visit_selected_root_export_half_pages;
use crate::analyzer::resolution::visit_selected_root_import_half_pages;
use brokk_bifrost_resolution::resolution::snapshot_api::SelectedFactOperationBlueprintConstruction;

use crate::analyzer::CodeUnit;
use crate::analyzer::Project;
use crate::analyzer::ProjectFile;
use crate::analyzer::Range;

use crate::hash::HashMap;
use crate::hash::HashSet;

use super::resolution_lexical::BoundaryCandidateReadMemo;
use super::resolution_lexical::SelectedLookupRecipeReadOutcome;
use super::resolution_lexical::SelectedLookupRecipeRequest;
use super::resolution_lexical::SelectedResolutionLexicalSource;
use super::resolution_lexical::SelectedSemanticLookupOutcome;
use super::resolution_lexical::UnconditionalCandidateCache;

use super::resolution_selection::SelectedResolutionContentMountRequest;
#[cfg(test)]
use super::resolution_selection::SelectedResolutionLanguage;
use super::resolution_selection::SelectedResolutionMountInventory;
use super::resolution_selection::SelectedResolutionMountInventoryOutcome;
use super::resolution_selection::SelectedResolutionOverlayAuthority;
use super::resolution_selection::SelectedResolutionOverlayIntent;
use super::resolution_selection::SelectedResolutionOverlayMask;
use super::resolution_selection::SelectedResolutionRevalidationOutcome;
use super::resolution_selection::SelectedResolutionStale;
use super::resolution_selection::SelectedResolutionUnavailable;
use super::resolution_selection::validate_selection_input;

use super::resolution_typed::SelectedResolutionTypedSource;

use super::selected_definition::SelectedDeclarationDefinition;
use super::selected_definition::SelectedDefinitionSemanticReadOutcome;
use super::selected_definition::SelectedDefinitionUnitReadOutcome;
use super::selected_definition::SelectedLexicalDefinitionReadOutcome;

use super::selected_read_memo::ExactReadMemo;
use brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal;
use brokk_bifrost_core::retention_budget::{BudgetRegion, BudgetedValue, RetentionBudget};

use super::AnalyzerStore;
use super::Result;
use super::StoreError;
use super::WorkspaceSnapshots;

pub(super) const SELECTED_MACRO_OCCURRENCE_LINES_SQL: &str = "SELECT CAST(entry.key AS INTEGER), json_extract(entry.value, '$[2]') FROM source_occurrence_arenas AS arena, json_each(arena.spans) AS entry WHERE arena.blob_id = ?1";

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static SELECTED_MACRO_OCCURRENCE_LINE_QUERY_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub use brokk_bifrost_store_api::resolution::memo::{
    OperationLocalMemoStamp, RequestMemoCallerStageKey,
};

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_selected_macro_occurrence_line_query_count_for_test() {
    SELECTED_MACRO_OCCURRENCE_LINE_QUERY_COUNT.with(|count| count.set(0));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn selected_macro_occurrence_line_query_count_for_test() -> usize {
    SELECTED_MACRO_OCCURRENCE_LINE_QUERY_COUNT.with(std::cell::Cell::get)
}

/// Project only the compact source identities required by transient Rust
/// reference-context reads. The parsed source facts remain producer-owned;
/// resolution retains no source arena or parallel range extraction.
#[doc(hidden)]
pub fn rust_reference_context_sources(
    source_facts: &ParsedSourceFacts,
    cancellation: &CancellationToken,
) -> Result<Vec<RustReferenceContextSource>> {
    #[derive(Debug, Clone, Copy)]
    struct ModuleRange {
        context: SourceOccurrenceId,
        declaration: Option<SourceDeclarationId>,
        start: usize,
        end: usize,
    }

    let mut modules = Vec::new();
    for context in &source_facts.rust_items.contexts {
        if cancellation.is_cancelled() {
            return Err(StoreError::new(
                "Rust reference context projection cancelled",
            ));
        }
        if !matches!(
            context.kind,
            RustSourceContextKind::FileRoot | RustSourceContextKind::Module
        ) {
            continue;
        }
        let occurrence = source_facts
            .occurrences
            .occurrences()
            .get(context.context.index())
            .ok_or_else(|| {
                StoreError::corrupt(format!(
                    "Rust source context names missing occurrence: context={:?}",
                    context.context
                ))
            })?;
        if occurrence.provenance != SourceOccurrenceProvenance::PrimaryNode {
            continue;
        }
        modules.push(ModuleRange {
            context: context.context,
            declaration: context.owner,
            start: occurrence.range.start_byte,
            end: occurrence.range.end_byte,
        });
    }
    modules.sort_unstable_by_key(|module| {
        (
            module.start,
            std::cmp::Reverse(module.end),
            module.context.get(),
        )
    });

    // Reparsed macro arguments can retain an Embedded reference occurrence at
    // the exact range of a primary AST token, including arguments inside a
    // procedural attribute. That exact alias proves the reference has a
    // source-authored anchor even when no bang-macro invocation encloses it.
    let primary_occurrence_ranges = source_facts
        .occurrences
        .occurrences()
        .iter()
        .filter(|occurrence| occurrence.provenance == SourceOccurrenceProvenance::PrimaryNode)
        .map(|occurrence| (occurrence.range.start_byte, occurrence.range.end_byte))
        .collect::<HashSet<_>>();

    let mut sites = source_facts
        .native_site_occurrences
        .iter()
        .copied()
        .enumerate()
        .collect::<Vec<_>>();
    sites.sort_unstable_by_key(|(_, occurrence)| {
        source_facts
            .occurrences
            .occurrences()
            .get(occurrence.index())
            .map_or((usize::MAX, usize::MAX, occurrence.get()), |row| {
                (row.range.start_byte, row.range.end_byte, occurrence.get())
            })
    });

    let mut cfg_regions = source_facts
        .rust_declaration_properties
        .iter()
        .map(|property| {
            let declaration = source_facts.occurrences.declaration(property.declaration);
            let occurrence = source_facts.occurrences.occurrence(declaration.occurrence);
            (
                occurrence.range.start_byte,
                occurrence.range.end_byte,
                &property.cfg_condition,
            )
        })
        .collect::<Vec<_>>();
    cfg_regions.sort_unstable_by_key(|(start, end, _)| (*start, std::cmp::Reverse(*end)));
    let mut cfg_regions = cfg_regions.into_iter().peekable();
    let mut cfg_stack = Vec::new();
    let mut projected = Vec::with_capacity(sites.len());
    let mut next_module = 0usize;
    let mut containing_modules = Vec::<ModuleRange>::new();
    for (site_index, source_occurrence) in sites {
        if cancellation.is_cancelled() {
            return Err(StoreError::new(
                "Rust reference context projection cancelled",
            ));
        }
        let reference = source_facts
            .occurrences
            .occurrences()
            .get(source_occurrence.index())
            .ok_or_else(|| {
                StoreError::corrupt(format!(
                    "Rust native site names missing occurrence: site={}, occurrence={source_occurrence:?}",
                    site_index
                ))
            })?;
        let matched_macro_fragment = reference.provenance == SourceOccurrenceProvenance::Embedded
            && source_facts.rust_items.macros.iter().any(|invocation| {
                let occurrence = source_facts.occurrences.occurrence(invocation.invocation);
                occurrence.provenance == SourceOccurrenceProvenance::PrimaryNode
                    && occurrence.range.start_byte <= reference.range.start_byte
                    && reference.range.end_byte <= occurrence.range.end_byte
            });
        let macro_definition_fragment = reference.provenance
            == SourceOccurrenceProvenance::Embedded
            && source_facts
                .rust_items
                .macro_definitions
                .iter()
                .any(|definition| {
                    let declaration = source_facts.occurrences.declaration(definition.declaration);
                    let occurrence = source_facts.occurrences.occurrence(declaration.occurrence);
                    occurrence.provenance == SourceOccurrenceProvenance::PrimaryNode
                        && occurrence.range.start_byte <= reference.range.start_byte
                        && reference.range.end_byte <= occurrence.range.end_byte
                });
        let exact_primary_source = reference.provenance == SourceOccurrenceProvenance::Embedded
            && primary_occurrence_ranges
                .contains(&(reference.range.start_byte, reference.range.end_byte));
        if !matches!(
            reference.provenance,
            SourceOccurrenceProvenance::PrimaryNode | SourceOccurrenceProvenance::ExplicitSubspan
        ) && !exact_primary_source
            && !matched_macro_fragment
            && !macro_definition_fragment
        {
            return Err(StoreError::corrupt(format!(
                "Rust native reference has neither primary nor macro fragment provenance: site={}, occurrence={source_occurrence:?}, provenance={:?}",
                site_index, reference.provenance
            )));
        }
        while let Some(module) = modules.get(next_module).copied() {
            if module.start > reference.range.start_byte {
                break;
            }
            while containing_modules
                .last()
                .is_some_and(|parent| parent.end <= module.start)
            {
                containing_modules.pop();
            }
            if let Some(parent) = containing_modules.last()
                && parent.end < module.end
            {
                return Err(StoreError::corrupt(format!(
                    "Rust Module/FileRoot contexts cross instead of nesting: parent={parent:?}, child={module:?}"
                )));
            }
            containing_modules.push(module);
            next_module += 1;
        }
        while containing_modules
            .last()
            .is_some_and(|module| module.end < reference.range.end_byte)
        {
            containing_modules.pop();
        }
        let module = containing_modules.last().ok_or_else(|| {
            StoreError::corrupt(format!(
                "Rust native reference has no containing Module/FileRoot context: site={}, occurrence={source_occurrence:?}, range={:?}",
                site_index, reference.range
            ))
        })?;
        while cfg_regions
            .peek()
            .is_some_and(|(start, _, _)| *start <= reference.range.start_byte)
        {
            let region = cfg_regions.next().expect("peeked cfg region");
            while cfg_stack.last().is_some_and(|(_, end, _)| *end <= region.0) {
                cfg_stack.pop();
            }
            cfg_stack.push(region);
        }
        while cfg_stack
            .last()
            .is_some_and(|(_, end, _)| *end < reference.range.end_byte)
        {
            cfg_stack.pop();
        }
        let cfg_condition = cfg_stack.last().map_or(
            brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Always,
            |(_, _, condition)| (*condition).clone(),
        );
        projected.push(
            RustReferenceContextSource::new(
                ResolutionSiteId::new(
                    u32::try_from(site_index)
                        .map_err(|_| StoreError::corrupt("Rust native site index exceeds u32"))?,
                ),
                source_occurrence,
                module.context,
                module.declaration,
            )
            .with_cfg_condition(cfg_condition),
        );
    }
    projected.sort_unstable_by_key(|source| source.source_site());
    Ok(projected)
}

/// Project declaring modules from canonical item context parents. A module
/// declaration belongs to its parent, never to the module that it introduces.
pub(crate) fn rust_declaration_context_sources(
    source_facts: &ParsedSourceFacts,
    bridges: &[(ResolutionSiteId, SourceDeclarationId)],
    cancellation: &CancellationToken,
) -> Result<Vec<RustDeclarationContextSource>> {
    let mut contexts = HashMap::default();
    let mut declaring_contexts = HashMap::default();
    for context in &source_facts.rust_items.contexts {
        if cancellation.is_cancelled() {
            return Err(StoreError::new(
                "Rust declaration context projection cancelled",
            ));
        }
        assert!(contexts.insert(context.context, context).is_none());
        if let Some(owner) = context.owner {
            let parent = context.parent.expect("an owned Rust context has a parent");
            assert!(declaring_contexts.insert(owner, parent).is_none());
        }
    }
    for (declaration, context) in source_facts
        .rust_items
        .callables
        .iter()
        .map(|item| (item.declaration, item.context))
        .chain(
            source_facts
                .rust_items
                .aliases
                .iter()
                .map(|item| (item.declaration, item.context)),
        )
        .chain(
            source_facts
                .rust_items
                .values
                .iter()
                .map(|item| (item.declaration, item.context)),
        )
    {
        if cancellation.is_cancelled() {
            return Err(StoreError::new(
                "Rust declaration context projection cancelled",
            ));
        }
        if let Some(previous) = declaring_contexts.insert(declaration, context) {
            assert_eq!(
                previous, context,
                "Rust item and owned context agree on their parent"
            );
        }
    }
    let mut module_by_context = HashMap::default();
    let mut projected = Vec::with_capacity(bridges.len());
    for &(source_site, declaration) in bridges {
        if cancellation.is_cancelled() {
            return Err(StoreError::new(
                "Rust declaration context projection cancelled",
            ));
        }
        let occurrence = source_facts.occurrences.declaration(declaration).occurrence;
        let start = if let Some(&start) = declaring_contexts.get(&declaration) {
            start
        } else {
            if !source_facts
                .rust_declaration_properties
                .iter()
                .any(|property| property.declaration == declaration)
            {
                // Pattern/local declarations do not have item access authority.
                continue;
            }
            // Only this fallback compares the declaration's own range against
            // the primary contexts that might contain it, so only here does its
            // occurrence have to be one of them. A declaration replay made for
            // an item inside a macro invocation has an `Embedded` occurrence by
            // construction and reaches the branch above instead, with the
            // declaring context replay recorded for it.
            if source_facts.occurrences.occurrence(occurrence).provenance
                != SourceOccurrenceProvenance::PrimaryNode
            {
                return Err(StoreError::corrupt(format!(
                    "Rust declaration access requires a primary occurrence: declaration={declaration}, occurrence={occurrence}"
                )));
            }
            let range = source_facts.occurrences.occurrence(occurrence).range;
            contexts
                .values()
                .filter(|context| {
                    matches!(
                        context.kind,
                        RustSourceContextKind::FileRoot | RustSourceContextKind::Module
                    )
                })
                .filter_map(|context| {
                    let enclosing = source_facts.occurrences.occurrence(context.context);
                    (enclosing.provenance == SourceOccurrenceProvenance::PrimaryNode
                        && enclosing.range.start_byte <= range.start_byte
                        && range.end_byte <= enclosing.range.end_byte)
                        .then_some((
                            enclosing.range.end_byte - enclosing.range.start_byte,
                            context.context,
                        ))
                })
                .min_by_key(|(size, _)| *size)
                .expect("primary item has a containing module")
                .1
        };
        let mut current = start;
        let mut traversed = HashSet::default();
        let module = loop {
            if cancellation.is_cancelled() {
                return Err(StoreError::new(
                    "Rust declaration context projection cancelled",
                ));
            }
            if let Some(&module) = module_by_context.get(&current) {
                break module;
            }
            if !traversed.insert(current) {
                return Err(StoreError::corrupt(format!(
                    "Rust declaration context ancestry cycles: declaration={declaration}, contexts={traversed:?}"
                )));
            }
            let context = contexts.get(&current).ok_or_else(|| StoreError::corrupt(format!(
                "Rust declaration context ancestry is missing: declaration={declaration}, context={current}"
            )))?;
            // A file root with a parent is the root declaration replay parsed
            // for one item-macro invocation, a child of the context the
            // invocation is written in. It is not a module: the items the
            // expansion declares belong to the module that contains the
            // invocation, so the walk continues through it.
            let module_boundary = match context.kind {
                RustSourceContextKind::Module => true,
                RustSourceContextKind::FileRoot => context.parent.is_none(),
                _ => false,
            };
            if module_boundary {
                break (context.context, context.owner);
            }
            current = context.parent.ok_or_else(|| StoreError::corrupt(format!(
                "Rust declaration context has no module ancestor: declaration={declaration}, context={current}"
            )))?;
        };
        for context in traversed {
            if cancellation.is_cancelled() {
                return Err(StoreError::new(
                    "Rust declaration context projection cancelled",
                ));
            }
            module_by_context.insert(context, module);
        }
        // A module boundary is the file root, which is primary, or a `mod`
        // with a body. The latter may be one an item macro's expansion
        // declares (`plain! { pub mod m { .. } }`): declaration replay gives
        // it an embedded occurrence and its own module declaration, and the
        // module sources give it a scope, so it is placed like any inline
        // module and its declaration names it.
        if source_facts.occurrences.occurrence(module.0).provenance
            != SourceOccurrenceProvenance::PrimaryNode
            && module.1.is_none()
        {
            return Err(StoreError::corrupt(format!(
                "Rust declaration access requires a module declaration for an embedded module context: declaration={declaration}, module={module:?}"
            )));
        }
        projected.push(RustDeclarationContextSource::new(
            source_site,
            declaration,
            module.0,
            module.1,
        ));
    }
    projected.sort_unstable_by_key(|source| source.source_site());
    Ok(projected)
}

#[doc(hidden)]
pub use super::resolution_selection::SelectedResolutionFallbackReason;
pub use brokk_bifrost_resolution::operation::open::{
    CapturedSelectedResolutionInput, SelectedOperationOpenOutcome, SelectedOperationOpenResult,
    SelectedResolutionOperationInput, SelectedResolutionOperationOpenApi,
};
pub use brokk_bifrost_resolution::store_api::FullSelectedOperation;

pub use brokk_bifrost_store_api::selection::{
    ReferenceInventoryCompleteness, SelectedResolutionLocated, SelectedResolutionOperationOutcome,
    SelectedResolutionOperationResult,
};
/// Bounded broad-result staging that rolls back on drop until `publish`.
///
/// Commit G supplies the concrete transaction. Commit F depends only on this
/// ownership law and never materializes an eager workspace-sized result.
#[doc(hidden)]
pub trait SelectedResolutionBroadStager {
    type Published;

    fn stage(&mut self, batch: &FactReferenceBatchAnswer) -> Result<()>;

    fn publish(self, summary: FactResolutionBatchSummary) -> Result<Self::Published>;
}

/// Generated macro-reference facts staged for this crate operation.
#[derive(Clone, Default)]
#[doc(hidden)]
pub struct MacroOverlaySlot {
    /// Caller files already covered. Reverse confirmation adds callers in
    /// batches, so a crate-wide prepared bit can hide later files' facts.
    #[doc(hidden)]
    pub prepared_files: HashSet<String>,
}

// Cleared pooled readers still need a TEMP-page bound, independent of front retention.
pub(super) fn macro_temp_within_cap(connection: &rusqlite::Connection) -> Result<bool> {
    let pages: i64 = connection.query_row("PRAGMA temp.page_count", [], |row| row.get(0))?;
    let page_size: i64 = connection.query_row("PRAGMA temp.page_size", [], |row| row.get(0))?;
    Ok(pages.saturating_mul(page_size) <= 16 * 1024 * 1024)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static MACRO_READER_DISCARDS_FOR_TEST: Cell<usize> = const { Cell::new(0) };
    static MACRO_FRONT_LEGACY_DROPS: Cell<usize> = const { Cell::new(0) };
    static FORCE_MACRO_ADMISSION_REFUSAL: Cell<bool> = const { Cell::new(false) };
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub(in crate::analyzer::store) fn note_macro_reader_discard_for_test() {
    MACRO_READER_DISCARDS_FOR_TEST.with(|cell| cell.set(cell.get() + 1));
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_macro_reader_discards_for_test() -> usize {
    MACRO_READER_DISCARDS_FOR_TEST.with(|cell| cell.replace(0))
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_macro_admission_refusal_for_test(refused: bool) {
    FORCE_MACRO_ADMISSION_REFUSAL.with(|cell| cell.set(refused));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_macro_front_legacy_drops_for_test() -> usize {
    MACRO_FRONT_LEGACY_DROPS.with(|count| count.replace(0))
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FORCE_MACRO_RESTORE_FAILURE: Cell<bool> = const { Cell::new(false) };
    static MACRO_RESTORED_ROWS_FOR_TEST: Cell<usize> = const { Cell::new(0) };
    static AFTER_MACRO_RESTORE_HOOK_FOR_TEST: RefCell<Option<Box<dyn FnOnce()>>> =
        const { RefCell::new(None) };
    static AFTER_MACRO_HEAD_ADMIT_HOOK_FOR_TEST: RefCell<Option<Box<dyn FnOnce()>>> =
        const { RefCell::new(None) };
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_macro_restore_failure_for_test(force: bool) {
    FORCE_MACRO_RESTORE_FAILURE.with(|flag| flag.set(force));
    if force {
        MACRO_RESTORED_ROWS_FOR_TEST.with(|count| count.set(0));
    }
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn macro_restored_rows_for_test() -> usize {
    MACRO_RESTORED_ROWS_FOR_TEST.with(Cell::get)
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_after_macro_restore_hook_for_test(hook: Option<Box<dyn FnOnce()>>) {
    AFTER_MACRO_RESTORE_HOOK_FOR_TEST.with(|slot| *slot.borrow_mut() = hook);
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_after_macro_head_admit_hook_for_test(hook: Option<Box<dyn FnOnce()>>) {
    AFTER_MACRO_HEAD_ADMIT_HOOK_FOR_TEST.with(|slot| *slot.borrow_mut() = hook);
}

mod macro_front_retention;
pub(in crate::analyzer::store) use macro_front_retention::RetainedMacroFrontier;
use macro_front_retention::{MacroFrontKey, MacroFrontOutput};

/// Holds the crate-stage read transaction paused, so main-database probes are
/// live autocommit reads, and resumes it on every exit. A paused stage that
/// was lost (its COMMIT failed) has no transaction to resume.
struct StageReadPause<'a, 'store> {
    inventory: &'a SelectedResolutionMountInventory<'store>,
    paused: bool,
}

impl<'a, 'store> StageReadPause<'a, 'store> {
    fn new(inventory: &'a SelectedResolutionMountInventory<'store>) -> Self {
        Self {
            inventory,
            paused: false,
        }
    }

    fn pause(&mut self) -> Result<()> {
        assert!(!self.paused, "stage read is already paused by this guard");
        self.inventory.pause_stage_read()?;
        self.paused = true;
        Ok(())
    }

    fn resume(&mut self) -> Result<()> {
        if std::mem::take(&mut self.paused) && !self.inventory.stage_transaction_lost() {
            self.inventory.resume_stage_read()?;
        }
        Ok(())
    }
}

impl Drop for StageReadPause<'_, '_> {
    fn drop(&mut self) {
        if let Err(error) = self.resume() {
            eprintln!("analyzer store could not resume a paused macro-front read: {error}");
        }
    }
}

fn macro_frontier_cache_note(
    reads: Option<&dyn SelectedMacroFrontierReads>,
    reader: Option<brokk_bifrost_core::attribution::ConnectionTag>,
    store_identity: usize,
    hit: bool,
    reason: &'static str,
) {
    #[cfg(any(test, feature = "test-support"))]
    MACRO_FRONT_LAST_REASON.with(|last| last.set(Some(reason)));
    #[cfg(any(test, feature = "test-support"))]
    if MACRO_FRONT_ARMED_STORES.load(std::sync::atomic::Ordering::Acquire) > 0
        && let Some((_, notes)) = MACRO_FRONT_REASONS
            .lock()
            .expect("macro front reasons poisoned")
            .iter_mut()
            .find(|(armed, _)| *armed == store_identity)
    {
        notes.push(reason);
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = store_identity;
    #[cfg(any(test, feature = "test-support"))]
    if hit && reason == "exact_set" {
        MACRO_FRONTIER_CACHE_HITS.with(|cell| cell.set(cell.get() + 1));
    }
    #[cfg(any(test, feature = "test-support"))]
    if !hit && reason == "data_version" {
        MACRO_FRONTIER_DATA_VERSION_MISSES.with(|cell| cell.set(cell.get() + 1));
    }
    crate::profiling::note_with(|| {
        format!(
            "rust_caller::macro_frontier_cache reader={reader:?} hit={hit} reason={reason} policy_unit={}",
            reads
                .and_then(|reads| reads.policy_unit_label())
                .unwrap_or_else(|| "none".to_owned())
        )
    });
}

// These test counters follow synchronous selected-operation reads on the caller thread.
#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static MACRO_FRONT_LAST_REASON: Cell<Option<&'static str>> = const { Cell::new(None) };
    static MACRO_FRONTIER_CACHE_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static MACRO_FRONTIER_PREPARATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static MACRO_FRONTIER_DATA_VERSION_MISSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_macro_frontier_cache_counts_for_test() -> (usize, usize) {
    (
        MACRO_FRONTIER_CACHE_HITS.with(|cell| cell.replace(0)),
        MACRO_FRONTIER_PREPARATIONS.with(|cell| cell.replace(0)),
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_macro_frontier_data_version_misses_for_test() -> usize {
    MACRO_FRONTIER_DATA_VERSION_MISSES.with(|cell| cell.replace(0))
}

// Notes of every thread that works for one armed store, including its
// confirmation workers, keyed by the store's address. A store records nothing
// until a test arms it, so unrelated tests and corpus runs never accumulate.
#[cfg(any(test, feature = "test-support"))]
static MACRO_FRONT_REASONS: std::sync::Mutex<Vec<(usize, Vec<&'static str>)>> =
    std::sync::Mutex::new(Vec::new());
// Armed stores, so an unarmed note never takes the lock.
#[cfg(any(test, feature = "test-support"))]
static MACRO_FRONT_ARMED_STORES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Recording of `store`'s frontier-cache notes, until dropped.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct MacroFrontReasonRecording(usize);

/// Start recording the frontier-cache notes of `store` and its workers.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn record_macro_front_reasons_for_test(store: &AnalyzerStore) -> MacroFrontReasonRecording {
    let identity = store as *const AnalyzerStore as usize;
    let mut armed = MACRO_FRONT_REASONS
        .lock()
        .expect("macro front reasons poisoned");
    assert!(
        armed.iter().all(|(armed, _)| *armed != identity),
        "a store records its frontier-cache notes once at a time"
    );
    armed.push((identity, Vec::new()));
    MACRO_FRONT_ARMED_STORES.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    MacroFrontReasonRecording(identity)
}

#[cfg(any(test, feature = "test-support"))]
impl MacroFrontReasonRecording {
    /// Every note since the recording started or the last call, in order.
    pub fn take(&self) -> Vec<&'static str> {
        MACRO_FRONT_REASONS
            .lock()
            .expect("macro front reasons poisoned")
            .iter_mut()
            .find(|(armed, _)| *armed == self.0)
            .map(|(_, notes)| std::mem::take(notes))
            .expect("an armed store keeps its recording")
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for MacroFrontReasonRecording {
    fn drop(&mut self) {
        MACRO_FRONT_REASONS
            .lock()
            .expect("macro front reasons poisoned")
            .retain(|(armed, _)| *armed != self.0);
        MACRO_FRONT_ARMED_STORES.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn macro_front_last_reason_for_test() -> Option<&'static str> {
    MACRO_FRONT_LAST_REASON.with(Cell::get)
}

fn macro_stage_tables(connection: &rusqlite::Connection) -> Result<Vec<String>> {
    let sql = "SELECT name FROM temp.sqlite_schema WHERE type='table' AND \
         (name LIKE 'selected_resolution_stage_%' OR name LIKE 'selected_resolution_admission%' \
          OR name IN ('selected_resolution_contexts','selected_resolution_context_paths'))";
    let mut tables = connection
        .prepare(sql)?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for table in &tables {
        assert!(
            table
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
            "stage table names are trusted schema identifiers"
        );
    }
    tables.sort_by_key(|table| match table.as_str() {
        "selected_resolution_admissions" => 0,
        "selected_resolution_stage_producers" => 1,
        "selected_resolution_stage_nodes" => 2,
        "selected_resolution_contexts" => 3,
        "selected_resolution_stage_allocation_counters" => 4,
        _ => 5,
    });
    Ok(tables)
}

#[derive(Clone)]
pub(super) struct PreparedMacroIncludeOverlay {
    components: Vec<PreparedMacroIncludeComponent>,
    path_count: usize,
    binding_pair_count: usize,
}

#[derive(Clone)]
struct PreparedMacroIncludeComponent {
    scopes: Vec<(BindingFragmentId, ResolutionScopeId, BindingNodeId)>,
    origins: Vec<PreparedMacroIncludeOrigin>,
}

#[derive(Clone)]
struct PreparedMacroIncludeOrigin {
    fragment: BindingFragmentId,
    scope: ResolutionScopeId,
    paths: Vec<PreparedMacroIncludePath>,
    globs: Vec<PreparedMacroIncludeGlob>,
}

#[derive(Clone)]
struct PreparedMacroIncludePath {
    identity: CandidatePathIdentity,
    path: PartialPath,
    end_kind: BindingNodeKind,
}

#[derive(Clone)]
struct PreparedMacroIncludeGlob {
    import: RustImportTargetFact,
    demand: ResolutionLookupSemanticRecipe,
}

/// Language-owned demand construction, selected by store language support.
pub use brokk_bifrost_resolution::language_support::{
    NativeDemandInstaller, SelectedMacroSourceRowsHandle,
};
#[doc(hidden)]
pub struct StoreDemandInstaller(pub(crate) &'static dyn DemandInstall);
#[doc(hidden)]
pub struct StoreMacroSourceRows(pub &'static dyn SelectedMacroSourceRows);

type NativeDemandPreparation = Arc<dyn std::any::Any>;

#[derive(Clone)]
pub(crate) enum NativeDemandPreparationOutcome {
    Ready(NativeDemandPreparation),
    Unavailable,
    Cancelled,
}

pub(crate) struct NativeDemandPointRequest<'a, 'store, 'input> {
    ready: &'a ReadySelectedResolution<'store, 'input>,
    blueprint: &'a SelectedFactOperationBlueprint,
    lexical: &'a dyn BatchResolutionFragmentSource,
    paths: &'a dyn crate::analyzer::resolution::SelectedContextPathSource,
    typed: &'a dyn crate::analyzer::resolution::SelectedTypedFactSource,
    cancellation: &'a CancellationToken,
    session: &'a ResolutionSession,
    artifacts: Option<&'a mut crate::analyzer::resolution::ForwardCandidateArtifactCache>,
}

type NativeDemandCallback<'a> = dyn FnMut(
        &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        &mut dyn crate::analyzer::resolution::DemandRootProvider,
    ) -> Result<()>
    + 'a;

pub(crate) trait DemandInstall: Send + Sync {
    fn pre_admit(&self, _ready: &ReadySelectedResolution<'_, '_>) -> Result<bool> {
        Ok(true)
    }

    fn selected_target_completion(
        &self,
        _preparation: &dyn std::any::Any,
        _ready: &ReadySelectedResolution<'_, '_>,
        _answer: &crate::analyzer::resolution::FactResolutionAnswer,
    ) -> Result<ResolutionCompletion> {
        Ok(ResolutionCompletion::Complete)
    }

    fn prepare_caller(
        &self,
        operation: &SelectedResolutionOperation<'_, '_>,
        caller: &Path,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
    ) -> Result<NativeDemandPreparationOutcome>;

    fn run_point(
        &self,
        preparation: &dyn std::any::Any,
        request: NativeDemandPointRequest<'_, '_, '_>,
        run: &mut NativeDemandCallback<'_>,
    ) -> Result<()>;
}

trait NativeDemandInstallerExt {
    fn run_point<T>(
        self,
        preparation: &dyn std::any::Any,
        request: NativeDemandPointRequest<'_, '_, '_>,
        run: impl FnOnce(
            &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
            &mut dyn crate::analyzer::resolution::DemandRootProvider,
        ) -> Result<T>,
    ) -> Result<T>;
}
impl NativeDemandInstallerExt for NativeDemandInstaller {
    fn run_point<T>(
        self,
        preparation: &dyn std::any::Any,
        request: NativeDemandPointRequest<'_, '_, '_>,
        run: impl FnOnce(
            &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
            &mut dyn crate::analyzer::resolution::DemandRootProvider,
        ) -> Result<T>,
    ) -> Result<T> {
        let mut run = Some(run);
        let mut result = None;
        self.as_any()
            .downcast_ref::<StoreDemandInstaller>()
            .ok_or_else(|| StoreError::corrupt("foreign native demand installer"))?
            .0
            .run_point(preparation, request, &mut |operation, provider| {
                result = Some(run.take().expect("demand callback runs once")(
                    operation, provider,
                )?);
                Ok(())
            })?;
        Ok(result.expect("demand installer invokes its callback"))
    }
}

/// Dispatch from the locator even when its semantic has no mount ordinal.
fn native_demand_installer_for_reference(
    locator: &SelectedSemanticLocator,
    reference: SemanticId,
) -> std::result::Result<Option<(Language, NativeDemandInstaller)>, SelectedResolutionUnavailable> {
    let installer = brokk_bifrost_core::analyzer::model::LanguageDialect::from_config_label(
        locator.storage_language(),
    )
    .and_then(|dialect| {
        let language = dialect.language();
        super::store_language_support(language)
            .and_then(|support| support.demand_installer())
            .map(|installer| (language, installer))
    });
    if installer.is_some() && reference.ordinal().is_none() {
        return Err(SelectedResolutionUnavailable::NativeDemandUnavailable {
            storage_language: locator.storage_language().to_owned(),
            persisted_relative_path: locator.relative_path().to_owned(),
        });
    }
    Ok(installer)
}

struct RetainedNativeCallerDemand {
    language: Language,
    caller: PathBuf,
    prepared: NativeDemandPreparationOutcome,
}

#[cfg(any(test, feature = "test-support"))]
impl SelectedResolutionOperation<'_, '_> {
    #[doc(hidden)]
    #[doc(hidden)]
    pub fn pooled_reader_serial_for_test(&self) -> Option<u64> {
        self.ready.inventory.pooled_reader_serial_for_test()
    }

    #[doc(hidden)]
    pub fn idle_reader_serials_for_test(&self) -> Vec<u64> {
        self.ready.inventory.idle_reader_serials_for_test()
    }
}

/// Finish a bounded operation without letting a cancelled caller token or an
/// exhausted budget hide a terminal `Stale`. Staleness latches on the
/// operation and is the answer for every later caller, so it outranks this
/// caller's own stop.
pub(crate) fn finish_bounded_operation<T>(
    session: &ResolutionSession,
    outcome: SelectedResolutionOperationOutcome<T>,
) -> BoundedResolution<SelectedResolutionOperationOutcome<T>> {
    if matches!(outcome, SelectedResolutionOperationOutcome::Stale(_)) {
        return BoundedResolution::Complete {
            work: session.finish(()).work(),
            value: outcome,
        };
    }
    session.finish(outcome)
}

/// [`finish_bounded_operation`] with the session's own verdict: every ambient
/// mark it made, including a caller's cancellation it observed without
/// stopping, which the outcome alone does not show. Read it after `finish`,
/// which can mark too. The store cannot reach the analyzer's captures, so the
/// caller joins the verdict where the marks went.
pub(crate) fn finish_judged_bounded_operation<T>(
    session: &ResolutionSession,
    outcome: SelectedResolutionOperationOutcome<T>,
) -> brokk_bifrost_core::analyzer::reuse_verdict::Judged<
    BoundedResolution<SelectedResolutionOperationOutcome<T>>,
> {
    use brokk_bifrost_core::analyzer::reuse_verdict::CarriesReuseVerdict;
    let value = finish_bounded_operation(session, outcome);
    brokk_bifrost_core::analyzer::reuse_verdict::Judged {
        value,
        reuse: session.reuse_verdict(),
    }
}

impl SelectedResolutionOperation<'_, '_> {
    /// Immediate parents under a language's selected-root capability. Uses
    /// its existing caller installer and the shared asynchronous edge frame.
    /// Unavailable selection/installation is explicit, never an empty answer.
    #[doc(hidden)]
    pub fn selected_normalized_direct_parents(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<
        SelectedResolutionOperationOutcome<crate::analyzer::resolution::NormalizedDirectParents>,
    > {
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(SelectedResolutionOperationOutcome::Stale(reason));
        }
        let language = brokk_bifrost_core::analyzer::common::language_for_file(target.source());
        let path = crate::path_utils::rel_path_string(target.source());
        let unavailable = || {
            SelectedResolutionOperationOutcome::Unavailable(
                SelectedResolutionUnavailable::NativeDemandUnavailable {
                    storage_language: language.config_label().to_owned(),
                    persisted_relative_path: path.clone(),
                },
            )
        };
        let Some(support) = super::store_language_support(language) else {
            return Ok(unavailable());
        };
        if support.selected_implicit_root_rules().is_none() {
            return Ok(unavailable());
        }
        let Some(installer) = support.demand_installer() else {
            return Ok(unavailable());
        };
        let owner = match self.selected_hierarchy_definition(target, cancellation, session)? {
            LocatedSemantic::Found(owner) => owner,
            LocatedSemantic::Missing => return Ok(unavailable()),
            LocatedSemantic::Cancelled => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
        };
        let preparation = match self.native_demand_preparation(
            installer,
            language,
            Path::new(&path),
            cancellation,
            session,
        )? {
            NativeDemandPreparationOutcome::Ready(preparation) => preparation,
            NativeDemandPreparationOutcome::Unavailable => return Ok(unavailable()),
            NativeDemandPreparationOutcome::Cancelled => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
        };
        let context = self.empty_contexts(&ResolutionCompletion::Complete)?;
        let context =
            match self.prepare_context(context, cancellation, &SelectedResolutionContextMetrics)? {
                SelectedResolutionContextValidationOutcome::Ready(context) => context,
                SelectedResolutionContextValidationOutcome::Cancelled => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                }
            };
        let blueprint =
            match self
                .ready
                .collect_blueprint_in_session(context, cancellation, session)?
            {
                ConcreteFactOperationBlueprintConstruction::Ready(blueprint) => blueprint,
                ConcreteFactOperationBlueprintConstruction::Cancelled {
                    cancellation_completion,
                    ..
                } => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancellation_completion,
                    ));
                }
            };
        if matches!(
            self.ready.register_context(&blueprint, cancellation)?,
            ContextRegistrationOutcome::Cancelled
        ) {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        let lexical = self.ready.lexical_source();
        let typed = self.ready.typed_source();
        let answer = installer.run_point(
            preparation.as_ref(),
            NativeDemandPointRequest {
                ready: &self.ready,
                blueprint: &blueprint,
                lexical: &lexical,
                paths: &lexical,
                typed: &typed,
                cancellation,
                session,
                artifacts: None,
            },
            |facts, provider| facts.normalized_direct_parents_by_demand(owner, provider),
        )?;
        Ok(SelectedResolutionOperationOutcome::Native(answer))
    }

    fn native_demand_preparation(
        &self,
        installer: NativeDemandInstaller,
        language: Language,
        caller: &Path,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<NativeDemandPreparationOutcome> {
        if cancellation.is_cancelled() {
            return Ok(NativeDemandPreparationOutcome::Cancelled);
        }
        if !installer
            .as_any()
            .downcast_ref::<StoreDemandInstaller>()
            .ok_or_else(|| StoreError::corrupt("foreign native demand installer"))?
            .0
            .pre_admit(&self.ready)?
        {
            return Ok(NativeDemandPreparationOutcome::Unavailable);
        }
        if let Some(retained) = self
            .ready
            .native_caller_demand
            .borrow()
            .as_ref()
            .filter(|retained| retained.language == language && retained.caller == caller)
        {
            return Ok(retained.prepared.clone());
        }
        let prepared = installer
            .as_any()
            .downcast_ref::<StoreDemandInstaller>()
            .ok_or_else(|| StoreError::corrupt("foreign native demand installer"))?
            .0
            .prepare_caller(self, caller, cancellation, Some(session))?;
        if !matches!(prepared, NativeDemandPreparationOutcome::Cancelled) {
            self.ready
                .native_caller_demand
                .replace(Some(RetainedNativeCallerDemand {
                    language,
                    caller: caller.to_path_buf(),
                    prepared: prepared.clone(),
                }));
        }
        Ok(prepared)
    }
}

/// Preparation owned by one selected query; reader checkin retains only SQL state.
#[doc(hidden)]
pub struct QueryResolutionPreparation {
    /// Scalar preparation state for the current SQL crate stage.
    #[doc(hidden)]
    pub macro_overlay: RefCell<MacroOverlaySlot>,
    #[doc(hidden)]
    pub prepared_macro_files: RefCell<HashSet<PathBuf>>,
    /// Caller and macro-host files already checked for frontiers, including
    /// files with no macro input rows. These facts belong to this operation.
    checked_macro_frontier_files: RefCell<HashSet<PathBuf>>,
    first_macro_frontier_request_seen: Cell<bool>,
    macro_retention: Cell<MacroRetention>,
    /// Context registrations already validated for this operation and caller.
    registered_rust_caller_contexts:
        RefCell<HashMap<RustCallerRegistrationKey, Vec<RustCallerRegistrationFacts>>>,
    rust_caller_context: RefCell<Option<RetainedRustCallerContext>>,
    rust_caller_demand: RefCell<Option<RetainedRustCallerDemand>>,
    native_caller_demand: RefCell<Option<RetainedNativeCallerDemand>>,
    /// Endpoint cells closed under the current stage overlay; reset by
    /// `clear_selected_macro_overlay` whenever stage rows are dropped.
    rust_workspace_relations: RefCell<ClosedRelations>,
}

/// Consumer completion under the old gate, retained only to measure its cost.
/// Reuse now depends on the front builder's own captured certification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MacroRetention {
    /// No consumer has reported yet.
    Pending,
    /// Every consumer that reported completed without an operation failure.
    Completed,
    /// A consumer failed, was cancelled or exceeded its budget.
    Invalidated,
}

/// One caller's context reused only within the active operation.
/// FW replaces this profile-shaped point preparation with a crate-row demand.
struct RetainedRustCallerContext {
    caller: PathBuf,
    /// `None` records that no selected Cargo target owns this caller, which is
    /// as much a result as a context and must not be recomputed per request.
    context: Option<SelectedResolutionContextSet>,
}

/// The demand preparation most recently built for one caller file.
///
/// Shared rather than owned by the request because the point entry consumes
/// the operation by value while the request still reads the preparation; the
/// operation cell and the request therefore hold the same immutable
/// preparation.
struct RetainedRustCallerDemand {
    caller: PathBuf,
    /// `None` records that no selected Cargo target owns this caller.
    prepared: Option<Arc<RustCallerDemand>>,
}

/// The declaration authority one caller's selected reference uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum RustDeclarationAccessKind {
    Caller,
    CrateSet,
    /// The rename counterfactual compares written bindings in each crate view.
    BindingProof,
}

impl RustDeclarationAccessKind {
    fn source(
        self,
        operation: &SelectedResolutionOperation<'_, '_>,
        crate_keys: Vec<[u8; 32]>,
    ) -> Result<Arc<dyn crate::analyzer::resolution::SelectedDeclarationAccessSource>> {
        match self {
            Self::Caller | Self::BindingProof => point_access(operation, crate_keys),
            Self::CrateSet => crate_set_access(operation, crate_keys),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RustCallerRegistrationKey {
    caller: PathBuf,
    crate_keys: Vec<[u8; 32]>,
    access: RustDeclarationAccessKind,
}

/// The exact identities installed by one caller-context blueprint.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RustCallerRegistrationFacts {
    fragment_local_semantics: Vec<(BindingFragmentId, ResolutionSemanticIdentity)>,
    shared_semantics: Vec<ResolutionSemanticIdentity>,
    context_owned_gaps: Vec<SemanticId>,
    boundary_nodes: Vec<BindingNodeId>,
}

impl RustCallerRegistrationFacts {
    fn from_blueprint(blueprint: &SelectedFactOperationBlueprint) -> Self {
        Self {
            fragment_local_semantics: blueprint.fragment_local_semantic_identities().to_vec(),
            shared_semantics: blueprint.shared_semantic_identities().to_vec(),
            context_owned_gaps: blueprint
                .context_owned_gap_identities()
                .iter()
                .copied()
                .collect(),
            boundary_nodes: blueprint.boundary_nodes().to_vec(),
        }
    }

    fn registration_work(&self) -> usize {
        self.shared_semantics
            .len()
            .checked_add(self.boundary_nodes.len())
            .and_then(|count| count.checked_add(self.context_owned_gaps.len()))
            .expect("selected context registration work must fit usize")
    }
}

fn point_access(
    operation: &SelectedResolutionOperation<'_, '_>,
    crate_keys: Vec<[u8; 32]>,
) -> Result<Arc<dyn crate::analyzer::resolution::SelectedDeclarationAccessSource>> {
    Ok(operation.crate_access_policy(crate_keys)?)
}

fn crate_set_access(
    operation: &SelectedResolutionOperation<'_, '_>,
    crate_keys: Vec<[u8; 32]>,
) -> Result<Arc<dyn crate::analyzer::resolution::SelectedDeclarationAccessSource>> {
    Ok(operation.crate_set_access_policy(crate_keys)?)
}

pub(crate) struct RustCallerDemand {
    contexts: SelectedResolutionContextSet,
    crate_keys: Vec<[u8; 32]>,
    demand: RustDemandPreparation,
}

/// Why a Rust caller window stops before its forward stage is built.
#[derive(Debug)]
enum RustCallerWindowRefusal {
    UnsupportedCaller,
    Cancelled,
    Stale(SelectedResolutionStale),
    Unavailable(SelectedResolutionUnavailable),
}

impl RustCallerWindowRefusal {
    fn outcome(&self) -> SelectedRustCallerReferenceOutcome {
        match self {
            Self::UnsupportedCaller => SelectedRustCallerReferenceOutcome::UnsupportedCallerProfile,
            Self::Cancelled => SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Cancelled(cancelled_completion()),
            ),
            Self::Stale(reason) => SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Stale(reason.clone()),
            ),
            Self::Unavailable(reason) => SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Unavailable(reason.clone()),
            ),
        }
    }
}

struct RustReversePrepared {
    demand: Arc<RustCallerDemand>,
    contexts: SelectedResolutionContextSet,
}

/// Each site keeps the accumulating allowance it had as its own request.
/// Batching sites must change what the reverse pays, not what it is allowed to
/// prove. Every charged axis scales: a round limit left at its per-request
/// value made a file's answers depend on how many candidate sites it held
/// (#13145). `max_targets` is a cap on one query's target set, never charged
/// by a session, so it stays.
fn reverse_session_budget(
    site_count: usize,
    mut budget: ReceiverAnalysisBudget,
) -> ReceiverAnalysisBudget {
    let sites = site_count.max(1);
    budget.max_summary_expansions = budget.max_summary_expansions.saturating_mul(sites);
    budget.max_hierarchy_order_work = budget.max_hierarchy_order_work.saturating_mul(sites);
    budget.max_resolution_rounds = budget.max_resolution_rounds.saturating_mul(sites);
    budget
}

/// Run a caller-built reverse lifecycle with a per-site accumulating allowance.
/// The callback constructs borrowed language hooks and calls confirm_reverse_session;
/// keeping that construction inside the scope avoids self-referential hook state.
fn confirm_reverse_session_bounded<A, L>(
    site_count: usize,
    budget: ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
    run: impl FnOnce(&ResolutionSession, &CancellationToken) -> reverse::ReverseSessionOutcome<A, L>,
) -> Result<BoundedResolution<reverse::ReverseBatch<Vec<reverse::ReverseSessionReport<A>>, L>>> {
    let session = ResolutionSession::bounded(
        reverse_session_budget(site_count, budget),
        Some(cancellation),
    );
    let outcome = run(&session, session.cancellation().unwrap_or(cancellation))?;
    if matches!(outcome, reverse::ReverseBatch::Stale(_)) {
        return Ok(BoundedResolution::Complete {
            value: outcome,
            work: session.finish(()).work(),
        });
    }
    Ok(session.finish(outcome))
}

/// How a reverse session that keeps its finished locators ended.
pub(crate) enum PartialReverseSession<A, L> {
    /// The session's own value, or the outcome that stopped it for a reason
    /// other than its receiver budget.
    Resolved(reverse::ReverseBatch<Vec<reverse::ReverseSessionReport<A>>, L>),
    /// The receiver budget ran out. `finished` holds the reports of the
    /// locators that finished before the stop, in locator order. The session
    /// itself is execution dependent: it is never a complete answer, and only
    /// these per-locator reports may be published from it.
    BudgetStopped {
        finished: Vec<reverse::ReverseSessionReport<A>>,
        limit: ReceiverBudgetLimit,
    },
    Cancelled,
}

pub(crate) struct BoundedPartialReverseSession<A, L> {
    pub(crate) session: PartialReverseSession<A, L>,
    pub(crate) work: ReceiverAnalysisWork,
}

/// Like [`confirm_reverse_session_bounded`], but a receiver-budget stop keeps
/// the reports of the locators that finished before it. The latched
/// [`ResolutionSession`] verdict, not the in-flight locator's `Cancelled`
/// batch, tells a budget stop from a real cancellation.
fn confirm_reverse_session_bounded_partial<A, L>(
    site_count: usize,
    budget: ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
    run: impl FnOnce(
        &ResolutionSession,
        &CancellationToken,
    ) -> Result<reverse::ReverseBatch<reverse::ReverseSessionEnd<A, L>, L>>,
) -> Result<BoundedPartialReverseSession<A, L>> {
    use reverse::{ReverseBatch, ReverseSessionEnd};
    let session = ResolutionSession::bounded(
        reverse_session_budget(site_count, budget),
        Some(cancellation),
    );
    let ended = run(&session, session.cancellation().unwrap_or(cancellation))?;
    // The finished reports are usable only when the evaluation stopped on the
    // cancellation its own budget latch raised. Any other stop keeps its
    // outcome whole, as a whole-session stop always has.
    let (value, finished) = match ended.into_stop() {
        Ok(ReverseSessionEnd::Finished(reports)) => (ReverseBatch::Ready(reports), None),
        Ok(ReverseSessionEnd::Stopped { reports, stop }) => {
            let kept = matches!(stop, ReverseBatch::Cancelled { .. }).then_some(reports);
            (stop.widen(), kept)
        }
        Err(stop) => (stop.widen(), None),
    };
    if matches!(value, ReverseBatch::Stale(_)) {
        return Ok(BoundedPartialReverseSession {
            session: PartialReverseSession::Resolved(value),
            work: session.finish(()).work(),
        });
    }
    Ok(match session.finish(()) {
        BoundedResolution::Complete { work, .. } => BoundedPartialReverseSession {
            session: PartialReverseSession::Resolved(value),
            work,
        },
        BoundedResolution::Exceeded { limit, work } => BoundedPartialReverseSession {
            session: PartialReverseSession::BudgetStopped {
                finished: finished.unwrap_or_default(),
                limit,
            },
            work,
        },
        BoundedResolution::Unavailable { reason, work } => BoundedPartialReverseSession {
            session: PartialReverseSession::Resolved(ReverseBatch::Unavailable(
                SelectedResolutionUnavailable::CatalogInputUnavailable { reason },
            )),
            work,
        },
        BoundedResolution::Cancelled { work } => BoundedPartialReverseSession {
            session: PartialReverseSession::Cancelled,
            work,
        },
    })
}

/// The combined completion of every answer the finished reports carry.
fn reverse_reports_completion<T>(
    reports: &[reverse::ReverseSessionReport<SelectedRustReferenceAnswer<T>>],
) -> ResolutionCompletion {
    let mut completion = ResolutionCompletion::Complete;
    for report in reports {
        if let reverse::ReverseSessionReport::Found { meanings, .. } = report {
            for (_, answers) in meanings {
                for answer in answers {
                    completion = completion.combine(answer.resolution.completion());
                }
            }
        }
    }
    completion
}

struct RustReverseLifecycle<'a, 'store, 'input, T, Setup, Project> {
    selected: &'a mut SelectedResolutionOperation<'store, 'input>,
    caller: &'a Path,
    access: RustDeclarationAccessKind,
    cancellation: &'a CancellationToken,
    session: &'a ResolutionSession,
    context_metrics: &'a SelectedResolutionContextMetrics,
    setup: Setup,
    project: Project,
    decorate: fn(
        &ReadySelectedResolution<'_, '_>,
        &mut SelectedRustReferenceAnswer<T>,
        &CancellationToken,
        &ResolutionSession,
    ) -> Result<()>,
    marker: std::marker::PhantomData<T>,
}

struct RustReverseScoped<'a, 'store, 'input, T, Setup, Project> {
    ready: &'a ReadySelectedResolution<'store, 'input>,
    prepared: &'a RustCallerDemand,
    caller: &'a Path,
    access: RustDeclarationAccessKind,
    cancellation: &'a CancellationToken,
    session: &'a ResolutionSession,
    setup: &'a mut Setup,
    project: &'a mut Project,
    marker: std::marker::PhantomData<T>,
}

impl<'store, 'input, T, Setup, Project> reverse::ReverseLifecycle
    for RustReverseLifecycle<'_, 'store, 'input, T, Setup, Project>
where
    Setup: FnMut(
        &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        SemanticId,
    ) -> Result<()>,
    Project: FnMut(
        &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        &FactResolutionAnswer,
        &ReadySelectedResolution<'_, '_>,
        SelectedMountTable<'_, '_>,
        &ResolutionSession,
        &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<T>>,
{
    type Answer = SelectedRustReferenceAnswer<T>;
    type Limit = std::convert::Infallible;
    type Prepared = RustReversePrepared;
    type Scoped<'a>
        = RustReverseScoped<'a, 'store, 'input, T, Setup, Project>
    where
        Self: 'a;

    fn prepare(
        &mut self,
        locators: &[&SelectedSemanticLocator],
    ) -> Result<reverse::ReverseBatch<Self::Prepared, Self::Limit>> {
        use reverse::{ReverseBatch, ReverseCancellationStage};
        let selected = &mut self.selected;
        if let Some(reason) = selected.ready.terminal_stale() {
            return Ok(ReverseBatch::Stale(reason));
        }
        let caller = self.caller;
        let cancellation = self.cancellation;
        let session = self.session;
        // A recorded read refuses once the selection is cancelled; that is a
        // cancelled batch here, as every later stage reports it.
        let caller_mount = selected
            .mount_table()
            .path_selected("rust", &selected_path_key(caller));
        if caller_mount.is_err() && selected.ready.inventory.selected_read_cancelled() {
            return Ok(ReverseBatch::cancelled(ReverseCancellationStage::Prepare));
        }
        if !caller_mount? {
            return Ok(ReverseBatch::UnsupportedContext);
        }
        let mut macro_callers = vec![caller];
        for path in locators
            .iter()
            .map(|locator| Path::new(locator.relative_path()))
        {
            if path != caller && !macro_callers.contains(&path) {
                macro_callers.push(path);
            }
        }
        match selected.with_prepared_rust_macro_frontiers(&macro_callers, cancellation, || {
            let _timing = crate::profiling::scope("rust_caller::demand_preparation");
            match selected.rust_demand_preparation_for_caller_in_session(
                caller,
                cancellation,
                Some(session),
            )? {
                SelectedRustCallerDemandOutcome::Ready(demand) => {
                    let contexts = demand.contexts.clone().with_declaration_access_source(
                        self.access.source(selected, demand.crate_keys.clone())?,
                    );
                    Ok(SelectedResolutionOperationOutcome::Native(Some(
                        RustReversePrepared { demand, contexts },
                    )))
                }
                SelectedRustCallerDemandOutcome::Unavailable => {
                    Ok(SelectedResolutionOperationOutcome::Native(None))
                }
                SelectedRustCallerDemandOutcome::Cancelled => Ok(
                    SelectedResolutionOperationOutcome::Cancelled(cancelled_completion()),
                ),
            }
        })? {
            SelectedResolutionOperationOutcome::Native(Some(prepared)) => {
                Ok(ReverseBatch::Ready(prepared))
            }
            SelectedResolutionOperationOutcome::Native(None) => {
                Ok(ReverseBatch::UnsupportedContext)
            }
            SelectedResolutionOperationOutcome::Cancelled(completion) => {
                Ok(ReverseBatch::Cancelled {
                    stage: ReverseCancellationStage::Prepare,
                    completion,
                })
            }
            SelectedResolutionOperationOutcome::Stale(reason) => Ok(ReverseBatch::Stale(reason)),
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                Ok(ReverseBatch::Unavailable(reason))
            }
        }
    }

    fn validate(
        &mut self,
        prepared: &Self::Prepared,
    ) -> Result<reverse::ReverseBatch<SelectedResolutionContextInputs, Self::Limit>> {
        use reverse::{ReverseBatch, ReverseCancellationStage};
        if !self
            .selected
            .ensure_selected_rust_inputs_in_session(self.cancellation, self.session)?
        {
            return Ok(ReverseBatch::cancelled(ReverseCancellationStage::Prepare));
        }
        note_rust_point_work("search_entry_inputs", self.session);
        let _timing = crate::profiling::scope("rust_caller::prepare_context");
        let context = match self.selected.prepare_context_in_session(
            prepared.contexts.clone(),
            self.cancellation,
            self.context_metrics,
            self.session,
        )? {
            SelectedResolutionContextValidationOutcome::Ready(context) => context,
            SelectedResolutionContextValidationOutcome::Cancelled => {
                return Ok(ReverseBatch::cancelled(ReverseCancellationStage::Prepare));
            }
        };
        note_rust_point_work("search_validate_mounts", self.session);
        Ok(ReverseBatch::Ready(context))
    }

    fn with_scope<'a, V>(
        &'a mut self,
        prepared: &'a Self::Prepared,
        run: impl FnOnce(&mut Self::Scoped<'a>) -> Result<reverse::ReverseBatch<V, Self::Limit>>,
    ) -> Result<reverse::ReverseBatch<V, Self::Limit>> {
        let ready = &self.selected.ready;
        // The crate closure and its query-lived memos cover blueprint and demand
        // reads, then drop before final selected authority is checked (#3761).
        let _memos = ready.crate_stage_memos()?;
        let _scope =
            ready.narrow_forward_scope_to_crates(&prepared.demand.crate_keys, self.cancellation)?;
        run(&mut RustReverseScoped {
            ready,
            prepared: &prepared.demand,
            caller: self.caller,
            access: self.access,
            cancellation: self.cancellation,
            session: self.session,
            setup: &mut self.setup,
            project: &mut self.project,
            marker: std::marker::PhantomData,
        })
    }

    fn finish(
        &mut self,
        mut reports: Vec<reverse::ReverseSessionReport<Self::Answer>>,
    ) -> reverse::ReverseSessionOutcome<Self::Answer, Self::Limit> {
        use reverse::{ReverseBatch, ReverseCancellationStage};
        let completion = reverse_reports_completion(&reports);
        for report in &mut reports {
            if let reverse::ReverseSessionReport::Found { meanings, .. } = report {
                for (_, answers) in meanings {
                    for answer in answers {
                        if self.cancellation.is_cancelled() {
                            return Ok(ReverseBatch::Cancelled {
                                stage: ReverseCancellationStage::Projection,
                                completion: completion.combine(&cancelled_completion()),
                            });
                        }
                        (self.decorate)(
                            &self.selected.ready,
                            answer,
                            self.cancellation,
                            self.session,
                        )?;
                    }
                }
            }
        }
        note_rust_point_work("search_answers", self.session);
        if !self.session.scope_step() {
            return Ok(ReverseBatch::Cancelled {
                stage: ReverseCancellationStage::Projection,
                completion: completion.combine(&cancelled_completion()),
            });
        }
        note_rust_point_work("search_final_authority", self.session);
        Ok(self
            .selected
            .ready
            .finish(reports, &completion, self.cancellation)?
            .into())
    }
}

impl<T, Setup, Project> reverse::ReverseScopedLifecycle
    for RustReverseScoped<'_, '_, '_, T, Setup, Project>
where
    Setup: FnMut(
        &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        SemanticId,
    ) -> Result<()>,
    Project: FnMut(
        &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        &FactResolutionAnswer,
        &ReadySelectedResolution<'_, '_>,
        SelectedMountTable<'_, '_>,
        &ResolutionSession,
        &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<T>>,
{
    type Answer = SelectedRustReferenceAnswer<T>;
    type Limit = std::convert::Infallible;

    fn blueprint(
        &mut self,
        context: SelectedResolutionContextInputs,
    ) -> Result<reverse::ReverseBatch<SelectedFactOperationBlueprint, Self::Limit>> {
        let _timing = crate::profiling::scope("rust_caller::collect_blueprint");
        let blueprint =
            self.ready
                .reverse_blueprint_in_session(context, self.cancellation, self.session)?;
        if matches!(blueprint, reverse::ReverseBatch::Ready(_)) {
            note_rust_point_work("search_collect_blueprint", self.session);
        }
        Ok(blueprint)
    }

    fn register(
        &mut self,
        blueprint: &SelectedFactOperationBlueprint,
    ) -> Result<reverse::ReverseBatch<(), Self::Limit>> {
        use reverse::ReverseBatch;
        let registration: ReverseBatch<(), Self::Limit> =
            register_selected_rust_caller_context_in_session(
                self.ready,
                self.caller,
                &self.prepared.crate_keys,
                self.access,
                blueprint,
                self.cancellation,
                self.session,
            )?
            .into();
        if matches!(registration, ReverseBatch::Ready(())) {
            note_rust_point_work("search_register_context", self.session);
        }
        Ok(registration)
    }

    fn locate(
        &mut self,
        locator: &SelectedSemanticLocator,
    ) -> Result<reverse::ReverseBatch<LocatedSemantics, Self::Limit>> {
        self.ready
            .reverse_locate_in_session(locator, self.cancellation, self.session)
    }

    fn with_evaluator<V>(
        &mut self,
        blueprint: &SelectedFactOperationBlueprint,
        run: impl FnOnce(
            &mut dyn reverse::ReverseSessionEvaluator<Answer = Self::Answer, Limit = Self::Limit>,
        ) -> Result<reverse::ReverseBatch<V, Self::Limit>>,
    ) -> Result<reverse::ReverseBatch<V, Self::Limit>> {
        use reverse::{ReverseBatch, ReverseCancellationStage, ReverseEvaluatorFn};
        let Self {
            ready,
            prepared,
            cancellation,
            session,
            setup,
            project,
            access,
            ..
        } = self;
        let ready = *ready;
        let cancellation = *cancellation;
        let session = *session;
        note_rust_point_work("search_lookup_locators", session);
        let persisted_lexical = ready.lexical_source();
        let persisted_typed = ready.typed_source();
        let observed_lexical = SeamProfiled::observing(&persisted_lexical);
        let observed_typed = SeamProfiled::observing(&persisted_typed);
        let arena = RefCell::new(ClosedRelations::default());
        let source = ClosedForwardSource::new(
            &observed_lexical,
            &persisted_lexical,
            &arena,
            session,
            crate::analyzer::resolution::CALLER_ENVIRONMENT,
        );
        let forward = PreparedForwardSource::new(
            ready,
            &prepared.demand,
            &observed_lexical,
            &persisted_lexical,
        );
        let mut provider = DemandProvider::new(ForwardProvider::new(
            &forward,
            &arena,
            session,
            cancellation,
        ));
        blueprint.with_forward_operation_in_session(
            &source,
            &persisted_lexical,
            &observed_typed,
            &crate::analyzer::resolution::fact_resolution::NOOP_LEXICAL_ANSWER_FINALIZER,
            cancellation,
            session,
            |operation| {
                operation
                    .enable_completed_root_reuse(&ready.operation_demand_state, *access as u64);
                let mut evaluator = ReverseEvaluatorFn {
                    marker: std::marker::PhantomData,
                    run: |locator: &SelectedSemanticLocator, reference: SemanticId| {
                        if !session.scope_step() || cancellation.is_cancelled() {
                            return Ok(ReverseBatch::cancelled(ReverseCancellationStage::Locator));
                        }
                        setup(operation, reference)?;
                        let resolution = match operation
                            .resolve_reference_by_demand(reference, &mut provider)?
                        {
                            FactDemandResolution::Ready(resolution) => *resolution,
                            FactDemandResolution::Cancelled(completion) => {
                                return Ok(ReverseBatch::Cancelled {
                                    stage: ReverseCancellationStage::Projection,
                                    completion,
                                });
                            }
                        };
                        if !session.observe_cancellation() || cancellation.is_cancelled() {
                            return Ok(ReverseBatch::cancelled(
                                ReverseCancellationStage::Projection,
                            ));
                        }
                        Ok(
                            match assemble_rust_reference_answer(
                                &RustReferenceAnswerContext {
                                    ready,
                                    mounts: SelectedMountTable::new(&ready.inventory),
                                    reference,
                                    locator,
                                    session,
                                    cancellation,
                                    access: *access,
                                },
                                operation,
                                resolution,
                                &mut |operation, reference| {
                                    operation.resolve_reference_by_demand(reference, &mut provider)
                                },
                                project,
                            )? {
                                SelectedResolutionOperationOutcome::Native(answer) => {
                                    ReverseBatch::Ready(vec![answer])
                                }
                                other => match other {
                                    SelectedResolutionOperationOutcome::Unavailable(reason) => {
                                        ReverseBatch::Unavailable(reason)
                                    }
                                    SelectedResolutionOperationOutcome::Stale(reason) => {
                                        ReverseBatch::Stale(reason)
                                    }
                                    SelectedResolutionOperationOutcome::Cancelled(completion) => {
                                        ReverseBatch::Cancelled {
                                            stage: ReverseCancellationStage::Projection,
                                            completion,
                                        }
                                    }
                                    SelectedResolutionOperationOutcome::Native(_) => unreachable!(),
                                },
                            },
                        )
                    },
                };
                run(&mut evaluator)
            },
        )
    }
}

pub(crate) enum SelectedRustCallerDemandOutcome {
    Ready(Arc<RustCallerDemand>),
    /// No selected Cargo target owns this caller.
    Unavailable,
    Cancelled,
}

enum SelectedContentValidationOutcome {
    Ready,
    Unavailable(SelectedResolutionUnavailable),
    Cancelled,
}

#[doc(hidden)]
type ImportReferenceReadMemo = ExactReadMemo<(i64, git2::Oid, Vec<u8>), Vec<u32>>;
type PersistedGapFrontierMemo = ExactReadMemo<(u32, u32), Option<(i64, bool)>>;
type UnexpandedItemMacroGapMemo = ExactReadMemo<(i64, u32), Option<(String, usize, usize)>>;
#[derive(Clone, Copy)]
struct ObligationSiteRange {
    start: Option<usize>,
    end: Option<usize>,
    source_byte_bound: Option<u64>,
}
type ObligationSiteRangeMemo = ExactReadMemo<(i64, i64), Option<ObligationSiteRange>>;
#[cfg(any(test, feature = "test-support"))]
type StablePointReadProbe = (
    Option<(i64, bool)>,
    String,
    Option<serde_json::Value>,
    Option<serde_json::Value>,
);

/// Pure persisted reads shared only within a selected point batch.
/// Blob ids are valid keys only while selection is fixed: the batch refuses
/// fills after a snapshot change. Blob ids are reused across selections; do
/// not lift this owner above a batch without re-keying by content OID.
/// 8192 entries per memo gives headroom over the measured 1300 per file.
#[derive(Default)]
pub struct SelectedPointReadMemos {
    pub(crate) reference_evidence:
        std::rc::Rc<RefCell<super::resolution_lexical::ReferenceLocalPathReadMemo>>,
    pub(crate) candidate_paths:
        std::rc::Rc<RefCell<super::resolution_lexical::CandidatePathReadMemo>>,
    pub(crate) import_references: RefCell<ImportReferenceReadMemo>,
}

impl SelectedPointReadMemos {
    #[cfg(any(test, feature = "test-support"))]
    fn is_empty_for_test(&self) -> bool {
        self.reference_evidence.borrow().is_empty()
            && self.candidate_paths.borrow().is_empty_for_test()
            && self.import_references.borrow().is_empty()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn observe_candidate_paths_for_test(&self) {
        self.candidate_paths.borrow_mut().observed = Some(Vec::new());
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn take_candidate_paths_for_test(
        &self,
    ) -> Vec<
        Vec<(
            crate::analyzer::resolution::CandidatePathIdentity,
            crate::analyzer::resolution::PartialPath,
        )>,
    > {
        std::mem::take(
            self.candidate_paths
                .borrow_mut()
                .observed
                .as_mut()
                .expect("observation enabled"),
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn candidate_path_counts_for_test(&self) -> (usize, usize, usize, usize) {
        self.candidate_paths.borrow().counts_for_test()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn read_counts_for_test(&self) -> (usize, usize, usize) {
        let evidence = self.reference_evidence.borrow().bounded_counts();
        let imports = self.import_references.borrow().bounded_counts();
        (evidence.0, imports.0, evidence.1 + imports.1)
    }
}

/// Pure persisted reads shared by the selected operations of one outer
/// request (#15340). Every JVM call site opens its own operation, and each one
/// reread the same rows of the file it resolves in: one request ran the
/// reference local-path evidence statement 145,734 times for 1,693 distinct
/// sites. The analysis layer owns the entries in the request's budgeted memo
/// registry; a hit replays the reads of the fill that published it. Callers go
/// through [`read_through_point_share`], which also restores what the skipped
/// statement would have told the attribution frame.
#[doc(hidden)]
pub use brokk_bifrost_resolution::operation::point_read::PointReadShare;

/// Read through the request's share. A hit skips SQLite's statement-start
/// callback, whose refusal an unscoped derivation capture needs: without it, a
/// capture that took these rows from another operation would look fully
/// attributed. `sql` is the statement the hit stands in for.
pub(crate) fn read_through_point_share(
    share: &(dyn PointReadShare + '_),
    key: PointReadKey,
    sql: &str,
    connection: brokk_bifrost_core::attribution::ConnectionTag,
    read: &mut dyn FnMut() -> Result<Option<PointReadRows>>,
) -> Result<Option<PointReadRows>> {
    let mut read_ran = false;
    let rows = share.rows(key, &mut || {
        read_ran = true;
        read()
    })?;
    if !read_ran {
        brokk_bifrost_core::attribution::statement_started(sql, connection);
    }
    Ok(rows)
}

pub use brokk_bifrost_resolution::operation::point_read::{PointRead, PointReadKey};

pub use brokk_bifrost_resolution::operation::point_read::PointReadRows;
#[derive(Clone)]
enum PointReadValue {
    ReferenceEvidence(Option<super::resolution_lexical::RawReferenceLocalPathEvidence>),
    ReferenceSites(HashMap<i64, super::resolution_lexical::RawSiteRow>),
    /// (covers, subject, reason key), in statement order.
    ReferenceGaps(Vec<(i64, i64, i64, i64)>),
    ImportReferences(Vec<u32>),
    ImportBindings(Vec<jvm_demand::JvmImportBinding>),
}

impl PointReadValue {
    #[doc(hidden)]
    fn retained_bytes(&self) -> usize {
        let mut heap = super::cache_budget::RetainedHeap::default();
        heap.add(std::mem::size_of_val(self));
        match self {
            PointReadValue::ReferenceEvidence(Some(rows)) => rows.charge_retained(&mut heap),
            PointReadValue::ReferenceEvidence(None) => {}
            PointReadValue::ReferenceSites(rows) => heap.map(rows),
            PointReadValue::ReferenceGaps(rows) => heap.vec(rows),
            PointReadValue::ImportReferences(rows) => heap.vec(rows),
            PointReadValue::ImportBindings(rows) => {
                heap.vec(rows);
                for binding in rows {
                    if let Some(coordinate) = &binding.coordinate {
                        heap.vec(&coordinate.outward);
                    }
                }
            }
        }
        heap.total()
    }
}

pub(crate) trait PointReadRowsExt: Sized {
    fn reference_evidence(
        rows: Option<super::resolution_lexical::RawReferenceLocalPathEvidence>,
    ) -> Self;
    fn into_reference_evidence(
        self,
    ) -> Result<Option<super::resolution_lexical::RawReferenceLocalPathEvidence>>;
    fn reference_sites(rows: HashMap<i64, super::resolution_lexical::RawSiteRow>) -> Self;
    fn into_reference_sites(self) -> Result<HashMap<i64, super::resolution_lexical::RawSiteRow>>;
    fn reference_gaps(rows: Vec<(i64, i64, i64, i64)>) -> Self;
    fn into_reference_gaps(self) -> Result<Vec<(i64, i64, i64, i64)>>;
}
impl PointReadRowsExt for PointReadRows {
    fn reference_evidence(
        rows: Option<super::resolution_lexical::RawReferenceLocalPathEvidence>,
    ) -> Self {
        point_read_rows(PointReadValue::ReferenceEvidence(rows))
    }
    fn into_reference_evidence(
        self,
    ) -> Result<Option<super::resolution_lexical::RawReferenceLocalPathEvidence>> {
        match self.downcast_ref::<PointReadValue>() {
            Some(PointReadValue::ReferenceEvidence(rows)) => Ok(rows.clone()),
            _ => Err(StoreError::corrupt("foreign or mismatched point read rows")),
        }
    }
    fn reference_sites(rows: HashMap<i64, super::resolution_lexical::RawSiteRow>) -> Self {
        point_read_rows(PointReadValue::ReferenceSites(rows))
    }
    fn into_reference_sites(self) -> Result<HashMap<i64, super::resolution_lexical::RawSiteRow>> {
        match self.downcast_ref::<PointReadValue>() {
            Some(PointReadValue::ReferenceSites(rows)) => Ok(rows.clone()),
            _ => Err(StoreError::corrupt("foreign or mismatched point read rows")),
        }
    }
    fn reference_gaps(rows: Vec<(i64, i64, i64, i64)>) -> Self {
        point_read_rows(PointReadValue::ReferenceGaps(rows))
    }
    fn into_reference_gaps(self) -> Result<Vec<(i64, i64, i64, i64)>> {
        match self.downcast_ref::<PointReadValue>() {
            Some(PointReadValue::ReferenceGaps(rows)) => Ok(rows.clone()),
            _ => Err(StoreError::corrupt("foreign or mismatched point read rows")),
        }
    }
}
fn point_read_rows(value: PointReadValue) -> PointReadRows {
    let bytes = value.retained_bytes()
        + std::mem::size_of::<PointReadRows>()
        + 2 * std::mem::size_of::<usize>();
    PointReadRows::new(Arc::new(value), bytes)
}

/// Feed newly compiled paths through the writer in bounded chunks so the
/// compiler never holds a whole publication's encoded paths at once.
fn flush_context_paths(
    writer: &mut super::resolution_stage::context::SelectedContextPathWriter<'_>,
    pending: &mut Vec<(CandidatePathIdentity, PartialPath)>,
) -> Result<bool> {
    if pending.is_empty() {
        return Ok(true);
    }
    if !writer.insert_batch(pending)? {
        return Ok(false);
    }
    pending.clear();
    Ok(true)
}

impl ReadySelectedResolution<'_, '_> {
    /// The services that record selected reads: the Rust macro services
    /// when present, otherwise the analyzer.
    fn read_services(&self) -> Option<&dyn SelectedAnalyzerServices> {
        self.rust_macro_invocation_services
            .as_deref()
            .or(self.analyzer)
    }

    /// Record a Rust file's declaration placements as an input of this
    /// answer, or refuse read reuse when nothing can record it.
    fn record_declaration_placement_read(
        &self,
        read: crate::analyzer::semantic::read_ledger::ReadKey,
    ) {
        if let Some(services) = self.read_services() {
            services.record_declaration_placement_read(read);
        } else if let Some(refusal) = self.read_reuse {
            refusal.refuse_read_reuse();
        }
    }

    /// Refuse reuse of this answer, for an input that can still change
    /// without a recorded read (an undecided Rust placement).
    fn refuse_selected_read_reuse(&self) {
        if let Some(services) = self.read_services() {
            services.refuse_read_reuse();
        } else if let Some(refusal) = self.read_reuse {
            refusal.refuse_read_reuse();
        }
    }

    fn point_reads(&self) -> Option<&(dyn PointReadShare + '_)> {
        self.point_reads.as_deref()
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn point_read_connection(&self) -> brokk_bifrost_core::attribution::ConnectionTag {
        brokk_bifrost_core::cache_db::sql_profile::connection_tag(self.inventory.connection())
            .unwrap_or(brokk_bifrost_core::attribution::ConnectionTag::NONE)
    }

    /// One lookup's import references in one mounted blob, read through this
    /// operation's memo and the request's share.
    fn shared_import_references(
        &self,
        blob: i64,
        oid: git2::Oid,
        name: &[u8],
        cancellation: &CancellationToken,
        read: &mut dyn FnMut() -> Result<Vec<u32>>,
    ) -> Result<Option<Vec<u32>>> {
        let key = (blob, oid, name.to_vec());
        if let Some(rows) = self.point_read_memos.import_references.borrow().get(&key) {
            return Ok(Some(rows.clone()));
        }
        let mut read = || -> Result<Option<Vec<u32>>> {
            let rows = read()?;
            Ok((!cancellation.is_cancelled()).then_some(rows))
        };
        let rows = match self.point_reads() {
            Some(share) => read_through_point_share(
                share,
                PointReadKey {
                    routing: self.inventory.routing_digest(),
                    read: PointRead::ImportReferences {
                        blob,
                        oid,
                        name: name.to_vec(),
                    },
                },
                imports::IMPORT_REFERENCES_SQL,
                self.point_read_connection(),
                &mut || {
                    Ok(read()?.map(|rows| point_read_rows(PointReadValue::ImportReferences(rows))))
                },
            )?
            .map(|rows| match rows.downcast_ref::<PointReadValue>() {
                Some(PointReadValue::ImportReferences(rows)) => Ok(rows.clone()),
                _ => Err(StoreError::corrupt("foreign or mismatched point read rows")),
            })
            .transpose()?,
            None => read()?,
        };
        let Some(rows) = rows else {
            return Ok(None);
        };
        self.point_read_memos
            .import_references
            .borrow_mut()
            .insert_bounded(key, rows.clone());
        Ok(Some(rows))
    }

    /// One lookup's import bindings in one mounted file. Only an operation
    /// with nothing staged shares them: its bindings then follow from the
    /// selection, the scope and the blob alone.
    fn shared_jvm_import_bindings(
        &self,
        mount: SelectedResolutionMountOrdinal,
        blob: i64,
        oid: git2::Oid,
        lookup: &ResolutionLookupSemanticRecipe,
        compute: &mut dyn FnMut() -> Result<Option<Vec<jvm_demand::JvmImportBinding>>>,
    ) -> Result<Option<Vec<jvm_demand::JvmImportBinding>>> {
        let Some(share) = self
            .point_reads()
            .filter(|_| self.inventory.staged_read_epoch() == (0, 0))
        else {
            return compute();
        };
        // Bindings computed while content was staged no longer describe the
        // unstaged selection the key names, and an identity that belongs to no
        // mounted file is numbered by the operation that minted it. Either
        // way the bindings stay with this operation.
        let mounted = |binding: &jvm_demand::JvmImportBinding| {
            binding.reference.ordinal().is_some()
                && binding.token.ordinal().is_some()
                && binding.endpoint.ordinal().is_some()
                && binding.coordinate.as_ref().is_none_or(|coordinate| {
                    coordinate.endpoint.ordinal().is_some()
                        && coordinate
                            .outward
                            .iter()
                            .all(|node| node.ordinal().is_some())
                })
        };
        let mut unshared = None;
        // Every computation of these bindings reads the lookup's import
        // references, so a hit stands in for at least that statement.
        let shared = read_through_point_share(
            share,
            PointReadKey {
                routing: self.inventory.routing_digest(),
                read: PointRead::ImportBindings {
                    scope: self.inventory.scope_identity(),
                    mount,
                    blob,
                    oid,
                    lookup: lookup.clone(),
                },
            },
            imports::IMPORT_REFERENCES_SQL,
            self.point_read_connection(),
            &mut || {
                let Some(rows) = compute()? else {
                    return Ok(None);
                };
                if self.inventory.staged_read_epoch() != (0, 0) || !rows.iter().all(mounted) {
                    unshared = Some(rows);
                    return Ok(None);
                }
                Ok(Some(point_read_rows(PointReadValue::ImportBindings(rows))))
            },
        )?;
        Ok(shared
            .map(|rows| match rows.downcast_ref::<PointReadValue>() {
                Some(PointReadValue::ImportBindings(rows)) => Ok(rows.clone()),
                _ => Err(StoreError::corrupt("foreign or mismatched point read rows")),
            })
            .transpose()?
            .or(unshared))
    }
}

#[cfg(test)]
mod point_read_share_tests {
    use super::*;
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15556: Foreign request cache handles must return corruption rather than panic"
    )]
    fn point_read_foreign_rows_do_not_panic() {
        let foreign = PointReadRows::new(Arc::new("foreign"), 0);
        assert!(foreign.clone().into_reference_evidence().is_err());
        assert!(foreign.clone().into_reference_sites().is_err());
        assert!(foreign.into_reference_gaps().is_err());
        assert!(
            PointReadRows::reference_gaps(Vec::new())
                .into_reference_sites()
                .is_err()
        );
    }
    use brokk_bifrost_core::attribution::{AttributionFrame, ConnectionTag, enter_frame};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Published;
    impl PointReadShare for Published {
        fn rows(
            &self,
            _: PointReadKey,
            _: &mut dyn FnMut() -> Result<Option<PointReadRows>>,
        ) -> Result<Option<PointReadRows>> {
            Ok(Some(PointReadRows::reference_gaps(Vec::new())))
        }
    }
    struct Missing;
    impl PointReadShare for Missing {
        fn rows(
            &self,
            _: PointReadKey,
            read: &mut dyn FnMut() -> Result<Option<PointReadRows>>,
        ) -> Result<Option<PointReadRows>> {
            read()
        }
    }
    struct Refusals(AtomicUsize);
    impl AttributionFrame for Refusals {
        fn mark_unattributed(&self, _: &str, _: Option<&'static str>, _: ConnectionTag) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A capture must not look fully attributed because another operation
    /// of the request ran the statement it needed.
    #[test]
    fn a_share_hit_replays_the_skipped_statement_to_an_unscoped_frame() {
        let frame = Arc::new(Refusals(AtomicUsize::new(0)));
        let _frame = enter_frame(frame.clone());
        let key = || PointReadKey::reference_sites([0; 32], 1, git2::Oid::zero(), vec![1]);
        let mut read = || Ok(Some(PointReadRows::reference_gaps(Vec::new())));
        read_through_point_share(&Missing, key(), "SELECT 1", ConnectionTag::NONE, &mut read)
            .unwrap();
        assert_eq!(
            frame.0.load(Ordering::Relaxed),
            0,
            "the read itself reports"
        );
        read_through_point_share(
            &Published,
            key(),
            "SELECT 1",
            ConnectionTag::NONE,
            &mut read,
        )
        .unwrap();
        assert_eq!(frame.0.load(Ordering::Relaxed), 1);
    }
}

/// The selected inventory and request memos required by the Rust forward builder.
/// It excludes the store, project, analyzer, read reuse, model authority, and
/// connection factories so certification cannot read a second snapshot.
struct RustForwardBuildView<'a, 'store> {
    inventory: &'a SelectedResolutionMountInventory<'store>,
    crate_rows: &'a RefCell<Option<rust_crate_rows::CrateRowMemo>>,
    operation_demand_state: &'a Arc<crate::analyzer::resolution::SelectedDemandState>,
    registered_rust_caller_contexts:
        &'a RefCell<HashMap<RustCallerRegistrationKey, Vec<RustCallerRegistrationFacts>>>,
    go_package_inventory_complete: &'a RefCell<Option<bool>>,
    go_package_inventory_fragments: &'a RefCell<HashMap<BindingFragmentId, bool>>,
    graph_stage_candidate_cache: &'a RefCell<Option<std::rc::Rc<UnconditionalCandidateCache>>>,
    operation_candidate_cache: &'a std::rc::Rc<UnconditionalCandidateCache>,
    boundary_candidate_read_memo: &'a BoundaryCandidateReadMemo,
    jvm_root_presence_memo:
        &'a std::rc::Rc<RefCell<super::resolution_lexical::JvmRootPresenceReadMemo>>,
    point_read_memos: &'a std::rc::Rc<SelectedPointReadMemos>,
    point_reads: Option<&'a (dyn PointReadShare + 'a)>,
    jvm_context_profile: &'a RefCell<Option<jvm_context::JvmContextReadProfile>>,
}

impl<'a, 'store> RustForwardBuildView<'a, 'store> {
    pub fn shared_names(&self) -> super::resolution::StoreSharedNames<'a> {
        self.inventory.shared_names()
    }

    pub fn lexical_source(&self) -> SelectedResolutionLexicalSource<'a, 'store> {
        if let Some(cache) = self.graph_stage_candidate_cache.borrow().as_ref() {
            return SelectedResolutionLexicalSource::new_on_demand_with_unconditional_cache(
                self.inventory,
                std::rc::Rc::clone(cache),
            )
            .with_boundary_read_memo(std::rc::Rc::clone(self.boundary_candidate_read_memo))
            .with_jvm_root_presence_memo(std::rc::Rc::clone(self.jvm_root_presence_memo))
            .with_candidate_path_read_memo(std::rc::Rc::clone(
                &self.point_read_memos.candidate_paths,
            ))
            .with_reference_read_memo(std::rc::Rc::clone(
                &self.point_read_memos.reference_evidence,
            ))
            .with_point_reads(self.point_reads);
        }
        SelectedResolutionLexicalSource::new_on_demand_with_unconditional_cache(
            self.inventory,
            std::rc::Rc::clone(self.operation_candidate_cache),
        )
        .with_boundary_read_memo(std::rc::Rc::clone(self.boundary_candidate_read_memo))
        .with_jvm_root_presence_memo(std::rc::Rc::clone(self.jvm_root_presence_memo))
        .with_candidate_path_read_memo(std::rc::Rc::clone(&self.point_read_memos.candidate_paths))
        .with_reference_read_memo(std::rc::Rc::clone(
            &self.point_read_memos.reference_evidence,
        ))
        .with_point_reads(self.point_reads)
    }

    fn publish_context_paths_with_compilers<R, P>(
        &self,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        mut root_compiler: impl FnMut(
            &SelectedContextIdentities,
            &crate::analyzer::resolution::SelectedRootBridgeDescriptor,
        ) -> Result<Option<SelectedContextCellProjection<R>>>,
        mut package_compiler: impl FnMut(
            &SelectedContextIdentities,
            &crate::analyzer::resolution::SelectedPackageBridgeDescriptor,
        ) -> Result<Option<SelectedContextCellProjection<P>>>,
    ) -> Result<crate::analyzer::resolution::SelectedContextPathPublicationOutcome>
    where
        R: std::borrow::Borrow<crate::analyzer::resolution::SelectedRootBridgeProjection>,
        P: std::borrow::Borrow<(
                CandidatePathIdentity,
                crate::analyzer::resolution::PartialPath,
            )>,
    {
        use crate::analyzer::resolution::{
            SelectedContextPathPublication, SelectedContextPathPublicationOutcome,
        };

        #[cfg(any(test, feature = "test-support"))]
        let work_before = selected_sql_trace::context_publication_work(session);
        let (
            bridges,
            completion,
            declaration_access_source,
            context_owned_gap_identities,
            identities,
            package_bridges,
            go_import_bindings,
            callable_import_boundaries,
        ) = context.into_parts();
        // Resolve descriptor content before SQL publication installs its parent
        // cancellation handler. These immutable keys then remain available to
        // construction and rollback without confusing cancellation with missing
        // authority. The query-owned authority memo retains only demanded keys.
        let source = self.lexical_source();
        for bridge in &bridges {
            if cancellation.is_cancelled() {
                return Ok(SelectedContextPathPublicationOutcome::Cancelled {
                    contextual_reverse_inventory_completion: completion,
                });
            }
            bridge.validate_content_authority(&identities, &source, cancellation)?;
        }
        for bridge in &package_bridges {
            if cancellation.is_cancelled() {
                return Ok(SelectedContextPathPublicationOutcome::Cancelled {
                    contextual_reverse_inventory_completion: completion,
                });
            }
            bridge.validate_content_authority(&identities, &source, cancellation)?;
        }
        for bridge in &go_import_bindings {
            if cancellation.is_cancelled() {
                return Ok(SelectedContextPathPublicationOutcome::Cancelled {
                    contextual_reverse_inventory_completion: completion,
                });
            }
            bridge.validate_content_authority(&identities, &source, cancellation)?;
        }
        let go_package_inventory_complete = *self.go_package_inventory_complete.borrow();
        let go_package_inventory_fragments = self.go_package_inventory_fragments.borrow().clone();
        if completion.contains_reason(ResolutionIncompleteReason::Cancelled) {
            return Err(StoreError::new(
                "selected root inventory completion contains operation cancellation",
            ));
        }
        // Tokens are freshly allocated for every publication. Hash the full
        // structured path cells instead, including completion, so two equal
        // overlays share demand answers without conflating distinct overlays.
        // This buffer is the result of this one publication and dies here.
        struct ContextSignature(Vec<u8>);
        impl std::hash::Hasher for ContextSignature {
            fn finish(&self) -> u64 {
                let digest = brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(&self.0);
                u64::from_le_bytes(
                    digest[..8]
                        .try_into()
                        .expect("a SHA-256 digest has eight bytes"),
                )
            }
            fn write(&mut self, bytes: &[u8]) {
                self.0
                    .extend_from_slice(&(bytes.len() as u64).to_le_bytes());
                self.0.extend_from_slice(bytes);
            }
        }
        use std::hash::Hash as _;
        let mut signature = ContextSignature(Vec::new());
        completion.hash(&mut signature);
        context_owned_gap_identities.hash(&mut signature);
        let mut shared = BTreeSet::new();
        let mut local = BTreeSet::new();
        let mut callable_boundaries = callable_import_boundaries;
        let mut go_unindexed_imports = HashMap::<_, BTreeSet<_>>::default();
        if !callable_boundaries.is_empty() {
            let mut content = callable_boundaries
                .iter()
                .map(|node| {
                    crate::analyzer::resolution::selected_identity_content_digest(
                        &identities,
                        &source,
                        (*node).into(),
                        cancellation,
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            content.sort_unstable();
            content.hash(&mut signature);
        }
        // Only descriptor references live until this one publication ends.
        // Compare full derivations, including completion, before SQL dedup.
        let mut derivations = HashMap::default();
        let mut pending_paths: Vec<(
            CandidatePathIdentity,
            crate::analyzer::resolution::PartialPath,
        )> = Vec::new();
        let names = self.shared_names();
        let token = super::resolution_stage::SelectedResolutionStage::new(self.inventory)
            .publish_context_paths(cancellation, |writer| {
                for bridge in bridges.iter() {
                    let Some(projection) = root_compiler(&identities, bridge)? else { return Ok(false); };
                    let projected: &crate::analyzer::resolution::SelectedRootBridgeProjection = std::borrow::Borrow::borrow(&projection.value);
                    let paths = projected.lexical.paths();
                    assert_eq!(paths.len(), 1, "one context descriptor produces one path");
                    let (path_id, path) = &paths[0];
                    let candidate = CandidatePathIdentity::new(projected.lexical.fragment(), *path_id);
                    if let Some(previous) = derivations.insert(candidate, bridge)
                        && previous != bridge {
                            return Err(StoreError::new(format!(
                                "selected context has conflicting derivations for candidate path {candidate:?}: previous={previous:?}, current={bridge:?}"
                            )));
                        }
                    local.insert(projected.local_anchor);
                    callable_boundaries.extend(projected.callable_import_boundary);
                    for (_, recipe) in &projected.recipes {
                        shared.insert(recipe.identity(&names));
                    }
                    (candidate, path).hash(&mut signature);
                    match projection.published {
                        Some(source) => {
                            if !writer.reuse(source, candidate)? {
                                return Ok(false);
                            }
                        }
                        None => {
                            pending_paths.push((candidate, path.clone()));
                            if pending_paths.len()
                                >= super::resolution_stage::context::CONTEXT_PATH_CHUNK
                                && !flush_context_paths(writer, &mut pending_paths)?
                            {
                                return Ok(false);
                            }
                        }
                    }
                    if cancellation.is_cancelled() {
                        return Ok(false);
                    }
                }
                let mut package_derivations = HashMap::default();
                for bridge in &package_bridges {
                    let Some(projection) = package_compiler(&identities, bridge)? else { return Ok(false); };
                    let (candidate, path): &(CandidatePathIdentity, crate::analyzer::resolution::PartialPath) = std::borrow::Borrow::borrow(&projection.value);
                    let candidate = *candidate;
                    if let Some(previous) = package_derivations.insert(candidate, bridge)
                        && previous != bridge {
                            return Err(StoreError::new(format!(
                                "selected package context has conflicting derivations for {candidate:?}: previous={previous:?}, current={bridge:?}"
                            )));
                        }
                    shared.extend(bridge.shared_identities());
                    (candidate, &path).hash(&mut signature);
                    match projection.published {
                        Some(source) => {
                            if !writer.reuse(source, candidate)? {
                                return Ok(false);
                            }
                        }
                        None => {
                            pending_paths.push((candidate, path.clone()));
                            if pending_paths.len()
                                >= super::resolution_stage::context::CONTEXT_PATH_CHUNK
                                && !flush_context_paths(writer, &mut pending_paths)?
                            {
                                return Ok(false);
                            }
                        }
                    }
                    if cancellation.is_cancelled() {
                        return Ok(false);
                    }
                }
                let mut go_import_derivations = HashMap::default();
                for bridge in &go_import_bindings {
                    let Some((candidate, path)) = bridge.compile(&identities, &self.lexical_source(), cancellation, session)? else {
                        return Ok(false);
                    };
                    go_unindexed_imports.entry(bridge.import().definition).or_default().insert(bridge.unindexed_provider().cloned());
                    if let Some(previous) = go_import_derivations.insert(candidate, bridge)
                        && previous != bridge {
                            return Err(StoreError::new(format!(
                                "selected Go import context has conflicting derivations for {candidate:?}: previous={previous:?}, current={bridge:?}"
                            )));
                        }
                    shared.extend(bridge.shared_identities());
                    (candidate, &path).hash(&mut signature);
                    pending_paths.push((candidate, path));
                    if pending_paths.len()
                        >= super::resolution_stage::context::CONTEXT_PATH_CHUNK
                        && !flush_context_paths(writer, &mut pending_paths)?
                    {
                        return Ok(false);
                    }
                    if cancellation.is_cancelled() {
                        return Ok(false);
                    }
                }
                if !flush_context_paths(writer, &mut pending_paths)? {
                    return Ok(false);
                }
                Ok(true)
            })?;
        let Some(token) = token else {
            return Ok(SelectedContextPathPublicationOutcome::Cancelled {
                contextual_reverse_inventory_completion: completion,
            });
        };
        #[cfg(any(test, feature = "test-support"))]
        if let Some(work_before) = work_before {
            let incomplete_evidence = match &completion {
                ResolutionCompletion::Complete => 0,
                ResolutionCompletion::Incomplete(reasons) => reasons.iter().count(),
            };
            eprintln!(
                "context publication work: derivations={}, paths={}, shared={}, incomplete_evidence={}, completion={completion:?}, before={work_before:?}, after={:?}",
                bridges.len(),
                derivations.len(),
                shared.len(),
                incomplete_evidence,
                selected_sql_trace::context_publication_work(session)
                    .expect("scoped context observation remains enabled"),
            );
        }
        Ok(SelectedContextPathPublicationOutcome::Ready(
            SelectedContextPathPublication {
                token,
                context_digest: brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(
                    &signature.0,
                ),
                contextual_reverse_inventory_completion: completion,
                callable_static_import_boundaries: callable_boundaries.into_iter().collect(),
                go_unindexed_imports: Arc::new(go_unindexed_imports),
                go_package_inventory_complete,
                go_package_inventory_fragments,
                declaration_access_source,
                context_owned_gap_identities,
                identities: identities.clone(),
                shared_semantic_identities: shared.into_iter().collect(),
                fragment_local_semantic_identities: local.into_iter().collect(),
            },
        ))
    }

    pub fn collect_blueprint_in_session(
        &self,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<ConcreteFactOperationBlueprintConstruction> {
        self.collect_blueprint_with_projection_memo(context, None, cancellation, session)
    }

    pub fn collect_blueprint_with_projection_memo(
        &self,
        context: SelectedResolutionContextInputs,
        memo: Option<&file_context::ContextBlueprintMemo>,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<ConcreteFactOperationBlueprintConstruction> {
        use crate::analyzer::resolution::SelectedContextPathPublicationOutcome;
        Ok(
            match self.publish_context_paths_with_projection_memo(
                context,
                memo,
                cancellation,
                session,
            )? {
                SelectedContextPathPublicationOutcome::Ready(publication) => {
                    ConcreteFactOperationBlueprintConstruction::Ready(
                        SelectedFactOperationBlueprint::from_publication(publication)
                            .with_selected_demand_state(self.operation_demand_state),
                    )
                }
                SelectedContextPathPublicationOutcome::Cancelled {
                    contextual_reverse_inventory_completion,
                } => ConcreteFactOperationBlueprintConstruction::Cancelled {
                    cancellation_completion: ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::Cancelled,
                    ]),
                    contextual_reverse_inventory_completion,
                },
            },
        )
    }

    fn validate_context_local_semantic_anchors(
        &self,
        persisted: &SelectedResolutionLexicalSource<'_, '_>,
        blueprint: &SelectedFactOperationBlueprint,
        cancellation: &CancellationToken,
    ) -> Result<Option<()>> {
        let anchors = blueprint.fragment_local_semantic_identities();
        let Some(runtimes) = persisted.local_semantics_for_identities(anchors, cancellation)?
        else {
            return Ok(None);
        };
        for (&(fragment, identity), runtime) in anchors.iter().zip(runtimes) {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let Some(runtime) = runtime else {
                return Err(StoreError::new(format!(
                    "selected context anchor identity is not in its blob's catalog: \
                     fragment={fragment}, identity={identity:?}"
                )));
            };
            let registered = self
                .inventory
                .mount_rebaser()
                .borrow()
                .registered_semantic_provenance(runtime);
            match registered {
                Some(SelectedSemanticProvenance::FragmentLocal(provenance)) => {
                    if provenance.mount().fragment() != fragment
                        || provenance.identity() != identity
                    {
                        return Err(StoreError::new(format!(
                            "selected context anchor {runtime} has conflicting provenance"
                        )));
                    }
                    continue;
                }
                Some(SelectedSemanticProvenance::Stage(provenance)) => {
                    if provenance.mount().fragment() != fragment
                        || provenance.identity() != identity
                    {
                        return Err(StoreError::new(format!(
                            "selected context anchor {runtime} has conflicting stage provenance"
                        )));
                    }
                    continue;
                }
                Some(SelectedSemanticProvenance::Shared(_)) => {
                    return Err(StoreError::new(format!(
                        "selected context anchor {runtime} was registered as Shared"
                    )));
                }
                None => {}
            }
            if self
                .inventory
                .mount_rebaser()
                .borrow()
                .mount_for_fragment(fragment)
                .is_none()
            {
                return Err(StoreError::new(format!(
                    "selected context anchor {runtime} names an unknown selected mount"
                )));
            }
            let Some(provenance) = persisted.semantic_provenance(runtime, cancellation)? else {
                return Ok(None);
            };
            // A persisted anchor decodes to its blob's catalog. An anchor a
            // staged mount minted (an `include!`-spliced file's lookups are
            // lowered in its host's stage) decodes to that mount's stage
            // catalog, as the registered arm above accepts.
            let (mount, decoded) = match provenance {
                SelectedSemanticProvenance::FragmentLocal(provenance) => {
                    (provenance.mount(), provenance.identity())
                }
                SelectedSemanticProvenance::Stage(provenance) => {
                    (provenance.mount(), provenance.identity())
                }
                SelectedSemanticProvenance::Shared(_) => {
                    return Err(StoreError::new(format!(
                        "selected context anchor {identity:?} for fragment {fragment} decodes to a shared identity"
                    )));
                }
            };
            if mount.fragment() != fragment || decoded != identity {
                return Err(StoreError::new(format!(
                    "selected context anchor {identity:?} for fragment {fragment} decodes to {decoded:?} in {mount:?}"
                )));
            }
        }
        Ok(Some(()))
    }

    fn register_context_in_session(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<ContextRegistrationOutcome> {
        self.register_context_cells_in_session(
            blueprint,
            SelectedContextRegistrationCells {
                shared: blueprint.shared_semantic_identities(),
                boundaries: blueprint.boundary_nodes(),
                gaps: blueprint.context_owned_gap_identities(),
            },
            cancellation,
            session,
        )
    }

    fn register_context_cells_in_session(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        cells: SelectedContextRegistrationCells<'_>,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<ContextRegistrationOutcome> {
        if cancellation.is_cancelled() {
            return Ok(ContextRegistrationOutcome::Cancelled);
        }
        // The selected inventory has already registered every identity read
        // while collecting the context. Cloning that complete, mount-sized
        // rebaser just to add the small contextual overlay made point
        // resolution budget depend on unrelated selected mounts. Contextual
        // anchors already present in that inventory are free; only persisted
        // anchor keys that still need hydration consume bounded work.
        let persisted = self.lexical_source();
        if self
            .validate_context_local_semantic_anchors(&persisted, blueprint, cancellation)?
            .is_none()
        {
            return Ok(ContextRegistrationOutcome::Cancelled);
        }
        // Only the registrations this phase still performs are charged: the
        // persisted anchors need no key translation and no registration now
        // that their runtime IDs name their own mounts.
        let registration_work = cells
            .shared
            .len()
            .checked_add(cells.boundaries.len())
            .and_then(|count| count.checked_add(cells.gaps.len()))
            .expect("selected context registration work must fit usize");
        if !(0..registration_work).all(|_| session.scope_step()) {
            return Ok(ContextRegistrationOutcome::Cancelled);
        }
        if cancellation.is_cancelled() || !session.observe_cancellation() {
            return Ok(ContextRegistrationOutcome::Cancelled);
        }
        if cancellation.is_cancelled() || !session.observe_cancellation() {
            return Ok(ContextRegistrationOutcome::Cancelled);
        }
        self.apply_context_registration(blueprint, cells)?;
        Ok(ContextRegistrationOutcome::Ready)
    }

    /// Register a context without a resolution session. It validates and
    /// registers exactly what the bounded entry does, but charges no work and
    /// consults no session: a fresh session inherits the request's recorded
    /// store failure (`ResolutionState::for_request`) and would refuse the
    /// registration, while unbounded callers (for example the Python
    /// hierarchy walk after a failed field-slot read) still register and run.
    fn register_context(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        cancellation: &CancellationToken,
    ) -> Result<ContextRegistrationOutcome> {
        if cancellation.is_cancelled()
            || self
                .validate_context_local_semantic_anchors(
                    &self.lexical_source(),
                    blueprint,
                    cancellation,
                )?
                .is_none()
            || cancellation.is_cancelled()
        {
            return Ok(ContextRegistrationOutcome::Cancelled);
        }
        self.apply_context_registration(
            blueprint,
            SelectedContextRegistrationCells {
                shared: blueprint.shared_semantic_identities(),
                boundaries: blueprint.boundary_nodes(),
                gaps: blueprint.context_owned_gap_identities(),
            },
        )?;
        Ok(ContextRegistrationOutcome::Ready)
    }

    /// Add the context overlay to the live rebaser. Gap digests are read
    /// before the rebaser changes, so an error leaves it untouched.
    fn apply_context_registration(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        cells: SelectedContextRegistrationCells<'_>,
    ) -> Result<()> {
        // Context-local numbers follow encounter order. Register gaps in their
        // canonical content order so a restored context cannot change the
        // shared-name interner's order or the resulting publication.
        let mut gaps = cells
            .gaps
            .iter()
            .map(|&reason| Ok((blueprint.context_owned_semantic_digest(reason)?, reason)))
            .collect::<Result<Vec<_>>>()?;
        gaps.sort_unstable_by_key(|(digest, _)| *digest);
        let names = self.inventory.shared_names();
        let mut rebaser = self.inventory.mount_rebaser().borrow_mut();
        for &identity in cells.shared {
            rebaser.register_shared_semantic(identity);
        }
        for (digest, reason) in gaps {
            rebaser.register_context_owned_semantic(reason, digest, &names);
        }
        for &node in cells.boundaries {
            rebaser.register_context_boundary(node);
        }
        Ok(())
    }
}

/// One operation's private region, invalidated even when it unwinds. The
/// owner budget accounts caller-held rows after eviction until their last drop.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct AllocatedMacroInputRows(Vec<rust_facts::RustMacroInvocationInputSourceFact>);
impl std::fmt::Debug for AllocatedMacroInputRows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::ops::Deref for AllocatedMacroInputRows {
    type Target = Vec<rust_facts::RustMacroInvocationInputSourceFact>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for AllocatedMacroInputRows {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + brokk_bifrost_core::hash::allocated_vec_slot_bytes(&self.0)
            + self
                .0
                .iter()
                .map(|r| r.allocated_retained_bytes() - std::mem::size_of_val(r))
                .sum::<usize>()
    }
}
struct SelectedMacroInputRows(BudgetRegion<String, AllocatedMacroInputRows>);

impl SelectedMacroInputRows {
    fn new(budget: &RetentionBudget) -> Self {
        Self(budget.region("store.selected-macro-inputs", None))
    }

    fn clear(&self) {
        self.0.invalidate_all();
    }
}

impl Drop for SelectedMacroInputRows {
    fn drop(&mut self) {
        self.clear();
    }
}

const REQUEST_OWNED_JVM_ANALYZER_SERVICES_ERROR: &str =
    "request-owned JVM models require analyzer services";

/// Single owner deciding whether this operation consults JVM model inventory
/// and how request-owned JVM `FamilyOpen` failures are surfaced.
enum JvmModelServices<'a> {
    /// Non-JVM operation (no Java/Kotlin/Scala language selected): skips JVM
    /// publication clock and JVM provider gating while preserving `model_authority`
    /// and `external_models` for non-JVM model resolution.
    NotJvmOperation,
    /// JVM operation with no analyzer services and no active model authority
    /// (intrinsic-only).
    IntrinsicOnly,
    /// JVM operation with analyzer services (with optional active models).
    /// Always consults analyzer-supplied external inventory providers (such as
    /// JAR/JMOD indexes) even when no semantic-model bundle is active.
    Available {
        analyzer: &'a dyn SelectedAnalyzerServices,
        models: Option<Arc<crate::analyzer::semantic_model::ResolvedActiveSemanticModels>>,
    },
    /// JVM operation with active models but no analyzer services. Request-owned
    /// JVM models cannot report `FamilyOpen` and fail closed with a typed error.
    MissingAnalyzerServices {
        models: Arc<crate::analyzer::semantic_model::ResolvedActiveSemanticModels>,
    },
}

struct SelectedExternalProviderState {
    families: std::collections::HashMap<String, super::resolution_typed::ExternalProviderFamily>,
    jvm_inventory_refusal: Option<crate::analyzer::semantic_model::FamilyOpen>,
    provider_stop: Option<brokk_bifrost_resolution::operation::services::ExternalInventoryStop>,
}

pub struct ReadySelectedResolution<'store: 'input, 'input> {
    jvm_inventory_generation: std::cell::RefCell<super::jvm_external_publication::PublicationClock>,
    includes_jvm_language: bool,
    store: &'store AnalyzerStore,
    #[doc(hidden)]
    pub inventory: Rc<SelectedResolutionMountInventory<'store>>,
    query_preparation: Option<Box<QueryResolutionPreparation>>,
    content_mounts: Vec<SelectedResolutionContentMountRequest>,
    binary_operation_type_provider:
        Option<Arc<dyn super::language_support::BinaryOperationTypeProvider + 'input>>,
    project: &'input dyn Project,
    analyzer: Option<&'input dyn SelectedAnalyzerServices>,
    selected_read_cache: Rc<super::selected_read::SelectedReadCache>,
    // One borrowed analyzer wrapper, owned only for this operation's lifetime.
    rust_macro_invocation_services: Option<Arc<dyn SelectedAnalyzerServices + 'input>>,
    rust_deref_models: Option<services::RustDerefModelCapability<'input>>,
    language_call_context: Option<services::SelectedLanguageCallContextCapability<'input>>,
    read_reuse: Option<&'input dyn ReadReuseRefusal>,
    /// Captured request authority, including an explicit captured absence.
    model_authority: Option<Arc<dyn SelectedModelAuthority + Send + Sync>>,
    /// Captured outer-request model view for Rust root classification
    /// (`Some(SelectedClassificationModels::Absent(_))` preserves a pinned
    /// absence of models).
    classification_models: Option<SelectedClassificationModels>,
    analysis_generation: u64,
    /// What this request has already asked the crate rows about textual macro
    /// visibility. Built empty when the request opens and dropped when it
    /// returns, so nothing here outlives the query; the retained preparation
    /// beside it never sees these answers.
    macro_walk: SelectedTextualMacroWalkCache,
    // Private, owner-budgeted immutable rows; cleared between crate stages.
    macro_inputs: SelectedMacroInputRows,
    /// The current crate stage's `rust_crate_point_export.sql` answers.
    /// `None` outside a crate stage; see `rust_crate_rows::CrateExportMemo`.
    crate_rows: RefCell<Option<rust_crate_rows::CrateRowMemo>>,
    /// Per-request memo of whether a selected Rust summary has any persisted
    /// `unresolved_import` / `unresolved_reexport` gap rows (#14999). Dropped
    /// with this operation so clean summaries skip `CONSULTED_UNRESOLVED_IMPORT_GAPS`
    /// after one covering-index seek in both point queries and crate stages.
    rust_summary_has_unresolved_import_gaps: RefCell<ExactReadMemo<i64, bool>>,
    /// Request-local set of `InconsistentPrecedence` semantic identities decoded
    /// from Rust crate-binding / import inventory gaps (#14999), distinguishing
    /// consulted import-precedence conflicts from non-import ambiguities such as
    /// trait-method E0034 without altering `Ambiguous` status or diagnostics.
    rust_import_precedence_conflicts: RefCell<HashSet<SemanticId>>,
    /// The numbers this request's selected contexts mint for the identities
    /// they invent: a crate gap reason, an open-inventory reason, a bridge's
    /// path and its tail.
    ///
    /// They belong to no file, so they are `Operation` identities in the
    /// context's half of that range, and they are content keys rather than a
    /// stream: two compilations of one gap have to agree. One table per
    /// request is what makes them agree across the contexts a request builds,
    /// and it is dropped with the request.
    #[doc(hidden)]
    pub context_identities: crate::analyzer::resolution::SelectedContextIdentities,
    /// Demand answers and minting authority touched by this operation only.
    /// Blueprints lend the identity registry to otherwise fresh fact arenas.
    #[doc(hidden)]
    pub operation_demand_state: Arc<crate::analyzer::resolution::SelectedDemandState>,
    // Publication identities bound by this query, dropped with the request.
    go_publications: RefCell<HashMap<i64, super::GoContextIdentity>>,
    /// Current publications witnessed at a main-database data version on this
    /// operation's read-only connection. Revalidation still runs per answer.
    go_publication_rechecks: RefCell<ExactReadMemo<(super::GoContextIdentity, i64), ()>>,
    snapshots: WorkspaceSnapshots,
    csharp_view: std::cell::OnceCell<Option<super::csharp_compilation::CSharpSelectedHandle>>,
    go_base_profile: std::cell::Cell<Option<[u8; 32]>>,
    // One forward request selects one caller package variant, restored on exit.
    go_active_package: std::cell::Cell<Option<(i64, i64, Option<&'static str>)>>,
    // Dropped with this request, including cached absent context reads.
    go_definition_contexts: RefCell<go_context::GoDefinitionContextMemo>,
    /// Whether this request encountered any complete selected Go package.
    go_package_inventory_complete: RefCell<Option<bool>>,
    /// Per-fragment package completeness for packages used by this request.
    /// This is query-scoped so one workspace query can visit several packages.
    go_package_inventory_fragments: RefCell<HashMap<BindingFragmentId, bool>>,
    /// Per-module Python reads every forward operation of this request shares.
    /// Dropped with the operation.
    python_module_reads: python_demand::PythonModuleReads,
    python_mutation_memo: Rc<python_members::operations::PythonMutationMemo>,
    /// Exact lexical answers shared for this request in every language.
    /// These entries are dropped with the operation, never retained or pooled.
    operation_candidate_cache: std::rc::Rc<UnconditionalCandidateCache>,
    /// Reader memos retained only while one graph-stage unit is active.
    graph_stage_candidate_cache: RefCell<Option<std::rc::Rc<UnconditionalCandidateCache>>>,
    boundary_candidate_read_memo: BoundaryCandidateReadMemo,
    jvm_root_presence_memo:
        std::rc::Rc<RefCell<super::resolution_lexical::JvmRootPresenceReadMemo>>,
    pub(crate) point_read_memos: std::rc::Rc<SelectedPointReadMemos>,
    /// The outer request's share of pure persisted point reads, behind this
    /// operation's own exact memos.
    point_reads: Option<Arc<dyn PointReadShare + 'input>>,
    /// One file's exhausted root import inventory at one staged-read epoch,
    /// dropped with this operation (`imports::root_import_inventory`).
    root_import_inventories: RefCell<imports::RootImportInventoryMemo>,
    /// Immutable persisted gap kind and macro-input presence for the selected
    /// mount. This owner is dropped with one resolution operation.
    persisted_gap_frontiers: RefCell<PersistedGapFrontierMemo>,
    /// Item-macro invocation metadata read from the selected immutable blob.
    unexpanded_item_macro_gaps: RefCell<UnexpandedItemMacroGapMemo>,
    /// Source-site and range rows are immutable for the selected blob.
    /// Authoritative source snapshots are reused only within this request.
    public_diagnostic_sites: RefCell<ExactReadMemo<(i64, u32), Option<i64>>>,
    obligation_site_ranges: RefCell<ObligationSiteRangeMemo>,
    // Bounded request input memo; never transferred to a retained reader.
    optional_diagnostic_sources: OptionalDiagnosticSources,
    // A separate private region preserves authoritative Project reads: an
    // optional checkout miss must never satisfy an obligation source lookup.
    obligation_diagnostic_sources: OptionalDiagnosticSources,
    #[doc(hidden)]
    pub jvm_context_profile: RefCell<Option<jvm_context::JvmContextReadProfile>>,
    package_reference_read_memo: std::rc::Rc<RefCell<ExactReadMemo<PackageReferenceReadKey, bool>>>,
    // One selected file has one immutable module anchor for this operation.
    // In particular, an unpublished overlay computes its anchor only once.
    definition_module_anchors:
        RefCell<HashMap<SelectedResolutionMountOrdinal, Option<crate::analyzer::fq_name::FqName>>>,
    /// Latched terminal stale state for this operation. Once any call observes
    /// `Stale` (or a failed rollback leaves the stage unusable), every later
    /// call on the same operation returns this typed `Stale` immediately.
    terminal_stale: std::cell::OnceCell<SelectedResolutionStale>,
}

impl<'store> ReadySelectedResolution<'store, '_> {
    pub(crate) fn recorded_read(&self) -> super::selected_read::SelectedRead<'_> {
        super::selected_read::SelectedRead::with_inventory(
            &self.inventory,
            self.rust_macro_invocation_services
                .as_deref()
                .or(self.analyzer),
            self.read_reuse,
            self.selected_read_cache.clone(),
        )
    }

    pub(crate) fn terminal_stale(&self) -> Option<SelectedResolutionStale> {
        // A lost enclosing crate-stage transaction drops TEMP rows that an
        // already-committed macro transition published, while this
        // operation's macro bookkeeping still lists them as prepared. The
        // loss can happen outside any transition guard, so the shared check
        // latches it here instead of relying on a guard drop to observe it.
        if self.inventory.stage_transaction_lost() {
            return Some(self.latch_stale(SelectedResolutionStale::MountInventoryChanged));
        }
        self.terminal_stale.get().cloned()
    }

    pub(crate) fn latch_stale(&self, reason: SelectedResolutionStale) -> SelectedResolutionStale {
        self.terminal_stale.get_or_init(|| reason).clone()
    }

    fn latch_stage_outcome(
        &self,
        outcome: SelectedResolutionStageOutcome,
    ) -> SelectedResolutionStageOutcome {
        match outcome {
            SelectedResolutionStageOutcome::Stale(reason) => {
                SelectedResolutionStageOutcome::Stale(self.latch_stale(reason))
            }
            other => other,
        }
    }
    fn rust_forward_build_view(&self) -> RustForwardBuildView<'_, 'store> {
        RustForwardBuildView {
            inventory: &self.inventory,
            crate_rows: &self.crate_rows,
            operation_demand_state: &self.operation_demand_state,
            registered_rust_caller_contexts: &self.registered_rust_caller_contexts,
            go_package_inventory_complete: &self.go_package_inventory_complete,
            go_package_inventory_fragments: &self.go_package_inventory_fragments,
            graph_stage_candidate_cache: &self.graph_stage_candidate_cache,
            operation_candidate_cache: &self.operation_candidate_cache,
            boundary_candidate_read_memo: &self.boundary_candidate_read_memo,
            jvm_root_presence_memo: &self.jvm_root_presence_memo,
            point_read_memos: &self.point_read_memos,
            point_reads: self.point_reads(),
            jvm_context_profile: &self.jvm_context_profile,
        }
    }
}

/// One request's answers to the textual-macro module walk.
///
/// `select_textual_macro_definition` asks "which `macro_rules!` named N is
/// visible at byte P of file F". On tract it was asked 323 times for a median
/// definition request and 10,468 times for a slow one, twice per invocation
/// and again on every later request, with nothing between the question and
/// SQLite. The questions repeat because the walk starts at each invocation
/// separately and then climbs the same module ancestry: a file with 214
/// invocations asks the crate's whole macro-visible module closure 214 times
/// over. Holding the answers for the request collapses that to one ask per
/// distinct question.
///
/// Recorded per question rather than per call, because the duplicate call
/// `prepare_selected_macro_reference_overlay` makes (once through
/// `match_selected_textual_macro`, once directly) asks the identical question.
///
/// Immutable answers are retained in the selected owner's shared byte budget.
/// A borrow checks out the single memo, invalidates and settles its old charge,
/// then re-admits its actual completed weight. Eviction drops every map and fact
/// allocation; no strong memo handle remains outside the region between borrows.
type SelectedTextualMacroAnswers =
    HashMap<(String, PathBuf, usize), RustMacroDefinitionOutcome<(PathBuf, SourceDeclarationId)>>;

type SelectedOriginTextualMacroAnswers = HashMap<
    (PathBuf, bool, (String, PathBuf, usize)),
    RustMacroDefinitionOutcome<(PathBuf, SourceDeclarationId)>,
>;

type SelectedMacroWalkAncestry = HashMap<String, Vec<Option<(PathBuf, usize)>>>;

#[derive(Default)]
struct SelectedTextualMacroWalkMemo {
    // Maintained at the mutation producers, including allocated table capacity.
    allocated_bytes: usize,
    /// What the module walk answered for `(origin, subtree_only, (name, file, position))`.
    ///
    /// Only answers from a walk that broke no import cycle are recorded: a
    /// cyclic walk's answer depends on where it entered the cycle, so it is
    /// not a property of the question alone.
    visible: SelectedOriginTextualMacroAnswers,
    /// Direct `(name, file, position)` answers, imported-macro fallback
    /// included. Here the ancestry origin is always the queried file itself.
    selected: SelectedTextualMacroAnswers,
    /// Prelude proofs depend on the selected file and prelude owner, not the
    /// invocation offset or macro name.
    prelude: HashMap<(PathBuf, &'static str), bool>,
    /// The usage facts of every file the walk has read. Shared rather than
    /// cloned because a file's facts carry every identifier occurrence in it
    /// and the walk reads the caller's once per invocation.
    sources: HashMap<PathBuf, Option<Arc<SelectedMacroUsageFacts>>>,
    // Overlay/import consumers need import targets as well as module inputs.
    // Clear these with the crate-stage module walk, just as before projection.
    overlay_sources: HashMap<PathBuf, Option<Arc<SelectedMacroUsageFacts>>>,
    /// Complete ancestry snapshots keyed by their direct seed. Paths reached
    /// recursively only describe that seed's summaries, not every placement of
    /// the reached file. Visible answers retain the same origin distinction.
    parents: HashMap<String, SelectedMacroWalkAncestry>,
}

// Context ranges are laminar. Equal starts put enclosing scopes first.
#[derive(Clone, Default)]
pub(super) struct TextualHazardIndex {
    scopes: Vec<TextualHazardScope>,
}
#[derive(Clone)]
struct TextualHazardScope {
    start: usize,
    end: usize,
    parent: Option<usize>,
    minimum: i64,
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for TextualHazardIndex {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + brokk_bifrost_core::hash::allocated_vec_slot_bytes(&self.scopes)
    }
}
impl TextualHazardIndex {
    fn new(mut hazards: Vec<(usize, usize, i64)>) -> Self {
        hazards
            .sort_unstable_by_key(|&(start, end, hazard)| (start, std::cmp::Reverse(end), hazard));
        let mut scopes: Vec<TextualHazardScope> = Vec::new();
        let mut stack: Vec<usize> = Vec::new();
        for (start, end, hazard) in hazards {
            debug_assert!(start <= end);
            if let Some(last) = scopes.last_mut()
                && (last.start, last.end) == (start, end)
            {
                last.minimum = last.minimum.min(hazard);
                continue;
            }
            while let Some(&parent) = stack.last() {
                if scopes[parent].end >= end {
                    break;
                }
                debug_assert!(scopes[parent].end <= start, "crossing context ranges");
                stack.pop();
            }
            debug_assert!(stack.last().is_none_or(|&parent| {
                scopes[parent].start <= start && end <= scopes[parent].end
            }));
            let index = scopes.len();
            scopes.push(TextualHazardScope {
                start,
                end,
                parent: stack.last().copied(),
                minimum: hazard,
            });
            stack.push(index);
        }
        Self { scopes }
    }

    fn visible(&self, position: usize, root: Option<(usize, usize)>) -> bool {
        // An adjacent scope starting here can hide the root from the ancestor
        // walk even though the root's end is inclusive for this lookup.
        if let Some((start, end)) = root
            && position == end
            && let Ok(index) = self
                .scopes
                .binary_search_by_key(&(start, std::cmp::Reverse(end)), |scope| {
                    (scope.start, std::cmp::Reverse(scope.end))
                })
            && self.scopes[index].minimum < position as i64
        {
            return true;
        }
        let mut current = self
            .scopes
            .partition_point(|scope| scope.start <= position)
            .checked_sub(1);
        while let Some(index) = current {
            let scope = &self.scopes[index];
            if (position < scope.end
                || (position == scope.end && root == Some((scope.start, scope.end))))
                && scope.minimum < position as i64
            {
                return true;
            }
            current = scope.parent;
        }
        false
    }
}

#[test]
fn textual_hazard_index_matches_laminar_scan() {
    let hazards = vec![
        (0, 100, 90),
        (0, 80, 60),
        (0, 20, 4),
        (0, 20, 8),
        (5, 10, 6),
        (20, 40, 22),
        (40, 60, 45),
        (70, 75, 71),
        (100, 110, 101),
    ];
    let index = TextualHazardIndex::new(hazards.clone());
    for root in [None, Some((0, 20)), Some((0, 100)), Some((100, 110))] {
        for position in 0..=111 {
            let expected = hazards.iter().any(|&(start, end, hazard)| {
                start <= position
                    && (position < end || (position == end && root == Some((start, end))))
                    && hazard < position as i64
            });
            assert_eq!(
                index.visible(position, root),
                expected,
                "{position} {root:?}"
            );
        }
    }
    assert!(!TextualHazardIndex::default().visible(10, None));
}

/// Immutable usage facts weigh their owned buffers once when loaded. Re-admitting
/// a growing walk must not scan every identifier in every reached file again.
struct SelectedMacroUsageFacts {
    facts: RustUsageFacts,
    // Direct canonical declaration attributes. Legacy imports_macros flags
    // describe an export chain to the file root, not local textual imports.
    module_macro_use: Vec<(
        SourceDeclarationId,
        Option<brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition>,
    )>,
    textual_hazards: Arc<brokk_bifrost_core::retention_budget::Accounted<TextualHazardIndex>>,
    allocated_bytes: usize,
}
impl SelectedMacroUsageFacts {
    fn new(
        facts: RustUsageFacts,
        module_macro_use: Vec<(
            SourceDeclarationId,
            Option<brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition>,
        )>,
    ) -> Arc<Self> {
        let allocated_bytes = facts.allocated_retained_bytes()
            + brokk_bifrost_core::hash::allocated_vec_slot_bytes(&module_macro_use)
            + module_macro_use
                .iter()
                .filter_map(|(_, condition)| condition.as_ref())
                .map(|condition| condition.allocated_retained_bytes())
                .sum::<usize>();
        Arc::new(Self {
            facts,
            module_macro_use,
            textual_hazards: Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                TextualHazardIndex::default(),
            )),
            allocated_bytes,
        })
    }

    fn read(
        facts: RustUsageFacts,
        inventory: &SelectedResolutionMountInventory<'_>,
        conn: &rusqlite::Connection,
        file: &Path,
        charge: &mut dyn FnMut(usize) -> Result<()>,
    ) -> Result<Arc<Self>> {
        // These rows belong to the same selected source capsule and dependency
        // closure as the other walk facts. invocation_identity records that
        // closure's RustUnitInputs before the walk, including overlay inputs.
        charge(1)?;
        // A plain `mod x;` is also a `macro_use` module when the root of the
        // file it mounts says so (`#![macro_use]`, #15837). That root is in the
        // child's selected blob, so it is read here, in this file's one
        // statement, through the same selected placement the child lookup
        // uses. `RustMacroUseForm` is the one predicate; a `Possible` root
        // (`cfg_attr`) has no known activation.
        //
        // The child placement is read from the surface relation the summary
        // publisher writes (`rust_unit_summaries::placement_impl` and the
        // staged walk); the historical `rust_resolution_unit_summary_placement_attributes`
        // table stays in the schema but is no longer written, so a read of it
        // sees every plain `mod x;` as a non-`macro_use` mount.
        let sql = format!(
            "SELECT declaration.declaration_id, declaration.macro_use, property.cfg_condition,
                    CASE WHEN declaration.body_occurrence_id IS NULL THEN
                      COALESCE((SELECT MAX({child_form})
                                FROM source_rust_module_routes AS route
                                JOIN source_rust_module_scopes AS owner
                                  ON owner.blob_id=route.blob_id AND owner.ordinal=route.scope_ordinal
                                CROSS JOIN selected_rust_container_placements AS parent
                                  ON parent.mount_ordinal=mount.mount_ordinal
                                 AND parent.module_declaration IS owner.declaration_id
                                CROSS JOIN main.rust_resolution_unit_summary_placement_attributes_surface AS child
                                  ON child.summary_id=parent.summary_id
                                 AND child.container_path=parent.container_path || '::' || declaration.module_name
                                 AND child.source_kind='declared'
                                 AND NOT EXISTS (SELECT 1 FROM temp.selected_rust_unplaced_placements AS unplaced
                                                 WHERE unplaced.summary_id=child.summary_id
                                                   AND unplaced.container_path=child.container_path
                                                   AND unplaced.member_ordinal=child.member_ordinal)
                                CROSS JOIN main.resolution_unit_summary_members AS child_member
                                  ON child_member.summary_id=child.summary_id
                                 AND child_member.member_ordinal=child.member_ordinal
                                WHERE route.blob_id=declaration.blob_id
                                  AND route.declaration_id=declaration.declaration_id), 0)
                    ELSE 0 END
             FROM temp.selected_resolution_mounts mount
             JOIN source_rust_module_declarations declaration ON declaration.blob_id=mount.blob_id
             LEFT JOIN source_rust_declaration_properties property
               ON property.blob_id=declaration.blob_id AND property.declaration_id=declaration.declaration_id
             WHERE mount.storage_language='rust' AND mount.persisted_relative_path=?1
             ORDER BY declaration.declaration_id",
            child_form = super::resolution_selection::root_macro_use_form_sql(
                "(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=child_member.summary_id AND attachment.member_ordinal=child_member.member_ordinal)"
            )
        );
        let mut statement = conn.prepare_cached(&sql)?;
        let mut rows = statement.query([selected_path_key(file)])?;
        let mut module_macro_use = Vec::new();
        while let Some(row) = rows.next()? {
            charge(0)?;
            let code = row.get::<_, i64>(3)?;
            let child_root = RustMacroUseForm::from_code(code).ok_or_else(|| {
                StoreError::corrupt(format!("invalid Rust macro_use form code {code}"))
            })?;
            let condition = if row.get::<_, bool>(1)? || child_root == RustMacroUseForm::Yes {
                Some(match row.get::<_, Option<String>>(2)? {
                    Some(encoded) => {
                        brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition(
                            &encoded,
                        )
                        .ok_or_else(|| {
                            StoreError::corrupt(format!(
                                "invalid module cfg condition: {encoded:?}"
                            ))
                        })?
                    }
                    None => brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Unknown,
                })
            } else if child_root == RustMacroUseForm::Possible {
                Some(brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Unknown)
            } else {
                None
            };
            module_macro_use.push((SourceDeclarationId::new(row.get(0)?), condition));
        }
        charge(0)?;
        let textual_hazards = Self::read_textual_hazards(inventory, conn, file, charge)?;
        let mut shared = Self::new(facts, module_macro_use);
        let owned = Arc::get_mut(&mut shared).expect("new walk facts are uniquely owned");
        owned.textual_hazards = textual_hazards;
        Ok(shared)
    }

    fn read_textual_hazards(
        inventory: &SelectedResolutionMountInventory<'_>,
        conn: &rusqlite::Connection,
        file: &Path,
        charge: &mut dyn FnMut(usize) -> Result<()>,
    ) -> Result<Arc<brokk_bifrost_core::retention_budget::Accounted<TextualHazardIndex>>> {
        charge(1)?;
        let blob: i64 = conn.prepare_cached(
            "SELECT blob_id FROM temp.selected_resolution_mounts WHERE storage_language='rust' AND persisted_relative_path=?1")?.query_row(
            [selected_path_key(file)], |row| row.get(0),
        )?;
        charge(1)?;
        // The caller records RustFileUnits and every RustUnitInputs question
        // before this read on every invocation, including hits. The SQL itself
        // records no additional read keys. Blob ids identify immutable facts.
        let region = inventory.textual_hazards.get_or_init(|| {
            inventory
                .retention_budget()
                .region("store.textual-hazards", Some(8))
        });
        if let Some(cached) = region.get(&blob) {
            charge(0)?;
            return Ok(Arc::clone(cached.arc()));
        }
        #[cfg(any(test, feature = "test-support"))]
        TEXTUAL_HAZARD_QUERY_COUNT.with(|count| count.set(count.get() + 1));
        let rows = conn
            .prepare_cached(rust_textual_macro::HAZARDS_SQL)?
            .query_map([blob], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        charge(0)?;
        let index = Arc::new(
            brokk_bifrost_core::retention_budget::Accounted::charged_required(
                inventory.retention_budget(),
                TextualHazardIndex::new(rows),
            ),
        );
        drop(region.insert(
            blob,
            brokk_bifrost_core::retention_budget::SharedAllocation::new(Arc::clone(&index)),
        ));
        Ok(index)
    }

    fn macro_use_condition(
        &self,
        declaration: SourceDeclarationId,
    ) -> Option<Option<&brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition>> {
        self.module_macro_use
            .binary_search_by_key(&declaration, |(declaration, _)| *declaration)
            .ok()
            .map(|index| self.module_macro_use[index].1.as_ref())
    }
}
impl std::ops::Deref for SelectedMacroUsageFacts {
    type Target = RustUsageFacts;
    fn deref(&self) -> &Self::Target {
        &self.facts
    }
}

#[derive(Default)]
struct SelectedTextualMacroWalkCache {
    active: std::cell::Cell<bool>,
    working: RefCell<SelectedTextualMacroWalkMemo>,
    retained: std::cell::OnceCell<BudgetRegion<u8, SelectedTextualMacroWalkSlot>>,
}

struct SelectedTextualMacroWalkSlot(std::sync::Mutex<Option<SelectedTextualMacroWalkMemo>>);

impl brokk_bifrost_core::retention_budget::RetainedBytes for SelectedTextualMacroWalkSlot {
    fn retained_bytes(&self) -> usize {
        let memo = self.0.lock().expect("selected macro memo poisoned");
        std::mem::size_of_val(self) + memo.as_ref().map_or(0, |m| m.allocated_bytes)
    }
}

impl SelectedTextualMacroWalkMemo {
    fn path_bytes(path: &PathBuf) -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(path.capacity())
    }
    fn answer_bytes(
        key: &(String, PathBuf, usize),
        value: &RustMacroDefinitionOutcome<(PathBuf, SourceDeclarationId)>,
    ) -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(key.0.capacity())
            + Self::path_bytes(&key.1)
            + match value {
                RustMacroDefinitionOutcome::Resolved((path, _)) => Self::path_bytes(path),
                _ => 0,
            }
    }
    fn visible_answer_bytes(
        key: &(PathBuf, bool, (String, PathBuf, usize)),
        value: &RustMacroDefinitionOutcome<(PathBuf, SourceDeclarationId)>,
    ) -> usize {
        Self::path_bytes(&key.0) + Self::answer_bytes(&key.2, value)
    }
    fn ancestry_bytes(origin: &String, ancestry: &SelectedMacroWalkAncestry) -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(origin.capacity())
            + brokk_bifrost_core::hash::map_slot_bytes(ancestry)
            + ancestry
                .iter()
                .map(|(file, parents)| Self::parent_bytes(file, parents))
                .sum::<usize>()
    }
    fn source_bytes(path: &PathBuf, facts: &Option<Arc<SelectedMacroUsageFacts>>) -> usize {
        Self::path_bytes(path)
            + facts.as_ref().map_or(0, |facts| {
                brokk_bifrost_core::allocation_size::allocation_size(
                    2 * std::mem::size_of::<usize>()
                        + std::mem::size_of::<SelectedMacroUsageFacts>(),
                ) + facts.allocated_bytes
            })
    }
    fn parent_bytes(file: &String, parents: &Vec<Option<(PathBuf, usize)>>) -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(file.capacity())
            + brokk_bifrost_core::hash::allocated_vec_slot_bytes(parents)
            + parents
                .iter()
                .flatten()
                .map(|(path, _)| Self::path_bytes(path))
                .sum::<usize>()
    }
    // Replace the key as well as the value so the retained capacity counted is
    // the capacity actually owned by the map. Each mutation touches one entry;
    // re-admission never scans all earlier invocation answers.
    fn insert<K: Eq + std::hash::Hash, V>(
        bytes: &mut usize,
        map: &mut HashMap<K, V>,
        key: K,
        value: V,
        heap_bytes: fn(&K, &V) -> usize,
    ) {
        let before_slots = brokk_bifrost_core::hash::map_slot_bytes(map);
        if let Some((old_key, old_value)) = map.remove_entry(&key) {
            *bytes -= heap_bytes(&old_key, &old_value);
        }
        *bytes += heap_bytes(&key, &value);
        map.insert(key, value);
        *bytes = *bytes - before_slots + brokk_bifrost_core::hash::map_slot_bytes(map);
    }
    fn insert_visible(
        &mut self,
        key: (PathBuf, bool, (String, PathBuf, usize)),
        value: RustMacroDefinitionOutcome<(PathBuf, SourceDeclarationId)>,
    ) {
        Self::insert(
            &mut self.allocated_bytes,
            &mut self.visible,
            key,
            value,
            Self::visible_answer_bytes,
        );
    }
    fn insert_selected(
        &mut self,
        key: (String, PathBuf, usize),
        value: RustMacroDefinitionOutcome<(PathBuf, SourceDeclarationId)>,
    ) {
        Self::insert(
            &mut self.allocated_bytes,
            &mut self.selected,
            key,
            value,
            Self::answer_bytes,
        );
    }
    fn insert_prelude(&mut self, key: (PathBuf, &'static str), value: bool) {
        Self::insert(
            &mut self.allocated_bytes,
            &mut self.prelude,
            key,
            value,
            |(path, _), _| Self::path_bytes(path),
        );
    }
    fn insert_walk_source(&mut self, path: PathBuf, facts: Option<Arc<SelectedMacroUsageFacts>>) {
        Self::insert(
            &mut self.allocated_bytes,
            &mut self.sources,
            path,
            facts,
            Self::source_bytes,
        );
    }
    fn insert_full_source(&mut self, path: PathBuf, facts: Option<Arc<SelectedMacroUsageFacts>>) {
        let before_slots = brokk_bifrost_core::hash::map_slot_bytes(&self.sources);
        if let Some((old_path, old_facts)) = self.sources.remove_entry(&path) {
            self.allocated_bytes -= Self::source_bytes(&old_path, &old_facts);
        }
        self.allocated_bytes = self.allocated_bytes - before_slots
            + brokk_bifrost_core::hash::map_slot_bytes(&self.sources);
        Self::insert(
            &mut self.allocated_bytes,
            &mut self.overlay_sources,
            path,
            facts,
            Self::source_bytes,
        );
    }
    fn insert_parents(&mut self, file: String, parents: SelectedMacroWalkAncestry) {
        if !self.parents.contains_key(&file) {
            Self::insert(
                &mut self.allocated_bytes,
                &mut self.parents,
                file,
                parents,
                Self::ancestry_bytes,
            );
        }
    }
}

impl std::ops::Deref for SelectedTextualMacroWalkCache {
    type Target = RefCell<SelectedTextualMacroWalkMemo>;
    fn deref(&self) -> &Self::Target {
        debug_assert!(self.active.get(), "macro memo requires an active borrow");
        &self.working
    }
}

impl SelectedTextualMacroWalkCache {
    fn with_memo<T>(
        &self,
        budget: &RetentionBudget,
        build: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        if self.active.get() {
            return build();
        }
        if let Some(region) = self.retained.get() {
            let retained = region.get(&0);
            region.invalidate(&0);
            if let Some(retained) = retained {
                *self.working.borrow_mut() = retained
                    .0
                    .lock()
                    .expect("selected macro memo poisoned")
                    .take()
                    .unwrap_or_default();
            }
            // Remove the old registration and charge before any mutation.
            region.run_pending_tasks();
        }
        self.active.set(true);
        struct Borrow<'a>(&'a SelectedTextualMacroWalkCache);
        impl Drop for Borrow<'_> {
            fn drop(&mut self) {
                self.0.active.set(false);
                *self.0.working.borrow_mut() = SelectedTextualMacroWalkMemo::default();
            }
        }
        let borrow = Borrow(self);
        let result = build();
        if result.is_ok() {
            let memo = std::mem::take(&mut *self.working.borrow_mut());
            if !memo.visible.is_empty()
                || !memo.selected.is_empty()
                || !memo.sources.is_empty()
                || !memo.overlay_sources.is_empty()
                || !memo.parents.is_empty()
            {
                let region = self
                    .retained
                    .get_or_init(|| budget.region("store.selected-textual-macro-walk", None));
                // Refused values are request-owned: dropping the admission result
                // releases them here, rather than hiding them beside the region.
                drop(region.insert(
                    0,
                    SelectedTextualMacroWalkSlot(std::sync::Mutex::new(Some(memo))),
                ));
                region.run_pending_tasks();
            }
        }
        drop(borrow);
        result
    }
    fn clear(&self) {
        assert!(!self.active.get(), "cannot clear an active macro walk");
        *self.working.borrow_mut() = SelectedTextualMacroWalkMemo::default();
        if let Some(region) = self.retained.get() {
            region.invalidate_all();
            region.run_pending_tasks();
        }
    }
}
impl Drop for SelectedTextualMacroWalkCache {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod textual_macro_retention_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#14266: solve-wide textual macro facts retained all reached files outside the byte budget"
    )]
    fn textual_macro_memo_releases_evicted_and_refused_facts() {
        // Growing and replacing one answer must update owned bytes without
        // making later admissions revisit all previous invocation questions.
        let mut memo = SelectedTextualMacroWalkMemo::default();
        for index in 0..512 {
            memo.insert_visible(
                (
                    PathBuf::from("src/lib.rs"),
                    false,
                    (format!("macro_{index}"), PathBuf::from("src/lib.rs"), index),
                ),
                RustMacroDefinitionOutcome::Missing {
                    hazard_visible: false,
                },
            );
        }
        memo.insert_visible(
            (
                PathBuf::from("src/lib.rs"),
                false,
                ("macro_0".to_owned(), PathBuf::from("src/lib.rs"), 0),
            ),
            RustMacroDefinitionOutcome::Resolved((
                PathBuf::from("src/definitions.rs"),
                SourceDeclarationId::new(1),
            )),
        );
        let expected = brokk_bifrost_core::hash::map_slot_bytes(&memo.visible)
            + memo
                .visible
                .iter()
                .map(|(key, value)| SelectedTextualMacroWalkMemo::visible_answer_bytes(key, value))
                .sum::<usize>();
        assert_eq!(memo.allocated_bytes, expected);
        memo.insert_walk_source(PathBuf::from("src/lib.rs"), None);
        memo.insert_full_source(PathBuf::from("src/lib.rs"), None);
        assert_eq!(
            memo.allocated_bytes,
            expected
                + brokk_bifrost_core::hash::map_slot_bytes(&memo.sources)
                + brokk_bifrost_core::hash::map_slot_bytes(&memo.overlay_sources)
                + memo
                    .overlay_sources
                    .iter()
                    .map(|(path, facts)| SelectedTextualMacroWalkMemo::source_bytes(path, facts))
                    .sum::<usize>()
        );

        let budget = RetentionBudget::for_test_capacity(2 * 1024 * 1024);
        let cache = SelectedTextualMacroWalkCache::default();
        let mut facts = RustUsageFacts::default();
        facts.identifier_occurrences.reserve(32_768);
        let facts = SelectedMacroUsageFacts::new(facts, Vec::new());
        let weak = Arc::downgrade(&facts);
        cache
            .with_memo(&budget, || {
                cache
                    .borrow_mut()
                    .insert_walk_source(PathBuf::from("src/lib.rs"), Some(facts));
                Ok(())
            })
            .unwrap();
        assert!(weak.upgrade().is_some());
        assert!(
            budget.accounted_bytes()
                >= 32_768
                    * std::mem::size_of::<
                        brokk_bifrost_core::analyzer::rust_facts::RustIdentifierOccurrence,
                    >() as u64
        );
        cache
            .with_memo(&budget, || {
                assert!(cache.borrow().sources.contains_key(Path::new("src/lib.rs")));
                // The previous region registration and charge are settled before mutation.
                assert_eq!(budget.accounted_bytes(), 0);
                Ok(())
            })
            .unwrap();
        let competing = budget.region::<u8, Vec<u8>>("textual-macro-pressure", None);
        drop(competing.insert(0, vec![0; 1536 * 1024]));
        budget.run_pending_tasks();
        assert!(weak.upgrade().is_none());
        cache
            .with_memo(&budget, || {
                assert!(cache.borrow().sources.is_empty());
                Ok(())
            })
            .unwrap();
        competing.invalidate_all();
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);

        let budget = RetentionBudget::for_test_capacity(1);
        let cache = SelectedTextualMacroWalkCache::default();
        let facts = SelectedMacroUsageFacts::new(RustUsageFacts::default(), Vec::new());
        let weak = Arc::downgrade(&facts);
        cache
            .with_memo(&budget, || {
                cache
                    .borrow_mut()
                    .insert_full_source(PathBuf::from("src/lib.rs"), Some(facts));
                Ok(())
            })
            .unwrap();
        assert!(
            weak.upgrade().is_none(),
            "refused admission must release the actual facts"
        );
        assert!(cache.working.borrow().overlay_sources.is_empty());
        assert_eq!(budget.accounted_bytes(), 0);
    }
}

impl std::ops::Deref for ReadySelectedResolution<'_, '_> {
    type Target = QueryResolutionPreparation;

    fn deref(&self) -> &Self::Target {
        self.query_preparation
            .as_deref()
            .expect("ready selected resolution retains operation preparation until drop")
    }
}

impl std::ops::DerefMut for ReadySelectedResolution<'_, '_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.query_preparation
            .as_deref_mut()
            .expect("ready selected resolution retains operation preparation until drop")
    }
}

impl<'store> ReadySelectedResolution<'store, '_> {
    /// The services whose certification built a C# handle; a handle exists only
    /// when the operation has them.
    pub(super) fn csharp_services(&self) -> Result<&dyn SelectedAnalyzerServices> {
        self.analyzer
            .ok_or_else(|| StoreError::corrupt("C# selected reads need analyzer services"))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(super) fn certified_csharp_view(
        &self,
    ) -> Result<Option<super::csharp_compilation::CertifiedCSharpHandle<'_>>> {
        let snapshot = self.snapshot("csharp");
        if self.csharp_view.get().is_none() {
            let handle = match snapshot {
                Some(snapshot) => super::csharp_compilation::selected_csharp_handle(
                    self.inventory.connection(),
                    snapshot,
                    self.store.retention_budget(),
                )?,
                None => None,
            };
            self.csharp_view
                .set(handle)
                .expect("C# view initialized once");
        }
        let handle = self.csharp_view.get().expect("C# view initialized");
        let (Some(snapshot), Some(handle), Some(analyzer)) = (snapshot, handle, self.analyzer)
        else {
            return Ok(None);
        };
        assert_eq!(&handle.snapshot, snapshot);
        // Nested reads use immutable (workspace, generation, revision) rows, so
        // their answers do not depend on which connection snapshot sees them.
        Ok((analyzer.certify_selected_configuration(
            Language::CSharp,
            snapshot,
            &handle.input_digest,
            &super::pinned_reads::ConnectionPinnedSelectionReads(&super::CountedConnection {
                conn: self.inventory.connection(),
                failures: &self.store.selected_failure_counter,
            }),
        ) == ConfigurationCertificate::Certified)
            .then_some(super::csharp_compilation::CertifiedCSharpHandle(
                handle.clone(),
                std::marker::PhantomData,
            )))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn stable_point_read_probe_for_test(
        &self,
        ordinal: u32,
        key: u32,
        site: i64,
    ) -> Result<StablePointReadProbe> {
        let semantic = SemanticId::local(ordinal, key);
        let completion =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                semantic,
            )]);
        Ok((
            persisted_gap_frontier(self, ordinal, key)?,
            format!(
                "{:?}",
                unexpanded_item_macro_gaps(self, &completion, &CancellationToken::new())?
            ),
            native_units::selected_public_diagnostic_site(
                self,
                semantic,
                &CancellationToken::new(),
            )?,
            obligation_site_details(self, ordinal, site, &CancellationToken::new())?,
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn stable_point_read_fill_counts_for_test(&self) -> [usize; 4] {
        [
            self.persisted_gap_frontiers.borrow().bounded_counts().0,
            self.unexpanded_item_macro_gaps.borrow().bounded_counts().0,
            self.public_diagnostic_sites.borrow().bounded_counts().0,
            self.obligation_site_ranges.borrow().bounded_counts().0,
        ]
    }

    /// The input snapshot that authorizes reads for this storage language.
    pub fn snapshot(&self, storage_key: &str) -> Option<&super::WorkspaceSnapshotId> {
        self.snapshots.get(storage_key)
    }

    pub(super) fn model_authority(&self) -> Option<Arc<dyn SelectedModelAuthority + Send + Sync>> {
        if let (Some(analyzer), Some(authority)) = (self.analyzer, &self.model_authority) {
            analyzer.record_model_authority_read(authority.active_model_set_hash(), true);
        }
        self.model_authority.clone()
    }

    #[doc(hidden)]
    pub fn identity_content_digest(
        &self,
        key: crate::analyzer::resolution::ResolutionIdentityDigestKey,
        cancellation: &CancellationToken,
    ) -> Result<[u8; 32]> {
        if let Some(digest) = self
            .inventory
            .authority_request_memo()
            .borrow()
            .canonical_digest(&key)
        {
            return Ok(digest);
        }
        if let Some(number) = key.context_number() {
            return Ok(self
                .context_identities
                .content_digest(number)
                .expect("a selected context alias has a canonical digest"));
        }
        if let Some(number) = key.operation_number() {
            return Ok(self
                .operation_demand_state
                .identity_digest(number)
                .expect("a selected demand alias has a canonical digest"));
        }
        self.lexical_source()
            .identity_content_digest(key, cancellation)?
            .ok_or_else(|| {
                StoreError::new(format!("selected identity has no content digest: {key:?}"))
            })
    }

    /// Where this request's lowerings and its own demands get a shared name's
    /// id. The table lives on the inventory, which is built for one request
    /// and dropped with it.
    #[doc(hidden)]
    pub fn shared_names(&self) -> super::resolution::StoreSharedNames<'_> {
        self.rust_forward_build_view().shared_names()
    }

    #[doc(hidden)]
    pub fn lexical_source(&self) -> SelectedResolutionLexicalSource<'_, 'store> {
        self.rust_forward_build_view().lexical_source()
    }

    fn bind_go_context_publication(&self, publication: super::GoContextIdentity) {
        if let Some(previous) = self
            .go_publications
            .borrow_mut()
            .insert(publication.context_id, publication.clone())
        {
            assert_eq!(
                previous, publication,
                "one context has one bound publication identity"
            );
        }
    }

    fn jvm_model_services(&self) -> JvmModelServices<'_> {
        if !self.includes_jvm_language {
            return JvmModelServices::NotJvmOperation;
        }
        let models = self
            .model_authority()
            .and_then(|authority| authority.active_models());
        match (self.analyzer, models) {
            (Some(analyzer), models) => JvmModelServices::Available { analyzer, models },
            (None, None) => JvmModelServices::IntrinsicOnly,
            (None, Some(models)) => JvmModelServices::MissingAnalyzerServices { models },
        }
    }

    fn refuse_missing_jvm_analyzer_services(&self) -> crate::analyzer::semantic_model::FamilyOpen {
        if let Some(reuse) = self.read_reuse {
            reuse.refuse_read_reuse();
        }
        crate::analyzer::semantic_model::FamilyOpen::jvm(REQUEST_OWNED_JVM_ANALYZER_SERVICES_ERROR)
    }

    fn jvm_publication_clock_with_services(
        &self,
        analyzer: &dyn SelectedAnalyzerServices,
        models: &crate::analyzer::semantic_model::ResolvedActiveSemanticModels,
    ) -> super::jvm_external_publication::PublicationClock {
        let captured = self.jvm_inventory_generation.borrow().clone();
        let reader = super::jvm_external_publication::with_jvm_inventory_publication_clock(
            self.store,
            &captured,
            || super::jvm_external_publication::request_jvm_inventory_reader(models),
        );
        match reader {
            Ok(Some(reader)) => {
                if let Some(shared) = reader.inventory_clock {
                    let shared = super::jvm_external_publication::clock_minter()
                        .unwrap::<super::jvm_external_publication::JvmInventoryPublicationClock>(
                            &shared,
                        )
                        .expect("JvmInventoryReadClock is only issued by brokk-bifrost-store");
                    let span = shared.snapshot();
                    assert_eq!(
                        reader.inventory_generation,
                        Some(span.captured_generation())
                    );
                    // A later independent certificate cannot refresh an earlier
                    // frame. An older certificate instead retains its verified
                    // own-write history across all frames in the same request.
                    if span.captured_generation() <= captured.snapshot().generation() {
                        drop(self.jvm_inventory_generation.replace(shared.clone()));
                        return shared;
                    }
                }
            }
            Ok(None) => {}
            Err(open) => {
                // Provider gating reports this same closed failure. Retain the
                // original clock, so a failed bind can never refresh it; typed
                // reads also propagate the reader refusal before reading rows.
                analyzer.record_model_family_open(open);
            }
        }
        captured
    }

    fn jvm_publication_clock(
        &self,
    ) -> std::result::Result<
        super::jvm_external_publication::PublicationClock,
        crate::analyzer::semantic_model::FamilyOpen,
    > {
        let captured = self.jvm_inventory_generation.borrow().clone();
        match self.jvm_model_services() {
            JvmModelServices::NotJvmOperation | JvmModelServices::IntrinsicOnly => Ok(captured),
            JvmModelServices::Available {
                analyzer,
                models: Some(models),
            } => Ok(self.jvm_publication_clock_with_services(analyzer, &models)),
            JvmModelServices::Available { models: None, .. } => Ok(captured),
            JvmModelServices::MissingAnalyzerServices { models } => {
                if models.shards().iter().any(|shard| shard.request_owned()) {
                    return Err(self.refuse_missing_jvm_analyzer_services());
                }
                Ok(captured)
            }
        }
    }

    pub(super) fn gate_jvm_inventory_providers(
        &self,
        models: &crate::analyzer::semantic_model::ResolvedActiveSemanticModels,
        providers: &mut Vec<String>,
    ) -> Result<()> {
        if !self.includes_jvm_language {
            providers.clear();
            return Ok(());
        }
        if let Some(analyzer) = self.analyzer {
            if let Some(open) = models.gate_inventory_providers(providers) {
                analyzer.record_model_family_open(open);
            }
            return Ok(());
        }
        let owned = models
            .shards_with_inventory_provider_ids()
            .filter(|(shard, _)| shard.request_owned())
            .map(|(_, id)| id)
            .collect::<std::collections::HashSet<_>>();
        if owned.is_empty() {
            return Ok(());
        }
        providers.retain(|id| !owned.contains(id.as_str()));
        let open = self.refuse_missing_jvm_analyzer_services();
        Err(StoreError::new(open.reason))
    }

    fn selected_external_provider_state(&self) -> SelectedExternalProviderState {
        use super::resolution_typed::{ExternalProviderFamily, insert_external_provider_family};
        match self.jvm_model_services() {
            JvmModelServices::NotJvmOperation => SelectedExternalProviderState {
                families: std::collections::HashMap::new(),
                jvm_inventory_refusal: None,
                provider_stop: None,
            },
            JvmModelServices::IntrinsicOnly => SelectedExternalProviderState {
                families: std::collections::HashMap::from([(
                    "jvm-intrinsic".to_owned(),
                    ExternalProviderFamily::Jvm,
                )]),
                jvm_inventory_refusal: None,
                provider_stop: None,
            },
            JvmModelServices::Available { analyzer, models } => {
                let clock = match models.as_deref() {
                    Some(models) => self.jvm_publication_clock_with_services(analyzer, models),
                    None => self.jvm_inventory_generation.borrow().clone(),
                };
                let no_models = Default::default();
                let models = models.as_deref().unwrap_or(&no_models);
                let families =
                    super::jvm_external_publication::with_jvm_inventory_publication_clock(
                        self.store,
                        &clock,
                        || {
                            let mut families = std::collections::HashMap::new();
                            insert_external_provider_family(
                                &mut families,
                                "jvm-intrinsic".to_owned(),
                                ExternalProviderFamily::Jvm,
                            );
                            for provider in nominal_rules::jvm_external_owner_relations()
                                .providers(Some(analyzer), models)?
                            {
                                insert_external_provider_family(
                                    &mut families,
                                    provider,
                                    ExternalProviderFamily::Jvm,
                                );
                            }
                            for (shard, id) in models.shards_with_inventory_provider_ids() {
                                let family = Language::from_config_label(&shard.manifest.language)
                                    .map(ExternalProviderFamily::from_language)
                                    .unwrap_or(ExternalProviderFamily::Unknown);
                                insert_external_provider_family(
                                    &mut families,
                                    id.to_owned(),
                                    family,
                                );
                            }
                            let mut providers = families.keys().cloned().collect::<Vec<_>>();
                            if let Some(open) = models.gate_inventory_providers(&mut providers) {
                                analyzer.record_model_family_open(open);
                            }
                            // Linear in the provider count: dependency-heavy JVM
                            // workspaces reach this for every typed source.
                            let kept = providers
                                .iter()
                                .map(String::as_str)
                                .collect::<std::collections::HashSet<_>>();
                            families.retain(|id, _| kept.contains(id.as_str()));
                            Ok::<_, brokk_bifrost_resolution::operation::services::ExternalInventoryStop>(
                                families.into_iter()
                                    .filter_map(|(id, family)| family.map(|family| (id, family)))
                                    .collect()
                            )
                        },
                    );
                match families {
                    Ok(families) => SelectedExternalProviderState { families, jvm_inventory_refusal: None, provider_stop: None },
                    Err(brokk_bifrost_resolution::operation::services::ExternalInventoryStop::NotPrepared) => {
                        let open = crate::analyzer::semantic_model::FamilyOpen::jvm("external inventory providers are not prepared");
                        analyzer.record_model_family_open(open);
                        SelectedExternalProviderState { families: Default::default(), jvm_inventory_refusal: Some(open), provider_stop: Some(brokk_bifrost_resolution::operation::services::ExternalInventoryStop::NotPrepared) }
                    }
                }
            }
            JvmModelServices::MissingAnalyzerServices { models } => {
                if models.shards().iter().any(|shard| shard.request_owned()) {
                    return SelectedExternalProviderState {
                        families: std::collections::HashMap::new(),
                        jvm_inventory_refusal: Some(self.refuse_missing_jvm_analyzer_services()),
                        provider_stop: None,
                    };
                }
                let mut families = std::collections::HashMap::new();
                insert_external_provider_family(
                    &mut families,
                    "jvm-intrinsic".to_owned(),
                    ExternalProviderFamily::Jvm,
                );
                for (shard, id) in models.shards_with_inventory_provider_ids() {
                    let family = Language::from_config_label(&shard.manifest.language)
                        .map(ExternalProviderFamily::from_language)
                        .unwrap_or(ExternalProviderFamily::Unknown);
                    insert_external_provider_family(&mut families, id.to_owned(), family);
                }
                SelectedExternalProviderState {
                    families: families
                        .into_iter()
                        .filter_map(|(id, family)| family.map(|family| (id, family)))
                        .collect(),
                    jvm_inventory_refusal: None,
                    provider_stop: None,
                }
            }
        }
    }

    fn jvm_inventory_generation(&self) -> Result<i64> {
        let clock = self
            .jvm_publication_clock()
            .map_err(|open| StoreError::new(open.reason))?;
        let source_generation = match self.jvm_model_services() {
            JvmModelServices::Available {
                models: Some(models),
                ..
            } => super::jvm_external_publication::request_jvm_inventory_reader(&models)
                .map_err(|open| StoreError::new(open.reason))?
                .and_then(|reader| reader.inventory_generation),
            JvmModelServices::NotJvmOperation
            | JvmModelServices::IntrinsicOnly
            | JvmModelServices::Available { models: None, .. } => None,
            JvmModelServices::MissingAnalyzerServices { models } => {
                if models.shards().iter().any(|shard| shard.request_owned()) {
                    let open = self.refuse_missing_jvm_analyzer_services();
                    return Err(StoreError::new(open.reason));
                }
                None
            }
        };
        Ok(clock
            .snapshot()
            .with_source_generation(source_generation)
            .generation())
    }

    fn selected_jvm_external_providers(
        &self,
    ) -> Result<
        std::result::Result<
            Vec<String>,
            brokk_bifrost_resolution::operation::services::ExternalInventoryStop,
        >,
    > {
        let state = self.selected_external_provider_state();
        if let Some(stop) = state.provider_stop {
            return Ok(Err(stop));
        }
        if let Some(open) = state.jvm_inventory_refusal {
            return Err(StoreError::new(open.reason));
        }
        let mut providers = state
            .families
            .into_iter()
            .filter_map(|(id, family)| {
                (family == super::resolution_typed::ExternalProviderFamily::Jvm
                    && id != "jvm-intrinsic")
                    .then_some(id)
            })
            .collect::<Vec<_>>();
        providers.sort_unstable();
        providers.dedup();
        Ok(Ok(providers))
    }

    /// Re-observe a retained typed source question without resolving members or slots.
    #[doc(hidden)]
    pub fn read_selected_receiver_proof(
        &self,
        question: &crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion,
        cancellation: &CancellationToken,
    ) -> Result<Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer>> {
        let typed = self.typed_source();
        let Some(binding) = typed.resolve_receiver_proof_question(question, cancellation)? else {
            if let Some(services) = self.analyzer {
                services.refuse_read_reuse();
            }
            return Ok(None);
        };
        let lexical = self.lexical_source();
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        #[cfg(any(test, feature = "test-support"))]
        {
            session.receiver_inventory_question_for_test(question.clone());
            let attempted = match binding {
                super::resolution_typed::ResolvedReceiverProofQuestion::OwnerApplication {
                    application,
                } => Some((application, None)),
                super::resolution_typed::ResolvedReceiverProofQuestion::CurrentInstanceTransfer {
                    application,
                    receiver,
                    transfer_rule,
                } => Some((application, Some((receiver, transfer_rule)))),
                super::resolution_typed::ResolvedReceiverProofQuestion::BaseReceiverContext {
                    ..
                } => None,
            };
            crate::analyzer::resolution::fact_resolution::receiver_proof_tests::with_receiver_proof_test_decorator(|decorator| {
                if let Some((application, transfer)) = attempted {
                    decorator.proof_attempted(Some(question.source().rel_path.as_ref()), application, transfer);
                }
                decorator.proof_recordable(question);
            });
        }
        let answer = match binding {
            super::resolution_typed::ResolvedReceiverProofQuestion::OwnerApplication {
                application,
            } => {
                session
                    .read_owner_application_observation(application)?
                    .answer
            }
            super::resolution_typed::ResolvedReceiverProofQuestion::CurrentInstanceTransfer {
                application,
                receiver,
                transfer_rule,
            } => {
                session
                    .read_current_instance_transfer_proof(application, receiver, transfer_rule)?
                    .answer
            }
            super::resolution_typed::ResolvedReceiverProofQuestion::BaseReceiverContext {
                reference,
            } => {
                session
                    .read_base_receiver_context_observation(reference)?
                    .canonical_answer
            }
        };
        if typed
            .resolve_receiver_proof_question(question, cancellation)?
            .is_none()
        {
            if let Some(services) = self.analyzer {
                services.refuse_read_reuse();
            }
            return Ok(None);
        }
        Ok(answer)
    }

    /// Exercise batch cache attribution using the same shared proof and receipt path.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn read_selected_receiver_proofs_after_transfer_batch_for_test(
        &self,
        questions: &[crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion],
        cancellation: &CancellationToken,
    ) -> Result<Vec<Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer>>>
    {
        let typed = self.typed_source();
        let mut bindings = Vec::with_capacity(questions.len());
        for question in questions {
            bindings.push(typed.resolve_receiver_proof_question(question, cancellation)?);
        }
        let receivers = bindings
            .iter()
            .flatten()
            .filter_map(|binding| {
                match binding {
                super::resolution_typed::ResolvedReceiverProofQuestion::CurrentInstanceTransfer {
                    receiver,
                    ..
                } => Some(*receiver),
                _ => None,
            }
            })
            .collect::<Vec<_>>();
        let lexical = self.lexical_source();
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        if !session.warm_receiver_transfer_batch_for_test(&receivers)? {
            return Ok(vec![None; questions.len()]);
        }
        let mut answers = Vec::with_capacity(questions.len());
        for (question, binding) in questions.iter().zip(bindings) {
            let Some(binding) = binding else {
                answers.push(None);
                continue;
            };
            session.receiver_inventory_question_for_test(question.clone());
            answers.push(match binding {
                super::resolution_typed::ResolvedReceiverProofQuestion::OwnerApplication {
                    application,
                } => session.read_receiver_proof_memo_for_test(application, None)?,
                super::resolution_typed::ResolvedReceiverProofQuestion::CurrentInstanceTransfer {
                    application,
                    receiver,
                    transfer_rule,
                } => session.read_receiver_proof_memo_for_test(
                    application,
                    Some((receiver, transfer_rule)),
                )?,
                super::resolution_typed::ResolvedReceiverProofQuestion::BaseReceiverContext {
                    reference,
                } => Some(
                    session
                        .consume_base_receiver_context_proof(reference)?
                        .answer
                        .expect("replayable base context has canonical answer"),
                ),
            });
        }
        Ok(answers)
    }

    #[doc(hidden)]
    pub fn typed_source(&self) -> SelectedResolutionTypedSource<'_, 'store> {
        let SelectedExternalProviderState {
            families,
            jvm_inventory_refusal,
            provider_stop: _,
        } = self.selected_external_provider_state();
        let mut providers = families
            .iter()
            .filter_map(|(id, family)| {
                (*family == super::resolution_typed::ExternalProviderFamily::Jvm
                    && id != "jvm-intrinsic")
                    .then_some(id.clone())
            })
            .collect::<Vec<_>>();
        providers.sort_unstable();
        let authority = self.model_authority();
        let external_models = authority
            .as_ref()
            .and_then(|authority| authority.active_models());
        let selected_read_models = if let Some(authority) = authority.as_ref() {
            Some(match authority.active_models() {
                Some(models) => SelectedClassificationModels::Active(models, Some(true)),
                None => SelectedClassificationModels::Absent(None),
            })
        } else {
            self.classification_models.clone()
        };
        let inventory_clock = self
            .includes_jvm_language
            .then(|| self.jvm_inventory_generation.borrow().clone());
        SelectedResolutionTypedSource::new_on_demand(&self.inventory)
            .with_binding_cache(&self.store.cache_budget)
            .with_go_context_binder(self)
            .with_nominal_kind_provider(self)
            .with_receiver_proof_services(self.analyzer)
            .with_source_project_root(self.project.root())
            .with_type_heads(self, self.binary_operation_type_provider.as_deref())
            .with_context_identities(self.context_identities.clone())
            .with_external_providers(providers)
            .with_external_inventory_clock(inventory_clock)
            .with_external_inventory_refusal(jvm_inventory_refusal)
            .with_external_provider_families(families)
            .with_external_models(external_models)
            .with_model_authority(authority)
            .with_selected_read(
                self.analyzer
                    .or(self.rust_macro_invocation_services.as_deref())
                    .map(|services| {
                        super::selected_read::SelectedRead::with_inventory(
                            &self.inventory,
                            Some(services),
                            self.read_reuse,
                            self.selected_read_cache.clone(),
                        )
                        .with_authority_models(selected_read_models)
                    }),
            )
            .with_completed_root_authority()
    }

    /// Read route-prefix spellings from the selected ordinary or stage source.
    pub(super) fn rust_prefix_spellings(
        &self,
        source: &SelectedResolutionLexicalSource<'_, '_>,
        references: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<HashMap<SemanticId, String>> {
        let mut spellings = HashMap::default();
        for page in references.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
            spellings.extend(source.reference_lookup_spellings(
                page,
                ResolutionNamespace::Type,
                cancellation,
            )?);
        }
        Ok(spellings)
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// The fragment-local identity counts one query's rebaser held when the
    /// query ended, by kind: semantics, nodes, paths, stack variables.
    ///
    /// This is the number RM-2 printed by hand at the same point to attribute
    /// the 3.2 GiB floor. It is taken before query-owned registrations drop,
    /// so the pin records the identities accumulated by the operation.
    static REBASER_IDENTITIES_AT_HANDBACK: std::cell::Cell<[usize; 4]> =
        const { std::cell::Cell::new([0; 4]) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_rebaser_identities_at_handback_for_test() -> [usize; 4] {
    REBASER_IDENTITIES_AT_HANDBACK.with(std::cell::Cell::take)
}

/// A count of frontier-requesting operations dropped without reporting macro
/// retention, owned by the thread that opened the operations' store.
///
/// Libtest and nextest run each test on its own thread, and a test opens its
/// stores there, so the count belongs to that test even when other tests share
/// the process (#16949). Operations may run on worker threads; they count
/// against their store, not their own thread. A harness that opens stores on
/// threads it spawns hands each one its counter with [`Self::adopt_for_test`].
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct PendingMacroFrontierDrops(Arc<std::sync::atomic::AtomicUsize>);

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static PENDING_MACRO_FRONTIER_DROPS: std::cell::RefCell<PendingMacroFrontierDrops> =
        std::cell::RefCell::default();
}

#[cfg(any(test, feature = "test-support"))]
impl PendingMacroFrontierDrops {
    /// The calling thread's counter, which stores opened on it count into.
    pub fn current_for_test() -> Self {
        PENDING_MACRO_FRONTIER_DROPS.with(|counter| counter.borrow().clone())
    }

    /// Make stores opened on the calling thread from now on count into `self`.
    pub fn adopt_for_test(self) {
        PENDING_MACRO_FRONTIER_DROPS.with(|counter| *counter.borrow_mut() = self);
    }

    fn record(&self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Takes the count for stores opened on the calling thread (or on threads
/// that adopted its counter); see [`PendingMacroFrontierDrops`].
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_pending_macro_frontier_drops_for_test() -> usize {
    PendingMacroFrontierDrops::current_for_test()
        .0
        .swap(0, std::sync::atomic::Ordering::Relaxed)
}

impl Drop for ReadySelectedResolution<'_, '_> {
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn drop(&mut self) {
        #[cfg(any(test, feature = "test-support"))]
        if self.first_macro_frontier_request_seen.get()
            && self.macro_retention.get() == MacroRetention::Pending
        {
            self.store.pending_macro_frontier_drops.record();
        }
        debug_assert_eq!(
            Rc::strong_count(&self.inventory),
            1,
            "operation read frame outlived its operation"
        );
        if self.first_macro_frontier_request_seen.get()
            && self.macro_retention.get() != MacroRetention::Completed
            && let Some(cache) = self.inventory.retained_macro_frontier.borrow().as_ref()
        {
            // #8410's gate followed consumer completion, not the front builder.
            // Keep its measured cost visible without invalidating a certified front.
            let entries = cache.region.stats().entries;
            let reader = brokk_bifrost_core::cache_db::sql_profile::connection_tag(
                self.inventory.connection(),
            );
            crate::profiling::note_with(|| {
                format!("rust_caller::macro_front_legacy_drop reader={reader:?} entries={entries}")
            });
            #[cfg(any(test, feature = "test-support"))]
            MACRO_FRONT_LEGACY_DROPS.with(|count| count.set(count.get() + entries));
        }
        let preparation = self
            .query_preparation
            .take()
            .expect("ready selected resolution drops operation preparation exactly once");
        #[cfg(any(test, feature = "test-support"))]
        REBASER_IDENTITIES_AT_HANDBACK.with(|identities| {
            identities.set(
                self.inventory
                    .mount_rebaser()
                    .borrow()
                    .fragment_local_identity_entries(),
            );
        });
        // The size of the rebaser at the end of a query, which RM-2 had to
        // hand-instrument twice to attribute the 3.2 GiB floor. It is cheap
        // and it is the number this reader is judged on, so it belongs in the
        // timing output; `note_with` computes it only when notes are on.
        {
            let rebaser = self.inventory.mount_rebaser().borrow();
            brokk_bifrost_core::profiling::note_with(|| {
                let [semantics, nodes, paths, variables] =
                    rebaser.fragment_local_identity_entries();
                format!(
                    "selected operation handback mounts={} fragment_local semantics={semantics} \
                     nodes={nodes} paths={paths} variables={variables}",
                    rebaser.mount_count()
                )
            });
        }
        // Dropping preparation here releases all supplemental/transient facts.
        // No operation-owned state is returned to the retained SQLite reader.
        drop(preparation);
    }
}

/// One selected Rust path's macro capsule: the mount this query holds the path
/// at, and the persisted blob whose parsed macro definitions, invocations and
/// inputs describe that mount's bytes.
#[doc(hidden)]
pub struct SelectedMacroCapsule {
    #[doc(hidden)]
    pub mount: SelectedResolutionOperationMount,
    #[doc(hidden)]
    pub blob_id: i64,
    #[doc(hidden)]
    pub content_oid: git2::Oid,
}

impl SelectedMacroCapsule {
    /// A capsule exists only when its blob's bytes are its mount's bytes, and
    /// the two OIDs are how that is known. Constructing one from a blob that
    /// carries different bytes would publish another revision's macro
    /// expansions as this revision's, so the equality is asserted here rather
    /// than assumed by each of the readers below.
    fn new(
        mount: SelectedResolutionOperationMount,
        blob_id: i64,
        blob_oid: git2::Oid,
        mount_oid: git2::Oid,
    ) -> Self {
        assert_eq!(
            blob_oid,
            mount_oid,
            "a Rust macro capsule describes its own mount's bytes: blob {blob_id} for {} carries {blob_oid}, the mount carries {mount_oid}",
            mount.persisted_relative_path()
        );
        Self {
            mount,
            blob_id,
            content_oid: blob_oid,
        }
    }

    #[doc(hidden)]
    pub const fn mount(&self) -> &SelectedResolutionOperationMount {
        &self.mount
    }

    #[doc(hidden)]
    pub const fn blob_id(&self) -> i64 {
        self.blob_id
    }

    #[doc(hidden)]
    pub const fn content_oid(&self) -> git2::Oid {
        self.content_oid
    }

    /// The registered reader of this capsule's macro rows.
    ///
    /// A capsule is minted for one selected mount, and the mount carries the
    /// language that wrote its rows, so the reader is the one that language
    /// registers. The capsule exists only because that language publishes
    /// macro rows at all, which is why a missing reader is an assertion here
    /// rather than an outcome each caller below would have to interpret.
    #[doc(hidden)]
    pub fn macro_rows(&self) -> Result<&'static dyn SelectedMacroSourceRows> {
        let handle = crate::analyzer::store::store_language_support_for_hook(
            self.mount.semantic_language(),
            "selected_macro_source_rows",
        )
        .and_then(|support| support.selected_macro_source_rows())
        .ok_or_else(|| StoreError::corrupt("missing selected macro source rows"))?;
        Ok(handle
            .as_any()
            .downcast_ref::<StoreMacroSourceRows>()
            .ok_or_else(|| StoreError::corrupt("foreign selected macro source rows"))?
            .0)
    }
}

/// One language's reader of the macro rows it sealed into a selected blob.
///
/// Selected resolution replays a macro invocation from persisted rows instead
/// of reparsing source, and which rows those are is the producing language's
/// own schema. The operation therefore asks the mount's registered support for
/// this reader instead of calling one language's storage module, which is what
/// `language_reach_in_gate` requires of framework code.
///
/// The row types are core's Rust macro facts because Rust is the only language
/// whose producer seals macro definitions and inputs today. A second language
/// that grows a macro replay brings its own rows, and that is the point at
/// which these signatures become generic over them; inventing that abstraction
/// now would only guess at the second shape.
#[doc(hidden)]
pub trait SelectedMacroSourceRows: Send + Sync {
    /// The canonical matcher arms sealed in `blob_id`, or `None` when
    /// `keep_going` reported cancellation part way through the read.
    fn definition_rows(
        &self,
        connection: &rusqlite::Connection,
        blob_id: i64,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<rust_facts::RustMacroDefinitionSourceFact>>>;

    /// The canonical invocation input snapshots sealed in `blob_id`, or `None`
    /// when `keep_going` reported cancellation part way through the read.
    fn input_rows(
        &self,
        connection: &rusqlite::Connection,
        blob_id: i64,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<rust_facts::RustMacroInvocationInputSourceFact>>>;

    /// Whether any invocation input is sealed in the blob, without decoding
    /// its cfg, source payload, frontier or tokens.
    fn has_inputs(&self, connection: &rusqlite::Connection, blob_id: i64) -> Result<bool>;

    /// The first canonical input at the stored token-tree start, with only
    /// that invocation's tokens. `None` reports cancellation, as in `input_rows`.
    fn invocation_input_rows(
        &self,
        connection: &rusqlite::Connection,
        blob_id: i64,
        arguments_start: usize,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<rust_facts::RustMacroInvocationInputSourceFact>>>;

    /// Where the item-position invocation `invocation` sealed in `blob_id`
    /// expands to: an associated-item body or a lexical scope. An invocation
    /// that is not in item position answers `Lexical`.
    fn item_container(
        &self,
        connection: &rusqlite::Connection,
        blob_id: i64,
        invocation: brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId,
    ) -> Result<brokk_bifrost_rust::macro_matcher::RustMacroItemContainer>;
}

#[doc(hidden)]
pub use brokk_bifrost_resolution::operation::SelectedResolutionOperationMount;

/// The selection's spelling of one workspace-relative path.
///
/// `persisted_relative_path` is stored with forward slashes, and that is the
/// spelling the temp table's path index is sorted on, so a `Path` key is
/// normalized once here instead of being compared component by component
/// against every mount.
/// Rolls back both SQLite macro stage rows and in-memory macro frontier
/// bookkeeping added during one `prepare_selected_macro_frontiers_for_files`
/// call unless committed after the final interruption check.
///
/// Tracks only the keys inserted during this transaction so rollback state
/// stays O(files prepared in this call) rather than copying the operation's
/// accumulated path sets on every caller preparation.
///
/// The SQLite stage watermarks are taken by [`Self::begin_stage`] just before
/// the first TEMP stage write, not when the guard is created: a caller whose
/// demanded files carry no macro inputs writes no stage rows and so pays no
/// watermark queries, while its in-memory bookkeeping still rolls back.
struct MacroFrontierTransactionGuard<'a, 'store> {
    inventory: &'a SelectedResolutionMountInventory<'store>,
    terminal_stale: &'a std::cell::OnceCell<SelectedResolutionStale>,
    macro_overlay: &'a RefCell<MacroOverlaySlot>,
    prepared_macro_files: &'a RefCell<HashSet<PathBuf>>,
    checked_macro_frontier_files: &'a RefCell<HashSet<PathBuf>>,
    staging_cap: super::resolution_selection::MacroFrontierStagingCap<'a, 'store>,
    stage: RefCell<Option<super::resolution_stage::StageTransitionGuard<'a, 'store>>>,
    added_overlay_files: RefCell<Vec<String>>,
    added_prepared_macro_files: RefCell<Vec<PathBuf>>,
    added_checked_files: RefCell<Vec<PathBuf>>,
    committed: bool,
}

impl<'a, 'store> MacroFrontierTransactionGuard<'a, 'store> {
    fn staging_cap(&self) -> &super::resolution_selection::MacroFrontierStagingCap<'a, 'store> {
        &self.staging_cap
    }

    /// Take the SQLite stage watermarks. Must run before the first TEMP stage
    /// write of this transaction, and only once.
    fn begin_stage(&self) -> Result<()> {
        let mut stage = self.stage.borrow_mut();
        assert!(stage.is_none(), "macro frontier stage guard begun twice");
        *stage = Some(super::resolution_stage::StageTransitionGuard::begin(
            self.inventory,
            self.terminal_stale,
        )?);
        Ok(())
    }

    fn stage_begun(&self) -> bool {
        self.stage.borrow().is_some()
    }

    fn record_overlay_files(&self, files: impl IntoIterator<Item = String>) {
        let mut overlay = self.macro_overlay.borrow_mut();
        let mut added = self.added_overlay_files.borrow_mut();
        for file in files {
            if overlay.prepared_files.insert(file.clone()) {
                added.push(file);
            }
        }
    }

    fn record_prepared_macro_file(&self, file: PathBuf) {
        if self.prepared_macro_files.borrow_mut().insert(file.clone()) {
            self.added_prepared_macro_files.borrow_mut().push(file);
        }
    }

    fn record_checked_files(&self, files: impl IntoIterator<Item = PathBuf>) {
        let mut checked = self.checked_macro_frontier_files.borrow_mut();
        let mut added = self.added_checked_files.borrow_mut();
        for file in files {
            if checked.insert(file.clone()) {
                added.push(file);
            }
        }
    }

    fn commit(mut self) {
        if let Some(stage) = self.stage.get_mut().take() {
            stage.commit();
        }
        self.staging_cap.commit_clean();
        self.committed = true;
    }
}

impl Drop for MacroFrontierTransactionGuard<'_, '_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        // Drop the SQLite stage guard first, then remove only the entries added
        // by this transaction so stage rows and bookkeeping remain in agreement.
        drop(self.stage.get_mut().take());
        let added_overlay = std::mem::take(&mut *self.added_overlay_files.borrow_mut());
        if !added_overlay.is_empty() {
            let mut overlay = self.macro_overlay.borrow_mut();
            for file in added_overlay {
                overlay.prepared_files.remove(&file);
            }
        }
        let added_prepared = std::mem::take(&mut *self.added_prepared_macro_files.borrow_mut());
        if !added_prepared.is_empty() {
            let mut prepared = self.prepared_macro_files.borrow_mut();
            for file in added_prepared {
                prepared.remove(&file);
            }
        }
        let added_checked = std::mem::take(&mut *self.added_checked_files.borrow_mut());
        if !added_checked.is_empty() {
            let mut checked = self.checked_macro_frontier_files.borrow_mut();
            for file in added_checked {
                checked.remove(&file);
            }
        }
    }
}

#[doc(hidden)]
pub fn selected_path_key(path: &Path) -> String {
    crate::path_utils::normalize_pattern(&path.to_string_lossy())
}

/// Workspace-relative canonical key for macro caller lookup, bookkeeping, and
/// retained macro-front keys: normalizes separators, strips `./` segments, and
/// collapses internal `..` segments that stay within the workspace so
/// `./src/lib.rs`, `src/sub/../lib.rs`, and `src/lib.rs` share the exact same
/// key and mount lookup, while preserving rooted paths such as `/src/lib.rs`
/// and escaping paths such as `../src/lib.rs` as distinct.
fn canonical_macro_caller_key(path: &Path) -> String {
    let raw = selected_path_key(path);
    if raw.starts_with('/') || path.is_absolute() || path.has_root() {
        return raw;
    }
    // A drive-letter component must not become a leading segment once the
    // segments before it collapse, so it is checked before normalizing.
    if Path::new(&raw).components().any(|component| {
        matches!(component, std::path::Component::Normal(part)
            if crate::path_utils::has_drive_letter_prefix(&part.to_string_lossy()))
    }) {
        return raw;
    }
    let Some(normalized) =
        crate::path_utils::normalize_relative_path_from(Path::new(""), Path::new(&raw))
    else {
        return raw;
    };
    if normalized.as_os_str().is_empty() {
        return raw;
    }
    crate::path_utils::workspace_rel_path(&selected_path_key(&normalized))
        .map(|rel| crate::path_utils::workspace_relative_slash_path(&rel))
        .unwrap_or(raw)
}

fn canonical_macro_caller_str(path: &str) -> String {
    canonical_macro_caller_key(Path::new(path))
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// Mount-table entries the readers below examined, counted for the
    /// acceptance test that a request's mount lookups do not scale with the
    /// selection.
    ///
    /// Entries rather than calls: that is what tells an index apart from a
    /// walk, because a walk of a larger selection examines more entries for
    /// the same question while an index examines one.
    static SELECTED_MOUNT_TABLE_VISITS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
fn note_selected_mount_table_visits(examined: usize) {
    SELECTED_MOUNT_TABLE_VISITS.with(|visits| {
        visits.set(
            visits
                .get()
                .checked_add(examined)
                .expect("selected mount visits fit usize"),
        );
    });
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_selected_mount_table_visits_for_test() -> usize {
    SELECTED_MOUNT_TABLE_VISITS.with(|visits| visits.replace(0))
}

/// Requested operation metadata read through the existing TEMP ordinal/path
/// indexes. Explicit query-owned enumeration is separate from point reads
/// and never occurs at warm operation construction.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct SelectedMountTable<'a, 'store> {
    #[doc(hidden)]
    pub inventory: &'a SelectedResolutionMountInventory<'store>,
    services: Option<&'a dyn SelectedAnalyzerServices>,
    refusal: Option<&'a dyn ReadReuseRefusal>,
    recorded_cache: Option<&'a Rc<super::selected_read::SelectedReadCache>>,
}

impl<'a, 'store> SelectedMountTable<'a, 'store> {
    #[doc(hidden)]
    pub fn new(inventory: &'a SelectedResolutionMountInventory<'store>) -> Self {
        Self {
            inventory,
            services: None,
            refusal: None,
            recorded_cache: None,
        }
    }
    fn recorded_read(&self) -> Option<super::selected_read::SelectedRead<'_>> {
        self.recorded_cache.map(|cache| {
            super::selected_read::SelectedRead::with_inventory(
                self.inventory,
                self.services,
                self.refusal,
                cache.clone(),
            )
        })
    }

    #[doc(hidden)]
    pub fn mount_count(&self) -> usize {
        self.inventory.persisted_mount_count()
    }

    pub(crate) fn mounts(&self) -> Result<Vec<SelectedResolutionOperationMount>> {
        Ok(self
            .inventory
            .mounts()?
            .iter()
            .map(operation_mount_record)
            .collect())
    }

    #[doc(hidden)]
    pub fn mount_by_ordinal(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> Result<SelectedResolutionOperationMount> {
        #[cfg(any(test, feature = "test-support"))]
        note_selected_mount_table_visits(1);
        let record = self.inventory.mount_record_by_ordinal(ordinal)?;
        Ok(operation_mount_record(&record))
    }

    #[doc(hidden)]
    pub fn mount_for_fragment(
        &self,
        fragment: BindingFragmentId,
    ) -> Result<Option<SelectedResolutionOperationMount>> {
        let Some(mount) = self
            .inventory
            .mount_rebaser()
            .borrow()
            .mount_for_fragment(fragment)
        else {
            return Ok(None);
        };
        Ok(Some(self.mount_by_ordinal(mount.ordinal())?))
    }

    /// The selected blob ID for one path in this inventory.
    #[doc(hidden)]
    pub fn blob_for_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<Option<i64>> {
        Ok(self
            .inventory
            .mount_record_for_path(storage_language, persisted_relative_path)?
            .map(|mount| mount.blob_id()))
    }

    /// Content identity for one file in this operation's selected inventory.
    #[doc(hidden)]
    pub fn blob_oid_for_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<Option<git2::Oid>> {
        Ok(self
            .inventory
            .mount_record_for_path(storage_language, persisted_relative_path)?
            .map(|mount| mount.blob_oid()))
    }

    /// Whether the path is selected for the language: presence only, with no
    /// mount record to consume, so Rust records selected membership and an edit of
    /// the file keeps the receipt valid.
    pub(crate) fn path_selected(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<bool> {
        if storage_language == "rust"
            && let Some(read) = self.recorded_read()
        {
            return read.ordinary_rust_path_present(persisted_relative_path);
        }
        Ok(self
            .inventory
            .mount_record_for_path(storage_language, persisted_relative_path)?
            .is_some())
    }

    #[doc(hidden)]
    pub fn mount_for_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<Option<SelectedResolutionOperationMount>> {
        if let Some(record) = self
            .inventory
            .mount_record_for_path(storage_language, persisted_relative_path)?
        {
            return Ok(Some(operation_mount_record(&record)));
        }
        Ok(None)
    }

    pub(crate) fn mount_for_joined_path(
        &self,
        persisted: Option<(SelectedResolutionMountOrdinal, Language)>,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Option<SelectedResolutionOperationMount> {
        if let Some((ordinal, semantic_language)) = persisted {
            assert!(
                (ordinal.get() as usize) < self.inventory.persisted_mount_count(),
                "joined persisted ordinal belongs to selected inventory"
            );
            return Some(SelectedResolutionOperationMount {
                ordinal,
                semantic_language,
                storage_language: storage_language.to_owned(),
                persisted_relative_path: persisted_relative_path.to_owned(),
                fragment: BindingFragmentId::at_ordinal(ordinal.get()),
            });
        }
        None
    }
}

fn selected_mount_columns(
    ordinal: Option<u32>,
    semantic_language: Option<String>,
) -> Result<Option<(SelectedResolutionMountOrdinal, Language)>> {
    assert_eq!(
        ordinal.is_some(),
        semantic_language.is_some(),
        "a joined selected row carries both ordinal and semantic language"
    );
    ordinal
        .map(|ordinal| {
            let label = semantic_language.expect("joined ordinal has semantic language");
            let language = Language::from_config_label(&label).ok_or_else(|| {
                StoreError::corrupt(format!("unknown selected semantic language {label:?}"))
            })?;
            Ok((SelectedResolutionMountOrdinal::new(ordinal), language))
        })
        .transpose()
}

fn operation_mount_record(
    mount: &super::resolution_selection::SelectedResolutionMountRecord,
) -> SelectedResolutionOperationMount {
    SelectedResolutionOperationMount {
        ordinal: mount.ordinal(),
        storage_language: mount.storage_language().to_owned(),
        persisted_relative_path: mount.persisted_relative_path().to_owned(),
        semantic_language: mount.semantic_language(),
        fragment: mount.fragment_id(),
    }
}

#[doc(hidden)]
pub enum SelectedResolutionOperationOpenOutcome<'store, 'input> {
    Ready(Box<SelectedResolutionOperation<'store, 'input>>),
    Unavailable(SelectedResolutionUnavailable),
    Stale(SelectedResolutionStale),
    Cancelled,
}

impl std::fmt::Debug for SelectedResolutionOperationOpenOutcome<'_, '_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready(_) => formatter.write_str("Ready(..)"),
            Self::Unavailable(reason) => {
                formatter.debug_tuple("Unavailable").field(reason).finish()
            }
            Self::Stale(reason) => formatter.debug_tuple("Stale").field(reason).finish(),
            Self::Cancelled => formatter.write_str("Cancelled"),
        }
    }
}

#[doc(hidden)]
pub enum SelectedResolutionOperationOpenResult<'store, 'input, T> {
    Ready(Box<SelectedResolutionOperation<'store, 'input>>),
    Legacy {
        value: T,
        reason: SelectedResolutionFallbackReason,
    },
    Cancelled,
}

impl<'store, 'input> SelectedResolutionOperationOpenOutcome<'store, 'input> {
    #[doc(hidden)]
    pub fn with_legacy<T>(
        self,
        cancellation: &CancellationToken,
        legacy: impl FnOnce() -> Result<T>,
    ) -> Result<SelectedResolutionOperationOpenResult<'store, 'input, T>> {
        Ok(match self {
            Self::Ready(operation) => SelectedResolutionOperationOpenResult::Ready(operation),
            Self::Unavailable(reason) => {
                let Some((value, reason)) = run_selected_resolution_legacy(
                    cancellation,
                    SelectedResolutionFallbackReason::Unavailable(reason),
                    legacy,
                )?
                else {
                    return Ok(SelectedResolutionOperationOpenResult::Cancelled);
                };
                SelectedResolutionOperationOpenResult::Legacy { value, reason }
            }
            Self::Stale(reason) => {
                let Some((value, reason)) = run_selected_resolution_legacy(
                    cancellation,
                    SelectedResolutionFallbackReason::Stale(reason),
                    legacy,
                )?
                else {
                    return Ok(SelectedResolutionOperationOpenResult::Cancelled);
                };
                SelectedResolutionOperationOpenResult::Legacy { value, reason }
            }
            Self::Cancelled => SelectedResolutionOperationOpenResult::Cancelled,
        })
    }
}

/// Non-clone selected owner retained for one query lifetime. A Rust definition
/// batch may use it for several bounded point requests.
#[doc(hidden)]
pub struct SelectedResolutionOperation<'store: 'input, 'input> {
    _rust_nesting_guard: RustSelectedNestingGuard,
    captured_input: CapturedSelectedResolutionInput<'input>,
    macro_frontier_reads: Option<Arc<dyn SelectedMacroFrontierReads + 'input>>,
    /// Key of the single certified macro-frontier transition currently staged
    /// on this operation (retained restore or certified cold build). Cleared on
    /// any uncertified macro-frontier write or overlay reset so cross-operation
    /// request memos never reuse import answers built on an uncertified frontier.
    certified_macro_frontier_key: RefCell<Option<MacroFrontKey>>,
    #[doc(hidden)]
    pub ready: ReadySelectedResolution<'store, 'input>,
    enumerated_mounts: OnceCell<Vec<SelectedResolutionOperationMount>>,
    has_inactive_rust_placements: OnceCell<bool>,
    rust_overlay_root_routes: OnceCell<Option<rust_reverse_rows::OverlayRootCoverage>>,
    rust_rename_root_routes: OnceCell<rust_reverse_rows::RenameRootCoverage>,
    /// The selected Go publication per (context, source role), read once per
    /// operation because it scans the publication's gap list.
    go_context_selections: RefCell<HashMap<(i64, String), Option<go_context::GoContextSelection>>>,
    /// Import bindings and selected import rows of the Go files this operation
    /// prepares, read one statement per batch of files and dropped with it.
    #[doc(hidden)]
    pub go_import_inputs: RefCell<go_named::GoImportInputCache>,
    /// Prepared Go file contexts admitted by point, graph, or forward-fallback
    /// demand. Values die with this selected operation.
    go_prepared_contexts: go_named::GoPreparedContextMemo,
    /// Provider cell deltas shared by Go preparation, closure and nested evaluation.
    go_context_registrations: RefCell<go_demand::GoContextRegistrationMemo>,
    /// Python module initialization orders, shared by the forward operations
    /// of this one operation.
    python_initializations: python_demand::PythonInitializationMemo,
    /// Declared receiver types demanded by this selected query. Keys include
    /// the exact anchor and staged selection; member names do not affect it.
    go_receiver_anchor_types_memo: RefCell<go_receiver_anchor::GoReceiverAnchorTypesMemo>,
    go_point_receiver_anchor_memo: RefCell<go_receiver_anchor::GoPointReceiverAnchorMemo>,
    go_point_receiver_anchor_stats: RefCell<Option<go_receiver_anchor::GoPointReceiverAnchorStats>>,
    /// The selected source role for one mounted Go file at one stage epoch.
    go_source_roles: RefCell<ExactReadMemo<go_named::GoSourceRoleReadKey, Option<String>>>,
    /// Completed file contexts for distinct inputs over this query's selection.
    jvm_file_contexts: RefCell<jvm_context::JvmFileContextMemo>,
    jvm_access_policies: RefCell<java_access::JvmAccessPolicyMemo>,
    jvm_context_preparations: jvm_context::JvmContextPreparationMemo,
    /// The inherited member-type knowledge this operation's JVM simple-type-
    /// name decisions read (#9546). Every decision memo lives in this
    /// operation, so it is bound to exactly this knowledge. None keeps the
    /// decision without inherited tiers.
    jvm_inherited_tier_knowledge: Option<inherited_member_walk::JvmInheritedKnowledge<'input>>,
    /// A JVM decision in this operation consumed inherited walk evidence.
    jvm_decision_consumed_walk: Cell<bool>,
    #[doc(hidden)]
    pub jvm_context_blueprints: file_context::ContextBlueprintMemo,
    /// Provider registrations shared by named contexts in this query only.
    jvm_context_registrations: RefCell<jvm_demand::JvmContextRegistrationMemo>,
    /// Visibility evidence for exact source pairs in this query's selection.
    jvm_source_access_memo: RefCell<unit_access::UnitAccessMemo>,
    /// Interned paths keep source-pair memo hits allocation-free.
    jvm_source_paths: RefCell<HashMap<String, usize>>,
    jvm_source_domains: jvm_context::JvmSourceDomainMemo,
    jvm_implicit_project_memo: jvm_context::JvmImplicitProjectMemo,
    jvm_implicit_project_contexts: jvm_context::JvmImplicitProjectContextMemo,
    /// Exact recipe rows requested in this query, independent of batch layout.
    file_context_reads: file_context::FileContextReadMemos,
    /// Full export reads for mounts demanded by this query, including evidence.
    jvm_root_exports_memo: RefCell<jvm_context::JvmRootExportMemo>,
    /// Exact import membership facts demanded by this operation.
    jvm_import_target_memo: RefCell<jvm_context::JvmImportTargetMemo>,
    jvm_named_import_target_memo: RefCell<jvm_context::JvmNamedImportTargetMemo>,
    jvm_import_uncertainty_memo: RefCell<jvm_context::JvmImportUncertaintyMemo>,
    /// Raw alias facts and generated names demanded by this query only.
    jvm_alias_rows_memo: RefCell<jvm_context::JvmAliasRowsMemo>,
    jvm_generated_lookup_memo: RefCell<jvm_context::JvmGeneratedLookupMemo>,
    jvm_package_member_memo: jvm_context::JvmPackageMemberMemo,
    jvm_package_indexes: RefCell<jvm_context::JvmPackageIndexMemo>,
    jvm_package_target_memo: RefCell<jvm_context::JvmPackageTargetMemo>,
    jvm_package_uncertainty_memo: RefCell<
        ExactReadMemo<jvm_context::JvmPackageTargetKey, Arc<[jvm_context::JvmImportTarget]>>,
    >,
    jvm_package_presence_memo: RefCell<jvm_context::JvmPackagePresenceMemo>,
    jvm_model_selection: std::cell::OnceCell<Option<(String, [u8; 32], bool)>>,
    jvm_acquisition_memo: RefCell<jvm_context::JvmAcquisitionMemo>,
    jvm_acquisition_obligations:
        RefCell<HashMap<SemanticId, crate::analyzer::resolution::QueryObligation>>,
    jvm_declared_type_memo: RefCell<jvm_context::JvmDeclaredTypeMemo>,
    jvm_declared_owner_memo: RefCell<jvm_context::JvmDeclaredOwnerMemo>,
    jvm_declaration_package_memo: RefCell<jvm_context::JvmDeclarationPackageMemo>,
    jvm_indexed_type_memo: RefCell<
        ExactReadMemo<
            crate::analyzer::resolution::ExternalOwnerIdentity,
            super::jvm_external_publication::JvmInventoryMemoValue<bool>,
        >,
    >,
    jvm_external_provider_ids: std::cell::OnceCell<Vec<String>>,
    jvm_on_demand_type_ranks: RefCell<ExactReadMemo<SemanticId, jvm_demand::JvmBindingPrecedence>>,
    /// Complete node/visibility reads for distinct selected JVM inputs.
    jvm_endpoint_memo: RefCell<jvm_context::JvmEndpointMemo>,
    import_token_memo: RefCell<imports::ImportTokenMemo>,
    jvm_visibility_memo: RefCell<jvm_context::JvmVisibilityMemo>,
    /// Repeated member continuations retain the full input and owner-found effect.
    jvm_member_import_memo: RefCell<jvm_context::JvmMemberImportMemo>,
    hierarchy_crosswalks: native_units::OperationHierarchyCrosswalks,
}

impl SelectedResolutionOperation<'_, '_> {
    pub(super) fn jvm_external_provider_ids(&self) -> Result<&[String]> {
        self.try_jvm_external_provider_ids()?
            .map_err(|_| StoreError::new("external inventory providers are not prepared"))
    }

    pub(super) fn try_jvm_external_provider_ids(
        &self,
    ) -> Result<
        std::result::Result<
            &[String],
            brokk_bifrost_resolution::operation::services::ExternalInventoryStop,
        >,
    > {
        if let Some(cached) = self.jvm_external_provider_ids.get() {
            return Ok(Ok(cached.as_slice()));
        }
        let providers = match self.ready.selected_jvm_external_providers()? {
            Ok(providers) => providers,
            Err(stop) => return Ok(Err(stop)),
        };
        Ok(Ok(self
            .jvm_external_provider_ids
            .get_or_init(|| providers)
            .as_slice()))
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct SelectedRawBaseReceiverProofCycleForTest {
    pub fill: crate::analyzer::resolution::fact_source::ReceiptUse<
        crate::analyzer::resolution::BaseReceiverContextObservation,
    >,
    pub hit: crate::analyzer::resolution::fact_source::ReceiptUse<
        crate::analyzer::resolution::BaseReceiverContextObservation,
    >,
    pub node_receipt: crate::analyzer::resolution::fact_source::SelectedReceiverProofReceipt,
    pub owner_node_receipt:
        Option<crate::analyzer::resolution::fact_source::SelectedReceiverProofReceipt>,
    pub head: Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer>,
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Debug)]
pub struct SelectedBaseReceiverContextProofCycleForTest {
    pub question: crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion,
    pub owner_application_question:
        crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion,
    pub fill: crate::analyzer::resolution::fact_source::ReceiptUse<
        crate::analyzer::resolution::BaseReceiverContextObservation,
    >,
    pub node_replay_usable: bool,
    pub node_replay_receipt: crate::analyzer::resolution::fact_source::SelectedReceiverProofReceipt,
    pub owner_application_node_replay_receipt:
        Option<crate::analyzer::resolution::fact_source::SelectedReceiverProofReceipt>,
    pub same_session_hit: crate::analyzer::resolution::fact_source::ReceiptUse<
        crate::analyzer::resolution::BaseReceiverContextObservation,
    >,
    pub head_replay_answer:
        Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer>,
    pub owner_application_head_replay_answer:
        Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer>,
}

#[cfg(any(test, feature = "test-support"))]
type SelectedBaseReceiverContextProofStateForTest = (
    crate::analyzer::resolution::fact_source::ReceiptUse<
        crate::analyzer::resolution::BaseReceiverContextObservation,
    >,
    Vec<[u8; 32]>,
    bool,
);

thread_local! {
    static OPEN_RUST_SELECTED_OPERATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static RETAINED_RUST_OPERATION_FRAMES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether a Rust selected operation is active on this thread. A route
/// question must borrow that selection rather than opening another one.
pub fn rust_selected_operation_active() -> bool {
    retained_rust_operation_frame_active()
        || OPEN_RUST_SELECTED_OPERATIONS.with(|open| open.get() != 0)
}

#[doc(hidden)]
pub fn retained_rust_operation_frame_active() -> bool {
    RETAINED_RUST_OPERATION_FRAMES.with(|depth| depth.get() != 0)
}

#[cfg(debug_assertions)]
thread_local! {
    static NESTED_RUST_SELECTED_OPERATION_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

thread_local! {
    static RUST_SELECTED_OPERATION_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Read and reset every Rust selected-operation opening on this thread,
/// nested or not.
#[cfg(any(test, feature = "test-support"))]
pub fn take_rust_selected_operation_opens_for_test() -> usize {
    RUST_SELECTED_OPERATION_OPENS.with(|count| count.replace(0))
}

/// Read and reset nested Rust selected-operation openings on this thread.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub fn take_nested_rust_selected_operation_opens_for_test() -> usize {
    NESTED_RUST_SELECTED_OPERATION_OPENS.with(|count| count.replace(0))
}

struct RustSelectedNestingGuard {
    rust: bool,
    active: bool,
    owner: std::thread::ThreadId,
    // The counter belongs to the owner's thread, including during unwinding.
    _thread: std::marker::PhantomData<Rc<()>>,
}

impl RustSelectedNestingGuard {
    fn new(rust: bool) -> Self {
        if rust {
            RUST_SELECTED_OPERATION_OPENS.with(|count| count.set(count.get() + 1));
            OPEN_RUST_SELECTED_OPERATIONS.with(|open| {
                let depth = open.get();
                // #9213: restore the global assertion after the remaining shared
                // resolution routes are threaded through their selected operation.
                #[cfg(debug_assertions)]
                if depth > 0 {
                    NESTED_RUST_SELECTED_OPERATION_OPENS.with(|count| count.set(count.get() + 1));
                }
                open.set(depth + 1);
            });
        }
        Self {
            rust,
            active: rust,
            owner: std::thread::current().id(),
            _thread: std::marker::PhantomData,
        }
    }

    fn deactivate(&mut self) {
        assert_eq!(self.owner, std::thread::current().id());
        if std::mem::take(&mut self.active) {
            OPEN_RUST_SELECTED_OPERATIONS.with(|open| {
                assert!(
                    open.get() > 0,
                    "selected Rust operation activation balances"
                );
                open.set(open.get() - 1);
            });
        }
    }
}

/// A Rust operation is lending its selection to an analyzer callback.
/// The callback may borrow that selection but cannot open an independent one.
#[doc(hidden)]
pub struct RetainedRustOperationFrame {
    _thread_bound: std::marker::PhantomData<Rc<()>>,
}

impl RetainedRustOperationFrame {
    /// Reserve the callback's operation before its first selected demand.
    #[doc(hidden)]
    pub fn enter() -> Self {
        RETAINED_RUST_OPERATION_FRAMES.with(|depth| depth.set(depth.get() + 1));
        Self {
            _thread_bound: std::marker::PhantomData,
        }
    }

    #[doc(hidden)]
    pub fn allows_deferred_open(&self) -> bool {
        RETAINED_RUST_OPERATION_FRAMES.with(|depth| depth.get() == 1)
            && OPEN_RUST_SELECTED_OPERATIONS.with(|depth| depth.get() == 0)
    }

    /// Open this callback's operation on demand while keeping the guard
    /// against unrelated direct opens active.
    #[doc(hidden)]
    pub fn open_deferred<'store, 'project, 'selection>(
        &self,
        store: &'store AnalyzerStore,
        input: SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOpenOutcome<'store, 'project>>
    where
        'store: 'project,
    {
        assert!(
            input
                .languages()
                .iter()
                .any(|language| language.storage_language() == "rust")
        );
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionOperationOpenOutcome::Cancelled);
        }
        if !self.allows_deferred_open() {
            return Ok(SelectedResolutionOperationOpenOutcome::Unavailable(
                SelectedResolutionUnavailable::NestedRustOperation,
            ));
        }
        store.prepare_and_open_selected_resolution_operation(input, cancellation)
    }
}

impl Drop for RetainedRustOperationFrame {
    fn drop(&mut self) {
        RETAINED_RUST_OPERATION_FRAMES.with(|depth| depth.set(depth.get() - 1));
    }
}

impl Drop for RustSelectedNestingGuard {
    fn drop(&mut self) {
        self.deactivate();
    }
}

impl<'store, 'input> SelectedResolutionOperation<'store, 'input> {
    /// A retained operation is active only while it lends its selection.
    /// Repeated calls on an already-released operation are idempotent.
    #[doc(hidden)]
    pub fn release_rust_operation_activity(&mut self) {
        assert!(self._rust_nesting_guard.rust);
        self._rust_nesting_guard.deactivate();
    }

    /// Prune accumulated per-call read/demand memos on a long-lived dormant
    /// operation once they exceed bounded high-water marks, while preserving
    /// the open SQLite inventory, prepared statements, and canonical identity
    /// numbering. Prevents unbounded per-thread heap growth across large
    /// interprocedural solves.
    #[doc(hidden)]
    pub fn prune_dormant_operation_memos(&mut self) {
        const DORMANT_DEMAND_ROOTS_CAP: usize = 256;
        const DORMANT_MEMO_ENTRIES_CAP: usize = 512;
        const DORMANT_MEMO_BYTES_CAP: usize = 2 * 1024 * 1024;
        self.ready
            .operation_demand_state
            .prune_if_over(DORMANT_DEMAND_ROOTS_CAP);
        self.ready
            .selected_read_cache
            .prune_if_over(DORMANT_MEMO_BYTES_CAP);
        if Rc::strong_count(&self.ready.operation_candidate_cache) == 1
            && self
                .ready
                .operation_candidate_cache
                .exceeds_bounds(DORMANT_MEMO_ENTRIES_CAP, DORMANT_MEMO_BYTES_CAP)
        {
            self.ready.operation_candidate_cache =
                Rc::new(UnconditionalCandidateCache::for_operation());
        }
        if Rc::strong_count(&self.ready.boundary_candidate_read_memo) == 1 {
            let over = {
                let memo = self.ready.boundary_candidate_read_memo.borrow();
                memo.len() > DORMANT_MEMO_ENTRIES_CAP
                    || memo.weighed_bytes() > DORMANT_MEMO_BYTES_CAP
            };
            if over {
                self.ready.boundary_candidate_read_memo = Rc::new(RefCell::default());
            }
        }
        if Rc::strong_count(&self.ready.point_read_memos) == 1 {
            let over = {
                let refs = self.ready.point_read_memos.reference_evidence.borrow();
                let candidates = self.ready.point_read_memos.candidate_paths.borrow();
                let imports = self.ready.point_read_memos.import_references.borrow();
                refs.len() + candidates.len() + imports.len() > DORMANT_MEMO_ENTRIES_CAP
                    || refs.weighed_bytes() + candidates.weighed_bytes() + imports.weighed_bytes()
                        > DORMANT_MEMO_BYTES_CAP
            };
            if over {
                self.ready.point_read_memos = Rc::new(SelectedPointReadMemos::default());
            }
        }
        if self.ready.root_import_inventories.get_mut().len() > DORMANT_MEMO_ENTRIES_CAP {
            *self.ready.root_import_inventories.get_mut() = Default::default();
        }
        if self.ready.persisted_gap_frontiers.get_mut().len() > DORMANT_MEMO_ENTRIES_CAP {
            *self.ready.persisted_gap_frontiers.get_mut() = Default::default();
        }
        if self.ready.unexpanded_item_macro_gaps.get_mut().len() > DORMANT_MEMO_ENTRIES_CAP {
            *self.ready.unexpanded_item_macro_gaps.get_mut() = Default::default();
        }
        if self.ready.public_diagnostic_sites.get_mut().len() > DORMANT_MEMO_ENTRIES_CAP {
            *self.ready.public_diagnostic_sites.get_mut() = Default::default();
        }
        if self.ready.obligation_site_ranges.get_mut().len() > DORMANT_MEMO_ENTRIES_CAP {
            *self.ready.obligation_site_ranges.get_mut() = Default::default();
        }
        if self.ready.inventory.macro_surface_equality.borrow().len() > DORMANT_DEMAND_ROOTS_CAP {
            let mut map = self.ready.inventory.macro_surface_equality.borrow_mut();
            map.clear();
            map.shrink_to_fit();
        }
    }

    #[doc(hidden)]
    pub fn enter_retained_rust_operation_frame(&self) -> RetainedRustOperationFrame {
        assert_eq!(self._rust_nesting_guard.owner, std::thread::current().id());
        assert!(
            self.captured_input
                .languages()
                .iter()
                .any(|language| language.storage_language() == "rust")
        );
        RetainedRustOperationFrame::enter()
    }

    /// A short-lived operation already owns its activation. Only a retained
    /// operation whose activity was released needs a frame guard around a
    /// borrowed read or resolution call.
    #[doc(hidden)]
    pub fn enter_retained_rust_operation_frame_if_released(
        &self,
    ) -> Option<RetainedRustOperationFrame> {
        assert_eq!(self._rust_nesting_guard.owner, std::thread::current().id());
        (self._rust_nesting_guard.rust && !self._rust_nesting_guard.active)
            .then(|| self.enter_retained_rust_operation_frame())
    }

    /// Roll back request-local Go products after shared memo admission rejects
    /// a fill. Immutable store-budget snapshots have their own completed
    /// capture and are independent of this request's discarded state.
    #[doc(hidden)]
    pub fn discard_go_request_derived_state(&mut self) {
        *self.go_context_selections.get_mut() = Default::default();
        *self.go_import_inputs.get_mut() = Default::default();
        self.go_prepared_contexts.clear();
        *self.go_context_registrations.get_mut() = Default::default();
        *self.go_receiver_anchor_types_memo.get_mut() = Default::default();
        *self.go_point_receiver_anchor_memo.get_mut() = Default::default();
        *self.go_point_receiver_anchor_stats.get_mut() = None;
        *self.go_source_roles.get_mut() = Default::default();
        *self.ready.go_publications.get_mut() = Default::default();
        *self.ready.go_publication_rechecks.get_mut() = Default::default();
        self.ready.go_base_profile.set(None);
        self.ready.go_active_package.set(None);
        *self.ready.go_definition_contexts.get_mut() = Default::default();
        *self.ready.go_package_inventory_complete.get_mut() = None;
        *self.ready.go_package_inventory_fragments.get_mut() = Default::default();
        self.ready
            .operation_demand_state
            .discard_completed_answers();
        self.ready.operation_candidate_cache =
            std::rc::Rc::new(UnconditionalCandidateCache::for_operation());
        *self.ready.graph_stage_candidate_cache.get_mut() = None;
        self.ready.boundary_candidate_read_memo = std::rc::Rc::new(RefCell::default());
        self.ready.point_read_memos = std::rc::Rc::default();
        self.ready.package_reference_read_memo = std::rc::Rc::new(RefCell::default());
        self.ready.definition_module_anchors.get_mut().clear();
        // Interned identity values and the selected input/mount inventory are
        // authority, not derived answers. Existing local results can still
        // refer to these stable identities while discarded memos rebuild.
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_request_derived_state_empty_for_test(&self) -> bool {
        self.go_context_selections.borrow().is_empty()
            && self.go_import_inputs.borrow().is_empty()
            && self.go_prepared_contexts.is_empty()
            && self.go_context_registrations.borrow().is_empty()
            && self.go_receiver_anchor_types_memo.borrow().is_empty()
            && self.go_point_receiver_anchor_memo.borrow().is_empty()
            && self.go_point_receiver_anchor_stats.borrow().is_none()
            && self.go_source_roles.borrow().is_empty()
            && self.ready.go_publications.borrow().is_empty()
            && self.ready.go_publication_rechecks.borrow().is_empty()
            && self.ready.go_base_profile.get().is_none()
            && self.ready.go_active_package.get().is_none()
            && self.ready.go_definition_contexts.borrow().is_empty()
            && self.ready.go_package_inventory_complete.borrow().is_none()
            && self
                .ready
                .go_package_inventory_fragments
                .borrow()
                .is_empty()
            && self.ready.operation_demand_state.completed_answers_empty()
            && self.ready.operation_candidate_cache.is_empty_for_test()
            && self.ready.boundary_candidate_read_memo.borrow().is_empty()
            && self.ready.point_read_memos.is_empty_for_test()
            && self.ready.graph_stage_candidate_cache.borrow().is_none()
            && self.ready.package_reference_read_memo.borrow().is_empty()
            && self.ready.definition_module_anchors.borrow().is_empty()
    }

    /// Install read attribution for invocation lookups on a Rust operation.
    /// The wrapper borrows the analyzer; it retains no ledger or source rows.
    pub fn with_rust_macro_invocation_services(
        mut self,
        services: Box<dyn SelectedAnalyzerServices + 'input>,
    ) -> Self {
        assert!(self.ready.rust_macro_invocation_services.is_none());
        let services: Arc<dyn SelectedAnalyzerServices> = services.into();
        self.captured_input
            .set_rust_macro_invocation_services(services.clone());
        self.ready.rust_macro_invocation_services = Some(services);
        // Opaque selected-read receipts belong to the previous recorder.
        // Recompute them under the newly installed attribution owner.
        self.ready.selected_read_cache = Rc::default();
        self
    }

    /// Install the engine's read attribution for reusable Rust frontier work.
    pub fn with_macro_frontier_reads(
        mut self,
        reads: Box<dyn SelectedMacroFrontierReads + 'input>,
    ) -> Self {
        self.macro_frontier_reads = Some(reads.into());
        self
    }

    /// Let this operation's parallel workers use its receipt channel. Only an
    /// operation whose workers confirm independent whole-blob partitions opts
    /// in; other worker pools keep opening operations without one.
    #[doc(hidden)]
    pub fn share_macro_frontier_reads_with_workers(&mut self) {
        let reads = self
            .macro_frontier_reads
            .clone()
            .expect("workers share a channel the operation already holds");
        self.captured_input.set_macro_frontier_reads(reads);
    }

    /// Report the downstream consumer for legacy would-drop diagnostics.
    /// The builder's certificate controls retention independently. A semantic
    /// incomplete answer alone is not a failed operation.
    pub fn observe_macro_retention_result(&self, complete: bool) {
        let retention = &self.ready.macro_retention;
        retention.set(match (retention.get(), complete) {
            (MacroRetention::Invalidated, _) | (_, false) => MacroRetention::Invalidated,
            (MacroRetention::Pending | MacroRetention::Completed, true) => {
                MacroRetention::Completed
            }
        });
    }

    /// Typed missing/incomplete answers and unsupported caller profiles count as
    /// answered consumers. Err, non-Complete bounded results, and operation
    /// variants Unavailable, Stale and Cancelled count as failed consumers.
    fn observe_typed_macro_retention_result(
        &self,
        result: &Result<
            BoundedResolution<SelectedRustCallerReferenceOutcome<SelectedRustTypeProjection>>,
        >,
    ) {
        self.observe_macro_retention_result(matches!(
            result,
            Ok(BoundedResolution::Complete {
                value: SelectedRustCallerReferenceOutcome::UnsupportedCallerProfile
                    | SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Native(_)
                    ),
                ..
            })
        ));
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn derive_helper_decisions_enabled_for_test(&self) -> bool {
        self.ready
            .inventory
            .derive_helper_decisions_enabled_for_test()
    }
    /// Attach the batch's pure persisted reads before doing point work.
    pub fn with_point_read_memos(mut self, memos: std::rc::Rc<SelectedPointReadMemos>) -> Self {
        self.ready.point_read_memos = memos;
        self
    }

    /// Replay the exact selected source question without invoking resolution.
    #[doc(hidden)]
    pub fn read_selected_receiver_proof(
        &self,
        question: &crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion,
        cancellation: &CancellationToken,
    ) -> Result<Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer>> {
        self.ready
            .read_selected_receiver_proof(question, cancellation)
    }

    /// Exercise a real selected base-reference fill, same-session receipt hit,
    /// and canonical head replay. This is test support only; it uses the
    /// operation's ordinary selected source readers and read ledger.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn base_receiver_context_proof_cycle_for_test(
        &self,
        locator: &crate::analyzer::resolution::SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<Option<SelectedBaseReceiverContextProofCycleForTest>> {
        let lexical = self.ready.lexical_source();
        let LocatedSemantic::Found(reference) =
            self.ready.lookup_locator(&lexical, locator, cancellation)?
        else {
            return Ok(None);
        };
        let typed = self.ready.typed_source();
        let Some(question) =
            typed.selected_base_receiver_context_question(reference, cancellation)?
        else {
            return Ok(None);
        };
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        let fill = session.consume_base_receiver_context_proof_with_receipt(reference)?;
        let Some(application) = fill.observation.owner_application else {
            return Ok(None);
        };
        let (node_replay_receipt, owner_application_node_replay_receipt, node_replay_usable) =
            session.replay_receiver_proof_node_with_usability_for_test(
                question.canonical_digest().as_bytes(),
            )?;
        let Some(owner_application_question) =
            typed.selected_receiver_proof_question(application, None, cancellation)?
        else {
            return Ok(None);
        };
        let same_session_hit =
            session.consume_base_receiver_context_proof_with_receipt(reference)?;
        drop(session);
        let head_replay_answer = self
            .ready
            .read_selected_receiver_proof(&question, cancellation)?;
        let owner_application_head_replay_answer = self
            .ready
            .read_selected_receiver_proof(&owner_application_question, cancellation)?;
        Ok(Some(SelectedBaseReceiverContextProofCycleForTest {
            question,
            owner_application_question,
            fill,
            node_replay_usable,
            node_replay_receipt,
            owner_application_node_replay_receipt,
            same_session_hit,
            head_replay_answer,
            owner_application_head_replay_answer,
        }))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn raw_base_receiver_proof_cycle_for_test(
        &self,
        locator: &crate::analyzer::resolution::SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<Option<SelectedRawBaseReceiverProofCycleForTest>> {
        let lexical = self.ready.lexical_source();
        let LocatedSemantic::Found(reference) =
            self.ready.lookup_locator(&lexical, locator, cancellation)?
        else {
            return Ok(None);
        };
        let typed = self.ready.typed_source();
        let Some(question) =
            typed.selected_base_receiver_context_question(reference, cancellation)?
        else {
            return Ok(None);
        };
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        let fill = session.consume_base_receiver_context_proof_with_receipt(reference)?;
        let (node_receipt, owner_node_receipt) =
            session.replay_receiver_proof_node_for_test(question.canonical_digest().as_bytes())?;
        let hit = session.consume_base_receiver_context_proof_with_receipt(reference)?;
        drop(session);
        let head = self
            .ready
            .read_selected_receiver_proof(&question, cancellation)?;
        Ok(Some(SelectedRawBaseReceiverProofCycleForTest {
            fill,
            hit,
            node_receipt,
            owner_node_receipt,
            head,
        }))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn owner_application_seed_cycle_for_test(
        &self,
        application: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<[Vec<crate::analyzer::resolution::ConditionalTypeSeedRead>; 2]> {
        let lexical = self.ready.lexical_source();
        let typed = self.ready.typed_source();
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        session.owner_seed_cycle_for_test(application)
    }

    /// Read the normal base context through the query's selected source,
    /// including stopped and cancelled outcomes, for negative controls.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_owner_application_clean_reuse_for_test<R>(
        &self,
        locator: &crate::analyzer::resolution::SelectedSemanticLocator,
        application: SemanticId,
        cancellation: &CancellationToken,
        exercise: impl FnOnce(
            &mut dyn FnMut()
                -> Result<Option<Vec<crate::analyzer::resolution::ResolutionSlotValue>>>,
        ) -> R,
    ) -> Result<R> {
        let lexical = self.ready.lexical_source();
        let LocatedSemantic::Found(reference) =
            self.ready.lookup_locator(&lexical, locator, cancellation)?
        else {
            panic!("normal receiver reference selected");
        };
        let typed = self.ready.typed_source();
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        session.with_clean_owner_reuse_for_test(reference, application, exercise)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_base_receiver_hit_for_test<R>(
        &self,
        locator: &crate::analyzer::resolution::SelectedSemanticLocator,
        cancellation: &CancellationToken,
        exercise: impl FnOnce(
            &mut dyn FnMut() -> Result<
                crate::analyzer::resolution::fact_source::ReceiptUse<
                    crate::analyzer::resolution::BaseReceiverContextObservation,
                >,
            >,
        ) -> R,
    ) -> Result<R> {
        let lexical = self.ready.lexical_source();
        let LocatedSemantic::Found(reference) =
            self.ready.lookup_locator(&lexical, locator, cancellation)?
        else {
            panic!("normal Base reference selected");
        };
        let typed = self.ready.typed_source();
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        let fill = session.consume_base_receiver_context_proof_with_receipt(reference)?;
        assert!(fill.usable_receipt.is_some(), "normal initial Base receipt");
        Ok(exercise(&mut || {
            session.consume_base_receiver_context_proof_with_receipt(reference)
        }))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn read_base_receiver_context_for_test(
        &self,
        locator: &crate::analyzer::resolution::SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<
            crate::analyzer::resolution::fact_source::ReceiptUse<
                crate::analyzer::resolution::BaseReceiverContextObservation,
            >,
        >,
    > {
        let lexical = self.ready.lexical_source();
        let LocatedSemantic::Found(reference) =
            self.ready.lookup_locator(&lexical, locator, cancellation)?
        else {
            return Ok(None);
        };
        self.read_base_receiver_context_reference_for_test(reference, cancellation)
            .map(Some)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn admit_base_receiver_for_test(
        &self,
        locator: &crate::analyzer::resolution::SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<
            std::result::Result<
                crate::analyzer::resolution::DeferredBaseReceiverRequest,
                crate::analyzer::resolution::BaseReceiverRejection,
            >,
        >,
    > {
        let lexical = self.ready.lexical_source();
        let LocatedSemantic::Found(reference) =
            self.ready.lookup_locator(&lexical, locator, cancellation)?
        else {
            return Ok(None);
        };
        let typed = self.ready.typed_source();
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        crate::analyzer::resolution::admit_base_receiver_for_test(&mut session, reference).map(Some)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn read_base_receiver_context_with_state_for_test(
        &self,
        locator: &crate::analyzer::resolution::SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<Option<SelectedBaseReceiverContextProofStateForTest>> {
        let lexical = self.ready.lexical_source();
        let LocatedSemantic::Found(reference) =
            self.ready.lookup_locator(&lexical, locator, cancellation)?
        else {
            return Ok(None);
        };
        let typed = self.ready.typed_source();
        let Some(question) =
            typed.selected_base_receiver_context_question(reference, cancellation)?
        else {
            return Ok(None);
        };
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        let proof = session.consume_base_receiver_context_proof_with_receipt(reference)?;
        Ok(Some((
            proof,
            session.pending_receiver_proof_nodes_for_test(),
            session.receiver_proof_memo_retained_for_test(&question),
        )))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn replay_base_receiver_context_after_question_change_for_test(
        &self,
        locator: &crate::analyzer::resolution::SelectedSemanticLocator,
        replacement_locator: &crate::analyzer::resolution::SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<Option<SelectedBaseReceiverContextProofStateForTest>> {
        let lexical = self.ready.lexical_source();
        let LocatedSemantic::Found(reference) =
            self.ready.lookup_locator(&lexical, locator, cancellation)?
        else {
            return Ok(None);
        };
        let LocatedSemantic::Found(replacement_reference) =
            self.ready
                .lookup_locator(&lexical, replacement_locator, cancellation)?
        else {
            return Ok(None);
        };
        let typed = self.ready.typed_source();
        let Some(replacement) =
            typed.selected_base_receiver_context_question(replacement_reference, cancellation)?
        else {
            return Ok(None);
        };
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        Ok(Some(session.replay_base_after_question_change_for_test(
            reference,
            replacement,
        )?))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn read_base_receiver_context_reference_for_test(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<
        crate::analyzer::resolution::fact_source::ReceiptUse<
            crate::analyzer::resolution::BaseReceiverContextObservation,
        >,
    > {
        let typed = self.ready.typed_source();
        let lexical = self.ready.lexical_source();
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        session.consume_base_receiver_context_proof_with_receipt(reference)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn read_base_receiver_context_with_unestablished_routes_for_test(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<
        crate::analyzer::resolution::fact_source::ReceiptUse<
            crate::analyzer::resolution::BaseReceiverContextObservation,
        >,
    > {
        let typed = self.ready.typed_source();
        let lexical = self.ready.lexical_source();
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        session.consume_base_receiver_context_with_unestablished_routes_for_test(reference)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn read_base_receiver_context_without_owner_application_for_test(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<
        crate::analyzer::resolution::fact_source::ReceiptUse<
            crate::analyzer::resolution::BaseReceiverContextObservation,
        >,
    > {
        let typed = self.ready.typed_source();
        let lexical = self.ready.lexical_source();
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        session.consume_base_receiver_context_without_owner_application_for_test(reference)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn read_base_receiver_context_without_frontier_for_test(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<
        crate::analyzer::resolution::fact_source::ReceiptUse<
            crate::analyzer::resolution::BaseReceiverContextObservation,
        >,
    > {
        let typed = self.ready.typed_source();
        let lexical = self.ready.lexical_source();
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        session.consume_base_receiver_context_without_frontier_for_test(reference)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn replay_base_receiver_context_node_after_owner_change_for_test(
        &self,
        locator: &crate::analyzer::resolution::SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<(
            crate::analyzer::resolution::fact_source::SelectedReceiverProofReceipt,
            Option<crate::analyzer::resolution::fact_source::SelectedReceiverProofReceipt>,
        )>,
    > {
        let lexical = self.ready.lexical_source();
        let LocatedSemantic::Found(reference) =
            self.ready.lookup_locator(&lexical, locator, cancellation)?
        else {
            return Ok(None);
        };
        let typed = self.ready.typed_source();
        let Some(question) =
            typed.selected_base_receiver_context_question(reference, cancellation)?
        else {
            return Ok(None);
        };
        let mut session = crate::analyzer::resolution::FactReadSession::from_split_sources(
            &lexical,
            &typed,
            cancellation,
        );
        let fill = session.consume_base_receiver_context_proof_with_receipt(reference)?;
        if fill.observation.owner_application.is_none() {
            return Ok(None);
        }
        Ok(Some(
            session.replay_receiver_proof_node_after_owner_change_for_test(
                question.canonical_digest().as_bytes(),
            )?,
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn read_selected_receiver_proofs_after_transfer_batch_for_test(
        &self,
        questions: &[crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion],
        cancellation: &CancellationToken,
    ) -> Result<Vec<Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer>>>
    {
        self.ready
            .read_selected_receiver_proofs_after_transfer_batch_for_test(questions, cancellation)
    }

    #[doc(hidden)]
    pub fn worker_input(&self) -> &CapturedSelectedResolutionInput<'input> {
        &self.captured_input
    }

    #[doc(hidden)]
    pub fn worker_store(&self) -> &'store AnalyzerStore {
        self.ready.store
    }

    pub(crate) fn identity_content_digest(
        &self,
        key: crate::analyzer::resolution::ResolutionIdentityDigestKey,
        cancellation: &CancellationToken,
    ) -> Result<[u8; 32]> {
        self.ready.identity_content_digest(key, cancellation)
    }

    pub(crate) fn worker_shared_names(&self) -> super::resolution::StoreSharedNames<'_> {
        self.ready.shared_names()
    }

    pub(crate) fn worker_context_identities(
        &self,
    ) -> &crate::analyzer::resolution::SelectedContextIdentities {
        &self.ready.context_identities
    }

    pub(crate) fn worker_demand_state(&self) -> &crate::analyzer::resolution::SelectedDemandState {
        &self.ready.operation_demand_state
    }

    pub(crate) fn finish_worker_answer<T>(
        mut self,
        answer: T,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<T>> {
        self.ready
            .finish(answer, &ResolutionCompletion::Complete, cancellation)
    }
}

#[allow(clippy::large_enum_variant)]
#[doc(hidden)]
pub enum SelectedRustContextOutcome {
    Ready(SelectedResolutionContextSet),
    Cancelled,
}

#[derive(Clone, Debug)]
pub(crate) struct SelectedRustImportBridge {
    source_file: std::path::PathBuf,
    source_import_ordinal: usize,
    target_file: std::path::PathBuf,
    target_name: String,
    namespace: ResolutionNamespace,
}

impl SelectedRustImportBridge {
    pub(crate) fn source_file(&self) -> &std::path::Path {
        &self.source_file
    }

    pub(crate) fn target_file(&self) -> &std::path::Path {
        &self.target_file
    }

    pub(crate) const fn source_import_ordinal(&self) -> usize {
        self.source_import_ordinal
    }

    pub(crate) fn target_name(&self) -> &str {
        &self.target_name
    }

    pub(crate) const fn namespace(&self) -> ResolutionNamespace {
        self.namespace
    }
}

struct SelectedRustRouteInventory<'a> {
    identity: &'a [u8],
    target_memberships: &'a BTreeSet<RustSelectedTargetMembership>,
    dependency_edges: &'a [RustSelectedDependencyEdge],
    root_routes: &'a [RustSelectedRootRoute],
    gaps: &'a BTreeSet<RustSelectedContextGap>,
}

impl<'a> SelectedRustRouteInventory<'a> {
    fn from_context(context: &'a RustSelectedContext) -> Self {
        Self {
            identity: context.identity.as_bytes(),
            target_memberships: &context.target_memberships,
            dependency_edges: &context.dependency_edges,
            root_routes: &context.root_routes,
            gaps: &context.gaps,
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum SelectedRustCallerContextOutcome {
    Ready(SelectedResolutionContextSet),
    Unavailable,
    Cancelled,
}

/// The same answer for several sites of one caller, in request order.
pub(crate) enum SelectedRustCallerReferencesOutcome<T = ()> {
    Operation(SelectedResolutionOperationOutcome<LocatedRustReferenceAnswers<T>>),
    UnsupportedCallerProfile,
}

impl<T> SelectedRustCallerReferencesOutcome<T> {
    /// Take the single site's answer out of a one-site request.
    fn into_single(self) -> SelectedRustCallerReferenceOutcome<T> {
        let outcome = match self {
            Self::Operation(outcome) => outcome,
            Self::UnsupportedCallerProfile => {
                return SelectedRustCallerReferenceOutcome::UnsupportedCallerProfile;
            }
        };
        SelectedRustCallerReferenceOutcome::Operation(match outcome {
            SelectedResolutionOperationOutcome::Native(mut located) => {
                assert_eq!(
                    located.len(),
                    1,
                    "a one-site caller request answers exactly one site"
                );
                SelectedResolutionOperationOutcome::Native(located.remove(0))
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                SelectedResolutionOperationOutcome::Unavailable(reason)
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                SelectedResolutionOperationOutcome::Stale(reason)
            }
            SelectedResolutionOperationOutcome::Cancelled(completion) => {
                SelectedResolutionOperationOutcome::Cancelled(completion)
            }
        })
    }
}

fn finish_caller_reference_bounded<T>(
    session: &ResolutionSession,
    outcome: SelectedRustCallerReferenceOutcome<T>,
) -> BoundedResolution<SelectedRustCallerReferenceOutcome<T>> {
    if matches!(
        outcome,
        SelectedRustCallerReferenceOutcome::Operation(SelectedResolutionOperationOutcome::Stale(_))
    ) {
        return BoundedResolution::Complete {
            value: outcome,
            work: session.finish(()).work(),
        };
    }
    session.finish(outcome)
}

fn repeat_bounded_resolution<T>(
    count: usize,
    terminal: BoundedResolution<()>,
    mut value: impl FnMut() -> T,
) -> Vec<BoundedResolution<T>> {
    match terminal {
        BoundedResolution::Complete { work, .. } => (0..count)
            .map(|_| BoundedResolution::Complete {
                value: value(),
                work,
            })
            .collect(),
        BoundedResolution::Exceeded { limit, work } => (0..count)
            .map(|_| BoundedResolution::Exceeded { limit, work })
            .collect(),
        BoundedResolution::Unavailable { reason, work } => (0..count)
            .map(|_| BoundedResolution::Unavailable { reason, work })
            .collect(),
        BoundedResolution::Cancelled { work } => (0..count)
            .map(|_| BoundedResolution::Cancelled { work })
            .collect(),
    }
}

#[doc(hidden)]
pub enum SelectedRustDefinitionProjection {
    Complete(Vec<CodeUnit>),
    Unavailable,
    Cancelled,
}

/// Certify only a selected target file whose exact content identity is known.
pub fn unprojected_definition_reason(
    mounts: SelectedMountTable<'_, '_>,
    path: &str,
) -> Result<super::resolution_selection::MissingDefinitionReason> {
    use super::resolution_selection::MissingDefinitionReason;
    Ok(match mounts.blob_oid_for_path("rust", path)? {
        Some(target_oid) => MissingDefinitionReason::UnprojectedDefinition {
            target_files: vec![(path.to_owned(), target_oid)],
        },
        None => MissingDefinitionReason::UncertifiedDefinition,
    })
}

#[doc(hidden)]
pub fn unprojected_rows_reason(
    mounts: SelectedMountTable<'_, '_>,
    rows: &[(SemanticId, SelectedRustSourceDefinition)],
) -> Result<super::resolution_selection::MissingDefinitionReason> {
    use super::resolution_selection::MissingDefinitionReason;
    if !rows.is_empty()
        && rows
            .iter()
            .all(|(_, row)| matches!(row, SelectedRustSourceDefinition::UniverseEntry))
    {
        return Ok(MissingDefinitionReason::UniverseDefinition);
    }
    let mut target_files = BTreeMap::new();
    for (_, row) in rows {
        if let SelectedRustSourceDefinition::WithoutUnit { source_file, .. } = row {
            let path = crate::path_utils::rel_path_string(source_file);
            let Some(oid) = mounts.blob_oid_for_path("rust", &path)? else {
                return Ok(MissingDefinitionReason::UncertifiedDefinition);
            };
            target_files.insert(path, oid);
        }
    }
    Ok(if target_files.is_empty() {
        MissingDefinitionReason::UncertifiedDefinition
    } else {
        MissingDefinitionReason::UnprojectedDefinition {
            target_files: target_files.into_iter().collect(),
        }
    })
}

#[doc(hidden)]
pub enum SelectedRustDefinitionSemanticMapOutcome {
    Ready(HashMap<CodeUnit, SemanticId>),
    Unavailable,
    Cancelled,
}

/// Whether a Rust reference that reached a block-local item is decided.
///
/// A Rust item declared inside a block has no parser unit, and the producer
/// says so with an `UnsupportedScopeOrBinder` gap on the declaration
/// (`brokk_bifrost_rust::resolution`, `lower_item_declaration`). That reason
/// is load-bearing for the whole-workspace graph, whose domain such a
/// declaration is genuinely outside of, so it stays where it is: removing it
/// made `native_rust_graph_projects_block_local_struct_fields_without_refusing`
/// claim a complete projection it does not have.
///
/// A reference answer hears the same reason, but it also holds the
/// out-of-graph lexical declaration the reference resolved to, published for
/// exactly this purpose on 2026-09-11 by `b3836b21f`. There the question the
/// reason asks has an answer: the reference names that block-local item and
/// nothing else. Repeating it as `incomplete` denied the definition the answer
/// was already carrying at a point request, and at a reverse request it left
/// every workspace target that shares the item's name unable to prove its
/// inventory.
///
/// The discharge is deliberately narrow. It needs the block-local lexical
/// declaration to be the whole answer -- one lexical definition of that kind
/// and no projected workspace definition beside it -- and every reason to be
/// an `UnsupportedSemantic`, which is the shape the producer's gap takes. An
/// answer that also reached a workspace definition, or that carries a
/// boundary or any other reason kind, keeps its incompleteness.
#[doc(hidden)]
pub use brokk_bifrost_resolution::operation::rust::rust_block_local_binding_is_decided;

/// The vocabularies a point route publishes one projected Rust definition
/// batch as.
struct SelectedRustDefinitionVocabularies {
    /// The distinct parser units the batch's targets project to. Two targets
    /// can name one unit -- `pub fn value` twice in one `impl`, or one item
    /// declared under two `cfg`s -- and that is one definition here, because
    /// this vocabulary is a set of `CodeUnit`s and nothing else.
    units: Vec<CodeUnit>,
    sites: Vec<(CodeUnit, Option<Range>)>,
    lexical: Vec<LexicalDefinition>,
    /// The name each target is published under, in projection order. This one
    /// keeps a row per target, so a caller can still see how many targets one
    /// unit collapsed.
    names: Vec<(SemanticId, String)>,
}

/// Split one projected Rust definition batch into those vocabularies.
///
/// A target the parser published no `CodeUnit` and no lexical binder for has
/// no name to publish and no row in either vocabulary, exactly as
/// [`SelectedRustSourceDefinition::WithoutUnit`] documents: the resolver
/// resolved, and the projection target simply does not exist in the `CodeUnit`
/// model. It degrades itself, not its batch, so the batch keeps every sibling
/// target that does project.
///
/// `None` reports a batch in which no target projected at all. Every caller
/// answers that with `MissingDefinitionUnit`, which is the unavailability
/// those routes already publish for a resolved target with no nominal unit.
fn split_projected_rust_definitions(
    rows: Vec<(SemanticId, SelectedRustSourceDefinition)>,
) -> Option<SelectedRustDefinitionVocabularies> {
    let requested = rows.len();
    let mut units = Vec::new();
    let mut sites = Vec::new();
    let mut lexical = Vec::new();
    let mut names = Vec::with_capacity(requested);
    for (semantic, definition) in rows {
        match definition {
            SelectedRustSourceDefinition::Unit(unit, range) => {
                sites.push((unit.clone(), range));
                names.push((semantic, unit.fq_name()));
                if !units.contains(&unit) {
                    units.push(unit);
                }
            }
            SelectedRustSourceDefinition::Lexical(definition) => {
                names.push((semantic, definition.identifier.clone()));
                lexical.push(definition);
            }
            SelectedRustSourceDefinition::WithoutUnit { .. } => {}
            SelectedRustSourceDefinition::UniverseEntry => {}
        }
    }
    if requested > 0 && names.is_empty() {
        return None;
    }
    Some(SelectedRustDefinitionVocabularies {
        units,
        sites,
        lexical,
        names,
    })
}

impl<'store> SelectedResolutionOperation<'store, '_> {
    #[doc(hidden)]
    pub fn go_point_candidate_read_stats(&self) -> Option<(usize, usize)> {
        Some(self.ready.operation_candidate_cache.offered_row_stats())
    }

    #[doc(hidden)]
    pub fn mounts(&self) -> Result<&[SelectedResolutionOperationMount]> {
        if self.enumerated_mounts.get().is_none() {
            assert!(
                self.enumerated_mounts
                    .set(self.mount_table().mounts()?)
                    .is_ok()
            );
        }
        Ok(self
            .enumerated_mounts
            .get()
            .expect("explicit operation enumeration initialized"))
    }

    /// This operation's mount table, with the three readers every mount
    /// question goes through.
    #[doc(hidden)]
    pub fn mount_table(&self) -> SelectedMountTable<'_, 'store> {
        SelectedMountTable {
            inventory: &self.ready.inventory,
            services: self
                .ready
                .rust_macro_invocation_services
                .as_deref()
                .or(self.ready.analyzer),
            refusal: self.ready.read_reuse,
            recorded_cache: Some(&self.ready.selected_read_cache),
        }
    }

    /// Bind the selected Go publication before any local fast path can answer.
    #[doc(hidden)]
    pub fn bind_go_context_publication(&self, publication: super::GoContextIdentity) {
        self.ready.bind_go_context_publication(publication);
    }

    /// Identities used by this request, for a projection that must release
    /// its selected connection before its final authority check.
    #[doc(hidden)]
    pub fn bound_go_context_publications(&self) -> Vec<super::GoContextIdentity> {
        self.ready
            .go_publications
            .borrow()
            .values()
            .cloned()
            .collect()
    }

    /// Revalidate the selection and authorize `value` as this operation's
    /// result.
    ///
    /// A root-less Rust graph build stages one crate at a time and combines
    /// their summaries, so the revalidation that used to end a single staging
    /// call belongs to the caller that owns the whole result.
    #[doc(hidden)]
    pub fn finish_native<T>(
        &mut self,
        value: T,
        completion: &ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<T>> {
        self.ready.finish(value, completion, cancellation)
    }

    /// The context set that carries none of this operation's own relations.
    #[doc(hidden)]
    pub fn empty_contexts(
        &self,
        reverse_inventory_completion: &ResolutionCompletion,
    ) -> Result<SelectedResolutionContextSet> {
        empty_contexts_for(
            self.mount_table(),
            reverse_inventory_completion,
            &selected_mount_lookup(self.mount_table()),
            self.ready.context_identities.clone(),
        )
    }

    #[doc(hidden)]
    pub fn project_rust_definitions(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustDefinitionProjection> {
        project_rust_definitions(
            &self.ready,
            self.mount_table(),
            definitions,
            cancellation,
            &ResolutionSession::unbounded(),
        )
    }

    #[doc(hidden)]
    pub fn rust_definition_mount_for_target(
        &self,
        target: &CodeUnit,
    ) -> Result<Option<SelectedResolutionMountOrdinal>> {
        if target.source().root() != self.ready.project.root() {
            return Ok(None);
        }
        let relative_path = crate::path_utils::rel_path_string(target.source());
        // One path under one storage language is one mount: the selection
        // declares that key UNIQUE, so there is nothing to disambiguate here.
        let Some(mount) = self.mount_table().mount_for_path("rust", &relative_path)? else {
            return Ok(None);
        };
        assert_eq!(mount.semantic_language(), Language::Rust);
        Ok(Some(mount.ordinal()))
    }

    #[doc(hidden)]
    pub fn selected_rust_definition_semantics_for_mount(
        &self,
        mount_ordinal: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustDefinitionSemanticMapOutcome> {
        let mount = self.mount_table().mount_by_ordinal(mount_ordinal)?;
        assert_eq!(mount.storage_language(), "rust");
        assert_eq!(mount.semantic_language(), Language::Rust);
        let rows = match self
            .ready
            .inventory
            .selected_definition_semantics_for_mount(mount_ordinal, cancellation)?
        {
            SelectedDefinitionSemanticReadOutcome::Ready(rows) => rows,
            SelectedDefinitionSemanticReadOutcome::Unavailable => {
                self.ready.refuse_selected_read_reuse();
                return Ok(SelectedRustDefinitionSemanticMapOutcome::Unavailable);
            }
            SelectedDefinitionSemanticReadOutcome::Cancelled => {
                return Ok(SelectedRustDefinitionSemanticMapOutcome::Cancelled);
            }
        };
        let mut definitions = HashMap::with_capacity_and_hasher(rows.len(), Default::default());
        let units = RustMountUnits::new(&self.ready, &mount)?;
        for (local_key, row) in rows {
            if cancellation.is_cancelled() {
                return Ok(SelectedRustDefinitionSemanticMapOutcome::Cancelled);
            }
            // The row carries the semantic's storage-local key, which is its
            // catalog position, which is the bottom half of its runtime id. So
            // this still reads no rebaser and writes none -- registering every
            // definition semantic of every mount a reverse frontier opens is
            // how the rebaser used to reach 120,498 entries on tract -- and it
            // no longer has to recompute a digest to get there.
            let semantic = SemanticId::local(
                mount.fragment().ordinal(),
                u32::try_from(local_key.get()).expect("a catalog position fits u32"),
            );
            let unit = units.unit(&row)?;
            if definitions.insert(unit.clone(), semantic).is_some() {
                return Err(StoreError::new(format!(
                    "selected persisted Rust mount maps one parser unit to multiple definition semantics: {unit:?}"
                )));
            }
        }
        if cancellation.is_cancelled() {
            Ok(SelectedRustDefinitionSemanticMapOutcome::Cancelled)
        } else {
            Ok(SelectedRustDefinitionSemanticMapOutcome::Ready(definitions))
        }
    }

    /// Locate the native definition semantic crosswalked to one current Rust
    /// parser unit.
    ///
    /// This is the target-side counterpart of a source-site locator. Read the
    /// exact selected blob's crosswalk before comparing hydrated structured
    /// `CodeUnit` identity, including published replacement content.
    #[doc(hidden)]
    pub fn locate_rust_definition(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustDefinitionSemanticOutcome> {
        let target = target.physical_unit();
        if cancellation.is_cancelled() {
            return Ok(SelectedRustDefinitionSemanticOutcome::Cancelled);
        }
        let Some(mount_ordinal) = self.rust_definition_mount_for_target(target)? else {
            return Ok(SelectedRustDefinitionSemanticOutcome::Missing);
        };
        let mount = self.mount_table().mount_by_ordinal(mount_ordinal)?;

        let rows = match self
            .ready
            .inventory
            .selected_definition_semantics_for_mount(mount_ordinal, cancellation)?
        {
            SelectedDefinitionSemanticReadOutcome::Ready(rows) => rows,
            SelectedDefinitionSemanticReadOutcome::Unavailable => {
                self.ready.refuse_selected_read_reuse();
                return Ok(SelectedRustDefinitionSemanticOutcome::Unavailable);
            }
            SelectedDefinitionSemanticReadOutcome::Cancelled => {
                return Ok(SelectedRustDefinitionSemanticOutcome::Cancelled);
            }
        };
        let units = RustMountUnits::new(&self.ready, &mount)?;
        match match_selected_definition(&mount, target, &rows, cancellation, |row| units.unit(row))?
        {
            std::ops::ControlFlow::Break(()) => {
                Ok(SelectedRustDefinitionSemanticOutcome::Cancelled)
            }
            std::ops::ControlFlow::Continue(found) => Ok(found.map_or(
                SelectedRustDefinitionSemanticOutcome::Missing,
                SelectedRustDefinitionSemanticOutcome::Found,
            )),
        }
    }

    /// Whether every unit locates a selected definition semantic, as
    /// [`Self::locate_rust_definition`] would find it for each.
    ///
    /// Reads each mount's crosswalk once for all of that mount's units. A
    /// reverse confirmation of 502 `fbb_` sites in tract's generated
    /// flatbuffers file read the file's whole crosswalk 502 times.
    pub(crate) fn all_rust_definitions_located(
        &self,
        units: &HashSet<&CodeUnit>,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        let mut by_mount: HashMap<SelectedResolutionMountOrdinal, Vec<&CodeUnit>> =
            HashMap::default();
        for unit in units {
            let Some(mount) = self.rust_definition_mount_for_target(unit)? else {
                return Ok(false);
            };
            by_mount.entry(mount).or_default().push(unit);
        }
        for (mount, units) in by_mount {
            let definitions =
                match self.selected_rust_definition_semantics_for_mount(mount, cancellation)? {
                    SelectedRustDefinitionSemanticMapOutcome::Ready(definitions) => definitions,
                    SelectedRustDefinitionSemanticMapOutcome::Cancelled => return Ok(false),
                    SelectedRustDefinitionSemanticMapOutcome::Unavailable => {
                        return Err(StoreError::stale_resolution(
                            "selected Rust definition inventory unavailable",
                        ));
                    }
                };
            if !units
                .iter()
                .all(|unit| definitions.contains_key(unit.physical_unit()))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    #[doc(hidden)]
    pub fn locate_rust_binding_definition(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustBindingDefinitionOutcome> {
        let semantic = match self.locate_rust_definition(target, cancellation)? {
            SelectedRustDefinitionSemanticOutcome::Found(semantic) => semantic,
            SelectedRustDefinitionSemanticOutcome::Missing => {
                return Ok(SelectedRustBindingDefinitionOutcome::Missing);
            }
            SelectedRustDefinitionSemanticOutcome::Unavailable => {
                return Ok(SelectedRustBindingDefinitionOutcome::Unavailable);
            }
            SelectedRustDefinitionSemanticOutcome::Cancelled => {
                return Ok(SelectedRustBindingDefinitionOutcome::Cancelled);
            }
        };
        Ok(SelectedRustBindingDefinitionOutcome::Found(
            SelectedRustBindingDefinition::Stable(semantic),
        ))
    }

    /// Crosswalk every selected Rust parser unit in one mount-major pass.
    ///
    /// Broad consumers use this inventory to project binding identities without
    /// reopening one definition query per graph node. Definitions without a
    /// parser-unit row, including locals and parameters, are intentionally
    /// absent.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_binding_definition_units(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustBindingDefinitionUnitsOutcome> {
        if cancellation.is_cancelled() {
            return Ok(SelectedRustBindingDefinitionUnitsOutcome::Cancelled);
        }
        let _snapshot = self.ready.inventory.source_fact_read_lease()?;
        let admitted_definitions = self
            .ready
            .inventory
            .connection()
            .prepare_cached(RUST_GRAPH_DEFINITIONS_SQL)?
            .query_map([], |row| Ok((row.get::<_, u32>(0)?, row.get::<_, i64>(1)?)))?
            .collect::<rusqlite::Result<HashSet<_>>>()?;
        let mut units = BTreeMap::new();
        for mount in self.mounts()?.iter().filter(|mount| {
            mount.storage_language() == "rust" && mount.semantic_language() == Language::Rust
        }) {
            if cancellation.is_cancelled() {
                return Ok(SelectedRustBindingDefinitionUnitsOutcome::Cancelled);
            }
            let rows = match self
                .ready
                .inventory
                .selected_definition_semantics_for_mount(mount.ordinal(), cancellation)?
            {
                SelectedDefinitionSemanticReadOutcome::Ready(rows) => rows,
                SelectedDefinitionSemanticReadOutcome::Unavailable => {
                    self.ready.refuse_selected_read_reuse();
                    return Ok(SelectedRustBindingDefinitionUnitsOutcome::Unavailable);
                }
                SelectedDefinitionSemanticReadOutcome::Cancelled => {
                    return Ok(SelectedRustBindingDefinitionUnitsOutcome::Cancelled);
                }
            };
            let mount_units = RustMountUnits::new(&self.ready, mount)?;
            for (definition, row) in rows {
                if !admitted_definitions.contains(&(mount.ordinal().get(), definition.get())) {
                    continue;
                }

                if cancellation.is_cancelled() {
                    return Ok(SelectedRustBindingDefinitionUnitsOutcome::Cancelled);
                }
                // The row carries the semantic's storage-local key, which is
                // its catalog position, which is the bottom half of its
                // runtime id. Registering it said nothing the id does not
                // already say, and registering every definition semantic of
                // every mount a reverse frontier opens is how the rebaser
                // reached 120,498 entries on tract.
                let semantic = SemanticId::local(
                    mount.fragment().ordinal(),
                    u32::try_from(definition.get()).expect("a catalog position fits u32"),
                );
                let unit = mount_units.unit(&row)?;
                let definition = SelectedRustBindingDefinition::Stable(semantic);
                if let Some(previous) = units.insert(definition.clone(), unit.clone()) {
                    return Err(StoreError::new(format!(
                        "selected Rust definition {definition:?} maps to multiple parser units: {previous:?}, {unit:?}"
                    )));
                }
            }
        }
        if cancellation.is_cancelled() {
            Ok(SelectedRustBindingDefinitionUnitsOutcome::Cancelled)
        } else {
            Ok(SelectedRustBindingDefinitionUnitsOutcome::Ready(units))
        }
    }

    /// Publish the still-dense instantiated capsule before stage assignment.
    ///
    /// Call only after source cursors have been collected and outside a private
    /// TEMP transaction. The ordinary finish/revalidation path checks main-store
    /// changes; publication does not reset the selected reader's change stamp.
    #[allow(clippy::too_many_arguments)]
    fn prepare_publish_macro_capsule(
        &self,
        host: &super::resolution_selection::SelectedResolutionMountRecord,
        key: super::resolution_publication::ResolutionCapsuleKey,
        checkpoint: crate::analyzer::resolution::ResolutionNodeIdentity,
        module_scope: ResolutionScopeId,
        dense: crate::analyzer::resolution::LoweredResolutionFactsWithIdentityCatalog,
        lowering: &brokk_bifrost_rust::macro_matcher::SelectedMacroInputLowering,
        input_start_line: usize,
        references: Vec<super::resolution_publication::ResolutionCapsuleReferenceContext>,
        cancellation: &CancellationToken,
        staging_cap: &super::resolution_selection::MacroFrontierStagingCap<'_, 'store>,
    ) -> Result<SelectedResolutionStageOutcome> {
        use super::resolution_publication::{
            ResolutionContentPublicationOutcome, prepare_resolution_capsule,
        };

        assert_eq!(host.semantic_language(), Language::Rust);
        assert_eq!(host.blob_oid(), key.host_content_oid());
        assert_eq!(host.producer_epoch(), key.producer_epoch());
        assert_eq!(host.fragment_id(), dense.identities().fragment());
        let Some(prepared) = prepare_resolution_capsule(
            key,
            checkpoint,
            module_scope,
            &dense,
            lowering,
            input_start_line,
            references,
            cancellation,
        )?
        else {
            return Ok(SelectedResolutionStageOutcome::Cancelled);
        };
        let owner = super::WorkspaceSnapshotId {
            workspace_id: super::WorkspaceId(host.workspace_id().to_owned()),
            lang: host.storage_language().to_owned(),
            generation: super::GenerationId::from_persisted(host.generation()),
            revision: host.revision(),
        };
        // The capsule is published through the store's writer and admitted from
        // this reader below, so a crate stage's snapshot must end before the
        // publication and start again after it.
        self.ready.inventory.pause_stage_read()?;
        let published = self.ready.store.publish_selected_resolution_capsule(
            &owner,
            host.persisted_relative_path(),
            prepared,
            cancellation,
        );
        self.ready.inventory.resume_stage_read()?;
        let content = match published? {
            ResolutionContentPublicationOutcome::Ready(content) => content,
            ResolutionContentPublicationOutcome::Cancelled => {
                return Ok(SelectedResolutionStageOutcome::Cancelled);
            }
            ResolutionContentPublicationOutcome::Stale(reason) => {
                return Ok(SelectedResolutionStageOutcome::Stale(reason));
            }
            ResolutionContentPublicationOutcome::Unavailable(reason) => {
                return Ok(SelectedResolutionStageOutcome::Unavailable(reason));
            }
        };
        // Every definition the capsule lowered, at its name's range.
        let facts = &lowering.facts;
        let definition_names = facts
            .identifiers
            .iter()
            .filter(|identifier| {
                identifier.role
                    == brokk_bifrost_core::analyzer::resolution_facts::ResolutionIdentifierRole::Declaration
            })
            .map(|identifier| {
                let site = &facts.sites[identifier.site.index()];
                assert_eq!(site.id, identifier.site, "capsule sites are dense");
                (identifier.site, site.start_byte, site.end_byte)
            })
            .collect::<Vec<_>>();
        super::resolution_stage::SelectedResolutionStage::for_macro_frontier(staging_cap)
            .admit_capsule(*content, host, dense, &definition_names, cancellation)
    }

    /// Read macro input authority from the actual selected content mount.
    /// Replacements publish their own complete parsed source before opening.
    #[doc(hidden)]
    pub fn rust_macro_capsule(&self, path: &str) -> Result<Option<SelectedMacroCapsule>> {
        let Some(mount) = self.mount_table().mount_for_path("rust", path)? else {
            return Ok(None);
        };
        let record = self
            .ready
            .inventory
            .persisted_mount_record(mount.ordinal())?
            .expect("every selected content mount has an inventory record");
        let oid = record.blob_oid();
        Ok(Some(SelectedMacroCapsule::new(
            mount,
            record.blob_id(),
            oid,
            oid,
        )))
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn selected_rust_usage_facts(
        &self,
        file: &Path,
        cancellation: &CancellationToken,
    ) -> Result<Option<RustUsageFacts>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(mount) = self
            .ready
            .inventory
            .mount_record_for_path("rust", &selected_path_key(file))?
        else {
            return Ok(None);
        };
        let facts = super::read_rust_usage_facts_with_session(
            self.ready.inventory.connection(),
            &super::BlobKey::unvaried(mount.blob_oid(), "rust"),
            None,
        )?;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        Ok(facts)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn selected_rust_usage_facts_shared(
        &self,
        file: &Path,
        cancellation: &CancellationToken,
    ) -> Result<Option<Arc<SelectedMacroUsageFacts>>> {
        let _snapshot = self.ready.inventory.source_fact_read_lease()?;
        super::with_source_read_snapshot(self.ready.inventory.connection(), || {
            self.ready
            .macro_walk
            .with_memo(self.ready.store.retention_budget(), || {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                if let Some(facts) = self
                    .ready
                    .macro_walk
                    .borrow()
                    .overlay_sources
                    .get(file)
                    .cloned()
                {
                    return Ok(facts);
                }
                let facts = self.selected_rust_usage_facts(file, cancellation)?;
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let facts = facts.map(|facts| SelectedMacroUsageFacts::read(
                    facts, &self.ready.inventory, self.ready.inventory.connection(), file, &mut |count| {
                        if !cancellation.is_cancelled() && brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
                            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements, count,
                        ) { Ok(()) } else { Err(StoreError::cancelled("selected module attributes read cancelled")) }
                    },
                )).transpose()?;
                let mut memo = self.ready.macro_walk.borrow_mut();
                memo.insert_full_source(file.to_path_buf(), facts.clone());
                Ok(facts)
            })
        })
    }

    fn read_selected_rust_module_walk_facts(
        &self,
        file: &Path,
        cancellation: &CancellationToken,
    ) -> Result<Option<Arc<SelectedMacroUsageFacts>>> {
        self.ready
            .macro_walk
            .with_memo(self.ready.store.retention_budget(), || {
                rust_textual_macro::Lookup::new(
                    &self.ready.inventory,
                    &self.ready.macro_walk,
                    &mut |_| true,
                )
                .read_selected_rust_module_walk_facts(file, cancellation)
            })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn selected_rust_module_walk_facts_for_test(
        &self,
        file: &Path,
        cancellation: &CancellationToken,
    ) -> Result<Option<RustUsageFacts>> {
        self.read_selected_rust_module_walk_facts(file, cancellation)
            .map(|facts| facts.map(|facts| facts.facts.clone()))
    }

    /// Replay a parent-module textual macro using selected source authority.
    /// The input is addressed by its canonical persisted range; no definition
    /// source file is opened or reparsed by the selected consumer.
    ///
    /// The answer is held for this request (`SelectedTextualMacroWalkMemo`),
    /// because the overlay asks the identical question twice per invocation
    /// and the frontier asks it a third time.
    #[doc(hidden)]
    pub fn select_textual_macro_definition(
        &self,
        caller: &Path,
        invocation_start: usize,
        name: &str,
        cancellation: &CancellationToken,
    ) -> Result<RustSelectedBuildOutcome<RustMacroDefinitionOutcome<(PathBuf, SourceDeclarationId)>>>
    {
        self.ready
            .macro_walk
            .with_memo(self.ready.store.retention_budget(), || {
                let question = (name.to_owned(), caller.to_path_buf(), invocation_start);
                let recorded = self
                    .ready
                    .macro_walk
                    .borrow()
                    .selected
                    .get(&question)
                    .cloned();
                if let Some(answer) = recorded {
                    return Ok(RustSelectedBuildOutcome::Ready(answer));
                }
                let RustSelectedBuildOutcome::Ready(visible) = self.select_visible_textual_macro(
                    caller,
                    invocation_start,
                    name,
                    cancellation,
                )?
                else {
                    return Ok(RustSelectedBuildOutcome::Stopped);
                };
                let selected = match visible {
                    RustMacroDefinitionOutcome::Resolved(selected) => {
                        RustMacroDefinitionOutcome::Resolved(selected)
                    }
                    RustMacroDefinitionOutcome::UnprovenActivation
                    | RustMacroDefinitionOutcome::Ambiguous => {
                        return Ok(RustSelectedBuildOutcome::Ready(visible));
                    }
                    RustMacroDefinitionOutcome::Missing { hazard_visible } => {
                        let RustSelectedBuildOutcome::Ready(imported) = self
                            .select_imported_macro_definition(
                                caller,
                                invocation_start,
                                name,
                                cancellation,
                            )?
                        else {
                            return Ok(RustSelectedBuildOutcome::Stopped);
                        };
                        // rustc reports E0659 when a macro-expanded macro_rules X
                        // before P meets any other visible binding of X: written
                        // macro_rules, named/glob imports, macro_use extern crates,
                        // or the std prelude, for bang, derive and attribute emitters.
                        // Resolved answers therefore stand; only no binding changes.
                        if hazard_visible
                            && matches!(imported, RustMacroDefinitionOutcome::Missing { .. })
                        {
                            // A visible prelude binding and an expanded macro_rules
                            // of the same name would be E0659.
                            match self.selected_prelude_macro_is_bound(
                                caller,
                                name,
                                cancellation,
                            )? {
                                RustSelectedBuildOutcome::Ready(true) => imported,
                                RustSelectedBuildOutcome::Ready(false) => {
                                    // Preserve the hazard provenance after import and
                                    // prelude checks for the macro-head seam.
                                    RustMacroDefinitionOutcome::Missing {
                                        hazard_visible: true,
                                    }
                                }
                                RustSelectedBuildOutcome::Stopped => {
                                    return Ok(RustSelectedBuildOutcome::Stopped);
                                }
                            }
                        } else {
                            imported
                        }
                    }
                };
                // A check cut short by cancellation (the prelude proof reports an
                // unproven prelude when its admission sees the cancelled token)
                // must not be memoized as an answer for later lookups.
                if cancellation.is_cancelled() {
                    return Ok(RustSelectedBuildOutcome::Stopped);
                }
                self.ready
                    .macro_walk
                    .borrow_mut()
                    .insert_selected(question, selected.clone());
                Ok(RustSelectedBuildOutcome::Ready(selected))
            })
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: same selected prelude proof as standard identity"
    )]
    fn selected_prelude_macro_is_bound(
        &self,
        caller: &Path,
        name: &str,
        cancellation: &CancellationToken,
    ) -> Result<RustSelectedBuildOutcome<bool>> {
        use brokk_bifrost_core::analyzer::carried_context::{
            RustProducerDimension, charge_rust_producer_work,
        };
        if cancellation.is_cancelled() {
            return Ok(RustSelectedBuildOutcome::Stopped);
        }
        let Some(owner) =
            brokk_bifrost_rust::macro_matcher::rust_standard_macro_prelude_owner(name)
        else {
            return Ok(RustSelectedBuildOutcome::Ready(false));
        };
        let owner = if owner == "core" { "core" } else { "std" };
        let key = (caller.to_path_buf(), owner);
        if let Some(answer) = self.ready.macro_walk.borrow().prelude.get(&key).copied() {
            return Ok(RustSelectedBuildOutcome::Ready(answer));
        }
        let mut admit = |n| {
            !cancellation.is_cancelled()
                && charge_rust_producer_work(RustProducerDimension::InventoryStatements, n)
        };
        let conn = self.ready.inventory.connection();
        let path = selected_path_key(caller);
        let proof = (|| -> Result<Option<bool>> {
            if !admit(1) {
                return Ok(None);
            }
            let selected_blob: Option<i64> = conn.prepare_cached(
                "SELECT blob_id FROM temp.selected_resolution_mounts WHERE storage_language='rust' AND persisted_relative_path=?1"
            )?.query_row([&path], |row| row.get(0)).optional()?;
            let Some(selected_blob) = selected_blob else {
                return Ok(Some(false));
            };
            if !admit(1) {
                return Ok(None);
            }
            if !rust_macro_types::selected_file_macro_prelude(conn, selected_blob, owner)? {
                return Ok(Some(false));
            }
            if !admit(1) {
                return Ok(None);
            }
            let blob: Option<i64> = conn
                .prepare_cached(rust_crate_context::FILE_BLOB)?
                .query_row([&path], |row| row.get(0))
                .optional()?;
            let Some(blob) = blob else {
                return Ok(Some(false));
            };
            if !admit(1) {
                return Ok(None);
            }
            let summaries = conn
                .prepare_cached(rust_crate_rows::MODULES_FOR_BLOB)?
                .query_map(rusqlite::params![blob, path, "[]"], |row| {
                    row.get::<_, i64>(0)
                })?
                .collect::<rusqlite::Result<BTreeSet<_>>>()?;
            if summaries.is_empty() {
                return Ok(Some(false));
            }
            for summary in summaries {
                if !admit(1) {
                    return Ok(None);
                }
                let (_, prelude, _) = conn
                    .prepare_cached(rust_crate_context::TOPOLOGY_PRELUDE)?
                    .query_row([summary], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })?;
                if prelude != "std" && !(prelude == "core" && owner == "core") {
                    return Ok(Some(false));
                }
                // An open extern prelude can replace `std` or `core` with a crate
                // that lacks the macro (#14451), so the prelude is not proof.
                let open: Option<bool> = conn
                    .prepare_cached(rust_crate_context::SUMMARY_EXTERN_PRELUDE_OPEN)?
                    .query_row([summary], |row| row.get(0))
                    .optional()?;
                if open != Some(false) {
                    return Ok(Some(false));
                }
                let Ok(controls) = rust_macro_types::selected_root_macro_prelude(
                    conn,
                    summary,
                    owner,
                    &mut admit,
                    &mut |_, _| {
                        Err(brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown::Unresolved)
                    },
                )?
                else {
                    return Ok(Some(false));
                };
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                if !controls.enabled || controls.roots == 0 {
                    return Ok(Some(false));
                }
            }
            Ok(Some(true))
        })()?;
        if cancellation.is_cancelled() {
            return Ok(RustSelectedBuildOutcome::Stopped);
        }
        let Some(proof) = proof else {
            return Ok(RustSelectedBuildOutcome::Stopped);
        };
        self.ready
            .macro_walk
            .borrow_mut()
            .insert_prelude(key, proof);
        Ok(RustSelectedBuildOutcome::Ready(proof))
    }

    fn select_visible_textual_macro(
        &self,
        caller: &Path,
        invocation_start: usize,
        name: &str,
        cancellation: &CancellationToken,
    ) -> Result<RustSelectedBuildOutcome<RustMacroDefinitionOutcome<(PathBuf, SourceDeclarationId)>>>
    {
        self.ready
            .macro_walk
            .with_memo(self.ready.store.retention_budget(), || {
                rust_textual_macro::Lookup::new(
                    &self.ready.inventory,
                    &self.ready.macro_walk,
                    &mut |_| true,
                )
                .select_visible_textual_macro(
                    caller,
                    invocation_start,
                    name,
                    cancellation,
                )
            })
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn match_selected_textual_macro(
        &self,
        caller: &std::path::Path,
        invocation_start: usize,
        arguments_start: usize,
        name: &str,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<
            std::result::Result<
                brokk_bifrost_rust::macro_matcher::MacroArmMatch,
                brokk_bifrost_rust::macro_matcher::MacroMatchError,
            >,
        >,
    > {
        let (file, declaration) = match self.select_textual_macro_definition(
            caller,
            invocation_start,
            name,
            cancellation,
        )? {
            RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Resolved(selected)) => {
                selected
            }
            RustSelectedBuildOutcome::Ready(
                RustMacroDefinitionOutcome::Missing { .. }
                | RustMacroDefinitionOutcome::UnprovenActivation
                | RustMacroDefinitionOutcome::Ambiguous,
            ) => return Ok(None),
            RustSelectedBuildOutcome::Stopped => {
                return Ok(Some(Err(
                    brokk_bifrost_rust::macro_matcher::MacroMatchError::Interrupted,
                )));
            }
        };
        let capsule_for =
            |file: &std::path::Path| self.rust_macro_capsule(&selected_path_key(file));
        let (Some(definition_mount), Some(invocation_mount)) =
            (capsule_for(&file)?, capsule_for(caller)?)
        else {
            return Ok(None);
        };
        let connection = self.ready.inventory.connection();
        // Macro-namespace selection also reaches #[proc_macro] and
        // #[proc_macro_attribute] functions. Their declaration properties retain
        // the AST's Function kind, unlike macro_rules!'s Macro kind.
        // Keep their binding target, but leave expansion to a procedural engine.
        let declaration_kind = connection
            .prepare_cached(
                "SELECT declaration_kind FROM source_rust_declaration_properties
                 WHERE blob_id = ?1 AND declaration_id = ?2",
            )?
            .query_row(
                rusqlite::params![definition_mount.blob_id(), declaration.get()],
                |row| row.get(0),
            )
            .optional()?
            .map(super::source_facts::decode_rust_declaration_kind)
            .transpose()?;
        if declaration_kind == Some(rust_facts::RustDeclarationKind::Function) {
            return Ok(None);
        }
        let Some(definitions) = definition_mount.macro_rows()?.definition_rows(
            connection,
            definition_mount.blob_id(),
            &|| !cancellation.is_cancelled(),
        )?
        else {
            return Ok(Some(Err(
                brokk_bifrost_rust::macro_matcher::MacroMatchError::Interrupted,
            )));
        };
        let definition = definitions
            .iter()
            .find(|definition| definition.declaration == declaration)
            .ok_or_else(|| {
                StoreError::corrupt(format!(
                    "selected textual macro has no canonical definition: {file:?}, {declaration:?}"
                ))
            })?;
        let Some(inputs) = invocation_mount.macro_rows()?.invocation_input_rows(
            connection,
            invocation_mount.blob_id(),
            arguments_start,
            &|| !cancellation.is_cancelled(),
        )?
        else {
            return Ok(Some(Err(
                brokk_bifrost_rust::macro_matcher::MacroMatchError::Interrupted,
            )));
        };
        let input = inputs
            .iter()
            .find(|input| input.tree.start_byte == arguments_start)
            .ok_or_else(|| {
                StoreError::corrupt(format!(
                    "selected invocation has no canonical input: {caller:?}, {arguments_start}"
                ))
            })?;
        Ok(Some(
            brokk_bifrost_rust::macro_matcher::match_captured_macro_rules(
                definition,
                &input.tree,
                &|| !cancellation.is_cancelled(),
            ),
        ))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn prepare_selected_macro_reference_overlay(
        &self,
        files: &[String],
        cancellation: &CancellationToken,
        tx: &MacroFrontierTransactionGuard<'_, 'store>,
    ) -> Result<SelectedResolutionStageOutcome> {
        debug_assert!(tx.stage_begun(), "macro stage write without a stage guard");
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(SelectedResolutionStageOutcome::Stale(reason));
        }
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionStageOutcome::Cancelled);
        }
        let mut seen = HashSet::default();
        let pending_files = {
            let overlay = self.ready.macro_overlay.borrow();
            files
                .iter()
                .map(|file| canonical_macro_caller_str(file))
                .filter(|file| !overlay.prepared_files.contains(file) && seen.insert(file.clone()))
                .collect::<Vec<_>>()
        };
        if pending_files.is_empty() {
            return Ok(SelectedResolutionStageOutcome::Ready);
        }
        let outcome = self.prepare_selected_macro_reference_overlay_in_scope(
            &pending_files,
            self.ready.inventory.connection(),
            cancellation,
            tx.staging_cap(),
        )?;
        if matches!(outcome, SelectedResolutionStageOutcome::Ready) && !cancellation.is_cancelled()
        {
            tx.record_overlay_files(pending_files);
            return Ok(SelectedResolutionStageOutcome::Ready);
        }
        let outcome = if matches!(outcome, SelectedResolutionStageOutcome::Ready) {
            SelectedResolutionStageOutcome::Cancelled
        } else {
            outcome
        };
        Ok(self.ready.latch_stage_outcome(outcome))
    }

    #[doc(hidden)]
    pub fn clear_selected_macro_overlay(&self) -> Result<()> {
        super::resolution_stage::SelectedResolutionStage::new(&self.ready.inventory)
            .clear_facts()?;
        self.ready
            .inventory
            .authority_request_memo()
            .borrow_mut()
            .clear_stage_digests();
        let mut slot = self.ready.macro_overlay.borrow_mut();
        slot.prepared_files.clear();
        drop(slot);
        self.ready.prepared_macro_files.borrow_mut().clear();
        self.ready.checked_macro_frontier_files.borrow_mut().clear();
        self.certified_macro_frontier_key.replace(None);
        self.ready
            .registered_rust_caller_contexts
            .borrow_mut()
            .clear();
        self.ready.rust_caller_context.borrow_mut().take();
        self.ready.rust_caller_demand.borrow_mut().take();
        {
            let mut native = self.ready.native_caller_demand.borrow_mut();
            if native
                .as_ref()
                .is_some_and(|retained| retained.language == Language::Rust)
            {
                native.take();
            }
        }
        *self.ready.rust_workspace_relations.borrow_mut() = ClosedRelations::default();
        Ok(())
    }

    /// Stage Rust macro frontiers for `macro_files` before running
    /// `build_context`.
    ///
    /// Context and demand preparation can read staged macro-generated
    /// definitions (`append_macro_item_bridges`), so callers must stage their
    /// macro frontiers before constructing context descriptors.
    #[doc(hidden)]
    pub fn with_prepared_rust_macro_frontiers<T>(
        &self,
        macro_files: &[&Path],
        cancellation: &CancellationToken,
        build_context: impl FnOnce() -> Result<SelectedResolutionOperationOutcome<T>>,
    ) -> Result<SelectedResolutionOperationOutcome<T>> {
        match self.prepare_selected_macro_frontiers_for_files(macro_files, cancellation)? {
            SelectedResolutionStageOutcome::Ready => build_context(),
            SelectedResolutionStageOutcome::Cancelled => Ok(
                SelectedResolutionOperationOutcome::Cancelled(cancelled_completion()),
            ),
            SelectedResolutionStageOutcome::Stale(reason) => {
                Ok(SelectedResolutionOperationOutcome::Stale(reason))
            }
            SelectedResolutionStageOutcome::Unavailable(reason) => {
                Ok(SelectedResolutionOperationOutcome::Unavailable(reason))
            }
        }
    }

    /// Reset the per-unit macro overlay, stage this unit's macro frontiers
    /// (including cross-file macro-item hosts), and build its Rust crate
    /// context against the freshly staged definitions.
    ///
    /// Building crate context before clearing and re-staging the macro overlay
    /// lets `append_macro_item_bridges` capture staged `BindingNodeId`s from a
    /// prior unit that `clear_selected_macro_overlay` then deletes while the
    /// stage allocation counters advance monotonically (#14514).
    #[doc(hidden)]
    pub fn prepare_rust_unit_macro_overlay_and_context(
        &self,
        crate_keys: Vec<[u8; 32]>,
        files: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<SelectedResolutionContextSet>> {
        // Macro answers and generated rows belong to this crate stage, not the
        // workspace request. Admission witnesses remain request-owned.
        self.clear_selected_macro_walk_answers();
        self.clear_selected_macro_overlay()?;
        if !self.ensure_selected_rust_inputs(cancellation)? {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        let mut macro_files = files.iter().map(ProjectFile::rel_path).collect::<Vec<_>>();
        let macro_item_hosts = self.rust_macro_item_hosts(&macro_files)?;
        for host in &macro_item_hosts {
            if !macro_files.contains(&host.as_path()) {
                macro_files.push(host.as_path());
            }
        }
        let crate_files = files.iter().cloned().collect::<HashSet<_>>();
        self.with_prepared_rust_macro_frontiers(&macro_files, cancellation, || {
            match self.rust_context_for_crate_files(crate_keys, &crate_files, cancellation)? {
                SelectedRustContextOutcome::Ready(context) => {
                    Ok(SelectedResolutionOperationOutcome::Native(context))
                }
                SelectedRustContextOutcome::Cancelled => Ok(
                    SelectedResolutionOperationOutcome::Cancelled(cancelled_completion()),
                ),
            }
        })
    }

    /// Locate a declaration already selected by Rust's textual macro walk.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn selected_macro_binding_target(
        &self,
        file: &Path,
        declaration: SourceDeclarationId,
        cancellation: &CancellationToken,
    ) -> Result<Option<SelectedMacroBindingTarget>> {
        let mount = self
            .rust_macro_capsule(&selected_path_key(file))?
            .expect("selected macro definition has a macro capsule");
        let connection = self.ready.inventory.connection();
        let site: u32 = connection.prepare_cached(
            "SELECT source_site FROM source_native_declaration_bridges WHERE blob_id = ?1 AND declaration_id = ?2",
        )?.query_row(rusqlite::params![mount.blob_id(), declaration.get()], |row| row.get(0))?;
        let persisted = self.ready.lexical_source();
        let locator = SelectedSemanticLocator::new(
            "rust",
            mount.mount().persisted_relative_path(),
            ResolutionSiteId::new(site),
            LoweredSemanticRole::Definition,
        );
        let LocatedSemantic::Found(semantic) =
            self.ready
                .lookup_locator(&persisted, &locator, cancellation)?
        else {
            return Ok(None);
        };
        let observed = SeamProfiled::observing(&persisted);
        let Some(node) = observed.lookup_definition_node(semantic, cancellation)? else {
            return Ok(None);
        };
        let host = self
            .ready
            .inventory
            .persisted_mount_record(mount.mount().ordinal())?
            .expect("selected macro definition has an inventory record");
        Ok(Some(SelectedMacroBindingTarget {
            host,
            semantic,
            node,
        }))
    }

    /// An unqualified use target can name a textually visible macro_rules
    /// declaration. It does not make that private declaration a general module
    /// export: retain the source-order proof for this exact import reference.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn prepare_selected_textual_macro_imports(
        &self,
        file: &Path,
        source: &RustUsageFacts,
        blob_id: i64,
        host_ordinal: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
        staging_cap: &super::resolution_selection::MacroFrontierStagingCap<'_, 'store>,
    ) -> Result<SelectedResolutionStageOutcome> {
        use brokk_bifrost_rust::selected_context::RustSelectedActivation;
        let connection = self.ready.inventory.connection();
        let persisted = self.ready.lexical_source();
        let stage =
            super::resolution_stage::SelectedResolutionStage::for_macro_frontier(staging_cap);
        let mut arena_spans: Option<Vec<Option<(usize, usize)>>> = None;
        for import in &source.import_targets {
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionStageOutcome::Cancelled);
            }
            if import.is_glob
                || import.is_extern_crate
                || import.leading_absolute
                || !import.module_path.is_empty()
            {
                continue;
            }
            if import.cfg_condition
                != brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Always
            {
                match self.rust_cfg_activation_for_caller(
                    file,
                    &import.cfg_condition,
                    cancellation,
                )? {
                    Some(RustSelectedActivation::Active) => {}
                    Some(RustSelectedActivation::Inactive | RustSelectedActivation::Unknown) => {
                        continue;
                    }
                    None => return Ok(SelectedResolutionStageOutcome::Cancelled),
                }
            }
            let Some(target) = import.source_occurrences.and_then(|source| source.target) else {
                continue;
            };
            let name = import
                .imported_name
                .as_deref()
                .expect("named import has a target");
            if arena_spans.is_none() {
                arena_spans = Some(
                    super::source_facts::load_occurrence_arena_byte_spans(connection, blob_id)?
                        .ok_or_else(|| {
                            StoreError::corrupt(format!(
                                "missing occurrence arena for blob {blob_id}"
                            ))
                        })?,
                );
            }
            let (start, end) = super::source_facts::lookup_occurrence_byte_span(
                arena_spans.as_deref().expect("arena spans loaded"),
                i64::from(target.get()),
                "macro import target",
            )?;
            let selected = self.select_visible_textual_macro(file, start, name, cancellation)?;
            let (definition_file, declaration) = match selected {
                RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Resolved(selected)) => {
                    selected
                }
                RustSelectedBuildOutcome::Ready(
                    RustMacroDefinitionOutcome::Missing { .. }
                    | RustMacroDefinitionOutcome::UnprovenActivation
                    | RustMacroDefinitionOutcome::Ambiguous,
                ) => continue,
                RustSelectedBuildOutcome::Stopped => {
                    return Ok(SelectedResolutionStageOutcome::Cancelled);
                }
            };
            let Some(definition) =
                self.selected_macro_binding_target(&definition_file, declaration, cancellation)?
            else {
                continue;
            };
            let locator = SelectedSemanticLocator::for_reference_range(
                "rust",
                selected_path_key(file),
                start,
                end,
            );
            let sites = match persisted.lookup_semantic_sites(
                &locator,
                cancellation,
                &ResolutionSession::unbounded(),
            )? {
                SelectedSemanticLookupOutcome::Found(sites) => sites,
                SelectedSemanticLookupOutcome::Missing => continue,
                SelectedSemanticLookupOutcome::Cancelled => {
                    return Ok(SelectedResolutionStageOutcome::Cancelled);
                }
            };
            let host = self
                .ready
                .inventory
                .persisted_mount_record(host_ordinal)?
                .expect("selected macro import has an inventory record");
            for site in sites
                .into_iter()
                .filter(|site| site.namespace() == ResolutionNamespace::Macro)
            {
                if stage
                    .admit_macro_head_pair(
                        &host,
                        site.semantic(),
                        site.node(),
                        &definition.host,
                        definition.semantic,
                        definition.node,
                        self.ready
                            .identity_content_digest(site.semantic().into(), cancellation)?,
                        self.ready
                            .identity_content_digest(definition.semantic.into(), cancellation)?,
                        cancellation,
                    )?
                    .is_none()
                {
                    return Ok(SelectedResolutionStageOutcome::Cancelled);
                }
            }
        }
        Ok(SelectedResolutionStageOutcome::Ready)
    }

    /// Publish one producer at a time into the current SQL stage.
    fn prepare_selected_macro_reference_overlay_in_scope(
        &self,
        files: &[String],
        connection: &rusqlite::Connection,
        cancellation: &CancellationToken,
        staging_cap: &super::resolution_selection::MacroFrontierStagingCap<'_, 'store>,
    ) -> Result<SelectedResolutionStageOutcome> {
        use crate::analyzer::resolution::{
            BatchCandidateRequest, EndpointSignature, SelectedNodeProvenance,
            SelectedTypedFactSource, StackPattern, TypedFactRequest,
        };

        let persisted = self.ready.lexical_source();
        let typed_source = self.ready.typed_source();
        let observed_lexical = SeamProfiled::observing(&persisted);
        let observed_typed = SeamProfiled::observing(&typed_source);
        let fragment_source = &observed_lexical;
        let stage =
            super::resolution_stage::SelectedResolutionStage::for_macro_frontier(staging_cap);
        let mut input_identity =
            CanonicalHasher::new(b"bifrost-selected-macro-overlay-input-set:v1");
        for file in files {
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionStageOutcome::Cancelled);
            }
            let caller = Path::new(&file);
            let capsule = self
                .rust_macro_capsule(file.as_str())?
                .expect("selected macro input has a macro capsule");
            let mount = capsule.mount();
            let fragment = mount.fragment();
            let Some(source) = self.selected_rust_usage_facts_shared(caller, cancellation)? else {
                continue;
            };
            match self.prepare_selected_textual_macro_imports(
                caller,
                &source,
                capsule.blob_id(),
                mount.ordinal(),
                cancellation,
                staging_cap,
            )? {
                SelectedResolutionStageOutcome::Ready => {}
                terminal => return Ok(terminal),
            }
            let Some(inputs) = self.selected_macro_input_rows(&capsule, cancellation)? else {
                return Ok(SelectedResolutionStageOutcome::Cancelled);
            };
            input_identity.field("path", file.as_bytes());
            input_identity.field("content_oid", capsule.content_oid().as_bytes());
            for input in inputs.iter() {
                input_identity.field("invocation", &input.invocation.get().to_be_bytes());
                input_identity.field(
                    "input_start_byte",
                    &(input.tree.start_byte as u64).to_be_bytes(),
                );
                match input.native_frontier {
                    Some((site, scope)) => {
                        input_identity.field("frontier", &[1]);
                        input_identity.field("frontier_site", &site.get().to_be_bytes());
                        input_identity.field("frontier_scope", &scope.get().to_be_bytes());
                    }
                    None => {
                        input_identity.field("frontier", &[0]);
                    }
                }
            }
            let mut occurrence_start_lines = None;
            for input in inputs.iter() {
                let invocation = connection
                    .prepare_cached(MACRO_INVOCATION_START_AND_NAME_SQL)?
                    .query_row(
                        rusqlite::params![capsule.blob_id(), input.invocation.get()],
                        |row| Ok((row.get::<_, usize>(0)?, row.get::<_, String>(1)?)),
                    )
                    .optional()?;
                let Some((start, name)) = invocation else {
                    continue;
                };
                let locator = SelectedSemanticLocator::for_reference_range(
                    "rust".to_owned(),
                    file.clone(),
                    start,
                    start + name.len(),
                );
                let LocatedSemantic::Found(head) =
                    self.ready
                        .lookup_locator(&persisted, &locator, cancellation)?
                else {
                    continue;
                };
                let seeds = fragment_source
                    .lookup_reference_seeds(&[ResolutionQuery::new(head)], cancellation)?;
                if seeds.is_cancelled() {
                    return Ok(SelectedResolutionStageOutcome::Cancelled);
                }
                let seed = seeds.rows()[0]
                    .seed()
                    .expect("located macro head has a reference seed");
                // A walk unknown (a visible macro_rules with unknown cfg activation,
                // or competing textual declarations) and a generated textual macro
                // hazard add uncertainty here: a definition may exist, so a complete
                // empty answer would fail open. An unknown that only the imported
                // lookup reports (an open named-import inventory) predates #15863
                // and master treated it as no binding. The selector returns the walk's
                // unknowns before consulting imports, so ask the memoized walk where
                // an unknown came from. Preserve existing bindings and gaps; only a
                // complete empty lookup needs the gap.
                let selected = match self.select_textual_macro_definition(
                    caller,
                    start,
                    &name,
                    cancellation,
                )? {
                    RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Resolved(
                        selected,
                    )) => Some(selected),
                    RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Missing {
                        hazard_visible: true,
                    }) => None,
                    RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Missing {
                        hazard_visible: false,
                    }) => continue,
                    RustSelectedBuildOutcome::Ready(
                        RustMacroDefinitionOutcome::UnprovenActivation
                        | RustMacroDefinitionOutcome::Ambiguous,
                    ) => match self.select_visible_textual_macro(
                        caller,
                        start,
                        &name,
                        cancellation,
                    )? {
                        RustSelectedBuildOutcome::Ready(
                            RustMacroDefinitionOutcome::UnprovenActivation
                            | RustMacroDefinitionOutcome::Ambiguous,
                        ) => None,
                        RustSelectedBuildOutcome::Ready(_) => continue,
                        RustSelectedBuildOutcome::Stopped => {
                            return Ok(SelectedResolutionStageOutcome::Cancelled);
                        }
                    },
                    RustSelectedBuildOutcome::Stopped => {
                        return Ok(SelectedResolutionStageOutcome::Cancelled);
                    }
                };
                let Some((definition_file, declaration)) = selected else {
                    let mut lookup = crate::analyzer::resolution::FactResolutionOperation::new(
                        fragment_source,
                        &observed_typed,
                        cancellation,
                    );
                    let answer = lookup.resolve_reference(head)?;
                    if cancellation.is_cancelled() {
                        return Ok(SelectedResolutionStageOutcome::Cancelled);
                    }
                    if answer.binding().targets().is_empty()
                        && *answer.binding().completion() == ResolutionCompletion::Complete
                        && rust_macro_use_binding_targets(
                            &self.ready,
                            SelectedMountTable::new(&self.ready.inventory),
                            mount.ordinal(),
                            head,
                            &answer,
                            cancellation,
                        )?
                        .is_empty()
                    {
                        let host = self
                            .ready
                            .inventory
                            .persisted_mount_record(mount.ordinal())?
                            .expect("selected macro host has an inventory record");
                        if stage
                            .admit_macro_head_gap(
                                &host,
                                head,
                                seed.node(),
                                &answer,
                                self.ready
                                    .identity_content_digest(head.into(), cancellation)?,
                                cancellation,
                            )?
                            .is_none()
                        {
                            return Ok(SelectedResolutionStageOutcome::Cancelled);
                        }
                    }
                    continue;
                };
                let Some(SelectedMacroBindingTarget {
                    host: definition_host,
                    semantic: definition,
                    node: definition_node,
                }) = self.selected_macro_binding_target(
                    &definition_file,
                    declaration,
                    cancellation,
                )?
                else {
                    continue;
                };
                let host = self
                    .ready
                    .inventory
                    .persisted_mount_record(mount.ordinal())?
                    .expect("selected macro host has an inventory record");
                // Name binding is independent of argument matching and
                // expansion replay. Only those later operations need a
                // native frontier.
                if input.native_frontier.is_none() {
                    if stage
                        .admit_macro_head_pair(
                            &host,
                            head,
                            seed.node(),
                            &definition_host,
                            definition,
                            definition_node,
                            self.ready
                                .identity_content_digest(head.into(), cancellation)?,
                            self.ready
                                .identity_content_digest(definition.into(), cancellation)?,
                            cancellation,
                        )?
                        .is_none()
                    {
                        return Ok(SelectedResolutionStageOutcome::Cancelled);
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    if let Some(hook) =
                        AFTER_MACRO_HEAD_ADMIT_HOOK_FOR_TEST.with(|slot| slot.borrow_mut().take())
                    {
                        hook();
                    }
                    continue;
                }
                // The macro name binds independently of argument matching.
                let Some(Ok(arm)) = self.match_selected_textual_macro(
                    caller,
                    start,
                    input.tree.start_byte,
                    &name,
                    cancellation,
                )?
                else {
                    if stage
                        .admit_macro_head_pair(
                            &host,
                            head,
                            seed.node(),
                            &definition_host,
                            definition,
                            definition_node,
                            self.ready
                                .identity_content_digest(head.into(), cancellation)?,
                            self.ready
                                .identity_content_digest(definition.into(), cancellation)?,
                            cancellation,
                        )?
                        .is_none()
                    {
                        return Ok(SelectedResolutionStageOutcome::Cancelled);
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    if let Some(hook) =
                        AFTER_MACRO_HEAD_ADMIT_HOOK_FOR_TEST.with(|slot| slot.borrow_mut().take())
                    {
                        hook();
                    }
                    continue;
                };
                let container = capsule.macro_rows()?.item_container(
                    connection,
                    capsule.blob_id(),
                    input.invocation,
                )?;
                let lowered_input =
                    brokk_bifrost_rust::macro_matcher::lower_selected_macro_input_with_sources(
                        &input.tree,
                        &arm,
                        container,
                    );
                let facts = &lowered_input.facts;
                let Some(module_scope) = source
                    .module_routes
                    .scopes
                    .iter()
                    .filter(|scope| scope.body_start <= start && start < scope.body_end)
                    .min_by_key(|scope| scope.body_end - scope.body_start)
                    .and_then(|scope| scope.resolution_scope)
                else {
                    continue;
                };
                // The lexical entry checkpoint comes from the authority that
                // owns the selected head. A persisted head's checkpoint is in
                // its persisted base fragment; staged macro head bridges in
                // `temp.selected_resolution_stage_paths` also start at that
                // node and would add a second end (#10741). A head that an
                // outer macro's expansion staged at this range has only
                // stage-local entry paths, so its candidates include the stage.
                let request = [BatchCandidateRequest::new(
                    0,
                    EndpointSignature::new(
                        seed.node(),
                        StackPattern::closed([]),
                        StackPattern::closed([]),
                    ),
                )];
                let candidates = match persisted.node_provenance(seed.node(), cancellation)? {
                    None => return Ok(SelectedResolutionStageOutcome::Cancelled),
                    Some(Some(SelectedNodeProvenance::FragmentLocal(_))) => {
                        persisted.match_persisted_forward_candidates(&request, cancellation)?
                    }
                    Some(_) => fragment_source.match_forward_candidates(&request, cancellation)?,
                };
                if candidates
                    .unconditional_completion()
                    .contains_reason(ResolutionIncompleteReason::Cancelled)
                    || cancellation.is_cancelled()
                {
                    return Ok(SelectedResolutionStageOutcome::Cancelled);
                }
                let paths = fragment_source.hydrate_candidate_paths(
                    &candidates
                        .matches()
                        .iter()
                        .map(|row| row.candidate())
                        .collect::<Vec<_>>(),
                    cancellation,
                )?;
                if cancellation.is_cancelled() {
                    return Ok(SelectedResolutionStageOutcome::Cancelled);
                }
                let checkpoint_paths = paths
                    .iter()
                    .filter(|(_, path)| path.start().node() == seed.node())
                    .collect::<Vec<_>>();
                let checkpoints = checkpoint_paths
                    .iter()
                    .map(|(_, path)| path.end().node())
                    .collect::<BTreeSet<_>>();
                assert_eq!(
                    checkpoints.len(),
                    1,
                    "one macro head has one lexical entry checkpoint: caller={file:?}, invocation_start={start}, macro={name:?}, input_start={}, occurrence={:?}, native_frontier={:?}, module_scope={module_scope:?}, definition={definition_file:?}:{declaration:?}, head={head:?}, seed={:?}, checkpoints={checkpoints:?}, candidate_paths={checkpoint_paths:?}",
                    input.tree.start_byte,
                    input.invocation,
                    input.native_frontier,
                    seed.node(),
                );
                let checkpoint = *checkpoints.first().expect("macro checkpoint");
                let Some(provenance) = persisted.node_provenance(checkpoint, cancellation)? else {
                    return Ok(SelectedResolutionStageOutcome::Cancelled);
                };
                let Some(checkpoint_scopes) =
                    persisted.node_scope_ordinals(std::iter::once(checkpoint), cancellation)?
                else {
                    return Ok(SelectedResolutionStageOutcome::Cancelled);
                };
                let checkpoint_scope = checkpoint_scopes[&checkpoint].map(|(owner, scope)| {
                    assert_eq!(
                        owner, fragment,
                        "a macro checkpoint scope belongs to the capsule's host"
                    );
                    scope
                });
                let checkpoint = match provenance {
                    Some(SelectedNodeProvenance::FragmentLocal(local)) => local.identity(),
                    Some(SelectedNodeProvenance::Stage(stage)) => stage.identity(),
                    provenance => panic!("macro checkpoint must be source-owned: {provenance:?}"),
                };
                let mut host_context = Vec::new();
                let outcome = observed_typed.visit_rust_reference_context_pages(
                    TypedFactRequest::new(&[head]),
                    cancellation,
                    &mut FactPageVisitor::new(&mut |rows| {
                        host_context.extend_from_slice(rows);
                        Ok(true)
                    }),
                )?;
                if outcome.is_cancelled() {
                    return Ok(SelectedResolutionStageOutcome::Cancelled);
                }
                assert_eq!(
                    host_context.len(),
                    1,
                    "macro head has canonical module context"
                );
                let host_context = host_context[0].row();
                let artifact = crate::analyzer::resolution::lower_resolution_facts_for_selection(
                    fragment,
                    &self.ready.shared_names(),
                    Language::Rust,
                    facts,
                );
                let Some(artifact) = artifact.instantiate_macro_input(
                    selected_macro_capture_digest(input.invocation, &input.tree, &arm),
                    checkpoint,
                    checkpoint_scope,
                    module_scope,
                    cancellation,
                ) else {
                    return Ok(SelectedResolutionStageOutcome::Cancelled);
                };
                use super::resolution_publication::{
                    ResolutionCapsuleKey, ResolutionCapsuleReferenceContext,
                    ResolutionCapsuleReferenceOwner,
                };

                let owner = match seed.reference_owner() {
                    None => ResolutionCapsuleReferenceOwner::Unknown,
                    Some(None) => ResolutionCapsuleReferenceOwner::Root,
                    Some(Some(owner)) => {
                        match persisted.semantic_provenance(owner, cancellation)? {
                            Some(SelectedSemanticProvenance::FragmentLocal(local)) => {
                                assert_eq!(
                                    local.mount().ordinal(),
                                    host.ordinal(),
                                    "macro reference owner belongs to its host"
                                );
                                ResolutionCapsuleReferenceOwner::HostLocal(local.local_key())
                            }
                            None => return Ok(SelectedResolutionStageOutcome::Cancelled),
                            other => {
                                panic!("original macro reference owner must be ordinary: {other:?}")
                            }
                        }
                    }
                };
                let mut references = Vec::new();
                for site in artifact.lexical().semantics() {
                    if site.role() != LoweredSemanticRole::Reference {
                        continue;
                    }
                    let metadata = site
                        .site_metadata()
                        .expect("macro reference has source metadata");
                    if site.published_site_metadata().is_none() {
                        assert_eq!(
                            metadata.site_kind(),
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::SyntheticReference,
                            "only synthetic macro references lack a published source range"
                        );
                        continue;
                    }
                    let token = input
                        .tree
                        .tokens
                        .iter()
                        .position(|token| {
                            token.start_byte == metadata.start_byte()
                                && token.end_byte == metadata.end_byte()
                        })
                        .unwrap_or_else(|| {
                            let relative = metadata
                                .start_byte()
                                .checked_sub(input.tree.start_byte)
                                .zip(metadata.end_byte().checked_sub(input.tree.start_byte));
                            let reference_text = relative
                                .and_then(|(start, end)| input.tree.source.get(start..end))
                                .map(|text| text.chars().take(256).collect::<String>());
                            let overlapping_tokens = input
                                .tree
                                .tokens
                                .iter()
                                .enumerate()
                                .filter(|(_, token)| {
                                    token.start_byte < metadata.end_byte()
                                        && metadata.start_byte() < token.end_byte
                                })
                                .map(|(ordinal, token)| {
                                    (ordinal, token.syntax_kind.as_str(), token.start_byte, token.end_byte)
                                })
                                .collect::<Vec<_>>();
                            panic!(
                                "lowered macro reference has no canonical token occurrence: \
                                 path={file:?}, invocation_start={start}, macro={name:?}, arm={}, \
                                 invocation_occurrence={:?}, reference_span={}..{}, reference_text={reference_text:?}, \
                                 overlapping_input_tokens={overlapping_tokens:?}",
                                arm.arm_index,
                                input.invocation,
                                metadata.start_byte(),
                                metadata.end_byte(),
                            )
                        });
                    references.push(ResolutionCapsuleReferenceContext {
                        semantic_key: ResolutionLocalKey::new(i64::from(
                            site.semantic()
                                .local_key()
                                .expect("dense capsule semantic is producer-local"),
                        )),
                        source_site: site.site(),
                        host_occurrence: input.occurrences[token],
                        module_context: host_context.module_context(),
                        module_declaration: host_context.module_declaration(),
                        reference_owner: owner,
                    });
                }
                if occurrence_start_lines.is_none() {
                    let loaded_occurrence_start_lines = {
                        let mut statement =
                            connection.prepare_cached(SELECTED_MACRO_OCCURRENCE_LINES_SQL)?;
                        let mut rows = statement.query([capsule.blob_id()])?;
                        let mut lines = Vec::<Option<usize>>::new();
                        while let Some(row) = rows.next()? {
                            let occurrence: usize = row.get(0)?;
                            let line: usize = row.get(1)?;
                            if lines.len() <= occurrence {
                                lines.resize(occurrence + 1, None);
                            }
                            assert!(
                                lines[occurrence].replace(line).is_none(),
                                "one source occurrence arena row per occurrence id"
                            );
                        }
                        lines
                            .into_iter()
                            .map(|line| {
                                line.expect("source occurrence arena indexes are contiguous")
                            })
                            .collect::<Vec<_>>()
                    };
                    occurrence_start_lines = Some(loaded_occurrence_start_lines);
                    #[cfg(any(test, feature = "test-support"))]
                    SELECTED_MACRO_OCCURRENCE_LINE_QUERY_COUNT
                        .with(|count| count.set(count.get() + 1));
                }
                let input_line = *occurrence_start_lines
                    .as_ref()
                    .expect("macro occurrence lines were loaded")
                    .get(input.occurrences[0].get() as usize)
                    .expect("macro input references a source occurrence in its host arena");
                let key = ResolutionCapsuleKey::new(
                    host.blob_oid(),
                    input.invocation,
                    definition_host.blob_oid(),
                    declaration,
                    arm.arm_index,
                    host.producer_epoch().to_owned(),
                );
                match self.prepare_publish_macro_capsule(
                    &host,
                    key,
                    checkpoint,
                    module_scope,
                    artifact,
                    &lowered_input,
                    input_line,
                    references,
                    cancellation,
                    staging_cap,
                )? {
                    SelectedResolutionStageOutcome::Ready => {}
                    terminal => return Ok(terminal),
                }
                if stage
                    .admit_macro_head_pair(
                        &host,
                        head,
                        seed.node(),
                        &definition_host,
                        definition,
                        definition_node,
                        self.ready
                            .identity_content_digest(head.into(), cancellation)?,
                        self.ready
                            .identity_content_digest(definition.into(), cancellation)?,
                        cancellation,
                    )?
                    .is_none()
                {
                    return Ok(SelectedResolutionStageOutcome::Cancelled);
                }
                #[cfg(any(test, feature = "test-support"))]
                if let Some(hook) =
                    AFTER_MACRO_HEAD_ADMIT_HOOK_FOR_TEST.with(|slot| slot.borrow_mut().take())
                {
                    hook();
                }
            }
        }
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionStageOutcome::Cancelled);
        }
        let input_identity = input_identity.finish();
        let mut overlay_cache_key =
            CanonicalHasher::new(b"bifrost-selected-macro-include-overlay-cache:v1");
        overlay_cache_key.field("selection", &self.ready.inventory.fingerprint());
        overlay_cache_key.field("macro-input-set", &input_identity);
        let overlay_cache_key = overlay_cache_key.finish();
        let cache = &self.ready.store.cache_budget;
        if let Some(overlay) = cache.rust_macro_include_overlay(&overlay_cache_key) {
            if !self.apply_selected_macro_include_overlay_plan(
                &overlay,
                cancellation,
                staging_cap,
            )? {
                return Ok(SelectedResolutionStageOutcome::Cancelled);
            }
            return Ok(SelectedResolutionStageOutcome::Ready);
        }
        let Some(overlay) =
            self.build_selected_macro_include_overlay_plan(files, connection, cancellation)?
        else {
            return Ok(SelectedResolutionStageOutcome::Cancelled);
        };
        if !self.apply_selected_macro_include_overlay_plan(&overlay, cancellation, staging_cap)? {
            return Ok(SelectedResolutionStageOutcome::Cancelled);
        }
        cache.insert_rust_macro_include_overlay(overlay_cache_key, overlay);
        Ok(SelectedResolutionStageOutcome::Ready)
    }

    fn build_selected_macro_include_overlay_plan(
        &self,
        files: &[String],
        connection: &rusqlite::Connection,
        cancellation: &CancellationToken,
    ) -> Result<Option<PreparedMacroIncludeOverlay>> {
        let persisted = self.ready.lexical_source();
        let mut include_scopes = BTreeMap::<
            (BindingFragmentId, ResolutionScopeId),
            BTreeSet<(BindingFragmentId, ResolutionScopeId)>,
        >::new();
        let mut facts_by_fragment = HashMap::default();
        let mut pending_hosts = files.iter().map(PathBuf::from).collect::<Vec<_>>();
        let mut visited_hosts = HashSet::default();
        while let Some(host_file) = pending_hosts.pop() {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if !visited_hosts.insert(host_file.clone()) {
                continue;
            }
            let Some(host) = self.rust_macro_capsule(&selected_path_key(&host_file))? else {
                continue;
            };
            let Some(host_facts) =
                self.selected_rust_usage_facts_shared(&host_file, cancellation)?
            else {
                continue;
            };
            facts_by_fragment.insert(host.mount().fragment(), host_facts.clone());
            let host_path = crate::path_utils::normalize_pattern(&host_file.to_string_lossy());
            for edge in &host_facts.include_edges {
                let included = connection
                    .prepare_cached(rust_crate_context::MACRO_INCLUDED_FILE)?
                    .query_map(rusqlite::params![host_path, edge.relative_path], |row| {
                        row.get::<_, String>(0)
                    })?
                    .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                for included_file in included {
                    let included_file = PathBuf::from(included_file);
                    let Some(included) =
                        self.rust_macro_capsule(&selected_path_key(&included_file))?
                    else {
                        continue;
                    };
                    if let Some(facts) =
                        self.selected_rust_usage_facts_shared(&included_file, cancellation)?
                    {
                        facts_by_fragment.insert(included.mount().fragment(), facts);
                    }
                    let scope: Option<u32> = connection
                        .prepare_cached(
                            "SELECT i.native_scope
                             FROM source_rust_macro_inputs AS i
                             WHERE i.blob_id=?1 AND i.invocation_start_byte=?2",
                        )?
                        .query_row(
                            rusqlite::params![host.blob_id(), edge.include_start],
                            |row| row.get::<_, Option<u32>>(0),
                        )
                        .optional()?
                        .flatten();
                    let Some(scope) = scope else {
                        continue;
                    };
                    let host_scope = (host.mount().fragment(), ResolutionScopeId::new(scope));
                    let included_scope = (included.mount().fragment(), ResolutionScopeId::new(0));
                    include_scopes
                        .entry(host_scope)
                        .or_default()
                        .insert(included_scope);
                    include_scopes
                        .entry(included_scope)
                        .or_default()
                        .insert(host_scope);
                    pending_hosts.push(included_file);
                }
            }
        }

        let mut visited_scopes = BTreeSet::new();
        let mut components = Vec::new();
        let mut path_count = 0usize;
        let mut binding_pair_count = 0usize;
        for &initial in include_scopes.keys() {
            if !visited_scopes.insert(initial) {
                continue;
            }
            let mut pending = vec![initial];
            let mut component = vec![initial];
            while let Some(scope) = pending.pop() {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                for &adjacent in &include_scopes[&scope] {
                    if visited_scopes.insert(adjacent) {
                        pending.push(adjacent);
                        component.push(adjacent);
                    }
                }
            }

            let mut include_demands = BTreeMap::new();
            let mut explicit_names = HashSet::default();
            let mut prepared_scopes = Vec::with_capacity(component.len());
            for &(fragment, scope) in &component {
                let mount = self
                    .ready
                    .inventory
                    .mount_record_for_fragment(fragment)?
                    .expect("splice scope is mounted");
                let source = facts_by_fragment
                    .get(&fragment)
                    .expect("splice scope has source facts");
                explicit_names.extend(
                    source
                        .import_targets
                        .iter()
                        .filter(|import| import.native_scope == Some(scope) && !import.is_glob)
                        .filter_map(|import| import.bound_name.clone()),
                );
                let Some(recipes) = persisted.lookup_recipes(mount.ordinal(), cancellation)? else {
                    return Ok(None);
                };
                for recipe in recipes {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    if !matches!(
                        recipe.namespace(),
                        ResolutionNamespace::Type
                            | ResolutionNamespace::Value
                            | ResolutionNamespace::Macro
                    ) {
                        continue;
                    }
                    assert_eq!(
                        recipe.identity_domain(),
                        language_identity_domain(Language::Rust)
                    );
                    include_demands.insert(recipe.semantic(&self.ready.shared_names()), recipe);
                }
                let Some(destination) =
                    persisted.scope_head_node_of(fragment, scope, cancellation)?
                else {
                    return Ok(None);
                };
                prepared_scopes.push((fragment, scope, destination));
            }
            let mut origins = Vec::with_capacity(component.len());
            for &(origin_fragment, origin_scope) in &component {
                let original_paths =
                    persisted.include_scope_paths(origin_fragment, origin_scope, cancellation)?;
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let source = facts_by_fragment
                    .get(&origin_fragment)
                    .expect("glob origin has source facts");
                let mut present_imports = HashSet::default();
                for (identity, path) in &original_paths {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    if let Some(SelectedRootPathHalf::Import {
                        route,
                        demand,
                        anchor,
                        ..
                    }) = crate::analyzer::resolution::classify_selected_root_path_half(
                        &persisted,
                        *identity,
                        path,
                        cancellation,
                    )? {
                        present_imports.insert((route, demand, anchor));
                    }
                }
                let mut globs = Vec::new();
                for import in source
                    .import_targets
                    .iter()
                    .filter(|import| import.is_glob && import.native_scope == Some(origin_scope))
                {
                    for demand in include_demands
                        .values()
                        .filter(|demand| !explicit_names.contains(demand.spelling()))
                    {
                        let route = import
                            .module_path
                            .iter()
                            .map(|name| {
                                ResolutionLookupSemanticRecipe::new(
                                    Language::Rust,
                                    demand.namespace(),
                                    name,
                                )
                                .semantic(&self.ready.shared_names())
                            })
                            .collect::<Vec<_>>();
                        let anchor = if import.leading_absolute {
                            ResolutionRootImportAnchor::Absolute
                        } else {
                            ResolutionRootImportAnchor::Lexical
                        };
                        let key = (
                            route.into_boxed_slice(),
                            demand.semantic(&self.ready.shared_names()),
                            anchor,
                        );
                        if present_imports.insert(key) {
                            globs.push(PreparedMacroIncludeGlob {
                                import: import.clone(),
                                demand: demand.clone(),
                            });
                        }
                    }
                }

                let ends = original_paths
                    .iter()
                    .map(|(_, path)| path.end().node())
                    .collect::<Vec<_>>();
                let classifications = persisted.classify_endpoint_nodes(&ends, cancellation)?;
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let paths = original_paths
                    .into_iter()
                    .zip(classifications)
                    .map(
                        |((identity, path), classification)| PreparedMacroIncludePath {
                            identity,
                            path,
                            end_kind: classification
                                .definition()
                                .map(BindingNodeKind::Definition)
                                .unwrap_or(BindingNodeKind::Scope),
                        },
                    )
                    .collect::<Vec<_>>();
                path_count += paths.len() + globs.len();
                binding_pair_count +=
                    (paths.len() + globs.len()) * prepared_scopes.len().saturating_sub(1);
                origins.push(PreparedMacroIncludeOrigin {
                    fragment: origin_fragment,
                    scope: origin_scope,
                    paths,
                    globs,
                });
            }
            components.push(PreparedMacroIncludeComponent {
                scopes: prepared_scopes,
                origins,
            });
        }
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        Ok(Some(PreparedMacroIncludeOverlay {
            components,
            path_count,
            binding_pair_count,
        }))
    }

    fn apply_selected_macro_include_overlay_plan(
        &self,
        overlay: &PreparedMacroIncludeOverlay,
        cancellation: &CancellationToken,
        staging_cap: &super::resolution_selection::MacroFrontierStagingCap<'_, 'store>,
    ) -> Result<bool> {
        use crate::analyzer::resolution::LoweredResolutionFragment;

        let persisted = self.ready.lexical_source();
        let stage =
            super::resolution_stage::SelectedResolutionStage::for_macro_frontier(staging_cap);
        let mut mount_records = HashMap::default();
        for component in &overlay.components {
            for &(fragment, _, _) in &component.scopes {
                if mount_records.contains_key(&fragment) {
                    continue;
                }
                let mount = self
                    .ready
                    .inventory
                    .mount_record_for_fragment(fragment)?
                    .expect("splice scope is mounted");
                mount_records.insert(fragment, mount);
            }
        }

        let mut generated = Vec::new();
        let mut generated_ends = Vec::new();
        for (component_index, component) in overlay.components.iter().enumerate() {
            for (origin_index, origin) in component.origins.iter().enumerate() {
                if cancellation.is_cancelled() {
                    return Ok(false);
                }
                let origin_mount = mount_records
                    .get(&origin.fragment)
                    .expect("include origin is a component scope");
                for glob in &origin.globs {
                    let (lexical, catalog) = LoweredResolutionFragment::selected_include_glob(
                        origin.fragment,
                        &self.ready.shared_names(),
                        &glob.import,
                        &glob.demand,
                    );
                    let Some((identity, path)) =
                        stage.admit_include_glob(origin_mount, lexical, catalog, cancellation)?
                    else {
                        return Ok(false);
                    };
                    generated_ends.push(path.end().node());
                    generated.push((component_index, origin_index, identity, path));
                }
            }
        }
        let generated_classifications =
            persisted.classify_endpoint_nodes(&generated_ends, cancellation)?;
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut generated_by_origin = overlay
            .components
            .iter()
            .map(|component| vec![Vec::new(); component.origins.len()])
            .collect::<Vec<Vec<Vec<PreparedMacroIncludePath>>>>();
        for ((component, origin, identity, path), classification) in
            generated.into_iter().zip(generated_classifications)
        {
            generated_by_origin[component][origin].push(PreparedMacroIncludePath {
                identity,
                path,
                end_kind: classification
                    .definition()
                    .map(BindingNodeKind::Definition)
                    .unwrap_or(BindingNodeKind::Scope),
            });
        }

        let mut pairs = Vec::with_capacity(overlay.binding_pair_count);
        for (component_index, component) in overlay.components.iter().enumerate() {
            for (origin_index, origin) in component.origins.iter().enumerate() {
                let origin_mount = mount_records
                    .get(&origin.fragment)
                    .expect("include origin is a component scope");
                for path in origin
                    .paths
                    .iter()
                    .chain(&generated_by_origin[component_index][origin_index])
                {
                    for &(destination_fragment, destination_scope, destination) in &component.scopes
                    {
                        if (destination_fragment, destination_scope)
                            == (origin.fragment, origin.scope)
                        {
                            continue;
                        }
                        let destination_mount = mount_records
                            .get(&destination_fragment)
                            .expect("splice scope is mounted");
                        pairs.push(super::resolution_stage::SelectedIncludeBindingPair {
                            destination_host: destination_mount,
                            destination,
                            origin_host: origin_mount,
                            original_identity: path.identity,
                            original: &path.path,
                            path_content: self.ready.identity_content_digest(
                                path.identity.path().into(),
                                cancellation,
                            )?,
                            destination_content: self
                                .ready
                                .identity_content_digest(destination.into(), cancellation)?,
                            end_kind: path.end_kind,
                        });
                    }
                }
            }
        }
        Ok(stage
            .admit_include_binding_pairs(&pairs, cancellation)?
            .is_some())
    }

    /// Forget what the textual-macro module walk has answered so far.
    ///
    /// Called at a crate-stage boundary, where a whole-workspace request would
    /// otherwise accumulate one `RustUsageFacts` per file every stage's walks
    /// read. Nothing else in the request refers to these answers, so dropping
    /// them can only cost a reread.
    #[doc(hidden)]
    pub fn clear_selected_macro_walk_answers(&self) {
        self.ready.macro_walk.clear();
        self.ready.macro_inputs.clear();
    }

    /// Prepare generated frontiers only for files admitted by this query.
    #[doc(hidden)]
    pub fn prepare_selected_macro_frontiers_for_files(
        &self,
        files: &[&Path],
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionStageOutcome> {
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(SelectedResolutionStageOutcome::Stale(reason));
        }
        let outcome = self.prepare_selected_macro_frontiers_for_files_inner(files, cancellation)?;
        Ok(self.ready.latch_stage_outcome(outcome))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn prepare_selected_macro_frontiers_for_files_inner(
        &self,
        files: &[&Path],
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionStageOutcome> {
        let inventory = &self.ready.inventory;
        let reader =
            brokk_bifrost_core::cache_db::sql_profile::connection_tag(inventory.connection());
        let reads = self.macro_frontier_reads.as_deref();
        let active_model_set_hash = self
            .ready
            .model_authority
            .as_ref()
            .map(|authority| authority.active_model_set_hash());
        let store_identity = inventory.store_identity();
        let note =
            |hit, reason| macro_frontier_cache_note(reads, reader, store_identity, hit, reason);
        crate::profiling::note_with(|| {
            format!("rust_caller::macro_front_request reader={reader:?}")
        });
        if let Some((reason, terminal)) = self.macro_front_interruption(cancellation) {
            note(false, reason);
            return Ok(terminal);
        }
        let uncached = |reason| {
            if !self.needs_macro_frontier_check(files) {
                self.ready.inventory.enable_derive_helper_decisions();
                if let Some((interruption_reason, terminal)) =
                    self.macro_front_interruption(cancellation)
                {
                    note(false, interruption_reason);
                    return Ok(terminal);
                }
                note(false, reason);
                return Ok(SelectedResolutionStageOutcome::Ready);
            }
            self.certified_macro_frontier_key.replace(None);
            let frontier_guard = self.begin_macro_frontier_transaction();
            let outcome = self.prepare_selected_macro_frontiers_uncached(
                files,
                cancellation,
                &frontier_guard,
            );
            if matches!(&outcome, Ok(SelectedResolutionStageOutcome::Ready))
                && let Some((reason, terminal)) = self.macro_front_interruption(cancellation)
            {
                note(false, reason);
                return Ok(terminal);
            }
            if matches!(&outcome, Ok(SelectedResolutionStageOutcome::Ready)) {
                frontier_guard.commit();
            }
            note(
                false,
                match &outcome {
                    Ok(SelectedResolutionStageOutcome::Ready) => reason,
                    Ok(SelectedResolutionStageOutcome::Cancelled) => "builder_cancelled",
                    Ok(SelectedResolutionStageOutcome::Stale(_)) => "builder_stale",
                    Ok(SelectedResolutionStageOutcome::Unavailable(_)) => "builder_unavailable",
                    Err(_) => "builder_error",
                },
            );
            outcome
        };
        let Some(reads) = reads else {
            return uncached("no_receipt_channel");
        };
        self.ready.first_macro_frontier_request_seen.set(true);
        if !self.macro_front_is_pristine() {
            return uncached("non_pristine");
        }
        let masks = match inventory.overlay_masks() {
            Ok(masks) => masks,
            Err(error) => {
                note(false, "overlay_validation_error");
                return Err(error);
            }
        };
        if !masks.is_empty() || !self.ready.content_mounts.is_empty() {
            return uncached("transient_overlay");
        }
        // Inside a pinned read snapshot the data version is unreadable, and an
        // in-snapshot value could not see another connection's commit anyway.
        // Pause the stage read so every probe below is a live autocommit read:
        // the lookup, a hit's restore and its verification, and a build's
        // post-build checks and capture. Only the cold build itself runs
        // resumed, to keep its batched WAL lock.
        let mut stage_read_pause = StageReadPause::new(inventory);
        stage_read_pause.pause()?;
        let data_version = match inventory.publication_data_version() {
            Ok(Some(version)) => version,
            Ok(None) => {
                stage_read_pause.resume()?;
                return uncached("data_version_unavailable");
            }
            Err(error) => {
                note(false, "data_version_error");
                return Err(error);
            }
        };
        let mut requested_files = files
            .iter()
            .map(|file| PathBuf::from(canonical_macro_caller_key(file)))
            .collect::<Vec<_>>();
        requested_files.sort_unstable();
        requested_files.dedup();
        let key = MacroFrontKey {
            requested_files,
            selection_fingerprint: inventory.fingerprint(),
            routing_digest: inventory.routing_digest(),
            scope_identity: inventory.scope_identity(),
            analysis_generation: self.ready.analysis_generation,
            main_data_version: data_version,
        };
        if inventory.retained_macro_frontier.borrow().is_none() {
            inventory
                .retained_macro_frontier
                .replace(Some(Box::new(RetainedMacroFrontier::new(
                    self.ready.store.retention_budget(),
                ))));
        }
        let mut cache = inventory.retained_macro_frontier.borrow_mut();
        let cache = cache.as_mut().expect("macro region initialized");
        let mut miss_reason = cache.miss_reason(&key);
        if cache
            .main_data_version
            .is_some_and(|prior| prior != data_version)
        {
            cache.region.invalidate_all();
        }
        cache.main_data_version = Some(data_version);
        let retained = match cache.region.get(&key) {
            Some(retained)
                if reads.receipt_is_reusable(retained.receipt.as_ref(), active_model_set_hash) =>
            {
                Some(retained)
            }
            Some(_) => {
                miss_reason = "receipt_changed";
                None
            }
            None => None,
        };
        if let Some(retained) = retained {
            if let Some((reason, terminal)) = self.macro_front_interruption(cancellation) {
                note(false, reason);
                return Ok(terminal);
            }
            let mut restore_cap = inventory.begin_macro_frontier_staging();
            let restore_guard = super::resolution_stage::StageTransitionGuard::begin_restore(
                inventory,
                &self.ready.terminal_stale,
            )?;
            if let Err(error) = retained.restore(self, &restore_cap) {
                note(false, "restore_error");
                return Err(error);
            }
            #[cfg(any(test, feature = "test-support"))]
            if let Some(hook) =
                AFTER_MACRO_RESTORE_HOOK_FOR_TEST.with(|slot| slot.borrow_mut().take())
            {
                hook();
            }
            if let Some((reason, terminal)) = self.macro_front_interruption(cancellation) {
                note(false, reason);
                return Ok(terminal);
            }
            match inventory.publication_data_version() {
                Ok(Some(version)) if version == key.main_data_version => {}
                // Main's data version is a cheap drift probe. An opportunistic
                // collection or this operation's own immutable-capsule
                // publication can advance it without moving the selection,
                // and the builder path below keeps such an answer Ready but
                // unretained for exactly that reason. Re-read the exact
                // selection before rejecting a certified front (#15515).
                Ok(_) => match inventory.current_selection_fingerprint(cancellation)? {
                    super::resolution_selection::CurrentSelectionFingerprint::Ready(
                        fingerprint,
                    ) if fingerprint == key.selection_fingerprint => {
                        note(false, "restore_data_version_changed_selection_current");
                    }
                    super::resolution_selection::CurrentSelectionFingerprint::Cancelled => {
                        note(false, "restore_revalidation_cancelled");
                        return Ok(SelectedResolutionStageOutcome::Cancelled);
                    }
                    super::resolution_selection::CurrentSelectionFingerprint::Stale(reason) => {
                        note(false, "restore_selection_stale");
                        return Ok(SelectedResolutionStageOutcome::Stale(reason));
                    }
                    super::resolution_selection::CurrentSelectionFingerprint::Ready(_) => {
                        note(false, "restore_data_version_changed");
                        return Ok(SelectedResolutionStageOutcome::Stale(
                            SelectedResolutionStale::MountInventoryChanged,
                        ));
                    }
                },
                Err(error) => {
                    note(false, "restore_data_version_error");
                    return Err(error);
                }
            }
            let checked_files = retained.checked_files.clone();
            let overlay = retained.overlay.clone();
            let prepared_files = retained.prepared_files.clone();
            if let Some((reason, terminal)) = self.macro_front_interruption(cancellation) {
                note(false, reason);
                return Ok(terminal);
            }
            *self.ready.checked_macro_frontier_files.borrow_mut() = checked_files;
            *self.ready.macro_overlay.borrow_mut() = overlay;
            *self.ready.prepared_macro_files.borrow_mut() = prepared_files;
            inventory.enable_derive_helper_decisions();
            restore_guard.commit();
            restore_cap.commit_clean();
            self.certified_macro_frontier_key.replace(Some(key.clone()));
            reads.replay(retained.receipt.as_ref());
            cache.observe_key(&key);
            stage_read_pause.resume()?;
            note(true, "exact_set");
            return Ok(SelectedResolutionStageOutcome::Ready);
        }
        crate::profiling::note_with(|| {
            format!("rust_caller::macro_front_lookup_miss reader={reader:?} reason={miss_reason}")
        });
        stage_read_pause.resume()?;
        let frontier_guard = self.begin_macro_frontier_transaction();
        let built = (|| -> Result<(
            SelectedResolutionStageOutcome,
            Option<MacroFrontOutput>,
            Option<&'static str>,
            bool,
        )> {
            let mut prepare = || {
                self.prepare_selected_macro_frontiers_uncached(files, cancellation, &frontier_guard)
            };
            let (outcome, receipt) = reads.capture(active_model_set_hash, &mut prepare);
            match &outcome {
                Ok(SelectedResolutionStageOutcome::Ready) => {}
                Ok(SelectedResolutionStageOutcome::Cancelled) => {
                    note(false, "builder_cancelled");
                    return Ok((SelectedResolutionStageOutcome::Cancelled, None, None, false));
                }
                Ok(SelectedResolutionStageOutcome::Stale(reason)) => {
                    note(false, "builder_stale");
                    return Ok((
                        SelectedResolutionStageOutcome::Stale(reason.clone()),
                        None,
                        None,
                        false,
                    ));
                }
                Ok(SelectedResolutionStageOutcome::Unavailable(reason)) => {
                    note(false, "builder_unavailable");
                    return Ok((
                        SelectedResolutionStageOutcome::Unavailable(reason.clone()),
                        None,
                        None,
                        false,
                    ));
                }
                Err(_) => {
                    note(false, "builder_error");
                    return outcome.map(|value| (value, None, None, false));
                }
            }
            // A terminal requester state is never merely an optional-admission refusal.
            if let Some((reason, terminal)) = self.macro_front_interruption(cancellation) {
                note(false, reason);
                return Ok((terminal, None, None, false));
            }
            if !reads.receipt_is_reusable(receipt.as_ref(), active_model_set_hash) {
                return Ok((
                    SelectedResolutionStageOutcome::Ready,
                    None,
                    Some("receipt_uncertifiable"),
                    false,
                ));
            }
            // A certified builder can publish immutable capsules itself. Like the pre-PR
            // cold path, this is Ready, but its pre-build key must not retain the result.
            // The checks and the capture read live autocommit state, resumed below.
            stage_read_pause.pause()?;
            match inventory.publication_data_version() {
                Ok(Some(version)) if version == key.main_data_version => {}
                Ok(_) => {
                    return Ok((
                        SelectedResolutionStageOutcome::Ready,
                        None,
                        Some("unretained_data_version_advanced_during_build"),
                        false,
                    ));
                }
                Err(error) => {
                    note(false, "post_build_data_version_error");
                    return Err(error);
                }
            }
            let captured = MacroFrontOutput::capture(self, receipt, reads);
            if let Some((reason, terminal)) = self.macro_front_interruption(cancellation) {
                note(false, reason);
                return Ok((terminal, None, None, false));
            }
            let output = match captured {
                Ok(Some(output)) => output,
                Ok(None) => {
                    // The frontier itself was certified (`receipt_is_reusable`
                    // + unchanged `main_data_version`), even though budget
                    // pressure refused retaining a copy of the snapshot.
                    return Ok((
                        SelectedResolutionStageOutcome::Ready,
                        None,
                        Some("construction_refused"),
                        true,
                    ));
                }
                Err(error) => {
                    eprintln!("macro frontier retention skipped: {error}");
                    return Ok((
                        SelectedResolutionStageOutcome::Ready,
                        None,
                        Some("capture_error"),
                        false,
                    ));
                }
            };
            match inventory.publication_data_version() {
                Ok(Some(version)) if version == key.main_data_version => {}
                Ok(_) => {
                    return Ok((
                        SelectedResolutionStageOutcome::Ready,
                        None,
                        Some("unretained_data_version_advanced_during_copy"),
                        false,
                    ));
                }
                Err(error) => {
                    note(false, "post_copy_data_version_error");
                    return Err(error);
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            if FORCE_MACRO_ADMISSION_REFUSAL.with(Cell::get) {
                return Ok((
                    SelectedResolutionStageOutcome::Ready,
                    None,
                    Some("forced_admission_refusal"),
                    true,
                ));
            }
            Ok((SelectedResolutionStageOutcome::Ready, Some(output), None, true))
        })();
        stage_read_pause.resume()?;
        let (outcome, retain_output, unretained_reason, frontier_certified) = built?;
        if matches!(outcome, SelectedResolutionStageOutcome::Ready) {
            if let Some((reason, terminal)) = self.macro_front_interruption(cancellation) {
                note(false, reason);
                return Ok(terminal);
            }
            frontier_guard.commit();
            self.certified_macro_frontier_key
                .replace(frontier_certified.then(|| key.clone()));
            if let Some(output) = retain_output {
                cache.observe_key(&key);
                let reserved_bytes = output.reserved_bytes();
                let admitted =
                    matches!(cache.region.insert(key, output), BudgetedValue::Retained(_));
                note(
                    false,
                    if admitted {
                        miss_reason
                    } else {
                        "admission_refused"
                    },
                );
                crate::profiling::note_with(|| {
                    let stats = cache.region.stats();
                    format!(
                        "rust_caller::macro_front_admission reader={reader:?} admitted={admitted} reserved_bytes={reserved_bytes} entries={} entry_metadata_bytes={} held_entry_metadata_bytes={} evictions={} refusals={}",
                        stats.entries,
                        stats.accounted_bytes,
                        stats.deferred_bytes,
                        stats.evictions,
                        stats.refused_admissions
                    )
                });
            } else if let Some(reason) = unretained_reason {
                note(false, reason);
            }
        }
        Ok(outcome)
    }

    fn macro_front_is_pristine(&self) -> bool {
        // Empty fronts advance ready bookkeeping without committing SQL, so
        // the SQL epochs correctly stay unchanged. Ready bookkeeping is also
        // input state: both must be pristine to reuse or retain a front.
        self.ready.inventory.macro_stage_is_pristine()
            && self.ready.checked_macro_frontier_files.borrow().is_empty()
            && self.ready.prepared_macro_files.borrow().is_empty()
            && self.ready.macro_overlay.borrow().prepared_files.is_empty()
    }

    /// Pure in-memory identity stamp (zero SQLite statements) for same-operation
    /// fast-path memo lookups. Returns `None` once the operation latches a
    /// terminal stale state, the project analysis generation advances, or the
    /// inventory is inside an open schema/boundary fence or paused/lost stage.
    #[doc(hidden)]
    pub fn operation_local_memo_stamp(
        &self,
        project_analysis_generation: u64,
    ) -> Option<OperationLocalMemoStamp> {
        if self.ready.terminal_stale().is_some() {
            return None;
        }
        if self.ready.project.analysis_generation() != self.ready.analysis_generation
            || self.ready.analysis_generation != project_analysis_generation
        {
            return None;
        }
        let inventory = &self.ready.inventory;
        let local_epoch = inventory.operation_local_memo_epoch()?;
        Some(OperationLocalMemoStamp {
            inventory_fingerprint: inventory.fingerprint(),
            scope_identity: inventory.scope_identity(),
            staged_read_epoch: inventory.staged_read_epoch(),
            operation_analysis_generation: self.ready.analysis_generation,
            stage_request_identity: local_epoch.stage_request_identity,
            temp_ddl_epoch: local_epoch.temp_ddl_epoch,
            temp_rollback_epoch: local_epoch.temp_rollback_epoch,
            stage_retraction_epoch: local_epoch.stage_retraction_epoch,
            stage_pause_epoch: local_epoch.stage_pause_epoch,
        })
    }

    /// Pure in-memory read-snapshot epochs (`binding_transaction_epoch`,
    /// `read_snapshot_epoch`) used to detect whether a promoted request-memo
    /// entry crossed a read-transaction boundary on this operation.
    #[doc(hidden)]
    pub fn read_snapshot_epochs(&self) -> (u64, u64) {
        self.ready.inventory.read_snapshot_epochs()
    }

    /// Verify (under attribution classifier isolation) that `main.data_version`
    /// still matches both `expected_data_version` and the staged baseline.
    #[doc(hidden)]
    pub fn publication_data_version_matches(&self, expected_data_version: i64) -> bool {
        let _classifier = brokk_bifrost_core::attribution::classifier_statements();
        let inventory = &self.ready.inventory;
        matches!(
            inventory.publication_data_version(),
            Ok(Some(version))
                if version == expected_data_version
                    && version == inventory.baseline_main_data_version()
        )
    }

    /// Whether a promoted request-memo entry stamped with `expected_data_version`
    /// and `expected_snapshot_epochs` is still current on this operation.
    ///
    /// Inside an active SQLite read transaction (`!conn.is_autocommit()`),
    /// another connection cannot change what this reader sees until the
    /// transaction ends and advances `read_snapshot_epochs`. In autocommit mode,
    /// every statement opens a fresh implicit snapshot, so we always verify
    /// `PRAGMA main.data_version` (under classifier statement isolation).
    #[doc(hidden)]
    pub fn promoted_publication_remains_current(
        &self,
        expected_data_version: i64,
        expected_snapshot_epochs: (u64, u64),
    ) -> bool {
        let inventory = &self.ready.inventory;
        if !inventory.is_autocommit()
            && inventory.read_snapshot_epochs() == expected_snapshot_epochs
        {
            return true;
        }
        self.publication_data_version_matches(expected_data_version)
    }

    /// Identity stamp returned when this operation's TEMP state is clean for a
    /// request-scoped Rust modeled-import memo (composed from orthogonal
    /// inventory primitives + connection-level ground truth + live project
    /// analysis generation).
    #[doc(hidden)]
    pub fn request_memo_caller_macro_stage_state(
        &self,
        caller: &Path,
    ) -> Option<RequestMemoCallerStageKey> {
        let _classifier = brokk_bifrost_core::attribution::classifier_statements();
        let inventory = &self.ready.inventory;
        if self.ready.terminal_stale().is_some() {
            crate::profiling::profile_count_labeled(
                "rust.modeled_stage_bypass",
                "terminal_stale",
                1,
            );
            return None;
        }
        if self.ready.project.analysis_generation() != self.ready.analysis_generation {
            crate::profiling::profile_count_labeled(
                "rust.modeled_stage_bypass",
                "generation_stale",
                1,
            );
            return None;
        }
        match inventory.clean_macro_request_scope_reject_reason() {
            Ok(None) => {}
            Ok(Some(reason)) => {
                crate::profiling::profile_count_labeled("rust.modeled_stage_bypass", reason, 1);
                return None;
            }
            Err(_) => {
                crate::profiling::profile_count_labeled(
                    "rust.modeled_stage_bypass",
                    "clean_scope_probe_error",
                    1,
                );
                return None;
            }
        }
        let Ok(Some(main_data_version)) = inventory.publication_data_version() else {
            crate::profiling::profile_count_labeled(
                "rust.modeled_stage_bypass",
                "data_version_unavailable",
                1,
            );
            return None;
        };
        if main_data_version != inventory.baseline_main_data_version() {
            crate::profiling::profile_count_labeled(
                "rust.modeled_stage_bypass",
                "main_publication_changed",
                1,
            );
            return None;
        }
        let store_identity = inventory.store_identity();
        let reader_serial = inventory.pooled_reader_serial();
        let routing_digest = inventory.routing_digest();
        let overlay_oids_digest = inventory.overlay_oids_digest();
        let operation_analysis_generation = self.ready.analysis_generation;
        let non_derive_content_epoch = inventory.non_derive_helper_content_epoch();
        let checked = self.ready.checked_macro_frontier_files.borrow();
        let prepared = self.ready.prepared_macro_files.borrow();
        let overlay = self.ready.macro_overlay.borrow();
        let content_epoch = inventory.staged_read_epoch().0;
        if content_epoch == 0
            && checked.is_empty()
            && prepared.is_empty()
            && overlay.prepared_files.is_empty()
        {
            return Some(RequestMemoCallerStageKey {
                caller_macro_staged: false,
                store_identity,
                reader_serial,
                main_data_version,
                routing_digest,
                overlay_oids_digest,
                operation_analysis_generation,
                non_derive_content_epoch,
            });
        }
        let canonical_str = canonical_macro_caller_key(caller);
        let canonical = PathBuf::from(&canonical_str);
        if checked.len() != 1 || !checked.contains(&canonical) {
            crate::profiling::profile_count_labeled(
                "rust.modeled_stage_bypass",
                if checked.is_empty() {
                    "checked_empty_with_content"
                } else if checked.len() > 1 {
                    "checked_multi_file"
                } else {
                    "checked_other_file"
                },
                1,
            );
            return None;
        }
        if !prepared.iter().all(|path| path == &canonical) {
            crate::profiling::profile_count_labeled(
                "rust.modeled_stage_bypass",
                "prepared_other_file",
                1,
            );
            return None;
        }
        if !overlay
            .prepared_files
            .iter()
            .all(|path| path == &canonical_str)
        {
            crate::profiling::profile_count_labeled(
                "rust.modeled_stage_bypass",
                "overlay_other_file",
                1,
            );
            return None;
        }
        let expected_frontier = MacroFrontKey {
            requested_files: vec![canonical],
            selection_fingerprint: inventory.fingerprint(),
            routing_digest,
            scope_identity: inventory.scope_identity(),
            analysis_generation: operation_analysis_generation,
            main_data_version,
        };
        if self.certified_macro_frontier_key.borrow().as_ref() != Some(&expected_frontier) {
            crate::profiling::profile_count_labeled(
                "rust.modeled_stage_bypass",
                "uncertified_macro_frontier",
                1,
            );
            return None;
        }
        Some(RequestMemoCallerStageKey {
            caller_macro_staged: true,
            store_identity,
            reader_serial,
            main_data_version,
            routing_digest,
            overlay_oids_digest,
            operation_analysis_generation,
            non_derive_content_epoch,
        })
    }

    fn macro_front_interruption(
        &self,
        cancellation: &CancellationToken,
    ) -> Option<(&'static str, SelectedResolutionStageOutcome)> {
        if cancellation.is_cancelled() {
            return Some(("cancelled", SelectedResolutionStageOutcome::Cancelled));
        }
        let actual = self.ready.project.analysis_generation();
        (actual != self.ready.analysis_generation).then_some((
            "generation_stale",
            SelectedResolutionStageOutcome::Stale(
                SelectedResolutionStale::TransientAnalysisGeneration {
                    expected: self.ready.analysis_generation,
                    actual,
                },
            ),
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn macro_front_state_digest_for_test(&self) -> Result<[u8; 32]> {
        MacroFrontOutput::state_digest(self)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn evict_macro_fronts_for_test(&self) {
        if let Some(cache) = self
            .ready
            .inventory
            .retained_macro_frontier
            .borrow()
            .as_ref()
        {
            cache.region.invalidate_all();
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn macro_front_data_version_for_test(&self) -> Result<Option<i64>> {
        self.ready.inventory.publication_data_version()
    }

    /// Record what SQLite rolling back the enclosing crate-stage transaction
    /// records, without arranging an interrupted TEMP write.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn mark_stage_transaction_lost_for_test(&self) {
        self.ready.inventory.mark_stage_transaction_lost_for_test();
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn macro_stage_producer_and_path_counts_for_test(&self) -> Result<(usize, usize)> {
        let connection = self.ready.inventory.connection();
        let producers: usize = connection.query_row(
            "SELECT COUNT(*) FROM temp.selected_resolution_stage_producers",
            [],
            |row| row.get(0),
        )?;
        let paths: usize = connection.query_row(
            "SELECT COUNT(*) FROM temp.selected_resolution_stage_paths",
            [],
            |row| row.get(0),
        )?;
        Ok((producers, paths))
    }

    fn needs_macro_frontier_check(&self, files: &[&Path]) -> bool {
        let checked = self.ready.checked_macro_frontier_files.borrow();
        files
            .iter()
            .any(|file| !checked.contains(Path::new(&canonical_macro_caller_key(file))))
    }

    fn begin_macro_frontier_transaction(&self) -> MacroFrontierTransactionGuard<'_, 'store> {
        MacroFrontierTransactionGuard {
            inventory: &self.ready.inventory,
            terminal_stale: &self.ready.terminal_stale,
            macro_overlay: &self.ready.macro_overlay,
            prepared_macro_files: &self.ready.prepared_macro_files,
            checked_macro_frontier_files: &self.ready.checked_macro_frontier_files,
            staging_cap: self.ready.inventory.begin_macro_frontier_staging(),
            stage: RefCell::new(None),
            added_overlay_files: RefCell::new(Vec::new()),
            added_prepared_macro_files: RefCell::new(Vec::new()),
            added_checked_files: RefCell::new(Vec::new()),
            committed: false,
        }
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn prepare_selected_macro_frontiers_uncached(
        &self,
        files: &[&Path],
        cancellation: &CancellationToken,
        tx: &MacroFrontierTransactionGuard<'_, 'store>,
    ) -> Result<SelectedResolutionStageOutcome> {
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionStageOutcome::Cancelled);
        }
        self.ready.inventory.enable_derive_helper_decisions();
        let normalized_files = files
            .iter()
            .map(|file| PathBuf::from(canonical_macro_caller_key(file)))
            .collect::<Vec<_>>();
        let needs_frontier_check = {
            let checked = self.ready.checked_macro_frontier_files.borrow();
            normalized_files.iter().any(|file| !checked.contains(file))
        };
        if !needs_frontier_check {
            return Ok(SelectedResolutionStageOutcome::Ready);
        }
        let _macro_timing = crate::profiling::scope("rust_caller::macro_frontiers");
        #[cfg(any(test, feature = "test-support"))]
        MACRO_FRONTIER_PREPARATIONS.with(|cell| cell.set(cell.get() + 1));
        let mut pending_callers = {
            let checked = self.ready.checked_macro_frontier_files.borrow();
            normalized_files
                .iter()
                .filter(|file| !checked.contains(*file))
                .cloned()
                .collect::<Vec<_>>()
        };
        pending_callers.sort_unstable();
        pending_callers.dedup();
        let pending_refs = pending_callers
            .iter()
            .map(PathBuf::as_path)
            .collect::<Vec<_>>();
        let macro_item_hosts = self.rust_macro_item_hosts(&pending_refs)?;
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionStageOutcome::Cancelled);
        }
        let mut requested = pending_callers;
        {
            let checked = self.ready.checked_macro_frontier_files.borrow();
            requested.extend(
                macro_item_hosts
                    .into_iter()
                    .map(|host| PathBuf::from(canonical_macro_caller_key(&host)))
                    .filter(|host| !checked.contains(host)),
            );
        }
        requested.sort_unstable();
        requested.dedup();
        let mut demanded = requested.clone();
        {
            let checked = self.ready.checked_macro_frontier_files.borrow();
            for file in &requested {
                let path = canonical_macro_caller_key(file);
                for host in self
                    .ready
                    .inventory
                    .connection()
                    .prepare_cached(rust_crate_context::MACRO_HOST_FILES)?
                    .query_map([path], |row| row.get::<_, String>(0))?
                {
                    let host = PathBuf::from(canonical_macro_caller_str(&host?));
                    if !checked.contains(&host) {
                        demanded.push(host);
                    }
                }
            }
        }
        demanded.sort_unstable();
        demanded.dedup();
        if demanded.is_empty() {
            return Ok(if cancellation.is_cancelled() {
                SelectedResolutionStageOutcome::Cancelled
            } else {
                SelectedResolutionStageOutcome::Ready
            });
        }
        let mut seen_macro_files = HashSet::default();
        let mut macro_files = Vec::new();
        for caller in &demanded {
            let Some(mount) = self.rust_macro_capsule(&canonical_macro_caller_key(caller))? else {
                continue;
            };
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionStageOutcome::Cancelled);
            }
            if mount
                .macro_rows()?
                .has_inputs(self.ready.inventory.connection(), mount.blob_id())?
            {
                let normalized =
                    canonical_macro_caller_str(mount.mount().persisted_relative_path());
                if seen_macro_files.insert(normalized.clone()) {
                    macro_files.push(normalized);
                }
            }
        }
        if macro_files.is_empty() {
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionStageOutcome::Cancelled);
            }
            tx.record_checked_files(demanded);
            return Ok(SelectedResolutionStageOutcome::Ready);
        }
        // Everything above only reads; the overlay and frontier preparation
        // below write TEMP stage rows.
        tx.begin_stage()?;
        if let outcome @ (SelectedResolutionStageOutcome::Cancelled
        | SelectedResolutionStageOutcome::Stale(_)
        | SelectedResolutionStageOutcome::Unavailable(_)) =
            self.prepare_selected_macro_reference_overlay(&macro_files, cancellation, tx)?
        {
            return Ok(outcome);
        }
        for file in &macro_files {
            if let outcome @ (SelectedResolutionStageOutcome::Cancelled
            | SelectedResolutionStageOutcome::Stale(_)
            | SelectedResolutionStageOutcome::Unavailable(_)) =
                self.prepare_selected_macro_file_frontiers(Path::new(file), cancellation, tx)?
            {
                return Ok(outcome);
            }
        }
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionStageOutcome::Cancelled);
        }
        tx.record_checked_files(demanded);
        Ok(SelectedResolutionStageOutcome::Ready)
    }

    #[doc(hidden)]
    pub fn prepare_selected_macro_frontiers(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionStageOutcome> {
        self.prepare_selected_macro_frontiers_for_files(&[caller], cancellation)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn selected_macro_input_rows(
        &self,
        capsule: &SelectedMacroCapsule,
        cancellation: &CancellationToken,
    ) -> Result<Option<BudgetedValue<AllocatedMacroInputRows>>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        // Keyed by the exact fill input. Blob rows are unique per (oid, lang,
        // parse_variant), so a content OID alone does not name one row set.
        let key = capsule.blob_id().to_string();
        if let Some(inputs) = self.ready.macro_inputs.0.get(&key) {
            return Ok(Some(BudgetedValue::Retained(inputs)));
        }
        let Some(inputs) = capsule.macro_rows()?.input_rows(
            self.ready.inventory.connection(),
            capsule.blob_id(),
            &|| !cancellation.is_cancelled(),
        )?
        else {
            return Ok(None);
        };
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        Ok(Some(
            self.ready
                .macro_inputs
                .0
                .insert(key, AllocatedMacroInputRows(inputs)),
        ))
    }

    /// One read of a capsule's macro input rows, and how many row sets the
    /// operation's memo holds afterwards.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn selected_macro_input_rows_probe_for_test(
        &self,
        capsule: &SelectedMacroCapsule,
        cancellation: &CancellationToken,
    ) -> Result<(String, usize)> {
        let rows = self
            .selected_macro_input_rows(capsule, cancellation)?
            .expect("an uncancelled read returns rows");
        Ok((
            format!("{:?}", *rows),
            self.ready.macro_inputs.0.stats().entries,
        ))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn prepare_selected_macro_file_frontiers(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
        tx: &MacroFrontierTransactionGuard<'_, 'store>,
    ) -> Result<SelectedResolutionStageOutcome> {
        debug_assert!(tx.stage_begun(), "macro stage write without a stage guard");
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(SelectedResolutionStageOutcome::Stale(reason));
        }
        let caller_key = canonical_macro_caller_key(caller);
        let normalized_caller = PathBuf::from(&caller_key);
        if self
            .ready
            .prepared_macro_files
            .borrow()
            .contains(&normalized_caller)
        {
            return Ok(SelectedResolutionStageOutcome::Ready);
        }
        let Some(mount) = self.rust_macro_capsule(&caller_key)? else {
            return Ok(SelectedResolutionStageOutcome::Ready);
        };
        let connection = self.ready.inventory.connection();
        let Some(inputs) = self.selected_macro_input_rows(&mount, cancellation)? else {
            return Ok(SelectedResolutionStageOutcome::Cancelled);
        };
        if inputs.is_empty() {
            return Ok(SelectedResolutionStageOutcome::Ready);
        }
        if let outcome @ (SelectedResolutionStageOutcome::Cancelled
        | SelectedResolutionStageOutcome::Stale(_)
        | SelectedResolutionStageOutcome::Unavailable(_)) = self
            .prepare_selected_macro_reference_overlay(
                std::slice::from_ref(&caller_key),
                cancellation,
                tx,
            )?
        {
            return Ok(self.ready.latch_stage_outcome(outcome));
        }
        let included_sources = connection
            .prepare_cached(rust_crate_context::MACRO_INCLUDE_STARTS)?
            .query_map([&caller_key], |row| {
                Ok((
                    row.get::<_, usize>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let stage =
            super::resolution_stage::SelectedResolutionStage::for_macro_frontier(tx.staging_cap());
        let host = self
            .ready
            .inventory
            .persisted_mount_record(mount.mount().ordinal())?
            .expect("macro frontier host is selected");
        for input in inputs.iter() {
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionStageOutcome::Cancelled);
            }
            if input.native_frontier.is_none() {
                continue;
            }
            let invocation = connection
                .prepare_cached(MACRO_INVOCATION_START_AND_NAME_SQL)?
                .query_row(
                    rusqlite::params![mount.blob_id(), input.invocation.get()],
                    |row| Ok((row.get::<_, usize>(0)?, row.get::<_, String>(1)?)),
                )
                .optional()?;
            let Some((start, name)) = invocation else {
                continue;
            };
            // A source-owned activation gap can be discharged only after the
            // same textual fold proves the defining crate's selected definition.
            let activation_gap: bool = connection.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM resolution_gap_reasons WHERE blob_id=?1 AND site=?2 AND origin=?3)"
            )?.query_row(rusqlite::params![mount.blob_id(), input.native_frontier.expect("frontier was checked").0.get(), super::resolution_prepare::resolution_rows::gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnprovenActivation))], |row| row.get(0))?;
            if activation_gap {
                match self.select_textual_macro_definition(caller, start, &name, cancellation)? {
                    RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Resolved(_)) => {}
                    RustSelectedBuildOutcome::Ready(
                        RustMacroDefinitionOutcome::UnprovenActivation
                        | RustMacroDefinitionOutcome::Missing { .. }
                        | RustMacroDefinitionOutcome::Ambiguous,
                    ) => continue,
                    RustSelectedBuildOutcome::Stopped => {
                        return Ok(SelectedResolutionStageOutcome::Cancelled);
                    }
                }
            }
            let mut included = false;
            for (_, path, blob) in included_sources
                .iter()
                .filter(|(edge, _, _)| *edge == start)
            {
                let Some(source) = self.ready.inventory.mount_record_for_path("rust", path)? else {
                    return Ok(SelectedResolutionStageOutcome::Unavailable(
                        SelectedResolutionUnavailable::MissingBlob {
                            storage_language: "rust".to_owned(),
                            persisted_relative_path: path.clone(),
                        },
                    ));
                };
                if source.blob_id() != *blob {
                    return Ok(self.ready.latch_stage_outcome(
                        SelectedResolutionStageOutcome::Stale(
                            SelectedResolutionStale::MountInventoryChanged,
                        ),
                    ));
                }
                match stage.close_included_macro_input(
                    &host,
                    input.invocation,
                    &source,
                    start,
                    cancellation,
                )? {
                    SelectedResolutionStageOutcome::Ready => included = true,
                    terminal => return Ok(self.ready.latch_stage_outcome(terminal)),
                }
            }
            if included {
                continue;
            }
            match stage.has_admitted_macro_input(host.ordinal(), input.invocation, cancellation)? {
                Some(true) => continue,
                Some(false) => {}
                None => return Ok(SelectedResolutionStageOutcome::Cancelled),
            }
            let matched = self.match_selected_textual_macro(
                caller,
                start,
                input.tree.start_byte,
                &name,
                cancellation,
            )?;
            let closes = match &matched {
                Some(Err(brokk_bifrost_rust::macro_matcher::MacroMatchError::NoArmMatched)) => true,
                Some(Ok(arm)) => {
                    let container = mount.macro_rows()?.item_container(
                        connection,
                        mount.blob_id(),
                        input.invocation,
                    )?;
                    let facts = brokk_bifrost_rust::macro_matcher::lower_selected_macro_input(
                        &input.tree,
                        arm,
                        container,
                    );
                    facts.identifiers.is_empty()
                        && facts.gaps.is_empty()
                        && facts.reference_enumeration_gaps.is_empty()
                }
                _ => false,
            };
            if !closes {
                continue;
            }
            let (definition_file, declaration) =
                match self.select_textual_macro_definition(caller, start, &name, cancellation)? {
                    RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Resolved(
                        selected,
                    )) => selected,
                    RustSelectedBuildOutcome::Ready(
                        RustMacroDefinitionOutcome::Missing { .. }
                        | RustMacroDefinitionOutcome::UnprovenActivation
                        | RustMacroDefinitionOutcome::Ambiguous,
                    ) => {
                        panic!("matched macro has a selected definition")
                    }
                    RustSelectedBuildOutcome::Stopped => {
                        return Ok(SelectedResolutionStageOutcome::Cancelled);
                    }
                };
            let Some(definition) = self
                .ready
                .inventory
                .mount_record_for_path("rust", &selected_path_key(&definition_file))?
            else {
                return Ok(SelectedResolutionStageOutcome::Unavailable(
                    SelectedResolutionUnavailable::MissingBlob {
                        storage_language: "rust".to_owned(),
                        persisted_relative_path: selected_path_key(&definition_file),
                    },
                ));
            };
            let outcome = match matched {
                Some(Err(brokk_bifrost_rust::macro_matcher::MacroMatchError::NoArmMatched)) => {
                    stage.close_unmatched_macro_input(
                        &host,
                        input.invocation,
                        &definition,
                        declaration,
                        cancellation,
                    )?
                }
                Some(Ok(arm)) => stage.close_empty_macro_input(
                    &host,
                    input.invocation,
                    &definition,
                    declaration,
                    arm.arm_index,
                    cancellation,
                )?,
                _ => unreachable!("only structurally closed macro input reaches publication"),
            };
            if !matches!(outcome, SelectedResolutionStageOutcome::Ready) {
                return Ok(self.ready.latch_stage_outcome(outcome));
            }
        }
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionStageOutcome::Cancelled);
        }
        tx.record_prepared_macro_file(normalized_caller);
        Ok(SelectedResolutionStageOutcome::Ready)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn select_imported_macro_definition(
        &self,
        caller: &Path,
        position: usize,
        name: &str,
        cancellation: &CancellationToken,
    ) -> Result<RustSelectedBuildOutcome<RustMacroDefinitionOutcome<(PathBuf, SourceDeclarationId)>>>
    {
        if cancellation.is_cancelled() {
            return Ok(RustSelectedBuildOutcome::Stopped);
        }
        let caller = crate::path_utils::normalize_pattern(&caller.to_string_lossy());
        let mut nearest = None;
        let mut selected = BTreeSet::new();
        let mut open = false;
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(rust_crate_context::SELECT_IMPORTED_MACRO_DEFINITION)?;
        for row in statement.query_map(rusqlite::params![caller, position, name], |row| {
            let candidate = row
                .get::<_, Option<u32>>(1)?
                .map(|id| {
                    Ok::<_, rusqlite::Error>((
                        PathBuf::from(row.get::<_, String>(0)?),
                        SourceDeclarationId::new(id),
                    ))
                })
                .transpose()?;
            Ok((candidate, (row.get::<_, i64>(2)?, row.get::<_, bool>(3)?)))
        })? {
            if cancellation.is_cancelled() {
                return Ok(RustSelectedBuildOutcome::Stopped);
            }
            let (candidate, rank) = row?;
            if nearest.is_some_and(|previous| rank > previous) {
                continue;
            }
            if nearest.is_none_or(|previous| rank < previous) {
                selected.clear();
                open = false;
                nearest = Some(rank);
            }
            if let Some(candidate) = candidate {
                selected.insert(candidate);
            } else {
                open = true;
            }
        }
        let outcome = if open {
            RustMacroDefinitionOutcome::UnprovenActivation
        } else if selected.len() == 1 {
            RustMacroDefinitionOutcome::Resolved(
                selected.pop_first().expect("unique selected macro"),
            )
        } else {
            RustMacroDefinitionOutcome::Missing {
                hazard_visible: false,
            }
        };
        Ok(RustSelectedBuildOutcome::Ready(outcome))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn attach_active_reverse_sql_work_trace(&self) {
        if !rust_reverse_rows::reverse_sql_work_trace_active() {
            return;
        }
        rust_reverse_rows::attach_reverse_sql_work_trace(self.ready.inventory.connection());
    }

    #[doc(hidden)]
    pub fn ensure_selected_rust_inputs(&self, cancellation: &CancellationToken) -> Result<bool> {
        Ok(!cancellation.is_cancelled())
    }

    fn ensure_selected_rust_inputs_in_session(
        &self,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<bool> {
        Ok(!cancellation.is_cancelled() && session.scope_step())
    }

    pub(crate) fn rust_demand_preparation_for_caller_in_session(
        &self,
        caller: &std::path::Path,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
    ) -> Result<SelectedRustCallerDemandOutcome> {
        if cancellation.is_cancelled() || session.is_some_and(|session| !session.scope_step()) {
            return Ok(SelectedRustCallerDemandOutcome::Cancelled);
        }
        {
            let retained = self.ready.rust_caller_demand.borrow();
            if let Some(retained) = retained
                .as_ref()
                .filter(|retained| retained.caller == caller)
            {
                return Ok(match &retained.prepared {
                    Some(prepared) => SelectedRustCallerDemandOutcome::Ready(prepared.clone()),
                    None => SelectedRustCallerDemandOutcome::Unavailable,
                });
            }
        }
        // Preparation is bounded by cancellation, never by the requesting
        // site's receiver budget: it is shared by every request in the file and
        // charging the first request for it is what made the five Rust #2767
        // sites answer `exceeded_budget` before they resolved anything.
        let outcome = self.build_rust_demand_preparation_for_caller(caller, cancellation, None)?;
        match &outcome {
            SelectedRustCallerDemandOutcome::Ready(prepared) => {
                self.ready
                    .rust_caller_demand
                    .replace(Some(RetainedRustCallerDemand {
                        caller: caller.to_path_buf(),
                        prepared: Some(prepared.clone()),
                    }));
            }
            SelectedRustCallerDemandOutcome::Unavailable => {
                self.ready
                    .rust_caller_demand
                    .replace(Some(RetainedRustCallerDemand {
                        caller: caller.to_path_buf(),
                        prepared: None,
                    }));
            }
            // A cancelled build produced nothing, so there is nothing to retain
            // and the next request must build it again.
            SelectedRustCallerDemandOutcome::Cancelled => {}
        }
        Ok(outcome)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn build_rust_demand_preparation_for_caller(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
    ) -> Result<SelectedRustCallerDemandOutcome> {
        if cancellation.is_cancelled() || session.is_some_and(|session| !session.scope_step()) {
            return Ok(SelectedRustCallerDemandOutcome::Cancelled);
        }
        let crate_keys = self.rust_crate_keys_for_file(caller, cancellation)?;
        if crate_keys.is_empty() {
            return Ok(SelectedRustCallerDemandOutcome::Unavailable);
        }
        // The topologies those keys name, read once for the whole file rather
        // than once per site: the root anchor is followed per owning Cargo
        // target, and a request made on behalf of one target must not follow
        // it into another. One primary-key seek per key, on a statement this
        // module already pins.
        let mut topologies = Vec::with_capacity(crate_keys.len());
        {
            let connection = self.ready.inventory.connection();
            let mut statement = connection.prepare_cached(rust_crate_context::CRATE)?;
            for key in &crate_keys {
                topologies.push(statement.query_row([key.as_slice()], |row| row.get::<_, i64>(0))?);
            }
        }
        topologies.sort_unstable();
        topologies.dedup();
        // The preparation is shared by every request in the file and carries no
        // declaration authority: a point request and a reverse confirmation
        // read a detached root's cfg atoms differently, and each attaches its
        // own policy below.
        Ok(SelectedRustCallerDemandOutcome::Ready(Arc::new(
            RustCallerDemand {
                contexts: self.empty_contexts(&ResolutionCompletion::Complete)?,
                crate_keys,
                demand: RustDemandPreparation::new(topologies.into_boxed_slice()),
            },
        )))
    }

    /// The scope's sources own the import and reference halves a bridge can
    /// leave from; its targets own the export halves a bridge can land on.
    /// Nothing outside those two mount sets is probed.
    #[doc(hidden)]
    pub fn rust_root_halves(
        &self,
        scope: &RustRootHalfScope,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
    ) -> Result<Option<(Vec<SelectedRootPathHalf>, ResolutionCompletion)>> {
        let persisted = self.ready.lexical_source();
        let mut halves = Vec::new();
        let mut completion = ResolutionCompletion::Complete;
        if !collect_selected_root_halves(
            &self.ready.context_identities,
            &persisted,
            &persisted,
            scope,
            cancellation,
            session,
            &mut halves,
            &mut completion,
        )? {
            return Ok(None);
        }
        let mut completions = vec![completion];
        for half in &halves {
            if let SelectedRootPathHalf::Export {
                incomplete_reasons, ..
            } = half
            {
                completions.push(if incomplete_reasons.is_empty() {
                    ResolutionCompletion::Complete
                } else {
                    ResolutionCompletion::incomplete(incomplete_reasons.iter().copied())
                });
            }
        }
        let Some(closed) = persisted.close_completions(&completions, cancellation)? else {
            return Ok(None);
        };
        let mut closed = closed.into_iter();
        let mut completion = closed.next().expect("top-level completion is first");
        for half in &mut halves {
            if let SelectedRootPathHalf::Export {
                incomplete_reasons, ..
            } = half
            {
                *incomplete_reasons = match closed.next().expect("one completion per export") {
                    ResolutionCompletion::Complete => Box::new([]),
                    ResolutionCompletion::Incomplete(reasons) => reasons.iter().copied().collect(),
                };
            }
        }
        assert!(closed.next().is_none());
        if let ResolutionCompletion::Incomplete(reasons) = &completion {
            let mut candidates = Vec::new();
            for &reason in reasons.iter() {
                if cancellation.is_cancelled()
                    || session.is_some_and(|session| !session.scope_step())
                {
                    return Ok(None);
                }
                if let ResolutionIncompleteReason::UnsupportedSemantic(reason)
                | ResolutionIncompleteReason::ReceiverSubclassObligation(reason) = reason
                {
                    candidates.push(reason);
                }
            }
            // The same indexed provenance used by typed reverse narrowing
            // distinguishes enumerated qualified routes from omitted root
            // inventory. Their binding uncertainty remains on the typed route.
            let persisted_typed = self.ready.typed_source();
            let observed_typed = SeamProfiled::observing(&persisted_typed);
            candidates.sort_unstable();
            candidates.dedup();
            let mut represented = BTreeSet::new();
            let mut read_completion = ResolutionCompletion::Complete;
            for candidates in candidates.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
                let outcome = observed_typed.visit_qualified_route_pages_for_gap_reasons(
                    TypedFactRequest::new(candidates),
                    cancellation,
                    &mut FactPageVisitor::new(&mut |page| {
                        for route in page {
                            if cancellation.is_cancelled()
                                || session.is_some_and(|session| !session.scope_step())
                            {
                                return Ok(false);
                            }
                            represented.insert(ResolutionIncompleteReason::UnsupportedSemantic(
                                route.row().coarse_gap_reason(),
                            ));
                        }
                        Ok(true)
                    }),
                )?;
                if !outcome.is_exhausted() || cancellation.is_cancelled() {
                    return Ok(None);
                }
                read_completion = read_completion.combine(outcome.evidence());
            }
            let Some(retained) = reasons.without_reasons_with_poll(represented, &mut || {
                cancellation.is_cancelled() || session.is_some_and(|session| !session.scope_step())
            }) else {
                return Ok(None);
            };
            completion = retained
                .map_or(
                    ResolutionCompletion::Complete,
                    ResolutionCompletion::Incomplete,
                )
                .combine(&read_completion);
        }
        Ok(Some((halves, completion)))
    }

    /// Read the exact native authority for every selected export definition.
    /// A persisted endpoint's definition node names a source site in the
    /// blob's interior, and that source site joins `resolution_semantic_sites`
    /// to the native declaration bridge. An endpoint without ordinary source
    /// authority remains a structured error.
    fn rust_declaration_authorities_for_exports(
        &self,
        persisted: &SelectedResolutionLexicalSource<'_, '_>,
        halves: &[SelectedRootPathHalf],
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
    ) -> Result<Option<BTreeMap<BindingNodeId, RustSelectedDeclarationAuthorityFact>>> {
        let mut authorities = BTreeMap::new();
        let mut persisted_requests = BTreeSet::new();
        let mounts = self.mount_table();
        for half in halves {
            if cancellation.is_cancelled() || session.is_some_and(|session| !session.scope_step()) {
                return Ok(None);
            }
            let SelectedRootPathHalf::Export {
                identity,
                definition,
                ..
            } = half
            else {
                continue;
            };
            let mount = mounts
                .mount_for_fragment(identity.fragment())?
                .expect("selected Rust export endpoint names an operation mount");
            persisted_requests.insert((mount.ordinal(), *definition));
        }
        let persisted_requests = persisted_requests.into_iter().collect::<Vec<_>>();
        let mut site_requests = Vec::with_capacity(persisted_requests.len());
        let Some(sites) = persisted.definition_source_sites(&persisted_requests, cancellation)?
        else {
            return Ok(None);
        };
        let mut located = Vec::with_capacity(persisted_requests.len());
        for (&(mount, definition), site) in persisted_requests.iter().zip(sites) {
            let Some(site) = site else {
                // A macro overlay's export names a node the stage minted, not
                // one the persisted interior holds, so this read has no source
                // site for it and there is no ordinary declaration authority
                // to publish. The consumer already skips an export with no
                // authority, which is the right answer: an exact bridge lands
                // on a declaration the store can name, and this expansion's is
                // not one. A persisted node with no source site is still a
                // store inconsistency and still reported.
                if definition
                    .local_key()
                    .is_some_and(|key| i64::from(key) >= SUPPLEMENTAL_LOCAL_KEY_BASE)
                {
                    continue;
                }
                return Err(StoreError::corrupt(format!(
                    "selected Rust export definition node declares no source site: mount={mount:?}, definition={definition:?}"
                )));
            };
            site_requests.push((mount, site));
            located.push(definition);
        }
        let authority_facts = read_selected_rust_declaration_authority_with_cancellation(
            &self.ready.inventory,
            &site_requests,
            cancellation,
            session,
        )?;
        let Some(authority_facts) = authority_facts else {
            return Ok(None);
        };
        if authority_facts.len() != located.len() {
            return Err(StoreError::corrupt(format!(
                "selected Rust export authority request/result mismatch: requests={located:?}, authorities={authority_facts:?}"
            )));
        }
        for (definition, authority) in located.into_iter().zip(authority_facts) {
            if let Some(previous) = authorities.insert(definition, authority.clone())
                && previous != authority
            {
                return Err(StoreError::corrupt(format!(
                    "selected Rust export definition has conflicting authorities: definition={definition:?}, previous={previous:?}, current={authority:?}"
                )));
            }
        }
        Ok(Some(authorities))
    }
}

/// The lookup question that one foreign macro-invocation inventory item asks of its owner,
/// with its macro name.
pub(super) fn foreign_inventory_question(
    item: &serde_json::Value,
    detail: &str,
) -> Result<(crate::analyzer::read_ledger::LookupQuestion, String)> {
    use crate::analyzer::read_ledger::LookupQuestion;
    if item["kind"] != "macro_invocation"
        || item["namespace"] != "macro"
        || item["origin"] != "invocation"
    {
        return Err(StoreError::missing_required_source_facts(format!(
            "Rust macro inventory invocation cannot be resolved: {detail}"
        )));
    }
    let unit = item["unit_key"]
        .as_str()
        .and_then(|key| {
            brokk_bifrost_core::analyzer::canonical_hash::parse_lower_sha256(
                &key.to_ascii_lowercase(),
            )
        })
        .map(crate::analyzer::semantic::ids::StableDigest::from_array);
    let (Some(unit_key), Some(module_path)) = (unit, item["module_path"].as_str()) else {
        return Err(StoreError::missing_required_source_facts(format!(
            "Rust macro inventory invocation cannot be resolved: {detail}"
        )));
    };
    let macro_name = super::rust_macro_invocations::inventory_macro_name(item.get("name"))?;
    let question = LookupQuestion::RustMacroInvocations {
        unit_key,
        module_path: module_path.into(),
        macro_name: macro_name.as_str().into(),
        decided: item["decided"]
            .as_bool()
            .ok_or_else(|| StoreError::corrupt("missing macro inventory decided key"))?,
    };
    Ok((question, macro_name))
}

/// One macro invocation's start byte and name, by its occurrence in a blob.
/// Both macro-overlay preparations ask it once per macro input.
/// The macro each unexpanded-item-macro reason in `completion` stands for,
/// as a name the incomplete-binding diagnostic prints beside the reason.
///
/// The reason is the producer's gap at the invocation, so its fragment-local
/// key finds the gap row, the gap's site finds the invocation input whose
/// frontier it is, and the input finds the invocation's macro name.
/// Recover every invocation behind one retained crate inventory reason.
/// A reason containing any other evidence cannot be discharged by a generated
/// declaration model. JSON is the existing SQL-readable crate evidence row.
fn inventory_macro_gaps(
    ready: &ReadySelectedResolution<'_, '_>,
    detail: &str,
    semantic: SemanticId,
    cancellation: &CancellationToken,
) -> Result<Vec<SelectedRustMacroExpansionGap>> {
    let detail_value: serde_json::Value =
        serde_json::from_str(detail).map_err(|error| StoreError::corrupt(error.to_string()))?;
    let evidence = detail_value
        .get("evidence")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            StoreError::missing_required_source_facts(format!(
                "Rust macro inventory evidence missing: {detail}"
            ))
        })?;
    if evidence
        .iter()
        .any(|item| item["reason"] != "UnsupportedMacroGeneratedModule")
    {
        return Ok(Vec::new());
    }
    let typed = ready.typed_source();
    let mut gaps = Vec::new();
    for item in evidence {
        if item.get("member_blob").is_some() {
            let own_detail = serde_json::json!({"evidence": [item]}).to_string();
            let Some(own) =
                typed.own_rust_inventory_macro_gaps(&own_detail, semantic, cancellation)?
            else {
                assert!(
                    cancellation.is_cancelled(),
                    "typed invocation read only stops for cancellation"
                );
                return Ok(Vec::new());
            };
            gaps.extend(own);
        } else {
            let (question, macro_name) = foreign_inventory_question(item, detail)?;
            let Some(answer) = typed.rust_macro_invocations(&question, cancellation)? else {
                assert!(
                    cancellation.is_cancelled(),
                    "typed invocation read only stops for cancellation"
                );
                return Ok(Vec::new());
            };
            if let Some(services) = ready
                .rust_macro_invocation_services
                .as_deref()
                .or(ready.analyzer)
            {
                services.record_rust_macro_invocations(question, answer.digest);
            } else if ready
                .project
                .project_read_slot()
                .is_some_and(|slot| slot.is_capturing())
            {
                return Err(missing_read_reuse_authority("Rust macro invocation"));
            }
            // The owner publishes no such key (an unpublished unit, an absent key or
            // module, the empty name), or a published site has no anchor: the reader
            // then answers empty and unavailable, never a count of zero. Keep the obligation
            // unanchored: model coverage is refused and the answer stays
            // incomplete, as for an own invocation whose facts are unpersisted.
            if answer.invocations.is_empty() {
                gaps.push(SelectedRustMacroExpansionGap {
                    semantic,
                    anchor: None,
                    macro_name,
                    private_module_route: false,
                });
                continue;
            }
            gaps.extend(answer.invocations.into_iter().map(|invocation| {
                SelectedRustMacroExpansionGap {
                    semantic,
                    anchor: Some(SelectedRustMacroAnchor {
                        relative_path: invocation.relative_path,
                        start_byte: invocation.start_byte,
                        end_byte: invocation.end_byte,
                    }),
                    macro_name: invocation.macro_name,
                    private_module_route: invocation.private_module_route,
                }
            }));
        }
    }
    if gaps.is_empty() {
        return Err(StoreError::missing_required_source_facts(format!(
            "Rust macro inventory invocation cannot be resolved: {detail}"
        )));
    }
    Ok(gaps)
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn unexpanded_item_macro_gaps(
    ready: &ReadySelectedResolution<'_, '_>,
    completion: &ResolutionCompletion,
    cancellation: &CancellationToken,
) -> Result<Vec<SelectedRustMacroExpansionGap>> {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Ok(Vec::new());
    };
    let [item_origin, impl_origin, activation_origin] = [
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnexpandedItemMacro,
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnexpandedImplMacro,
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnprovenActivation,
    ]
    .map(|kind| {
        crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
            crate::analyzer::resolution::LoweringGapOrigin::Extracted(kind),
        )
    });
    let connection = ready.inventory.connection();
    let mut names = Vec::new();
    let mut inventories = HashSet::default();
    for reason in reasons.iter() {
        let semantic = match reason {
            ResolutionIncompleteReason::UnsupportedSemantic(semantic)
            | ResolutionIncompleteReason::ReceiverSubclassObligation(semantic)
            | ResolutionIncompleteReason::OpenBoundary {
                semantic,
                status: crate::analyzer::structural::BoundaryStatus::WorkspaceLocal,
                ..
            } => semantic,
            _ => continue,
        };
        if let Some(("UnsupportedMacroGeneratedModule", detail)) =
            ready.context_identities.named_reason(*semantic)
        {
            if inventories.insert(*semantic) {
                names.extend(inventory_macro_gaps(
                    ready,
                    &detail,
                    *semantic,
                    cancellation,
                )?);
            }
            continue;
        }
        if !matches!(
            reason,
            ResolutionIncompleteReason::UnsupportedSemantic(_)
                | ResolutionIncompleteReason::ReceiverSubclassObligation(_)
        ) {
            continue;
        }
        let (Some(ordinal), Some(key)) = (semantic.ordinal(), semantic.local_key()) else {
            continue;
        };
        let Some(mount) = ready
            .inventory
            .persisted_mount_record(SelectedResolutionMountOrdinal::new(ordinal))?
        else {
            continue;
        };
        let memo_key = (mount.blob_id(), key);
        let cached = ready
            .unexpanded_item_macro_gaps
            .borrow()
            .get(&memo_key)
            .cloned();
        let name = if let Some(name) = cached {
            name
        } else {
            let name = connection
                .prepare_cached(
                "SELECT head.macro_name, head.start_byte, head.end_byte FROM resolution_gap_reasons AS gap
                 JOIN source_rust_macro_inputs AS input
                   ON input.blob_id = gap.blob_id AND input.native_gap_site = gap.site
                 JOIN source_rust_macro_invocations AS head
                   ON head.blob_id = input.blob_id
                  AND head.occurrence_id = input.invocation_occurrence_id
                 WHERE gap.blob_id = ?1 AND gap.reason = ?2 AND gap.origin IN (?3, ?4, ?5)",
            )?
            .query_row(
                rusqlite::params![mount.blob_id(), key, item_origin, impl_origin, activation_origin],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, usize>(1)?, row.get::<_, usize>(2)?)),
            )
                .optional()?;
            ready
                .unexpanded_item_macro_gaps
                .borrow_mut()
                .insert_bounded_weighed(
                    memo_key,
                    name.clone(),
                    name.as_ref()
                        .map_or(0, |(macro_name, _, _)| macro_name.len()),
                );
            name
        };
        if let Some((macro_name, start_byte, end_byte)) = name {
            names.push(SelectedRustMacroExpansionGap {
                semantic: *semantic,
                anchor: Some(SelectedRustMacroAnchor {
                    relative_path: mount.persisted_relative_path().to_owned(),
                    start_byte,
                    end_byte,
                }),
                macro_name,
                private_module_route: false,
            });
        }
    }
    Ok(names)
}

/// The selected binding reasons that name an attribute-generated item
/// surface. The source item remains authored, but the producer does not
/// publish declarations added by its derive or attribute macro.
fn generated_item_surface_gaps(
    ready: &ReadySelectedResolution<'_, '_>,
    completion: &ResolutionCompletion,
) -> Result<Vec<SemanticId>> {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Ok(Vec::new());
    };
    let origin = crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::GeneratedItemSurface,
        ),
    );
    let mut gaps = Vec::new();
    for reason in reasons.iter() {
        let (ResolutionIncompleteReason::UnsupportedSemantic(semantic)
        | ResolutionIncompleteReason::ReceiverSubclassObligation(semantic)) = reason
        else {
            continue;
        };
        let context_reason = ready.context_identities.named_reason(*semantic);
        if context_reason
            .as_ref()
            .is_some_and(|(name, _)| *name == rust_crate_context::GENERATED_ITEM_SURFACE_REASON)
        {
            gaps.push(*semantic);
            continue;
        }
        let (Some(ordinal), Some(key)) = (semantic.ordinal(), semantic.local_key()) else {
            continue;
        };
        if persisted_gap_frontier(ready, ordinal, key)?.map(|(origin, _)| origin) == Some(origin) {
            gaps.push(*semantic);
        }
    }
    gaps.sort_unstable();
    gaps.dedup();
    Ok(gaps)
}

/// The item-position function-like macro invocation that published this gap
/// reason as its input frontier.
///
/// An item-position function-like macro's generated surface belongs to the
/// invocation, not to an attribute on one source item: the expansion can add
/// members to every type the invocation's lexical scope owns, but it cannot
/// establish that one of those members is absent. `native_gap_site` records the
/// gap site the invocation's input frontier published, so this join names the
/// invocation exactly.
const ITEM_MACRO_INVOCATION_NAME_SQL: &str = "SELECT head.macro_name
 FROM resolution_gap_reasons AS gap
 JOIN source_rust_macro_inputs AS input
   ON input.blob_id = gap.blob_id AND input.native_gap_site = gap.site
 JOIN source_rust_macro_invocations AS head
   ON head.blob_id = input.blob_id
  AND head.occurrence_id = input.invocation_occurrence_id
 WHERE gap.blob_id = ?1 AND gap.reason = ?2 AND gap.origin = ?3";

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn item_macro_invocation_name(
    ready: &ReadySelectedResolution<'_, '_>,
    semantic: SemanticId,
) -> Result<Option<String>> {
    let origin = crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::GeneratedItemSurface,
        ),
    );
    let (Some(ordinal), Some(key)) = (semantic.ordinal(), semantic.local_key()) else {
        return Ok(None);
    };
    let Some(mount) = ready
        .inventory
        .persisted_mount_record(SelectedResolutionMountOrdinal::new(ordinal))?
    else {
        return Ok(None);
    };
    let name = ready
        .inventory
        .connection()
        .prepare_cached(ITEM_MACRO_INVOCATION_NAME_SQL)?
        .query_row(rusqlite::params![mount.blob_id(), key, origin], |row| {
            row.get::<_, String>(0)
        })
        .optional()?;
    Ok(name)
}

/// Classify each unsupported semantic the selected lookup actually retained.
/// The native macro-input join is the same producer fact used by Rust reverse
/// candidate discovery: it separates an explicit invocation that can invent
/// arbitrary items from an attribute-generated surface.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn persisted_gap_frontier(
    ready: &ReadySelectedResolution<'_, '_>,
    ordinal: u32,
    key: u32,
) -> Result<Option<(i64, bool)>> {
    if let Some(value) = ready.persisted_gap_frontiers.borrow().get(&(ordinal, key)) {
        return Ok(*value);
    }
    let value = ready
        .inventory
        .connection()
        .prepare_cached(
            "SELECT reason.origin,
           EXISTS (SELECT 1 FROM main.source_rust_macro_inputs AS input
             WHERE input.blob_id=reason.blob_id AND input.native_gap_site=reason.site)
         FROM temp.selected_resolution_mounts AS mount
         JOIN main.resolution_gap_reasons AS reason ON reason.blob_id=mount.blob_id
         WHERE mount.mount_ordinal=?1 AND reason.reason=?2",
        )?
        .query_row(rusqlite::params![ordinal, key], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?))
        })
        .optional()?;
    ready
        .persisted_gap_frontiers
        .borrow_mut()
        .insert_bounded((ordinal, key), value);
    Ok(value)
}

fn retained_gap_frontiers(
    ready: &ReadySelectedResolution<'_, '_>,
    completion: &ResolutionCompletion,
) -> Result<Vec<SelectedRustGapFrontier>> {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Ok(Vec::new());
    };
    let mut frontiers = Vec::new();
    for reason in reasons.iter() {
        let (semantic, boundary) = match reason {
            ResolutionIncompleteReason::UnsupportedSemantic(semantic)
            | ResolutionIncompleteReason::ReceiverSubclassObligation(semantic) => (semantic, false),
            ResolutionIncompleteReason::OpenBoundary { semantic, .. } => (semantic, true),
            _ => continue,
        };
        let persisted = semantic
            .ordinal()
            .zip(semantic.local_key())
            .map(|(ordinal, key)| persisted_gap_frontier(ready, ordinal, key))
            .transpose()?
            .flatten();
        if boundary {
            let Some((origin, _)) = persisted else {
                continue;
            };
            if crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_from_code(
                origin,
            )? != crate::analyzer::resolution::LoweringGapOrigin::ExternalPreludeBoundary
            {
                continue;
            }
        }
        let kind = if persisted.is_some_and(|(_, macro_input)| macro_input) {
            SelectedRustGapFrontierKind::ExplicitMacroInvocation
        } else if let Some((origin, _)) = persisted {
            match crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_from_code(
                origin,
            )? {
                crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::GeneratedItemSurface,
                ) => SelectedRustGapFrontierKind::GeneratedItemSurface,
                crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedScopeOrBinder,
                ) => SelectedRustGapFrontierKind::UnsupportedScopeOrBinder,
                _ => SelectedRustGapFrontierKind::Other,
            }
        } else if ready
            .context_identities
            .named_reason(*semantic)
            .is_some_and(|(name, _)| name == rust_crate_context::GENERATED_ITEM_SURFACE_REASON)
        {
            SelectedRustGapFrontierKind::GeneratedItemSurface
        } else {
            SelectedRustGapFrontierKind::Other
        };
        frontiers.push(SelectedRustGapFrontier {
            semantic: *semantic,
            kind,
        });
    }
    frontiers.sort_unstable_by_key(|frontier| (frontier.semantic, frontier.kind.evidence_name()));
    frontiers.dedup();
    Ok(frontiers)
}

const MACRO_INVOCATION_START_AND_NAME_SQL: &str = "SELECT i.start_byte, i.macro_name FROM source_rust_macro_invocations i WHERE i.blob_id = ?1 AND i.occurrence_id = ?2";

/// R2.3 work attribution: report the session's charged work at a named point
/// on the Rust point path.
///
/// The budget that decides whether a point request answers or gives up is one
/// running total, so a total alone cannot say which stage spent it. These
/// checkpoints turn the total into a per-stage attribution. They are off
/// unless `BIFROST_R23_WORK_ATTRIBUTION` is set, and the flag is read once.
fn note_rust_point_work(checkpoint: &str, session: &ResolutionSession) {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ENABLED.get_or_init(|| {
        std::env::var_os("BIFROST_R23_WORK_ATTRIBUTION").is_some_and(|value| value == "1")
    }) {
        return;
    }
    let work = session.finish(()).work();
    println!(
        "{{\"attribution\":\"rust_point_work\",\"checkpoint\":\"{checkpoint}\",\"scope_nodes\":{},\"summary_expansions\":{}}}",
        work.scope_nodes, work.summary_expansions
    );
}

/// Hydrates definition rows of one selected Rust mount into `CodeUnit`s.
///
/// Compare complete hydrated source identities in one selected mount. Package
/// naming is supplied by the language; iteration and uniqueness are shared.
fn match_selected_definition(
    mount: &SelectedResolutionOperationMount,
    target: &CodeUnit,
    rows: &[(ResolutionLocalKey, super::HydratedCandidateRow)],
    cancellation: &CancellationToken,
    hydrate: impl FnMut(&super::HydratedCandidateRow) -> Result<CodeUnit>,
) -> Result<std::ops::ControlFlow<(), Option<SemanticId>>> {
    let mut found = None;
    let completed = visit_matching_selected_definitions(
        mount,
        target,
        rows,
        cancellation,
        hydrate,
        |semantic| {
            assert!(
                found.is_none(),
                "one target has one selected definition: {target:?}"
            );
            found = Some(semantic);
        },
    )?;
    Ok(completed.map_continue(|()| found))
}

fn match_selected_definitions(
    mount: &SelectedResolutionOperationMount,
    target: &CodeUnit,
    rows: &[(ResolutionLocalKey, super::HydratedCandidateRow)],
    cancellation: &CancellationToken,
    hydrate: impl FnMut(&super::HydratedCandidateRow) -> Result<CodeUnit>,
) -> Result<std::ops::ControlFlow<(), Vec<SemanticId>>> {
    let mut found = Vec::new();
    let completed = visit_matching_selected_definitions(
        mount,
        target,
        rows,
        cancellation,
        hydrate,
        |semantic| found.push(semantic),
    )?;
    Ok(completed.map_continue(|()| found))
}

fn visit_matching_selected_definitions(
    mount: &SelectedResolutionOperationMount,
    target: &CodeUnit,
    rows: &[(ResolutionLocalKey, super::HydratedCandidateRow)],
    cancellation: &CancellationToken,
    mut hydrate: impl FnMut(&super::HydratedCandidateRow) -> Result<CodeUnit>,
    mut matched: impl FnMut(SemanticId),
) -> Result<std::ops::ControlFlow<()>> {
    for (definition, row) in rows {
        if cancellation.is_cancelled() {
            return Ok(std::ops::ControlFlow::Break(()));
        }
        if hydrate(row)? == *target {
            matched(SemanticId::local(
                mount.ordinal().get(),
                u32::try_from(definition.get()).map_err(|_| {
                    StoreError::new(format!(
                        "a persisted local key is a catalog position and fits u32: {definition:?}"
                    ))
                })?,
            ));
        }
    }
    Ok(std::ops::ControlFlow::Continue(()))
}

#[derive(Clone, Copy)]
enum RustDeclarationProjectionContext<'a> {
    Declaration,
    Reference(&'a crate::analyzer::resolution::ResolutionAnswer),
    ReferenceProof(&'a crate::analyzer::resolution::ResolutionAnswer),
    PhysicalProof,
    CallerOwner(&'a [([u8; 32], String)]),
}

/// Every row of a mount is in one file and a file has one package naming, so
/// the naming is read once here and every row the caller hydrates reuses it.
/// A caller that walks a mount's rows builds one of these before the walk.
struct RustMountUnits {
    file: ProjectFile,
    naming: Option<rust_crate_context::RustFileNaming>,
}

impl RustMountUnits {
    fn new(
        ready: &ReadySelectedResolution<'_, '_>,
        mount: &SelectedResolutionOperationMount,
    ) -> Result<Self> {
        assert_eq!(
            mount.semantic_language(),
            Language::Rust,
            "only a Rust mount can hydrate a Rust definition unit"
        );
        let file = ProjectFile::new(
            ready.project.root(),
            std::path::PathBuf::from(mount.persisted_relative_path()),
        );
        let naming = rust_crate_context::RustFileNaming::read(ready, &file)?;
        Ok(Self { file, naming })
    }

    fn unit(&self, row: &super::HydratedCandidateRow) -> Result<CodeUnit> {
        self.optional_unit(row)?
            .ok_or_else(brokk_bifrost_store_api::declaration_candidates::anchor_unavailable_error)
    }

    fn optional_unit(&self, row: &super::HydratedCandidateRow) -> Result<Option<CodeUnit>> {
        let prefix = row.fq.as_ref().and_then(|fq| fq.anchor).and_then(|anchor| {
            self.naming
                .as_ref()
                .map(|naming| naming.package_prefix(anchor))
        });
        let Some((fq, package_segment_count)) = super::hydrate_unit_fq_with_anchor(
            row.fq.as_ref(),
            &row.content_qualifier,
            &self.file,
            |_, _, _| prefix,
        )?
        else {
            return Ok(None);
        };
        Ok(Some(super::code_unit_from_hydrated_row(
            row,
            &self.file,
            fq,
            package_segment_count,
        )))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn projected_unit(
        &self,
        ready: &ReadySelectedResolution<'_, '_>,
        row: &super::HydratedCandidateRow,
        context: RustDeclarationProjectionContext<'_>,
        definition: SemanticId,
    ) -> Result<std::result::Result<CodeUnit, super::resolution_selection::MissingDefinitionReason>>
    {
        use super::resolution_selection::MissingDefinitionReason;
        use super::rust_crates::declaration_placements::{
            RustFilePlacementRead, ordinary_shared_module, place_anchored_declaration,
            placement_read_key, placements_for_file,
        };
        let Some(unit) = self.optional_unit(row)? else {
            ready.refuse_selected_read_reuse();
            return Ok(Err(MissingDefinitionReason::UnplacedDefinition));
        };
        let Some(identity) = row.fq.as_ref() else {
            return Ok(Ok(unit));
        };
        let Some(anchor) = identity.anchor else {
            return Ok(Ok(unit));
        };
        let conn = ready.inventory.connection();
        let overlay_delta = ready.inventory.rust_overlay_placement_delta()?;
        if overlay_delta.is_some_and(|delta| delta.is_globally_invalidated()) {
            ready.refuse_selected_read_reuse();
            return Ok(Err(MissingDefinitionReason::UnplacedDefinition));
        }
        let mut placements = match placements_for_file(conn, self.file.rel_path())? {
            Some(RustFilePlacementRead::Complete(placements)) => placements,
            incomplete => {
                ready.refuse_selected_read_reuse();
                return Ok(Err(if incomplete.is_some() {
                    MissingDefinitionReason::UnplacedDefinition
                } else {
                    MissingDefinitionReason::RustPlacementUnpublished
                }));
            }
        };
        let broadly_invalidated = overlay_delta.map(|delta| delta.broadly_invalidated_topologies());
        let has_broad_invalidation = broadly_invalidated.is_some_and(|set| !set.is_empty());
        let (unplaced_placements, added_file_topologies) = match overlay_delta {
            Some(delta) => {
                let rel_path_str = super::rust_crates::stable_path(self.file.rel_path());
                (
                    delta.unplaced_placements_for_file(&rel_path_str),
                    delta.added_topologies_for_file(&rel_path_str),
                )
            }
            None => (None, None),
        };
        let has_added_edge_or_matching_broad = added_file_topologies
            .is_some_and(|set| !set.is_empty())
            || broadly_invalidated.is_some_and(|broadly| {
                !broadly.is_empty()
                    && (placements.is_empty()
                        || placements
                            .iter()
                            .any(|candidate| broadly.contains(&candidate.topology)))
            });
        // When another crate topology is broadly invalidated (e.g., an edited
        // item macro that could activate a cross-crate `#[path] mod`), route-
        // bearing contexts must still verify that their witness/caller topology
        // is not the broadly invalidated crate rather than blindly certifying
        // a sole saved placement in an unrelated crate.
        let broad_requires_route_check = has_broad_invalidation
            && matches!(
                context,
                RustDeclarationProjectionContext::Reference(_)
                    | RustDeclarationProjectionContext::ReferenceProof(_)
                    | RustDeclarationProjectionContext::CallerOwner(_)
            );
        let overlay_touched = unplaced_placements.is_some_and(|set| !set.is_empty())
            || has_added_edge_or_matching_broad
            || broad_requires_route_check;
        if overlay_touched {
            ready.refuse_selected_read_reuse();
            if placements.is_empty() && has_added_edge_or_matching_broad {
                return Ok(Err(MissingDefinitionReason::UnplacedDefinition));
            }
        } else {
            ready.record_declaration_placement_read(placement_read_key(
                self.file.rel_path(),
                &placements,
            ));
        }
        if placements.is_empty() {
            return Ok(Ok(unit));
        }
        let tail = unit
            .fq()
            .suffix_from(unit.fq().len() - identity.expected_segment_count);
        // Project from the unfiltered persisted placements before dropping
        // overlay-removed mounts so surviving route-selected definitions retain
        // `has_multiple_rust_placements()` while placement discovery is partial.
        let mut projected = place_anchored_declaration(
            &unit,
            anchor,
            &tail,
            identity.package_tail_segments,
            &placements,
        );
        let mut removed_any = false;
        let mut removed_crate_containers = HashSet::<([u8; 32], String)>::default();
        if let Some(unplaced) = unplaced_placements
            && !unplaced.is_empty()
        {
            let original_count = placements.len();
            let projected_matches_placements = projected.len() == original_count;
            let mut surviving_placements = Vec::with_capacity(original_count);
            let mut surviving_projected = if projected_matches_placements {
                Vec::with_capacity(original_count)
            } else {
                Vec::new()
            };
            let mut projected_iter =
                projected_matches_placements.then(|| std::mem::take(&mut projected).into_iter());
            for candidate in placements.iter() {
                let maybe_view = projected_iter.as_mut().and_then(Iterator::next);
                if unplaced.contains(&(candidate.topology, candidate.container().to_owned())) {
                    removed_crate_containers
                        .insert((candidate.crate_key, candidate.container().to_owned()));
                } else {
                    surviving_placements.push(candidate.clone());
                    if let Some(view) = maybe_view {
                        surviving_projected.push(view);
                    }
                }
            }
            removed_any = surviving_placements.len() != original_count;
            if removed_any && surviving_placements.is_empty() {
                return Ok(Err(MissingDefinitionReason::UnplacedDefinition));
            }
            placements = std::sync::Arc::new(surviving_placements);
            if projected_matches_placements {
                projected = surviving_projected;
            }
        }
        if projected.len() == 1
            && !has_added_edge_or_matching_broad
            && !removed_any
            && !broad_requires_route_check
        {
            return Ok(Ok(projected
                .pop()
                .expect("one certified physical definition")));
        }
        let has_physical_name = projected.iter().any(|view| view.fq() == unit.fq());
        let topology_invalidated = |summary_id: i64| {
            added_file_topologies.is_some_and(|set| set.contains(&summary_id))
                || broadly_invalidated.is_some_and(|set| set.contains(&summary_id))
        };
        let witness_topology_removed = |summary_id: i64| {
            unplaced_placements.is_some_and(|set| {
                set.iter()
                    .any(|(removed_topology, _)| *removed_topology == summary_id)
            })
        };
        match context {
            RustDeclarationProjectionContext::Reference(binding)
            | RustDeclarationProjectionContext::ReferenceProof(binding) => {
                let mut witnesses = binding.witnesses().iter().filter(|witness| {
                    witness.target() == definition
                        && witness.candidate_outcome()
                            == Some(crate::analyzer::structural::CandidateOutcome::Selected)
                });
                if let Some(route_summary) = witnesses
                    .next()
                    .and_then(|witness| witness.rust_route_topology)
                    && witnesses.all(|witness| witness.rust_route_topology == Some(route_summary))
                    && route_summary.encoded() > 0
                    && let Some((summary_id, unit_key)) = conn
                        .prepare_cached(
                            "SELECT summary_id, unit_key FROM temp.selected_rust_unit_summaries WHERE summary_id = ?1 LIMIT 1",
                        )?
                        .query_row([route_summary.encoded()], |row| {
                            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                        })
                        .optional()?
                    && !topology_invalidated(summary_id)
                    && !witness_topology_removed(summary_id)
                    && let Ok(crate_key) = <[u8; 32]>::try_from(unit_key)
                {
                    if projected.len() == 1 {
                        if placements.iter().any(|candidate| {
                            candidate.topology == summary_id && candidate.crate_key == crate_key
                        }) {
                            return Ok(Ok(projected.pop().expect("one route-selected definition")));
                        }
                    } else {
                        projected.retain(|unit| {
                            placements.iter().any(|candidate| {
                                candidate.topology == summary_id
                                    && candidate.crate_key == crate_key
                                    && unit.rust_placement_crate() == Some(candidate.crate_key)
                            })
                        });
                        if projected.len() == 1 {
                            return Ok(Ok(projected.pop().expect("one route-selected definition")));
                        }
                    }
                }
            }
            RustDeclarationProjectionContext::CallerOwner(caller_placements)
                if !caller_placements.is_empty()
                    && !caller_placements
                        .iter()
                        .any(|pair| removed_crate_containers.contains(pair)) =>
            {
                if projected.len() == 1 {
                    if placements.iter().any(|placement| {
                        !topology_invalidated(placement.topology)
                            && caller_placements.iter().any(|(crate_key, container)| {
                                placement.crate_key == *crate_key
                                    && placement.container() == container.as_str()
                            })
                    }) {
                        return Ok(Ok(projected
                            .pop()
                            .expect("one confirming-view owner definition")));
                    }
                } else {
                    let mut matched = placements
                        .iter()
                        .zip(projected.iter())
                        .filter(|(placement, _)| {
                            !topology_invalidated(placement.topology)
                                && caller_placements.iter().any(|(crate_key, container)| {
                                    placement.crate_key == *crate_key
                                        && placement.container() == container.as_str()
                                })
                        })
                        .map(|(_, view)| view.clone())
                        .collect::<Vec<_>>();
                    matched.sort();
                    matched.dedup();
                    if matched.len() == 1 {
                        return Ok(Ok(matched
                            .pop()
                            .expect("one confirming-view owner definition")));
                    }
                }
            }
            _ => {}
        }
        // A crate-partitioned reverse proof can compare the written source
        // declaration even when a purely lexical path carries no export.
        if !has_added_edge_or_matching_broad
            && !removed_any
            && !broad_requires_route_check
            && matches!(
                context,
                RustDeclarationProjectionContext::PhysicalProof
                    | RustDeclarationProjectionContext::ReferenceProof(_)
                    | RustDeclarationProjectionContext::CallerOwner(_)
            )
            && ordinary_shared_module(&placements)
            && has_physical_name
        {
            return Ok(Ok(unit));
        }
        Ok(Err(
            if has_added_edge_or_matching_broad || removed_any || broad_requires_route_check {
                MissingDefinitionReason::UnplacedDefinition
            } else {
                MissingDefinitionReason::UncertifiedDefinition
            },
        ))
    }
}

fn selected_reference_source_sites(
    source: &(impl BatchResolutionFragmentSource + ?Sized),
    mounts: SelectedMountTable<'_, '_>,
    project_root: &std::path::Path,
    references: &[SemanticId],
    cancellation: &CancellationToken,
) -> Result<Option<Box<[SelectedReferenceSourceSite]>>> {
    let mut source_sites = Vec::with_capacity(references.len());
    for reference_batch in references.chunks(MAX_REFERENCE_SEEDS_PER_BATCH) {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let queries = reference_batch
            .iter()
            .copied()
            .map(ResolutionQuery::new)
            .collect::<Vec<_>>();
        let seeds = source.lookup_reference_seeds(&queries, cancellation)?;
        if seeds.is_cancelled() || cancellation.is_cancelled() {
            return Ok(None);
        }
        for row in seeds.rows() {
            let seed = row.seed().ok_or_else(|| {
                StoreError::new(format!(
                    "selected reverse result {} has no source reference seed",
                    row.query().reference()
                ))
            })?;
            let mount = mounts.mount_for_fragment(seed.fragment())?.ok_or_else(|| {
                StoreError::new(format!(
                    "selected reverse result {} names unmounted fragment {:?}",
                    seed.reference(),
                    seed.fragment()
                ))
            })?;
            source_sites.push(SelectedReferenceSourceSite {
                reference: seed.reference(),
                file: ProjectFile::new(
                    project_root,
                    std::path::PathBuf::from(mount.persisted_relative_path()),
                ),
                metadata: seed.site_metadata(),
                enclosing: None,
            });
        }
    }
    assert_eq!(
        source_sites.len(),
        references.len(),
        "selected reverse source projection preserves every exact reference"
    );
    Ok(Some(source_sites.into_boxed_slice()))
}

/// The outcome of attributing every enumerated reference site to its enclosing
/// `CodeUnit`. When a site's enclosing declaration still has multiple
/// indistinguishable placements even after scoping to its confirming view(s),
/// that site's `enclosing` stays `None` and its reference id is reported in
/// `uncertified_sites` so the caller records incompleteness instead of aborting
/// the whole reverse search.
pub(crate) enum SelectedRustReferenceOwnerProjection {
    Complete { uncertified_sites: Vec<SemanticId> },
    Unavailable(super::resolution_selection::MissingDefinitionReason),
    Cancelled,
}

/// Attribute every enumerated reference site to the `CodeUnit` that encloses
/// it, when one exists.
///
/// A reference's enclosing declaration is not always a `CodeUnit`. A block-local
/// `fn`, a closure and an `impl` item whose self type is not a declarable path
/// are all declarations the parser records without publishing a nominal unit,
/// exactly as [`SelectedRustSourceDefinition::WithoutUnit`] documents for a
/// resolved target. Such an owner is a decided answer -- the reference has no
/// enclosing unit -- not a missing one, so it is recorded as `Some(None)`
/// alongside a reference the file root owns. Demanding a unit for every owner
/// turned an ordinary scan over a nested `fn` into a store error.
fn project_rust_reference_owners(
    ready: &ReadySelectedResolution<'_, '_>,
    mounts: SelectedMountTable<'_, '_>,
    source_sites: &mut [SelectedReferenceSourceSite],
    confirming_placements: &HashMap<SemanticId, Vec<([u8; 32], String)>>,
    cancellation: &CancellationToken,
) -> Result<SelectedRustReferenceOwnerProjection> {
    use super::resolution_selection::MissingDefinitionReason;

    type CallerPlacement = ([u8; 32], String);
    enum ProjectedCallerOwner {
        Resolved(Option<CodeUnit>),
        AmbiguousPlacement,
    }

    let empty_hints: &[CallerPlacement] = &[];
    let mut owners_by_hints: BTreeMap<&[CallerPlacement], BTreeSet<SemanticId>> = BTreeMap::new();
    for site in source_sites.iter() {
        if let Some(Some(owner)) = site
            .metadata
            .and_then(|metadata| metadata.reference_owner())
        {
            let hints = confirming_placements
                .get(&site.reference)
                .map_or(empty_hints, Vec::as_slice);
            owners_by_hints.entry(hints).or_default().insert(owner);
        }
    }

    let extract_owner = |definition: SelectedRustSourceDefinition| match definition {
        SelectedRustSourceDefinition::Unit(unit, _) => Some(unit),
        SelectedRustSourceDefinition::Lexical(_)
        | SelectedRustSourceDefinition::UniverseEntry
        | SelectedRustSourceDefinition::WithoutUnit { .. } => None,
    };

    let mut projected_by_key: HashMap<(&[CallerPlacement], SemanticId), ProjectedCallerOwner> =
        HashMap::default();
    for (hints, group_owners) in owners_by_hints {
        let owners = group_owners.into_iter().collect::<Vec<_>>();
        match project_rust_source_definitions_in_context(
            ready,
            mounts,
            &owners,
            cancellation,
            &ResolutionSession::unbounded(),
            RustDeclarationProjectionContext::CallerOwner(hints),
        )? {
            SelectedRustSourceDefinitionProjection::Complete(projected) => {
                for (semantic, definition) in projected {
                    projected_by_key.insert(
                        (hints, semantic),
                        ProjectedCallerOwner::Resolved(extract_owner(definition)),
                    );
                }
            }
            SelectedRustSourceDefinitionProjection::Unavailable(
                MissingDefinitionReason::UncertifiedDefinition,
            ) => {
                // Only degrade the specific owner(s) whose placements remain
                // indistinguishable; still fail closed on unplaced/unpublished
                // files or store corruption.
                for owner in owners {
                    match project_rust_source_definitions_in_context(
                        ready,
                        mounts,
                        std::slice::from_ref(&owner),
                        cancellation,
                        &ResolutionSession::unbounded(),
                        RustDeclarationProjectionContext::CallerOwner(hints),
                    )? {
                        SelectedRustSourceDefinitionProjection::Complete(mut projected) => {
                            let (_, definition) = projected
                                .pop()
                                .expect("single owner projection yields one entry");
                            projected_by_key.insert(
                                (hints, owner),
                                ProjectedCallerOwner::Resolved(extract_owner(definition)),
                            );
                        }
                        SelectedRustSourceDefinitionProjection::Unavailable(
                            MissingDefinitionReason::UncertifiedDefinition,
                        ) => {
                            projected_by_key
                                .insert((hints, owner), ProjectedCallerOwner::AmbiguousPlacement);
                        }
                        SelectedRustSourceDefinitionProjection::Unavailable(reason) => {
                            return Ok(SelectedRustReferenceOwnerProjection::Unavailable(reason));
                        }
                        SelectedRustSourceDefinitionProjection::Cancelled => {
                            return Ok(SelectedRustReferenceOwnerProjection::Cancelled);
                        }
                    }
                }
            }
            SelectedRustSourceDefinitionProjection::Unavailable(reason) => {
                return Ok(SelectedRustReferenceOwnerProjection::Unavailable(reason));
            }
            SelectedRustSourceDefinitionProjection::Cancelled => {
                return Ok(SelectedRustReferenceOwnerProjection::Cancelled);
            }
        }
    }

    let mut uncertified_sites = Vec::new();
    for site in source_sites {
        site.enclosing = match site
            .metadata
            .and_then(|metadata| metadata.reference_owner())
        {
            None => None,
            Some(None) => Some(None),
            Some(Some(owner)) => {
                let hints = confirming_placements
                    .get(&site.reference)
                    .map_or(empty_hints, Vec::as_slice);
                match projected_by_key
                    .get(&(hints, owner))
                    .expect("every selected Rust reference owner was projected")
                {
                    ProjectedCallerOwner::Resolved(unit) => Some(unit.clone()),
                    ProjectedCallerOwner::AmbiguousPlacement => {
                        uncertified_sites.push(site.reference);
                        None
                    }
                }
            }
        };
    }
    Ok(SelectedRustReferenceOwnerProjection::Complete { uncertified_sites })
}

fn project_rust_definitions(
    ready: &ReadySelectedResolution<'_, '_>,
    mounts: SelectedMountTable<'_, '_>,
    definitions: &[SemanticId],
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<SelectedRustDefinitionProjection> {
    Ok(
        match project_rust_source_definitions_in_context(
            ready,
            mounts,
            definitions,
            cancellation,
            session,
            RustDeclarationProjectionContext::PhysicalProof,
        )? {
            SelectedRustSourceDefinitionProjection::Complete(rows) => {
                let units = rows
                    .into_iter()
                    .map(|(_, definition)| match definition {
                        SelectedRustSourceDefinition::Unit(unit, _) => Some(unit),
                        SelectedRustSourceDefinition::Lexical(_)
                        | SelectedRustSourceDefinition::UniverseEntry
                        | SelectedRustSourceDefinition::WithoutUnit { .. } => None,
                    })
                    .collect::<Option<Vec<_>>>();
                match units {
                    Some(units) => SelectedRustDefinitionProjection::Complete(units),
                    None => SelectedRustDefinitionProjection::Unavailable,
                }
            }
            SelectedRustSourceDefinitionProjection::Unavailable(_) => {
                SelectedRustDefinitionProjection::Unavailable
            }
            SelectedRustSourceDefinitionProjection::Cancelled => {
                SelectedRustDefinitionProjection::Cancelled
            }
        },
    )
}

#[doc(hidden)]
pub fn project_rust_source_definitions(
    ready: &ReadySelectedResolution<'_, '_>,
    mounts: SelectedMountTable<'_, '_>,
    definitions: &[SemanticId],
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<SelectedRustSourceDefinitionProjection> {
    project_rust_source_definitions_in_context(
        ready,
        mounts,
        definitions,
        cancellation,
        session,
        RustDeclarationProjectionContext::Declaration,
    )
}

fn project_rust_source_definitions_in_context(
    ready: &ReadySelectedResolution<'_, '_>,
    mounts: SelectedMountTable<'_, '_>,
    definitions: &[SemanticId],
    cancellation: &CancellationToken,
    session: &ResolutionSession,
    context: RustDeclarationProjectionContext<'_>,
) -> Result<SelectedRustSourceDefinitionProjection> {
    if !(0..definitions.len()).all(|_| session.scope_step()) {
        return Ok(SelectedRustSourceDefinitionProjection::Cancelled);
    }
    let lexical = ready.lexical_source();
    let mut persisted = Vec::new();
    let mut coordinates = BTreeMap::new();
    let mut stage_coordinates = BTreeMap::new();
    let mut universe_entries = BTreeSet::new();
    for &definition in definitions {
        if cancellation.is_cancelled() {
            return Ok(SelectedRustSourceDefinitionProjection::Cancelled);
        }
        let Some(provenance) = lexical.semantic_provenance(definition, cancellation)? else {
            return Ok(SelectedRustSourceDefinitionProjection::Cancelled);
        };
        let provenance = match provenance {
            SelectedSemanticProvenance::FragmentLocal(provenance) => provenance,
            SelectedSemanticProvenance::Stage(provenance) => {
                if stage_coordinates
                    .insert(definition, provenance.mount().ordinal())
                    .is_some()
                {
                    return Err(StoreError::new(
                        "selected Rust definition projection received duplicate semantics",
                    ));
                }
                continue;
            }
            SelectedSemanticProvenance::Shared(_) => {
                // A fixed universe entry is a language builtin, not a
                // declaration of any file: it is outside the source
                // vocabulary, so it answers itself and every sibling target
                // keeps its own definition. Any other shared name is still a
                // question this projection cannot answer.
                if lexical
                    .shared_name_digest_for_identity(definition, cancellation)?
                    .is_some_and(|digest| {
                        crate::analyzer::resolution::universe_is_entry_digest(
                            crate::analyzer::Language::Rust,
                            digest,
                        )
                    })
                {
                    universe_entries.insert(definition);
                    continue;
                }
                return Ok(SelectedRustSourceDefinitionProjection::Unavailable(crate::analyzer::store::resolution_selection::MissingDefinitionReason::UncertifiedDefinition));
            }
        };
        let coordinate = (provenance.mount().ordinal(), provenance.local_key());
        if coordinates.insert(definition, coordinate).is_some() {
            return Err(StoreError::new(
                "selected Rust definition projection received duplicate semantics",
            ));
        }
        persisted.push(coordinate);
    }
    let stage_requests = stage_coordinates
        .iter()
        .map(|(&semantic, &host)| (host, semantic))
        .collect::<Vec<_>>();
    let Some(stage_rows) = lexical.stage_lexical_definitions(&stage_requests, cancellation)? else {
        return Ok(SelectedRustSourceDefinitionProjection::Cancelled);
    };
    let mut stage_rows = stage_rows.into_iter().collect::<BTreeMap<_, _>>();
    drop(lexical);

    let persisted_rows = match ready
        .inventory
        .selected_definition_units(&persisted, cancellation)?
    {
        SelectedDefinitionUnitReadOutcome::Ready(rows) => rows,
        SelectedDefinitionUnitReadOutcome::Cancelled => {
            return Ok(SelectedRustSourceDefinitionProjection::Cancelled);
        }
    };
    let mut rows_by_coordinate = BTreeMap::new();
    for (mount, definition, row) in persisted_rows {
        let coordinate = (mount, definition);
        if rows_by_coordinate.insert(coordinate, row).is_some() {
            return Err(StoreError::new(
                "selected Rust definition projection repeated a parser unit",
            ));
        }
    }

    // A definition whose parser unit another definition in the same blob
    // already holds the crosswalk row for -- two `pub fn value` in one `impl`,
    // or one item declared under two `cfg`s -- is still an ordinary
    // declaration with an ordinary unit. The crosswalk is injective on
    // `unit_key` because it also answers the unit-to-definition direction; the
    // parser's own declaration-to-unit relation kept every link.
    let unclaimed = persisted
        .iter()
        .filter(|coordinate| !rows_by_coordinate.contains_key(coordinate))
        .copied()
        .collect::<Vec<_>>();
    let declaration_rows = match ready
        .inventory
        .selected_declaration_units(&unclaimed, cancellation)?
    {
        SelectedDefinitionUnitReadOutcome::Ready(rows) => rows,
        SelectedDefinitionUnitReadOutcome::Cancelled => {
            return Ok(SelectedRustSourceDefinitionProjection::Cancelled);
        }
    };
    for (mount, definition, row) in declaration_rows {
        let coordinate = (mount, definition);
        if rows_by_coordinate.insert(coordinate, row).is_some() {
            return Err(StoreError::new(
                "selected Rust definition projection repeated a parser unit",
            ));
        }
    }

    // Read every selected declaration through its exact source bridge. The
    // unit crosswalk intentionally merges cfg alternatives and cannot supply
    // their physical site; nominal unit ranges are not selection evidence.
    let lexical_rows = match ready
        .inventory
        .selected_lexical_definitions(&persisted, cancellation)?
    {
        SelectedLexicalDefinitionReadOutcome::Ready(rows) => rows,
        SelectedLexicalDefinitionReadOutcome::Cancelled => {
            return Ok(SelectedRustSourceDefinitionProjection::Cancelled);
        }
    };
    let mut declaration_by_coordinate = BTreeMap::new();
    for (mount, definition, row) in lexical_rows {
        if declaration_by_coordinate
            .insert((mount, definition), row)
            .is_some()
        {
            return Err(StoreError::new(
                "selected lexical projection repeated a canonical definition",
            ));
        }
    }
    let mut projected = Vec::with_capacity(definitions.len());
    for definition in definitions {
        if universe_entries.contains(definition) {
            projected.push((*definition, SelectedRustSourceDefinition::UniverseEntry));
            continue;
        }
        if let Some(&host) = stage_coordinates.get(definition) {
            let mount = mounts.mount_by_ordinal(host)?;
            if mount.semantic_language() != Language::Rust {
                return Ok(SelectedRustSourceDefinitionProjection::Unavailable(
                    unprojected_definition_reason(mounts, mount.persisted_relative_path())?,
                ));
            }
            let source_file = ProjectFile::new(
                ready.project.root().to_path_buf(),
                mount.persisted_relative_path(),
            );
            // A staged producer publishes lexical declarations and nothing
            // else, so this read answers a macro overlay's binders. An item
            // an expansion introduces is in no lexical binder; it has a
            // `CodeUnit` only when the crate declared it for a cross-file
            // passthrough invocation (`selected_macro_item_unit`), and
            // otherwise it is in no `CodeUnit` either, which is what
            // `WithoutUnit` names. Refusing the batch for one of them failed
            // the whole workspace graph on tract with a store error, at
            // `linalg/src/generic/by_scalar.rs`, where `by_scalar_impl_wrap!`
            // generates `pub struct SMulByScalar4` and its impl members.
            let projection = match stage_rows.remove(definition) {
                Some(mut row) => {
                    if row.source_file.is_none() {
                        row.source_file = Some(source_file);
                    }
                    SelectedRustSourceDefinition::Lexical(row)
                }
                None => match ready.inventory.selected_macro_item_unit(
                    host,
                    *definition,
                    cancellation,
                )? {
                    None => return Ok(SelectedRustSourceDefinitionProjection::Cancelled),
                    Some(Some(row)) => {
                        match RustMountUnits::new(ready, &mount)?.projected_unit(
                            ready,
                            &row,
                            context,
                            *definition,
                        )? {
                            Ok(unit) => SelectedRustSourceDefinition::Unit(unit, None),
                            Err(reason) => {
                                return Ok(SelectedRustSourceDefinitionProjection::Unavailable(
                                    reason,
                                ));
                            }
                        }
                    }
                    Some(None) => SelectedRustSourceDefinition::WithoutUnit {
                        source_file,
                        declaration_range: None,
                    },
                },
            };
            projected.push((*definition, projection));
            continue;
        }
        let Some(&coordinate) = coordinates.get(definition) else {
            return Ok(SelectedRustSourceDefinitionProjection::Unavailable(
                super::resolution_selection::MissingDefinitionReason::UncertifiedDefinition,
            ));
        };
        let mount = mounts.mount_by_ordinal(coordinate.0)?;
        if mount.semantic_language() != Language::Rust {
            return Ok(SelectedRustSourceDefinitionProjection::Unavailable(
                unprojected_definition_reason(mounts, mount.persisted_relative_path())?,
            ));
        }
        if let Some(row) = rows_by_coordinate.remove(&coordinate) {
            let Some(declaration_range) =
                declaration_by_coordinate
                    .remove(&coordinate)
                    .map(|site| match site {
                        SelectedDeclarationDefinition::Lexical(site) => site.declaration_range,
                        SelectedDeclarationDefinition::WithoutUnit(range)
                        | SelectedDeclarationDefinition::Module(range) => range,
                    })
            else {
                return Ok(SelectedRustSourceDefinitionProjection::Unavailable(
                    super::resolution_selection::MissingDefinitionReason::UncertifiedDefinition,
                ));
            };
            let unit = match RustMountUnits::new(ready, &mount)?.projected_unit(
                ready,
                &row,
                context,
                *definition,
            )? {
                Ok(unit) => unit,
                Err(reason) => {
                    return Ok(SelectedRustSourceDefinitionProjection::Unavailable(reason));
                }
            };
            projected.push((
                *definition,
                SelectedRustSourceDefinition::Unit(unit, Some(declaration_range)),
            ));
        } else if let Some(row) = declaration_by_coordinate.remove(&coordinate) {
            let source_file = ProjectFile::new(
                ready.project.root().to_path_buf(),
                mount.persisted_relative_path(),
            );
            projected.push((
                *definition,
                match row {
                    SelectedDeclarationDefinition::Lexical(mut row) => {
                        row.source_file = Some(source_file);
                        SelectedRustSourceDefinition::Lexical(row)
                    }
                    SelectedDeclarationDefinition::WithoutUnit(declaration_range)
                    | SelectedDeclarationDefinition::Module(declaration_range) => {
                        SelectedRustSourceDefinition::WithoutUnit {
                            source_file,
                            declaration_range: Some(declaration_range),
                        }
                    }
                },
            ));
        } else {
            return Ok(SelectedRustSourceDefinitionProjection::Unavailable(
                unprojected_definition_reason(mounts, mount.persisted_relative_path())?,
            ));
        }
    }
    if cancellation.is_cancelled() {
        return Ok(SelectedRustSourceDefinitionProjection::Cancelled);
    }
    Ok(SelectedRustSourceDefinitionProjection::Complete(projected))
}

fn project_rust_reference_types(
    operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
    resolution: &FactResolutionAnswer,
    ready: &ReadySelectedResolution<'_, '_>,
    mounts: SelectedMountTable<'_, '_>,
    session: &ResolutionSession,
    cancellation: &CancellationToken,
) -> Result<SelectedResolutionOperationOutcome<SelectedRustTypeProjection>> {
    let mut identities = BTreeSet::new();
    for frontier in resolution.projected_frontiers() {
        for value in frontier.possible_values() {
            if cancellation.is_cancelled() || !session.scope_step() {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            identities.insert(value.ty().identity());
        }
    }
    for shape in resolution.projected_type_shapes() {
        identities.extend(shape.nodes().iter().map(|node| node.identity()));
    }
    let identities = identities.into_iter().collect::<Vec<_>>();
    let Some(intrinsic_types) = operation.read_intrinsic_type_descriptors(&identities)? else {
        return Ok(SelectedResolutionOperationOutcome::Cancelled(
            cancelled_completion(),
        ));
    };
    let intrinsic_identities = intrinsic_types
        .iter()
        .map(|descriptor| descriptor.identity())
        .collect::<BTreeSet<_>>();
    let nominal = identities
        .into_iter()
        .filter(|identity| !intrinsic_identities.contains(identity))
        .collect::<Vec<_>>();
    // A type identity the source vocabulary cannot project, such as the
    // file-local binder that stands in for an unindexed external `use`, is a
    // type without a source definition, not an unavailable operation. It
    // degrades itself, not its batch: it keeps no nominal definition, and the
    // caller reports that type as incomplete (#9050).
    let nominal_types = match project_rust_source_definitions_in_context(
        ready,
        mounts,
        &nominal,
        cancellation,
        session,
        RustDeclarationProjectionContext::Reference(resolution.binding()),
    )? {
        SelectedRustSourceDefinitionProjection::Complete(rows) => rows,
        SelectedRustSourceDefinitionProjection::Unavailable(_) => {
            let mut rows = Vec::new();
            for identity in nominal {
                match project_rust_source_definitions_in_context(
                    ready,
                    mounts,
                    &[identity],
                    cancellation,
                    session,
                    RustDeclarationProjectionContext::Reference(resolution.binding()),
                )? {
                    SelectedRustSourceDefinitionProjection::Complete(projected) => {
                        rows.extend(projected);
                    }
                    SelectedRustSourceDefinitionProjection::Unavailable(_) => {}
                    SelectedRustSourceDefinitionProjection::Cancelled => {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                }
            }
            rows
        }
        SelectedRustSourceDefinitionProjection::Cancelled => {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
    };
    let mut diagnostic_identities = nominal_types
        .iter()
        .filter_map(|(semantic, definition)| match definition {
            SelectedRustSourceDefinition::Unit(unit, _) => Some((
                *semantic,
                native_units::public_diagnostic_identity("semantic", Some(unit), None, None),
            )),
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    let mut diagnostic_semantics = resolution
        .projected_frontiers()
        .iter()
        .filter_map(|frontier| match frontier.completion() {
            ResolutionCompletion::Incomplete(reasons) => Some(reasons),
            _ => None,
        })
        .flat_map(|reasons| {
            reasons
                .iter()
                .filter_map(|reason| native_units::public_reason_details(reason).1)
        })
        .collect::<BTreeSet<_>>();
    let alternatives = resolution
        .projected_frontiers()
        .iter()
        .flat_map(|frontier| {
            frontier
                .possible_values()
                .iter()
                .map(|value| (value.ty().identity(), value.ty().indirection()))
        })
        .collect::<BTreeSet<_>>();
    for (identity, _) in &alternatives {
        if alternatives.len() > 1
            || (!intrinsic_types
                .iter()
                .any(|descriptor| descriptor.identity() == *identity)
                && !nominal_types.iter().any(|(semantic, definition)| {
                    semantic == identity
                        && !matches!(definition, SelectedRustSourceDefinition::UniverseEntry)
                }))
        {
            diagnostic_semantics.insert(*identity);
        }
    }
    for semantic in diagnostic_semantics {
        if let std::collections::btree_map::Entry::Vacant(entry) =
            diagnostic_identities.entry(semantic)
        {
            entry.insert(native_units::selected_public_diagnostic_identity(
                ready,
                semantic,
                cancellation,
                session,
            )?);
        }
    }
    Ok(SelectedResolutionOperationOutcome::Native(
        SelectedRustTypeProjection {
            diagnostic_identities: diagnostic_identities.into_iter().collect(),
            named_reasons: resolution
                .projected_frontiers()
                .iter()
                .map(|frontier| named_reason_details(ready, frontier.completion(), cancellation))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect(),
            nominal_types,
            intrinsic_types,
        },
    ))
}

struct RustReferenceAnswerContext<'a, 'store, 'input> {
    ready: &'a ReadySelectedResolution<'store, 'input>,
    mounts: SelectedMountTable<'a, 'store>,
    /// The reference this answer is for. Its provenance names the mount the
    /// locator addresses, so the answer reads the mount off the rebaser it
    /// already consulted instead of asking the selection for the path again.
    reference: SemanticId,
    locator: &'a SelectedSemanticLocator,
    session: &'a ResolutionSession,
    cancellation: &'a CancellationToken,
    access: RustDeclarationAccessKind,
}

/// The kind of gap a request-staged reason is, when the stage recorded one.
const STAGED_REASON_GAP_ORIGIN: &str = "SELECT origin FROM temp.selected_resolution_stage_gaps
 WHERE host_ordinal=?1 AND reason_key=?2 LIMIT 1";

/// The name a staged (request-allocated, supplemental-coordinate) reason
/// publishes: a mounted file's reason minted by this request's own staging of
/// that file (a capsule, or a macro expansion it replays), not by the
/// persisted rows.
const STAGED_CAPSULE_REASON: &str = "StagedCapsuleReason";

type BoundaryImportWitness = (Vec<String>, String);
type BoundaryImportCoordinates =
    brokk_bifrost_resolution::operation::rust::SelectedRustBoundaryImport;
type BoundaryImportProjection = (
    Vec<BoundaryImportWitness>,
    Vec<String>,
    Vec<Vec<BoundaryImportCoordinates>>,
);

/// Structured `(owner_segments, imported_name)` pairs and dotted import paths
/// proved by the selected external-boundary binding rows.
fn boundary_import_witnesses(
    ready: &ReadySelectedResolution<'_, '_>,
    completion: &ResolutionCompletion,
) -> Result<BoundaryImportProjection> {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    };
    let mut coordinates = Vec::new();
    let mut witnesses = Vec::new();
    let mut names = Vec::new();
    let mut all_reasons_witnessed = !reasons.is_empty();
    let mut all_coordinates_witnessed = !reasons.is_empty();
    for reason in reasons.iter() {
        let ResolutionIncompleteReason::OpenBoundary { semantic, .. } = reason else {
            all_reasons_witnessed = false;
            all_coordinates_witnessed = false;
            continue;
        };
        let (Some(ordinal), Some(key)) = (semantic.ordinal(), semantic.local_key()) else {
            all_coordinates_witnessed = false;
            continue;
        };
        use super::selected_read::queries::rust::{
            BoundaryImportKey, BoundaryImportNames, BoundaryImportUnits,
        };
        let read = ready.recorded_read();
        let content = read.mount_content_by_ordinal(ordinal)?;
        let units = read.selection::<BoundaryImportUnits>(&content)?;
        let rows = read.selection::<BoundaryImportNames>(&BoundaryImportKey {
            content,
            mount_ordinal: ordinal,
            semantic_key: key,
            units,
        })?;
        let mut reason_has_witness = false;
        let mut reason_coordinates = Vec::new();
        for row in rows {
            let (
                segments,
                name,
                is_block_local,
                relative_path,
                import_ordinal,
                native_scope,
                module_path,
                bound_name,
            ) = row;
            use super::selected_read::queries::rust::{BoundaryBinderSpan, BoundaryBinderSpanKey};
            let read = ready.recorded_read();
            let spans = read.selection::<BoundaryBinderSpan>(&BoundaryBinderSpanKey {
                content: read.mount_content_by_ordinal(ordinal)?,
                ordinal: import_ordinal,
            })?;
            if let (Some(native_scope), [(Some(binder_start), Some(binder_end))]) =
                (native_scope, spans.as_slice())
            {
                reason_coordinates.push(BoundaryImportCoordinates {
                    relative_path,
                    import_ordinal,
                    native_scope,
                    module_path,
                    bound_name,
                    binder_start: *binder_start,
                    binder_end: *binder_end,
                });
            } else {
                all_coordinates_witnessed = false;
            }
            let owner_segments: Vec<String> = serde_json::from_str(&segments)
                .map_err(|error| StoreError::corrupt(error.to_string()))?;
            let mut full = owner_segments.clone();
            full.push(name.clone());
            names.push(full.join("."));
            if is_block_local {
                all_reasons_witnessed = false;
            } else if !owner_segments.is_empty() && !name.is_empty() {
                witnesses.push((owner_segments, name));
                reason_has_witness = true;
            }
        }
        reason_coordinates.sort_unstable();
        reason_coordinates.dedup();
        if reason_coordinates.is_empty() {
            all_coordinates_witnessed = false;
        }
        coordinates.push(reason_coordinates);
        all_reasons_witnessed &= reason_has_witness;
    }
    if !all_reasons_witnessed || !all_coordinates_witnessed {
        coordinates.clear();
    }
    if !all_reasons_witnessed {
        witnesses.clear();
    } else {
        witnesses.sort_unstable();
        witnesses.dedup();
    }
    names.sort_unstable();
    names.dedup();
    Ok((witnesses, names, coordinates))
}

struct SelectedDiagnosticSiteRange {
    source_byte_bound: Option<u64>,
    file: ProjectFile,
    blob_oid: git2::Oid,
    start: usize,
    end: usize,
}

fn obligation_site_ranges(
    ready: &ReadySelectedResolution<'_, '_>,
    conn: &rusqlite::Connection,
    sites: &[(u32, i64)],
) -> Result<Vec<Option<SelectedDiagnosticSiteRange>>> {
    let mut mounts = BTreeMap::new();
    let mut ranges = vec![None; sites.len()];
    let mut missing = Vec::new();
    let mut inputs = Vec::new();
    for (index, &(ordinal, site)) in sites.iter().enumerate() {
        if let std::collections::btree_map::Entry::Vacant(entry) = mounts.entry(ordinal) {
            entry.insert(
                ready
                    .inventory
                    .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?,
            );
        }
        let key = (mounts[&ordinal].blob_id(), site);
        if let Some(range) = ready.obligation_site_ranges.borrow().get(&key).copied() {
            ranges[index] = range;
        } else {
            missing.push(index);
            inputs.push(key);
        }
    }
    if !inputs.is_empty() {
        let keys =
            serde_json::to_string(&inputs).map_err(|error| StoreError::new(error.to_string()))?;
        let mut statement = conn.prepare_cached(
            "SELECT CAST(input.key AS INTEGER), site.site IS NOT NULL,
                    COALESCE(site.start_byte, declaration.name_start_byte, declaration.start_byte),
                    COALESCE(site.end_byte, declaration.name_end_byte, declaration.end_byte),
                    manifest.source_bytes
             FROM json_each(?1) AS input
             LEFT JOIN resolution_sites AS site
               ON site.blob_id=CAST(input.value->>0 AS INTEGER)
              AND site.site=CAST(input.value->>1 AS INTEGER)
             LEFT JOIN source_fact_manifests AS manifest
               ON manifest.blob_id=site.blob_id AND manifest.publication_state='complete'
             LEFT JOIN source_native_declaration_bridges AS bridge
               ON bridge.blob_id=site.blob_id AND bridge.source_site=site.site
             LEFT JOIN source_declarations AS declaration
               ON declaration.blob_id=bridge.blob_id AND declaration.declaration_id=bridge.declaration_id
             ORDER BY CAST(input.key AS INTEGER)"
        )?;
        let rows = statement
            .query_map([keys], |row| {
                Ok((
                    row.get::<_, usize>(0)?,
                    row.get::<_, bool>(1)?.then_some(ObligationSiteRange {
                        start: row.get::<_, Option<usize>>(2)?,
                        end: row.get::<_, Option<usize>>(3)?,
                        source_byte_bound: row.get::<_, Option<u64>>(4)?,
                    }),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for row in rows {
            let (index, range) = row;
            ranges[missing[index]] = range;
            ready
                .obligation_site_ranges
                .borrow_mut()
                .insert_bounded(inputs[index], range);
        }
    }
    Ok(sites
        .iter()
        .zip(ranges)
        .map(|(&(ordinal, _), range)| {
            range.and_then(|range| {
                range.start.zip(range.end).map(|(start, end)| {
                    let mount = &mounts[&ordinal];
                    SelectedDiagnosticSiteRange {
                        source_byte_bound: range.source_byte_bound,
                        file: ProjectFile::new(
                            ready.project.root(),
                            mount.persisted_relative_path(),
                        ),
                        blob_oid: mount.blob_oid(),
                        start,
                        end,
                    }
                })
            })
        })
        .collect())
}

/// The single renderer for scalar and batched source-site evidence.
fn obligation_source_site_details(
    site: &SelectedDiagnosticSiteRange,
    source: native_units::SelectedCallDiagnosticSource<'_>,
    (line, column): (usize, usize),
) -> Result<Option<brokk_bifrost_core::analyzer::query_read_incomplete::NativeReasonSite>> {
    if source.blob_oid != site.blob_oid {
        return Ok(None);
    }
    let spelling = source.source.get(site.start..site.end).ok_or_else(|| {
        StoreError::corrupt(format!(
            "obligation site range {}..{} is invalid in {}",
            site.start, site.end, site.file,
        ))
    })?;
    // Bound optional decoration before JSON owns it. The typed cause and its
    // coordinates remain complete even when a source token cannot be retained.
    let retained_spelling = (spelling.len()
        <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES)
        .then_some(spelling);
    Ok(Some(
        brokk_bifrost_core::analyzer::query_read_incomplete::NativeReasonSite {
            path: crate::path_utils::workspace_relative_slash_path(site.file.rel_path()).into(),
            line,
            column,
            spelling: retained_spelling.map(Into::into),
            spelling_omitted_bytes: retained_spelling.is_none().then_some(spelling.len()),
        },
    ))
}

/// Source text supplies spelling and coordinates only, never source structure.
/// The call scan supplies already-admitted sources; this performs no source I/O.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: selected diagnostic metadata read"
)]
fn obligation_site_details_batch(
    ready: &ReadySelectedResolution<'_, '_>,
    sites: &[(u32, i64)],
    sources: &dyn native_units::SelectedCallDiagnosticSources,
    cancellation: &CancellationToken,
) -> Result<
    Option<Vec<Option<brokk_bifrost_core::analyzer::query_read_incomplete::NativeReasonSite>>>,
> {
    let Some(ranges) = super::resolution::read_resolution_statement(
        ready.inventory.connection(),
        cancellation,
        |conn| Ok(Some(obligation_site_ranges(ready, conn, sites)?)),
    )?
    else {
        return Ok(None);
    };
    diagnostic_source_details_batch(ranges, sources, cancellation)
}

/// Shared coordinate/spelling owner for every already-selected diagnostic range.
fn diagnostic_source_details_by_file(
    ranges: Vec<Option<SelectedDiagnosticSiteRange>>,
    cancellation: &CancellationToken,
    mut render_file: impl FnMut(
        &ProjectFile,
        Vec<(usize, SelectedDiagnosticSiteRange)>,
        &mut [Option<brokk_bifrost_core::analyzer::query_read_incomplete::NativeReasonSite>],
    ) -> Result<()>,
) -> Result<
    Option<Vec<Option<brokk_bifrost_core::analyzer::query_read_incomplete::NativeReasonSite>>>,
> {
    let count = ranges.len();
    let mut files = BTreeMap::<ProjectFile, Vec<(usize, SelectedDiagnosticSiteRange)>>::new();
    for (index, site) in ranges.into_iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if let Some(site) = site {
            files
                .entry(site.file.clone())
                .or_default()
                .push((index, site));
        }
    }
    let mut details = vec![None; count];
    // Each file is rendered in one visit; source ownership stays with its
    // caller, and no snapshot survives into the next file's callback.
    for (file, locations) in files {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        render_file(&file, locations, &mut details)?;
    }
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    Ok(Some(details))
}

fn render_diagnostic_source_file(
    mut locations: Vec<(usize, SelectedDiagnosticSiteRange)>,
    source: native_units::SelectedCallDiagnosticSource<'_>,
    details: &mut [Option<brokk_bifrost_core::analyzer::query_read_incomplete::NativeReasonSite>],
    cancellation: &CancellationToken,
) -> Result<()> {
    if !locations
        .iter()
        .any(|(_, site)| site.blob_oid == source.blob_oid)
    {
        return Ok(());
    }
    locations.sort_by_key(|(_, site)| site.start);
    let mut columns =
        brokk_bifrost_core::text_utils::LineColumnCursor::new(source.source, source.line_starts);
    for (index, site) in locations {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        if site.blob_oid == source.blob_oid {
            let position = columns.position(site.start);
            details[index] = obligation_source_site_details(&site, source, position)?;
        }
    }
    Ok(())
}

fn diagnostic_source_details_batch(
    ranges: Vec<Option<SelectedDiagnosticSiteRange>>,
    sources: &dyn native_units::SelectedCallDiagnosticSources,
    cancellation: &CancellationToken,
) -> Result<
    Option<Vec<Option<brokk_bifrost_core::analyzer::query_read_incomplete::NativeReasonSite>>>,
> {
    diagnostic_source_details_by_file(ranges, cancellation, |file, locations, details| {
        let source = sources.source(file);
        if cancellation.is_cancelled() {
            return Ok(());
        }
        if let Some(source) = source {
            render_diagnostic_source_file(locations, source, details, cancellation)?;
        }
        Ok(())
    })
}

// Temporary optional-diagnostic reader only. #14723 owns the shared contained
// Project reader and typed NonRegularFile marker; move this path onto it when
// that work lands. Switch this optional path to Project::read_source after
// #14723 PR 1 (14723-contained-repository-reads) lands: virtual projects then
// regain decoration without FIFO risk. Repository reads keep their owner.
enum OptionalDiagnosticSnapshot {
    Raw(brokk_bifrost_core::analyzer::project::ProjectFileSnapshot),
}
impl OptionalDiagnosticSnapshot {
    fn oid(&self) -> git2::Oid {
        match self {
            Self::Raw(snapshot) => snapshot.oid(),
        }
    }
    fn decode(
        self,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot> {
        match self {
            Self::Raw(snapshot) => snapshot.decode(),
        }
    }
}

#[cfg(test)]
type OptionalDiagnosticTestRead =
    fn(
        &dyn Project,
        &ProjectFile,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot>;
#[cfg(test)]
thread_local! {
    static OPTIONAL_DIAGNOSTIC_INDEX_ALLOCATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static OPTIONAL_DIAGNOSTIC_BYTES_READ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static OPTIONAL_DIAGNOSTIC_TEST_READ: std::cell::Cell<Option<OptionalDiagnosticTestRead>> = const { std::cell::Cell::new(None) };
}
#[cfg(test)]
struct OptionalDiagnosticTestReadGuard(Option<OptionalDiagnosticTestRead>);
#[cfg(test)]
impl OptionalDiagnosticTestReadGuard {
    fn new(read: OptionalDiagnosticTestRead) -> Self {
        Self(OPTIONAL_DIAGNOSTIC_TEST_READ.with(|slot| slot.replace(Some(read))))
    }
}
#[cfg(test)]
impl Drop for OptionalDiagnosticTestReadGuard {
    fn drop(&mut self) {
        OPTIONAL_DIAGNOSTIC_TEST_READ.with(|slot| slot.set(self.0));
    }
}

fn read_optional_diagnostic_snapshot(
    _project: &dyn Project,
    file: &ProjectFile,
    byte_bound: u64,
) -> std::io::Result<Option<OptionalDiagnosticSnapshot>> {
    // Decoration is derived from the already-recorded selected blob. Disk
    // placeholders may not become authoritative inputs.
    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        #[cfg(test)]
        if let Some(read) = OPTIONAL_DIAGNOSTIC_TEST_READ.with(std::cell::Cell::get) {
            return read(_project, file)
                .map(|snapshot| Some(OptionalDiagnosticSnapshot::Raw(snapshot)));
        }
        let input = brokk_bifrost_core::content_digest::open_regular_file(&file.abs_path())?;
        if input.metadata()?.len() > byte_bound {
            return Ok(None);
        }
        use std::io::Read;
        let mut bytes = Vec::new();
        let mut bounded = input.take(byte_bound);
        bounded.read_to_end(&mut bytes)?;
        #[cfg(test)]
        OPTIONAL_DIAGNOSTIC_BYTES_READ.with(|count| count.set(count.get() + bytes.len() as u64));
        // The file can grow after stat; never read beyond the selected bound.
        if bounded.get_ref().metadata()?.len() > byte_bound {
            return Ok(None);
        }
        Ok(Some(OptionalDiagnosticSnapshot::Raw(
            brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk(bytes),
        )))
    })
}

struct OptionalDiagnosticSource {
    snapshot: brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot,
    line_starts: Vec<usize>,
}
// Admit the payload estimate before constructing its decoded source/index.
// The OnceLock is populated only while a charged handle keeps that reservation
// alive. Eviction can lose reuse, never release bytes still held by a reader.
struct OptionalDiagnosticSourceEntry {
    payload_bytes: usize,
    source: std::sync::OnceLock<Option<OptionalDiagnosticSource>>,
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for OptionalDiagnosticSourceEntry {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self).saturating_add(self.payload_bytes)
    }
}
struct OptionalDiagnosticSources(
    BudgetRegion<(ProjectFile, git2::Oid), OptionalDiagnosticSourceEntry>,
);
impl OptionalDiagnosticSources {
    fn new(budget: &RetentionBudget) -> Self {
        Self(budget.region("store.optional-diagnostic-sources", None))
    }
    fn clear(&self) {
        self.0.invalidate_all();
    }
}
impl Drop for OptionalDiagnosticSources {
    fn drop(&mut self) {
        self.clear();
    }
}

/// NEW named Rust point decoration is optional: ANY source-read/decoding error
/// yields null decoration. The pre-existing obligation_site_details path below
/// retains its Project source authority and genuine I/O-error propagation.
/// Decoded selected sources and indexes are shared within this request only.
fn standalone_diagnostic_source_details_batch(
    ready: &ReadySelectedResolution<'_, '_>,
    ranges: Vec<Option<SelectedDiagnosticSiteRange>>,
    cancellation: &CancellationToken,
) -> Result<Vec<Option<serde_json::Value>>> {
    let count = ranges.len();
    if cancellation.is_cancelled()
        || !ranges
            .iter()
            .flatten()
            .any(|site| site.source_byte_bound.is_some())
    {
        return Ok(vec![None; count]);
    }
    let details =
        diagnostic_source_details_by_file(ranges, cancellation, |file, locations, details| {
            let Some(byte_bound) = locations
                .iter()
                .filter_map(|(_, site)| site.source_byte_bound)
                .max()
            else {
                return Ok(());
            };
            let oid = locations[0].1.blob_oid;
            debug_assert!(locations.iter().all(|(_, site)| site.blob_oid == oid));
            let key = (file.clone(), oid);
            let cached = ready.optional_diagnostic_sources.0.get(&key);
            let entry = match cached {
                Some(source) => source,
                None => {
                    if cancellation.is_cancelled() {
                        return Ok(());
                    }
                    let snapshot =
                        read_optional_diagnostic_snapshot(ready.project, file, byte_bound);
                    if cancellation.is_cancelled() {
                        return Ok(());
                    }
                    let snapshot = match snapshot {
                        Ok(Some(snapshot)) if snapshot.oid() == oid => Some(snapshot),
                        _ => None,
                    };
                    // A lossy raw decode can expand each byte to three UTF-8
                    // bytes. CR/LF counting bounds the canonical line index
                    // without allocating it (CRLF may use fewer slots).
                    let (source_bytes, line_slots) = snapshot.as_ref().map_or((0, 0), |s| {
                        let bytes = match s {
                            OptionalDiagnosticSnapshot::Raw(s) => s.bytes(),
                        };
                        // A lossy raw decode can expand each byte to three
                        // UTF-8 bytes.
                        let source_bytes = bytes.len().saturating_mul(3);
                        (
                            source_bytes,
                            bytes
                                .iter()
                                .filter(|&&b| b == b'\r' || b == b'\n')
                                .count()
                                .saturating_add(1),
                        )
                    });
                    let index_bytes = line_slots.saturating_mul(std::mem::size_of::<usize>());
                    let payload_bytes = brokk_bifrost_core::allocation_size::allocation_size(
                        source_bytes.saturating_add(2 * std::mem::size_of::<usize>()),
                    )
                    .saturating_add(
                        brokk_bifrost_core::allocation_size::allocation_size(index_bytes),
                    );
                    let BudgetedValue::Retained(entry) =
                        ready.optional_diagnostic_sources.0.insert(
                            key.clone(),
                            OptionalDiagnosticSourceEntry {
                                payload_bytes,
                                source: std::sync::OnceLock::new(),
                            },
                        )
                    else {
                        return Ok(());
                    };
                    if cancellation.is_cancelled() {
                        ready.optional_diagnostic_sources.0.invalidate(&key);
                        return Ok(());
                    }
                    let source = snapshot
                        .and_then(|snapshot| snapshot.decode().ok())
                        .and_then(|snapshot| {
                            #[cfg(test)]
                            OPTIONAL_DIAGNOSTIC_INDEX_ALLOCATIONS
                                .with(|count| count.set(count.get() + 1));
                            let line_starts =
                                brokk_bifrost_core::text_utils::compute_line_starts_bounded(
                                    snapshot.source(),
                                    index_bytes,
                                )?;
                            Some(OptionalDiagnosticSource {
                                snapshot,
                                line_starts,
                            })
                        });
                    if cancellation.is_cancelled() {
                        ready.optional_diagnostic_sources.0.invalidate(&key);
                        return Ok(());
                    }
                    assert!(
                        entry.source.set(source).is_ok(),
                        "fresh source reservation is empty"
                    );
                    entry
                }
            };
            if cancellation.is_cancelled() {
                return Ok(());
            }
            if let Some(source) = entry
                .source
                .get()
                .expect("admitted source initialized")
                .as_ref()
            {
                render_diagnostic_source_file(
                    locations,
                    native_units::SelectedCallDiagnosticSource {
                        blob_oid: source.snapshot.oid(),
                        source: source.snapshot.source(),
                        line_starts: &source.line_starts,
                    },
                    details,
                    cancellation,
                )?;
            }
            Ok(())
        })?;
    // Decoration is provisional. The enclosing point request observes this
    // same token before selected publication and reports cancellation.
    Ok(details
        .unwrap_or_else(|| vec![None; count])
        .into_iter()
        .map(|site| {
            site.map(|site| serde_json::to_value(site).expect("diagnostic site serializes"))
        })
        .collect())
}

/// Legacy obligation diagnostics read through Project and reuse snapshots in
/// one request. Share the range reader and renderer, not the optional reader.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: selected diagnostic metadata read"
)]
fn obligation_site_details(
    ready: &ReadySelectedResolution<'_, '_>,
    ordinal: u32,
    site: i64,
    cancellation: &CancellationToken,
) -> Result<Option<serde_json::Value>> {
    let Some(site) =
        obligation_site_ranges(ready, ready.inventory.connection(), &[(ordinal, site)])?
            .pop()
            .expect("one source site has one range slot")
    else {
        return Ok(None);
    };
    // This is the pre-existing obligation path (including JVM point answers),
    // not the new optional named-Rust decoration. Keep its Project authority
    // and propagation of genuine source I/O errors as on master.
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let key = (site.file.clone(), site.blob_oid);
    let entry = match ready.obligation_diagnostic_sources.0.get(&key) {
        Some(entry) => BudgetedValue::Retained(entry),
        None => {
            // Share an overlay's existing source backing. As with master's
            // read_source, Project owns source selection and error propagation.
            let snapshot = ready.project.read_source_snapshot(&site.file);
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let snapshot = match snapshot {
                Ok(source) => source,
                Err(error) if brokk_bifrost_core::contained_read::refusal(&error).is_some() => {
                    return Ok(None);
                }
                Err(error)
                    if brokk_bifrost_core::path_utils::is_removed_path_error(&error)
                        || (matches!(
                            error.kind(),
                            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
                        ) && brokk_bifrost_core::contained_read::metadata(
                            site.file.root(),
                            site.file.rel_path(),
                        )
                        .is_ok_and(|metadata| metadata.is_dir())) =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            };
            if snapshot.oid() != site.blob_oid {
                return Ok(None);
            }
            let line_slots = snapshot
                .source()
                .bytes()
                .filter(|&b| b == b'\r' || b == b'\n')
                .count()
                .saturating_add(1);
            let index_bytes = line_slots.saturating_mul(std::mem::size_of::<usize>());
            let payload_bytes = brokk_bifrost_core::allocation_size::allocation_size(
                snapshot
                    .source()
                    .len()
                    .saturating_add(2 * std::mem::size_of::<usize>()),
            )
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                index_bytes,
            ));
            // Refusal loses reuse only: render this authoritative read now,
            // and read through Project again for the next obligation site.
            let entry = ready.obligation_diagnostic_sources.0.insert(
                key.clone(),
                OptionalDiagnosticSourceEntry {
                    payload_bytes,
                    source: std::sync::OnceLock::new(),
                },
            );
            if cancellation.is_cancelled() {
                ready.obligation_diagnostic_sources.0.invalidate(&key);
                return Ok(None);
            }
            let line_starts = brokk_bifrost_core::text_utils::compute_line_starts_bounded(
                snapshot.source(),
                index_bytes,
            )
            .expect("CR/LF count bounds the canonical obligation line index");
            assert!(
                entry
                    .source
                    .set(Some(OptionalDiagnosticSource {
                        snapshot,
                        line_starts
                    }))
                    .is_ok(),
                "fresh obligation source reservation is empty"
            );
            entry
        }
    };
    if cancellation.is_cancelled() {
        ready.obligation_diagnostic_sources.0.invalidate(&key);
        return Ok(None);
    }
    let source = entry
        .source
        .get()
        .expect("obligation source initialized")
        .as_ref()
        .expect("authoritative obligation source is available");
    let mut details = vec![None];
    render_diagnostic_source_file(
        vec![(0, site)],
        native_units::SelectedCallDiagnosticSource {
            blob_oid: source.snapshot.oid(),
            source: source.snapshot.source(),
            line_starts: &source.line_starts,
        },
        &mut details,
        cancellation,
    )?;
    Ok(details
        .pop()
        .expect("one source site has one rendered slot")
        .map(|site| serde_json::to_value(site).expect("diagnostic site serializes")))
}

struct PendingObligationDiagnostic {
    kind: &'static str,
    semantic: &'static str,
    ordinal: u32,
    site: i64,
}

#[derive(Default)]
struct NamedReasonFacts {
    named: SelectedNamedReasons,
    obligations: Vec<(SemanticId, PendingObligationDiagnostic)>,
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn persisted_obligation_facts(
    ready: &ReadySelectedResolution<'_, '_>,
    semantic: SemanticId,
) -> Result<Option<PendingObligationDiagnostic>> {
    let (Some(ordinal), Some(key)) = (semantic.ordinal(), semantic.local_key()) else {
        return Ok(None);
    };
    let mount = ready
        .inventory
        .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    // Preserve other frontends' existing diagnostic contracts.
    if !matches!(
        mount.semantic_language(),
        Language::Kotlin | Language::Java | Language::Scala
    ) {
        return Ok(None);
    }
    let gap = ready
        .inventory
        .connection()
        .prepare_cached(
            "SELECT site, origin FROM resolution_gap_reasons WHERE blob_id=?1 AND reason=?2",
        )?
        .query_row(rusqlite::params![mount.blob_id(), key], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })
        .optional()?;
    let (site, origin) = if let Some((site, origin)) = gap {
        (
            site,
            super::resolution_prepare::resolution_rows::gap_origin_from_code(origin)?,
        )
    } else {
        let property = ready.inventory.connection().prepare_cached(
            "SELECT site, kind FROM resolution_definition_property_gaps WHERE blob_id=?1 AND reason=?2"
        )?.query_row(rusqlite::params![mount.blob_id(), key], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        }).optional()?;
        let Some((site, kind)) = property else {
            return Ok(None);
        };
        let property =
            super::resolution_prepare::typed_rows::decode_definition_property_gap_fields(
                semantic, kind, semantic, semantic, site,
            )?;
        (
            site,
            crate::analyzer::resolution::LoweringGapOrigin::Extracted(property.kind()),
        )
    };
    use crate::analyzer::resolution::LoweringGapOrigin;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;
    let kind = match origin {
        LoweringGapOrigin::Extracted(ResolutionGapKind::UnsupportedCallApplicability) => {
            "UnsupportedCallApplicability"
        }
        LoweringGapOrigin::Extracted(ResolutionGapKind::UnsupportedHierarchyTraversal) => {
            "UnsupportedHierarchyTraversal"
        }
        _ => "UnsupportedSemantic",
    };
    Ok(Some(PendingObligationDiagnostic {
        kind,
        semantic: origin.kind().label(),
        ordinal,
        site,
    }))
}

/// The named reasons among a completion's incompleteness reasons, sorted:
/// those a context minted by name, and the request-staged reasons, which carry
/// supplemental coordinates no persisted row names.
/// The `UnsupportedSemantic` reasons of `completion` that were minted with a
/// snapshot determinism (#11510). An identity the context did not name has no
/// declaration, so it is not listed.
pub(super) fn has_rust_import_precedence_conflict(
    ready: &ReadySelectedResolution<'_, '_>,
    completion: &ResolutionCompletion,
) -> bool {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return false;
    };
    let conflicts = ready.rust_import_precedence_conflicts.borrow();
    reasons.iter().any(|reason| {
        matches!(
            reason,
            ResolutionIncompleteReason::InconsistentPrecedence(semantic)
                if conflicts.contains(semantic)
        )
    })
}

pub(super) fn snapshot_stop_semantics(
    ready: &ReadySelectedResolution<'_, '_>,
    completion: &ResolutionCompletion,
) -> Vec<SemanticId> {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Vec::new();
    };
    let mut stops = reasons
        .iter()
        .filter_map(|reason| match reason {
            ResolutionIncompleteReason::UnsupportedSemantic(semantic) => ready
                .context_identities
                .named_reason_determinism(*semantic)
                .filter(|determinism| determinism.is_snapshot())
                .map(|_| *semantic),
            _ => None,
        })
        .collect::<Vec<_>>();
    stops.sort_unstable();
    stops.dedup();
    stops
}

/// Capture the label while the selected context and fact operation still own it.
pub(super) fn frozen_reason_semantics(
    ready: &ReadySelectedResolution<'_, '_>,
    completion: &ResolutionCompletion,
    service: impl Fn(SemanticId) -> Option<brokk_bifrost_store_api::resolution::SemanticLabel>,
) -> Vec<brokk_bifrost_store_api::resolution::FrozenReason> {
    use brokk_bifrost_store_api::resolution::{FrozenReason, SemanticLabel};
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Vec::new();
    };
    let mut frozen = reasons
        .iter()
        .filter_map(|reason| {
            let ResolutionIncompleteReason::UnsupportedSemantic(semantic) = reason else {
                return None;
            };
            let label = if let Some(determinism) =
                ready.context_identities.named_reason_determinism(*semantic)
            {
                match determinism {
                    crate::analyzer::resolution::ReasonDeterminism::Unaudited(label) => {
                        SemanticLabel::Frozen(label)
                    }
                    crate::analyzer::resolution::ReasonDeterminism::Snapshot { .. }
                    | crate::analyzer::resolution::ReasonDeterminism::RequestPinned { .. }
                    | crate::analyzer::resolution::ReasonDeterminism::Request { .. }
                    | crate::analyzer::resolution::ReasonDeterminism::Unlisted => {
                        SemanticLabel::Unlisted
                    }
                }
            } else if let Some(label) = service(*semantic) {
                label
            } else if ready
                .context_identities
                .jvm_supertype_name(*semantic)
                .is_some()
            {
                SemanticLabel::Frozen(
                    brokk_bifrost_store_api::resolution::FrozenLabel::UnsupportedHierarchyTraversal,
                )
            } else if ready.context_identities.named_reason(*semantic).is_none() {
                SemanticLabel::Unlabelled
            } else {
                SemanticLabel::Unlisted
            };
            Some(FrozenReason {
                semantic: *semantic,
                label,
            })
        })
        .collect::<Vec<_>>();
    frozen.sort_unstable_by_key(|entry| entry.semantic);
    frozen.dedup();
    frozen
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn named_reason_facts(
    ready: &ReadySelectedResolution<'_, '_>,
    completion: &ResolutionCompletion,
) -> Result<NamedReasonFacts> {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Ok(NamedReasonFacts::default());
    };
    let mut named = SelectedNamedReasons::default();
    let mut raw_named = Vec::new();
    let mut obligations = Vec::new();
    let mut seen_named = std::collections::HashSet::new();
    for reason in reasons.iter() {
        let semantic = match reason {
            ResolutionIncompleteReason::UnsupportedSemantic(semantic)
            | ResolutionIncompleteReason::ReceiverSubclassObligation(semantic) => semantic,
            // A context also names an open boundary it can explain, such as
            // the implicit prelude item an unqualified Rust name falls through
            // to. Publishing that evidence lets a caller tell the prelude
            // item from any other unindexed boundary (#3757).
            ResolutionIncompleteReason::OpenBoundary { semantic, .. } => {
                if let Some((name, evidence)) = ready.context_identities.named_reason(*semantic)
                    && seen_named.insert(*semantic)
                {
                    raw_named.push((*semantic, name, evidence));
                }
                continue;
            }
            _ => continue,
        };
        if let Some((name, evidence)) = ready.context_identities.named_reason(*semantic) {
            if seen_named.insert(*semantic) {
                raw_named.push((*semantic, name, evidence));
            }
            continue;
        }
        if let Some(detail) = persisted_obligation_facts(ready, *semantic)? {
            obligations.push((*semantic, detail));
            continue;
        }
        let (Some(ordinal), Some(key)) = (semantic.ordinal(), semantic.local_key()) else {
            continue;
        };
        if i64::from(key) < crate::analyzer::resolution::SUPPLEMENTAL_LOCAL_KEY_BASE {
            continue;
        }
        let gap_kind = if ready
            .inventory
            .stage_family_is_globally_empty(super::resolution_stage::StageFamily::Gaps)?
        {
            None
        } else {
            ready
                .inventory
                .connection()
                .prepare_cached(STAGED_REASON_GAP_ORIGIN)?
                .query_row(
                    rusqlite::params![
                        ordinal,
                        super::resolution_stage::codec::encode_semantic(*semantic)
                    ],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
                .map(|origin| {
                    super::resolution_prepare::resolution_rows::gap_origin_from_code(origin)
                        .map(|origin| origin.kind().label())
                })
                .transpose()?
        };
        let rel_path = SelectedMountTable::new(&ready.inventory)
            .mount_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?
            .persisted_relative_path()
            .to_owned();
        named.push(
            *semantic,
            (
                STAGED_CAPSULE_REASON,
                serde_json::json!({
                    "evidence": [{
                        "reason": STAGED_CAPSULE_REASON,
                        "rel_path": rel_path,
                        "gap_kind": gap_kind,
                    }]
                })
                .to_string(),
            ),
        );
    }
    for (identity, name, evidence) in raw_named {
        named.push(identity, (name, evidence.to_string()));
    }
    Ok(NamedReasonFacts { named, obligations })
}

/// Standalone diagnostics own optional live source reads. Call scans use only
/// the raw facts above and their admitted-source renderer at publication.
/// Repeated observations of one producer collapse by canonical identity while
/// distinct producers survive equal missing-source prose.
fn named_reason_details(
    ready: &ReadySelectedResolution<'_, '_>,
    completion: &ResolutionCompletion,
    cancellation: &CancellationToken,
) -> Result<Vec<(&'static str, String)>> {
    let decorated =
        decorate_named_reason_facts(ready, named_reason_facts(ready, completion)?, cancellation)?;
    Ok(SelectedNamedReasons::deduplicated_details([&decorated]))
}

/// Non-Rust native reference and type surfaces keep their existing rendered-text
/// deduplication across identical diagnostic messages.
fn deduplicated_named_reason_details(
    ready: &ReadySelectedResolution<'_, '_>,
    completion: &ResolutionCompletion,
    cancellation: &CancellationToken,
) -> Result<Vec<(&'static str, String)>> {
    let mut details = named_reason_details(ready, completion, cancellation)?;
    details.dedup();
    Ok(details)
}

fn decorate_named_reason_facts(
    ready: &ReadySelectedResolution<'_, '_>,
    facts: NamedReasonFacts,
    cancellation: &CancellationToken,
) -> Result<SelectedNamedReasons> {
    let projected = public_rust_evidence(
        ready,
        &facts
            .named
            .iter()
            .map(|(_, evidence)| evidence.as_str())
            .collect::<Vec<_>>(),
        cancellation,
    )?;
    let mut named = SelectedNamedReasons(
        facts
            .named
            .0
            .into_iter()
            .zip(projected)
            .map(|(mut record, evidence)| {
                record.details.1 = evidence;
                record
            })
            .collect(),
    );
    for (identity, obligation) in facts.obligations {
        named.push(identity, (obligation.kind, serde_json::json!({
            "kind": obligation.kind, "semantic": obligation.semantic,
            "site": obligation_site_details(ready, obligation.ordinal, obligation.site, cancellation)?,
        }).to_string()));
    }
    for record in &mut named.0 {
        record.details.1 = key_sorted_json_or_text(std::mem::take(&mut record.details.1));
    }
    named
        .0
        .sort_unstable_by(|left, right| left.details.cmp(&right.details));
    Ok(named)
}

/// Replace store blob keys only when evidence crosses into a public answer.
/// The original JSON still supplies the persisted reason's identity and joins.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn public_rust_evidence(
    ready: &ReadySelectedResolution<'_, '_>,
    evidence: &[&str],
    cancellation: &CancellationToken,
) -> Result<Vec<String>> {
    if evidence.is_empty() {
        return Ok(Vec::new());
    }
    let Some((mut values, ranges, inputs)) = super::resolution::read_resolution_statement(
        ready.inventory.connection(),
        cancellation,
        |conn| {
            let mut values = Vec::with_capacity(evidence.len());
            let mut inputs = Vec::new();
            for text in evidence {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let original = serde_json::from_str::<serde_json::Value>(text).ok();
                let mut value = original.clone();
                if let Some(value) = &mut value {
                    rewrite_rust_member_paths(value, conn)?;
                    collect_named_rust_source_sites(
                        value,
                        original.as_ref().expect("parsed JSON companion"),
                        &mut inputs,
                    );
                }
                values.push(value);
            }
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let ranges = named_rust_source_ranges(ready, conn, &inputs)?;
            Ok(Some((values, ranges, inputs)))
        },
    )?
    else {
        // Provisional evidence is discarded by the point publication owner,
        // which observes this same request token and reports cancellation.
        return Ok(Vec::new());
    };
    let mut details = inputs
        .into_iter()
        .zip(standalone_diagnostic_source_details_batch(
            ready,
            ranges,
            cancellation,
        )?);
    for value in values.iter_mut().flatten() {
        rewrite_named_rust_source_sites(value, &mut details, &mut |recipe, source| {
            // Generated-item semantic identities were Project-backed before
            // optional decoration existed. Keep that authority and its error
            // behavior; the private producer blob still guards parser IDs.
            let mut identity_site = None;
            if recipe.1 == "declaration_site" {
                if cancellation.is_cancelled() {
                    return Ok("GeneratedItemSurface".into());
                }
                if let (Some(path), Some(blob)) = (&recipe.0, recipe.3)
                    && let Some(mount) = ready.inventory.mount_record_for_path("rust", path)?
                    && mount.blob_id() == blob
                {
                    identity_site = obligation_site_details(
                        ready,
                        mount.ordinal().get(),
                        recipe.2,
                        cancellation,
                    )?;
                }
            } else {
                identity_site = Some(source.clone());
            }
            Ok(native_units::public_diagnostic_identity(
                "GeneratedItemSurface",
                None,
                None,
                identity_site.as_ref(),
            ))
        })?;
        // A producer orders these arrays by serialized text that held the
        // store-local blob ID, which differs between stores that indexed the
        // same files in another order. Present them by their rendered content
        // instead (#15816).
        rust_reason_identity::sort_evidence_arrays_by_content(value);
    }
    assert!(
        details.next().is_none(),
        "every named source recipe was consumed"
    );
    Ok(values
        .into_iter()
        .zip(evidence)
        .map(|(value, text)| value.map_or_else(|| (*text).to_owned(), |value| value.to_string()))
        .collect())
}

fn rewrite_rust_member_paths(
    value: &mut serde_json::Value,
    connection: &rusqlite::Connection,
) -> Result<()> {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                rewrite_rust_member_paths(item, connection)?;
            }
        }
        serde_json::Value::Object(fields) => {
            // Producers that know the member's path record it as `rel_path`.
            // Persisted crate gap evidence records only the member's blob,
            // which files with identical content share, so a blob with more
            // than one selected path reports that its path is unavailable.
            // A captured ambiguity's `targets[*].binding` records its
            // declaration's store-local ID as `blob`; it is rendered as a path
            // the same way, so no store-local ID reaches public evidence or
            // its content order (#15816).
            for (private, public, unavailable) in [
                ("member_blob", "member_path", "member_path_unavailable"),
                ("blob", "path", "path_unavailable"),
            ] {
                let Some(blob) = fields.get(private).and_then(serde_json::Value::as_i64) else {
                    assert!(
                        private != "member_blob" || !fields.contains_key(private),
                        "persisted blob evidence is an integer"
                    );
                    continue;
                };
                fields.remove(private);
                let (path, count): (Option<String>, i64) = connection.query_row(
                    "SELECT min(persisted_relative_path), \
                            count(DISTINCT persisted_relative_path) \
                     FROM selected_resolution_mounts \
                     WHERE storage_language='rust' AND blob_id=?1",
                    [blob],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                let selected_path = path
                    .as_deref()
                    .filter(|path| count == 1 && !std::path::Path::new(path).is_absolute());
                fields.insert(
                    public.to_owned(),
                    selected_path.map_or(serde_json::Value::Null, |path| {
                        serde_json::json!(
                            brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                                std::path::Path::new(path)
                            )
                        )
                    }),
                );
                if selected_path.is_none() {
                    fields.insert(
                        unavailable.to_owned(),
                        serde_json::json!(if count == 0 {
                            "blob is not mounted in the selected resolution"
                        } else if count == 1 {
                            "selected file path is not workspace-relative"
                        } else {
                            "blob has multiple paths in the selected workspace"
                        }),
                    );
                }
            }
            for field in fields.values_mut() {
                rewrite_rust_member_paths(field, connection)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Source-site recipes in named Rust evidence are parser-local, just like the
/// ordinary lowering gap's site. Only the selected source owner may render them.
fn named_rust_source_sites(
    fields: &serde_json::Map<String, serde_json::Value>,
) -> impl Iterator<Item = (&'static str, &'static str, Option<&str>, i64)> {
    let path = fields
        .get("rel_path")
        .or_else(|| fields.get("member_path"))
        .and_then(serde_json::Value::as_str);
    [
        ("declaration_site", "declaration"),
        ("declaration_id", "declaration"),
        ("invocation_occurrence", "invocation"),
    ]
    .into_iter()
    .filter_map(move |(private, public)| {
        fields.get(private).map(|site| {
            (
                private,
                public,
                path,
                site.as_i64().expect("parser source identity is an integer"),
            )
        })
    })
}

fn rewrite_named_rust_source_sites(
    value: &mut serde_json::Value,
    details: &mut impl Iterator<Item = (NamedRustSourceSite, Option<serde_json::Value>)>,
    identity: &mut impl FnMut(&NamedRustSourceSite, &serde_json::Value) -> Result<String>,
) -> Result<()> {
    match value {
        serde_json::Value::Object(fields) => {
            let sites = named_rust_source_sites(fields)
                .map(|(private, public, _, _)| {
                    let (recipe, source) = details
                        .next()
                        .expect("one rendered slot per named source recipe");
                    (
                        private,
                        public,
                        recipe,
                        source.unwrap_or(serde_json::Value::Null),
                    )
                })
                .collect::<Vec<_>>();
            // Consume child slots before private-field removal can reorder
            // them in preserve_order builds. Only this renderer inserts sites.
            for value in fields.values_mut() {
                rewrite_named_rust_source_sites(value, details, identity)?;
            }
            for (private, public, recipe, source) in sites {
                fields.remove(private);
                if public == "declaration"
                    && fields.get("reason").and_then(serde_json::Value::as_str)
                        == Some("GeneratedItemSurface")
                {
                    fields.insert(
                        "semantic".into(),
                        serde_json::json!(identity(&recipe, &source)?),
                    );
                }
                fields.insert(public.into(), source);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                rewrite_named_rust_source_sites(value, details, identity)?;
            }
        }
        _ => {}
    }
    Ok(())
}

type NamedRustSourceSite = (Option<String>, &'static str, i64, Option<i64>);

fn collect_named_rust_source_sites(
    value: &serde_json::Value,
    original: &serde_json::Value,
    inputs: &mut Vec<NamedRustSourceSite>,
) {
    match value {
        serde_json::Value::Object(fields) => {
            let original = original.as_object().expect("projection preserves objects");
            let blob = original.get("member_blob").map(|blob| {
                blob.as_i64()
                    .expect("persisted blob evidence is an integer")
            });
            inputs.extend(
                named_rust_source_sites(fields)
                    .map(|(private, _, path, site)| (path.map(str::to_owned), private, site, blob)),
            );
            for (key, value) in fields {
                if let Some(original) = original.get(key) {
                    collect_named_rust_source_sites(value, original, inputs);
                }
            }
        }
        serde_json::Value::Array(values) => {
            let original = original.as_array().expect("projection preserves arrays");
            assert_eq!(values.len(), original.len());
            for (value, original) in values.iter().zip(original) {
                collect_named_rust_source_sites(value, original, inputs);
            }
        }
        _ => {}
    }
}

fn named_rust_source_ranges(
    ready: &ReadySelectedResolution<'_, '_>,
    conn: &rusqlite::Connection,
    inputs: &[NamedRustSourceSite],
) -> Result<Vec<Option<SelectedDiagnosticSiteRange>>> {
    if inputs.is_empty() {
        return Ok(Vec::new());
    }
    let keys = serde_json::to_string(inputs).map_err(|error| StoreError::new(error.to_string()))?;
    let mut statement = conn.prepare_cached(
    "SELECT mount.persisted_relative_path, mount.blob_oid,
            CASE WHEN input.value->>1 IN ('declaration_site','declaration_id')
              THEN COALESCE(site.start_byte, declaration.name_start_byte, declaration.start_byte)
              ELSE invocation.start_byte END,
            CASE WHEN input.value->>1 IN ('declaration_site','declaration_id')
              THEN COALESCE(site.end_byte, declaration.name_end_byte, declaration.end_byte)
              ELSE invocation.end_byte END, manifest.source_bytes
     FROM json_each(?1) AS input
     LEFT JOIN selected_resolution_mounts AS mount
       ON mount.storage_language='rust' AND mount.persisted_relative_path=input.value->>0
      AND mount.blob_id=input.value->>3
     LEFT JOIN source_fact_manifests AS manifest
       ON manifest.blob_id=mount.blob_id AND manifest.publication_state='complete'
     LEFT JOIN resolution_sites AS site
       ON input.value->>1='declaration_site' AND site.blob_id=mount.blob_id AND site.site=input.value->>2
     LEFT JOIN source_native_declaration_bridges AS bridge
       ON input.value->>1='declaration_site' AND bridge.blob_id=mount.blob_id AND bridge.source_site=input.value->>2
     LEFT JOIN source_declarations AS declaration
       ON declaration.blob_id=mount.blob_id
      AND declaration.declaration_id=CASE WHEN input.value->>1='declaration_id'
        THEN input.value->>2 ELSE bridge.declaration_id END
     LEFT JOIN source_rust_macro_invocations AS invocation
       ON input.value->>1='invocation_occurrence' AND invocation.blob_id=mount.blob_id AND invocation.occurrence_id=input.value->>2
     ORDER BY CAST(input.key AS INTEGER)"
)?;
    let rows = statement
        .query_map([keys], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<usize>>(2)?,
                row.get::<_, Option<usize>>(3)?,
                row.get::<_, Option<u64>>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let ranges = rows
        .into_iter()
        .map(|row| {
            let (Some(path), Some(oid), Some(start), Some(end), source_byte_bound) = row else {
                return Ok(None);
            };
            Ok(Some(SelectedDiagnosticSiteRange {
                source_byte_bound,
                file: ProjectFile::new(ready.project.root(), path),
                blob_oid: git2::Oid::from_str(&oid)
                    .map_err(|error| StoreError::corrupt(error.to_string()))?,
                start,
                end,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(
        ranges.len(),
        inputs.len(),
        "one selected source range per named recipe"
    );
    Ok(ranges)
}

/// Keep private recipes available for joins, but never publish their integers.
/// Project all named call records together using only the scan's admitted view.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: selected diagnostic metadata read"
)]
fn public_rust_call_evidence(
    ready: &ReadySelectedResolution<'_, '_>,
    evidence: &[&str],
    sources: &dyn native_units::SelectedCallDiagnosticSources,
    cancellation: &CancellationToken,
) -> Result<Option<Vec<String>>> {
    // Keep producer provenance in a private companion while the shared owner
    // removes blob keys from public JSON. Match objects by key, not iteration
    // order: preserve_order builds may swap fields when removing member_blob.
    let mut values = Vec::with_capacity(evidence.len());
    let mut inputs = Vec::new();
    for text in evidence {
        let Some(value) = super::resolution::read_resolution_statement(
            ready.inventory.connection(),
            cancellation,
            |conn| {
                let original = serde_json::from_str::<serde_json::Value>(text).ok();
                let mut value = original.clone();
                if let Some(value) = &mut value {
                    rewrite_rust_member_paths(value, conn)?;
                    collect_named_rust_source_sites(
                        value,
                        original.as_ref().expect("parsed JSON companion"),
                        &mut inputs,
                    );
                }
                Ok(Some(value))
            },
        )?
        else {
            return Ok(None);
        };
        values.push(value);
    }
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let details = if inputs.is_empty() {
        Vec::new()
    } else {
        let Some(ranges) = super::resolution::read_resolution_statement(
            ready.inventory.connection(),
            cancellation,
            |conn| Ok(Some(named_rust_source_ranges(ready, conn, &inputs)?)),
        )?
        else {
            return Ok(None);
        };
        let Some(details) = diagnostic_source_details_batch(ranges, sources, cancellation)? else {
            return Ok(None);
        };
        details
            .into_iter()
            .map(|site| {
                site.map(|site| serde_json::to_value(site).expect("diagnostic site serializes"))
            })
            .collect()
    };

    let mut details = inputs.into_iter().zip(details);
    for value in values.iter_mut().flatten() {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        rewrite_named_rust_source_sites(value, &mut details, &mut |_, source| {
            Ok(native_units::public_diagnostic_identity(
                "GeneratedItemSurface",
                None,
                None,
                Some(source),
            ))
        })?;
        // Rendered content, not store-local blob order (#15816).
        rust_reason_identity::sort_evidence_arrays_by_content(value);
    }
    assert!(
        details.next().is_none(),
        "every named source recipe was consumed"
    );
    let mut output = Vec::with_capacity(evidence.len());
    for (value, original) in values.into_iter().zip(evidence) {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        output.push(value.map_or_else(|| (*original).to_owned(), |value| value.to_string()));
    }
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    Ok(Some(output))
}

/// Turn one resolved reference into a projected answer.
///
/// Shared by the eager and demand point routes so the two cannot drift in what
/// they do with an answer; they differ only in how the answer was produced.
fn project_rust_reference_unit(
    _operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
    _answer: &FactResolutionAnswer,
    _ready: &ReadySelectedResolution<'_, '_>,
    _mounts: SelectedMountTable<'_, '_>,
    _session: &ResolutionSession,
    _cancellation: &CancellationToken,
) -> Result<SelectedResolutionOperationOutcome<()>> {
    Ok(SelectedResolutionOperationOutcome::Native(()))
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn assemble_rust_reference_answer<T>(
    context: &RustReferenceAnswerContext<'_, '_, '_>,
    operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
    mut resolution: FactResolutionAnswer,
    resolve_prefix: &mut impl FnMut(
        &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        SemanticId,
    ) -> Result<FactDemandResolution>,
    project: &mut impl FnMut(
        &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        &FactResolutionAnswer,
        &ReadySelectedResolution<'_, '_>,
        SelectedMountTable<'_, '_>,
        &ResolutionSession,
        &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<T>>,
) -> Result<SelectedResolutionOperationOutcome<SelectedRustReferenceAnswer<T>>> {
    let RustReferenceAnswerContext {
        ready,
        mounts,
        reference,
        locator,
        session,
        cancellation,
        access,
    } = *context;
    let projection = match project(operation, &resolution, ready, mounts, session, cancellation)? {
        SelectedResolutionOperationOutcome::Native(value) => value,
        SelectedResolutionOperationOutcome::Unavailable(reason) => {
            return Ok(SelectedResolutionOperationOutcome::Unavailable(reason));
        }
        SelectedResolutionOperationOutcome::Stale(reason) => {
            return Ok(SelectedResolutionOperationOutcome::Stale(reason));
        }
        SelectedResolutionOperationOutcome::Cancelled(completion) => {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(completion));
        }
    };
    let resolved_targets = resolution.binding().targets();
    if !(0..resolved_targets.len()).all(|_| session.scope_step()) {
        return Ok(SelectedResolutionOperationOutcome::Cancelled(
            resolution.completion().combine(&cancelled_completion()),
        ));
    }
    let SelectedSemanticMount::FragmentLocal(provenance) = ready
        .inventory
        .mount_rebaser()
        .borrow()
        .semantic_mount(reference)
    else {
        return Err(StoreError::corrupt(format!(
            "located reference {reference:?} has no selected mount provenance: {locator:?}"
        )));
    };
    let mount = mounts.mount_by_ordinal(provenance.ordinal())?;
    debug_assert_eq!(
        (mount.storage_language(), mount.persisted_relative_path()),
        (locator.storage_language(), locator.relative_path()),
        "a located reference belongs to the mount its locator addresses"
    );
    let mut targets = resolved_targets.to_vec();
    // The lexical chain has answered. A `#[macro_use]` binding is not in it,
    // so an unqualified macro name that reached a complete absence asks the
    // crate rows before the absence is published.
    targets.extend(rust_macro_use_binding_targets(
        ready,
        mounts,
        provenance.ordinal(),
        reference,
        &resolution,
        cancellation,
    )?);
    let mut diagnostic_identities = Vec::new();
    let SelectedRustDefinitionVocabularies {
        units: definitions,
        sites: definition_sites,
        lexical: lexical_definitions,
        names: mut definition_names,
    } = match project_rust_source_definitions_in_context(
        ready,
        mounts,
        &targets,
        cancellation,
        session,
        match access {
            RustDeclarationAccessKind::Caller => {
                RustDeclarationProjectionContext::Reference(resolution.binding())
            }
            RustDeclarationAccessKind::CrateSet | RustDeclarationAccessKind::BindingProof => {
                RustDeclarationProjectionContext::ReferenceProof(resolution.binding())
            }
        },
    )? {
        SelectedRustSourceDefinitionProjection::Complete(rows) => {
            diagnostic_identities.extend(rows.iter().filter_map(|(semantic, definition)| {
                match definition {
                    SelectedRustSourceDefinition::Unit(unit, _) => Some((
                        *semantic,
                        native_units::public_diagnostic_identity(
                            "semantic",
                            Some(unit),
                            None,
                            None,
                        ),
                    )),
                    _ => None,
                }
            }));
            let missing_reason = unprojected_rows_reason(mounts, &rows)?;
            match split_projected_rust_definitions(rows) {
                Some(vocabularies) => vocabularies,
                None => {
                    return Ok(SelectedResolutionOperationOutcome::Unavailable(
                        SelectedResolutionUnavailable::MissingDefinitionUnit {
                            reason: missing_reason,
                            storage_language: locator.storage_language().to_owned(),
                            persisted_relative_path: locator.relative_path().to_owned(),
                        },
                    ));
                }
            }
        }
        SelectedRustSourceDefinitionProjection::Unavailable(missing_reason) => {
            return Ok(SelectedResolutionOperationOutcome::Unavailable(
                SelectedResolutionUnavailable::MissingDefinitionUnit {
                    reason: missing_reason,
                    storage_language: locator.storage_language().to_owned(),
                    persisted_relative_path: locator.relative_path().to_owned(),
                },
            ));
        }
        SelectedRustSourceDefinitionProjection::Cancelled => {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                resolution.completion().combine(&cancelled_completion()),
            ));
        }
    };
    let resolved_targets_empty = resolved_targets.is_empty();
    if let Some(reason) = rust_type_parameter_member_reason(
        ready,
        mounts,
        operation,
        resolve_prefix,
        locator.relative_path(),
        reference,
        &resolution,
        session,
        cancellation,
    )? {
        resolution.combine_binding_completion(&reason);
    }
    if resolved_targets_empty
        && matches!(
            resolution.binding().completion(),
            ResolutionCompletion::Incomplete(_)
        )
        && let Some(spelling) = ready
            .rust_prefix_spellings(&ready.lexical_source(), &[reference], cancellation)?
            .remove(&reference)
    {
        let generated_surface = rust_crate_context::generated_surface_prefix_boundary(
            ready.inventory.connection(),
            ready.inventory.rust_reason_coordinates(),
            &ready.context_identities,
            &[],
            Some(provenance.ordinal().get()),
            Some(&spelling),
            &[],
        )?;
        resolution.combine_binding_completion(&generated_surface);
    }
    let named_facts = named_reason_facts(ready, resolution.binding().completion())?;
    assert!(
        named_facts.obligations.is_empty(),
        "Rust reference facts cannot contain persisted JVM obligations"
    );
    let mut named_reasons = named_facts.named;
    if resolution.binding().targets().is_empty()
        && resolution.site_metadata().is_none_or(|metadata| {
            matches!(
                metadata.site_kind(),
                ResolutionSiteKind::ImportDeclaration | ResolutionSiteKind::TypeReference
            )
        })
    {
        if let crate::analyzer::resolution::model::LexicalChoiceCoverage::PackDeclared(roots) =
            &resolution.binding().lexical_choice_coverage
        {
            for root in roots {
                named_reasons.push(reference, ("pack_declared_extern", root.to_string()));
            }
        } else {
            let already_classified_open_boundary = matches!(
                resolution.binding().completion(),
                ResolutionCompletion::Incomplete(reasons)
                    if reasons.iter().any(|reason| matches!(
                        reason,
                        ResolutionIncompleteReason::OpenBoundary { semantic, .. }
                            if *semantic == reference
                    ))
            );
            if !already_classified_open_boundary
                && let Some(services) = ready
                    .analyzer
                    .or(ready.rust_macro_invocation_services.as_deref())
            {
                match super::selected_read::SelectedRead::with_inventory(
                    &ready.inventory,
                    Some(services),
                    ready.read_reuse,
                    ready.selected_read_cache.clone(),
                )
                .with_authority_models(if let Some(authority) = ready.model_authority() {
                    Some(match authority.active_models() {
                        Some(models) => SelectedClassificationModels::Active(models, Some(true)),
                        None => SelectedClassificationModels::Absent(None),
                    })
                } else {
                    ready.classification_models.clone()
                })
                .classify_rust_unseeded_reference(
                    reference,
                    super::rust_unit_summaries::rust_unit_summary_derivation_identity(),
                )? {
                    crate::analyzer::resolution::model::RustUnseededReferenceClassification::MacroDeclaredModule => {
                        named_reasons.push(reference, ("MacroModuleHeadUnbound", String::new()));
                    }
                    crate::analyzer::resolution::model::RustUnseededReferenceClassification::WorkspaceCrate {
                        crate_name,
                    } => {
                        named_reasons.push(reference, ("workspace_crate_namespace", crate_name));
                    }
                    crate::analyzer::resolution::model::RustUnseededReferenceClassification::PackDeclaredExtern {
                        root,
                    } => {
                        named_reasons.push(reference, ("pack_declared_extern", root.into_string()));
                    }
                    crate::analyzer::resolution::model::RustUnseededReferenceClassification::ExternDependencyOrSysroot
                    | crate::analyzer::resolution::model::RustUnseededReferenceClassification::ExternUnknown
                    | crate::analyzer::resolution::model::RustUnseededReferenceClassification::OtherTargetDependency
                    | crate::analyzer::resolution::model::RustUnseededReferenceClassification::LocalItem
                    | crate::analyzer::resolution::model::RustUnseededReferenceClassification::Unclassified => {}
                }
            }
        }
    }
    let mut macro_expansion_gaps =
        unexpanded_item_macro_gaps(ready, resolution.binding().completion(), cancellation)?;
    let mut generated_surface_gaps =
        generated_item_surface_gaps(ready, resolution.binding().completion())?;
    // #5487: an item-position function-like macro invocation keeps the member
    // surfaces of every type its lexical scope owns open, including a lookup
    // that finds an authored member. Its generated surface belongs to the
    // invocation rather than to an attribute on one source item, so a member
    // lookup gated by it stays incomplete with the invocation named, instead of
    // closing as an attribute-style boundary that would decide the member
    // absent. The invocation can add a member the authored impls do not
    // declare, and it cannot prove one absent.
    if resolution
        .site_metadata()
        .is_some_and(|metadata| metadata.site_kind() == ResolutionSiteKind::MemberReference)
    {
        let mut retained = Vec::with_capacity(generated_surface_gaps.len());
        for semantic in generated_surface_gaps {
            match item_macro_invocation_name(ready, semantic)? {
                Some(name) => {
                    definition_names.push((semantic, format!("unexpanded item macro {name}!")))
                }
                None => retained.push(semantic),
            }
        }
        generated_surface_gaps = retained;
    }
    let mut inventory_details = Vec::new();
    if let ResolutionCompletion::Incomplete(reasons) = resolution.binding().completion() {
        for detail in ready
            .inventory
            .rust_point_gap_details(locator.relative_path(), cancellation)?
        {
            let reason = ResolutionIncompleteReason::UnsupportedSemantic(
                rust_crate_context::inventory_reason(
                    ready.inventory.connection(),
                    ready.inventory.rust_reason_coordinates(),
                    &ready.context_identities,
                    &detail,
                )?,
            );
            if reasons.iter().any(|candidate| *candidate == reason) {
                let (ResolutionIncompleteReason::UnsupportedSemantic(semantic)
                | ResolutionIncompleteReason::ReceiverSubclassObligation(semantic)) = reason
                else {
                    unreachable!("inventory reasons are unsupported semantic identities")
                };
                // Named completion evidence already publishes this identity.
                // Keep its invocation coordinates without publishing the same
                // inventory again through a differently ordered JSON object.
                if ready.context_identities.named_reason(semantic).is_none() {
                    macro_expansion_gaps.extend(inventory_macro_gaps(
                        ready,
                        &detail,
                        semantic,
                        cancellation,
                    )?);
                    inventory_details.push(detail);
                }
            }
        }
    }
    definition_names.extend(macro_expansion_gaps.iter().map(|gap| {
        (
            gap.semantic,
            format!("unexpanded item macro {}!", gap.macro_name),
        )
    }));
    let member_attributions = match project_rust_member_attributions(
        ready,
        mounts,
        &resolution,
        cancellation,
        session,
    )? {
        Some(attributions) => attributions,
        None => {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                resolution.completion().combine(&cancelled_completion()),
            ));
        }
    };
    let lexical = ready.lexical_source();
    if let Some(boundary) = rust_path_root_boundary(
        ready,
        &lexical,
        provenance.ordinal(),
        reference,
        &resolution,
        cancellation,
    )? {
        resolution.combine_binding_completion(&boundary);
    }
    if let Some(added) = rust_added_edge_scope_completion(
        ready,
        provenance.ordinal(),
        reference,
        &resolution,
        cancellation,
    )? {
        resolution.combine_binding_completion(&added);
    }
    let retained_gap_frontiers = retained_gap_frontiers(ready, resolution.binding().completion())?;
    let enumeration =
        lexical.reference_inventory_completion(mount.fragment(), cancellation, session)?;
    let Some(enumeration) = lexical.close_completion(&enumeration, cancellation)? else {
        return Ok(SelectedResolutionOperationOutcome::Cancelled(
            enumeration.combine(&cancelled_completion()),
        ));
    };
    let call_target_reasons = native_units::capture_call_target_reasons(
        ready,
        operation,
        &resolution.call_target_completion(),
    );
    for (key, digest) in crate::analyzer::store::worker_transport::forward_identity_digests(
        operation,
        &resolution,
        &enumeration,
    )? {
        let previous = ready
            .inventory
            .authority_request_memo()
            .borrow_mut()
            .insert_canonical_digest(key, digest);
        assert!(
            previous.is_none_or(|previous| previous == digest),
            "one selected operation never reassigns an identity alias: {key:?}"
        );
    }
    let boundary_imports = boundary_import_witnesses(ready, resolution.binding().completion());
    // Selected reads refuse after operation cancellation. Preserve the typed
    // cancelled outcome as the other selected reads in this operation do.
    if boundary_imports.is_err() && ready.inventory.selected_read_cancelled() {
        return Ok(SelectedResolutionOperationOutcome::Cancelled(
            resolution.completion().combine(&cancelled_completion()),
        ));
    }
    let (boundary_import_witnesses, boundary_import_names, boundary_import_coordinates) =
        boundary_imports?;
    // The one place the definition lookup's gap origins leave the store. A
    // cancelled read ends the point the way the enumeration read above does.
    let Some(gap_origins) = super::resolution_stage::lexical_readers::stored_gap_origins(
        &ready.inventory,
        &[resolution.binding().completion()],
        cancellation,
    )?
    else {
        return Ok(SelectedResolutionOperationOutcome::Cancelled(
            resolution.completion().combine(&cancelled_completion()),
        ));
    };
    Ok(SelectedResolutionOperationOutcome::Native(
        SelectedRustReferenceAnswer {
            snapshot_stops: snapshot_stop_semantics(ready, resolution.binding().completion()),
            frozen_reasons: frozen_reason_semantics(
                ready,
                resolution.binding().completion(),
                |semantic| operation.service_reason_label(semantic),
            ),
            gap_origins,
            call_target_reasons,
            macro_expansion_gaps,
            generated_surface_gaps,
            retained_gap_frontiers,
            inventory_details,
            has_rust_import_precedence_conflict: has_rust_import_precedence_conflict(
                ready,
                resolution.binding().completion(),
            ),
            named_reasons,
            enumeration: Some((
                ProjectFile::new(ready.project.root(), locator.relative_path()),
                enumeration,
            )),
            boundary_import_names,
            boundary_import_witnesses,
            boundary_import_coordinates,
            resolution,
            definitions,
            definition_sites,
            lexical_definitions,
            definition_names,
            diagnostic_identities,
            member_attributions,
            projection,
        },
    ))
}

/// Standalone point exit. Shared reverse confirmation/rechecks never call
/// this owner, so optional source decoration cannot bypass call scan grants.
fn decorate_rust_point_reference_answer<T>(
    ready: &ReadySelectedResolution<'_, '_>,
    answer: &mut SelectedRustReferenceAnswer<T>,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<()> {
    if cancellation.is_cancelled() {
        return Ok(());
    }
    answer.named_reasons = decorate_named_reason_facts(
        ready,
        NamedReasonFacts {
            named: std::mem::take(&mut answer.named_reasons),
            obligations: Vec::new(),
        },
        cancellation,
    )?;
    if cancellation.is_cancelled() {
        return Ok(());
    }
    answer.inventory_details = public_rust_evidence(
        ready,
        &answer
            .inventory_details
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        cancellation,
    )?;
    if cancellation.is_cancelled() {
        return Ok(());
    }
    let mut diagnostic_semantics = Vec::new();
    diagnostic_semantics.extend(answer.generated_surface_gaps.iter().copied());
    diagnostic_semantics.extend(
        answer
            .retained_gap_frontiers
            .iter()
            .map(|frontier| frontier.semantic),
    );
    if let ResolutionCompletion::Incomplete(reasons) = answer.resolution.binding().completion() {
        diagnostic_semantics.extend(
            reasons
                .iter()
                .filter_map(|reason| native_units::public_reason_details(reason).1),
        );
    }
    diagnostic_semantics.sort_unstable();
    diagnostic_semantics.dedup();
    for semantic in diagnostic_semantics {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        if !answer
            .diagnostic_identities
            .iter()
            .any(|(id, _)| *id == semantic)
        {
            let identity = native_units::selected_public_diagnostic_identity(
                ready,
                semantic,
                cancellation,
                session,
            )?;
            if cancellation.is_cancelled() {
                return Ok(());
            }
            answer.diagnostic_identities.push((semantic, identity));
        }
    }
    Ok(())
}

/// Project the member attribution the resolver recorded into the vocabulary a
/// presentation route reads.
///
/// The resolver names the owner as a semantic type identity; a consumer needs
/// the owner's declaration. The dispatch bucket comes from the member's own
/// contract references, which the producer writes for exactly the declarations
/// that sit in an `impl Trait for Type` block, so a direct find inside a trait
/// implementation is reported as trait dispatch without any hierarchy walk.
///
/// `None` reports cancellation.
pub(super) const RUST_RECEIVER_KIND_SQL: &str = "SELECT property.declaration_kind
         FROM temp.selected_resolution_mounts AS mount
         CROSS JOIN main.resolution_semantic_sites AS semantic
           ON semantic.blob_id = mount.blob_id
          AND semantic.semantic_role = 'definition'
          AND semantic.semantic_key = ?2
         CROSS JOIN main.source_native_declaration_bridges AS native
           ON native.blob_id = semantic.blob_id
          AND native.source_site = semantic.source_site
         CROSS JOIN main.source_rust_declaration_properties AS property
           ON property.blob_id = native.blob_id
          AND property.declaration_id = native.declaration_id
         WHERE mount.mount_ordinal = ?1";

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn project_rust_member_attributions(
    ready: &ReadySelectedResolution<'_, '_>,
    mounts: SelectedMountTable<'_, '_>,
    resolution: &FactResolutionAnswer,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<Option<Vec<SelectedRustMemberAttribution>>> {
    let rows = resolution.member_owners();
    if rows.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let mut owner_identities = rows
        .iter()
        .flat_map(|row| row.owner_path().iter().copied())
        .collect::<Vec<_>>();
    owner_identities.sort_unstable();
    owner_identities.dedup();
    let owners = match project_rust_source_definitions(
        ready,
        mounts,
        &owner_identities,
        cancellation,
        session,
    )? {
        SelectedRustSourceDefinitionProjection::Complete(owners) => owners,
        // An owner the parser published no declaration for leaves every member
        // it owns unattributed, which is the honest report: absence, never a
        // plausible-looking depth zero.
        SelectedRustSourceDefinitionProjection::Unavailable(_) => return Ok(Some(Vec::new())),
        SelectedRustSourceDefinitionProjection::Cancelled => return Ok(None),
    };
    let intrinsic_owners = owners
        .iter()
        .filter_map(|(identity, definition)| {
            matches!(definition, SelectedRustSourceDefinition::UniverseEntry).then_some(*identity)
        })
        .collect::<HashSet<_>>();
    let owner_units = owners
        .into_iter()
        .filter_map(|(identity, definition)| match definition {
            SelectedRustSourceDefinition::Unit(unit, _) => Some((identity, unit)),
            SelectedRustSourceDefinition::Lexical(_)
            | SelectedRustSourceDefinition::UniverseEntry
            | SelectedRustSourceDefinition::WithoutUnit { .. } => None,
        })
        .collect::<HashMap<_, _>>();
    let lexical = ready.lexical_source();
    // Read canonical properties on this operation's selected connection.
    // Re-entering the analyzer here could acquire an exclusive reader twice.
    let mut receiver_kinds = ready
        .inventory
        .connection()
        .prepare_cached(RUST_RECEIVER_KIND_SQL)?;
    let mut receiver_forms = ready.inventory.connection().prepare_cached(
        "SELECT json_extract(signature.body, '$[4]')
         FROM temp.selected_resolution_mounts AS mount
         JOIN main.resolution_callable_signatures AS signature
           ON signature.blob_id = mount.blob_id AND signature.definition = ?2
         WHERE mount.mount_ordinal = ?1",
    )?;
    let mut attributions = Vec::with_capacity(rows.len());
    for row in rows {
        if !session.scope_step() {
            return Ok(None);
        }
        let Some(owner) = owner_units.get(&row.owner()) else {
            continue;
        };
        let reach = match row.hierarchy_depth() {
            0 => {
                let Some(ordinal) = row.target().ordinal() else {
                    continue;
                };
                let Some(contract) = lexical.contract_reference_sites(
                    SelectedResolutionMountOrdinal::new(ordinal),
                    row.target(),
                    row.kind(),
                    cancellation,
                )?
                else {
                    return Ok(None);
                };
                SelectedRustMemberReach::Direct {
                    declared_by_trait_implementation: !contract.is_empty(),
                }
            }
            _ => {
                let Some(owner_path) = row
                    .owner_path()
                    .iter()
                    .map(|identity| owner_units.get(identity).cloned())
                    .collect::<Option<Vec<_>>>()
                else {
                    continue;
                };
                SelectedRustMemberReach::Hierarchy {
                    owner_path,
                    implementation_hop: row.implementation_hop(),
                }
            }
        };
        let Some(receiver_provenance) =
            lexical.semantic_provenance(row.receiver(), cancellation)?
        else {
            return Ok(None);
        };
        let receiver_kind = match receiver_provenance {
            SelectedSemanticProvenance::FragmentLocal(provenance) => receiver_kinds
                .query_row(
                    rusqlite::params![
                        provenance.mount().ordinal().get(),
                        provenance.local_key().get()
                    ],
                    |row| row.get(0),
                )
                .optional()?
                .map(super::source_facts::decode_rust_declaration_kind)
                .transpose()?,
            SelectedSemanticProvenance::Stage(_) | SelectedSemanticProvenance::Shared(_) => None,
        };
        let receiver_form = match lexical.semantic_provenance(row.target(), cancellation)? {
            Some(SelectedSemanticProvenance::FragmentLocal(provenance)) => receiver_forms
                .query_row(
                    rusqlite::params![provenance.mount().ordinal().get(), provenance.local_key().get()],
                    |row| row.get::<_, Option<i64>>(0),
                )
                .optional()?
                .flatten()
                .map(|code| super::resolution_prepare::resolution_rows::from_code(
                    brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_CALLABLE_RECEIVER_FORMS,
                    code,
                    "Rust selected receiver form",
                ))
                .transpose()?,
            _ => None,
        };
        attributions.push(SelectedRustMemberAttribution {
            target: row.target(),
            receiver: row.receiver(),
            receiver_kind,
            receiver_is_intrinsic: intrinsic_owners.contains(&row.receiver()),
            owner: owner.clone(),
            reach,
            receiver_form,
            receiver_user_deref_steps: row.rust_receiver_deref_steps(),
            written_reference_depth: row.rust_receiver_reference_depth(),
        });
    }
    Ok(Some(attributions))
}

/// Resolve selected membership and language for one requested fragment.
/// Persisted metadata uses the request-owned keyed row memo; SQL failure is
/// distinct from a fragment that is not selected.
#[doc(hidden)]
pub fn selected_mount_lookup<'a>(
    mounts: SelectedMountTable<'a, '_>,
) -> impl Fn(BindingFragmentId) -> Result<Option<(SelectedResolutionMountOrdinal, Language)>> + 'a {
    move |fragment| {
        Ok(mounts
            .mount_for_fragment(fragment)?
            .map(|mount| (mount.ordinal(), mount.semantic_language())))
    }
}

/// The context set a demand request starts from: none of the request's own
/// relations, and at most one entry carrying the reverse inventory evidence.
///
/// The demand engine starts from this: a request's own bridges are compiled
/// and registered by the endpoint relation that needs them, never by a
/// workspace-wide precompilation. Mount ordinals, fragments and languages come
/// from the operation's own mounts, so the construction cannot fail.
///
/// `reverse_inventory_completion` is not a detail. It is the evidence about the
/// root inventory the context was read from, and the eager route puts the
/// root-half completion here. A request context that claimed `Complete` over an
/// inventory that was not would turn honest incompleteness into a false exact
/// answer, so the caller supplies what it actually read.
///
/// The evidence is about the read and not about one mount, and the context set
/// combines it into one operand, so it rides on the set's single entry. Giving
/// every mount a copy is not free: combining a workspace-sized reason set once
/// per mount cost 440 s of a 562 s caller preparation on the #2767 corpus, which
/// is more than the inventory read it was describing. A complete inventory has
/// nothing to carry, so such a set holds no entry at all and its selected mount
/// count still covers every mount the operation selected.
///
/// The lookup is a generic parameter rather than the context set's own
/// `SelectedMountLookup`, because that alias is private to `resolution` and the
/// coercion to it happens where the set's own constructor takes it.
fn empty_contexts_for(
    mounts: SelectedMountTable<'_, '_>,
    reverse_inventory_completion: &ResolutionCompletion,
    selected_mount_of: &impl Fn(
        BindingFragmentId,
    ) -> Result<Option<(SelectedResolutionMountOrdinal, Language)>>,
    identities: SelectedContextIdentities,
) -> Result<SelectedResolutionContextSet> {
    let mut carried = Vec::new();
    if mounts.mount_count() != 0
        && !matches!(reverse_inventory_completion, ResolutionCompletion::Complete)
    {
        let mount = mounts.mount_by_ordinal(SelectedResolutionMountOrdinal::new(0))?;
        carried.push(SelectedResolutionMountContext::new(
            mount.ordinal(),
            mount.fragment(),
            mount.semantic_language(),
            Vec::new(),
            reverse_inventory_completion.clone(),
        )?);
    }
    SelectedResolutionContextSet::new(identities, carried, mounts.mount_count(), selected_mount_of)
}

/// The mounts one Rust context request may read root halves from.
///
/// An import or reference half only ever compiles a bridge out of the file
/// that owns it, so a request needs the halves of the files it is answering
/// for and of no others. An export half is only ever matched against a module
/// this crate or one of its dependencies mounts, so the rest cannot land a
/// bridge either. Reading the workspace's halves in order to use this many is
/// the crate-sized context R8.6 removes.
#[doc(hidden)]
pub struct RustRootHalfScope {
    sources: RustRootHalfMounts,
    targets: RustRootHalfMounts,
}

#[derive(Default)]
struct RustRootHalfMounts {
    ordinals: Vec<SelectedResolutionMountOrdinal>,
    fragments: HashSet<BindingFragmentId>,
}

impl RustRootHalfMounts {
    fn new<'mount>(
        mounts: impl IntoIterator<Item = &'mount SelectedResolutionOperationMount>,
    ) -> Self {
        let mut ordinals = Vec::new();
        let mut fragments = HashSet::default();
        for mount in mounts {
            ordinals.push(mount.ordinal());
            fragments.insert(mount.fragment());
        }
        ordinals.sort_unstable();
        ordinals.dedup();
        Self {
            ordinals,
            fragments,
        }
    }
}

impl RustRootHalfScope {
    #[doc(hidden)]
    pub fn new<'mount>(
        sources: impl IntoIterator<Item = &'mount SelectedResolutionOperationMount>,
        targets: impl IntoIterator<Item = &'mount SelectedResolutionOperationMount>,
    ) -> Self {
        Self {
            sources: RustRootHalfMounts::new(sources),
            targets: RustRootHalfMounts::new(targets),
        }
    }

    /// A transient source keeps its fragments in memory and answers from all
    /// of them whatever the request names, so the scope is applied again here.
    fn admits(&self, half: &SelectedRootPathHalf) -> bool {
        match half {
            SelectedRootPathHalf::Import { identity, .. }
            | SelectedRootPathHalf::Reference { identity, .. } => {
                self.sources.fragments.contains(&identity.fragment())
            }
            SelectedRootPathHalf::Export { identity, .. } => {
                self.targets.fragments.contains(&identity.fragment())
            }
        }
    }
}

/// The workspace crate a Rust reference spelled in the Type namespace names
/// in its own module, if any (`rust_crate_rows::REFERENCE_NAMES_WORKSPACE_CRATE`).
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn rust_reference_workspace_crate(
    ready: &ReadySelectedResolution<'_, '_>,
    lexical: &SelectedResolutionLexicalSource<'_, '_>,
    mount: SelectedResolutionMountOrdinal,
    reference: SemanticId,
    cancellation: &CancellationToken,
) -> Result<Option<String>> {
    let Some(key) = reference.local_key() else {
        return Ok(None);
    };
    let Some(name) = lexical
        .reference_lookup_spellings(&[reference], ResolutionNamespace::Type, cancellation)?
        .remove(&reference)
    else {
        return Ok(None);
    };
    Ok(ready
        .inventory
        .connection()
        .prepare_cached(rust_crate_rows::REFERENCE_NAMES_WORKSPACE_CRATE.as_str())?
        .query_row(
            rusqlite::params![
                mount.get(),
                key,
                name,
                super::rust_unit_summaries::rust_unit_summary_derivation_identity()
            ],
            |row| row.get(0),
        )
        .optional()?)
}

/// The external boundary a Rust path root establishes about itself.
///
/// A bare `root::item` path resolves its root by lexical lookup, so the root
/// token owns no route of its own and the crate route never sees it: a caret
/// on `ext_crate` in `ext_crate::Widget` reached the universal root, matched
/// no candidate, and the point route answered a decided absence (#1162). The
/// terminal below the same root already answers the boundary, through
/// `external_root` in `rust_demand/rows.rs`, because the root is the
/// terminal's prefix. `ext_crate::Widget` is one question asked at two tokens
/// and the two answers have to agree.
///
/// The proof this claim rests on is the root's own finished selection: the
/// lookup completed, named no target, and the root is a path root, which the
/// selection states structurally by carrying it as a Reference half's
/// `prefix_reference`. A root that names nothing the selection compiles is a
/// root that left it, and leaving the selection is the boundary, not an
/// absence the selection proved. The predicate fails closed: an incomplete
/// lookup, a bound root, or a token no half carries as a prefix claims
/// nothing.
///
/// The read is one probe over the one mount the caret is in, not the
/// selection.
///
/// A root that names a module the crate declares for an item macro in the
/// root's own module did not leave the selection: the module is compiled, and
/// the lookup found nothing only because a crate-declared module has no
/// lexical binder (`lower_capsule_module_declaration`). That root answers
/// incomplete, with a reason that names it, rather than the boundary.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn rust_path_root_boundary(
    ready: &ReadySelectedResolution<'_, '_>,
    lexical: &SelectedResolutionLexicalSource<'_, '_>,
    mount: SelectedResolutionMountOrdinal,
    reference: SemanticId,
    resolution: &FactResolutionAnswer,
    cancellation: &CancellationToken,
) -> Result<Option<ResolutionCompletion>> {
    let identities = &ready.context_identities;
    let root_token = resolution.site_metadata().is_some_and(|metadata| {
        metadata.namespace() == ResolutionNamespace::Type
            && metadata.site_kind() == ResolutionSiteKind::TypeReference
    });
    if !root_token
        || !resolution.binding().targets().is_empty()
        || *resolution.binding().completion() != ResolutionCompletion::Complete
    {
        return Ok(None);
    }
    let mut is_path_root = false;
    let outcome = visit_selected_root_import_half_pages(
        identities,
        lexical,
        lexical,
        Some(&[mount]),
        cancellation,
        &mut FactPageVisitor::new(&mut |page| {
            is_path_root |= page.iter().any(|half| {
                matches!(
                    half,
                    SelectedRootPathHalf::Reference {
                        prefix_reference: Some(prefix),
                        ..
                    } if *prefix == reference
                )
            });
            Ok(!is_path_root)
        }),
    )?;
    if outcome.is_cancelled() || cancellation.is_cancelled() || !is_path_root {
        return Ok(None);
    }
    // A root that names a crate this workspace compiles did not leave it: a
    // crate root has no declaration to find, so the empty selection is the
    // answer, and the point adapter names the crate.
    if rust_reference_workspace_crate(ready, lexical, mount, reference, cancellation)?.is_some() {
        return Ok(None);
    }
    if let Some(key) = reference.local_key()
        && let Some(name) = lexical
            .reference_lookup_spellings(&[reference], ResolutionNamespace::Type, cancellation)?
            .get(&reference)
        && ready
            .inventory
            .connection()
            .prepare_cached(rust_crate_rows::REFERENCE_NAMES_MACRO_MODULE)?
            .exists(rusqlite::params![mount.get(), key, name])?
    {
        return Ok(Some(ResolutionCompletion::incomplete([
            ResolutionIncompleteReason::UnsupportedSemantic({
                let mut digest = CanonicalHasher::new(b"bifrost-rust-macro-module-path-root:v1");
                digest.field(
                    "mount",
                    &ready
                        .inventory
                        .mount_record_by_ordinal(mount)?
                        .fragment_digest()
                        .as_bytes(),
                );
                digest.field("reference", name.as_bytes());
                identities.semantic(digest.finish())
            }),
        ])));
    }
    Ok(Some(ResolutionCompletion::incomplete([
        ResolutionIncompleteReason::OpenBoundary {
            semantic: reference,
            status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
            provenance: None,
        },
    ])))
}

/// A name that the lexical chain found nowhere is a proven absence only while
/// the modules and includes that can bring names into scope are placed. The
/// selection can add such an edge (`temp.selected_rust_added_edges`, empty
/// without an overlay), and two kinds of reference then owe an open answer:
///
/// - A reference with no targets that is written in a file that declares an
///   added edge. `foo::bar` binds `foo` to the file's own `mod foo;`
///   declaration, which has no placement, so the lookup cannot enter the module
///   and would report a complete miss. (A path through the parent from another
///   file dead-ends in the route walk, which reads the gap view.)
/// - An unqualified macro name, with or without targets, when the reference's
///   unit holds an added `#[macro_use] mod` or include. The textual macro walk
///   reads child modules and included files from persisted placements, so the
///   macros such an edge moves into scope are invisible to it. A target the
///   walk did find is no proof either: the added file can define a later macro
///   of the same name that shadows it (textual scope is order-dependent).
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn rust_added_edge_scope_completion(
    ready: &ReadySelectedResolution<'_, '_>,
    mount: SelectedResolutionMountOrdinal,
    reference: SemanticId,
    resolution: &FactResolutionAnswer,
    cancellation: &CancellationToken,
) -> Result<Option<ResolutionCompletion>> {
    if *resolution.binding().completion() != ResolutionCompletion::Complete
        || cancellation.is_cancelled()
    {
        return Ok(None);
    }
    let Some(key) = reference.local_key() else {
        return Ok(None);
    };
    let connection = ready.inventory.connection();
    let in_declaring_file = resolution.binding().targets().is_empty()
        && connection
            .prepare_cached(rust_crate_rows::REFERENCE_FILE_ADDS_EDGE)?
            .exists(rusqlite::params![mount.get()])?;
    let unqualified_macro = resolution.site_metadata().is_some_and(|metadata| {
        metadata.namespace() == ResolutionNamespace::Macro
            && metadata.site_kind() == ResolutionSiteKind::MacroReference
            && metadata.unqualified()
    });
    if !in_declaring_file
        && !(unqualified_macro
            && connection
                .prepare_cached(rust_crate_rows::REFERENCE_UNIT_ADDS_MACRO_SCOPE)?
                .exists(rusqlite::params![mount.get(), key])?)
    {
        return Ok(None);
    }
    let mut digest = CanonicalHasher::new(b"bifrost-rust-added-edge-scope:v1");
    digest.field(
        "mount",
        &ready
            .inventory
            .mount_record_by_ordinal(mount)?
            .fragment_digest()
            .as_bytes(),
    );
    digest.field("reference", &key.to_be_bytes());
    Ok(Some(ResolutionCompletion::incomplete([
        ResolutionIncompleteReason::UnsupportedSemantic(
            ready.context_identities.semantic(digest.finish()),
        ),
    ])))
}

/// The name `GenericParameterMember` publishes.
const GENERIC_PARAMETER_MEMBER: &str = "GenericParameterMember";

/// The named reason a member path through a type parameter publishes when it
/// finds nothing.
///
/// `T::one` asks the parameter's bounds for `one`, and the typed member route
/// reads those bounds (inline, from a `where` clause, or both). When it finds
/// nothing, the miss is incompleteness and not an absence: a blanket impl over
/// a bound can give the parameter more members. The engine's own reason for
/// that is an operation-local number that says none of this, so the reply
/// could not tell a bound that lacks the member from an unbounded parameter.
/// This reason names the parameter, the bound traits, and the member.
///
/// `bounds` lists the bound traits the index resolved. `unresolved_bounds`
/// says the parameter states a bound the index could not resolve, such as a
/// prelude or external trait (`T: Default`), which may well declare the
/// member. A parameter with no bound lists none and has no unresolved bound.
///
/// The prefix is found structurally, from the reference's own typed rows,
/// and its targets must be type parameters.
#[allow(clippy::too_many_arguments)]
fn rust_type_parameter_member_reason(
    ready: &ReadySelectedResolution<'_, '_>,
    mounts: SelectedMountTable<'_, '_>,
    operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
    resolve_prefix: &mut impl FnMut(
        &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        SemanticId,
    ) -> Result<FactDemandResolution>,
    rel_path: &str,
    reference: SemanticId,
    resolution: &FactResolutionAnswer,
    session: &ResolutionSession,
    cancellation: &CancellationToken,
) -> Result<Option<ResolutionCompletion>> {
    if !resolution.binding().targets().is_empty() {
        return Ok(None);
    }
    let identities = &ready.context_identities;
    let lexical = ready.lexical_source();
    let typed = ready.typed_source();
    // The prefix is the reference whose type identity the lookup's qualifier
    // takes as its receiver: the qualified route names the qualifier slot, a
    // `Receiver` transfer feeds that slot from the prefix's identity slot, and
    // the prefix's `TargetTypeIdentity` projection names that slot. All three
    // are rows of the reference's own blob.
    let mut routes = Vec::new();
    if typed
        .visit_qualified_route_pages_for_references(
            TypedFactRequest::new(&[reference]),
            cancellation,
            &mut FactPageVisitor::new(
                &mut |page: &[crate::analyzer::resolution::SelectedQualifiedRoute]| {
                    routes.extend(page.iter().copied());
                    Ok(true)
                },
            ),
        )?
        .is_cancelled()
    {
        return Ok(None);
    }
    let [route] = routes.as_slice() else {
        return Ok(None);
    };
    let mut receivers = Vec::new();
    if typed
        .visit_type_transfer_pages_to_targets(
            TypedFactRequest::new(&[route.row().qualifier_slot()]),
            cancellation,
            &mut FactPageVisitor::new(
                &mut |page: &[SelectedTypedRow<crate::analyzer::resolution::LoweredTypeTransfer>]| {
                    receivers.extend(
                        page.iter()
                            .filter(|transfer| {
                                transfer.row().kind()
                                    == brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeTransferKind::Receiver
                            })
                            .map(|transfer| transfer.row().source_slot()),
                    );
                    Ok(true)
                },
            ),
        )?
        .is_cancelled()
    {
        return Ok(None);
    }
    let mut prefixes = Vec::new();
    if typed
        .visit_binding_projection_pages_for_outputs(
            TypedFactRequest::new(&receivers),
            cancellation,
            &mut FactPageVisitor::new(
                &mut |page: &[SelectedTypedRow<crate::analyzer::resolution::LoweredBindingProjection>]| {
                    prefixes.extend(
                        page.iter()
                            .filter(|projection| {
                                projection.row().kind()
                                    == brokk_bifrost_core::analyzer::resolution_facts::BindingProjectionKind::TargetTypeIdentity
                            })
                            .map(|projection| projection.row().reference()),
                    );
                    Ok(true)
                },
            ),
        )?
        .is_cancelled()
    {
        return Ok(None);
    }
    prefixes.sort_unstable();
    prefixes.dedup();
    let [prefix] = prefixes[..] else {
        return Ok(None);
    };
    // Answer decoration may need a prefix the root scheduler did not visit,
    // including when the selected operation reused a completed root answer.
    // Use the entry point's resolver so demand-backed callers close that
    // prefix's relations before reading them (#5223).
    let parameter = match resolve_prefix(operation, prefix)? {
        FactDemandResolution::Ready(parameter) => parameter,
        FactDemandResolution::Cancelled(completion) => return Ok(Some(completion)),
    };
    if !rust_crate_context::prefix_names_type_parameters(ready, parameter.binding().targets())? {
        return Ok(None);
    }
    // The parameter's bounds are the values of its type identity: the
    // lowering feeds a type parameter's identity slot from every bound it
    // states, and from an `InferredType` gap on the parameter when it states
    // none.
    let identity_slots = parameter
        .projections()
        .iter()
        .filter(|projection| {
            projection.kind()
                == brokk_bifrost_core::analyzer::resolution_facts::BindingProjectionKind::TargetTypeIdentity
        })
        .map(|projection| projection.output_slot())
        .collect::<HashSet<_>>();
    let mut bounds = BTreeSet::new();
    let mut unbounded = false;
    let mut unresolved_bounds = false;
    for frontier in parameter.projected_frontiers() {
        if !identity_slots.contains(&frontier.slot()) {
            continue;
        }
        bounds.extend(
            frontier
                .possible_values()
                .iter()
                .map(|value| value.ty().identity()),
        );
        let ResolutionCompletion::Incomplete(reasons) = frontier.completion() else {
            continue;
        };
        for reason in reasons.iter() {
            let inferred = match reason {
                ResolutionIncompleteReason::UnsupportedSemantic(semantic)
                | ResolutionIncompleteReason::ReceiverSubclassObligation(semantic) => {
                    match (semantic.ordinal(), semantic.local_key()) {
                        (Some(ordinal), Some(key)) => {
                            match persisted_gap_frontier(ready, ordinal, key)? {
                                Some((origin, _)) => {
                                    super::resolution_prepare::resolution_rows::gap_origin_from_code(
                                        origin,
                                    )? == crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::InferredType,
                                    )
                                }
                                None => false,
                            }
                        }
                        _ => false,
                    }
                }
                _ => false,
            };
            unbounded |= inferred;
            unresolved_bounds |= !inferred;
        }
    }
    // A parameter that states bounds feeds its identity from them; a bound
    // the index could not resolve (a prelude or external trait) feeds it
    // nothing, with or without a reason of its own. Only the `InferredType`
    // gap says the parameter states no bound at all.
    unresolved_bounds |= bounds.is_empty() && !unbounded;
    let bounds = bounds.into_iter().collect::<Vec<_>>();
    let bound_names =
        match project_rust_source_definitions(ready, mounts, &bounds, cancellation, session)? {
            SelectedRustSourceDefinitionProjection::Complete(rows) => {
                match split_projected_rust_definitions(rows) {
                    Some(vocabularies) => vocabularies
                        .units
                        .iter()
                        .map(CodeUnit::fq_name)
                        .collect::<BTreeSet<_>>(),
                    None => return Ok(None),
                }
            }
            SelectedRustSourceDefinitionProjection::Unavailable(_)
            | SelectedRustSourceDefinitionProjection::Cancelled => return Ok(None),
        };
    let parameter_name = lexical
        .reference_lookup_spellings(&[prefix], ResolutionNamespace::Type, cancellation)?
        .remove(&prefix);
    let SelectedLookupRecipeReadOutcome::Ready(recipes) = lexical.lookup_semantic_recipes(
        &[SelectedLookupRecipeRequest {
            fragment: route.fragment(),
            semantic: route.row().source_lookup(),
        }],
        cancellation,
        None,
    )?
    else {
        return Ok(None);
    };
    let demand = recipes
        .into_vec()
        .pop()
        .flatten()
        .map(|recipe| recipe.spelling().to_owned());
    let evidence = serde_json::json!({
        "evidence": [{
            "reason": GENERIC_PARAMETER_MEMBER,
            "rel_path": rel_path,
            "parameter": parameter_name,
            "bounds": bound_names,
            "unresolved_bounds": unresolved_bounds,
            "demand": demand,
            "namespace": rust_crate_context::namespace(route.row().namespace()),
        }]
    })
    .to_string();
    let mut digest = CanonicalHasher::new(b"bifrost-rust-generic-parameter-member:v1");
    digest.field("evidence", evidence.as_bytes());
    Ok(Some(ResolutionCompletion::incomplete([
        ResolutionIncompleteReason::UnsupportedSemantic(identities.named_unaudited_semantic(
            digest.finish(),
            brokk_bifrost_store_api::resolution::FrozenLabel::GenericParameterMember,
            &evidence,
        )),
    ])))
}

/// The macro a `#[macro_use] extern crate` bound for the reference's crate.
///
/// `routes![..]` written in `cookies::message` names a macro that
/// `#[macro_use] extern crate rocket;` imported at that crate's root and that
/// `rocket` re-exported from `rocket_codegen`. None of that is in the
/// reference's lexical chain: the binding is written in another file and binds
/// for the whole crate, so the stack graph answers a complete absence and is
/// right to. The crate rows hold the binding and the route, and the
/// point-export walk already continues a macro lookup from a module to its
/// crate root for exactly this reason, so the reference asks that walk the
/// question its own chain could not answer.
///
/// Asking it earlier was tried and withdrawn (`c198d5a7b`): a root reference
/// per invocation made every `println!` a rooted reference, which changed what
/// a module's own glob import demands and what a macro capsule costs, and
/// broke 22 library tests. The question belongs to the reference whose lexical
/// lookup ended empty, not to every macro name, so it is asked here, once,
/// after that answer is in hand.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn rust_macro_use_binding_targets(
    ready: &ReadySelectedResolution<'_, '_>,
    mounts: SelectedMountTable<'_, '_>,
    mount: SelectedResolutionMountOrdinal,
    reference: SemanticId,
    resolution: &FactResolutionAnswer,
    cancellation: &CancellationToken,
) -> Result<Vec<SemanticId>> {
    let unqualified_macro = resolution.site_metadata().is_some_and(|metadata| {
        metadata.namespace() == ResolutionNamespace::Macro
            && metadata.site_kind() == ResolutionSiteKind::MacroReference
            && metadata.unqualified()
    });
    // A lexical answer outranks this one, and an incomplete lexical answer is
    // not a dead end: it is a question the graph is still entitled to own.
    if !unqualified_macro
        || !resolution.binding().targets().is_empty()
        || *resolution.binding().completion() != ResolutionCompletion::Complete
    {
        return Ok(Vec::new());
    }
    // The reference's lookup path carries the name it spells, in the
    // namespace it spells it in. The reference's own semantic is its site
    // identity, not a name, which is why the lookup recipe read cannot
    // answer here.
    let lexical = ready.lexical_source();
    let spellings = lexical.reference_lookup_spellings(
        &[reference],
        ResolutionNamespace::Macro,
        cancellation,
    )?;
    let Some(name) = spellings.get(&reference) else {
        return Ok(Vec::new());
    };
    let rows = rust_crate_rows::RustCrateRows { ready };
    let connection = ready.inventory.connection();
    let mut targets = Vec::new();
    for module in rows.modules_for_mount(mounts, mount, &[], cancellation)? {
        if cancellation.is_cancelled() {
            return Ok(Vec::new());
        }
        for export in rows.crate_exports(
            &module,
            module.crate_summary,
            &module.path,
            rust_crate_context::namespace(ResolutionNamespace::Macro),
            name,
        )? {
            // The walk names ordinary declaration sites in the blob that owns
            // them, which is the same coordinate the endpoint route reads. The
            // crate declares no macro-namespace item (`rust_crate_macro_items`
            // holds types and values), so every macro export has a site.
            let rust_crate_rows::RustCrateDeclaration::Site(site) = export.declaration else {
                unreachable!("a macro export is a persisted declaration: {export:?}");
            };
            // The crate rows answer with the declaration a path reaches at
            // the crate root, so this fallback admits only names the crate
            // root really exports by path. A `macro_rules!` is textually
            // scoped: its site's own namespace is the macro namespace, and
            // only `#[macro_export]` moves it to the crate root. Without that
            // attribute the source-order walk owns the name (#4925). A
            // procedural macro is an ordinary function promoted into the
            // macro namespace (`#[proc_macro]`, `#[proc_macro_attribute]`),
            // so its site's own namespace is the value namespace and a facade
            // glob re-export such as `pub use rocket_codegen::*;` carries it
            // to the `#[macro_use] extern crate` binding this fallback asks
            // for (#3072).
            let exported_by_path = connection
                .prepare_cached(
                    r#"SELECT COALESCE(properties.macro_exported=1 OR sites.namespace<>'macro',0)
                       FROM resolution_rust_declaration_authorities AS authority
                       CROSS JOIN source_rust_declaration_properties AS properties
                         ON properties.blob_id=authority.blob_id
                        AND properties.declaration_id=authority.declaration
                       CROSS JOIN resolution_semantic_sites AS sites
                         ON sites.blob_id=authority.blob_id
                        AND sites.semantic_key=authority.semantic_key
                        AND sites.semantic_role='definition'
                       WHERE authority.blob_id=?1 AND authority.source_site=?2"#,
                )?
                .query_row(rusqlite::params![export.blob, site], |row| {
                    row.get::<_, bool>(0)
                })
                .optional()?
                .unwrap_or(false);
            if !exported_by_path {
                continue;
            }
            targets.push(crate::analyzer::resolution::mounted_site_semantic(
                mounts.mount_by_ordinal(export.mount)?.fragment(),
                ResolutionSiteId::new(site),
            ));
        }
    }
    targets.sort_unstable();
    targets.dedup();
    Ok(targets)
}

#[allow(clippy::too_many_arguments)]
fn collect_selected_root_halves<S>(
    identities: &SelectedContextIdentities,
    anchors: &dyn crate::analyzer::resolution::SelectedRootImportAnchors,
    source: &S,
    scope: &RustRootHalfScope,
    cancellation: &CancellationToken,
    session: Option<&ResolutionSession>,
    halves: &mut Vec<SelectedRootPathHalf>,
    completion: &mut ResolutionCompletion,
) -> Result<bool>
where
    S: crate::analyzer::resolution::BatchResolutionFragmentSource + ?Sized,
{
    let imports_timing = crate::profiling::scope("rust_selected::workspace_root_import_halves");
    let imports = visit_selected_root_import_half_pages(
        identities,
        anchors,
        source,
        Some(&scope.sources.ordinals),
        cancellation,
        &mut FactPageVisitor::new(&mut |page| {
            if session.is_some_and(|session| !(0..page.len()).all(|_| session.scope_step())) {
                return Ok(false);
            }
            halves.extend(page.iter().filter(|half| scope.admits(half)).cloned());
            Ok(true)
        }),
    )?;
    drop(imports_timing);
    *completion = completion.combine(imports.evidence());
    if imports.is_cancelled()
        || cancellation.is_cancelled()
        || session.is_some_and(|session| !session.observe_cancellation())
    {
        return Ok(false);
    }
    assert!(imports.is_exhausted(), "root inventory visitor never stops");

    let exports_timing = crate::profiling::scope("rust_selected::workspace_root_export_halves");
    let exports = visit_selected_root_export_half_pages(
        identities,
        anchors,
        source,
        Some(&scope.targets.ordinals),
        cancellation,
        &mut FactPageVisitor::new(&mut |page| {
            if session.is_some_and(|session| !(0..page.len()).all(|_| session.scope_step())) {
                return Ok(false);
            }
            halves.extend(page.iter().filter(|half| scope.admits(half)).cloned());
            Ok(true)
        }),
    )?;
    drop(exports_timing);
    *completion = completion.combine(exports.evidence());
    if exports.is_cancelled()
        || cancellation.is_cancelled()
        || session.is_some_and(|session| !session.observe_cancellation())
    {
        return Ok(false);
    }
    assert!(exports.is_exhausted(), "root inventory visitor never stops");
    Ok(true)
}

trait RustSelectedBridgeView {
    fn source_file(&self) -> &std::path::Path;
    // Positioned reference authorities have no import declaration. They must
    // not certify inventory coverage for a different, merely similar import.
    fn source_import_identity(&self) -> Option<(usize, ResolutionScopeId)>;
    fn source_import_site(&self) -> Option<ResolutionSiteId>;
    fn anchor(&self) -> ResolutionRootImportAnchor;
    fn target_file(&self) -> &std::path::Path;
    fn target_root_scope(
        &self,
    ) -> brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId;
    fn route(&self) -> &[String];
    fn source_name(&self) -> &str;
    fn target_name(&self) -> &str;
    fn namespace(&self) -> brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
    fn declaration_authority(&self) -> Option<&RustSelectedDeclarationAuthority>;
}

impl RustSelectedBridgeView for RustSelectedRootBridge {
    fn source_file(&self) -> &std::path::Path {
        &self.source_file
    }

    fn source_import_identity(&self) -> Option<(usize, ResolutionScopeId)> {
        Some((self.source_import_ordinal, self.source_root_scope))
    }

    fn source_import_site(&self) -> Option<ResolutionSiteId> {
        Some(self.source_import_site)
    }

    fn anchor(&self) -> ResolutionRootImportAnchor {
        self.anchor
    }

    fn target_file(&self) -> &std::path::Path {
        &self.target_file
    }

    fn target_root_scope(
        &self,
    ) -> brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId {
        self.target_root_scope
    }

    fn route(&self) -> &[String] {
        &self.route
    }

    fn source_name(&self) -> &str {
        &self.source_name
    }

    fn target_name(&self) -> &str {
        &self.target_name
    }

    fn namespace(&self) -> brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace {
        self.namespace
    }

    fn declaration_authority(&self) -> Option<&RustSelectedDeclarationAuthority> {
        self.declaration_authority.as_ref()
    }
}

impl RustSelectedBridgeView for RustSelectedRootBridgeTopology {
    fn source_file(&self) -> &std::path::Path {
        &self.source_file
    }

    fn source_import_identity(&self) -> Option<(usize, ResolutionScopeId)> {
        self.source_import_ordinal
            .map(|ordinal| (ordinal, self.source_root_scope))
    }

    fn source_import_site(&self) -> Option<ResolutionSiteId> {
        None
    }

    fn anchor(&self) -> ResolutionRootImportAnchor {
        self.anchor
    }

    fn target_file(&self) -> &std::path::Path {
        &self.target_file
    }

    fn target_root_scope(
        &self,
    ) -> brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId {
        self.target_root_scope
    }

    fn route(&self) -> &[String] {
        &self.route
    }

    fn source_name(&self) -> &str {
        &self.source_name
    }

    fn target_name(&self) -> &str {
        &self.target_name
    }

    fn namespace(&self) -> brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace {
        self.namespace
    }

    fn declaration_authority(&self) -> Option<&RustSelectedDeclarationAuthority> {
        self.declaration_authority.as_ref()
    }
}

enum PreparedSelectedResolution<'store, 'input> {
    Ready(Box<ReadySelectedResolution<'store, 'input>>),
    Unavailable(SelectedResolutionUnavailable),
    Stale(SelectedResolutionStale),
    Cancelled,
}

struct SelectedMacroBindingTarget {
    host: Arc<super::resolution_selection::SelectedResolutionMountRecord>,
    semantic: SemanticId,
    node: BindingNodeId,
}

#[doc(hidden)]
pub use brokk_bifrost_resolution::operation::native::LocatedSemantic;

#[doc(hidden)]
pub enum LocatedSemantics {
    Found(Vec<SemanticId>),
    Missing,
    Cancelled,
}

enum SelectedDefinitionRoot<'locator> {
    Locator(&'locator SelectedSemanticLocator),
    RustSemantic {
        definition: SemanticId,
        target_path: String,
    },
}

/// Borrowed cells to register for one context; full consumers pass the whole
/// blueprint, while named contexts pass only their operation-owned delta.
struct SelectedContextRegistrationCells<'a> {
    shared: &'a [ResolutionSemanticIdentity],
    boundaries: &'a [BindingNodeId],
    gaps: &'a BTreeSet<SemanticId>,
}

pub use brokk_bifrost_resolution::operation::ContextRegistrationOutcome;

fn register_selected_rust_caller_context_in_session(
    ready: &ReadySelectedResolution<'_, '_>,
    caller: &Path,
    crate_keys: &[[u8; 32]],
    access: RustDeclarationAccessKind,
    blueprint: &SelectedFactOperationBlueprint,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<ContextRegistrationOutcome> {
    register_selected_rust_caller_context_on_view(
        &ready.rust_forward_build_view(),
        caller,
        crate_keys,
        access,
        blueprint,
        cancellation,
        session,
    )
}

fn register_selected_rust_caller_context_on_view(
    ready: &RustForwardBuildView<'_, '_>,
    caller: &Path,
    crate_keys: &[[u8; 32]],
    access: RustDeclarationAccessKind,
    blueprint: &SelectedFactOperationBlueprint,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<ContextRegistrationOutcome> {
    if cancellation.is_cancelled() {
        return Ok(ContextRegistrationOutcome::Cancelled);
    }
    let key = RustCallerRegistrationKey {
        caller: caller.to_path_buf(),
        crate_keys: crate_keys.to_vec(),
        access,
    };
    let facts = RustCallerRegistrationFacts::from_blueprint(blueprint);
    let already_registered = ready
        .registered_rust_caller_contexts
        .borrow()
        .get(&key)
        .is_some_and(|registered| registered.contains(&facts));
    if already_registered {
        // Registration work remains part of this locator's independent
        // receiver budget even though the operation already installed these
        // exact identities for an earlier locator.
        if !(0..facts.registration_work()).all(|_| session.scope_step())
            || cancellation.is_cancelled()
            || !session.observe_cancellation()
            || cancellation.is_cancelled()
            || !session.observe_cancellation()
        {
            return Ok(ContextRegistrationOutcome::Cancelled);
        }
        return Ok(ContextRegistrationOutcome::Ready);
    }

    let _registration_timing = crate::profiling::scope("rust_caller::register_context");
    let outcome = ready.register_context_in_session(blueprint, cancellation, session)?;
    if matches!(&outcome, ContextRegistrationOutcome::Ready) {
        let mut registered = ready.registered_rust_caller_contexts.borrow_mut();
        let facts_for_key = registered.entry(key).or_default();
        if !facts_for_key.contains(&facts) {
            facts_for_key.push(facts);
        }
    }
    Ok(outcome)
}

/// Keep the crate scope and its query-lived memos alive through the forward
/// resolution. Dropping this value restores the complete selected scope.
struct RustForwardStage<'a, 'store> {
    blueprint: Option<SelectedFactOperationBlueprint>,
    _scope: Option<rust_crate_context::ForwardCrateScope<'a, 'store>>,
    _memos: rust_crate_rows::CrateStageMemos<'a>,
}

/// Narrow the scope, collect the blueprint and register the caller context
/// for one Rust forward window.
fn build_rust_forward_stage<'a, 'store>(
    ready: &RustForwardBuildView<'a, 'store>,
    caller: &Path,
    crate_keys: &[[u8; 32]],
    context: SelectedResolutionContextInputs,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<std::result::Result<RustForwardStage<'a, 'store>, ResolutionCompletion>> {
    let memos = ready.crate_stage_memos()?;
    let scope = ready.narrow_forward_scope_to_crates(crate_keys, cancellation)?;
    let blueprint_timing = crate::profiling::scope("rust_caller::collect_blueprint");
    let blueprint = match ready.collect_blueprint_in_session(context, cancellation, session)? {
        ConcreteFactOperationBlueprintConstruction::Ready(blueprint) => blueprint,
        ConcreteFactOperationBlueprintConstruction::Cancelled {
            cancellation_completion,
            ..
        } => return Ok(Err(cancellation_completion)),
    };
    drop(blueprint_timing);
    note_rust_point_work("search_collect_blueprint", session);
    let _resolve_timing = crate::profiling::scope("rust_caller::register_and_resolve");
    if matches!(
        register_selected_rust_caller_context_on_view(
            ready,
            caller,
            crate_keys,
            RustDeclarationAccessKind::Caller,
            &blueprint,
            cancellation,
            session,
        )?,
        ContextRegistrationOutcome::Cancelled
    ) {
        return Ok(Err(cancelled_completion()));
    }
    note_rust_point_work("search_register_context", session);
    Ok(Ok(RustForwardStage {
        blueprint: Some(blueprint),
        _scope: scope,
        _memos: memos,
    }))
}

#[doc(hidden)]
pub use brokk_bifrost_resolution::operation::SelectedResolutionContextMetrics;

impl AnalyzerStore {
    #[doc(hidden)]
    pub fn open_selected_resolution_operation<'store, 'project, 'selection>(
        &'store self,
        input: SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOpenOutcome<'store, 'project>>
    where
        'store: 'project,
    {
        self.open_selected_resolution_operation_uninstalled(input, cancellation)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn open_selected_resolution_operation_with_inherited_walk_for_test<
        'store,
        'project,
        'selection,
    >(
        &'store self,
        input: SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOpenOutcome<'store, 'project>>
    where
        'store: 'project,
    {
        let outcome = self.open_selected_resolution_operation_uninstalled(input, cancellation)?;
        Ok(match outcome {
            SelectedResolutionOperationOpenOutcome::Ready(mut operation) => {
                let knowledge = if operation.ready.read_reuse.is_some() {
                    inherited_member_walk::JvmInheritedKnowledge::Walk(Box::new(
                        inherited_member_walk::WitnessFunction::new(
                            operation.worker_store(),
                            operation.worker_input().clone(),
                            cancellation.clone(),
                        ),
                    ))
                } else {
                    inherited_member_walk::JvmInheritedKnowledge::Unavailable
                };
                operation.install_jvm_inherited_knowledge(knowledge);
                SelectedResolutionOperationOpenOutcome::Ready(operation)
            }
            outcome => outcome,
        })
    }

    pub(crate) fn open_selected_resolution_level_operation<'store, 'project, 'selection>(
        &'store self,
        input: SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &CancellationToken,
        knowledge: Option<inherited_member_walk::JvmInheritedKnowledge<'project>>,
    ) -> Result<SelectedResolutionOperationOpenOutcome<'store, 'project>> {
        let outcome = self.open_selected_resolution_operation_uninstalled(input, cancellation)?;
        Ok(match outcome {
            SelectedResolutionOperationOpenOutcome::Ready(mut operation) => {
                if let Some(knowledge) = knowledge {
                    operation.install_jvm_inherited_knowledge(knowledge);
                }
                SelectedResolutionOperationOpenOutcome::Ready(operation)
            }
            outcome => outcome,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn open_selected_resolution_operation_with_inherited_tier_knowledge_for_test<
        'store,
        'project,
        'selection,
    >(
        &'store self,
        input: SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &CancellationToken,
        knowledge: Arc<crate::analyzer::resolution::tier_evaluator::InheritedTierKnowledge>,
    ) -> Result<SelectedResolutionOperationOpenOutcome<'store, 'project>> {
        let outcome = self.open_selected_resolution_operation_uninstalled(input, cancellation)?;
        Ok(match outcome {
            SelectedResolutionOperationOpenOutcome::Ready(mut operation) => {
                operation.install_jvm_inherited_tier_knowledge(knowledge);
                SelectedResolutionOperationOpenOutcome::Ready(operation)
            }
            outcome => outcome,
        })
    }

    fn open_selected_resolution_operation_uninstalled<'store, 'project, 'selection>(
        &'store self,
        input: SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOpenOutcome<'store, 'project>> {
        if retained_rust_operation_frame_active()
            && input
                .languages()
                .iter()
                .any(|language| language.storage_language() == "rust")
        {
            return Ok(if cancellation.is_cancelled() {
                SelectedResolutionOperationOpenOutcome::Cancelled
            } else {
                SelectedResolutionOperationOpenOutcome::Unavailable(
                    SelectedResolutionUnavailable::NestedRustOperation,
                )
            });
        }
        self.prepare_and_open_selected_resolution_operation(input, cancellation)
    }

    fn prepare_and_open_selected_resolution_operation<'store, 'project, 'selection>(
        &'store self,
        input: SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOpenOutcome<'store, 'project>> {
        let captured_input = CapturedSelectedResolutionInput::capture(&input);
        let macro_frontier_reads = captured_input.macro_frontier_reads();
        Ok(
            match self.prepare_selected_resolution(input, cancellation)? {
                PreparedSelectedResolution::Ready(ready) => {
                    if cancellation.is_cancelled() {
                        return Ok(SelectedResolutionOperationOpenOutcome::Cancelled);
                    }
                    SelectedResolutionOperationOpenOutcome::Ready(Box::new(
                        SelectedResolutionOperation {
                            _rust_nesting_guard: RustSelectedNestingGuard::new(
                                captured_input
                                    .languages()
                                    .iter()
                                    .any(|language| language.storage_language() == "rust"),
                            ),
                            captured_input,
                            macro_frontier_reads,
                            certified_macro_frontier_key: RefCell::new(None),
                            ready: *ready,
                            enumerated_mounts: OnceCell::new(),
                            has_inactive_rust_placements: OnceCell::new(),
                            rust_overlay_root_routes: OnceCell::new(),
                            rust_rename_root_routes: OnceCell::new(),
                            go_context_selections: RefCell::default(),
                            go_import_inputs: RefCell::default(),
                            go_prepared_contexts: go_named::GoPreparedContextMemo::default(),
                            go_context_registrations: RefCell::default(),
                            python_initializations:
                                python_demand::PythonInitializationMemo::default(),
                            go_receiver_anchor_types_memo: RefCell::default(),
                            go_point_receiver_anchor_memo: RefCell::default(),
                            go_point_receiver_anchor_stats: RefCell::new(
                                crate::profiling::enabled()
                                    .then(go_receiver_anchor::GoPointReceiverAnchorStats::new),
                            ),
                            go_source_roles: RefCell::default(),
                            jvm_file_contexts: RefCell::default(),
                            jvm_access_policies: RefCell::default(),
                            jvm_context_preparations: Default::default(),
                            jvm_inherited_tier_knowledge: None,
                            jvm_decision_consumed_walk: Cell::new(false),
                            jvm_context_blueprints: Default::default(),
                            jvm_context_registrations: RefCell::default(),
                            jvm_source_access_memo: RefCell::default(),
                            jvm_source_paths: RefCell::default(),
                            jvm_source_domains: Default::default(),
                            jvm_implicit_project_memo: Default::default(),
                            jvm_implicit_project_contexts: Default::default(),
                            file_context_reads: file_context::FileContextReadMemos::default(),
                            jvm_root_exports_memo: RefCell::default(),
                            jvm_import_target_memo: RefCell::default(),
                            jvm_named_import_target_memo: RefCell::default(),
                            jvm_import_uncertainty_memo: RefCell::default(),
                            jvm_alias_rows_memo: RefCell::default(),
                            jvm_generated_lookup_memo: RefCell::default(),
                            jvm_package_member_memo: Default::default(),
                            jvm_package_indexes: RefCell::default(),
                            jvm_package_target_memo: RefCell::default(),
                            jvm_package_uncertainty_memo: RefCell::default(),
                            jvm_package_presence_memo: RefCell::default(),
                            jvm_model_selection: std::cell::OnceCell::new(),
                            jvm_acquisition_memo: RefCell::default(),
                            jvm_acquisition_obligations: RefCell::default(),
                            jvm_declared_type_memo: RefCell::default(),
                            jvm_declared_owner_memo: RefCell::default(),
                            jvm_declaration_package_memo: RefCell::default(),
                            jvm_indexed_type_memo: RefCell::default(),
                            jvm_external_provider_ids: std::cell::OnceCell::new(),
                            jvm_on_demand_type_ranks: RefCell::default(),
                            jvm_endpoint_memo: RefCell::default(),
                            import_token_memo: RefCell::default(),
                            jvm_visibility_memo: RefCell::default(),
                            jvm_member_import_memo: RefCell::default(),
                            hierarchy_crosswalks: RefCell::default(),
                        },
                    ))
                }
                PreparedSelectedResolution::Unavailable(reason) => {
                    SelectedResolutionOperationOpenOutcome::Unavailable(reason)
                }
                PreparedSelectedResolution::Stale(reason) => {
                    SelectedResolutionOperationOpenOutcome::Stale(reason)
                }
                PreparedSelectedResolution::Cancelled => {
                    SelectedResolutionOperationOpenOutcome::Cancelled
                }
            },
        )
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn prepare_selected_resolution<'store, 'project, 'selection>(
        &'store self,
        input: SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &CancellationToken,
    ) -> Result<PreparedSelectedResolution<'store, 'project>> {
        let input = input.into_parts();
        if cancellation.is_cancelled() {
            return Ok(PreparedSelectedResolution::Cancelled);
        }
        let current_generation = input.project.analysis_generation();
        if cancellation.is_cancelled() {
            return Ok(PreparedSelectedResolution::Cancelled);
        }
        if current_generation != input.analysis_generation {
            return Ok(PreparedSelectedResolution::Stale(
                SelectedResolutionStale::TransientAnalysisGeneration {
                    expected: input.analysis_generation,
                    actual: current_generation,
                },
            ));
        }
        for language in input.languages {
            match self.native_configuration_overlay_mismatch(
                input.project,
                input.snapshots,
                language.storage_language(),
                language.semantic_language(),
                cancellation,
            )? {
                super::NativeConfigurationOverlayAuthority::Current => {}
                super::NativeConfigurationOverlayAuthority::Mismatch(path) => {
                    return Ok(PreparedSelectedResolution::Unavailable(
                        SelectedResolutionUnavailable::MissingTransientOverlayInput {
                            storage_language: language.storage_language().to_owned(),
                            persisted_relative_path: path,
                        },
                    ));
                }
                super::NativeConfigurationOverlayAuthority::Cancelled => {
                    return Ok(PreparedSelectedResolution::Cancelled);
                }
            }
        }
        match validate_selected_overlay_authority(
            input.overlay_masks,
            &input.content_mounts,
            cancellation,
        ) {
            SelectedOverlayAuthorityValidation::Ready => {}
            SelectedOverlayAuthorityValidation::Unavailable(reason) => {
                return Ok(PreparedSelectedResolution::Unavailable(reason));
            }
            SelectedOverlayAuthorityValidation::Stale(reason) => {
                return Ok(PreparedSelectedResolution::Stale(reason));
            }
            SelectedOverlayAuthorityValidation::Cancelled => {
                return Ok(PreparedSelectedResolution::Cancelled);
            }
        }
        let Some(validated) = validate_selection_input(
            input.workspace_id,
            input.snapshots,
            input.languages,
            input.overlay_masks,
            &input.content_mounts,
            cancellation,
        )?
        else {
            return Ok(PreparedSelectedResolution::Cancelled);
        };
        // Keep the overlay witnesses on the operation to recheck the editor
        // at finish, including buffers the inventory can read from Main.
        let mut inventory =
            match self.open_selected_operation_mount_inventory(validated, cancellation)? {
                SelectedResolutionMountInventoryOutcome::Ready(inventory) => inventory,
                SelectedResolutionMountInventoryOutcome::Unavailable(reason) => {
                    return Ok(PreparedSelectedResolution::Unavailable(reason));
                }
                SelectedResolutionMountInventoryOutcome::Cancelled => {
                    return Ok(PreparedSelectedResolution::Cancelled);
                }
                SelectedResolutionMountInventoryOutcome::Stale(reason) => {
                    return Ok(PreparedSelectedResolution::Stale(reason));
                }
            };
        match validate_selected_content_mounts(&inventory, cancellation)? {
            SelectedContentValidationOutcome::Ready => {}
            SelectedContentValidationOutcome::Unavailable(reason) => {
                return Ok(PreparedSelectedResolution::Unavailable(reason));
            }
            SelectedContentValidationOutcome::Cancelled => {
                return Ok(PreparedSelectedResolution::Cancelled);
            }
        };
        // Proof preparation must share the selected provider snapshot; a later clock could hide eviction.
        let jvm_inventory_generation = self.jvm_inventory_publication_clock(
            AnalyzerStore::jvm_external_inventory_generation_in_snapshot(inventory.connection())?,
        );
        let query_preparation = Box::new(QueryResolutionPreparation {
            macro_overlay: RefCell::default(),
            prepared_macro_files: RefCell::default(),
            checked_macro_frontier_files: RefCell::default(),
            first_macro_frontier_request_seen: Cell::new(false),
            macro_retention: Cell::new(MacroRetention::Pending),
            registered_rust_caller_contexts: RefCell::default(),
            rust_caller_context: RefCell::new(None),
            rust_caller_demand: RefCell::new(None),
            native_caller_demand: RefCell::new(None),
            rust_workspace_relations: RefCell::new(ClosedRelations::default()),
        });
        if cancellation.is_cancelled() {
            return Ok(PreparedSelectedResolution::Cancelled);
        }
        let current_generation = input.project.analysis_generation();
        if cancellation.is_cancelled() {
            return Ok(PreparedSelectedResolution::Cancelled);
        }
        if current_generation != input.analysis_generation {
            return Ok(PreparedSelectedResolution::Stale(
                SelectedResolutionStale::TransientAnalysisGeneration {
                    expected: input.analysis_generation,
                    actual: current_generation,
                },
            ));
        }
        inventory.begin_operation_reads();
        let root_presence_memo = std::rc::Rc::new(RefCell::new(
            super::resolution_lexical::JvmRootPresenceReadMemo::new(
                inventory.scope_identity(),
                inventory.staged_read_epoch(),
            ),
        ));
        let model_authority = super::jvm_external_publication::with_jvm_inventory_publication_clock(
            self,
            &jvm_inventory_generation,
            || {
                input.explicit_model_authority.clone().unwrap_or_else(|| {
                    input
                        .analyzer
                        .and_then(SelectedAnalyzerServices::model_authority)
                })
            },
        );
        let includes_jvm_language = input.languages.iter().any(|language| {
            matches!(
                language.semantic_language(),
                Language::Java | Language::Kotlin | Language::Scala
            )
        });
        Ok(PreparedSelectedResolution::Ready(Box::new(
            ReadySelectedResolution {
                includes_jvm_language,
                store: self,
                inventory: Rc::from(inventory),
                query_preparation: Some(query_preparation),
                content_mounts: input.content_mounts,
                binary_operation_type_provider: input.binary_operation_type_provider.clone(),
                project: input.project,
                analyzer: input.analyzer,
                selected_read_cache: Rc::default(),
                rust_macro_invocation_services: input.rust_macro_invocation_services.clone(),
                rust_deref_models: input.rust_deref_models.clone(),
                language_call_context: input.language_call_context.clone(),
                read_reuse: input.read_reuse,
                model_authority,
                classification_models: input.classification_models.clone().or_else(|| {
                    input.explicit_model_authority.as_ref().map(|explicit| {
                        match explicit
                            .as_ref()
                            .and_then(|authority| authority.active_models())
                        {
                            Some(models) => {
                                SelectedClassificationModels::Active(models, Some(true))
                            }
                            None => SelectedClassificationModels::Absent(None),
                        }
                    })
                }),
                analysis_generation: input.analysis_generation,
                macro_walk: SelectedTextualMacroWalkCache::default(),
                macro_inputs: SelectedMacroInputRows::new(self.retention_budget()),
                crate_rows: RefCell::default(),
                rust_summary_has_unresolved_import_gaps: RefCell::default(),
                rust_import_precedence_conflicts: RefCell::default(),
                context_identities: SelectedContextIdentities::new(),
                operation_demand_state: Arc::default(),
                go_publications: RefCell::default(),
                go_publication_rechecks: RefCell::default(),
                snapshots: input.snapshots.clone(),
                csharp_view: std::cell::OnceCell::new(),
                go_base_profile: std::cell::Cell::new(None),
                go_active_package: std::cell::Cell::new(None),
                go_definition_contexts: RefCell::default(),
                go_package_inventory_complete: RefCell::new(None),
                go_package_inventory_fragments: RefCell::default(),
                python_module_reads: Default::default(),
                python_mutation_memo: Default::default(),
                operation_candidate_cache: std::rc::Rc::new(
                    UnconditionalCandidateCache::for_operation(),
                ),
                graph_stage_candidate_cache: RefCell::new(None),
                boundary_candidate_read_memo: std::rc::Rc::new(RefCell::default()),
                jvm_root_presence_memo: root_presence_memo,
                jvm_inventory_generation: std::cell::RefCell::new(jvm_inventory_generation),
                point_read_memos: std::rc::Rc::default(),
                point_reads: input.point_reads.clone(),
                root_import_inventories: RefCell::default(),
                persisted_gap_frontiers: RefCell::default(),
                unexpanded_item_macro_gaps: RefCell::default(),
                public_diagnostic_sites: RefCell::default(),
                obligation_site_ranges: RefCell::default(),
                optional_diagnostic_sources: OptionalDiagnosticSources::new(
                    self.retention_budget(),
                ),
                obligation_diagnostic_sources: OptionalDiagnosticSources::new(
                    self.retention_budget(),
                ),
                // The one place that decides which operations are inventoried:
                // a selection that includes a JVM language, while the seam
                // profile is on. Widening to other languages is this predicate.
                jvm_context_profile: RefCell::new(
                    (crate::analyzer::resolution::seam_profile::enabled() && includes_jvm_language)
                        .then(jvm_context::JvmContextReadProfile::open),
                ),
                package_reference_read_memo: std::rc::Rc::new(RefCell::default()),
                definition_module_anchors: RefCell::default(),
                terminal_stale: std::cell::OnceCell::new(),
            },
        )))
    }
}

enum SelectedOverlayAuthorityValidation {
    Ready,
    Unavailable(SelectedResolutionUnavailable),
    Stale(SelectedResolutionStale),
    Cancelled,
}

fn validate_content_mount_authority(
    content_mounts: &[SelectedResolutionContentMountRequest],
    overlay_digests: &crate::hash::HashMap<String, [u8; 32]>,
    cancellation: &CancellationToken,
) -> SelectedOverlayAuthorityValidation {
    for content_mount in content_mounts {
        if cancellation.is_cancelled() {
            return SelectedOverlayAuthorityValidation::Cancelled;
        }
        let Some(authority) = content_mount.overlay_authority() else {
            return SelectedOverlayAuthorityValidation::Unavailable(
                SelectedResolutionUnavailable::MissingTransientOverlayInput {
                    storage_language: content_mount.storage_language().to_owned(),
                    persisted_relative_path: content_mount.persisted_relative_path().to_owned(),
                },
            );
        };
        let actual = overlay_digests
            .get(content_mount.persisted_relative_path())
            .copied();
        let (expected, accepts_missing) = match authority {
            SelectedResolutionOverlayAuthority::LiveOverlay { content_digest } => {
                (*content_digest, false)
            }
            SelectedResolutionOverlayAuthority::Counterfactual {
                base_content_digest,
            } => (*base_content_digest, true),
        };
        if actual != Some(expected) && !(accepts_missing && actual.is_none()) {
            return SelectedOverlayAuthorityValidation::Stale(
                SelectedResolutionStale::TransientOverlayChanged {
                    storage_language: content_mount.storage_language().to_owned(),
                    persisted_relative_path: content_mount.persisted_relative_path().to_owned(),
                    expected_content_digest: expected,
                    actual_content_digest: actual,
                },
            );
        }
    }
    SelectedOverlayAuthorityValidation::Ready
}

fn validate_selected_overlay_authority(
    overlay_masks: &[SelectedResolutionOverlayMask],
    content_mounts: &[SelectedResolutionContentMountRequest],
    cancellation: &CancellationToken,
) -> SelectedOverlayAuthorityValidation {
    let overlay_digests = crate::hash::HashMap::default();
    let mut masks_by_key = crate::hash::map_with_capacity(overlay_masks.len());
    for mask in overlay_masks {
        if cancellation.is_cancelled() {
            return SelectedOverlayAuthorityValidation::Cancelled;
        }
        masks_by_key.insert(
            (mask.storage_language(), mask.persisted_relative_path()),
            mask,
        );
    }
    match validate_content_mount_authority(content_mounts, &overlay_digests, cancellation) {
        SelectedOverlayAuthorityValidation::Ready => {}
        other => return other,
    }
    for content_mount in content_mounts {
        if cancellation.is_cancelled() {
            return SelectedOverlayAuthorityValidation::Cancelled;
        }
        let key = (
            content_mount.storage_language(),
            content_mount.persisted_relative_path(),
        );
        let Some(mask) = masks_by_key.get(&key).copied() else {
            return SelectedOverlayAuthorityValidation::Unavailable(
                SelectedResolutionUnavailable::MissingTransientOverlayInput {
                    storage_language: content_mount.storage_language().to_owned(),
                    persisted_relative_path: content_mount.persisted_relative_path().to_owned(),
                },
            );
        };
        if mask.intent() != SelectedResolutionOverlayIntent::Replacement {
            return SelectedOverlayAuthorityValidation::Unavailable(
                SelectedResolutionUnavailable::MissingTransientOverlayInput {
                    storage_language: content_mount.storage_language().to_owned(),
                    persisted_relative_path: content_mount.persisted_relative_path().to_owned(),
                },
            );
        }
    }

    SelectedOverlayAuthorityValidation::Ready
}

impl SelectedResolutionOperation<'_, '_> {
    #[doc(hidden)]
    pub fn resolve_reference(
        mut self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
    ) -> Result<SelectedResolutionOperationOutcome<SelectedResolutionLocated<FactResolutionAnswer>>>
    {
        self.resolve_reference_with_projection(
            NativeReferenceQuery {
                context,
                locator,
                cancellation,
                context_metrics,
                session: &ResolutionSession::unbounded(),
                artifacts: None,
                language_demand: NativeLanguageDemand::None,
                selected_import_gap: None,
                query_result_slot: None,
                point_metrics: None,
            },
            |_, _, _, answer| Ok(answer),
        )
    }

    fn resolve_reference_with_projection<T>(
        &mut self,
        query: NativeReferenceQuery<'_>,
        project: impl FnOnce(
            &ReadySelectedResolution<'_, '_>,
            &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
            SemanticId,
            FactResolutionAnswer,
        ) -> Result<T>,
    ) -> Result<SelectedResolutionOperationOutcome<SelectedResolutionLocated<T>>> {
        self.resolve_reference_with_projection_and_setup(query, |_, _| Ok(()), project)
    }

    fn resolve_reference_with_projection_and_setup<T>(
        &mut self,
        query: NativeReferenceQuery<'_>,
        setup: impl FnOnce(
            &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
            SemanticId,
        ) -> Result<()>,
        project: impl FnOnce(
            &ReadySelectedResolution<'_, '_>,
            &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
            SemanticId,
            FactResolutionAnswer,
        ) -> Result<T>,
    ) -> Result<SelectedResolutionOperationOutcome<SelectedResolutionLocated<T>>> {
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(SelectedResolutionOperationOutcome::Stale(reason));
        }
        let NativeReferenceQuery {
            context,
            locator,
            cancellation,
            context_metrics,
            session,
            mut artifacts,
            mut language_demand,
            selected_import_gap,
            query_result_slot,
            point_metrics,
        } = query;
        if !session.scope_step() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        let go_witness = if let NativeLanguageDemand::Go {
            demand,
            blueprint,
            package_inventory,
            ..
        } = &language_demand
        {
            let key = if let Some(mount) = self
                .mount_table()
                .mount_for_path("go", locator.relative_path())?
            {
                self.go_source_role_for_mount(demand.context_id, mount.ordinal(), cancellation)?
                    .map(|role| {
                        self.go_file_preparation_key(
                            demand.context_id,
                            mount.ordinal(),
                            locator.relative_path(),
                            &role,
                        )
                    })
            } else {
                None
            };
            let matching_key = key.filter(|key| {
                self.go_prepared_contexts
                    .inspect(key, |prepared| {
                        prepared.blueprint.is_none()
                            && prepared.context.same_publication_inputs(&context)
                            && prepared.package_inventory.complete == package_inventory.complete
                            && prepared.package_inventory.fragments == package_inventory.fragments
                    })
                    .unwrap_or(false)
            });
            let candidate = matching_key.as_ref().and_then(|key| {
                self.reusable_go_blueprint_for_key(
                    key,
                    blueprint.as_ref(),
                    &context,
                    package_inventory,
                )
            });
            let publication_inputs = (matching_key.is_some() && candidate.is_none())
                .then(|| (context.clone(), package_inventory.as_ref().clone()));
            Some((publication_inputs, matching_key, candidate))
        } else {
            None
        };
        let context = match self.prepare_context(context, cancellation, context_metrics)? {
            SelectedResolutionContextValidationOutcome::Ready(context) => context,
            SelectedResolutionContextValidationOutcome::Cancelled => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
        };
        let family = nominal_rules::nominal_package_rules_for_storage(locator.storage_language());
        let selected_receiver_override = match &mut language_demand {
            NativeLanguageDemand::Go {
                receiver_overlay, ..
            } => receiver_overlay.take(),
            _ => None,
        };
        let ready = &self.ready;
        // Summary rows the persisted environment holds for uncovered overlay
        // members are stale; every binding of this request says so.
        let python_coverage = match &language_demand {
            NativeLanguageDemand::Python { environment } => {
                Some(self.python_coverage_completion(environment))
                    .filter(|completion| *completion != ResolutionCompletion::Complete)
            }
            _ => None,
        };
        let mut resolution_metrics = ResolutionBatchMetrics::default();
        let (projected, completion) = {
            let persisted_lexical = ready.lexical_source();
            let persisted_typed = ready.typed_source();
            let observed_lexical = SeamProfiled::observing(&persisted_lexical);
            let observed_typed = SeamProfiled::observing(&persisted_typed);
            let memo = family.map(|_| &self.jvm_context_blueprints);
            let mut owned_blueprint = None;
            let handle: Option<
                crate::analyzer::resolution::snapshot_api::SelectedFactResolutionBlueprintHandle,
            > = if let Some(blueprint) = go_witness
                .as_ref()
                .and_then(|(_, _, candidate)| candidate.as_ref())
            {
                Some(std::sync::Arc::clone(blueprint))
            } else {
                let built = match ready.collect_blueprint_with_projection_memo(
                    context,
                    memo,
                    cancellation,
                    &ResolutionSession::unbounded(),
                )? {
                    ConcreteFactOperationBlueprintConstruction::Ready(blueprint) => blueprint,
                    ConcreteFactOperationBlueprintConstruction::Cancelled {
                        cancellation_completion,
                        ..
                    } => {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancellation_completion,
                        ));
                    }
                };
                if go_witness.is_some() {
                    Some(std::sync::Arc::new(built))
                } else {
                    owned_blueprint = Some(built);
                    None
                }
            };
            let blueprint = if let Some(handle) = &handle {
                concrete_fact_blueprint(handle.as_ref())?
            } else {
                owned_blueprint
                    .as_ref()
                    .expect("non-Go blueprint was built")
            };
            if matches!(
                ready.register_context(blueprint, cancellation)?,
                ContextRegistrationOutcome::Cancelled
            ) {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            if cancellation.is_cancelled() || session.is_stopped() {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            if let Some((Some((context, inventory)), Some(key), _)) = go_witness {
                let handle = handle.as_ref().expect("Go blueprint has a handle");
                self.record_go_published_blueprint(
                    key,
                    std::sync::Arc::clone(handle),
                    context,
                    inventory,
                );
            }
            let located = if locator.storage_language() == "java" {
                ready.lookup_java_definition_locator(&persisted_lexical, locator, cancellation)?
            } else if locator.storage_language() == "python" {
                // Python publishes a synthetic callee-value read at a call's
                // callee range beside the user-addressable reference; select
                // the reference the way the Python definition lookup does.
                self.python_definition_reference(locator, cancellation, session)?
            } else {
                ready.lookup_locator(&persisted_lexical, locator, cancellation)?
            };
            match located {
                LocatedSemantic::Found(reference) => {
                    let resolve_with_provider =
                        |operation: &mut crate::analyzer::resolution::FactResolutionOperation<
                            '_,
                        >,
                         provider: Option<
                            &mut dyn crate::analyzer::resolution::DemandRootProvider,
                        >,
                         selected: Option<(&dyn DemandInstall, &dyn std::any::Any)>| {
                            if let Some(overlay) = selected_receiver_override {
                                operation.set_selected_receiver_slot_override(overlay);
                            }
                            if let Some(slot) = query_result_slot {
                                if locator.role()
                                    == crate::analyzer::resolution::LoweredSemanticRole::Definition
                                {
                                    operation.set_query_value_slot(reference, slot);
                                } else {
                                    operation.set_query_result_slot(reference, slot);
                                }
                            }
                            setup(operation, reference)?;
                            let mut answer = match provider {
                                Some(provider) => match operation
                                    .resolve_reference_by_demand(reference, provider)?
                                {
                                    FactDemandResolution::Ready(answer) => *answer,
                                    FactDemandResolution::Cancelled(completion) => {
                                        return Ok(std::ops::ControlFlow::Break(completion));
                                    }
                                },
                                None => operation.resolve_reference_with_metrics(
                                    reference,
                                    &mut resolution_metrics,
                                )?,
                            };
                            operation.finish_java_qualified_super(reference, &mut answer)?;
                            if let Some(coverage) = &python_coverage {
                                answer.combine_binding_completion(coverage);
                            }
                            if let Some((installer, prepared)) = selected {
                                let completion = installer.selected_target_completion(prepared, ready, &answer)?;
                                if completion != ResolutionCompletion::Complete {
                                    answer.combine_binding_completion(&completion);
                                }
                            }
                            if family.is_some() {
                                self.profile_jvm_read("native_point_answer", (reference, &answer));
                            }
                            let completion = answer.completion().clone();
                            Ok(std::ops::ControlFlow::Continue((
                                SelectedResolutionLocated::Found(project(
                                    ready, operation, reference, answer,
                                )?),
                                completion,
                            )))
                        };
                    let resolve_plain = |outcome| match outcome {
                        std::ops::ControlFlow::Continue(answer) => answer,
                        std::ops::ControlFlow::Break(_) => {
                            unreachable!("plain resolution has no demand cancellation")
                        }
                    };
                    if family.is_some() {
                        self.with_jvm_forward_operation(
                            locator.storage_language(),
                            blueprint,
                            &observed_lexical,
                            &observed_typed,
                            locator.relative_path(),
                            None,
                            cancellation,
                            session,
                            selected_import_gap,
                            |operation| {
                                if let Some(override_) = self.java_qualified_super_override(
                                    jvm_demand::JvmForwardOperationContext {
                                        storage_language: locator.storage_language(),
                                        blueprint,
                                        caller_path: locator.relative_path(),
                                        import_gaps: &[],
                                        lexical: &observed_lexical,
                                        typed: &observed_typed,
                                        cancellation,
                                        session,
                                    },
                                    reference,
                                )? {
                                    operation.set_selected_receiver_slot_override(override_);
                                }
                                resolve_with_provider(operation, None, None).map(resolve_plain)
                            },
                        )?
                    } else if matches!(language_demand, NativeLanguageDemand::Go { .. }) {
                        let NativeLanguageDemand::Go { demand, .. } =
                            std::mem::replace(&mut language_demand, NativeLanguageDemand::None)
                        else {
                            unreachable!("checked Go demand")
                        };
                        assert_eq!(locator.storage_language(), "go");
                        self.with_go_forward_operation(
                            GoForwardOperationContext {
                                blueprint,
                                demand: *demand,
                                caller_path: locator.relative_path(),
                                lexical: &observed_lexical,
                                typed: &observed_typed,
                                cancellation,
                                session,
                            },
                            artifacts.take(),
                            |operation| {
                                resolve_with_provider(operation, None, None).map(resolve_plain)
                            },
                        )?
                    } else if let NativeLanguageDemand::Python { environment } = language_demand {
                        assert_eq!(locator.storage_language(), "python");
                        let result = match artifacts.take() {
                            Some(artifacts) => self.with_python_forward_operation_using_artifacts(
                                environment.summary,
                                environment.python_version,
                                blueprint,
                                session,
                                cancellation,
                                artifacts,
                                |operation, provider, _, _, _, external_imports, _, _| {
                                    external_imports.borrow_mut().requested_reference =
                                        Some(reference);
                                    resolve_with_provider(operation, Some(provider), None)
                                },
                            ),
                            None => self.with_python_forward_operation(
                                environment.summary,
                                environment.python_version,
                                blueprint,
                                session,
                                cancellation,
                                |operation, provider, _, _, _, external_imports, _, _| {
                                    external_imports.borrow_mut().requested_reference =
                                        Some(reference);
                                    resolve_with_provider(operation, Some(provider), None)
                                },
                            ),
                        }?;
                        match result {
                            std::ops::ControlFlow::Continue(answer) => answer,
                            std::ops::ControlFlow::Break(completion) => {
                                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                    completion,
                                ));
                            }
                        }
                    } else if let Some((language, installer)) =
                        match native_demand_installer_for_reference(locator, reference) {
                            Ok(installer) => installer,
                            Err(reason) => {
                                return Ok(SelectedResolutionOperationOutcome::Unavailable(reason));
                            }
                        }
                    {
                        let prepared = match self.native_demand_preparation(
                            installer,
                            language,
                            Path::new(locator.relative_path()),
                            cancellation,
                            session,
                        )? {
                            NativeDemandPreparationOutcome::Ready(prepared) => prepared,
                            NativeDemandPreparationOutcome::Unavailable => {
                                return Ok(SelectedResolutionOperationOutcome::Unavailable(
                                    SelectedResolutionUnavailable::NativeDemandUnavailable {
                                        storage_language: locator.storage_language().to_owned(),
                                        persisted_relative_path: locator.relative_path().to_owned(),
                                    },
                                ));
                            }
                            NativeDemandPreparationOutcome::Cancelled => {
                                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                    cancelled_completion(),
                                ));
                            }
                        };
                        match installer.run_point(
                            prepared.as_ref(),
                            NativeDemandPointRequest {
                                ready,
                                blueprint,
                                lexical: &observed_lexical,
                                paths: &persisted_lexical,
                                typed: &observed_typed,
                                cancellation,
                                session,
                                artifacts: artifacts.take(),
                            },
                            |operation, provider| {
                                resolve_with_provider(
                                    operation,
                                    Some(provider),
                                    Some((
                                        installer
                                            .as_any()
                                            .downcast_ref::<StoreDemandInstaller>()
                                            .ok_or_else(|| {
                                                StoreError::corrupt(
                                                    "foreign native demand installer",
                                                )
                                            })?
                                            .0,
                                        prepared.as_ref(),
                                    )),
                                )
                            },
                        )? {
                            std::ops::ControlFlow::Continue(answer) => answer,
                            std::ops::ControlFlow::Break(completion) => {
                                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                    completion,
                                ));
                            }
                        }
                    } else if let Some(artifacts) = artifacts.take() {
                        blueprint.with_forward_operation_in_session_using_artifacts(
                            &observed_lexical,
                            &persisted_lexical,
                            &observed_typed,
            &crate::analyzer::resolution::fact_resolution::NOOP_LEXICAL_ANSWER_FINALIZER,
                            ForwardOperationArtifactContext {
                                cancellation,
                                session,
                                artifacts,
                            },
                            |operation| {
                                resolve_with_provider(operation, None, None).map(resolve_plain)
                            },
                        )?
                    } else {
                        blueprint.with_forward_operation_in_session(
                            &observed_lexical,
                            &persisted_lexical,
                            &observed_typed,
            &crate::analyzer::resolution::fact_resolution::NOOP_LEXICAL_ANSWER_FINALIZER,
                            cancellation,
                            session,
                            |operation| {
                                resolve_with_provider(operation, None, None).map(resolve_plain)
                            },
                        )?
                    }
                }
                LocatedSemantic::Missing => {
                    let (certificate, completion) = if let Some(mount) =
                        ready.inventory.mount_record_for_path(
                            locator.storage_language(),
                            locator.relative_path(),
                        )? {
                        let completion = persisted_lexical.reference_inventory_completion(
                            mount.fragment_id(),
                            cancellation,
                            session,
                        )?;
                        let capable = brokk_bifrost_core::analyzer::model::LanguageDialect::from_config_label(
                            locator.storage_language(),
                        ).and_then(|dialect| super::store_language_support(dialect.language()))
                            .is_some_and(|support| support.certifies_reference_inventory(mount.producer_epoch()));
                        let certificate = match &completion {
                            ResolutionCompletion::Complete if capable => {
                                ReferenceInventoryCompleteness::Certified
                            }
                            ResolutionCompletion::Complete => {
                                ReferenceInventoryCompleteness::Unavailable
                            }
                            ResolutionCompletion::Incomplete(_) => {
                                ReferenceInventoryCompleteness::Incomplete(
                                    completion.clone(),
                                    frozen_reason_semantics(ready, &completion, |_| None),
                                )
                            }
                        };
                        (certificate, completion)
                    } else {
                        (
                            ReferenceInventoryCompleteness::Unavailable,
                            ResolutionCompletion::Complete,
                        )
                    };
                    (SelectedResolutionLocated::Missing(certificate), completion)
                }
                LocatedSemantic::Cancelled => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                }
            }
        };
        if let Some(point_metrics) = point_metrics {
            point_metrics.accumulate(resolution_metrics);
        }
        self.ready.finish(projected, &completion, cancellation)
    }

    #[doc(hidden)]
    pub fn resolve_rust_reference(
        self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
    ) -> Result<
        SelectedResolutionOperationOutcome<
            SelectedResolutionLocated<Vec<SelectedRustReferenceAnswer>>,
        >,
    > {
        let mut point_metrics = ResolutionBatchMetrics::default();
        self.resolve_rust_reference_with_metrics(
            context,
            locator,
            cancellation,
            context_metrics,
            &mut point_metrics,
        )
    }

    /// Resolve and project one Rust reference while retaining exact lexical work.
    #[doc(hidden)]
    pub fn resolve_rust_reference_with_metrics(
        self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
    ) -> Result<
        SelectedResolutionOperationOutcome<
            SelectedResolutionLocated<Vec<SelectedRustReferenceAnswer>>,
        >,
    > {
        let session = ResolutionSession::unbounded();
        self.resolve_rust_reference_in_session(
            context,
            locator,
            cancellation,
            context_metrics,
            point_metrics,
            &session,
        )
    }

    #[doc(hidden)]
    pub fn resolve_rust_reference_bounded(
        self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
    ) -> Result<
        BoundedResolution<
            SelectedResolutionOperationOutcome<
                SelectedResolutionLocated<Vec<SelectedRustReferenceAnswer>>,
            >,
        >,
    > {
        if let Some(stale) = self.bounded_terminal_stale() {
            return Ok(stale);
        }
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let outcome = self.resolve_rust_reference_in_session(
            context,
            locator,
            cancellation,
            context_metrics,
            point_metrics,
            &session,
        )?;
        Ok(finish_bounded_operation(&session, outcome))
    }

    /// The operation's terminal `Stale` latch as a bounded answer, if set.
    /// Bounded entry points check it before any site lookup or session work.
    pub(crate) fn bounded_terminal_stale<T>(
        &self,
    ) -> Option<BoundedResolution<SelectedResolutionOperationOutcome<T>>> {
        self.ready
            .terminal_stale()
            .map(|reason| BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Stale(reason),
                work: Default::default(),
            })
    }

    /// A declaration name denotes itself. Resolve its canonical definition
    /// semantic without building a reference context, for retained and dirty files.
    /// Selected crate prelude evidence for one caller. Multiple compilation
    /// contexts must agree; callers cannot assume std from the file's spelling.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_prelude_for_caller(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<Option<(String, String)>> {
        let mut selected = None;
        for key in self.rust_crate_keys_for_file(caller, cancellation)? {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let context = self
                .ready
                .inventory
                .connection()
                .prepare_cached(
                    "SELECT contexts.edition, contexts.prelude
                 FROM selected_rust_unit_summaries AS units
                 CROSS JOIN main.rust_resolution_unit_summary_contexts AS contexts
                   ON contexts.summary_id=units.summary_id
                 WHERE units.unit_key=?1",
                )?
                .query_row([key.as_slice()], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
            if selected
                .as_ref()
                .is_some_and(|previous| previous != &context)
            {
                return Ok(None);
            }
            selected = Some(context);
        }
        Ok(selected)
    }

    pub(crate) fn rust_cfg_activation_for_caller(
        &self,
        caller: &Path,
        condition: &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
        cancellation: &CancellationToken,
    ) -> Result<Option<brokk_bifrost_rust::selected_context::RustSelectedActivation>> {
        self.ready
            .macro_walk
            .with_memo(self.ready.store.retention_budget(), || {
                rust_textual_macro::Lookup::new(
                    &self.ready.inventory,
                    &self.ready.macro_walk,
                    &mut |_| true,
                )
                .rust_cfg_activation_for_caller(caller, condition, cancellation)
            })
    }

    /// Evaluate a reference site's cfg by searching assignments to its
    /// undecidable literals. The Boolean reports whether the answer depends
    /// on one of those assignments.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_cfg_activation_for_caller_under_site_cfg(
        &self,
        caller: &Path,
        condition: &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<(
            brokk_bifrost_rust::selected_context::RustSelectedActivation,
            bool,
        )>,
    > {
        use brokk_bifrost_rust::selected_context::RustSelectedActivation;
        let mut context = None;
        for key in self.rust_crate_keys_for_file(caller, cancellation)? {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let (atoms, target_kind): (String, String) = self
                .ready
                .inventory
                .connection()
                .prepare_cached(rust_crate_context::CFG)?
                .query_row([key.as_slice()], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let atoms: BTreeSet<String> = serde_json::from_str(&atoms)
                .map_err(|error| StoreError::corrupt(error.to_string()))?;
            let selected = rust_crate_access::site_cfg_activation(
                &atoms,
                target_kind == "detached",
                condition,
            );
            if context
                .as_ref()
                .is_some_and(|previous| previous != &selected)
            {
                return Ok(Some((RustSelectedActivation::Unknown, false)));
            }
            context = Some(selected);
        }
        let (activation, conditional, _) =
            context.unwrap_or((RustSelectedActivation::Unknown, false, None));
        Ok((!cancellation.is_cancelled()).then_some((
            activation,
            activation == RustSelectedActivation::Active && conditional,
        )))
    }

    /// The declaration a range denotes by being one, or `None` when the range
    /// has no declaration answer of its own.
    ///
    /// One range can carry both roles. For example, a Rust pattern token in a
    /// match arm or a `let` condition is a reference to a visible unit variant
    /// or constant and, only when no such declaration is visible, the binder it
    /// looks like; the producer publishes both halves at the same range and
    /// pairs them in a `ResolutionConditionalBinderFact`. Which one the token
    /// is, is exactly what the reference route decides, so a range that also
    /// carries a reference has no declaration answer here and this route stands
    /// down. The language supplies only the projection of the found
    /// declarations, and the value to return when the lookup was cancelled.
    #[doc(hidden)]
    pub fn declaration_at_range_bounded<P>(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        project: impl FnOnce(
            &ReadySelectedResolution<'_, '_>,
            &[SemanticId],
            &CancellationToken,
            &ResolutionSession,
        ) -> Result<P>,
        cancelled: P,
    ) -> Result<Option<BoundedResolution<SelectedResolutionOperationOutcome<P>>>> {
        self.declaration_at_range_with_operation(
            locator,
            budget,
            cancellation,
            |operation, definitions, cancellation, session| {
                project(&operation.ready, definitions, cancellation, session)
            },
            cancelled,
        )
    }

    /// The declaration route with a projection that reads the whole operation,
    /// which is what the object-safe facade hands its callback.
    fn declaration_at_range_with_operation<P>(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        project: impl FnOnce(&Self, &[SemanticId], &CancellationToken, &ResolutionSession) -> Result<P>,
        cancelled: P,
    ) -> Result<Option<BoundedResolution<SelectedResolutionOperationOutcome<P>>>> {
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(Some(BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Stale(reason),
                work: Default::default(),
            }));
        }
        let Some((projection, session)) = self.declaration_at_range_projection_in_session(
            locator,
            budget,
            cancellation,
            project,
            cancelled,
        )?
        else {
            return Ok(None);
        };
        let outcome =
            self.ready
                .finish(projection, &ResolutionCompletion::Complete, cancellation)?;
        if matches!(outcome, SelectedResolutionOperationOutcome::Stale(_)) {
            return Ok(Some(BoundedResolution::Complete {
                value: outcome,
                work: session.finish(()).work(),
            }));
        }
        Ok(Some(session.finish(outcome)))
    }

    fn declaration_at_range_projection_in_session<P>(
        &self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        project: impl FnOnce(&Self, &[SemanticId], &CancellationToken, &ResolutionSession) -> Result<P>,
        cancelled: P,
    ) -> Result<Option<(P, ResolutionSession)>> {
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let persisted = self.ready.lexical_source();
        let (start_byte, end_byte) = locator
            .declaration_range()
            .expect("a declaration route needs a declaration range");
        let reference = SelectedSemanticLocator::for_reference_range(
            locator.storage_language(),
            locator.relative_path(),
            start_byte,
            end_byte,
        );
        if let LocatedSemantics::Found(_) =
            self.ready
                .lookup_locators_in_session(&persisted, &reference, cancellation, &session)?
        {
            return Ok(None);
        }
        let projection = match self.ready.lookup_locators_in_session(
            &persisted,
            locator,
            cancellation,
            &session,
        )? {
            LocatedSemantics::Missing => return Ok(None),
            LocatedSemantics::Cancelled => cancelled,
            LocatedSemantics::Found(definitions) => {
                if !cancellation.is_cancelled() && session.scope_step() {
                    project(self, &definitions, cancellation, &session)?
                } else {
                    cancelled
                }
            }
        };
        Ok(Some((projection, session)))
    }

    /// A reverse confirmation certifies absence, so it answers under the
    /// crate-set authority: a detached root's absent feature atoms stay
    /// unknown instead of being refuted, and one undecided candidate site
    /// keeps the reverse answer incomplete.
    /// Confirm every candidate site of one caller file in one request.
    ///
    /// Reverse confirmation is the only caller of this: it holds all the
    /// candidate sites of a blob at once, and they share the caller's macro
    /// frontier, crate context, demand inventory and blueprint. Confirming
    /// them one at a time paid for all of that once per site.
    pub(crate) fn confirm_rust_references_for_caller_bounded(
        &mut self,
        caller: &std::path::Path,
        locators: &[&SelectedSemanticLocator],
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
    ) -> Result<BoundedPartialReverseSession<SelectedRustReferenceAnswer, std::convert::Infallible>>
    {
        assert_eq!(
            point_metrics,
            &ResolutionBatchMetrics::default(),
            "selected Rust point metrics must be fresh and default-valued"
        );
        confirm_reverse_session_bounded_partial(
            locators.len(),
            budget,
            cancellation,
            |session, session_cancellation| {
                let mut lifecycle = RustReverseLifecycle {
                    selected: self,
                    caller,
                    access: RustDeclarationAccessKind::CrateSet,
                    cancellation: session_cancellation,
                    session,
                    context_metrics,
                    setup: |_: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
                            _: SemanticId| Ok(()),
                    project: |_: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
                              _: &FactResolutionAnswer,
                              _: &ReadySelectedResolution<'_, '_>,
                              _: SelectedMountTable<'_, '_>,
                              _: &ResolutionSession,
                              _: &CancellationToken| {
                        Ok(SelectedResolutionOperationOutcome::Native(()))
                    },
                    decorate: |_, _, _, _| Ok(()),
                    marker: std::marker::PhantomData::<()>,
                };
                reverse::confirm_reverse_session_partial(locators, &mut lifecycle)
            },
        )
    }

    /// The final authority check of a session that kept its finished locators
    /// across a receiver-budget stop. The ordinary lifecycle `finish` cannot
    /// run: it charges the stopped session and observes the cancellation its
    /// own budget latch raised. The caller's token, not the session's, decides
    /// here whether the request itself was cancelled.
    pub(crate) fn finish_budget_stopped_reverse_reports(
        &mut self,
        finished: Vec<reverse::ReverseSessionReport<SelectedRustReferenceAnswer>>,
        cancellation: &CancellationToken,
    ) -> Result<
        reverse::ReverseBatch<
            Vec<reverse::ReverseSessionReport<SelectedRustReferenceAnswer>>,
            std::convert::Infallible,
        >,
    > {
        let completion = reverse_reports_completion(&finished);
        Ok(self
            .ready
            .finish(finished, &completion, cancellation)?
            .into())
    }

    #[doc(hidden)]
    pub fn resolve_rust_reference_for_caller_bounded(
        &mut self,
        caller: &std::path::Path,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
    ) -> Result<BoundedResolution<SelectedRustCallerReferenceOutcome>> {
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let outcome = self.resolve_rust_references_for_caller_in_session(
            caller,
            &[locator],
            cancellation,
            context_metrics,
            point_metrics,
            &session,
            RustDeclarationAccessKind::Caller,
            |_, _, _, _, _, _| Ok(SelectedResolutionOperationOutcome::Native(())),
        )?;
        Ok(finish_caller_reference_bounded(
            &session,
            outcome.into_single(),
        ))
    }

    /// Resolve several Rust call targets after preparing their shared caller
    /// context once. Each locator carries its own bounded session, seeded with
    /// the work shared by the file operation, so one exhausted target cannot
    /// stop its siblings.
    #[doc(hidden)]
    pub fn resolve_rust_references_for_caller_bounded_per_locator(
        &mut self,
        caller: &Path,
        locators: &[&SelectedSemanticLocator],
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<Vec<BoundedResolution<SelectedRustCallerReferenceOutcome>>> {
        if locators.is_empty() {
            return Ok(Vec::new());
        }
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let operation_cancellation = session.cancellation().unwrap_or(cancellation);
        let mut macro_callers = vec![caller];
        for path in locators
            .iter()
            .map(|locator| Path::new(locator.relative_path()))
        {
            if path != caller && !macro_callers.contains(&path) {
                macro_callers.push(path);
            }
        }
        let (prepared_handle, contexts) = match self.prepare_rust_caller_window(
            caller,
            &macro_callers,
            operation_cancellation,
            &session,
        )? {
            Ok(window) => window,
            Err(RustCallerWindowRefusal::Stale(reason)) => {
                let work = session.finish(()).work();
                return Ok((0..locators.len())
                    .map(|_| BoundedResolution::Complete {
                        value: SelectedRustCallerReferenceOutcome::Operation(
                            SelectedResolutionOperationOutcome::Stale(reason.clone()),
                        ),
                        work,
                    })
                    .collect());
            }
            Err(refusal) => {
                return Ok(repeat_bounded_resolution(
                    locators.len(),
                    session.finish(()),
                    || refusal.outcome(),
                ));
            }
        };
        let prepared = prepared_handle
            .downcast_ref::<RustCallerDemand>()
            .expect("Rust installer owns the caller preparation");
        let mut context_metrics = SelectedResolutionContextMetrics;
        self.resolve_rust_reference_demand_projection_per_locator(
            caller,
            prepared,
            contexts,
            locators,
            budget,
            cancellation,
            &mut context_metrics,
            &session,
        )
    }

    /// Prepare one Rust caller window: the macro frontiers of the caller and of
    /// the files its locators name, then the caller's demand and contexts.
    /// Every main publication of the window finishes here, before any forward
    /// stage is built.
    fn prepare_rust_caller_window(
        &self,
        caller: &Path,
        macro_callers: &[&Path],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<
        std::result::Result<
            (NativeDemandPreparation, SelectedResolutionContextSet),
            RustCallerWindowRefusal,
        >,
    > {
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(Err(RustCallerWindowRefusal::Stale(reason)));
        }
        // A recorded read refuses once the selection is cancelled; report it
        // as the cancelled window, as every later stage does.
        let caller_mount = self
            .mount_table()
            .path_selected("rust", &selected_path_key(caller));
        if caller_mount.is_err() && self.ready.inventory.selected_read_cancelled() {
            return Ok(Err(RustCallerWindowRefusal::Cancelled));
        }
        if !caller_mount? {
            return Ok(Err(RustCallerWindowRefusal::UnsupportedCaller));
        }
        match self.with_prepared_rust_macro_frontiers(macro_callers, cancellation, || {
            // Rust point requests use this entry and call the installer directly, not the generic arm.
            // Routing them through the generic arm changes statement counts (see the Rust point pins).
            match rust_demand::RUST_DEMAND_INSTALLER
                .as_any()
                .downcast_ref::<StoreDemandInstaller>()
                .ok_or_else(|| StoreError::corrupt("foreign native demand installer"))?
                .0
                .prepare_caller(self, caller, cancellation, Some(session))?
            {
                NativeDemandPreparationOutcome::Ready(prepared) => {
                    let demand = prepared
                        .downcast_ref::<RustCallerDemand>()
                        .expect("Rust installer owns the caller preparation");
                    let contexts = demand.contexts.clone().with_declaration_access_source(
                        RustDeclarationAccessKind::Caller
                            .source(self, demand.crate_keys.clone())?,
                    );
                    Ok(SelectedResolutionOperationOutcome::Native(Some((
                        prepared, contexts,
                    ))))
                }
                NativeDemandPreparationOutcome::Unavailable => {
                    Ok(SelectedResolutionOperationOutcome::Native(None))
                }
                NativeDemandPreparationOutcome::Cancelled => Ok(
                    SelectedResolutionOperationOutcome::Cancelled(cancelled_completion()),
                ),
            }
        })? {
            SelectedResolutionOperationOutcome::Native(Some(window)) => Ok(Ok(window)),
            SelectedResolutionOperationOutcome::Native(None) => {
                Ok(Err(RustCallerWindowRefusal::UnsupportedCaller))
            }
            SelectedResolutionOperationOutcome::Cancelled(_) => {
                Ok(Err(RustCallerWindowRefusal::Cancelled))
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                Ok(Err(RustCallerWindowRefusal::Stale(reason)))
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                Ok(Err(RustCallerWindowRefusal::Unavailable(reason)))
            }
        }
    }

    #[doc(hidden)]
    pub fn resolve_rust_reference_for_caller(
        mut self,
        caller: &Path,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
    ) -> Result<SelectedRustCallerReferenceOutcome> {
        Ok(self
            .resolve_rust_references_for_caller_in_session(
                caller,
                &[locator],
                cancellation,
                context_metrics,
                point_metrics,
                &ResolutionSession::unbounded(),
                RustDeclarationAccessKind::Caller,
                |_, _, _, _, _, _| Ok(SelectedResolutionOperationOutcome::Native(())),
            )?
            .into_single())
    }

    #[doc(hidden)]
    pub fn resolve_rust_binding_site_for_caller(
        mut self,
        caller: &Path,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustCallerReferenceOutcome<SelectedRustBindingSite>> {
        Ok(self
            .resolve_rust_references_for_caller_in_session(
                caller,
                &[locator],
                cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut ResolutionBatchMetrics::default(),
                &ResolutionSession::unbounded(),
                RustDeclarationAccessKind::BindingProof,
                |_, answer, ready, mounts, session, cancellation| {
                    let metadata = answer.site_metadata();
                    let owner = match metadata.and_then(|metadata| metadata.reference_owner()) {
                        None => SelectedRustBindingOwner::Unknown,
                        Some(None) => SelectedRustBindingOwner::FileRoot,
                        Some(Some(owner)) => match project_rust_definitions(
                            ready,
                            mounts,
                            &[owner],
                            cancellation,
                            session,
                        )? {
                            SelectedRustDefinitionProjection::Complete(mut units) => {
                                SelectedRustBindingOwner::Definition(
                                    units.pop().expect("one owner"),
                                )
                            }
                            SelectedRustDefinitionProjection::Unavailable => {
                                SelectedRustBindingOwner::Unavailable
                            }
                            SelectedRustDefinitionProjection::Cancelled => {
                                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                    cancelled_completion(),
                                ));
                            }
                        },
                    };
                    let mut definitions = answer
                        .binding()
                        .targets()
                        .iter()
                        .map(|semantic| SelectedRustBindingDefinition::Stable(*semantic))
                        .collect::<Vec<_>>();
                    definitions.sort();
                    Ok(SelectedResolutionOperationOutcome::Native(
                        SelectedRustBindingSite {
                            file: ProjectFile::new(ready.project.root(), locator.relative_path()),
                            metadata,
                            owner,
                            definitions: definitions.into_boxed_slice(),
                            completion: answer.binding().completion().clone(),
                        },
                    ))
                },
            )?
            .into_single())
    }

    #[doc(hidden)]
    pub fn finish_rust_row_binding_world(
        mut self,
        target: SelectedRustBindingDefinition,
        mut sites: Vec<SelectedRustBindingSite>,
        completion: ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<SelectedRustBindingWorld>> {
        sites.sort_by(|left, right| {
            left.file
                .cmp(&right.file)
                .then_with(|| left.metadata.cmp(&right.metadata))
                .then_with(|| left.definitions.cmp(&right.definitions))
        });
        sites.dedup();
        self.ready.finish(
            SelectedRustBindingWorld {
                target,
                sites: sites.into_boxed_slice(),
                completion: completion.clone(),
            },
            &completion,
            cancellation,
        )
    }

    #[doc(hidden)]
    pub fn resolve_rust_type_for_caller_bounded(
        &mut self,
        caller: &Path,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
    ) -> Result<BoundedResolution<SelectedRustCallerReferenceOutcome<SelectedRustTypeProjection>>>
    {
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let outcome = self
            .resolve_rust_references_for_caller_in_session(
                caller,
                &[locator],
                cancellation,
                context_metrics,
                point_metrics,
                &session,
                RustDeclarationAccessKind::Caller,
                |operation, resolution, ready, mounts, session, cancellation| {
                    project_rust_reference_types(
                        operation,
                        resolution,
                        ready,
                        mounts,
                        session,
                        cancellation,
                    )
                },
            )
            .map(|outcome| finish_caller_reference_bounded(&session, outcome.into_single()));
        self.observe_typed_macro_retention_result(&outcome);
        outcome
    }

    /// The files whose capsules define a crate-declared item that `files`
    /// spell (`rust_crate_macro_items`, `rust_crate_context::MACRO_ITEM_HOSTS`).
    ///
    /// Such an item has no persisted definition: the capsule of the file that
    /// invokes the macro defines it, and a request stages only the capsules of
    /// the files it prepares. Preparing these hosts with `files` lets the
    /// export lookup reach the item. A request whose files reach the item only
    /// under another name finds no staged definition and answers incomplete
    /// (`rust_crate_context::unstaged_macro_item`).
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_macro_item_hosts(&self, files: &[&Path]) -> Result<Vec<PathBuf>> {
        let connection = self.ready.inventory.connection();
        if !connection
            .prepare_cached(rust_crate_context::MACRO_ITEMS_PRESENT)?
            .exists([])?
        {
            return Ok(Vec::new());
        }
        let mut hosts = Vec::new();
        for file in files {
            for host in connection
                .prepare_cached(rust_crate_context::MACRO_ITEM_HOSTS)?
                .query_map([selected_path_key(file)], |row| row.get::<_, String>(0))?
            {
                hosts.push(PathBuf::from(host?));
            }
        }
        hosts.sort_unstable();
        hosts.dedup();
        Ok(hosts)
    }

    #[allow(clippy::too_many_arguments)]
    /// `access` names the declaration authority this request answers under.
    /// A point request reads a detached root's cfg atoms as decided; a reverse
    /// confirmation, which certifies absence, reads them as unknown. The two
    /// policies are `crate_access_policy` and `crate_set_access_policy`.
    #[allow(clippy::too_many_arguments)]
    /// Resolve several reference sites of one caller against one preparation.
    ///
    /// The caller's macro frontier, crate context, demand inventory and
    /// blueprint are what a point request pays for before it resolves
    /// anything, and every site in the same file needs the same ones. Reverse
    /// confirmation asks about every candidate site of a blob at once, so it
    /// pays for that blob once instead of once per site.
    #[allow(clippy::too_many_arguments)]
    fn resolve_rust_references_for_caller_in_session<T>(
        &mut self,
        caller: &Path,
        locators: &[&SelectedSemanticLocator],
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
        session: &ResolutionSession,
        access: RustDeclarationAccessKind,
        project: impl FnMut(
            &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
            &FactResolutionAnswer,
            &ReadySelectedResolution<'_, '_>,
            SelectedMountTable<'_, '_>,
            &ResolutionSession,
            &CancellationToken,
        ) -> Result<SelectedResolutionOperationOutcome<T>>,
    ) -> Result<SelectedRustCallerReferencesOutcome<T>> {
        self.resolve_rust_references_for_caller_with_setup(
            caller,
            locators,
            cancellation,
            context_metrics,
            point_metrics,
            session,
            access,
            |_, _| Ok(()),
            project,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_rust_references_for_caller_with_setup<T>(
        &mut self,
        caller: &Path,
        locators: &[&SelectedSemanticLocator],
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
        session: &ResolutionSession,
        access: RustDeclarationAccessKind,
        setup: impl FnMut(
            &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
            SemanticId,
        ) -> Result<()>,
        project: impl FnMut(
            &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
            &FactResolutionAnswer,
            &ReadySelectedResolution<'_, '_>,
            SelectedMountTable<'_, '_>,
            &ResolutionSession,
            &CancellationToken,
        ) -> Result<SelectedResolutionOperationOutcome<T>>,
    ) -> Result<SelectedRustCallerReferencesOutcome<T>> {
        assert_eq!(
            point_metrics,
            &ResolutionBatchMetrics::default(),
            "selected Rust point metrics must be fresh and default-valued"
        );
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(SelectedRustCallerReferencesOutcome::Operation(
                SelectedResolutionOperationOutcome::Stale(reason),
            ));
        }
        let cancellation = session.cancellation().unwrap_or(cancellation);
        let mut lifecycle = RustReverseLifecycle {
            selected: self,
            caller,
            access,
            cancellation,
            session,
            context_metrics,
            setup,
            project,
            decorate: decorate_rust_point_reference_answer::<T>,
            marker: std::marker::PhantomData,
        };
        use reverse::{ReverseBatch, ReverseSessionReport};
        let outcome = match reverse::confirm_reverse_session(locators, &mut lifecycle)? {
            ReverseBatch::Ready(reports) => SelectedResolutionOperationOutcome::Native(
                reports
                    .into_iter()
                    .map(|report| match report {
                        ReverseSessionReport::Found { meanings, .. } => {
                            SelectedResolutionLocated::Found(
                                meanings
                                    .into_iter()
                                    .flat_map(|(_, answers)| answers)
                                    .collect(),
                            )
                        }
                        ReverseSessionReport::Missing { .. } => SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable),
                        ReverseSessionReport::Unattempted { .. } => {
                            unreachable!("a whole-session confirmation reports no unattempted locator")
                        }
                    })
                    .collect(),
            ),
            ReverseBatch::Stale(reason) => {
                SelectedResolutionOperationOutcome::Stale(self.ready.latch_stale(reason))
            }
            ReverseBatch::Unavailable(reason) => {
                SelectedResolutionOperationOutcome::Unavailable(reason)
            }
            ReverseBatch::Cancelled { completion, .. } => {
                SelectedResolutionOperationOutcome::Cancelled(completion)
            }
            ReverseBatch::UnsupportedContext => {
                return Ok(SelectedRustCallerReferencesOutcome::UnsupportedCallerProfile);
            }
            ReverseBatch::Bounded(limit) => match limit {},
            ReverseBatch::TimeStopped => unreachable!("caller session has no file deadline"),
        };
        Ok(SelectedRustCallerReferencesOutcome::Operation(outcome))
    }

    fn resolve_rust_reference_in_session(
        self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
        session: &ResolutionSession,
    ) -> Result<
        SelectedResolutionOperationOutcome<
            SelectedResolutionLocated<Vec<SelectedRustReferenceAnswer>>,
        >,
    > {
        self.resolve_rust_reference_projection_in_session(
            context,
            locator,
            cancellation,
            context_metrics,
            point_metrics,
            session,
            |_, _, _, _, _, _| Ok(SelectedResolutionOperationOutcome::Native(())),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_rust_reference_projection_in_session<T>(
        self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
        session: &ResolutionSession,
        mut project: impl FnMut(
            &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
            &FactResolutionAnswer,
            &ReadySelectedResolution<'_, '_>,
            SelectedMountTable<'_, '_>,
            &ResolutionSession,
            &CancellationToken,
        ) -> Result<SelectedResolutionOperationOutcome<T>>,
    ) -> Result<
        SelectedResolutionOperationOutcome<
            SelectedResolutionLocated<Vec<SelectedRustReferenceAnswer<T>>>,
        >,
    > {
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(SelectedResolutionOperationOutcome::Stale(reason));
        }
        let cancellation = session.cancellation().unwrap_or(cancellation);
        assert_eq!(
            point_metrics,
            &ResolutionBatchMetrics::default(),
            "selected Rust point metrics must be fresh and default-valued"
        );
        if cancellation.is_cancelled() || !session.scope_step() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        note_rust_point_work("search_entry_inputs", session);
        let context = match self.prepare_context_in_session(
            context,
            cancellation,
            context_metrics,
            session,
        )? {
            SelectedResolutionContextValidationOutcome::Ready(context) => context,
            SelectedResolutionContextValidationOutcome::Cancelled => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
        };
        note_rust_point_work("search_validate_mounts", session);
        let mut ready = self.ready;
        let attempt = {
            let persisted_lexical = ready.lexical_source();
            let persisted_typed = ready.typed_source();
            let observed_lexical = SeamProfiled::observing(&persisted_lexical);
            let observed_typed = SeamProfiled::observing(&persisted_typed);
            let blueprint =
                match ready.collect_blueprint_in_session(context, cancellation, session)? {
                    ConcreteFactOperationBlueprintConstruction::Ready(blueprint) => blueprint,
                    ConcreteFactOperationBlueprintConstruction::Cancelled {
                        cancellation_completion,
                        ..
                    } => {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancellation_completion,
                        ));
                    }
                };
            note_rust_point_work("search_collect_blueprint", session);
            if matches!(
                ready.register_context_in_session(&blueprint, cancellation, session)?,
                ContextRegistrationOutcome::Cancelled
            ) {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            note_rust_point_work("search_register_context", session);
            match ready.lookup_locators_in_session(
                &persisted_lexical,
                locator,
                cancellation,
                session,
            )? {
                LocatedSemantics::Found(references) => {
                    note_rust_point_work("search_lookup_locators", session);
                    let answers = ready.with_workspace_forward_fact_operation(
                        &blueprint,
                        &observed_lexical,
                        &observed_typed,
                        cancellation,
                        session,
                        |operation| {
                            let mut answers = Vec::new();
                            for reference in references {
                                if !session.scope_step() || cancellation.is_cancelled() {
                                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                        cancelled_completion(),
                                    ));
                                }
                                let mut alternative_metrics = ResolutionBatchMetrics::default();
                                let resolution = operation.resolve_reference_with_metrics(
                                    reference,
                                    &mut alternative_metrics,
                                )?;
                                point_metrics.accumulate(alternative_metrics);
                                if !session.observe_cancellation() || cancellation.is_cancelled() {
                                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                        cancelled_completion(),
                                    ));
                                }
                                match assemble_rust_reference_answer(
                                    &RustReferenceAnswerContext {
                                        ready: &ready,
                                        mounts: SelectedMountTable::new(&ready.inventory),
                                        reference,
                                        locator,
                                        session,
                                        cancellation,
                                        access: RustDeclarationAccessKind::Caller,
                                    },
                                    operation,
                                    resolution,
                                    &mut |operation, reference| {
                                        Ok(FactDemandResolution::Ready(Box::new(
                                            operation.resolve_reference(reference)?,
                                        )))
                                    },
                                    &mut project,
                                )? {
                                    SelectedResolutionOperationOutcome::Native(mut answer) => {
                                        decorate_rust_point_reference_answer(&ready, &mut answer, cancellation, session)?;
                                        answers.push(answer)
                                    }
                                    SelectedResolutionOperationOutcome::Unavailable(reason) => {
                                        return Ok(
                                            SelectedResolutionOperationOutcome::Unavailable(reason),
                                        );
                                    }
                                    SelectedResolutionOperationOutcome::Stale(reason) => {
                                        return Ok(SelectedResolutionOperationOutcome::Stale(
                                            ready.latch_stale(reason),
                                        ));
                                    }
                                    SelectedResolutionOperationOutcome::Cancelled(completion) => {
                                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                            completion,
                                        ));
                                    }
                                }
                            }
                            Ok(SelectedResolutionOperationOutcome::Native(answers))
                        },
                    )?;
                    match answers {
                        SelectedResolutionOperationOutcome::Native(answers) => {
                            SelectedResolutionLocated::Found(answers)
                        }
                        SelectedResolutionOperationOutcome::Unavailable(reason) => {
                            return Ok(SelectedResolutionOperationOutcome::Unavailable(reason));
                        }
                        SelectedResolutionOperationOutcome::Stale(reason) => {
                            return Ok(SelectedResolutionOperationOutcome::Stale(reason));
                        }
                        SelectedResolutionOperationOutcome::Cancelled(completion) => {
                            return Ok(SelectedResolutionOperationOutcome::Cancelled(completion));
                        }
                    }
                }
                LocatedSemantics::Missing => SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable),
                LocatedSemantics::Cancelled => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                }
            }
        };
        let completion = match &attempt {
            SelectedResolutionLocated::Found(answers) => {
                let Some(completion) = ResolutionCompletion::combine_all_with_poll(
                    answers.iter().map(|answer| answer.resolution.completion()),
                    &mut || cancellation.is_cancelled(),
                ) else {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                };
                completion
            }
            SelectedResolutionLocated::Missing(_) => ResolutionCompletion::Complete,
        };
        note_rust_point_work("search_answers", session);
        // `finish` re-reads the analysis generation and the selection's change
        // stamp. Both are constant-time, so this is one step. It used to
        // charge one step per selected mount, which made a point request's
        // budget depend on inventory the request never read: R2.3 measured it
        // at one third of the charged work at 2,048 unrelated mounts.
        if !session.scope_step() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                completion.combine(&cancelled_completion()),
            ));
        }
        note_rust_point_work("search_final_authority", session);
        ready.finish(attempt, &completion, cancellation)
    }

    /// Check selected Rust inputs, validate contexts and build the forward stage.
    #[allow(clippy::too_many_arguments)]
    fn setup_rust_forward_window(
        &self,
        caller: &Path,
        crate_keys: &[[u8; 32]],
        contexts: SelectedResolutionContextSet,
        cancellation: &CancellationToken,
        context_metrics: &SelectedResolutionContextMetrics,
        session: &ResolutionSession,
    ) -> Result<std::result::Result<RustForwardStage<'_, '_>, ResolutionCompletion>> {
        if !self.ensure_selected_rust_inputs_in_session(cancellation, session)? {
            return Ok(Err(cancelled_completion()));
        }
        note_rust_point_work("search_entry_inputs", session);
        let context_timing = crate::profiling::scope("rust_caller::prepare_context");
        let context = match self.prepare_context_in_session(
            contexts,
            cancellation,
            context_metrics,
            session,
        )? {
            SelectedResolutionContextValidationOutcome::Ready(context) => context,
            SelectedResolutionContextValidationOutcome::Cancelled => {
                return Ok(Err(cancelled_completion()));
            }
        };
        drop(context_timing);
        note_rust_point_work("search_validate_mounts", session);
        build_rust_forward_stage(
            &self.ready.rust_forward_build_view(),
            caller,
            crate_keys,
            context,
            cancellation,
            session,
        )
    }

    /// Resolve and project one Rust reference through the demand provider.
    ///
    /// The difference from the eager twin above is exactly three things: the
    /// request starts from a context with no root bridge, the lexical source is
    /// the closed-relation source over the ordinary composite, and each
    /// reference is resolved by the scheduler, which discovers and closes only
    /// the endpoint relations that reference actually pauses on. Everything
    /// after the answer -- projection, definition units, completion, final
    /// authority -- is the same code the eager route runs.
    ///
    /// `point_metrics` stays fresh: batch metrics describe one eager batch
    /// driver, and a demand answer is composed from per-endpoint relations that
    /// no single batch summarises. The production point path already drops
    /// them (`analyzer/rust/native_points.rs`).
    #[allow(clippy::too_many_arguments)]
    fn resolve_rust_reference_demand_projection_per_locator(
        &mut self,
        caller: &Path,
        prepared: &RustCallerDemand,
        contexts: SelectedResolutionContextSet,
        locators: &[&SelectedSemanticLocator],
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        setup_session: &ResolutionSession,
    ) -> Result<Vec<BoundedResolution<SelectedRustCallerReferenceOutcome>>> {
        let count = locators.len();
        let operation_cancellation = setup_session.cancellation().unwrap_or(cancellation);
        let resolved = {
            let stage = match self.setup_rust_forward_window(
                caller,
                &prepared.crate_keys,
                contexts,
                operation_cancellation,
                context_metrics,
                setup_session,
            )? {
                Ok(stage) => stage,
                Err(cancellation_completion) => {
                    return Ok(repeat_bounded_resolution(
                        count,
                        setup_session.finish(()),
                        || {
                            SelectedRustCallerReferenceOutcome::Operation(
                                SelectedResolutionOperationOutcome::Cancelled(
                                    cancellation_completion.clone(),
                                ),
                            )
                        },
                    ));
                }
            };
            self.resolve_rust_locators_on_forward_stage(
                stage.blueprint.as_ref().expect("stage owns blueprint"),
                prepared,
                locators,
                budget,
                cancellation,
                setup_session,
            )?
        };
        let (mut results, attempts, completion) = match resolved {
            Ok(resolved) => resolved,
            Err(stopped) => return Ok(stopped),
        };
        let authoritative = self.ready.finish(attempts, &completion, cancellation)?;
        match authoritative {
            SelectedResolutionOperationOutcome::Native(attempts) => {
                Self::reveal_rust_attempts(&mut results, attempts);
            }
            verdict => Self::apply_rust_window_verdict(&mut results, verdict),
        }
        Ok(results)
    }

    fn reveal_rust_attempts(
        results: &mut [BoundedResolution<SelectedRustCallerReferenceOutcome>],
        attempts: LocatedRustReferenceAnswers<()>,
    ) {
        for (result, attempt) in results.iter_mut().zip(attempts) {
            if let BoundedResolution::Complete { value, .. } = result
                && let SelectedRustCallerReferenceOutcome::Operation(
                    SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable)),
                ) = value
            {
                *value = SelectedRustCallerReferenceOutcome::Operation(
                    SelectedResolutionOperationOutcome::Native(attempt),
                );
            }
        }
    }

    /// Apply a request-level authority refusal to results computed on a
    /// Rust forward stage. A Native verdict leaves their revealed attempts intact.
    #[doc(hidden)]
    pub fn apply_rust_window_verdict<T>(
        results: &mut [BoundedResolution<SelectedRustCallerReferenceOutcome>],
        verdict: SelectedResolutionOperationOutcome<T>,
    ) {
        match verdict {
            SelectedResolutionOperationOutcome::Native(_) => {}
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                for result in results {
                    if let BoundedResolution::Complete { value, .. } = result {
                        *value = SelectedRustCallerReferenceOutcome::Operation(
                            SelectedResolutionOperationOutcome::Unavailable(reason.clone()),
                        );
                    }
                }
            }
            // Staleness is the operation's answer for the whole window, so it
            // replaces every locator's result, including one that stopped on
            // its own budget or cancellation, as the window-preparation refusal
            // does. Each locator keeps the work it spent.
            SelectedResolutionOperationOutcome::Stale(reason) => {
                for result in results {
                    let work = result.work();
                    *result = BoundedResolution::Complete {
                        value: SelectedRustCallerReferenceOutcome::Operation(
                            SelectedResolutionOperationOutcome::Stale(reason.clone()),
                        ),
                        work,
                    };
                }
            }
            SelectedResolutionOperationOutcome::Cancelled(_) => {
                for result in results {
                    let work = result.work();
                    *result = BoundedResolution::Cancelled { work };
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn resolve_rust_locators_on_forward_stage(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        prepared: &RustCallerDemand,
        locators: &[&SelectedSemanticLocator],
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        setup_session: &ResolutionSession,
    ) -> Result<
        std::result::Result<
            (
                Vec<BoundedResolution<SelectedRustCallerReferenceOutcome>>,
                LocatedRustReferenceAnswers<()>,
                ResolutionCompletion,
            ),
            Vec<BoundedResolution<SelectedRustCallerReferenceOutcome>>,
        >,
    > {
        let count = locators.len();
        let ready = &self.ready;
        let persisted_lexical = ready.lexical_source();
        let persisted_typed = ready.typed_source();
        let observed_lexical = SeamProfiled::observing(&persisted_lexical);
        let observed_typed = SeamProfiled::observing(&persisted_typed);
        let _resolve_timing = crate::profiling::scope("rust_caller::register_and_resolve");
        note_rust_point_work("search_final_authority", setup_session);
        if !setup_session.scope_step() {
            return Ok(Err(repeat_bounded_resolution(
                count,
                setup_session.finish(()),
                || {
                    SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Cancelled(cancelled_completion()),
                    )
                },
            )));
        }
        let shared_work = match setup_session.finish(()) {
            BoundedResolution::Complete { work, .. } => work,
            BoundedResolution::Exceeded { limit, work } => {
                return Ok(Err((0..count)
                    .map(|_| BoundedResolution::Exceeded { limit, work })
                    .collect()));
            }
            BoundedResolution::Unavailable { reason, work } => {
                return Ok(Err((0..count)
                    .map(|_| BoundedResolution::Unavailable { reason, work })
                    .collect()));
            }
            BoundedResolution::Cancelled { work } => {
                return Ok(Err((0..count)
                    .map(|_| BoundedResolution::Cancelled { work })
                    .collect()));
            }
        };
        let mut results = Vec::with_capacity(count);
        let mut attempts = Vec::with_capacity(count);
        let mut completion = ResolutionCompletion::Complete;
        for locator in locators {
            let point_session = ResolutionSession::bounded_after_shared_work(
                budget,
                Some(cancellation),
                shared_work,
            );
            let point_cancellation = point_session.cancellation().unwrap_or(cancellation);
            let located = ready.lookup_locators_in_session(
                &persisted_lexical,
                locator,
                point_cancellation,
                &point_session,
            )?;
            let point_outcome = match located {
                LocatedSemantics::Missing => Ok(SelectedResolutionOperationOutcome::Native(
                    SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable),
                )),
                LocatedSemantics::Cancelled => Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                )),
                LocatedSemantics::Found(references) => rust_demand::RUST_DEMAND_INSTALLER
                    .run_point(
                        prepared,
                        NativeDemandPointRequest {
                            ready,
                            blueprint,
                            lexical: &observed_lexical,
                            paths: &persisted_lexical,
                            typed: &observed_typed,
                            cancellation: point_cancellation,
                            session: &point_session,
                            artifacts: None,
                        },
                        |operation, provider| {
                            let mut answers = Vec::with_capacity(references.len());
                            for reference in references {
                                if !point_session.scope_step() || point_cancellation.is_cancelled()
                                {
                                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                        cancelled_completion(),
                                    ));
                                }
                                let resolution = match operation
                                    .resolve_reference_by_demand(reference, provider)?
                                {
                                    FactDemandResolution::Ready(resolution) => *resolution,
                                    FactDemandResolution::Cancelled(completion) => {
                                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                            completion,
                                        ));
                                    }
                                };
                                if !point_session.observe_cancellation()
                                    || point_cancellation.is_cancelled()
                                {
                                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                        cancelled_completion(),
                                    ));
                                }
                                match assemble_rust_reference_answer(
                                    &RustReferenceAnswerContext {
                                        ready,
                                        mounts: SelectedMountTable::new(&ready.inventory),
                                        reference,
                                        locator,
                                        session: &point_session,
                                        cancellation: point_cancellation,
                                        access: RustDeclarationAccessKind::Caller,
                                    },
                                    operation,
                                    resolution,
                                    &mut |operation, reference| {
                                        operation.resolve_reference_by_demand(reference, provider)
                                    },
                                    &mut project_rust_reference_unit,
                                )? {
                                    SelectedResolutionOperationOutcome::Native(mut answer) => {
                                        decorate_rust_point_reference_answer(ready, &mut answer, point_cancellation, &point_session)?;
                                        answers.push(answer)
                                    }
                                    SelectedResolutionOperationOutcome::Unavailable(reason) => {
                                        return Ok(
                                            SelectedResolutionOperationOutcome::Unavailable(reason),
                                        );
                                    }
                                    SelectedResolutionOperationOutcome::Stale(reason) => {
                                        return Ok(SelectedResolutionOperationOutcome::Stale(
                                            ready.latch_stale(reason),
                                        ));
                                    }
                                    SelectedResolutionOperationOutcome::Cancelled(completion) => {
                                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                            completion,
                                        ));
                                    }
                                }
                            }
                            Ok(SelectedResolutionOperationOutcome::Native(
                                SelectedResolutionLocated::Found(answers),
                            ))
                        },
                    ),
            };
            let bounded = point_session.finish(point_outcome?);
            match bounded {
                BoundedResolution::Complete {
                    value: SelectedResolutionOperationOutcome::Native(attempt),
                    work,
                } => {
                    if let SelectedResolutionLocated::Found(answers) = &attempt {
                        completion = ResolutionCompletion::combine_all_with_poll(
                            std::iter::once(&completion)
                                .chain(answers.iter().map(|answer| answer.resolution.completion())),
                            &mut || cancellation.is_cancelled(),
                        )
                        .unwrap_or_else(cancelled_completion);
                    }
                    attempts.push(attempt);
                    results.push(BoundedResolution::Complete {
                        value: SelectedRustCallerReferenceOutcome::Operation(
                            SelectedResolutionOperationOutcome::Native(
                                SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable),
                            ),
                        ),
                        work,
                    });
                }
                BoundedResolution::Complete { value, work } => {
                    attempts.push(SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable));
                    results.push(BoundedResolution::Complete {
                        value: SelectedRustCallerReferenceOutcome::Operation(value),
                        work,
                    });
                }
                BoundedResolution::Exceeded { limit, work } => {
                    attempts.push(SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable));
                    results.push(BoundedResolution::Exceeded { limit, work });
                }
                BoundedResolution::Unavailable { reason, work } => {
                    attempts.push(SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable));
                    results.push(BoundedResolution::Unavailable { reason, work });
                }
                BoundedResolution::Cancelled { work } => {
                    attempts.push(SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable));
                    results.push(BoundedResolution::Cancelled { work });
                }
            }
        }
        note_rust_point_work("search_answers", setup_session);
        Ok(Ok((results, attempts, completion)))
    }

    #[doc(hidden)]
    pub fn references_to_selected_definition(
        self,
        context: SelectedResolutionContextSet,
        maximum_batch_size: usize,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        reverse_metrics: &mut FactReverseResolutionMetrics,
    ) -> Result<
        SelectedResolutionOperationOutcome<
            SelectedResolutionLocated<SelectedReferenceSearchAnswer>,
        >,
    > {
        self.references_to_selected_definition_root(
            context,
            maximum_batch_size,
            SelectedDefinitionRoot::Locator(locator),
            cancellation,
            context_metrics,
            reverse_metrics,
        )
    }

    #[doc(hidden)]
    pub fn references_to_rust_definition(
        self,
        context: SelectedResolutionContextSet,
        maximum_batch_size: usize,
        target: &CodeUnit,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        reverse_metrics: &mut FactReverseResolutionMetrics,
    ) -> Result<
        SelectedResolutionOperationOutcome<
            SelectedResolutionLocated<SelectedReferenceSearchAnswer>,
        >,
    > {
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(SelectedResolutionOperationOutcome::Stale(reason));
        }
        let definition = match self.locate_rust_definition(target, cancellation)? {
            SelectedRustDefinitionSemanticOutcome::Found(definition) => definition,
            SelectedRustDefinitionSemanticOutcome::Missing
            | SelectedRustDefinitionSemanticOutcome::Unavailable => {
                return Ok(SelectedResolutionOperationOutcome::Unavailable(
                    SelectedResolutionUnavailable::MissingDefinitionUnit {
            reason: crate::analyzer::store::resolution_selection::MissingDefinitionReason::UncertifiedDefinition,
                        storage_language: "rust".to_owned(),
                        persisted_relative_path: crate::path_utils::rel_path_string(
                            target.source(),
                        ),
                    },
                ));
            }
            SelectedRustDefinitionSemanticOutcome::Cancelled => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
        };
        self.references_to_selected_definition_root(
            context,
            maximum_batch_size,
            SelectedDefinitionRoot::RustSemantic {
                definition,
                target_path: crate::path_utils::rel_path_string(target.source()),
            },
            cancellation,
            context_metrics,
            reverse_metrics,
        )
    }

    fn references_to_selected_definition_root(
        self,
        context: SelectedResolutionContextSet,
        maximum_batch_size: usize,
        root: SelectedDefinitionRoot<'_>,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        reverse_metrics: &mut FactReverseResolutionMetrics,
    ) -> Result<
        SelectedResolutionOperationOutcome<
            SelectedResolutionLocated<SelectedReferenceSearchAnswer>,
        >,
    > {
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(SelectedResolutionOperationOutcome::Stale(reason));
        }
        let context = match self.prepare_context(context, cancellation, context_metrics)? {
            SelectedResolutionContextValidationOutcome::Ready(context) => context,
            SelectedResolutionContextValidationOutcome::Cancelled => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
        };
        if matches!(&root, SelectedDefinitionRoot::RustSemantic { .. })
            && !self.ensure_selected_rust_inputs(cancellation)?
        {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        let mut ready = self.ready;
        let attempt = {
            let persisted_lexical = ready.lexical_source();
            let persisted_typed = ready.typed_source();
            let observed_lexical = SeamProfiled::observing(&persisted_lexical);
            let observed_typed = SeamProfiled::observing(&persisted_typed);
            let blueprint = match ready.collect_blueprint(context, cancellation)? {
                ConcreteFactOperationBlueprintConstruction::Ready(blueprint) => blueprint,
                ConcreteFactOperationBlueprintConstruction::Cancelled {
                    cancellation_completion,
                    contextual_reverse_inventory_completion,
                } => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancellation_completion.combine(&contextual_reverse_inventory_completion),
                    ));
                }
            };
            if matches!(
                ready.register_context(&blueprint, cancellation)?,
                ContextRegistrationOutcome::Cancelled
            ) {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    blueprint
                        .contextual_reverse_inventory_completion()
                        .combine(&cancelled_completion()),
                ));
            }
            let located = match &root {
                SelectedDefinitionRoot::Locator(locator) => {
                    ready.lookup_locator(&persisted_lexical, locator, cancellation)?
                }
                SelectedDefinitionRoot::RustSemantic { definition, .. } => {
                    LocatedSemantic::Found(*definition)
                }
            };
            match located {
                LocatedSemantic::Found(definition) => {
                    let answer = match &root {
                        // These contexts already contain their selected root relations.
                        // Rust's demand closure derives additional crate routes and must
                        // not replace another language's published context authority.
                        SelectedDefinitionRoot::Locator(_) => blueprint.references_to(
                            &observed_lexical,
                            &persisted_lexical,
                            &observed_typed,
                            maximum_batch_size,
                            definition,
                            cancellation,
                            reverse_metrics,
                        )?,
                        SelectedDefinitionRoot::RustSemantic { .. } => ready
                            .with_rust_workspace_fact_operation(
                                &blueprint,
                                &observed_lexical,
                                &observed_typed,
                                cancellation,
                                |facts| {
                                    facts.references_to_with_metrics(
                                        maximum_batch_size,
                                        definition,
                                        blueprint.contextual_reverse_inventory_completion(),
                                        reverse_metrics,
                                    )
                                },
                            )?,
                    };
                    let Some(mut source_sites) = selected_reference_source_sites(
                        &observed_lexical,
                        SelectedMountTable::new(&ready.inventory),
                        ready.project.root(),
                        answer.references(),
                        cancellation,
                    )?
                    else {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            answer.completion().combine(&cancelled_completion()),
                        ));
                    };
                    let mut answer = answer;
                    if let SelectedDefinitionRoot::RustSemantic { target_path, .. } = &root {
                        let empty_placements = HashMap::default();
                        match project_rust_reference_owners(
                            &ready,
                            SelectedMountTable::new(&ready.inventory),
                            &mut source_sites,
                            &empty_placements,
                            cancellation,
                        )? {
                            SelectedRustReferenceOwnerProjection::Complete {
                                uncertified_sites,
                            } => {
                                if !uncertified_sites.is_empty() {
                                    answer = answer.with_extra_completion(
                                        &ResolutionCompletion::incomplete(
                                            uncertified_sites.into_iter().map(
                                                ResolutionIncompleteReason::UnsupportedSemantic,
                                            ),
                                        ),
                                    );
                                }
                            }
                            SelectedRustReferenceOwnerProjection::Unavailable(reason) => {
                                return Ok(SelectedResolutionOperationOutcome::Unavailable(
                                    SelectedResolutionUnavailable::MissingDefinitionUnit {
                                        reason,
                                        storage_language: "rust".to_owned(),
                                        persisted_relative_path: target_path.clone(),
                                    },
                                ));
                            }
                            SelectedRustReferenceOwnerProjection::Cancelled => {
                                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                    answer.completion().combine(&cancelled_completion()),
                                ));
                            }
                        }
                    }
                    SelectedResolutionLocated::Found(SelectedReferenceSearchAnswer {
                        answer,
                        source_sites,
                    })
                }
                LocatedSemantic::Missing => SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable),
                LocatedSemantic::Cancelled => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        blueprint
                            .contextual_reverse_inventory_completion()
                            .combine(&cancelled_completion()),
                    ));
                }
            }
        };
        let completion = match &attempt {
            SelectedResolutionLocated::Found(answer) => answer.completion().clone(),
            SelectedResolutionLocated::Missing(_) => ResolutionCompletion::Complete,
        };
        ready.finish(attempt, &completion, cancellation)
    }

    #[doc(hidden)]
    pub fn stage_selected_reference_batches<S>(
        self,
        context: SelectedResolutionContextSet,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        mut stager: S,
    ) -> Result<SelectedResolutionOperationOutcome<S::Published>>
    where
        S: SelectedResolutionBroadStager,
    {
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(SelectedResolutionOperationOutcome::Stale(reason));
        }
        let context = match self.prepare_context(context, cancellation, context_metrics)? {
            SelectedResolutionContextValidationOutcome::Ready(context) => context,
            SelectedResolutionContextValidationOutcome::Cancelled => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
        };
        let mut ready = self.ready;
        let summary = {
            let persisted_lexical = ready.lexical_source();
            let persisted_typed = ready.typed_source();
            let observed_lexical = SeamProfiled::observing(&persisted_lexical);
            let observed_typed = SeamProfiled::observing(&persisted_typed);
            let blueprint = match ready.collect_blueprint(context, cancellation)? {
                ConcreteFactOperationBlueprintConstruction::Ready(blueprint) => blueprint,
                ConcreteFactOperationBlueprintConstruction::Cancelled {
                    cancellation_completion,
                    ..
                } => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancellation_completion,
                    ));
                }
            };
            if matches!(
                ready.register_context(&blueprint, cancellation)?,
                ContextRegistrationOutcome::Cancelled
            ) {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            blueprint.stage_all_reference_batches(
                &observed_lexical,
                &persisted_lexical,
                &observed_typed,
                maximum_batch_size,
                cancellation,
                &mut |batch| stager.stage(batch),
            )?
        };
        let completion = summary
            .completion()
            .combine(summary.reference_enumeration_completion());
        match ready.finish(summary, &completion, cancellation)? {
            SelectedResolutionOperationOutcome::Native(summary) => {
                if cancellation.is_cancelled() {
                    Ok(SelectedResolutionOperationOutcome::Cancelled(
                        completion.combine(&cancelled_completion()),
                    ))
                } else {
                    Ok(SelectedResolutionOperationOutcome::Native(
                        stager.publish(summary)?,
                    ))
                }
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                Ok(SelectedResolutionOperationOutcome::Unavailable(reason))
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                Ok(SelectedResolutionOperationOutcome::Stale(reason))
            }
            SelectedResolutionOperationOutcome::Cancelled(completion) => {
                Ok(SelectedResolutionOperationOutcome::Cancelled(completion))
            }
        }
    }
}

impl SelectedResolutionOperation<'_, '_> {
    /// Resolve the positioned Type prefixes against an anchored-only selected
    /// context. Bare references are deliberately absent from this blueprint;
    /// only their native lexical prefix references are evaluated here.
    fn resolve_rust_prefixes_preliminary(
        &self,
        context: SelectedResolutionContextSet,
        halves: &[SelectedRootPathHalf],
        cancellation: &CancellationToken,
    ) -> Result<Option<RustPrefixResolutionBatch>> {
        let prefixes = halves
            .iter()
            .filter_map(rust_qualified_prefix)
            .collect::<Vec<_>>();
        if prefixes.is_empty() {
            return Ok(Some(Vec::new().into_boxed_slice()));
        }
        let Some(blueprint) = self.prepare_prefix_blueprint(context, cancellation)? else {
            return Ok(None);
        };
        let persisted_lexical = self.ready.lexical_source();
        let persisted_typed = self.ready.typed_source();
        let observed_lexical = SeamProfiled::observing(&persisted_lexical);
        let observed_typed = SeamProfiled::observing(&persisted_typed);
        let resolutions = resolve_rust_type_prefixes(
            &blueprint,
            &observed_lexical,
            &persisted_lexical,
            &observed_typed,
            &self.ready.context_identities,
            &prefixes,
            cancellation,
        )?;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        Ok(resolutions)
    }

    /// Prepare one query-owned native context for positioned prefix lookup.
    /// Language-specific callers classify the resulting declarations.
    fn prepare_prefix_blueprint(
        &self,
        context: SelectedResolutionContextSet,
        cancellation: &CancellationToken,
    ) -> Result<Option<SelectedFactOperationBlueprint>> {
        let context_metrics = SelectedResolutionContextMetrics;
        let context = match self.prepare_context(context, cancellation, &context_metrics)? {
            SelectedResolutionContextValidationOutcome::Ready(context) => context,
            SelectedResolutionContextValidationOutcome::Cancelled => return Ok(None),
        };
        let blueprint = match self.ready.collect_blueprint(context, cancellation)? {
            ConcreteFactOperationBlueprintConstruction::Ready(blueprint) => blueprint,
            ConcreteFactOperationBlueprintConstruction::Cancelled { .. } => return Ok(None),
        };
        if matches!(
            self.ready.register_context(&blueprint, cancellation)?,
            ContextRegistrationOutcome::Cancelled
        ) {
            return Ok(None);
        }
        Ok(Some(blueprint))
    }

    #[doc(hidden)]
    pub fn prepare_context(
        &self,
        context: SelectedResolutionContextSet,
        cancellation: &CancellationToken,
        metrics: &SelectedResolutionContextMetrics,
    ) -> Result<SelectedResolutionContextValidationOutcome> {
        metrics.assert_fresh();
        context.validate_exact_mounts(
            self.mount_table().mount_count(),
            &selected_mount_lookup(self.mount_table()),
            cancellation,
        )
    }

    fn prepare_context_in_session(
        &self,
        context: SelectedResolutionContextSet,
        cancellation: &CancellationToken,
        metrics: &SelectedResolutionContextMetrics,
        session: &ResolutionSession,
    ) -> Result<SelectedResolutionContextValidationOutcome> {
        metrics.assert_fresh();
        context.validate_exact_mounts_in_session(
            self.mount_table().mount_count(),
            &selected_mount_lookup(self.mount_table()),
            cancellation,
            session,
        )
    }
}

/// A complete projection may refer to a previously committed request-owned
/// cell. Its full derivation was validated before granting that authority.
struct SelectedContextCellProjection<T> {
    value: T,
    published: Option<crate::analyzer::resolution::SelectedContextPathToken>,
}

fn recheck_go_publication(
    memo: &RefCell<ExactReadMemo<(super::GoContextIdentity, i64), ()>>,
    publication: &super::GoContextIdentity,
    data_version: Option<i64>,
    check: impl FnOnce() -> Result<super::GoContextHeadStatus>,
) -> Result<super::GoContextHeadStatus> {
    let key = data_version.map(|version| (publication.clone(), version));
    if key
        .as_ref()
        .is_some_and(|key| memo.borrow().get(key).is_some())
    {
        return Ok(super::GoContextHeadStatus::Current);
    }
    let status = check()?;
    if status == super::GoContextHeadStatus::Current
        && let Some(key) = key
    {
        memo.borrow_mut().insert_bounded(key, ());
    }
    Ok(status)
}

impl ReadySelectedResolution<'_, '_> {
    /// Compile and publish one descriptor at a time. Request metadata remains
    /// separate from token-specific candidate authority and reverse evidence.
    fn publish_context_paths_with_compilers<R, P>(
        &self,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        root_compiler: impl FnMut(
            &SelectedContextIdentities,
            &crate::analyzer::resolution::SelectedRootBridgeDescriptor,
        ) -> Result<Option<SelectedContextCellProjection<R>>>,
        package_compiler: impl FnMut(
            &SelectedContextIdentities,
            &crate::analyzer::resolution::SelectedPackageBridgeDescriptor,
        ) -> Result<Option<SelectedContextCellProjection<P>>>,
    ) -> Result<crate::analyzer::resolution::SelectedContextPathPublicationOutcome>
    where
        R: std::borrow::Borrow<crate::analyzer::resolution::SelectedRootBridgeProjection>,
        P: std::borrow::Borrow<(
                CandidatePathIdentity,
                crate::analyzer::resolution::PartialPath,
            )>,
    {
        self.rust_forward_build_view()
            .publish_context_paths_with_compilers(
                context,
                cancellation,
                session,
                root_compiler,
                package_compiler,
            )
    }

    #[doc(hidden)]
    pub fn collect_blueprint(
        &self,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
    ) -> Result<ConcreteFactOperationBlueprintConstruction> {
        self.collect_blueprint_in_session(context, cancellation, &ResolutionSession::unbounded())
    }

    fn reverse_blueprint_in_session<L>(
        &self,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<reverse::ReverseBatch<SelectedFactOperationBlueprint, L>> {
        Ok(
            match self.collect_blueprint_in_session(context, cancellation, session)? {
                ConcreteFactOperationBlueprintConstruction::Ready(blueprint) => {
                    reverse::ReverseBatch::Ready(blueprint)
                }
                ConcreteFactOperationBlueprintConstruction::Cancelled {
                    cancellation_completion,
                    ..
                } => reverse::ReverseBatch::Cancelled {
                    stage: reverse::ReverseCancellationStage::Blueprint,
                    completion: cancellation_completion,
                },
            },
        )
    }

    #[doc(hidden)]
    pub fn collect_blueprint_in_session(
        &self,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<ConcreteFactOperationBlueprintConstruction> {
        self.rust_forward_build_view()
            .collect_blueprint_in_session(context, cancellation, session)
    }

    #[doc(hidden)]
    pub fn collect_blueprint_with_projection_memo(
        &self,
        context: SelectedResolutionContextInputs,
        memo: Option<&file_context::ContextBlueprintMemo>,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<ConcreteFactOperationBlueprintConstruction> {
        self.rust_forward_build_view()
            .collect_blueprint_with_projection_memo(context, memo, cancellation, session)
    }

    #[doc(hidden)]
    pub fn register_context(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        cancellation: &CancellationToken,
    ) -> Result<ContextRegistrationOutcome> {
        self.rust_forward_build_view()
            .register_context(blueprint, cancellation)
    }

    fn reverse_register_in_session<L>(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<reverse::ReverseBatch<(), L>> {
        Ok(self
            .register_context_in_session(blueprint, cancellation, session)?
            .into())
    }

    fn register_context_in_session(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<ContextRegistrationOutcome> {
        self.rust_forward_build_view()
            .register_context_in_session(blueprint, cancellation, session)
    }

    fn register_context_cells_in_session(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        cells: SelectedContextRegistrationCells<'_>,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<ContextRegistrationOutcome> {
        self.rust_forward_build_view()
            .register_context_cells_in_session(blueprint, cells, cancellation, session)
    }

    #[doc(hidden)]
    pub fn lookup_locator(
        &self,
        persisted: &SelectedResolutionLexicalSource<'_, '_>,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<LocatedSemantic> {
        match self.lookup_locators_in_session(
            persisted,
            locator,
            cancellation,
            &ResolutionSession::unbounded(),
        )? {
            LocatedSemantics::Found(mut semantics) => {
                if semantics.len() != 1 {
                    return Err(StoreError::new(format!(
                        "singular semantic operation requires one source site: {locator:?}, alternatives {semantics:?}"
                    )));
                }
                Ok(LocatedSemantic::Found(
                    semantics.pop().expect("one semantic"),
                ))
            }
            LocatedSemantics::Missing => Ok(LocatedSemantic::Missing),
            LocatedSemantics::Cancelled => Ok(LocatedSemantic::Cancelled),
        }
    }

    fn lookup_java_definition_locator(
        &self,
        persisted: &SelectedResolutionLexicalSource<'_, '_>,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<LocatedSemantic> {
        let sites = match persisted.lookup_semantic_sites(
            locator,
            cancellation,
            &ResolutionSession::unbounded(),
        )? {
            SelectedSemanticLookupOutcome::Found(sites) => sites,
            SelectedSemanticLookupOutcome::Missing => return Ok(LocatedSemantic::Missing),
            SelectedSemanticLookupOutcome::Cancelled => return Ok(LocatedSemantic::Cancelled),
        };
        if sites.len() == 1 {
            return Ok(LocatedSemantic::Found(sites[0].semantic()));
        }

        // A `new Type()` name has distinct source operations for its type and
        // constructor. Cursor definition lookup at the type token selects the
        // Type namespace; constructor applicability remains a separate query.
        let mut type_sites = sites
            .iter()
            .filter(|site| site.namespace() == ResolutionNamespace::Type);
        let Some(type_site) = type_sites.next() else {
            return Err(StoreError::new(format!(
                "singular Java definition lookup has no unique type operation: {locator:?}, alternatives {sites:?}"
            )));
        };
        if type_sites.next().is_some() {
            return Err(StoreError::new(format!(
                "singular Java definition lookup has multiple type operations: {locator:?}, alternatives {sites:?}"
            )));
        }
        Ok(LocatedSemantic::Found(type_site.semantic()))
    }

    fn reverse_locate_in_session<L>(
        &self,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<reverse::ReverseBatch<LocatedSemantics, L>> {
        Ok(
            match self.lookup_locators_in_session(
                &self.lexical_source(),
                locator,
                cancellation,
                session,
            )? {
                LocatedSemantics::Cancelled => {
                    reverse::ReverseBatch::cancelled(reverse::ReverseCancellationStage::Locator)
                }
                found => reverse::ReverseBatch::Ready(found),
            },
        )
    }

    fn lookup_locators_in_session(
        &self,
        persisted: &SelectedResolutionLexicalSource<'_, '_>,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<LocatedSemantics> {
        if !super::resolution_lexical::lookup_scope_step(session, cancellation)? {
            return Ok(LocatedSemantics::Cancelled);
        }
        Ok(
            match persisted.lookup_semantic_sites(locator, cancellation, session)? {
                SelectedSemanticLookupOutcome::Found(sites) => {
                    LocatedSemantics::Found(sites.into_iter().map(|site| site.semantic()).collect())
                }
                SelectedSemanticLookupOutcome::Missing => LocatedSemantics::Missing,
                SelectedSemanticLookupOutcome::Cancelled => LocatedSemantics::Cancelled,
            },
        )
    }

    fn lookup_locator_in_session(
        &self,
        persisted: &SelectedResolutionLexicalSource<'_, '_>,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<LocatedSemantic> {
        if !super::resolution_lexical::lookup_scope_step(session, cancellation)? {
            return Ok(LocatedSemantic::Cancelled);
        }
        self.lookup_locator(persisted, locator, cancellation)
    }

    #[doc(hidden)]
    pub fn finish<T>(
        &mut self,
        value: T,
        completion: &ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<T>> {
        self.finish_read(value, completion, cancellation)
    }

    fn finish_read<T>(
        &self,
        value: T,
        completion: &ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<T>> {
        if let Some(reason) = self.terminal_stale() {
            return Ok(SelectedResolutionOperationOutcome::Stale(reason));
        }
        let outcome = self.finish_inner(value, completion, cancellation)?;
        Ok(match outcome {
            SelectedResolutionOperationOutcome::Stale(reason) => {
                SelectedResolutionOperationOutcome::Stale(self.latch_stale(reason))
            }
            other => other,
        })
    }

    fn finish_inner<T>(
        &self,
        value: T,
        completion: &ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<T>> {
        if cancellation.is_cancelled()
            || completion.contains_reason(ResolutionIncompleteReason::Cancelled)
        {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                completion.combine(&cancelled_completion()),
            ));
        }
        let current_generation = self.project.analysis_generation();
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                completion.combine(&cancelled_completion()),
            ));
        }
        if current_generation != self.analysis_generation {
            return Ok(SelectedResolutionOperationOutcome::Stale(
                SelectedResolutionStale::TransientAnalysisGeneration {
                    expected: self.analysis_generation,
                    actual: current_generation,
                },
            ));
        }
        let publication_data_version = if self.go_publications.borrow().is_empty() {
            None
        } else {
            self.inventory.publication_data_version()?
        };
        for publication in self.go_publications.borrow().values() {
            let status = recheck_go_publication(
                &self.go_publication_rechecks,
                publication,
                publication_data_version,
                || self.store.go_context_head_status(publication, cancellation),
            )?;
            match status {
                super::GoContextHeadStatus::Current => {}
                super::GoContextHeadStatus::Withdrawn => {
                    return Ok(SelectedResolutionOperationOutcome::Stale(
                        SelectedResolutionStale::NativeContextPublication {
                            storage_language: "go".to_owned(),
                        },
                    ));
                }
                super::GoContextHeadStatus::Cancelled => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        completion.combine(&cancelled_completion()),
                    ));
                }
            }
        }
        let revalidation = self.inventory.revalidate(cancellation)?;
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                completion.combine(&cancelled_completion()),
            ));
        }
        match revalidation {
            SelectedResolutionRevalidationOutcome::Current => {}
            SelectedResolutionRevalidationOutcome::Cancelled => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    completion.combine(&cancelled_completion()),
                ));
            }
            SelectedResolutionRevalidationOutcome::Stale(reason) => {
                return Ok(SelectedResolutionOperationOutcome::Stale(reason));
            }
        }
        // A publisher may commit after the first data_version read but before
        // a memo hit. Mount-inventory revalidation can still find identical
        // mounts, so repeat the full publication check if that race occurred.
        if let Some(before) = publication_data_version
            && self.inventory.publication_data_version()? != Some(before)
        {
            for publication in self.go_publications.borrow().values() {
                match self
                    .store
                    .go_context_head_status(publication, cancellation)?
                {
                    super::GoContextHeadStatus::Current => {}
                    super::GoContextHeadStatus::Withdrawn => {
                        return Ok(SelectedResolutionOperationOutcome::Stale(
                            SelectedResolutionStale::NativeContextPublication {
                                storage_language: "go".to_owned(),
                            },
                        ));
                    }
                    super::GoContextHeadStatus::Cancelled => {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            completion.combine(&cancelled_completion()),
                        ));
                    }
                }
            }
        }
        let current_generation = self.project.analysis_generation();
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                completion.combine(&cancelled_completion()),
            ));
        }
        if current_generation != self.analysis_generation {
            return Ok(SelectedResolutionOperationOutcome::Stale(
                SelectedResolutionStale::TransientAnalysisGeneration {
                    expected: self.analysis_generation,
                    actual: current_generation,
                },
            ));
        }
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                completion.combine(&cancelled_completion()),
            ));
        }
        let overlay_digests = crate::hash::HashMap::default();
        match validate_content_mount_authority(&self.content_mounts, &overlay_digests, cancellation)
        {
            SelectedOverlayAuthorityValidation::Ready => {}
            SelectedOverlayAuthorityValidation::Unavailable(reason) => {
                return Ok(SelectedResolutionOperationOutcome::Unavailable(reason));
            }
            SelectedOverlayAuthorityValidation::Stale(reason) => {
                return Ok(SelectedResolutionOperationOutcome::Stale(reason));
            }
            SelectedOverlayAuthorityValidation::Cancelled => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    completion.combine(&cancelled_completion()),
                ));
            }
        }
        Ok(SelectedResolutionOperationOutcome::Native(value))
    }
}

fn validate_selected_content_mounts(
    inventory: &SelectedResolutionMountInventory<'_>,
    cancellation: &CancellationToken,
) -> Result<SelectedContentValidationOutcome> {
    // Every replacement must already be an ordinary published content mount.
    // Removal masks contribute no selected mount or alternate fact authority.
    for mask in inventory.overlay_masks()? {
        if cancellation.is_cancelled() {
            return Ok(SelectedContentValidationOutcome::Cancelled);
        }
        let content = inventory
            .mount_record_for_path(mask.storage_language(), mask.persisted_relative_path())?
            .is_some_and(|mount| mount.file_version_id().is_none());
        match mask.intent() {
            SelectedResolutionOverlayIntent::Replacement => {
                if !content {
                    return Ok(SelectedContentValidationOutcome::Unavailable(
                        SelectedResolutionUnavailable::MissingTransientReplacement {
                            storage_language: mask.storage_language().to_owned(),
                            persisted_relative_path: mask.persisted_relative_path().to_owned(),
                        },
                    ));
                }
                assert_eq!(mask.expected_transient_replacement_count(), 1);
            }
            SelectedResolutionOverlayIntent::Removal => {
                assert!(
                    !content,
                    "removal masks cannot own published replacement content"
                );
                assert_eq!(mask.expected_transient_replacement_count(), 0);
            }
        }
    }
    if cancellation.is_cancelled() {
        return Ok(SelectedContentValidationOutcome::Cancelled);
    }
    Ok(SelectedContentValidationOutcome::Ready)
}

pub(super) struct TransientRustContextRows {
    references: Vec<SelectedTypedRow<LoweredRustReferenceContext>>,
    declarations: Vec<SelectedTypedRow<LoweredRustDeclarationAuthority>>,
}

impl TransientRustContextRows {
    pub(super) fn into_parts(
        self,
    ) -> (
        Vec<SelectedTypedRow<LoweredRustReferenceContext>>,
        Vec<SelectedTypedRow<LoweredRustDeclarationAuthority>>,
    ) {
        (self.references, self.declarations)
    }
}

pub(super) fn lower_rust_context_rows(
    path: &str,
    reference_contexts: &BTreeMap<ResolutionSiteId, RustReferenceContextSource>,
    declaration_contexts: &BTreeMap<ResolutionSiteId, RustDeclarationContextSource>,
    native_declaration_sources: &[(ResolutionSiteId, SourceDeclarationId)],
    declaration_properties: &[RustDeclarationPropertyFact],
    final_lowered: &crate::analyzer::resolution::LoweredResolutionFactsWithIdentityCatalog,
    cancellation: &CancellationToken,
) -> Result<Option<TransientRustContextRows>> {
    let fragment = final_lowered.lexical().fragment();
    let mut rust_reference_context_rows = Vec::new();
    let mut rust_declaration_authority_rows = Vec::new();
    for site in final_lowered
        .lexical()
        .semantics()
        .iter()
        .filter(|site| site.role() == LoweredSemanticRole::Reference)
    {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let source = reference_contexts
            .get(&site.site())
            .cloned()
            .ok_or_else(|| {
                StoreError::corrupt(format!(
                    "transient Rust reference has no exact source context: site={}, semantic={:?}, path={:?}",
                    site.site(),
                    site.semantic(),
                    path,
                ))
            })?;
        rust_reference_context_rows.push(SelectedTypedRow::new(
            fragment,
            LoweredRustReferenceContext::new(
                site.semantic(),
                source.source_site(),
                source.source_occurrence(),
                source.module_context(),
                source.module_declaration(),
            )
            .with_cfg_condition(source.cfg_condition().clone()),
        ));
    }

    let mut bridges = BTreeMap::new();
    for &(source_site, declaration) in native_declaration_sources {
        if bridges.insert(source_site, declaration).is_some() {
            return Err(StoreError::corrupt(format!(
                "Rust source site {source_site} has duplicate native declaration bridges"
            )));
        }
    }
    let mut properties = HashMap::default();
    for property in declaration_properties {
        if properties
            .insert(property.declaration, property.visibility.clone())
            .is_some()
        {
            return Err(StoreError::corrupt(format!(
                "Rust declaration {} has duplicate property rows",
                property.declaration
            )));
        }
    }
    let authority_properties = bridges
        .into_iter()
        .map(|(site, declaration)| (site, (declaration, properties.get(&declaration).cloned())))
        .collect::<BTreeMap<_, _>>();
    for site in final_lowered
        .lexical()
        .semantics()
        .iter()
        .filter(|site| site.role() == LoweredSemanticRole::Definition)
    {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(context) = declaration_contexts.get(&site.site()) else {
            continue;
        };
        let (declaration, visibility) =
            authority_properties.get(&site.site()).ok_or_else(|| {
                StoreError::corrupt(format!(
                    "transient Rust item context lacks its canonical declaration bridge: site={}",
                    site.site()
                ))
            })?;
        if visibility.is_none() {
            return Err(StoreError::corrupt(format!(
                "transient Rust item context lacks its canonical visibility property: site={}, declaration={declaration}",
                site.site()
            )));
        }
        if context.declaration() != *declaration {
            return Err(StoreError::corrupt(format!(
                "transient Rust declaration context bridge disagrees with property bridge: site={}, context_declaration={}, property_declaration={}",
                site.site(),
                context.declaration(),
                declaration
            )));
        }
        rust_declaration_authority_rows.push(SelectedTypedRow::new(
            fragment,
            LoweredRustDeclarationAuthority::new(
                site.semantic(),
                site.site(),
                *declaration,
                visibility.clone(),
                context.module_context(),
                context.module_declaration(),
            )
            .with_cfg_condition(
                declaration_properties
                    .iter()
                    .find(|property| property.declaration == *declaration)
                    .expect("item declaration has properties")
                    .cfg_condition
                    .clone(),
            )
            .with_activation_reason(
                final_lowered
                    .lexical()
                    .gaps()
                    .iter()
                    .find(|gap| {
                        gap.site() == site.site()
                            && gap.origin()
                                == crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnprovenActivation,
                                )
                    })
                    .map(|gap| gap.reason_semantic()),
            ),
        ));
    }
    Ok(Some(TransientRustContextRows {
        references: rust_reference_context_rows,
        declarations: rust_declaration_authority_rows,
    }))
}

#[doc(hidden)]
pub fn selected_macro_capture_digest(
    invocation: brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId,
    input: &brokk_bifrost_core::analyzer::rust_facts::RustMacroTokenTree,
    arm: &brokk_bifrost_rust::macro_matcher::MacroArmMatch,
) -> [u8; 32] {
    let mut identity = CanonicalHasher::new(b"bifrost-selected-macro-capture:v1");
    identity.field("invocation", &invocation.get().to_le_bytes());
    identity.field("source", input.source.as_bytes());
    identity.field("start", &(input.start_byte as u64).to_le_bytes());
    identity.field("arm", &(arm.arm_index as u64).to_le_bytes());
    for binding in &arm.bindings {
        use brokk_bifrost_rust::macro_matcher::MacroIdentRole;
        identity.field("binding", binding.name.as_bytes());
        identity.field("fragment", binding.fragment.as_str().as_bytes());
        identity.field("start", &(binding.start_byte as u64).to_le_bytes());
        identity.field("end", &(binding.end_byte as u64).to_le_bytes());
        let role = match binding.ident_role {
            None => "none",
            Some(MacroIdentRole::Type) => "type",
            Some(MacroIdentRole::Value) => "value",
            Some(MacroIdentRole::Pattern) => "pattern",
            Some(MacroIdentRole::Declaration) => "declaration",
            Some(MacroIdentRole::Mixed) => "mixed",
            Some(MacroIdentRole::Unused) => "unused",
            Some(MacroIdentRole::Undetermined) => "undetermined",
        };
        identity.field("role", role.as_bytes());
        for position in &binding.repetition_path {
            identity.field("repeat", &(*position as u64).to_le_bytes());
        }
    }
    identity.finish()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod selected_sql_trace;

#[cfg(any(test, feature = "test-support"))]
#[path = "resolution_operation_tests.rs"]
#[doc(hidden)]
pub mod tests;

#[cfg(test)]
#[path = "resolution_operation_unit_summary_tests.rs"]
mod unit_summary_tests;

impl ReadySelectedResolution<'_, '_> {
    #[allow(clippy::too_many_arguments)]
    fn with_workspace_fact_operation<T>(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        lexical: &dyn BatchResolutionFragmentSource,
        typed: &dyn SelectedTypedFactSource,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<T> {
        let demand = RustDemandPreparation::new(Box::new([]));
        let paths = self.lexical_source();
        let prepared = PreparedForwardSource::new(self, &demand, lexical, &paths);
        let source = ClosedForwardSource::new(
            lexical,
            &paths,
            &self.rust_workspace_relations,
            session,
            crate::analyzer::resolution::CALLER_ENVIRONMENT,
        );
        let provider = DemandProvider::new(ForwardProvider::new(
            &prepared,
            &self.rust_workspace_relations,
            session,
            cancellation,
        ));
        blueprint.with_demand_operation(
            &source,
            &paths,
            lexical,
            typed,
            &crate::analyzer::resolution::fact_resolution::NOOP_LEXICAL_ANSWER_FINALIZER,
            provider,
            cancellation,
            session,
            run,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_workspace_forward_fact_operation<T>(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        lexical: &dyn BatchResolutionFragmentSource,
        typed: &dyn SelectedTypedFactSource,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<T> {
        self.with_workspace_fact_operation(blueprint, lexical, typed, cancellation, session, run)
    }

    #[doc(hidden)]
    pub fn with_rust_workspace_fact_operation<T>(
        &self,
        blueprint: &SelectedFactOperationBlueprint,
        lexical: &dyn BatchResolutionFragmentSource,
        typed: &dyn SelectedTypedFactSource,
        cancellation: &CancellationToken,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<T> {
        let session = ResolutionSession::unbounded();
        self.with_workspace_fact_operation(blueprint, lexical, typed, cancellation, &session, run)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn rust_crate_point_sql_pins() -> Vec<(&'static str, &'static str, usize)> {
    rust_crate_context::sql_pins()
        .into_iter()
        .chain(rust_demand::rows::sql_pins())
        .chain([
            (
                "rust_point_unresolved_trait_impl_files",
                super::RUST_UNRESOLVED_TRAIT_IMPL_FILES_SQL,
                2,
            ),
            (
                "rust_point_item_macro_decisions",
                super::RUST_ITEM_MACRO_DECISIONS_SQL,
                3,
            ),
            (
                "rust_point_selected_macro_item_unit",
                super::selected_macro_item_unit_sql_for_plan(),
                4,
            ),
            (
                "rust_point_summary_importing_files",
                super::rust_unit_summaries::IMPORTING_FILES_FOR_MEMBER_SQL,
                2,
            ),
        ])
        .collect()
}

pub(super) const RUST_GRAPH_DEFINITIONS_SQL: &str =
    "SELECT DISTINCT mount.mount_ordinal, site.semantic_key
 FROM selected_rust_unit_summaries AS units
 CROSS JOIN main.resolution_unit_summary_members AS members ON members.summary_id=units.summary_id
 CROSS JOIN temp.selected_unit_member_blobs AS member
  ON member.summary_id=members.summary_id AND member.member_ordinal=members.member_ordinal
 AND member.workspace_id=units.workspace_id AND member.lang=units.lang
 AND member.generation=units.generation AND member.revision=units.revision
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.blob_id=member.blob_id
 AND mount.persisted_relative_path=member.rel_path AND mount.storage_language='rust'
 CROSS JOIN main.resolution_semantic_sites AS site
  ON site.blob_id=member.blob_id AND site.semantic_role='definition'
 CROSS JOIN main.resolution_definition_unit_crosswalks AS unit
  ON unit.blob_id=site.blob_id AND unit.definition_semantic_key=site.semantic_key";

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod heap_pin;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use heap_pin::heap_pin_bytes;

#[doc(hidden)]
pub use brokk_bifrost_resolution::operation::{ConsumedJvmRootPresence, JvmRootPresenceReadHandle};

/// The store memo behind the engine's `RootPresenceReads` capability.
struct RootPresenceMemoReads(
    std::rc::Rc<RefCell<super::resolution_lexical::JvmRootPresenceReadMemo>>,
);

impl brokk_bifrost_resolution::operation::RootPresenceReads for RootPresenceMemoReads {
    fn consumed(&self) -> ConsumedJvmRootPresence {
        self.0.borrow().consumed()
    }
}

impl<'store, 'input> SelectedResolutionOperation<'store, 'input> {
    #[doc(hidden)]
    pub fn root_presence_read_handle(&self) -> JvmRootPresenceReadHandle {
        JvmRootPresenceReadHandle::new(std::rc::Rc::new(RootPresenceMemoReads(std::rc::Rc::clone(
            &self.ready.jvm_root_presence_memo,
        ))))
    }
    /// Root presence decisions actually consumed by this selected operation.
    #[doc(hidden)]
    pub fn consumed_root_presence(&self) -> ConsumedJvmRootPresence {
        self.ready.jvm_root_presence_memo.borrow().consumed()
    }

    /// Transfer consumed root decisions to an analyzer before this operation finishes.
    #[doc(hidden)]
    pub fn drain_consumed_root_presence(&self) -> ConsumedJvmRootPresence {
        self.ready.jvm_root_presence_memo.borrow_mut().drain()
    }

    #[doc(hidden)]
    pub fn ready(&self) -> &ReadySelectedResolution<'store, 'input> {
        &self.ready
    }
}

impl super::cache_budget::RetainedBytes for PreparedMacroIncludeOverlay {
    fn retained_bytes(&self) -> usize {
        let mut heap = super::cache_budget::RetainedHeap::allocated();
        heap.add(std::mem::size_of_val(self));
        heap.vec(&self.components);
        for component in &self.components {
            heap.vec(&component.scopes);
            heap.vec(&component.origins);
            for origin in &component.origins {
                heap.vec(&origin.paths);
                for path in &origin.paths {
                    path.path.charge_retained(&mut heap);
                }
                heap.vec(&origin.globs);
                for glob in &origin.globs {
                    let import = &glob.import;
                    heap.vec(&import.module_path);
                    for part in &import.module_path {
                        heap.add(heap.allocation_bytes(part.capacity()));
                    }
                    heap.add(
                        import
                            .bound_name
                            .as_ref()
                            .map_or(0, |value| heap.allocation_bytes(value.capacity())),
                    );
                    heap.add(
                        import
                            .imported_name
                            .as_ref()
                            .map_or(0, |value| heap.allocation_bytes(value.capacity())),
                    );
                    heap.add(heap.allocation_bytes(import.owner_module.capacity()));
                    if let brokk_bifrost_core::analyzer::rust_facts::RustVisibility::InPath(path) =
                        &import.visibility
                    {
                        heap.vec(path);
                        for part in path {
                            heap.add(heap.allocation_bytes(part.capacity()));
                        }
                    }
                    heap.add(import.cfg_condition.estimated_retained_bytes());
                    heap.add(glob.demand.owned_bytes());
                }
            }
        }
        heap.total()
    }
}

#[cfg(test)]
mod go_publication_recheck_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#9015: a publication between retained Go sites must force a full recheck")]
    fn publication_commit_invalidates_recheck_memo() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let writer = rusqlite::Connection::open(file.path()).unwrap();
        writer.execute_batch("PRAGMA journal_mode=WAL;
            CREATE TABLE workspace_revisions(workspace_id TEXT,lang TEXT,generation INTEGER,revision INTEGER,retiring INTEGER);
            INSERT INTO workspace_revisions VALUES('w','go',1,1,0);
            CREATE TABLE go_context_publications(selection_id INTEGER, context_id INTEGER, publication_digest BLOB, revision INTEGER, valid_from INTEGER, valid_until INTEGER, workspace_id TEXT, lang TEXT, generation INTEGER);
            CREATE TABLE go_package_instances(package_id INTEGER, context_id INTEGER);
            CREATE TABLE go_package_files(package_id INTEGER, rel_path TEXT);
            CREATE TABLE workspace_file_versions(workspace_id TEXT, lang TEXT, generation INTEGER, input_kind TEXT, rel_path TEXT, valid_from INTEGER, valid_until INTEGER);")
            .unwrap();
        let publication = crate::analyzer::store::GoContextIdentity {
            selection_id: 1,
            context_id: 2,
            publication_digest: [7; 32],
            revision: 1,
        };
        writer
            .execute(
                "INSERT INTO go_context_publications VALUES(1,2,?1,1,1,NULL,'w','go',1)",
                [publication.publication_digest.as_slice()],
            )
            .unwrap();
        let reader = rusqlite::Connection::open_with_flags(
            file.path(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let memo = RefCell::new(ExactReadMemo::default());
        let checks = std::cell::Cell::new(0);
        let cancellation = CancellationToken::new();
        let stamp =
            || super::super::resolution_selection::publication_data_version_on(&reader).unwrap();
        let check = || {
            checks.set(checks.get() + 1);
            crate::analyzer::store::go_package_context::go_context_status_on(
                &reader,
                &publication,
                &cancellation,
            )
        };
        let first_stamp = stamp();
        assert_eq!(
            recheck_go_publication(&memo, &publication, first_stamp, check).unwrap(),
            super::super::GoContextHeadStatus::Current
        );
        assert_eq!(
            recheck_go_publication(&memo, &publication, stamp(), check).unwrap(),
            super::super::GoContextHeadStatus::Current
        );
        assert_eq!(checks.get(), 1);

        reader.execute_batch("BEGIN DEFERRED").unwrap();
        assert_eq!(
            reader
                .query_row("SELECT COUNT(*) FROM go_context_publications", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
            1
        );
        assert_eq!(stamp(), None);
        writer
            .execute(
                "UPDATE go_context_publications SET valid_until=1 WHERE context_id=2",
                [],
            )
            .unwrap();
        // The reader still sees its old snapshot. Its Current result must
        // never be reused or inserted into the operation memo.
        assert_eq!(
            recheck_go_publication(&memo, &publication, stamp(), check).unwrap(),
            super::super::GoContextHeadStatus::Current
        );
        assert_eq!(checks.get(), 2);
        reader.execute_batch("ROLLBACK").unwrap();
        assert_ne!(stamp(), first_stamp);
        assert_eq!(
            recheck_go_publication(&memo, &publication, stamp(), check).unwrap(),
            super::super::GoContextHeadStatus::Withdrawn
        );
        assert_eq!(checks.get(), 3);
    }
}

#[cfg(test)]
mod macro_input_budget_tests {
    use super::*;
    use brokk_bifrost_core::retention_budget::RetainedBytes;

    fn rows(bytes: usize) -> AllocatedMacroInputRows {
        AllocatedMacroInputRows(vec![rust_facts::RustMacroInvocationInputSourceFact {
            invocation: brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId::new(1),
            macro_name: Some("m".to_owned()),
            cfg_condition: rust_facts::RustCfgCondition::Always,
            native_frontier: None,
            occurrences: vec![
                brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId::new(1),
            ],
            tree: rust_facts::RustMacroTokenTree {
                start_byte: 0,
                source: "x".repeat(bytes),
                tokens: vec![rust_facts::RustMacroInputToken {
                    parent: None,
                    syntax_kind: "token_tree".to_owned(),
                    start_byte: 0,
                    end_byte: bytes,
                }],
            },
        }])
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11281: operation macro inputs escaped owner accounting and stage cleanup"
    )]
    fn macro_inputs_are_private_and_clear_without_losing_held_accounting() {
        let budget = RetentionBudget::for_test_capacity(100_000);
        let inputs = SelectedMacroInputRows::new(&budget);
        let other = SelectedMacroInputRows::new(&budget);
        let held = inputs.0.insert("blob".to_owned(), rows(1024));
        assert!(matches!(held, BudgetedValue::Retained(_)));
        assert!(
            other.0.get(&"blob".to_owned()).is_none(),
            "operation namespaces are private"
        );
        inputs.clear();
        assert!(inputs.0.get(&"blob".to_owned()).is_none());
        assert!(
            budget.accounted_bytes() > 1024,
            "a consumer still holds the evicted token backing"
        );
        drop(held);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
        drop(inputs.0.insert("blob".to_owned(), rows(1024)));
        drop(inputs);
        budget.run_pending_tasks();
        assert_eq!(
            budget.accounted_bytes(),
            0,
            "operation drop invalidates private residents"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11281: decoded macro token strings had no eviction or oversized fallback"
    )]
    fn macro_inputs_evict_under_owner_pressure_and_return_oversized_values_uncached() {
        // One large row set fits; retaining the small set as well does not.
        let capacity = rows(8192).retained_bytes()
            + "second".to_owned().retained_bytes()
            + brokk_bifrost_core::retention_budget::ENTRY_OVERHEAD_BYTES
            + 1;
        let budget = RetentionBudget::for_test_capacity(capacity as u64);
        let inputs = SelectedMacroInputRows::new(&budget);
        drop(inputs.0.insert("first".to_owned(), rows(1024)));
        assert!(inputs.0.get(&"first".to_owned()).is_some());
        drop(inputs.0.insert("second".to_owned(), rows(8192)));
        assert!(
            inputs.0.get(&"first".to_owned()).is_none(),
            "owner pressure evicts the older token backing"
        );
        assert!(inputs.0.get(&"second".to_owned()).is_some());
        let tiny = RetentionBudget::for_test_capacity(512);
        let uncached = SelectedMacroInputRows::new(&tiny);
        let value = rows(8192);
        let actual = uncached.0.insert("blob".to_owned(), value.clone());
        assert!(matches!(actual, BudgetedValue::RequestOwned { .. }));
        assert_eq!(*actual, value, "admission refusal does not refuse the read");
        assert!(uncached.0.get(&"blob".to_owned()).is_none());
    }
}

#[cfg(test)]
mod cache_budget_tests {
    use super::*;
    use crate::analyzer::resolution::SharedNameId;
    use crate::analyzer::store::cache_budget::RetainedBytes;

    #[test]
    fn store_cache_consumers_evict_each_other_within_one_byte_budget() {
        let config = brokk_bifrost_core::analyzer::config::AnalyzerConfig {
            retention_budget_bytes: Some(4 * (256 * 1024)),
            ..Default::default()
        };
        let store = AnalyzerStore::open_ephemeral_with_config(
            &config,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                config.retention_budget_bytes(),
            ),
        )
        .unwrap();
        let cache = &store.cache_budget;
        let scopes =
            vec![
                (
                    BindingFragmentId::at_ordinal(0),
                    ResolutionScopeId::new(0),
                    BindingNodeId::universal_root()
                );
                200 * 1024
                    / std::mem::size_of::<(BindingFragmentId, ResolutionScopeId, BindingNodeId)>()
            ];
        let overlay = PreparedMacroIncludeOverlay {
            components: vec![PreparedMacroIncludeComponent {
                scopes,
                origins: Vec::new(),
            }],
            path_count: 0,
            binding_pair_count: 0,
        };
        assert!(overlay.retained_bytes() < 256 * 1024);
        let key = [255; 32];
        cache.insert_rust_macro_include_overlay(key, overlay);
        assert!(cache.weighted_bytes() > 200 * 1024);
        assert!(
            cache.rust_macro_include_overlay(&key).is_some(),
            "the overlay was retained before the competing consumer entered"
        );
        let overlay_weight = cache.weighted_bytes();
        let digests = (0..2000u64)
            .map(|number| {
                let mut digest = [0; 32];
                digest[..8].copy_from_slice(&number.to_le_bytes());
                digest
            })
            .collect::<Vec<_>>();
        for (index, &digest) in digests.iter().enumerate() {
            cache.insert_shared_name(digest, SharedNameId::interned(index as i64 + 1));
            if index == 0 {
                eprintln!(
                    "STORE_CACHE_WEIGHT shared entry={}",
                    cache.weighted_bytes() - overlay_weight
                );
            }
            // Give the arriving consumer real demand, so the overlay is the
            // least recently used entry when the budget evicts.
            for _ in 0..3 {
                if cache.shared_name(digest).is_none() {
                    break;
                }
            }
        }
        assert!(cache.weighted_bytes() <= config.retention_budget_bytes());
        let retained_names = digests
            .iter()
            .filter(|&&digest| cache.shared_name(digest).is_some())
            .count();
        assert!(
            retained_names > 200,
            "competing name admissions actually ran: {retained_names}"
        );
        assert!(
            cache.rust_macro_include_overlay(&key).is_none(),
            "shared-name admissions evict the earlier overlay"
        );
    }
}

impl SelectedResolutionOperation<'_, '_> {
    /// Project diagnostic operands through this operation's selected identities.
    #[doc(hidden)]
    pub fn diagnostic_definitions(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<native_units::SelectedDiagnosticIdentity>>> {
        native_units::diagnostic_definition_units(&self.ready, definitions, cancellation)
    }
}

#[cfg(test)]
mod partial_reverse_session_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use reverse::{
        ReverseBatch, ReverseCancellationStage, ReverseSessionEnd, ReverseSessionReport,
    };

    fn locator(site: u32) -> SelectedSemanticLocator {
        SelectedSemanticLocator::new(
            "fixture",
            "src/shared.rs",
            ResolutionSiteId::new(site),
            LoweredSemanticRole::Reference,
        )
    }

    /// Evaluate `sites` locators, each charging one round, and report the
    /// batch an evaluator returns when its charge is refused.
    fn run_sites(
        sites: u32,
        session: &ResolutionSession,
    ) -> Result<ReverseBatch<ReverseSessionEnd<(), ()>, ()>> {
        let mut reports = Vec::new();
        for site in 0..sites {
            if !session.round_step() {
                return Ok(ReverseBatch::Ready(ReverseSessionEnd::Stopped {
                    reports,
                    stop: ReverseBatch::cancelled(ReverseCancellationStage::Context),
                }));
            }
            reports.push(ReverseSessionReport::Found {
                locator: locator(site),
                meanings: Vec::new(),
            });
        }
        Ok(ReverseBatch::Ready(ReverseSessionEnd::Finished(reports)))
    }

    fn budget(rounds: usize) -> ReceiverAnalysisBudget {
        ReceiverAnalysisBudget {
            max_resolution_rounds: rounds,
            ..ReceiverAnalysisBudget::default()
        }
    }

    #[test]
    #[hardwon(
        "#13145: a session whose round budget ran out part-way discarded the sites it had finished"
    )]
    fn budget_stop_keeps_the_sites_finished_before_it() {
        let cancellation = CancellationToken::new();
        let partial = confirm_reverse_session_bounded_partial::<(), ()>(
            1,
            budget(3),
            &cancellation,
            |session, _| run_sites(5, session),
        )
        .unwrap();
        let PartialReverseSession::BudgetStopped { finished, limit } = partial.session else {
            panic!("five sites cannot fit a three-round budget");
        };
        assert_eq!(limit, ReceiverBudgetLimit::ResolutionRounds);
        assert_eq!(
            finished.len(),
            3,
            "the sites charged before the refusal finish"
        );
        assert!(
            !cancellation.is_cancelled(),
            "a budget stop is not the caller's cancellation"
        );
    }

    #[test]
    #[hardwon("#13145: the round budget did not grow with the number of sites in the batch")]
    fn round_budget_scales_with_the_site_count() {
        let cancellation = CancellationToken::new();
        let partial = confirm_reverse_session_bounded_partial::<(), ()>(
            5,
            budget(1),
            &cancellation,
            |session, _| run_sites(5, session),
        )
        .unwrap();
        assert!(
            matches!(
                partial.session,
                PartialReverseSession::Resolved(ReverseBatch::Ready(ref reports)) if reports.len() == 5
            ),
            "five sites keep five times the per-site round allowance"
        );
    }

    #[test]
    #[hardwon(
        "#18130: unavailable reverse sessions aborted instead of reporting an incomplete answer"
    )]
    fn unavailable_session_preserves_work_and_reason() {
        for (reason, store_failure) in [
            ("provider_rows_incomplete", false),
            ("native_store_error", true),
        ] {
            let partial = confirm_reverse_session_bounded_partial::<(), ()>(
                1,
                budget(100),
                &CancellationToken::new(),
                |session, _| {
                    assert!(session.round_step());
                    if store_failure {
                        session.mark_store_failure();
                    } else {
                        session.mark_unavailable(reason);
                    }
                    Ok(ReverseBatch::Ready(ReverseSessionEnd::Finished(Vec::new())))
                },
            )
            .unwrap();
            assert_eq!(partial.work.resolution_rounds, 1);
            assert!(matches!(partial.session,
                PartialReverseSession::Resolved(ReverseBatch::Unavailable(
                    SelectedResolutionUnavailable::CatalogInputUnavailable { reason: actual }
                )) if actual == reason));
        }
    }

    #[test]
    #[hardwon("#13145: a real cancellation must still cancel the whole reverse session")]
    fn a_real_cancellation_is_not_a_budget_stop() {
        let cancellation = CancellationToken::new();
        let partial = confirm_reverse_session_bounded_partial::<(), ()>(
            1,
            budget(100),
            &cancellation,
            |session, _| {
                let ended = run_sites(2, session)?;
                cancellation.cancel();
                Ok(match ended.into_stop() {
                    Ok(ReverseSessionEnd::Finished(reports)) => {
                        ReverseBatch::Ready(ReverseSessionEnd::Stopped {
                            reports,
                            stop: ReverseBatch::cancelled(ReverseCancellationStage::Context),
                        })
                    }
                    _ => unreachable!("two sites fit a hundred-round budget"),
                })
            },
        )
        .unwrap();
        assert!(matches!(partial.session, PartialReverseSession::Cancelled));
    }
}

#[cfg(all(feature = "test-support", target_os = "linux"))]
pub(super) fn allocation_test_macro_overlay() -> PreparedMacroIncludeOverlay {
    PreparedMacroIncludeOverlay {
        components: (0..4)
            .map(|_| PreparedMacroIncludeComponent {
                scopes: Vec::with_capacity(16),
                origins: Vec::with_capacity(8),
            })
            .collect(),
        path_count: 0,
        binding_pair_count: 0,
    }
}

#[cfg(all(feature = "test-support", target_os = "linux"))]
pub(super) fn allocation_test_selected_macro_inputs() -> AllocatedMacroInputRows {
    use brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId;
    AllocatedMacroInputRows(
        (0..12)
            .map(|i| rust_facts::RustMacroInvocationInputSourceFact {
                invocation: SourceOccurrenceId::new(i + 1),
                macro_name: Some(format!("selected_macro_{i}")),
                cfg_condition: rust_facts::RustCfgCondition::Atom("selected_feature".into()),
                native_frontier: None,
                occurrences: vec![SourceOccurrenceId::new(i + 1); 8],
                tree: rust_facts::RustMacroTokenTree {
                    start_byte: 0,
                    source: "x".repeat(128),
                    tokens: (0..4)
                        .map(|j| rust_facts::RustMacroInputToken {
                            parent: None,
                            syntax_kind: "identifier".into(),
                            start_byte: j,
                            end_byte: j + 1,
                        })
                        .collect(),
                },
            })
            .collect(),
    )
}

impl<'store: 'input, 'input> From<SelectedResolutionOperationOpenOutcome<'store, 'input>>
    for SelectedOperationOpenOutcome<'input>
{
    fn from(outcome: SelectedResolutionOperationOpenOutcome<'store, 'input>) -> Self {
        match outcome {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => Self::Ready(operation),
            SelectedResolutionOperationOpenOutcome::Unavailable(reason) => {
                Self::Unavailable(reason)
            }
            SelectedResolutionOperationOpenOutcome::Stale(reason) => Self::Stale(reason),
            SelectedResolutionOperationOpenOutcome::Cancelled => Self::Cancelled,
        }
    }
}

impl brokk_bifrost_resolution::language_support::PythonMutationQueryApi
    for PythonMutationQuery<'_, '_>
{
    fn implicit_inputs(
        &self,
        identities: &crate::analyzer::resolution::selected_context::SelectedContextIdentities,
        environment: i64,
        owner: crate::analyzer::resolution::SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<crate::analyzer::resolution::ImplicitBaseInputs>> {
        crate::analyzer::store::python_member_rows::implicit_inputs(
            identities,
            environment,
            owner,
            cancellation,
            self,
        )
    }
}

/// Solver-owned construction, erased only at the selected-operation API boundary.
#[allow(clippy::large_enum_variant)]
pub enum ConcreteFactOperationBlueprintConstruction {
    Ready(SelectedFactOperationBlueprint),
    Cancelled {
        cancellation_completion: ResolutionCompletion,
        contextual_reverse_inventory_completion: ResolutionCompletion,
    },
}

impl ConcreteFactOperationBlueprintConstruction {
    fn into_api(self) -> SelectedFactOperationBlueprintConstruction {
        use brokk_bifrost_resolution::resolution::snapshot_api::SelectedFactOperationBlueprintConstruction as Api;
        match self {
            Self::Ready(blueprint) => Api::Ready(std::sync::Arc::new(blueprint)),
            Self::Cancelled {
                cancellation_completion,
                contextual_reverse_inventory_completion,
            } => Api::Cancelled {
                cancellation_completion,
                contextual_reverse_inventory_completion,
            },
        }
    }
}

fn concrete_fact_blueprint(
    blueprint: &dyn brokk_bifrost_resolution::resolution::snapshot_api::SelectedFactResolutionBlueprintApi,
) -> Result<&SelectedFactOperationBlueprint> {
    blueprint
        .as_any()
        .downcast_ref::<SelectedFactOperationBlueprint>()
        .ok_or_else(|| StoreError::new("selected blueprint belongs to a different solver"))
}

#[cfg(test)]
mod blueprint_api_boundary_tests {
    use super::*;
    use brokk_bifrost_resolution::resolution::local_identity::ResolutionSemanticIdentity;
    use brokk_bifrost_resolution::resolution::snapshot_api::SelectedFactResolutionBlueprintApi;

    struct ForeignBlueprint;
    impl SelectedFactResolutionBlueprintApi for ForeignBlueprint {
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn context_token(&self) -> crate::analyzer::resolution::SelectedContextPathToken {
            unimplemented!()
        }
        fn boundary_nodes(&self) -> &[crate::analyzer::resolution::BindingNodeId] {
            unimplemented!()
        }
        fn context_owned_gap_identities(&self) -> &std::collections::BTreeSet<SemanticId> {
            unimplemented!()
        }
        fn context_owned_semantic_digest(&self, _: SemanticId) -> Result<[u8; 32]> {
            unimplemented!()
        }
        fn shared_semantic_identities(&self) -> &[ResolutionSemanticIdentity] {
            unimplemented!()
        }
        fn fragment_local_semantic_identities(
            &self,
        ) -> &[(BindingFragmentId, ResolutionSemanticIdentity)] {
            unimplemented!()
        }
        fn contextual_reverse_inventory_completion(&self) -> &ResolutionCompletion {
            unimplemented!()
        }
    }

    #[test]
    fn foreign_blueprint_returns_an_error_without_reading_metadata() {
        assert!(concrete_fact_blueprint(&ForeignBlueprint).is_err());
    }
}
