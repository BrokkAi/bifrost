//! Request-local interface families from selected Go facts, never pair rows.
use super::*;
use crate::analyzer::resolution::{GoInterfaceSatisfaction, GoMethodSatisfaction};
use crate::analyzer::store::resolution_operation::ConcreteFactOperationBlueprintConstruction;
use crate::analyzer::store::selected_read::queries::go::{
    GoContextHasSelectedTestFiles, GoFamilyDeclaration, GoFamilyIdentity, GoFamilyProductionMounts,
    MethodIdentityKey, MethodKey, ProductionMountsKey,
};
use rusqlite::params;

pub use brokk_bifrost_resolution::operation::go::GoFamilyInterface;

pub use brokk_bifrost_resolution::operation::go::GoMethodFamily;

impl SelectedResolutionOperation<'_, '_> {
    pub(crate) fn go_method_identity(
        &self,
        context_id: i64,
        method: SemanticId,
    ) -> Result<Option<(String, i64)>> {
        let Some(mount) = method.ordinal() else {
            return Ok(None);
        };
        let Some(key) = method.local_key() else {
            return Ok(None);
        };
        let identities =
            self.ready
                .recorded_read()
                .selection::<GoFamilyIdentity>(&MethodIdentityKey {
                    method: MethodKey { mount, key },
                    context: context_id,
                })?;
        Ok(match identities.as_slice() {
            [(name, package, true)] => Some((name.clone(), *package)),
            _ => None,
        })
    }

    pub(crate) fn go_method_declaration_name(
        &self,
        semantic: SemanticId,
    ) -> Result<Option<String>> {
        let (Some(mount), Some(key)) = (semantic.ordinal(), semantic.local_key()) else {
            return Ok(None);
        };
        let rows = self
            .ready
            .recorded_read()
            .selection::<GoFamilyDeclaration>(&MethodKey { mount, key })?;
        Ok(match rows.as_slice() {
            [(name, true)] => Some(name.clone()),
            _ => None,
        })
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(crate) fn go_method_family(
        &self,
        context_id: i64,
        target: &CodeUnit,
        semantic: SemanticId,
        include_tests: bool,
        cancellation: &CancellationToken,
    ) -> Result<GoMethodFamily> {
        if cancellation.is_cancelled() {
            return Err(StoreError::new("Go method family was cancelled"));
        }
        if !target.is_function() {
            return Ok(GoMethodFamily::default());
        }
        let declaration = match (semantic.ordinal(), semantic.local_key()) {
            (Some(mount), Some(key)) => self
                .ready
                .recorded_read()
                .selection::<GoFamilyDeclaration>(&MethodKey { mount, key })?,
            _ => Vec::new(),
        };
        if matches!(declaration.as_slice(), [(_, false)]) {
            return Ok(GoMethodFamily::default());
        }
        let identity = self.go_method_identity(context_id, semantic)?;
        let mut family_incomplete =
            !matches!(declaration.as_slice(), [(_, true)]) || identity.is_none();
        if family_incomplete {
            return Ok(GoMethodFamily {
                family_incomplete,
                include_tests,
                interfaces: Vec::new(),
            });
        }
        if include_tests {
            // Until multi-world Go test-package solving lands (#21396), any
            // selected test/xtest file or incomplete workspace ForTest variant
            // in the context leaves a production method's interface family open.
            family_incomplete |= self
                .ready
                .recorded_read()
                .selection::<GoContextHasSelectedTestFiles>(&context_id)?;
        }
        let connection = self.ready.inventory.connection();
        // A union/type-set term does not introduce a declared interface method.
        // Follow transparent one-child grammar wrappers, admitting only elements
        // that can promote an indexed method from another interface.
        // Keep the selected mount before packages and declarations: the package-first
        // plan repeats the file-scope declaration inventory for every package.
        let mut statement = connection.prepare_cached(&GO_INTERVAL_GO_METHOD_FAMILY_1_SQL)?;
        let mut interfaces = statement
            .query_map(params![context_id, target.identifier()], |row| {
                Ok((
                    SemanticId::local(row.get(0)?, row.get::<_, u32>(1)?),
                    row.get::<_, i64>(2)?,
                    format!(
                        "{}.{}.{}",
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        target.identifier()
                    ),
                    row.get::<_, bool>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(statement);
        // GoContextHasSelectedTestFiles has already recorded incompleteness when tests
        // are included, and GoFamilyIdentity recorded the Go scope dependency.
        // Filtering an empty interface inventory cannot change the result.
        if interfaces.is_empty() {
            return Ok(GoMethodFamily {
                family_incomplete,
                include_tests,
                interfaces: Vec::new(),
            });
        }
        let mut mounts: Vec<u32> = interfaces
            .iter()
            .filter_map(|interface| interface.0.ordinal())
            .collect();
        mounts.sort_unstable();
        mounts.dedup();
        let production_mounts = self
            .ready
            .recorded_read()
            .selection::<GoFamilyProductionMounts>(&ProductionMountsKey {
                context: context_id,
                mounts,
            })?
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        interfaces.retain(|interface| {
            interface
                .0
                .ordinal()
                .is_some_and(|ordinal| production_mounts.contains(&ordinal))
        });
        if interfaces.is_empty() {
            return Ok(GoMethodFamily {
                family_incomplete,
                include_tests,
                interfaces: Vec::new(),
            });
        }
        let path = crate::path_utils::rel_path_string(target.source());
        let source_role = self
            .go_source_role_for_mount(
                context_id,
                SelectedResolutionMountOrdinal::new(
                    semantic
                        .ordinal()
                        .expect("a selected Go method has a mount"),
                ),
                cancellation,
            )?
            .ok_or_else(|| StoreError::new("Go method family source role is unavailable"))?;
        let prepared = match self.go_file_import_context_with_role(
            context_id,
            &path,
            &source_role,
            cancellation,
        )? {
            GoPreparedImportContextOutcome::Ready(context) => *context,
            GoPreparedImportContextOutcome::Cancelled => {
                return Err(StoreError::new("Go method family was cancelled"));
            }
            GoPreparedImportContextOutcome::Unavailable => {
                return Err(StoreError::new(
                    "Go method family import context is unavailable",
                ));
            }
        };
        let context = match self.prepare_context(
            prepared.context,
            cancellation,
            &SelectedResolutionContextMetrics,
        )? {
            SelectedResolutionContextValidationOutcome::Ready(context) => context,
            SelectedResolutionContextValidationOutcome::Cancelled => {
                return Err(StoreError::new("Go method family was cancelled"));
            }
        };
        let blueprint = match self.ready.collect_blueprint(context, cancellation)? {
            ConcreteFactOperationBlueprintConstruction::Ready(blueprint) => blueprint,
            ConcreteFactOperationBlueprintConstruction::Cancelled { .. } => {
                return Err(StoreError::new("Go method family was cancelled"));
            }
        };
        if matches!(
            self.ready.register_context(&blueprint, cancellation)?,
            ContextRegistrationOutcome::Cancelled
        ) {
            return Err(StoreError::new("Go method family was cancelled"));
        }
        let lexical = self.ready.lexical_source();
        let typed = self.ready.typed_source();
        let observed_lexical = SeamProfiled::observing(&lexical);
        let observed_typed = SeamProfiled::observing(&typed);
        let lookup = crate::analyzer::resolution::ResolutionLookupSemanticRecipe::new(
            Language::Go,
            ResolutionNamespace::Callable,
            target.identifier(),
        )
        .semantic(&self.ready.shared_names());
        let owners = interfaces
            .iter()
            .map(|interface| interface.0)
            .collect::<Vec<_>>();
        let outcomes = self.with_go_forward_operation(
            GoForwardOperationContext {
                blueprint: &blueprint,
                demand: prepared.demand,
                caller_path: &path,
                lexical: &observed_lexical,
                typed: &observed_typed,
                cancellation,
                session: &ResolutionSession::unbounded(),
            },
            None,
            |operation| {
                operation.go_method_satisfaction(semantic, lookup, &owners, |method| {
                    self.go_method_identity(context_id, method)
                })
            },
        )?;
        let mut checked = Vec::new();
        for GoInterfaceSatisfaction {
            owner,
            methods,
            outcome,
            ..
        } in outcomes
        {
            if outcome == GoMethodSatisfaction::DoesNotSatisfy {
                continue;
            }
            for (_, package_id, name, declares_target) in
                interfaces.iter().filter(|interface| interface.0 == owner)
            {
                checked.push(GoFamilyInterface {
                    owner,
                    name: name.clone(),
                    package_id: *package_id,
                    methods: methods.clone(),
                    declares_target: *declares_target,
                    outcome: outcome.clone(),
                });
            }
        }
        let interfaces = checked;
        Ok(GoMethodFamily {
            interfaces,
            family_incomplete,
            include_tests,
        })
    }
}

pub(crate) static GO_INTERVAL_GO_METHOD_FAMILY_1_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"WITH RECURSIVE family_embeddings(blob_id,owner_type_id,type_id) AS (
               SELECT DISTINCT embedding.blob_id,embedding.owner_type_id,embedding.type_id
               FROM temp.selected_resolution_mounts AS selected
               JOIN main.source_go_embeddings AS embedding ON embedding.blob_id=selected.blob_id
               WHERE selected.semantic_language='go'
               UNION
               SELECT embedding.blob_id,embedding.owner_type_id,child.child_id
               FROM family_embeddings AS embedding
               JOIN main.source_go_types AS wrapper ON wrapper.blob_id=embedding.blob_id
                AND wrapper.type_id=embedding.type_id AND wrapper.kind IN (8,9,10)
               JOIN main.source_go_type_children AS child ON child.blob_id=wrapper.blob_id
                AND child.type_id=wrapper.type_id AND child.ordinal=0
               WHERE NOT EXISTS (SELECT 1 FROM main.source_go_type_children AS sibling
                 WHERE sibling.blob_id=wrapper.blob_id AND sibling.type_id=wrapper.type_id AND sibling.ordinal=1)
             )
             SELECT DISTINCT mount.mount_ordinal,definition.semantic_key,package.package_id,
                    package.tool_import_path,declaration.name,
                    EXISTS (SELECT 1 FROM main.source_go_callables AS method INDEXED BY source_go_callables_by_owner
                     WHERE method.blob_id=declaration.blob_id AND method.owner_type_id=declaration.type_id AND method.name=?2)
             FROM temp.selected_resolution_mounts AS mount
             CROSS JOIN ({}) AS file ON file.file_version_id=coalesce(mount.file_version_id,
               (SELECT placement.file_version_id FROM temp.selected_go_transient_placements AS placement
                WHERE placement.mount_ordinal=mount.mount_ordinal)) AND file.source_role<>'ignored'
             CROSS JOIN main.go_package_instances AS package ON package.package_id=file.package_id
              AND package.context_id=?1 AND package.for_test='' AND package.provider_kind='workspace'
             CROSS JOIN main.source_go_type_declarations AS declaration ON declaration.blob_id=mount.blob_id
             CROSS JOIN main.source_go_types AS ty ON ty.blob_id=declaration.blob_id
              AND ty.type_id=declaration.type_id AND ty.kind=13
             CROSS JOIN main.source_native_declaration_bridges AS bridge ON bridge.blob_id=declaration.blob_id
              AND bridge.declaration_id=declaration.declaration_id
             CROSS JOIN main.resolution_semantic_sites AS definition ON definition.blob_id=bridge.blob_id
              AND definition.source_site=bridge.source_site AND definition.semantic_role='definition'
             WHERE mount.semantic_language='go' AND declaration.file_scope=1
               AND (EXISTS (SELECT 1 FROM main.source_go_callables AS method INDEXED BY source_go_callables_by_owner
                    WHERE method.blob_id=declaration.blob_id AND method.owner_type_id=declaration.type_id AND method.name=?2)
                 OR EXISTS (SELECT 1 FROM family_embeddings AS embedding
                    JOIN main.source_go_types AS embedded ON embedded.blob_id=embedding.blob_id
                     AND embedded.type_id=embedding.type_id AND embedded.kind IN (0,7,13)
                    WHERE embedding.blob_id=declaration.blob_id AND embedding.owner_type_id=declaration.type_id))"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });
