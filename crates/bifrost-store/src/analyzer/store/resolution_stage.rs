//! Private SQL facts for the active stage and authority for the whole request.
//!
//! A stage borrows its selected inventory. Capsule bodies live in main-store
//! rows; their assigned projection lives in TEMP until stage cleanup. Complete
//! admission witnesses survive that cleanup and are checked at final release.

#[doc(hidden)]
pub mod allocation;
#[doc(hidden)]
pub mod closure;
#[doc(hidden)]
pub mod codec;
#[doc(hidden)]
pub mod context;
#[doc(hidden)]
pub mod coordinates;
#[doc(hidden)]
pub mod frontier_completion;
#[doc(hidden)]
pub mod generated;
#[doc(hidden)]
pub mod lexical;
#[doc(hidden)]
pub mod lexical_readers;
#[doc(hidden)]
pub mod projection;
mod rows;
#[doc(hidden)]
pub mod rust_context;
#[doc(hidden)]
pub mod typed;

// Stage families carry schema rules; the selection owns the occupancy memo.
macro_rules! stage_families {
    ($($variant:ident => $table:literal),* $(,)?) => {
        /// Fixed schema identifiers bound the occupancy memo independently of hosts.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub(in crate::analyzer::store) enum StageFamily {
            $($variant,)*
            Nodes,
            ClosedReasons,
        }

        impl StageFamily {
            pub(in crate::analyzer::store) const fn occupancy_sql(self) -> &'static str {
                match self {
                    $(Self::$variant => concat!(
                        "SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_stage_", $table,
                        "),EXISTS(SELECT 1 FROM temp.selected_resolution_stage_", $table,
                        " fact JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal)"
                    ),)*
                    Self::Nodes => NODE_OCCUPANCY_SQL,
                    Self::ClosedReasons => CLOSED_REASON_OCCUPANCY_SQL,
                }
            }
        }
    };
}

const NODE_OCCUPANCY_SQL: &str = "SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_stage_nodes),EXISTS(SELECT 1 FROM temp.selected_resolution_stage_nodes fact JOIN temp.selected_resolution_stage_node_owners owner ON owner.node=fact.node JOIN temp.selected_resolution_stage_producers producer ON producer.producer_id=owner.producer_id JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=producer.host_ordinal)";
const CLOSED_REASON_OCCUPANCY_SQL: &str = "SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_stage_closed_reasons),EXISTS(SELECT 1 FROM temp.selected_resolution_stage_closed_reasons fact JOIN temp.selected_resolution_stage_producers producer ON producer.producer_id=fact.producer_id JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=producer.host_ordinal)";

stage_families! {
    TypeFrontiers => "type_frontiers",
    TypeTransfers => "type_transfers",
    TypeProductions => "type_productions",
    BinaryOperations => "binary_operations",
    TypeComponents => "type_components",
    DeclaredTypeArguments => "declared_type_arguments",
    TypeArguments => "type_arguments",
    GenericTypeAliasParameters => "generic_type_alias_parameters",
    GenericFormals => "generic_formals",
    GenericFormalDefaults => "generic_formal_defaults",
    UnderlyingTypes => "underlying_types",
    IntrinsicSeeds => "intrinsic_seeds",
    IntrinsicSeedIdentities => "intrinsic_seed_identities",
    BindingProjections => "binding_projections",
    QualifiedRoutes => "qualified_routes",
    DeclarationTypes => "declaration_types",
    DeclarationVisibilities => "declaration_visibilities",
    MemberScopes => "member_scopes",
    MemberOwners => "member_owners",
    DeferredMemberOwners => "deferred_member_owners",
    ConstructionRequirements => "construction_requirements",
    Supertypes => "supertypes",
    DefinitionPropertyGaps => "definition_property_gaps",
    CallObligations => "call_obligations",
    CallableSignatures => "callable_signatures",
    Paths => "paths",
    SemanticCoordinates => "semantic_coordinates",
    NodeCoordinates => "node_coordinates",
    PackageReferences => "package_references",
    PackageMembers => "package_members",
    GoPackageImports => "go_package_imports",
    Semantics => "semantics",
    Declarations => "declarations",
    Gaps => "gaps",
    ReferenceContexts => "reference_contexts",
    Recipes => "recipes",
}

pub(super) fn completion_from_reasons(
    reasons: impl IntoIterator<Item = crate::analyzer::resolution::ResolutionIncompleteReason>,
) -> crate::analyzer::resolution::ResolutionCompletion {
    let reasons = reasons.into_iter().collect::<Vec<_>>();
    if reasons.is_empty() {
        crate::analyzer::resolution::ResolutionCompletion::Complete
    } else {
        crate::analyzer::resolution::ResolutionCompletion::incomplete(reasons)
    }
}

pub use brokk_bifrost_resolution::operation::rust::SelectedResolutionStageOutcome;
use rusqlite::types::Value;

use rusqlite::Connection;
use rusqlite::OptionalExtension;
use rusqlite::params;
use rusqlite::params_from_iter;

use std::sync::OnceLock;

#[cfg(any(test, feature = "test-support"))]
pub(super) const CAPSULE_MEMBERSHIP_QUERY: &str = projection::CAPSULE_MEMBERSHIP_SQL;

#[cfg(any(test, feature = "test-support"))]
pub(super) const TYPED_FRONTIER_QUERY: &str = typed::VISIT_TYPED_FRONTIER_PAGES_SQL;
#[cfg(any(test, feature = "test-support"))]
pub(super) const TYPED_OBSERVATION_QUERY: &str = typed::OBSERVATION_REFERENCE_SQL;
#[cfg(any(test, feature = "test-support"))]
pub(super) const TYPED_PROPERTY_GAP_REASON_QUERY: &str =
    typed::VISIT_DEFINITION_PROPERTY_GAP_PAGES_FOR_REASONS_SQL;

use super::Result;

use super::resolution::RESOLUTION_MANIFEST_COUNT_COLUMNS;

use super::resolution_publication::PublishedResolutionContent;
use super::resolution_publication::ResolutionContentInput;
use super::resolution_publication::ResolutionContentWitness;

use super::resolution_selection::SelectedResolutionMountInventory;
use super::resolution_selection::SelectedResolutionMountRecord;
use super::resolution_selection::SelectedResolutionRevalidationOutcome;
use super::resolution_selection::SelectedResolutionStale;
use super::resolution_selection::SelectedResolutionTempTransaction;
use super::resolution_selection::SelectedResolutionUnavailable;

use crate::CancellationToken;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn assert_partial_path_bodies_equal(
    actual: &crate::analyzer::resolution::PartialPath,
    expected: &crate::analyzer::resolution::PartialPath,
) {
    assert_eq!(
        actual
            .stack_effect_alpha_key_with_poll(&mut || false)
            .expect("uncancelled actual alpha key"),
        expected
            .stack_effect_alpha_key_with_poll(&mut || false)
            .expect("uncancelled expected alpha key"),
    );
    assert_eq!(actual.precedence(), expected.precedence());
    assert_eq!(actual.witness(), expected.witness());
    assert_eq!(actual.completion(), expected.completion());
}

pub(super) const STAGE_SCHEMA_SQL: &str = r#"
CREATE TEMP TABLE IF NOT EXISTS selected_resolution_admissions(
  admission_id INTEGER PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  storage_language TEXT NOT NULL,
  generation INTEGER NOT NULL CHECK(generation >= 0),
  revision INTEGER NOT NULL CHECK(revision > 0),
  blob_id INTEGER NOT NULL,
  blob_oid TEXT NOT NULL,
  manifest_digest BLOB NOT NULL CHECK(length(manifest_digest)=32),
  -- Ordinals follow RESOLUTION_MANIFEST_COUNT_COLUMNS, including zero families.
  manifest_counts BLOB NOT NULL CHECK(json_valid(manifest_counts,8)=1
    AND json_type(manifest_counts)='array'
    AND json_array_length(manifest_counts)={manifest_count}),
  producer_epoch TEXT NOT NULL,
  logical_rows INTEGER NOT NULL CHECK(logical_rows >= 0),
  payload_bytes INTEGER NOT NULL CHECK(payload_bytes >= 0),
  input_kind INTEGER NOT NULL CHECK(input_kind IN (0,1)),
  semantic_language TEXT,
  host_content_oid TEXT,
  invocation INTEGER,
  definition_content_oid TEXT,
  selected_declaration INTEGER,
  matched_arm_index INTEGER,
  derivation_digest BLOB,
  checkpoint_digest BLOB,
  host_module_scope INTEGER,
  parse_variant BLOB NOT NULL DEFAULT x'' CHECK(length(parse_variant) IN (0,32)),
  CHECK((input_kind=0 AND semantic_language IS NOT NULL
         AND host_content_oid IS NULL AND invocation IS NULL
         AND definition_content_oid IS NULL AND selected_declaration IS NULL
         AND matched_arm_index IS NULL AND derivation_digest IS NULL
         AND checkpoint_digest IS NULL AND host_module_scope IS NULL)
     OR (input_kind=1 AND semantic_language IS NULL
         AND host_content_oid IS NOT NULL AND invocation IS NOT NULL
         AND definition_content_oid IS NOT NULL AND selected_declaration IS NOT NULL
         AND matched_arm_index IS NOT NULL AND derivation_digest IS NOT NULL AND length(derivation_digest)=32
         AND checkpoint_digest IS NOT NULL AND length(checkpoint_digest)=32 AND host_module_scope IS NOT NULL)),
  UNIQUE(workspace_id,storage_language,generation,revision,blob_oid,parse_variant)
) STRICT;
CREATE INDEX IF NOT EXISTS temp.selected_resolution_admissions_invocation
 ON selected_resolution_admissions(workspace_id,storage_language,generation,revision,host_content_oid,invocation)
 WHERE input_kind=1;
CREATE TEMP TABLE IF NOT EXISTS selected_resolution_stage_producers(
  producer_id INTEGER PRIMARY KEY,
  host_ordinal INTEGER NOT NULL CHECK(host_ordinal >= 0),
  admission_id INTEGER REFERENCES selected_resolution_admissions(admission_id) ON DELETE CASCADE,
  bridge_identity BLOB,
  content_digest BLOB,
  CHECK((admission_id IS NOT NULL AND bridge_identity IS NULL AND content_digest IS NULL)
     OR (admission_id IS NULL AND bridge_identity IS NOT NULL AND length(bridge_identity)=32 AND content_digest IS NOT NULL AND length(content_digest)=32))
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS temp.selected_resolution_stage_capsule
  ON selected_resolution_stage_producers(host_ordinal,admission_id) WHERE admission_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS temp.selected_resolution_stage_bridge
  ON selected_resolution_stage_producers(host_ordinal,bridge_identity) WHERE bridge_identity IS NOT NULL;
"#;

pub(super) fn schema_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| {
        let sql = {
            format!(
                "{}{}{}",
                admission_schema_sql(),
                rows::schema_sql(),
                context::schema_sql()
            )
        };
        #[cfg(any(test, feature = "test-support"))]
        crate::analyzer::store::resolution_selection::note_selected_static_sql_capacity(
            5,
            sql.capacity(),
        );
        sql
    })
}

fn admission_schema_sql() -> String {
    STAGE_SCHEMA_SQL.replace(
        "{manifest_count}",
        &RESOLUTION_MANIFEST_COUNT_COLUMNS.len().to_string(),
    )
}

pub(super) fn generic_formals_schema_sql() -> &'static str {
    rows::generic_formals_schema_sql()
}

pub(super) fn generic_formal_defaults_schema_sql() -> &'static str {
    rows::generic_formal_defaults_schema_sql()
}

pub(super) const CLEAR_REQUEST_SQL: &str = "DELETE FROM temp.selected_resolution_stage_producers; DELETE FROM temp.selected_resolution_stage_nodes; DELETE FROM temp.selected_resolution_admissions; DELETE FROM temp.selected_resolution_contexts; DELETE FROM temp.selected_resolution_stage_allocation_counters;";

pub(crate) use generated::SelectedIncludeBindingPair;

enum StageCapability<'selection, 'store> {
    Generic,
    MacroFrontier(
        &'selection super::resolution_selection::MacroFrontierStagingCap<'selection, 'store>,
    ),
    DeriveHelper(
        &'selection super::resolution_selection::DeriveHelperClosureCap<'selection, 'store>,
    ),
}

/// A view, never an owner of a lexical or typed fact collection.
#[doc(hidden)]
pub struct SelectedResolutionStage<'selection, 'store> {
    selection: &'selection SelectedResolutionMountInventory<'store>,
    capability: StageCapability<'selection, 'store>,
}

/// Rolls back every stage producer, admission, context, and orphan stage node
/// inserted after [`Self::begin`] unless [`Self::commit`] is called.
///
/// Macro overlay preparation pauses and resumes the read snapshot while
/// publishing capsules to `main`, so a SQLite savepoint cannot span the whole
/// transition. Watermarking the monotonic producer and admission keys ensures
/// every non-`Ready` exit (`Cancelled`, `Stale`, `Unavailable`, error, or
/// unwind) leaves the SQLite stage and in-memory `prepared_files` sets in
/// agreement automatically in `Drop`.
pub(in crate::analyzer::store) struct StageTransitionGuard<'a, 'store> {
    selection: &'a SelectedResolutionMountInventory<'store>,
    producer_watermark: i64,
    admission_watermark: i64,
    context_watermark: i64,
    clear_allocation_counters_on_rollback: bool,
    committed: bool,
    terminal_stale: &'a std::cell::OnceCell<SelectedResolutionStale>,
}

impl<'a, 'store> StageTransitionGuard<'a, 'store> {
    /// Begin an append-only macro stage transition. On rollback, staged
    /// allocation counters are preserved so previously assigned coordinates
    /// cannot be reused with different identities on retry.
    pub(in crate::analyzer::store) fn begin(
        selection: &'a SelectedResolutionMountInventory<'store>,
        terminal_stale: &'a std::cell::OnceCell<SelectedResolutionStale>,
    ) -> Result<Self> {
        Self::begin_with_mode(selection, terminal_stale, false)
    }

    /// Begin a pristine retention-restore transition. On rollback, the
    /// allocation counters inserted by the rejected restore are cleared as
    /// well because no authority memo observed those restored rows.
    pub(in crate::analyzer::store) fn begin_restore(
        selection: &'a SelectedResolutionMountInventory<'store>,
        terminal_stale: &'a std::cell::OnceCell<SelectedResolutionStale>,
    ) -> Result<Self> {
        Self::begin_with_mode(selection, terminal_stale, true)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn begin_with_mode(
        selection: &'a SelectedResolutionMountInventory<'store>,
        terminal_stale: &'a std::cell::OnceCell<SelectedResolutionStale>,
        clear_allocation_counters_on_rollback: bool,
    ) -> Result<Self> {
        let connection = selection.connection();
        let producer_watermark: i64 = connection
            .prepare_cached(
                "SELECT COALESCE(MAX(producer_id), 0) FROM temp.selected_resolution_stage_producers",
            )?
            .query_row([], |row| row.get(0))?;
        let admission_watermark: i64 = connection
            .prepare_cached(
                "SELECT COALESCE(MAX(admission_id), 0) FROM temp.selected_resolution_admissions",
            )?
            .query_row([], |row| row.get(0))?;
        let context_watermark: i64 = connection
            .prepare_cached(
                "SELECT COALESCE(MAX(context_id), 0) FROM temp.selected_resolution_contexts",
            )?
            .query_row([], |row| row.get(0))?;
        Ok(Self {
            selection,
            producer_watermark,
            admission_watermark,
            context_watermark,
            clear_allocation_counters_on_rollback,
            committed: false,
            terminal_stale,
        })
    }

    pub(in crate::analyzer::store) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for StageTransitionGuard<'_, '_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let stage = SelectedResolutionStage::new(self.selection);
        if let Err(error) = stage.rollback_since(
            self.producer_watermark,
            self.admission_watermark,
            self.context_watermark,
            self.clear_allocation_counters_on_rollback,
        ) {
            self.selection.mark_rolled_back();
            let _ = self
                .terminal_stale
                .set(SelectedResolutionStale::MountInventoryChanged);
            eprintln!("analyzer store could not roll back a macro stage transition: {error}");
        } else if self.selection.stage_transaction_lost() {
            // An interrupted TEMP write inside an enclosing crate-stage read
            // transaction can roll back the whole SQLite stage transaction
            // (dropping earlier committed producers) even when compensating
            // deletes still succeed. Isolated TEMP savepoint cancellations
            // outside a stage transaction leave earlier admissions intact, so
            // retries remain available unless an enclosing stage transaction
            // was actually lost.
            let _ = self
                .terminal_stale
                .set(SelectedResolutionStale::MountInventoryChanged);
        }
    }
}

impl<'selection, 'store> SelectedResolutionStage<'selection, 'store> {
    #[doc(hidden)]
    pub fn new(selection: &'selection SelectedResolutionMountInventory<'store>) -> Self {
        Self {
            selection,
            capability: StageCapability::Generic,
        }
    }

    pub(super) fn for_macro_frontier(
        cap: &'selection super::resolution_selection::MacroFrontierStagingCap<'selection, 'store>,
    ) -> Self {
        Self {
            selection: cap.inventory(),
            capability: StageCapability::MacroFrontier(cap),
        }
    }

    pub(super) fn for_derive_helper(
        cap: &'selection super::resolution_selection::DeriveHelperClosureCap<'selection, 'store>,
    ) -> Self {
        Self {
            selection: cap.inventory(),
            capability: StageCapability::DeriveHelper(cap),
        }
    }

    fn with_temp_transaction<T>(
        &self,
        write: impl FnOnce(&rusqlite::Connection) -> Result<SelectedResolutionTempTransaction<T>>,
    ) -> Result<T> {
        match self.capability {
            StageCapability::Generic => self.selection.with_owned_temp_transaction(write),
            StageCapability::MacroFrontier(cap) => self
                .selection
                .with_macro_frontier_temp_transaction(cap, write),
            StageCapability::DeriveHelper(cap) => self
                .selection
                .with_derive_helper_temp_transaction(cap, write),
        }
    }

    fn note_content_commit(&self) {
        match self.capability {
            StageCapability::Generic => self.selection.note_stage_content_commit(),
            StageCapability::MacroFrontier(cap) => {
                self.selection
                    .note_stage_content_commit_for_macro_frontier(cap);
            }
            StageCapability::DeriveHelper(cap) => {
                self.selection
                    .note_stage_content_commit_for_derive_helper(cap);
            }
        }
    }

    fn rollback_since(
        &self,
        producer_watermark: i64,
        admission_watermark: i64,
        context_watermark: i64,
        clear_allocation_counters: bool,
    ) -> Result<()> {
        self.selection.note_stage_retraction();
        let changed = self.selection.with_owned_temp_transaction(|connection| {
            let before = connection.total_changes();
            let affected_nodes: Vec<i64> = connection
                .prepare_cached(
                    "SELECT DISTINCT node FROM temp.selected_resolution_stage_node_owners \
                     WHERE producer_id > ?1",
                )?
                .query_map([producer_watermark], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            connection
                .prepare_cached(
                    "DELETE FROM temp.selected_resolution_stage_producers WHERE producer_id > ?1",
                )?
                .execute([producer_watermark])?;
            connection
                .prepare_cached(
                    "DELETE FROM temp.selected_resolution_admissions WHERE admission_id > ?1",
                )?
                .execute([admission_watermark])?;
            if !affected_nodes.is_empty() {
                let mut delete_nodes = connection.prepare_cached(
                    "DELETE FROM temp.selected_resolution_stage_nodes \
                     WHERE node IN (SELECT value FROM json_each(?1)) \
                       AND NOT EXISTS ( \
                         SELECT 1 FROM temp.selected_resolution_stage_node_owners owner \
                         WHERE owner.node = selected_resolution_stage_nodes.node \
                       )",
                )?;
                for chunk in affected_nodes.chunks(4096) {
                    let nodes_json =
                        serde_json::to_string(chunk).expect("stage rollback node list");
                    delete_nodes.execute([nodes_json])?;
                }
            }
            connection
                .prepare_cached(
                    "DELETE FROM temp.selected_resolution_contexts WHERE context_id > ?1",
                )?
                .execute([context_watermark])?;
            if clear_allocation_counters && producer_watermark == 0 && admission_watermark == 0 {
                // Rejected pristine retention restore: no authority memo has
                // observed the restored coordinates, so clearing the counters
                // restores the exact pristine stage state.
                connection
                    .prepare_cached(
                        "DELETE FROM temp.selected_resolution_stage_allocation_counters",
                    )?
                    .execute([])?;
            }
            let deleted = connection
                .total_changes()
                .checked_sub(before)
                .expect("a stage rollback cannot lower SQLite total changes");
            Ok(SelectedResolutionTempTransaction::Commit(deleted != 0))
        })?;
        if changed {
            self.selection.note_stage_content_commit();
            self.selection
                .derive_helper_decisions()
                .borrow_mut()
                .clear();
        }
        self.selection
            .retain_published_context_tokens_at_most(context_watermark);
        Ok(())
    }

    #[doc(hidden)]
    pub fn clear_facts(&self) -> Result<()> {
        self.selection.note_stage_retraction();
        let changed = self.selection.with_owned_temp_transaction(|connection| {
            let before = connection.total_changes();
            let producers =
                connection.execute("DELETE FROM temp.selected_resolution_stage_producers", [])?;
            connection.execute("DELETE FROM temp.selected_resolution_stage_nodes", [])?;
            let deleted = connection
                .total_changes()
                .checked_sub(before)
                .expect("a stage clear cannot lower SQLite total changes");
            let content_changed = deleted
                .checked_sub(producers as u64)
                .expect("total changes include directly deleted producer rows")
                != 0;
            Ok(SelectedResolutionTempTransaction::Commit(content_changed))
        })?;
        if changed {
            self.selection.note_stage_content_commit();
        }
        self.selection
            .derive_helper_decisions()
            .borrow_mut()
            .clear();
        Ok(())
    }

    /// Commit the witness and its entire projection together. The callback is
    /// one capsule's row conversion, not an engine reader or retained service.
    pub(super) fn with_capsule_admission(
        &self,
        content: PublishedResolutionContent,
        host: &SelectedResolutionMountRecord,
        dense: crate::analyzer::resolution::LoweredResolutionFactsWithIdentityCatalog,
        cancellation: &CancellationToken,
        project: impl FnOnce(
            &Connection,
            i64,
            &crate::analyzer::resolution::LoweredResolutionFactsWithIdentityCatalog,
        ) -> Result<bool>,
    ) -> Result<SelectedResolutionStageOutcome> {
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionStageOutcome::Cancelled);
        }
        let (witness, membership) = content.into_parts();
        let owner = witness.owner();
        let host_agrees = owner.workspace_id.as_str() == host.workspace_id()
            && owner.lang == host.storage_language()
            && owner.generation.get() == host.generation()
            && owner.revision == host.revision()
            && matches!(witness.input(), ResolutionContentInput::Capsule { key, .. }
                if key.host_content_oid() == host.blob_oid());
        if !host_agrees {
            return Ok(SelectedResolutionStageOutcome::Unavailable(
                SelectedResolutionUnavailable::InteriorOwnershipMismatch {
                    storage_language: host.storage_language().to_owned(),
                    persisted_relative_path: host.persisted_relative_path().to_owned(),
                },
            ));
        }

        if !self
            .selection
            .shared_name_table()
            .admit_persisted_names(&membership, cancellation)
        {
            return Ok(SelectedResolutionStageOutcome::Cancelled);
        }
        drop(membership);
        self.selection.mark_stage_used();
        let mut content_changed = false;
        let outcome = self.with_temp_transaction(|connection| {
            let projected = super::resolution::with_resolution_read_progress_handler(
                connection, cancellation, |connection| {
            let Some(admission) = insert_admission(connection, &witness)? else {
                return Ok(SelectedResolutionTempTransaction::Rollback(SelectedResolutionStageOutcome::Unavailable(
                    SelectedResolutionUnavailable::InteriorOwnershipMismatch {
                        storage_language: host.storage_language().to_owned(),
                        persisted_relative_path: host.persisted_relative_path().to_owned(),
                    },
                )));
            };
            match validate_admission(connection, admission, cancellation)? {
                SelectedResolutionRevalidationOutcome::Cancelled => return Ok(SelectedResolutionTempTransaction::Rollback(SelectedResolutionStageOutcome::Cancelled)),
                SelectedResolutionRevalidationOutcome::Stale(reason) => {
                    // Do not commit the just-inserted witness on failed authority.
                    return Ok(SelectedResolutionTempTransaction::Rollback(SelectedResolutionStageOutcome::Stale(reason)));
                }
                SelectedResolutionRevalidationOutcome::Current => {}
            }
            let previous = connection.prepare_cached(
                "SELECT producer_id FROM temp.selected_resolution_stage_producers WHERE host_ordinal=?1 AND admission_id=?2"
            )?.query_row(params![host.ordinal().get(), admission], |row| row.get::<_, i64>(0)).optional()?;
            let runtime = match previous {
                Some(producer) => allocation::replay_catalog(self.selection, connection, producer, host.ordinal(), dense.identities(), cancellation)?,
                None => allocation::assign_catalog(self.selection, connection, host.ordinal(), dense.identities(), cancellation)?,
            };
            let Some(runtime) = runtime else {
                return Ok(SelectedResolutionTempTransaction::Rollback(SelectedResolutionStageOutcome::Cancelled));
            };
            let Some(assigned) = dense.retargeted(&runtime, cancellation) else {
                return Ok(SelectedResolutionTempTransaction::Rollback(SelectedResolutionStageOutcome::Cancelled));
            };
            drop(runtime);
            assert_eq!(assigned.lexical().fragment(), assigned.typed().fragment());
            assert_eq!(assigned.lexical().language(), assigned.typed().language());
            assert_eq!(assigned.typed().language(), host.semantic_language(), "staged facts retain their host's producer language");
            assert_eq!(assigned.lexical().fragment(), assigned.identities().fragment());
            assert_eq!(assigned.identities().fragment().ordinal(), host.ordinal().get());
            let Some(coordinates) = coordinates::PreparedStageCoordinates::new(assigned.identities(), &assigned.common().root_import_provenance, cancellation) else {
                return Ok(SelectedResolutionTempTransaction::Rollback(SelectedResolutionStageOutcome::Cancelled));
            };
            let Some(coordinates) = coordinates.with_package_metadata(&assigned.common().package_references, &assigned.common().package_members, cancellation) else {
                return Ok(SelectedResolutionTempTransaction::Rollback(SelectedResolutionStageOutcome::Cancelled));
            };
            let Some(coordinates) = coordinates.with_go_import_metadata(&assigned.common().go_package_imports, cancellation) else {
                return Ok(SelectedResolutionTempTransaction::Rollback(SelectedResolutionStageOutcome::Cancelled));
            };
            if let Some(producer) = previous {
                if !coordinates.agrees(connection, producer)? {
                    return Err(super::StoreError::new("repeated capsule admission changed its assigned identity catalog"));
                }
                return Ok(if cancellation.is_cancelled() {
                    SelectedResolutionTempTransaction::Rollback(SelectedResolutionStageOutcome::Cancelled)
                } else {
                    SelectedResolutionTempTransaction::Commit(SelectedResolutionStageOutcome::Ready)
                });
            }
            connection
                .prepare_cached(
                    "INSERT INTO temp.selected_resolution_stage_producers(host_ordinal,admission_id) VALUES(?1,?2)",
                )?
                .execute(params![host.ordinal().get(), admission])?;
            let producer = connection.last_insert_rowid();
            let content_before = connection.total_changes();
            coordinates.insert(connection, producer, host.ordinal())?;
            let ResolutionContentInput::Capsule { key, .. } = witness.input() else {
                unreachable!("capsule admission has an authenticated capsule witness");
            };
            closure::insert_capsule_closed_reasons(connection, producer, host, key.invocation)?;
            if !lexical::insert_capsule_source(
                connection,
                producer,
                host.ordinal(),
                host.blob_id(),
                key.invocation,
                witness.blob_id(),
                cancellation,
            )?
                || !project(connection, producer, &assigned)? || cancellation.is_cancelled() {
                return Ok(SelectedResolutionTempTransaction::Rollback(SelectedResolutionStageOutcome::Cancelled));
            }
            content_changed = connection.total_changes() != content_before;
            Ok(SelectedResolutionTempTransaction::Commit(SelectedResolutionStageOutcome::Ready))
                },
            );
            match projected {
                Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                    Ok(SelectedResolutionTempTransaction::Rollback(SelectedResolutionStageOutcome::Cancelled))
                }
                outcome => outcome,
            }
        })?;
        if content_changed && matches!(outcome, SelectedResolutionStageOutcome::Ready) {
            self.note_content_commit();
        }
        Ok(outcome)
    }
}

const WITNESS_COLUMNS: &str = "workspace_id,storage_language,generation,revision,blob_id,blob_oid,manifest_digest,producer_epoch,logical_rows,payload_bytes,input_kind,semantic_language,host_content_oid,invocation,definition_content_oid,selected_declaration,matched_arm_index,derivation_digest,checkpoint_digest,host_module_scope,parse_variant";

fn witness_cells(witness: &ResolutionContentWitness) -> Vec<Value> {
    let owner = witness.owner();
    let mut cells = vec![
        Value::Text(owner.workspace_id.as_str().to_owned()),
        Value::Text(owner.lang.clone()),
        Value::Integer(owner.generation.0),
        Value::Integer(owner.revision),
        Value::Integer(witness.blob_id()),
        Value::Text(witness.blob_oid().to_string()),
        Value::Blob(witness.manifest_digest().to_vec()),
        Value::Text(witness.producer_epoch().to_owned()),
        Value::Integer(
            i64::try_from(witness.logical_rows()).expect("manifest rows fit SQLite INTEGER"),
        ),
        Value::Integer(
            i64::try_from(witness.payload_bytes()).expect("manifest payload fits SQLite INTEGER"),
        ),
    ];
    match witness.input() {
        ResolutionContentInput::Parsed {
            key,
            semantic_language,
        } => {
            assert_eq!(key, &witness.key);
            cells.extend([
                Value::Integer(0),
                Value::Text(semantic_language.config_label().to_owned()),
            ]);
            cells.extend(std::iter::repeat_n(Value::Null, 8));
        }
        ResolutionContentInput::Capsule {
            key,
            checkpoint_digest,
            host_module_scope,
        } => {
            assert_eq!(key.producer_epoch(), witness.producer_epoch());
            cells.extend([
                Value::Integer(1),
                Value::Null,
                Value::Text(key.host_content_oid().to_string()),
                Value::Integer(i64::from(key.invocation.get())),
                Value::Text(key.definition_content_oid.to_string()),
                Value::Integer(i64::from(key.selected_declaration.get())),
                Value::Integer(
                    i64::try_from(key.matched_arm_index).expect("matched arm fits SQLite INTEGER"),
                ),
                Value::Blob(key.digest().to_vec()),
                Value::Blob(checkpoint_digest.to_vec()),
                Value::Integer(i64::from(host_module_scope.get())),
            ]);
        }
    }
    cells.push(Value::Blob(witness.key.variant.as_bytes().to_vec()));
    cells
}

/// A complete exact witness is idempotent. Same input with changed authority
/// is an ownership mismatch, never replacement. Counts include known empties.
fn insert_admission(
    connection: &Connection,
    witness: &ResolutionContentWitness,
) -> Result<Option<i64>> {
    let cells = witness_cells(witness);
    let sql = format!(
        "SELECT admission_id,{WITNESS_COLUMNS} FROM temp.selected_resolution_admissions WHERE workspace_id=?1 AND storage_language=?2 AND generation=?3 AND revision=?4 AND blob_oid=?5 AND parse_variant=?6"
    );
    let prior = connection
        .prepare_cached(&sql)?
        .query_row(
            params![cells[0], cells[1], cells[2], cells[3], cells[5], cells[20]],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    (0..cells.len())
                        .map(|index| row.get::<_, Value>(index + 1))
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                ))
            },
        )
        .optional()?;
    let counts = witness
        .manifest_counts()
        .values()
        .iter()
        .copied()
        .map(i64::try_from)
        .collect::<std::result::Result<Vec<_>, _>>();
    let Ok(counts) = counts else {
        return Ok(None);
    };
    assert_eq!(counts.len(), RESOLUTION_MANIFEST_COUNT_COLUMNS.len());
    let counts_json = serde_json::to_string(&counts).expect("scalar manifest counts serialize");
    if let Some((admission, previous)) = prior {
        if previous != cells {
            return Ok(None);
        }
        let agrees = admission_counts_match(connection, admission, &counts_json)?;
        return Ok(agrees.then_some(admission));
    }
    let placeholders = (1..=cells.len())
        .map(|index| format!("?{index}"))
        .collect::<Vec<_>>()
        .join(",");
    connection.execute(&format!("INSERT INTO temp.selected_resolution_admissions({WITNESS_COLUMNS},manifest_counts) VALUES({placeholders},jsonb(?22))"), params_from_iter(cells.into_iter().chain(std::iter::once(Value::Text(counts_json)))))?;
    let admission = connection.last_insert_rowid();
    Ok(Some(admission))
}

// Both arrays use RESOLUTION_MANIFEST_COUNT_COLUMNS order. Shape, length and
// element-type checks make each ordinal an exact family comparison. Keep the
// array read correlated to this admission: a view over all admissions can be
// materialized in full by the revalidation query (#14201).
pub(super) const ADMISSION_COUNTS_MATCH_SQL: &str = "SELECT json_valid(manifest_counts,8)=1 AND json_type(manifest_counts)='array' AND json_array_length(manifest_counts)=?3 AND NOT EXISTS(SELECT 1 FROM json_each(?2) expected LEFT JOIN json_each(manifest_counts) actual ON actual.key=expected.key WHERE actual.type IS NOT 'integer' OR actual.value < 0 OR actual.value IS NOT expected.value) FROM temp.selected_resolution_admissions WHERE admission_id=?1";

fn admission_counts_match(
    connection: &Connection,
    admission: i64,
    counts_json: &str,
) -> Result<bool> {
    Ok(connection.query_row(
        ADMISSION_COUNTS_MATCH_SQL,
        params![
            admission,
            counts_json,
            RESOLUTION_MANIFEST_COUNT_COLUMNS.len()
        ],
        |row| row.get(0),
    )?)
}

/// One request-wide query validates earlier stages as well as the active one.
/// The query scans only request admissions; all durable joins use their keys.
pub(super) fn validate_admissions(
    connection: &Connection,
    cancellation: &CancellationToken,
) -> Result<SelectedResolutionRevalidationOutcome> {
    validate_admission_rows(connection, admission_validation_sql(), &[], cancellation)
}

fn validate_admission(
    connection: &Connection,
    admission: i64,
    cancellation: &CancellationToken,
) -> Result<SelectedResolutionRevalidationOutcome> {
    let parameters: [&dyn rusqlite::ToSql; 1] = [&admission];
    validate_admission_rows(
        connection,
        single_admission_validation_sql(),
        &parameters,
        cancellation,
    )
}

pub(super) fn single_admission_validation_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| {
        let sql = format!("WITH requested_admissions AS (SELECT * FROM temp.selected_resolution_admissions WHERE admission_id=?1) {}", admission_validation_body());
        #[cfg(any(test, feature = "test-support"))]
        crate::analyzer::store::resolution_selection::note_selected_static_sql_capacity(6, sql.capacity());
        sql
    })
}

fn validate_admission_rows(
    connection: &Connection,
    sql: &str,
    parameters: &[&dyn rusqlite::ToSql],
    cancellation: &CancellationToken,
) -> Result<SelectedResolutionRevalidationOutcome> {
    if cancellation.is_cancelled() {
        return Ok(SelectedResolutionRevalidationOutcome::Cancelled);
    }
    super::resolution::with_resolution_read_progress_handler(
        connection,
        cancellation,
        |connection| {
            let mut statement = connection.prepare_cached(sql)?;
            let mut rows = statement.query(parameters)?;
            validation_outcome(&mut rows, cancellation)
        },
    )
    .or_else(|error| {
        if error.is_sqlite_interrupted() && cancellation.is_cancelled() {
            Ok(SelectedResolutionRevalidationOutcome::Cancelled)
        } else {
            Err(error)
        }
    })
}

fn validation_outcome(
    rows: &mut rusqlite::Rows<'_>,
    cancellation: &CancellationToken,
) -> Result<SelectedResolutionRevalidationOutcome> {
    let Some(row) = rows.next()? else {
        return Ok(if cancellation.is_cancelled() {
            SelectedResolutionRevalidationOutcome::Cancelled
        } else {
            SelectedResolutionRevalidationOutcome::Current
        });
    };
    if cancellation.is_cancelled() {
        return Ok(SelectedResolutionRevalidationOutcome::Cancelled);
    }
    let language: String = row.get(0)?;
    let kind: i64 = row.get(1)?;
    Ok(SelectedResolutionRevalidationOutcome::Stale(match kind {
        1 => SelectedResolutionStale::AnalysisGeneration {
            storage_language: language,
        },
        2 => SelectedResolutionStale::ProducerEpoch {
            storage_language: language,
        },
        3 => SelectedResolutionStale::WorkspaceRevision {
            storage_language: language,
        },
        4 => SelectedResolutionStale::MountInventoryChanged,
        _ => unreachable!("validation emits one of four stale kinds"),
    }))
}

pub(super) fn admission_validation_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| {
        let sql = {
        format!(
            "WITH requested_admissions AS (SELECT * FROM temp.selected_resolution_admissions) {}",
            admission_validation_body()
        )
    };
        #[cfg(any(test, feature = "test-support"))]
        crate::analyzer::store::resolution_selection::note_selected_static_sql_capacity(7, sql.capacity());
        sql
    })
}

fn admission_validation_body() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| {
        let sql = {
        let counts = RESOLUTION_MANIFEST_COUNT_COLUMNS.iter().map(|column| format!("manifest.{column}")).collect::<Vec<_>>().join(",");
        format!(r#"
SELECT admission.storage_language,
 CASE WHEN COALESCE(epoch.generation,0) IS NOT admission.generation THEN 1
      WHEN producer.producer_epoch IS NOT admission.producer_epoch THEN 2
      WHEN revision.revision IS NULL THEN 3 ELSE 4 END
FROM requested_admissions admission
LEFT JOIN main.analysis_epochs epoch ON epoch.lang=admission.storage_language
LEFT JOIN main.resolution_producer_epochs producer ON producer.lang=admission.storage_language
LEFT JOIN main.workspace_revisions revision
 ON revision.workspace_id=admission.workspace_id AND revision.lang=admission.storage_language
 AND revision.generation=admission.generation AND revision.revision=admission.revision
LEFT JOIN main.workspace_resolution_content_roots root
 ON root.workspace_id=admission.workspace_id AND root.lang=admission.storage_language
 AND root.generation=admission.generation AND root.revision=admission.revision AND root.blob_id=admission.blob_id
LEFT JOIN main.blobs blob ON blob.id=admission.blob_id
LEFT JOIN main.resolution_fragment_interiors manifest ON manifest.blob_id=admission.blob_id
LEFT JOIN main.resolution_capsule_inputs capsule ON capsule.blob_id=admission.blob_id
WHERE COALESCE(epoch.generation,0) IS NOT admission.generation
 OR producer.producer_epoch IS NOT admission.producer_epoch
 OR revision.revision IS NULL OR root.blob_id IS NULL
 OR blob.blob_oid IS NOT admission.blob_oid OR blob.lang IS NOT admission.storage_language
 OR blob.parse_variant IS NOT admission.parse_variant
 OR blob.generation IS NOT admission.generation OR manifest.publication_state IS NOT 'complete'
 OR manifest.producer_epoch IS NOT admission.producer_epoch
 OR manifest.interior_digest IS NOT admission.manifest_digest
 OR manifest.logical_rows IS NOT admission.logical_rows OR manifest.payload_bytes IS NOT admission.payload_bytes
 OR (admission.input_kind=0 AND manifest.semantic_language IS NOT admission.semantic_language)
 OR (admission.input_kind=1 AND (
      capsule.host_content_oid IS NOT admission.host_content_oid OR capsule.invocation IS NOT admission.invocation
   OR capsule.definition_content_oid IS NOT admission.definition_content_oid OR capsule.selected_declaration IS NOT admission.selected_declaration
   OR capsule.matched_arm_index IS NOT admission.matched_arm_index OR capsule.producer_epoch IS NOT admission.producer_epoch
   OR capsule.derivation_digest IS NOT admission.derivation_digest OR capsule.checkpoint_digest IS NOT admission.checkpoint_digest
   OR capsule.host_module_scope IS NOT admission.host_module_scope))
 OR json_valid(admission.manifest_counts,8) IS NOT 1
 OR json_type(admission.manifest_counts) IS NOT 'array'
 OR json_array_length(admission.manifest_counts) IS NOT {count}
 OR EXISTS(SELECT 1 FROM json_each(json_array({counts})) actual
 LEFT JOIN json_each(admission.manifest_counts) expected ON expected.key=actual.key
 WHERE expected.type IS NOT 'integer' OR expected.value < 0
    OR expected.value IS NOT actual.value)
LIMIT 1
"#, count=RESOLUTION_MANIFEST_COUNT_COLUMNS.len())
    };
        #[cfg(any(test, feature = "test-support"))]
        crate::analyzer::store::resolution_selection::note_selected_static_sql_capacity(8, sql.capacity());
        sql
    })
}

#[cfg(test)]
mod admission_count_tests {
    use super::super::planner_statistics::pinned_plans::{pinned, plan_rows};
    use super::*;
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use brokk_bifrost_test_macros::hardwon;

    fn fixture(admissions: i64) -> (Connection, Vec<i64>) {
        let connection = Connection::open_in_memory().unwrap();
        let columns = RESOLUTION_MANIFEST_COUNT_COLUMNS.join(",");
        let definitions = RESOLUTION_MANIFEST_COUNT_COLUMNS
            .iter()
            .map(|name| format!("{name} INTEGER NOT NULL"))
            .collect::<Vec<_>>()
            .join(",");
        // Preserve the production join keys; unindexed fixture tables would
        // confound admission-array work with unrelated full-table joins.
        connection.execute_batch(&format!(
            "CREATE TABLE analysis_epochs(lang TEXT PRIMARY KEY,generation INTEGER) WITHOUT ROWID;
             CREATE TABLE resolution_producer_epochs(lang TEXT PRIMARY KEY,producer_epoch TEXT) WITHOUT ROWID;
             CREATE TABLE workspace_revisions(workspace_id TEXT,lang TEXT,generation INTEGER,revision INTEGER,PRIMARY KEY(workspace_id,lang,generation,revision)) WITHOUT ROWID;
             CREATE TABLE workspace_resolution_content_roots(workspace_id TEXT,lang TEXT,generation INTEGER,revision INTEGER,blob_id INTEGER,PRIMARY KEY(workspace_id,lang,generation,revision,blob_id)) WITHOUT ROWID;
             CREATE TABLE blobs(id INTEGER PRIMARY KEY,blob_oid TEXT,lang TEXT,parse_variant BLOB,generation INTEGER);
             CREATE TABLE resolution_fragment_interiors(blob_id INTEGER PRIMARY KEY,publication_state TEXT,producer_epoch TEXT,interior_digest BLOB,logical_rows INTEGER,payload_bytes INTEGER,semantic_language TEXT,{definitions});
             CREATE TABLE resolution_capsule_inputs(blob_id INTEGER PRIMARY KEY,host_content_oid TEXT,invocation INTEGER,definition_content_oid TEXT,selected_declaration INTEGER,matched_arm_index INTEGER,producer_epoch TEXT,derivation_digest BLOB,checkpoint_digest BLOB,host_module_scope INTEGER);
             INSERT INTO analysis_epochs VALUES('rust',1);
             INSERT INTO resolution_producer_epochs VALUES('rust','e');
             INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES('w','rust',1,1);
             CREATE TEMP TABLE old_counts(admission_id INTEGER,family INTEGER,family_name TEXT,count INTEGER);
             {}",
            admission_schema_sql()
        )).unwrap();
        // Distinct ordinals detect reorder/duplicate mistakes, including zero
        // and the largest SQLite integer without a floating-point conversion.
        let mut counts = (0..RESOLUTION_MANIFEST_COUNT_COLUMNS.len() as i64).collect::<Vec<_>>();
        *counts.last_mut().unwrap() = i64::MAX;
        let packed = serde_json::to_string(&counts).unwrap();
        let values = counts
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        for id in 1..=admissions {
            connection
                .execute(
                    "INSERT INTO workspace_resolution_content_roots VALUES('w','rust',1,1,?1)",
                    [id],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO blobs VALUES(?1,?2,'rust',x'',1)",
                    params![id, format!("oid{id}")],
                )
                .unwrap();
            connection.execute(&format!("INSERT INTO resolution_fragment_interiors(blob_id,publication_state,producer_epoch,interior_digest,logical_rows,payload_bytes,semantic_language,{columns}) VALUES(?1,'complete','e',zeroblob(32),0,0,'rust',{values})"), [id]).unwrap();
            connection.execute("INSERT INTO temp.selected_resolution_admissions(admission_id,workspace_id,storage_language,generation,revision,blob_id,blob_oid,manifest_digest,manifest_counts,producer_epoch,logical_rows,payload_bytes,input_kind,semantic_language) VALUES(?1,'w','rust',1,1,?1,?2,zeroblob(32),jsonb(?3),'e',0,0,0,'rust')", params![id, format!("oid{id}"), packed]).unwrap();
        }
        (connection, counts)
    }

    #[test]
    #[hardwon(
        "#14201: local count comparisons must retain malformed and reordered admission refusals"
    )]
    fn packed_counts_preserve_admission_validation_and_refuse_malformed_values() {
        for state in PlannerStatisticsState::BOTH {
            let (connection, counts) = fixture(1);
            state.install(&connection);
            let packed = serde_json::to_string(&counts).unwrap();
            let cancellation = CancellationToken::default();
            let current = || validate_admission(&connection, 1, &cancellation).unwrap();
            assert!(
                admission_counts_match(&connection, 1, &packed).unwrap(),
                "{state}"
            );
            assert_eq!(
                current(),
                SelectedResolutionRevalidationOutcome::Current,
                "{state}"
            );

            let values = counts
                .iter()
                .map(|count| serde_json::json!(count))
                .collect::<Vec<_>>();
            let mut cases = Vec::new();
            for (name, value) in [
                ("mismatch", serde_json::json!(900)),
                ("duplicate ordinal", serde_json::json!(counts[1])),
                ("negative", serde_json::json!(-1)),
                ("string", serde_json::json!("0")),
                ("real", serde_json::json!(0.0)),
                ("boolean", serde_json::json!(false)),
                ("null", serde_json::Value::Null),
                ("nested array", serde_json::json!([0])),
                ("nested object", serde_json::json!({"count":0})),
                (
                    "overflow",
                    serde_json::from_str("9223372036854775808").unwrap(),
                ),
            ] {
                let mut changed = values.clone();
                changed[0] = value;
                cases.push((name, serde_json::to_string(&changed).unwrap(), true));
            }
            let mut reordered = values.clone();
            reordered.swap(0, 35);
            cases.extend([
                (
                    "reordered",
                    serde_json::to_string(&reordered).unwrap(),
                    true,
                ),
                (
                    "missing",
                    serde_json::to_string(&values[1..]).unwrap(),
                    false,
                ),
                (
                    "extra",
                    serde_json::to_string(&[values.clone(), vec![serde_json::json!(0)]].concat())
                        .unwrap(),
                    false,
                ),
                ("object", "{}".to_owned(), false),
                ("null array", "null".to_owned(), false),
                ("invalid JSON", "[".to_owned(), false),
            ]);
            for (name, stored, accepted) in cases {
                connection.execute_batch("SAVEPOINT malformed").unwrap();
                let changed = connection.execute(
                    "UPDATE temp.selected_resolution_admissions SET manifest_counts=jsonb(?1)",
                    [&stored],
                );
                assert_eq!(changed.is_ok(), accepted, "{state}: {name}: {changed:?}");
                if accepted {
                    assert!(
                        !admission_counts_match(&connection, 1, &packed).unwrap(),
                        "{state}: {name}"
                    );
                    let stale = SelectedResolutionRevalidationOutcome::Stale(
                        SelectedResolutionStale::MountInventoryChanged,
                    );
                    assert_eq!(current(), stale, "{state}: {name}");
                    assert_eq!(
                        validate_admissions(&connection, &cancellation).unwrap(),
                        stale,
                        "{state}: {name}"
                    );
                }
                connection
                    .execute_batch("ROLLBACK TO malformed; RELEASE malformed")
                    .unwrap();
                assert_eq!(
                    current(),
                    SelectedResolutionRevalidationOutcome::Current,
                    "{state}: restored {name}"
                );
            }
            assert!(
                connection
                    .execute(
                        "UPDATE temp.selected_resolution_admissions SET manifest_counts=?1",
                        [vec![0xff_u8]]
                    )
                    .is_err(),
                "{state}: invalid JSONB"
            );
            for &index in &[0, 35, counts.len() - 1] {
                let column = RESOLUTION_MANIFEST_COUNT_COLUMNS[index];
                connection.execute_batch("SAVEPOINT drift").unwrap();
                connection
                    .execute(
                        &format!("UPDATE resolution_fragment_interiors SET {column}=-1"),
                        [],
                    )
                    .unwrap();
                assert_eq!(
                    current(),
                    SelectedResolutionRevalidationOutcome::Stale(
                        SelectedResolutionStale::MountInventoryChanged
                    ),
                    "{state}: {column}"
                );
                connection
                    .execute_batch("ROLLBACK TO drift; RELEASE drift")
                    .unwrap();
            }
            let cancelled = CancellationToken::default();
            cancelled.cancel();
            assert_eq!(
                validate_admission(&connection, 1, &cancelled).unwrap(),
                SelectedResolutionRevalidationOutcome::Cancelled,
                "{state}"
            );
            assert_eq!(
                validate_admissions(&connection, &cancelled).unwrap(),
                SelectedResolutionRevalidationOutcome::Cancelled,
                "{state}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#14201: revalidating one admission materialized every earlier admission count array"
    )]
    fn one_admission_validation_does_not_scan_other_admissions() {
        for state in PlannerStatisticsState::BOTH {
            let mut work = Vec::new();
            for admissions in [1, 128] {
                let (connection, counts) = fixture(admissions);
                state.install(&connection);
                let mut query = pinned("stage_single_admission_validation");
                query.params[0] = Value::Integer(admissions);
                let plan = plan_rows(&connection, &query).unwrap();
                assert!(
                    plan.iter().all(|row| !row.contains("MATERIALIZE")),
                    "{state}, {admissions}: {plan:?}"
                );
                let mut statement = connection.prepare(&query.sql).unwrap();
                assert!(
                    statement
                        .query(params_from_iter(&query.params))
                        .unwrap()
                        .next()
                        .unwrap()
                        .is_none(),
                    "{state}, {admissions}"
                );
                let steps = statement.get_status(rusqlite::StatementStatus::VmStep);
                work.push(steps);
                eprintln!(
                    "#14201 state={state} admissions={admissions} vm-steps={steps} plan={plan:?}"
                );
                let mut count_query = pinned("stage_admission_counts_match");
                count_query.params[0] = Value::Integer(admissions);
                count_query.params[1] = Value::Text(serde_json::to_string(&counts).unwrap());
                let plan = plan_rows(&connection, &count_query).unwrap();
                assert!(
                    plan.iter().all(|row| !row.contains("MATERIALIZE")),
                    "{state}, counts, {admissions}: {plan:?}"
                );
                assert!(
                    connection
                        .query_row(
                            &count_query.sql,
                            params_from_iter(&count_query.params),
                            |row| row.get::<_, bool>(0)
                        )
                        .unwrap(),
                    "{state}, {admissions}"
                );
                let cancellation = CancellationToken::default();
                assert_eq!(
                    validate_admissions(&connection, &cancellation).unwrap(),
                    SelectedResolutionRevalidationOutcome::Current,
                    "{state}, {admissions}"
                );
                if admissions > 1 {
                    connection.execute("UPDATE temp.selected_resolution_admissions SET manifest_counts=jsonb_set(manifest_counts,'$[0]',-1) WHERE admission_id=1", []).unwrap();
                    assert_eq!(
                        validate_admission(&connection, admissions, &cancellation).unwrap(),
                        SelectedResolutionRevalidationOutcome::Current,
                        "{state}: unrelated admission"
                    );
                    assert_eq!(
                        validate_admissions(&connection, &cancellation).unwrap(),
                        SelectedResolutionRevalidationOutcome::Stale(
                            SelectedResolutionStale::MountInventoryChanged
                        ),
                        "{state}: final validation still checks earlier admissions"
                    );
                }
            }
            assert!(
                work[1] <= 2 * work[0],
                "{state}: single-admission work grew with unrelated admissions: {work:?}"
            );
        }
    }
}
