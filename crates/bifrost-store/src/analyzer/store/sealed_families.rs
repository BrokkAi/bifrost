//! Debug-only assertion that sealed derivation families are written by their owner.

use rusqlite::Connection;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Owner {
    Resolution,
    UnitSummary,
    CrateTopology,
    /// Blob facts written in the blob completion transaction, except the
    /// resolution bundle and the canonical source facts, which have owners of
    /// their own. Nothing else writes these rows: the parent blob is minted in
    /// the same transaction and is not yet complete.
    BlobRows,
    /// Canonical source facts, written by `insert_source_facts_tx` and the
    /// language `SourceFactStorage` hooks it calls, under the manifest it
    /// inserts as `building` in the same transaction.
    SourceFacts,
    /// External JVM provider inventory (owners, members, supertypes), written
    /// under a provider publication that is `uncertified` or minted in the
    /// same transaction.
    JvmExternalInventory,
}

#[cfg(any(debug_assertions, test, feature = "test-support"))]
pub(super) const RESOLUTION: &[&str] = &[
    "resolution_gap_reasons",
    "resolution_rust_declaration_authorities",
    "resolution_rust_impl_declarations",
    "resolution_semantic_sites",
    "resolution_paths",
    "resolution_sites",
    "resolution_typed_fact_lookups",
    "resolution_gaps",
    "resolution_node_catalog",
    "resolution_qualified_routes",
    "resolution_semantic_catalog",
    "resolution_rust_reference_contexts",
    "resolution_member_scope_properties",
    "resolution_type_frontiers",
    "resolution_deferred_member_owners",
    "resolution_binding_projections",
    "resolution_type_transfers",
    "resolution_intrinsic_seeds",
    "resolution_member_owner_properties",
    "resolution_definition_property_gaps",
    "resolution_path_endpoint_headers",
    "resolution_callable_signatures",
    "resolution_root_import_segments",
    "resolution_root_import_demands",
    "resolution_root_imports",
    "resolution_call_obligations",
    "resolution_type_productions",
    "resolution_binary_operations",
    "resolution_declaration_types",
    "resolution_definition_unit_crosswalks",
    "resolution_type_arguments",
    "resolution_construction_requirements",
    "resolution_singleton_relations",
    "resolution_contract_references",
    "resolution_declared_type_arguments",
    "resolution_supertypes",
    "resolution_generic_formals",
    "resolution_generic_type_alias_parameters",
    "resolution_generic_formal_defaults",
    "resolution_type_components",
    "resolution_intrinsic_seed_identities",
    "legacy_resolution_declaration_visibility_properties",
    "resolution_fragment_interiors",
];

#[cfg(any(debug_assertions, test, feature = "test-support"))]
pub(super) const UNIT_SUMMARY: &[&str] = &[
    "resolution_unit_summary_members",
    "resolution_unit_summary_dependencies",
    "resolution_unit_summary_consumed_units",
    "resolution_unit_summary_dependency_names",
    "resolution_unit_summary_containers",
    "resolution_unit_summary_placements",
    "rust_resolution_unit_summary_placement_attributes",
    "rust_resolution_unit_summary_placement_attributes_surface",
    "rust_resolution_unit_summary_walk_state",
    "rust_resolution_unit_summary_contexts",
    "rust_resolution_unit_summary_path_probes",
    "rust_resolution_unit_summary_gaps",
    "rust_resolution_unit_summary_gap_references",
    "rust_resolution_unit_summary_exports",
    "rust_resolution_unit_summary_exports_surface",
    "rust_summary_coordinate_families",
    "rust_resolution_unit_summary_import_routes",
    "rust_resolution_unit_summary_glob_imports",
    "rust_resolution_unit_summary_trait_endpoints",
    "rust_resolution_unit_summary_trait_endpoints_surface",
    "rust_resolution_unit_summary_generated_names",
    "rust_resolution_unit_summary_file_naming",
    "rust_resolution_unit_summary_container_attributes",
    "rust_resolution_unit_summary_reexport_routes",
    "rust_resolution_unit_summary_glob_reexport_routes",
    "rust_resolution_unit_summary_root_routes",
    "rust_placement_root_route_publications",
    "rust_placement_root_route_seals",
    "rust_placement_root_route_selections",
    "rust_placement_root_route_witnesses",
    "rust_placement_root_routes",
    "resolution_unit_summary_input_files",
    "rust_resolution_unit_summary_binding_owners",
    "rust_resolution_unit_summary_binding_names",
    "rust_resolution_unit_summary_binding_alternatives",
    "rust_resolution_unit_summary_binding_blockers",
    "rust_resolution_unit_summary_inherent_impls",
    "rust_resolution_unit_summary_inherent_impls_surface",
    "rust_resolution_unit_summary_unresolved_inherent_impls",
    "rust_resolution_unit_summary_unresolved_inherent_impls_surface",
    "rust_resolution_unit_summary_public_surface_gaps",
    "rust_resolution_unit_summary_inactive_placements",
    "rust_resolution_unit_summary_dependencies",
    "rust_resolution_unit_summary_dropped_edges",
    "rust_resolution_unit_summary_path_question_results",
    "rust_resolution_unit_summary_path_questions",
    "rust_resolution_unit_summary_walk_occurrences",
    "rust_resolution_unit_summary_walk_receipts",
    "rust_resolution_unit_summary_walk_rows",
    "rust_resolution_unit_summary_walk_scopes",
    "rust_summary_inventory_seals",
    "rust_summary_inventory_decisions",
    "rust_summary_inventory_blocker_links",
    "rust_summary_inventory_name_coverage",
];

#[cfg(any(debug_assertions, test, feature = "test-support"))]
pub(super) const CRATE_TOPOLOGY: &[&str] = &[
    "rust_package_route_versions",
    "rust_workspace_claimed_paths",
    "rust_package_route_active_attempts",
    "rust_package_route_input_versions",
    "rust_package_route_publications",
    "rust_package_route_unit_inputs",
    "rust_package_route_input_reads",
    "rust_package_route_source_inputs",
    "rust_package_target_claims",
    "rust_package_unavailable_targets",
    "rust_feature_discoveries",
    "rust_feature_projections",
    "rust_feature_projection_packages",
];

#[cfg(any(debug_assertions, test, feature = "test-support"))]
pub(super) const BLOB_ROWS: &[&str] = &[
    "code_units",
    "rust_exports",
    "rust_import_targets",
    "code_unit_fq_segments",
    "import_statements",
    "unit_cpp_class_template_arenas",
    "unit_signature_metadata",
    "unit_signature_metadata_signatures",
    "unit_signature_parameters",
    "unit_signatures",
    // Written with the projected blob rows before the source-facts scope.
    "source_rust_item_macros",
];

#[cfg(any(debug_assertions, test, feature = "test-support"))]
pub(super) const SOURCE_FACTS: &[&str] = &[
    "source_java_arenas",
    "source_scala_arenas",
    "source_cpp_arenas",
    "source_cpp_declaration_paths",
    "source_cpp_declarations",
    "source_declaration_access_boundaries",
    "source_declaration_metadata_bridges",
    "source_declaration_units",
    "source_declarations",
    "source_go_aliases",
    "source_go_callable_parameters",
    "source_go_callables",
    "source_go_embeddings",
    "source_go_linknames",
    "source_go_fields",
    "source_go_type_children",
    "source_go_type_declarations",
    "source_go_type_names",
    "source_go_types",
    "source_import_prefixes",
    "source_import_scopes",
    "source_import_segments",
    "source_imports",
    "source_js_ts_arenas",
    "source_language_manifests",
    "source_native_declaration_bridges",
    "source_occurrence_arenas",
    "source_php_arenas",
    "source_python_arenas",
    "source_ruby_arenas",
    "source_scala_declaration_lexical_prefixes",
    "source_scala_declaration_lexical_scopes",
    "source_scala_declarations",
    "source_structural_recovered_words",
    "source_rust_callable_parameters",
    "source_rust_constructor_fields",
    "source_rust_declaration_properties",
    "source_rust_impl_census_boundaries",
    "source_rust_import_contexts",
    "source_rust_inner_attributes",
    "source_rust_item_body_children",
    "source_rust_item_contexts",
    "source_rust_item_generic_parameters",
    "source_rust_item_import_contexts",
    "source_rust_item_macro_expansions",
    "source_rust_item_syntax",
    "source_rust_items",
    "source_rust_macro_argument_keys",
    "source_rust_macro_arms",
    "source_rust_macro_attribute_paths",
    "source_rust_macro_attributes",
    "source_rust_macro_definitions",
    "source_rust_macro_ident_roles",
    "source_rust_macro_input_tokens",
    "source_rust_macro_inputs",
    "source_rust_macro_invocations",
    "source_rust_macro_pattern_nodes",
    "source_rust_manifests",
    "source_rust_module_declarations",
    "source_rust_module_inventory",
    "source_rust_module_route_gates",
    "source_rust_module_routes",
    "source_rust_module_scopes",
    "source_rust_type_children",
    "source_rust_type_generic_arguments",
    "source_rust_type_generic_lists",
    "source_rust_type_segments",
    "source_rust_type_wrappers",
    "source_rust_types",
];

#[cfg(any(debug_assertions, test, feature = "test-support"))]
pub(super) const JVM_EXTERNAL_INVENTORY: &[&str] = &[
    "jvm_external_owner_members",
    "jvm_external_owner_supertypes",
    "jvm_external_owners",
];

// Tables a derivation may read under a statement family without an owner
// scope here, each with the mechanism that pins its rows for an unchanged

#[cfg(any(debug_assertions, test, feature = "test-support"))]
mod enabled {
    use super::*;
    use brokk_bifrost_core::attribution::ConnectionTag;
    use brokk_bifrost_core::cache_db::sql_profile::connection_tag;
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use std::cell::{Cell, RefCell};

    thread_local! {
        static CURRENT: Cell<Option<Owner>> = const { Cell::new(None) };
        static CASCADE_DELETE: Cell<u32> = const { Cell::new(0) };
        static VIOLATION: RefCell<Option<String>> = const { RefCell::new(None) };
        static SCOPED_PREPARE: Cell<Option<bool>> = const { Cell::new(None) };
        static CACHE_SCOPES: RefCell<Vec<CacheScopeState>> = const { RefCell::new(Vec::new()) };
    }

    fn owner(table: &str) -> Option<Owner> {
        if RESOLUTION.contains(&table) {
            Some(Owner::Resolution)
        } else if UNIT_SUMMARY.contains(&table) {
            Some(Owner::UnitSummary)
        } else if CRATE_TOPOLOGY.contains(&table) {
            Some(Owner::CrateTopology)
        } else if BLOB_ROWS.contains(&table) {
            Some(Owner::BlobRows)
        } else if SOURCE_FACTS.contains(&table) {
            Some(Owner::SourceFacts)
        } else if JVM_EXTERNAL_INVENTORY.contains(&table) {
            Some(Owner::JvmExternalInventory)
        } else {
            None
        }
    }

    pub(crate) fn install(conn: &Connection) {
        super::super::connection_authorizer::install_writer_guard(conn, writer_authorization);
    }

    pub(super) fn writer_authorization(tag: ConnectionTag, ctx: AuthContext<'_>) -> Authorization {
        let (table, action) = match ctx.action {
            AuthAction::Insert { table_name } => (table_name, "INSERT"),
            AuthAction::Update { table_name, .. } => (table_name, "UPDATE"),
            AuthAction::Delete { table_name } => (table_name, "DELETE"),
            _ => return Authorization::Allow,
        };
        if let Some(expected) = owner(table) {
            let current = CURRENT.get();
            #[cfg(any(test, feature = "test-support"))]
            let fixture = FIXTURE.get() > 0;
            #[cfg(not(any(test, feature = "test-support")))]
            let fixture = false;
            if current != Some(expected)
                && !(matches!(action, "DELETE" | "UPDATE") && CASCADE_DELETE.get() > 0)
                && !fixture
            {
                VIOLATION.with_borrow_mut(|slot| {
                    *slot = Some(format!(
                        "sealed family {table} {action} under {current:?}, expected {expected:?}"
                    ));
                });
                return Authorization::Deny;
            }
            if SCOPED_PREPARE.get().is_some() {
                SCOPED_PREPARE.set(Some(true));
            } else {
                // Ordinary rusqlite callers still need their cached authority
                // revoked on scope exit.
                CACHE_SCOPES.with_borrow_mut(|scopes| {
                    if let Some(scope) = scopes.iter_mut().find(|scope| scope.tag == tag) {
                        scope.raw_write = true;
                    }
                });
            }
        }
        Authorization::Allow
    }

    /// Retain unrelated statements across scope exits. SQLite authorizes
    /// compiled statements only when it prepares them, so prepared writes
    /// that used scoped permission must never return to the shared SQL cache.
    pub(crate) fn prepare_cached<'conn>(
        conn: &'conn Connection,
        sql: &str,
    ) -> rusqlite::Result<ScopedStatement<'conn>> {
        struct Prepare;
        impl Drop for Prepare {
            fn drop(&mut self) {
                SCOPED_PREPARE.set(None);
            }
        }

        assert!(SCOPED_PREPARE.replace(Some(false)).is_none());
        let preparation = Prepare;
        let stmt = conn.prepare_cached(sql)?;
        let privileged = SCOPED_PREPARE.get() == Some(true);
        drop(preparation);
        Ok(ScopedStatement {
            stmt: Some(stmt),
            privileged,
        })
    }

    pub(crate) struct ScopedStatement<'conn> {
        stmt: Option<rusqlite::CachedStatement<'conn>>,
        privileged: bool,
    }

    impl<'conn> std::ops::Deref for ScopedStatement<'conn> {
        type Target = rusqlite::Statement<'conn>;

        fn deref(&self) -> &Self::Target {
            self.stmt.as_ref().expect("statement lives until drop")
        }
    }

    impl std::ops::DerefMut for ScopedStatement<'_> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            self.stmt.as_mut().expect("statement lives until drop")
        }
    }

    impl Drop for ScopedStatement<'_> {
        fn drop(&mut self) {
            if self.privileged {
                self.stmt
                    .take()
                    .expect("statement lives until drop")
                    .discard();
            }
        }
    }

    struct CacheScopeState {
        tag: ConnectionTag,
        active: usize,
        raw_write: bool,
    }

    // A flush only evicts idle statements. Keep authorization dirty through the
    // last scope on this connection in case a raw preparation was still checked
    // out during an inner flush and returns before the outer scope leaves.
    struct CacheScope(Option<ConnectionTag>);

    impl CacheScope {
        fn new(conn: &Connection) -> Self {
            let tag = connection_tag(conn);
            if let Some(tag) = tag {
                CACHE_SCOPES.with_borrow_mut(|scopes| {
                    if let Some(scope) = scopes.iter_mut().find(|scope| scope.tag == tag) {
                        scope.active += 1;
                    } else {
                        scopes.push(CacheScopeState {
                            tag,
                            active: 1,
                            raw_write: false,
                        });
                    }
                });
            }
            Self(tag)
        }

        fn revoke(&self, conn: &Connection) {
            let Some(tag) = self.0 else {
                return;
            };
            let raw_write = CACHE_SCOPES.with_borrow_mut(|scopes| {
                let index = scopes
                    .iter()
                    .position(|scope| scope.tag == tag)
                    .expect("registered cache scope");
                let scope = &mut scopes[index];
                scope.active -= 1;
                let raw_write = scope.raw_write;
                if scope.active == 0 {
                    scopes.swap_remove(index);
                }
                raw_write
            });
            if raw_write {
                conn.flush_prepared_statement_cache();
            }
        }
    }

    pub(crate) fn check() {
        if let Some(message) = VIOLATION.with_borrow_mut(Option::take) {
            panic!("{message}");
        }
    }

    /// Release builds do not install a hook or perform a per-statement check.
    pub(crate) struct Scope<'a> {
        conn: &'a Connection,
        previous: Option<Owner>,
        cache: CacheScope,
    }
    impl<'a> Scope<'a> {
        pub(crate) fn new(conn: &'a Connection, kind: Owner) -> Self {
            let previous = CURRENT.get();
            assert!(
                previous.is_none() || previous == Some(kind),
                "nested sealed-family owners: {previous:?} then {kind:?}"
            );
            CURRENT.set(Some(kind));
            Self {
                conn,
                previous,
                cache: CacheScope::new(conn),
            }
        }

        /// Close the scope before another owner's scope opens later in the
        /// same transaction.
        pub(crate) fn end(self) {}
    }
    impl Drop for Scope<'_> {
        fn drop(&mut self) {
            self.cache.revoke(self.conn);
            CURRENT.set(self.previous);
        }
    }

    /// Permits the cascaded deletes, and the `ON DELETE SET NULL` updates (for
    /// example `resolution_unit_summary_consumed_units.consumed_summary_id`),
    /// that removing a parent row performs.
    pub(crate) struct CascadeDelete<'a>(&'a Connection, CacheScope);
    impl<'a> CascadeDelete<'a> {
        pub(crate) fn new(conn: &'a Connection) -> Self {
            CASCADE_DELETE.set(CASCADE_DELETE.get() + 1);
            Self(conn, CacheScope::new(conn))
        }
    }
    impl Drop for CascadeDelete<'_> {
        fn drop(&mut self) {
            self.1.revoke(self.0);
            CASCADE_DELETE.set(CASCADE_DELETE.get() - 1);
        }
    }

    /// Test fixture rows may be written without invoking a production owner.
    #[cfg(any(test, feature = "test-support"))]
    /// Allows writing fixture rows in tests only.
    #[doc(hidden)]
    pub struct Fixture<'a>(&'a Connection, CacheScope);
    #[cfg(any(test, feature = "test-support"))]
    impl<'a> Fixture<'a> {
        pub fn new(conn: &'a Connection) -> Self {
            FIXTURE.set(FIXTURE.get() + 1);
            Self(conn, CacheScope::new(conn))
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    thread_local! { static FIXTURE: Cell<u32> = const { Cell::new(0) }; }
    #[cfg(any(test, feature = "test-support"))]
    impl Drop for Fixture<'_> {
        fn drop(&mut self) {
            self.1.revoke(self.0);
            FIXTURE.set(FIXTURE.get() - 1);
        }
    }

    /// Runs `job` with fixture writes allowed, for a job that needs the
    /// connection mutably (a transaction). Revoke cached fixture authority on exit.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn fixture_rows<T>(conn: &mut Connection, job: impl FnOnce(&mut Connection) -> T) -> T {
        struct Allowed<'a> {
            conn: &'a mut Connection,
            cache: CacheScope,
        }
        impl Drop for Allowed<'_> {
            fn drop(&mut self) {
                self.cache.revoke(self.conn);
                FIXTURE.set(FIXTURE.get() - 1);
            }
        }
        FIXTURE.set(FIXTURE.get() + 1);
        let allowed = Allowed {
            cache: CacheScope::new(conn),
            conn,
        };
        job(&mut *allowed.conn)
    }
}
#[cfg(any(debug_assertions, test, feature = "test-support"))]
pub(super) use enabled::{CascadeDelete, Scope, check, install};
#[cfg(any(debug_assertions, test, feature = "test-support"))]
pub(super) use enabled::{ScopedStatement as PreparedStatement, prepare_cached};
#[cfg(not(any(debug_assertions, test, feature = "test-support")))]
pub(super) type PreparedStatement<'conn> = rusqlite::CachedStatement<'conn>;
#[cfg(not(any(debug_assertions, test, feature = "test-support")))]
pub(super) fn prepare_cached<'conn>(
    conn: &'conn Connection,
    sql: &str,
) -> rusqlite::Result<PreparedStatement<'conn>> {
    conn.prepare_cached(sql)
}
#[cfg(any(test, feature = "test-support"))]
pub use enabled::{Fixture, fixture_rows};

#[cfg(not(any(debug_assertions, test, feature = "test-support")))]
pub(super) struct Scope;
#[cfg(not(any(debug_assertions, test, feature = "test-support")))]
pub(super) struct CascadeDelete;
#[cfg(not(any(debug_assertions, test, feature = "test-support")))]
impl CascadeDelete {
    pub(super) fn new(_: &Connection) -> Self {
        Self
    }
}
#[cfg(not(any(debug_assertions, test, feature = "test-support")))]
impl Scope {
    pub(super) fn new(_: &Connection, _: Owner) -> Self {
        Self
    }

    pub(super) fn end(self) {}
}
#[cfg(not(any(debug_assertions, test, feature = "test-support")))]
pub(super) fn install(_: &Connection) {}
#[cfg(not(any(debug_assertions, test, feature = "test-support")))]
pub(super) fn check() {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::writer::StoreWriter;

    fn writer() -> StoreWriter {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON;
            CREATE TABLE parent(id INTEGER PRIMARY KEY);
            CREATE TABLE resolution_paths(id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id) ON DELETE CASCADE);
            CREATE TABLE resolution_unit_summary_members(id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id) ON DELETE CASCADE);
            CREATE TABLE rust_package_route_unit_inputs(id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id) ON DELETE CASCADE);
            CREATE TABLE code_units(id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id) ON DELETE CASCADE);
            CREATE TABLE rust_exports(id INTEGER PRIMARY KEY);
            CREATE TABLE rust_import_targets(id INTEGER PRIMARY KEY);
            CREATE TABLE unit_signatures(id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id) ON DELETE CASCADE);
            CREATE TABLE source_declarations(id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id) ON DELETE CASCADE);
            CREATE TABLE source_java_arenas(id INTEGER PRIMARY KEY);
            CREATE TABLE source_scala_arenas(id INTEGER PRIMARY KEY);
            CREATE TABLE source_cpp_arenas(payload_jsonb BLOB);
            CREATE TABLE jvm_external_owners(id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id) ON DELETE CASCADE);").unwrap();
        StoreWriter::local(conn)
    }

    fn panic_text(value: Box<dyn std::any::Any + Send>) -> String {
        if let Some(text) = value.downcast_ref::<String>() {
            text.clone()
        } else if let Some(text) = value.downcast_ref::<&str>() {
            (*text).to_owned()
        } else {
            panic!("unexpected panic payload")
        }
    }

    #[test]
    fn sealed_family_tables_exist_and_are_disjoint() {
        let schema = include_str!("../../../../bifrost-core/migrations/cache/current-schema.sql");
        let mut names = std::collections::HashSet::new();
        for table in RESOLUTION
            .iter()
            .chain(UNIT_SUMMARY)
            .chain(CRATE_TOPOLOGY)
            .chain(BLOB_ROWS)
            .chain(SOURCE_FACTS)
            .chain(JVM_EXTERNAL_INVENTORY)
        {
            assert!(names.insert(*table), "duplicate sealed table: {table}");
            assert!(
                schema.contains(&format!("CREATE TABLE {table}"))
                    || schema.contains(&format!("CREATE TABLE \"{table}\"")),
                "missing table: {table}"
            );
        }
    }

    #[test]
    fn source_manifest_children_have_an_owner_or_named_exception() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!(
            "../../../../bifrost-core/migrations/cache/current-schema.sql"
        ))
        .unwrap();
        let exceptions = [
            // The pre-existing no_update and no_delete triggers protect the
            // marker while the blob exists; its PK forbids a second insert.
            "source_declaration_visibility_manifests",
            // Neither structural table was guarded before M3a; both are
            // outside the Rust trigger removal and retain that existing gap.
            "source_structural_facts",
            "source_structural_recovered_regions",
        ];
        let mut stmt = conn
            .prepare(
                r#"SELECT DISTINCT schema.name FROM sqlite_schema AS schema
             JOIN pragma_foreign_key_list(schema.name) AS fk
             WHERE schema.type = 'table' AND fk."table" = 'source_fact_manifests'
               AND fk."from" = 'blob_id' AND fk."to" = 'blob_id'
             ORDER BY schema.name"#,
            )
            .unwrap();
        let missing: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|row| row.unwrap())
            .filter(|table| {
                !SOURCE_FACTS.contains(&table.as_str()) && !exceptions.contains(&table.as_str())
            })
            .collect();
        assert!(
            missing.is_empty(),
            "source-manifest children lack SourceFacts ownership: {missing:?}"
        );

        // These blob projections reference blobs directly, so the FK query
        // above misses them. Publication writes them under BlobRows, which the
        // authorizer enforces as writer ownership in place of the removed
        // per-table source-seal triggers.
        for table in ["rust_exports", "rust_import_targets"] {
            assert!(BLOB_ROWS.contains(&table));
        }

        // Rust child tables with an indirect FK are owned by SourceFacts too.
        // The one blob projection is written before the source-facts scope and
        // is owned by BlobRows, even though its deferred declaration FK points
        // at a source-facts child.
        let mut rust_tables = conn.prepare(
            "SELECT name FROM sqlite_schema WHERE type='table' AND name GLOB 'source_rust_*' ORDER BY name"
        ).unwrap();
        let wrong: Vec<String> = rust_tables
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|row| row.unwrap())
            .filter(|table| {
                if table == "source_rust_item_macros" {
                    !BLOB_ROWS.contains(&table.as_str())
                } else {
                    !SOURCE_FACTS.contains(&table.as_str())
                }
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "Rust tables have the wrong owner: {wrong:?}"
        );
        let blob_parent: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_list('source_rust_item_macros') WHERE \"table\"='blobs' AND \"from\"='blob_id' AND \"to\"='id')",
            [], |row| row.get(0),
        ).unwrap();
        assert!(
            blob_parent,
            "Rust item macro projection must belong to a blob"
        );
    }

    #[test]
    fn sealed_family_writes_require_their_owner() {
        let writer = writer();
        for table in [
            "resolution_paths",
            "resolution_unit_summary_members",
            "rust_package_route_unit_inputs",
            "code_units",
            "rust_exports",
            "rust_import_targets",
            "unit_signatures",
            "source_declarations",
            "jvm_external_owners",
        ] {
            let sql = format!("INSERT INTO {table}(id) VALUES (1)");
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                writer.execute(move |conn| conn.execute(&sql, []))
            }))
            .unwrap_err();
            assert!(panic_text(panic).contains(table));
        }
    }

    #[test]
    fn wrong_owner_and_cached_statement_are_denied() {
        let writer = writer();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            writer.execute(|conn| {
                let _scope = Scope::new(conn, Owner::UnitSummary);
                conn.execute("INSERT INTO resolution_paths(id) VALUES (1)", [])
            })
        }))
        .unwrap_err();
        assert!(panic_text(panic).contains("resolution_paths"));
        writer.execute(|conn| {
            let _scope = Scope::new(conn, Owner::Resolution);
            conn.prepare_cached("INSERT INTO resolution_paths(id) VALUES (2)")
                .unwrap()
                .execute([])
                .unwrap();
        });
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            writer.execute(|conn| {
                conn.prepare_cached("INSERT INTO resolution_paths(id) VALUES (2)")
                    .unwrap()
                    .execute([])
            })
        }))
        .unwrap_err();
        assert!(panic_text(panic).contains("resolution_paths"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14704: cache revocation discarded unrelated prepared SQL"
    )]
    fn scoped_preparations_revoke_only_sealed_writes() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        const SQL: &str = "DELETE FROM parent WHERE id = ?1";
        let writer = writer();
        let prepares = Arc::new(AtomicUsize::new(0));
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            writer.execute(move |conn| {
                conn.execute_batch("CREATE TABLE unrelated(id INTEGER PRIMARY KEY)")
                    .unwrap();
                let observed_prepares = Arc::clone(&prepares);
                super::super::connection_authorizer::with_test_authorizer(
                    conn,
                    move |ctx| {
                        if let rusqlite::hooks::AuthAction::Read {
                            table_name: "unrelated",
                            column_name: "id",
                        } = ctx.action
                        {
                            observed_prepares.fetch_add(1, Ordering::Relaxed);
                        }
                        rusqlite::hooks::Authorization::Allow
                    },
                    |conn| {
                        let read = |conn: &Connection| {
                            conn.prepare_cached("SELECT id FROM unrelated")
                                .unwrap()
                                .exists([])
                                .unwrap()
                        };
                        assert!(!read(conn));
                        let before = prepares.load(Ordering::Relaxed);
                        assert_eq!(before, 1);
                        {
                            let _owner = Scope::new(conn, Owner::Resolution);
                            assert!(
                                super::super::row_batch::insert_typed_rows(
                                    conn,
                                    "INSERT INTO resolution_paths(id) VALUES",
                                    "(?)",
                                    &[(1_i64,)],
                                    &crate::CancellationToken::new(),
                                )
                                .unwrap()
                            );
                        }
                        assert!(!read(conn));
                        assert_eq!(prepares.load(Ordering::Relaxed), before);
                        {
                            let _cascade = CascadeDelete::new(conn);
                            assert_eq!(prepare_cached(conn, SQL).unwrap().execute([0]).unwrap(), 0);
                        }
                        let before = prepares.load(Ordering::Relaxed);
                        assert!(!read(conn));
                        assert_eq!(prepares.load(Ordering::Relaxed), before);
                        match conn.prepare_cached(SQL) {
                            Ok(_) => panic!("cached cascade retained scoped authorization"),
                            Err(_) => check(),
                        }
                    },
                );
            });
        }))
        .unwrap_err();
        assert!(panic_text(panic).contains("sealed family"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14704: an inner cascade flush missed a checked-out statement"
    )]
    fn outer_scope_revokes_raw_statement_returned_after_inner_flush() {
        const SQL: &str = "INSERT OR IGNORE INTO resolution_paths(id) VALUES (1)";
        let writer = writer();
        writer.execute(|conn| {
            let _owner = Scope::new(conn, Owner::Resolution);
            let mut statement = conn.prepare_cached(SQL).unwrap();
            drop(CascadeDelete::new(conn));
            statement.execute([]).unwrap();
        });
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            writer.execute(|conn| conn.prepare_cached(SQL).unwrap().execute([]))
        }))
        .unwrap_err();
        assert!(panic_text(panic).contains("sealed family"));
    }

    #[test]
    fn blob_source_and_inventory_families_deny_direct_dynamic_and_batched_writes() {
        const FAMILIES: [(&str, Owner); 5] = [
            ("unit_signatures", Owner::BlobRows),
            ("source_declarations", Owner::SourceFacts),
            ("source_java_arenas", Owner::SourceFacts),
            ("source_scala_arenas", Owner::SourceFacts),
            ("jvm_external_owners", Owner::JvmExternalInventory),
        ];
        let denied =
            |writer: &StoreWriter, job: Box<dyn FnOnce(&mut Connection) + Send>, table: &str| {
                let panic =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| writer.execute(job)))
                        .unwrap_err();
                let text = panic_text(panic);
                assert!(text.contains("sealed family"), "{text}");
                assert!(text.contains(table), "{text}");
            };
        // Literal SQL.
        denied(
            &writer(),
            Box::new(|conn| {
                conn.execute("INSERT INTO source_declarations(id) VALUES (1)", [])
                    .unwrap_err();
            }),
            "source_declarations",
        );
        for table in ["source_java_arenas", "source_scala_arenas"] {
            denied(
                &writer(),
                Box::new(move |conn| {
                    conn.execute(&format!("UPDATE {table} SET id=1"), [])
                        .unwrap_err();
                }),
                table,
            );
        }
        denied(
            &writer(),
            Box::new(|conn| {
                conn.execute(
                    "UPDATE source_cpp_arenas SET payload_jsonb = payload_jsonb",
                    [],
                )
                .unwrap_err();
            }),
            "source_cpp_arenas",
        );
        for (table, owner) in FAMILIES {
            // SQL assembled at run time, as the JVM inventory publication does.
            denied(
                &writer(),
                Box::new(move |conn| {
                    conn.execute(&format!("INSERT INTO {table}(id) VALUES (1)"), [])
                        .unwrap_err();
                }),
                table,
            );
            // The multi-row insert shared by the per-blob row loops.
            denied(
                &writer(),
                Box::new(move |conn| {
                    super::super::row_batch::insert_typed_rows(
                        conn,
                        &format!("INSERT INTO {table}(id) VALUES"),
                        "(?)",
                        &[(1_i64,), (2_i64,)],
                        &crate::CancellationToken::new(),
                    )
                    .unwrap_err();
                }),
                table,
            );
            // A different owner's scope does not permit the write.
            let other = if owner == Owner::BlobRows {
                Owner::SourceFacts
            } else {
                Owner::BlobRows
            };
            denied(
                &writer(),
                Box::new(move |conn| {
                    let _scope = Scope::new(conn, other);
                    conn.execute(&format!("INSERT INTO {table}(id) VALUES (1)"), [])
                        .unwrap_err();
                }),
                table,
            );
            // The owner's scope permits the same writes.
            let writer = writer();
            writer.execute(move |conn| {
                let _scope = Scope::new(conn, owner);
                conn.execute(&format!("INSERT INTO {table}(id) VALUES (1)"), [])
                    .unwrap();
                assert!(
                    super::super::row_batch::insert_typed_rows(
                        conn,
                        &format!("INSERT INTO {table}(id) VALUES"),
                        "(?)",
                        &[(2_i64,), (3_i64,)],
                        &crate::CancellationToken::new(),
                    )
                    .unwrap()
                );
                // A statement prepared under the scope must not outlive it.
                conn.prepare_cached(&format!("INSERT OR IGNORE INTO {table}(id) VALUES (4)"))
                    .unwrap()
                    .execute([])
                    .unwrap();
            });
            denied(
                &writer,
                Box::new(move |conn| {
                    conn.prepare_cached(&format!("INSERT OR IGNORE INTO {table}(id) VALUES (4)"))
                        .and_then(|mut statement| statement.execute([]))
                        .unwrap_err();
                }),
                table,
            );
        }
    }

    #[test]
    fn parent_delete_cascades_outside_owner() {
        let writer = writer();
        for (id, table, owner) in [
            (1, "resolution_paths", Owner::Resolution),
            (2, "resolution_unit_summary_members", Owner::UnitSummary),
            (3, "rust_package_route_unit_inputs", Owner::CrateTopology),
            (4, "code_units", Owner::BlobRows),
            (5, "unit_signatures", Owner::BlobRows),
            (6, "source_declarations", Owner::SourceFacts),
            (7, "jvm_external_owners", Owner::JvmExternalInventory),
        ] {
            writer.execute(move |conn| {
                conn.execute("INSERT INTO parent(id) VALUES (?1)", [id])
                    .unwrap();
                let _scope = Scope::new(conn, owner);
                conn.execute(
                    &format!("INSERT INTO {table}(id,parent_id) VALUES (?1,?1)"),
                    [id],
                )
                .unwrap();
            });
            writer.execute(move |conn| {
                let _cascade = CascadeDelete::new(conn);
                conn.execute("DELETE FROM parent WHERE id=?1", [id])
                    .unwrap();
            });
        }
    }

    #[test]
    fn cascade_scope_does_not_allow_inserts_and_direct_deletes_need_scope() {
        let writer = writer();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            writer.execute(|conn| {
                let _cascade = CascadeDelete::new(conn);
                conn.execute("INSERT INTO resolution_paths(id) VALUES (1)", [])
            })
        }))
        .unwrap_err();
        assert!(panic_text(panic).contains("resolution_paths"));
        writer.execute(|conn| {
            let _owner = Scope::new(conn, Owner::Resolution);
            conn.execute("INSERT INTO resolution_paths(id) VALUES (1)", [])
                .unwrap()
        });
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            writer.execute(|conn| conn.execute("DELETE FROM resolution_paths WHERE id=1", []))
        }))
        .unwrap_err();
        assert!(panic_text(panic).contains("resolution_paths"));
    }

    #[test]
    fn fixture_scope_writes_fixture_rows() {
        let writer = writer();
        writer.execute(|conn| {
            let _fixture = Fixture::new(conn);
            conn.execute("INSERT INTO resolution_paths(id) VALUES (1)", [])
                .unwrap();
        });
    }
}
