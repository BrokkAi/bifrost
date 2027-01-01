//! Plan the production SQL, including function-local constants, without keeping
//! a second copy of the statements. Syn reads Rust syntax; SQLite reads SQL.

use super::*;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod shared_support {
    use super::*;

    use syn::visit::Visit;

    #[derive(Default)]
    #[doc(hidden)]
    pub struct Registry {
        #[doc(hidden)]
        pub statements: Vec<(String, String)>,
        file: PathBuf,
        scope: Vec<String>,
        #[doc(hidden)]
        pub dynamic: Vec<String>,
        #[doc(hidden)]
        pub schemas: Vec<String>,
        prepared: std::collections::HashSet<String>,
        referenced: std::collections::HashSet<String>,
    }
    impl Registry {
        pub(super) fn record(&mut self, name: &str, expression: &syn::Expr) {
            let value = sql_value(expression, &self.file);
            if let Some(mut sql) = value {
                if self.file.ends_with("rust_unit_summaries.rs") {
                    sql = crate::analyzer::store::rust_unit_summaries::planner_sql(&sql);
                }
                if sql.contains("CREATE TEMP") && !sql.contains('?') {
                    self.schemas.push(sql.clone());
                }
                self.statements.push((
                    format!("{}::{}::{name}", self.file.display(), self.scope.join("::")),
                    sql,
                ));
            }
        }
    }
    pub(super) fn sql_value(expression: &syn::Expr, file: &Path) -> Option<String> {
        match expression {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(value),
                ..
            }) => Some(value.value()),
            syn::Expr::Macro(value) if value.mac.path.is_ident("include_str") => {
                let path: syn::LitStr = syn::parse2(value.mac.tokens.clone()).unwrap();
                Some(std::fs::read_to_string(file.parent().unwrap().join(path.value())).unwrap())
            }
            syn::Expr::Macro(value) if value.mac.path.is_ident("concat") => {
                use syn::parse::Parser;
                let parts =
                    syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                        .parse2(value.mac.tokens.clone())
                        .unwrap();
                parts
                    .iter()
                    .map(|part| sql_value(part, file))
                    .collect::<Option<Vec<_>>>()
                    .map(|parts| parts.concat())
            }
            _ => None,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21231: Rust selection epoch triggers must seek affected revisions"
    )]
    fn rust_selection_epoch_trigger_plans_are_bounded() {
        use crate::analyzer::store::planner_statistics::pinned_plans::{
            explain_pin, pinned_queries,
        };
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let migration = include_str!(
            "../../../../bifrost-core/migrations/cache/0601-rust-selection-epoch-triggers.sql"
        );
        let mut count = 0;
        for part in migration.split("CREATE TRIGGER ").skip(1) {
            let name = part.split_whitespace().next().unwrap();
            let definition = format!(
                "CREATE TRIGGER {}",
                part.split_once("\nEND;").unwrap().0.to_owned() + "\nEND"
            );
            let live: String = conn
                .query_row(
                    "SELECT sql FROM main.sqlite_schema WHERE type='trigger' AND name=?1",
                    [name],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(live, definition, "trigger definition drift: {name}");
            count += 1;
        }
        assert_eq!(count, 19);
        let pins = pinned_queries();
        let epoch_pins: Vec<_> = pins
            .iter()
            .filter(|q| q.name.starts_with("workspace_selection_epochs_"))
            .collect();
        assert_eq!(epoch_pins.len(), 27);
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for query in &epoch_pins {
                let name = query.name.as_str();
                let plan = explain_pin(&conn, query);
                if name.starts_with(
                    "workspace_selection_epochs_workspace_file_versions_interval_update_",
                ) {
                    let revisions: Vec<_> = plan
                        .iter()
                        .filter(|step| step.contains("workspace_revisions_observable"))
                        .collect();
                    assert_eq!(revisions.len(), 6, "{state}: {name}: {plan:?}");
                    assert!(
                        revisions
                            .iter()
                            .all(|step| step.contains("revision>?") && step.contains("revision<?")),
                        "{state}: {name}: {plan:?}"
                    );
                }
                let expected = match name {
                    "workspace_selection_epochs_blobs_insert"
                    | "workspace_selection_epochs_surface_sets_insert" => 3,
                    "workspace_selection_epochs_blobs_update"
                    | "workspace_selection_epochs_surface_sets_update" => 4,
                    "workspace_selection_epochs_blobs_delete"
                    | "workspace_selection_epochs_surface_sets_delete"
                    | "workspace_selection_epochs_source_fact_manifests_insert"
                    | "workspace_selection_epochs_source_fact_manifests_delete" => 1,
                    _ => 0,
                };
                if expected > 0 {
                    let seeks: Vec<_> = plan
                        .iter()
                        .filter(|step| step.contains("idx_workspace_file_versions_blob_root"))
                        .collect();
                    assert_eq!(seeks.len(), expected, "{state}: {name}: {plan:?}");
                    for step in seeks {
                        for column in ["blob_oid=?", "lang=?", "generation=?", "input_kind=?"] {
                            assert!(step.contains(column), "{state}: {name}: {plan:?}");
                        }
                    }
                }
                assert!(
                    !plan
                        .iter()
                        .any(|step| step.starts_with("SCAN ") || step.contains("AUTOMATIC")),
                    "{state}: {name}: {plan:?}"
                );
                assert!(
                    plan.iter()
                        .filter(|step| step.contains("workspace_revisions_observable"))
                        .all(|step| step.contains("revision>?") && step.contains("revision<?")),
                    "{state}: {name}: {plan:?}"
                );
            }
            for name in [
                "register_blobs_insert_fresh",
                "register_blobs_insert_replacement",
            ] {
                let query = pins.iter().find(|query| query.name == name).unwrap();
                let plan = explain_pin(&conn, query);
                assert!(
                    plan.iter()
                        .any(|step| step.contains("sqlite_autoindex_blobs_1")),
                    "{state}: {name}: {plan:?}"
                );
                assert!(
                    plan.iter()
                        .any(|step| step.contains("blobs USING INTEGER PRIMARY KEY")),
                    "{state}: {name}: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|step| (step.starts_with("SCAN ")
                        && step != "SCAN CONSTANT ROW")
                        || step.contains("AUTOMATIC")),
                    "{state}: {name}: {plan:?}"
                );
            }
        }
    }

    #[test]
    fn epoch_trigger_pins_are_replayed_on_readonly_store_reader() {
        use crate::analyzer::store::planner_statistics::pinned_plans::pinned_query_plans;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let plans = pinned_query_plans(&store).unwrap();
        let selected: Vec<_> = plans
            .iter()
            .filter(|plan| {
                plan.pin.starts_with("workspace_selection_epochs_")
                    || plan.pin.starts_with("register_blobs_insert_")
            })
            .collect();
        assert_eq!(selected.len(), 29);
        assert!(selected.iter().all(|plan| !plan.plan.is_empty()));
    }

    #[test]
    fn native_input_readers_seek_in_both_statistics_states() {
        use crate::analyzer::store::planner_statistics::pinned_plans::{explain_pin, pinned};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        // Excluded full-family reads: per-worker spool, unit-bounded.
        // Each statement enumerates or probes one current unit's disposable spool.
        const SPOOL_EXCLUSIONS: &[(&str, &str)] = &[
            (
                "digest_and_spool::spool_authority_owners",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_authority_names",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_authority_blockers::group",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_authority_blockers::rank",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_inventory_decisions",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_authority_alternatives",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_exact_exports",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_reexports",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::hash_reexports",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::hash_glob_reexports",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_binding_provenance",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::hash_binding_provenance",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_enum_containers::containers",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_enum_containers::sources",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_staged_relation",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::hash_macro_items",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_imports",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_resolved_impls",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_unresolved_inherent_impls",
                "per-worker spool, unit-bounded",
            ),
            (
                "digest_and_spool::spool_unresolved_trait_impls",
                "per-worker spool, unit-bounded",
            ),
            (
                "native_products::aggregate_family",
                "per-worker spool, unit-bounded",
            ),
            (
                "derivation::spool_binding_name_coverage",
                "per-worker spool, unit-bounded",
            ),
            ("owned::has_text", "per-worker spool, unit-bounded"),
            ("owned::visit", "per-worker spool, unit-bounded"),
        ];
        assert_eq!(SPOOL_EXCLUSIONS.len(), 24);
        // The dense derivation trace also permits automatic indexes on
        // intermediates bounded by one unit or request: placed impl members,
        // inactive-walk counts and ranks, selected placement sources and
        // containers, generated-name candidates, and blocked scheduler units.
        // All three tables belong to one request's in-memory scheduler roster.
        const REQUEST_TEMP_EXCLUSIONS: &[(&str, &str)] = &[
            (
                "rust_crates::admit_newly_available_consumers",
                "request-owned scheduler targets, components and next-unit table",
            ),
            (
                "staged::walk::context_and_selected",
                "request-owned staged context and attempt selection",
            ),
        ];
        assert_eq!(REQUEST_TEMP_EXCLUSIONS.len(), 2);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_declaration_properties(blob_id,declaration_id,visibility,cfg_condition,constructor_non_exhaustive)
            SELECT 1,n,'public','{}',0 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_constructor_fields(blob_id,declaration_id,ordinal,visibility)
            SELECT 1,n,0,'public' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_declarations(blob_id,declaration_id,occurrence_id,start_byte,end_byte,start_line,end_line,provenance)
            SELECT 1,n,n,n,n+1,1,1,0 FROM ids;
            INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state,native_bridge_count)
            VALUES(1,1,1024,128,128,0,0,0,0,1,0,'building',128);
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_native_declaration_bridges SELECT 1,n,n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_semantic_sites SELECT 1,n,'type','definition',n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_additional_definition_namespaces SELECT 1,n,'value','none' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_module_scopes(blob_id,ordinal,declaration_id,module_name,imports_macros,resolution_scope)
            SELECT 1,n,n,'example',0,n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_module_inventory(blob_id,ordinal,parent_scope_ordinal,declaration_id,module_name)
            SELECT 1,n,1,n,'example' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_imports(blob_id,import_id,statement,is_wildcard,is_global,identifier,path_kind,declaration_occurrence_id,declaration_start_byte,declaration_end_byte)
            SELECT 1,n,'use foo',0,0,'foo','extern_crate',n,n,n+1 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_import_segments SELECT 1,n,0,'foo' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_import_contexts(blob_id,declaration_occurrence_id,declaration_start_byte,declaration_end_byte,owner_module,visibility,cfg_condition,native_scope)
            SELECT 1,n,n,n+1,'','public','always',0 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO rust_import_targets(blob_id,lang,ordinal,source_import_id,source_context_occurrence_id,module_path,bound_name,is_glob,is_extern_crate,is_macro_use,leading_absolute,cfg_condition)
            SELECT 1,'rust',n,n,n,'foo','alias',NULL,NULL,NULL,NULL,NULL FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_identities(id,identity_digest,semantic_language,namespace,spelling)
            SELECT n,CAST(unhex(printf('%064x',n)) AS BLOB),1,1,'example' FROM ids;
            INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state,lookup_digest,interface_digest,consumed_count)
            VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete',zeroblob(32),zeroblob(32),0);
            INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id,container_path,kind) VALUES(1,'crate','module');
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO rust_resolution_unit_summary_reexport_routes(summary_id,module_path,bound_name,target_unit_key,target_module_path,target_name,visibility)
            SELECT 1,'crate',printf('Item%d',n),zeroblob(32),'crate',printf('Item%d',n),'public' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO rust_resolution_unit_summary_glob_reexport_routes(summary_id,module_path,target_unit_key,target_module_path,visibility)
            SELECT 1,'crate',unhex(printf('%064x',n)),printf('crate::m%d',n),'public' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO rust_resolution_unit_summary_exports_surface(summary_id,module_path,namespace,name,identity_id,visibility,origin,declaration_kind,occurrences,surface)
            SELECT 1,'crate','type',printf('Item%d',n),1,'public','declaration','struct',1,'test' FROM ids;
            INSERT INTO rust_summary_inventory_seals VALUES(1);
            INSERT INTO rust_resolution_unit_summary_binding_owners(summary_id,owner_handle,module_path,kind,closed) VALUES(1,0,'crate','module',0);
            INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form)
            VALUES(1,0,'value','','UnresolvedImport','workspace',zeroblob(32),'crate','import',0,'unplaced');
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form)
            SELECT 1,0,'value',printf('Item%d',n),'ConditionalExport','workspace',zeroblob(32),'crate','declaration',0,'unplaced' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO rust_resolution_unit_summary_binding_names SELECT 1,0,'type',printf('Item%d',n),1 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO rust_resolution_unit_summary_binding_alternatives(summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,visibility,provider_form)
            SELECT 1,n,0,'type',printf('Item%d',n),zeroblob(32),'crate',printf('Item%d',n),'declaration','anchor','public','none' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,module_item)
            SELECT 1,'crate',0,n,n,'type',printf('Item%d',n),'public',1 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO rust_resolution_unit_summary_gaps SELECT 1,'unknown_activation',printf('crate::m%d',n),jsonb('{}') FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO blobs(id,blob_oid,lang) SELECT n,printf('%040x',n),'rust' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_item_syntax SELECT 1,n,0 FROM ids;").unwrap();
        conn.execute_batch("WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_macro_invocations(provenance,blob_id,occurrence_id,macro_name,start_byte,end_byte)
            SELECT 0,1,n,'example',n,n+1 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_module_declarations(blob_id,declaration_id,module_name,macro_use,test_gated)
            SELECT 1,n,'example',0,0 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_item_contexts(blob_id,occurrence_id,ordinal,context_kind,start_byte,end_byte,provenance,owner_declaration_id)
            SELECT 1,n,n,1,n,n+1,0,n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_item_macro_expansions(blob_id,invocation_occurrence_id,context_occurrence_id,expansion_kind,invocation_start_byte,invocation_end_byte)
            SELECT 1,n,n,1,n,n+1 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_macro_inputs(blob_id,invocation_occurrence_id,start_byte,source,invocation_start_byte)
            SELECT 1,n,n,'example',n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin) SELECT 1,n,n,1 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_item_import_contexts SELECT 1,n,n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_macro_definitions(blob_id,declaration_id,ordinal,is_macro_rules,context_occurrence_id)
            SELECT 1,n,n,1,n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_items(blob_id,item_kind,declaration_id,context_occurrence_id,target_type_occurrence_id)
            SELECT 1,'impl',n,n,n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_items(blob_id,item_kind,declaration_id,context_occurrence_id)
            SELECT 1,'alias',n,n FROM ids UNION ALL SELECT 1,'callable',n,n FROM ids UNION ALL SELECT 1,'value',n,n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO rust_include_edges(blob_id,lang,ordinal,relative_path,file_name,include_start)
            SELECT 1,'rust',n,printf('src/%d.rs',n),printf('%d.rs',n),n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_type_segments(start_byte,end_byte,provenance,blob_id,type_occurrence_id,ordinal,occurrence_id,name)
            SELECT n,n+1,0,1,n,0,n,'Thing' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_rust_reference_contexts(blob_id,semantic_key,source_site,source_occurrence,module_context,cfg_condition)
            SELECT 1,n,n,n,0,jsonb('[]') FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_trait_implementations(blob_id,relation_key,side,position,terminal_spelling,impl_site,impl_start_byte,impl_end_byte)
            SELECT 1,n,'subject',0,'Thing',n,n,n+1 FROM ids UNION ALL SELECT 1,n,'trait',0,'Trait',n,n,n+1 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_inherent_implementations(blob_id,relation_key,position,terminal_spelling,impl_site,impl_start_byte,impl_end_byte,impl_declaration_id)
            SELECT 1,n,0,'Thing',n,n,n+1,n FROM ids;").unwrap();
        conn.execute_batch("WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO code_units(blob_id,lang,unit_key,kind,short_name,identifier,content_qualifier,synthetic,is_type_alias,in_declarations,in_definition_lookup)
            SELECT 1,'rust',n,0,'Thing','Thing','',0,0,1,1 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_declaration_units SELECT 1,n,n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_member_scope_properties(blob_id,definition_semantic_key,scope_head_node_key,scope_kind) SELECT 1,n,n,'type_body' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_member_owner_properties(blob_id,definition_semantic_key,owner_definition_semantic_key,owner_scope_head_node_key,member_kind,member_access,qualifier_compatibility)
            SELECT 1,n,n,n,'field','instance','runtime_or_type' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,source_scope) SELECT 1,n,unhex(printf('%064x',n)),n FROM ids;").unwrap();
        conn.execute("INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(1,1,0,1,'test',1,?1,zeroblob(32))", [crate::analyzer::store::surface_relations::surface_list_digest("rust")]).unwrap();
        conn.execute_batch("WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128) INSERT INTO surface_ids SELECT 1,5,n,n FROM ids;").unwrap();
        conn.execute_batch("WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,body) SELECT 1,n,0,0,0,0,jsonb('[]') FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_rust_declaration_authorities(blob_id,semantic_key,source_site,declaration,module_context,cfg_condition) SELECT 1,n,n,n,0,jsonb('[]') FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_semantic_catalog(blob_id,local_key,shared_identity) SELECT 1,n,n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_item_generic_parameters(start_byte,end_byte,blob_id,declaration_id,ordinal,occurrence_id,syntax_kind) SELECT n,n+1,1,n,0,n,'type_parameter' FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_macro_arms(start_byte,end_byte,provenance,blob_id,declaration_id,ordinal,occurrence_id) SELECT n,n+1,0,1,n,0,n FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO source_rust_types(start_byte,end_byte,provenance,blob_id,occurrence_id,path_kind,leading_absolute) SELECT n,n+1,0,1,n,0,0 FROM ids;").unwrap();

        conn.execute_batch("WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,valid_until,summary_id)
            SELECT printf('%064d',0),'rust',0,zeroblob(32),n,n+1,1 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
            SELECT printf('%064d',0),'rust',0,zeroblob(32),n,1 FROM ids;
            INSERT INTO resolution_unit_summary_reads VALUES(1,0,'context_publication',zeroblob(32),zeroblob(32));
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state,lookup_digest,interface_digest,consumed_count)
            SELECT n+1,'rust','rust_crate',unhex(printf('%064x',n)),unhex(printf('%064x',n)),'test',zeroblob(32),1,zeroblob(32),'complete',zeroblob(32),zeroblob(32),0 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
            SELECT printf('%064d',0),'rust',0,unhex(printf('%064x',n)),1,n+1 FROM ids;
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
            SELECT printf('%064d',0),'rust',0,unhex(printf('%064x',n)),1,n+1 FROM ids;").unwrap();
        conn.execute_batch("INSERT INTO rust_unit_manifest_binding_receipts VALUES(printf('%064d',0),'rust',0,2,'cargo',unhex(printf('%064x',1)),1), (printf('%064d',0),'rust',0,2,'detached',unhex(printf('%064x',1)),1);
            INSERT INTO rust_package_route_active_attempts(workspace_id,lang,generation,revision,incarnation,attempt_id) VALUES(printf('%064d',0),'rust',0,2,1,zeroblob(16));
            INSERT INTO rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity) VALUES(printf('%064d',0),0,2,unhex(printf('%064x',1)));").unwrap();
        conn.execute_batch("WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<128)
            INSERT INTO resolution_unit_summary_dependencies(summary_id,dependency_ordinal,dependency_unit_key,consumed_interface_digest,boundary)
            SELECT n+1,0,zeroblob(32),zeroblob(32),'workspace' FROM ids;").unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let projections: Vec<_> =
                crate::analyzer::store::planner_statistics::pinned_plans::pinned_queries()
                    .into_iter()
                    .filter(|query| query.name.starts_with("native_main_blob_"))
                    .collect();
            assert_eq!(
                projections.len(),
                19,
                "{state}: missing per-blob projections"
            );
            for query in projections {
                let plan = explain_pin(&conn, &query);
                assert!(
                    plan.iter().any(|step| step.starts_with("SEARCH ")),
                    "{} {state}: {plan:?}",
                    query.name
                );
                for step in &plan {
                    assert!(
                        !step.starts_with("SCAN ") && !step.contains("AUTOMATIC"),
                        "{} {state}: {plan:?}",
                        query.name
                    );
                    if step.starts_with("SEARCH ") {
                        assert!(
                            step.contains("blob_id=?"),
                            "{} {state}: unscoped seek: {plan:?}",
                            query.name
                        );
                    }
                }
            }
            for name in [
                "native_demanded_site_identities",
                "native_catalog_shared_ids",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter().any(|step| step.contains("SEARCH")
                        && step.contains("catalog")
                        && step.contains("blob_id=?")),
                    "{name} {state}: {plan:?}"
                );
                assert!(
                    !plan
                        .iter()
                        .any(|step| step.contains("AUTOMATIC") || step.starts_with("SCAN catalog")),
                    "{name} {state}: {plan:?}"
                );
                if name == "native_demanded_site_identities" {
                    assert!(
                        plan.iter().any(|step| step.contains("SEARCH")
                            && step.contains("sites")
                            && step.contains("blob_id=?")
                            && step.contains("source_site=?")),
                        "{name} {state}: {plan:?}"
                    );
                }
            }
            for (name, expected) in [
                (
                    "native_constructor_exhaustiveness",
                    "SEARCH main.source_rust_declaration_properties USING PRIMARY KEY",
                ),
                (
                    "native_constructor_fields",
                    "SEARCH main.source_rust_constructor_fields USING PRIMARY KEY",
                ),
                ("native_constructor_facts", "SEARCH p USING PRIMARY KEY"),
                (
                    "rust_crate_reconciliation_current",
                    "SEARCH rust_crate_reconciliations USING PRIMARY KEY (workspace_id=? AND generation=?",
                ),
                (
                    "rust_detached_failure_scopes",
                    "SEARCH context USING INTEGER PRIMARY KEY (rowid=?",
                ),
                (
                    "native_publication_content_witness",
                    "SEARCH publication USING ",
                ),
                (
                    "native_publication_unchanged_consumed_provider",
                    "SEARCH consumed USING ",
                ),
                (
                    "native_publication_selected_identities",
                    "SEARCH rust_versions USING ",
                ),
                (
                    "native_publication_crosswalk",
                    "SEARCH version USING PRIMARY KEY (workspace_id=? AND lang=? AND generation=? AND unit_key=?",
                ),
                (
                    "native_publication_check",
                    "SEARCH versions USING INDEX resolution_unit_summary_versions_summary (summary_id=? AND workspace_id=? AND lang=? AND generation=? AND unit_key=?",
                ),
                (
                    "native_publication_selections",
                    "SEARCH versions USING INDEX resolution_unit_summary_versions_summary (summary_id=? AND workspace_id=? AND lang=? AND generation=? AND unit_key=?",
                ),
                (
                    "native_loader_source_declarations",
                    "SEARCH m USING COVERING INDEX source_declaration_units_unit (blob_id=?",
                ),
                (
                    "native_loader_enum_containers",
                    "SEARCH s USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_loader_enum_scope_census",
                    "SEARCH node USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_loader_bridged_enum_variants",
                    "SEARCH s USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_foreign_authority_alternatives",
                    "SEARCH g USING INDEX rust_resolution_unit_summary_generated_names_name (name=? AND namespace=? AND summary_id=? AND module_path=?",
                ),
                (
                    "native_foreign_authority_blockers",
                    "SEARCH b USING PRIMARY KEY (summary_id=? AND owner_handle=? AND namespace=? AND name=?",
                ),
                (
                    "native_foreign_crate_name",
                    "SEARCH c USING INTEGER PRIMARY KEY (rowid=?",
                ),
                (
                    "native_foreign_bindings",
                    "SEARCH e USING INDEX rust_resolution_unit_summary_exports_surface_point (summary_id=?",
                ),
                (
                    "native_foreign_surface_bindings",
                    "SEARCH e USING INDEX rust_resolution_unit_summary_exports_surface_point (summary_id=?",
                ),
                ("native_foreign_surface_inventories", "SEARCH g USING "),
                ("native_foreign_binding_macro", "SEARCH g USING "),
                (
                    "native_foreign_binding_root",
                    "SEARCH r USING PRIMARY KEY (summary_id=?",
                ),
                (
                    "native_foreign_unproven",
                    "SEARCH o USING COVERING INDEX rust_summary_module_owner (summary_id=?",
                ),
                (
                    "native_foreign_surface_aliases",
                    "SEARCH r USING PRIMARY KEY (summary_id=?",
                ),
                (
                    "native_foreign_surface_lookup_aliases",
                    "SEARCH r USING PRIMARY KEY (summary_id=?",
                ),
                ("native_foreign_open", "SEARCH g USING "),
                (
                    "native_foreign_explicit_names",
                    "SEARCH n USING PRIMARY KEY (summary_id=?",
                ),
                ("native_foreign_conflict", "SEARCH g USING "),
                ("native_foreign_uncertain", "SEARCH g USING "),
                ("native_foreign_ambiguity", "SEARCH g USING "),
                ("native_foreign_pending", "SEARCH g USING "),
                ("native_foreign_gap_names", "SEARCH g USING "),
                (
                    "native_foreign_impl_declaration_groups",
                    "SEARCH e USING INDEX rust_resolution_unit_summary_exports_surface_point (summary_id=?",
                ),
                (
                    "native_foreign_containers",
                    "SEARCH c USING PRIMARY KEY (summary_id=?",
                ),
                (
                    "native_foreign_reexport_steps",
                    "SEARCH r USING COVERING INDEX rust_resolution_unit_summary_reexport_routes_target (summary_id=?",
                ),
                (
                    "native_foreign_glob_steps",
                    "SEARCH r USING PRIMARY KEY (summary_id=?",
                ),
                (
                    "native_foreign_canonical_declarations",
                    "SEARCH e USING INDEX rust_resolution_unit_summary_exports_surface_point (summary_id=? AND module_path=? AND namespace=? AND name=? AND surface=?",
                ),
                (
                    "native_foreign_macro_use",
                    "SEARCH e USING INDEX rust_resolution_unit_summary_exports_surface_module (summary_id=?",
                ),
                (
                    "native_foreign_surface_lookup",
                    "SEARCH e USING INDEX rust_resolution_unit_summary_exports_surface_point (summary_id=? AND module_path=? AND namespace=? AND name=? AND surface=?",
                ),
                (
                    "native_foreign_surface_globs",
                    "SEARCH r USING PRIMARY KEY (summary_id=? AND module_path=?",
                ),
                (
                    "native_loader_extern_alias_imports",
                    "SEARCH target USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_loader_member_imports",
                    "SEARCH target USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_loader_import_module_first_segment",
                    "SEARCH target USING PRIMARY KEY (blob_id=?",
                ),
                ("native_loader_module_inventory", "SEARCH i USING INDEX "),
                (
                    "native_loader_shared_identity",
                    "SEARCH main.resolution_identities USING INTEGER PRIMARY KEY (rowid=?",
                ),
                (
                    "native_loader_member_extent",
                    "SEARCH m USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_loader_module_scopes",
                    "SEARCH d USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_loader_impl_segments",
                    "SEARCH main.resolution_trait_implementations USING PRIMARY KEY (blob_id=?",
                ),
                ("native_loader_unbridged_enum_variants", "SEARCH "),
                (
                    "native_loader_module_resolution_scope",
                    "SEARCH main.source_rust_module_scopes USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_loader_declaration_export_sites",
                    "SEARCH s USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_loader_additional_definition_namespaces",
                    "SEARCH main.resolution_additional_definition_namespaces USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_macro_unlowered_declarations",
                    "SEARCH d USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_macro_unlowered_bridges",
                    "SEARCH b USING COVERING INDEX source_native_declaration_bridges_declaration (blob_id=?",
                ),
                (
                    "native_macro_gap_reasons",
                    "SEARCH main.resolution_gap_reasons USING COVERING INDEX resolution_gap_reasons_site (blob_id=?",
                ),
                (
                    "native_macro_expansions",
                    "SEARCH e USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_macro_include_edges",
                    "SEARCH main.rust_include_edges USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_macro_context_items",
                    "SEARCH source_rust_items USING PRIMARY KEY (blob_id=? AND item_kind=?",
                ),
                (
                    "native_impl_declarations",
                    "SEARCH segment USING PRIMARY KEY (blob_id=?)",
                ),
                (
                    "native_impl_sources",
                    "SEARCH subject USING PRIMARY KEY (blob_id=?",
                ),
                (
                    "native_macro_blocked_contexts",
                    "SEARCH main.source_rust_item_macro_expansions USING PRIMARY KEY (blob_id=?)",
                ),
                (
                    "native_gap_blob_identities",
                    "SEARCH b USING INTEGER PRIMARY KEY",
                ),
                (
                    "native_witness_blob_identity",
                    "SEARCH main.blobs USING INTEGER PRIMARY KEY",
                ),
                (
                    "native_macro_declaration_cfg",
                    "SEARCH main.source_rust_declaration_properties USING PRIMARY KEY",
                ),
                (
                    "native_macro_module_names",
                    "SEARCH main.source_rust_module_declarations USING PRIMARY KEY",
                ),
                (
                    "native_macro_item_syntax",
                    "SEARCH main.source_rust_item_syntax USING PRIMARY KEY",
                ),
                (
                    "native_macro_contexts",
                    "SEARCH main.source_rust_item_contexts USING PRIMARY KEY",
                ),
                (
                    "native_macro_invocation_name",
                    "SEARCH main.source_rust_macro_invocations USING PRIMARY KEY",
                ),
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter().any(|step| step.starts_with(expected)),
                    "{name} {state}: {plan:?}"
                );
                assert!(
                    !plan
                        .iter()
                        // json_tree iterates only the bound gap-detail document.
                        .any(|step| (step.starts_with("SCAN ")
                            && !(name == "native_gap_blob_identities" && step.starts_with("SCAN tree VIRTUAL TABLE"))
                            // json_each iterates only the bound blob-id list.
                            && !(matches!(name, "native_macro_gap_reasons" | "native_macro_expansions" | "native_macro_unlowered_bridges") && step.starts_with("SCAN json_each VIRTUAL TABLE")))
                            // Writer scalar expressions iterate one constant row.

                            // Detached failure lists come from bound JSON arrays.
                            && !(name == "rust_detached_failure_scopes" && step.starts_with("SCAN json_each VIRTUAL TABLE"))
                            // Publication checks iterate the bound request array and a constant row.
                            && !(name.starts_with("native_publication_") && (step.starts_with("SCAN requested VIRTUAL TABLE") || step.starts_with("SCAN selected VIRTUAL TABLE") || step.starts_with("SCAN json_each VIRTUAL TABLE") || step == "SCAN carried" || step == "SCAN CONSTANT ROW"))
                            // The foreign wrapper scans only request JSON and its materialized key selections.
                            && !(name.starts_with("native_foreign_") && (step.contains("VIRTUAL TABLE") || step == "SCAN k" || step.starts_with("SCAN native_selected") || step.starts_with("SCAN (subquery") || ["SCAN evaluated", "SCAN classified", "SCAN counted", "SCAN gaps", "SCAN macros", "SCAN shadows", "SCAN CONSTANT ROW"].contains(&step.as_str()) || (name == "native_foreign_pending" && step == "SCAN i") || (name == "native_foreign_gap_names" && step == "SCAN e") || (name == "native_foreign_authority_blockers" && ["SCAN s", "SCAN c", "SCAN blockers"].contains(&step.as_str()))))
                            || (step.contains("AUTOMATIC")
                                // carried is the bounded, charged request selection.
                                && !(name == "native_publication_selected_identities" && step.starts_with("SEARCH carried USING AUTOMATIC "))
                                // native_selected is bounded by admitted request selections.
                                && !(name.starts_with("native_foreign_") && step.starts_with("SEARCH native_selected USING AUTOMATIC COVERING INDEX (crate_key=?)"))
                                // m and found derive from selected, summary-keyed blocker seeks.
                                && !(name == "native_foreign_authority_blockers" && (step.starts_with("SEARCH m USING AUTOMATIC COVERING INDEX") || step.starts_with("SEARCH found USING AUTOMATIC COVERING INDEX")))
                                // g is the request-keyed, summary-seeking generated-name selector.
                                && !(name == "native_foreign_authority_alternatives" && step.starts_with("SEARCH g USING AUTOMATIC COVERING INDEX"))
)),
                    "{name} {state}: {plan:?}"
                );
                if name == "native_publication_content_witness" {
                    let reads: Vec<_> = plan
                        .iter()
                        .filter(|step| step.starts_with("SEARCH publication USING "))
                        .collect();
                    assert!(
                        reads.len() == 2 && reads.iter().all(|step| step.contains("summary_id=?")),
                        "{name} {state}: both reads must be summary-bounded: {plan:?}"
                    );
                }
                if name == "native_publication_unchanged_consumed_provider" {
                    assert!(
                        plan.iter()
                            .any(|step| step.starts_with("SEARCH consumed USING ")
                                && step.contains("summary_id=?")),
                        "{name} {state}: dependency lookup must be summary-bounded: {plan:?}"
                    );
                }
                if name.starts_with("native_foreign_") {
                    for step in plan.iter().filter(|step| {
                        step.starts_with("SEARCH ")
                            && !step.starts_with("SEARCH native_selected ")
                            && !(name == "native_foreign_authority_blockers"
                                && step.starts_with("SEARCH found USING AUTOMATIC COVERING INDEX"))
                    }) {
                        assert!(
                            step.contains("summary_id=?") || step.contains("rowid=?"),
                            "{name} {state}: unscoped seek: {plan:?}"
                        );
                    }
                }
                let required: &[&str] = match name {
                    "native_publication_unchanged_consumed_provider" => {
                        &["SEARCH current USING INTEGER PRIMARY KEY (rowid=?"]
                    }
                    "native_loader_source_declarations" => &[
                        "SEARCH u USING PRIMARY KEY (blob_id=?",
                        "SEARCH d USING PRIMARY KEY (blob_id=?",
                        "SEARCH source_declarations USING PRIMARY KEY (blob_id=?",
                        "SEARCH p USING PRIMARY KEY (blob_id=?",
                    ],
                    "native_loader_enum_containers" => &[
                        "SEARCH m USING COVERING INDEX resolution_member_scope_properties_type_owner (blob_id=?",
                        "SEARCH b USING PRIMARY KEY (blob_id=?",
                    ],
                    "native_loader_enum_scope_census" => &[
                        "SEARCH sets USING COVERING INDEX sqlite_autoindex_surface_sets_1 (blob_id=?",
                        "SEARCH ids USING PRIMARY KEY (set_id=?",
                    ],
                    "native_loader_bridged_enum_variants" => &[
                        "SEARCH owner USING INDEX sqlite_autoindex_resolution_member_owner_properties_2 (blob_id=?",
                        "SEARCH b USING PRIMARY KEY (blob_id=?",
                        "SEARCH n USING PRIMARY KEY (blob_id=?",
                    ],
                    "rust_crate_reconciliation_current" => &[
                        "SEARCH rust_unit_manifest_binding_receipts EXISTS USING PRIMARY KEY (workspace_id=?",
                        "SEARCH rust_package_route_active_attempts USING PRIMARY KEY (workspace_id=?",
                    ],
                    "rust_detached_failure_scopes" => &[
                        "SEARCH unit USING COVERING INDEX selected_rust_unit_summaries_summary (summary_id=?",
                        "SEARCH unverified USING INTEGER PRIMARY KEY (rowid=?",
                    ],
                    "native_publication_selected_identities" => &[
                        "SEARCH versions USING PRIMARY KEY (workspace_id=? AND lang=? AND generation=? AND unit_key=?",
                        "SEARCH candidate USING INTEGER PRIMARY KEY (rowid=?",
                        "SEARCH context USING PRIMARY KEY (summary_id=?",
                    ],
                    "native_publication_crosswalk" => &[
                        "SEARCH crosswalk USING PRIMARY KEY (workspace_id=? AND lang=? AND generation=? AND unit_key=?",
                        "SEARCH header USING INTEGER PRIMARY KEY (rowid=?",
                    ],
                    "native_publication_check" | "native_publication_selections" => &[
                        "SEARCH rust_versions USING PRIMARY KEY (workspace_id=? AND lang=? AND generation=? AND unit_key=?",
                        "SEARCH summaries USING INTEGER PRIMARY KEY (rowid=?",
                        "SEARCH publication_contexts USING INTEGER PRIMARY KEY (rowid=?",
                    ],
                    "native_loader_declaration_export_sites" => {
                        &["SEARCH b USING PRIMARY KEY (blob_id=?"]
                    }
                    "native_macro_unlowered_declarations" => {
                        &["SEARCH p USING PRIMARY KEY (blob_id=?"]
                    }
                    "native_macro_unlowered_bridges" => &["SEARCH s USING PRIMARY KEY (blob_id=?"],
                    "native_loader_extern_alias_imports" => &[
                        "SEARCH source USING PRIMARY KEY (blob_id=?",
                        "SEARCH context USING PRIMARY KEY (blob_id=?",
                        "SEARCH segment USING PRIMARY KEY (blob_id=?",
                    ],
                    "native_loader_member_imports" => &[
                        "SEARCH source USING PRIMARY KEY (blob_id=?",
                        "SEARCH context USING PRIMARY KEY (blob_id=?",
                        "SEARCH d USING PRIMARY KEY (blob_id=?",
                        "SEARCH segment USING PRIMARY KEY (blob_id=?",
                    ],
                    "native_loader_import_module_first_segment" => &[
                        "SEARCH source USING PRIMARY KEY (blob_id=?",
                        "SEARCH segment USING PRIMARY KEY (blob_id=?",
                        "SEARCH full_segment USING PRIMARY KEY (blob_id=?",
                        "SEARCH last_segment USING PRIMARY KEY (blob_id=?",
                    ],
                    "native_loader_module_inventory" => &["SEARCH d USING PRIMARY KEY (blob_id=?"],
                    "native_loader_member_extent" => &[
                        "SEARCH s USING PRIMARY KEY (blob_id=?",
                        "SEARCH d USING PRIMARY KEY (blob_id=?",
                    ],
                    "native_loader_module_scopes" => &[
                        "SEARCH s USING INDEX sqlite_autoindex_source_rust_module_scopes_2 (blob_id=?",
                    ],
                    "native_loader_impl_segments" => &[
                        "SEARCH main.resolution_inherent_implementations USING PRIMARY KEY (blob_id=?",
                    ],
                    "native_foreign_authority_blockers" => &[
                        "SEARCH o USING COVERING INDEX rust_summary_module_owner (summary_id=?",
                        "SEARCH matching USING PRIMARY KEY (summary_id=?",
                    ],
                    "native_foreign_bindings" => &[
                        "SEARCH e USING INDEX rust_resolution_unit_summary_exports_surface_point (summary_id=? AND module_path=? AND namespace=? AND name=?",
                    ],
                    "native_foreign_unproven" => {
                        &["SEARCH a USING INDEX rust_summary_alternatives_owner (summary_id=?"]
                    }
                    "native_foreign_surface_aliases" | "native_foreign_surface_lookup_aliases" => {
                        &[
                            "SEARCH e USING COVERING INDEX rust_resolution_unit_summary_exports_surface_point (summary_id=?",
                        ]
                    }
                    "native_foreign_conflict" => &[
                        "SEARCH d USING INDEX rust_resolution_unit_summary_exports_surface_point (summary_id=?",
                    ],
                    "native_foreign_reexport_steps" => &[
                        "SEARCH e USING INDEX rust_resolution_unit_summary_exports_surface_point (summary_id=?",
                    ],
                    "native_macro_expansions" => &[
                        "SEARCH i USING PRIMARY KEY (blob_id=?",
                        "SEARCH h USING PRIMARY KEY (blob_id=?",
                    ],
                    "native_macro_context_items" => {
                        &["SEARCH main.source_rust_item_contexts USING PRIMARY KEY (blob_id=?"]
                    }
                    "native_impl_declarations" => &[
                        "SEARCH source_rust_items USING COVERING INDEX source_rust_items_fk_target_type_occurrence_id (target_type_occurrence_id=? AND blob_id=?",
                    ],
                    "native_impl_sources" => &[
                        "SEARCH implemented USING PRIMARY KEY (blob_id=?",
                        "SEARCH context USING PRIMARY KEY (blob_id=?",
                        "SEARCH main.resolution_inherent_implementations USING PRIMARY KEY (blob_id=?",
                    ],
                    "native_macro_blocked_contexts" => &[
                        "SEARCH main.source_rust_item_import_contexts USING PRIMARY KEY (blob_id=?",
                        "SEARCH main.source_rust_macro_definitions USING PRIMARY KEY (blob_id=?",
                    ],
                    _ => &[],
                };
                for expected in required {
                    assert!(
                        plan.iter().any(|step| step.starts_with(expected)),
                        "{name} {state}: {plan:?}"
                    );
                }
                if name == "native_publication_selected_identities" {
                    assert!(
                        plan.iter()
                            .any(|step| step.starts_with("SEARCH rust_versions USING ")
                                && step.contains("workspace_id=?")
                                && step.contains("generation=?")
                                && step.contains("unit_key=?")),
                        "{name} {state}: {plan:?}"
                    );
                }
                if name == "native_foreign_binding_macro" {
                    assert!(
                        plan.iter().any(|step| step.starts_with("SEARCH g USING ")
                            && step.contains("(summary_id=? AND module_path=?")),
                        "{name} {state}: {plan:?}"
                    );
                }
                if name == "native_foreign_surface_inventories" {
                    assert!(
                        plan.iter().any(|step| step.starts_with("SEARCH g USING ")
                            && step.contains("summary_id=?")),
                        "{name} {state}: {plan:?}"
                    );
                }
                if name == "native_loader_module_inventory" {
                    assert!(
                        plan.iter()
                            .any(|step| step.starts_with("SEARCH i USING INDEX ")
                                && step.contains("blob_id=?")),
                        "{name} {state}: {plan:?}"
                    );
                }
                if name == "native_loader_unbridged_enum_variants" {
                    assert!(
                        plan.iter()
                            .any(|step| step.starts_with("SEARCH context USING")
                                && step.contains("(blob_id=?")),
                        "{name} {state}: {plan:?}"
                    );
                    assert!(
                        plan.iter()
                            .any(|step| step.starts_with("SEARCH source_rust_items USING")
                                && step.contains("blob_id=?")),
                        "{name} {state}: {plan:?}"
                    );
                }
                if name == "native_constructor_facts" {
                    assert!(
                        plan.iter()
                            .any(|step| step.starts_with("SEARCH f USING PRIMARY KEY")),
                        "{name} {state}: {plan:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21049: store-wide method count changed rarity for unrelated blobs"
    )]
    fn go_method_count_ignores_unselected_blobs_and_deduplicates_mounts() {
        use crate::analyzer::resolution::{SemanticId, SharedNameId};
        use crate::analyzer::store::resolution::TypedFactRelation;
        use crate::analyzer::store::resolution_operation::go_hierarchy::go_rarest_method_lookup;
        use crate::analyzer::store::resolution_typed::GoLookupReadKey;
        use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        store
            .select_writer_workspace_snapshots(&conn, &HashMap::default())
            .unwrap();
        crate::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        let workspace = "a".repeat(64);
        conn.execute(
            "INSERT INTO go_context_publications VALUES(1,1,?1,'go',1,1,NULL,?2,?2,1,jsonb('[]'))",
            rusqlite::params![workspace, [1_u8; 32]],
        )
        .unwrap();
        conn.execute("INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key) VALUES(1,1,'p','p','','p',?1,1,jsonb('[]'),?1)", [[1_u8; 32]]).unwrap();
        conn.execute(
            "INSERT INTO temp.selected_workspace_revisions VALUES(?1,'go',1,1)",
            [&workspace],
        )
        .unwrap();
        for id in 1..=3_i64 {
            let path = format!("{id}.go");
            conn.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,?2,'go',1,?3,?4,?5,1)", rusqlite::params![id, workspace, path, "b".repeat(40), "c".repeat(64)]).unwrap();
            conn.execute("INSERT INTO go_package_files VALUES(1,'go',?1)", [&path])
                .unwrap();
            conn.execute("INSERT INTO temp.selected_resolution_mounts(mount_ordinal,file_version_id,blob_id,storage_language,persisted_relative_path) VALUES(?1,?1,?2,'go',?3)", rusqlite::params![id, if id == 2 { 1 } else { id }, path]).unwrap();
            conn.execute(
                "INSERT INTO temp.selected_resolution_scope_mounts VALUES(?1)",
                [id],
            )
            .unwrap();
        }
        conn.execute_batch(
            "INSERT INTO resolution_typed_fact_lookups VALUES(1,22,10),(1,22,20),(3,22,20)",
        )
        .unwrap();
        let counts = || {
            [10_i64, 20].map(|identity| conn.query_row(
                crate::analyzer::store::resolution_operation::go_hierarchy::GO_METHOD_LOOKUP_COUNT_SQL.as_str(),
                rusqlite::params![identity, 1], |row| row.get::<_, i64>(0)).unwrap())
        };
        let keys: Vec<_> = [10_i64, 20]
            .into_iter()
            .map(|identity| GoLookupReadKey {
                relation: TypedFactRelation::InterfaceMethodLookup,
                name: SemanticId::shared_name(SharedNameId::interned(identity)),
                identity_id: Some(identity),
                selection_fingerprint: [0; 32],
            })
            .collect();
        let selected = || {
            go_rarest_method_lookup(
                &conn,
                1,
                &keys,
                &CancellationToken::new(),
                &ResolutionSession::unbounded(),
            )
            .unwrap()
        };
        assert_eq!(counts(), [1, 2]);
        assert_eq!(selected(), (Some(keys[0].name), false));
        conn.execute_batch(
            "INSERT INTO resolution_typed_fact_lookups VALUES(10,22,10),(11,22,10),(12,22,10)",
        )
        .unwrap();
        let global: Vec<i64> = [10_i64, 20].into_iter().map(|identity| conn.query_row(
            "SELECT COUNT(*) FROM resolution_typed_fact_lookups WHERE relation=22 AND identity_id=?1",
            [identity], |row| row.get(0),
        ).unwrap()).collect();
        assert_eq!(global, [4, 2]);
        assert_eq!(counts(), [1, 2]);
        assert_eq!(selected(), (Some(keys[0].name), false));
        conn.execute(
            "DELETE FROM temp.selected_resolution_scope_mounts WHERE mount_ordinal=3",
            [],
        )
        .unwrap();
        assert_eq!(counts(), [1, 1]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23259: queries asked once per lookup read every reference site of a 45,000-line module"
    )]
    fn python_lookup_queries_seek_without_statistics() {
        use crate::analyzer::store::planner_statistics::pinned_plans::{explain_pin, pinned};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        crate::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(&conn);
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (name, allowed) in [
                ("python_reference_site", ""),
                // Bounded by the module's import statements.
                (
                    "python_source_import_site",
                    "SEARCH main.resolution_root_import_demands USING PRIMARY KEY (blob_id=?)",
                ),
                ("python_module_rebinding_candidate", "SCAN CONSTANT ROW"),
                ("python_member_reference", "SCAN matched"),
                ("python_decorator_qualifier_prefix", "SCAN qualifier"),
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter().any(|step| step.starts_with("SEARCH")),
                    "{state} {name}: {plan:?}"
                );
                for step in plan.iter().filter(|step| *step != allowed) {
                    // A blob-only seek, or one by a column being present, reads
                    // rows of the whole blob.
                    assert!(
                        !step.ends_with("(blob_id=?)")
                            && !step.contains("AUTOMATIC")
                            && !step.contains("reference_source_site>?")
                            && !step.starts_with("SCAN"),
                        "{state} {name}: {plan:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn go_method_count_seeks_selected_membership() {
        use crate::analyzer::store::planner_statistics::pinned_plans::{explain_pin, pinned};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        crate::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(&conn);
        let query = pinned("go_method_lookup_count");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &query);
            assert!(
                plan.iter().any(|step| step.contains(
                    "SEARCH l USING COVERING INDEX resolution_typed_fact_lookups_identity"
                )),
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter().any(|step| step.contains(
                    "SEARCH mount USING INDEX selected_resolution_mounts_blob_ordinal (blob_id=?)"
                )),
                "{state}: {plan:?}"
            );
            for table in [
                "mount",
                "scope",
                "versions",
                "source",
                "package",
                "publication",
            ] {
                assert!(
                    plan.iter()
                        .any(|step| step.starts_with(&format!("SEARCH {table} USING"))),
                    "{state} missing {table} seek: {plan:?}"
                );
            }
            assert!(
                !plan.iter().any(|step| step.starts_with("SCAN l")
                    || step.starts_with("SCAN mount ")
                    || step.starts_with("SCAN scope ")
                    || step.starts_with("SCAN versions")
                    || step.starts_with("SCAN source")
                    || step.starts_with("SCAN package")
                    || step.starts_with("SCAN publication")),
                "{state}: {plan:?}"
            );
        }
    }

    #[test]
    fn retained_summary_conflicts_seek_by_summary() {
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use rusqlite::types::Value;

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        crate::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(&conn);
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = crate::analyzer::store::planner_statistics::pinned_plans::plan_rows_for_sql(
                &conn,
                crate::analyzer::store::rust_unit_summaries::RETAINED_UNIT_SQL_LOCAL,
                &[
                    Value::Integer(1),
                    Value::Text("w".into()),
                    Value::Integer(1),
                    Value::Integer(1),
                    Value::Blob(vec![0; 32]),
                    Value::Null,
                    Value::Blob(vec![0; 32]),
                ],
            )
            .unwrap();
            assert!(
                plan.iter().any(
                    |step| step.contains("resolution_unit_summary_versions_summary")
                        && step.contains("summary_id=?")
                ),
                "{state}: {plan:?}"
            );
            let plans = [
                (
                    crate::analyzer::store::rust_unit_summaries::STAGE_EXACT_CARRIED_SQL_LOCAL,
                    vec![
                        Value::Integer(1),
                        Value::Text("w".into()),
                        Value::Integer(1),
                        Value::Integer(1),
                        Value::Integer(1),
                        Value::Blob(vec![0; 32]),
                        Value::Null,
                        Value::Blob(vec![0; 32]),
                    ],
                ),
                (
                    crate::analyzer::store::rust_unit_summaries::RUST_LIVE_SUMMARY_SQL,
                    vec![
                        Value::Text("w".into()),
                        Value::Integer(1),
                        Value::Blob(vec![0; 32]),
                        Value::Integer(1),
                        Value::Text("epoch".into()),
                        Value::Blob(vec![0; 32]),
                    ],
                ),
            ];
            for (sql, params) in plans {
                let plan =
                    crate::analyzer::store::planner_statistics::pinned_plans::plan_rows_for_sql(
                        &conn, sql, &params,
                    )
                    .unwrap();
                assert!(
                    plan.iter().any(|step| step
                        .contains("resolution_unit_summary_versions_summary")
                        && step.contains("summary_id=?")),
                    "{state}: {plan:?}"
                );
            }
        }
    }

    #[test]
    fn missing_frontier_candidates_seek_by_summary() {
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        let query = crate::analyzer::store::planner_statistics::pinned_plans::pinned(
            "rust_crate_content_missing_frontiers",
        );
        let check = |conn: &rusqlite::Connection, state: &str| {
            let plan =
                crate::analyzer::store::planner_statistics::pinned_plans::explain_pin(conn, &query);
            assert!(
                plan.iter().any(|step| step
                    .contains("SEARCH frontier USING INDEX rust_content_frontiers_summary")),
                "{state}: {plan:?}"
            );
            assert!(
                !plan.iter().any(|step| step.starts_with("SCAN frontier")
                    || step.starts_with("SCAN rust_content_frontiers")),
                "{state}: {plan:?}"
            );
        };
        {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            crate::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(&conn);
            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                check(&conn, &state.to_string());
            }
        }
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        crate::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(&conn);
        for state in ["no statistics", "empty analysis", "populated analysis"] {
            if state == "empty analysis" {
                conn.execute_batch("ANALYZE main").unwrap();
            }
            if state == "populated analysis" {
                conn.execute_batch("PRAGMA foreign_keys=OFF; WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<256) INSERT INTO rust_content_frontiers(workspace_id,generation,consumer_unit,summary_id,attested,raw_input,content_key,derivation_identity,captured_identities_digest,publication_context,provider_count,reader_count,key_count,footprint_count) SELECT printf('%064d',i),0,zeroblob(32),1,0,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),0,0,0,0 FROM n; ANALYZE main;").unwrap();
            }
            check(&conn, state);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#7573: fixed store reads bypassed the statement cache")]
    fn fixed_sql_in_native_adapter_store_files_uses_the_statement_cache() {
        #[derive(Default)]
        struct DirectFixedSql(Vec<String>);
        impl<'ast> Visit<'ast> for DirectFixedSql {
            fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
                if item.attrs.iter().any(|attr| attr.path().is_ident("test")) {
                    return;
                }
                syn::visit::visit_item_fn(self, item);
            }
            fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
                if item.attrs.iter().any(|attr| {
                    attr.path().is_ident("cfg")
                        && attr
                            .parse_args::<syn::Path>()
                            .is_ok_and(|path| path.is_ident("test"))
                }) {
                    return;
                }
                syn::visit::visit_item_mod(self, item);
            }
            fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
                if matches!(
                    call.method.to_string().as_str(),
                    "query_row" | "prepare" | "execute" | "query_map"
                ) && let Some(first) = call.args.first()
                    && (matches!(
                        first,
                        syn::Expr::Lit(syn::ExprLit {
                            lit: syn::Lit::Str(_),
                            ..
                        })
                    ) || matches!(first, syn::Expr::Path(path) if path.path.segments.last().is_some_and(|segment| segment.ident.to_string().chars().all(|ch| ch.is_ascii_uppercase() || ch == '_'))))
                {
                    self.0.push(call.method.to_string());
                }
                syn::visit::visit_expr_method_call(self, call);
            }
        }
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/analyzer/store");
        let mut files: Vec<_> = walkdir::WalkDir::new(root.join("resolution_operation"))
            .into_iter()
            .map(|entry| entry.unwrap().into_path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
            .collect();
        files.extend(
            std::fs::read_dir(&root)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| {
                    let name = path.file_name().unwrap().to_string_lossy();
                    path.extension().is_some_and(|ext| ext == "rs")
                        && ["python_", "go_", "jvm_", "rust_"]
                            .iter()
                            .any(|prefix| name.starts_with(prefix))
                }),
        );
        files.push(root.join("rust_unit_summaries/currentness.rs"));
        retain_production_files(&mut files, &root);
        files.sort();
        // Scans resolution_operation/, the root store files prefixed python_,
        // go_, jvm_, or rust_, and the extracted Rust summary checks. The C#
        // adapter files (csharp_) and the other store files are not scanned yet (#8637).
        // Allowed exceptions are listed here with their reasons. There are none.
        const ALLOWLIST: &[&str] = &[];
        let mut failures = Vec::new();
        for file in files {
            let mut visitor = DirectFixedSql::default();
            visitor.visit_file(&syn::parse_file(&std::fs::read_to_string(&file).unwrap()).unwrap());
            if !visitor.0.is_empty() && !ALLOWLIST.contains(&file.to_str().unwrap()) {
                failures.push((file, visitor.0));
            }
        }
        assert!(
            failures.is_empty(),
            "fixed SQL bypasses the statement cache: {failures:?}"
        );
    }
    impl<'ast> Visit<'ast> for Registry {
        fn visit_expr_macro(&mut self, expression: &'ast syn::ExprMacro) {
            if expression.mac.path.is_ident("format") {
                use syn::parse::Parser;
                let arguments =
                    syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                        .parse2(expression.mac.tokens.clone())
                        .unwrap();
                for argument in &arguments {
                    syn::visit::visit_expr(self, argument);
                }
            }
            syn::visit::visit_expr_macro(self, expression);
        }

        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            if item.attrs.iter().any(|attr| {
                attr.path().is_ident("cfg")
                    && attr
                        .parse_args::<syn::Path>()
                        .is_ok_and(|path| path.is_ident("test"))
            }) {
                return;
            }
            syn::visit::visit_item_mod(self, item);
        }

        fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
            self.referenced
                .insert(path.path.segments.last().unwrap().ident.to_string());
            syn::visit::visit_expr_path(self, path);
        }

        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            if item.attrs.iter().any(|attr| attr.path().is_ident("test")) {
                return;
            }
            self.scope.push(item.sig.ident.to_string());
            syn::visit::visit_item_fn(self, item);
            self.scope.pop();
        }

        fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
            self.record(&item.ident.to_string(), &item.expr);
            syn::visit::visit_item_const(self, item);
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if call.method == "execute_batch"
                && let Some(sql) = call.args.first()
            {
                self.record("schema", sql);
            }
            if (call.method == "execute" || call.method == "query_row")
                && let Some(sql) = call.args.first()
            {
                self.record(&call.method.to_string(), sql);
            }
            if call.method == "prepare_cached" || call.method == "prepare" {
                match call.args.first().unwrap() {
                    syn::Expr::Lit(_) | syn::Expr::Macro(_) => {
                        self.record(&call.method.to_string(), &call.args[0])
                    }
                    syn::Expr::Path(path) => {
                        let name = path.path.segments.last().unwrap().ident.to_string();
                        if name.chars().any(|ch| ch.is_ascii_lowercase()) {
                            self.dynamic.push(format!(
                                "{}::{}: runtime SQL variable {name}",
                                self.file.display(),
                                self.scope.join("::")
                            ));
                        }
                        self.prepared.insert(name);
                    } // The constant's declaration is registered above.
                    other => self.dynamic.push(format!(
                        "{}::{:?}: {other:?}",
                        self.file.display(),
                        self.scope
                    )),
                }
            }
            syn::visit::visit_expr_method_call(self, call);
        }
    }
    /// Create the TEMP views that production generates in code instead of
    /// declaring them as literal `CREATE TEMP` statements, so a planner of the
    /// registered statements can prepare every one. The Go and Python
    /// unit-summary statements read the generated surface views (#11183).
    #[doc(hidden)]
    pub fn install_generated_views(
        conn: &rusqlite::Connection,
    ) -> crate::analyzer::store::Result<()> {
        use crate::analyzer::store::{go_unit_summaries, surface_relations};
        crate::analyzer::store::rust_crates::derivation::register_export_functions(conn)?;
        surface_relations::create_surface_views(conn, surface_relations::PYTHON_RELATIONS)?;
        go_unit_summaries::install_go_summary_surface_views(conn)
    }

    /// Keep the diagnostic writer schema attached while the registry plans SQL.
    #[doc(hidden)]
    pub fn attach_rust_writer_stage(conn: &rusqlite::Connection) -> Result<impl Drop + '_> {
        crate::analyzer::store::planner_statistics::pinned_plans::prepare_staged_writer_replay(conn)
    }

    /// Source files and directories Rust compiles only through a
    /// `#[cfg(test)]` module declaration.
    ///
    /// The registry parses each source file on its own, so a test module file
    /// carries no test attribute of its own; the attribute is on the `mod`
    /// declaration in its parent. Fixture SQL in such a file, such as a
    /// `CREATE TEMP ... AS SELECT` helper, must never enter the production
    /// schema registry.
    pub(crate) fn test_gated_sources(root: &std::path::Path) -> Vec<PathBuf> {
        struct ModuleDeclarations {
            path_dir: PathBuf,
            module_dir: PathBuf,
            inline: bool,
            test: bool,
            gated: Vec<PathBuf>,
        }
        impl ModuleDeclarations {
            fn new(file: &std::path::Path) -> Self {
                let path_dir = file.parent().unwrap().to_owned();
                let stem = file.file_stem().unwrap().to_string_lossy();
                let module_dir = if matches!(stem.as_ref(), "mod" | "lib" | "main") {
                    path_dir.clone()
                } else {
                    path_dir.join(stem.as_ref())
                };
                Self {
                    path_dir,
                    module_dir,
                    inline: false,
                    test: false,
                    gated: Vec::new(),
                }
            }
        }
        impl<'ast> Visit<'ast> for ModuleDeclarations {
            fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
                let declared_test = item.attrs.iter().any(|attr| {
                    attr.path().is_ident("cfg")
                        && attr
                            .parse_args::<syn::Path>()
                            .is_ok_and(|path| path.is_ident("test"))
                });
                let gated = self.test || declared_test;
                if let Some((_, items)) = &item.content {
                    // A gated inline module owns every file below its module
                    // directory. Declarations inside it still resolve `#[path]`
                    // against that directory.
                    let module_dir = self.module_dir.join(item.ident.to_string());
                    if gated {
                        self.gated.push(module_dir.clone());
                    }
                    let saved_module_dir = std::mem::replace(&mut self.module_dir, module_dir);
                    let saved_inline = std::mem::replace(&mut self.inline, true);
                    let saved_test = std::mem::replace(&mut self.test, gated);
                    for item in items {
                        self.visit_item(item);
                    }
                    self.test = saved_test;
                    self.inline = saved_inline;
                    self.module_dir = saved_module_dir;
                    return;
                }
                if !gated {
                    return;
                }
                let path = item.attrs.iter().find_map(|attr| {
                    if !attr.path().is_ident("path") {
                        return None;
                    }
                    match &attr.meta {
                        syn::Meta::NameValue(syn::MetaNameValue {
                            value:
                                syn::Expr::Lit(syn::ExprLit {
                                    lit: syn::Lit::Str(path),
                                    ..
                                }),
                            ..
                        }) => Some(path.value()),
                        _ => None,
                    }
                });
                let target = match path {
                    // A `#[path]` outside an inline module is relative to the
                    // declaring file; inside one it is relative to the inline
                    // module's directory.
                    Some(path) => {
                        let base = if self.inline {
                            &self.module_dir
                        } else {
                            &self.path_dir
                        };
                        base.join(path)
                    }
                    None => {
                        let file = self.module_dir.join(format!("{}.rs", item.ident));
                        if file.exists() {
                            file
                        } else {
                            self.module_dir.join(item.ident.to_string()).join("mod.rs")
                        }
                    }
                };
                let module_dir = if target.file_name().is_some_and(|name| name == "mod.rs") {
                    target.parent().unwrap().to_owned()
                } else {
                    target.with_extension("")
                };
                self.gated.push(target);
                self.gated.push(module_dir);
            }
        }
        let mut gated = Vec::new();
        for entry in walkdir::WalkDir::new(root) {
            let file = entry.unwrap().into_path();
            if file.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let syntax = syn::parse_file(&std::fs::read_to_string(&file).unwrap()).unwrap();
            let mut declarations = ModuleDeclarations::new(&file);
            declarations.visit_file(&syntax);
            gated.extend(declarations.gated);
        }
        gated
    }

    /// Drop source files that are compiled only through a `#[cfg(test)]`
    /// module declaration.
    pub(crate) fn retain_production_files(files: &mut Vec<PathBuf>, root: &std::path::Path) {
        let gated = test_gated_sources(root);
        files.retain(|file| !gated.iter().any(|gate| file.starts_with(gate)));
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21474: the plan registry registered cfg(test)-only helper SQL as a production schema"
    )]
    fn plan_registry_skips_test_only_module_sql() {
        let registry = registry();
        assert!(
            !registry
                .schemas
                .iter()
                .any(|schema| schema.contains("test_old_gap_sites")),
            "cfg(test)-only fixture SQL entered the production schema registry"
        );
        assert!(
            registry
                .schemas
                .iter()
                .any(|schema| schema.contains("selected_rust_reverse_gap_sites")),
            "the production reverse-gap schema is still registered"
        );
    }

    #[doc(hidden)]
    pub fn registry() -> Registry {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/analyzer/store");
        let mut files: Vec<_> = walkdir::WalkDir::new(root.join("resolution_operation"))
            .into_iter()
            .map(|entry| entry.unwrap().into_path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
            .collect();
        files.push(root.join("source_facts.rs"));
        files.extend(
            [
                "unit_summaries.rs",
                "unit_schedule.rs",
                "rust_crates.rs",
                "rust_feature_projections.rs",
                "rust_unit_summaries/currentness.rs",
                "rust_unit_summaries/declared_inputs.rs",
                "rust_unit_summaries/walk_receipt.rs",
                "rust_unit_summaries/export_walk.rs",
                "rust_unit_summaries/output_supplement.rs",
            ]
            .map(|name| root.join(name)),
        );
        files.extend(
            std::fs::read_dir(&root)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| {
                    let name = path.file_name().unwrap().to_str().unwrap();
                    name.ends_with("_package_context.rs") || name.ends_with("_unit_summaries.rs")
                }),
        );
        retain_production_files(&mut files, &root);
        files.sort();
        let mut registry = Registry::default();
        for file in files {
            let syntax = syn::parse_file(&std::fs::read_to_string(&file).unwrap()).unwrap();
            registry.file = file;
            registry.visit_file(&syntax);
        }
        registry
            .schemas
            .push(crate::analyzer::store::REQUESTED_PARSED_BLOBS_DDL.to_owned());
        registry
            .schemas
            .push(crate::analyzer::store::REQUESTED_ANALYSIS_PROJECTIONS_DDL.to_owned());
        // Reverse nomination arms in resolution_operation read this request
        // TEMP table; its DDL lives in reverse_candidates.rs, outside the scan.
        registry.schemas.push(
            crate::analyzer::store::resolution_operation::REVERSE_CANDIDATE_KEYS_DDL.to_owned(),
        );
        registry.statements.retain(|(name, sql)| {
            let constant = name.rsplit("::").next().unwrap();
            let first = sql
                .lines()
                .map(str::trim_start)
                .find(|line| !line.is_empty() && !line.starts_with("--"))
                .and_then(|line| line.split_whitespace().next());
            matches!(
                constant,
                "prepare_cached" | "prepare" | "execute" | "query_row"
            ) || registry.prepared.contains(constant)
                || (registry.referenced.contains(constant)
                // This fragment is registered through its compiled accessor.
                && constant != "TARGET_SCOPED_REFERENCE_INVENTORY_GAPS_SQL"
                && matches!(
                    first,
                    Some("SELECT" | "WITH" | "INSERT" | "UPDATE" | "DELETE")
                ))
        });
        // These production statements expand SQL macros or lazy compositions.
        // Read their compiled values rather than reimplementing Rust expansion.
        use super::super::{
            go_reverse_rows, imports, rust_crate_context, rust_crate_rows, rust_reverse_rows,
        };
        use crate::analyzer::store::{go_unit_summaries, selected_definition};
        let stage_carried_candidates_sql =
            crate::analyzer::store::rust_unit_summaries::currentness::stage_carried_candidates_sql(
            );
        let selected_publication_sql =
            crate::analyzer::store::rust_unit_summaries::currentness::selected_publication_sql();
        let go_live_summary_sql = go_unit_summaries::go_live_summary_sql();
        let python_live_summary_sql =
            crate::analyzer::store::python_unit_summaries::live_summary_sql();
        for (name, sql) in [
            (
                "placement_impl::EXPORT_MEMBER_SQL",
                crate::analyzer::store::rust_unit_summaries::placement_impl::EXPORT_MEMBER_SQL,
            ),
            (
                "MISSING_PUBLISHED_COMPLETE_ANALYSIS_SQL",
                crate::analyzer::store::MISSING_PUBLISHED_COMPLETE_ANALYSIS_SQL,
            ),
            (
                "REQUIRED_EXISTING_ANALYSIS_PROJECTIONS_SQL",
                crate::analyzer::store::REQUIRED_EXISTING_ANALYSIS_PROJECTIONS_SQL,
            ),
            (
                "csharp_compilation::SELECTED_CONFIGURATION_MASK_SQL",
                crate::analyzer::store::csharp_compilation::SELECTED_CONFIGURATION_MASK_SQL,
            ),
            (
                "csharp_demand::NAMESPACE_ROUTE",
                super::super::csharp_demand::NAMESPACE_ROUTE,
            ),
            (
                "csharp_namespaces::NAMESPACE_CANDIDATES",
                super::super::csharp_namespaces::NAMESPACE_CANDIDATES,
            ),
            (
                "csharp_demand::TYPE_WITH_EXPLICIT_BASES",
                super::super::csharp_demand::TYPE_WITH_EXPLICIT_BASES,
            ),
            (
                "csharp_demand::TYPE_INHERITANCE_OWNER",
                super::super::csharp_demand::TYPE_INHERITANCE_OWNER,
            ),
            (
                "csharp_namespaces::ORDINARY_CANDIDATES",
                super::super::csharp_namespaces::ORDINARY_CANDIDATES,
            ),
            (
                "csharp_namespaces::STAGED_CANDIDATES",
                super::super::csharp_namespaces::STAGED_CANDIDATES,
            ),
            (
                "csharp_namespaces::VERIFY_NAMESPACE",
                super::super::csharp_namespaces::VERIFY_NAMESPACE,
            ),
            ("imports::POINT", imports::POINT),
            ("imports::ENUMERATE", imports::ENUMERATE),
            (
                "python_unit_summaries::LIVE",
                python_live_summary_sql.as_str(),
            ),
            (
                "python_binding_rows::IMPORT_MODULE_OPERAND_SQL",
                crate::analyzer::store::python_binding_rows::IMPORT_MODULE_OPERAND_SQL,
            ),
            (
                "python_member_rows::CLASS_NAMESPACE_CLOSED_SQL",
                crate::analyzer::store::python_member_rows::CLASS_NAMESPACE_CLOSED_SQL,
            ),
            (
                "python_member_rows::PLAIN_CLASS_CREATION_SQL",
                crate::analyzer::store::python_member_rows::PLAIN_CLASS_CREATION_SQL,
            ),
            (
                "python_member_rows::UNIVERSE_REFERENCE_NAME_SQL",
                crate::analyzer::store::python_member_rows::UNIVERSE_REFERENCE_NAME_SQL,
            ),
            (
                "reverse_nomination::REVERSE_DEFINITION_SITE_SQL",
                crate::analyzer::store::resolution_operation::reverse_nomination::REVERSE_DEFINITION_SITE_SQL,
            ),
            (
                "rust_frontier_evidence::CURRENT_TOPOLOGY_SQL",
                crate::analyzer::store::rust_frontier_evidence::CURRENT_TOPOLOGY_SQL,
            ),
            (
                "go_unit_summaries::UNIT_INSTANCE_SQL",
                crate::analyzer::store::go_unit_summaries::UNIT_INSTANCE_SQL,
            ),
            (
                "go_unit_summaries::STAGE_TEST_EDGES_SQL",
                crate::analyzer::store::go_unit_summaries::STAGE_TEST_EDGES_SQL,
            ),
            (
                "go_unit_summaries::TESTED_PACKAGE_SQL",
                crate::analyzer::store::go_unit_summaries::TESTED_PACKAGE_SQL,
            ),
            ("imports::SCOPE_NAMED", imports::SCOPE_NAMED),
            ("imports::AT_SITE", imports::AT_SITE),
            (
                "unit_summaries::LIVE_SUMMARY_SQL",
                crate::analyzer::store::unit_summaries::LIVE_SUMMARY_SQL,
            ),
            (
                "unit_summaries::FIND_SUMMARY_SQL",
                crate::analyzer::store::unit_summaries::FIND_SUMMARY_SQL,
            ),
            (
                "unit_summaries::CONSUMED_UNITS_CURRENT_SQL",
                crate::analyzer::store::unit_summaries::CONSUMED_UNITS_CURRENT_SQL,
            ),
            (
                "unit_summaries::SETTLED_KEY_SQL",
                crate::analyzer::store::unit_summaries::SETTLED_KEY_SQL,
            ),
            (
                "unit_summaries::OPEN_CANDIDATE_SQL",
                crate::analyzer::store::unit_summaries::OPEN_CANDIDATE_SQL,
            ),
            (
                "unit_summaries::OTHER_CANDIDATES_SQL",
                crate::analyzer::store::unit_summaries::OTHER_CANDIDATES_SQL,
            ),
            (
                "rust_crate_rows::IMPL_ITEM_TRAITS",
                rust_crate_rows::IMPL_ITEM_TRAITS,
            ),
            (
                "rust_crate_rows::TRAIT_IMPL_MEMBER_AT",
                rust_crate_rows::TRAIT_IMPL_MEMBER_AT,
            ),
            (
                "rust_crate_rows::TRAIT_VISIBLE_AT",
                rust_crate_rows::TRAIT_VISIBLE_AT,
            ),
            (
                "rust_crate_rows::IMPLEMENTED_TRAITS_DECLARING",
                rust_crate_rows::IMPLEMENTED_TRAITS_DECLARING,
            ),
            (
                "rust_crate_rows::UNDECIDED_IMPORT_IN_SCOPE",
                rust_crate_rows::UNDECIDED_IMPORT_IN_SCOPE,
            ),
            (
                "rust_crate_rows::TRAIT_IMPLS_VISIBLE_AT",
                rust_crate_rows::TRAIT_IMPLS_VISIBLE_AT,
            ),
            (
                "rust_crate_rows::BLOCK_LOCAL_TRAIT_SCOPE",
                rust_crate_rows::BLOCK_LOCAL_TRAIT_SCOPE,
            ),
            (
                "rust_crate_rows::OTHER_BLOCK_LOCAL_TRAIT_METHOD",
                rust_crate_rows::OTHER_BLOCK_LOCAL_TRAIT_METHOD,
            ),
            (
                "go_unit_summaries::GO_LIVE_SUMMARY_SQL",
                go_live_summary_sql.as_str(),
            ),
            (
                "go_unit_summaries::UNIT_ALIAS_EXPORTS_SQL",
                go_unit_summaries::UNIT_ALIAS_EXPORTS_SQL,
            ),
            (
                "go_unit_summaries::UNIT_IMPORTS_SQL",
                go_unit_summaries::UNIT_IMPORTS_SQL,
            ),
            (
                "file_context::PeerSelection::RELATION",
                crate::analyzer::store::resolution_operation::go_same_package::PACKAGE_PEER_MOUNTS,
            ),
            (
                "rust_copy_absence::RUST_COPY_ABSENCE_SQL",
                crate::analyzer::store::rust_copy_absence::RUST_COPY_ABSENCE_SQL,
            ),
            (
                "rust_copy_absence::RUST_COPY_ABSENCE_QUESTION_SQL",
                crate::analyzer::store::rust_copy_absence::RUST_COPY_ABSENCE_QUESTION_SQL,
            ),
            (
                "selected_definition::SELECTED_DEFINITION_BLOB_SQL",
                selected_definition::SELECTED_DEFINITION_BLOB_SQL,
            ),
            (
                "rust_crate_context::BOUNDARY_IMPORT_NAMES",
                rust_crate_context::BOUNDARY_IMPORT_NAMES,
            ),
            (
                "selected_read::rust::RUST_BOUNDARY_BINDER_SPAN_SQL",
                crate::analyzer::store::selected_read::queries::rust::RUST_BOUNDARY_BINDER_SPAN_SQL,
            ),
            (
                "selected_read::rust::RUST_BOUNDARY_GLOB_BLOCK_SQL",
                crate::analyzer::store::selected_read::queries::rust::RUST_BOUNDARY_GLOB_BLOCK_SQL,
            ),
            (
                "selected_read::common::MOUNT_CONTENT_BY_ORDINAL_SQL",
                crate::analyzer::store::selected_read::queries::common::MOUNT_CONTENT_BY_ORDINAL_SQL,
            ),
            (
                "rust_crate_context::DEPENDENCY",
                rust_crate_context::DEPENDENCY.as_str(),
            ),
            (
                "rust_crate_context::CERTIFIED_MACRO_MODULE_PREFIX_ROUTE",
                rust_crate_context::CERTIFIED_MACRO_MODULE_PREFIX_ROUTE,
            ),
            (
                "rust_crate_context::PUBLISHED_MODULE_PREFIX_ROUTE",
                rust_crate_context::PUBLISHED_MODULE_PREFIX_ROUTE,
            ),
            (
                "rust_crate_context::PUBLISHED_MACRO_OWN_BINDING_COMPLETE",
                rust_crate_context::PUBLISHED_MACRO_OWN_BINDING_COMPLETE,
            ),
            (
                "rust_unit_summaries::RUST_ADDED_EDGE_TARGET_SQL",
                crate::analyzer::store::rust_unit_summaries::RUST_ADDED_EDGE_TARGET_SQL,
            ),
            (
                "rust_unit_summaries::RUST_LIVE_SUMMARY_SQL",
                crate::analyzer::store::rust_unit_summaries::RUST_LIVE_SUMMARY_SQL,
            ),
            (
                "rust_unit_summaries::WORKER_TOPOLOGY_PUBLICATION_SQL",
                crate::analyzer::store::rust_unit_summaries::WORKER_TOPOLOGY_PUBLICATION_SQL,
            ),
            (
                "rust_crates::DETACHED_UNCERTAIN_CARGO_CLAIM_SQL",
                crate::analyzer::store::rust_crates::DETACHED_UNCERTAIN_CARGO_CLAIM_SQL,
            ),
            (
                "RUST_MISSING_ELIGIBLE_SUMMARY_SQL",
                crate::analyzer::store::RUST_MISSING_ELIGIBLE_SUMMARY_SQL,
            ),
            (
                "rust_unit_summaries::STAGE_CARRIED_CANDIDATES_SQL",
                stage_carried_candidates_sql.as_ref(),
            ),
            (
                "rust_unit_summaries::SQL_ORDERED_CARRIED_CANDIDATE",
                crate::analyzer::store::rust_unit_summaries::currentness::SQL_ORDERED_CARRIED_CANDIDATE,
            ),
            (
                "rust_crate_rows::EXTERNAL_TYPE_IDENTITY",
                rust_crate_rows::EXTERNAL_TYPE_IDENTITY,
            ),
            (
                "rust_crate_rows::REFERENCE_NAMES_WORKSPACE_CRATE",
                rust_crate_rows::REFERENCE_NAMES_WORKSPACE_CRATE.as_str(),
            ),
            (
                "go_reverse_rows::GO_TARGET_DEFINITION_SEMANTICS_SQL",
                go_reverse_rows::GO_TARGET_DEFINITION_SEMANTICS_SQL.as_str(),
            ),
            (
                "go_facts::GO_SOURCE_HEADER_SQL",
                brokk_bifrost_core::analyzer::go_facts::GO_SOURCE_HEADER_SQL,
            ),
            (
                "rust_reverse_rows::initial_reference_inventory_gap_locators_sql",
                rust_reverse_rows::initial_reference_inventory_gap_locators_sql(),
            ),
            (
                "rust_reverse_rows::target_scoped_reference_inventory_gaps_sql",
                rust_reverse_rows::target_scoped_reference_inventory_gaps_sql(),
            ),
            (
                "rust_reverse_rows::DEFINITION_SITE_SQL",
                rust_reverse_rows::DEFINITION_SITE_SQL,
            ),
            (
                "go_package_context::SOURCE_INVENTORY_SQL",
                crate::analyzer::store::go_package_context::SOURCE_INVENTORY_SQL,
            ),
            (
                "go_package_context::SOURCE_INVENTORY_FILE_SQL",
                crate::analyzer::store::go_package_context::SOURCE_INVENTORY_FILE_SQL,
            ),
            (
                "go_package_context::OUTSIDE_SELECTED_BUILD_FILES_SQL",
                crate::analyzer::store::go_package_context::OUTSIDE_SELECTED_BUILD_FILES_SQL,
            ),
            (
                "resolution_lexical::SELECTED_MOUNT_OF_BLOB_SQL",
                crate::analyzer::store::resolution_lexical::SELECTED_MOUNT_OF_BLOB_SQL,
            ),
            (
                "resolution_lexical::RUST_UNENUMERABLE_MEMBER_DISPATCH_SQL",
                crate::analyzer::store::resolution_lexical::RUST_UNENUMERABLE_MEMBER_DISPATCH_SQL,
            ),
            (
                "rust_unit_summaries::BARRIER_TOPOLOGY_READ_SQL",
                crate::analyzer::store::rust_unit_summaries::BARRIER_TOPOLOGY_READ_SQL,
            ),
            (
                "rust_unit_summaries::currentness::SELECTED_PUBLICATION_SQL",
                selected_publication_sql.as_ref(),
            ),
            (
                "rust_unit_summaries::currentness::SELECTED_OVERLAY_SOURCE_SQL",
                crate::analyzer::store::rust_unit_summaries::currentness::SELECTED_OVERLAY_SOURCE_SQL,
            ),
            (
                "rust_unit_summaries::currentness::SELECTED_OVERLAY_UNIT_INPUT_SQL",
                crate::analyzer::store::rust_unit_summaries::currentness::SELECTED_OVERLAY_UNIT_INPUT_SQL,
            ),
            (
                "rust_crates::SQL_RUST_CRATE_LIVE_TOPOLOGIES",
                crate::analyzer::store::rust_crates::SQL_RUST_CRATE_LIVE_TOPOLOGIES,
            ),
            (
                "rust_crates::SQL_RUST_GLOBAL_SUMMARY_CANDIDATES",
                crate::analyzer::store::rust_crates::SQL_RUST_GLOBAL_SUMMARY_CANDIDATES,
            ),
            (
                "rust_crates::SQL_RUST_GLOBAL_SUMMARY_FRONTIERS",
                crate::analyzer::store::rust_crates::SQL_RUST_GLOBAL_SUMMARY_FRONTIERS,
            ),
            (
                "rust_crates::SELECTED_MEMBER_PATHS_SQL",
                crate::analyzer::store::rust_crates::SELECTED_MEMBER_PATHS_SQL,
            ),
            (
                "rust_crates::SELECTED_DETACHED_AT_PATH_SQL",
                crate::analyzer::store::rust_crates::SELECTED_DETACHED_AT_PATH_SQL,
            ),
            (
                "rust_crates::SELECTED_UNITS_AT_PATH_SQL",
                crate::analyzer::store::rust_crates::SELECTED_UNITS_AT_PATH_SQL,
            ),
            (
                "rust_crates::SELECTED_DETACHED_UNITS_SQL",
                crate::analyzer::store::rust_crates::SELECTED_DETACHED_UNITS_SQL,
            ),
            (
                "rust_crates::SQL_RUST_CRATE_DEPENDENTS",
                crate::analyzer::store::rust_crates::SQL_RUST_CRATE_DEPENDENTS,
            ),
            (
                "rust_crates::SQL_RUST_CONTENT_CONSUMERS",
                crate::analyzer::store::rust_crates::SQL_RUST_CONTENT_CONSUMERS,
            ),
            (
                "rust_crates::SQL_RUST_CONTENT_MISSING_FRONTIERS",
                crate::analyzer::store::rust_crates::SQL_RUST_CONTENT_MISSING_FRONTIERS,
            ),
            (
                "resolution_lexical::RENAME_LOCAL_BINDINGS_SQL",
                crate::analyzer::store::resolution_lexical::RENAME_LOCAL_BINDINGS_SQL,
            ),
            (
                "rust_crates::SQL_RUST_CONTENT_UNSCHEDULED_OWNERS",
                crate::analyzer::store::rust_crates::SQL_RUST_CONTENT_UNSCHEDULED_OWNERS,
            ),
            (
                "rust_crates::BARRIER_FRONTIER_TRANSITIONS_SQL",
                crate::analyzer::store::rust_crates::BARRIER_FRONTIER_TRANSITIONS_SQL,
            ),
            (
                "rust_package_routes::BASE_REVISION_LIVE_SQL",
                crate::analyzer::store::rust_crates::package_routes::BASE_REVISION_LIVE_SQL,
            ),
            (
                "rust_crates::BARRIER_FRONTIER_MEMBERSHIP_SQL",
                crate::analyzer::store::rust_crates::BARRIER_FRONTIER_MEMBERSHIP_SQL,
            ),
            (
                "rust_crate_derivation::CHECK_SELECTED_PUBLICATIONS_SQL",
                crate::analyzer::store::rust_crates::derivation::CHECK_SELECTED_PUBLICATIONS_SQL,
            ),
            (
                "rust_crate_derivation::PUBLISHED_SELECTIONS_SQL",
                crate::analyzer::store::rust_crates::derivation::PUBLISHED_SELECTIONS_SQL,
            ),
            (
                "workspace_inputs::SOURCE_ADMISSION_REFUSALS_SQL",
                crate::analyzer::store::workspace_inputs::SOURCE_ADMISSION_REFUSALS_SQL,
            ),
            (
                "rust_crate_derivation::HISTORICAL_SUMMARIES_COVERED_SQL",
                crate::analyzer::store::rust_crates::derivation::HISTORICAL_SUMMARIES_COVERED_SQL,
            ),
        ] {
            registry.statements.push((name.to_owned(), sql.to_owned()));
        }
        for query in crate::analyzer::store::planner_statistics::pinned_plans::pinned_queries()
            .into_iter()
            .filter(|query| {
                query.name.starts_with("rust_unit_summaries::")
                    || query.name.starts_with("native_publication_")
                    || query.name.starts_with("native_main_blob_")
                    || query.name.starts_with("native_foreign_")
                    || query.name.starts_with("native_loader_")
                    || query.name.starts_with("native_impl_")
                    || query.name.starts_with("native_gap_blob_")
                    || query.name.starts_with("native_witness_blob_")
                    || query.name.starts_with("native_constructor_")
                    || query.name.starts_with("native_macro_")
                    || query.name.starts_with("rust_interface_")
                    || query.name.starts_with("rust_impl_children")
                    || matches!(
                        query.name.as_str(),
                        "generic_parameter_declarations"
                            | "qualified_route_mounts"
                            | "selected_typed_shared_membership"
                            | "selected_typed_shared_membership_64"
                            | "go_hierarchy_selection_coverage"
                            | "rust_deferred_receiver_census"
                            | "rust_receiver_impl_targets"
                            | "rust_inventory_readiness"
                            | "rust_foreign_summary_obligations"
                    )
            })
        {
            registry.statements.push((query.name, query.sql));
        }
        let missing: Vec<_> = registry
            .prepared
            .iter()
            .filter(|name| {
                name.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_')
                    && !registry.statements.iter().any(|(registered, _)| {
                        registered.rsplit("::").next() == Some(name.as_str())
                    })
            })
            .collect();
        assert!(
            missing.is_empty(),
            "production SQL constants missing from the plan registry: {missing:?}"
        );
        registry
    }
}

#[test]
fn rust_unit_placement_activity_plan_uses_both_placement_sources() {
    use crate::analyzer::store::planner_statistics::pinned_plans::{
        explain_pin, pinned, prepare_pin_context,
    };
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    prepare_pin_context(&conn);
    let name = "rust_unit_summaries::rust_unit_placement_activity";
    let registry = shared_support::registry();
    let entries: Vec<_> = registry
        .statements
        .iter()
        .filter(|(n, _)| n == name)
        .collect();
    assert_eq!(entries.len(), 1);
    let query = pinned(name);
    for state in PlannerStatisticsState::BOTH {
        state.install(&conn);
        let plan = explain_pin(&conn, &query);
        let left = plan
            .iter()
            .position(|step| step == "LEFT")
            .unwrap_or_else(|| panic!("{state:?}: missing active union branch: {plan:#?}"));
        let right = plan
            .iter()
            .position(|step| step == "RIGHT")
            .unwrap_or_else(|| panic!("{state:?}: missing inactive union branch: {plan:#?}"));
        let probe_end = plan
            .iter()
            .position(|step| step == "SCAN probe")
            .unwrap_or_else(|| panic!("{state:?}: missing placement probe consumer: {plan:#?}"));
        assert!(left < right && right < probe_end, "{state:?}: {plan:#?}");
        assert!(plan[left..right].iter().any(|step| step == "SEARCH placement USING COVERING INDEX resolution_unit_summary_placements_member (summary_id=?)"), "{state:?}: {plan:#?}");
        assert!(
            plan[right..probe_end]
                .iter()
                .any(|step| step == "SEARCH inactive USING PRIMARY KEY (summary_id=?)"),
            "{state:?}: {plan:#?}"
        );
        assert!(plan[probe_end..].iter().any(|step| step == "SEARCH placement USING COVERING INDEX resolution_unit_summary_placements_surface_lookup (summary_id=? AND member_ordinal=?)"), "{state:?}: {plan:#?}");
        assert!(plan[probe_end..].iter().any(|step| step == "SEARCH inactive USING COVERING INDEX sqlite_autoindex_rust_resolution_unit_summary_inactive_placements_2 (summary_id=? AND module_path=? AND input_file_ordinal=?)"), "{state:?}: {plan:#?}");
        for alias in ["placement", "inactive", "root", "p", "unplaced"] {
            let scan = format!("SCAN {alias}");
            assert!(
                !plan
                    .iter()
                    .any(|step| step == &scan || step.starts_with(&format!("{scan} "))),
                "{state:?}: {plan:#?}"
            );
        }
    }
}
