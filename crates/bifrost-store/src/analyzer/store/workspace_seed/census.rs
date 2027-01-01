//! Physical workspace-owned table dispositions for workspace seeding.
//!
//! This list is checked against the live schema, including inbound foreign
//! key closure. CopyRemapped includes keys rewritten to the destination even
//! where no surrogate row id is involved.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Disposition {
    Copy,
    CopyRemapped,
    Skip(&'static str),
}

use Disposition::{Copy as CopyTable, CopyRemapped, Skip};

pub(super) const WORKSPACE_TABLES: &[(&str, Disposition)] = &[
    ("csharp_compilation_items", CopyRemapped),
    ("csharp_compilation_members", CopyRemapped),
    ("csharp_compilation_selections", CopyRemapped),
    ("csharp_compilation_sets", CopyRemapped),
    ("csharp_compilation_symbols", CopyRemapped),
    ("csharp_compilation_using_coverage", CopyRemapped),
    ("csharp_compilations", CopyRemapped),
    ("csharp_global_using_extent", CopyRemapped),
    ("csharp_project_references", CopyRemapped),
    ("dependency_evidence_selections", CopyRemapped),
    ("dependency_evidence_sets", CopyRemapped),
    ("dependency_file_evidence", CopyRemapped),
    ("dependency_file_gaps", CopyRemapped),
    ("go_context_domain_modules", CopyRemapped),
    ("go_context_publications", CopyRemapped),
    ("go_context_selections", CopyRemapped),
    ("go_package_files", CopyRemapped),
    ("go_package_imports", CopyRemapped),
    ("go_package_instances", CopyRemapped),
    ("jvm_context_gaps", CopyRemapped),
    ("jvm_context_revisions", CopyRemapped),
    ("jvm_direct_dependencies", CopyRemapped),
    ("jvm_projects", CopyRemapped),
    ("jvm_source_root_files", CopyRemapped),
    ("jvm_source_roots", CopyRemapped),
    (
        "pending_candidate_revisions",
        Skip("candidate state; refuse while pending"),
    ),
    (
        "pending_candidate_rust_feature_discoveries",
        Skip("candidate state; refuse while pending"),
    ),
    (
        "pending_candidate_rust_feature_projection_packages",
        Skip("candidate state; refuse while pending"),
    ),
    (
        "pending_candidate_rust_feature_projections",
        Skip("candidate state; refuse while pending"),
    ),
    (
        "python_runtime_acquisitions",
        Skip("host runtime paths; reacquire"),
    ),
    (
        "python_runtime_artifact_members",
        Skip("host runtime paths; reacquire"),
    ),
    (
        "python_runtime_artifacts",
        Skip("host runtime paths; reacquire"),
    ),
    (
        "python_runtime_declared_environments",
        Skip("host runtime paths; reacquire"),
    ),
    (
        "python_runtime_environments",
        Skip("host runtime paths; reacquire"),
    ),
    (
        "python_runtime_import_providers",
        Skip("host runtime paths; reacquire"),
    ),
    (
        "python_runtime_scope_frontiers",
        Skip("host runtime paths; reacquire"),
    ),
    ("resolution_unit_summary_versions", CopyRemapped),
    ("rust_content_frontiers", CopyRemapped),
    ("rust_crate_reconciliations", CopyTable),
    ("rust_feature_discoveries", CopyTable),
    ("rust_feature_projection_packages", CopyTable),
    ("rust_feature_projections", CopyTable),
    ("rust_frontier_providers", CopyRemapped),
    ("rust_frontier_readers_v2", CopyRemapped),
    (
        "rust_package_route_active_attempts",
        Skip("in-flight attempt; refuse while present"),
    ),
    ("rust_package_route_input_reads", CopyRemapped),
    ("rust_package_route_input_versions", CopyRemapped),
    ("rust_package_route_publications", CopyTable),
    ("rust_package_route_source_inputs", CopyRemapped),
    ("rust_package_route_unit_inputs", CopyRemapped),
    ("rust_package_route_versions", CopyRemapped),
    ("rust_package_target_claims", CopyRemapped),
    ("rust_package_unavailable_targets", CopyRemapped),
    ("rust_placement_root_route_publications", CopyRemapped),
    ("rust_placement_root_route_selections", CopyRemapped),
    ("rust_resolution_unit_summary_versions", CopyRemapped),
    ("rust_snapshot_manifest_set_digests", CopyTable),
    ("rust_source_listing_certificates", CopyTable),
    ("rust_source_listing_failures", CopyTable),
    ("rust_source_listing_materialized", CopyTable),
    ("rust_unit_manifest_binding_receipt_failures", CopyTable),
    ("rust_unit_manifest_binding_receipts", CopyTable),
    ("rust_unit_manifest_bindings", CopyRemapped),
    ("rust_workspace_claimed_paths", CopyRemapped),
    ("rust_workspace_manifest_versions", CopyRemapped),
    ("workspace_file_anchor_rows", CopyRemapped),
    ("workspace_file_definition_name_rows", CopyRemapped),
    ("workspace_file_package_edge_rows", CopyRemapped),
    ("workspace_file_package_rows", CopyRemapped),
    ("workspace_file_path_symbol_rows", CopyRemapped),
    ("workspace_file_versions", CopyRemapped),
    ("workspace_heads", Skip("seed remains headless")),
    (
        "workspace_import_candidate_file_dependencies",
        Skip("unversioned graph; rebuild"),
    ),
    (
        "workspace_import_edge_facts",
        Skip("unversioned graph; rebuild"),
    ),
    ("workspace_import_edges", Skip("unversioned graph; rebuild")),
    (
        "workspace_import_graphs",
        Skip("unversioned graph; rebuild"),
    ),
    (
        "workspace_import_missing_module_dependencies",
        Skip("unversioned graph; rebuild"),
    ),
    (
        "workspace_import_route_dependencies",
        Skip("unversioned graph; rebuild"),
    ),
    (
        "workspace_import_source_bindings",
        Skip("unversioned graph; rebuild"),
    ),
    (
        "workspace_import_source_modules",
        Skip("unversioned graph; rebuild"),
    ),
    (
        "workspace_import_sources",
        Skip("unversioned graph; rebuild"),
    ),
    ("workspace_resolution_content_roots", CopyRemapped),
    ("workspace_revision_high_water", CopyRemapped),
    (
        "workspace_revision_incarnations",
        Skip("allocated by revision trigger"),
    ),
    ("workspace_revisions", CopyRemapped),
    ("workspace_selected_set_completeness", CopyRemapped),
    (
        "workspace_selection_epochs",
        Skip("generated by destination triggers"),
    ),
    ("workspace_source_refusals", CopyRemapped),
    ("workspace_configuration_listing_omissions", CopyRemapped),
    ("workspace_unavailable_configuration_inputs", CopyRemapped),
];

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::super::super::AnalyzerStore;
    use super::{Disposition, WORKSPACE_TABLES};

    #[test]
    fn workspace_seed_census_covers_live_schema_and_foreign_key_closure() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute_fixture(|conn| {
            let mut tables: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let mut stmt = conn.prepare(
                "SELECT m.name, p.name FROM sqlite_schema m, pragma_table_info(m.name) p \
                 WHERE m.type='table' AND m.name NOT LIKE 'sqlite_%'",
            )?;
            let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
            for row in rows {
                let (table, column) = row?;
                tables.entry(table).or_default().insert(column);
            }
            let mut found: BTreeSet<String> = tables.iter().filter(|(_, columns)| {
                columns.iter().any(|column| column == "workspace_id" || column.ends_with("_workspace_id") || column.ends_with("file_version_id"))
            }).map(|(table, _)| table.clone()).collect();
            let mut stmt = conn.prepare(
                "SELECT m.name, f.\"table\" FROM sqlite_schema m, pragma_foreign_key_list(m.name) f \
                 WHERE m.type='table' AND m.name NOT LIKE 'sqlite_%'",
            )?;
            let foreign_keys = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            loop {
                let before = found.len();
                for (table, parent) in &foreign_keys {
                    if found.contains(parent) {
                        found.insert(table.clone());
                    }
                }
                if found.len() == before { break; }
            }
            let classified: BTreeSet<String> = WORKSPACE_TABLES.iter().map(|(table, _)| (*table).to_owned()).collect();
            assert_eq!(classified.len(), WORKSPACE_TABLES.len(), "duplicate census table");
            assert_eq!(found, classified, "live workspace schema changed");
            Ok::<_, rusqlite::Error>(())
        }).unwrap();
    }

    #[test]
    fn copied_census_tables_are_present_in_seed_implementation() {
        let implementation = concat!(
            include_str!("mod.rs"),
            include_str!("common.rs"),
            include_str!("rust.rs"),
            include_str!("nonrust.rs"),
        );
        for (table, disposition) in WORKSPACE_TABLES {
            if matches!(disposition, Disposition::Copy | Disposition::CopyRemapped) {
                assert!(
                    implementation.contains(table),
                    "copied census table {table} is absent from the seed implementation"
                );
            }
        }
    }
}
