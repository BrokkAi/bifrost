// Foreign-coordinate census for the Rust unit summary (#11187, #11173 Milestone 5).
// Included into `rust_unit_summaries::tests`, which owns `walk_fixture`.
//
// Ownership classes. A column is OWN when it holds this unit's coordinates or a
// row-local handle, SYMBOLIC when it names another unit's published endpoint by value
// (unit key, module path, name, kind, namespace, origin, shared identity, a local
// dependency selector), and POINTER when it holds an allocated id of another
// publication that the driver keeps for its own bookkeeping. A column that can hold a
// foreign dense coordinate (blob id, site, declaration id, member ordinal of another
// unit) has no class: the manifest has no third list for it, so it cannot be added
// without a decision. BOTH columns (own or foreign by row) appear under SYMBOLIC only
// when their dense siblings are separate columns that the table's CHECKs force to NULL
// for a foreign row.

// Original test-only generator, shared with `forwarded_macro_gap_requires_every_matching_invocation_anchor`:
// it emits one function per argument of an `unknown!` invocation. An empty invocation emits no anchor.
const FORWARDED_GENERATOR_MODEL: &str = r#"
schema_version: 2
pack_id: bifrost.fixture.11173
version: 1.0.0
producer: { name: engine-test-fixture, version: 1.0.0 }
language: rust
ecosystem: cargo
compatibility: { bifrost: ">=0.8.21, <1.0.0", toolchains: [] }
provenance: { source: "Original test-only model for issue 11173 invocation coverage", revision: fixture-1 }
license: Apache-2.0
completeness: partial
safety: { generated_code_only: true, review_required: false }
shards:
  - id: functions
    activation:
      - configurations: [bifrost.fixture.11173]
    payload:
      kind: generator_rules
      rules:
        - id: fixture-functions
          trigger: { kind: macro_invocation, name: unknown }
          captures:
            - name: function_name
              binding: { source: { kind: arguments, from: 0 }, projection: name }
              value_kind: identifier
              cardinality: many
            - name: function_id
              binding: { source: { kind: arguments, from: 0 }, projection: stable_id }
              value_kind: stable_id
              cardinality: many
          emissions:
            - kind: declaration
              id: { op: concat, values: [{ op: capture, name: function_id }, { op: literal, value: .function }] }
              name: { op: capture, name: function_name }
              anchor: { op: capture, name: function_id }
              declaration: { kind: member, member_kind: function, visibility: public }
"#;

/// (table, OWN columns, SYMBOLIC columns, POINTER columns).
type CensusTable = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
);

#[rustfmt::skip]
const SUMMARY_COLUMN_CENSUS: &[CensusTable] = &[
    ("rust_summary_coordinate_families", &["summary_id", "family", "list_digest"], &[], &[]),
    // consumed_count is OWN: the header seals the count of its own recorded consumption rows.
    ("resolution_unit_summaries", &[ "summary_id", "lang", "unit_kind", "unit_key", "summary_digest", "producer_epoch", "derivation_identity", "complete", "member_count", "export_count", "import_count", "consumed_count", "output_digest", "interface_digest", "publication_state", "lookup_digest", ], &[], &[]),
    ("resolution_unit_summary_consumed_units", &[ "summary_id", "read_reexport_hop", "read_module_hop", "read_endpoint", "read_absence", "read_closure_bindings", "read_trait_endpoint", ], &["consumed_unit_key", "consumed_interface_digest"], &["consumed_summary_id"]),
    ("resolution_unit_summary_containers", &["summary_id", "container_path", "parent_container_path"], &[], &[]),
    ("resolution_unit_summary_dependencies", &["summary_id", "dependency_ordinal", "boundary", "provenance"], &["dependency_unit_key", "consumed_interface_digest"], &[]),
    ("resolution_unit_summary_dependency_names", &["summary_id", "role", "name", "dependency_ordinal"], &[], &[]),
    ("resolution_unit_summary_exports", &[ "summary_id", "identity_id", "namespace", "visibility", "origin", "declaration_member_ordinal", "site_surface_ordinal", "declaration_surface_ordinal", "target_kind", "export_rank", ], &["alias_dependency_ordinal", "alias_identity_id"], &[]),
    ("resolution_unit_summary_gaps", &["summary_id", "gap_kind", "subject"], &["detail"], &[]),
    ("resolution_unit_summary_imports", &[ "summary_id", "member_ordinal", "import_surface_ordinal", "kind", "state", "site_surface_ordinal", ], &["dependency_ordinal"], &[]),
    ("resolution_unit_summary_input_files", &["summary_id", "input_ordinal", "rel_path", "source_role", "input_value_kind", "input_value"], &[], &[]),
    ("resolution_unit_summary_members", &[ "summary_id", "member_ordinal", "blob_id", "rel_path", "source_role", "member_surface_fingerprint", "member_no_facts_oid", ], &[], &[]),
    ("resolution_unit_summary_placements", &[ "summary_id", "container_path", "member_ordinal", "scope_surface_ordinal", ], &[], &[]),
    ("resolution_unit_summary_reads", &["summary_id", "read_ordinal", "kind", "key_digest", "digest"], &[], &[]),
    ("resolution_unit_summary_versions", &[ "workspace_id", "lang", "generation", "unit_key", "profile_digest", "valid_from", "valid_until", "summary_id", ], &[], &[]),
    ("rust_resolution_unit_summary_binding_alternatives", &[ "summary_id", "alternative_handle", "owner_handle", "namespace", "name", "target_container_path", "target_form", "target_member_ordinal", "target_site", "target_declaration_id", "visibility", "restricted_module_path", "provider_form", "provider_member_ordinal", "provider_native_scope", "glob_visibility", "glob_restricted_module_path", ], &[ "target_unit_key", "target_module_path", "target_name", "origin", "target_kind", "target_namespace", "target_origin", "provider_unit_key", "provider_module_path", "provider_kind", "provider_namespace", "provider_name", "provider_origin", ], &[]),
    ("rust_resolution_unit_summary_binding_blockers", &[ "summary_id", "owner_handle", "namespace", "name", "reason", "boundary", "blocker_ordinal", "evidence_form", "evidence_member_ordinal", "evidence_declaration_id", "evidence_invocation_occurrence_id", "evidence_import_ordinal", "evidence_owner_handle", "inventory_decision_count", ], &["evidence_unit_key", "evidence_module_path", "evidence_kind", "evidence_name", "evidence_namespace", "evidence_reason", "evidence_occurrences"], &[]),
    ("rust_resolution_unit_summary_binding_completeness", &[ "summary_id", "member_ordinal", "complete", "gap_kind", "gap_subject", ], &[], &[]),
    ("rust_resolution_unit_summary_binding_names", &[ "summary_id", "owner_handle", "namespace", "name", "complete", ], &[], &[]),
    ("rust_resolution_unit_summary_binding_owners", &[ "summary_id", "owner_handle", "module_path", "kind", "member_ordinal", "native_scope", "parent_owner_handle", "closed", ], &[], &[]),
    ("rust_resolution_unit_summary_container_attributes", &["summary_id", "container_path", "module_path", "kind"], &[], &[]),
    // #11173 P1.1 adds the unit's own context inputs: the prelude/scope flags,
    // its workspace root path, and its export-surface witness digest.
    ("rust_resolution_unit_summary_contexts", &[ "summary_id", "target_kind", "crate_name", "edition", "prelude", "cfg_atoms", "inventory_complete", "development_capable", "broad_complete", "extern_prelude_open", "broad_partial_scope", "workspace_root_dir", "export_surface_digest", ], &[], &[]),
    // The folded path spellings this unit's walk and naming answered are its
    // own input coordinates; the output supplement keeps probe_key Pending
    // for the output digest until a foreign reader consumes it.
    ("rust_resolution_unit_summary_path_probes", &["summary_id", "probe_key"], &[], &[]),
    ("rust_resolution_unit_summary_dependencies",
        &["summary_id", "ordinal", "extern_name", "kind", "availability"],
        &["assigned_key"], &[]),
    ("rust_resolution_unit_summary_dropped_edges",
        &["summary_id", "ordinal", "extern_name"],
        &["from_manifest", "to_manifest"], &[]),
    ("rust_resolution_unit_summary_effective_bindings", &[ "summary_id", "member_ordinal", "module_path", "binder_scope", "name", "namespace", "visibility_kind", "visibility_crate_root", "visibility_module_path", "route_provenance_ordinal", "source_import_id", "source_import_ordinal", ], &[ "target_unit_key", "target_identity_id", "target_module_path", "target_name", ], &[]),
    ("rust_resolution_unit_summary_exports", &[ "summary_id", "module_path", "namespace", "name", "identity_id", "visibility", "restricted_module_path", "origin", "declaration_member_ordinal", "declaration_site", "surface", ], &[ "declaration_kind", "occurrences", "alias_dependency_ordinal", "target_unit_key", "alias_identity_id", "target_module_path", "target_name", ], &[]),
    ("rust_resolution_unit_summary_exports_surface", &[ "summary_id", "module_path", "namespace", "name", "identity_id", "visibility", "restricted_module_path", "origin", "declaration_member_ordinal", "declaration_site_surface_ordinal", "surface", ], &[ "declaration_kind", "occurrences", "alias_dependency_ordinal", "target_unit_key", "alias_identity_id", "target_module_path", "target_name", ], &[]),
    ("rust_resolution_unit_summary_file_naming", &[ "summary_id", "member_ordinal", "package_components", "package_path", "root_components", ], &[], &[]),
    ("rust_resolution_unit_summary_gaps", &["summary_id", "gap_kind", "subject"], &["detail"], &[]),
    ("rust_resolution_unit_summary_gap_references", &["summary_id", "gap_kind", "subject", "evidence_ordinal", "ref_role", "ref_ordinal", "ref_form", "member_ordinal", "coordinate_kind", "coordinate", "macro_name", "reason", "replay_covered", "decided", "occurrences"], &["unit_key", "module_path", "kind", "namespace", "name", "origin"], &[]),
    ("rust_resolution_unit_summary_generated_names", &[ "summary_id", "module_path", "member_ordinal", "invocation_occurrence_id", "declaration_id", "namespace", "name", "visibility", "restricted_module_path", "module_item", "exact_fqn", "fqn_ambiguous", "name_occurrences", ], &[], &[]),
    ("rust_resolution_unit_summary_glob_imports", &[ "summary_id", "member_ordinal", "source_import_id", "route_ordinal", "module_path", "binder_scope", ], &[ "target_unit_key", "dependency_ordinal", "target_module_path", ], &[]),
    ("rust_resolution_unit_summary_glob_reexport_routes", &[ "summary_id", "module_path", "visibility", "restricted_module_path", ], &[ "target_unit_key", "dependency_ordinal", "target_module_path", ], &[]),
    ("rust_resolution_unit_summary_import_route_provenance", &[ "summary_id", "member_ordinal", "import_id", "import_ordinal", "route_provenance_ordinal", "hop_ordinal", "namespace", ], &[ "target_unit_key", "target_binding_module_path", "target_binding_name", "target_identity_id", ], &[]),
    ("rust_resolution_unit_summary_import_routes", &[ "summary_id", "member_ordinal", "import_id", "route_ordinal", "module_path", "binder_scope", "namespace", "bound_name", ], &[ "target_unit_key", "dependency_ordinal", "target_module_path", "target_name", ], &[]),
    ("rust_resolution_unit_summary_inactive_placements", &[ "summary_id", "placement_ordinal", "module_path", "input_file_ordinal", "placement", "module_scope_surface_ordinal", "activation", ], &[], &[]),
    ("rust_resolution_unit_summary_inherent_impls", &[ "summary_id", "impl_member_ordinal", "impl_site", "impl_declaration_id", "subject_ordinal", "subject_form", "subject_member_ordinal", "subject_site", ], &[ "subject_unit_key", "subject_module_path", "subject_kind", "subject_namespace", "subject_name", "subject_origin", ], &[]),
    ("rust_resolution_unit_summary_inherent_impls_surface", &[ "summary_id", "impl_member_ordinal", "impl_site_surface_ordinal", "impl_declaration_surface_ordinal", "subject_ordinal", "subject_form", "subject_member_ordinal", "subject_site_surface_ordinal", ], &[ "subject_unit_key", "subject_module_path", "subject_kind", "subject_namespace", "subject_name", "subject_origin", ], &[]),
    ("rust_resolution_unit_summary_macro_decisions", &[ "summary_id", "member_ordinal", "invocation_occurrence_id", "decoration_cfg", ], &[], &[]),
    ("rust_resolution_unit_summary_path_question_results",
        &["summary_id", "phase", "question_kind", "question_key", "exact_path"], &[], &[]),
    ("rust_resolution_unit_summary_path_questions",
        &["summary_id", "question_ordinal", "phase", "question_kind", "question_key",
          "placement_ordinal", "classification"], &[], &[]),
    ("rust_resolution_unit_summary_placement_attributes", &[ "summary_id", "container_path", "member_ordinal", "module_path", "placement", "source_kind", "enum_scope_node_key", ], &[], &[]),
    ("rust_resolution_unit_summary_placement_attributes_surface", &[ "summary_id", "container_path", "member_ordinal", "module_path", "placement", "source_kind", "enum_definition_surface_ordinal", ], &[], &[]),
    ("rust_resolution_unit_summary_public_surface_gaps", &["summary_id", "gap_kind", "subject"], &[], &[]),
    ("rust_resolution_unit_summary_reexport_routes", &[ "summary_id", "module_path", "bound_name", "visibility", "restricted_module_path", ], &[ "target_unit_key", "dependency_ordinal", "target_module_path", "target_name", ], &[]),
    ("rust_resolution_unit_summary_root_routes", &[ "root_route_id", "summary_id", "member_ordinal", "module_path", "route_key", "reference_source_site", ], &["target_unit_key", "target_module_path", "target_name"], &[]),
    ("rust_resolution_unit_summary_trait_endpoints", &[ "summary_id", "member_ordinal", "owner_module_path", "source_relation_key", "endpoint_role", "endpoint_state", "impl_site", "impl_declaration_id", "local_target_member_ordinal", "unresolved_spelling", "unresolved_reason", ], &[ "target_unit_key", "target_module_path", "target_identity_id", "dependency_ordinal", ], &[]),
    ("rust_resolution_unit_summary_trait_endpoints_surface", &[ "summary_id", "member_ordinal", "owner_module_path", "relation_surface_ordinal", "endpoint_role", "endpoint_state", "impl_site_surface_ordinal", "impl_declaration_surface_ordinal", "local_target_member_ordinal", "unresolved_spelling", "unresolved_reason", ], &[ "target_unit_key", "target_module_path", "target_identity_id", "dependency_ordinal", ], &[]),
    ("rust_resolution_unit_summary_unresolved_inherent_impls", &[ "summary_id", "spelling", "impl_member_ordinal", "impl_site", "impl_declaration_id", "reason", "target_module_path", ], &[], &[]),
    ("rust_resolution_unit_summary_unresolved_inherent_impls_surface", &[ "summary_id", "spelling", "impl_member_ordinal", "impl_site_surface_ordinal", "impl_declaration_surface_ordinal", "reason", "target_module_path", ], &[], &[]),
    ("rust_resolution_unit_summary_versions", &[ "workspace_id", "lang", "generation", "unit_key", "profile_digest", "valid_from", "summary_id", "manifest_file_version_id", ], &[], &[], ),
    // The walk ordinals and source fingerprints refer to this summary's
    // selected placements. Receipt counts and digests seal the same evidence.
    ("rust_resolution_unit_summary_walk_occurrences",
        &["summary_id", "placement_ordinal", "walk_ordinal", "parent_placement_ordinal",
          "rel_path", "path_role", "source_site_kind", "declaring_path", "declaring_role",
          "source_site_surface_ordinal", "depth", "activation"], &[], &[]),
    ("rust_resolution_unit_summary_walk_receipts",
        &["summary_id", "format_version", "sealed", "analysis_epoch", "manifest_path",
          "configuration_directory", "root_path", "compile_role", "target_triple",
          "raw_inventory_complete", "broad_target_complete", "inventory_error", "walk_count",
          "occurrence_count", "scope_count", "question_count", "result_count", "dependency_count",
          "dropped_edge_count", "walk_digest", "occurrence_digest", "module_scope_digest",
          "enum_scope_digest", "question_digest", "dependency_digest", "dropped_edge_digest",
          "witness_seal"], &[], &[]),
    ("rust_resolution_unit_summary_walk_rows",
        &["summary_id", "walk_ordinal", "module_path", "rel_path", "parent_module_path",
          "placement", "activation", "frontier", "depth_capped", "scope_surface_ordinal",
          "source_oid", "parse_variant", "attachment", "mount_oid", "mount_start", "multiplicity"],
        &[], &[]),
    ("rust_resolution_unit_summary_walk_scopes",
        &["summary_id", "rel_path", "source_role", "placement_ordinal", "scope_ordinal",
          "scope_kind", "source_oid", "parse_variant", "scope_surface_ordinal", "parent_rel_path",
          "parent_source_role", "parent_placement_ordinal", "parent_scope_ordinal"], &[], &[]),
    ("rust_resolution_unit_summary_walk_state", &["summary_id", "forced", "walk_unbounded", "depth_capped"], &[], &[]),
    ("rust_summary_inventory_blocker_links", &["summary_id", "owner_handle", "namespace", "name", "blocker_ordinal", "decision_id"], &[], &[]),
    ("rust_summary_inventory_decisions", &["summary_id", "decision_id", "inventory_owner_handle", "module_path", "gap_kind", "scope_kind", "mirror_subject", "mirror_element_ordinal", "subject_level", "gap_namespace", "source_kind", "source_container_path", "source_member_ordinal", "source_declaration_id", "source_invocation_occurrence_id", "source_import_ordinal", "reason", "boundary", "decided", "replay_covered", "invocation_name", "macro_name", "invocation_origin"], &["source_unit_key", "source_module_path", "source_namespace", "detail"], &[]),
    ("rust_summary_inventory_name_coverage", &["summary_id", "owner_handle", "namespace", "name", "complete", "explicit_target_occurrences"], &[], &[]),
    ("rust_summary_inventory_seals", &["summary_id"], &[], &[]),
];

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn every_summary_column_has_an_ownership_class() {
    let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
    let conn = store.read_conn().unwrap();
    let actual: BTreeMap<String, BTreeSet<String>> = {
        let mut statement = conn
            .prepare(
                "SELECT m.name, p.name FROM sqlite_master m, pragma_table_xinfo(m.name) p
                 WHERE m.type = 'table'
                   AND (m.name LIKE 'rust_resolution_unit_summary_%' OR m.name LIKE 'resolution_unit_summar%'
                     OR m.name LIKE 'rust_summary_inventory_%' OR m.name = 'rust_summary_coordinate_families')",
            )
            .unwrap();
        let mut tables: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for row in statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
        {
            let (table, column) = row.unwrap();
            tables.entry(table).or_default().insert(column);
        }
        tables
    };
    let mut classified: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (table, own, symbolic, pointer) in SUMMARY_COLUMN_CENSUS {
        let columns = classified.entry((*table).to_owned()).or_default();
        for column in own.iter().chain(*symbolic).chain(*pointer) {
            assert!(
                columns.insert((*column).to_owned()),
                "{table}.{column} has two ownership classes"
            );
        }
    }
    let unclassified: Vec<_> = actual
        .iter()
        .flat_map(|(table, columns)| {
            columns
                .iter()
                .filter(|column| {
                    classified
                        .get(table)
                        .is_none_or(|known| !known.contains(*column))
                })
                .map(move |column| format!("{table}.{column}"))
        })
        .collect();
    let stale: Vec<_> = classified
        .iter()
        .flat_map(|(table, columns)| {
            columns
                .iter()
                .filter(|column| {
                    actual
                        .get(table)
                        .is_none_or(|known| !known.contains(*column))
                })
                .map(move |column| format!("{table}.{column}"))
        })
        .collect();
    assert!(
        unclassified.is_empty() && stale.is_empty(),
        "summary columns need an OWN/SYMBOLIC/POINTER class: added {unclassified:?}, removed or renamed {stale:?}"
    );
}

/// Names that may appear as an object key anywhere in a gap `detail` document, with
/// what they hold. DENSE names are source coordinates of the unit that wrote them.
/// UNIT names select which unit an object speaks for. Every other key is a value.
const GAP_DENSE_LEAVES: &[&str] = &[
    "member_blob",
    "invocation_occurrence",
    "binder_scope",
    "import_ordinal",
    "impl_site",
    "impl_declaration_id",
    "blob",
    "site",
    "declaration_id",
];
const GAP_UNIT_SELECTORS: &[&str] = &["unit_key", "crate", "crate_key"];
const GAP_VALUE_LEAVES: &[&str] = &[
    "evidence",
    "subject_level",
    "reason",
    "boundary",
    "namespace",
    "kind",
    "origin",
    "name",
    "macro",
    "replay_covered",
    "decided",
    "module_path",
    "module",
    "inventory",
    "import_paths",
    "targets",
    "exact_targets",
    "binding",
    "visibility",
    "restricted",
    "restricted_module_path",
    "bound_name",
    "side",
    "spelling",
    "rel_path",
    // The impl file is a workspace-relative path value, like rel_path, not a
    // dense coordinate owned by another unit.
    "impl_rel_path",
    "declaration",
    "target_module_path",
    "path",
    "dependency_ambiguity",
    "imported_name",
    "binding_origin",
    "restriction",
    "target_crate",
];

/// Every leaf path in `detail` (array indexes folded to `[]`), with the unit that the
/// nearest enclosing object speaks for, or None when no enclosing object names one.
fn gap_leaf_paths(detail: &serde_json::Value) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let mut stack = vec![(detail, String::from("$"), None::<String>)];
    while let Some((value, path, unit)) = stack.pop() {
        match value {
            serde_json::Value::Array(items) => {
                for item in items {
                    stack.push((item, format!("{path}[]"), unit.clone()));
                }
            }
            serde_json::Value::Object(fields) => {
                let unit = GAP_UNIT_SELECTORS
                    .iter()
                    .find_map(|key| fields.get(*key).and_then(|value| value.as_str()))
                    .map(str::to_owned)
                    .or(unit);
                for (key, child) in fields {
                    stack.push((child, format!("{path}.{key}"), unit.clone()));
                }
            }
            _ => out.push((path, unit)),
        }
    }
    out
}

fn census_fixtures() -> Vec<(&'static str, crate::inline_project::BuiltInlineTestProject)> {
    let event = "pub mod event { mod left { pub struct Event; } mod right { pub struct Event; } pub use left::*; pub use right::*; }";
    vec![
        (
            "conflict_named",
            walk_fixture(
                "pub use kernel::event; pub use event::*;",
                "pub use mid::event; pub use event::*;",
                event,
            ),
        ),
        (
            "conflict_glob",
            walk_fixture(
                "pub use kernel::*; pub use event::*;",
                "pub use mid::*; pub use event::*;",
                event,
            ),
        ),
        (
            "same_name",
            walk_fixture(
                "pub use kernel::event; pub use kernel::event as second; pub use event::*; pub use second::*;",
                "pub use mid::*;",
                "pub mod event { pub struct Event; pub struct Event; }",
            ),
        ),
        (
            // A local re-export beside a foreign one, and trait impls whose trait is
            // foreign, own, and unresolved.
            "locality",
            walk_fixture(
                "mod inner { pub struct Own; } pub use inner::Own; pub use kernel::event; \
                 pub struct S; impl kernel::Marker for S {} impl Local for S {} impl Missing for S {} \
                 pub trait Local {}",
                "pub use mid::Own; pub use mid::event::Event;",
                "pub trait Marker {} pub mod event { pub struct Event; }",
            ),
        ),
        (
            "forwarded_inventory",
            forwarded_inventory_fixture("pub mod event { unknown!(missing); }"),
        ),
        (
            "identical_invocations",
            forwarded_inventory_fixture("pub mod event { unknown!(missing); unknown!(missing); }"),
        ),
    ]
}

/// An open macro inventory in `kernel`, reached by `top` through its own dependency on
/// `kernel` and, forwarded, through `mid`.
fn forwarded_inventory_fixture(kernel: &str) -> crate::inline_project::BuiltInlineTestProject {
    let fixture = walk_fixture(
        "pub use kernel::event;",
        "use kernel::event::missing; fn caller() { missing(); }",
        kernel,
    );
    let manifest = fixture.file("Cargo.toml");
    manifest
        .write(format!(
            "{}kernel = {{ path = \"kernel\" }}\n",
            String::from_utf8(
                brokk_bifrost_core::contained_read::read(manifest.root(), manifest.rel_path())
                    .unwrap()
            )
            .unwrap()
        ))
        .unwrap();
    fixture
}

/// Every summary gap document with the publishing unit's key and crate name.
fn gap_documents(conn: &rusqlite::Connection) -> Vec<(String, String, String, serde_json::Value)> {
    conn.prepare(
        "SELECT 'rust', hex(s.unit_key), c.crate_name, json(g.detail)
         FROM rust_resolution_unit_summary_gaps g
         JOIN resolution_unit_summaries s USING(summary_id)
         JOIN rust_resolution_unit_summary_contexts c USING(summary_id)",
    )
    .unwrap()
    .query_map([], |row| {
        let detail: String = row.get(3)?;
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            serde_json::from_str(&detail).unwrap(),
        ))
    })
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn gap_detail_keys_are_classified_and_name_no_foreign_coordinate() {
    let mut foreign_dense = BTreeSet::new();
    let mut unknown = BTreeSet::new();
    let mut seen_dense = BTreeSet::new();
    for (case, fixture) in census_fixtures() {
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let conn = store.read_conn().unwrap();
        for (table, publishing_unit, crate_name, detail) in gap_documents(&conn) {
            for (path, unit) in gap_leaf_paths(&detail) {
                let key = path.rsplit('.').next().unwrap().trim_end_matches("[]");
                if GAP_DENSE_LEAVES.contains(&key) {
                    seen_dense.insert(path.clone());
                    if unit.as_deref().is_some_and(|unit| unit != publishing_unit) {
                        foreign_dense.insert(format!("{table}:{path}"));
                    }
                } else if !GAP_UNIT_SELECTORS.contains(&key) && !GAP_VALUE_LEAVES.contains(&key) {
                    unknown.insert(format!("{case}/{table}/{crate_name}: {path}"));
                }
            }
        }
    }
    assert!(
        unknown.is_empty(),
        "unclassified gap detail keys: {unknown:#?}"
    );
    // At this checkpoint a forwarded inventory is already published by name: the
    // capture normalization (rust_crate_foreign_capture.rs `normalize`) drops the
    // dependency's `member_blob` and `invocation_occurrence` before the writer sees
    // them. This guard keeps it so at every nesting depth in persisted summary gaps.
    assert_eq!(
        foreign_dense,
        BTreeSet::new(),
        "a gap document names another unit's blob, site or invocation"
    );
    assert!(
        seen_dense.contains("$.evidence[].member_blob"),
        "the fixtures must reach own dense evidence, or the guard checks nothing: {seen_dense:?}"
    );
}

/// The forwarded inventory's JSON has the fields of the inventory key and no count: two
/// invocations of one macro in one module reach a consumer as ONE inventory object, because
/// the writers deduplicate by value once blob and occurrence are gone. The count lives in
/// the reference rows (`rust_resolution_unit_summary_gap_references`), where the owner
/// publishes `occurrences` and a consumer names the key (#11187).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn forwarded_inventory_json_has_one_object_per_key_and_the_count_lives_in_references() {
    let mut keys = BTreeSet::new();
    let mut counts = BTreeMap::new();
    let mut multiplicity = BTreeMap::new();
    for (case, fixture) in census_fixtures() {
        if !matches!(case, "forwarded_inventory" | "identical_invocations") {
            continue;
        }
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let conn = store.read_conn().unwrap();
        let mut at_owner = 0;
        let mut forwarded = BTreeSet::new();
        for (table, _, crate_name, detail) in gap_documents(&conn) {
            if table != "rust" {
                continue;
            }
            for item in detail["evidence"].as_array().into_iter().flatten() {
                if crate_name == "kernel" && item["reason"] == "UnsupportedMacroGeneratedModule" {
                    at_owner += 1;
                }
                if crate_name == "top"
                    && let Some(inventory) = item["inventory"].as_object()
                {
                    keys.insert(inventory.keys().cloned().collect::<Vec<_>>());
                    forwarded.insert(serde_json::to_string(inventory).unwrap());
                }
            }
        }
        counts.insert(case, (at_owner, forwarded.len()));
        // The read-time multiplicity: the occurrences that the owner publishes for each
        // DISTINCT key that the consumer's gaps name.
        const KEY: &str = "unit_key, module_path, kind, namespace, name, origin, macro_name, reason, replay_covered, decided";
        let named_by_top: i64 = conn
            .query_row(
                &format!(
                    "SELECT SUM(owner.occurrences) FROM (
                       SELECT DISTINCT {KEY} FROM rust_resolution_unit_summary_gap_references r
                       JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                       WHERE c.crate_name = 'top' AND r.ref_role = 'inventory' AND r.ref_form = 'foreign') named
                     JOIN (SELECT DISTINCT {KEY}, occurrences FROM rust_resolution_unit_summary_gap_references
                           WHERE ref_role = 'inventory' AND ref_form = 'local') owner
                     USING({KEY})"
                ),
                [],
                |row| row.get(0),
            )
            .unwrap();
        multiplicity.insert(case, named_by_top);
    }
    assert_eq!(
        keys,
        BTreeSet::from([[
            "decided",
            "kind",
            "macro",
            "module_path",
            "name",
            "namespace",
            "origin",
            "reason",
            "replay_covered",
            "subject_level",
            "unit_key"
        ]
        .map(String::from)
        .to_vec()]),
        "forwarded inventory fields (sorted)"
    );
    // (invocations at the owner, distinct inventory objects at the consumer)
    assert_eq!(
        counts,
        BTreeMap::from([
            ("forwarded_inventory", (1, 1)),
            ("identical_invocations", (2, 1))
        ])
    );
    // The two invocations that the JSON collapses are both counted.
    assert_eq!(
        multiplicity,
        BTreeMap::from([("forwarded_inventory", 1), ("identical_invocations", 2)])
    );
}

/// The reference writer on crafted evidence, for shapes that are rare in real derivations:
/// two invocations written by path (no name in the evidence, so the empty name), and an
/// invocation that two gap rows both name. Evidence that no producer writes, an inventory
/// without its reason or flags, is corrupt: the table's CHECK must fail the write loudly
/// instead of the writer inventing a key.
#[test]
fn the_reference_writer_counts_distinct_sites_and_refuses_corrupt_inventories() {
    use brokk_bifrost_store::analyzer::store::rust_unit_summaries::GAP_REFERENCES_SQL;
    let own = format!("{:0>64}", "1");
    let other = "AA".repeat(32);
    let inventory = |unit: &str, occurrence: i64, name: Option<&str>| {
        serde_json::json!({
            "subject_level": "module", "unit_key": unit, "module_path": "crate::m",
            "kind": "macro_invocation", "namespace": "macro", "origin": "invocation",
            "name": name, "macro": name, "member_blob": 7, "invocation_occurrence": occurrence,
            "reason": "UnsupportedMacroGeneratedModule", "replay_covered": false, "decided": false,
        })
    };
    // An OpenBoundary evidence item that forwards an inventory without reason or flags.
    let corrupt = |unit: &str| {
        serde_json::json!({
            "subject_level": "binding", "reason": "OpenBoundary", "namespace": "macro",
            "inventory": {"unit_key": unit, "module_path": "crate::m", "kind": "macro_invocation",
                          "namespace": "macro", "origin": "invocation", "name": "unknown",
                          "macro": "unknown", "member_blob": 7, "invocation_occurrence": 5},
        })
    };
    // Runs the writer on a fresh summary holding these gap rows.
    let publish = |gaps: Vec<(&str, Vec<serde_json::Value>)>| {
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        // Fixture rows in sealed summary tables are allowed in tests only.
        let _fixture =
            brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;")
            .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
             VALUES(1,'rust','rust_crate',unhex(?1),zeroblob(32),'x',zeroblob(32),1,zeroblob(32),'complete')",
            [&own],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
             VALUES(1,0,7,'src/lib.rs','source')",
            [],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO resolution_unit_summary_containers(summary_id,container_path,parent_container_path) VALUES(1,'',NULL),(1,'crate::m','');
            INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal) VALUES(1,'crate::m',0);").unwrap();
        for (subject, evidence) in gaps {
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
                 VALUES(1,'open_export_inventory',?1,jsonb(?2))",
                rusqlite::params![
                    subject,
                    serde_json::json!({ "evidence": evidence }).to_string()
                ],
            )
            .unwrap();
        }
        // The writer runs under the table's CHECKs, as it does in production.
        conn.execute_batch("PRAGMA ignore_check_constraints=OFF;")
            .unwrap();
        let written = conn.prepare(GAP_REFERENCES_SQL).unwrap().execute([1]);
        let rows: Vec<(String, String, bool, Option<i64>, i64)> = conn
            .prepare(
                "SELECT subject || '#' || evidence_ordinal, name || '/' || reason || '/' || decided,
                        ref_form = 'local', occurrences, coordinate IS NOT NULL
                 FROM rust_resolution_unit_summary_gap_references ORDER BY subject, evidence_ordinal",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        (written, rows)
    };
    let expect = |site: &str, key: &str, local: bool, occurrences: Option<i64>| {
        (
            site.to_owned(),
            key.to_owned(),
            local,
            occurrences,
            i64::from(local),
        )
    };
    let (written, rows) = publish(vec![
        (
            "crate::m",
            vec![
                inventory(&own, 5, Some("unknown")),
                inventory(&own, 6, Some("unknown")),
                inventory(&own, 7, None),
                inventory(&own, 8, None),
            ],
        ),
        // The same invocation named again by another gap row is one site.
        ("crate::m::x", vec![inventory(&own, 5, Some("unknown"))]),
        // Another unit's inventory is a foreign reference with no count.
        ("crate::m::y", vec![inventory(&other, 5, Some("unknown"))]),
    ]);
    assert_eq!(written.unwrap(), rows.len());
    assert_eq!(
        rows,
        vec![
            // Two named sites share one key; the second gap row's repeat of site 5 adds none.
            expect(
                "crate::m#0",
                "unknown/UnsupportedMacroGeneratedModule/0",
                true,
                Some(2)
            ),
            expect(
                "crate::m#1",
                "unknown/UnsupportedMacroGeneratedModule/0",
                true,
                Some(2)
            ),
            // Two path-invoked sites share the empty name; they are not the named key.
            expect(
                "crate::m#2",
                "/UnsupportedMacroGeneratedModule/0",
                true,
                Some(2)
            ),
            expect(
                "crate::m#3",
                "/UnsupportedMacroGeneratedModule/0",
                true,
                Some(2)
            ),
            expect(
                "crate::m::x#0",
                "unknown/UnsupportedMacroGeneratedModule/0",
                true,
                Some(2)
            ),
            expect(
                "crate::m::y#0",
                "unknown/UnsupportedMacroGeneratedModule/0",
                false,
                None
            ),
        ],
        "{rows:?}"
    );
    // A nested inventory without reason or flags, own or foreign, fails the whole write.
    for unit in [&own, &other] {
        let (written, rows) = publish(vec![
            ("crate::m", vec![inventory(&own, 5, Some("unknown"))]),
            ("crate::m::x", vec![corrupt(unit)]),
        ]);
        let error = written.unwrap_err().to_string();
        assert!(error.contains("CHECK constraint failed"), "{unit}: {error}");
        assert!(
            rows.is_empty(),
            "a failed write publishes nothing: {rows:?}"
        );
    }
}

/// Two macros written by path have no name in the evidence, so they share the empty
/// inventory key, and a model that names `unknown` does not discharge either gap: an
/// empty-name key never discharges (the macro path in the evidence is #12615). The
/// control is the same module with the macro written by name, which the model discharges.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn path_invoked_macros_share_the_empty_key_and_no_model_discharges_their_gaps() {
    use brokk_bifrost_analysis::analyzer::semantic_model::*;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
    };
    let top = "use kernel::event::missing; fn caller() { missing(); }";
    for (kernel, discharged, published) in [
        // The control: written by name, discharged by the model.
        (
            "pub mod event { unknown!(missing); unknown!(missing); }",
            true,
            vec![("unknown", 2), ("unknown", 2)],
        ),
        // Written by path: two sites of the one empty key, and nothing is discharged.
        (
            "pub mod event { crate::unknown!(missing); crate::other!(missing); }",
            false,
            vec![("", 2), ("", 2)],
        ),
    ] {
        let fixture = walk_fixture("pub use kernel::event;", top, kernel);
        let manifest = fixture.file("Cargo.toml");
        manifest
            .write(format!(
                "{}kernel = {{ path = \"kernel\" }}\n",
                String::from_utf8(
                    brokk_bifrost_core::contained_read::read(manifest.root(), manifest.rel_path())
                        .unwrap()
                )
                .unwrap()
            ))
            .unwrap();
        fixture
            .file(".bifrost/semantic-models/invocation.yaml")
            .write(FORWARDED_GENERATOR_MODEL)
            .unwrap();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let registration = register_workspace_semantic_models(
            fixture.root(),
            &catalog,
            WorkspaceSemanticModelOptions::default(),
        )
        .unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation:
                brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(
                ),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: registration.evidence,
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let activation = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        assert!(
            matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
            "{activation:?}"
        );
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let conn = store.read_conn().unwrap();
        let rows: Vec<(String, i64)> = conn
            .prepare(
                "SELECT r.name, r.occurrences FROM rust_resolution_unit_summary_gap_references r
                 JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                 WHERE c.crate_name = 'kernel' AND r.ref_role = 'inventory' AND r.ref_form = 'local'
                 ORDER BY r.evidence_ordinal",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let published: Vec<(String, i64)> = published
            .into_iter()
            .map(|(name, count)| (name.to_owned(), count))
            .collect();
        // Two evidence items, one key, a count of 2 on each.
        assert_eq!(rows, published, "{kernel}");
        let file = fixture.file("src/lib.rs");
        let (needle, length) = ("missing()", 7);
        let start = top.rfind(needle).unwrap();
        let answer = resolve_definition_batch_with_trace(
            workspace.analyzer(),
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + length),
            }],
            file.clone(),
            std::sync::Arc::<str>::from(top),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        let modeled = !answer[0].0.modeled_definitions.is_empty();
        assert_eq!(modeled, discharged, "{kernel}: {needle}: {answer:#?}");
    }
}

/// The invocation reader answers from the owner's published reference rows: the count of
/// sites is the owner's, every site has its anchor, and anything the owner does not publish
/// (an unpublished unit, an absent key, the empty name) is unavailable, never zero.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn the_invocation_reader_counts_published_sites_and_never_reads_unavailable_as_zero() {
    use brokk_bifrost_analysis::analyzer::read_ledger::LookupQuestion;
    use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
    for (case, sites) in [("forwarded_inventory", 1), ("identical_invocations", 2)] {
        let fixture = census_fixtures()
            .into_iter()
            .find(|(name, _)| *name == case)
            .unwrap()
            .1;
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let kernel: [u8; 32] = store
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT s.unit_key FROM resolution_unit_summaries s
                 JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                 WHERE c.crate_name = 'kernel'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let snapshots = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap();
        let ask = |unit: [u8; 32], module: &str, name: &str| {
            store
                .rust_macro_invocations_answer(
                    snapshots.as_ref(),
                    &LookupQuestion::RustMacroInvocations {
                        unit_key: StableDigest::from_array(unit),
                        module_path: module.into(),
                        macro_name: name.into(),
                        decided: false,
                    },
                    &brokk_bifrost_core::cancellation::CancellationToken::new(),
                )
                .unwrap()
        };
        let published = ask(kernel, "crate::event", "unknown");
        assert_eq!(published.occurrences, Some(sites), "{case}");
        assert_eq!(published.invocations.len(), sites as usize, "{case}");
        assert!(
            published
                .invocations
                .iter()
                .all(|row| row.relative_path == "kernel/src/lib.rs"),
            "{case}"
        );
        let mut digests = vec![published.digest];
        for (label, answer) in [
            (
                "a key the owner does not publish",
                ask(kernel, "crate::event", "other"),
            ),
            (
                "a module the owner does not publish",
                ask(kernel, "crate::nowhere", "unknown"),
            ),
            ("the empty name (#12615)", ask(kernel, "crate::event", "")),
            (
                "a unit with no selected publication",
                ask([9; 32], "crate::event", "unknown"),
            ),
        ] {
            assert_eq!(answer.occurrences, None, "{case}: {label}");
            assert!(answer.invocations.is_empty(), "{case}: {label}");
            digests.push(answer.digest);
        }
        let distinct: BTreeSet<_> = digests.iter().map(|digest| format!("{digest:?}")).collect();
        assert_eq!(
            distinct.len(),
            digests.len(),
            "{case}: unavailable is its own answer"
        );
    }
}

/// A workspace whose root package `root` depends on `root_deps`, with these member crates
/// `(name, dependencies, lib source)`. Member and dependency order is the caller's: a
/// permutation of it must not change any published count or digest.
fn crates_fixture(
    root: &str,
    root_deps: &[&str],
    root_source: &str,
    members: &[(&str, &[&str], &str)],
) -> crate::inline_project::BuiltInlineTestProject {
    let list = |names: Vec<&str>| {
        names
            .into_iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let dependencies = |names: &[&str], prefix: &str| {
        names
            .iter()
            .map(|name| format!("{name} = {{ path = \"{prefix}{name}\" }}\n"))
            .collect::<String>()
    };
    let mut project = InlineTestProject::new()
        .file(
            "Cargo.toml",
            format!(
                "[package]\nname = \"{root}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [workspace]\nmembers = [{}]\nresolver = \"2\"\n[dependencies]\n{}",
                list(members.iter().map(|member| member.0).collect()),
                dependencies(root_deps, "")
            ),
        )
        .file("src/lib.rs", root_source);
    for (name, deps, source) in members {
        project = project
            .file(
                format!("{name}/Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\n{}",
                    dependencies(deps, "../")
                ),
            )
            .file(format!("{name}/src/lib.rs"), *source);
    }
    project.build()
}

/// Read-time multiplicity of every consumer: for each foreign inventory key that its gaps
/// name, how many references name it (paths) and how many sites the owner publishes for it,
/// then the consumer's total over DISTINCT keys. Paths never add to the total.
fn render_read_time_multiplicity(conn: &rusqlite::Connection) -> String {
    const KEY: &str = "unit_key, module_path, kind, namespace, name, origin, macro_name, reason, replay_covered, decided";
    let mut lines: Vec<String> = conn
        .prepare(&format!(
            "SELECT consumer.crate_name || ' -> ' || ifnull(owner_unit.crate_name, hex(named.unit_key))
                    || '::' || named.module_path || ' ' || named.macro_name
                    || ': paths=' || named.paths || ' sites=' || ifnull(owner.occurrences, 'unavailable')
             FROM (SELECT summary_id, {KEY}, count(*) AS paths
                   FROM rust_resolution_unit_summary_gap_references
                   WHERE ref_role = 'inventory' AND ref_form = 'foreign'
                   GROUP BY summary_id, {KEY}) named
             JOIN rust_resolution_unit_summary_contexts consumer USING(summary_id)
             LEFT JOIN (SELECT DISTINCT {KEY}, occurrences FROM rust_resolution_unit_summary_gap_references
                        WHERE ref_role = 'inventory' AND ref_form = 'local') owner USING({KEY})
             LEFT JOIN (SELECT s.unit_key, c.crate_name FROM resolution_unit_summaries s
                        JOIN rust_resolution_unit_summary_contexts c USING(summary_id)) owner_unit
               ON owner_unit.unit_key = named.unit_key"
        ))
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    lines.extend(
        conn.prepare(&format!(
            "SELECT consumer.crate_name || ' total=' || ifnull(sum(owner.occurrences), 0) || ' keys=' || count(*)
             FROM (SELECT DISTINCT summary_id, {KEY} FROM rust_resolution_unit_summary_gap_references
                   WHERE ref_role = 'inventory' AND ref_form = 'foreign') named
             JOIN rust_resolution_unit_summary_contexts consumer USING(summary_id)
             LEFT JOIN (SELECT DISTINCT {KEY}, occurrences FROM rust_resolution_unit_summary_gap_references
                        WHERE ref_role = 'inventory' AND ref_form = 'local') owner USING({KEY})
             GROUP BY consumer.crate_name"
        ))
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap(),
    );
    lines.sort();
    lines.join("\n")
}

/// The fixtures whose read-time counts are pinned: a diamond (one consumer reaches one
/// owner key through two crates) and a glob cycle (two modules re-export each other).
fn multiplicity_fixtures() -> Vec<(&'static str, crate::inline_project::BuiltInlineTestProject)> {
    vec![
        ("diamond", diamond_fixture(false)),
        ("cycle", cycle_fixture(false)),
    ]
}

/// `top` reaches kernel's one inventory key through `left` and through `right`. The permuted
/// form lists the crates, dependencies and imports in the other order.
fn diamond_fixture(permuted: bool) -> crate::inline_project::BuiltInlineTestProject {
    let forward = "pub use kernel::event;";
    let kernel = "pub mod event { unknown!(missing); unknown!(missing); }";
    let imports = [
        "use left::event::missing as via_left;",
        "use right::event::missing as via_right;",
    ];
    let call = "fn caller() { via_left(); via_right(); }";
    if permuted {
        crates_fixture(
            "top",
            &["right", "left"],
            &format!("{} {} {call}", imports[1], imports[0]),
            &[
                ("kernel", &[], kernel),
                ("right", &["kernel"], forward),
                ("left", &["kernel"], forward),
            ],
        )
    } else {
        crates_fixture(
            "top",
            &["left", "right"],
            &format!("{} {} {call}", imports[0], imports[1]),
            &[
                ("left", &["kernel"], forward),
                ("right", &["kernel"], forward),
                ("kernel", &[], kernel),
            ],
        )
    }
}

/// `kernel::a` and `kernel::b` re-export each other and each holds one invocation.
fn cycle_fixture(permuted: bool) -> crate::inline_project::BuiltInlineTestProject {
    let a = "pub mod a { pub use crate::b::*; unknown!(from_a); }";
    let b = "pub mod b { pub use crate::a::*; unknown!(from_b); }";
    crates_fixture(
        "top",
        &["mid"],
        "use mid::a::from_a; use mid::b::from_b; fn caller() { from_a(); from_b(); }",
        &[
            ("mid", &["kernel"], "pub use kernel::a; pub use kernel::b;"),
            (
                "kernel",
                &[],
                &if permuted {
                    format!("{b} {a}")
                } else {
                    format!("{a} {b}")
                },
            ),
        ],
    )
}

/// A permutation of crate order, dependency order, import order or declaration order changes
/// no published count and no output digest (positions differ; names and counts do not).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn permuting_declaration_or_dependency_order_changes_no_count_or_digest() {
    for (case, fixtures) in [
        ("diamond", [diamond_fixture(false), diamond_fixture(true)]),
        ("cycle", [cycle_fixture(false), cycle_fixture(true)]),
    ] {
        let observed: Vec<_> = fixtures
            .iter()
            .map(|fixture| {
                let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
                crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
                let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    workspace.store().unwrap().as_ref(),
                );
                let conn = store.read_conn().unwrap();
                (
                    render_read_time_multiplicity(&conn),
                    live_summaries(&workspace)
                        .into_iter()
                        .map(|(name, (_, digest))| (name, digest))
                        .collect::<BTreeMap<_, _>>(),
                )
            })
            .collect();
        assert!(
            !observed[0].0.is_empty(),
            "{case}: the fixture publishes counts"
        );
        assert_eq!(observed[0], observed[1], "{case}");
    }
}

/// An edit at each step of the chain C -> B -> A leaves the incremental store equal to a
/// fresh store of the same bytes: the same published digests and the same product answers
/// (definition, usages, callers, callees and their completeness). Each of twelve edits that
/// add a declaration or an attribute but touch no name the chain uses is applied alone to
/// A, to B and to C. The golden records which units derive again and which outputs move.
const CHAIN_EDITS: [(&str, &str); 12] = [
    ("private fn", "fn private_fn() {}"),
    ("private module", "mod private_mod {}"),
    ("private struct with field", "struct Private { field: u8 }"),
    (
        "nested declaration",
        "mod outer { pub mod inner { pub fn nested() {} } }",
    ),
    ("anonymous const", "const _: () = ();"),
    ("struct and empty impl", "pub struct Marker; impl Marker {}"),
    ("extern declaration", "extern \"C\" { fn external(); }"),
    ("macro_rules", "macro_rules! helper { () => {} }"),
    ("type alias", "pub type Alias = u8;"),
    ("empty trait", "pub trait Empty {}"),
    ("use std::fmt", "use std::fmt;"),
    ("attribute", "#[allow(dead_code)] fn attributed() {}"),
];

fn chain_fixture() -> crate::inline_project::BuiltInlineTestProject {
    crates_fixture(
        "c",
        &["b"],
        "use b::m; pub fn run() { m::item(); }\n",
        &[
            ("b", &["a"], "pub use a::m;\n"),
            ("a", &[], "pub mod m { pub fn item() {} }\n"),
        ],
    )
}

/// What the product says about `m::item`, as text, so two stores compare by it.
fn chain_answers(workspace: &WorkspaceAnalyzer) -> String {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
    };
    use brokk_bifrost_analysis::analyzer::usages::{CallRelationService, UsageFinder};
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    let analyzer = workspace.analyzer();
    let root = analyzer.project().root().to_path_buf();
    let file_of = |relative: &str| brokk_bifrost_analysis::ProjectFile::new(root.clone(), relative);
    let declaration = |relative: &str, name: &str| {
        analyzer
            .declarations(&file_of(relative))
            .iter()
            .find(|unit| unit.identifier() == name)
            .unwrap_or_else(|| panic!("{name} in {relative}"))
            .clone()
    };
    let item = declaration("a/src/lib.rs", "item");
    let run = declaration("src/lib.rs", "run");
    let source = std::fs::read_to_string(root.join("src/lib.rs")).unwrap();
    let start = source.rfind("item()").unwrap();
    let definition = resolve_definition_batch_with_trace(
        analyzer,
        vec![DefinitionLookupRequest {
            file: file_of("src/lib.rs"),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + 4),
        }],
        file_of("src/lib.rs"),
        std::sync::Arc::<str>::from(source.as_str()),
        &brokk_bifrost_core::cancellation::CancellationToken::new(),
    );
    let scope = AnalyzerQueryScope::new(analyzer);
    let limits = brokk_bifrost_analysis::analyzer::read_verification::LookupReplayLimits::default();
    let usages = UsageFinder::new().query(analyzer, std::slice::from_ref(&item), 1000, 1000);
    let callers = CallRelationService::incoming_bounded(
        analyzer,
        scope.token(),
        &item,
        limits.call_relations,
        None,
    );
    let callees = CallRelationService::outgoing_bounded(
        analyzer,
        scope.token(),
        &run,
        limits.call_relations,
        None,
    );
    let mut definitions: Vec<_> = definition[0]
        .0
        .definitions
        .iter()
        .map(|unit| unit.fq_name())
        .collect();
    definitions.sort();
    let mut hits: Vec<_> = usages
        .result
        .all_hits_including_imports()
        .iter()
        .map(|hit| {
            format!(
                "{}:{}:{}-{} in {}",
                brokk_bifrost_core::path_utils::rel_path_string(&hit.file),
                hit.line,
                hit.start_offset,
                hit.end_offset,
                hit.enclosing.fq_name()
            )
        })
        .collect();
    hits.sort();
    format!(
        "definition: status={:?} definitions={definitions:?} incomplete={}\nusages: completion={:?} hits={hits:?}\ncallers: coverage={:?} sites={} truncated={}\ncallees: coverage={:?} sites={} truncated={}",
        definition[0].0.status,
        definition[0].0.incomplete_evidence.is_some(),
        usages.completion,
        callers.caller_inventory,
        callers.sites.len(),
        callers.truncated,
        callees.caller_inventory,
        callees.sites.len(),
        callees.truncated,
    )
}

#[test]
fn chain_edits_leave_the_incremental_store_equal_to_a_fresh_one_and_the_golden_pins_the_derivations()
 {
    let mut rendered = String::new();
    let positions = [
        ("A", "a/src/lib.rs"),
        ("B", "b/src/lib.rs"),
        ("C", "src/lib.rs"),
    ];
    let digests = |workspace: &WorkspaceAnalyzer| {
        live_summaries(workspace)
            .into_iter()
            .map(|(name, (_, digest))| (name, digest))
            .collect::<BTreeMap<_, _>>()
    };
    let baseline_fixture = chain_fixture();
    let baseline_workspace = baseline_fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(baseline_workspace.analyzer());
    let baseline_answers = chain_answers(&baseline_workspace);
    assert!(
        baseline_answers.contains("hits=[")
            && !baseline_answers.contains("hits=[]")
            && baseline_answers.contains("sites=1"),
        "the chain must resolve, or the comparison checks nothing: {baseline_answers}"
    );
    rendered.push_str(&format!("baseline\n{baseline_answers}\n"));
    for (position, path) in positions {
        for (label, text) in CHAIN_EDITS {
            let fixture = chain_fixture();
            let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
            crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
            let before = live_summaries(&workspace);
            let before_interface = interface_states(&workspace);
            let before_digests = digests(&workspace);
            let file = fixture.file(path);
            file.write(format!(
                "{}{text}\n",
                String::from_utf8(
                    brokk_bifrost_core::contained_read::read(file.root(), file.rel_path()).unwrap()
                )
                .unwrap()
            ))
            .unwrap();
            workspace = workspace.update(&BTreeSet::from([file]));
            crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
            brokk_bifrost_analysis::analyzer::store::rust_crates::assert_rust_barrier_direct_edges_match_legacy(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(workspace.store().unwrap().as_ref()),
            ).unwrap();
            let after_interface = interface_states(&workspace);
            let edited = match position {
                "A" => "a",
                "B" => "b",
                "C" => "c",
                _ => unreachable!(),
            };
            // These edits introduce a named declaration or module in columns
            // consumed by canonical-declaration, container and name-inventory
            // readers. Anonymous consts and external import resolution do not
            // necessarily publish an interface name and are measured separately.
            if !matches!(label, "anonymous const" | "use std::fmt") {
                assert_ne!(
                    before_interface[edited].interface, after_interface[edited].interface,
                    "{label} at {position}: a changed derivation-readable declaration must move the interface"
                );
            }
            eprintln!(
                "INTERFACE_RENUMBER edit={label} position={position} moved={}",
                before_interface[edited].interface != after_interface[edited].interface
            );
            let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
            crate::engine_tests::ensure_test_analyzer_resolution(fresh.analyzer());
            let (after_digests, fresh_digests) = (digests(&workspace), digests(&fresh));
            assert_eq!(
                after_digests, fresh_digests,
                "{label} at {position}: published outputs"
            );
            let answers = chain_answers(&workspace);
            assert_eq!(
                answers,
                chain_answers(&fresh),
                "{label} at {position}: product answers"
            );
            assert_eq!(
                answers, baseline_answers,
                "{label} at {position}: an unrelated edit moves no answer"
            );
            let moved: BTreeSet<_> = after_digests
                .iter()
                .filter(|(name, digest)| before_digests[*name] != **digest)
                .map(|(name, _)| name.clone())
                .collect();
            rendered.push_str(&format!(
                "{label} at {position}: derived={:?} output_moved={moved:?}\n",
                changed_summaries(&before, &live_summaries(&workspace))
            ));
        }
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/engine_tests/rust_chain_edits_golden.txt");
    if std::env::var_os("BIFROST_BLESS").is_some() {
        std::fs::write(&path, &rendered).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap_or_default(),
        rendered,
        "chain edit derivations changed; review and bless with BIFROST_BLESS=1"
    );
}

/// #11187 as reported: crate B re-exports A's `later`, C calls it through B, and a literal-only
/// edit in A gives A a new blob, no moved site and an equal output. No live summary row of B
/// or C may name A's old blob. A row names a blob in one place only (a member of its own
/// summary), so the test proves that structurally and then checks every live member names its
/// file's CURRENT content.
#[test]
#[hardwon(
    "#11187: a dependent crate kept a dependency's old blob id and site after an edit that left the dependency's output equal"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn a_literal_only_edit_in_a_leaves_no_stale_blob_in_a_dependents_summary_rows() {
    let fixture = crates_fixture(
        "c",
        &["b"],
        "use b::later; pub fn run() -> u32 { later() }\n",
        &[
            (
                "b",
                &["a"],
                "pub use a::later;\npub fn caller() -> u32 { later() }\n",
            ),
            (
                "a",
                &[],
                "pub fn first() -> u32 { 1 }\npub fn later() -> u32 { 2 }\npub mod one {}\npub mod two {}\n",
            ),
        ],
    );
    let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    // (crate name -> (rel_path, blob_oid) of every member of its live summary)
    let members = |workspace: &WorkspaceAnalyzer| -> BTreeMap<String, Vec<(String, String)>> {
        let live = live_summaries(workspace);
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let conn = store.read_conn().unwrap();
        live.iter()
            .map(|(name, (summary_id, _))| {
                let rows = conn
                    .prepare(
                        "SELECT m.rel_path, b.blob_oid FROM resolution_unit_summary_members m
                         JOIN blobs b ON b.id = m.blob_id WHERE m.summary_id = ?1 ORDER BY m.rel_path",
                    )
                    .unwrap()
                    .query_map([summary_id], |row| Ok((row.get(0)?, row.get(1)?)))
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap();
                (name.clone(), rows)
            })
            .collect()
    };
    let digests = |workspace: &WorkspaceAnalyzer| {
        live_summaries(workspace)
            .into_iter()
            .map(|(name, (_, digest))| (name, digest))
            .collect::<BTreeMap<_, _>>()
    };
    let (members_before, digests_before) = (members(&workspace), digests(&workspace));
    assert_eq!(
        members_before.keys().cloned().collect::<Vec<_>>(),
        ["a", "b", "c"],
        "{members_before:?}"
    );
    let a_file = fixture.file("a/src/lib.rs");
    a_file
        .write(
            String::from_utf8(
                brokk_bifrost_core::contained_read::read(a_file.root(), a_file.rel_path()).unwrap(),
            )
            .unwrap()
            .replace("{ 1 }", "{ 12345 }"),
        )
        .unwrap();
    workspace = workspace.update(&BTreeSet::from([a_file]));
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    let (members_after, digests_after) = (members(&workspace), digests(&workspace));
    // The report's premises: A has a new blob, and no output moved.
    assert_ne!(members_before["a"], members_after["a"], "A has a new blob");
    assert_eq!(
        digests_before, digests_after,
        "every published output is equal"
    );
    // A row can name a blob only through a summary member: it is the one summary column that
    // references `blobs`. Every other coordinate in a dependent's row is a position in a file
    // of its own summary, or a symbolic name (the census manifest classifies each column).
    let blob_references: Vec<(String, String)> = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(workspace
        .store()
        .unwrap().as_ref())
        .read_conn()
        .unwrap()
        .prepare(
            "SELECT m.name, f.\"from\" FROM sqlite_master m, pragma_foreign_key_list(m.name) f
             WHERE m.type = 'table' AND f.\"table\" = 'blobs'
               AND (m.name LIKE 'rust_resolution_unit_summary_%' OR m.name LIKE 'resolution_unit_summary_%')",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        blob_references,
        [(
            "resolution_unit_summary_members".to_owned(),
            "blob_id".to_owned()
        )]
    );
    // Every live member of every crate names the current content of its own file.
    for (name, rows) in &members_after {
        for (rel_path, oid) in rows {
            let content = String::from_utf8(
                brokk_bifrost_core::contained_read::read(
                    fixture.file(rel_path).root(),
                    fixture.file(rel_path).rel_path(),
                )
                .unwrap(),
            )
            .unwrap();
            let current =
                git2::Oid::hash_object(git2::ObjectType::Blob, content.as_bytes()).unwrap();
            assert_eq!(
                oid,
                &current.to_string(),
                "{name}: {rel_path} names a stale blob"
            );
        }
    }
    // The dependents' members are their own files, never A's.
    for name in ["b", "c"] {
        assert!(
            members_after[name]
                .iter()
                .all(|(rel_path, _)| !rel_path.starts_with("a/")),
            "{name}: {:?}",
            members_after[name]
        );
    }
    // The incremental store equals a fresh one of the same bytes, and the answers agree.
    let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(fresh.analyzer());
    assert_eq!(digests(&workspace), digests(&fresh), "fresh-store outputs");
}

/// One line per reference row, with the unit named by its crate so the text is stable.
fn render_gap_references(conn: &rusqlite::Connection) -> String {
    let mut rows: Vec<String> = conn
        .prepare(
            "SELECT own.crate_name || ' | ' || r.gap_kind || ' ' || r.subject || ' #' || r.evidence_ordinal
                    || ' ' || r.ref_role || '/' || r.ref_ordinal || ' ' || r.ref_form
                    || ifnull(' member=' || r.member_ordinal || ' ' || r.coordinate_kind || '=' || r.coordinate, '')
                    || ' -> ' || ifnull(named.crate_name, hex(r.unit_key)) || '::' || r.module_path
                    || ' ' || r.kind || ' ' || r.namespace || ' ' || r.name || ' ' || r.origin
                    || ifnull(' macro=' || r.macro_name || ' reason=' || r.reason
                              || ' replay_covered=' || r.replay_covered || ' decided=' || r.decided, '')
                    || ifnull(' occurrences=' || r.occurrences, '')
             FROM rust_resolution_unit_summary_gap_references r
             JOIN rust_resolution_unit_summary_contexts own USING(summary_id)
             LEFT JOIN (SELECT s.unit_key, c.crate_name FROM resolution_unit_summaries s
                        JOIN rust_resolution_unit_summary_contexts c USING(summary_id)) named
               ON named.unit_key = r.unit_key",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    rows.sort();
    rows.join("\n")
}

/// The persisted reference relation for every census fixture, checked in as text. Set
/// BIFROST_BLESS=1 to rewrite it, then review the diff. This is a golden over the stored
/// relation, not over a product surface: C4 changes no product answer.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn gap_reference_rows_match_the_golden_for_every_census_fixture() {
    let mut rendered = String::new();
    for (case, fixture) in census_fixtures().into_iter().chain(multiplicity_fixtures()) {
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let conn = store.read_conn().unwrap();
        // Own and foreign rows are told apart by the unit: a local row names its own unit,
        // a foreign row another one, and nothing else decides it.
        let mismatched: Vec<String> = conn
            .prepare(
                "SELECT c.crate_name || ' ' || r.gap_kind || ' ' || r.subject || ' ' || r.ref_form
                 FROM rust_resolution_unit_summary_gap_references r
                 JOIN resolution_unit_summaries s USING(summary_id)
                 JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                 WHERE (r.ref_form = 'local') <> (r.unit_key = s.unit_key)",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(mismatched.is_empty(), "{case}: locality {mismatched:?}");
        rendered.push_str(&format!(
            "== {case}\n{}\nread-time multiplicity:\n{}\n",
            render_gap_references(&conn),
            render_read_time_multiplicity(&conn)
        ));
    }
    // Beside the test, inside this crate: a public test must not read a private fixture.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/engine_tests/rust_gap_references_golden.txt");
    if std::env::var_os("BIFROST_BLESS").is_some() {
        std::fs::write(&path, &rendered).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap_or_default(),
        rendered,
        "gap reference rows changed; review and bless with BIFROST_BLESS=1"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn export_and_trait_endpoint_rows_keep_foreign_locality_in_one_form() {
    let mut exports = 0;
    let mut foreign_exports = 0;
    let mut foreign_endpoints = 0;
    for (case, fixture) in census_fixtures() {
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let conn = store.read_conn().unwrap();
        // The relation the RS_exports locality CHECK would state: a re-export row whose
        // target is another unit selects that unit by dependency ordinal and has no
        // declaration coordinates; a re-export of an own declaration has no dependency.
        let violations: Vec<String> = conn
            .prepare(
                "SELECT c.crate_name || ' ' || e.module_path || '::' || e.name || ' dependency='
                        || ifnull(e.alias_dependency_ordinal, 'null') || ' member='
                        || ifnull(e.declaration_member_ordinal, 'null')
                 FROM rust_resolution_unit_summary_exports_surface e
                 JOIN resolution_unit_summaries s USING(summary_id)
                 JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                 WHERE e.origin <> 'declaration'
                   AND ((e.alias_dependency_ordinal IS NOT NULL) = (e.target_unit_key = s.unit_key)
                        OR (e.alias_dependency_ordinal IS NOT NULL AND e.declaration_member_ordinal IS NOT NULL))",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            violations.is_empty(),
            "{case}: export locality {violations:?}"
        );
        exports += conn
            .query_row("SELECT count(*) FROM rust_resolution_unit_summary_exports_surface WHERE origin <> 'declaration'", [], |row| row.get::<_, i64>(0))
            .unwrap();
        foreign_exports += conn
            .query_row("SELECT count(*) FROM rust_resolution_unit_summary_exports_surface WHERE alias_dependency_ordinal IS NOT NULL", [], |row| row.get::<_, i64>(0))
            .unwrap();
        // A resolved endpoint in another unit is a published endpoint, not a member.
        let endpoint_violations: Vec<(String, i64, Option<i64>, Option<i64>)> = conn
            .prepare(
                "SELECT c.crate_name, t.relation_surface_ordinal, t.local_target_member_ordinal, t.dependency_ordinal
                 FROM rust_resolution_unit_summary_trait_endpoints_surface t
                 JOIN resolution_unit_summaries s USING(summary_id)
                 JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                 WHERE t.endpoint_state = 'resolved'
                   AND ((t.target_unit_key <> s.unit_key AND t.local_target_member_ordinal IS NOT NULL)
                        OR (t.dependency_ordinal IS NOT NULL AND t.local_target_member_ordinal IS NOT NULL))",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            endpoint_violations.is_empty(),
            "{case}: trait endpoint locality {endpoint_violations:?}"
        );
        foreign_endpoints += conn
            .query_row("SELECT count(*) FROM rust_resolution_unit_summary_trait_endpoints_surface t JOIN resolution_unit_summaries s USING(summary_id) WHERE t.endpoint_state = 'resolved' AND t.target_unit_key <> s.unit_key", [], |row| row.get::<_, i64>(0))
            .unwrap();
        // Own-member references stay inside the owning summary.
        let broken: Vec<(String, i64)> = conn
            .prepare("SELECT \"table\", rowid FROM pragma_foreign_key_check")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            broken.is_empty(),
            "{case}: foreign key violations {broken:?}"
        );
    }
    println!(
        "LOCALITY_COVERAGE exports={exports} foreign_exports={foreign_exports} foreign_endpoints={foreign_endpoints}"
    );
    assert!(
        foreign_exports > 0 && foreign_endpoints > 0,
        "fixtures must reach the foreign forms"
    );
}

#[test]
#[hardwon("9ca2a649fbc4: decided and undecided macro inventories merged anchors and panicked")]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn invocation_reader_separates_decided_inventory_keys() {
    use brokk_bifrost_analysis::analyzer::read_ledger::LookupQuestion;
    use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
    let source = "use external::unknown; unknown!(); unknown!(); macro_rules! unknown { ($($item:item)*) => { $( #[cfg(all())] $item )* }; } unknown! { use external::Thing; }";
    let fixture = crates_fixture("root", &["kernel"], "", &[("kernel", &[], source)]);
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let unit: [u8; 32] = store.read_conn().unwrap().query_row(
        "SELECT s.unit_key FROM resolution_unit_summaries s JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE c.crate_name='kernel'", [], |row| row.get(0)).unwrap();
    let snapshots = workspace
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .unwrap();
    for (decided, starts) in [
        (false, vec![23, 35]),
        (true, vec![source.rfind("unknown!").unwrap()]),
    ] {
        let answer = store
            .rust_macro_invocations_answer(
                snapshots.as_ref(),
                &LookupQuestion::RustMacroInvocations {
                    unit_key: StableDigest::from_array(unit),
                    module_path: "crate".into(),
                    macro_name: "unknown".into(),
                    decided,
                },
                &brokk_bifrost_core::cancellation::CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(answer.occurrences, Some(starts.len() as u32));
        assert_eq!(
            answer
                .invocations
                .iter()
                .map(|site| site.start_byte)
                .collect::<Vec<_>>(),
            starts
        );
        assert!(
            answer
                .invocations
                .iter()
                .all(|site| site.relative_path == "kernel/src/lib.rs")
        );
    }
}

#[test]
#[hardwon("868337f9dc70: identical macro files lost their distinct module members")]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn identical_macro_files_keep_their_module_members() {
    let fixture = InlineTestProject::new()
        .file(
            "Cargo.toml",
            r#"[package]
name = "twins"
version = "0.1.0"
edition = "2021"
"#,
        )
        .file("src/lib.rs", "pub mod a; pub mod b;")
        .file("src/a.rs", "unknown!();")
        .file("src/b.rs", "unknown!();")
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    )
    .read_conn()
    .unwrap();
    let rows: Vec<(String, String)> = conn.prepare(
        "SELECT DISTINCT r.module_path, m.rel_path FROM rust_resolution_unit_summary_gap_references r
         JOIN resolution_unit_summary_members m USING(summary_id, member_ordinal)
         WHERE r.ref_role='inventory' AND r.name='unknown' ORDER BY r.module_path, m.rel_path")
        .unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?))).unwrap()
        .collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!(
        rows,
        vec![
            ("crate::a".into(), "src/a.rs".into()),
            ("crate::b".into(), "src/b.rs".into())
        ]
    );
}
