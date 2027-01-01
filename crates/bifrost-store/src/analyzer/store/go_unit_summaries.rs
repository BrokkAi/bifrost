// Go-only summary rows use the empty parse variant.
//! The Go unit definition for the shared per-unit resolution summary
//! (`unit_summaries.rs`).
//!
//! A Go unit is one package instance of the selected tool publication plus a
//! source role: the same key as the graph stage's `GoPackageStageUnit`. A plain
//! package is a `go` unit. A test variant instance is a `test` or `xtest` unit,
//! whose members are the instance's compiled files plus its test files, exactly
//! the files `PACKAGE_PEER_MOUNTS` reads as same-package peers. Source-less
//! providers (the standard library and module dependencies) are not units; a
//! dependency on one records the digest of its provider.
//!
//! The summary is names only. Its export rows are the package-scope members each
//! member file's resolution bundle publishes, and its import rows are the
//! bindings of each file's import declarations to the tool's package instances.
//! Member references, which need the receiver's type, are not summarized.

use rusqlite::functions::FunctionFlags;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use super::unit_summaries::{
    BatchSummaryLanguage, ConsumedDependency, ForeignReader, PreparedWorkerInput,
    SnapshotForeignReader, UnitCoordinate, UnitDependency, UnitExport, UnitExportTarget, UnitGap,
    UnitImport, UnitInputs, UnitMember, UnitOutputs, UnitRead, UnitSummaryLanguage,
};
use super::{Result, StoreError, WorkspaceSnapshotId};
use crate::analyzer::canonical_hash::CanonicalHasher;

#[cfg(any(test, feature = "test-support"))]
static FORCED_GO_UNIT_FAILURES: std::sync::Mutex<
    std::collections::BTreeMap<[u8; 32], std::sync::Arc<std::sync::atomic::AtomicUsize>>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Test-only fault at the real Go unit extraction boundary.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct ForcedGoUnitFailure([u8; 32], std::sync::Arc<std::sync::atomic::AtomicUsize>);

#[cfg(any(test, feature = "test-support"))]
impl ForcedGoUnitFailure {
    pub fn new(key: [u8; 32]) -> Self {
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        assert!(
            FORCED_GO_UNIT_FAILURES
                .lock()
                .unwrap()
                .insert(key, attempts.clone())
                .is_none()
        );
        Self(key, attempts)
    }
    pub fn attempts(&self) -> usize {
        self.1.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for ForcedGoUnitFailure {
    fn drop(&mut self) {
        assert!(
            FORCED_GO_UNIT_FAILURES
                .lock()
                .unwrap()
                .remove(&self.0)
                .is_some()
        );
    }
}

/// Version 6 records imports from every source role included in a test unit.
// Version 8 consumes the anonymous/local declaration inventory (#5074).
#[doc(hidden)]
// Version 10 uses surface fingerprints in the input key.
pub fn go_unit_summary_derivation_identity() -> [u8; 32] {
    static IDENTITY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
        brokk_bifrost_core::lever_tokens::lever_identity(
            "go-unit-summary-derivation",
            brokk_bifrost_core::lever_file!("go-unit-summary-derivation.tokens"),
        )
    });
    *IDENTITY
}

// A Go unit summary sees only the gap codes. The package context keeps the
// evidence for diagnostics, and that evidence names checkout paths and quotes
// `go list` text, so hashing or storing it here would tie a summary to one root.
pub(super) fn go_provider_gap_codes(gaps_json: &str) -> Result<Vec<String>> {
    let gaps: Value =
        serde_json::from_str(gaps_json).map_err(|error| StoreError::corrupt(error.to_string()))?;
    let entries = gaps
        .as_array()
        .ok_or_else(|| StoreError::corrupt("Go provider gaps must be an array"))?;
    let mut codes = Vec::with_capacity(entries.len());
    for gap in entries {
        let (Some(code), Some(_)) = (gap.get("code").and_then(Value::as_str), gap.get("evidence"))
        else {
            return Err(StoreError::corrupt(format!(
                "invalid Go provider gap: {gap}"
            )));
        };
        codes.push(code.to_owned());
    }
    codes.sort_unstable();
    codes.dedup();
    Ok(codes)
}

fn go_provider_gap_detail_from_codes(codes: &[String]) -> Option<String> {
    let entries: Vec<_> = codes
        .iter()
        .filter(|code| {
            !matches!(
                code.as_str(),
                "source_file_build_selection_unavailable"
                    | "source_build_constraint_facts_unavailable"
            )
        })
        .map(|code| serde_json::json!({"code": code}))
        .collect();
    (codes.is_empty() || !entries.is_empty()).then(|| Value::Array(entries).to_string())
}

/// The Go unit definition over one published context: the tool profile or the
/// source-inventory profile. `profile` is that context's profile digest; it is
/// recorded in each summary's read ledger, so a reader matches the summary of the
/// profile its request selected. (The publication digest cannot be recorded: it
/// folds the selected inventory and moves on content edits.)
#[doc(hidden)]
pub struct GoUnitSummaries {
    pub context_id: i64,
    pub profile: [u8; 32],
}

// Package instance plus role pairs. A file's role selects its package instance
// as `CALLER_PACKAGE` does: a `go` file belongs to the plain instance, a `test`
// or `xtest` file belongs to the tool's test-variant instance, and in the
// source-inventory profile (no test variants) a `test` or `xtest` file belongs
// to the plain instance. The `CALLER_PACKAGE` arm for a `test` file in an
// incomplete plain tool instance with no selected test variant is not a unit:
// readers fall back for such a file.
pub(crate) const STAGE_UNITS_SQL: &str = "INSERT INTO temp.go_unit_summary_units(package_id, source_role)
     SELECT DISTINCT files.package_id, files.source_role
     FROM temp.go_summary_source_files AS files
     JOIN main.go_package_instances AS packages
       ON packages.context_id = files.context_id AND packages.package_id = files.package_id
     WHERE files.context_id = ?1
       AND ((files.source_role = 'go' AND packages.for_test = '')
         OR (files.source_role IN ('test', 'xtest') AND packages.for_test <> '')
         OR (files.source_role IN ('test', 'xtest') AND packages.provider_provenance = 'source_inventory'))
     ORDER BY files.package_id, files.source_role";

// A unit consumes the instance each of its import rows resolves to, under the
// role that instance is a unit of.
const STAGE_IMPORT_EDGES_SQL: &str =
    "INSERT OR IGNORE INTO temp.unit_summary_edges(unit_id, dependency_unit_id)
     SELECT units.unit_id, dependency.unit_id
     FROM temp.go_unit_summary_units AS units
     JOIN main.go_package_imports AS imports
       ON imports.importer_package_id = units.package_id
      AND imports.import_role IN ('go', units.source_role)
      AND imports.target_package_id IS NOT NULL
     JOIN main.go_package_instances AS targets ON targets.package_id = imports.target_package_id
     JOIN temp.go_unit_summary_units AS dependency
       ON dependency.package_id = targets.package_id
      AND dependency.source_role = CASE WHEN targets.for_test = '' THEN 'go'
            WHEN EXISTS (SELECT 1 FROM main.go_package_files AS tests
                         WHERE tests.package_id = targets.package_id AND tests.source_role = 'xtest')
              THEN 'xtest'
            ELSE 'test' END";

// Test units and scheduling use the same structured tested-package relation.
// Keep the real package even when no plain unit was staged: dependency reads
// must record it as unavailable, while scheduling has no unit to order.
macro_rules! tested_package_candidates {
    () => {
        "SELECT units.unit_id AS owner_unit_id, plain.tool_import_path,
       plain.for_test, plain_unit.unit_id AS plain_unit_id, 1 AS usable
     FROM temp.go_unit_summary_units AS units
     CROSS JOIN main.go_package_instances AS tested ON tested.package_id = units.package_id
     CROSS JOIN main.go_package_instances AS plain
       ON plain.context_id = tested.context_id AND plain.tool_import_path = tested.for_test
      AND plain.for_test = ''
     LEFT JOIN temp.go_unit_summary_units AS plain_unit
       ON plain_unit.package_id = plain.package_id AND plain_unit.source_role = 'go'
     WHERE units.source_role IN ('test', 'xtest')
       AND tested.for_test <> ''
     UNION ALL
     SELECT units.unit_id, plain.tool_import_path, plain.for_test, plain_unit.unit_id, 1
     FROM temp.go_unit_summary_units AS units
     CROSS JOIN main.go_package_instances AS tested ON tested.package_id = units.package_id
     CROSS JOIN main.go_package_instances AS plain INDEXED BY go_package_instances_inventory_directory_name
       ON plain.context_id = tested.context_id
      AND plain.provider_directory = tested.provider_directory
      AND plain.package_name = CASE WHEN units.source_role = 'test' THEN tested.package_name
          ELSE substr(tested.package_name, 1, length(tested.package_name) - 5) END
      AND plain.provider_provenance = 'source_inventory' AND plain.for_test = ''
     LEFT JOIN temp.go_unit_summary_units AS plain_unit
       ON plain_unit.package_id = plain.package_id AND plain_unit.source_role = 'go'
     WHERE units.source_role IN ('test', 'xtest') AND tested.for_test = ''
       AND tested.provider_provenance = 'source_inventory'
       AND (units.source_role = 'test' OR (substr(tested.package_name, -5) = '_test'
            AND plain.package_id <> tested.package_id))
     UNION ALL
     SELECT units.unit_id, plain.tool_import_path, plain.for_test, plain_unit.unit_id, 1
     FROM temp.go_unit_summary_units AS units
     CROSS JOIN main.go_package_instances AS tested ON tested.package_id = units.package_id
     CROSS JOIN main.go_package_instances AS plain INDEXED BY go_package_instances_inventory_directory_name
       ON plain.context_id = tested.context_id
      AND plain.provider_directory = tested.provider_directory
      AND plain.package_name = tested.package_name
      AND plain.provider_provenance = 'source_inventory' AND plain.for_test = ''
     LEFT JOIN temp.go_unit_summary_units AS plain_unit
       ON plain_unit.package_id = plain.package_id AND plain_unit.source_role = 'go'
     WHERE units.source_role = 'xtest' AND tested.for_test = ''
       AND tested.provider_provenance = 'source_inventory'
       AND substr(tested.package_name, -5) = '_test'
       AND (plain.package_id <> tested.package_id OR EXISTS (
         SELECT 1 FROM main.go_package_files files
         WHERE files.package_id = plain.package_id AND files.source_role = 'go'))
     UNION ALL
     SELECT units.unit_id, plain.tool_import_path, plain.for_test, plain_unit.unit_id, 0
     FROM temp.go_unit_summary_units AS units
     CROSS JOIN main.go_package_instances AS tested ON tested.package_id = units.package_id
     CROSS JOIN main.go_package_instances AS plain INDEXED BY go_package_instances_inventory_directory_name
       ON plain.context_id = tested.context_id AND plain.provider_directory = tested.provider_directory
      AND plain.package_name = '' AND plain.provider_provenance = 'source_inventory' AND plain.for_test = ''
     LEFT JOIN temp.go_unit_summary_units AS plain_unit
       ON plain_unit.package_id = plain.package_id AND plain_unit.source_role = 'go'
     WHERE units.source_role = 'xtest' AND tested.for_test = ''
       AND tested.provider_provenance = 'source_inventory' AND plain.package_id <> tested.package_id
       AND plain.complete = 0 AND EXISTS (
         SELECT 1 FROM json_each(plain.gaps) gap WHERE gap.value ->> 'code' = 'conflicting_source_package_names')"
    };
}

pub(crate) const STAGE_TEST_EDGES_SQL: &str = concat!(
    "INSERT OR IGNORE INTO temp.unit_summary_edges(unit_id, dependency_unit_id)
     SELECT owner_unit_id, plain_unit_id FROM (",
    tested_package_candidates!(),
    ") WHERE plain_unit_id IS NOT NULL"
);

macro_rules! unit_instances_sql {
    () => {
        "SELECT units.package_id, units.source_role, packages.tool_import_path,
       packages.package_name, packages.for_test, packages.provider_digest, packages.complete,
       json(packages.gaps)
     FROM temp.go_unit_summary_units AS units
     JOIN main.go_package_instances AS packages ON packages.package_id = units.package_id
"
    };
}
pub(crate) const UNIT_INSTANCE_SQL: &str =
    concat!(unit_instances_sql!(), " WHERE units.unit_id = ?1");

pub(crate) const UNIT_MEMBERS_SQL: &str =
    "SELECT blobs.id, files.blob_oid, files.rel_path, files.source_role
     FROM temp.go_summary_source_files AS files
     LEFT JOIN main.blobs AS blobs
       ON blobs.blob_oid = files.blob_oid AND blobs.lang = 'go' AND blobs.parse_variant=x'' AND blobs.generation = ?4
     WHERE files.context_id = ?1 AND files.package_id = ?2 AND files.source_role IN ('go', ?3)
     ORDER BY files.rel_path, files.source_role";

// The consumed package instances, with the role each is a unit of and, when it
// is a unit of this pass, its unit id.
const UNIT_DEPENDENCIES_SQL: &str = "SELECT targets.tool_import_path, targets.for_test, targets.provider_kind,
       targets.provider_digest, targets.provider_module_path, targets.provider_module_version,
       CASE WHEN targets.for_test = '' THEN 'go'
            WHEN EXISTS (SELECT 1 FROM main.go_package_files AS tests
                         WHERE tests.package_id = targets.package_id AND tests.source_role = 'xtest')
              THEN 'xtest'
            ELSE 'test' END AS target_role,
       (SELECT dependency.unit_id FROM temp.go_unit_summary_units AS dependency
        WHERE dependency.package_id = targets.package_id
          AND dependency.source_role = CASE WHEN targets.for_test = '' THEN 'go'
            WHEN EXISTS (SELECT 1 FROM main.go_package_files AS tests
                         WHERE tests.package_id = targets.package_id AND tests.source_role = 'xtest')
              THEN 'xtest'
            ELSE 'test' END)
     FROM main.go_package_instances AS targets
     WHERE targets.package_id IN (
       SELECT imports.target_package_id FROM main.go_package_imports AS imports
       WHERE imports.importer_package_id = ?1 AND imports.import_role IN ('go', ?2)
         AND imports.target_package_id IS NOT NULL)
     ORDER BY targets.tool_import_path, targets.for_test";

// The external and standard packages of one context, with the role their unit
// key carries (the same CASE as UNIT_DEPENDENCIES_SQL).
const CURRENT_PROVIDERS_SQL: &str = "SELECT targets.tool_import_path, targets.for_test,
       CASE WHEN targets.for_test = '' THEN 'go'
            WHEN EXISTS (SELECT 1 FROM main.go_package_files AS tests
                         WHERE tests.package_id = targets.package_id AND tests.source_role = 'xtest')
              THEN 'xtest'
            ELSE 'test' END,
       targets.provider_digest
     FROM main.go_package_instances AS targets
     WHERE targets.context_id = ?1 AND targets.provider_kind IN ('module', 'standard')
       AND targets.package_id IN (
         SELECT imports.target_package_id FROM main.go_package_imports AS imports
         JOIN temp.go_unit_summary_units AS units
           ON units.package_id = imports.importer_package_id
          AND imports.import_role IN ('go', units.source_role))";

// The same tested-package relation supplies the dependency and the wave edge.
pub(crate) const TESTED_PACKAGE_SQL: &str = concat!(
    "SELECT tool_import_path, for_test, CASE WHEN usable THEN plain_unit_id END FROM (",
    tested_package_candidates!(),
    ") WHERE owner_unit_id = ?1"
);

// Members whose resolution bundle is missing or sealed under another epoch
// publish no names, so the summary is incomplete.
pub(crate) const MEMBERS_WITHOUT_BUNDLE_SQL: &str = "SELECT files.rel_path
     FROM temp.go_summary_source_files AS files
     JOIN main.blobs AS blobs
       ON blobs.blob_oid = files.blob_oid AND blobs.lang = 'go' AND blobs.parse_variant=x'' AND blobs.generation = ?4
     WHERE files.context_id = ?1 AND files.package_id = ?2 AND files.source_role IN ('go', ?3)
       AND NOT EXISTS (
         SELECT 1 FROM temp.surface_go_admitted AS interiors
         WHERE interiors.blob_id = blobs.id AND interiors.publication_state = 'complete'
           AND interiors.producer_epoch = ?5)
     ORDER BY files.rel_path";

// A generated surface view is a join of its source, the surface set and the id
// map. SQLite never flattens a join that is the right operand of a LEFT JOIN,
// so it materializes the whole view, for every blob in the store, and joins it
// back through an automatic index each time the statement runs. A statement
// that LEFT JOINs a surface view therefore declares it as a MATERIALIZED CTE of
// the same name restricted to the unit's selected blobs (#5658): the
// materialized rows follow the unit, not the store, and the native plan gate
// accepts a materialization that the SQL declares. An inner JOIN needs no such
// CTE; SQLite flattens it.
macro_rules! selected_blobs_cte {
    ($view:literal) => {
        concat!(
            $view,
            " AS MATERIALIZED (SELECT surface_row.* FROM temp.",
            $view,
            " AS surface_row
       WHERE surface_row.blob_id IN (
         SELECT selected_blob.id
         FROM temp.go_summary_source_files AS selected_file
         JOIN main.blobs AS selected_blob
           ON selected_blob.blob_oid = selected_file.blob_oid
          AND selected_blob.lang = 'go' AND selected_blob.generation = ?4
          AND selected_blob.parse_variant = x''
         WHERE selected_file.context_id = ?1 AND selected_file.package_id = ?2
           AND selected_file.source_role IN ('go', ?3)))"
        )
    };
}

// Package-scope members of every member file's bundle: the relation the
// same-package peer reader (`ORDINARY_MEMBERS_BY_MOUNT`) reads per mount.
pub(crate) const UNIT_EXPORTS_SQL: &str =
    "SELECT DISTINCT blobs.id, members.source_site, members.definition_key,
       members.namespace, catalog.shared_identity, identities.spelling, identities.identity_digest
     FROM temp.go_summary_source_files AS files
     JOIN main.blobs AS blobs
       ON blobs.blob_oid = files.blob_oid AND blobs.lang = 'go' AND blobs.parse_variant=x'' AND blobs.generation = ?4
     JOIN temp.surface_go_admitted AS interiors
       ON interiors.blob_id = blobs.id AND interiors.publication_state = 'complete'
      AND interiors.producer_epoch = ?5
     JOIN temp.surface_go_members AS members ON members.blob_id = blobs.id
     JOIN temp.surface_go_catalog AS catalog
       ON catalog.blob_id = members.blob_id AND catalog.local_key = members.lookup_key
     JOIN main.resolution_identities AS identities ON identities.id = catalog.shared_identity
     WHERE files.context_id = ?1 AND files.package_id = ?2 AND files.source_role IN ('go', ?3)
     ORDER BY blobs.id, members.source_site, members.definition_key, members.namespace";

// A Go alias with a named target exports its own name and resolves through the
// target identity. An alias whose RHS has no named identity remains an ordinary
// declaration export. The target path is selected from sealed source
// occurrences and resolution rows; no source text is inspected.
// The alias lookup comes from a Go type member. Match its identity domain
// and namespace, then rank named paths by stable content, never by store IDs.
// The target-site bridge already proves that its occurrence exists in the
// surface, so a separate occurrence LEFT JOIN cannot add a matching site.
pub(crate) const UNIT_ALIAS_EXPORTS_SQL: &str = concat!(
    "WITH ",
    selected_blobs_cte!("surface_go_types"),
    ",\n     ",
    selected_blobs_cte!("surface_go_type_names"),
    ",\n     ",
    // Keep selected blob IDs ahead of the occurrence arena even after ANALYZE.
    // DISTINCT retains the IN predicate's set semantics for duplicate files.
    "surface_go_alias_target_sites AS MATERIALIZED (
       SELECT surface_row.*
       FROM (SELECT DISTINCT selected_blob.id
             FROM temp.go_summary_source_files AS selected_file
             CROSS JOIN main.blobs AS selected_blob
               ON selected_blob.blob_oid = selected_file.blob_oid
              AND selected_blob.lang = 'go' AND selected_blob.generation = ?4
              AND selected_blob.parse_variant = x''
             WHERE selected_file.context_id = ?1 AND selected_file.package_id = ?2
               AND selected_file.source_role IN ('go', ?3)) AS chosen
       CROSS JOIN temp.surface_go_alias_target_sites AS surface_row
         ON surface_row.blob_id = chosen.id)",
    ",\n     ",
    selected_blobs_cte!("surface_go_paths"),
    ",\n     ",
    selected_blobs_cte!("surface_go_imports"),
    "
     SELECT DISTINCT blobs.id, members.source_site, aliases.name,
       CASE WHEN terminal_name.name IS NOT NULL THEN qualifier.name END AS target_qualifier,
       target_identity.id, target_identity.identity_digest,
       imported.import_id, target_type.kind
     FROM temp.go_summary_source_files AS files
     JOIN main.blobs AS blobs
       ON blobs.blob_oid = files.blob_oid AND blobs.lang = 'go' AND blobs.parse_variant=x'' AND blobs.generation = ?4
     JOIN temp.surface_go_admitted AS interiors
       ON interiors.blob_id = blobs.id AND interiors.publication_state = 'complete'
      AND interiors.producer_epoch = ?5
     JOIN temp.surface_go_aliases AS aliases
       ON aliases.blob_id = blobs.id
     JOIN temp.surface_go_members AS members
       ON members.blob_id = aliases.blob_id AND members.namespace = 'type'
     JOIN temp.surface_go_catalog AS alias_name
       ON alias_name.blob_id = members.blob_id AND alias_name.local_key = members.lookup_key
     JOIN main.resolution_identities AS alias_identity
       ON alias_identity.id = alias_name.shared_identity
      AND alias_identity.spelling = aliases.name
     LEFT JOIN surface_go_types AS target_type
       ON target_type.blob_id = aliases.blob_id AND target_type.type_id = aliases.target_type_id
     LEFT JOIN surface_go_type_names AS qualifier
       ON qualifier.blob_id = target_type.blob_id AND qualifier.type_id = target_type.type_id
      AND qualifier.ordinal = 0
     LEFT JOIN surface_go_type_names AS terminal_name
       ON terminal_name.blob_id = target_type.blob_id AND terminal_name.type_id = target_type.type_id
      AND terminal_name.ordinal = 1
     LEFT JOIN surface_go_alias_target_sites AS target_site
       ON target_site.blob_id = blobs.id
      AND target_site.occurrence_id = target_type.occurrence_id
     LEFT JOIN surface_go_paths AS target_path
       ON target_path.blob_id = target_site.blob_id AND target_path.start_node = target_site.site
     LEFT JOIN main.resolution_identities AS target_identity
       ON target_identity.id = CASE WHEN target_path.end_node = -1
                                    THEN target_path.root_terminal
                                    ELSE target_path.end_lead_identity END
      AND target_identity.semantic_language = alias_identity.semantic_language
      AND target_identity.namespace = alias_identity.namespace
      AND target_identity.spelling = COALESCE(terminal_name.name, qualifier.name)
     LEFT JOIN surface_go_imports AS imported
       ON imported.blob_id = blobs.id
      AND EXISTS (
        SELECT 1
        FROM temp.surface_go_import_binding_pairs AS pair
        JOIN temp.surface_go_import_bindings AS binding
          ON binding.blob_id=pair.blob_id AND binding.definition_key=pair.definition_key
        JOIN main.go_package_imports AS selected_import
          ON selected_import.importer_package_id = files.package_id
         AND selected_import.import_role = files.source_role
         AND selected_import.source_spelling = (
           SELECT group_concat(path_segment.segment, '/')
           FROM (
             SELECT segment
             FROM temp.surface_go_import_segments
             WHERE blob_id = imported.blob_id AND import_id = imported.import_id
             ORDER BY ordinal
           ) AS path_segment)
        JOIN main.go_package_instances AS target_package
          ON target_package.context_id = files.context_id
         AND target_package.package_id = selected_import.target_package_id
        WHERE binding.blob_id = imported.blob_id
          AND pair.import_id = imported.import_id
          AND binding.kind = 'named'
          AND ((imported.alias IS NOT NULL AND imported.alias NOT IN ('.', '_')
                AND imported.alias = qualifier.name)
            OR (imported.alias IS NULL AND target_package.package_name = qualifier.name))
      )
     WHERE files.context_id = ?1 AND files.package_id = ?2 AND files.source_role IN ('go', ?3)
     ORDER BY blobs.id, members.source_site, (target_identity.id IS NULL),
              target_identity.identity_digest, imported.import_id, aliases.name, target_qualifier, target_type.kind"
    );

// One row per path segment of every import declaration, in declaration order.
// Every import declaration has a `source_imports` row; a named or blank import
// also has a `resolution_go_package_imports` row, and a dot import (alias ".")
// has none. The spelling the tool resolves is the segments joined by '/', as
// `go_import_binding_context_for_selection` joins them.
pub(crate) const UNIT_IMPORTS_SQL: &str = concat!(
    "WITH ",
    selected_blobs_cte!("surface_go_import_binding_pairs"),
    ",\n     ",
    selected_blobs_cte!("surface_go_import_bindings"),
    ",\n     ",
    selected_blobs_cte!("surface_go_import_segments"),
    "
     SELECT blobs.id, files.source_role, source_imports.import_id, source_imports.alias,
       imports.definition_key, imports.kind, segments.segment
     FROM temp.go_summary_source_files AS files
     JOIN main.blobs AS blobs
       ON blobs.blob_oid = files.blob_oid AND blobs.lang = 'go' AND blobs.parse_variant=x'' AND blobs.generation = ?4
     JOIN temp.surface_go_imports AS source_imports ON source_imports.blob_id = blobs.id
     LEFT JOIN surface_go_import_binding_pairs AS pairs
       ON pairs.blob_id=source_imports.blob_id AND pairs.import_id=source_imports.import_id
     LEFT JOIN surface_go_import_bindings AS imports
       ON imports.blob_id = pairs.blob_id AND imports.definition_key=pairs.definition_key
     LEFT JOIN surface_go_import_segments AS segments
       ON segments.blob_id = source_imports.blob_id AND segments.import_id = source_imports.import_id
     WHERE files.context_id = ?1 AND files.package_id = ?2 AND files.source_role IN ('go', ?3)
     ORDER BY blobs.id, files.source_role, source_imports.import_id, segments.ordinal"
);

// The tool's binding of each import spelling of this unit, as
// `IMPORT_PACKAGE_NAME` reads it.
const UNIT_IMPORT_TARGETS_SQL: &str = "SELECT imports.import_role, imports.source_spelling, targets.tool_import_path, targets.for_test, targets.package_id,
       CASE WHEN targets.for_test = '' THEN 'go'
            WHEN EXISTS (SELECT 1 FROM main.go_package_files AS tests
                         WHERE tests.package_id = targets.package_id AND tests.source_role = 'xtest')
              THEN 'xtest'
            ELSE 'test' END
     FROM main.go_package_imports AS imports
     JOIN main.go_package_instances AS targets ON targets.package_id = imports.target_package_id
     WHERE imports.importer_package_id = ?1 AND imports.import_role IN ('go', ?2)";

/// The Go validity predicate: the shared one plus the recorded member inputs and
/// the profile match. The read ledger records which context profile each summary
/// derives from (key `go-context-profile` of the unit). Its version interval is
/// selected by the same profile, so publishing another profile cannot replace this
/// one.
pub(crate) fn go_live_summary_sql() -> String {
    format!(
        "{} AND {}
             AND EXISTS (SELECT 1 FROM resolution_unit_summary_reads AS profile
               WHERE profile.summary_id = versions.summary_id
                 AND profile.key_digest = ?8 AND profile.digest = ?9)",
        super::unit_summaries::live_summary_select!("?9"),
        super::surface_relations::members_current_sql(
            "go",
            "versions.summary_id",
            "?1",
            "?3",
            "?5"
        )
    )
}

/// The read-ledger key under which a Go summary records its context profile.
#[doc(hidden)]
pub fn go_profile_read_key(unit_key: &[u8; 32]) -> [u8; 32] {
    read_key("go-context-profile", Some(unit_key))
}

/// The live Go summary of one unit key under the Go validity predicate, for the
/// selected context profile. `None` when no summary is live, or when the live
/// one derives from the other profile.
#[doc(hidden)]
pub fn go_live_summary(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    producer_epoch: &str,
    unit_key: &[u8; 32],
    profile: &[u8; 32],
) -> Result<Option<(i64, Vec<u8>)>> {
    Ok(conn
        .prepare_cached(&go_live_summary_sql())?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                "go",
                snapshot.generation.get(),
                unit_key.as_slice(),
                snapshot.revision,
                producer_epoch,
                go_unit_summary_derivation_identity(),
                go_profile_read_key(unit_key).as_slice(),
                profile.as_slice()
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?)
}

type GoSelectedSummaryContexts = Vec<([u8; 32], i64)>;

impl super::AnalyzerStore {
    pub fn go_selected_contexts_summaries_ready(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
        producer_epoch: &str,
        expected_incarnation: super::WorkspaceProjectionIncarnation,
        attempted_failed_units: &[brokk_bifrost_resolution::store_rust_go_api::GoDomainAttemptedFailures<'_>],
    ) -> Result<Option<GoSelectedSummaryContexts>> {
        let mut conn = self.read_go_revision(snapshot)?;
        conn.with_read_transaction(|conn| {
            let Some(incarnation) =
                super::workspace_inputs::workspace_projection_incarnation_on(conn, snapshot)?
            else {
                return Ok(None);
            };
            if expected_incarnation != incarnation {
                return Ok(None);
            }
            let selected = super::go_package_context::go_selected_summary_contexts_in_transaction(
                conn, snapshot, base,
            )?;
            for &(profile, context_id) in &selected {
                let failed = attempted_failed_units
                    .iter()
                    .find(|a| a.profile == profile && a.context_id == context_id)
                    .map_or(&[][..], |a| a.failed_units);
                if !go_context_summaries_ready_in_transaction(
                    conn,
                    snapshot,
                    context_id,
                    &profile,
                    producer_epoch,
                    failed,
                )? {
                    return Ok(None);
                }
            }
            Ok(Some(selected))
        })
    }

    /// Check the selected Go units without changing the store or staging tables.
    pub fn go_context_summaries_ready(
        &self,
        snapshot: &WorkspaceSnapshotId,
        context_id: i64,
        profile: &[u8; 32],
        producer_epoch: &str,
        attempted_failed_units: &[[u8; 32]],
    ) -> Result<bool> {
        let mut conn = self.read_go_revision(snapshot)?;
        conn.with_read_transaction(|conn| {
            go_context_summaries_ready_in_transaction(
                conn,
                snapshot,
                context_id,
                profile,
                producer_epoch,
                attempted_failed_units,
            )
        })
    }
}

pub(crate) const READINESS_UNITS_SQL: &str = "SELECT DISTINCT packages.package_id, files.source_role, packages.tool_import_path,
           packages.package_name, packages.for_test, packages.provider_digest,
           packages.complete, json(packages.gaps), packages.provider_provenance,
           packages.provider_directory
         FROM main.go_context_source_files AS files
         JOIN main.go_package_instances AS packages
           ON packages.context_id=files.context_id AND packages.package_id=files.package_id
         WHERE files.workspace_id=?1 AND files.lang=?2 AND files.generation=?3
           AND files.valid_from<=?4 AND (files.valid_until IS NULL OR ?4<files.valid_until)
           AND files.publication_valid_from<=?4 AND (files.publication_valid_until IS NULL OR ?4<files.publication_valid_until)
           AND files.context_id=?5
           AND ((files.source_role='go' AND packages.for_test='')
             OR (files.source_role IN ('test','xtest') AND packages.for_test<>'')
             OR (files.source_role IN ('test','xtest') AND packages.provider_provenance='source_inventory'))";
pub(crate) const READINESS_MEMBERS_SQL: &str = "SELECT EXISTS(
               SELECT rel_path,source_role FROM main.go_context_source_files
               WHERE workspace_id=?1 AND lang=?2 AND generation=?3
                 AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)
                 AND publication_valid_from<=?4 AND (publication_valid_until IS NULL OR ?4<publication_valid_until)
                 AND context_id=?5 AND package_id=?6 AND source_role IN ('go',?7)
               EXCEPT SELECT rel_path,source_role FROM main.resolution_unit_summary_members WHERE summary_id=?8
             ) OR EXISTS(
               SELECT rel_path,source_role FROM main.resolution_unit_summary_members WHERE summary_id=?8
               EXCEPT SELECT rel_path,source_role FROM main.go_context_source_files
               WHERE workspace_id=?1 AND lang=?2 AND generation=?3
                 AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)
                 AND publication_valid_from<=?4 AND (publication_valid_until IS NULL OR ?4<publication_valid_until)
                 AND context_id=?5 AND package_id=?6 AND source_role IN ('go',?7)
             )";
pub(crate) const READINESS_IMPORTS_SQL: &str = "SELECT imports.import_role,imports.source_spelling,targets.tool_import_path,
               targets.for_test,imports.complete,targets.package_name
             FROM main.go_package_imports imports
             LEFT JOIN main.go_package_instances targets ON targets.package_id=imports.target_package_id
             WHERE imports.importer_package_id=?1 AND imports.import_role IN ('go',?2)
             ORDER BY imports.import_role,imports.source_spelling";
pub(crate) const READINESS_VERSIONS_SQL: &str =
    "SELECT count(*) FROM main.resolution_unit_summary_versions
         WHERE workspace_id=?1 AND lang='go' AND generation=?2 AND profile_digest=?3
           AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)";
pub(crate) const READINESS_PROVIDERS_SQL: &str = "SELECT DISTINCT targets.tool_import_path, targets.for_test,
           CASE WHEN targets.for_test='' THEN 'go'
             WHEN EXISTS(SELECT 1 FROM main.go_package_files tests WHERE tests.package_id=targets.package_id AND tests.source_role='xtest') THEN 'xtest'
             ELSE 'test' END, targets.provider_digest
         FROM main.go_package_instances targets
         WHERE targets.context_id=?5 AND targets.provider_kind IN ('module','standard')
           AND EXISTS(SELECT 1 FROM main.go_package_imports imports
             JOIN main.go_context_source_files files ON files.package_id=imports.importer_package_id
             JOIN main.go_package_instances source ON source.package_id=files.package_id AND source.context_id=files.context_id
             WHERE imports.target_package_id=targets.package_id AND imports.import_role IN ('go',files.source_role)
               AND files.workspace_id=?1 AND files.lang=?2 AND files.generation=?3
               AND files.valid_from<=?4 AND (files.valid_until IS NULL OR ?4<files.valid_until)
               AND files.publication_valid_from<=?4 AND (files.publication_valid_until IS NULL OR ?4<files.publication_valid_until)
               AND files.context_id=?5
               AND ((files.source_role='go' AND source.for_test='')
                 OR (files.source_role IN ('test','xtest') AND source.for_test<>'')
                 OR (files.source_role IN ('test','xtest') AND source.provider_provenance='source_inventory')))";

fn has_conflicting_source_package_names(codes: &[String]) -> bool {
    codes
        .iter()
        .any(|code| code == "conflicting_source_package_names")
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn unavailable_digest_for_test(unit_key: &[u8; 32]) -> [u8; 32] {
    super::unit_summaries::unavailable_digest(unit_key)
}

fn go_context_summaries_ready_in_transaction(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    context_id: i64,
    profile: &[u8; 32],
    producer_epoch: &str,
    attempted_failed_units: &[[u8; 32]],
) -> Result<bool> {
    let active = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM resolution_producer_epochs WHERE lang = 'go' AND producer_epoch = ?1)",
        )?
        .query_row([producer_epoch], |row| row.get::<_, bool>(0))?;
    if !active {
        return Ok(false);
    }
    if let Err(error) =
        super::go_package_context::require_go_summary_context(conn, snapshot, context_id, profile)
    {
        if error.is_stale_resolution() {
            return Ok(false);
        }
        return Err(error);
    }
    // This is the read-only equivalent of STAGE_UNITS_SQL. Preserve
    // UNIT_MEMBERS_SQL's inclusion of ordinary Go files in test units.
    let mut stmt = conn.prepare_cached(READINESS_UNITS_SQL)?;
    let mut rows = stmt.query(params![
        snapshot.workspace_id.as_str(),
        snapshot.lang,
        snapshot.generation.get(),
        snapshot.revision,
        context_id
    ])?;
    let mut instances = Vec::new();
    while let Some(row) = rows.next()? {
        instances.push((
            UnitInstance::read(row)?,
            row.get::<_, String>(8)?,
            row.get::<_, String>(9)?,
        ));
    }
    let mut live = std::collections::HashMap::<[u8; 32], (i64, Vec<u8>)>::new();
    let mut selected = std::collections::HashSet::new();
    let mut conflicting_plain = std::collections::HashMap::<[u8; 32], (i64, String)>::new();
    let mut source_inventory_xtests = std::collections::HashMap::<[u8; 32], (i64, String)>::new();
    for (instance, provenance, directory) in instances {
        let key = go_unit_key(
            &instance.tool_import_path,
            &instance.for_test,
            &instance.source_role,
        );
        if !selected.insert(key) {
            return Ok(false);
        }
        let is_source_inventory = provenance == "source_inventory";
        if is_source_inventory
            && instance.source_role == "go"
            && instance.for_test.is_empty()
            && instance.package_name.is_empty()
            && !instance.complete
            && has_conflicting_source_package_names(&instance.gap_codes)
        {
            conflicting_plain.insert(key, (instance.package_id, directory.clone()));
        }
        if attempted_failed_units.contains(&key) {
            continue;
        }
        let Some((summary_id, interface)) =
            go_live_summary(conn, snapshot, producer_epoch, &key, profile)?
        else {
            return Ok(false);
        };
        if live.insert(key, (summary_id, interface)).is_some() {
            return Ok(false);
        }
        if is_source_inventory && instance.source_role == "xtest" && instance.for_test.is_empty() {
            source_inventory_xtests.insert(key, (instance.package_id, directory));
        }
        let different_members = conn.prepare_cached(READINESS_MEMBERS_SQL)?.query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.get(),
                snapshot.revision,
                context_id,
                instance.package_id,
                instance.source_role,
                summary_id
            ],
            |row| row.get::<_, bool>(0),
        )?;
        if different_members {
            return Ok(false);
        }
        let mut imports = conn.prepare_cached(READINESS_IMPORTS_SQL)?;
        let mut rows = imports.query(params![instance.package_id, instance.source_role])?;
        let mut imports = Vec::new();
        while let Some(row) = rows.next()? {
            imports.push(ContextImport::read(row, 0)?.expect("the import role is non-null"));
        }
        let slice = context_slice(&instance, &imports);
        let matches_slice = conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM main.resolution_unit_summary_reads
               WHERE summary_id=?1 AND kind='context_publication' AND key_digest=?2 AND digest=?3)",
            )?
            .query_row(
                params![
                    summary_id,
                    read_key("go-package-instance", Some(&key)).as_slice(),
                    slice.as_slice()
                ],
                |row| row.get::<_, bool>(0),
            )?;
        if !matches_slice {
            return Ok(false);
        }
    }
    let count: usize = conn.prepare_cached(READINESS_VERSIONS_SQL)?.query_row(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            profile.as_slice(),
            snapshot.revision
        ],
        |row| row.get(0),
    )?;
    if count != live.len() {
        return Ok(false);
    }
    // CURRENT_PROVIDERS_SQL without its writer-owned TEMP unit table.
    let mut providers = std::collections::HashMap::new();
    let mut stmt = conn.prepare_cached(READINESS_PROVIDERS_SQL)?;
    let mut rows = stmt.query(params![
        snapshot.workspace_id.as_str(),
        snapshot.lang,
        snapshot.generation.get(),
        snapshot.revision,
        context_id
    ])?;
    while let Some(row) = rows.next()? {
        let key = go_unit_key(
            &row.get::<_, String>(0)?,
            &row.get::<_, String>(1)?,
            &row.get::<_, String>(2)?,
        );
        let digest: Vec<u8> = row.get(3)?;
        if providers
            .insert(key, digest.clone())
            .is_some_and(|old| old != digest)
        {
            return Ok(false);
        }
    }
    let is_unusable_tested_package = |owner_key: &[u8; 32], key: &[u8; 32]| -> bool {
        let Some((test_pkg, test_dir)) = source_inventory_xtests.get(owner_key) else {
            return false;
        };
        conflicting_plain
            .get(key)
            .is_some_and(|(plain_pkg, plain_dir)| plain_pkg != test_pkg && plain_dir == test_dir)
    };
    let workspace_digest_current =
        |owner_key: &[u8; 32], key: &[u8; 32], digest: &[u8], allow_absent: bool| -> bool {
            let unavailable = super::unit_summaries::unavailable_digest(key);
            match live.get(key) {
                Some((_, current)) => {
                    (digest != [0; 32] && digest != unavailable && current.as_slice() == digest)
                        || (is_unusable_tested_package(owner_key, key) && digest == unavailable)
                }
                None => {
                    (!selected.contains(key) || attempted_failed_units.contains(key))
                        && (digest == unavailable || (allow_absent && digest == [0; 32]))
                }
            }
        };
    let mut dependencies = conn.prepare_cached("SELECT dependency_unit_key,consumed_interface_digest,boundary FROM main.resolution_unit_summary_dependencies WHERE summary_id=?1")?;
    let mut consumed = conn.prepare_cached("SELECT consumed_unit_key,consumed_interface_digest FROM main.resolution_unit_summary_consumed_units WHERE summary_id=?1")?;
    for (owner_key, (summary_id, _)) in &live {
        let mut rows = dependencies.query([summary_id])?;
        while let Some(row) = rows.next()? {
            let key = digest_of(row.get(0)?)?;
            let digest: Vec<u8> = row.get(1)?;
            let boundary: String = row.get(2)?;
            let current = if boundary == "workspace" {
                workspace_digest_current(owner_key, &key, &digest, false)
            } else {
                let unavailable = super::unit_summaries::unavailable_digest(&key);
                providers.get(&key).map_or_else(
                    || digest.as_slice() == unavailable,
                    |current| *current == digest,
                )
            };
            if !current {
                return Ok(false);
            }
        }
        let mut rows = consumed.query([summary_id])?;
        while let Some(row) = rows.next()? {
            let key = digest_of(row.get(0)?)?;
            let digest: Vec<u8> = row.get(1)?;
            if !workspace_digest_current(owner_key, &key, &digest, true) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

#[doc(hidden)]
pub fn go_unit_key(tool_import_path: &str, for_test: &str, source_role: &str) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-go-unit-key:v1");
    hash.field("tool-import-path", tool_import_path.as_bytes());
    hash.field("for-test", for_test.as_bytes());
    hash.field("source-role", source_role.as_bytes());
    hash.finish()
}

/// Register deterministic SQL helpers used by bulk summary predicates. The
/// keys are fixed-width values and every call is over rows already selected by
/// the Go context or summary dependency indexes.
#[allow(dead_code)] // Used by the Milestone 3 reverse summary reader.
#[doc(hidden)]
pub fn register_go_summary_sql_functions(conn: &Connection) -> rusqlite::Result<()> {
    conn.create_scalar_function(
        "bifrost_go_unit_key",
        3,
        FunctionFlags::SQLITE_DETERMINISTIC | FunctionFlags::SQLITE_INNOCUOUS,
        |context| {
            let path = context.get::<String>(0)?;
            let for_test = context.get::<String>(1)?;
            let role = context.get::<String>(2)?;
            Ok(go_unit_key(&path, &for_test, &role).to_vec())
        },
    )?;
    conn.create_scalar_function(
        "bifrost_go_profile_read_key",
        1,
        FunctionFlags::SQLITE_DETERMINISTIC | FunctionFlags::SQLITE_INNOCUOUS,
        |context| {
            let bytes = context.get::<Vec<u8>>(0)?;
            let unit_key: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
                rusqlite::Error::UserFunctionError(Box::new(StoreError::corrupt(format!(
                    "Go summary unit key is {} bytes",
                    bytes.len()
                ))))
            })?;
            Ok(go_profile_read_key(&unit_key).to_vec())
        },
    )?;
    Ok(())
}

fn read_key(name: &str, unit_key: Option<&[u8; 32]>) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-unit-summary-read-key:v1");
    hash.field("name", name.as_bytes());
    if let Some(unit_key) = unit_key {
        hash.field("unit", unit_key);
    }
    hash.finish()
}

/// Two declarations of one name in one namespace cannot both compile, but
/// build-constrained siblings or a partial tool selection can publish them;
/// both are kept and the unit says so. The subject names the identity by its
/// content digest: the surrogate `identity_id` follows insertion order, which
/// parallel ingestion varies between runs, and the subject feeds the output
/// digest (#12904). The Go reverse readers build the same subject in SQL.
fn conflicting_name_gaps(exports: &[UnitExport]) -> Vec<UnitGap> {
    let mut by_name: std::collections::HashMap<(&str, [u8; 32]), usize> =
        std::collections::HashMap::new();
    for export in exports {
        *by_name
            .entry((export.namespace.as_str(), export.identity_digest))
            .or_default() += 1;
    }
    let mut conflicts: Vec<_> = by_name
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .collect();
    conflicts.sort_unstable();
    conflicts
        .into_iter()
        .map(|((namespace, identity), count)| UnitGap {
            kind: "conflicting_names",
            subject: format!(
                "{namespace}:{}",
                crate::analyzer::canonical_hash::lower_hex_string(&identity)
            ),
            detail: format!("{{\"declarations\":{count}}}"),
        })
        .collect()
}

fn digest_of(bytes: Vec<u8>) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| StoreError::corrupt(format!("digest is {} bytes", bytes.len())))
}

pub(crate) fn install_go_summary_surface_views(conn: &Connection) -> Result<()> {
    use super::surface_relations::{
        GO_RELATIONS, admitted_summary_surface_sets_sql, create_surface_views, list_digest,
    };
    create_surface_views(conn, GO_RELATIONS)?;
    let admitted = admitted_summary_surface_sets_sql();
    conn.execute_batch(&format!("DROP VIEW IF EXISTS temp.surface_go_admitted; CREATE TEMP VIEW surface_go_admitted AS SELECT blob_id, producer_epoch, 'complete' AS publication_state FROM ({admitted}) WHERE list_digest=x'{}'", brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&list_digest(GO_RELATIONS))))?;
    Ok(())
}

struct UnitInstance {
    package_id: i64,
    source_role: String,
    tool_import_path: String,
    package_name: String,
    for_test: String,
    provider_digest: [u8; 32],
    complete: bool,
    gap_codes: Vec<String>,
}

impl UnitInstance {
    fn read(row: &rusqlite::Row<'_>) -> Result<Self> {
        Ok(Self {
            package_id: row.get(0)?,
            source_role: row.get(1)?,
            tool_import_path: row.get(2)?,
            package_name: row.get(3)?,
            for_test: row.get(4)?,
            provider_digest: row
                .get::<_, Vec<u8>>(5)?
                .try_into()
                .expect("schema checks provider digest width"),
            complete: row.get(6)?,
            gap_codes: go_provider_gap_codes(&crate::analyzer::store::stored_json_column::<
                _,
                String,
            >(row, 7)?)?,
        })
    }
}

struct ContextImport {
    role: String,
    spelling: String,
    target: String,
    for_test: String,
    complete: bool,
    package_name: String,
}

impl ContextImport {
    fn read(row: &rusqlite::Row<'_>, offset: usize) -> rusqlite::Result<Option<Self>> {
        let Some(role) = row.get::<_, Option<String>>(offset)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            role,
            spelling: row.get(offset + 1)?,
            target: row
                .get::<_, Option<String>>(offset + 2)?
                .unwrap_or_default(),
            for_test: row
                .get::<_, Option<String>>(offset + 3)?
                .unwrap_or_default(),
            complete: row.get(offset + 4)?,
            package_name: row
                .get::<_, Option<String>>(offset + 5)?
                .unwrap_or_default(),
        }))
    }
}

// The single existing Go context-slice recipe. Both full and retained passes
// compute it once per package-role, before any per-unit work.
fn context_slice(instance: &UnitInstance, imports: &[ContextImport]) -> [u8; 32] {
    let mut slice = CanonicalHasher::new(b"bifrost-go-unit-context-slice:v2");
    slice.field("tool-import-path", instance.tool_import_path.as_bytes());
    slice.field("for-test", instance.for_test.as_bytes());
    slice.field("package-name", instance.package_name.as_bytes());
    slice.field("source-role", instance.source_role.as_bytes());
    slice.field("provider", &instance.provider_digest);
    slice.field("complete", &[u8::from(instance.complete)]);
    for code in &instance.gap_codes {
        slice.field("gap-code", code.as_bytes());
    }
    for import in imports {
        slice.field("import-role", import.role.as_bytes());
        slice.field("import-spelling", import.spelling.as_bytes());
        slice.field("import-target", import.target.as_bytes());
        slice.field("import-target-for-test", import.for_test.as_bytes());
        slice.field("import-complete", &[u8::from(import.complete)]);
        slice.field("import-target-package-name", import.package_name.as_bytes());
    }
    slice.finish()
}

fn stage_context_slices(conn: &Connection) -> Result<()> {
    use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;
    conn.execute_batch(
        "DELETE FROM temp.go_unit_summary_contexts;
         DELETE FROM temp.go_unit_summary_providers;",
    )?;
    let mut query = conn.prepare_cached(concat!(
        "WITH instances AS (",
        unit_instances_sql!(),
        ")
         SELECT instances.*, units.unit_id, imports.import_role,imports.source_spelling,
           targets.tool_import_path,targets.for_test,imports.complete,targets.package_name
         FROM instances JOIN temp.go_unit_summary_units units USING(package_id,source_role)
         LEFT JOIN main.go_package_imports imports ON imports.importer_package_id=units.package_id
           AND imports.import_role IN ('go',units.source_role)
         LEFT JOIN main.go_package_instances targets ON targets.package_id=imports.target_package_id
         ORDER BY units.unit_id,imports.import_role,imports.source_spelling"
    ))?;
    let mut rows = query.query([])?;
    let mut group: Option<(i64, UnitInstance, Vec<ContextImport>)> = None;
    let mut staged = Vec::new();
    let mut finish = |(id, instance, imports): (i64, UnitInstance, Vec<ContextImport>)| {
        let key = go_unit_key(
            &instance.tool_import_path,
            &instance.for_test,
            &instance.source_role,
        );
        staged.push(serde_json::json!([
            id,
            lower_hex_string(&key),
            lower_hex_string(&read_key("go-package-instance", Some(&key))),
            lower_hex_string(&go_profile_read_key(&key)),
            lower_hex_string(&context_slice(&instance, &imports))
        ]));
    };
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(8)?;
        if group.as_ref().is_some_and(|(current, _, _)| *current != id) {
            finish(group.take().expect("a changed group exists"));
        }
        if group.is_none() {
            group = Some((id, UnitInstance::read(row)?, Vec::new()));
        }
        if let Some(import) = ContextImport::read(row, 9)? {
            group.as_mut().expect("a group exists").2.push(import);
        }
    }
    if let Some(group) = group {
        finish(group);
    }
    conn.prepare_cached(
        "INSERT INTO temp.go_unit_summary_contexts SELECT value->>0,unhex(value->>1),
        unhex(value->>2),unhex(value->>3),unhex(value->>4) FROM json_each(?1)",
    )?
    .execute([serde_json::to_string(&staged).expect("context digests serialize")])?;
    Ok(())
}

/// A fresh comparison certified the selected context unchanged. Admission still
/// validates persisted member inputs, context reads and dependencies in bulk.
#[doc(hidden)]
pub struct RetainedGoUnitSummaries(pub GoUnitSummaries);

impl UnitSummaryLanguage for RetainedGoUnitSummaries {
    fn lang(&self) -> &'static str {
        self.0.lang()
    }
    fn unit_kind(&self) -> &'static str {
        self.0.unit_kind()
    }
    fn derivation_identity(&self) -> [u8; 32] {
        self.0.derivation_identity()
    }
    fn profile_digest(&self) -> [u8; 32] {
        self.0.profile_digest()
    }
    fn stage_schedule_keys(&self, conn: &Connection) -> Result<()> {
        self.0.stage_schedule_keys(conn)
    }

    fn stage(&self, c: &Connection, s: &WorkspaceSnapshotId) -> Result<()> {
        self.0.stage(c, s)
    }
    fn clear_stage(&self, c: &Connection) -> Result<()> {
        self.0.clear_stage(c)
    }
    fn live_summary(
        &self,
        c: &Connection,
        s: &WorkspaceSnapshotId,
        e: &str,
        k: &[u8; 32],
    ) -> Result<Option<(i64, Vec<u8>)>> {
        self.0.live_summary(c, s, e, k)
    }
    fn inputs(&self, c: &Connection, s: &WorkspaceSnapshotId, u: i64) -> Result<UnitInputs> {
        self.0.inputs(c, s, u)
    }
    fn derive(
        &self,
        c: &Connection,
        s: &WorkspaceSnapshotId,
        u: &UnitInputs,
        d: &[ConsumedDependency],
        e: &str,
        r: &mut ForeignReader<'_>,
    ) -> Result<UnitOutputs> {
        self.0.derive(c, s, u, d, e, r)
    }

    fn fixpoint_rounds(&self) -> i64 {
        self.0.fixpoint_rounds()
    }
    fn write_language_rows(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit: &UnitInputs,
        dependencies: &[ConsumedDependency],
        summary_id: i64,
        outputs: &UnitOutputs,
        reader: &mut ForeignReader<'_>,
    ) -> Result<usize> {
        self.0.write_language_rows(
            conn,
            snapshot,
            unit,
            dependencies,
            summary_id,
            outputs,
            reader,
        )
    }
    fn output_supplement(&self, conn: &Connection, summary_id: i64) -> Result<Option<[u8; 32]>> {
        self.0.output_supplement(conn, summary_id)
    }
    fn write_language_version(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit: &UnitInputs,
        summary_id: i64,
    ) -> Result<usize> {
        self.0
            .write_language_version(conn, snapshot, unit, summary_id)
    }

    fn stage_unchanged(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        epoch: &str,
    ) -> Result<usize> {
        use super::unit_summaries::{bulk_dependencies_current_sql, summary_intact};
        let members = super::surface_relations::members_current_sql(
            "go",
            "candidate.summary_id",
            "?1",
            "?3",
            "?5",
        );
        let membership = super::surface_relations::member_set_current_sql(
            "candidate.summary_id",
            "SELECT rel_path,source_role FROM temp.go_summary_source_files files
             WHERE files.context_id=?4 AND files.package_id=units.package_id
               AND files.source_role IN ('go',units.source_role)",
        );
        // Every staged unit is a candidate key, so a dependency check can tell
        // a unit staged in this pass from one whose open version is only left
        // over from an earlier revision.
        conn.prepare_cached(
            "INSERT INTO temp.unit_summary_candidates(unit_id,unit_key,summary_id)
             SELECT unit_id,unit_key,NULL FROM temp.go_unit_summary_contexts",
        )?
        .execute([])?;
        // The current provider digest of every external or standard package a
        // staged unit imports, by the unit key `inputs` derives for it: the
        // digest a recorded external dependency must still equal. A context
        // holds one instance per tool import path and the key hashes that path,
        // so a plain INSERT below can only collide on a corrupt store.
        use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;
        let mut providers = Vec::new();
        {
            let mut query = conn.prepare_cached(CURRENT_PROVIDERS_SQL)?;
            let mut rows = query.query([self.0.context_id])?;
            while let Some(row) = rows.next()? {
                let key = go_unit_key(
                    &row.get::<_, String>(0)?,
                    &row.get::<_, String>(1)?,
                    &row.get::<_, String>(2)?,
                );
                providers.push(serde_json::json!([
                    lower_hex_string(&key),
                    lower_hex_string(&digest_of(row.get(3)?)?)
                ]));
            }
        }
        conn.prepare_cached(
            "INSERT INTO temp.go_unit_summary_providers
             SELECT unhex(value->>0),unhex(value->>1) FROM json_each(?1)",
        )?
        .execute([serde_json::to_string(&providers).expect("provider digests serialize")])?;
        let sql = format!(
            "UPDATE temp.unit_summary_candidates SET summary_id=versions.summary_id
          FROM temp.go_unit_summary_units units
          JOIN temp.go_unit_summary_contexts contexts USING(unit_id)
          JOIN resolution_unit_summary_versions versions
            ON versions.workspace_id=?1 AND versions.lang=?2 AND versions.generation=?3
              AND versions.profile_digest=?8 AND versions.unit_key=contexts.unit_key
              AND versions.valid_until IS NULL
          JOIN resolution_unit_summaries candidate ON candidate.summary_id=versions.summary_id
          WHERE unit_summary_candidates.unit_id=units.unit_id AND versions.valid_from<=?5
            AND candidate.producer_epoch=?6 AND candidate.derivation_identity=?7
            AND {intact} AND {members} AND {membership}
            AND EXISTS(SELECT 1 FROM resolution_unit_summary_reads read
              WHERE read.summary_id=candidate.summary_id AND read.kind='context_publication'
                AND read.key_digest=contexts.instance_read_key AND read.digest=contexts.slice_digest)
            AND EXISTS(SELECT 1 FROM resolution_unit_summary_reads read
              WHERE read.summary_id=candidate.summary_id AND read.kind='context_publication'
                AND read.key_digest=contexts.profile_read_key AND read.digest=?8)
            AND {dependencies}",
            intact = summary_intact!(),
            dependencies = bulk_dependencies_current_sql!(
                "EXISTS (SELECT 1 FROM temp.go_unit_summary_providers provider
                   WHERE provider.unit_key=dependency.dependency_unit_key
                     AND provider.digest=dependency.consumed_interface_digest)"
            )
        );
        conn.prepare_cached(&sql)?.execute(params![
            snapshot.workspace_id.as_str(),
            "go",
            snapshot.generation.get(),
            self.0.context_id,
            snapshot.revision,
            epoch,
            self.derivation_identity(),
            self.profile_digest()
        ])?;
        let certified: i64 = conn
            .prepare_cached(
                "SELECT count(*) FROM temp.unit_summary_candidates WHERE summary_id IS NOT NULL",
            )?
            .query_row([], |row| row.get(0))?;
        Ok(certified as usize)
    }
}

impl GoUnitSummaries {
    fn instance(&self, conn: &Connection, unit_id: i64) -> Result<UnitInstance> {
        conn.prepare_cached(UNIT_INSTANCE_SQL)?
            .query_row([unit_id], |row| Ok(UnitInstance::read(row)))?
    }
}

impl UnitSummaryLanguage for GoUnitSummaries {
    fn lang(&self) -> &'static str {
        "go"
    }

    fn unit_kind(&self) -> &'static str {
        "go_package"
    }

    fn derivation_identity(&self) -> [u8; 32] {
        go_unit_summary_derivation_identity()
    }

    fn profile_digest(&self) -> [u8; 32] {
        self.profile
    }

    fn stage_schedule_keys(&self, conn: &Connection) -> Result<()> {
        conn.prepare_cached(
            "INSERT INTO temp.unit_schedule_keys(unit_id, unit_key)
             SELECT contexts.unit_id, contexts.unit_key
             FROM temp.go_unit_summary_contexts AS contexts
             JOIN temp.unit_schedule_units AS scheduled ON scheduled.unit_id = contexts.unit_id",
        )?
        .execute([])?;
        Ok(())
    }

    fn stage(&self, conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
        // Cleanup also runs after a typed authority refusal. Bootstrap its
        // private TEMP tables first, before any publication-owned row is read.
        install_go_summary_sources(conn)?;
        super::go_package_context::require_go_summary_context(
            conn,
            snapshot,
            self.context_id,
            &self.profile,
        )?;
        conn.prepare_cached("DELETE FROM temp.go_summary_snapshot")?
            .execute([])?;
        conn.prepare_cached("INSERT INTO temp.go_summary_snapshot VALUES(?1,?2,?3,?4)")?
            .execute(rusqlite::params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.get(),
                snapshot.revision
            ])?;
        conn.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS go_unit_summary_units(
               unit_id INTEGER PRIMARY KEY,
               package_id INTEGER NOT NULL,
               source_role TEXT NOT NULL,
               UNIQUE(package_id, source_role)
             ) STRICT;
             DELETE FROM temp.go_unit_summary_units;",
        )?;
        conn.prepare_cached(STAGE_UNITS_SQL)?
            .execute([self.context_id])?;
        conn.prepare_cached("INSERT INTO temp.unit_summary_work(unit_id) SELECT unit_id FROM temp.go_unit_summary_units")?.execute(
            [],
        )?;
        conn.prepare_cached(STAGE_IMPORT_EDGES_SQL)?.execute([])?;
        conn.prepare_cached(STAGE_TEST_EDGES_SQL)?.execute([])?;
        stage_context_slices(conn)?;
        Ok(())
    }

    fn clear_stage(&self, conn: &Connection) -> Result<()> {
        conn.prepare_cached("DELETE FROM temp.go_unit_summary_contexts")?
            .execute([])?;
        conn.prepare_cached("DELETE FROM temp.go_unit_summary_providers")?
            .execute([])?;
        conn.prepare_cached("DELETE FROM temp.go_unit_summary_units")?
            .execute([])?;
        Ok(())
    }

    fn live_summary(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        producer_epoch: &str,
        unit_key: &[u8; 32],
    ) -> Result<Option<(i64, Vec<u8>)>> {
        go_live_summary(conn, snapshot, producer_epoch, unit_key, &self.profile)
    }

    fn inputs(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit_id: i64,
    ) -> Result<UnitInputs> {
        install_go_summary_surface_views(conn)?;
        let instance = self.instance(conn, unit_id)?;
        let unit_key = go_unit_key(
            &instance.tool_import_path,
            &instance.for_test,
            &instance.source_role,
        );
        let label = format!(
            "go unit {} [{}]",
            instance.tool_import_path, instance.source_role
        );

        let mut members = Vec::new();
        {
            let mut statement = conn.prepare_cached(UNIT_MEMBERS_SQL)?;
            let generation = snapshot.generation.get();
            let mut rows = statement.query(params![
                self.context_id,
                instance.package_id,
                instance.source_role,
                generation
            ])?;
            while let Some(row) = rows.next()? {
                let rel_path: String = row.get(2)?;
                let blob_id: i64 = row.get::<_, Option<i64>>(0)?.ok_or_else(|| {
                    StoreError::corrupt(format!(
                        "{label}: member {rel_path} has no blob row in generation {}",
                        snapshot.generation.get()
                    ))
                })?;
                members.push(UnitMember {
                    blob_id,
                    blob_oid: row.get(1)?,
                    rel_path,
                    source_role: row.get(3)?,
                });
            }
        }

        for member in &members {
            super::unit_summaries::member_surface_fingerprint(conn, "go", member.blob_id)?;
        }

        let mut dependencies = Vec::new();
        {
            let mut statement = conn.prepare_cached(UNIT_DEPENDENCIES_SQL)?;
            let mut rows = statement.query(params![instance.package_id, instance.source_role])?;
            while let Some(row) = rows.next()? {
                let tool_import_path: String = row.get(0)?;
                let for_test: String = row.get(1)?;
                let provider_kind: String = row.get(2)?;
                let provider_digest = digest_of(row.get(3)?)?;
                let module_path: Option<String> = row.get(4)?;
                let module_version: Option<String> = row.get(5)?;
                let target_role: String = row.get(6)?;
                let target_unit: Option<i64> = row.get(7)?;
                let boundary = match provider_kind.as_str() {
                    "workspace" => "workspace",
                    "module" => "external",
                    "standard" => "standard",
                    other => {
                        return Err(StoreError::corrupt(format!(
                            "{label}: package {tool_import_path} has provider kind {other:?}"
                        )));
                    }
                };
                dependencies.push(UnitDependency {
                    unit_key: go_unit_key(&tool_import_path, &for_test, &target_role),
                    unit_id: target_unit,
                    label: format!("go unit {tool_import_path} [{target_role}]"),
                    boundary,
                    provenance: module_path.map(|path| match module_version {
                        Some(version) if !version.is_empty() => format!("{path}@{version}"),
                        _ => path,
                    }),
                    external_digest: (boundary != "workspace").then_some(provider_digest),
                });
            }
        }
        if matches!(instance.source_role.as_str(), "test" | "xtest") {
            let mut statement = conn.prepare_cached(TESTED_PACKAGE_SQL)?;
            let mut has_tested_package = false;
            let tested = statement.query_map([unit_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            })?;
            for candidate in tested {
                has_tested_package = true;
                let (tool_import_path, for_test, plain_unit) = candidate?;
                let unit_key = go_unit_key(&tool_import_path, &for_test, "go");
                if let Some(existing) = dependencies
                    .iter_mut()
                    .find(|dependency| dependency.unit_key == unit_key)
                {
                    if plain_unit.is_none() {
                        existing.unit_id = None;
                    }
                } else {
                    dependencies.push(UnitDependency {
                        unit_key,
                        unit_id: plain_unit,
                        label: format!("go unit {tool_import_path} [go]"),
                        boundary: "workspace",
                        provenance: None,
                        external_digest: None,
                    });
                }
            }
            // STAGE_UNITS_SQL admits an xtest with empty for_test only for
            // source inventory. With no real tested package, keep the former
            // synthetic self-package read unavailable rather than certifying
            // an empty dependency set.
            if !has_tested_package
                && instance.source_role == "xtest"
                && instance.for_test.is_empty()
            {
                let unit_key = go_unit_key(&instance.tool_import_path, &instance.for_test, "go");
                if let Some(existing) = dependencies
                    .iter_mut()
                    .find(|dependency| dependency.unit_key == unit_key)
                {
                    existing.unit_id = None;
                } else {
                    dependencies.push(UnitDependency {
                        unit_key,
                        unit_id: None,
                        label: format!("go unit {} [go]", instance.tool_import_path),
                        boundary: "workspace",
                        provenance: None,
                        external_digest: None,
                    });
                }
            }
        }

        let context_slice: Vec<u8> = conn
            .prepare_cached(
                "SELECT slice_digest FROM temp.go_unit_summary_contexts WHERE unit_id=?1",
            )?
            .query_row([unit_id], |row| row.get(0))?;
        Ok(UnitInputs {
            dependency_names: Vec::new(),
            containers: Vec::new(),
            placements: Vec::new(),
            unit_id,
            unit_key,
            label,
            members,
            input_files: Vec::new(),
            reads: vec![
                UnitRead {
                    kind: "context_publication",
                    key_digest: read_key("go-package-instance", Some(&unit_key)),
                    digest: digest_of(context_slice)?,
                },
                // Which profile's publication this summary derives from. A reader
                // that selected a context profile matches this digest, so the
                // tool and source-inventory summaries of one unit key never serve
                // each other's requests.
                UnitRead {
                    kind: "context_publication",
                    key_digest: go_profile_read_key(&unit_key),
                    digest: self.profile,
                },
            ],
            dependencies,
        })
    }

    fn derive(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit: &UnitInputs,
        dependencies: &[ConsumedDependency],
        producer_epoch: &str,
        _consumed: &mut ForeignReader<'_>,
    ) -> Result<UnitOutputs> {
        let rows = collect_go_worker_rows(
            conn,
            self.context_id,
            snapshot.generation.get(),
            producer_epoch,
            unit.unit_id,
        )?;
        go_outputs(unit, dependencies, &rows)
    }
}

/// Owned rows of one Go unit's derivation, extracted on the writer while the
/// selection/surface TEMP relations exist. Workers consume these values and
/// never read writer-local TEMP.
#[doc(hidden)]
pub struct GoWorkerRows {
    instance: UnitInstance,
    members_without_bundle: Vec<Vec<rusqlite::types::Value>>,
    exports: Vec<Vec<rusqlite::types::Value>>,
    import_targets: Vec<Vec<rusqlite::types::Value>>,
    imports: Vec<Vec<rusqlite::types::Value>>,
    alias_exports: Vec<Vec<rusqlite::types::Value>>,
}

fn collect_rows<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> Result<Vec<Vec<rusqlite::types::Value>>> {
    let mut statement = conn.prepare_cached(sql)?;
    let columns = statement.column_count();
    let rows = statement
        .query_map(params, |row| {
            (0..columns)
                .map(|index| row.get::<_, rusqlite::types::Value>(index))
                .collect::<rusqlite::Result<Vec<_>>>()
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[cfg(any(test, feature = "test-support"))]
pub static GO_WORKER_ROW_COLLECTIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

impl GoWorkerRows {
    fn byte_len(&self) -> usize {
        fn rows_bytes(rows: &Vec<Vec<rusqlite::types::Value>>) -> usize {
            rows.capacity() * std::mem::size_of::<Vec<rusqlite::types::Value>>()
                + rows
                    .iter()
                    .map(|row| {
                        row.capacity() * std::mem::size_of::<rusqlite::types::Value>()
                            + row
                                .iter()
                                .map(|value| match value {
                                    rusqlite::types::Value::Text(text) => text.capacity(),
                                    rusqlite::types::Value::Blob(blob) => blob.capacity(),
                                    _ => 0,
                                })
                                .sum::<usize>()
                    })
                    .sum::<usize>()
        }
        std::mem::size_of::<Self>()
            + rows_bytes(&self.members_without_bundle)
            + rows_bytes(&self.exports)
            + rows_bytes(&self.import_targets)
            + rows_bytes(&self.imports)
            + rows_bytes(&self.alias_exports)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub static INJECT_MEMBER_BLOB_READ: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn collect_go_worker_rows(
    conn: &Connection,
    context_id: i64,
    generation: i64,
    producer_epoch: &str,
    unit_id: i64,
) -> Result<GoWorkerRows> {
    #[cfg(any(test, feature = "test-support"))]
    {
        GO_WORKER_ROW_COLLECTIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if INJECT_MEMBER_BLOB_READ.load(std::sync::atomic::Ordering::Relaxed) {
            let _: i64 = conn
                .prepare_cached("SELECT blob_id FROM resolution_unit_summary_members LIMIT 1")?
                .query_row([], |row| row.get(0))?;
        }
    }
    let instance = conn
        .prepare_cached(UNIT_INSTANCE_SQL)?
        .query_row([unit_id], |row| Ok(UnitInstance::read(row)))??;
    let bound = params![
        context_id,
        instance.package_id,
        instance.source_role,
        generation,
        producer_epoch
    ];
    let bound_without_epoch = params![
        context_id,
        instance.package_id,
        instance.source_role,
        generation
    ];
    let members_without_bundle = collect_rows(conn, MEMBERS_WITHOUT_BUNDLE_SQL, bound)?;
    let exports = collect_rows(
        conn,
        UNIT_EXPORTS_SQL,
        params![
            context_id,
            instance.package_id,
            instance.source_role,
            generation,
            producer_epoch
        ],
    )?;
    let import_targets = collect_rows(
        conn,
        UNIT_IMPORT_TARGETS_SQL,
        params![instance.package_id, instance.source_role],
    )?;
    let imports = collect_rows(conn, UNIT_IMPORTS_SQL, bound_without_epoch)?;
    let alias_exports = collect_rows(
        conn,
        UNIT_ALIAS_EXPORTS_SQL,
        params![
            context_id,
            instance.package_id,
            instance.source_role,
            generation,
            producer_epoch
        ],
    )?;
    Ok(GoWorkerRows {
        instance,
        members_without_bundle,
        exports,
        import_targets,
        imports,
        alias_exports,
    })
}

fn value_i64(value: &rusqlite::types::Value) -> Result<i64> {
    match value {
        rusqlite::types::Value::Integer(value) => Ok(*value),
        other => Err(StoreError::corrupt(format!(
            "Go summary worker row expected an integer, got {other:?}"
        ))),
    }
}

fn value_opt_i64(value: &rusqlite::types::Value) -> Result<Option<i64>> {
    match value {
        rusqlite::types::Value::Null => Ok(None),
        _ => value_i64(value).map(Some),
    }
}

fn value_string(value: &rusqlite::types::Value) -> Result<String> {
    match value {
        rusqlite::types::Value::Text(value) => Ok(value.clone()),
        other => Err(StoreError::corrupt(format!(
            "Go summary worker row expected text, got {other:?}"
        ))),
    }
}

fn value_opt_string(value: &rusqlite::types::Value) -> Result<Option<String>> {
    match value {
        rusqlite::types::Value::Null => Ok(None),
        _ => value_string(value).map(Some),
    }
}

fn value_digest(value: &rusqlite::types::Value) -> Result<[u8; 32]> {
    match value {
        rusqlite::types::Value::Blob(value) => digest_of(value.clone()),
        other => Err(StoreError::corrupt(format!(
            "Go summary worker row expected a digest, got {other:?}"
        ))),
    }
}

fn value_opt_digest(value: &rusqlite::types::Value) -> Result<Option<[u8; 32]>> {
    match value {
        rusqlite::types::Value::Null => Ok(None),
        _ => value_digest(value).map(Some),
    }
}

fn go_outputs(
    unit: &UnitInputs,
    dependencies: &[ConsumedDependency],
    rows: &GoWorkerRows,
) -> Result<UnitOutputs> {
    let instance = &rows.instance;
    let mut gaps = Vec::new();
    if !instance.complete
        && let Some(detail) = go_provider_gap_detail_from_codes(&instance.gap_codes)
    {
        gaps.push(UnitGap {
            kind: "incomplete_provider",
            subject: instance.tool_import_path.clone(),
            detail,
        });
    }
    for row in &rows.members_without_bundle {
        gaps.push(UnitGap {
            kind: "incomplete_provider",
            subject: value_string(&row[0])?,
            detail: "{\"reason\":\"member_bundle_missing\"}".to_owned(),
        });
    }
    for dependency in dependencies
        .iter()
        .filter(|dependency| !dependency.available)
    {
        gaps.push(UnitGap {
            kind: "unit_summary_unavailable",
            subject: dependency.label.clone(),
            detail: "{}".to_owned(),
        });
    }

    let mut exports: Vec<UnitExport> = Vec::new();
    for row in &rows.exports {
        let spelling = value_string(&row[5])?;
        let exported = spelling.chars().next().is_some_and(char::is_uppercase);
        exports.push(UnitExport {
            target: UnitExportTarget::Own {
                blob: value_i64(&row[0])?,
                site: UnitCoordinate::Surface(value_i64(&row[1])?),
                semantic_key: UnitCoordinate::Surface(value_i64(&row[2])?),
            },
            namespace: value_string(&row[3])?,
            identity_id: value_i64(&row[4])?,
            identity_digest: value_digest(&row[6])?,
            visibility: if exported { "exported" } else { "unit" },
            origin: "declaration",
            alias_dependency_ordinal: None,
            alias_identity_id: None,
            alias_identity_digest: None,
        });
    }
    gaps.extend(conflicting_name_gaps(&exports));

    let mut targets: std::collections::HashMap<(String, String), [u8; 32]> =
        std::collections::HashMap::new();
    for row in &rows.import_targets {
        targets.insert(
            (value_string(&row[0])?, value_string(&row[1])?),
            go_unit_key(
                &value_string(&row[2])?,
                &value_string(&row[3])?,
                &value_string(&row[5])?,
            ),
        );
    }
    let mut ordinal_by_unit_key = std::collections::HashMap::new();
    for dependency in dependencies {
        ordinal_by_unit_key
            .entry(dependency.unit_key)
            .or_insert(dependency.ordinal);
    }
    let mut imports: Vec<UnitImport> = Vec::new();
    {
        struct Pending {
            blob_id: i64,
            source_role: String,
            import_id: i64,
            kind: &'static str,
            definition_key: Option<i64>,
            segments: Vec<String>,
        }
        let mut current: Option<Pending> = None;
        let mut finish = |current: Option<Pending>| -> Result<()> {
            let Some(pending) = current else {
                return Ok(());
            };
            if pending.segments.is_empty() {
                return Err(StoreError::corrupt(format!(
                    "{}: Go import {} of blob {} lacks its sealed source import path",
                    unit.label, pending.import_id, pending.blob_id
                )));
            }
            let spelling = pending.segments.join("/");
            let dependency_ordinal = targets
                .get(&(pending.source_role.clone(), spelling.clone()))
                .and_then(|unit_key| ordinal_by_unit_key.get(unit_key).copied());
            let state = if pending.kind == "blank" {
                "blank"
            } else if dependency_ordinal.is_some() {
                "resolved"
            } else {
                "unresolved"
            };
            imports.push(UnitImport {
                blob_id: pending.blob_id,
                import_id: UnitCoordinate::Surface(pending.import_id),
                kind: pending.kind,
                definition_key: pending.definition_key.map(UnitCoordinate::Surface),
                spelling,
                dependency_ordinal,
                state,
            });
            Ok(())
        };
        for row in &rows.imports {
            let key = (
                value_i64(&row[0])?,
                value_string(&row[1])?,
                value_i64(&row[2])?,
            );
            if current.as_ref().is_none_or(|pending| {
                (
                    pending.blob_id,
                    pending.source_role.as_str(),
                    pending.import_id,
                ) != (key.0, key.1.as_str(), key.2)
            }) {
                finish(current.take())?;
                let alias = value_opt_string(&row[3])?;
                let definition_key = value_opt_i64(&row[4])?;
                let source_kind = value_opt_string(&row[5])?;
                let kind = match (source_kind.as_deref(), alias.as_deref()) {
                    (Some("named"), _) => "named",
                    (Some("blank"), _) => "blank",
                    (None, Some(".")) => "dot",
                    (kind, alias) => {
                        return Err(StoreError::corrupt(format!(
                            "{}: Go import {} of blob {} has binding kind {kind:?} and alias {alias:?}",
                            unit.label, key.2, key.0
                        )));
                    }
                };
                current = Some(Pending {
                    blob_id: key.0,
                    source_role: key.1,
                    import_id: key.2,
                    kind,
                    definition_key,
                    segments: Vec::new(),
                });
            }
            if let Some(segment) = value_opt_string(&row[6])? {
                current
                    .as_mut()
                    .expect("a current import exists for its segment row")
                    .segments
                    .push(segment);
            }
        }
        finish(current.take())?;
    }
    {
        let mut export_by_blob_and_site = std::collections::HashMap::new();
        if !rows.alias_exports.is_empty() {
            for (index, export) in exports.iter().enumerate() {
                if let UnitExportTarget::Own { blob, site, .. } = &export.target {
                    export_by_blob_and_site
                        .entry((*blob, *site))
                        .or_insert(index);
                }
            }
        }
        let mut by_import: std::collections::HashMap<(i64, UnitCoordinate), Option<usize>> =
            std::collections::HashMap::new();
        for import in &imports {
            by_import.insert(
                (import.blob_id, import.import_id),
                import.dependency_ordinal,
            );
        }
        let mut seen = std::collections::HashSet::new();
        for row in &rows.alias_exports {
            let blob_id = value_i64(&row[0])?;
            let declaration_site = value_i64(&row[1])?;
            if !seen.insert((blob_id, declaration_site)) {
                continue;
            }
            let alias_name = value_string(&row[2])?;
            let qualifier = value_opt_string(&row[3])?;
            let alias_identity_id = value_opt_i64(&row[4])?;
            let alias_identity_digest = value_opt_digest(&row[5])?;
            let import_id = value_opt_i64(&row[6])?;
            let target_kind = value_opt_i64(&row[7])?;
            if target_kind.is_some_and(|kind| kind != 0) {
                continue;
            }
            let alias_dependency_ordinal = match (qualifier, import_id) {
                (None, None) => Some(None),
                (Some(_), Some(import_id)) => by_import
                    .get(&(blob_id, UnitCoordinate::Surface(import_id)))
                    .copied()
                    .flatten()
                    .map(Some),
                _ => None,
            };
            let Some(alias_dependency_ordinal) = alias_dependency_ordinal else {
                gaps.push(UnitGap {
                    kind: "incomplete_provider",
                    subject: format!("{}:{alias_name}", unit.label),
                    detail: "{\"reason\":\"go_alias_target_unavailable\"}".to_owned(),
                });
                continue;
            };
            let (Some(alias_identity_id), Some(alias_identity_digest)) =
                (alias_identity_id, alias_identity_digest)
            else {
                gaps.push(UnitGap {
                    kind: "incomplete_provider",
                    subject: format!("{}:{alias_name}", unit.label),
                    detail: "{\"reason\":\"go_alias_target_unavailable\"}".to_owned(),
                });
                continue;
            };
            let export_index = export_by_blob_and_site
                .get(&(blob_id, UnitCoordinate::Surface(declaration_site)))
                .copied()
                .expect("every Go type alias has a package-member export row");
            let export = &mut exports[export_index];
            export.origin = "alias";
            export.alias_dependency_ordinal = alias_dependency_ordinal;
            export.alias_identity_id = Some(alias_identity_id);
            export.alias_identity_digest = Some(alias_identity_digest);
        }
    }
    let mut unresolved: Vec<&str> = imports
        .iter()
        .filter(|import| import.state == "unresolved")
        .map(|import| import.spelling.as_str())
        .collect();
    unresolved.sort_unstable();
    unresolved.dedup();
    for spelling in unresolved {
        gaps.push(UnitGap {
            kind: "unresolved_import",
            subject: spelling.to_owned(),
            detail: "{}".to_owned(),
        });
    }
    let complete = gaps.is_empty();
    Ok(UnitOutputs {
        rust_attestation: None,
        exports,
        imports,
        gaps,
        complete,
        public_surface_digest: None,
        derived_rows: None,
    })
}

impl BatchSummaryLanguage for GoUnitSummaries {
    type WorkerInput = Option<GoWorkerRows>;
    type WorkerEnv<'env> = ();
    type PassContext = ();
    type TurnPayload = ();
    type CommitTail = ();
    type AttestedToken = ();

    fn extract_worker_input(
        &self,
        _context: &Self::PassContext,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        producer_epoch: &str,
        view: &super::unit_summaries::PreWaveView,
        allow_reuse: bool,
        unit_id: i64,
    ) -> Result<PreparedWorkerInput<Option<GoWorkerRows>>> {
        let unit = self.inputs(conn, snapshot, unit_id)?;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(attempts) = FORCED_GO_UNIT_FAILURES.lock().unwrap().get(&unit.unit_key) {
            attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Err(StoreError::missing_required_source_facts(
                "injected Go unit extraction failure",
            ));
        }
        let member_inputs =
            super::unit_summaries::member_inputs(conn, self, &unit, &Default::default())?;
        if allow_reuse
            && let Some(lookup) = super::unit_summaries::batch_reusable_summary(
                conn,
                snapshot,
                self,
                producer_epoch,
                &unit,
                &member_inputs,
                view,
            )?
        {
            return Ok(PreparedWorkerInput {
                unit,
                member_inputs,
                reusable: Some(lookup),
                charge: None,
                topology_reads: None,
                topology_selections: None,
                input: None,
            });
        }
        #[cfg(any(test, feature = "test-support"))]
        let rows = {
            let _fence = super::surface_relations::SurfaceReadGuard::new(
                conn,
                super::surface_relations::GO_RELATIONS,
            )?;
            super::connection_authorizer::without_member_blob_reads(conn, || {
                collect_go_worker_rows(
                    conn,
                    self.context_id,
                    snapshot.generation.get(),
                    producer_epoch,
                    unit_id,
                )
            })?
        };
        #[cfg(not(any(test, feature = "test-support")))]
        let rows = collect_go_worker_rows(
            conn,
            self.context_id,
            snapshot.generation.get(),
            producer_epoch,
            unit_id,
        )?;
        Ok(PreparedWorkerInput {
            unit,
            member_inputs,
            reusable: None,
            charge: None,
            topology_reads: None,
            topology_selections: None,
            input: Some(rows),
        })
    }

    fn derive_batch(
        &self,
        input: &PreparedWorkerInput<Option<GoWorkerRows>>,
        reader: &mut SnapshotForeignReader<'_>,
    ) -> Result<(UnitOutputs, Self::TurnPayload)> {
        let dependencies = reader.dependencies(&input.unit);
        let rows = input
            .input
            .as_ref()
            .expect("a derived Go unit carries extracted rows");
        Ok((go_outputs(&input.unit, &dependencies, rows)?, ()))
    }

    fn worker_input_bytes(&self, input: &PreparedWorkerInput<Option<GoWorkerRows>>) -> usize {
        super::unit_summaries::prepared_bytes(input)
            + input.input.as_ref().map_or(0, GoWorkerRows::byte_len)
    }

    fn worker_read_mode(&self) -> super::unit_summaries::WorkerReadMode {
        super::unit_summaries::WorkerReadMode::None
    }

    fn derive_batch_without_reads(
        &self,
        input: &PreparedWorkerInput<Option<GoWorkerRows>>,
        dependencies: &[ConsumedDependency],
    ) -> Option<Result<UnitOutputs>> {
        let rows = input
            .input
            .as_ref()
            .expect("a derived Go unit carries extracted rows");
        #[cfg(any(test, feature = "test-support"))]
        {
            let in_flight = super::unit_summaries::NO_READ_DERIVATIONS_IN_FLIGHT
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            super::unit_summaries::NO_READ_DERIVATIONS_MAX
                .fetch_max(in_flight, std::sync::atomic::Ordering::Relaxed);
        }
        let outputs = go_outputs(&input.unit, dependencies, rows);
        #[cfg(any(test, feature = "test-support"))]
        super::unit_summaries::NO_READ_DERIVATIONS_IN_FLIGHT
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        Some(outputs)
    }
}

impl BatchSummaryLanguage for RetainedGoUnitSummaries {
    type WorkerInput = Option<GoWorkerRows>;
    type WorkerEnv<'env> = ();
    type PassContext = ();
    type TurnPayload = ();
    type CommitTail = ();
    type AttestedToken = ();

    fn extract_worker_input(
        &self,
        _context: &Self::PassContext,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        producer_epoch: &str,
        view: &super::unit_summaries::PreWaveView,
        allow_reuse: bool,
        unit_id: i64,
    ) -> Result<PreparedWorkerInput<Option<GoWorkerRows>>> {
        self.0.extract_worker_input(
            _context,
            conn,
            snapshot,
            producer_epoch,
            view,
            allow_reuse,
            unit_id,
        )
    }

    fn derive_batch(
        &self,
        input: &PreparedWorkerInput<Option<GoWorkerRows>>,
        reader: &mut SnapshotForeignReader<'_>,
    ) -> Result<(UnitOutputs, Self::TurnPayload)> {
        self.0.derive_batch(input, reader)
    }

    fn worker_input_bytes(&self, input: &PreparedWorkerInput<Option<GoWorkerRows>>) -> usize {
        self.0.worker_input_bytes(input)
    }

    fn worker_read_mode(&self) -> super::unit_summaries::WorkerReadMode {
        super::unit_summaries::WorkerReadMode::None
    }

    fn derive_batch_without_reads(
        &self,
        input: &PreparedWorkerInput<Option<GoWorkerRows>>,
        dependencies: &[ConsumedDependency],
    ) -> Option<Result<UnitOutputs>> {
        self.0.derive_batch_without_reads(input, dependencies)
    }
}

/// Writer-owned summary derivation snapshot; no path index survives reconciliation.
pub(crate) fn install_go_summary_sources(conn: &Connection) -> Result<()> {
    conn.execute_batch("CREATE TEMP TABLE IF NOT EXISTS go_unit_summary_units(unit_id INTEGER PRIMARY KEY,package_id INTEGER NOT NULL,source_role TEXT NOT NULL,UNIQUE(package_id,source_role)) STRICT;
      CREATE TEMP TABLE IF NOT EXISTS go_unit_summary_contexts(
        unit_id INTEGER PRIMARY KEY,unit_key BLOB NOT NULL,instance_read_key BLOB NOT NULL,
        profile_read_key BLOB NOT NULL,slice_digest BLOB NOT NULL) STRICT;
      CREATE TEMP TABLE IF NOT EXISTS go_unit_summary_providers(
        unit_key BLOB PRIMARY KEY,digest BLOB NOT NULL) STRICT;
      CREATE TEMP TABLE IF NOT EXISTS go_summary_snapshot(
      workspace_id TEXT NOT NULL,lang TEXT NOT NULL,generation INTEGER NOT NULL,revision INTEGER NOT NULL);
      CREATE TEMP VIEW IF NOT EXISTS go_summary_source_files AS
      SELECT source.* FROM main.go_context_source_files source JOIN temp.go_summary_snapshot selected
        ON selected.workspace_id=source.workspace_id AND selected.lang=source.lang AND selected.generation=source.generation
      WHERE source.valid_from<=selected.revision AND (source.valid_until IS NULL OR selected.revision<source.valid_until)
        AND source.publication_valid_from<=selected.revision AND (source.publication_valid_until IS NULL OR selected.revision<source.publication_valid_until);")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        UnitInstance, context_slice, go_provider_gap_codes, go_provider_gap_detail_from_codes,
    };

    #[test]
    fn withdrawn_go_surface_reports_missing_bundle_and_hides_exports() {
        use brokk_bifrost_core::analyzer::Language;
        use brokk_bifrost_store_api::structural_vocabulary::structural_format_identity;
        use rusqlite::params;
        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        let identity = structural_format_identity(Language::Go);
        let epoch = super::super::resolution::resolution_bundle_epoch(Language::Go);
        let digest = super::super::surface_relations::surface_list_digest("go");
        let oid = git2::Oid::from_str(&"a".repeat(40)).unwrap();
        store.conn.execute_fixture(move |conn| {
            conn.pragma_update(None, "foreign_keys", false).unwrap();
            conn.execute("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,?1,'go',0)",[oid.to_string()]).unwrap();
            conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version,go_source_version) VALUES(1,'go',0,'pkg',0,0,0,0,0,0,0,0,1,?1,1)",[identity.facts_version]).unwrap();
            conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(1,?1,?2,0,0,0,0,0,0,0,1,0,'building')",params![identity.facts_version,identity.witness.as_ref().map(|w| w.as_slice())]).unwrap();
            conn.execute("INSERT INTO source_language_manifests(family,has_build_constraints,build_selection_facts_version,blob_id,facts_version,logical_rows,payload_bytes) VALUES(2,0,0,1,1,1,0)",[]).unwrap();
            conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=1",[]).unwrap();
            conn.execute("INSERT INTO resolution_producer_epochs VALUES('go',?1)",[epoch]).unwrap();
            conn.execute("INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(1,'go','go',?1,zeroblob(32),0,1,0,'complete')",[epoch]).unwrap();
            conn.execute("INSERT INTO resolution_identities(id,identity_digest,semantic_language,namespace,spelling) VALUES(1,zeroblob(32),0,0,'Exported')",[]).unwrap();
            conn.execute("INSERT INTO resolution_semantic_catalog(blob_id,local_key,shared_identity) VALUES(1,20,1)",[]).unwrap();
            conn.execute("INSERT INTO resolution_package_members(blob_id,token_key,definition_key,domain_key,source_site,root_scope_key,namespace,lookup_key) VALUES(1,20,20,20,10,0,'type',20)",[]).unwrap();
            conn.execute("INSERT INTO surface_sets(blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) SELECT 1,0,?1,1,?2,publication_witness,?3,zeroblob(32) FROM blob_meta WHERE blob_id=1",params![identity.facts_version,epoch,digest.as_slice()]).unwrap();
            conn.execute_batch("INSERT INTO surface_ids VALUES(1,0,10,0),(1,1,20,0)").unwrap();
        });
        #[expect(
            clippy::disallowed_methods,
            reason = "exercise the guarded reader across withdrawal on a separate connection"
        )]
        let conn = store.read_conn().unwrap();
        conn.execute_batch("CREATE TEMP TABLE go_summary_source_files(context_id INTEGER, package_id INTEGER, source_role TEXT, rel_path TEXT, blob_oid TEXT);").unwrap();
        conn.execute(
            "INSERT INTO go_summary_source_files VALUES(1,2,'go','pkg/a.go',?1)",
            [oid.to_string()],
        )
        .unwrap();
        super::install_go_summary_surface_views(&conn).unwrap();
        let _fence = super::super::surface_relations::SurfaceReadGuard::new(
            &conn,
            super::super::surface_relations::GO_RELATIONS,
        )
        .unwrap();
        assert!(
            conn.prepare("SELECT * FROM main.source_fact_manifests")
                .is_err()
        );
        let missing = || {
            conn.prepare(super::MEMBERS_WITHOUT_BUNDLE_SQL)
                .unwrap()
                .query_map(params![1, 2, "go", 0, epoch], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let exports = || {
            conn.prepare(super::UNIT_EXPORTS_SQL)
                .unwrap()
                .query_map(params![1, 2, "go", 0, epoch], |row| row.get::<_, String>(5))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert!(missing().is_empty());
        assert_eq!(exports(), ["Exported"]);
        let key = super::super::BlobKey::unvaried(oid, "go");
        let error = store
            .read_blob_source_transaction::<()>(
                &key,
                super::super::GenerationId::from_persisted(0),
                |_| Err(super::super::StoreError::corrupt("fixture withdrawal")),
            )
            .unwrap_err();
        assert!(error.is_corrupt());
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM surface_sets WHERE blob_id=1",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        assert_eq!(missing(), ["pkg/a.go"]);
        assert!(exports().is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12904: the Go conflicting_names gap subject embedded a surrogate identity id, so output_digest changed between runs"
    )]
    fn conflicting_name_gaps_ignore_surrogate_identity_numbering() {
        use super::super::unit_summaries::{UnitCoordinate, UnitExport, UnitExportTarget};
        let export = |identity_id: i64, digest: u8, namespace: &str, site: i64| UnitExport {
            identity_id,
            identity_digest: [digest; 32],
            namespace: namespace.to_owned(),
            visibility: "exported",
            origin: "declaration",
            alias_dependency_ordinal: None,
            alias_identity_id: None,
            alias_identity_digest: None,
            target: UnitExportTarget::Own {
                blob: site,
                site: UnitCoordinate::Surface(site),
                semantic_key: UnitCoordinate::Surface(site),
            },
        };
        // Two runs publish the same declarations; parallel ingestion numbered
        // the identities in a different order.
        let run = |f: i64, g: i64| {
            super::conflicting_name_gaps(&[
                export(f, 1, "callable", 1),
                export(f, 1, "callable", 2),
                export(g, 2, "callable", 3),
                export(g, 2, "callable", 4),
                export(g, 2, "type", 5),
            ])
            .into_iter()
            .map(|gap| (gap.kind, gap.subject, gap.detail))
            .collect::<Vec<_>>()
        };
        let first = run(2049, 7);
        assert_eq!(first, run(1950, 3));
        assert_eq!(
            first,
            vec![
                (
                    "conflicting_names",
                    format!("callable:{}", "01".repeat(32)),
                    "{\"declarations\":2}".to_owned()
                ),
                (
                    "conflicting_names",
                    format!("callable:{}", "02".repeat(32)),
                    "{\"declarations\":2}".to_owned()
                ),
            ]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "6f2e89eab80f: build-selection gaps falsely marked Go unit summaries incomplete"
    )]
    fn build_selection_gaps_do_not_mark_go_unit_summaries_incomplete() {
        let mut codes = vec![
            "source_build_constraint_facts_unavailable".to_owned(),
            "source_file_build_selection_unavailable".to_owned(),
        ];
        assert_eq!(go_provider_gap_detail_from_codes(&codes), None);
        codes.insert(0, "missing_provider".to_owned());
        assert_eq!(
            go_provider_gap_detail_from_codes(&codes).as_deref(),
            Some(r#"[{"code":"missing_provider"}]"#)
        );
        assert_eq!(
            go_provider_gap_detail_from_codes(&[]).as_deref(),
            Some("[]")
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23150: checkout-specific package gap evidence changed the Go context slice"
    )]
    fn go_context_slice_tracks_gap_codes_across_checkouts() {
        let instance = |json| UnitInstance {
            package_id: 1,
            source_role: "go".to_owned(),
            tool_import_path: "example.test/p".to_owned(),
            package_name: "p".to_owned(),
            for_test: String::new(),
            provider_digest: [0; 32],
            complete: false,
            gap_codes: go_provider_gap_codes(json).unwrap(),
        };
        let missing = instance(
            r#"[{"code":"missing_provider","evidence":{"path":"/a/p","error":"cannot load /a/p"}}]"#,
        );
        let moved = instance(
            r#"[{"code":"missing_provider","evidence":{"path":"/b/p","error":"package missing in /b/p"}},{"code":"missing_provider","evidence":{}}]"#,
        );
        let selection =
            instance(r#"[{"code":"source_file_build_selection_unavailable","evidence":{}}]"#);
        assert_eq!(context_slice(&missing, &[]), context_slice(&moved, &[]));
        assert_ne!(context_slice(&missing, &[]), context_slice(&selection, &[]));
        assert!(go_provider_gap_detail_from_codes(&missing.gap_codes).is_some());
        assert!(go_provider_gap_detail_from_codes(&selection.gap_codes).is_none());
    }
}

#[cfg(test)]
mod jsonb_corrupt_tests;
