//! SQL derivation of a topology and its transient foreign-read witness.
use super::super::rust_unit_summaries::staged::owned::OwnedRows;
use super::*;
use brokk_bifrost_core::analyzer::rust_facts::{RustVisibility, decode_rust_visibility};
use brokk_bifrost_core::retention_budget::{
    Accounted, AllocationCharge, BudgetRegion, RetainedBytes, RetentionBudget,
};
use rusqlite::types::Value;
use std::sync::LazyLock;

/// `temp.cr_foreign_summary` (see [`SELECTED_PUBLICATION_SQL`]) and
/// `temp.cr_capture_keys` (staged typed input keys for foreign capture lookups).
macro_rules! foreign_summary_schema {
    () => {
        "CREATE TEMP TABLE IF NOT EXISTS cr_foreign_summary(crate_key BLOB PRIMARY KEY,
        summary_id INTEGER NOT NULL) WITHOUT ROWID, STRICT;
        CREATE TEMP TABLE IF NOT EXISTS cr_capture_keys(ordinal INTEGER PRIMARY KEY,
        crate_key BLOB NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL,
        namespace TEXT NOT NULL, name TEXT NOT NULL) STRICT;
        CREATE INDEX IF NOT EXISTS cr_capture_keys_kind ON cr_capture_keys(kind, ordinal);"
    };
}

/// Shared SQL predicate matching the live complete Rust summary published from
/// a selected `(unit_key, topology_id)` pair.
///
/// [`SELECTED_PUBLICATION_SQL`], [`SEED_PUBLISHED_CTE`],
/// `barrier_topology_read`, `verify_acquired_frontier_at`, and
/// `ReverificationSelections` all expand this single predicate so derivation,
/// frontier verification, and summary publication agree on whether a selected
/// topology has a live summary. As request-time selection
/// (`rust_selected_units_fill.sql`) requires, both version rows must name the
/// same summary and that summary must have its Rust context row.
macro_rules! selected_rust_publication_joins {
    (
        prefix: $prefix:literal,
        unit: $unit:literal,
        topology: $topology:literal,
        workspace: $workspace:literal,
        generation: $generation:literal,
        revision: $revision:literal,
        derivation_identity: $derivation:literal,
        profile_digest: $profile:literal,
        producer_epoch: $epoch:literal
    ) => {
        concat!(
            $prefix,
            " main.rust_resolution_unit_summary_versions AS rust_versions
JOIN main.resolution_unit_summary_versions AS versions
  ON versions.workspace_id = rust_versions.workspace_id AND versions.lang = rust_versions.lang
 AND versions.generation = rust_versions.generation AND versions.unit_key = rust_versions.unit_key
 AND versions.profile_digest = rust_versions.profile_digest AND versions.valid_from = rust_versions.valid_from
 AND versions.summary_id = rust_versions.summary_id
JOIN main.resolution_unit_summaries AS summaries ON summaries.summary_id = rust_versions.summary_id
JOIN main.rust_resolution_unit_summary_contexts AS publication_contexts
  ON publication_contexts.summary_id = rust_versions.summary_id
WHERE rust_versions.workspace_id = ",
            $workspace,
            " AND rust_versions.lang = 'rust' AND rust_versions.generation = ",
            $generation,
            " AND rust_versions.unit_key = ",
            $unit,
            " AND rust_versions.topology_id = ",
            $topology,
            " AND rust_versions.profile_digest = ",
            $profile,
            " AND versions.valid_from <= ",
            $revision,
            " AND (versions.valid_until IS NULL OR ",
            $revision,
            " < versions.valid_until)
  AND summaries.publication_state = 'complete' AND summaries.derivation_identity = ",
            $derivation,
            " AND summaries.producer_epoch = ",
            $epoch
        )
    };
}
pub(in crate::analyzer::store) use selected_rust_publication_joins;
#[cfg(any(test, feature = "test-support"))]
#[path = "rust_crate_capture_equality.rs"]
pub mod capture_equality;
#[cfg(any(test, feature = "test-support"))]
#[path = "rust_summary_equality_probes.rs"]
#[doc(hidden)]
pub mod summary_equality_probes;

#[path = "rust_crate_binding_authority.rs"]
mod binding_authority;
#[path = "rust_crate_binding_relation.rs"]
#[doc(hidden)]
pub mod binding_relation;
#[path = "rust_crate_foreign_capture.rs"]
pub(in crate::analyzer::store) mod foreign_capture;
#[path = "rust_crate_impl_chase.rs"]
mod impl_chase;

#[doc(hidden)]
pub const RESTRICTION_INPUTS_SQL: &str = include_str!("rust_crate_visibility_inputs.sql");
#[doc(hidden)]
pub const RESTRICTIONS_SQL: &str = include_str!("rust_crate_visibility_routes.sql");
pub(super) const CONSTRUCTOR_VISIBILITIES_SQL: &str =
    include_str!("rust_crate_constructor_visibility.sql");
pub(super) const RESTRICTION_GAPS_SQL: &str = "INSERT INTO cr_gaps(gap_kind,subject,detail)
 SELECT 'unresolved_visibility', module_path,
 json_object('visibility', visibility, 'reason', 'UnresolvedVisibility')
 FROM cr_restrictions WHERE restricted_module_path IS NULL";

#[doc(hidden)]
pub const DECLARATIONS_SQL: &str = include_str!("rust_crate_export_declarations.sql");
#[doc(hidden)]
pub const SOURCE_DECLARATIONS_SQL: &str = include_str!("rust_crate_source_declarations.sql");
pub(super) const MACRO_ITEMS_SQL: &str = include_str!("rust_crate_macro_items.sql");
/// The active, declarable candidates of `rust_crate_macro_items.sql` become
/// crate rows: one per item, and a tuple or unit struct's value constructor as
/// a second row in the value namespace.
pub(super) const MACRO_ITEM_ROWS_SQL: &str = "INSERT INTO cr_macro_items(module_path, namespace,
  name, visibility, restricted_module_path, blob_id, invocation_occurrence_id, declaration_id,
  module_item)
 SELECT module_path, CASE WHEN declaration_kind IN (6, 10, 11) THEN 'value' ELSE 'type' END,
        name, visibility, restricted_module_path, blob_id, invocation_occurrence_id,
        declaration_id, declaration_kind IN (4, 5)
 FROM cr_macro_item_candidates WHERE declarable = 1 AND activation = 1
 UNION ALL
 SELECT candidate.module_path, 'value', candidate.name, constructor.visibility,
        constructor.restricted_module_path, candidate.blob_id,
        candidate.invocation_occurrence_id, candidate.declaration_id, 0
 FROM cr_macro_item_candidates AS candidate
 CROSS JOIN cr_constructor_visibilities AS constructor
   ON constructor.module_path = candidate.module_path
  AND constructor.blob_id = candidate.blob_id
  AND constructor.declaration_id = candidate.declaration_id
 WHERE candidate.declarable = 1 AND candidate.activation = 1
   AND candidate.declaration_kind = 0 AND candidate.value_constructor = 1
   AND constructor.visibility IS NOT NULL
 ON CONFLICT DO NOTHING";
pub(super) const MACRO_ITEM_COVERAGE_SQL: &str = include_str!("rust_crate_macro_item_coverage.sql");
pub(super) const SELECT_MACRO_ITEMS_SQL: &str = "SELECT module_path, namespace, name, visibility, restricted_module_path, blob_id, invocation_occurrence_id, declaration_id, module_item FROM cr_macro_items ORDER BY module_path, namespace, name, blob_id, declaration_id";
pub(super) const INSERT_MACRO_ITEMS_SQL: &str =
    "INSERT INTO rust_crate_macro_items VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)";
/// A public item a decided macro declares is part of what a dependent sees.
pub(super) const MACRO_ITEM_SURFACE_SQL: &str = "SELECT module_path, namespace, name FROM cr_macro_items WHERE visibility = 'public' ORDER BY 1, 2, 3";
const ROUTE_WALK_SQL: &str = include_str!("rust_crate_route_walk.sql");
fn route_walk(sources: &str, segments: &str, key: &str, output: &str) -> String {
    ROUTE_WALK_SQL
        .replace("{sources}", sources)
        .replace("{segments}", segments)
        .replace("{key}", key)
        .replace("{output}", output)
}
#[doc(hidden)]
pub static ROUTES_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    route_walk(
        "cr_source_imports",
        "source_rust_import_module_segments",
        "import_ordinal",
        "cr_routes",
    )
});
pub(super) static PUBLIC_SURFACE_BINDINGS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        captured_statement_sql(
            foreign_capture::Reader::SurfaceBindings,
            include_str!("rust_crate_captured_surface_bindings_writer.sql"),
        )
    });
const PUBLIC_SURFACE_ALIAS_TEMPLATE: &str =
    include_str!("rust_crate_captured_surface_aliases_writer.sql");
fn public_surface_aliases(
    reader: foreign_capture::Reader,
    frontier: &str,
    output: &str,
    owner_columns: &str,
    name_predicate: &str,
    origin_column: &str,
) -> String {
    captured_statement_sql(
        reader,
        &PUBLIC_SURFACE_ALIAS_TEMPLATE
            .replace(
                "{foreign_join}",
                match reader {
                    foreign_capture::Reader::SurfaceAliases => {
                        "FROM captured_foreign AS routes CROSS JOIN {frontier} AS demand"
                    }
                    foreign_capture::Reader::SurfaceLookupAliases => {
                        "FROM {frontier} AS demand CROSS JOIN captured_foreign AS routes"
                    }
                    _ => unreachable!("alias writer reader"),
                },
            )
            .replace("{frontier}", frontier)
            .replace("{output}", output)
            .replace("{owner_columns}", owner_columns)
            .replace("{name_predicate}", name_predicate)
            .replace("{origin_column}", origin_column),
    )
}
pub(super) static PUBLIC_SURFACE_ALIASES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        public_surface_aliases(
            foreign_capture::Reader::SurfaceAliases,
            "cr_surface_frontier",
            "cr_surface_aliases",
            "",
            "",
            "",
        )
    });
pub(super) static PUBLIC_SURFACE_LOOKUP_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        captured_statement_sql(
            foreign_capture::Reader::SurfaceLookup,
            include_str!("rust_crate_captured_surface_lookup_writer.sql"),
        )
    });
pub(super) static PUBLIC_SURFACE_LOOKUP_ALIASES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        public_surface_aliases(
            foreign_capture::Reader::SurfaceLookupAliases,
            "cr_surface_pending",
            "cr_surface_lookup",
            "demand.owner_crate_key, demand.owner_module_path, demand.owner_namespace, demand.owner_name, ",
            "AND demand.owner_namespace = 'type' AND routes.bound_name = demand.name",
            ", 'reexport'",
        )
    });
pub(super) const PUBLIC_SURFACE_CANDIDATES_SQL: &str =
    include_str!("rust_crate_public_surface_candidates.sql");
pub(super) static PUBLIC_SURFACE_GLOBS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        captured_statement_sql(
            foreign_capture::Reader::SurfaceGlobs,
            include_str!("rust_crate_captured_surface_globs_writer.sql"),
        )
    });
pub(super) const PUBLIC_SURFACE_TERMINALS_SQL: &str =
    include_str!("rust_crate_public_surface_terminals.sql");
pub(super) const PUBLIC_SURFACE_NAMED_REQUESTS_SQL: &str =
    include_str!("rust_crate_public_surface_named_requests.sql");
pub(super) const PUBLIC_SURFACE_PRUNE_TERMINALS_SQL: &str =
    include_str!("rust_crate_public_surface_prune_terminals.sql");
pub(super) const PUBLIC_SURFACE_FACTS_SQL: &str =
    include_str!("rust_crate_public_surface_facts.sql");
pub(super) static PUBLIC_SURFACE_INVENTORIES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        captured_statement_sql(
            foreign_capture::Reader::SurfaceInventories,
            include_str!("rust_crate_captured_surface_inventories_writer.sql"),
        )
    });
pub(super) const PUBLIC_SURFACE_GAPS_SQL: &str = include_str!("rust_crate_public_surface_gaps.sql");
pub(super) const PUBLIC_SURFACE_REACHABILITY_SQL: &str =
    include_str!("rust_crate_public_surface_reachability.sql");
pub(super) const INSERT_PUBLIC_MODULE_REACHABILITY_SQL: &str = "INSERT INTO rust_crate_public_module_reachability(topology_id, target_crate_key, target_module_path) VALUES(?1,?2,?3)";
pub(super) const PUBLIC_SURFACE_SELECT_SQL: &str = "SELECT kind, crate_key, module_path,
    namespace, name, target_crate_key, target_module_path FROM cr_surface_facts
    ORDER BY kind, crate_key, module_path, namespace, name, target_crate_key, target_module_path";

#[doc(hidden)]
pub static IMPL_SOURCES_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    placed_impl_sources_sql(include_str!("rust_crate_trait_impl_sources.sql"))
});
static INHERENT_IMPL_SOURCES_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    placed_impl_sources_sql(include_str!("rust_crate_inherent_impl_sources.sql"))
});

// Both header forms use exactly the same innermost-module placement rule.
fn placed_impl_sources_sql(template: &str) -> String {
    template.replace(
        "{placement}",
        r#"WHERE subject.impl_start_byte >= members.start_byte
  AND subject.impl_end_byte <= members.end_byte
  AND NOT EXISTS(SELECT 1 FROM cr_scopes AS inner_module
      WHERE inner_module.blob_id=members.blob_id
        AND inner_module.scope_ordinal<>members.scope_ordinal
        AND inner_module.start_byte>=members.start_byte
        AND inner_module.end_byte<=members.end_byte
        AND subject.impl_start_byte>=inner_module.start_byte
        AND subject.impl_end_byte<=inner_module.end_byte)"#,
    )
}
pub(super) static IMPL_SUBJECT_ROUTES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        route_walk(
            "cr_impl_sources",
            "cr_impl_subject_segments",
            "relation_key",
            "cr_impl_subject_routes",
        )
    });
pub(super) static IMPL_TRAIT_ROUTES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        route_walk(
            "cr_impl_sources",
            "cr_impl_trait_segments",
            "relation_key",
            "cr_impl_trait_routes",
        )
    });
const IMPL_BINDINGS_SQL: &str = include_str!("rust_crate_trait_impl_bindings.sql");
// A bare name a glob import brings in. Weaker than a named import and than the
// module's own declaration, so it runs after them and fills only what they
// left unbound.
//
// A glob brings in every name the module it reaches can name and the importer
// can see, and that includes the reached module's own `use` bindings, not only
// its items and re-exports. A private `use` is in scope in the module that
// writes it and in every module below it, so `mod tests { use super::*; }`
// names what its parent imported, privately, by a named `use` or by a glob of
// its own. `cr_exports` carries only a module's items and its non-private
// re-exports, so the reached module's private bindings are read here: its
// named imports from `cr_imports`, and its globs by following them in turn.
// Both apply only while the impl's module is the reached module or below it,
// which also bounds the chase: it climbs the impl module's own ancestors and
// the globs they wrote, and `UNION` visits each reached module once.
//
// A glob binds a name only when the globs in scope agree about which
// declaration it names. `use a::*; use b::*;` where both export `Runnable`
// leaves `Runnable` ambiguous, and Rust rejects a use of it; binding one of
// them because it happened to be inserted first would make the relation claim
// an implementation the compiler does not accept. Distinctness is on the
// declaration, not on the (crate, module, name) triple, so a type reached
// through its own module and through a re-export of it is still one candidate.
// The triple the binding keeps is the bare columns of the group, which SQLite
// evaluates against one row of it, so it is always a triple some candidate
// holds; every candidate in an agreeing group names the same declaration, which
// is all the declaration statement reads from it.
#[cfg(any(test, feature = "test-support"))]
// These namespace-specific probes use the complete export key. Keep them on
// the namespace lookup when namespace-independent gap probes add cr_exports_name.
const IMPL_GLOB_BINDINGS_SQL: &str = "INSERT INTO cr_impl_bindings
    SELECT * FROM (
WITH RECURSIVE reach(blob_id, relation_key, module_path, name, crate_key, reached) AS (
      SELECT source.blob_id, source.relation_key, source.module_path, source.{name},
             globs.target_crate_key, globs.target_module_path
      FROM cr_impl_sources AS source
      CROSS JOIN cr_globs AS globs ON globs.module_path=source.module_path
      WHERE source.{segments} = 0
        AND NOT EXISTS(SELECT 1 FROM cr_impl_bindings AS bound
                       WHERE bound.blob_id=source.blob_id AND bound.relation_key=source.relation_key
                         AND bound.module_path=source.module_path AND bound.side='{side}')
      UNION
      SELECT reach.blob_id, reach.relation_key, reach.module_path, reach.name,
             globs.target_crate_key, globs.target_module_path
      FROM reach
      CROSS JOIN cr_globs AS globs ON globs.module_path=reach.reached
      WHERE reach.crate_key=(SELECT crate_key FROM cr_identity)
        AND (reach.module_path=reach.reached
             OR substr(reach.module_path,1,length(reach.reached)+2)=reach.reached || '::')
    ),
    candidates(blob_id, relation_key, module_path, crate_key, export_module_path, export_name,
               declaration_blob_id, declaration_site) AS (
      SELECT reach.blob_id, reach.relation_key, reach.module_path,
             exports.crate_key, exports.module_path, exports.name,
             exports.declaration_blob_id, exports.declaration_site
      FROM reach
      CROSS JOIN cr_exports AS exports INDEXED BY cr_exports_lookup ON exports.crate_key=reach.crate_key
        AND exports.module_path=reach.reached
        AND exports.namespace='type' AND exports.name=reach.name
      UNION
      SELECT reach.blob_id, reach.relation_key, reach.module_path,
             exports.crate_key, exports.module_path, exports.name,
             exports.declaration_blob_id, exports.declaration_site
      FROM reach
      CROSS JOIN cr_imports AS imports ON imports.module_path=reach.reached
        AND imports.namespace='type' AND imports.bound_name=reach.name
      CROSS JOIN cr_exports AS exports INDEXED BY cr_exports_lookup ON exports.crate_key=imports.target_crate_key
        AND exports.module_path=imports.target_module_path
        AND exports.namespace='type' AND exports.name=imports.target_name
      WHERE reach.crate_key=(SELECT crate_key FROM cr_identity)
        AND (reach.module_path=reach.reached
             OR substr(reach.module_path,1,length(reach.reached)+2)=reach.reached || '::')
    )
    SELECT blob_id, relation_key, module_path, '{side}',
           crate_key, export_module_path, export_name
    FROM candidates
    GROUP BY blob_id, relation_key, module_path
    HAVING count(DISTINCT declaration_blob_id || ':' || declaration_site) = 1
) WHERE true ON CONFLICT DO NOTHING";
// A half of an impl header that bound nothing. The detail names which half
// failed, the name it spelled, and the container its route reached, read from
// the derived topology row rather than from the path text.
// Share the request certificate between the diagnostic and relational projection.
// Follow binding dependencies, including prefixes, before inspecting open inputs.
const UNBOUND_IMPL_REASON_SQL: &str = "(WITH RECURSIVE
 request AS (
   SELECT route.* FROM cr_binding_route_sources route
   WHERE route.segments_table='cr_impl_{side}_segments'
     AND route.blob_id=source.blob_id AND route.source_key=source.relation_key
     AND route.module_path=source.module_path
 ),
 own_scope AS (
   SELECT 1 FROM source_rust_impl_items item
   JOIN cr_authority_module_contexts context ON context.blob_id=item.blob_id
     AND context.occurrence_id=item.context_occurrence_id
   WHERE item.blob_id=source.blob_id AND item.declaration_id=source.impl_declaration_id
     AND NOT EXISTS(SELECT 1 FROM request
       JOIN cr_binding_lookups first USING(blob_id,import_ordinal,module_path)
       JOIN source_rust_item_generic_parameters parameter ON parameter.blob_id=item.blob_id
         AND parameter.declaration_id=item.declaration_id AND parameter.name=first.name
       WHERE first.position=0 AND first.namespace='type' AND parameter.syntax_kind='type_parameter'
         AND NOT EXISTS(SELECT 1 FROM cr_binding_absolute_sources absolute
           WHERE absolute.blob_id=request.blob_id AND absolute.import_ordinal=request.import_ordinal
             AND absolute.module_path=request.module_path))
 ),
 reach(node) AS (
   SELECT node.node FROM request
   JOIN cr_binding_lookups lookup USING(blob_id,import_ordinal,module_path)
   JOIN cr_binding_nodes node ON node.owner=lookup.owner
     AND node.namespace=lookup.namespace AND node.name=lookup.name
   UNION
   SELECT edge.target FROM reach JOIN cr_binding_edges edge ON edge.source=reach.node
 ),
 sysroot AS (
   SELECT opened.* FROM cr_binding_open_sources opened
   JOIN cr_binding_lookups first USING(blob_id,import_ordinal,module_path)
   JOIN cr_binding_complete done ON done.owner=first.owner
     AND done.namespace='type' AND done.name=first.name
   WHERE first.position=0 AND first.namespace='type' AND first.name IN ('std','core','alloc')
     AND NOT EXISTS(SELECT 1 FROM cr_binding_targets strong WHERE strong.owner=first.owner
       AND strong.namespace='type' AND strong.name=first.name
       AND strong.origin IN ('declaration','reexport'))
 ),
 blockers AS (
   SELECT blocker.* FROM reach JOIN cr_binding_nodes node USING(node)
   JOIN cr_authority_name_blockers blocker ON blocker.owner=node.owner
     AND blocker.namespace=node.namespace AND blocker.lookup_name=node.name
   WHERE EXISTS(SELECT 1 FROM own_scope)
   UNION ALL
   SELECT node.name,blocker.* FROM reach JOIN cr_binding_nodes node USING(node)
   CROSS JOIN cr_authority_blockers blocker ON blocker.owner=node.owner
     AND blocker.namespace=node.namespace AND blocker.name IN ('',node.name)
   WHERE blocker.inventory_only=0 AND NOT EXISTS(SELECT 1 FROM own_scope)
 ),
 candidates AS (
   SELECT DISTINCT target.target_crate_key,target.target_module_path,target.target_name
   FROM request CROSS JOIN cr_binding_imports imported USING(blob_id,import_ordinal,module_path)
   CROSS JOIN cr_binding_lookups lookup USING(blob_id,import_ordinal,module_path)
   CROSS JOIN cr_binding_targets target ON target.owner=lookup.owner
     AND target.namespace=lookup.namespace AND target.name=lookup.name
   WHERE lookup.position=imported.segments AND lookup.namespace='type'
 ),
 rejected AS (
   -- Rejected module placements never enter cr_members or cr_binding_targets.
   -- Their lookup still encountered definitions; an empty admitted set is not absence.
   SELECT gap.gap_kind FROM request
   JOIN cr_binding_lookups lookup USING(blob_id,import_ordinal,module_path)
   JOIN cr_binding_owners owner ON owner.owner=lookup.owner
   JOIN cr_gaps gap ON gap.subject=owner.module_path || '::' || lookup.name
   WHERE gap.gap_kind IN ('duplicate_placement','unplaced_module','unknown_activation','unresolved_visibility')
 ),
 certified AS (
   SELECT 1 FROM request
   WHERE NOT EXISTS(SELECT 1 FROM blockers blocker)
     AND EXISTS(SELECT 1 FROM cr_binding_import_complete done
       WHERE done.blob_id=request.blob_id AND done.import_ordinal=request.import_ordinal
         AND done.module_path=request.module_path AND done.namespace='type')
 )
 SELECT CASE
 WHEN EXISTS(SELECT 1 FROM rejected) THEN
   CASE WHEN NOT EXISTS(SELECT 1 FROM rejected WHERE gap_kind<>'duplicate_placement')
     AND NOT EXISTS(SELECT 1 FROM blockers WHERE reason<>'duplicate_placement')
     AND EXISTS(SELECT 1 FROM request JOIN cr_binding_import_complete done
       USING(blob_id,import_ordinal,module_path) WHERE done.namespace='type')
   THEN 'ambiguous' ELSE 'unbound_incomplete' END
 WHEN EXISTS(SELECT 1 FROM certified) AND (SELECT count(*) FROM candidates)>1 THEN 'ambiguous'
 WHEN EXISTS(SELECT 1 FROM certified) AND NOT EXISTS(SELECT 1 FROM candidates) THEN 'unbound_external'
 WHEN EXISTS(SELECT 1 FROM request)
   AND NOT EXISTS(SELECT 1 FROM candidates)
   AND (EXISTS(SELECT 1 FROM request JOIN sysroot USING(blob_id,import_ordinal,module_path)
               WHERE sysroot.namespace='type')
        OR EXISTS(SELECT 1 FROM reach JOIN cr_binding_nodes node USING(node)
                  JOIN cr_binding_open_names opened ON opened.owner=node.owner
                    AND opened.namespace=node.namespace AND opened.name=node.name))
   AND NOT EXISTS(SELECT 1 FROM blockers blocker WHERE blocker.evidence_kind<>'import'
     OR NOT EXISTS(SELECT 1 FROM sysroot root WHERE root.blob_id=(
       SELECT path.blob_id FROM cr_authority_source_paths path
       WHERE path.crate_key=blocker.evidence_crate_key AND path.rel_path=blocker.evidence_rel_path)
       AND root.import_ordinal=blocker.evidence_key AND root.module_path=blocker.evidence_module_path
       AND root.namespace=blocker.namespace))
   AND NOT EXISTS(SELECT 1 FROM reach JOIN cr_binding_nodes node USING(node)
     JOIN cr_binding_owners owner ON owner.owner=node.owner
     WHERE (owner.open=1 AND NOT (EXISTS(SELECT 1 FROM own_scope)
       AND EXISTS(SELECT 1 FROM cr_authority_explicit_names own WHERE own.node=node.node))) OR (
       NOT EXISTS(SELECT 1 FROM cr_binding_complete done WHERE done.owner=node.owner
         AND done.namespace=node.namespace AND done.name=node.name)
       AND NOT EXISTS(SELECT 1 FROM cr_binding_open_names opened
         WHERE opened.owner=node.owner AND opened.namespace=node.namespace AND opened.name=node.name
           AND opened.boundary='external_declared_unindexed')
       AND NOT EXISTS(SELECT 1 FROM request JOIN sysroot root USING(blob_id,import_ordinal,module_path)
         JOIN cr_binding_lookups first USING(blob_id,import_ordinal,module_path)
         WHERE first.position=0 AND first.owner=node.owner AND first.name=node.name
           AND node.namespace='type')))
   AND NOT EXISTS(SELECT 1 FROM reach JOIN cr_binding_nodes node USING(node)
     JOIN cr_binding_destinations destination ON destination.owner=node.owner
     JOIN cr_binding_imports imported USING(blob_id,import_ordinal,module_path)
     JOIN cr_binding_open_sources opened USING(blob_id,import_ordinal,module_path)
     WHERE opened.namespace=node.namespace
       AND (imported.is_glob=1 OR imported.bound_name=node.name)
       AND NOT (imported.is_glob=1 AND EXISTS(SELECT 1 FROM own_scope)
         AND EXISTS(SELECT 1 FROM cr_authority_explicit_names own WHERE own.node=node.node))
       AND NOT EXISTS(SELECT 1 FROM sysroot root WHERE root.blob_id=opened.blob_id
         AND root.import_ordinal=opened.import_ordinal AND root.module_path=opened.module_path
         AND root.namespace=opened.namespace))
   AND NOT EXISTS(SELECT 1 FROM reach JOIN cr_binding_nodes node USING(node)
     JOIN cr_binding_open_names opened ON opened.owner=node.owner
       AND opened.namespace=node.namespace AND opened.name=node.name
     WHERE opened.boundary<>'external_declared_unindexed'
       OR NOT EXISTS(SELECT 1 FROM cr_binding_imports imported
         JOIN cr_binding_destinations destination USING(blob_id,import_ordinal,module_path)
         JOIN sysroot root USING(blob_id,import_ordinal,module_path)
         WHERE destination.owner=node.owner AND root.namespace=node.namespace
           AND (imported.is_glob=1 OR imported.bound_name=node.name)))
 THEN 'unbound_external' ELSE 'unbound_incomplete' END)";

const IMPL_GAPS_SQL: &str = "INSERT INTO cr_gaps(gap_kind,subject,detail)
    SELECT 'unresolved_trait_impl', source.module_path || '::' || source.{name},
           json_patch(
             json_object('side', '{side}', 'spelling', source.{name},
                         'impl_site', source.impl_site),
             COALESCE(
               (SELECT json_object('reason', 'bound_without_declaration',
                                   'bound_module_path', binding.target_module_path,
                                   'bound_name', binding.target_name)
                FROM cr_impl_bindings AS binding
                WHERE binding.blob_id=source.blob_id
                  AND binding.relation_key=source.relation_key
                  AND binding.module_path=source.module_path
                  AND binding.side='{side}'),
               json_patch(
                 json_object('reason', {unbound_reason}),
                 COALESCE((SELECT json_patch(
                              json_object('target_module_path', route.target_module_path),
                              COALESCE((SELECT json_object('target_crate', dependency.crate_name)
                                        FROM cr_foreign AS dependency
                                        WHERE dependency.crate_key=route.target_crate_key),
                                       json_object()))
                           FROM {routes} AS route
                           WHERE route.blob_id=source.blob_id
                             AND route.relation_key=source.relation_key
                             AND route.module_path=source.module_path), json_object()))))
    FROM cr_impl_sources AS source
    WHERE source.trait_name IS NOT NULL
      AND NOT EXISTS(SELECT 1 FROM cr_impl_declarations AS declaration
                     WHERE declaration.blob_id=source.blob_id
                       AND declaration.relation_key=source.relation_key
                       AND declaration.module_path=source.module_path
                       AND declaration.side='{side}')";
/// Every `impl Trait for Type` that did not become a `rust_crate_trait_impls`
/// row, spelled from both sides, as rows a query can seek.
///
/// The gap row `IMPL_GAPS_SQL` writes stays: it carries the whole evidence
/// array, including the bound name and target crate, and it is what a
/// diagnostic prints. This projection carries what a question asks by -- the
/// spelling -- so that "is anything spelled `Display` unbound?" is an index
/// seek instead of a scan that parses every gap's JSON.
///
/// Both sides are recorded whenever *either* side fails, which is what makes
/// the reader's question answerable. A trait whose impl resolved on the trait
/// side but not the subject side is still a trait whose implementations
/// cannot be enumerated, and that impl contributes no relation row to say so;
/// recording only the failing side would have spelled the subject and left
/// the trait invisible. `reason` says which of the two this row is.
const UNRESOLVED_IMPL_HALF_SQL: &str = "SELECT '{side}', source.{name}, source.blob_id,
           source.impl_site,
           member.rel_path,
           source.impl_declaration_id,
           CASE
             WHEN declared.declaration_blob_id IS NOT NULL
               THEN 'resolved'
             WHEN EXISTS(SELECT 1 FROM cr_impl_bindings AS binding
                         WHERE binding.blob_id=source.blob_id
                           AND binding.relation_key=source.relation_key
                           AND binding.module_path=source.module_path
                           AND binding.side='{side}')
               THEN 'bound_without_declaration'
             ELSE {unbound_reason}
           END,
           COALESCE(
             (SELECT binding.target_module_path FROM cr_impl_bindings AS binding
              WHERE binding.blob_id=source.blob_id
                AND binding.relation_key=source.relation_key
                AND binding.module_path=source.module_path
                AND binding.side='{side}'),
             (SELECT route.target_module_path FROM {routes} AS route
              WHERE route.blob_id=source.blob_id
                AND route.relation_key=source.relation_key
                AND route.module_path=source.module_path)),
           declared.declaration_blob_id, declared.declaration_site, declared.rel_path,
           source.module_path,
           declared.declaring_unit_key, declared.declaring_module_path, declared.declaring_name
    FROM cr_impl_sources AS source
    CROSS JOIN cr_members AS member
      ON member.module_path=source.module_path AND member.blob_id=source.blob_id
    LEFT JOIN cr_impl_declarations AS declared
      ON declared.blob_id=source.blob_id AND declared.relation_key=source.relation_key
     AND declared.module_path=source.module_path AND declared.side='{side}'
    WHERE source.trait_name IS NOT NULL
      AND (NOT EXISTS(SELECT 1 FROM cr_impl_declarations AS declaration
                     WHERE declaration.blob_id=source.blob_id
                       AND declaration.relation_key=source.relation_key
                       AND declaration.module_path=source.module_path
                       AND declaration.side='subject')
       OR NOT EXISTS(SELECT 1 FROM cr_impl_declarations AS declaration
                     WHERE declaration.blob_id=source.blob_id
                       AND declaration.relation_key=source.relation_key
                       AND declaration.module_path=source.module_path
                       AND declaration.side='trait'))";

/// Both halves, ordered so that one crate derives the same rows every time.
pub(super) static UNRESOLVED_IMPL_SELECT_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            "SELECT DISTINCT * FROM ({} UNION ALL {}) ORDER BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12",
            impl_half(
                UNRESOLVED_IMPL_HALF_SQL,
                "subject",
                "cr_impl_subject_routes"
            ),
            impl_half(UNRESOLVED_IMPL_HALF_SQL, "trait", "cr_impl_trait_routes"),
        )
    });
pub(super) const UNRESOLVED_IMPL_INSERT_SQL: &str = "INSERT INTO rust_crate_unresolved_trait_impls(topology_id,side,spelling,impl_blob_id,impl_site,impl_rel_path,impl_declaration_id,reason,target_module_path,declaration_blob_id,declaration_site,declaration_rel_path,owner_module_path,declaring_crate_key,declaring_module_path,declaring_name,owner_crate_key,declaration_kind,declaration_namespace,declaration_origin) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,CASE WHEN ?14=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?10 END,CASE WHEN ?14=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?11 END,CASE WHEN ?14=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?12 END,?13,?14,?15,?16,(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1),CASE WHEN ?8='resolved' THEN 'declaration' END,CASE WHEN ?8='resolved' THEN 'type' END,CASE WHEN ?8='resolved' THEN 'declaration' END ON CONFLICT(topology_id, owner_module_path, side, spelling, impl_blob_id, impl_site, impl_rel_path, reason) DO NOTHING";

fn impl_half(template: &str, side: &str, routes: &str) -> String {
    template
        .replace("{unbound_reason}", UNBOUND_IMPL_REASON_SQL)
        .replace("{side}", side)
        .replace("{routes}", routes)
        .replace("{name}", &format!("{side}_name"))
        .replace("{segments}", &format!("{side}_segments"))
}
pub(super) static IMPL_SUBJECT_BINDINGS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| impl_half(IMPL_BINDINGS_SQL, "subject", "cr_impl_subject_routes"));
pub(super) static IMPL_TRAIT_BINDINGS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| impl_half(IMPL_BINDINGS_SQL, "trait", "cr_impl_trait_routes"));
#[cfg(any(test, feature = "test-support"))]
pub(super) static IMPL_SUBJECT_GLOB_BINDINGS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        impl_half(IMPL_GLOB_BINDINGS_SQL, "subject", "cr_impl_subject_routes")
    });
#[cfg(any(test, feature = "test-support"))]
pub(super) static IMPL_TRAIT_GLOB_BINDINGS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| impl_half(IMPL_GLOB_BINDINGS_SQL, "trait", "cr_impl_trait_routes"));
pub(super) static IMPL_SUBJECT_GAPS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| impl_half(IMPL_GAPS_SQL, "subject", "cr_impl_subject_routes"));
pub(super) static IMPL_TRAIT_GAPS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| impl_half(IMPL_GAPS_SQL, "trait", "cr_impl_trait_routes"));
pub(super) const IMPL_ROWS_SQL: &str = include_str!("rust_crate_trait_impls.sql");
const INHERENT_IMPL_SELECT_SQL: &str = include_str!("rust_crate_inherent_impls.sql");
const UNRESOLVED_INHERENT_IMPL_SELECT_SQL: &str =
    include_str!("rust_crate_unresolved_inherent_impls.sql");
const INHERENT_IMPL_INSERT_SQL: &str = "INSERT INTO rust_crate_inherent_impls(topology_id, subject_declaration_blob_id, subject_declaration_site, subject_rel_path, impl_blob_id, impl_site, impl_rel_path, impl_declaration_id, subject_unit_key, subject_module_path, subject_kind, subject_namespace, subject_name, subject_origin,owner_crate_key) SELECT ?1,CASE WHEN ?9=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?2 END,CASE WHEN ?9=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?3 END,CASE WHEN ?9=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?4 END,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1)";
const UNRESOLVED_INHERENT_IMPL_INSERT_SQL: &str =
    "INSERT INTO rust_crate_unresolved_inherent_impls VALUES(?1,?2,?3,?4,?5,?6,?7,?8)";
pub(super) const TRAIT_IMPL_SELECT_SQL: &str = "SELECT * FROM cr_trait_impls";
pub(super) const TRAIT_IMPL_INSERT_SQL: &str = "INSERT INTO rust_crate_trait_impls(topology_id,subject_declaration_blob_id,subject_declaration_site,subject_rel_path,trait_declaration_blob_id,trait_declaration_site,trait_rel_path,impl_blob_id,impl_site,impl_rel_path,impl_declaration_id,subject_declaring_crate_key,subject_declaring_module_path,subject_declaring_name,trait_declaring_crate_key,trait_declaring_module_path,trait_declaring_name,owner_crate_key,subject_kind,subject_namespace,subject_origin,trait_kind,trait_namespace,trait_origin) SELECT ?1,CASE WHEN ?12=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?2 END,CASE WHEN ?12=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?3 END,CASE WHEN ?12=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?4 END,CASE WHEN ?15=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?5 END,CASE WHEN ?15=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?6 END,CASE WHEN ?15=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?7 END,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1),'declaration','type','declaration','declaration','type','declaration'";
#[cfg(any(test, feature = "test-support"))]
pub(super) const FIXPOINT_SQL: &str = include_str!("rust_crate_export_fixpoint.sql");
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const EXPORT_SOURCES_SQL: &str = include_str!("rust_crate_export_sources.sql");
#[cfg(any(test, feature = "test-support"))]
const LEGACY_FIXPOINT_SQL: &str = r#"
WITH candidates(module_path, namespace, name, origin, source_visibility,
                source_restricted_module_path, target_crate_key, target_module_path,
                target_visibility, target_restricted_module_path,
                declaration_blob_id, declaration_site,target_form,target_unit_key,endpoint_module_path,target_kind,target_name,target_origin,occurrences) AS (
    SELECT source.module_path, target.namespace,
           CASE WHEN source.is_glob = 1 THEN target.name ELSE source.bound_name END,
           CASE WHEN source.is_glob = 1 THEN 'glob_reexport' ELSE 'reexport' END,
           source.visibility,
           (SELECT restricted_module_path FROM cr_restrictions
            WHERE module_path = source.module_path AND visibility = source.visibility),
           target.crate_key, target.module_path, target.visibility, target.restricted_module_path,
           target.declaration_blob_id, target.declaration_site,target.target_form,target.target_unit_key,target.target_module_path,target.target_kind,target.target_name,target.target_origin,target.occurrences
    FROM cr_module_imports AS source
    JOIN cr_routes AS route ON route.blob_id = source.blob_id AND route.import_ordinal = source.import_ordinal AND route.module_path = source.module_path
    JOIN cr_exports AS target ON target.crate_key = route.target_crate_key
      AND target.module_path = route.target_module_path
      AND (source.is_glob = 1 OR target.name = source.imported_name)
    WHERE (cr_visibility(source.visibility) <> 'restricted' OR EXISTS(
           SELECT 1 FROM cr_restrictions WHERE module_path = source.module_path
             AND visibility = source.visibility AND restricted_module_path IS NOT NULL))
      AND source.visibility <> 'private'
      AND (source.is_glob = 1 OR source.bound_name IS NOT NULL)
      AND (source.is_glob = 0 OR NOT EXISTS(
           SELECT 1 FROM cr_module_imports AS explicit
           WHERE explicit.module_path = source.module_path
             AND explicit.is_glob = 0 AND explicit.bound_name = target.name))
), domains AS (
    -- NULL is the public domain. All other paths are structured module
    -- identities, not source syntax. A restricted path must be resolved.
    SELECT candidate.*,
           CASE cr_visibility(source_visibility)
             WHEN 'public' THEN NULL
             WHEN 'private' THEN module_path
             WHEN 'crate' THEN 'crate'
             ELSE source_restricted_module_path END AS source_domain,
           CASE target_visibility
             WHEN 'public' THEN NULL
             WHEN 'private' THEN target_module_path
             WHEN 'crate' THEN 'crate'
             WHEN 'restricted' THEN target_restricted_module_path END AS target_domain
    FROM candidates AS candidate
), intersections AS (
    SELECT domains.*,
           CASE WHEN source_domain IS NULL THEN target_domain
                WHEN target_domain IS NULL THEN source_domain
                WHEN source_domain = target_domain
                  OR substr(source_domain, 1, length(target_domain) + 2) = target_domain || '::'
                  THEN source_domain
                WHEN substr(target_domain, 1, length(source_domain) + 2) = source_domain || '::'
                  THEN target_domain END AS domain_path
    FROM domains
    WHERE (cr_visibility(source_visibility) <> 'restricted' OR source_domain IS NOT NULL)
      -- A lexical module path alone cannot grant access across crate keys.
      -- Within this crate the importing module must lie in the target domain.
      AND (target_visibility = 'public'
           OR (target_crate_key = ?1 AND target_domain IS NOT NULL
               AND (module_path = target_domain
                    OR substr(module_path, 1, length(target_domain) + 2) = target_domain || '::')))
)
INSERT INTO cr_exports(crate_key, module_path, namespace, name, origin, visibility,
                       restricted_module_path, declaration_blob_id, declaration_site,target_form,target_unit_key,target_module_path,target_kind,target_name,target_origin,occurrences)
SELECT ?1, candidate.module_path, candidate.namespace, candidate.name, candidate.origin,
       CASE WHEN candidate.domain_path IS NULL THEN 'public'
            WHEN candidate.domain_path = 'crate' THEN 'crate'
            WHEN candidate.domain_path = candidate.module_path THEN 'private'
            ELSE 'restricted' END,
       CASE WHEN candidate.domain_path <> 'crate'
                  AND candidate.domain_path <> candidate.module_path
            THEN candidate.domain_path END,
       candidate.declaration_blob_id, candidate.declaration_site,candidate.target_form,candidate.target_unit_key,candidate.endpoint_module_path,candidate.target_kind,candidate.target_name,candidate.target_origin,candidate.occurrences
FROM intersections AS candidate
-- Disjoint domains have no intersection, unlike two public domains.
WHERE (candidate.domain_path IS NOT NULL
       OR (candidate.source_domain IS NULL AND candidate.target_domain IS NULL))
  AND NOT EXISTS (
    SELECT 1 FROM cr_exports AS present
    WHERE present.crate_key = ?1
      AND present.module_path = candidate.module_path
      AND present.namespace = candidate.namespace
      AND present.name = candidate.name
      AND present.origin NOT IN ('glob_reexport', 'reexport')
)
ON CONFLICT DO UPDATE SET
  origin = excluded.origin, visibility = excluded.visibility,
  restricted_module_path = excluded.restricted_module_path,
  declaration_blob_id = excluded.declaration_blob_id,
  declaration_site = excluded.declaration_site
WHERE (cr_exports.origin = 'glob_reexport' AND excluded.origin = 'reexport')
   OR (cr_exports.origin = excluded.origin
           AND cr_exports.origin IN ('glob_reexport', 'reexport')
           AND cr_exports.declaration_blob_id IS excluded.declaration_blob_id
           AND cr_exports.declaration_site IS excluded.declaration_site
           -- Accessible domains are ancestors of this same importing module.
           -- Their union is the broader domain; equal domains add no delta.
           AND ((excluded.visibility = 'public' AND cr_exports.visibility <> 'public')
                OR (excluded.visibility = 'crate' AND cr_exports.visibility IN ('private', 'restricted'))
                OR (excluded.visibility = 'restricted'
                    AND (cr_exports.visibility = 'private'
                         OR (cr_exports.visibility = 'restricted'
                             AND length(excluded.restricted_module_path)
                                 < length(cr_exports.restricted_module_path))))));
"#;

/// A dependency read made before summary publication. Never persisted: a fresh
/// summary needs the witness from this pass, including when topology is reused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) struct TopologyRead {
    pub unit_key: CrateKey,
    pub selected: Option<i64>,
    pub availability: TopologyAvailability,
    pub kind: super::super::unit_summaries::ReadKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(in crate::analyzer::store) enum TopologyAvailability {
    Present,
    Absent,
    Unavailable,
}

pub(in crate::analyzer::store) fn topology_content_key(
    raw_input: &[u8; 32],
    reads: &[TopologyRead],
    witnesses: &[foreign_capture::WitnessEvidence],
) -> TopologyDigest {
    topology_content_key_from_members(
        raw_input,
        reads,
        witnesses
            .iter()
            .map(|witness| (witness.unit_key, witness.reader, witness.digest))
            .collect(),
    )
}

pub(in crate::analyzer::store) fn topology_content_key_from_members(
    raw_input: &[u8; 32],
    reads: &[TopologyRead],
    mut projections: Vec<super::super::rust_frontier_evidence::ReaderMember>,
) -> TopologyDigest {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    // Crate currency certificates also key on the crate derivation identity.
    // The corresponding token prevents a same-revision old certificate from
    // certifying a topology produced before foreign content entered this key.
    let mut hash = CanonicalHasher::new(b"bifrost-rust-topology-content-input:v1");
    hash.field("raw-input", raw_input);
    let mut frontier: Vec<_> = reads.iter().collect();
    frontier.sort_unstable_by_key(|read| read.unit_key);
    assert!(
        frontier
            .windows(2)
            .all(|pair| pair[0].unit_key != pair[1].unit_key)
    );
    hash.sequence("frontier", &frontier, |hash, read| {
        hash.field("unit", &read.unit_key);
        hash.field(
            "kind",
            match read.kind {
                super::super::unit_summaries::ReadKind::ReexportHop => b"reexport_hop",
                super::super::unit_summaries::ReadKind::ModuleHop => b"module_hop",
                super::super::unit_summaries::ReadKind::Endpoint => b"endpoint",
                super::super::unit_summaries::ReadKind::Absence => b"absence",
                super::super::unit_summaries::ReadKind::ClosureBindings => b"closure_bindings",
                super::super::unit_summaries::ReadKind::TraitEndpoint => b"trait_endpoint",
            },
        );
        hash.field(
            "availability",
            match read.availability {
                TopologyAvailability::Present => b"present",
                TopologyAvailability::Absent => b"absent",
                TopologyAvailability::Unavailable => b"unavailable",
            },
        );
        // selected is an attempt-local allocation, never content identity.
    });
    projections.sort_unstable_by_key(|&(unit, reader, _)| (unit, reader));
    assert!(
        projections
            .windows(2)
            .all(|pair| (pair[0].0, pair[0].1) != (pair[1].0, pair[1].1))
    );
    hash.sequence(
        "projections",
        &projections,
        |hash, (unit, reader, digest)| {
            assert!(
                frontier
                    .binary_search_by_key(unit, |read| read.unit_key)
                    .is_ok(),
                "a projection names a frontier unit: {unit:?}"
            );
            hash.field("unit", unit);
            hash.field("reader", reader.as_str().as_bytes());
            hash.field("projection", digest);
        },
    );
    TopologyDigest(hash.finish())
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ForeignVerificationKey {
    role: &'static str,
    writer_changes: Option<(brokk_bifrost_core::attribution::ConnectionTag, u64)>,
    reader: foreign_capture::Reader,
    summary_identity: Option<SummaryDigest>,
    foreign_frontier: Vec<(CrateKey, i64)>,
    selected: Option<i64>,
    availability: TopologyAvailability,
}
impl RetainedBytes for ForeignVerificationKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.foreign_frontier.retained_bytes()
            - std::mem::size_of_val(&self.foreign_frontier)
    }
}
/// Memo value: the capture beside the FULL verification key it answers.
/// The region is keyed by a 64-bit digest of that key (see `memo_id`), so two
/// keys can collide; every hit compares the full key and treats a mismatch as
/// a miss. Nothing is interned: the key lives and dies with its entry.
struct ForeignMemoEntry {
    /// None only for request-only captures that never entered the region.
    scope: Option<ForeignScopeHandle>,
    capture: foreign_capture::KeyCapture,
}
/// One charged scope allocation shared by the entries of a batch. The first
/// entry weighs it for eviction, so reclaim sees it as reclaimable while the
/// charge itself stays live until the last holder drops.
type ForeignScopeHandle = brokk_bifrost_core::retention_budget::SharedAllocation<
    brokk_bifrost_core::retention_budget::Accounted<ForeignVerificationKey>,
>;
/// The charge field, the Arc control block and the shared backing that a
/// charged scope allocates beyond its key.
const SCOPE_ALLOCATION_OVERHEAD_BYTES: usize =
    std::mem::size_of::<AllocationCharge>() + 2 * std::mem::size_of::<usize>() + 64;
impl RetainedBytes for ForeignMemoEntry {
    fn retained_bytes(&self) -> usize {
        // The scope charges itself once; an entry weighs its slot, capture and
        // scope pointer. An uncharged scope weighs usize::MAX: the entry is
        // refused and stays request-only.
        std::mem::size_of::<Self>()
            .saturating_add(
                self.scope
                    .as_ref()
                    .map_or(0, |scope| scope.retained_bytes()),
            )
            .saturating_add(self.capture.retained_bytes())
            - std::mem::size_of_val(&self.capture)
    }
    fn eviction_bytes(&self) -> usize {
        self.retained_bytes()
            .saturating_add(self.scope.as_ref().map_or(0, |scope| {
                scope
                    .eviction_bytes()
                    .saturating_sub(scope.retained_bytes())
            }))
    }
}
/// Stable (fixed-key SipHash) 64-bit digest of a scope, computed once per
/// batch: a frontier-dependent scope holds every selected provider.
fn scope_hash(scope: &ForeignVerificationKey) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    scope.hash(&mut hasher);
    hasher.finish()
}
/// Region key for one lookup under a scope digest.
fn memo_id(scope_hash: u64, lookup: &foreign_capture::LookupKey) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    hasher.write_u64(scope_hash);
    lookup.hash(&mut hasher);
    hasher.finish()
}
#[derive(Clone, Copy)]
struct ForeignVerificationResult {
    digest: CrateKey,
    rows: usize,
    calls: usize,
    memo_hits: usize,
}
impl RetainedBytes for ForeignVerificationResult {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

pub(in crate::analyzer::store) struct ForeignVerificationMemo {
    /// Cumulative `sqlite3_total_changes` deltas from staging keys into
    /// `temp.cr_capture_keys` per connection, excluded from `writer_changes`
    /// so key staging on a read-write connection does not self-invalidate the memo.
    staged_key_changes: std::sync::Mutex<
        brokk_bifrost_core::hash::HashMap<brokk_bifrost_core::attribution::ConnectionTag, u64>,
    >,
    owner: RetentionBudget,
    results: brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache<u64, ForeignMemoEntry>,
}
#[derive(Clone, Copy)]
struct ForeignVerificationContext<'a> {
    consumer: CrateKey,
    selection: &'a TopologyRead,
    summary_identity: Option<SummaryDigest>,
    reads: &'a [TopologyRead],
    cancellation: &'a crate::CancellationToken,
}
impl ForeignVerificationMemo {
    pub(in crate::analyzer::store) fn new(owner: &RetentionBudget) -> Self {
        Self {
            staged_key_changes: Default::default(),
            owner: owner.clone(),
            results: brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache::new(
                owner.region("store.rust-foreign-verification-request", None),
            ),
        }
    }
    fn effective_writer_changes(
        &self,
        conn: &Connection,
        tag: brokk_bifrost_core::attribution::ConnectionTag,
    ) -> u64 {
        let staged = self
            .staged_key_changes
            .lock()
            .expect("staged key changes poisoned")
            .get(&tag)
            .copied()
            .unwrap_or(0);
        conn.total_changes().saturating_sub(staged)
    }
    fn verify(
        &self,
        conn: &Connection,
        record: &super::super::cache_budget::RustForeignWitness,
        reader: foreign_capture::Reader,
        context: ForeignVerificationContext<'_>,
    ) -> Result<(ForeignVerificationResult, bool)> {
        let (captures, mut result, hit) =
            self.acquire_captures(conn, &record.keys, reader, context)?;
        let proof = if reader.uses_consumer_identity() {
            // Only inventories normalize per consumer, which needs owned rows:
            // the copy is charged while normalization holds it.
            let owned: Vec<_> = captures.iter().map(|entry| entry.capture.clone()).collect();
            let _copy = AllocationCharge::acquire_required(&self.owner, owned.retained_bytes());
            foreign_capture::normalize(reader, owned, Some(context.consumer))?
                .pop()
                .expect("one verified unit")
                .digest
        } else {
            // Other projections hash the shared charged rows; only the keys
            // are copied, charged while the evidence holds them.
            let keys: Vec<_> = captures
                .iter()
                .map(|entry| {
                    (
                        entry.capture.key.clone(),
                        foreign_capture::key_digest(reader, &entry.capture),
                    )
                })
                .collect();
            let _copy = AllocationCharge::acquire_required(&self.owner, keys.retained_bytes());
            foreign_capture::evidence(reader, keys)
                .pop()
                .expect("one verified unit")
                .digest
        };
        result.digest = proof;
        Ok((result, hit))
    }
    fn capture(
        &self,
        conn: &Connection,
        keys: &[foreign_capture::LookupKey],
        reader: foreign_capture::Reader,
        context: ForeignVerificationContext<'_>,
    ) -> Result<(
        Vec<foreign_capture::Witness>,
        ForeignVerificationResult,
        bool,
    )> {
        let (captures, mut result, hit) = self.acquire_captures(conn, keys, reader, context)?;
        let actual = foreign_capture::normalize(
            reader,
            captures
                .into_iter()
                .map(|entry| entry.capture.clone())
                .collect(),
            Some(context.consumer),
        )?;
        result.digest = actual[0].digest;
        Ok((actual, result, hit))
    }
    fn acquire_captures(
        &self,
        conn: &Connection,
        keys: &[foreign_capture::LookupKey],
        reader: foreign_capture::Reader,
        context: ForeignVerificationContext<'_>,
    ) -> Result<(
        Vec<brokk_bifrost_core::retention_budget::BudgetedValue<ForeignMemoEntry>>,
        ForeignVerificationResult,
        bool,
    )> {
        let ForeignVerificationContext {
            consumer: _,
            selection,
            summary_identity,
            reads,
            cancellation,
        } = context;
        assert!(keys.iter().all(|key| key.unit_key() == selection.unit_key));
        let tag = brokk_bifrost_core::cache_db::sql_profile::connection_tag(conn);
        let role = brokk_bifrost_core::cache_db::sql_profile::connection_role(conn);
        let writer_changes = (!conn.is_readonly("main")?)
            .then(|| tag.map(|tag| (tag, self.effective_writer_changes(conn, tag))));
        assert!(
            keys.windows(2).all(|pair| pair[0] < pair[1]),
            "acquire per-key flights in canonical order to prevent cross-consumer wait cycles"
        );
        let mut captures: Vec<_> = (0..keys.len()).map(|_| None).collect();
        let mut leaders = Vec::new();
        let mut uncached = Vec::new();
        let mut hits = 0;
        use brokk_bifrost_core::budgeted_value_cache::BudgetedValueAcquisition;
        let mut scope = role.zip(tag).map(|(role, _)| {
            let key = ForeignVerificationKey {
                role,
                writer_changes: writer_changes.flatten(),
                reader,
                summary_identity,
                selected: selection.selected,
                availability: selection.availability,
                foreign_frontier: if reader.unit_local() {
                    Vec::new()
                } else {
                    reads
                        .iter()
                        .filter_map(|read| read.selected.map(|id| (read.unit_key, id)))
                        .collect()
                },
            };
            (scope_hash(&key), key)
        });
        let mut batch_ids = std::collections::HashSet::new();
        // An equal, already charged scope found on a hit: published entries
        // share it instead of allocating another copy of the frontier.
        let mut resident_scope: Option<
            std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<ForeignVerificationKey>>,
        > = None;
        // Flights are acquired in ascending digest order, one total order for
        // every batch, so two batches whose keys collide cannot wait on each
        // other in opposite orders. Without a scope nothing is cached.
        let mut order: Vec<(u64, usize)> = keys
            .iter()
            .enumerate()
            .map(|(ordinal, lookup)| {
                (
                    scope.as_ref().map_or(0, |(hash, _)| memo_id(*hash, lookup)),
                    ordinal,
                )
            })
            .collect();
        if scope.is_some() {
            order.sort_unstable();
        }
        for (id, ordinal) in order {
            let lookup = &keys[ordinal];
            let Some((_, scope)) = scope.as_ref() else {
                uncached.push((ordinal, lookup.clone()));
                continue;
            };
            if !batch_ids.insert(id) {
                // Two distinct keys of this batch share a digest. The first
                // holds the flight until the batch finishes acquiring, so
                // waiting on it here would deadlock: compute this one
                // uncached instead.
                uncached.push((ordinal, lookup.clone()));
                continue;
            }
            match self.results.acquire(&id, cancellation).0 {
                BudgetedValueAcquisition::Cached { value } => {
                    // The full scope is compared once per distinct resident
                    // allocation; later hits on the same allocation are a
                    // pointer check. The lookup key is always compared.
                    let scope_matches = value.scope.as_ref().is_some_and(|held| {
                        resident_scope
                            .as_ref()
                            .is_some_and(|known| std::sync::Arc::ptr_eq(known, held.arc()))
                            || (&***held == scope && {
                                resident_scope.get_or_insert_with(|| held.arc().clone());
                                true
                            })
                    });
                    if scope_matches && value.capture.key == *lookup {
                        captures[ordinal] = Some(value);
                        hits += 1;
                    } else {
                        // A hash collision: the resident entry answers another
                        // key. Recompute without publishing over it.
                        uncached.push((ordinal, lookup.clone()));
                    }
                }
                BudgetedValueAcquisition::Leader { permit } => {
                    leaders.push((ordinal, lookup.clone(), permit))
                }
                BudgetedValueAcquisition::Cancelled => {
                    return Err(StoreError::cancelled("foreign verification wait cancelled"));
                }
                BudgetedValueAcquisition::Rejected => {
                    return Err(StoreError::new(format!(
                        "foreign verification rejected: request key {id}"
                    )));
                }
            }
        }
        let missing: Vec<_> = leaders
            .iter()
            .map(|(_, key, _)| key.clone())
            .chain(uncached.iter().map(|(_, key)| key.clone()))
            .collect();
        let mut rows = 0;
        let mut calls = 0;
        if !missing.is_empty() {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "foreign verification capture cancelled",
                ));
            }
            let changes_before = conn.total_changes();
            let capture_result =
                foreign_capture::capture_raw(conn, reader, &missing, &self.owner, cancellation);
            if let Some(tag) = tag {
                let delta = conn.total_changes().saturating_sub(changes_before);
                if delta > 0 {
                    *self
                        .staged_key_changes
                        .lock()
                        .expect("staged key changes poisoned")
                        .entry(tag)
                        .or_default() += delta;
                }
            }
            let (fresh, decoded_rows) = capture_result?;
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "foreign verification capture cancelled",
                ));
            }
            rows = decoded_rows;
            calls = 1;
            let mut fresh: BTreeMap<_, _> = fresh
                .into_iter()
                .map(|capture| (capture.key.clone(), capture))
                .collect();
            // Charge the scope only now that a miss publishes: a warm batch
            // compares against resident scopes and reserves nothing, so it
            // cannot evict the captures it is about to reuse. One charge is
            // shared by every entry published here.
            let shared = (!leaders.is_empty()).then(|| {
                if let Some(resident) = resident_scope.take() {
                    return resident;
                }
                let (_, key) = scope.take().expect("leaders imply a scope");
                let bytes = key.retained_bytes() + SCOPE_ALLOCATION_OVERHEAD_BYTES;
                std::sync::Arc::new(
                    brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                        &self.owner,
                        key,
                        bytes,
                    ),
                )
            });
            for (ordinal, lookup, permit) in leaders {
                captures[ordinal] = Some(permit.publish_complete(ForeignMemoEntry {
                    scope: shared.clone().map(ForeignScopeHandle::new),
                    capture: fresh.remove(&lookup).expect("capture covers requested key"),
                }));
            }
            for (ordinal, lookup) in uncached {
                captures[ordinal] = Some(
                    brokk_bifrost_core::retention_budget::BudgetedValue::request_only(
                        ForeignMemoEntry {
                            scope: None,
                            capture: fresh
                                .remove(&lookup)
                                .expect("uncached capture covers requested key"),
                        },
                    ),
                );
            }
            assert!(fresh.is_empty());
        }
        let result = ForeignVerificationResult {
            digest: [0; 32],
            rows,
            calls,
            memo_hits: hits,
        };
        crate::profiling::note_with(|| {
            format!(
                "rust_crates.foreign_verification_reader reader={} calls={} rows={} memo_hits={} keys={}",
                reader.as_str(),
                result.calls,
                result.rows,
                result.memo_hits,
                keys.len()
            )
        });
        Ok((
            captures
                .into_iter()
                .map(|capture| capture.expect("all requested captures acquired"))
                .collect(),
            result,
            calls == 0,
        ))
    }
}
impl Drop for ForeignVerificationMemo {
    fn drop(&mut self) {
        self.results.invalidate_all();
    }
}
fn capture_verification(
    conn: &Connection,
    reader: foreign_capture::Reader,
    keys: &[foreign_capture::LookupKey],
    owner: &RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<ForeignVerificationResult> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled(
            "foreign verification capture cancelled",
        ));
    }
    let (actual, decoded_rows) =
        foreign_capture::capture_counted(conn, reader, keys, owner, cancellation)?;
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled(
            "foreign verification capture cancelled",
        ));
    }
    assert_eq!(actual.len(), 1);
    Ok(ForeignVerificationResult {
        digest: actual[0].digest,
        rows: decoded_rows,
        calls: 1,
        memo_hits: 0,
    })
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct ForeignVerificationEvent {
    pub consumer: CrateKey,
    pub consumed: CrateKey,
    pub reader: &'static str,
    pub key_digest: CrateKey,
    pub rows: usize,
    pub calls: usize,
    pub memo_hits: usize,
    pub cache_hit: bool,
    pub skipped_unchanged: bool,
    pub role: Option<&'static str>,
    pub writer_changes: Option<u64>,
    pub selected: Option<i64>,
    pub normalization_identity: Option<CrateKey>,
}
#[cfg(any(test, feature = "test-support"))]
fn note_verification(
    conn: &Connection,
    budget: &super::super::cache_budget::StoreCacheBudget,
    consumer: CrateKey,
    record: &super::super::cache_budget::RustForeignWitness,
    reader: foreign_capture::Reader,
    selection: &TopologyRead,
    result: Option<(ForeignVerificationResult, bool)>,
) {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    let mut hash = CanonicalHasher::new(b"bifrost-rust-verification-counter-key:v1");
    for key in &record.keys {
        hash.field(
            "key",
            &foreign_capture::key_digest(
                reader,
                &foreign_capture::KeyCapture {
                    key: key.clone(),
                    rows: Vec::new(),
                },
            ),
        );
    }
    let consumed = record
        .keys
        .first()
        .expect("retained witness has demanded keys")
        .unit_key();
    budget
        .rust_verification_events
        .lock()
        .unwrap()
        .push(ForeignVerificationEvent {
            consumer,
            consumed,
            reader: reader.as_str(),
            key_digest: hash.finish(),
            rows: result.map_or(0, |(result, hit)| if hit { 0 } else { result.rows }),
            calls: result.map_or(0, |(result, _)| result.calls),
            memo_hits: result.map_or(0, |(result, _)| result.memo_hits),
            cache_hit: result.is_some_and(|(_, hit)| hit),
            skipped_unchanged: result.is_none(),
            role: brokk_bifrost_core::cache_db::sql_profile::connection_role(conn),
            writer_changes: (!conn.is_readonly("main").expect("registered main database")).then(
                || match (
                    budget.rust_verification.as_deref(),
                    brokk_bifrost_core::cache_db::sql_profile::connection_tag(conn),
                ) {
                    (Some(memo), Some(tag)) => memo.effective_writer_changes(conn, tag),
                    _ => conn.total_changes(),
                },
            ),
            selected: selection.selected,
            normalization_identity: reader.uses_consumer_identity().then_some(consumer),
        });
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_foreign_verification_events_for_test(
    store: &super::super::AnalyzerStore,
) -> Vec<ForeignVerificationEvent> {
    std::mem::take(&mut *store.cache_budget.rust_verification_events.lock().unwrap())
}

// These domains are deliberately distinct: a summary publication is not its
// owning topology content key. SQL adapters preserve the existing scalar BLOB
// encoding, while Rust comparisons require the same domain on both sides.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(in crate::analyzer::store) struct SummaryDigest(pub(in crate::analyzer::store) [u8; 32]);
impl SummaryDigest {
    pub(in crate::analyzer::store) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub(in crate::analyzer::store) fn as_slice(&self) -> &[u8] {
        &self.0
    }
}
impl RetainedBytes for SummaryDigest {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}
impl rusqlite::types::FromSql for SummaryDigest {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        <[u8; 32] as rusqlite::types::FromSql>::column_result(value).map(Self)
    }
}
impl rusqlite::types::ToSql for SummaryDigest {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        Ok(rusqlite::types::ToSqlOutput::Borrowed(
            rusqlite::types::ValueRef::Blob(self.as_bytes()),
        ))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(in crate::analyzer::store) struct TopologyDigest(pub(in crate::analyzer::store) [u8; 32]);
impl TopologyDigest {
    pub(in crate::analyzer::store) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub(in crate::analyzer::store) fn as_slice(&self) -> &[u8] {
        &self.0
    }
}
impl RetainedBytes for TopologyDigest {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}
impl rusqlite::types::FromSql for TopologyDigest {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        <[u8; 32] as rusqlite::types::FromSql>::column_result(value).map(Self)
    }
}
impl rusqlite::types::ToSql for TopologyDigest {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        Ok(rusqlite::types::ToSqlOutput::Borrowed(
            rusqlite::types::ValueRef::Blob(self.as_bytes()),
        ))
    }
}

#[derive(Clone, Copy, Debug)]
pub(in crate::analyzer::store) struct SummaryPublication {
    pub(in crate::analyzer::store) summary_id: i64,
    pub(in crate::analyzer::store) digest: SummaryDigest,
    pub(in crate::analyzer::store) context_publication: TopologyDigest,
    /// The digest of the topology the scheduler selected for this publication.
    pub(in crate::analyzer::store) selected_topology: TopologyDigest,
}
impl RetainedBytes for SummaryPublication {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}
pub(in crate::analyzer::store) struct SelectedSummaryPublications {
    rows: BTreeMap<i64, SummaryPublication>,
    _charge: AllocationCharge,
}
impl std::ops::Deref for SelectedSummaryPublications {
    type Target = BTreeMap<i64, SummaryPublication>;
    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

/// The rows macro also renders the integrity of a selected publication,
/// independent of input currentness: the crosswalk and the generic version row
/// name the same summary, and the header is the Rust crate unit it is selected
/// for. Derivation, request readers and the scheduler all render this one
/// predicate (`@integrity`); B4 folds it into its availability projection.
macro_rules! selected_publication_rows_sql {
    (@integrity $crosswalk:literal, $version:literal, $header:literal, $unit_key:literal) => {
        concat!($crosswalk, ".summary_id = ", $version, ".summary_id AND ", $header, ".unit_key = ", $unit_key,
            " AND ", $header, ".lang = 'rust' AND ", $header, ".unit_kind = 'rust_crate'")
    };
    () => { selected_publication_rows_sql!("temp.cr_foreign") };
    ($selection:literal) => { concat!("SELECT selected.crate_key, rust_versions.summary_id
FROM ", $selection, " AS selected
JOIN main.rust_resolution_unit_summary_versions AS rust_versions
  ON rust_versions.workspace_id = ?1 AND rust_versions.lang = 'rust' AND rust_versions.generation = ?2
 AND rust_versions.unit_key = selected.crate_key AND rust_versions.topology_id = selected.topology_id
JOIN main.resolution_unit_summary_versions AS versions
  ON versions.workspace_id = rust_versions.workspace_id AND versions.lang = rust_versions.lang
 AND versions.generation = rust_versions.generation AND versions.unit_key = rust_versions.unit_key
 AND versions.profile_digest = rust_versions.profile_digest AND versions.valid_from = rust_versions.valid_from
JOIN main.resolution_unit_summaries AS summaries ON summaries.summary_id = rust_versions.summary_id
WHERE ", crate::analyzer::store::rust_crates::derivation::selected_publication_rows_sql!(@integrity "rust_versions", "versions", "summaries", "selected.crate_key"), "
  AND versions.valid_from <= ?3 AND (versions.valid_until IS NULL OR ?3 < versions.valid_until)
  AND summaries.publication_state = 'complete' AND summaries.derivation_identity = ?4
  AND summaries.producer_epoch = (SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang = 'rust')") };
}
pub(in crate::analyzer::store) use selected_publication_rows_sql;

pub(in crate::analyzer::store) const SELECTED_SUMMARY_IDENTITIES_SQL: &str = concat!(
    "WITH cr_foreign(crate_key,topology_id) AS MATERIALIZED (
       SELECT unhex(value->>0),value->>1 FROM json_each(?5)
     ), selected AS (",
    selected_publication_rows_sql!("cr_foreign"),
    ")
     SELECT cr_foreign.topology_id,candidate.summary_id,candidate.summary_digest,context.digest,
       (SELECT topology_digest FROM main.rust_crate_topologies WHERE topology_id=cr_foreign.topology_id)
     FROM selected JOIN cr_foreign USING(crate_key)
     JOIN main.resolution_unit_summaries candidate ON candidate.summary_id=selected.summary_id
     JOIN main.resolution_unit_summary_reads context ON context.summary_id=candidate.summary_id
       AND context.kind='context_publication'
     WHERE (SELECT count(*) FROM main.resolution_unit_summary_reads recorded
       WHERE recorded.summary_id=candidate.summary_id AND recorded.kind='context_publication')=1
       AND candidate.unit_key=selected.crate_key AND candidate.lang='rust'
       AND candidate.unit_kind='rust_crate' AND ",
    super::super::unit_summaries::summary_intact!()
);

pub(in crate::analyzer::store) fn selected_summary_publications(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    selections: impl IntoIterator<Item = (CrateKey, i64)>,
    owner: &RetentionBudget,
) -> Result<SelectedSummaryPublications> {
    let selections = selections
        .into_iter()
        .map(|(unit, id)| {
            (
                brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&unit),
                id,
            )
        })
        .collect::<Vec<_>>();
    let _selections_charge = AllocationCharge::acquire_required(owner, selections.retained_bytes());
    let encoded = serde_json::to_string(&selections).expect("publication selections serialize");
    let _encoded_charge = AllocationCharge::acquire_required(
        owner,
        brokk_bifrost_core::allocation_size::allocation_size(encoded.capacity()),
    );
    let rows: BTreeMap<i64, SummaryPublication> = conn
        .prepare_cached(SELECTED_SUMMARY_IDENTITIES_SQL)?
        .query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                super::super::rust_unit_summaries::rust_unit_summary_derivation_identity(),
                encoded
            ],
            |row| {
                Ok((
                    row.get(0)?,
                    SummaryPublication {
                        summary_id: row.get(1)?,
                        digest: row.get(2)?,
                        context_publication: row.get(3)?,
                        selected_topology: row.get(4)?,
                    },
                ))
            },
        )?
        .collect::<rusqlite::Result<_>>()?;
    let mut census = crate::analyzer::store::cache_budget::RetainedHeap::allocated();
    census.btree_map(&rows);
    let charge = AllocationCharge::acquire_required(owner, census.total());
    Ok(SelectedSummaryPublications {
        rows,
        _charge: charge,
    })
}

fn summary_identities(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    reads: &[TopologyRead],
    owner: &RetentionBudget,
) -> Result<Vec<(CrateKey, Option<SummaryDigest>)>> {
    let selected = selected_summary_publications(
        conn,
        snapshot,
        reads
            .iter()
            .filter_map(|read| read.selected.map(|id| (read.unit_key, id))),
        owner,
    )?;
    let mut identities = reads
        .iter()
        .map(|read| {
            (
                read.unit_key,
                read.selected
                    .and_then(|id| selected.get(&id).map(|p| p.digest)),
            )
        })
        .collect::<Vec<_>>();
    identities.sort_unstable_by_key(|(unit, _)| *unit);
    Ok(identities)
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::store) struct SelectedFrontier {
    pub(in crate::analyzer::store) unit_key: CrateKey,
    pub(in crate::analyzer::store) content_key: TopologyDigest,
}

pub(in crate::analyzer::store) struct VerifiedFrontier {
    pub(in crate::analyzer::store) publication_context: Option<CrateKey>,
    pub(in crate::analyzer::store) content_key: TopologyDigest,
    pub(in crate::analyzer::store) reads: Vec<TopologyRead>,
}
/// Verification may invalidate cached evidence, but never records consumption.
/// The caller replays the resulting attempt-local reads through ForeignReader
/// at the summary barrier, where selected IDs and availability are checked again.
/// The current contents of this verification connection's exclusively owned
#[cfg(test)]
pub(in crate::analyzer::store) const CLEAR_VERIFICATION_SQL: &str = "CREATE TEMP TABLE IF NOT EXISTS cr_identity(crate_key BLOB PRIMARY KEY) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_foreign(crate_key BLOB PRIMARY KEY,topology_id INTEGER NOT NULL,crate_name TEXT NOT NULL) WITHOUT ROWID,STRICT;
DELETE FROM temp.cr_identity; DELETE FROM temp.cr_foreign;";

/// TEMP input slot. This is a traversal cursor, not a read-result cache. Unit-
/// local readers use only their bound demanded units, so consecutive owners
/// with the same demand selection share one staging statement. A new reader
/// without that audit uses the complete per-owner frontier below instead.
struct StagedForeignSelection {
    rows: Vec<(CrateKey, i64, Option<i64>)>,
    _charge: AllocationCharge,
}
pub(in crate::analyzer::store) struct ForeignVerificationStaging {
    owner: RetentionBudget,
    connection: brokk_bifrost_core::attribution::ConnectionTag,
    selected: Option<StagedForeignSelection>,
    /// Whether a selected unit of `selected` has no publication; see
    /// [`resolve_selected_publications`].
    unpublished: bool,
}
impl ForeignVerificationStaging {
    pub(in crate::analyzer::store) fn new(conn: &Connection, owner: &RetentionBudget) -> Self {
        Self {
            owner: owner.clone(),
            connection: brokk_bifrost_core::cache_db::sql_profile::connection_tag(conn)
                .expect("verification read connection is registered"),
            selected: None,
            unpublished: false,
        }
    }
    fn select(
        &mut self,
        conn: &Connection,
        reads: &[TopologyRead],
        units: &BTreeSet<CrateKey>,
        publications: &BTreeMap<i64, SummaryPublication>,
    ) -> Result<()> {
        assert_eq!(
            Some(self.connection),
            brokk_bifrost_core::cache_db::sql_profile::connection_tag(conn)
        );
        let selected = reads
            .iter()
            .filter(|read| units.contains(&read.unit_key))
            .filter_map(|read| {
                read.selected.map(|id| {
                    (
                        read.unit_key,
                        id,
                        publications.get(&id).map(|p| p.summary_id),
                    )
                })
            })
            .collect::<Vec<_>>();
        if self
            .selected
            .as_ref()
            .is_some_and(|previous| previous.rows == selected)
        {
            return Ok(());
        }
        let charge = AllocationCharge::acquire_required(&self.owner, selected.retained_bytes());
        if self.selected.is_none() {
            conn.execute_batch(concat!("CREATE TEMP TABLE IF NOT EXISTS cr_foreign(crate_key BLOB PRIMARY KEY,
                topology_id INTEGER NOT NULL,crate_name TEXT NOT NULL) WITHOUT ROWID,STRICT;
                CREATE TEMP TABLE IF NOT EXISTS cr_identity(crate_key BLOB PRIMARY KEY) WITHOUT ROWID;",
                foreign_summary_schema!()))?;
        }
        let rows = selected
            .iter()
            .map(|(unit, id, summary)| {
                (
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(unit),
                    *id,
                    *summary,
                )
            })
            .collect::<Vec<_>>();
        let _rows_charge = AllocationCharge::acquire_required(&self.owner, rows.retained_bytes());
        let encoded = serde_json::to_string(&rows).expect("verification selections serialize");
        let _encoded_charge = AllocationCharge::acquire_required(
            &self.owner,
            brokk_bifrost_core::allocation_size::allocation_size(encoded.capacity()),
        );
        conn.prepare_cached("DELETE FROM temp.cr_foreign")?
            .execute([])?;
        conn.prepare_cached(
            "INSERT INTO temp.cr_foreign SELECT unhex(value->>0),value->>1,'' FROM json_each(?1)",
        )?
        .execute([&encoded])?;
        conn.prepare_cached("DELETE FROM temp.cr_foreign_summary")?
            .execute([])?;
        conn.prepare_cached(
            "INSERT INTO temp.cr_foreign_summary SELECT unhex(value->>0),value->>2
            FROM json_each(?1) WHERE value->>2 IS NOT NULL",
        )?
        .execute([&encoded])?;
        self.unpublished = selected.iter().any(|(_, _, summary)| summary.is_none());
        self.selected = Some(StagedForeignSelection {
            rows: selected,
            _charge: charge,
        });
        Ok(())
    }
}

pub(in crate::analyzer::store) struct FrontierSelection<'a> {
    pub(in crate::analyzer::store) identities: Option<&'a BTreeMap<i64, SummaryPublication>>,
    pub(in crate::analyzer::store) changes: Option<&'a foreign_capture::SummaryChangeMemo>,
    pub(in crate::analyzer::store) staging: Option<&'a mut ForeignVerificationStaging>,
    pub(in crate::analyzer::store) publications_verified: bool,
    pub(in crate::analyzer::store) read: &'a mut dyn FnMut(CrateKey) -> Result<TopologyRead>,
}
/// Why verifying one acquired frontier refused. The reason is produced by the
/// verification that ran; nothing re-acquires evidence to explain a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::analyzer::store) enum FrontierRefusal {
    RawInputMoved,
    AvailabilityMoved {
        unit: CrateKey,
    },
    /// A selected, present provider has no exact complete summary.
    SelectedPublicationMissing {
        unit: CrateKey,
    },
    /// A staged or resolved selection left a selected unit without a publication.
    SelectionUnpublished,
    ContentKeyMoved,
    ProviderContentChanged {
        unit: CrateKey,
        reader: foreign_capture::Reader,
    },
    /// An unchanged provider digest is selected from a topology other than the
    /// one its summary read, so the obligations the proof saw are unknown.
    ProviderTopologyMoved {
        unit: CrateKey,
    },
}

/// The one outcome of acquiring and verifying a consumer's retained frontier.
/// A missing frontier proves nothing, so even with a proven-current input it
/// never admits a consumer; a failed one reports why it failed.
pub(in crate::analyzer::store) enum RetainedFrontier {
    Missing,
    AcquiredFailed(FrontierRefusal),
    Verified(VerifiedFrontier),
}
impl RetainedFrontier {
    pub(in crate::analyzer::store) fn verified(self) -> Option<VerifiedFrontier> {
        match self {
            Self::Verified(verified) => Some(verified),
            Self::Missing | Self::AcquiredFailed(_) => None,
        }
    }
}

pub(in crate::analyzer::store) fn verify_retained_frontier(
    conn: &Connection,
    budget: &super::super::cache_budget::StoreCacheBudget,
    snapshot: &WorkspaceSnapshotId,
    selected: SelectedFrontier,
    raw_input: Option<&CrateKey>,
    cancellation: &crate::CancellationToken,
    mut select: impl FnMut(CrateKey) -> Result<TopologyRead>,
) -> Result<Option<VerifiedFrontier>> {
    Ok(verify_retained_frontier_at(
        conn,
        budget,
        snapshot,
        selected,
        raw_input,
        cancellation,
        FrontierSelection {
            identities: None,
            changes: None,
            staging: None,
            publications_verified: false,
            read: &mut select,
        },
    )?
    .verified())
}

pub(in crate::analyzer::store) fn verify_retained_frontier_at(
    conn: &Connection,
    budget: &super::super::cache_budget::StoreCacheBudget,
    snapshot: &WorkspaceSnapshotId,
    selected: SelectedFrontier,
    raw_input: Option<&CrateKey>,
    cancellation: &crate::CancellationToken,
    selection: FrontierSelection<'_>,
) -> Result<RetainedFrontier> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled(
            "foreign frontier verification cancelled",
        ));
    }
    let pin = conn
        .is_autocommit()
        .then(|| {
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Deferred)
        })
        .transpose()?;
    let Some(acquired) = super::super::rust_frontier_evidence::acquire(
        conn,
        budget,
        snapshot,
        selected,
        raw_input,
        cancellation,
    )?
    else {
        return Ok(RetainedFrontier::Missing);
    };
    let verified = match verify_acquired_frontier_at(
        conn,
        budget,
        snapshot,
        &acquired,
        raw_input,
        cancellation,
        selection,
    )? {
        Ok(verified) => RetainedFrontier::Verified(verified),
        Err(refusal) => RetainedFrontier::AcquiredFailed(refusal),
    };
    if let Some(pin) = pin {
        pin.commit()?;
    }
    Ok(verified)
}

pub(in crate::analyzer::store) fn verify_acquired_frontier_at(
    conn: &Connection,
    budget: &super::super::cache_budget::StoreCacheBudget,
    snapshot: &WorkspaceSnapshotId,
    acquired: &super::super::rust_frontier_evidence::FrontierCandidate,
    raw_input: Option<&CrateKey>,
    cancellation: &crate::CancellationToken,
    mut selection: FrontierSelection<'_>,
) -> Result<std::result::Result<VerifiedFrontier, FrontierRefusal>> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled(
            "foreign frontier verification cancelled",
        ));
    }
    use super::super::rust_frontier_evidence::FrontierCandidate;
    let consumer = acquired.consumer();
    let frontier = acquired.metadata();
    if raw_input.is_some_and(|raw| raw != &frontier.raw_input) {
        return Ok(Err(FrontierRefusal::RawInputMoved));
    }
    let mut reads = Vec::with_capacity(frontier.availability.len());
    for &(unit, availability, kind) in frontier.availability {
        let read = (selection.read)(unit)?;
        assert_eq!(read.unit_key, unit);
        if read.availability != availability || read.kind != kind {
            return Ok(Err(FrontierRefusal::AvailabilityMoved { unit }));
        }
        reads.push(read);
    }
    reads.sort_unstable_by_key(|read| read.unit_key);
    let owned_publications = if selection.identities.is_none() {
        Some(selected_summary_publications(
            conn,
            snapshot,
            reads
                .iter()
                .filter_map(|read| read.selected.map(|id| (read.unit_key, id))),
            &budget.owner,
        )?)
    } else {
        None
    };
    let publications = selection
        .identities
        .or(owned_publications.as_deref())
        .expect("one current-publication selection per verification");
    let mut identities = reads
        .iter()
        .map(|read| {
            (
                read.unit_key,
                read.selected
                    .and_then(|id| publications.get(&id).map(|publication| publication.digest)),
            )
        })
        .collect::<Vec<_>>();
    identities.sort_unstable_by_key(|(unit, _)| *unit);
    // A selected topology without its exact complete summary is unavailable,
    // not an absent publication with an unchanged identity.
    if let Some((_, (unit, _))) = reads
        .iter()
        .zip(&identities)
        .find(|(read, (unit, digest))| {
            debug_assert_eq!(read.unit_key, *unit);
            read.availability == TopologyAvailability::Present
                && read.selected.is_some()
                && digest.is_none()
        })
    {
        return Ok(Err(FrontierRefusal::SelectedPublicationMissing {
            unit: *unit,
        }));
    }
    // Provider metadata is looked up per member and per replayed reader, so it
    // is keyed once here instead of scanned for each of them.
    let read_index: HashMap<CrateKey, usize> = reads
        .iter()
        .enumerate()
        .map(|(index, read)| (read.unit_key, index))
        .collect();
    let identity_of = |identities: &[(CrateKey, Option<SummaryDigest>)], unit: CrateKey| {
        identities
            .binary_search_by_key(&unit, |(key, _)| *key)
            .map(|index| identities[index].1)
    };
    let previous: BTreeMap<_, _> = frontier.identities.iter().copied().collect();
    let changed: BTreeSet<_> = identities
        .iter()
        .filter_map(|(unit, identity)| (previous.get(unit) != Some(identity)).then_some(*unit))
        .collect();
    // Before carrying an unchanged provider identity forward, verify that the
    // selected topology matches the context recorded by its publication.
    if let Some(read) = reads.iter().find(|read| {
        !changed.contains(&read.unit_key)
            && read
                .selected
                .and_then(|id| publications.get(&id))
                .is_some_and(|p| p.selected_topology != p.context_publication)
    }) {
        return Ok(Err(FrontierRefusal::ProviderTopologyMoved {
            unit: read.unit_key,
        }));
    }
    // These per-provider indexes stay live through replay, while reader
    // captures are admitted against the same owner, so they are charged for
    // that long. A B-tree entry is charged with one link, as btree_map_slot_bytes.
    let _replay_index_charge = AllocationCharge::acquire_required(
        &budget.owner,
        brokk_bifrost_core::hash::allocated_table_slot_bytes::<(CrateKey, usize)>(
            read_index.capacity(),
        ) + brokk_bifrost_core::hash::btree_map_slot_bytes(&previous)
            + changed.len() * (std::mem::size_of::<CrateKey>() + std::mem::size_of::<usize>()),
    );
    let scoped;
    let (evidence, scoped) = match acquired {
        FrontierCandidate::Hot(hot) => (Some(&*hot.evidence), None),
        FrontierCandidate::Durable(durable) => {
            scoped = durable.load_evidence(conn, budget, &changed, cancellation)?;
            (scoped.as_ref().map(|scope| &scope.arena), scoped.as_ref())
        }
    };
    let mut records = Vec::new();
    for &(unit, reader, expected) in frontier.members {
        if !changed.contains(&unit) {
            #[cfg(any(test, feature = "test-support"))]
            if let FrontierCandidate::Hot(hot) = acquired {
                note_verification(
                    conn,
                    budget,
                    consumer,
                    &hot.evidence
                        .witness(unit, reader, &expected, None)
                        .expect("digest-bound member"),
                    reader,
                    &reads[*read_index.get(&unit).expect("recorded unit")],
                    None,
                );
            }
            continue;
        }
        let evidence = evidence.expect("changed reader has validated evidence");
        let diff = if let (Some(changes), Some(old), Some(new)) = (
            selection.changes,
            previous.get(&unit).copied().flatten(),
            identity_of(&identities, unit).ok().flatten(),
        ) {
            if old != new {
                changes.acquire(conn, old, new)?
            } else {
                None
            }
        } else {
            None
        };
        let diff = diff.as_deref().and_then(Option::as_ref);
        if let Some(diff) = diff {
            let disjoint = if let Some(scope) = scoped {
                let sql = scope.sql_disjoint(conn, budget, (unit, reader, expected), diff)?;
                #[cfg(any(test, feature = "test-support"))]
                assert_eq!(
                    sql,
                    evidence.disjoint(unit, reader, &expected, diff),
                    "SQL/Rust footprint verdict: consumer={consumer:?}, unit={unit:?}, reader={reader:?}"
                );
                sql
            } else {
                evidence.disjoint(unit, reader, &expected, diff)
            };
            if disjoint {
                continue;
            }
        }
        let Some(selected_record) = evidence.witness(unit, reader, &expected, diff) else {
            continue;
        };
        crate::profiling::note_with(|| {
            format!(
                "rust_crates.footprint_intersection consumer={} unit={} reader={} keys={:?}",
                brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&consumer),
                brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&unit),
                reader.as_str(),
                selected_record.keys
            )
        });
        let charge = AllocationCharge::acquire_required(
            &budget.owner,
            selected_record.retained_bytes() - std::mem::size_of_val(&selected_record),
        );
        records.push((reader, selected_record, charge));
    }
    let _records_charge = AllocationCharge::acquire_required(
        &budget.owner,
        brokk_bifrost_core::allocation_size::allocation_size(
            records.capacity()
                * std::mem::size_of::<(
                    foreign_capture::Reader,
                    super::super::cache_budget::RustForeignWitness,
                    AllocationCharge,
                )>(),
        ),
    );
    if records.is_empty() {
        if !selection.publications_verified
            && !all_selected_publications_exist(conn, snapshot, &reads, None)?
        {
            return Ok(Err(FrontierRefusal::SelectionUnpublished));
        }
        acquired.advance_identities(budget, snapshot, identities);
        #[cfg(any(test, feature = "test-support"))]
        budget.rust_frontier_counts[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return Ok(Ok(VerifiedFrontier {
            content_key: frontier.content_key,
            publication_context: frontier.publication_context,
            reads,
        }));
    }
    if let Some(staging) = selection.staging.as_deref_mut()
        && budget.rust_verification.is_some()
        && records.iter().all(|(reader, _, _)| reader.unit_local())
    {
        let units = records
            .iter()
            .map(|(_, record, _)| record.keys[0].unit_key())
            .collect();
        staging.select(conn, &reads, &units, publications)?;
        if staging.unpublished {
            // A selected unit has no publication to read: nothing can be proven.
            return Ok(Err(FrontierRefusal::SelectionUnpublished));
        }
        if !selection.publications_verified
            && !all_selected_publications_exist(conn, snapshot, &reads, Some(&units))?
        {
            return Ok(Err(FrontierRefusal::SelectionUnpublished));
        }
    } else {
        if let Some(staging) = selection.staging.as_deref_mut() {
            staging.selected = None;
        }
        conn.execute_batch(concat!(
            "CREATE TEMP TABLE IF NOT EXISTS cr_foreign(crate_key BLOB PRIMARY KEY,
        topology_id INTEGER NOT NULL, crate_name TEXT NOT NULL) WITHOUT ROWID, STRICT;
        DELETE FROM temp.cr_foreign;
        CREATE TEMP TABLE IF NOT EXISTS cr_identity(crate_key BLOB PRIMARY KEY) WITHOUT ROWID;
        DELETE FROM temp.cr_identity;",
            foreign_summary_schema!()
        ))?;
        conn.prepare_cached("INSERT INTO cr_identity VALUES(?1)")?
            .execute([consumer.as_slice()])?;

        let mut selected = 0;
        for read in reads.iter().filter(|read| read.selected.is_some()) {
            insert_foreign_unit(conn, read)?;
            selected += 1;
        }
        if !resolve_selected_publications(conn, snapshot, selected)?.is_empty() {
            return Ok(Err(FrontierRefusal::SelectionUnpublished));
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    let _guard = topology_read_guard(conn)?;
    for (reader, record, _charge) in records {
        let unit = record
            .keys
            .first()
            .expect("retained witness has keys")
            .unit_key();
        let selection = &reads[*read_index
            .get(&unit)
            .expect("recorded reader has an admitted unit")];
        let (actual, hit) = match &budget.rust_verification {
            Some(memo) => memo.verify(
                conn,
                &record,
                reader,
                ForeignVerificationContext {
                    consumer,
                    selection,
                    summary_identity: identity_of(&identities, unit).expect("recorded identity"),
                    reads: &reads,
                    cancellation,
                },
            )?,
            None => (
                capture_verification(conn, reader, &record.keys, &budget.owner, cancellation)?,
                false,
            ),
        };
        #[cfg(any(test, feature = "test-support"))]
        note_verification(
            conn,
            budget,
            consumer,
            &record,
            reader,
            selection,
            Some((actual, hit)),
        );
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = hit;
        if actual.digest != record.digest {
            crate::profiling::note_with(|| {
                format!(
                    "rust_crates.foreign_content_changed consumer={} unit={} reader={} old={} new={} keys={:?}",
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&consumer),
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&unit),
                    reader.as_str(),
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&record.digest),
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&actual.digest),
                    record.keys,
                )
            });
            return Ok(Err(FrontierRefusal::ProviderContentChanged {
                unit,
                reader,
            }));
        }
    }
    acquired.advance_identities(budget, snapshot, identities);
    #[cfg(any(test, feature = "test-support"))]
    budget.rust_frontier_counts[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(Ok(VerifiedFrontier {
        content_key: frontier.content_key,
        publication_context: frontier.publication_context,
        reads,
    }))
}

/// Admit `key` as a foreign read. `scheduled` is the pass's scheduled Cargo
/// targets: a unit in it without a live selection is Unavailable, any other
/// unit without one is Absent.
pub(super) fn admit_foreign_unit(
    conn: &Connection,
    scheduled: &HashSet<CrateKey>,
    key: CrateKey,
) -> Result<TopologyRead> {
    let selected = conn
        .prepare_cached("SELECT topology_id FROM temp.rust_schedule_live WHERE crate_key=?1")?
        .query_row([key.as_slice()], |row| row.get::<_, i64>(0))
        .optional()?;
    let availability = if selected.is_some() {
        TopologyAvailability::Present
    } else if scheduled.contains(&key) {
        TopologyAvailability::Unavailable
    } else {
        TopologyAvailability::Absent
    };
    Ok(TopologyRead {
        unit_key: key,
        selected,
        availability,
        kind: super::super::unit_summaries::ReadKind::ClosureBindings,
    })
}

/// Capture readers that read their dependency through the selected publication
/// (`cr_foreign_summary`, #11173 M5). The memo-binding test and the census in
/// `output_supplement` check this list against the SQL.
#[cfg(test)]
pub(in crate::analyzer::store) const FOREIGN_SUMMARY_READERS: &[&str] = &[
    foreign_capture::Reader::ForeignConflict.capture_name(),
    foreign_capture::Reader::BindingForeign.capture_name(),
    foreign_capture::Reader::CrateName.capture_name(),
    foreign_capture::Reader::Containers.capture_name(),
    foreign_capture::Reader::SurfaceLookup.capture_name(),
    foreign_capture::Reader::MacroUse.capture_name(),
    foreign_capture::Reader::SurfaceInventories.capture_name(),
    foreign_capture::Reader::CanonicalDeclarations.capture_name(),
    foreign_capture::Reader::DependencyExports.capture_name(),
    foreign_capture::Reader::SurfaceBindings.capture_name(),
    foreign_capture::Reader::ImplDeclarationGroups.capture_name(),
    foreign_capture::Reader::ReexportSteps.capture_name(),
    foreign_capture::Reader::GlobSteps.capture_name(),
    foreign_capture::Reader::SurfaceGlobs.capture_name(),
    foreign_capture::Reader::SurfaceAliases.capture_name(),
    foreign_capture::Reader::SurfaceLookupAliases.capture_name(),
    foreign_capture::Reader::BindingRoot.capture_name(),
    foreign_capture::Reader::BindingOpen.capture_name(),
    foreign_capture::Reader::ExplicitNames.capture_name(),
    foreign_capture::Reader::Uncertain.capture_name(),
    foreign_capture::Reader::Pending.capture_name(),
    foreign_capture::Reader::GapNames.capture_name(),
    foreign_capture::Reader::BindingMacro.capture_name(),
    foreign_capture::Reader::Unproven.capture_name(),
    foreign_capture::Reader::AuthorityBlockers.capture_name(),
    foreign_capture::Reader::AuthorityAlternatives.capture_name(),
    foreign_capture::Reader::Ambiguity.capture_name(),
];

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TOPOLOGY_STATEMENT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    static TOPOLOGY_ADMISSION: std::cell::Cell<Option<CrateKey>> = const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
struct TopologyAdmission(Option<CrateKey>);
#[cfg(any(test, feature = "test-support"))]
impl Drop for TopologyAdmission {
    fn drop(&mut self) {
        TOPOLOGY_ADMISSION.with(|unit| unit.set(self.0));
    }
}

fn insert_foreign_unit(conn: &Connection, read: &TopologyRead) -> Result<()> {
    let topology = read
        .selected
        .expect("only present units have foreign topology rows");
    assert_eq!(read.availability, TopologyAvailability::Present);
    #[cfg(any(test, feature = "test-support"))]
    let _admission =
        TopologyAdmission(TOPOLOGY_ADMISSION.with(|unit| unit.replace(Some(read.unit_key))));
    conn.prepare_cached("INSERT INTO cr_foreign VALUES(?1, ?2, '')")?
        .execute(params![read.unit_key.as_slice(), topology])?;
    Ok(())
}

/// The scheduler-selected publication of every unit in `temp.cr_foreign`, as a
/// reference a reader can join: `temp.cr_foreign_summary(crate_key, summary_id)`.
///
/// `cr_foreign` records which TOPOLOGY the scheduler selected for a dependency
/// in this pass. A row of `cr_foreign_summary` names the unit summary that was
/// PUBLISHED FROM that same topology: the live, complete summary of the current
/// producer epoch and derivation version whose
/// `rust_resolution_unit_summary_versions.topology_id` is the selected id. It is
/// never "the unit's latest summary". A carried summary of an older topology, a
/// peer of a cyclic component and a unit whose republication has not happened
/// yet all fail that equality, so a reader sees no row for them.
///
/// No row therefore means UNPUBLISHED: the topology is selected but no summary
/// was published from it. A reader must treat that as unavailable and leave its
/// consumer unsettled; it must not read an older summary or fall back to
/// topology rows. An unselected dependency has no `cr_foreign` row at all, and
/// its availability (Absent or Unavailable) stays with its `TopologyRead`.
/// Copied rows are a pure function of the topology, so a summary published from
/// topology T holds the same export, container and route rows as T.
///
/// Parameters: workspace id, generation, revision, summary derivation version.
pub(in crate::analyzer::store) const SELECTED_PUBLICATION_SQL: &str = concat!(
    "INSERT INTO temp.cr_foreign_summary(crate_key, summary_id)
SELECT selected.crate_key, rust_versions.summary_id ",
    selected_rust_publication_joins!(
        prefix: "FROM temp.cr_foreign AS selected JOIN",
        unit: "selected.crate_key",
        topology: "selected.topology_id",
        workspace: "?1",
        generation: "?2",
        revision: "?3",
        derivation_identity: "?4",
        profile_digest: "zeroblob(32)",
        producer_epoch: "(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang = 'rust')"
    )
);

pub(crate) const CHECK_SELECTED_PUBLICATIONS_SQL: &str = concat!(
    "SELECT NOT EXISTS (
  SELECT 1 FROM json_each(?1) AS requested
  WHERE NOT EXISTS (
    SELECT 1 ",
    selected_rust_publication_joins!(
        prefix: "FROM",
        unit: "unhex(requested.value->>0)",
        topology: "requested.value->>1",
        workspace: "?2",
        generation: "?3",
        revision: "?4",
        derivation_identity: "?5",
        profile_digest: "zeroblob(32)",
        producer_epoch: "(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang = 'rust')"
    ),
    "
  )
)"
);

/// Whether every crate selected at a revision keeps the selected publication
/// that covers that revision. Parameters: workspace, generation, revision,
/// Rust unit-summary derivation identity.
pub(in crate::analyzer::store) const HISTORICAL_SUMMARIES_COVERED_SQL: &str = concat!(
    "SELECT NOT EXISTS (
  SELECT 1 FROM main.rust_crate_versions AS crates
  WHERE crates.workspace_id = ?1 AND crates.lang = 'rust' AND crates.generation = ?2
    AND crates.valid_from <= ?3 AND (crates.valid_until IS NULL OR ?3 < crates.valid_until)
    AND NOT EXISTS (
    SELECT 1 ",
    selected_rust_publication_joins!(
        prefix: "FROM",
        unit: "crates.crate_key",
        topology: "crates.topology_id",
        workspace: "?1",
        generation: "?2",
        revision: "?3",
        derivation_identity: "?4",
        profile_digest: "zeroblob(32)",
        producer_epoch: "(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang = 'rust')"
    ),
    "
  )
)"
);

/// The requested `[unit hex, topology id]` selections that have a live complete
/// summary for that topology, as unit hex. Same parameters and publication
/// joins as CHECK_SELECTED_PUBLICATIONS_SQL.
pub(in crate::analyzer::store) const PUBLISHED_SELECTIONS_SQL: &str = concat!(
    "SELECT requested.value->>0 FROM json_each(?1) AS requested
  WHERE EXISTS (
    SELECT 1 ",
    selected_rust_publication_joins!(
        prefix: "FROM",
        unit: "unhex(requested.value->>0)",
        topology: "requested.value->>1",
        workspace: "?2",
        generation: "?3",
        revision: "?4",
        derivation_identity: "?5",
        profile_digest: "zeroblob(32)",
        producer_epoch: "(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang = 'rust')"
    ),
    "
  )"
);

/// Confirm that every selected unit in `reads` (excluding any `already_checked`
/// subset) has a live complete summary for its selected topology. One statement
/// per call; avoids `records.is_empty()` or partial-staging bypasses when the
/// caller's selection closure did not check publication itself.
fn all_selected_publications_exist(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    reads: &[TopologyRead],
    already_checked: Option<&BTreeSet<CrateKey>>,
) -> Result<bool> {
    let selected: Vec<_> = reads
        .iter()
        .filter(|read| already_checked.is_none_or(|checked| !checked.contains(&read.unit_key)))
        .filter_map(|read| {
            read.selected.map(|id| {
                serde_json::json!([
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&read.unit_key),
                    id
                ])
            })
        })
        .collect();
    if selected.is_empty() {
        return Ok(true);
    }
    Ok(conn
        .prepare_cached(CHECK_SELECTED_PUBLICATIONS_SQL)?
        .query_row(
            params![
                serde_json::to_string(&selected).expect("selected publications serialize"),
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
                super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                    .as_slice()
            ],
            |row| row.get(0),
        )?)
}

/// Rebuild `cr_foreign_summary` for the `selected` rows now in `cr_foreign`. Call after every
/// change of `cr_foreign`, in the same snapshot. Returns the selected units that have no
/// publication (empty on the ordinary path, which costs no further statement).
///
/// The single decision point for those units is [`ExportAttemptResult::Unpublished`] on the
/// derivation path and an unprovable frontier on the verification path. A summary-row reader
/// never sees them, so a selected unit without a summary is never read as having no name or
/// no containers. Cyclic peers are absent from `cr_foreign` by construction (the scheduler's
/// visibility predicate hides them before it is filled), so they are not reported here and
/// keep the Unavailable outcome of their `TopologyRead`.
fn resolve_selected_publications(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    selected: usize,
) -> Result<Vec<CrateKey>> {
    #[cfg(any(test, feature = "test-support"))]
    let _scope = TopologyStatementScope::enter(Some(SELECTED_PUBLICATION_STATEMENT));
    conn.prepare_cached("DELETE FROM temp.cr_foreign_summary")?
        .execute([])?;
    let published = conn
        .prepare_cached(SELECTED_PUBLICATION_SQL)?
        .execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            super::super::rust_unit_summaries::rust_unit_summary_derivation_identity().as_slice()
        ])?;
    assert!(
        published <= selected,
        "a selection has at most one publication"
    );
    if published == selected {
        return Ok(Vec::new());
    }
    conn.prepare_cached(
        "SELECT selected.crate_key FROM temp.cr_foreign AS selected
         LEFT JOIN temp.cr_foreign_summary AS publication USING(crate_key)
         WHERE publication.crate_key IS NULL ORDER BY selected.crate_key",
    )?
    .query_map([], |row| row.get::<_, Vec<u8>>(0))?
    .map(|key| crate_key_from_row(key?))
    .collect()
}

#[cfg(any(test, feature = "test-support"))]
const SELECTED_PUBLICATION_STATEMENT: &str = "rust_crate_selected_publication";
#[cfg(any(test, feature = "test-support"))]
const PRUNE_SPECULATIVE_TOPOLOGY_STATEMENT: &str = "rust_crate_prune_speculative_topology";
#[cfg(any(test, feature = "test-support"))]
const PRUNE_SPECULATIVE_SUMMARY_STATEMENT: &str = "rust_crate_prune_speculative_summary";
const PRUNE_SPECULATIVE_TOPOLOGY_SQL: &str =
    "DELETE FROM temp.cr_foreign WHERE crate_key IN temp.cr_speculative_foreign";
const PRUNE_SPECULATIVE_SUMMARY_SQL: &str =
    "DELETE FROM temp.cr_foreign_summary WHERE crate_key IN temp.cr_speculative_foreign";

/// The projection of a unit's exports that a summary row belongs to and a foreign consumer
/// reads: the `surface` key column of `rust_resolution_unit_summary_exports`. Library units
/// are analyzed with cfg(test) on, so every row is `Test` today. #12409 adds a production
/// projection of the same unit; its variant goes here, and the compiler then rejects every
/// exhaustive match on `Surface` (the output digest's among them) until each decides what it
/// does with it. Do not add a wildcard arm to such a match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) enum Surface {
    Test,
}

impl Surface {
    /// The stored `surface` column value.
    pub(in crate::analyzer::store) const fn as_str(self) -> &'static str {
        match self {
            Self::Test => "test",
        }
    }

    /// The value of a stored `surface` column. The column's CHECK also admits
    /// `production`, which no writer produces until #12409 adds a variant for it.
    pub(in crate::analyzer::store) fn from_column(value: &str) -> Self {
        match value {
            "test" => Self::Test,
            other => panic!("no writer produces the export surface {other:?}"),
        }
    }
}

/// The ONE mapping from the kind of the consuming unit to the surface it reads of its
/// dependencies. Every reader asks this function; none names a surface itself. Every
/// consumer reads the test surface until #12409 separates library production consumers.
pub(in crate::analyzer::store) fn consumer_surface(consumer: RustCallerTargetKind) -> Surface {
    match consumer {
        RustCallerTargetKind::Library
        | RustCallerTargetKind::Binary
        | RustCallerTargetKind::Example
        | RustCallerTargetKind::Test
        | RustCallerTargetKind::Bench
        | RustCallerTargetKind::Build
        | RustCallerTargetKind::Detached => Surface::Test,
    }
}

/// The surface a raw capture reads. A capture is shared by every consumer of a dependency
/// (its memo key and its retained witness have no consumer), so every consumer kind must
/// map to one surface. When #12409 maps kinds to different surfaces this assertion fails
/// until the surface is part of the lookup key, the memo key and the retained witness.
pub(in crate::analyzer::store) fn shared_capture_surface() -> Surface {
    use RustCallerTargetKind::{Bench, Binary, Build, Detached, Example, Library, Test};
    let surface = consumer_surface(Library);
    // A mismatch would silently share one surface's capture with every consumer kind, so it
    // must fail in release builds too; seven enum comparisons per capture cost nothing.
    assert!(
        [Binary, Example, Test, Bench, Build, Detached]
            .into_iter()
            .all(|kind| consumer_surface(kind) == surface),
        "captures are shared across consumer kinds: the surface must join their keys first"
    );
    surface
}

/// What one consumer derivation saw: for every selected dependency, the
/// scheduler's topology and the summary resolved for it (`None`: unpublished).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedPublicationEvent {
    pub consumer: CrateKey,
    pub resolved: Vec<(CrateKey, i64, Option<i64>)>,
}

#[cfg(any(test, feature = "test-support"))]
fn note_selected_publications(
    conn: &Connection,
    events: &std::sync::Mutex<Vec<SelectedPublicationEvent>>,
    consumer: CrateKey,
) -> Result<()> {
    let resolved = conn
        .prepare_cached(
            "SELECT selected.crate_key, selected.topology_id, publication.summary_id
             FROM temp.cr_foreign AS selected
             LEFT JOIN temp.cr_foreign_summary AS publication USING(crate_key)
             ORDER BY selected.crate_key",
        )?
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        })?
        .map(|row| {
            let (key, topology, summary) = row?;
            Ok((crate_key_from_row(key)?, topology, summary))
        })
        .collect::<Result<Vec<_>>>()?;
    events
        .lock()
        .unwrap()
        .push(SelectedPublicationEvent { consumer, resolved });
    Ok(())
}

/// Resolve the publication of an arbitrary (unit, topology) selection through
/// the production statement, then empty the relations again.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn resolve_publications_for_test(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    selection: &[(CrateKey, i64)],
) -> Result<Vec<(CrateKey, Option<i64>)>> {
    conn.execute_batch(concat!(
        "CREATE TEMP TABLE IF NOT EXISTS cr_foreign(crate_key BLOB PRIMARY KEY,
            topology_id INTEGER NOT NULL, crate_name TEXT NOT NULL) WITHOUT ROWID, STRICT;
        DELETE FROM temp.cr_foreign;",
        foreign_summary_schema!()
    ))?;
    for (unit, topology) in selection {
        conn.prepare_cached("INSERT INTO temp.cr_foreign VALUES(?1, ?2, '')")?
            .execute(params![unit.as_slice(), topology])?;
    }
    resolve_selected_publications(conn, snapshot, selection.len())?;
    let resolved = selection
        .iter()
        .map(|(unit, _)| {
            Ok((
                *unit,
                conn.prepare_cached(
                    "SELECT summary_id FROM temp.cr_foreign_summary WHERE crate_key = ?1",
                )?
                .query_row([unit.as_slice()], |row| row.get(0))
                .optional()?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    conn.execute_batch("DELETE FROM temp.cr_foreign; DELETE FROM temp.cr_foreign_summary;")?;
    Ok(resolved)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_selected_publication_events_for_test(
    store: &super::super::AnalyzerStore,
) -> Vec<SelectedPublicationEvent> {
    std::mem::take(&mut *store.cache_budget.rust_publication_events.lock().unwrap())
}

#[cfg(any(test, feature = "test-support"))]
struct TopologyStatementScope(Option<&'static str>);

#[cfg(any(test, feature = "test-support"))]
impl TopologyStatementScope {
    fn enter(name: Option<&'static str>) -> Self {
        Self(TOPOLOGY_STATEMENT.with(|current| current.replace(name)))
    }
    fn new(sql: &str) -> Self {
        static READERS: std::sync::LazyLock<
            std::collections::BTreeMap<&'static str, &'static str>,
        > = std::sync::LazyLock::new(|| {
            sql_pins()
                .into_iter()
                .map(|(name, sql, _)| (sql, name))
                .collect()
        });
        Self(TOPOLOGY_STATEMENT.with(|current| current.replace(READERS.get(sql).copied())))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for TopologyStatementScope {
    fn drop(&mut self) {
        TOPOLOGY_STATEMENT.with(|current| current.set(self.0));
    }
}

// Authorization lasts only while SQLite prepares or steps this statement.
// In particular, callers' row mapping code cannot authorize a nested query.
pub(super) struct TopologyStatement<'a> {
    statement: rusqlite::CachedStatement<'a>,
    #[cfg(any(test, feature = "test-support"))]
    name: Option<&'static str>,
}
impl<'a> std::ops::Deref for TopologyStatement<'a> {
    type Target = rusqlite::CachedStatement<'a>;
    fn deref(&self) -> &Self::Target {
        &self.statement
    }
}
impl std::ops::DerefMut for TopologyStatement<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.statement
    }
}
impl TopologyStatement<'_> {
    fn raw_execute(&mut self) -> rusqlite::Result<usize> {
        #[cfg(any(test, feature = "test-support"))]
        let _scope = TopologyStatementScope::enter(self.name);
        self.statement.raw_execute()
    }
    fn raw_query(&mut self) -> TopologyRows<'_> {
        #[cfg(any(test, feature = "test-support"))]
        let _scope = TopologyStatementScope::enter(self.name);
        TopologyRows {
            rows: self.statement.raw_query(),
            #[cfg(any(test, feature = "test-support"))]
            name: self.name,
        }
    }
    pub(super) fn execute(&mut self, params: impl rusqlite::Params) -> rusqlite::Result<usize> {
        #[cfg(any(test, feature = "test-support"))]
        let _scope = TopologyStatementScope::enter(self.name);
        self.statement.execute(params)
    }
    pub(super) fn query(
        &mut self,
        params: impl rusqlite::Params,
    ) -> rusqlite::Result<TopologyRows<'_>> {
        #[cfg(any(test, feature = "test-support"))]
        let _scope = TopologyStatementScope::enter(self.name);
        Ok(TopologyRows {
            rows: self.statement.query(params)?,
            #[cfg(any(test, feature = "test-support"))]
            name: self.name,
        })
    }
    pub(super) fn query_map<T, F: FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>>(
        &mut self,
        params: impl rusqlite::Params,
        map: F,
    ) -> rusqlite::Result<TopologyMappedRows<'_, F>> {
        Ok(TopologyMappedRows {
            rows: self.query(params)?,
            map,
        })
    }
    pub(super) fn query_row<T, F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>>(
        &mut self,
        params: impl rusqlite::Params,
        map: F,
    ) -> rusqlite::Result<T> {
        let mut rows = self.query(params)?;
        map(rows.next()?.ok_or(rusqlite::Error::QueryReturnedNoRows)?)
    }
}
pub(super) struct TopologyRows<'a> {
    rows: rusqlite::Rows<'a>,
    #[cfg(any(test, feature = "test-support"))]
    name: Option<&'static str>,
}
impl<'a> TopologyRows<'a> {
    pub(super) fn next(&mut self) -> rusqlite::Result<Option<&rusqlite::Row<'a>>> {
        #[cfg(any(test, feature = "test-support"))]
        let _scope = TopologyStatementScope::enter(self.name);
        self.rows.next()
    }
}
pub(super) struct TopologyMappedRows<'a, F> {
    rows: TopologyRows<'a>,
    map: F,
}
impl<T, F: FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>> Iterator
    for TopologyMappedRows<'_, F>
{
    type Item = rusqlite::Result<T>;
    fn next(&mut self) -> Option<Self::Item> {
        match self.rows.next() {
            Ok(Some(row)) => Some((self.map)(row)),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        }
    }
}
pub(super) fn topology_statement<'a>(
    conn: &'a Connection,
    sql: &str,
) -> rusqlite::Result<TopologyStatement<'a>> {
    #[cfg(any(test, feature = "test-support"))]
    let _scope = TopologyStatementScope::new(sql);
    Ok(TopologyStatement {
        statement: conn.prepare_cached(sql)?,
        #[cfg(any(test, feature = "test-support"))]
        name: TOPOLOGY_STATEMENT.with(|current| current.get()),
    })
}

// Capture authority is statement-qualified even when two readers happen to
// share SQL text. Callers cannot substitute another foreign predicate.
pub(super) fn capture_statement(
    conn: &Connection,
    reader: foreign_capture::Reader,
) -> rusqlite::Result<TopologyStatement<'_>> {
    #[cfg(any(test, feature = "test-support"))]
    let _scope = TopologyStatementScope::enter(Some(reader.capture_name()));
    Ok(TopologyStatement {
        statement: conn.prepare_cached(reader.lookup_sql())?,
        #[cfg(any(test, feature = "test-support"))]
        name: Some(reader.capture_name()),
    })
}

#[cfg(any(test, feature = "test-support"))]
fn topology_read_guard(
    conn: &Connection,
) -> Result<super::super::connection_authorizer::Restore<'_>> {
    let restore = super::super::connection_authorizer::restore_guard_on_drop(conn);
    super::super::connection_authorizer::compose_guard(conn, |ctx| {
        use rusqlite::hooks::{AuthAction, Authorization};
        match ctx.action {
            AuthAction::Read { table_name, .. }
                if ctx.database_name == Some("main")
                    && table_name.starts_with("rust_crate_")
                    // Named test-only differential oracle; removed with topology at #11173 end.
                    && !summary_equality_probes::oracle_read_active()
                    && !capture_equality::oracle_read_active() =>
            {
                return Authorization::Deny;
            }
            AuthAction::Insert {
                table_name: "cr_foreign",
            } if !TOPOLOGY_ADMISSION.with(|unit| unit.get().is_some()) => {
                return Authorization::Deny;
            }
            AuthAction::Delete {
                table_name: "cr_foreign",
            } if TOPOLOGY_STATEMENT.with(|current| current.get())
                != Some(PRUNE_SPECULATIVE_TOPOLOGY_STATEMENT) =>
            {
                return Authorization::Deny;
            }
            // Only the resolver populates publication references. Pruning
            // removes only speculative references left after binding.
            AuthAction::Insert {
                table_name: "cr_foreign_summary",
            } if TOPOLOGY_STATEMENT.with(|current| current.get())
                != Some(SELECTED_PUBLICATION_STATEMENT) =>
            {
                return Authorization::Deny;
            }
            AuthAction::Delete {
                table_name: "cr_foreign_summary",
            } if !TOPOLOGY_STATEMENT.with(|current| {
                matches!(
                    current.get(),
                    Some(SELECTED_PUBLICATION_STATEMENT | PRUNE_SPECULATIVE_SUMMARY_STATEMENT)
                )
            }) =>
            {
                return Authorization::Deny;
            }
            AuthAction::Update {
                table_name: "cr_foreign",
                column_name,
            } if column_name != "crate_name"
                || !TOPOLOGY_STATEMENT
                    .with(|current| current.get() == Some("rust_crate_insert_foreign")) =>
            {
                return Authorization::Deny;
            }
            _ => {}
        }
        rusqlite::hooks::Authorization::Allow
    })?;
    Ok(restore)
}

pub(super) struct ExportRows {
    pub(super) foreign_reads: Vec<TopologyRead>,
    pub(super) foreign_content: Vec<foreign_capture::WitnessEvidence>,
    // Required charge for `foreign_content`, the outgoing proof, from the end
    // of derivation (the memo's own charges drop with it) until publication.
    pub(super) foreign_content_charge: Option<AllocationCharge>,
    surface: CrateKey,
    pub(super) products: super::super::rust_unit_summaries::staged::RustSummaryStagedProducts,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct RoutePassMetrics {
    #[doc(hidden)]
    pub pass: usize,
    #[doc(hidden)]
    pub source_import_rows_read: usize,
    #[doc(hidden)]
    pub reexport_step_rows_read: usize,
    #[doc(hidden)]
    pub glob_step_rows_read: usize,
    #[doc(hidden)]
    pub route_rows_written: usize,
    #[doc(hidden)]
    pub reexport_step_rows_written: usize,
    #[doc(hidden)]
    pub reexport_closure_rows_deleted: usize,
    #[doc(hidden)]
    pub reexport_closure_rows_written: usize,
    #[doc(hidden)]
    pub glob_step_rows_written: usize,
    #[doc(hidden)]
    pub glob_closure_rows_deleted: usize,
    #[doc(hidden)]
    pub glob_closure_rows_written: usize,
    #[doc(hidden)]
    pub sqlite_vm_steps: u64,
    pub(super) derive_elapsed_micros: u64,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct ExportFixpointPassMetrics {
    #[doc(hidden)]
    pub pass: usize,
    #[doc(hidden)]
    pub delta_rows_read: usize,
    #[doc(hidden)]
    pub source_rows: usize,
    #[doc(hidden)]
    pub rows_written: usize,
    #[doc(hidden)]
    pub sqlite_vm_steps: u64,
    #[doc(hidden)]
    pub elapsed_micros: u64,
    #[doc(hidden)]
    pub derive_elapsed_micros: u64,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct LegacyExportCompareMetrics {
    #[doc(hidden)]
    pub crate_name: String,
    #[doc(hidden)]
    pub legacy_passes: usize,
    #[doc(hidden)]
    pub export_rows: usize,
    #[doc(hidden)]
    pub exports_digest: String,
}

#[cfg(any(test, feature = "test-support"))]
static ROUTE_PASS_METRICS: std::sync::LazyLock<std::sync::Mutex<Vec<(String, RoutePassMetrics)>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

#[cfg(any(test, feature = "test-support"))]
static EXPORT_FIXPOINT_PASS_METRICS: std::sync::LazyLock<
    std::sync::Mutex<Vec<(String, ExportFixpointPassMetrics)>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

#[cfg(any(test, feature = "test-support"))]
static CAPTURE_ROUTE_PASS_METRICS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(any(test, feature = "test-support"))]
static LEGACY_EXPORT_COMPARE_CRATES: std::sync::LazyLock<std::sync::Mutex<HashSet<String>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashSet::new()));

#[cfg(any(test, feature = "test-support"))]
static LEGACY_EXPORT_COMPARE_METRICS: std::sync::LazyLock<
    std::sync::Mutex<Vec<LegacyExportCompareMetrics>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn begin_route_pass_metric_capture() {
    ROUTE_PASS_METRICS
        .lock()
        .expect("Rust route-pass metrics lock")
        .clear();
    EXPORT_FIXPOINT_PASS_METRICS
        .lock()
        .expect("Rust export-fixpoint metrics lock")
        .clear();
    CAPTURE_ROUTE_PASS_METRICS.store(true, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn begin_legacy_export_compare(crate_name: &str) {
    LEGACY_EXPORT_COMPARE_CRATES
        .lock()
        .expect("Rust legacy-export compare lock")
        .insert(crate_name.to_owned());
    LEGACY_EXPORT_COMPARE_METRICS
        .lock()
        .expect("Rust legacy-export compare metrics lock")
        .retain(|metrics| metrics.crate_name != crate_name);
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_legacy_export_compare_metrics(crate_name: &str) -> Vec<LegacyExportCompareMetrics> {
    LEGACY_EXPORT_COMPARE_CRATES
        .lock()
        .expect("Rust legacy-export compare lock")
        .remove(crate_name);
    let mut metrics = LEGACY_EXPORT_COMPARE_METRICS
        .lock()
        .expect("Rust legacy-export compare metrics lock");
    let previous = std::mem::take(&mut *metrics);
    let (selected, remaining): (Vec<_>, Vec<_>) = previous
        .into_iter()
        .partition(|metrics| metrics.crate_name == crate_name);
    *metrics = remaining;
    selected
}

#[cfg(any(test, feature = "test-support"))]
fn export_rows_digest(rows: &[Vec<Value>]) -> String {
    let mut digest = Sha256::new();
    for row in rows {
        digest.update(format!("{row:?}\n").as_bytes());
    }
    let digest: [u8; 32] = digest.finalize().into();
    crate::analyzer::canonical_hash::lower_hex_string(&digest)
}

#[cfg(any(test, feature = "test-support"))]
fn compare_legacy_export_fixpoint(
    conn: &Connection,
    crate_key: &[u8],
    crate_name: &str,
) -> Result<LegacyExportCompareMetrics> {
    let current_rows = query_values(
        conn,
        "SELECT crate_key, module_path, namespace, name, origin, visibility,
                restricted_module_path, declaration_blob_id, declaration_site,
                target_form,target_unit_key,target_module_path,target_kind,target_name,target_origin,occurrences
         FROM cr_exports ORDER BY crate_key, module_path, namespace, name",
    )?;
    let legacy_result = (|| -> Result<(Vec<Vec<Value>>, usize)> {
        conn.prepare_cached(
            "DELETE FROM cr_exports
             WHERE crate_key=(SELECT crate_key FROM cr_identity)
               AND origin IN ('reexport', 'glob_reexport')",
        )?
        .execute([])?;
        conn.execute_batch("DELETE FROM cr_export_delta; DELETE FROM cr_export_delta_next;")?;
        let mut passes = 0usize;
        loop {
            let source_rows = temp_table_rows(conn, "cr_source_imports")?;
            let route_rows = temp_table_rows(conn, "cr_routes")?;
            let export_rows = temp_table_rows(conn, "cr_exports")?;
            let (changed, vm_steps) =
                execute_with_vm_steps(conn, LEGACY_FIXPOINT_SQL, [crate_key])?;
            eprintln!(
                "legacy-export-pass crate={crate_name} pass={passes} source_rows_read={source_rows} route_rows_read={route_rows} export_rows_read={export_rows} rows_written={changed} vm_steps={vm_steps}"
            );
            passes += 1;
            if changed == 0 {
                break;
            }
        }
        let legacy_rows = query_values(
            conn,
            "SELECT crate_key, module_path, namespace, name, origin, visibility,
                    restricted_module_path, declaration_blob_id, declaration_site,
                    target_form,target_unit_key,target_module_path,target_kind,target_name,target_origin,occurrences
             FROM cr_exports ORDER BY crate_key, module_path, namespace, name",
        )?;
        Ok((legacy_rows, passes))
    })();

    conn.prepare_cached("DELETE FROM cr_exports")?.execute([])?;
    {
        let mut insert =
            conn.prepare_cached("INSERT INTO cr_exports(crate_key,module_path,namespace,name,origin,visibility,restricted_module_path,declaration_blob_id,declaration_site,target_form,target_unit_key,target_module_path,target_kind,target_name,target_origin,occurrences) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)")?;
        for row in &current_rows {
            insert.execute(rusqlite::params_from_iter(row.iter()))?;
        }
    }
    conn.execute_batch("DELETE FROM cr_export_delta; DELETE FROM cr_export_delta_next;")?;

    let (legacy_rows, legacy_passes) = legacy_result?;
    let current_digest = export_rows_digest(&current_rows);
    let legacy_digest = export_rows_digest(&legacy_rows);
    if current_rows != legacy_rows {
        return Err(StoreError::new(format!(
            "#4503 legacy export rows differ for {crate_name}: optimized rows={} digest={current_digest}, legacy rows={} digest={legacy_digest}",
            current_rows.len(),
            legacy_rows.len(),
        )));
    }
    Ok(LegacyExportCompareMetrics {
        crate_name: crate_name.to_owned(),
        legacy_passes,
        export_rows: current_rows.len(),
        exports_digest: current_digest,
    })
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_route_pass_metrics() -> Vec<(String, RoutePassMetrics)> {
    CAPTURE_ROUTE_PASS_METRICS.store(false, std::sync::atomic::Ordering::Relaxed);
    std::mem::take(
        &mut *ROUTE_PASS_METRICS
            .lock()
            .expect("Rust route-pass metrics lock"),
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_export_fixpoint_pass_metrics() -> Vec<(String, ExportFixpointPassMetrics)> {
    CAPTURE_ROUTE_PASS_METRICS.store(false, std::sync::atomic::Ordering::Relaxed);
    std::mem::take(
        &mut *EXPORT_FIXPOINT_PASS_METRICS
            .lock()
            .expect("Rust export-fixpoint metrics lock"),
    )
}

fn execute_with_vm_steps<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> Result<(usize, u64)> {
    let mut statement = topology_statement(conn, sql)?;
    // Cached statements retain VM counters across uses; each pass measures only
    // this execution, as it did when every statement was freshly prepared.
    #[cfg(any(test, feature = "test-support"))]
    statement.reset_status(rusqlite::StatementStatus::VmStep);
    let changed = statement.execute(params)?;
    #[cfg(any(test, feature = "test-support"))]
    let vm_steps = statement
        .get_status(rusqlite::StatementStatus::VmStep)
        .max(0) as u64;
    #[cfg(not(any(test, feature = "test-support")))]
    let vm_steps = 0;
    Ok((changed, vm_steps))
}

#[cfg(any(test, feature = "test-support"))]
fn temp_table_rows(conn: &Connection, table: &str) -> Result<usize> {
    let count = conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
        row.get::<_, i64>(0)
    })?;
    Ok(usize::try_from(count).expect("temporary row count is nonnegative"))
}

pub(super) struct ExportDerivationContext<'a> {
    pub(super) cancellation: &'a crate::CancellationToken,
    pub(super) owner: &'a RetentionBudget,
    pub(super) request: Option<std::sync::Arc<ForeignVerificationMemo>>,
    /// The snapshot the selected publications are resolved in.
    pub(super) snapshot: &'a WorkspaceSnapshotId,
    /// Owns the request's worker spool permits and resident charges.
    pub(super) budget: &'a super::super::cache_budget::StoreCacheBudget,
    /// The pass's scheduled Cargo targets, shared read-only by its workers.
    pub(super) scheduled: &'a HashSet<CrateKey>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) publication_events: &'a std::sync::Mutex<Vec<SelectedPublicationEvent>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) derive_events: &'a std::sync::Mutex<Vec<DeriveEvent>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) s1_events: &'a std::sync::Mutex<Vec<super::S1Event>>,
    /// The store's count of seed statements; empty outside tests.
    pub(super) seed_statements: &'a SeedStatements,
}

/// One finished `derive_exports`: how many whole-pipeline passes it took and which
/// crate forced each restart, with the demand source that named it (`demand` for the
/// consumer's own rows, `capture` for a reader's lookup, `unpublished` for a frontier
/// member without a selected publication).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct DeriveEvent {
    pub consumer: CrateKey,
    pub passes: usize,
    pub early_restarts: usize,
    pub restarts: Vec<(CrateKey, &'static str)>,
    pub frontier: Vec<CrateKey>,
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_derive_events_for_test(store: &super::super::AnalyzerStore) -> Vec<DeriveEvent> {
    std::mem::take(&mut *store.cache_budget.rust_derive_events.lock().unwrap())
}

/// The selected publication of one live unit: the predicate of [`SELECTED_PUBLICATION_SQL`],
/// keyed by the unit's live topology instead of `temp.cr_foreign`. Parameters: workspace id,
/// generation, revision, summary derivation version, unit key.
const SEED_PUBLISHED_CTE: &str = concat!(
    "WITH published(summary_id) AS (
  SELECT rust_versions.summary_id ",
    selected_rust_publication_joins!(
        prefix: "FROM temp.rust_schedule_live AS live JOIN",
        unit: "live.crate_key",
        topology: "live.topology_id",
        workspace: "?1",
        generation: "?2",
        revision: "?3",
        derivation_identity: "?4",
        profile_digest: "zeroblob(32)",
        producer_epoch: "(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang = 'rust')"
    ),
    " AND live.crate_key = ?5
)
"
);

/// Public named re-export routes of one unit's selected publication at a module and name.
/// Parameters: the publication parameters above, module path (?6), bound name (?7).
static SEED_NAMED_ROUTES_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "{SEED_PUBLISHED_CTE}SELECT routes.target_unit_key, routes.target_module_path, routes.target_name
FROM published JOIN main.rust_resolution_unit_summary_reexport_routes AS routes
  ON routes.summary_id = published.summary_id AND routes.visibility = 'public'
 AND routes.module_path = ?6 AND routes.bound_name = ?7"
    )
});

/// Public glob re-export routes of one unit's selected publication at a module.
/// Parameters: the publication parameters above, module path (?6).
static SEED_GLOB_ROUTES_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "{SEED_PUBLISHED_CTE}SELECT routes.target_unit_key, routes.target_module_path
FROM published JOIN main.rust_resolution_unit_summary_glob_reexport_routes AS routes
  ON routes.summary_id = published.summary_id AND routes.visibility = 'public'
 AND routes.module_path = ?6"
    )
});

/// Public export rows of one unit's selected publication at a module and name: what that
/// module binds the name to (a declaration, or a re-export with its exact origin).
/// Parameters: the publication parameters above, module path (?6), name (?7).
static SEED_EXPORTS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "{SEED_PUBLISHED_CTE}SELECT DISTINCT exports.origin, exports.target_unit_key, exports.target_module_path, exports.target_name
FROM published JOIN main.rust_resolution_unit_summary_exports AS exports
  ON exports.summary_id = published.summary_id AND exports.visibility = 'public'
 AND exports.module_path = ?6 AND exports.name = ?7"
    )
});

/// One import of the consumer's own members: its path segments, the imported item name,
/// whether it is a glob, the name it binds and the module that writes it (`None` for an
/// import outside every module scope, such as one inside a function body).
struct SeedImport {
    segments: Vec<String>,
    imported_name: Option<String>,
    is_glob: bool,
    bound_name: Option<String>,
    module: Option<String>,
}

impl SeedImport {
    /// The path the import names, one segment per element; `use a::b::{self}` and globs
    /// name the module itself.
    fn path(&self) -> Vec<String> {
        let mut path = self.segments.clone();
        if let Some(name) = self
            .imported_name
            .as_deref()
            .filter(|name| !self.is_glob && *name != "self")
        {
            path.push(name.to_owned());
        }
        path
    }
}

/// The cfg-active, non-extern import targets of one blob and the module scope each binds in
/// (the join `cr_module_imports` makes). Parameters: blob id (?1), cfg (?2).
pub(in crate::analyzer::store) const SEED_TARGETS_SQL: &str =
    "SELECT target.ordinal, target.imported_name, target.is_glob,
        target.bound_name, scope.ordinal
 FROM source_rust_import_targets AS target
 LEFT JOIN source_rust_module_scopes AS scope
   ON scope.blob_id = target.blob_id AND scope.resolution_scope = target.native_scope
 WHERE target.blob_id = ?1 AND target.is_extern_crate = 0 AND cr_cfg(target.cfg_condition, ?2) = 1
 ORDER BY target.ordinal";

/// The module segments of those targets. Inner-joined to the segment view, which has a
/// correlated aggregate: SQLite flattens that view into the join and seeks it by blob, but
/// materializes the whole view, per call, when it is the right side of a LEFT JOIN. An
/// import with no segment rows (`use dep as alias;`) is therefore added from
/// [`SEED_TARGETS_SQL`] with no segments. Parameters as above.
pub(in crate::analyzer::store) const SEED_SEGMENTS_SQL: &str =
    "SELECT target.ordinal, segment.segment
 FROM source_rust_import_targets AS target
 JOIN source_rust_import_module_segments AS segment
   ON segment.blob_id = target.blob_id AND segment.import_ordinal = target.ordinal
 WHERE target.blob_id = ?1 AND target.is_extern_crate = 0 AND cr_cfg(target.cfg_condition, ?2) = 1
 ORDER BY target.ordinal, segment.ordinal";

/// The consumer's own cfg-active imports, from the structured import rows of its member
/// blobs. No source text is read.
fn seed_imports(
    conn: &Connection,
    modules: &[Member],
    cfg: &str,
    statements: &SeedStatements,
) -> Result<Vec<SeedImport>> {
    let blobs: BTreeSet<i64> = modules.iter().map(|member| member.blob_id).collect();
    let module_of_scope: BTreeMap<(i64, i64), &str> = modules
        .iter()
        .map(|member| ((member.blob_id, member.scope), member.module_path.as_str()))
        .collect();
    let mut targets = conn.prepare_cached(SEED_TARGETS_SQL)?;
    let mut segments = conn.prepare_cached(SEED_SEGMENTS_SQL)?;
    let mut imports = Vec::new();
    for blob in blobs {
        statements.add(2);
        let mut segments_of: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        for row in segments.query_map(params![blob, cfg], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })? {
            let (ordinal, segment) = row?;
            segments_of.entry(ordinal).or_default().push(segment);
        }
        let rows = targets
            .query_map(params![blob, cfg], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (ordinal, imported_name, is_glob, bound_name, scope) in rows {
            let module = scope
                .and_then(|scope| module_of_scope.get(&(blob, scope)))
                .map(|module| (*module).to_owned());
            imports.push(SeedImport {
                // `use dep as alias;` has no module segments.
                segments: segments_of.remove(&ordinal).unwrap_or_default(),
                imported_name,
                is_glob,
                bound_name,
                module,
            });
        }
    }
    Ok(imports)
}

/// The query before it was split in two: one LEFT JOIN onto the segment view. It returns the
/// same rows and is kept only as the oracle and the cost baseline of the tests.
#[cfg(any(test, feature = "test-support"))]
const SEED_LEFT_JOIN_REFERENCE_SQL: &str =
    "SELECT target.ordinal, target.imported_name, target.is_glob, segment.segment,
        target.bound_name, scope.ordinal
 FROM source_rust_import_targets AS target
 LEFT JOIN source_rust_import_module_segments AS segment
   ON segment.blob_id = target.blob_id AND segment.import_ordinal = target.ordinal
 LEFT JOIN source_rust_module_scopes AS scope
   ON scope.blob_id = target.blob_id AND scope.resolution_scope = target.native_scope
 WHERE target.blob_id = ?1 AND target.is_extern_crate = 0 AND cr_cfg(target.cfg_condition, ?2) = 1
 ORDER BY target.ordinal, segment.ordinal";

/// What the seed's import scan costs for one blob, for the tests: the rendered imports it
/// returns, the VM steps and full-scan steps of its statements, and their query plans.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct SeedImportsProbe {
    pub rows: Vec<String>,
    pub vm_steps: u64,
    pub plan: Vec<String>,
}

/// Run the seed's import scan for one blob, or its LEFT JOIN predecessor when `reference`.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn probe_seed_imports(
    conn: &Connection,
    blob: i64,
    scope_modules: &[(i64, String)],
    cfg: &str,
    reference: bool,
) -> Result<SeedImportsProbe> {
    let members: Vec<Member> = scope_modules
        .iter()
        .map(|(scope, module)| Member {
            module_path: module.clone(),
            blob_id: blob,
            scope: *scope,
            rel_path: String::new(),
            placement: String::new(),
            parent_path: None,
        })
        .collect();
    let sqls: Vec<&str> = if reference {
        vec![SEED_LEFT_JOIN_REFERENCE_SQL]
    } else {
        vec![SEED_TARGETS_SQL, SEED_SEGMENTS_SQL]
    };
    let mut vm_steps = 0;
    let mut plan = Vec::new();
    for sql in &sqls {
        let mut statement = conn.prepare(sql)?;
        let columns = statement.column_count();
        let mut rows = statement.query(params![blob, cfg])?;
        while rows.next()?.is_some() {}
        drop(rows);
        vm_steps += statement
            .get_status(rusqlite::StatementStatus::VmStep)
            .max(0) as u64;
        let _ = columns;
        let mut explain = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
        plan.extend(
            explain
                .query_map(params![blob, cfg], |row| row.get::<_, String>(3))?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        );
    }
    let rows = if reference {
        let mut by_ordinal: BTreeMap<i64, SeedImport> = BTreeMap::new();
        let module_of_scope: BTreeMap<i64, &str> = members
            .iter()
            .map(|member| (member.scope, member.module_path.as_str()))
            .collect();
        let mut statement = conn.prepare_cached(SEED_LEFT_JOIN_REFERENCE_SQL)?;
        let reads = statement
            .query_map(params![blob, cfg], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (ordinal, imported_name, is_glob, segment, bound_name, scope) in reads {
            by_ordinal
                .entry(ordinal)
                .or_insert_with(|| SeedImport {
                    segments: Vec::new(),
                    imported_name,
                    is_glob,
                    bound_name,
                    module: scope
                        .and_then(|scope| module_of_scope.get(&scope))
                        .map(|module| (*module).to_owned()),
                })
                .segments
                .extend(segment);
        }
        by_ordinal.into_values().collect::<Vec<_>>()
    } else {
        seed_imports(conn, &members, cfg, &SeedStatements::default())?
    };
    Ok(SeedImportsProbe {
        rows: rows
            .iter()
            .map(|import| {
                format!(
                    "{:?}|{:?}|{}|{:?}|{:?}",
                    import.segments,
                    import.imported_name,
                    import.is_glob,
                    import.bound_name,
                    import.module
                )
            })
            .collect(),
        vm_steps,
        plan,
    })
}

/// One step of a seed walk: the unit and module the remaining `path` continues in. `start`
/// marks a path whose next segment is its head, which names a direct dependency or one of
/// `crate`, `self`, `super` (or a name the consumer's own module binds); the own unit is
/// walked through its import rows and is never seeded.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SeedStep {
    unit: CrateKey,
    module: String,
    start: bool,
    path: Vec<String>,
}

/// Statements the seed executed, counted per store so that tests running in one process
/// each read only their own store's work. Empty outside tests.
#[derive(Default)]
pub(in crate::analyzer::store) struct SeedStatements {
    #[cfg(any(test, feature = "test-support"))]
    count: std::sync::atomic::AtomicUsize,
}

impl SeedStatements {
    fn add(&self, statements: usize) {
        #[cfg(any(test, feature = "test-support"))]
        self.count
            .fetch_add(statements, std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = statements;
    }
}

/// Takes the seed statements the store has executed since the last call.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_seed_statements_for_test(store: &super::super::AnalyzerStore) -> usize {
    store
        .cache_budget
        .rust_seed_statements
        .count
        .swap(0, std::sync::atomic::Ordering::Relaxed)
}

type SeedNamedHit = (Option<Vec<u8>>, String, String);
type SeedExportHit = (String, Option<Vec<u8>>, Option<String>, Option<String>);
type SeedGlobHit = (Option<Vec<u8>>, String);

/// The published-row lookups of one seed, memoized for the derivation by selected unit,
/// module and name: many modules importing the same dependency path read each row once.
struct SeedLookups<'a> {
    snapshot: &'a WorkspaceSnapshotId,
    memo_charges: SeedMemoCharges,
    identity: Vec<u8>,
    named: rusqlite::CachedStatement<'a>,
    exports: rusqlite::CachedStatement<'a>,
    globs: rusqlite::CachedStatement<'a>,
    memo: SeedMemo,
    /// Statements executed, and lookups requested (what an unmemoized seed would execute),
    /// for the profile note.
    executed: usize,
    requested: usize,
}

/// What the seed reads from its derivation besides the rows it scans.
#[derive(Clone, Copy)]
struct SeedEnv<'a> {
    snapshot: &'a WorkspaceSnapshotId,
    cancellation: &'a crate::CancellationToken,
    owner: &'a RetentionBudget,
    statements: &'a SeedStatements,
}

/// The memoized published-row lookups, by selected unit, module and name.
#[derive(Default)]
struct SeedMemo {
    named: brokk_bifrost_core::hash::HashMap<(CrateKey, String, String), Vec<SeedNamedHit>>,
    exports: brokk_bifrost_core::hash::HashMap<(CrateKey, String, String), Vec<SeedExportHit>>,
    globs: brokk_bifrost_core::hash::HashMap<(CrateKey, String), Vec<SeedGlobHit>>,
}

impl SeedMemo {
    fn len(&self) -> usize {
        self.named.len() + self.exports.len() + self.globs.len()
    }

    /// Drop every entry and the maps' own bucket allocations, which `clear` would keep
    /// after their charge is released.
    fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Most memoized lookups a seed retains. A wide seed drops the memo whole at this size and
/// re-reads rows; the answers are the same, only a statement is repeated. The bytes the
/// memo holds are charged to the request's retention owner as well, because one entry's
/// route rows have no bound of their own.
const SEED_MEMO_MAX_ENTRIES: usize = 8192;

/// Bytes the memo accumulates before one required charge is taken for them.
const SEED_MEMO_CHARGE_CHUNK: usize = 16 * 1024;

/// The retention-owner charges for the bytes a seed's memo retains. They are required: the
/// seed cannot answer without the rows it is holding, and they are released when the memo
/// is dropped whole or the seed ends.
struct SeedMemoCharges {
    owner: RetentionBudget,
    pending: usize,
    charges: Vec<AllocationCharge>,
}

impl SeedMemoCharges {
    fn new(owner: &RetentionBudget) -> Self {
        Self {
            owner: owner.clone(),
            pending: 0,
            charges: Vec::new(),
        }
    }

    /// Account for `bytes` more retained memo bytes; a charge is taken per chunk.
    fn admit(&mut self, bytes: usize) {
        self.pending = self.pending.saturating_add(bytes);
        if self.pending >= SEED_MEMO_CHARGE_CHUNK {
            self.charges.push(AllocationCharge::acquire_required(
                &self.owner,
                self.pending,
            ));
            self.pending = 0;
        }
    }

    fn release(&mut self) {
        self.charges.clear();
        self.pending = 0;
    }
}

/// Allocator-rounded bytes one memo entry retains: its key, and its rows with the strings
/// and blobs they own.
fn seed_entry_bytes<K, R>(key_text: usize, rows: &[R], owned: impl Fn(&R) -> usize) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    std::mem::size_of::<K>()
        + allocation_size(key_text)
        + allocation_size(std::mem::size_of_val(rows))
        + rows.iter().map(owned).sum::<usize>()
}

fn seed_text_bytes(text: &str) -> usize {
    brokk_bifrost_core::allocation_size::allocation_size(text.len())
}

impl<'a> SeedLookups<'a> {
    /// Make room for one more memoized lookup.
    fn bound_memo(&mut self) {
        if self.memo.len() >= SEED_MEMO_MAX_ENTRIES {
            self.memo.reset();
            self.memo_charges.release();
        }
    }

    fn new(
        conn: &'a Connection,
        snapshot: &'a WorkspaceSnapshotId,
        owner: &RetentionBudget,
    ) -> Result<Self> {
        Ok(Self {
            snapshot,
            memo_charges: SeedMemoCharges::new(owner),
            identity: super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                .to_vec(),
            named: conn.prepare_cached(&SEED_NAMED_ROUTES_SQL)?,
            exports: conn.prepare_cached(&SEED_EXPORTS_SQL)?,
            globs: conn.prepare_cached(&SEED_GLOB_ROUTES_SQL)?,
            memo: SeedMemo::default(),
            executed: 0,
            requested: 0,
        })
    }

    fn named(&mut self, unit: CrateKey, module: &str, name: &str) -> Result<&[SeedNamedHit]> {
        let key = (unit, module.to_owned(), name.to_owned());
        self.requested += 1;
        if !self.memo.named.contains_key(&key) {
            self.executed += 1;
            let rows = self
                .named
                .query_map(
                    rusqlite::params_from_iter(
                        seed_publication(self.snapshot, &self.identity, &unit)
                            .into_iter()
                            .chain([module.to_owned().into(), name.to_owned().into()]),
                    ),
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            self.bound_memo();
            let bytes = seed_entry_bytes::<(CrateKey, String, String), _>(
                module.len() + name.len(),
                &rows,
                |(target, target_module, target_name): &SeedNamedHit| {
                    target.as_ref().map_or(0, |key| {
                        brokk_bifrost_core::allocation_size::allocation_size(key.len())
                    }) + seed_text_bytes(target_module)
                        + seed_text_bytes(target_name)
                },
            );
            self.memo_charges.admit(bytes);
            self.memo.named.insert(key.clone(), rows);
        }
        Ok(&self.memo.named[&key])
    }

    fn exports(&mut self, unit: CrateKey, module: &str, name: &str) -> Result<&[SeedExportHit]> {
        let key = (unit, module.to_owned(), name.to_owned());
        self.requested += 1;
        if !self.memo.exports.contains_key(&key) {
            self.executed += 1;
            let rows = self
                .exports
                .query_map(
                    rusqlite::params_from_iter(
                        seed_publication(self.snapshot, &self.identity, &unit)
                            .into_iter()
                            .chain([module.to_owned().into(), name.to_owned().into()]),
                    ),
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            self.bound_memo();
            let bytes = seed_entry_bytes::<(CrateKey, String, String), _>(
                module.len() + name.len(),
                &rows,
                |(origin, target, target_module, target_name): &SeedExportHit| {
                    seed_text_bytes(origin)
                        + target.as_ref().map_or(0, |key| {
                            brokk_bifrost_core::allocation_size::allocation_size(key.len())
                        })
                        + target_module.as_deref().map_or(0, seed_text_bytes)
                        + target_name.as_deref().map_or(0, seed_text_bytes)
                },
            );
            self.memo_charges.admit(bytes);
            self.memo.exports.insert(key.clone(), rows);
        }
        Ok(&self.memo.exports[&key])
    }

    fn globs(&mut self, unit: CrateKey, module: &str) -> Result<&[SeedGlobHit]> {
        let key = (unit, module.to_owned());
        self.requested += 1;
        if !self.memo.globs.contains_key(&key) {
            self.executed += 1;
            let rows = self
                .globs
                .query_map(
                    rusqlite::params_from_iter(
                        seed_publication(self.snapshot, &self.identity, &unit)
                            .into_iter()
                            .chain([module.to_owned().into()]),
                    ),
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            self.bound_memo();
            let bytes = seed_entry_bytes::<(CrateKey, String), _>(
                module.len(),
                &rows,
                |(target, target_module): &SeedGlobHit| {
                    target.as_ref().map_or(0, |key| {
                        brokk_bifrost_core::allocation_size::allocation_size(key.len())
                    }) + seed_text_bytes(target_module)
                },
            );
            self.memo_charges.admit(bytes);
            self.memo.globs.insert(key.clone(), rows);
        }
        Ok(&self.memo.globs[&key])
    }
}

/// The publication parameters (?1..?5) of [`SEED_PUBLISHED_CTE`] for one unit.
fn seed_publication(
    snapshot: &WorkspaceSnapshotId,
    identity: &[u8],
    unit: &CrateKey,
) -> [rusqlite::types::Value; 5] {
    [
        snapshot.workspace_id.as_str().to_owned().into(),
        snapshot.generation.get().into(),
        snapshot.revision.into(),
        identity.to_vec().into(),
        unit.to_vec().into(),
    ]
}

/// Seed a re-export's target (never the consumer itself) and continue the walk in it.
fn seed_route(
    seed: &mut BTreeSet<CrateKey>,
    consumer: CrateKey,
    target: CrateKey,
    target_module: String,
    target_name: String,
    rest: &[String],
    work: &mut Vec<SeedStep>,
) {
    if target != consumer {
        seed.insert(target);
    }
    let module = if target_name == "self" {
        target_module
    } else {
        format!("{target_module}::{target_name}")
    };
    work.push(SeedStep {
        unit: target,
        module,
        start: false,
        path: rest.to_vec(),
    });
}

/// Longest path a walk may build by substituting own imports; bounds import cycles that
/// grow the path instead of repeating a step.
const SEED_MAX_PATH_SEGMENTS: usize = 64;

/// Most steps one import's walk may take. Two competing imports that bind one name and
/// each expand it to themselves plus a suffix make distinct paths without bound in count,
/// so the visited set cannot stop them; a walk over budget is abandoned and its crates are
/// left to the restart loop, which is correct for any seed.
const SEED_MAX_STEPS: usize = 4096;

/// Crates the consumer's own import rows reach through its direct dependencies' published
/// re-exports: the targeted frontier seed (#11173 M5).
///
/// Every import is walked segment by segment. A segment read in a dependency unit follows
/// the published named route; failing that the published export row (a declaration ends
/// the walk, a re-export names its exact origin); failing that the published glob routes
/// of the module, each retried with the same segment, so a name that arrives through
/// `pub use other::*` reaches the unit that supplies it and a glob target that lacks the
/// name is never seeded. A `crate`, `self` or `super` head, and any segment the
/// consumer's own module binds by an import, is resolved by substituting that own import's
/// path (the own unit is never seeded). A glob import also adds the targets of the
/// published glob routes at the module it reaches, and theirs in turn. A hint only: a
/// cfg-gated or unresolvable import can seed beyond the final frontier, and a use with no
/// import row (a body path) is left to the restart loop. The result is a pure function of
/// the consumer's import rows and the published rows, so a fresh and an incremental derive
/// agree.
fn targeted_reexport_seed(
    conn: &Connection,
    item: &PreparedCrate,
    modules: &[Member],
    cfg: &str,
    env: &SeedEnv<'_>,
) -> Result<BTreeSet<CrateKey>> {
    let SeedEnv {
        snapshot,
        cancellation,
        owner,
        statements: seed_statements,
    } = *env;
    let mut dependencies: BTreeMap<String, CrateKey> = item
        .dependencies
        .iter()
        .filter_map(|(name, _, key)| key.map(|key| (name.clone(), key)))
        .filter(|(_, key)| *key != item.key)
        .collect();
    // Every path head resolves to a workspace dependency or to the own unit, and the own
    // unit is never seeded: without a workspace dependency there is nothing to seed.
    if dependencies.is_empty() {
        return Ok(BTreeSet::new());
    }
    // `extern crate actual as dep;` at the crate root replaces a same-named manifest entry
    // for every module, as the derivation's own dependency table does
    // (`EXTERN_CRATE_ALIAS_DEPENDENCIES_SQL`); the head of an import resolves through it.
    let mut aliases = conn.prepare_cached(
        "SELECT import.bound_name, import.imported_name
         FROM source_rust_import_targets AS import
         WHERE import.blob_id = ?1 AND import.is_extern_crate = 1
           AND import.local_start IS NULL AND COALESCE(import.owner_module, '') = ''
           AND import.bound_name <> import.imported_name
           AND cr_cfg(import.cfg_condition, ?2) = 1
         ORDER BY import.ordinal",
    )?;
    for root in modules
        .iter()
        .filter(|member| member.module_path == "crate")
    {
        seed_statements.add(1);
        let rows = aliases
            .query_map(params![root.blob_id, cfg], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (bound, imported) in rows {
            if let Some(&key) = dependencies.get(&imported) {
                dependencies.insert(bound, key);
            }
        }
    }
    let mut lookups = SeedLookups::new(conn, snapshot, owner)?;
    let own_imports = seed_imports(conn, modules, cfg, seed_statements)?;
    let edition_2015 = item.target.edition == RustCargoEdition::Rust2015;
    let module_paths: BTreeSet<&str> = modules
        .iter()
        .map(|member| member.module_path.as_str())
        .collect();
    // Own non-glob imports by the module that writes them and the name they bind.
    let mut own_bindings: BTreeMap<(&str, &str), Vec<&SeedImport>> = BTreeMap::new();
    for own in own_imports.iter().filter(|own| !own.is_glob) {
        if let (Some(module), Some(bound)) = (own.module.as_deref(), own.bound_name.as_deref()) {
            own_bindings.entry((module, bound)).or_default().push(own);
        }
    }
    let mut seed = BTreeSet::new();
    for import in &own_imports {
        // An import outside every module scope (in a function body) has no module to
        // resolve `self` or `super` in; only a dependency head is seeded from it.
        let path = import.path();
        if import.module.is_none()
            && !path
                .first()
                .is_some_and(|head| dependencies.contains_key(head.as_str()))
        {
            continue;
        }
        let module = import.module.as_deref().unwrap_or("crate");
        let mut seen: BTreeSet<SeedStep> = BTreeSet::new();
        let mut work = vec![SeedStep {
            unit: item.key,
            module: module.to_owned(),
            start: true,
            path,
        }];
        // Units and modules where the whole path was consumed.
        let mut ends: BTreeSet<(CrateKey, String)> = BTreeSet::new();
        let mut steps = 0_usize;
        while let Some(step) = work.pop() {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("frontier seed cancelled"));
            }
            steps += 1;
            if steps > SEED_MAX_STEPS {
                break;
            }
            if step.path.len() > SEED_MAX_PATH_SEGMENTS || !seen.insert(step.clone()) {
                continue;
            }
            let Some((segment, rest)) = step.path.split_first() else {
                ends.insert((step.unit, step.module));
                continue;
            };
            let segment = segment.as_str();
            let rest = rest.to_vec();
            if step.unit == item.key {
                // The consumer's own unit: keywords, the extern prelude and the imports its
                // modules bind, all from its own import rows.
                let next = |unit: CrateKey, module: String, start: bool| SeedStep {
                    unit,
                    module,
                    start,
                    path: rest.clone(),
                };
                match segment {
                    "crate" if step.start => {
                        work.push(next(item.key, "crate".to_owned(), false));
                        continue;
                    }
                    "self" if step.start => {
                        work.push(next(item.key, step.module.clone(), false));
                        continue;
                    }
                    "super" => {
                        if let Some((parent, _)) = step.module.rsplit_once("::") {
                            work.push(next(item.key, parent.to_owned(), false));
                        }
                        continue;
                    }
                    _ => {}
                }
                // A head the importing scope binds itself is not the extern-prelude
                // dependency of that name: edition 2015 resolves `use` paths from the
                // crate root, later editions from the importing module. Local imports are
                // substituted below; a local module is walked as the own unit.
                if step.start {
                    let scope = if edition_2015 {
                        "crate"
                    } else {
                        step.module.as_str()
                    };
                    let local_module = format!("{scope}::{segment}");
                    if module_paths.contains(local_module.as_str())
                        && !own_bindings.contains_key(&(step.module.as_str(), segment))
                    {
                        work.push(next(item.key, local_module, false));
                        continue;
                    }
                    // A binding whose own target is the head itself (`use facade;`,
                    // `use ::facade;`) names the extern-prelude crate and shadows nothing.
                    let shadowed = own_bindings.get(&(scope, segment)).is_some_and(|imports| {
                        imports.iter().any(|import| {
                            !(import.segments.is_empty()
                                && import.imported_name.as_deref() == Some(segment))
                        })
                    });
                    if !shadowed && let Some(&dependency) = dependencies.get(segment) {
                        work.push(next(dependency, "crate".to_owned(), false));
                        continue;
                    }
                }
                let mut bound = false;
                for own in own_bindings
                    .get(&(step.module.as_str(), segment))
                    .into_iter()
                    .flatten()
                {
                    bound = true;
                    let mut path = own.path();
                    path.extend(rest.iter().cloned());
                    work.push(SeedStep {
                        unit: item.key,
                        module: step.module.clone(),
                        start: true,
                        path,
                    });
                }
                if !bound && !step.start {
                    work.push(next(item.key, format!("{}::{segment}", step.module), false));
                }
                continue;
            }
            let mut found = false;
            for (target, target_module, target_name) in
                lookups.named(step.unit, &step.module, segment)?
            {
                found = true;
                if let Some(target) = target {
                    seed_route(
                        &mut seed,
                        item.key,
                        crate_key_from_row(target.clone())?,
                        target_module.clone(),
                        target_name.clone(),
                        &rest,
                        &mut work,
                    );
                }
            }
            if !found {
                for (origin, target, target_module, target_name) in
                    lookups.exports(step.unit, &step.module, segment)?
                {
                    found = true;
                    match (
                        origin.as_str(),
                        target.clone(),
                        target_module.clone(),
                        target_name.clone(),
                    ) {
                        // A local declaration: the name is bound here, so no glob of this
                        // module can supply it.
                        ("declaration", ..) => {
                            // The unit declaring the name is demanded; it is not yet
                            // admitted when the walk reached it through a glob.
                            seed.insert(step.unit);
                            work.push(SeedStep {
                                unit: step.unit,
                                module: format!("{}::{segment}", step.module),
                                start: false,
                                path: rest.clone(),
                            });
                        }
                        (_, Some(target), Some(target_module), Some(target_name)) => seed_route(
                            &mut seed,
                            item.key,
                            crate_key_from_row(target)?,
                            target_module,
                            target_name,
                            &rest,
                            &mut work,
                        ),
                        _ => {}
                    }
                }
            }
            if !found {
                // No row binds the name here; it may arrive through a glob re-export of
                // this module. Retry the same segment in each glob target; a target that
                // does not supply it adds nothing.
                for (target, target_module) in lookups.globs(step.unit, &step.module)? {
                    let Some(target) = target else { continue };
                    work.push(SeedStep {
                        unit: crate_key_from_row(target.clone())?,
                        module: target_module.clone(),
                        start: false,
                        path: step.path.clone(),
                    });
                }
                // The module path itself, for a name only a deeper route knows.
                work.push(SeedStep {
                    unit: step.unit,
                    module: format!("{}::{segment}", step.module),
                    start: false,
                    path: rest,
                });
            }
        }
        if import.is_glob {
            let mut work: Vec<(CrateKey, String)> = ends
                .iter()
                .filter(|(unit, _)| *unit != item.key)
                .cloned()
                .collect();
            let mut seen = ends;
            let mut glob_steps = 0_usize;
            while let Some((unit, module)) = work.pop() {
                if cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("frontier seed cancelled"));
                }
                glob_steps += 1;
                if glob_steps > SEED_MAX_STEPS {
                    break;
                }
                let hits: Vec<SeedGlobHit> = lookups.globs(unit, &module)?.to_vec();
                for (target, target_module) in hits {
                    let Some(target) = target else { continue };
                    let target = crate_key_from_row(target)?;
                    if target != item.key {
                        seed.insert(target);
                    }
                    if seen.insert((target, target_module.clone())) {
                        work.push((target, target_module));
                    }
                }
            }
        }
    }
    seed_statements.add(lookups.executed);
    crate::profiling::note_with(|| {
        format!(
            "rust_crates.seed unit={:?} statements={} requested={}",
            item.key, lookups.executed, lookups.requested
        )
    });
    Ok(seed)
}

static DEMANDS_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT crate_key FROM cr_binding_owners
            UNION {targets}
            UNION SELECT target_crate_key FROM cr_routes
            UNION SELECT target_crate_key FROM cr_imports
            UNION SELECT target_crate_key FROM cr_globs
            UNION SELECT crate_key FROM cr_surface_nodes
            UNION SELECT crate_key FROM cr_surface_requests
            UNION SELECT target_crate_key FROM cr_surface_facts
                WHERE kind IN ('public_module_terminal', 'public_module_edge')
            UNION SELECT unhex(tree.value) FROM cr_gaps AS gap, json_tree(gap.detail) AS tree
                WHERE tree.key='crate' AND tree.type='text'",
        targets = binding_relation::DEMANDED_TARGET_CRATES,
    )
});

fn demand_would_add(
    key: CrateKey,
    consumer: CrateKey,
    unavailable_direct: &BTreeSet<CrateKey>,
    admitted: bool,
) -> bool {
    key != consumer && !unavailable_direct.contains(&key) && !admitted
}

fn demanded_units(conn: &Connection) -> Result<BTreeSet<CrateKey>> {
    let mut demands = topology_statement(conn, &DEMANDS_SQL)?;
    let keys = demands
        .query_map([], |row| row.get::<_, Option<Vec<u8>>>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let demanded: BTreeSet<_> = keys
        .into_iter()
        .flatten()
        .map(crate_key_from_row)
        .collect::<Result<_>>()?;
    Ok(demanded)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn derive_exports(
    conn: &Connection,
    item: &PreparedCrate,
    modules: &[Member],
    placement_gaps: &[Gap],
    gate_decisions: &[super::ItemMacroDecision],
    cfg: &str,
    context: ExportDerivationContext<'_>,
) -> Result<ExportRows> {
    #[cfg(any(test, feature = "test-support"))]
    context
        .s1_events
        .lock()
        .unwrap()
        .push(super::S1Event::ExporterStarted(item.key));
    #[cfg(any(test, feature = "test-support"))]
    crate::profiling::note_with(|| format!("rust_crates.exporter_start unit={:?}", item.key));
    let cancellation = context.cancellation;
    let mut chase_memo = impl_chase::ChaseMemo::new(context.owner);
    let mut capture_memo = ForeignCaptureMemo::new(context.owner);
    capture_memo.request = context.request;
    capture_memo.consumer = item.key;
    capture_memo.cancellation = context.cancellation.clone();
    let mut reads = BTreeMap::new();
    let mut unavailable_direct = BTreeSet::new();
    let direct: BTreeSet<CrateKey> = item
        .dependencies
        .iter()
        .filter_map(|(_, _, key)| *key)
        .collect();
    for key in item.dependencies.iter().filter_map(|(_, _, key)| *key) {
        if key != item.key {
            let read = admit_foreign_unit(conn, context.scheduled, key)?;
            // Missing direct edges are owned by the shared dependency recorder.
            if read.selected.is_some() {
                reads.insert(key, read);
            } else {
                unavailable_direct.insert(key);
            }
        }
    }
    // The crates the consumer's own imports reach through its dependencies' published
    // re-exports, prefetched so a reached owner can enter the first attempt.
    // Body paths with no import row still use the demand restart loop.
    let seed_env = SeedEnv {
        snapshot: context.snapshot,
        cancellation,
        owner: context.owner,
        statements: context.seed_statements,
    };
    let mut speculative_seeded = BTreeSet::new();
    for key in targeted_reexport_seed(conn, item, modules, cfg, &seed_env)? {
        if key == item.key || direct.contains(&key) {
            continue;
        }
        let read = admit_foreign_unit(conn, context.scheduled, key)?;
        if read.selected.is_some() {
            reads.insert(key, read);
            speculative_seeded.insert(key);
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    let mut early_restarts = 0;
    let mut pass = 0_usize;
    let mut restarts: Vec<(CrateKey, &'static str)> = Vec::new();
    loop {
        pass += 1;
        crate::profiling::note_with(|| {
            format!(
                "rust_crates.derive_pass unit={:?} pass={pass} frontier={:?}",
                item.key,
                reads.keys().collect::<Vec<_>>()
            )
        });
        // Selection metadata is supplied once for this staged frontier, never
        // once per reader/key. No identity map survives this derivation attempt.
        capture_memo.identities = summary_identities(
            conn,
            context.snapshot,
            &reads.values().cloned().collect::<Vec<_>>(),
            context.owner,
        )?;
        let mut partitions = CapturePartitions::default();
        let had_speculative = !speculative_seeded.is_empty();
        let attempt = derive_export_frontier(
            conn,
            item,
            modules,
            placement_gaps,
            gate_decisions,
            cfg,
            ExportAttempt {
                unavailable_direct: &unavailable_direct,
                foreign_reads: reads.values().cloned().collect(),
                speculative_units: speculative_seeded.clone(),
                chase_memo: &mut chase_memo,
                captures: &mut capture_memo,
                partitions: &mut partitions,
                cancellation,
                snapshot: context.snapshot,
                budget: context.budget,
            },
        );
        // The staged capture partitions end with the attempt that staged them,
        // on every path. Their charges end only after the rows are deleted.
        conn.execute_batch(
            "DELETE FROM temp.cr_captured_foreign; DELETE FROM temp.cr_captured_secondary;",
        )?;
        if had_speculative {
            conn.execute_batch("DELETE FROM temp.cr_speculative_foreign;")?;
        }
        drop(partitions);
        let mut merge_demands = |promoted: BTreeSet<CrateKey>,
                                 demanded: &BTreeSet<CrateKey>,
                                 capture: Vec<CrateKey>|
         -> Result<bool> {
            for key in promoted {
                assert!(speculative_seeded.remove(&key));
            }
            let mut added = false;
            for (key, cause) in demanded
                .iter()
                .copied()
                .map(|key| (key, "demand"))
                .chain(capture.into_iter().map(|key| (key, "capture")))
            {
                if demand_would_add(
                    key,
                    item.key,
                    &unavailable_direct,
                    reads.contains_key(&key) && !speculative_seeded.contains(&key),
                ) {
                    let was_speculative = speculative_seeded.remove(&key);
                    if let std::collections::btree_map::Entry::Vacant(entry) = reads.entry(key) {
                        entry.insert(admit_foreign_unit(conn, context.scheduled, key)?);
                    } else if !was_speculative {
                        continue;
                    }
                    restarts.push((key, cause));
                    added = true;
                }
            }
            Ok(added)
        };
        let (mut result, promoted, demanded) = match attempt? {
            ExportAttemptResult::Derived(result, promoted, demanded) => {
                (*result, promoted, demanded)
            }
            ExportAttemptResult::DemandsChanged {
                promoted,
                demanded,
                capture,
            } => {
                assert!(merge_demands(promoted, &demanded, capture)?);
                #[cfg(any(test, feature = "test-support"))]
                {
                    early_restarts += 1;
                }
                continue;
            }
            ExportAttemptResult::Unpublished(units) => {
                #[cfg(any(test, feature = "test-support"))]
                note_selected_publications(conn, context.publication_events, item.key)?;
                // A missing publication can be transient, but a split crosswalk
                // is damaged local state. It must not become an external-import
                // boundary after the dependency is omitted from this attempt.
                let mut mismatched: Vec<Vec<u8>> = conn.prepare_cached(
                    "SELECT selected.crate_key FROM temp.cr_foreign selected
                     JOIN main.resolution_unit_summary_versions version
                       ON version.workspace_id=?1 AND version.lang='rust' AND version.generation=?2
                      AND version.unit_key=selected.crate_key
                     JOIN main.rust_resolution_unit_summary_versions crosswalk
                       ON crosswalk.workspace_id=version.workspace_id AND crosswalk.lang=version.lang
                      AND crosswalk.generation=version.generation AND crosswalk.unit_key=version.unit_key
                      AND crosswalk.profile_digest=version.profile_digest AND crosswalk.valid_from=version.valid_from
                     JOIN main.resolution_unit_summaries header ON header.summary_id=crosswalk.summary_id
                     WHERE version.valid_from<=?3 AND (version.valid_until IS NULL OR ?3<version.valid_until)
                       AND (crosswalk.summary_id<>version.summary_id OR header.unit_key<>selected.crate_key
                            OR header.lang<>'rust' OR header.unit_kind<>'rust_crate')"
                )?.query_map(params![context.snapshot.workspace_id.as_str(),context.snapshot.generation.get(),context.snapshot.revision],|row|row.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                mismatched.retain(|key| {
                    crate_key_from_row(key.clone())
                        .map(|key| !speculative_seeded.contains(&key))
                        .unwrap_or(true)
                });
                if !mismatched.is_empty() {
                    return Err(StoreError::corrupt(format!(
                        "selected Rust publication crosswalk disagrees with its generic version or header for units {mismatched:?}"
                    )));
                }
                // A selected dependency whose summary is not published is Unavailable: the
                // consumer records it unsettled and is derived again once it is published.
                // It is never read as a dependency with no name or no containers.
                for unit in units {
                    let read = reads
                        .remove(&unit)
                        .expect("an unpublished unit was selected");
                    if speculative_seeded.remove(&unit) {
                        continue;
                    }
                    restarts.push((unit, "unpublished"));
                    if direct.contains(&unit) {
                        // Missing direct edges are owned by the shared dependency recorder.
                        unavailable_direct.insert(unit);
                    } else {
                        reads.insert(
                            unit,
                            TopologyRead {
                                selected: None,
                                availability: TopologyAvailability::Unavailable,
                                ..read
                            },
                        );
                    }
                }
                continue;
            }
        };
        // These are demands produced by this consumer, not inventories of all
        // routes/exports published by an admitted dependency. A partially
        // resolved alias or conflict still carries the next declaring unit.
        let added = merge_demands(
            promoted,
            &demanded,
            std::mem::take(&mut capture_memo.unread_demands),
        )?;
        if !added {
            crate::profiling::note_with(|| {
                format!(
                    "rust_crates.derive_done unit={:?} passes={pass} restarts={restarts:?}",
                    item.key
                )
            });
            #[cfg(any(test, feature = "test-support"))]
            context.derive_events.lock().unwrap().push(DeriveEvent {
                consumer: item.key,
                passes: pass,
                early_restarts,
                restarts: restarts.clone(),
                frontier: result
                    .foreign_reads
                    .iter()
                    .map(|read| read.unit_key)
                    .collect(),
            });
            // Bootstrap inventory is evidence for an admitted provider only.
            // A non-bootstrap capture, including a negative answer, is a read.
            result.foreign_content = capture_memo.witnesses(|_, _| true).into_inner();
            let bootstrap = |reader: foreign_capture::Reader| {
                use foreign_capture::Reader::*;
                matches!(reader, CrateName | Containers | ReexportSteps | GlobSteps)
            };
            let used: BTreeSet<CrateKey> = direct
                .iter()
                .chain(&demanded)
                .copied()
                .chain(
                    result
                        .foreign_content
                        .iter()
                        .filter(|witness| !bootstrap(witness.reader))
                        .map(|witness| witness.unit_key),
                )
                .collect();
            result.foreign_reads.retain(|read| {
                used.contains(&read.unit_key) || read.availability != TopologyAvailability::Present
            });
            result
                .foreign_content
                .retain(|witness| !bootstrap(witness.reader) || used.contains(&witness.unit_key));
            result.foreign_content_charge = Some(AllocationCharge::acquire_required(
                context.owner,
                result.foreign_content.retained_bytes(),
            ));
            #[cfg(any(test, feature = "test-support"))]
            note_selected_publications(conn, context.publication_events, item.key)?;
            return Ok(result);
        }
    }
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
#[derive(Debug, PartialEq)]
pub struct SelectedExportFixture {
    pub providers: Vec<CrateKey>,
    pub witness_providers: BTreeSet<CrateKey>,
    pub answers: BTreeMap<&'static str, Vec<String>>,
}

/// Exercise the exporter under an explicit scheduler selection. A normal
/// reconcile can repair or drop an unpublished selection before export.
#[cfg(feature = "test-support")]
#[doc(hidden)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test-only exporter fixture staging explicit scheduler selections"
)]
pub fn derive_exports_with_selected_units_for_test(
    store: &super::super::AnalyzerStore,
    snapshot: &WorkspaceSnapshotId,
    consumer: CrateKey,
    modules: &[Member],
    dependencies: Vec<(String, &'static str, Option<CrateKey>)>,
    selected: &[(CrateKey, i64)],
) -> Result<SelectedExportFixture> {
    let snapshots =
        super::super::WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]);
    let conn = store.read_conn_for_workspace(&snapshots)?;
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS rust_schedule_live(
            crate_key BLOB PRIMARY KEY, topology_id INTEGER NOT NULL) WITHOUT ROWID, STRICT;
         DELETE FROM temp.rust_schedule_live;",
    )?;
    let mut insert = conn.prepare_cached("INSERT INTO temp.rust_schedule_live VALUES(?1,?2)")?;
    for (key, topology) in selected {
        insert.execute(params![key.as_slice(), topology])?;
    }
    let item = PreparedCrate {
        key: consumer,
        dependencies,
        manifest_version: None,
        inventory_error: None,
        forced: false,
        target: brokk_bifrost_rust::selected_context::RustCrateTarget {
            name: "consumer".into(),
            kind: super::RustCallerTargetKind::Library,
            edition: RustCargoEdition::Rust2021,
            root_path: modules[0].rel_path.clone().into(),
            manifest_path: "consumer/Cargo.toml".into(),
            configuration_directory: "consumer".into(),
            compile: brokk_bifrost_rust::cargo_config::RustCompileContext::Target(None),
            cfg_atoms: BTreeSet::new(),
            features: BTreeSet::new(),
            feature_projection: Vec::new(),
            dependencies: Vec::new(),
            dropped_dev_dependencies: Vec::new(),
            features_complete: true,
            inventory_complete: true,
            extern_prelude_open: false,
            root_unavailable: None,
            inventory_error: None,
        },
    };
    let budget = &store.cache_budget;
    let rows = derive_exports(
        &conn,
        &item,
        modules,
        &[],
        &[],
        "[]",
        ExportDerivationContext {
            cancellation: &crate::CancellationToken::default(),
            owner: store.retention_budget(),
            request: None,
            snapshot,
            budget,
            scheduled: &selected.iter().map(|(key, _)| *key).collect(),
            publication_events: &budget.rust_publication_events,
            derive_events: &budget.rust_derive_events,
            s1_events: &budget.rust_s1_events,
            seed_statements: &budget.rust_seed_statements,
        },
    )?;
    let spool = rows.products.spool();
    spool.seal()?;
    let mut answers = BTreeMap::new();
    for family in [
        "exports",
        "reexports",
        "imports",
        "gaps",
        "binding_names",
        "binding_alternatives",
        "binding_blockers",
        "public_module_reachability",
    ] {
        let mut values = Vec::new();
        spool.visit(family, 0, |rows, _| {
            values.extend(rows.iter().map(|row| format!("{row:?}")));
            Ok(())
        })?;
        values.sort_unstable();
        answers.insert(family, values);
    }
    Ok(SelectedExportFixture {
        providers: rows
            .foreign_reads
            .iter()
            .map(|read| read.unit_key)
            .collect(),
        witness_providers: rows
            .foreign_content
            .iter()
            .map(|witness| witness.unit_key)
            .collect(),
        answers,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ForeignSelection {
    topology: Option<i64>,
    availability: TopologyAvailability,
}
impl From<&TopologyRead> for ForeignSelection {
    fn from(read: &TopologyRead) -> Self {
        Self {
            topology: read.selected,
            availability: read.availability,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CaptureMemoKey {
    reader: foreign_capture::Reader,
    key: foreign_capture::LookupKey,
    selection: ForeignSelection,
}
impl RetainedBytes for CaptureMemoKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.key.retained_bytes()
            - std::mem::size_of::<foreign_capture::LookupKey>()
    }
}
/// A BTreeMap node holds 11 slots and a split leaves at least 5 occupied, so
/// the worst case reserves 11/5 slots per entry; plus an amortized header.
const PROOF_NODE_SLOT_FACTOR_NUM: usize = 11;
const PROOF_NODE_SLOT_FACTOR_DEN: usize = 5;
const PROOF_NODE_HEADER_BYTES: usize = 16;
/// The charge handle kept per proof in `_proof_charges` plus the Arc and
/// SharedBacking allocation `acquire_required` makes for it.
const PROOF_CHARGE_BOOKKEEPING_BYTES: usize = std::mem::size_of::<AllocationCharge>() + 64;
struct ForeignCaptureMemo {
    request: Option<std::sync::Arc<ForeignVerificationMemo>>,
    consumer: CrateKey,
    cancellation: crate::CancellationToken,
    identities: Vec<(CrateKey, Option<SummaryDigest>)>,
    rows: BudgetRegion<CaptureMemoKey, foreign_capture::KeyCapture>,
    /// One compact proof per logical key: the canonical digest of what was
    /// read. Its readers need exactly the key and the digest: `witnesses()`
    /// persists both as WitnessEvidence and `remember` compares the digest on
    /// a reread. No row payload is kept. The selection is not part of the key:
    /// `selections` holds one per unit and `remember` refuses a change.
    proofs: BTreeMap<(foreign_capture::Reader, foreign_capture::LookupKey), CrateKey>,
    selections: BTreeMap<CrateKey, ForeignSelection>,
    demands: BTreeSet<CrateKey>,
    /// Units added to `demands` since the derive loop last read them. A demand
    /// the loop skipped stays skipped (its frontier only grows), so each pass
    /// reads only the new ones.
    unread_demands: Vec<CrateKey>,
    owner: RetentionBudget,
    // Compact proofs and canonical provenance are required until the attempt
    // finishes. Optional row eviction must not discard actual-read evidence.
    _proof_charges: Vec<AllocationCharge>,
    pressure_rereads: usize,
}
/// The read of `unit` in a derivation frontier. Frontiers come from a map
/// keyed by unit, so they are sorted with one read per unit;
/// ForeignCaptureContext::new asserts it.
fn read_of(reads: &[TopologyRead], unit: CrateKey) -> Option<&TopologyRead> {
    reads
        .binary_search_by_key(&unit, |read| read.unit_key)
        .ok()
        .map(|index| &reads[index])
}

impl ForeignCaptureMemo {
    fn new(owner: &RetentionBudget) -> Self {
        Self {
            request: None,
            consumer: [0; 32],
            cancellation: crate::CancellationToken::default(),
            identities: Vec::new(),
            rows: owner.region("store.rust-topology-capture-attempt", None),
            proofs: BTreeMap::new(),
            selections: BTreeMap::new(),
            demands: BTreeSet::new(),
            unread_demands: Vec::new(),
            owner: owner.clone(),
            _proof_charges: Vec::new(),
            pressure_rereads: 0,
        }
    }
    fn demand(&mut self, unit: CrateKey) {
        if self.demands.insert(unit) {
            self.unread_demands.push(unit);
        }
    }
    fn capture(
        &mut self,
        conn: &Connection,
        reader: foreign_capture::Reader,
        keys: &[foreign_capture::LookupKey],
        reads: &[TopologyRead],
    ) -> Result<ChargedWitnesses> {
        if let Some(request) = self.request.clone() {
            let mut grouped = BTreeMap::<CrateKey, BTreeSet<foreign_capture::LookupKey>>::new();
            for key in keys {
                self.demand(key.unit_key());
                if read_of(reads, key.unit_key()).is_some() {
                    grouped
                        .entry(key.unit_key())
                        .or_default()
                        .insert(key.clone());
                }
            }
            let mut witnesses = ChargedWitnesses::empty();
            for (unit, keys) in grouped {
                let selection = read_of(reads, unit).expect("admitted demand");
                // Sorted by unit: summary_identities builds it.
                let summary_identity = self.identities[self
                    .identities
                    .binary_search_by_key(&unit, |(key, _)| *key)
                    .expect("staged identity")]
                .1;
                let keys: Vec<_> = keys.into_iter().collect();
                let (captured, _, _) = request.capture(
                    conn,
                    &keys,
                    reader,
                    ForeignVerificationContext {
                        consumer: self.consumer,
                        selection,
                        summary_identity,
                        reads,
                        cancellation: &self.cancellation,
                    },
                )?;
                witnesses.extend(&self.owner, captured);
            }
            self.remember(reads, &witnesses)?;
            return Ok(witnesses);
        }
        let mut captured = BTreeMap::new();
        let mut missing = Vec::new();
        for key in keys {
            self.demand(key.unit_key());
            let Some(read) = read_of(reads, key.unit_key()) else {
                // Let the exact unit frontier admit this key before retrying;
                // missing admission must never turn into a cached absence.
                continue;
            };
            let selection = ForeignSelection::from(read);
            if let Some(previous) = self.selections.insert(key.unit_key(), selection)
                && previous != selection
            {
                return Err(StoreError::corrupt(format!(
                    "Rust foreign selection changed during capture: {key:?}, old={previous:?}, new={selection:?}"
                )));
            }
            let memo_key = CaptureMemoKey {
                reader,
                key: key.clone(),
                selection,
            };
            if let Some(row) = self.rows.get(&memo_key) {
                assert_eq!(
                    self.selections[&key.unit_key()],
                    memo_key.selection,
                    "memo reuse must match the current selected topology and availability"
                );
                captured.insert(key.clone(), (*row).clone());
            } else {
                if self.proofs.contains_key(&(reader, key.clone())) {
                    self.pressure_rereads += 1;
                }
                missing.push(key.clone());
            }
        }
        // Resident keys are never re-read under normal capacity. The owner
        // rule requires recomputation after eviction/refusal; use the SAME
        // lookup SELECT and validate its digest against the first read below.
        let fresh =
            foreign_capture::capture(conn, reader, &missing, &self.owner, &self.cancellation)?;
        self.remember(reads, &fresh)?;
        for witness in fresh {
            for row in witness.captures {
                captured.insert(row.key.clone(), row);
            }
        }
        Ok(ChargedWitnesses::new(
            &self.owner,
            foreign_capture::witnesses(reader, captured.into_values().collect()),
        ))
    }
    fn remember(
        &mut self,
        reads: &[TopologyRead],
        witnesses: &[foreign_capture::Witness],
    ) -> Result<()> {
        for witness in witnesses {
            let read = read_of(reads, witness.unit_key)
                .expect("each foreign capture has a recorded unit selection");
            let selection = ForeignSelection::from(read);
            if let Some(previous) = self.selections.insert(read.unit_key, selection)
                && previous != selection
            {
                return Err(StoreError::corrupt(format!(
                    "Rust foreign selection changed before recording capture: {read:?}, previous={previous:?}"
                )));
            }
            for row in &witness.captures {
                assert_eq!(row.key.unit_key(), read.unit_key);
                let key = (witness.reader, row.key.clone());
                let digest = foreign_capture::key_digest(witness.reader, row);
                if let Some(previous) = self.proofs.get(&key) {
                    if previous != &digest {
                        return Err(StoreError::corrupt(format!(
                            "Rust foreign capture changed after eviction: reader={:?}, key={:?}, selection={selection:?}, old={previous:?}, new={digest:?}",
                            witness.reader, row.key
                        )));
                    }
                } else {
                    // One BTreeMap entry: the owned key, the reader tag and
                    // the digest, plus node slack (nodes are at least half
                    // full). It is not a region entry, so no region overhead.
                    let slot =
                        std::mem::size_of::<(foreign_capture::Reader, foreign_capture::LookupKey)>(
                        ) + std::mem::size_of::<CrateKey>();
                    let heap = row.key.retained_bytes()
                        - std::mem::size_of::<foreign_capture::LookupKey>();
                    let bytes = heap
                        + slot * PROOF_NODE_SLOT_FACTOR_NUM / PROOF_NODE_SLOT_FACTOR_DEN
                        + PROOF_NODE_HEADER_BYTES
                        + PROOF_CHARGE_BOOKKEEPING_BYTES;
                    self._proof_charges
                        .push(AllocationCharge::acquire_required(&self.owner, bytes));
                    self.proofs.insert(key, digest);
                }
                let memo_key = CaptureMemoKey {
                    reader: witness.reader,
                    key: row.key.clone(),
                    selection,
                };
                if self.request.is_none() && self.rows.get(&memo_key).is_none() {
                    self.rows.insert(memo_key, row.clone());
                }
            }
        }
        Ok(())
    }
    fn witnesses(
        &self,
        retain: impl Fn(foreign_capture::Reader, CrateKey) -> bool,
    ) -> Accounted<Vec<foreign_capture::WitnessEvidence>> {
        let mut by_reader: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for ((reader, key), digest) in &self.proofs {
            assert!(
                self.selections.contains_key(&key.unit_key()),
                "every proof belongs to a unit with a recorded selection"
            );
            if !retain(*reader, key.unit_key()) {
                continue;
            }
            by_reader
                .entry(*reader)
                .or_default()
                .push((key.clone(), *digest));
        }
        let witnesses = by_reader
            .into_iter()
            .flat_map(|(reader, keys)| foreign_capture::evidence(reader, keys))
            .collect::<Vec<_>>();
        // Acquire the returned allocation's charge before this memo releases
        // its own proof charges. Publication moves the value and guard together.
        Accounted::charged_required(&self.owner, witnesses)
    }
}
impl Drop for ForeignCaptureMemo {
    fn drop(&mut self) {
        self.rows.invalidate_all();
        if self.pressure_rereads != 0 {
            crate::profiling::note_with(|| {
                format!(
                    "rust_crates.capture_pressure_rereads count={}",
                    self.pressure_rereads
                )
            });
        }
    }
}

fn captured_writer_sql(reader: foreign_capture::Reader, writer: &str) -> String {
    format!(
        "-- {}\nWITH {}\n{writer}",
        reader.as_str(),
        reader.captured_rows_cte()
    )
}
/// The witnesses one capture hands to its writer or verifier. They are copies
/// of charged memo rows, or rows read fresh while the memo keeps its own
/// charged copy, so they carry a required charge for as long as they live.
struct ChargedWitnesses {
    witnesses: Vec<foreign_capture::Witness>,
    _charges: Vec<AllocationCharge>,
}
impl ChargedWitnesses {
    fn new(owner: &RetentionBudget, witnesses: Vec<foreign_capture::Witness>) -> Self {
        let mut charged = Self::empty();
        charged.extend(owner, witnesses);
        charged
    }

    fn empty() -> Self {
        Self {
            witnesses: Vec::new(),
            _charges: Vec::new(),
        }
    }

    /// Append one batch and charge it now: its retained captures and the
    /// vector's slot growth. A caller that accumulates several providers'
    /// captures keeps each batch charged while it acquires the next one, so
    /// that provider's optional memo admission sees the live clones.
    fn extend(&mut self, owner: &RetentionBudget, batch: Vec<foreign_capture::Witness>) {
        let slots = self.witnesses.capacity();
        let bytes = batch
            .iter()
            .map(|witness| witness.captures.retained_bytes())
            .sum::<usize>();
        self.witnesses.extend(batch);
        let grown =
            (self.witnesses.capacity() - slots) * std::mem::size_of::<foreign_capture::Witness>();
        self._charges
            .push(AllocationCharge::acquire_required(owner, bytes + grown));
    }
}
impl std::ops::Deref for ChargedWitnesses {
    type Target = Vec<foreign_capture::Witness>;
    fn deref(&self) -> &Self::Target {
        &self.witnesses
    }
}

struct ForeignCaptureContext<'a> {
    // OWNERS_SQL constructs foreign module owners from this exact container
    // capture. Reuse these demanded keys, not another copy of their raw rows.
    module_demands: Option<Vec<foreign_capture::LookupKey>>,
    speculative_units: BTreeSet<CrateKey>,
    promoted_speculative: BTreeSet<CrateKey>,
    speculative_containers: ChargedWitnesses,
    module_demand_charge: Option<AllocationCharge>,
    binding_demands: Option<Vec<foreign_capture::LookupKey>>,
    binding_demand_charge: Option<AllocationCharge>,
    // Heap bytes of the binding demand keys, kept with each round's changes so
    // the charge does not walk every accumulated key.
    binding_demand_heap: usize,
    subject_demands: Option<Vec<foreign_capture::LookupKey>>,
    subject_demand_charge: Option<AllocationCharge>,
    collecting_node_demands: Option<NodeDemandCollection>,
    finalized_demands: Option<FinalizedDemands>,
    loaded_primary: [Option<[u8; 32]>; foreign_capture::Reader::ALL.len()],
    loaded_primary_nonempty: [bool; foreign_capture::Reader::ALL.len()],
    secondary_nonempty: bool,
    // The staged TEMP partitions' required charges, one per reader in
    // cr_captured_foreign and one for cr_captured_secondary, held in the
    // caller's CapturePartitions. Each is replaced when its partition is
    // restaged and ends when the caller drops them after deleting the rows.
    primary_partitions:
        &'a mut [Option<foreign_capture::StagedPartition>; foreign_capture::Reader::ALL.len()],
    secondary_partition: &'a mut Option<foreign_capture::StagedPartition>,
    memo: &'a mut ForeignCaptureMemo,
    reads: &'a [TopologyRead],
}
/// The charges of the staged TEMP capture partitions. Whoever deletes the
/// partitions owns this, so the charges outlive the attempt that staged the
/// rows on every path and end only after the rows are cleared.
#[derive(Default)]
struct CapturePartitions {
    primary: [Option<foreign_capture::StagedPartition>; foreign_capture::Reader::ALL.len()],
    secondary: Option<foreign_capture::StagedPartition>,
}
impl<'a> ForeignCaptureContext<'a> {
    /// Replace `reader`'s partition of `temp.cr_captured_foreign` with the hit
    /// rows of `witnesses`, charged to the owner budget for as long as it is
    /// staged. Returns the number of staged rows.
    fn stage_primary(
        &mut self,
        conn: &Connection,
        reader: foreign_capture::Reader,
        witnesses: &[foreign_capture::Witness],
        signature: [u8; 32],
    ) -> Result<usize> {
        let idx = reader.family_index();
        if self.loaded_primary_nonempty[idx] {
            conn.prepare_cached("DELETE FROM temp.cr_captured_foreign WHERE reader=?1")?
                .execute([idx as i64])?;
        }
        // A cancelled staging leaves this reader's rows empty.
        self.loaded_primary[idx] = None;
        self.loaded_primary_nonempty[idx] = false;
        self.primary_partitions[idx] = None;
        let staged = reader.populate_temp_primary(
            conn,
            witnesses,
            &self.memo.owner,
            &self.memo.cancellation,
        )?;
        let rows = staged.rows;
        self.primary_partitions[idx] = Some(staged);
        self.loaded_primary[idx] = Some(signature);
        self.loaded_primary_nonempty[idx] = rows > 0;
        Ok(rows)
    }

    fn new(
        memo: &'a mut ForeignCaptureMemo,
        reads: &'a [TopologyRead],
        partitions: &'a mut CapturePartitions,
    ) -> Self {
        assert!(
            reads
                .windows(2)
                .all(|pair| pair[0].unit_key < pair[1].unit_key),
            "a capture frontier is sorted with one read per unit: {reads:?}"
        );
        Self {
            module_demands: None,
            speculative_units: BTreeSet::new(),
            promoted_speculative: BTreeSet::new(),
            speculative_containers: ChargedWitnesses::empty(),
            module_demand_charge: None,
            binding_demands: None,
            binding_demand_charge: None,
            binding_demand_heap: 0,
            subject_demands: None,
            subject_demand_charge: None,
            collecting_node_demands: None,
            finalized_demands: None,
            loaded_primary: [None; foreign_capture::Reader::ALL.len()],
            loaded_primary_nonempty: [true; foreign_capture::Reader::ALL.len()],
            secondary_nonempty: true,
            primary_partitions: &mut partitions.primary,
            secondary_partition: &mut partitions.secondary,
            memo,
            reads,
        }
    }
}
// Collection cannot serve a final reader until the binding worklist drains.
#[derive(Default)]
struct NodeDemandCollection {
    subjects: BTreeSet<foreign_capture::LookupKey>,
    explicit_names: BTreeSet<foreign_capture::LookupKey>,
    // Heap bytes of both sets' keys, added as each new key is inserted, so a
    // pass's charge costs its delta instead of a walk of every key.
    key_heap: usize,
    _charge: Option<AllocationCharge>,
}
struct FinalizedDemands {
    subjects: Option<Vec<foreign_capture::LookupKey>>,
    explicit_names: Option<Vec<foreign_capture::LookupKey>>,
    rankless: Option<Vec<foreign_capture::LookupKey>>,
    _charge: Option<AllocationCharge>,
}
impl FinalizedDemands {
    fn recharge(&mut self, owner: &RetentionBudget) {
        let bytes = [&self.subjects, &self.explicit_names, &self.rankless]
            .into_iter()
            .filter_map(Option::as_ref)
            .map(RetainedBytes::retained_bytes)
            .sum();
        self._charge = None;
        self._charge = Some(AllocationCharge::acquire_required(owner, bytes));
    }
}
// Keep module and name separate: final explicit-name demands cannot be
// reconstructed by parsing the joined subject string. Any eligible owner
// supplies the certificate demand when logical names have multiple owners.
const BINDING_NAME_DELTA_DEMANDS_SQL: &str = "SELECT o.crate_key,o.module_path,n.namespace,n.name,
 MAX(o.blob_id=0 AND o.binder_scope=0)
 FROM cr_binding_name_delta n JOIN cr_binding_owners o USING(owner)
 WHERE o.crate_key<>(SELECT crate_key FROM cr_identity)
 GROUP BY o.crate_key,o.module_path,n.namespace,n.name";

// A context's first refresh records the complete BindingForeign demand
// SELECT: the binding tables can hold names from before this context.
// RETURNING decodes each historical key once per binding attempt.
static BINDING_DEMAND_COMPLETE_SQL: LazyLock<String> = LazyLock::new(|| {
    let demand = foreign_capture::Reader::BindingForeign
        .demand_sql()
        .trim_end()
        .strip_suffix(';')
        .expect("binding demand SELECT terminator");
    format!(
        "WITH demanded(crate_key,kind,module_path,namespace,name) AS ({demand})
         INSERT INTO cr_binding_capture_demands
         SELECT crate_key,kind,module_path,COALESCE(namespace,''),COALESCE(name,'')
         FROM demanded WHERE true ON CONFLICT DO NOTHING
         RETURNING crate_key,kind,module_path,namespace,name"
    )
});
// Later refreshes apply the same SELECT only to the foreign root-owner names
// and glob targets queued since the previous refresh. Names and globs are only
// inserted while a binding attempt runs, so these rows plus the recorded
// history equal the complete SELECT; the test-support oracle checks that on
// every refresh.
const BINDING_DEMAND_ADDITIONS_SQL: &str =
    "WITH demanded(crate_key,kind,module_path,namespace,name) AS (
 SELECT o.crate_key,'module',o.module_path,'','' FROM cr_binding_demand_globs queued
 JOIN cr_binding_owners o ON o.owner=queued.owner
 UNION SELECT o.crate_key,'name',o.module_path,n.namespace,n.name FROM cr_binding_demand_names n
 JOIN cr_binding_owners o USING(owner)
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_globs g WHERE g.target_owner=o.owner))
 INSERT INTO cr_binding_capture_demands SELECT * FROM demanded WHERE true ON CONFLICT DO NOTHING
 RETURNING crate_key,kind,module_path,namespace,name";

impl ForeignCaptureContext<'_> {
    fn promote_speculative(&mut self, conn: &Connection, key: CrateKey) -> Result<()> {
        assert!(self.speculative_units.remove(&key));
        self.promoted_speculative.insert(key);
        topology_statement(
            conn,
            "DELETE FROM cr_speculative_foreign WHERE crate_key=?1",
        )?
        .execute([key.as_slice()])?;
        let index = self
            .speculative_containers
            .binary_search_by_key(&key, |witness| witness.unit_key)
            .expect("the speculative unit's container inventory was captured");
        let witness = &self.speculative_containers[index];
        self.memo
            .remember(self.reads, std::slice::from_ref(witness))?;
        let keys = self
            .module_demands
            .as_mut()
            .expect("container inventory is staged");
        keys.extend(container_module_demands(witness));
        keys.sort_unstable();
        keys.dedup();
        self.module_demand_charge = None;
        self.module_demand_charge = Some(AllocationCharge::acquire_required(
            &self.memo.owner,
            keys.retained_bytes(),
        ));
        Ok(())
    }

    fn begin_binding_demands(&mut self) {
        assert!(
            self.collecting_node_demands.is_none(),
            "a binding producer must finish before another begins"
        );
        // Binding CLEAR_SQL also clears SQL history. Drop the corresponding
        // Rust keys and charges before this producer collects its own stream.
        self.finalized_demands = None;
        self.binding_demands = None;
        self.binding_demand_charge = None;
        self.binding_demand_heap = 0;
        self.subject_demands = None;
        self.subject_demand_charge = None;
        self.collecting_node_demands = Some(NodeDemandCollection::default());
    }

    fn gap_name_demands(&mut self, conn: &Connection) -> Result<Vec<foreign_capture::LookupKey>> {
        use foreign_capture::LookupKey;
        assert!(
            self.finalized_demands.is_none(),
            "name deltas cannot follow finalization"
        );
        let collecting = self
            .collecting_node_demands
            .as_mut()
            .expect("binding producer started collection");
        let mut statement = topology_statement(conn, BINDING_NAME_DELTA_DEMANDS_SQL)?;
        let mut rows = statement.query([])?;
        let mut subjects = BTreeSet::new();
        while let Some(row) = rows.next()? {
            let unit_key = crate_key_from_row(row.get(0)?)?;
            let module_path: String = row.get(1)?;
            let namespace: String = row.get(2)?;
            let name: String = row.get(3)?;
            let module_owner: bool = row.get(4)?;
            let subject = LookupKey::BindingSubject {
                unit_key,
                subject: format!("{module_path}::{name}"),
                namespace: namespace.clone(),
            };
            let key_heap =
                |key: &LookupKey| key.retained_bytes() - std::mem::size_of::<LookupKey>();
            // Measure the stored clone: its capacity can differ from the original's.
            let stored = subject.clone();
            let bytes = key_heap(&stored);
            if collecting.subjects.insert(stored) {
                collecting.key_heap += bytes;
            }
            subjects.insert(subject);
            if module_owner && matches!(namespace.as_str(), "type" | "value") {
                let name = LookupKey::Name {
                    unit_key,
                    module_path,
                    namespace,
                    name,
                };
                let bytes = key_heap(&name);
                if collecting.explicit_names.insert(name) {
                    collecting.key_heap += bytes;
                }
            }
        }
        let mut heap = crate::analyzer::store::cache_budget::RetainedHeap::allocated();
        heap.btree_set(&collecting.subjects);
        heap.btree_set(&collecting.explicit_names);
        heap.add(collecting.key_heap);
        #[cfg(any(test, feature = "test-support"))]
        assert_eq!(
            collecting.key_heap,
            collecting
                .subjects
                .iter()
                .chain(&collecting.explicit_names)
                .map(|key| key.retained_bytes() - std::mem::size_of::<LookupKey>())
                .sum::<usize>(),
            "the running key heap equals a walk of both sets"
        );
        collecting._charge = None;
        collecting._charge = Some(AllocationCharge::acquire_required(
            &self.memo.owner,
            heap.bytes(),
        ));
        #[cfg(any(test, feature = "test-support"))]
        assert_eq!(
            subjects,
            foreign_capture::demand_keys_oracle(conn, foreign_capture::Reader::GapNames)?,
            "structured delta projection preserves every subject demand"
        );
        Ok(subjects.into_iter().collect())
    }

    fn finalize_binding_demands(&mut self, conn: &Connection) -> Result<()> {
        assert!(
            self.finalized_demands.is_none(),
            "binding demands finalize once"
        );
        let NodeDemandCollection {
            subjects,
            explicit_names,
            key_heap: _,
            _charge,
        } = self
            .collecting_node_demands
            .take()
            .expect("binding producer must collect before finalizing");
        #[cfg(any(test, feature = "test-support"))]
        {
            use foreign_capture::Reader;
            assert_eq!(
                subjects,
                foreign_capture::demand_keys_oracle(conn, Reader::Uncertain)?,
                "drained name deltas must equal the final binding-node subjects"
            );
            assert_eq!(
                explicit_names,
                foreign_capture::demand_keys_oracle(conn, Reader::ExplicitNames)?,
                "drained eligible names must equal the final explicit-name demands"
            );
            let pending: bool = topology_statement(
                conn,
                "/* debug-only */ SELECT EXISTS(SELECT 1 FROM cr_binding_name_next)",
            )?
            .query_row([], |row| row.get(0))?;
            assert!(
                !pending,
                "binding name queue must drain before finalization"
            );
        }
        // The connection is needed only by test-build equality oracles.
        let _ = conn;
        drop(_charge);
        let mut finalized = FinalizedDemands {
            subjects: Some(subjects.into_iter().collect()),
            explicit_names: Some(explicit_names.into_iter().collect()),
            rankless: None,
            _charge: None,
        };
        finalized.recharge(&self.memo.owner);
        self.finalized_demands = Some(finalized);
        Ok(())
    }

    fn refresh_binding_demands(&mut self, conn: &Connection) -> Result<usize> {
        use foreign_capture::LookupKey;
        let additions_sql = if self.binding_demands.is_none() {
            // A new context can reuse a connection whose previous attempt left
            // historical keys. Initial setup already created this TEMP table.
            topology_statement(conn, "DELETE FROM cr_binding_capture_demands")?.execute([])?;
            self.binding_demand_heap = 0;
            BINDING_DEMAND_COMPLETE_SQL.as_str()
        } else {
            BINDING_DEMAND_ADDITIONS_SQL
        };
        let key_heap = |key: &LookupKey| key.retained_bytes() - std::mem::size_of::<LookupKey>();
        let additions = foreign_capture::demand_keys_sql(conn, additions_sql, [])?;
        topology_statement(conn, "DELETE FROM cr_binding_demand_names")?.execute([])?;
        topology_statement(conn, "DELETE FROM cr_binding_demand_globs")?.execute([])?;
        let added = additions.len();
        let keys = self.binding_demands.get_or_insert_with(Vec::new);
        if added != 0 {
            let broadened: BTreeSet<_> = additions
                .iter()
                .filter_map(|key| match key {
                    LookupKey::Module {
                        unit_key,
                        module_path,
                    } => Some((*unit_key, module_path.as_str())),
                    _ => None,
                })
                .collect();
            // The first incoming glob replaces named requests even when no
            // name was added this round. Historical proof keys stay untouched.
            let heap = &mut self.binding_demand_heap;
            keys.retain(|key| {
                let keep = match key {
                    LookupKey::Name {
                        unit_key,
                        module_path,
                        ..
                    } => !broadened.contains(&(*unit_key, module_path.as_str())),
                    _ => true,
                };
                if !keep {
                    *heap -= key_heap(key);
                }
                keep
            });
            // Both are sorted and distinct: merge instead of sorting again.
            let mut merged = Vec::with_capacity(keys.len() + added);
            let mut existing = std::mem::take(keys).into_iter().peekable();
            for addition in additions {
                while existing.peek().is_some_and(|key| *key < addition) {
                    merged.push(existing.next().expect("peeked key"));
                }
                if existing.peek() == Some(&addition) {
                    continue;
                }
                *heap += key_heap(&addition);
                merged.push(addition);
            }
            merged.extend(existing);
            *keys = merged;
        }
        if added != 0 || self.binding_demand_charge.is_none() {
            let bytes = std::mem::size_of::<Vec<LookupKey>>()
                + brokk_bifrost_core::allocation_size::allocation_size(
                    keys.capacity() * std::mem::size_of::<LookupKey>(),
                )
                + self.binding_demand_heap;
            self.binding_demand_charge = None;
            self.binding_demand_charge =
                Some(AllocationCharge::acquire_required(&self.memo.owner, bytes));
        }
        #[cfg(any(test, feature = "test-support"))]
        assert_eq!(
            keys.iter().cloned().collect::<BTreeSet<_>>(),
            foreign_capture::demand_keys_oracle(conn, foreign_capture::Reader::BindingForeign)?,
            "read-once additions must reconstruct the complete current binding demand"
        );
        #[cfg(any(test, feature = "test-support"))]
        {
            assert!(
                keys.windows(2).all(|pair| pair[0] < pair[1]),
                "merged binding demands stay sorted and distinct"
            );
            assert_eq!(
                self.binding_demand_charge
                    .as_ref()
                    .expect("binding demands are charged")
                    .bytes(),
                keys.retained_bytes() as u64,
                "the running binding demand charge equals the keys' retained bytes"
            );
        }
        Ok(added)
    }
}

fn captured_witnesses_sql(reader: foreign_capture::Reader) -> String {
    match reader {
        foreign_capture::Reader::AuthorityAlternatives => {
            include_str!("rust_crate_captured_authority_witnesses.sql")
                .replace("{provenance}", BINDING_PROVENANCE_SELECT_SQL)
        }
        foreign_capture::Reader::Ambiguity => {
            include_str!("rust_crate_captured_ambiguity_witnesses.sql").to_owned()
        }
        _ => String::new(),
    }
}
fn captured_statement_sql(reader: foreign_capture::Reader, template: &str) -> String {
    let primary = reader.captured_rows_cte();
    let secondary = reader.captured_secondary_cte();
    let witnesses = captured_witnesses_sql(reader);
    assert!(!template.contains("{witnesses}") || !witnesses.is_empty());
    // Equal writer shapes can have distinct demanded key sets. Keep their
    // statement identities distinct without copying a foreign predicate.
    let writer = template
        .replace("{captured}", &primary)
        .replace("{secondary}", &secondary)
        .replace(
            "{rankless_conflicts}",
            include_str!("rust_crate_captured_rankless_conflicts.sql"),
        )
        .replace("{witnesses}", &witnesses);
    format!("-- {}\n{writer}", reader.as_str())
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn captured_writer_json_oracle_sql(
    reader: foreign_capture::Reader,
    writer: &str,
) -> String {
    let sql = writer.replace(
        &reader.captured_rows_cte(),
        &reader.captured_rows_json_cte(),
    );
    if sql.contains("captured_secondary") {
        sql.replace(
            &reader.captured_secondary_cte(),
            &reader.captured_secondary_json_cte(),
        )
    } else {
        sql
    }
}

static AMBIGUITY_SECONDARY_DEMAND_SQL: LazyLock<String> = LazyLock::new(|| {
    let reader = foreign_capture::Reader::Ambiguity;
    format!(
        "WITH RECURSIVE {}, {}, {} {}",
        reader.captured_rows_cte(),
        include_str!("rust_crate_captured_rankless_conflicts.sql"),
        captured_witnesses_sql(reader),
        reader
            .secondary_demand_sql()
            .expect("ambiguity secondary demand")
    )
});

fn witnesses_signature(witnesses: &[foreign_capture::Witness]) -> [u8; 32] {
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"bifrost-rust-captured-temp:v1",
    );
    hash.sequence("witnesses", witnesses, |hash, witness| {
        hash.value(&witness.unit_key);
        hash.value(&witness.digest);
    });
    hash.finish()
}
fn captured_writer_reader(sql: &str) -> Option<foreign_capture::Reader> {
    use foreign_capture::Reader::*;
    static WRITERS: std::sync::LazyLock<
        std::collections::HashMap<&'static str, foreign_capture::Reader>,
    > = std::sync::LazyLock::new(|| {
        std::collections::HashMap::from([
            (INSERT_FOREIGN_SQL.as_str(), CrateName),
            (CONTAINERS_SQL.as_str(), Containers),
            (FOREIGN_REEXPORT_STEPS_SQL.as_str(), ReexportSteps),
            (FOREIGN_GLOB_STEPS_SQL.as_str(), GlobSteps),
            (
                CANONICAL_DEPENDENCY_DECLARATIONS_SQL.as_str(),
                CanonicalDeclarations,
            ),
            #[cfg(any(test, feature = "test-support"))]
            (DEPENDENCY_EXPORTS_SQL.as_str(), DependencyExports),
            (MACRO_USE_IMPORTS_SQL.as_str(), MacroUse),
            (PUBLIC_SURFACE_BINDINGS_SQL.as_str(), SurfaceBindings),
            (PUBLIC_SURFACE_LOOKUP_SQL.as_str(), SurfaceLookup),
            (PUBLIC_SURFACE_ALIASES_SQL.as_str(), SurfaceAliases),
            (
                PUBLIC_SURFACE_LOOKUP_ALIASES_SQL.as_str(),
                SurfaceLookupAliases,
            ),
            (PUBLIC_SURFACE_GLOBS_SQL.as_str(), SurfaceGlobs),
            (PUBLIC_SURFACE_INVENTORIES_SQL.as_str(), SurfaceInventories),
            (binding_relation::FOREIGN_SQL.as_str(), BindingForeign),
            (
                binding_relation::FOREIGN_CONFLICT_SQL.as_str(),
                ForeignConflict,
            ),
            (binding_relation::FOREIGN_OPEN_SQL.as_str(), BindingOpen),
            (binding_relation::FOREIGN_MACRO_SQL.as_str(), BindingMacro),
            (binding_relation::FOREIGN_ROOT_SQL.as_str(), BindingRoot),
            (binding_relation::UNPROVEN_SQL.as_str(), Unproven),
            (binding_relation::UNCERTAIN_SQL.as_str(), Uncertain),
            (binding_relation::AMBIGUITY_SQL.as_str(), Ambiguity),
            (binding_relation::PENDING_SQL.as_str(), Pending),
            (binding_relation::GAP_NAMES_SQL.as_str(), GapNames),
            (binding_authority::BLOCKERS_SQL.as_str(), AuthorityBlockers),
            (
                binding_authority::EXPLICIT_NAMES_SQL.as_str(),
                ExplicitNames,
            ),
            (
                binding_authority::ALTERNATIVES_SQL.as_str(),
                AuthorityAlternatives,
            ),
        ])
    });
    WRITERS.get(sql).copied()
}
#[cfg(test)]
fn capture_parameters(
    conn: &Connection,
    foreign: &mut ForeignCaptureContext<'_>,
    reader: foreign_capture::Reader,
) -> Result<(usize, usize)> {
    materialize_captured(conn, foreign, reader, true, None)
}

fn container_module_demands(
    witness: &foreign_capture::Witness,
) -> impl Iterator<Item = foreign_capture::LookupKey> + '_ {
    witness.captures.iter().flat_map(|capture| {
        capture.rows.iter().filter_map(|row| {
            let foreign_capture::CanonicalValue::Text(module_path) = &row.canonical[0] else {
                panic!("container path schema")
            };
            (!module_path.is_empty()).then(|| foreign_capture::LookupKey::Module {
                unit_key: witness.unit_key,
                module_path: module_path.clone(),
            })
        })
    })
}

fn capture_primary_witnesses(
    conn: &Connection,
    foreign: &mut ForeignCaptureContext<'_>,
    reader: foreign_capture::Reader,
) -> Result<ChargedWitnesses> {
    use foreign_capture::Reader;
    if reader == Reader::GapNames {
        assert!(
            foreign.finalized_demands.is_none(),
            "name producer cannot run after finalization"
        );
    }
    let module_reader = matches!(
        reader,
        Reader::BindingRoot | Reader::Pending | Reader::AuthorityBlockers
    );
    let keys: Vec<_> = if module_reader && let Some(keys) = foreign.module_demands.as_ref() {
        #[cfg(any(test, feature = "test-support"))]
        assert_eq!(
            keys.iter().cloned().collect::<BTreeSet<_>>(),
            foreign_capture::demand_keys_oracle(conn, reader)?,
            "foreign module owners must be exactly the captured container set"
        );
        keys.clone()
    } else if reader == Reader::BindingForeign {
        foreign.refresh_binding_demands(conn)?;
        foreign
            .binding_demands
            .as_ref()
            .expect("refreshed binding demands")
            .clone()
    } else if reader == Reader::BindingMacro
        && let Some(keys) = foreign.binding_demands.as_ref()
    {
        #[cfg(any(test, feature = "test-support"))]
        assert_eq!(
            keys.iter().cloned().collect::<BTreeSet<_>>(),
            foreign_capture::demand_keys_oracle(conn, reader)?,
            "paired foreign writers do not change module/name demand"
        );
        keys.clone()
    } else if reader == Reader::ForeignConflict
        && let Some(keys) = foreign.subject_demands.take()
    {
        #[cfg(any(test, feature = "test-support"))]
        assert_eq!(
            keys.iter().cloned().collect::<BTreeSet<_>>(),
            foreign_capture::demand_keys_oracle(conn, reader)?,
            "paired gap and conflict writers do not change subject demand"
        );
        foreign.subject_demand_charge = None;
        keys
    } else if reader == Reader::GapNames && foreign.collecting_node_demands.is_some() {
        foreign.gap_name_demands(conn)?
    } else if matches!(
        reader,
        Reader::Unproven | Reader::Uncertain | Reader::Ambiguity | Reader::ExplicitNames
    ) && let Some(finalized) = foreign.finalized_demands.as_mut()
    {
        assert!(
            foreign.collecting_node_demands.is_none(),
            "finalized demand reuse cannot overlap an active producer"
        );
        let keys = match reader {
            Reader::Unproven => {
                assert!(
                    finalized.subjects.is_some(),
                    "rankless producer precedes ambiguity consumption"
                );
                if finalized.rankless.is_none() {
                    finalized.rankless = Some(
                        foreign_capture::demand_keys(conn, reader)?
                            .into_iter()
                            .collect(),
                    );
                    finalized.recharge(&foreign.memo.owner);
                }
                finalized
                    .rankless
                    .as_ref()
                    .expect("rankless demand initialized")
                    .clone()
            }
            Reader::Uncertain => finalized
                .subjects
                .as_ref()
                .expect("uncertainty precedes ambiguity consumption")
                .clone(),
            Reader::Ambiguity => {
                let mut keys = finalized
                    .subjects
                    .take()
                    .expect("ambiguity consumes finalized subjects once");
                keys.extend(
                    finalized
                        .rankless
                        .take()
                        .expect("rankless producer precedes ambiguity"),
                );
                keys.sort_unstable();
                keys.dedup();
                keys
            }
            Reader::ExplicitNames => finalized
                .explicit_names
                .take()
                .expect("explicit-name reader consumes finalized names once"),
            _ => unreachable!("final binding demand reader"),
        };
        #[cfg(any(test, feature = "test-support"))]
        assert_eq!(
            keys.iter().cloned().collect::<BTreeSet<_>>(),
            foreign_capture::demand_keys_oracle(conn, reader)?,
            "finalized binding demands must equal the complete reader SELECT"
        );
        keys
    } else if reader == Reader::AuthorityAlternatives {
        let sql = format!(
            "WITH {} {}",
            captured_witnesses_sql(reader),
            reader.demand_sql()
        );
        foreign_capture::demand_keys_sql(conn, &sql, [])?
            .into_iter()
            .collect()
    } else {
        foreign_capture::demand_keys(conn, reader)?
            .into_iter()
            .collect()
    };
    if reader == Reader::GapNames {
        let subjects = keys.clone();
        foreign.subject_demand_charge = Some(AllocationCharge::acquire_required(
            &foreign.memo.owner,
            subjects.retained_bytes(),
        ));
        foreign.subject_demands = Some(subjects);
    }
    let (keys, speculative_keys) =
        if reader == Reader::Containers && !foreign.speculative_units.is_empty() {
            keys.into_iter()
                .partition(|key| !foreign.speculative_units.contains(&key.unit_key()))
        } else {
            (keys, Vec::new())
        };
    let mut primary = foreign.memo.capture(conn, reader, &keys, foreign.reads)?;
    if reader == Reader::Containers {
        let keys: Vec<_> = primary
            .iter()
            .flat_map(container_module_demands)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        foreign.module_demand_charge = Some(AllocationCharge::acquire_required(
            &foreign.memo.owner,
            keys.retained_bytes(),
        ));
        foreign.module_demands = Some(keys);
        if !speculative_keys.is_empty() {
            // These rows only let PATHS_SQL use a reached destination in this
            // attempt. Keep them out of memo demand and evidence until promotion.
            let prefetched = foreign_capture::capture(
                conn,
                reader,
                &speculative_keys,
                &foreign.memo.owner,
                &foreign.memo.cancellation,
            )?;
            let mut prefetched = ChargedWitnesses::new(&foreign.memo.owner, prefetched);
            primary.extend(&foreign.memo.owner, prefetched.witnesses.clone());
            primary
                .witnesses
                .sort_unstable_by_key(|witness| witness.unit_key);
            prefetched
                .witnesses
                .sort_unstable_by_key(|witness| witness.unit_key);
            foreign.speculative_containers = prefetched;
        }
    }
    reader.check_execution_types(&primary)?;
    Ok(primary)
}

fn capture_secondary_witnesses(
    conn: &Connection,
    foreign: &mut ForeignCaptureContext<'_>,
    reader: foreign_capture::Reader,
    primary: &[foreign_capture::Witness],
    #[cfg(any(test, feature = "test-support"))] ambiguity_primary_json: Option<&str>,
) -> Result<ChargedWitnesses> {
    use foreign_capture::Reader;
    let mut secondary = foreign_capture::secondary_keys(reader, primary);
    if reader == Reader::Ambiguity {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(primary_json) = ambiguity_primary_json {
            let sql = format!(
                "WITH RECURSIVE {}, {}, {} {}",
                reader.captured_rows_json_cte(),
                include_str!("rust_crate_captured_rankless_conflicts.sql"),
                captured_witnesses_sql(reader),
                reader
                    .secondary_demand_sql()
                    .expect("ambiguity secondary demand")
            );
            secondary.extend(foreign_capture::demand_keys_sql(
                conn,
                &sql,
                rusqlite::named_params! { ":foreign_rows": primary_json },
            )?);
        } else {
            secondary.extend(foreign_capture::demand_keys_sql(
                conn,
                &AMBIGUITY_SECONDARY_DEMAND_SQL,
                [],
            )?);
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            secondary.extend(foreign_capture::demand_keys_sql(
                conn,
                &AMBIGUITY_SECONDARY_DEMAND_SQL,
                [],
            )?);
        }
    }
    secondary.sort();
    secondary.dedup();
    let secondary = foreign
        .memo
        .capture(conn, reader, &secondary, foreign.reads)?;
    if matches!(reader, Reader::Ambiguity | Reader::ExplicitNames)
        && let Some(finalized) = foreign.finalized_demands.as_mut()
    {
        // Keep the consumed key allocations charged through both captures.
        finalized.recharge(&foreign.memo.owner);
    }
    Ok(secondary)
}

/// Stage the captured hit rows for one writer into `temp.cr_captured_foreign`
/// (and `temp.cr_captured_secondary` when `uses_secondary`). Wrong-typed
/// guarded columns are refused in Rust before any TEMP row is inserted.
fn materialize_captured(
    conn: &Connection,
    foreign: &mut ForeignCaptureContext<'_>,
    reader: foreign_capture::Reader,
    uses_secondary: bool,
    #[cfg(any(test, feature = "test-support"))] writer: Option<&str>,
) -> Result<(usize, usize)> {
    let primary = capture_primary_witnesses(conn, foreign, reader)?;
    let idx = reader.family_index();
    let signature = witnesses_signature(&primary);
    let primary_rows = if foreign.loaded_primary[idx] == Some(signature) {
        0
    } else {
        foreign.stage_primary(conn, reader, &primary, signature)?
    };
    #[cfg(any(test, feature = "test-support"))]
    let secondary = capture_secondary_witnesses(conn, foreign, reader, &primary, None)?;
    #[cfg(any(test, feature = "test-support"))]
    if let Some(writer) = writer
        && capture_equality::is_armed(conn)
    {
        let primary_json = foreign_capture::execution_json(&primary);
        let secondary_json = foreign_capture::execution_json(&secondary);
        capture_equality::compare_writer(conn, reader, writer, &primary_json, &secondary_json)?;
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let secondary = capture_secondary_witnesses(conn, foreign, reader, &primary)?;
    let secondary_rows = if uses_secondary {
        reader.check_execution_types(&secondary)?;
        if foreign.secondary_nonempty {
            conn.prepare_cached("DELETE FROM temp.cr_captured_secondary")?
                .execute([])?;
        }
        foreign.secondary_nonempty = false;
        *foreign.secondary_partition = None;
        let staged = reader.populate_temp_secondary(
            conn,
            &secondary,
            &foreign.memo.owner,
            &foreign.memo.cancellation,
        )?;
        let rows = staged.rows;
        *foreign.secondary_partition = Some(staged);
        foreign.secondary_nonempty = rows > 0;
        rows
    } else {
        0
    };
    Ok((primary_rows, secondary_rows))
}

#[cfg(any(test, feature = "test-support"))]
static JSON_CTE_WRITER_STORE_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(any(test, feature = "test-support"))]
static JSON_CTE_WRITER_STORES_FOR_TEST: LazyLock<
    std::sync::Mutex<
        std::collections::BTreeMap<String, std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    >,
> = LazyLock::new(Default::default);

#[cfg(any(test, feature = "test-support"))]
fn store_db_path_for_test(store: &super::super::AnalyzerStore) -> String {
    store
        .conn
        .execute(|conn| conn.path().map(str::to_owned))
        .filter(|path| !path.is_empty())
        .expect("store must have a file-backed SQLite database for scoped writer selection")
}

#[cfg(any(test, feature = "test-support"))]
fn use_json_cte_writers_for_connection(conn: &Connection) -> bool {
    if JSON_CTE_WRITER_STORE_COUNT.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        return false;
    }
    let Some(path) = conn.path().filter(|path| !path.is_empty()) else {
        return false;
    };
    let counter = JSON_CTE_WRITER_STORES_FOR_TEST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(path)
        .cloned();
    if let Some(counter) = counter {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        true
    } else {
        false
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn json_cte_writers_enabled_for_store_for_test(store: &super::super::AnalyzerStore) -> bool {
    if JSON_CTE_WRITER_STORE_COUNT.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        return false;
    }
    let path = store_db_path_for_test(store);
    JSON_CTE_WRITER_STORES_FOR_TEST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains_key(&path)
}

/// Scope the legacy JSON-CTE captured-writer oracle to `store`'s own SQLite
/// database file for the duration of `f`. Returns `(result, oracle_executions)`.
/// Other stores and concurrent tests in the same process remain unaffected.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_json_cte_writers_for_store_for_test<T>(
    store: &super::super::AnalyzerStore,
    f: impl FnOnce() -> T,
) -> (T, usize) {
    let path = store_db_path_for_test(store);
    let counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    struct Reset(String);
    impl Drop for Reset {
        fn drop(&mut self) {
            let removed = JSON_CTE_WRITER_STORES_FOR_TEST
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&self.0)
                .is_some();
            if removed {
                JSON_CTE_WRITER_STORE_COUNT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }
    {
        let mut guard = JSON_CTE_WRITER_STORES_FOR_TEST
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(
            guard
                .insert(path.clone(), std::sync::Arc::clone(&counter))
                .is_none(),
            "nested JSON-CTE writer override on the same store: {path}"
        );
        JSON_CTE_WRITER_STORE_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    let _reset = Reset(path);
    let result = f();
    let executions = counter.load(std::sync::atomic::Ordering::SeqCst);
    (result, executions)
}

fn prepare_captured<'a>(
    conn: &'a Connection,
    foreign: &mut ForeignCaptureContext<'_>,
    reader: foreign_capture::Reader,
    writer: &str,
) -> Result<TopologyStatement<'a>> {
    #[cfg(any(test, feature = "test-support"))]
    summary_equality_probes::capture(conn, writer)?;
    let uses_secondary = writer.contains("captured_secondary");
    #[cfg(any(test, feature = "test-support"))]
    if use_json_cte_writers_for_connection(conn) {
        let primary = capture_primary_witnesses(conn, foreign, reader)?;
        let primary_json = foreign_capture::execution_json(&primary);
        let secondary =
            capture_secondary_witnesses(conn, foreign, reader, &primary, Some(&primary_json))?;
        if uses_secondary {
            reader.check_execution_types(&secondary)?;
        }
        let secondary_json = foreign_capture::execution_json(&secondary);
        capture_equality::compare_writer(conn, reader, writer, &primary_json, &secondary_json)?;
        let oracle_sql = captured_writer_json_oracle_sql(reader, writer);
        let _scope = TopologyStatementScope::enter(Some(reader.as_str()));
        let mut statement = TopologyStatement {
            statement: conn.prepare_cached(&oracle_sql)?,
            name: Some(reader.as_str()),
        };
        for (name, value) in [
            (":foreign_rows", primary_json),
            (":secondary_rows", secondary_json),
        ] {
            if let Some(index) = statement.parameter_index(name)? {
                statement.raw_bind_parameter(index, value)?;
            }
        }
        return Ok(statement);
    }
    materialize_captured(
        conn,
        foreign,
        reader,
        uses_secondary,
        #[cfg(any(test, feature = "test-support"))]
        Some(writer),
    )?;
    Ok(topology_statement(conn, writer)?)
}
fn execute_captured(
    conn: &Connection,
    foreign: &mut ForeignCaptureContext<'_>,
    reader: foreign_capture::Reader,
    writer: &str,
) -> Result<usize> {
    let mut statement = prepare_captured(conn, foreign, reader, writer)?;
    let _timing = crate::profiling::scope("rust_crates.capture_replay_sql");
    Ok(statement.raw_execute()?)
}
fn execute_derivation_statement(
    conn: &Connection,
    foreign: &mut ForeignCaptureContext<'_>,
    sql: &str,
) -> Result<usize> {
    match captured_writer_reader(sql) {
        Some(reader) => execute_captured(conn, foreign, reader, sql),
        None => Ok(topology_statement(conn, sql)?.execute([])?),
    }
}
fn execute_derivation_with_vm_steps(
    conn: &Connection,
    foreign: &mut ForeignCaptureContext<'_>,
    sql: &str,
) -> Result<(usize, u64)> {
    let Some(reader) = captured_writer_reader(sql) else {
        return execute_with_vm_steps(conn, sql, []);
    };
    let mut statement = prepare_captured(conn, foreign, reader, sql)?;
    #[cfg(any(test, feature = "test-support"))]
    statement.reset_status(rusqlite::StatementStatus::VmStep);
    let _timing = crate::profiling::scope("rust_crates.capture_replay_sql");
    let changed = statement.raw_execute()?;
    #[cfg(any(test, feature = "test-support"))]
    let steps = statement
        .get_status(rusqlite::StatementStatus::VmStep)
        .max(0) as u64;
    #[cfg(not(any(test, feature = "test-support")))]
    let steps = 0;
    Ok((changed, steps))
}
/// Stream one statement's rows from this worker's TEMP schema into its spool.
fn capture_rows(
    conn: &Connection,
    spool: &OwnedRows,
    family: &'static str,
    sql: &str,
) -> Result<()> {
    let mut statement = topology_statement(conn, sql)?;
    spool_statement(&mut statement, spool, family)
}

/// As `capture_rows`, for a statement whose foreign reads are proven by a capture.
fn capture_foreign_rows(
    conn: &Connection,
    spool: &OwnedRows,
    foreign: &mut ForeignCaptureContext<'_>,
    reader: foreign_capture::Reader,
    family: &'static str,
    sql: &str,
) -> Result<()> {
    let mut statement = prepare_captured(conn, foreign, reader, sql)?;
    let _timing = crate::profiling::scope("rust_crates.capture_replay_sql");
    spool_statement(&mut statement, spool, family)
}

fn spool_statement(
    statement: &mut TopologyStatement<'_>,
    spool: &OwnedRows,
    family: &'static str,
) -> Result<()> {
    let columns = statement.column_count();
    let mut rows = statement.raw_query();
    spool.append(
        family,
        std::iter::from_fn(|| spool_row(rows.next(), columns)),
    )
}

fn spool_row(
    row: rusqlite::Result<Option<&rusqlite::Row<'_>>>,
    columns: usize,
) -> Option<Result<Vec<Value>>> {
    row.transpose().map(|row| {
        let row = row?;
        (0..columns)
            .map(|index| row.get::<_, Value>(index).map_err(StoreError::from))
            .collect()
    })
}

fn spool_binding_name_coverage(spool: &OwnedRows) -> Result<()> {
    if !spool.has_family("binding_names") {
        return Ok(());
    }
    let names = OwnedRows::table("binding_names");
    let alternatives = if spool.has_family("binding_alternatives") {
        format!(
            "SELECT module_path,namespace,name,sum(target_occurrences) AS occurrences
             FROM {} WHERE rel_path='' AND scope_identity=X''
               AND origin IN ('declaration','named_import')
             GROUP BY module_path,namespace,name",
            OwnedRows::table("binding_alternatives")
        )
    } else {
        "SELECT '' AS module_path,'' AS namespace,'' AS name,0 AS occurrences WHERE false"
            .to_owned()
    };
    spool.with_connection(|conn| {
        let mut statement = conn.prepare_cached(&OwnedRows::sql(&format!(
            "/* binding name coverage */
             WITH explicit AS MATERIALIZED ({alternatives})
             SELECT module_path,namespace,name,n.complete,COALESCE(e.occurrences,0)
             FROM {names} n LEFT JOIN explicit e USING(module_path,namespace,name)
             WHERE n.rel_path='' AND n.scope_identity=X''
             ORDER BY n.row_ordinal"
        )))?;
        let columns = statement.column_count();
        let mut rows = statement.raw_query();
        spool.append(
            "binding_name_coverage",
            std::iter::from_fn(|| spool_row(rows.next(), columns)),
        )
    })
}

struct ExportAttempt<'a> {
    unavailable_direct: &'a BTreeSet<CrateKey>,
    foreign_reads: Vec<TopologyRead>,
    speculative_units: BTreeSet<CrateKey>,
    chase_memo: &'a mut impl_chase::ChaseMemo,
    captures: &'a mut ForeignCaptureMemo,
    partitions: &'a mut CapturePartitions,
    cancellation: &'a crate::CancellationToken,
    snapshot: &'a WorkspaceSnapshotId,
    budget: &'a super::super::cache_budget::StoreCacheBudget,
}

/// What one attempt of a consumer's export derivation produced.
enum ExportAttemptResult {
    Derived(Box<ExportRows>, BTreeSet<CrateKey>, BTreeSet<CrateKey>),
    DemandsChanged {
        promoted: BTreeSet<CrateKey>,
        demanded: BTreeSet<CrateKey>,
        capture: Vec<CrateKey>,
    },
    /// Selected dependencies that have no publication to read. The attempt stopped before
    /// any reader ran; the caller reports them Unavailable and derives again without them.
    Unpublished(Vec<CrateKey>),
}

/// Stage the crate's members and the enums they declare, from crate-local
/// facts only: the members and their scopes, the active source declarations
/// under `cfg`, the visibility restrictions, and the enum containers. The
/// exporter stages them first; a summary turn that reuses a verified legacy
/// topology stages them alone to record its enum scopes. Nothing here reads
/// a dependency, so neither caller depends on the foreign frontier for them.
/// The temp tables must be prepared.
pub(super) fn stage_enum_census(conn: &Connection, modules: &[Member], cfg: &str) -> Result<()> {
    stage_census_members(conn, modules)?;
    stage_census_declarations(conn, cfg)
}

/// The members and their scopes, the first half of `stage_enum_census`.
fn stage_census_members(conn: &Connection, modules: &[Member]) -> Result<()> {
    for member in modules {
        topology_statement(conn, SQL_CR_MEMBERS_1)?.execute(params![
            member.module_path,
            member.blob_id,
            member.scope,
            member.rel_path,
            member.placement
        ])?;
    }
    topology_statement(conn, SQL_CR_MEMBERS_2)?.execute([])?;
    topology_statement(conn, POPULATE_MEMBER_BLOBS_SQL)?.execute([])?;
    topology_statement(conn, POPULATE_SCOPES_SQL)?.execute([])?;
    Ok(())
}

/// The active declarations, restrictions and enums of the staged members,
/// the crate-wide second half of `stage_enum_census`. The exporter runs it
/// only after its dependencies are published, so an attempt that waits for
/// one repeats no declaration scan.
fn stage_census_declarations(conn: &Connection, cfg: &str) -> Result<()> {
    topology_statement(conn, SOURCE_DECLARATIONS_SQL)?.execute([cfg])?;
    topology_statement(conn, RESTRICTION_INPUTS_SQL)?.execute([])?;
    topology_statement(conn, RESTRICTIONS_SQL)?.execute([])?;
    topology_statement(conn, ENUM_CONTAINERS_SQL)?.execute([])?;
    Ok(())
}

/// The staged enums as walk scopes: each enum with the member file it is
/// declared in and its type-body scope's surface ordinal, `None` when the
/// scope has no surface ordinal. An enum whose path is a module of the same
/// file is left out, as the container writer keeps the module row.
pub(super) const ENUM_SCOPE_CENSUS_SQL: &str = "SELECT container.container_path,container.module_path,member.rel_path,ids.surface_ordinal
 FROM cr_enums AS container
 CROSS JOIN cr_members AS member ON member.module_path=container.module_path AND member.blob_id=container.blob_id
 LEFT JOIN main.resolution_node_catalog AS node
   ON node.blob_id=container.blob_id AND node.local_key=container.scope_node_key
 LEFT JOIN main.surface_sets AS sets ON sets.blob_id=container.blob_id AND sets.list_digest=?1
 LEFT JOIN main.surface_ids AS ids ON ids.set_id=sets.set_id AND ids.id_space=5 AND ids.dense_id=node.source_scope
 WHERE NOT EXISTS(SELECT 1 FROM cr_members AS module WHERE module.module_path=container.container_path
                    AND module.blob_id=container.blob_id AND module.rel_path=member.rel_path)
 ORDER BY container.container_path,member.rel_path";

fn derive_export_frontier(
    conn: &Connection,
    item: &PreparedCrate,
    modules: &[Member],
    placement_gaps: &[Gap],
    gate_decisions: &[super::ItemMacroDecision],
    cfg: &str,
    attempt: ExportAttempt<'_>,
) -> Result<ExportAttemptResult> {
    let ExportAttempt {
        unavailable_direct,
        foreign_reads,
        speculative_units,
        chase_memo,
        captures,
        partitions,
        cancellation,
        snapshot,
        budget,
    } = attempt;
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("Rust export derivation cancelled"));
    }
    let active_reads;
    let mut foreign = ForeignCaptureContext::new(captures, &foreign_reads, partitions);
    foreign.speculative_units = speculative_units;
    #[cfg(any(test, feature = "test-support"))]
    let derive_started = std::time::Instant::now();
    let stage = |statement: &str| {
        crate::profiling::scope_with(|| {
            format!(
                "rust_crates.derive name={} kind={} statement={statement}",
                item.target.name,
                target_kind(item.target.kind)
            )
        })
    };
    #[cfg(any(test, feature = "test-support"))]
    let _foreign_guard;
    {
        let _timing = stage("prepare_tables");
        prepare_tables(conn)?;
        #[cfg(any(test, feature = "test-support"))]
        {
            _foreign_guard = topology_read_guard(conn)?;
        }
        topology_statement(conn, INSERT_IDENTITY_SQL)?.execute([item.key.as_slice()])?;
        for read in &foreign_reads {
            if read.selected.is_some() {
                insert_foreign_unit(conn, read)?;
            }
        }
        for key in &foreign.speculative_units {
            topology_statement(conn, "INSERT INTO cr_speculative_foreign VALUES(?1)")?
                .execute([key.as_slice()])?;
        }
        let unpublished = resolve_selected_publications(
            conn,
            snapshot,
            foreign_reads
                .iter()
                .filter(|read| read.selected.is_some())
                .count(),
        )?;
        if !unpublished.is_empty() {
            return Ok(ExportAttemptResult::Unpublished(unpublished));
        }
        stage_census_members(conn, modules)?;
        for decision in gate_decisions.iter().filter(|decision| !decision.no_route) {
            topology_statement(conn, INSERT_ITEM_MACRO_DECISION_SQL)?.execute(params![
                decision.blob_id,
                decision.invocation_occurrence_id,
                decision.decoration_cfg
            ])?;
        }
        for decision in gate_decisions.iter().filter(|decision| decision.no_route) {
            topology_statement(conn, INSERT_ITEM_MACRO_NO_ROUTE_SQL)?
                .execute(params![decision.blob_id, decision.invocation_occurrence_id])?;
        }
        for (name, _, key) in &item.dependencies {
            topology_statement(conn, SQL_CR_DEPENDENCIES_3)?.execute(params![
                name,
                key.map(|key| key.to_vec()),
                key.map(|key| topology_statement(
                    conn,
                    "SELECT topology_id FROM temp.rust_schedule_live WHERE crate_key = ?1"
                )?
                .query_row([key.as_slice()], |row| row.get::<_, i64>(0))
                .optional())
                    .transpose()?
                    .flatten()
            ])?;
        }
        topology_statement(conn, EXTERN_INVENTORY_SQL)?.execute([])?;
        topology_statement(conn, EXTERN_CRATE_ALIAS_DEPENDENCIES_SQL)?.execute([cfg])?;
    }
    {
        let _timing = stage("export_declarations");
        stage_census_declarations(conn, cfg)?;
        topology_statement(conn, RESTRICTION_GAPS_SQL)?.execute([])?;
        topology_statement(conn, CONSTRUCTOR_VISIBILITIES_SQL)?.execute([])?;
        topology_statement(conn, DECLARATIONS_SQL)?.execute([])?;
        topology_statement(conn, MACRO_ITEMS_SQL)?.execute([cfg])?;
        topology_statement(conn, MACRO_ITEM_ROWS_SQL)?.execute([])?;
        topology_statement(conn, MACRO_ITEM_COVERAGE_SQL)?.execute([])?;
        topology_statement(conn, SQL_CR_EXPORTS_4)?.execute([])?;
    }
    {
        let _timing = stage("enum_variants");
        topology_statement(conn, ENUM_VARIANTS_SQL)?.execute([])?;
    }
    {
        let _timing = stage("containers");
        execute_captured(
            conn,
            &mut foreign,
            foreign_capture::Reader::Containers,
            CONTAINERS_SQL.as_str(),
        )?;
    }
    {
        let _timing = stage("determined_bindings");
        topology_statement(conn, SQL_CR_SOURCE_IMPORTS_5)?.execute([cfg])?;
        topology_statement(conn, UNKNOWN_EXPORTS_SQL)?.execute([cfg])?;
        topology_statement(conn, OPEN_INVENTORY_SQL)?.execute( params![crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
                crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnexpandedImplMacro,
                ),
            ), cfg])?;
        topology_statement(conn, MODULE_DECLARATIONS_SQL)?.execute([])?;
        topology_statement(conn, &IMPL_SOURCES_SQL)?.execute([])?;
        topology_statement(conn, &INHERENT_IMPL_SOURCES_SQL)?.execute([])?;
        binding_relation::derive(
            conn,
            edition(item.target.edition),
            &item.target.name,
            cfg,
            &mut foreign,
        )?;
        // Only the binding worklist can use speculative containers. Later
        // readers report their own demands and retry with those units active.
        active_reads = if foreign.speculative_units.is_empty() {
            None
        } else {
            topology_statement(conn, PRUNE_SPECULATIVE_SUMMARY_SQL)?.execute([])?;
            topology_statement(conn, PRUNE_SPECULATIVE_TOPOLOGY_SQL)?.execute([])?;
            topology_statement(
                conn,
                "DELETE FROM cr_containers_all WHERE crate_key IN cr_speculative_foreign",
            )?
            .execute([])?;
            Some(
                foreign_reads
                    .iter()
                    .filter(|read| !foreign.speculative_units.contains(&read.unit_key))
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        };
        if let Some(reads) = active_reads.as_ref() {
            foreign.reads = reads;
        }
        foreign.speculative_containers = ChargedWitnesses::empty();
        execute_captured(
            conn,
            &mut foreign,
            foreign_capture::Reader::CrateName,
            INSERT_FOREIGN_SQL.as_str(),
        )?;
        execute_captured(
            conn,
            &mut foreign,
            foreign_capture::Reader::ReexportSteps,
            FOREIGN_REEXPORT_STEPS_SQL.as_str(),
        )?;
        topology_statement(conn, CLOSE_REEXPORT_STEPS_SQL)?.execute([])?;
        execute_captured(
            conn,
            &mut foreign,
            foreign_capture::Reader::GlobSteps,
            FOREIGN_GLOB_STEPS_SQL.as_str(),
        )?;
        topology_statement(conn, CLOSE_GLOB_STEPS_SQL)?.execute([])?;
        #[cfg(any(test, feature = "test-support"))]
        if LEGACY_EXPORT_COMPARE_CRATES
            .lock()
            .expect("legacy compare lock")
            .contains(item.target.name.as_str())
        {
            let metrics = compare_legacy_export_fixpoint(conn, &item.key, &item.target.name)?;
            LEGACY_EXPORT_COMPARE_METRICS
                .lock()
                .expect("legacy metrics lock")
                .push(metrics);
        }
        for routes in [
            ROUTES_SQL.as_str(),
            IMPL_SUBJECT_ROUTES_SQL.as_str(),
            IMPL_TRAIT_ROUTES_SQL.as_str(),
        ] {
            topology_statement(conn, routes)?.execute([])?;
        }
    }
    {
        let _timing = stage("reexport_routes");
        topology_statement(conn, LOCAL_REEXPORT_STEPS_SQL)?.execute([])?;
        topology_statement(conn, CLEAR_REEXPORT_CLOSURE_SQL)?.execute([])?;
        topology_statement(conn, CLOSE_REEXPORT_STEPS_SQL)?.execute([])?;
        topology_statement(conn, SQL_CR_REEXPORTS_6)?.execute([])?;
        topology_statement(conn, GLOB_REEXPORTS_SQL)?.execute([])?;
    }
    {
        let _timing = stage("import_publication_rows");
        topology_statement(conn, SQL_CR_GLOBS_7)?.execute([])?;
        topology_statement(conn, SQL_CR_IMPORTS_8)?.execute([])?;
        execute_derivation_statement(conn, &mut foreign, MACRO_USE_IMPORTS_SQL.as_str())?;
    }
    {
        let _timing = stage("gaps");
        topology_statement(conn, IMPORT_CONFLICT_GAPS_SQL)?.execute([])?;

        topology_statement(conn, SQL_CR_GAPS_9)?.execute([])?;
    }
    {
        let _timing = stage("binding_authority_blockers");
        // The module walk rejected these placements before building members.
        // Make that evidence available before certifying an impl lookup absent.
        for gap in placement_gaps {
            topology_statement(
                conn,
                "INSERT INTO cr_gaps(
                gap_kind,subject,detail,inventory_owner_module,inventory_namespace)
                VALUES(?1,?2,?3,?4,?5)",
            )?
            .execute(params![
                gap.kind,
                gap.subject,
                gap.detail,
                gap.inventory_owner_module,
                gap.inventory_owner_module.as_ref().map(|_| "type")
            ])?;
        }
        // Impl endpoint classification reads these blockers, including owner-wide
        // evidence that the binding relation's per-name open set does not carry.
        conn.execute_batch(
            "DELETE FROM cr_authority_blockers; DELETE FROM cr_authority_source_paths;",
        )?;
        // Only this crate's own members name a declaration's source path. A
        // foreign target's coordinate comes from a dependency's published rows,
        // which an unchanged facade retains across its own target's rederivation,
        // so mapping it through that target's current sources would make the
        // digest depend on derivation history. Foreign targets are hashed by their
        // symbolic endpoint, as foreign glob providers already are.
        topology_statement(conn, "INSERT INTO cr_authority_source_paths
     SELECT identity.crate_key,member.blob_id,MIN(member.rel_path) FROM cr_members member CROSS JOIN cr_identity identity GROUP BY member.blob_id")?.execute( [])?;
        execute_derivation_statement(conn, &mut foreign, binding_authority::BLOCKERS_SQL.as_str())?;
        binding_authority::derive_explicit_names(conn, &mut foreign)?;
    }
    {
        let _timing = stage("trait_implementations");
        for bindings in [
            IMPL_SUBJECT_BINDINGS_SQL.as_str(),
            IMPL_TRAIT_BINDINGS_SQL.as_str(),
        ] {
            topology_statement(conn, bindings)?.execute([])?;
        }
        execute_derivation_statement(
            conn,
            &mut foreign,
            CANONICAL_DEPENDENCY_DECLARATIONS_SQL.as_str(),
        )?;
        #[cfg(any(test, feature = "test-support"))]
        summary_equality_probes::capture_impl(conn)?;
        let capture = impl_chase::derive(conn, chase_memo, cancellation)?;
        crate::profiling::note_with(|| {
            format!(
                "rust_crates.impl_chase_rounds rounds={} pressure_rereads={} attempt_pressure_rereads={}",
                capture.round_count,
                capture.pressure_rereads,
                chase_memo.pressure_rereads()
            )
        });
        // The chase already read every admitted group; remembering its rows
        // records their proofs. Its demands, including units not admitted yet,
        // go to the derive loop. Capturing the same keys again would read every
        // group a second time on the request path, which keeps no rows.
        foreign
            .memo
            .remember(foreign.reads, &foreign_capture::from_chase(&capture))?;
        for unit in foreign_capture::chase_demand_units(&capture) {
            foreign.memo.demand(unit);
        }
        for gaps in [IMPL_SUBJECT_GAPS_SQL.as_str(), IMPL_TRAIT_GAPS_SQL.as_str()] {
            topology_statement(conn, gaps)?.execute([])?;
        }
        topology_statement(conn, IMPL_ROWS_SQL)?.execute([])?;
    }
    {
        let _timing = stage("public_module_surface");
        derive_public_module_surface(conn, &mut foreign)?;
    }
    let demanded = demanded_units(conn)?;
    if demanded
        .iter()
        .chain(&foreign.memo.unread_demands)
        .any(|key| {
            demand_would_add(
                *key,
                item.key,
                unavailable_direct,
                read_of(foreign.reads, *key).is_some(),
            )
        })
    {
        return Ok(ExportAttemptResult::DemandsChanged {
            promoted: std::mem::take(&mut foreign.promoted_speculative),
            demanded,
            capture: std::mem::take(&mut foreign.memo.unread_demands),
        });
    }
    // This worker now produces products: its permit, charge and spool file are
    // created here, never for a carried, reused or warm unit. Every family,
    // including the digest inputs, streams from TEMP into the spool in bounded
    // chunks; no whole-unit row vector exists at any point.
    let spool = OwnedRows::create(conn, budget, cancellation)?;
    // Label at creation so a frontier attempt discarded before publication
    // still attributes its spool work to its crate.
    #[cfg(any(test, feature = "test-support"))]
    spool.set_label(format!(
        "{} [{}]",
        item.target.name,
        target_kind(item.target.kind)
    ));
    let authority_timing = stage("binding_authority");
    capture_rows(
        conn,
        &spool,
        "binding_owners",
        binding_authority::OWNERS_SQL,
    )?;
    capture_rows(conn, &spool, "binding_names", binding_authority::NAMES_SQL)?;
    capture_foreign_rows(
        conn,
        &spool,
        &mut foreign,
        foreign_capture::Reader::AuthorityAlternatives,
        "binding_alternatives",
        binding_authority::ALTERNATIVES_SQL.as_str(),
    )?;
    capture_rows(
        conn,
        &spool,
        "binding_blockers",
        binding_authority::SUMMARY_REASONS_SQL.as_str(),
    )?;
    capture_rows(
        conn,
        &spool,
        "binding_blocker_origins",
        binding_authority::BLOCKER_ORIGINS_SQL.as_str(),
    )?;
    spool_binding_name_coverage(&spool)?;
    drop(authority_timing);
    // Only name-level columns reach the digest, so an edit that changes no
    // name-level output leaves it equal (#11764). Each omitted column is a
    // dense coordinate. Owners: 4 and 5 are the member blob and native scope;
    // 3 and 8 are scope ordinals. Names, alternatives and blockers: the scope
    // identity (2, and 18 for a glob provider), the declaration ordinal
    // digest (22), the declaration blob, site and id (10 to 12) and a
    // blocker's evidence key (11, a declaration id, macro invocation or
    // import ordinal). Only module-level owners are hashed. The rows are read
    // back from the spool, sorted by SQLite, and hashed exactly as the former
    // in-memory multiset was: see `binding_authority::hash_spooled`.
    let mut digest = Sha256::new();
    binding_authority::hash_authority(&mut digest, &spool)?;
    {
        let _timing = stage("surface_digest");
        for (family, table, columns, sql) in [
            (
                "exports",
                "surface_exports",
                &[
                    "module_path",
                    "namespace",
                    "name",
                    "origin",
                    "definition_module_path",
                    "definition_name",
                ][..],
                SQL_CR_EXPORTS_10,
            ),
            (
                "reexports",
                "surface_reexports",
                &[
                    "module_path",
                    "bound_name",
                    "target_crate_key",
                    "target_module_path",
                    "target_name",
                ][..],
                SQL_CR_REEXPORTS_11,
            ),
            (
                "globs",
                "surface_globs",
                &["module_path", "target_crate_key", "target_module_path"][..],
                GLOB_SURFACE_SQL,
            ),
            (
                "macro-items",
                "surface_macro_items",
                &["module_path", "namespace", "name"][..],
                MACRO_ITEM_SURFACE_SQL,
            ),
            (
                "public-surface",
                "surface_public",
                &[
                    "kind",
                    "crate_key",
                    "module_path",
                    "namespace",
                    "name",
                    "target_crate_key",
                    "target_module_path",
                ][..],
                PUBLIC_SURFACE_SELECT_SQL,
            ),
            (
                "binding-provenance",
                "surface_provenance",
                &[
                    "module_path",
                    "rel_path",
                    "owner_kind",
                    "namespace",
                    "name",
                    "provider_crate_key",
                    "provider_module_path",
                    "provider_masked",
                    "provider_name",
                    "target_crate_key",
                    "target_module_path",
                    "target_name",
                ][..],
                BINDING_PROVENANCE_SURFACE_SQL.as_str(),
            ),
            (
                "gap-levels",
                "surface_gap_levels",
                &["gap_kind", "subject", "subject_level", "namespace"][..],
                GAP_LEVEL_SURFACE_SQL,
            ),
        ] {
            spool.declare(table, columns);
            capture_rows(conn, &spool, table, sql)?;
            binding_authority::hash_surface_family(&mut digest, &spool, family, table)?;
            // The projection served only the digest; its pages leave the file.
            spool.drop_family(table)?;
        }
    }
    let promoted = std::mem::take(&mut foreign.promoted_speculative);
    drop(foreign);
    let result = {
        let _timing = stage("collect_rows");
        let collect = |family: &'static str, statement: &str, sql: &str| -> Result<()> {
            let _timing = stage(statement);
            capture_rows(conn, &spool, family, sql)
        };
        collect(
            "public_module_reachability",
            "collect_rows.public_module_reachability",
            PUBLIC_SURFACE_REACHABILITY_SQL,
        )?;
        collect(
            "containers",
            "collect_rows.containers",
            ENUM_CONTAINER_ROWS_SQL,
        )?;
        collect(
            "container_sources",
            "collect_rows.container_sources",
            ENUM_SOURCE_ROWS_SQL,
        )?;
        collect("exports", "collect_rows.exports", SQL_CR_EXPORTS_12)?;
        collect(
            "macro_items",
            "collect_rows.macro_items",
            SELECT_MACRO_ITEMS_SQL,
        )?;
        collect(
            "decided_item_macros",
            "collect_rows.decided_item_macros",
            SELECT_DECIDED_ITEM_MACROS_SQL,
        )?;
        collect("reexports", "collect_rows.reexports", SQL_CR_REEXPORTS_13)?;
        collect(
            "glob_reexports",
            "collect_rows.glob_reexports",
            SELECT_GLOB_REEXPORTS_SQL,
        )?;
        collect("imports", "collect_rows.imports", SQL_CR_IMPORTS_14)?;
        collect(
            "binding_provenance",
            "collect_rows.binding_provenance",
            BINDING_PROVENANCE_SELECT_SQL,
        )?;
        collect("globs", "collect_rows.globs", SQL_CR_GLOBS_15)?;
        collect(
            "trait_impls",
            "collect_rows.trait_impls",
            TRAIT_IMPL_SELECT_SQL,
        )?;
        collect(
            "inherent_impls",
            "collect_rows.inherent_impls",
            INHERENT_IMPL_SELECT_SQL,
        )?;
        collect(
            "unresolved_inherent_impls",
            "collect_rows.unresolved_inherent_impls",
            UNRESOLVED_INHERENT_IMPL_SELECT_SQL,
        )?;
        collect(
            "unresolved_trait_impls",
            "collect_rows.unresolved_trait_impls",
            &UNRESOLVED_IMPL_SELECT_SQL,
        )?;
        collect("gaps", "collect_rows.gaps", SQL_CR_GAPS_16)?;
        collect(
            "binding_inventory_decisions",
            "collect_rows.binding_inventory_decisions",
            binding_authority::INVENTORY_DECISIONS_SQL,
        )?;
        ExportRows {
            foreign_reads: active_reads.unwrap_or(foreign_reads),
            foreign_content: Vec::new(),
            foreign_content_charge: None,
            surface: digest.finalize().into(),
            products:
                super::super::rust_unit_summaries::staged::RustSummaryStagedProducts::with_spool(
                    spool,
                ),
        }
    };
    #[cfg(any(test, feature = "test-support"))]
    if CAPTURE_ROUTE_PASS_METRICS.load(std::sync::atomic::Ordering::Relaxed) {
        let derive_elapsed_micros =
            u64::try_from(derive_started.elapsed().as_micros()).unwrap_or(u64::MAX);
        for (crate_name, metrics) in ROUTE_PASS_METRICS
            .lock()
            .expect("Rust route-pass metrics lock")
            .iter_mut()
        {
            if crate_name == &item.target.name {
                metrics.derive_elapsed_micros = derive_elapsed_micros;
            }
        }
        for (crate_name, metrics) in EXPORT_FIXPOINT_PASS_METRICS
            .lock()
            .expect("Rust export-fixpoint metrics lock")
            .iter_mut()
        {
            if crate_name == &item.target.name {
                metrics.derive_elapsed_micros = derive_elapsed_micros;
            }
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    {
        let admitted = query_values(
            conn,
            "SELECT crate_key,topology_id FROM cr_foreign ORDER BY crate_key",
        )?;
        let recorded: Vec<_> = result
            .foreign_reads
            .iter()
            .filter_map(|read| {
                read.selected
                    .map(|id| vec![Value::Blob(read.unit_key.to_vec()), Value::Integer(id)])
            })
            .collect();
        assert_eq!(
            admitted, recorded,
            "every admitted foreign unit must travel in the handoff"
        );
    }
    Ok(ExportAttemptResult::Derived(
        Box::new(result),
        promoted,
        demanded,
    ))
}

/// Project the published module graph, not dependency digests or declaration
/// evidence. Nodes are canonical containers; alias paths never become nodes.
/// Both worklists live in SQLite and deduplicate finite keys, so public alias
/// cycles and glob diamonds need neither recursion nor a depth limit.
fn derive_public_module_surface(
    conn: &Connection,
    foreign: &mut ForeignCaptureContext<'_>,
) -> Result<()> {
    topology_statement(
        conn,
        "INSERT INTO cr_surface_nodes SELECT crate_key, 'crate', 0 FROM cr_identity",
    )?
    .execute([])?;
    loop {
        conn.execute_batch(
            "DELETE FROM cr_surface_frontier;
             DELETE FROM cr_surface_bindings;
             DELETE FROM cr_surface_aliases;
             DELETE FROM cr_surface_requests;
             DELETE FROM cr_surface_candidates;",
        )?;
        if topology_statement(
            conn,
            "INSERT INTO cr_surface_frontier
             SELECT crate_key, module_path FROM cr_surface_nodes WHERE visited = 0",
        )?
        .execute([])?
            == 0
        {
            break;
        }
        topology_statement(
            conn,
            "UPDATE cr_surface_nodes SET visited = 1 WHERE visited = 0",
        )?
        .execute([])?;
        execute_derivation_statement(conn, foreign, PUBLIC_SURFACE_BINDINGS_SQL.as_str())?;
        execute_derivation_statement(conn, foreign, PUBLIC_SURFACE_ALIASES_SQL.as_str())?;
        topology_statement(
            conn,
            "INSERT INTO cr_surface_bindings
             SELECT * FROM (
SELECT crate_key, module_path, 'type', name, 'reexport', 1 FROM cr_surface_aliases
) WHERE true ON CONFLICT DO NOTHING",
        )?
        .execute([])?;
        topology_statement(
            conn,
            "INSERT INTO cr_surface_requests
             SELECT crate_key, module_path, namespace, name, crate_key, module_path, name, 0
             FROM cr_surface_bindings",
        )?
        .execute([])?;
        loop {
            conn.execute_batch(
                "DELETE FROM cr_surface_pending;
                 DELETE FROM cr_surface_lookup;",
            )?;
            if topology_statement(
                conn,
                "INSERT INTO cr_surface_pending
                 SELECT owner_crate_key, owner_module_path, owner_namespace, owner_name,
                        crate_key, module_path, name FROM cr_surface_requests WHERE visited = 0",
            )?
            .execute([])?
                == 0
            {
                break;
            }
            topology_statement(
                conn,
                "UPDATE cr_surface_requests SET visited = 1 WHERE visited = 0",
            )?
            .execute([])?;
            execute_derivation_statement(conn, foreign, PUBLIC_SURFACE_LOOKUP_SQL.as_str())?;
            execute_derivation_statement(
                conn,
                foreign,
                PUBLIC_SURFACE_LOOKUP_ALIASES_SQL.as_str(),
            )?;
            topology_statement(conn, PUBLIC_SURFACE_CANDIDATES_SQL)?.execute([])?;
            topology_statement(conn, PUBLIC_SURFACE_TERMINALS_SQL)?.execute([])?;
            topology_statement(conn, PUBLIC_SURFACE_NAMED_REQUESTS_SQL)?.execute([])?;
            execute_derivation_statement(conn, foreign, PUBLIC_SURFACE_GLOBS_SQL.as_str())?;
        }
        topology_statement(conn, PUBLIC_SURFACE_PRUNE_TERMINALS_SQL)?.execute([])?;
        topology_statement(
            conn,
            "UPDATE cr_surface_facts SET kind = 'public_module_terminal'
             WHERE kind = 'public_module_named_terminal'",
        )?
        .execute([])?;
        topology_statement(conn, PUBLIC_SURFACE_FACTS_SQL)?.execute([])?;
        execute_derivation_statement(conn, foreign, PUBLIC_SURFACE_INVENTORIES_SQL.as_str())?;
        topology_statement(
            conn,
            "INSERT INTO cr_surface_nodes
             SELECT * FROM (
SELECT target_crate_key, target_module_path, 0 FROM cr_surface_candidates
) WHERE true ON CONFLICT DO NOTHING",
        )?
        .execute([])?;
    }
    topology_statement(conn, PUBLIC_SURFACE_GAPS_SQL)?.execute([])?;
    Ok(())
}

// Callers use fixed SQL literals or a finite set of LazyLock templates. Reuse
// their plans across crate derivations in the connection's bounded cache.
#[cfg(any(test, feature = "test-support"))]
fn query_values(conn: &Connection, sql: &str) -> Result<Vec<Vec<Value>>> {
    let mut statement = topology_statement(conn, sql)?;
    let columns = statement.column_count();
    Ok(statement
        .query_map([], |row| (0..columns).map(|index| row.get(index)).collect())?
        .collect::<std::result::Result<Vec<_>, _>>()?)
}

// The selected-source view and indexed crate staging use one placement rule.
fn declaration_module_scope_sql(scopes: &str) -> String {
    include_str!("rust_crate_declaration_module_scope.sql").replace("{scopes}", scopes)
}

// Shared by selected overlay inventory and per-crate derivation setup. Reader
// function registration must stay free of DDL: streaming readers are query_only.
pub(in crate::analyzer::store) fn source_declaration_scopes_schema_sql() -> &'static str {
    static SQL: LazyLock<String> = LazyLock::new(|| {
        include_str!("rust_crate_source_declaration_scopes.sql").replace(
            "{module_scope}",
            &declaration_module_scope_sql("rust_source_module_intervals"),
        )
    });
    &SQL
}

pub(crate) fn register_export_functions(conn: &Connection) -> Result<()> {
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
    conn.create_scalar_function("cr_lookup_digest", 2, flags, |context| {
        use crate::analyzer::resolution::ResolutionLookupSemanticRecipe;
        use brokk_bifrost_core::analyzer::Language;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
        let namespace: String = context.get(0)?;
        let name: String = context.get(1)?;
        let namespace = match namespace.as_str() {
            "type" => ResolutionNamespace::Type,
            "value" => ResolutionNamespace::Value,
            "macro" => ResolutionNamespace::Macro,
            _ => panic!("invalid crate export namespace: {namespace}"),
        };
        Ok(
            ResolutionLookupSemanticRecipe::new(Language::Rust, namespace, &name)
                .name_digest()
                .to_vec(),
        )
    })?;
    conn.create_scalar_function("cr_visibility", 1, flags, |context| {
        let visibility: String = context.get(0)?;
        Ok(
            match decode_rust_visibility(&visibility).expect("valid persisted visibility") {
                RustVisibility::Public => "public",
                RustVisibility::Private => "private",
                RustVisibility::Crate => "crate",
                _ => "restricted",
            },
        )
    })?;
    conn.create_scalar_function("cr_visibility_segments", 1, flags, |context| {
        let visibility: String = context.get(0)?;
        let segments =
            match decode_rust_visibility(&visibility).expect("valid persisted visibility") {
                RustVisibility::SelfModule => vec!["self".to_owned()],
                RustVisibility::SuperModule => vec!["super".to_owned()],
                RustVisibility::InPath(segments) => segments,
                _ => Vec::new(),
            };
        Ok(serde_json::to_string(&segments).expect("visibility segments serialize"))
    })?;
    conn.create_scalar_function("cr_restriction", 3, flags, |context| {
        let visibility: String = context.get(0)?;
        let module: String = context.get(1)?;
        let parent: Option<String> = context.get(2)?;
        Ok(
            match decode_rust_visibility(&visibility).expect("valid persisted visibility") {
                RustVisibility::SelfModule => Some(module),
                RustVisibility::SuperModule => Some(parent.unwrap_or_else(|| "crate".into())),
                RustVisibility::InPath(segments) => Some(segments.join("::")),
                _ => None,
            },
        )
    })?;
    Ok(())
}

impl ExportRows {
    pub(super) fn surface_digest(&self) -> CrateKey {
        self.surface
    }

    pub(super) fn inventory_complete(&self) -> bool {
        !self.products.unplaced_module_gap
    }

    /// Restore any resolution-cascaded topology child rows on an existing
    /// complete topology. Replacing `resolution_fragment_interiors` cascades
    /// deletes to these four tables while leaving `rust_crate_topologies`
    /// intact; when a worker already derived fresh products for the same
    /// `topology_digest`, repair any table whose persisted row count no longer
    /// matches the derived spool.
    pub(super) fn repair_cascaded_children(
        &self,
        tx: &rusqlite::Transaction<'_>,
        topology_id: i64,
    ) -> Result<()> {
        let spool = self.products.spool();
        for (family, count_sql, delete_sql, insert_sql) in [
            (
                "trait_impls",
                "SELECT count(*) FROM rust_crate_trait_impls WHERE topology_id = ?1",
                "DELETE FROM rust_crate_trait_impls WHERE topology_id = ?1",
                TRAIT_IMPL_INSERT_SQL,
            ),
            (
                "inherent_impls",
                "SELECT count(*) FROM rust_crate_inherent_impls WHERE topology_id = ?1",
                "DELETE FROM rust_crate_inherent_impls WHERE topology_id = ?1",
                INHERENT_IMPL_INSERT_SQL,
            ),
            (
                "unresolved_inherent_impls",
                "SELECT count(*) FROM rust_crate_unresolved_inherent_impls WHERE topology_id = ?1",
                "DELETE FROM rust_crate_unresolved_inherent_impls WHERE topology_id = ?1",
                UNRESOLVED_INHERENT_IMPL_INSERT_SQL,
            ),
            (
                "unresolved_trait_impls",
                "SELECT count(*) FROM rust_crate_unresolved_trait_impls WHERE topology_id = ?1",
                "DELETE FROM rust_crate_unresolved_trait_impls WHERE topology_id = ?1",
                UNRESOLVED_IMPL_INSERT_SQL,
            ),
        ] {
            let expected = spool.family_rows(family);
            if expected == 0 {
                continue;
            }
            let persisted: i64 = tx
                .prepare_cached(count_sql)?
                .query_row([topology_id], |row| row.get(0))?;
            if persisted == expected {
                continue;
            }
            tx.prepare_cached(delete_sql)?.execute([topology_id])?;
            spool.visit(family, 0, |rows, _| {
                let mut statement = tx.prepare_cached(insert_sql)?;
                for row in rows {
                    statement.execute(rusqlite::params_from_iter(
                        std::iter::once(Value::Integer(topology_id)).chain(row.iter().cloned()),
                    ))?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Publish this attempt's topology rows from its spool, in capture order.
    /// Nothing is read from the worker's TEMP schema, and no family is ever
    /// whole in memory: each visit holds one bounded, charged chunk.
    pub(super) fn publish(
        &self,
        tx: &rusqlite::Transaction<'_>,
        topology_id: i64,
    ) -> Result<CrateKey> {
        let spool = self.products.spool();
        #[cfg(any(test, feature = "test-support"))]
        spool.mark_published();
        for (family, sql) in [
            ("containers", INSERT_ENUM_CONTAINER_SQL),
            (
                "public_module_reachability",
                INSERT_PUBLIC_MODULE_REACHABILITY_SQL,
            ),
            ("container_sources", INSERT_ENUM_SOURCE_SQL),
            ("exports", SQL_RUST_CRATE_EXPORTS_17),
            ("macro_items", INSERT_MACRO_ITEMS_SQL),
            ("decided_item_macros", INSERT_DECIDED_ITEM_MACROS_SQL),
            ("reexports", SQL_RUST_CRATE_REEXPORT_ROUTES_18),
            ("glob_reexports", INSERT_GLOB_REEXPORTS_SQL),
            ("imports", SQL_RUST_CRATE_IMPORTS_19),
            ("binding_provenance", BINDING_PROVENANCE_INSERT_SQL),
            ("binding_names", binding_authority::NAMES_INSERT_SQL),
            (
                "binding_alternatives",
                binding_authority::ALTERNATIVES_INSERT_SQL,
            ),
            ("binding_blockers", binding_authority::REASONS_INSERT_SQL),
            ("globs", SQL_RUST_CRATE_GLOB_IMPORTS_20),
            ("trait_impls", TRAIT_IMPL_INSERT_SQL),
            ("inherent_impls", INHERENT_IMPL_INSERT_SQL),
            (
                "unresolved_inherent_impls",
                UNRESOLVED_INHERENT_IMPL_INSERT_SQL,
            ),
            ("unresolved_trait_impls", UNRESOLVED_IMPL_INSERT_SQL),
            ("gaps", SQL_RUST_CRATE_GAPS_21),
        ] {
            if sql == binding_authority::NAMES_INSERT_SQL {
                // Logical parents may sort after children; wire them only after every
                // persistent owner id has been allocated by this publication.
                spool.visit("binding_owners", 0, |owners, _| {
                    for row in owners {
                        tx.prepare_cached(binding_authority::OWNERS_INSERT_SQL)?
                            .execute(rusqlite::params_from_iter(
                                std::iter::once(Value::Integer(topology_id))
                                    .chain(row.iter().cloned()),
                            ))?;
                    }
                    Ok(())
                })?;
                spool.visit("binding_owners", 0, |owners, _| {
                    for row in owners {
                        tx.prepare_cached(binding_authority::PARENTS_UPDATE_SQL)?
                            .execute(rusqlite::params_from_iter(
                                std::iter::once(Value::Integer(topology_id))
                                    .chain(row.iter().take(9).cloned()),
                            ))?;
                    }
                    Ok(())
                })?;
            }
            if sql == INSERT_ENUM_SOURCE_SQL {
                spool.visit(family, 0, |rows, _| {
                    let mut member = tx.prepare_cached(SQL_RUST_CRATE_MEMBER_IDENTITY)?;
                    for row in rows {
                        member.execute(rusqlite::params_from_iter(
                            std::iter::once(Value::Integer(topology_id))
                                .chain(row.iter().take(2).cloned()),
                        ))?;
                    }
                    Ok(())
                })?;
            }
            spool.visit(family, 0, |rows, _| {
                let mut statement = tx.prepare_cached(sql)?;
                for row in rows {
                    let row = if sql == binding_authority::REASONS_INSERT_SQL {
                        if row[binding_authority::INVENTORY_ONLY_COLUMN] == Value::Integer(1) {
                            continue;
                        }
                        &row[..binding_authority::INVENTORY_ONLY_COLUMN]
                    } else {
                        row.as_slice()
                    };
                    if sql == SQL_RUST_CRATE_GAPS_21 {
                        let (Value::Text(kind), Value::Text(detail)) = (&row[0], &row[2]) else {
                            unreachable!("gap publication has text kind and detail: {row:?}");
                        };
                        assert_gap_subject_level(kind, detail);
                    }
                    let row = if sql == SQL_RUST_CRATE_GAPS_21 {
                        &row[..3]
                    } else if sql == binding_authority::ALTERNATIVES_INSERT_SQL {
                        &row[..26]
                    } else {
                        row
                    };
                    statement.execute(rusqlite::params_from_iter(
                        std::iter::once(&Value::Integer(topology_id)).chain(row),
                    ))?;
                }
                Ok(())
            })?;
        }
        Ok(self.surface)
    }
}

/// Empties every temp table `prepare_tables` creates. Dropping and recreating
/// them per derivation changed the temp schema, and a schema change expires
/// the reader's prepared statements.
const CLEAR_SQL: &str = "DELETE FROM temp.cr_binding_capture_demands;
DELETE FROM temp.cr_captured_foreign;
DELETE FROM temp.cr_captured_secondary;
DELETE FROM temp.cr_scopes;
DELETE FROM temp.cr_members;
DELETE FROM temp.cr_macro_items;
DELETE FROM temp.cr_item_macro_decisions;
DELETE FROM temp.cr_item_macro_no_routes;
DELETE FROM temp.cr_macro_item_candidates;
DELETE FROM temp.cr_macro_item_covered;
DELETE FROM temp.cr_member_blobs;
DELETE FROM temp.cr_source_declarations;
DELETE FROM temp.cr_constructor_visibilities;
DELETE FROM temp.cr_dependencies;
DELETE FROM temp.cr_extern_inventory;
DELETE FROM temp.cr_identity;
DELETE FROM temp.cr_foreign;
DELETE FROM temp.cr_foreign_summary;
DELETE FROM temp.cr_capture_keys;
DELETE FROM temp.cr_containers_all;
DELETE FROM temp.cr_reexport_steps;
DELETE FROM temp.cr_reexport_closure;
DELETE FROM temp.cr_glob_steps;
DELETE FROM temp.cr_glob_closure;
DELETE FROM temp.cr_surface_nodes;
DELETE FROM temp.cr_surface_frontier;
DELETE FROM temp.cr_surface_bindings;
DELETE FROM temp.cr_surface_aliases;
DELETE FROM temp.cr_surface_requests;
DELETE FROM temp.cr_surface_pending;
DELETE FROM temp.cr_surface_lookup;
DELETE FROM temp.cr_surface_candidates;
DELETE FROM temp.cr_surface_facts;
DELETE FROM temp.cr_restrictions;
DELETE FROM temp.cr_exports;
DELETE FROM temp.cr_export_sources;
DELETE FROM temp.cr_export_delta;
DELETE FROM temp.cr_export_delta_next;
DELETE FROM temp.cr_enums;
DELETE FROM temp.cr_source_imports;
DELETE FROM temp.cr_routes;
DELETE FROM temp.cr_module_declarations;
DELETE FROM temp.cr_reexports;
DELETE FROM temp.cr_glob_reexports;
DELETE FROM temp.cr_imports;
DELETE FROM temp.cr_globs;
DELETE FROM temp.cr_gaps;
DELETE FROM temp.cr_impl_sources;
DELETE FROM temp.cr_impl_subject_routes;
DELETE FROM temp.cr_impl_trait_routes;
DELETE FROM temp.cr_impl_bindings;
DELETE FROM temp.cr_impl_declarations;
DELETE FROM temp.cr_trait_impls;
";
/// Leaves this connection holding the derivation's temp tables, empty.
///
/// The tables are created on a connection's first derivation and emptied on
/// every later one. Emptying them before a derivation rather than after it
/// makes a derivation that failed part way harmless to the next one on the
/// reader; the memory temp store keeps a table's pages after a DELETE or a
/// DROP alike. `cr_trait_impls` is the last object the script creates.
#[doc(hidden)]
pub fn prepare_tables(conn: &Connection) -> Result<()> {
    // Schema bookkeeping: whether the tables exist decides only between
    // creating them empty and emptying them, so no frame attributes the probe.
    let prepared = {
        let _classifier = brokk_bifrost_core::attribution::classifier_statements();
        conn.prepare_cached(
            "SELECT 1 FROM temp.sqlite_schema WHERE type = 'table' AND name = 'cr_trait_impls'",
        )?
        .query_row([], |_| Ok(()))
        .optional()?
        .is_some()
    };
    if prepared {
        conn.execute_batch(CLEAR_SQL)?;
        return Ok(());
    }
    conn.execute_batch("        CREATE TEMP TABLE IF NOT EXISTS cr_scopes(
            blob_id INTEGER NOT NULL, scope_ordinal INTEGER NOT NULL,
            start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL,
            PRIMARY KEY(blob_id, scope_ordinal)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS cr_scopes_range
            ON cr_scopes(blob_id, start_byte, end_byte, scope_ordinal);
        CREATE TEMP TABLE IF NOT EXISTS cr_members(module_path TEXT NOT NULL, blob_id INTEGER NOT NULL,
            scope_ordinal INTEGER NOT NULL, rel_path TEXT NOT NULL, placement TEXT NOT NULL,
            parent_module_path TEXT, start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL,
            PRIMARY KEY(module_path, blob_id, rel_path)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS cr_members_blob ON cr_members(blob_id, scope_ordinal);
        CREATE TEMP TABLE IF NOT EXISTS cr_macro_items(
            module_path TEXT NOT NULL, namespace TEXT NOT NULL, name TEXT NOT NULL,
            visibility TEXT NOT NULL, restricted_module_path TEXT, blob_id INTEGER NOT NULL,
            invocation_occurrence_id INTEGER NOT NULL, declaration_id INTEGER NOT NULL,
            module_item INTEGER NOT NULL,
            PRIMARY KEY(module_path, namespace, name, blob_id, declaration_id)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_item_macro_decisions(
            blob_id INTEGER NOT NULL, invocation_occurrence_id INTEGER NOT NULL,
            decoration_cfg TEXT NOT NULL,
            PRIMARY KEY(blob_id, invocation_occurrence_id)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_item_macro_no_routes(
            blob_id INTEGER NOT NULL, invocation_occurrence_id INTEGER NOT NULL,
            PRIMARY KEY(blob_id, invocation_occurrence_id)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_macro_item_candidates(
            blob_id INTEGER NOT NULL, invocation_occurrence_id INTEGER NOT NULL,
            module_path TEXT NOT NULL, declaration_id INTEGER NOT NULL,
            declaration_kind INTEGER, value_constructor INTEGER NOT NULL, name TEXT,
            visibility TEXT NOT NULL, restricted_module_path TEXT,
            activation INTEGER NOT NULL, declarable INTEGER NOT NULL,
            PRIMARY KEY(blob_id, invocation_occurrence_id, declaration_id)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_macro_item_covered(
            blob_id INTEGER NOT NULL, invocation_occurrence_id INTEGER NOT NULL,
            PRIMARY KEY(blob_id, invocation_occurrence_id)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_member_blobs(
            blob_id INTEGER PRIMARY KEY) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_source_declarations(
            module_path TEXT NOT NULL, blob_id INTEGER NOT NULL,
            module_scope_ordinal INTEGER NOT NULL,
            declaration_id INTEGER NOT NULL, visibility TEXT NOT NULL,
            cfg_condition TEXT NOT NULL, activation INTEGER NOT NULL,
            declaration_kind INTEGER, macro_exported INTEGER,
            nearest_declaration_boundary INTEGER, identifier TEXT NOT NULL,
            PRIMARY KEY(module_path, blob_id, declaration_id, identifier)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS cr_source_declarations_module
            ON cr_source_declarations(module_path, activation, nearest_declaration_boundary);
        CREATE INDEX IF NOT EXISTS cr_source_declarations_declaration
            ON cr_source_declarations(blob_id, declaration_id);
        -- Regular additional namespaces and item-macro constructors share this
        -- resolved domain. NULL visibility records an unresolved constraint.
        CREATE TEMP TABLE IF NOT EXISTS cr_constructor_visibilities(
            module_path TEXT NOT NULL, blob_id INTEGER NOT NULL,
            declaration_id INTEGER NOT NULL, visibility TEXT, restricted_module_path TEXT,
            PRIMARY KEY(module_path, blob_id, declaration_id)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_dependencies(extern_name TEXT PRIMARY KEY, dependency_crate_key BLOB, topology_id INTEGER) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS cr_dependencies_key ON cr_dependencies(dependency_crate_key);
        -- Original compiler/Cargo inventory, before source aliases are added.
        CREATE TEMP TABLE IF NOT EXISTS cr_extern_inventory(
            extern_name TEXT PRIMARY KEY, dependency_crate_key BLOB, topology_id INTEGER
        ) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_identity(crate_key BLOB PRIMARY KEY) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_foreign(crate_key BLOB PRIMARY KEY,
            topology_id INTEGER NOT NULL, crate_name TEXT NOT NULL) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_speculative_foreign(
            crate_key BLOB NOT NULL PRIMARY KEY) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_containers_all(crate_key BLOB NOT NULL,
            container_path TEXT NOT NULL, PRIMARY KEY(crate_key, container_path)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_reexport_steps(crate_key BLOB NOT NULL,
            module_path TEXT NOT NULL, bound_name TEXT NOT NULL, target_crate_key BLOB NOT NULL,
            target_module_path TEXT NOT NULL, target_name TEXT NOT NULL,
            type_route INTEGER NOT NULL CHECK(type_route IN (0,1)),
            PRIMARY KEY(crate_key, module_path, bound_name, target_crate_key, target_module_path, target_name)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_reexport_closure(crate_key BLOB NOT NULL,
            module_path TEXT NOT NULL, bound_name TEXT NOT NULL, target_crate_key BLOB NOT NULL,
            target_container_path TEXT NOT NULL,
            PRIMARY KEY(crate_key, module_path, bound_name, target_crate_key, target_container_path)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_glob_steps(crate_key BLOB NOT NULL,
            module_path TEXT NOT NULL, target_crate_key BLOB NOT NULL,
            target_module_path TEXT NOT NULL,
            PRIMARY KEY(crate_key, module_path, target_crate_key, target_module_path)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_glob_closure(crate_key BLOB NOT NULL,
            module_path TEXT NOT NULL, target_crate_key BLOB NOT NULL,
            target_module_path TEXT NOT NULL,
            PRIMARY KEY(crate_key, module_path, target_crate_key, target_module_path)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_restrictions(module_path TEXT NOT NULL,
            visibility TEXT NOT NULL, restricted_module_path TEXT,
            PRIMARY KEY(module_path, visibility)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_surface_nodes(crate_key BLOB NOT NULL,
            module_path TEXT NOT NULL, visited INTEGER NOT NULL,
            PRIMARY KEY(crate_key, module_path)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS cr_surface_nodes_pending ON cr_surface_nodes(visited);
        CREATE TEMP TABLE IF NOT EXISTS cr_surface_frontier(crate_key BLOB NOT NULL,
            module_path TEXT NOT NULL, PRIMARY KEY(crate_key, module_path)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_surface_bindings(crate_key BLOB NOT NULL,
            module_path TEXT NOT NULL, namespace TEXT NOT NULL, name TEXT NOT NULL,
            origin TEXT NOT NULL, module_expected INTEGER NOT NULL,
            PRIMARY KEY(crate_key, module_path, namespace, name)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_surface_aliases(crate_key BLOB NOT NULL,
            module_path TEXT NOT NULL, name TEXT NOT NULL,
            PRIMARY KEY(crate_key, module_path, name)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_surface_requests(owner_crate_key BLOB NOT NULL,
            owner_module_path TEXT NOT NULL, owner_namespace TEXT NOT NULL, owner_name TEXT NOT NULL,
            crate_key BLOB NOT NULL, module_path TEXT NOT NULL, name TEXT NOT NULL,
            visited INTEGER NOT NULL,
            PRIMARY KEY(owner_crate_key, owner_module_path, owner_namespace, owner_name,
                        crate_key, module_path, name)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS cr_surface_requests_pending ON cr_surface_requests(visited);
        CREATE TEMP TABLE IF NOT EXISTS cr_surface_pending(owner_crate_key BLOB NOT NULL,
            owner_module_path TEXT NOT NULL, owner_namespace TEXT NOT NULL, owner_name TEXT NOT NULL,
            crate_key BLOB NOT NULL, module_path TEXT NOT NULL, name TEXT NOT NULL,
            PRIMARY KEY(owner_crate_key, owner_module_path, owner_namespace, owner_name,
                        crate_key, module_path, name)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_surface_lookup(owner_crate_key BLOB NOT NULL,
            owner_module_path TEXT NOT NULL, owner_namespace TEXT NOT NULL, owner_name TEXT NOT NULL,
            crate_key BLOB NOT NULL, module_path TEXT NOT NULL, name TEXT NOT NULL,
            origin TEXT NOT NULL,
            PRIMARY KEY(owner_crate_key, owner_module_path, owner_namespace, owner_name,
                        crate_key, module_path, name)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_surface_candidates(crate_key BLOB NOT NULL,
            module_path TEXT NOT NULL, name TEXT NOT NULL, target_crate_key BLOB NOT NULL,
            target_module_path TEXT NOT NULL,
            PRIMARY KEY(crate_key, module_path, name,
                        target_crate_key, target_module_path)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_surface_facts(kind TEXT NOT NULL,
            crate_key BLOB NOT NULL, module_path TEXT NOT NULL, namespace TEXT NOT NULL,
            name TEXT NOT NULL, target_crate_key BLOB NOT NULL, target_module_path TEXT NOT NULL,
            PRIMARY KEY(kind, crate_key, module_path, namespace, name,
                        target_crate_key, target_module_path)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_exports(crate_key BLOB NOT NULL, module_path TEXT NOT NULL, namespace TEXT NOT NULL, name TEXT NOT NULL, origin TEXT,
            visibility TEXT, restricted_module_path TEXT, declaration_blob_id INTEGER,
            declaration_site INTEGER,
            target_form TEXT NOT NULL DEFAULT 'local_site' CHECK(target_form IN ('local_site','foreign')),
            target_unit_key BLOB, target_module_path TEXT, target_kind TEXT, target_name TEXT, target_origin TEXT,
            occurrences INTEGER NOT NULL DEFAULT 1 CHECK(occurrences>0),
            CHECK((target_form='local_site' AND declaration_blob_id IS NOT NULL AND declaration_site IS NOT NULL)
               OR (target_form='foreign' AND declaration_blob_id IS NULL AND declaration_site IS NULL
                    AND target_unit_key IS NOT NULL AND target_module_path IS NOT NULL AND target_kind IS NOT NULL
                    AND target_name IS NOT NULL AND target_origin IS NOT NULL)));
        CREATE INDEX IF NOT EXISTS cr_exports_lookup
            ON cr_exports(crate_key,module_path,namespace,name);
        CREATE UNIQUE INDEX IF NOT EXISTS cr_exports_local_key
            ON cr_exports(crate_key,module_path,namespace,name,declaration_blob_id,declaration_site)
            WHERE target_form='local_site';
        CREATE UNIQUE INDEX IF NOT EXISTS cr_exports_foreign_key
            ON cr_exports(crate_key,module_path,namespace,name,target_unit_key,target_module_path,target_kind,target_name,target_origin)
            WHERE target_form='foreign';
        CREATE TEMP TABLE IF NOT EXISTS cr_export_sources(
            module_path TEXT NOT NULL, blob_id INTEGER NOT NULL, import_ordinal INTEGER NOT NULL,
            bound_name TEXT, imported_name TEXT, is_glob INTEGER NOT NULL, visibility TEXT NOT NULL,
            restricted_module_path TEXT, target_crate_key BLOB NOT NULL, target_module_path TEXT NOT NULL,
            PRIMARY KEY(blob_id, import_ordinal, module_path)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS cr_export_sources_target
            ON cr_export_sources(target_crate_key, target_module_path, is_glob, imported_name);
        CREATE TEMP TABLE IF NOT EXISTS cr_export_delta(crate_key BLOB NOT NULL, module_path TEXT NOT NULL,
            namespace TEXT NOT NULL, name TEXT NOT NULL, origin TEXT NOT NULL, visibility TEXT NOT NULL,
            restricted_module_path TEXT, declaration_blob_id INTEGER, declaration_site INTEGER,
            PRIMARY KEY(crate_key, module_path, namespace, name)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_export_delta_next(crate_key BLOB NOT NULL, module_path TEXT NOT NULL,
            namespace TEXT NOT NULL, name TEXT NOT NULL, origin TEXT NOT NULL, visibility TEXT NOT NULL,
            restricted_module_path TEXT, declaration_blob_id INTEGER, declaration_site INTEGER,
            PRIMARY KEY(crate_key, module_path, namespace, name)) WITHOUT ROWID;
        CREATE TEMP TRIGGER IF NOT EXISTS cr_exports_delta_insert AFTER INSERT ON cr_exports
        WHEN NEW.origin IN ('reexport', 'glob_reexport') BEGIN
            INSERT INTO cr_export_delta_next VALUES(NEW.crate_key, NEW.module_path, NEW.namespace, NEW.name,
                NEW.origin, NEW.visibility, NEW.restricted_module_path, NEW.declaration_blob_id, NEW.declaration_site)
            ON CONFLICT(crate_key, module_path, namespace, name) DO UPDATE SET
                origin=excluded.origin, visibility=excluded.visibility,
                restricted_module_path=excluded.restricted_module_path,
                declaration_blob_id=excluded.declaration_blob_id, declaration_site=excluded.declaration_site;
        END;
        CREATE TEMP TRIGGER IF NOT EXISTS cr_exports_delta_update AFTER UPDATE ON cr_exports
        WHEN NEW.origin IN ('reexport', 'glob_reexport') BEGIN
            INSERT INTO cr_export_delta_next VALUES(NEW.crate_key, NEW.module_path, NEW.namespace, NEW.name,
                NEW.origin, NEW.visibility, NEW.restricted_module_path, NEW.declaration_blob_id, NEW.declaration_site)
            ON CONFLICT(crate_key, module_path, namespace, name) DO UPDATE SET
                origin=excluded.origin, visibility=excluded.visibility,
                restricted_module_path=excluded.restricted_module_path,
                declaration_blob_id=excluded.declaration_blob_id, declaration_site=excluded.declaration_site;
        END;
        CREATE TEMP TABLE IF NOT EXISTS cr_enums(container_path TEXT PRIMARY KEY,
            blob_id INTEGER NOT NULL, definition_semantic_key INTEGER NOT NULL,
            scope_node_key INTEGER NOT NULL, rel_path TEXT NOT NULL,
            module_path TEXT NOT NULL) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS cr_enums_definition ON cr_enums(blob_id, definition_semantic_key);
        CREATE INDEX IF NOT EXISTS cr_exports_definition ON cr_exports(declaration_blob_id, declaration_site, namespace, origin, crate_key);
        CREATE TEMP TABLE IF NOT EXISTS cr_source_imports(blob_id INTEGER, import_ordinal INTEGER,
            module_path TEXT, binder_scope INTEGER, bound_name TEXT, imported_name TEXT,
            is_glob INTEGER, visibility TEXT, head_segment TEXT, is_macro_use INTEGER,
            is_extern_crate INTEGER NOT NULL CHECK(is_extern_crate IN (0,1)),
            PRIMARY KEY(blob_id, import_ordinal, module_path)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS cr_source_imports_name ON cr_source_imports(module_path, bound_name, is_glob);
        -- Outer local extents can enclose a legal module. Its native scope,
        -- rather than the absence of a local extent, identifies module imports.
        CREATE TEMP VIEW IF NOT EXISTS cr_module_imports AS
            SELECT source.* FROM cr_source_imports AS source
            JOIN cr_members AS member
              ON member.module_path = source.module_path AND member.blob_id = source.blob_id
            JOIN main.source_rust_module_scopes AS scope
              ON scope.blob_id = member.blob_id AND scope.ordinal = member.scope_ordinal
             AND scope.resolution_scope = source.binder_scope;
        -- Share exact module ownership before cfg selection. Unknown imports
        -- cannot bind names, but must retain their conditional name surface.
        CREATE TEMP VIEW IF NOT EXISTS cr_member_imports AS
            SELECT imports.blob_id, imports.ordinal AS import_ordinal,
                   members.module_path, imports.native_scope AS binder_scope,
                   imports.bound_name, imports.imported_name, imports.is_glob,
                   imports.visibility, imports.cfg_condition, imports.is_macro_use,
                   imports.local_start, imports.is_extern_crate,
                   imports.macro_use_scope, imports.macro_use_names, members.rel_path
            FROM cr_members AS members
            CROSS JOIN source_rust_import_targets AS imports ON imports.blob_id=members.blob_id
            CROSS JOIN source_imports AS declaration
              ON declaration.blob_id=imports.blob_id AND declaration.import_id=imports.source_import_id
            WHERE imports.native_scope IS NOT NULL
              AND declaration.declaration_start_byte>=members.start_byte
              AND declaration.declaration_end_byte<=members.end_byte
              AND NOT EXISTS(SELECT 1 FROM cr_scopes AS inner_module
                  WHERE inner_module.blob_id=members.blob_id
                    AND inner_module.scope_ordinal<>members.scope_ordinal
                    AND inner_module.start_byte>=members.start_byte
                    AND inner_module.end_byte<=members.end_byte
                    AND declaration.declaration_start_byte>=inner_module.start_byte
                    AND declaration.declaration_end_byte<=inner_module.end_byte);
        CREATE TEMP TABLE IF NOT EXISTS cr_routes(blob_id INTEGER, import_ordinal INTEGER,
            module_path TEXT, target_crate_key BLOB, target_module_path TEXT,
            PRIMARY KEY(blob_id, import_ordinal, module_path, target_crate_key, target_module_path)) WITHOUT ROWID;
        -- A container beside the `mod` item that declares it. A module anchor
        -- names the module its own route step reached, and the declaration
        -- that names that module is what a caret on the anchor stands on, so
        -- the anchor's target is read here rather than by splitting the
        -- container path. This is the inverse of the join the walk itself uses
        -- to admit a `mod` step. A crate root appears in no row: no `mod` item
        -- writes it. A table rather than a view: the root-reference select
        -- seeks it by module path once per reference, and a view has no key
        -- to seek, so every reference scanned every declaration (#3749).
        CREATE TEMP TABLE IF NOT EXISTS cr_module_declarations(
            module_path TEXT PRIMARY KEY, parent_module_path TEXT NOT NULL,
            module_name TEXT NOT NULL) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_reexports(module_path TEXT NOT NULL, bound_name TEXT NOT NULL,
            target_crate_key BLOB NOT NULL, target_module_path TEXT NOT NULL, target_name TEXT NOT NULL,
            visibility TEXT NOT NULL, restricted_module_path TEXT,
            PRIMARY KEY(module_path, bound_name, target_crate_key, target_module_path, target_name)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_glob_reexports AS SELECT module_path, target_crate_key,
            target_module_path, visibility, restricted_module_path FROM rust_crate_glob_reexport_routes WHERE 0;
        CREATE INDEX IF NOT EXISTS cr_glob_reexports_module ON cr_glob_reexports(module_path);
        CREATE TEMP TABLE IF NOT EXISTS cr_imports AS SELECT module_path, namespace, bound_name, blob_id, import_ordinal,
            binder_scope, target_crate_key, target_module_path, target_name FROM rust_crate_imports WHERE 0;
        CREATE TEMP TABLE IF NOT EXISTS cr_globs AS SELECT module_path, blob_id, import_ordinal, binder_scope,
            target_crate_key, target_module_path FROM rust_crate_glob_imports WHERE 0;
        -- Producer coordinates stay separate from the legacy gap subject and JSON.
        CREATE TEMP TABLE IF NOT EXISTS cr_gaps(gap_kind TEXT, subject TEXT, detail TEXT,
            inventory_owner_module TEXT, inventory_source_module TEXT, inventory_source_path TEXT,
            inventory_namespace TEXT, inventory_secondary_namespace TEXT, inventory_binding_name TEXT,
            inventory_source_gaps TEXT, inventory_visibility TEXT,
            inventory_extra INTEGER NOT NULL DEFAULT 0,
            CONSTRAINT cr_gap_subject_level CHECK(gap_kind NOT IN ('open_export_inventory','unknown_activation')
              OR COALESCE(json_extract(detail,'$.subject_level') IN ('module','binding','public_surface'),0)));
        CREATE INDEX IF NOT EXISTS cr_gaps_subject ON cr_gaps(gap_kind, subject);
        CREATE INDEX IF NOT EXISTS cr_imports_name ON cr_imports(module_path, namespace, bound_name);
        -- These source/name probes must not scan all bindings in a module.
        -- Null guards leave broad module walks on their existing indexes.
        CREATE INDEX IF NOT EXISTS cr_imports_source ON cr_imports(module_path, blob_id, import_ordinal) WHERE blob_id IS NOT NULL AND import_ordinal IS NOT NULL;
        CREATE INDEX IF NOT EXISTS cr_exports_name ON cr_exports(crate_key, module_path, name) WHERE name IS NOT NULL;
        CREATE INDEX IF NOT EXISTS cr_globs_module ON cr_globs(module_path);
        CREATE TEMP TABLE IF NOT EXISTS cr_impl_sources(blob_id INTEGER NOT NULL,
            relation_key INTEGER NOT NULL, module_path TEXT NOT NULL, impl_site INTEGER NOT NULL,
            subject_name TEXT, subject_segments INTEGER NOT NULL,
            trait_name TEXT, trait_segments INTEGER,
            impl_declaration_id INTEGER,
            PRIMARY KEY(blob_id, relation_key, module_path)) WITHOUT ROWID;
        CREATE TEMP VIEW IF NOT EXISTS cr_impl_subject_segments AS
            SELECT blob_id, relation_key, position AS ordinal, segment
            FROM resolution_trait_implementations WHERE side='subject' AND segment IS NOT NULL
            UNION ALL SELECT blob_id, relation_key, position AS ordinal, segment
            FROM resolution_inherent_implementations WHERE segment IS NOT NULL;
        CREATE TEMP VIEW IF NOT EXISTS cr_impl_trait_segments AS
            SELECT blob_id, relation_key, position AS ordinal, segment
            FROM resolution_trait_implementations WHERE side='trait' AND segment IS NOT NULL;
        CREATE TEMP TABLE IF NOT EXISTS cr_impl_subject_routes(blob_id INTEGER,
            relation_key INTEGER, module_path TEXT, target_crate_key BLOB,
            target_module_path TEXT,
            PRIMARY KEY(blob_id, relation_key, module_path, target_crate_key, target_module_path)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_impl_trait_routes(blob_id INTEGER,
            relation_key INTEGER, module_path TEXT, target_crate_key BLOB,
            target_module_path TEXT,
            PRIMARY KEY(blob_id, relation_key, module_path, target_crate_key, target_module_path)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_impl_bindings(blob_id INTEGER NOT NULL,
            relation_key INTEGER NOT NULL, module_path TEXT NOT NULL, side TEXT NOT NULL,
            target_crate_key BLOB NOT NULL, target_module_path TEXT NOT NULL,
            target_name TEXT NOT NULL,
            PRIMARY KEY(blob_id, relation_key, module_path, side)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_impl_declarations(blob_id INTEGER NOT NULL,
            relation_key INTEGER NOT NULL, module_path TEXT NOT NULL, side TEXT NOT NULL,
            declaration_blob_id INTEGER NOT NULL, declaration_site INTEGER NOT NULL,
            rel_path TEXT NOT NULL,
            -- The name form of the declaration the half resolved to: the unit that
            -- declares it, its module and its name. Recorded here, where the chase
            -- that found the declaration knows them, because a later step cannot tell
            -- which of several units sharing a content-addressed file is the owner.
            declaring_unit_key BLOB NOT NULL, declaring_module_path TEXT NOT NULL,
            declaring_name TEXT NOT NULL,
            PRIMARY KEY(blob_id, relation_key, module_path, side)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS cr_captured_foreign(
            reader INTEGER NOT NULL,
            crate_key BLOB NOT NULL,
            lookup_kind TEXT NOT NULL,
            lookup_path TEXT NOT NULL,
            lookup_namespace TEXT NOT NULL,
            lookup_name TEXT NOT NULL,
            t0 TEXT, t1 TEXT, t2 TEXT, t3 TEXT, t4 TEXT, t5 TEXT,
            t6 TEXT, t7 TEXT, t8 TEXT, t9 TEXT, t10 TEXT,
            i0 INTEGER, i1 INTEGER, i2 INTEGER, i3 INTEGER,
            b0 BLOB
        );
        CREATE INDEX IF NOT EXISTS cr_captured_foreign_lookup
            ON cr_captured_foreign(reader, crate_key, lookup_path, lookup_namespace, lookup_name, lookup_kind);
        CREATE INDEX IF NOT EXISTS cr_captured_foreign_exec
            ON cr_captured_foreign(reader, crate_key, t0, t1, t2) WHERE t0 IS NOT NULL;
        CREATE TEMP TABLE IF NOT EXISTS cr_captured_secondary(
            crate_key BLOB NOT NULL,
            lookup_kind TEXT NOT NULL,
            lookup_path TEXT NOT NULL,
            lookup_namespace TEXT NOT NULL,
            lookup_name TEXT NOT NULL,
            i0 INTEGER, i1 INTEGER
        );
        CREATE INDEX IF NOT EXISTS cr_captured_secondary_lookup
            ON cr_captured_secondary(crate_key, lookup_kind, lookup_path, lookup_name, lookup_namespace);
        CREATE TEMP TABLE IF NOT EXISTS cr_trait_impls(subject_declaration_blob_id INTEGER NOT NULL,
            subject_declaration_site INTEGER NOT NULL, subject_rel_path TEXT NOT NULL,
            trait_declaration_blob_id INTEGER NOT NULL, trait_declaration_site INTEGER NOT NULL,
            trait_rel_path TEXT NOT NULL,
            impl_blob_id INTEGER NOT NULL, impl_site INTEGER NOT NULL, impl_rel_path TEXT NOT NULL,
            impl_declaration_id INTEGER,
            subject_declaring_crate_key BLOB, subject_declaring_module_path TEXT,
            subject_declaring_name TEXT,
            trait_declaring_crate_key BLOB, trait_declaring_module_path TEXT,
            trait_declaring_name TEXT,
            PRIMARY KEY(subject_declaration_blob_id, subject_declaration_site, subject_rel_path,
                        trait_declaration_blob_id, trait_declaration_site, trait_rel_path,
                        impl_blob_id, impl_site, impl_rel_path)) WITHOUT ROWID;")?;
    conn.execute_batch(foreign_summary_schema!())?;
    conn.execute_batch(source_declaration_scopes_schema_sql())?;
    // Keep ordinary declaration work on the indexed per-crate intervals.
    // Selected-content inventory uses the same rule over its source intervals.
    conn.execute_batch(
        &"CREATE TEMP VIEW IF NOT EXISTS cr_placed_source_declarations AS
        SELECT member.module_path,member.scope_ordinal AS module_scope_ordinal,member.rel_path,declaration.*
        FROM cr_member_blobs AS selected
        CROSS JOIN source_declarations AS declaration ON declaration.blob_id=selected.blob_id
        CROSS JOIN cr_members AS member ON member.blob_id=declaration.blob_id
         AND member.scope_ordinal={module_scope}"
            .replace("{module_scope}", &declaration_module_scope_sql("cr_scopes")),
    )?;
    conn.execute_batch(binding_relation::SCHEMA_SQL)?;
    conn.execute_batch(binding_authority::SCHEMA_SQL)?;
    // Narrow retained-key verification can have initialized only these two
    // tables on a pooled reader. Creating the remaining schema must not carry
    // another consumer's identity/frontier into this derivation attempt.
    conn.execute_batch(
        "DELETE FROM temp.cr_identity; DELETE FROM temp.cr_foreign; DELETE FROM temp.cr_foreign_summary; DELETE FROM temp.cr_capture_keys;",
    )?;
    Ok(())
}

#[doc(hidden)]
pub  const SQL_CR_MEMBERS_1: &str = "INSERT INTO cr_members
            SELECT ?1, ?2, ?3, ?4, ?5, NULL, COALESCE(declaration.body_start_byte, 0), COALESCE(declaration.body_end_byte, manifest.source_bytes)
            FROM source_fact_manifests AS manifest
            LEFT JOIN source_rust_module_scopes AS scope ON scope.blob_id = manifest.blob_id AND scope.ordinal = ?3
            LEFT JOIN source_rust_module_declarations AS declaration ON declaration.blob_id = scope.blob_id AND declaration.declaration_id = scope.declaration_id
            WHERE manifest.blob_id = ?2";
pub(crate) const SQL_RUST_CRATE_MEMBER_IDENTITY: &str =
    "INSERT OR IGNORE INTO rust_crate_container_members VALUES(?1,?2,?3)";
#[doc(hidden)]
pub  const SQL_CR_MEMBERS_2: &str = "UPDATE cr_members AS child SET parent_module_path = (
        SELECT parent.module_path FROM cr_members AS parent
        -- The per-crate parent set is small; avoid scanning workspace declarations for each child.
        CROSS JOIN source_rust_module_declarations AS declaration ON declaration.blob_id = parent.blob_id
        CROSS JOIN source_rust_module_inventory AS inventory
          ON inventory.blob_id=declaration.blob_id
         AND inventory.declaration_id=declaration.declaration_id
         AND inventory.parent_scope_ordinal=parent.scope_ordinal
        WHERE child.module_path = parent.module_path || '::' || declaration.module_name
        LIMIT 1) WHERE child.module_path <> 'crate'";
pub(super) const INSERT_ITEM_MACRO_DECISION_SQL: &str =
    "INSERT INTO cr_item_macro_decisions VALUES(?1, ?2, ?3)";
pub(super) const INSERT_ITEM_MACRO_NO_ROUTE_SQL: &str =
    "INSERT INTO cr_item_macro_no_routes VALUES(?1, ?2)";
pub(super) const SELECT_DECIDED_ITEM_MACROS_SQL: &str = "SELECT blob_id, invocation_occurrence_id, decoration_cfg FROM cr_item_macro_decisions ORDER BY blob_id, invocation_occurrence_id";
pub(super) const INSERT_DECIDED_ITEM_MACROS_SQL: &str =
    "INSERT INTO rust_crate_decided_item_macros VALUES(?1, ?2, ?3, ?4)";
#[doc(hidden)]
pub const POPULATE_MEMBER_BLOBS_SQL: &str =
    "INSERT INTO cr_member_blobs SELECT DISTINCT blob_id FROM cr_members";
#[doc(hidden)]
pub  const POPULATE_SCOPES_SQL: &str = "INSERT INTO cr_scopes
        SELECT * FROM (
SELECT scopes.blob_id, scopes.ordinal, declaration.body_start_byte, declaration.body_end_byte
        FROM cr_member_blobs AS selected
        CROSS JOIN source_rust_module_scopes AS scopes ON scopes.blob_id = selected.blob_id
        CROSS JOIN source_rust_module_declarations AS declaration
          ON declaration.blob_id = scopes.blob_id AND declaration.declaration_id = scopes.declaration_id
        WHERE declaration.body_start_byte IS NOT NULL
) WHERE true ON CONFLICT DO NOTHING";
pub(super) const SQL_CR_DEPENDENCIES_3: &str = "INSERT INTO cr_dependencies VALUES(?1, ?2, ?3)";
// `self` is the actual current crate, not a source-created alias. The original
// dependency topology is retained so a stale/unindexed entry cannot seed a root.
pub(super) const EXTERN_INVENTORY_SQL: &str = "INSERT INTO cr_extern_inventory
 SELECT extern_name,dependency_crate_key,topology_id FROM cr_dependencies WHERE extern_name<>'self'
 UNION ALL SELECT 'self',crate_key,NULL FROM cr_identity";

// `extern crate dep as alias;` at the crate root adds `alias` to the extern
// prelude of every module of the crate (Rust Reference, "Extern crate
// declarations"), so `use alias::m::Item;` in any module routes into `dep`.
// The alias names the same crate its manifest dependency does. It replaces a
// same-named manifest entry, as rustc lets it. The predicate is the one the
// point lookup's alias arm (`rust_crate_point_dependency.sql`) uses: an
// active crate-root declaration outside any function body.
pub(super) const EXTERN_CRATE_ALIAS_DEPENDENCIES_SQL: &str =
    "INSERT OR REPLACE INTO cr_dependencies
    SELECT import.bound_name, dependency.dependency_crate_key, dependency.topology_id
    FROM cr_members AS root
    CROSS JOIN source_rust_import_targets AS import ON import.blob_id = root.blob_id
    CROSS JOIN cr_extern_inventory AS dependency ON dependency.extern_name = import.imported_name
    WHERE root.module_path = 'crate' AND import.is_extern_crate = 1
      AND import.local_start IS NULL AND COALESCE(import.owner_module, '') = ''
      AND import.bound_name <> import.imported_name
      AND cr_cfg(import.cfg_condition, ?1) = 1";
#[doc(hidden)]
pub const INSERT_IDENTITY_SQL: &str = "INSERT INTO cr_identity VALUES(?1)";
// Admit only a recorded frontier unit, using its exact schedule selection.
pub(super) static INSERT_FOREIGN_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        captured_writer_sql(
            foreign_capture::Reader::CrateName,
            "UPDATE cr_foreign AS selected SET crate_name=(
    SELECT captured.crate_name FROM captured_foreign captured
    WHERE captured.crate_key=selected.crate_key)",
        )
    });
// Every container a route may step into, this crate's pending ones and the
// derived crates' published ones, under the crate key that owns it.
#[doc(hidden)]
pub static CONTAINERS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    captured_writer_sql(
        foreign_capture::Reader::Containers,
        "INSERT INTO cr_containers_all
 SELECT * FROM (
 SELECT identity.crate_key, member.module_path
 FROM cr_identity identity CROSS JOIN cr_members member
 UNION ALL
 SELECT identity.crate_key, enums.container_path
 FROM cr_identity identity CROSS JOIN cr_enums enums
 UNION ALL
 SELECT captured.crate_key,captured.container_path FROM captured_foreign captured
 ) WHERE true ON CONFLICT DO NOTHING",
    )
});
// A name a derived crate re-exported, as the container that name reaches.
#[doc(hidden)]
pub static FOREIGN_REEXPORT_STEPS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        captured_writer_sql(
            foreign_capture::Reader::ReexportSteps,
            "INSERT INTO cr_reexport_steps
 SELECT * FROM (
 SELECT crate_key,module_path,bound_name,target_crate_key,target_module_path,target_name,type_route
 FROM captured_foreign
 ) WHERE true ON CONFLICT DO NOTHING",
        )
    });
// Legacy declaration-placement readers need the reached canonical declarations,
// not an alias or a chosen representative from a dependency's export surface.
pub(super) static CANONICAL_DEPENDENCY_DECLARATIONS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        captured_statement_sql(
            foreign_capture::Reader::CanonicalDeclarations,
            include_str!("rust_crate_captured_canonical_declarations_writer.sql"),
        )
    });
// The same relation for this crate's own `use` items, public or private: a
// private `use` in a module still names that module's path for its descendants.
//
// A `use` with no module segment whose name is a workspace dependency
// (`pub use dep;`, `pub use dep as alias;`, `pub use dep::{self as alias}`)
// binds the dependency's root module. Its target is spelled as that crate's
// `crate` module with the name `self`, the way Rust spells a module itself
// (`dep::{self}`); the closure below resolves `self` to the module.
#[doc(hidden)]
pub const LOCAL_REEXPORT_STEPS_SQL: &str = "INSERT INTO cr_reexport_steps
 SELECT * FROM (
SELECT owner.crate_key,owner.module_path,target.name,target.target_crate_key,target.target_module_path,target.target_name,1
 FROM cr_binding_exact_targets target CROSS JOIN cr_binding_owners owner ON owner.owner=target.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 WHERE owner.blob_id=0 AND owner.binder_scope=0 AND target.namespace='type'
 AND target.origin='reexport'
) WHERE true ON CONFLICT DO NOTHING";
// A re-export can name another re-export: the umbrella crate binds `usages` to
// a dependency's `crate::usages`, which the dependency binds in turn to its own
// `crate::analyzer::usages`. The walk needs the container the chain ends on, so
// the steps are chased to their terminal here rather than one hop at a time.
// Each state is an original binding and its current target. UNION visits
// that finite pair once, so cycles terminate without limiting valid chains.
// A cyclic-only seed has no terminal and must retain incompleteness evidence.
#[doc(hidden)]
pub const CLOSE_REEXPORT_STEPS_SQL: &str = "INSERT INTO cr_reexport_closure
    SELECT * FROM (
WITH RECURSIVE chase(crate_key, module_path, bound_name, target_crate_key,
                         target_module_path, target_name) AS (
      SELECT crate_key, module_path, bound_name, target_crate_key,
             target_module_path, target_name
      FROM cr_reexport_steps
      UNION
      SELECT chase.crate_key, chase.module_path, chase.bound_name,
             next_step.target_crate_key, next_step.target_module_path, next_step.target_name
      FROM chase
      CROSS JOIN cr_reexport_steps AS next_step
        ON next_step.crate_key = chase.target_crate_key
       AND next_step.module_path = chase.target_module_path
       AND next_step.bound_name = chase.target_name
      WHERE chase.target_name <> 'self'
        AND NOT EXISTS(SELECT 1 FROM cr_containers_all AS child
                       WHERE child.crate_key = chase.target_crate_key
                         AND child.container_path = chase.target_module_path || '::' || chase.target_name)
    )
    SELECT chase.crate_key, chase.module_path, chase.bound_name, chase.target_crate_key,
           CASE WHEN chase.target_name = 'self' THEN chase.target_module_path
                ELSE chase.target_module_path || '::' || chase.target_name END
    FROM chase
    WHERE chase.target_name = 'self'
       OR EXISTS(SELECT 1 FROM cr_containers_all AS child
                 WHERE child.crate_key = chase.target_crate_key
                   AND child.container_path = chase.target_module_path || '::' || chase.target_name)
       OR NOT EXISTS(SELECT 1 FROM cr_reexport_steps AS next_step
                     WHERE next_step.crate_key = chase.target_crate_key
                       AND next_step.module_path = chase.target_module_path
                       AND next_step.bound_name = chase.target_name)
) WHERE true ON CONFLICT DO NOTHING";
#[doc(hidden)]
pub const CLEAR_REEXPORT_CLOSURE_SQL: &str = "DELETE FROM cr_reexport_closure";
// One glob edge: the module a `use other::*;` writes it in, and the module that
// glob reaches. A derived crate contributes only the globs it published, which
// are its non-private ones, and only a public one crosses a crate boundary.
#[doc(hidden)]
pub static FOREIGN_GLOB_STEPS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    captured_writer_sql(
        foreign_capture::Reader::GlobSteps,
        "INSERT INTO cr_glob_steps
 SELECT * FROM (
 SELECT crate_key,module_path,target_crate_key,target_module_path
 FROM captured_foreign
 ) WHERE true ON CONFLICT DO NOTHING",
    )
});
// This crate's own glob imports, public or private: a private `use crate::*;`
// still binds names in the module that writes it, the same way a private named
// `use` does in LOCAL_REEXPORT_STEPS_SQL.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const LOCAL_GLOB_STEPS_SQL: &str = "INSERT INTO cr_glob_steps
    SELECT * FROM (
SELECT identity.crate_key, source.module_path,
           route.target_crate_key, route.target_module_path
    FROM cr_identity AS identity
    CROSS JOIN cr_source_imports AS source
    CROSS JOIN cr_routes AS route ON route.blob_id = source.blob_id
      AND route.import_ordinal = source.import_ordinal AND route.module_path = source.module_path
    WHERE source.is_glob = 1
) WHERE true ON CONFLICT DO NOTHING";
// A glob can reach a module that globs in turn: `use crate::*;` over a root
// that writes `pub use types::*;`. The walk needs every module a name can
// arrive from, so the edges are closed here rather than one hop at a time.
// `UNION` in the recursive term discards a pair already reached, so the chase
// visits each (source module, reached module) pair once and stops; the pair
// set is finite because both sides range over the derived crates' modules.
// A glob cycle is legal Rust; deduplication terminates the chase just as it
// does for the named re-export closure.
#[doc(hidden)]
pub const CLOSE_GLOB_STEPS_SQL: &str = "INSERT INTO cr_glob_closure
    SELECT * FROM (
WITH RECURSIVE reach(crate_key, module_path, target_crate_key, target_module_path) AS (
      SELECT crate_key, module_path, target_crate_key, target_module_path FROM cr_glob_steps
      UNION
      SELECT reach.crate_key, reach.module_path, step.target_crate_key, step.target_module_path
      FROM reach
      CROSS JOIN cr_glob_steps AS step
        ON step.crate_key = reach.target_crate_key
       AND step.module_path = reach.target_module_path
    )
    SELECT crate_key, module_path, target_crate_key, target_module_path FROM reach
) WHERE true ON CONFLICT DO NOTHING";
// The dependency export rows this crate's routes actually reach, keyed by the
// dependency's crate key so the fixpoint and the binding statement read one
// relation. Only a public export crosses a crate boundary.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const CLEAR_GLOB_CLOSURE_SQL: &str = "DELETE FROM cr_glob_closure";
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub static DEPENDENCY_EXPORTS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    captured_statement_sql(
        foreign_capture::Reader::DependencyExports,
        include_str!("rust_crate_captured_dependency_exports_writer.sql"),
    )
});
#[doc(hidden)]
pub  const ENUM_CONTAINERS_SQL: &str = "INSERT INTO cr_enums
 SELECT * FROM (
SELECT candidate.module_path || '::' || candidate.identifier, site.blob_id,
        site.semantic_key, scope.scope_head_node_key, member.rel_path,
        candidate.module_path
 FROM cr_source_declarations AS candidate
 CROSS JOIN source_native_declaration_bridges AS bridge
  ON bridge.blob_id=candidate.blob_id AND bridge.declaration_id=candidate.declaration_id
 CROSS JOIN resolution_semantic_sites AS site ON site.blob_id=bridge.blob_id
  AND site.source_site=bridge.source_site AND site.semantic_role='definition'
 CROSS JOIN resolution_member_scope_properties AS scope ON scope.blob_id=site.blob_id AND scope.definition_semantic_key=site.semantic_key AND scope.scope_kind='type_body'
 CROSS JOIN cr_members AS member
  ON member.blob_id=candidate.blob_id AND member.module_path=candidate.module_path
 WHERE candidate.declaration_kind=1
   AND candidate.nearest_declaration_boundary=0
   AND candidate.activation=1
   AND (cr_visibility(candidate.visibility)<>'restricted'
        OR EXISTS(SELECT 1 FROM cr_restrictions
                  WHERE module_path=candidate.module_path
                    AND visibility=candidate.visibility
                    AND restricted_module_path IS NOT NULL))
) WHERE true ON CONFLICT DO NOTHING";
// The crate export relation keeps the first row for each export key. Revisioned
// enum alternatives can author the same logical variant name, so retain every
// source bridge but group their exports to one definition-site representative.
// Ignore keys already written by declarations or an earlier enum candidate;
// invalid Rust can make distinct authored items share an export key. The
// namespace-specific probe stays on cr_exports_lookup, not cr_exports_name.
#[doc(hidden)]
pub  const ENUM_VARIANTS_SQL: &str = "INSERT INTO cr_exports(crate_key,module_path,namespace,name,origin,visibility,restricted_module_path,declaration_blob_id,declaration_site)
 SELECT (SELECT crate_key FROM cr_identity), container.container_path, namespace.namespace, candidate.identifier,
        'declaration', 'public', NULL, container.blob_id, MIN(site.source_site)
 FROM cr_enums AS container
 CROSS JOIN resolution_member_owner_properties AS member ON member.blob_id=container.blob_id AND member.owner_definition_semantic_key=container.definition_semantic_key
 CROSS JOIN resolution_semantic_sites AS site ON site.blob_id=member.blob_id AND site.semantic_key=member.definition_semantic_key AND site.semantic_role='definition'
 CROSS JOIN source_native_declaration_bridges AS bridge ON bridge.blob_id=site.blob_id AND bridge.source_site=site.source_site
 CROSS JOIN cr_source_declarations AS candidate
  ON candidate.blob_id=bridge.blob_id AND candidate.declaration_id=bridge.declaration_id
  AND candidate.module_path=container.module_path
 CROSS JOIN resolution_additional_definition_namespaces AS namespace ON namespace.blob_id=site.blob_id AND namespace.definition_semantic_key=site.semantic_key
 WHERE candidate.declaration_kind=9 AND candidate.activation=1
 AND NOT EXISTS(SELECT 1 FROM cr_exports declared INDEXED BY cr_exports_lookup WHERE declared.crate_key=(SELECT crate_key FROM cr_identity)
 AND declared.module_path=container.container_path AND declared.namespace=namespace.namespace AND declared.name=candidate.identifier)
   AND namespace.namespace IN ('type','value')
 GROUP BY container.container_path, container.blob_id, namespace.namespace, candidate.identifier
 ON CONFLICT(crate_key, module_path, namespace, name, declaration_blob_id, declaration_site) WHERE target_form='local_site' DO NOTHING";
pub(super) const ENUM_CONTAINER_ROWS_SQL: &str = "SELECT DISTINCT container_path, 'enum', 'enum_declaration' FROM cr_enums ORDER BY container_path";
pub(super) const ENUM_SOURCE_ROWS_SQL: &str = "SELECT container.container_path, container.blob_id, NULL, member.rel_path, 'declared', container.scope_node_key, container.module_path FROM cr_enums AS container CROSS JOIN cr_members AS member ON member.module_path=container.module_path AND member.blob_id=container.blob_id ORDER BY container.container_path, member.rel_path";
// The module walk publishes its container/source rows before enum rows. Invalid
// Rust can give an enum and a module the same path; keep the first module rows.
pub(super) const INSERT_ENUM_CONTAINER_SQL: &str =
    "INSERT INTO rust_crate_containers VALUES(?1,?2,?3,?4)
     ON CONFLICT(topology_id, container_path) DO NOTHING";
pub(super) const INSERT_ENUM_SOURCE_SQL: &str =
    "INSERT INTO rust_crate_container_sources VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
     ON CONFLICT(topology_id, container_path, blob_id, rel_path) DO NOTHING";

#[doc(hidden)]
pub  const SQL_CR_EXPORTS_4: &str = "INSERT INTO cr_exports(crate_key,module_path,namespace,name,origin,visibility,restricted_module_path,declaration_blob_id,declaration_site)
        SELECT * FROM (
SELECT exports.crate_key, exports.module_path, CASE WHEN additional.namespace = 'macro' THEN 'macro'
               WHEN additional.namespace = 'type' THEN 'type' ELSE 'value' END,
               exports.name, exports.origin,
               CASE WHEN additional.namespace = 'value' AND constructor.declaration_id IS NOT NULL
                    THEN constructor.visibility ELSE exports.visibility END,
               CASE WHEN additional.namespace = 'value' AND constructor.declaration_id IS NOT NULL
                    THEN constructor.restricted_module_path ELSE exports.restricted_module_path END,
               exports.declaration_blob_id, exports.declaration_site
        FROM cr_exports AS exports
        -- Start from this crate's exports; workspace semantic facts must not drive the per-crate expansion.
        CROSS JOIN resolution_semantic_sites AS site ON site.blob_id = exports.declaration_blob_id AND site.source_site = exports.declaration_site
        CROSS JOIN resolution_additional_definition_namespaces AS additional ON additional.blob_id = site.blob_id AND additional.definition_semantic_key = site.semantic_key
        LEFT JOIN source_native_declaration_bridges AS bridge
          ON bridge.blob_id = site.blob_id AND bridge.source_site = site.source_site
        LEFT JOIN cr_constructor_visibilities AS constructor
          ON constructor.module_path = exports.module_path AND constructor.blob_id = bridge.blob_id
         AND constructor.declaration_id = bridge.declaration_id
        WHERE additional.namespace <> 'value' OR constructor.declaration_id IS NULL
           OR constructor.visibility IS NOT NULL
) WHERE true ON CONFLICT DO NOTHING";
#[doc(hidden)]
pub const SQL_CR_SOURCE_IMPORTS_5: &str = "INSERT INTO cr_source_imports
        SELECT DISTINCT imports.blob_id, imports.import_ordinal, imports.module_path,
               imports.binder_scope, imports.bound_name, imports.imported_name,
               imports.is_glob, imports.visibility,
               (SELECT segment.segment
                FROM source_rust_import_module_segments AS segment
                WHERE segment.blob_id=imports.blob_id
                  AND segment.import_ordinal=imports.import_ordinal
                  AND segment.ordinal=0),
               imports.is_macro_use, imports.is_extern_crate
        FROM cr_member_imports AS imports
        WHERE cr_cfg(imports.cfg_condition, ?1) = 1";
pub(super) const SQL_CR_REEXPORTS_6: &str = "INSERT INTO cr_reexports
 SELECT * FROM (
SELECT owner.module_path,target.name,target.target_crate_key,target.target_module_path,target.target_name,
 target.visibility,target.restricted_module_path
 FROM cr_binding_exact_targets target CROSS JOIN cr_binding_owners owner ON owner.owner=target.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 WHERE owner.blob_id=0 AND owner.binder_scope=0 AND (target.origin='reexport' OR (target.origin='glob_reexport' AND target.target_name='self'))
 AND target.visibility<>'private'
) WHERE true ON CONFLICT DO NOTHING";
// `#[macro_use] extern crate rocket;` names a crate in the extern prelude, not
// a member of the module that writes it, and it spells no module segment at
// all. The shared route walk's base row would therefore answer it with the
// writing module, so the route to the dependency's own root is stated here
// before the walk runs and the walk's `INSERT OR IGNORE` leaves it alone.
#[cfg(any(test, feature = "test-support"))]
pub(super) const MACRO_USE_ROUTES_SQL: &str = "INSERT OR IGNORE INTO cr_routes
        SELECT source.blob_id, source.import_ordinal, source.module_path,
               dependency.dependency_crate_key, 'crate'
        FROM cr_source_imports AS source
        CROSS JOIN cr_extern_inventory AS dependency ON dependency.extern_name = source.imported_name
        WHERE source.is_macro_use = 1 AND dependency.dependency_crate_key IS NOT NULL";
// The same declaration binds every macro that crate publishes, into the macro
// namespace of the module it is written in, which is the crate root. It is a
// glob in one namespace, and the names are a set the dependency already
// published, so one import row per macro states the binding exactly and no
// reader has to expand a glob while filtering a namespace. A crate's macro
// export surface is small, which is what makes enumerating it the cheaper
// shape. Value and type names are not imported: `#[macro_use]` imports macros.
// Its explicit extern RHS reads the original inventory, before a source alias
// can replace the same name in the ordinary extern prelude.
pub(super) static MACRO_USE_IMPORTS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        captured_statement_sql(
            foreign_capture::Reader::MacroUse,
            include_str!("rust_crate_captured_macro_use_writer.sql"),
        )
    });
pub(super) const SQL_CR_GLOBS_7: &str = "INSERT INTO cr_globs
        SELECT source.module_path, source.blob_id, source.import_ordinal, source.binder_scope, route.target_crate_key, route.target_module_path
        FROM cr_source_imports AS source JOIN cr_routes AS route USING(blob_id, import_ordinal, module_path)
        WHERE source.is_glob = 1";
pub(super) const SQL_CR_IMPORTS_8: &str = include_str!("rust_crate_import_bindings.sql");
// A path into this crate can name a private import of the module it reaches
// when the importing module is that module or one of its descendants:
// `use crate::{LibraryName};` in a child binds through the root's private
// `use crate::kernels::LibraryName;`, and `use super::Name;` through a
// parent's. SQL_CR_IMPORTS_8 binds only to the target module's exports, so
// this binds the rest to what the target module's own import binds. Only an
// import at the target module's module scope counts; a `use` inside one of
// its functions is not a module item. It runs until it binds nothing new, so
// a chain of such imports resolves.
#[cfg(any(test, feature = "test-support"))]
pub(super) const ANCESTOR_PRIVATE_IMPORT_BINDINGS_SQL: &str = "INSERT INTO cr_imports
    SELECT source.module_path, target_import.namespace, source.bound_name, source.blob_id,
           source.import_ordinal, source.binder_scope,
           target_import.target_crate_key, target_import.target_module_path, target_import.target_name
    FROM cr_source_imports AS source
    CROSS JOIN cr_routes AS route ON route.blob_id = source.blob_id
      AND route.import_ordinal = source.import_ordinal AND route.module_path = source.module_path
    CROSS JOIN cr_imports AS target_import ON target_import.module_path = route.target_module_path
      AND target_import.bound_name = source.imported_name
    CROSS JOIN cr_members AS owner ON owner.module_path = target_import.module_path
      AND owner.blob_id = target_import.blob_id
    CROSS JOIN source_rust_module_scopes AS scope ON scope.blob_id = owner.blob_id
      AND scope.ordinal = owner.scope_ordinal AND scope.resolution_scope = target_import.binder_scope
    WHERE route.target_crate_key = (SELECT crate_key FROM cr_identity)
      AND source.is_glob = 0 AND source.bound_name IS NOT NULL
      AND (source.module_path = route.target_module_path
           OR substr(source.module_path, 1, length(route.target_module_path) + 2)
              = route.target_module_path || '::')
      AND NOT EXISTS(SELECT 1 FROM cr_imports AS bound
                     WHERE bound.module_path = source.module_path AND bound.blob_id = source.blob_id
                       AND bound.import_ordinal = source.import_ordinal
                       AND bound.namespace = target_import.namespace)
    GROUP BY source.module_path, target_import.namespace, source.blob_id, source.import_ordinal";
pub(super) const UNKNOWN_EXPORTS_SQL: &str = include_str!("rust_crate_unknown_exports.sql");
pub(super) const OPEN_INVENTORY_SQL: &str = include_str!("rust_crate_open_inventory.sql");
// A `use` that names a workspace dependency's root (`pub use dep as alias;`)
// is resolved by its re-export step, not an export row, so it is no gap.
// A `pub use` that produced a route but no export row is a gap even though the
// route row survives: the route says where the name was looked for, not that it
// was found. When the route left this crate the detail names the crate it
// reached, read from the derived topology row, never from the path text.
// cr_exports_name serves the namespace-independent name probe; the `type`
// probe stays on cr_exports_lookup.
// Explicit extern declarations carry a TYPE-only occupancy row in
// cr_binding_import_present even when unindexed so value/macro globs are not
// blocked. Decide their external-dependency gaps from the original compile
// inventory rather than TYPE occupancy or alias-mutated cr_dependencies so
// macro-scope witnesses (`UNINDEXED_SCOPE`) stay open for unindexed providers.
pub(super) const SQL_CR_GAPS_9: &str = "INSERT INTO cr_gaps(gap_kind,subject,detail)
        SELECT CASE WHEN (source.head_segment IS NULL OR NOT EXISTS(SELECT 1 FROM cr_routes AS route
                    WHERE route.blob_id=source.blob_id AND route.import_ordinal=source.import_ordinal
                      AND route.module_path=source.module_path))
                 AND (source.is_extern_crate = 1 OR NOT EXISTS(SELECT 1 FROM cr_exports AS local INDEXED BY cr_exports_lookup
                     WHERE local.crate_key=(SELECT crate_key FROM cr_identity)
                       AND local.module_path=source.module_path AND local.namespace='type'
                       AND local.name=COALESCE(source.head_segment, source.imported_name)))
                 AND (COALESCE(source.head_segment, source.imported_name) IN ('std','core','alloc')
                      OR (source.is_extern_crate = 1 AND EXISTS(SELECT 1 FROM cr_extern_inventory AS dependency
                          WHERE dependency.extern_name=source.imported_name
                            AND NOT EXISTS(SELECT 1 FROM cr_binding_extern_inventory AS live
                                WHERE live.extern_name=dependency.extern_name)))
                      OR (source.is_extern_crate = 0 AND EXISTS(SELECT 1 FROM cr_dependencies AS dependency
                          WHERE dependency.extern_name=COALESCE(source.head_segment, source.imported_name)
                            AND dependency.dependency_crate_key IS NULL)))
               THEN 'external_dependency'
               WHEN source.visibility = 'private' OR NOT EXISTS(SELECT 1 FROM cr_module_imports AS module_import
                     WHERE module_import.blob_id = source.blob_id
                       AND module_import.import_ordinal = source.import_ordinal
                       AND module_import.module_path = source.module_path) THEN 'unresolved_import' ELSE 'unresolved_reexport' END,
               source.module_path || '::' || COALESCE(source.bound_name, '*'),
               json_patch(
                 json_object('import_ordinal', source.import_ordinal, 'imported_name', source.imported_name),
                 COALESCE((SELECT json_object('target_crate', dependency.crate_name,
                                              'target_module_path', route.target_module_path)
                           FROM cr_routes AS route
                           CROSS JOIN cr_foreign AS dependency ON dependency.crate_key = route.target_crate_key
                           WHERE route.blob_id=source.blob_id AND route.import_ordinal=source.import_ordinal
                             AND route.module_path=source.module_path), json_object()))
        FROM cr_source_imports AS source
        WHERE NOT (source.head_segment IS NULL AND source.is_glob = 0 AND (
               (source.is_extern_crate = 1 AND EXISTS(
                   SELECT 1 FROM cr_binding_extern_inventory AS root
                   WHERE root.extern_name = source.imported_name))
            OR (source.is_extern_crate = 0 AND EXISTS(
                   SELECT 1 FROM cr_dependencies AS root
                   WHERE root.extern_name = source.imported_name AND root.dependency_crate_key IS NOT NULL))))
          AND NOT (source.is_glob=0 AND source.is_extern_crate=0
               AND EXISTS(SELECT 1 FROM cr_binding_import_present present
               WHERE present.blob_id=source.blob_id AND present.import_ordinal=source.import_ordinal
                 AND present.module_path=source.module_path)
               AND NOT EXISTS(SELECT 1 FROM cr_binding_unproven_imports unproven
               WHERE unproven.blob_id=source.blob_id AND unproven.import_ordinal=source.import_ordinal
                 AND unproven.module_path=source.module_path))
          AND ((source.is_glob = 0 AND source.bound_name IS NULL)
           OR (source.is_glob = 0 AND EXISTS(SELECT 1 FROM cr_binding_unproven_imports unproven
               WHERE unproven.blob_id=source.blob_id AND unproven.import_ordinal=source.import_ordinal
                 AND unproven.module_path=source.module_path))
           OR NOT EXISTS(SELECT 1 FROM cr_routes AS route WHERE route.blob_id = source.blob_id AND route.import_ordinal = source.import_ordinal AND route.module_path = source.module_path)
           OR (source.is_glob = 0 AND (source.visibility = 'private' OR NOT EXISTS(SELECT 1 FROM cr_module_imports AS module_import
                     WHERE module_import.blob_id = source.blob_id
                       AND module_import.import_ordinal = source.import_ordinal
                       AND module_import.module_path = source.module_path)) AND NOT EXISTS(
               SELECT 1 FROM cr_imports AS imports WHERE imports.module_path = source.module_path AND imports.blob_id = source.blob_id AND imports.import_ordinal = source.import_ordinal))
           OR (source.is_glob = 0 AND source.visibility <> 'private' AND EXISTS(SELECT 1 FROM cr_module_imports AS module_import
                     WHERE module_import.blob_id = source.blob_id
                       AND module_import.import_ordinal = source.import_ordinal
                       AND module_import.module_path = source.module_path) AND NOT EXISTS(
               SELECT 1 FROM cr_exports AS exports WHERE exports.crate_key = (SELECT crate_key FROM cr_identity)
                 AND exports.module_path = source.module_path AND exports.name = source.bound_name)))";
pub(super) const SQL_CR_EXPORTS_10: &str = "SELECT exports.module_path, exports.namespace, exports.name, exports.origin, definition.module_path, definition.name FROM cr_exports AS exports JOIN cr_exports AS definition ON definition.declaration_blob_id = exports.declaration_blob_id AND definition.declaration_site = exports.declaration_site AND definition.namespace = exports.namespace AND definition.origin = 'declaration' AND definition.crate_key = exports.crate_key WHERE exports.crate_key = (SELECT crate_key FROM cr_identity) AND exports.visibility = 'public' ORDER BY 1, 2, 3, 5, 6";
pub(super) const SQL_CR_REEXPORTS_11: &str = "SELECT module_path, bound_name, target_crate_key, target_module_path, target_name FROM cr_reexports WHERE visibility = 'public' ORDER BY 1, 2, 3, 4, 5";
// A local target's occurrences count its placements: byte-identical files
// included into one module share a blob and a declaration site, so one exact
// declaration row stands for every `cr_members` placement of that blob. A
// consumer that reads occurrences 1 treats the declaration as unique. A target
// with no member row keeps the single occurrence its exact row proves.
pub(super) const SQL_CR_EXPORTS_12: &str = "SELECT owner.module_path,target.namespace,target.name,
 target.origin,target.visibility,target.restricted_module_path,target.declaration_blob_id,target.declaration_site,
 target.target_crate_key,target.target_module_path,target.target_name,'declaration',
 CASE WHEN target.target_crate_key=identity.crate_key THEN max(1,(SELECT count(*) FROM cr_members member
 WHERE member.module_path=target.target_module_path AND member.blob_id=target.declaration_blob_id))
 ELSE COALESCE((SELECT symbol.occurrences FROM cr_foreign_binding_endpoints symbol
 WHERE symbol.target_crate_key=target.target_crate_key AND symbol.target_module_path=target.target_module_path
 AND symbol.namespace=target.namespace AND symbol.target_name=target.target_name),1) END,
 CASE WHEN target.target_crate_key=identity.crate_key THEN COALESCE((SELECT CASE properties.declaration_kind
 WHEN 0 THEN 'struct' WHEN 1 THEN 'enum' WHEN 2 THEN 'union' WHEN 3 THEN 'trait'
 WHEN 4 THEN 'inline_module' WHEN 5 THEN 'external_module' WHEN 6 THEN 'function'
 WHEN 7 THEN 'function_signature' WHEN 8 THEN 'field' WHEN 9 THEN 'enum_variant'
 WHEN 10 THEN 'const' WHEN 11 THEN 'static' WHEN 12 THEN 'macro'
 WHEN 13 THEN 'type_alias' WHEN 14 THEN 'associated_type' END
 FROM source_native_declaration_bridges bridge JOIN source_rust_declaration_properties properties
 ON properties.blob_id=bridge.blob_id AND properties.declaration_id=bridge.declaration_id
 WHERE bridge.blob_id=target.declaration_blob_id AND bridge.source_site=target.declaration_site),'unknown')
 ELSE COALESCE((SELECT symbol.declaration_kind FROM cr_foreign_binding_endpoints symbol
 WHERE symbol.target_crate_key=target.target_crate_key AND symbol.target_module_path=target.target_module_path
 AND symbol.namespace=target.namespace AND symbol.target_name=target.target_name),'unknown') END
 FROM cr_binding_exact_declarations target CROSS JOIN cr_binding_owners owner ON owner.owner=target.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 WHERE owner.blob_id=0 AND owner.binder_scope=0
 AND (target.origin='declaration' OR target.visibility<>'private')
 ORDER BY owner.module_path,target.namespace,target.name,target.target_crate_key,target.target_module_path,target.target_name";
pub(super) const SQL_CR_REEXPORTS_13: &str = "SELECT * FROM cr_reexports";
// Import leaves can spell the same binding repeatedly. The durable relation
// owns canonical endpoints, while this ordinal is only a source locator.
// Retain a stable locator without conflating distinct canonical targets.
pub(super) const SQL_CR_IMPORTS_14: &str = "SELECT module_path,namespace,bound_name,blob_id,
 MIN(import_ordinal),binder_scope,target_crate_key,target_module_path,target_name
 FROM cr_imports GROUP BY module_path,namespace,bound_name,blob_id,binder_scope,
 target_crate_key,target_module_path,target_name";
// Only already admitted source/provider/endpoint tuples are retained. The
// namespace is preserved by an import, so it keys both sides of the edge.
pub(super) const BINDING_PROVENANCE_SELECT_SQL: &str = "WITH first_hops(
 blob_id,import_ordinal,module_path,provider,masked_owner,namespace) AS (
 SELECT source.blob_id,source.import_ordinal,source.module_path,lookup.owner,NULL,lookup.namespace
 FROM cr_binding_imports source
 CROSS JOIN cr_routes route USING(blob_id,import_ordinal,module_path)
 CROSS JOIN cr_binding_lookups lookup USING(blob_id,import_ordinal,module_path)
 CROSS JOIN cr_binding_owners owner ON owner.owner=lookup.owner
 AND owner.crate_key=route.target_crate_key AND owner.module_path=route.target_module_path
 WHERE source.import_ordinal>=0 AND source.is_glob=0 AND lookup.position=source.segments
 AND lookup.name=source.imported_name
 UNION
 SELECT source.blob_id,source.import_ordinal,source.module_path,path.owner,NULL,NULL
 FROM cr_binding_imports source
 CROSS JOIN cr_routes route USING(blob_id,import_ordinal,module_path)
 CROSS JOIN cr_binding_paths path USING(blob_id,import_ordinal,module_path)
 CROSS JOIN cr_binding_owners owner ON owner.owner=path.owner
 AND owner.crate_key=route.target_crate_key AND owner.module_path=route.target_module_path
 WHERE source.import_ordinal>=0 AND source.is_glob=1 AND path.position=source.segments
 UNION
 -- Self-masked source lookups retain their already admitted carried providers.
 SELECT source.blob_id,source.import_ordinal,source.module_path,
 carried.target_owner,lookup.owner,carried.namespace
 FROM cr_binding_imports source
 CROSS JOIN cr_routes route USING(blob_id,import_ordinal,module_path)
 CROSS JOIN cr_binding_lookups lookup USING(blob_id,import_ordinal,module_path)
 CROSS JOIN cr_binding_owners owner ON owner.owner=lookup.owner
 AND owner.crate_key=route.target_crate_key AND owner.module_path=route.target_module_path
 CROSS JOIN cr_binding_masks mask ON mask.owner=lookup.owner
 AND mask.blob_id=source.blob_id AND mask.import_ordinal=source.import_ordinal
 AND mask.module_path=source.module_path
 CROSS JOIN cr_binding_carries carried ON carried.owner=lookup.owner
 AND carried.name=lookup.name AND carried.namespace=lookup.namespace
 WHERE source.is_glob=0 AND source.import_ordinal>=0 AND lookup.position=source.segments
 AND lookup.name=source.imported_name
 ), partial AS MATERIALIZED (
 SELECT consumer,provider,namespace,name FROM cr_binding_visibility_reads
 GROUP BY consumer,provider,namespace,name HAVING MIN(accessible)=0 AND MAX(accessible)=1
 AND MIN(origin)='glob_reexport' AND MAX(origin)='glob_reexport'
 )
 SELECT DISTINCT source.module_path,original.blob_id,original.binder_scope,target.namespace,target.name,
 source.import_ordinal,provider.crate_key AS provider_crate_key,provider.module_path AS provider_module_path,
 provider.blob_id AS provider_blob_id,provider.binder_scope AS provider_binder_scope,provided.name AS provider_name,
 target.target_crate_key,target.target_module_path,target.target_name
 FROM first_hops hop
 CROSS JOIN cr_binding_imports source USING(blob_id,import_ordinal,module_path)
 CROSS JOIN cr_source_imports original USING(blob_id,import_ordinal,module_path)
 CROSS JOIN cr_binding_owners provider ON provider.owner=hop.provider
 CROSS JOIN cr_binding_exact_targets target ON target.owner=source.owner
 CROSS JOIN cr_binding_exact_targets provided ON provided.owner=provider.owner
 AND provided.namespace=target.namespace
 AND provided.name=CASE WHEN source.is_glob=1 OR original.is_macro_use=1
                       THEN target.name ELSE source.imported_name END
 AND provided.target_crate_key=target.target_crate_key
 AND provided.target_module_path=target.target_module_path AND provided.target_name=target.target_name
 WHERE (hop.namespace IS NULL OR hop.namespace=target.namespace)
 AND EXISTS(SELECT 1 FROM cr_binding_visibility_reads visible
 WHERE visible.consumer=COALESCE(hop.masked_owner,source.owner) AND visible.provider=provider.owner
 AND visible.namespace=provided.namespace AND visible.name=provided.name AND visible.accessible=1
 AND visible.target_crate_key=provided.target_crate_key AND visible.target_module_path=provided.target_module_path
 AND visible.target_name=provided.target_name)
 AND NOT EXISTS(SELECT 1 FROM partial WHERE partial.consumer=COALESCE(hop.masked_owner,source.owner)
 AND partial.provider=provider.owner AND partial.namespace=provided.namespace AND partial.name=provided.name)
 AND (hop.masked_owner IS NULL OR EXISTS(
 SELECT 1 FROM cr_binding_exact_targets masked WHERE masked.owner=hop.masked_owner
 AND masked.namespace=provided.namespace AND masked.name=provided.name AND masked.origin='glob_reexport'
 AND masked.target_crate_key=provided.target_crate_key AND masked.target_module_path=provided.target_module_path
 AND masked.target_name=provided.target_name)) AND (
 (source.is_glob=0 AND target.origin='reexport' AND source.bound_name=target.name)
 OR (source.is_glob=1 AND target.origin='glob_reexport')
 OR (original.is_macro_use=1 AND target.namespace='macro'))";
pub(super) const BINDING_PROVENANCE_INSERT_SQL: &str = "INSERT INTO rust_crate_binding_provenance VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)";
// Dependency readers consume these edges. They are therefore published output,
// even though point lookup continues to read canonical endpoints directly.
// Hash logical source paths, not blob ids: body edits retain the same surface.
pub(super) static BINDING_PROVENANCE_SURFACE_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        // The import ordinal and the provider's binder scope are dense
        // coordinates, so they leave the projection (#11764). The inner DISTINCT
        // still counts imports apart, so two imports of one name through one
        // provider to one target keep their multiplicity. Every row is a module
        // import, so a provider is a module owner or a self-masked one:
        // `provider_binder_scope < -1` is the only information the scope carries.
        format!(
            "SELECT module_path,rel_path,'module',namespace,name,provider_crate_key,
 provider_module_path,provider_masked,provider_name,target_crate_key,target_module_path,target_name
 FROM (SELECT DISTINCT
 edge.module_path AS module_path,member.rel_path AS rel_path,edge.namespace AS namespace,
 edge.name AS name,edge.import_ordinal AS import_ordinal,edge.provider_crate_key AS provider_crate_key,
 edge.provider_module_path AS provider_module_path,edge.provider_binder_scope < -1 AS provider_masked,
 edge.provider_name AS provider_name,edge.target_crate_key AS target_crate_key,
 edge.target_module_path AS target_module_path,edge.target_name AS target_name
 FROM ({BINDING_PROVENANCE_SELECT_SQL}) edge
 CROSS JOIN cr_members member ON member.module_path=edge.module_path AND member.blob_id=edge.blob_id
 WHERE EXISTS(SELECT 1 FROM cr_module_imports module WHERE module.blob_id=edge.blob_id
 AND module.import_ordinal=edge.import_ordinal AND module.module_path=edge.module_path))"
        )
    });
pub(super) const SQL_CR_GLOBS_15: &str = "SELECT * FROM cr_globs";
/// Inventory gaps carry grouped evidence or one flat producer detail.
pub(in crate::analyzer::store) fn gap_evidence(
    detail: &serde_json::Value,
) -> Result<&[serde_json::Value]> {
    match detail.get("evidence") {
        Some(evidence) => evidence.as_array().map(Vec::as_slice).ok_or_else(|| {
            StoreError::corrupt(format!("gap evidence must be an array: {detail:?}"))
        }),
        None => Ok(std::slice::from_ref(detail)),
    }
}

/// Every inventory writer must state which semantic level its subject names.
pub(super) fn assert_gap_subject_level(kind: &str, detail: &str) {
    if !matches!(kind, "open_export_inventory" | "unknown_activation") {
        return;
    }
    let detail: serde_json::Value = serde_json::from_str(detail).expect("gap detail is JSON");
    let evidence = gap_evidence(&detail).expect("valid producer gap evidence");
    assert!(
        !evidence.is_empty(),
        "inventory gap has evidence: {detail:?}"
    );
    assert!(
        evidence.iter().all(|item| matches!(
            item["subject_level"].as_str(),
            Some("module" | "binding" | "public_surface")
        )),
        "inventory gap must carry its subject level: {detail:?}"
    );
}

// A binding-level gap may open only some namespaces (#14762: a cfg-unknown
// extern crate leaves the value namespace closed). Dependents read that scope,
// and a name the crate never demanded has no blocker row to carry it, so the
// surface hashes the namespace too.
pub(super) const GAP_LEVEL_SURFACE_SQL: &str =
    "SELECT DISTINCT gap_kind,subject,json_extract(detail,'$.subject_level'),json_extract(detail,'$.namespace')
 FROM cr_gaps WHERE gap_kind IN ('open_export_inventory','unknown_activation') ORDER BY 1,2,3,4";

// The topology still receives one diagnostic per content-keyed occurrence.
// Only the inventory mirror records its additional physical placements.
pub(super) const SQL_CR_GAPS_16: &str =
    "SELECT gap.gap_kind,gap.subject,
            json_object('evidence',json_group_array(json(gap.detail)) FILTER (WHERE NOT gap.inventory_extra)),
            CASE WHEN max(gap.inventory_extra) THEN (
              SELECT json_object('evidence',json_group_array(json(placed.detail) ORDER BY placed.rowid))
              FROM cr_gaps placed WHERE placed.gap_kind=gap.gap_kind AND placed.subject=gap.subject
            ) END
     FROM cr_gaps gap GROUP BY gap.gap_kind,gap.subject";
pub(super) const SQL_RUST_CRATE_EXPORTS_17: &str =
    "INSERT INTO rust_crate_exports(topology_id,module_path,namespace,name,origin,visibility,restricted_module_path,declaration_blob_id,declaration_site,target_crate_key,target_module_path,target_name,owner_crate_key,target_kind,target_occurrences,target_declaration_kind)
 SELECT ?1,?2,?3,?4,?5,?6,?7,
 CASE WHEN ?10=owner.crate_key THEN ?8 END,CASE WHEN ?10=owner.crate_key THEN ?9 END,
 ?10,?11,?12,owner.crate_key,?13,?14,?15
 FROM rust_crate_topologies owner WHERE owner.topology_id=?1";
pub(super) const SQL_RUST_CRATE_REEXPORT_ROUTES_18: &str =
    "INSERT OR IGNORE INTO rust_crate_reexport_routes VALUES(?1,?2,?3,?4,?5,?6,?7,?8)";
pub(super) const SQL_RUST_CRATE_IMPORTS_19: &str =
    "INSERT INTO rust_crate_imports VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)";
pub(super) const SQL_RUST_CRATE_GLOB_IMPORTS_20: &str =
    "INSERT INTO rust_crate_glob_imports VALUES(?1,?2,?3,?4,?5,?6,?7)";
pub(super) const SQL_RUST_CRATE_GAPS_21: &str = "INSERT INTO rust_crate_gaps VALUES(?1,?2,?3,jsonb(?4)) ON CONFLICT(topology_id, gap_kind, subject) DO NOTHING";
// A module name is one identifier, so a module path names one parent and one
// name; a second pair behind the same path fails the primary key.
#[doc(hidden)]
pub const MODULE_DECLARATIONS_SQL: &str = "INSERT INTO cr_module_declarations SELECT DISTINCT parent.module_path || '::' || declaration.module_name, parent.module_path, declaration.module_name FROM cr_members AS parent CROSS JOIN source_rust_module_inventory AS inventory ON inventory.blob_id=parent.blob_id AND inventory.parent_scope_ordinal=parent.scope_ordinal CROSS JOIN source_rust_module_declarations AS declaration ON declaration.blob_id=inventory.blob_id AND declaration.declaration_id=inventory.declaration_id";
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn sql_pins() -> Vec<(&'static str, &'static str, usize)> {
    let mut statements = vec![
        (SELECTED_PUBLICATION_STATEMENT, SELECTED_PUBLICATION_SQL, 4),
        (
            PRUNE_SPECULATIVE_TOPOLOGY_STATEMENT,
            PRUNE_SPECULATIVE_TOPOLOGY_SQL,
            0,
        ),
        (
            PRUNE_SPECULATIVE_SUMMARY_STATEMENT,
            PRUNE_SPECULATIVE_SUMMARY_SQL,
            0,
        ),
        (
            "rust_binding_foreign_demand_complete",
            BINDING_DEMAND_COMPLETE_SQL.as_str(),
            0,
        ),
        (
            "rust_binding_foreign_demand_additions",
            BINDING_DEMAND_ADDITIONS_SQL,
            0,
        ),
        (
            "rust_binding_name_delta_demands",
            BINDING_NAME_DELTA_DEMANDS_SQL,
            0,
        ),
        (
            "rust_crate_public_surface_bindings",
            PUBLIC_SURFACE_BINDINGS_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_public_surface_aliases",
            PUBLIC_SURFACE_ALIASES_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_public_surface_lookup",
            PUBLIC_SURFACE_LOOKUP_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_public_surface_lookup_aliases",
            PUBLIC_SURFACE_LOOKUP_ALIASES_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_public_surface_candidates",
            PUBLIC_SURFACE_CANDIDATES_SQL,
            0,
        ),
        (
            "rust_crate_public_surface_globs",
            PUBLIC_SURFACE_GLOBS_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_public_surface_terminals",
            PUBLIC_SURFACE_TERMINALS_SQL,
            0,
        ),
        (
            "rust_crate_public_surface_named_requests",
            PUBLIC_SURFACE_NAMED_REQUESTS_SQL,
            0,
        ),
        (
            "rust_crate_public_surface_prune_terminals",
            PUBLIC_SURFACE_PRUNE_TERMINALS_SQL,
            0,
        ),
        (
            "rust_crate_public_surface_facts",
            PUBLIC_SURFACE_FACTS_SQL,
            0,
        ),
        (
            "rust_crate_public_surface_inventories",
            PUBLIC_SURFACE_INVENTORIES_SQL.as_str(),
            0,
        ),
        ("rust_crate_public_surface_gaps", PUBLIC_SURFACE_GAPS_SQL, 0),
        (
            "rust_crate_public_surface_select",
            PUBLIC_SURFACE_SELECT_SQL,
            0,
        ),
        (
            "rust_crate_public_surface_reachability",
            PUBLIC_SURFACE_REACHABILITY_SQL,
            0,
        ),
        (
            "rust_crate_public_module_reachability_insert",
            INSERT_PUBLIC_MODULE_REACHABILITY_SQL,
            3,
        ),
        ("rust_crate_visibility_routes", RESTRICTIONS_SQL, 0),
        ("rust_crate_visibility_inputs", RESTRICTION_INPUTS_SQL, 0),
        (
            "rust_crate_constructor_visibility",
            CONSTRUCTOR_VISIBILITIES_SQL,
            0,
        ),
        ("rust_crate_visibility_gaps", RESTRICTION_GAPS_SQL, 0),
        ("rust_crate_glob_reexport_derive", GLOB_REEXPORTS_SQL, 0),
        ("rust_crate_glob_reexport_surface", GLOB_SURFACE_SQL, 0),
        (
            "rust_crate_glob_reexport_select",
            SELECT_GLOB_REEXPORTS_SQL,
            0,
        ),
        (
            "rust_crate_glob_reexport_insert",
            INSERT_GLOB_REEXPORTS_SQL,
            6,
        ),
        (
            "rust_crate_import_conflict_gaps",
            IMPORT_CONFLICT_GAPS_SQL,
            0,
        ),
        (
            "rust_crate_import_conflict_delete",
            DELETE_IMPORT_CONFLICTS_SQL,
            0,
        ),
        (
            "rust_crate_derivation_sql_cr_members_1",
            SQL_CR_MEMBERS_1,
            5,
        ),
        (
            "rust_crate_derivation_sql_cr_members_2",
            SQL_CR_MEMBERS_2,
            0,
        ),
        ("rust_crate_member_blobs", POPULATE_MEMBER_BLOBS_SQL, 0),
        ("rust_crate_member_scopes", POPULATE_SCOPES_SQL, 0),
        ("rust_crate_source_declarations", SOURCE_DECLARATIONS_SQL, 1),
        ("rust_crate_macro_items", MACRO_ITEMS_SQL, 1),
        ("rust_crate_macro_item_rows", MACRO_ITEM_ROWS_SQL, 0),
        ("rust_crate_macro_item_coverage", MACRO_ITEM_COVERAGE_SQL, 0),
        ("rust_crate_macro_items_select", SELECT_MACRO_ITEMS_SQL, 0),
        ("rust_crate_macro_items_surface", MACRO_ITEM_SURFACE_SQL, 0),
        (
            "rust_crate_derivation_sql_cr_dependencies_3",
            SQL_CR_DEPENDENCIES_3,
            3,
        ),
        ("rust_crate_extern_inventory", EXTERN_INVENTORY_SQL, 0),
        (
            "rust_crate_extern_crate_alias_dependencies",
            EXTERN_CRATE_ALIAS_DEPENDENCIES_SQL,
            1,
        ),
        ("rust_crate_insert_identity", INSERT_IDENTITY_SQL, 1),
        ("rust_crate_insert_foreign", INSERT_FOREIGN_SQL.as_str(), 0),
        ("rust_crate_containers_all", CONTAINERS_SQL.as_str(), 0),
        (
            "rust_crate_foreign_reexport_steps",
            FOREIGN_REEXPORT_STEPS_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_canonical_dependency_declarations",
            CANONICAL_DEPENDENCY_DECLARATIONS_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_local_reexport_steps",
            LOCAL_REEXPORT_STEPS_SQL,
            0,
        ),
        (
            "rust_crate_close_reexport_steps",
            CLOSE_REEXPORT_STEPS_SQL,
            0,
        ),
        (
            "rust_crate_foreign_glob_steps",
            FOREIGN_GLOB_STEPS_SQL.as_str(),
            0,
        ),
        ("rust_crate_local_glob_steps", LOCAL_GLOB_STEPS_SQL, 0),
        ("rust_crate_close_glob_steps", CLOSE_GLOB_STEPS_SQL, 0),
        (
            "rust_crate_clear_reexport_closure",
            CLEAR_REEXPORT_CLOSURE_SQL,
            0,
        ),
        (
            "rust_crate_dependency_exports",
            DEPENDENCY_EXPORTS_SQL.as_str(),
            0,
        ),
        ("rust_crate_enum_containers", ENUM_CONTAINERS_SQL, 0),
        ("rust_crate_enum_variants", ENUM_VARIANTS_SQL, 0),
        ("rust_crate_enum_container_rows", ENUM_CONTAINER_ROWS_SQL, 0),
        ("rust_crate_enum_source_rows", ENUM_SOURCE_ROWS_SQL, 0),
        (
            "rust_crate_insert_enum_container",
            INSERT_ENUM_CONTAINER_SQL,
            4,
        ),
        ("rust_crate_insert_enum_source", INSERT_ENUM_SOURCE_SQL, 8),
        (
            "rust_crate_derivation_sql_cr_exports_4",
            SQL_CR_EXPORTS_4,
            0,
        ),
        (
            "rust_crate_derivation_sql_cr_source_imports_5",
            SQL_CR_SOURCE_IMPORTS_5,
            1,
        ),
        (
            "rust_crate_derivation_sql_cr_reexports_6",
            SQL_CR_REEXPORTS_6,
            0,
        ),
        ("rust_crate_macro_use_routes", MACRO_USE_ROUTES_SQL, 0),
        (
            "rust_crate_macro_use_imports",
            MACRO_USE_IMPORTS_SQL.as_str(),
            0,
        ),
        ("rust_crate_derivation_sql_cr_globs_7", SQL_CR_GLOBS_7, 0),
        (
            "rust_crate_derivation_sql_cr_imports_8",
            SQL_CR_IMPORTS_8,
            0,
        ),
        (
            "rust_crate_derivation_sql_cr_ancestor_private_imports",
            ANCESTOR_PRIVATE_IMPORT_BINDINGS_SQL,
            0,
        ),
        ("rust_crate_derivation_sql_cr_gaps_9", SQL_CR_GAPS_9, 0),
        ("rust_crate_open_export_inventory", OPEN_INVENTORY_SQL, 2),
        ("rust_crate_unknown_exports", UNKNOWN_EXPORTS_SQL, 1),
        (
            "rust_crate_derivation_sql_cr_exports_10",
            SQL_CR_EXPORTS_10,
            0,
        ),
        (
            "rust_crate_derivation_sql_cr_reexports_11",
            SQL_CR_REEXPORTS_11,
            0,
        ),
        (
            "rust_crate_derivation_sql_cr_exports_12",
            SQL_CR_EXPORTS_12,
            0,
        ),
        (
            "rust_crate_derivation_sql_cr_reexports_13",
            SQL_CR_REEXPORTS_13,
            0,
        ),
        (
            "rust_crate_derivation_sql_cr_imports_14",
            SQL_CR_IMPORTS_14,
            0,
        ),
        ("rust_crate_derivation_sql_cr_globs_15", SQL_CR_GLOBS_15, 0),
        ("rust_crate_derivation_sql_cr_gaps_16", SQL_CR_GAPS_16, 0),
        ("rust_crate_gap_levels_surface", GAP_LEVEL_SURFACE_SQL, 0),
        (
            "rust_crate_derivation_sql_rust_crate_exports_17",
            SQL_RUST_CRATE_EXPORTS_17,
            15,
        ),
        (
            "rust_crate_derivation_sql_rust_crate_reexport_routes_18",
            SQL_RUST_CRATE_REEXPORT_ROUTES_18,
            8,
        ),
        (
            "rust_crate_derivation_sql_rust_crate_imports_19",
            SQL_RUST_CRATE_IMPORTS_19,
            10,
        ),
        (
            "rust_crate_derivation_sql_rust_crate_glob_imports_20",
            SQL_RUST_CRATE_GLOB_IMPORTS_20,
            7,
        ),
        (
            "rust_crate_derivation_sql_rust_crate_gaps_21",
            SQL_RUST_CRATE_GAPS_21,
            4,
        ),
        ("rust_crate_module_declarations", MODULE_DECLARATIONS_SQL, 0),
        ("rust_crate_trait_impl_sources", &IMPL_SOURCES_SQL, 0),
        (
            "rust_crate_inherent_impl_sources",
            &INHERENT_IMPL_SOURCES_SQL,
            0,
        ),
        (
            "rust_crate_trait_impl_subject_routes",
            IMPL_SUBJECT_ROUTES_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_trait_impl_trait_routes",
            IMPL_TRAIT_ROUTES_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_trait_impl_subject_bindings",
            IMPL_SUBJECT_BINDINGS_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_trait_impl_trait_bindings",
            IMPL_TRAIT_BINDINGS_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_trait_impl_subject_glob_bindings",
            IMPL_SUBJECT_GLOB_BINDINGS_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_trait_impl_trait_glob_bindings",
            IMPL_TRAIT_GLOB_BINDINGS_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_trait_impl_subject_gaps",
            IMPL_SUBJECT_GAPS_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_trait_impl_trait_gaps",
            IMPL_TRAIT_GAPS_SQL.as_str(),
            0,
        ),
        ("rust_crate_trait_impl_rows", IMPL_ROWS_SQL, 0),
        ("rust_crate_trait_impls_select", TRAIT_IMPL_SELECT_SQL, 0),
        ("rust_crate_trait_impls_insert", TRAIT_IMPL_INSERT_SQL, 17),
        (
            "rust_crate_inherent_impls_select",
            INHERENT_IMPL_SELECT_SQL,
            0,
        ),
        (
            "rust_crate_inherent_impls_insert",
            INHERENT_IMPL_INSERT_SQL,
            14,
        ),
        (
            "rust_crate_unresolved_inherent_impls_select",
            UNRESOLVED_INHERENT_IMPL_SELECT_SQL,
            0,
        ),
        (
            "rust_crate_unresolved_inherent_impls_insert",
            UNRESOLVED_INHERENT_IMPL_INSERT_SQL,
            8,
        ),
        (
            "rust_crate_decided_item_macros_select",
            SELECT_DECIDED_ITEM_MACROS_SQL,
            0,
        ),
        (
            "rust_crate_decided_item_macros_insert",
            INSERT_DECIDED_ITEM_MACROS_SQL,
            4,
        ),
        (
            "rust_crate_unresolved_trait_impls_select",
            UNRESOLVED_IMPL_SELECT_SQL.as_str(),
            0,
        ),
        (
            "rust_crate_unresolved_trait_impls_insert",
            UNRESOLVED_IMPL_INSERT_SQL,
            16,
        ),
    ];
    statements.extend([
        (
            "rust_crate_binding_provenance_select",
            BINDING_PROVENANCE_SELECT_SQL,
            0,
        ),
        (
            "rust_crate_binding_provenance_insert",
            BINDING_PROVENANCE_INSERT_SQL,
            15,
        ),
        (
            "rust_crate_binding_provenance_surface",
            BINDING_PROVENANCE_SURFACE_SQL.as_str(),
            0,
        ),
    ]);
    statements.extend(binding_relation::query_registry());
    statements.extend([
        (
            "rust_binding_authority_local_owners",
            binding_authority::LOCAL_OWNERS_SQL,
            0,
        ),
        (
            "rust_binding_authority_local_parents",
            binding_authority::LOCAL_PARENTS_SQL,
            0,
        ),
        (
            "rust_binding_authority_local_declarations",
            binding_authority::LOCAL_DECLARATIONS_SQL,
            1,
        ),
        (
            "rust_binding_authority_blockers",
            binding_authority::BLOCKERS_SQL.as_str(),
            0,
        ),
        (
            "rust_binding_authority_explicit_names",
            binding_authority::EXPLICIT_NAMES_SQL.as_str(),
            0,
        ),
        (
            "rust_binding_authority_reject_explicit_names",
            binding_authority::REJECT_EXPLICIT_NAMES_SQL,
            0,
        ),
        (
            "rust_binding_authority_owners",
            binding_authority::OWNERS_SQL,
            0,
        ),
        (
            "rust_binding_authority_names",
            binding_authority::NAMES_SQL,
            0,
        ),
        (
            "rust_binding_authority_alternatives",
            binding_authority::ALTERNATIVES_SQL.as_str(),
            0,
        ),
        (
            "rust_binding_authority_reasons",
            binding_authority::REASONS_SQL.as_str(),
            0,
        ),
        (
            "rust_binding_summary_reasons",
            binding_authority::SUMMARY_REASONS_SQL.as_str(),
            0,
        ),
        (
            "rust_binding_authority_blocker_origins",
            binding_authority::BLOCKER_ORIGINS_SQL.as_str(),
            0,
        ),
        (
            "rust_binding_authority_inventory_decisions",
            binding_authority::INVENTORY_DECISIONS_SQL,
            0,
        ),
    ]);
    statements.extend(foreign_capture::Reader::ALL.iter().copied().map(|reader| {
        let params = if reader == foreign_capture::Reader::ImplDeclarationGroups {
            1 + usize::from(reader.surface_parameter())
        } else {
            usize::from(reader.surface_parameter())
        };
        (reader.capture_name(), reader.lookup_sql(), params)
    }));
    statements
}

pub(super) const IMPORT_CONFLICT_GAPS_SQL: &str = "INSERT INTO cr_gaps(gap_kind,subject,detail)
    SELECT 'unresolved_import', module_path || '::' || bound_name || ':' || namespace,
           json_object('reason', 'conflicting bindings in one lexical scope', 'imports', json_group_array(import_ordinal))
    FROM (SELECT module_path,blob_id,binder_scope,namespace,bound_name,
                 target_crate_key,target_module_path,target_name,MIN(import_ordinal) AS import_ordinal
          FROM cr_imports GROUP BY module_path,blob_id,binder_scope,namespace,bound_name,
                 target_crate_key,target_module_path,target_name)
    GROUP BY module_path,blob_id,binder_scope,namespace,bound_name HAVING count(*) > 1";
#[cfg(any(test, feature = "test-support"))]
pub(super) const DELETE_IMPORT_CONFLICTS_SQL: &str = "DELETE FROM cr_imports WHERE
    (module_path, blob_id, binder_scope, namespace, bound_name) IN
    (SELECT module_path, blob_id, binder_scope, namespace, bound_name FROM cr_imports GROUP BY module_path, blob_id, binder_scope, namespace, bound_name HAVING count(*) > 1)";

pub(super) const GLOB_REEXPORTS_SQL: &str = "INSERT INTO cr_glob_reexports
    SELECT source.module_path, route.target_crate_key, route.target_module_path,
           cr_visibility(source.visibility), (SELECT restricted_module_path FROM cr_restrictions WHERE module_path=source.module_path AND visibility=source.visibility)
    FROM cr_module_imports AS source JOIN cr_routes AS route USING(blob_id, import_ordinal, module_path)
    WHERE (cr_visibility(source.visibility)<>'restricted' OR EXISTS(SELECT 1 FROM cr_restrictions WHERE module_path=source.module_path AND visibility=source.visibility AND restricted_module_path IS NOT NULL)) AND source.visibility <> 'private' AND source.is_glob = 1";
pub(super) const GLOB_SURFACE_SQL: &str = "SELECT module_path, target_crate_key, target_module_path FROM cr_glob_reexports WHERE visibility = 'public' ORDER BY 1, 2, 3";
pub(super) const SELECT_GLOB_REEXPORTS_SQL: &str = "SELECT * FROM cr_glob_reexports";
pub(super) const INSERT_GLOB_REEXPORTS_SQL: &str =
    "INSERT OR IGNORE INTO rust_crate_glob_reexport_routes VALUES(?1,?2,?3,?4,?5,?6)";

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn derive_bindings_for_plan(
    conn: &Connection,
    edition: &str,
    owner: &RetentionBudget,
) -> Result<()> {
    let reads = foreign_reads_for_plan(conn)?;
    let mut memo = ForeignCaptureMemo::new(owner);
    let mut partitions = CapturePartitions::default();
    let mut foreign = ForeignCaptureContext::new(&mut memo, &reads, &mut partitions);
    binding_relation::derive(conn, edition, "plan-fixture", "[]", &mut foreign)
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
pub fn retained_capture_units_for_test(
    store: &super::super::AnalyzerStore,
    snapshot: &WorkspaceSnapshotId,
    consumer: CrateKey,
) -> Vec<(CrateKey, &'static str)> {
    let conn = store.read_conn().unwrap();
    let content_key = conn
        .prepare_cached(super::super::rust_frontier_evidence::CURRENT_TOPOLOGY_SQL)
        .unwrap()
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                consumer.as_slice(),
                snapshot.revision
            ],
            |row| row.get::<_, TopologyDigest>(2),
        )
        .expect("test requires selected owning topology");
    let acquired = super::super::rust_frontier_evidence::acquire(
        &conn,
        &store.cache_budget,
        snapshot,
        SelectedFrontier {
            unit_key: consumer,
            content_key,
        },
        None,
        &crate::CancellationToken::default(),
    )
    .unwrap()
    .expect("test requires captured frontier");
    acquired
        .metadata()
        .members
        .iter()
        .map(|(unit, reader, _)| (*unit, reader.as_str()))
        .collect()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn captured_parameters_for_plan(
    conn: &Connection,
    sql: &str,
    owner: &RetentionBudget,
) -> Result<Option<Vec<Value>>> {
    let Some(reader) = captured_writer_reader(sql) else {
        return Ok(None);
    };
    let reads = foreign_reads_for_plan(conn)?;
    let mut memo = ForeignCaptureMemo::new(owner);
    let mut partitions = CapturePartitions::default();
    let mut foreign = ForeignCaptureContext::new(&mut memo, &reads, &mut partitions);
    materialize_captured(
        conn,
        &mut foreign,
        reader,
        sql.contains("captured_secondary"),
        None,
    )?;
    Ok(Some(Vec::new()))
}

#[cfg(any(test, feature = "test-support"))]
fn foreign_reads_for_plan(conn: &Connection) -> Result<Vec<TopologyRead>> {
    topology_statement(
        conn,
        "SELECT crate_key,topology_id FROM cr_foreign ORDER BY crate_key",
    )?
    .query_map([], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
    })?
    .map(|row| {
        let (key, topology) = row?;
        Ok(TopologyRead {
            unit_key: crate_key_from_row(key)?,
            selected: Some(topology),
            availability: TopologyAvailability::Present,
            kind: super::super::unit_summaries::ReadKind::ClosureBindings,
        })
    })
    .collect()
}

#[cfg(test)]
mod public_surface_plan_tests {
    use super::*;
    use crate::analyzer::store::AnalyzerStore;
    use crate::analyzer::store::planner_statistics::pinned_plans::{explain_pin, pinned_queries};
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#14192: frontier witness evidence crossed the publication handoff uncharged")]
    fn failed_frontier_publication_releases_in_flight_evidence_once() {
        use crate::analyzer::store::{GenerationId, WorkspaceId};
        use foreign_capture::{KeyCapture, LookupKey, Reader};

        let cancelled = crate::CancellationToken::default();
        cancelled.cancel();
        for cancellation in [cancelled, crate::CancellationToken::default()] {
            // No optional cache allocation can be admitted. Required evidence must
            // nevertheless remain charged while the publication owns it.
            let owner = RetentionBudget::for_test_capacity(0);
            let baseline = owner.accounted_bytes();
            let unit = [2_u8; 32];
            let reads = [TopologyRead {
                unit_key: unit,
                selected: None,
                availability: TopologyAvailability::Absent,
                kind: crate::analyzer::store::unit_summaries::ReadKind::ClosureBindings,
            }];
            let witnesses = foreign_capture::witnesses(
                Reader::CrateName,
                vec![KeyCapture {
                    key: LookupKey::Unit { unit_key: unit },
                    rows: Vec::new(),
                }],
            );
            let mut memo = ForeignCaptureMemo::new(&owner);
            memo.remember(&reads, &witnesses).unwrap();
            let evidence = memo.witnesses(|_, _| true);
            assert_eq!(evidence.len(), 1);
            let bytes = evidence.retained_bytes() as u64;
            drop(memo);
            assert!(bytes > 0);
            assert_eq!(owner.accounted_bytes(), baseline + bytes);

            let was_cancelled = cancellation.is_cancelled();
            let publication = move || -> Result<()> {
                let evidence = evidence;
                let conn = Connection::open_in_memory()?;
                crate::analyzer::store::rust_frontier_evidence::persist(
                    &conn,
                    &WorkspaceSnapshotId {
                        workspace_id: WorkspaceId("a".repeat(64)),
                        lang: "rust".into(),
                        generation: GenerationId::from_persisted(0),
                        revision: 1,
                    },
                    [1; 32],
                    1,
                    &crate::analyzer::store::cache_budget::RustFrontierEvidence {
                        raw_input: [3; 32],
                        content_key: TopologyDigest([4; 32]),
                        reads: &reads,
                        witnesses: &evidence,
                        identities: Vec::new(),
                    },
                    &crate::analyzer::store::cache_budget::StoreCacheBudget::new(
                        &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                            1024 * 1024,
                        ),
                    ),
                    &cancellation,
                )
                .map(|_| ())
            };
            let error = publication().unwrap_err();
            assert_eq!(error.is_cancelled(), was_cancelled);
            if !was_cancelled {
                // The uncancelled case reaches SQLite and fails inside persistence.
                assert!(
                    error
                        .to_string()
                        .contains("no such table: rust_content_frontiers")
                );
            }
            assert_eq!(owner.accounted_bytes(), baseline);
        }
    }

    #[test]
    fn rust_crate_surface_closure_prepares_no_root_request_reads() {
        use rusqlite::hooks::{AuthAction, Authorization};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        register_export_functions(&conn).unwrap();
        prepare_tables(&conn).unwrap();
        conn.execute(INSERT_IDENTITY_SQL, [&[1_u8; 32][..]])
            .unwrap();
        let _restore = super::super::super::connection_authorizer::restore_guard_on_drop(&conn);
        super::super::super::connection_authorizer::compose_guard(&conn, |context| {
            if let AuthAction::Read { table_name, .. } = context.action
                && matches!(table_name, "resolution_root_route_segments")
            {
                return Authorization::Deny;
            }
            Authorization::Allow
        })
        .unwrap();

        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut memo = ForeignCaptureMemo::new(&owner);
        let mut partitions = CapturePartitions::default();
        let mut foreign = ForeignCaptureContext::new(&mut memo, &[], &mut partitions);
        binding_relation::derive(&conn, "2021", "surface_only", "[]", &mut foreign).unwrap();
    }

    #[test]
    #[hardwon(
        "#14219: captured_foreign join columns had no affinity, so automatic indexes dropped join terms and owner joins became quadratic"
    )]
    fn captured_writers_index_every_join_column_of_the_captured_rows() {
        use foreign_capture::Reader;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_tables(&conn).unwrap();
        let mut checked = BTreeSet::new();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for mut pin in pinned_queries() {
                let Some(reader) = captured_writer_reader(&pin.sql) else {
                    continue;
                };
                // (alias of cr_captured_foreign in the writer, expected explicit
                // index name, columns sought besides reader and crate_key).
                let (alias, index, required): (&str, &str, &[&str]) = match reader {
                    Reader::BindingOpen => (
                        "cr_captured_foreign",
                        "cr_captured_foreign_lookup",
                        &["lookup_path"],
                    ),
                    Reader::Pending => (
                        "cr_captured_foreign",
                        "cr_captured_foreign_lookup",
                        &["lookup_path"],
                    ),
                    Reader::AuthorityBlockers => {
                        ("cr_captured_foreign", "cr_captured_foreign_exec", &["t0"])
                    }
                    Reader::GapNames => (
                        "cr_captured_foreign",
                        "cr_captured_foreign_lookup",
                        &["lookup_path", "lookup_namespace"],
                    ),
                    Reader::ForeignConflict => (
                        "cr_captured_foreign",
                        "cr_captured_foreign_lookup",
                        &["lookup_path", "lookup_namespace"],
                    ),
                    Reader::ExplicitNames => (
                        "cr_captured_foreign",
                        "cr_captured_foreign_lookup",
                        &["lookup_path", "lookup_namespace", "lookup_name"],
                    ),
                    Reader::SurfaceLookup => (
                        "cr_captured_foreign",
                        "cr_captured_foreign_exec",
                        &["t0", "t1", "t2"],
                    ),
                    Reader::SurfaceGlobs => {
                        ("cr_captured_foreign", "cr_captured_foreign_exec", &["t0"])
                    }
                    Reader::SurfaceInventories => (
                        "cr_captured_foreign",
                        "cr_captured_foreign_lookup",
                        &["lookup_path"],
                    ),
                    Reader::SurfaceLookupAliases => (
                        "cr_captured_foreign",
                        "cr_captured_foreign_exec",
                        &["t0", "t1"],
                    ),
                    Reader::BindingMacro => {
                        ("cr_captured_foreign", "cr_captured_foreign_exec", &["t0"])
                    }
                    Reader::BindingRoot => {
                        ("cr_captured_foreign", "cr_captured_foreign_exec", &["t0"])
                    }
                    Reader::Unproven => (
                        "cr_captured_foreign",
                        "cr_captured_foreign_lookup",
                        &["lookup_path", "lookup_namespace", "lookup_name"],
                    ),
                    Reader::AuthorityAlternatives => (
                        "cr_captured_foreign",
                        "cr_captured_foreign_exec",
                        &["t0", "t1", "t2"],
                    ),
                    _ => continue,
                };
                pin.params = Vec::new();
                let plan = explain_pin(&conn, &pin);
                assert!(
                    !plan
                        .iter()
                        .any(|step| step.contains("cr_captured_foreign")
                            && step.contains("AUTOMATIC")),
                    "{state:?} {}: captured rows must use an explicit index, not AUTOMATIC: {plan:?}",
                    pin.name
                );
                assert!(
                    !plan
                        .iter()
                        .any(|step| step.contains("cr_captured_secondary")
                            && step.contains("AUTOMATIC")),
                    "{state:?} {}: secondary captured rows must use an explicit index, not AUTOMATIC: {plan:?}",
                    pin.name
                );
                let explicit = format!("INDEX {index} (reader=? AND crate_key=?");
                let outer_reader_seek = "INDEX cr_captured_foreign_lookup (reader=?)";
                let has_explicit = plan.iter().any(|step| {
                    step.contains(alias)
                        && step.contains(&explicit)
                        && required
                            .iter()
                            .all(|column| step.contains(&format!("{column}=?")))
                });
                let drives_outer_loop = reader == Reader::SurfaceInventories
                    && plan
                        .iter()
                        .any(|step| step.contains(alias) && step.contains(outer_reader_seek));
                assert!(
                    has_explicit || drives_outer_loop,
                    "{state:?} {}: expected {explicit} with {required:?}: {plan:?}",
                    pin.name
                );
                checked.insert(pin.name.clone());
            }
        }
        assert_eq!(checked.len(), 14, "checked writers: {checked:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: each foreign binding demand refresh reselected every accumulated name instead of the names added since the last refresh"
    )]
    fn binding_demand_refresh_reads_only_new_names() {
        let steps_for = |existing: usize| {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            prepare_tables(&conn).unwrap();
            conn.execute(
                "INSERT INTO cr_identity VALUES(?1)",
                [[1_u8; 32].as_slice()],
            )
            .unwrap();
            conn.execute("INSERT INTO cr_binding_owners(owner,crate_key,module_path,blob_id,binder_scope) VALUES(1,?1,'crate',0,0)", [[2_u8; 32].as_slice()]).unwrap();
            for index in 0..existing {
                conn.execute(
                    "INSERT INTO cr_binding_names VALUES(1,'type',?1)",
                    [format!("N{index}")],
                )
                .unwrap();
            }
            let mut memo = ForeignCaptureMemo::new(store.retention_budget());
            let mut partitions = CapturePartitions::default();
            let mut foreign = ForeignCaptureContext::new(&mut memo, &[], &mut partitions);
            foreign.begin_binding_demands();
            assert_eq!(foreign.refresh_binding_demands(&conn).unwrap(), existing);
            conn.execute("INSERT INTO cr_binding_names VALUES(1,'value','next')", [])
                .unwrap();
            conn.prepare_cached(BINDING_DEMAND_ADDITIONS_SQL)
                .unwrap()
                .reset_status(rusqlite::StatementStatus::VmStep);
            assert_eq!(foreign.refresh_binding_demands(&conn).unwrap(), 1);
            conn.prepare_cached(BINDING_DEMAND_ADDITIONS_SQL)
                .unwrap()
                .get_status(rusqlite::StatementStatus::VmStep)
        };
        let steps: Vec<_> = [1, 8, 64].into_iter().map(steps_for).collect();
        assert!(
            steps.iter().all(|&count| count == steps[0]) && steps[0] > 0,
            "a refresh reads the queued names, not the owner's accumulated names: {steps:?}"
        );
    }

    #[test]
    #[hardwon("#11173: fresh binding rounds repeatedly decoded full demand sets")]
    fn binding_demand_additions_preserve_glob_broadening_and_outer_admission() {
        use foreign_capture::{LookupKey, Reader};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_tables(&conn).unwrap();
        let local = [1_u8; 32];
        let unit = [2_u8; 32];
        conn.execute("INSERT INTO cr_identity VALUES(?1)", [local.as_slice()])
            .unwrap();
        conn.execute("INSERT INTO cr_binding_owners(owner,crate_key,module_path,blob_id,binder_scope) VALUES(1,?1,'crate',0,0)", [unit.as_slice()]).unwrap();
        conn.execute("INSERT INTO cr_binding_names VALUES(1,'type','Z')", [])
            .unwrap();
        let schema_version: i64 = conn
            .query_row("PRAGMA temp.schema_version", [], |row| row.get(0))
            .unwrap();
        let mut memo = ForeignCaptureMemo::new(store.retention_budget());
        {
            let mut partitions = CapturePartitions::default();
            let mut foreign = ForeignCaptureContext::new(&mut memo, &[], &mut partitions);
            foreign.begin_binding_demands();
            assert_eq!(foreign.refresh_binding_demands(&conn).unwrap(), 1);
            assert_eq!(foreign.refresh_binding_demands(&conn).unwrap(), 0);
            conn.execute("INSERT INTO cr_binding_names VALUES(1,'type','A')", [])
                .unwrap();
            assert_eq!(foreign.refresh_binding_demands(&conn).unwrap(), 1);
            assert_eq!(foreign.binding_demands.as_ref().unwrap().len(), 2);
            // No new name accompanies the first glob. The old named keys must
            // disappear from the current set while its historical rows stay.
            conn.execute("INSERT INTO cr_binding_globs VALUES(1,1)", [])
                .unwrap();
            assert_eq!(foreign.refresh_binding_demands(&conn).unwrap(), 1);
            assert_eq!(
                foreign.binding_demands.as_ref().unwrap(),
                &vec![LookupKey::Module {
                    unit_key: unit,
                    module_path: "crate".into(),
                }]
            );
            conn.execute("INSERT INTO cr_binding_names VALUES(1,'value','later')", [])
                .unwrap();
            assert_eq!(foreign.refresh_binding_demands(&conn).unwrap(), 0);
            for (owner, key, module, blob, scope) in [
                (2, unit, "crate", 7, 9),
                (3, unit, "crate", 0, -2),
                (4, unit, "crate::hidden", 7, 9),
                (5, local, "crate", 0, 0),
                (6, [4_u8; 32], "crate::late", 7, 9),
            ] {
                conn.execute("INSERT INTO cr_binding_owners(owner,crate_key,module_path,blob_id,binder_scope) VALUES(?1,?2,?3,?4,?5)",
                    params![owner, key.as_slice(), module, blob, scope]).unwrap();
            }
            conn.execute_batch(
                "INSERT INTO cr_binding_names VALUES
                (2,'type','A'),(3,'type','A'),(2,'macro','generated'),
                (4,'value','secret'),(5,'value','own'),(1,'macro','module_macro');
                DELETE FROM cr_binding_name_delta;
                INSERT INTO cr_binding_name_delta SELECT * FROM cr_binding_name_next;
                DELETE FROM cr_binding_name_next;",
            )
            .unwrap();
            // Exercise both handoffs in their production order. Unadmitted
            // units still enter the demand ledger although neither has rows.
            for reader in [
                Reader::GapNames,
                Reader::BindingForeign,
                Reader::ForeignConflict,
                Reader::BindingMacro,
            ] {
                assert_eq!(
                    capture_parameters(&conn, &mut foreign, reader).unwrap(),
                    (0, 0)
                );
            }
            // A name produced after this pass's delta belongs to the next
            // pass, and must survive glob broadening in the node accumulator.
            conn.execute(
                "INSERT INTO cr_binding_names VALUES(1,'value','queued_after_read')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cr_binding_names VALUES(6,'value','early_only')",
                [],
            )
            .unwrap();
            conn.execute(binding_relation::NODES_SQL, []).unwrap();
            let collected = foreign
                .collecting_node_demands
                .as_ref()
                .unwrap()
                .subjects
                .len();
            assert!(
                foreign_capture::demand_keys_oracle(&conn, Reader::Uncertain)
                    .unwrap()
                    .len()
                    > collected
            );
            assert!(foreign.finalized_demands.is_none());
            for reader in [
                Reader::Unproven,
                Reader::Uncertain,
                Reader::Ambiguity,
                Reader::ExplicitNames,
            ] {
                capture_parameters(&conn, &mut foreign, reader).unwrap();
            }
            assert!(
                foreign.memo.demands.contains(&[4_u8; 32]),
                "early readers keep their complete SQL read, including names not collected yet"
            );
            assert_eq!(
                foreign
                    .collecting_node_demands
                    .as_ref()
                    .unwrap()
                    .subjects
                    .len(),
                collected,
                "early consumers cannot mutate or consume the partial collection"
            );
            assert!(foreign.finalized_demands.is_none());
            conn.execute_batch(
                "DELETE FROM cr_binding_name_delta;
                INSERT INTO cr_binding_name_delta SELECT * FROM cr_binding_name_next;
                DELETE FROM cr_binding_name_next;",
            )
            .unwrap();
            capture_parameters(&conn, &mut foreign, Reader::GapNames).unwrap();
            capture_parameters(&conn, &mut foreign, Reader::ForeignConflict).unwrap();
            conn.execute(binding_relation::NODES_SQL, []).unwrap();
            let target_unit = [3_u8; 32];
            conn.execute("INSERT INTO cr_binding_targets VALUES(1,'type','A',?1,'crate','Target',NULL,NULL,'declaration','public',NULL)", [target_unit.as_slice()]).unwrap();
            foreign.finalize_binding_demands(&conn).unwrap();
            assert!(foreign.collecting_node_demands.is_none());
            let finalized = foreign.finalized_demands.as_ref().unwrap();
            assert!(finalized.subjects.as_ref().unwrap().iter().any(|key| matches!(key,
                LookupKey::BindingSubject { subject, namespace, .. } if subject == "crate::module_macro" && namespace == "macro")));
            assert!(!finalized.explicit_names.as_ref().unwrap().iter().any(|key| matches!(key,
                LookupKey::Name { module_path, namespace, .. } if module_path == "crate::hidden" || namespace == "macro")));
            for reader in [
                Reader::Unproven,
                Reader::Unproven,
                Reader::Uncertain,
                Reader::Ambiguity,
                Reader::ExplicitNames,
            ] {
                capture_parameters(&conn, &mut foreign, reader).unwrap();
            }
            assert!(
                foreign.memo.demands.contains(&target_unit),
                "unadmitted rankless target remains a demand"
            );
            let finalized = foreign.finalized_demands.as_ref().unwrap();
            assert!(
                finalized.subjects.is_none()
                    && finalized.explicit_names.is_none()
                    && finalized.rankless.is_none()
            );
            assert_eq!(
                finalized._charge.as_ref().unwrap().bytes(),
                0,
                "final reader consumption releases the accumulated key allocations"
            );
            assert!(foreign.subject_demands.is_none());
            assert!(foreign.subject_demand_charge.is_none());
            assert!(foreign.binding_demand_charge.as_ref().unwrap().is_charged());
            assert!(foreign.memo.demands.contains(&unit));
            assert!(
                foreign.memo.proofs.is_empty(),
                "unadmitted keys are not captured absences"
            );
            foreign.begin_binding_demands();
            assert!(foreign.finalized_demands.is_none());
            assert!(foreign.binding_demands.is_none() && foreign.binding_demand_charge.is_none());
            let collecting = foreign.collecting_node_demands.as_ref().unwrap();
            assert!(
                collecting.subjects.is_empty()
                    && collecting.explicit_names.is_empty()
                    && collecting._charge.is_none(),
                "a new producer releases old finalized keys and starts empty"
            );
        }
        let read = TopologyRead {
            unit_key: unit,
            selected: None,
            availability: TopologyAvailability::Unavailable,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        {
            let mut partitions = CapturePartitions::default();
            let mut foreign =
                ForeignCaptureContext::new(&mut memo, std::slice::from_ref(&read), &mut partitions);
            assert_eq!(
                foreign.refresh_binding_demands(&conn).unwrap(),
                1,
                "a fresh helper context must reset historical keys even on the same connection"
            );
            assert_eq!(foreign.refresh_binding_demands(&conn).unwrap(), 0);
            capture_parameters(&conn, &mut foreign, Reader::BindingForeign).unwrap();
            capture_parameters(&conn, &mut foreign, Reader::BindingMacro).unwrap();
            assert_eq!(
                foreign.memo.proofs.len(),
                2,
                "new admission records both reader misses instead of losing the demand"
            );
        }
        assert_eq!(
            schema_version,
            conn.query_row::<i64, _, _>("PRAGMA temp.schema_version", [], |row| row.get(0))
                .unwrap(),
            "lazy context reset must not alter the worker's initial TEMP catalog"
        );
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for pin in pinned_queries().into_iter().filter(|pin| {
                matches!(
                    pin.name.as_str(),
                    "rust_binding_foreign_demand_additions" | "rust_binding_name_delta_demands"
                )
            }) {
                // Plan without reinitializing this populated TEMP context.
                let plan = crate::analyzer::store::planner_statistics::pinned_plans::plan_rows(
                    &conn, &pin,
                )
                .unwrap();
                if pin.name == "rust_binding_foreign_demand_additions" {
                    assert!(
                        plan.iter()
                            .any(|line| line.contains("cr_binding_globs_target")),
                        "{state}: demand broadening must seek the glob target index: {plan:?}"
                    );
                } else {
                    assert!(
                        plan.iter().any(|line| line.contains("SEARCH o")
                            && line.contains("INTEGER PRIMARY KEY")),
                        "{state}: name deltas must seek their owner row: {plan:?}"
                    );
                }
                assert!(
                    !plan.iter().any(|line| line.contains("AUTOMATIC")),
                    "{state}: demand producers must use declared indexes: {plan:?}"
                );
            }
        }

        conn.execute_batch(binding_relation::CLEAR_SQL).unwrap();
        assert_eq!(
            conn.query_row::<i64, _, _>(
                "SELECT count(*) FROM cr_binding_capture_demands",
                [],
                |row| row.get(0)
            )
            .unwrap(),
            0
        );
        // Standalone Macro plan helpers have no BindingForeign vector and must
        // still run the exact full SELECT rather than inherit a previous set.
        conn.execute("INSERT INTO cr_binding_owners(owner,crate_key,module_path,blob_id,binder_scope) VALUES(1,?1,'crate',0,0)", [unit.as_slice()]).unwrap();
        conn.execute(
            "INSERT INTO cr_binding_names VALUES(1,'macro','standalone')",
            [],
        )
        .unwrap();
        let mut partitions = CapturePartitions::default();
        let mut foreign = ForeignCaptureContext::new(&mut memo, &[], &mut partitions);
        capture_parameters(&conn, &mut foreign, Reader::BindingMacro).unwrap();
        assert!(foreign.binding_demands.is_none());
        assert!(foreign.finalized_demands.is_none());
        for reader in [
            Reader::Unproven,
            Reader::Uncertain,
            Reader::Ambiguity,
            Reader::ExplicitNames,
        ] {
            capture_parameters(&conn, &mut foreign, reader).unwrap();
        }
        assert!(
            foreign.finalized_demands.is_none(),
            "standalone readers keep the complete SQL fallback"
        );
        assert_eq!(
            foreign_capture::demand_keys(&conn, Reader::BindingMacro)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    #[hardwon("#11173: pruning relies on the selected topology id having an immutable digest")]
    fn foreign_verification_identity_is_fixed_for_a_recorded_topology_id() {
        use rusqlite::hooks::{AuthAction, Authorization};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::super::sealed_families::Fixture::new(&conn);
        let _restore = super::super::super::connection_authorizer::restore_guard_on_drop(&conn);
        super::super::super::connection_authorizer::compose_guard(&conn, |ctx| {
            if matches!(
                ctx.action,
                AuthAction::Update {
                    table_name: "rust_crate_topologies",
                    column_name: "topology_digest"
                }
            ) {
                return Authorization::Deny;
            }
            Authorization::Allow
        })
        .unwrap();
        let unit = [2u8; 32];
        let publish = |digest: [u8; 32]| {
            conn.prepare_cached(super::super::SQL_RUST_CRATE_TOPOLOGIES_10)
                .unwrap()
                .execute(params![
                    digest.as_slice(),
                    unit.as_slice(),
                    "identity-pin",
                    "lib",
                    "dep",
                    "2021",
                    "[]",
                    1,
                    "std",
                    1,
                    0,
                    "none",
                    ""
                ])
                .unwrap();
            let id = conn.last_insert_rowid();
            conn.prepare_cached(super::super::SQL_RUST_CRATE_TOPOLOGIES_14)
                .unwrap()
                .execute(params![[0u8; 32].as_slice(), id])
                .unwrap();
            id
        };
        let old = publish([7; 32]);
        conn.execute_batch(
            "CREATE TEMP TABLE rust_schedule_live(crate_key BLOB PRIMARY KEY,topology_id INTEGER);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_schedule_live VALUES(?1,?2)",
            params![unit.as_slice(), old],
        )
        .unwrap();
        let recorded = admit_foreign_unit(&conn, &HashSet::new(), unit).unwrap();
        // The frontier records the selected topology id next to its content key,
        // so the digest an id names must never change after the id is recorded.
        let digest_of = |read: &TopologyRead| {
            conn.query_row(
                "SELECT topology_digest FROM rust_crate_topologies WHERE topology_id=?1",
                [read.selected.expect("selected")],
                |row| row.get::<_, TopologyDigest>(0),
            )
            .unwrap()
        };
        let captured = digest_of(&recorded);
        assert_eq!(captured, TopologyDigest([7; 32]));
        let new = publish([8; 32]);
        assert_ne!(old, new, "a new digest is inserted under a new topology id");
        conn.execute(
            "UPDATE rust_schedule_live SET topology_id=?1 WHERE crate_key=?2",
            params![new, unit.as_slice()],
        )
        .unwrap();
        let current = admit_foreign_unit(&conn, &HashSet::new(), unit).unwrap();
        assert_eq!(digest_of(&current), TopologyDigest([8; 32]));
        assert_eq!(
            digest_of(&recorded),
            captured,
            "the digest read by the recorded id equals its capture-time digest"
        );
        let reused: i64 = conn
            .prepare_cached(super::super::SQL_RUST_CRATE_TOPOLOGIES_9)
            .unwrap()
            .query_row([[7u8; 32].as_slice()], |row| row.get(0))
            .unwrap();
        assert_eq!(
            reused, old,
            "the existing immutable digest reuses its existing id"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test-only capture publication invariant"
    )]
    fn foreign_raw_capture_seven_readers_distinguish_unpublished_from_absent() {
        use foreign_capture::{LookupKey, Reader};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.read_conn().unwrap();
        prepare_tables(&conn).unwrap();
        let selected = [71u8; 32];
        conn.execute(
            "INSERT INTO cr_foreign VALUES(?1,7,'dep')",
            [selected.as_slice()],
        )
        .unwrap();
        for reader in [
            Reader::BindingRoot,
            Reader::BindingOpen,
            Reader::ExplicitNames,
            Reader::ForeignConflict,
            Reader::Uncertain,
            Reader::Pending,
            Reader::GapNames,
        ] {
            for unit in [selected, [72; 32]] {
                let key = match reader {
                    Reader::ExplicitNames => LookupKey::Name {
                        unit_key: unit,
                        module_path: "crate".into(),
                        namespace: "type".into(),
                        name: "Missing".into(),
                    },
                    Reader::ForeignConflict | Reader::Uncertain | Reader::GapNames => {
                        LookupKey::BindingSubject {
                            unit_key: unit,
                            subject: "crate::Missing".into(),
                            namespace: "type".into(),
                        }
                    }
                    _ => LookupKey::Module {
                        unit_key: unit,
                        module_path: "crate".into(),
                    },
                };
                let (crate_key, kind, path, namespace, name) = match &key {
                    LookupKey::Name {
                        unit_key,
                        module_path,
                        namespace,
                        name,
                    } => (
                        unit_key.as_slice(),
                        "name",
                        module_path.as_str(),
                        namespace.as_str(),
                        name.as_str(),
                    ),
                    LookupKey::BindingSubject {
                        unit_key,
                        subject,
                        namespace,
                    } => (
                        unit_key.as_slice(),
                        "subject",
                        subject.as_str(),
                        namespace.as_str(),
                        "",
                    ),
                    LookupKey::Module {
                        unit_key,
                        module_path,
                    } => (unit_key.as_slice(), "module", module_path.as_str(), "", ""),
                    _ => unreachable!(),
                };
                conn.execute("DELETE FROM temp.cr_capture_keys", [])
                    .unwrap();
                conn.execute(
                    "INSERT INTO temp.cr_capture_keys(ordinal, crate_key, kind, path, namespace, name)
                     VALUES(0, ?1, ?2, ?3, ?4, ?5)",
                    params![crate_key, kind, path, namespace, name],
                )
                .unwrap();
                let mut stmt = capture_statement(&conn, reader).unwrap();
                let mut rows = if reader.surface_parameter() {
                    stmt.query([shared_capture_surface().as_str()]).unwrap()
                } else {
                    stmt.query([]).unwrap()
                };
                let row = rows.next().unwrap().unwrap();
                assert!(!row.get::<_, bool>(1).unwrap(), "{reader:?}");
                assert_eq!(
                    row.get::<_, Option<String>>(2).unwrap().is_none(),
                    unit == selected,
                    "{reader:?}: unpublished is unavailable, absent is a miss"
                );
                drop(rows);
                drop(stmt);
                conn.execute("DELETE FROM temp.cr_capture_keys", [])
                    .unwrap();
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    foreign_capture::capture_raw(
                        &conn,
                        reader,
                        std::slice::from_ref(&key),
                        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                        &crate::CancellationToken::default(),
                    )
                }));
                if unit == selected {
                    assert!(
                        matches!(result, Err(_) | Ok(Err(_))),
                        "{reader:?}: unavailable capture must fail closed"
                    );
                    if let Ok(Err(error)) = result {
                        assert_eq!(error.kind(), super::super::super::StoreErrorKind::Generic);
                    }
                } else {
                    assert!(result.unwrap().unwrap().0[0].rows.is_empty());
                }
            }
        }
    }

    #[test]
    #[hardwon("#11173: identical SQL bindings did not include consumer-relative TEMP identity")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn foreign_verification_identity_context_matches_actual_sql_reads() {
        use rusqlite::hooks::{AuthAction, Authorization};
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.read_conn().unwrap();
        register_export_functions(&conn).unwrap();
        prepare_tables(&conn).unwrap();
        for &reader in foreign_capture::Reader::ALL {
            let read = Arc::new(AtomicBool::new(false));
            let sink = read.clone();
            let temporary = Arc::new(std::sync::Mutex::new(BTreeSet::new()));
            let temp_sink = temporary.clone();
            let restore = super::super::super::connection_authorizer::restore_guard_on_drop(&conn);
            super::super::super::connection_authorizer::compose_guard(&conn, move |ctx| {
                if let AuthAction::Read {
                    table_name,
                    column_name,
                } = ctx.action
                    && ctx.database_name == Some("temp")
                {
                    temp_sink
                        .lock()
                        .unwrap()
                        .insert((table_name.to_owned(), column_name.to_owned()));
                }
                if matches!(
                    ctx.action,
                    AuthAction::Read {
                        table_name: "cr_identity",
                        ..
                    }
                ) {
                    sink.store(true, Ordering::Relaxed);
                }
                Authorization::Allow
            })
            .unwrap();
            conn.prepare(reader.lookup_sql()).unwrap();
            drop(restore);
            // A converted reader also reads cr_foreign_summary, the selected publication. A
            // summary published from topology T holds exactly T's rows (the resolver's
            // contract), so for the bound (unit, topology) pairs of the memo key it is a pure
            // function and needs no key component of its own. Only converted readers may use it.
            let converted = FOREIGN_SUMMARY_READERS.contains(&reader.capture_name());
            assert!(
                temporary
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|(table, column)| (table == "cr_foreign"
                        && matches!(column.as_str(), "crate_key" | "topology_id"))
                        || (table == "cr_capture_keys"
                            && matches!(
                                column.as_str(),
                                "ordinal" | "crate_key" | "kind" | "path" | "namespace" | "name"
                            ))
                        || (converted
                            && table == "cr_foreign_summary"
                            && matches!(column.as_str(), "crate_key" | "summary_id"))),
                "a new TEMP input must be explicitly bound into the memo: {reader:?}: {temporary:?}"
            );
            assert!(
                !read.load(Ordering::Relaxed),
                "raw capture must be independent of consumer identity: {reader:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#11173: consumer-relative inventory prevented overlapping raw keys from sharing captures"
    )]
    fn foreign_raw_capture_normalization_and_overlapping_key_memo_agree() {
        use foreign_capture::{LookupKey, Reader};
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("raw.sqlite");
        let writer = Connection::open(&database).unwrap();
        writer.execute_batch("CREATE TABLE rust_resolution_unit_summary_gaps(summary_id INTEGER,subject TEXT,gap_kind TEXT,detail TEXT);
            CREATE TABLE blobs(id INTEGER,blob_oid TEXT,lang TEXT,parse_variant BLOB);
            INSERT INTO blobs VALUES(10,'blob','rust',X'');").unwrap();
        let unit = [2; 32];
        let unit_hex = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&unit)
            .to_ascii_uppercase();
        let detail = serde_json::json!({"evidence":[
            {"reason":"UnsupportedMacroGeneratedModule","unit_key":unit_hex,"member_blob":10,"invocation_occurrence":3},
            {"reason":"OpenBoundary","subject_level":"binding","inventory":{"kind":"macro_invocation","unit_key":unit_hex,"member_blob":10,"invocation_occurrence":3}}
        ]});
        writer
            .execute(
                "INSERT INTO rust_resolution_unit_summary_gaps VALUES(7,'crate','open_export_inventory',?1)",
                [detail.to_string()],
            )
            .unwrap();
        drop(writer);
        let conn =
            Connection::open_with_flags(&database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_session(&conn);
        conn.execute_batch(concat!(
            "CREATE TEMP TABLE cr_foreign(crate_key BLOB PRIMARY KEY,topology_id INTEGER,crate_name TEXT);
            CREATE TEMP TABLE cr_identity(crate_key BLOB PRIMARY KEY);",
            foreign_summary_schema!()
        ))
        .unwrap();
        conn.execute(
            "INSERT INTO cr_foreign VALUES(?1,7,'dep')",
            [unit.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_foreign_summary VALUES(?1,7)",
            [unit.as_slice()],
        )
        .unwrap();
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let memo = ForeignVerificationMemo::new(&owner);
        let token = crate::CancellationToken::default();
        let read = TopologyRead {
            unit_key: unit,
            selected: Some(7),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        for reader in [Reader::Pending, Reader::GapNames] {
            let key = if reader == Reader::Pending {
                LookupKey::Module {
                    unit_key: unit,
                    module_path: "crate".into(),
                }
            } else {
                LookupKey::BindingSubject {
                    unit_key: unit,
                    subject: "crate".into(),
                    namespace: "value".into(),
                }
            };
            let absent = if reader == Reader::Pending {
                LookupKey::Module {
                    unit_key: unit,
                    module_path: "crate::missing".into(),
                }
            } else {
                LookupKey::BindingSubject {
                    unit_key: unit,
                    subject: "crate::missing".into(),
                    namespace: "value".into(),
                }
            };
            let mut consumer_digests = Vec::new();
            for (number, consumer) in [unit, [3; 32], [4; 32]].into_iter().enumerate() {
                conn.execute("DELETE FROM cr_identity", []).unwrap();
                conn.execute("INSERT INTO cr_identity VALUES(?1)", [consumer.as_slice()])
                    .unwrap();
                let keys = if number == 0 {
                    vec![key.clone()]
                } else {
                    vec![key.clone(), absent.clone()]
                };
                let mut keys = keys;
                keys.sort();
                let without = foreign_capture::capture(
                    &conn,
                    reader,
                    &keys,
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &crate::CancellationToken::default(),
                )
                .unwrap();
                let record = super::super::super::cache_budget::RustForeignWitness {
                    keys: keys.clone(),
                    key_digests: Vec::new(),
                    digest: without[0].digest,
                };
                let context = ForeignVerificationContext {
                    consumer,
                    selection: &read,
                    summary_identity: Some(SummaryDigest([7; 32])),
                    reads: std::slice::from_ref(&read),
                    cancellation: &token,
                };
                let (with, _) = memo.verify(&conn, &record, reader, context).unwrap();
                let off = capture_verification(
                    &conn,
                    reader,
                    &keys,
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &token,
                )
                .unwrap();
                assert_eq!(
                    with.digest, off.digest,
                    "test-only memo-off seam has the same verdict"
                );
                let cached_raw = keys
                    .iter()
                    .map(|lookup| {
                        let cache_key = ForeignVerificationKey {
                            role: brokk_bifrost_core::cache_db::sql_profile::connection_role(&conn)
                                .unwrap(),
                            writer_changes: None,
                            reader,
                            summary_identity: Some(SummaryDigest([7; 32])),
                            foreign_frontier: Vec::new(),
                            selected: Some(7),
                            availability: TopologyAvailability::Present,
                        };
                        let id = memo_id(scope_hash(&cache_key), lookup);
                        memo.results
                            .region()
                            .get(&id)
                            .expect("raw key is resident")
                            .capture
                            .clone()
                    })
                    .collect();
                let cached =
                    foreign_capture::normalize(reader, cached_raw, Some(consumer)).unwrap();
                assert_eq!(
                    foreign_capture::execution_json(&cached),
                    foreign_capture::execution_json(&without),
                    "actual memo-on captures equal memo-off"
                );
                assert_eq!(cached[0].digest, without[0].digest);
                assert_eq!(
                    with.digest, without[0].digest,
                    "memo-off and memo-on verdicts"
                );
                assert_eq!(
                    with.memo_hits,
                    if number == 0 {
                        0
                    } else if number == 1 {
                        1
                    } else {
                        2
                    },
                    "share overlapping keys across normalization identities"
                );
                assert_eq!(with.calls, usize::from(number < 2));
                let (raw, _) = foreign_capture::capture_raw(
                    &conn,
                    reader,
                    &keys,
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &crate::CancellationToken::default(),
                )
                .unwrap();
                let fresh = foreign_capture::normalize(reader, raw, Some(consumer)).unwrap();
                assert_eq!(
                    foreign_capture::execution_json(&fresh),
                    foreign_capture::execution_json(&without),
                    "memo-off and memo-on captures"
                );
                consumer_digests.push(foreign_capture::key_digest(
                    reader,
                    without[0]
                        .captures
                        .iter()
                        .find(|capture| capture.key == key)
                        .unwrap(),
                ));
            }
            assert_ne!(
                consumer_digests[0], consumer_digests[1],
                "self inventory keeps dense coordinates"
            );
            assert_eq!(
                consumer_digests[1], consumer_digests[2],
                "foreign consumers apply identical omissions"
            );
        }
        // A digest collision: plant an entry for another key under the id of
        // `probe`. The full-key comparison must turn it into a miss, so the
        // verdict stays the memo-off verdict and the wrong rows are never used.
        let reader = Reader::GapNames;
        let probe = LookupKey::BindingSubject {
            unit_key: unit,
            subject: "crate::collides".into(),
            namespace: "value".into(),
        };
        let planted_key = LookupKey::BindingSubject {
            unit_key: unit,
            subject: "crate".into(),
            namespace: "value".into(),
        };
        let scope = ForeignVerificationKey {
            role: brokk_bifrost_core::cache_db::sql_profile::connection_role(&conn).unwrap(),
            writer_changes: None,
            reader,
            summary_identity: Some(SummaryDigest([7; 32])),
            foreign_frontier: Vec::new(),
            selected: Some(7),
            availability: TopologyAvailability::Present,
        };
        let planted = foreign_capture::capture_raw(
            &conn,
            reader,
            &[planted_key],
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .unwrap()
        .0
        .pop()
        .unwrap();
        let held = memo.results.region().insert(
            memo_id(scope_hash(&scope), &probe),
            ForeignMemoEntry {
                scope: Some(ForeignScopeHandle::new(std::sync::Arc::new(
                    brokk_bifrost_core::retention_budget::Accounted::charged(&owner, scope),
                ))),
                capture: planted,
            },
        );
        let keys = vec![probe];
        let record = super::super::super::cache_budget::RustForeignWitness {
            keys: keys.clone(),
            key_digests: Vec::new(),
            digest: [0; 32],
        };
        let context = ForeignVerificationContext {
            consumer: unit,
            selection: &read,
            summary_identity: Some(SummaryDigest([7; 32])),
            reads: std::slice::from_ref(&read),
            cancellation: &token,
        };
        let (collided, _) = memo.verify(&conn, &record, reader, context).unwrap();
        let off = capture_verification(
            &conn,
            reader,
            &keys,
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &token,
        )
        .unwrap();
        assert_eq!(collided.digest, off.digest);
        assert_eq!(collided.memo_hits, 0, "a colliding entry is a miss");
        assert_eq!(collided.calls, 1);
        assert!(
            memo.results.region().stats().accounted_bytes > 0,
            "raw rows charge the existing fresh request budget"
        );
        drop(held);
        drop(memo);
        assert_eq!(
            owner.snapshot().accounted_bytes,
            0,
            "request Drop releases raw memo charges"
        );
    }

    #[test]
    fn entries_over_one_scope_account_the_scope_once() {
        use foreign_capture::{KeyCapture, LookupKey};
        let owner = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let memo = ForeignVerificationMemo::new(&owner);
        let unit = [6; 32];
        let scope = ForeignVerificationKey {
            role: "test",
            writer_changes: None,
            reader: foreign_capture::Reader::Pending,
            summary_identity: None,
            foreign_frontier: (0..10_000).map(|n| ([n as u8; 32], n)).collect(),
            selected: Some(1),
            availability: TopologyAvailability::Present,
        };
        let scope_bytes = scope.retained_bytes() as u64;
        let scope = std::sync::Arc::new(brokk_bifrost_core::retention_budget::Accounted::charged(
            &owner, scope,
        ));
        let held: Vec<_> = (0..20)
            .map(|n| {
                memo.results.region().insert(
                    n,
                    ForeignMemoEntry {
                        scope: Some(ForeignScopeHandle::new(scope.clone())),
                        capture: KeyCapture {
                            key: LookupKey::Module {
                                unit_key: unit,
                                module_path: format!("crate::m{n}"),
                            },
                            rows: Vec::new(),
                        },
                    },
                )
            })
            .collect();
        let accounted = owner.snapshot().accounted_bytes;
        assert!(
            accounted >= scope_bytes && accounted < scope_bytes + scope_bytes / 2,
            "twenty entries over one scope account it once: accounted={accounted} scope={scope_bytes}"
        );
        drop(held);
        drop(scope);
        drop(memo);
        assert_eq!(owner.snapshot().accounted_bytes, 0);
    }

    #[test]
    fn capture_proofs_keep_only_keys_and_digests_and_reuse_agrees_with_fresh() {
        use foreign_capture::{
            CanonicalValue, CapturedRow, KeyCapture, LookupKey, Reader, Witness,
        };
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut memo = ForeignCaptureMemo::new(&owner);
        let unit = [5; 32];
        let read = TopologyRead {
            unit_key: unit,
            selected: Some(3),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let capture = |name: &str, rows: usize| KeyCapture {
            key: LookupKey::Module {
                unit_key: unit,
                module_path: name.into(),
            },
            rows: (0..rows)
                .map(|n| CapturedRow {
                    canonical: vec![CanonicalValue::Null],
                    execution: vec![serde_json::json!("x".repeat(4096 + n))],
                })
                .collect(),
        };
        let captures = vec![capture("crate::a", 3), capture("crate::b", 0)];
        let witnesses = foreign_capture::witnesses(Reader::Pending, captures.clone());
        let witnesses: Vec<Witness> = witnesses;
        memo.remember(std::slice::from_ref(&read), &witnesses)
            .unwrap();
        let fresh = memo.witnesses(|_, _| true);
        let proof_bytes = |memo: &ForeignCaptureMemo| -> u64 {
            memo._proof_charges
                .iter()
                .map(|charge| charge.bytes())
                .sum()
        };
        let charged = proof_bytes(&memo);
        assert!(
            charged < 4096,
            "the required charge does not scale with the 3 row payloads of 4 KiB"
        );
        // A reread of the same selected input reuses the proofs: same
        // evidence, no new charge.
        memo.remember(std::slice::from_ref(&read), &witnesses)
            .unwrap();
        let reused = memo.witnesses(|_, _| true);
        assert_eq!(proof_bytes(&memo), charged);
        assert_eq!(fresh.len(), reused.len());
        for (a, b) in fresh.iter().zip(reused.iter()) {
            assert_eq!(
                (a.reader, a.unit_key, a.digest),
                (b.reader, b.unit_key, b.digest)
            );
            assert_eq!((&a.keys, &a.key_digests), (&b.keys, &b.key_digests));
        }
        assert_eq!(
            fresh[0].digest, witnesses[0].digest,
            "persisted evidence equals the witness the rows produced"
        );
    }

    /// Tables a selected publication is resolved from, plus the temp relations of one attempt.
    /// A topology is published as a summary with the same id and the digest
    /// `[id; 32]`; the readers read the summary. The summary-integrity and
    /// context-publication relations carry only the columns the selection reads.
    fn create_publication_fixture(conn: &Connection) {
        conn.execute_batch("CREATE TABLE rust_crate_topologies(topology_id INTEGER PRIMARY KEY,crate_name TEXT,topology_digest BLOB,crate_key BLOB);
            CREATE TABLE rust_crate_gaps(topology_id INTEGER,gap_kind TEXT,subject TEXT,detail BLOB);
            CREATE TABLE rust_crate_binding_owners(owner_id INTEGER PRIMARY KEY,topology_id INTEGER,module_path TEXT,kind TEXT,rel_path TEXT,scope_identity BLOB);
            CREATE TABLE rust_crate_binding_names(owner_id INTEGER,namespace TEXT,name TEXT,complete INTEGER);
            CREATE TABLE rust_crate_binding_alternatives(owner_id INTEGER,namespace TEXT,name TEXT,origin TEXT,target_occurrences INTEGER);
            CREATE TABLE rust_resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,summary_id INTEGER,topology_id INTEGER);
            CREATE TABLE resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,valid_until INTEGER,summary_id INTEGER);
            CREATE TABLE resolution_unit_summaries(summary_id INTEGER PRIMARY KEY,publication_state TEXT,derivation_identity BLOB,producer_epoch TEXT,lang TEXT,unit_kind TEXT,unit_key BLOB,
              summary_digest BLOB,member_count INTEGER DEFAULT 0,export_count INTEGER DEFAULT 0,import_count INTEGER DEFAULT 0,consumed_count INTEGER DEFAULT 0);
            CREATE TABLE resolution_unit_summary_members(summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_exports(summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_imports(summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_consumed_units(summary_id INTEGER);
            CREATE TABLE rust_resolution_unit_summary_walk_state(summary_id INTEGER PRIMARY KEY);
            CREATE TABLE resolution_unit_summary_reads(summary_id INTEGER,read_ordinal INTEGER,kind TEXT,key_digest BLOB,digest BLOB);
            CREATE TABLE resolution_producer_epochs(lang TEXT,producer_epoch TEXT);
            CREATE TABLE rust_resolution_unit_summary_contexts(summary_id INTEGER PRIMARY KEY,crate_name TEXT);
            INSERT INTO resolution_producer_epochs VALUES('rust','p');
            CREATE TEMP TABLE cr_foreign(crate_key BLOB PRIMARY KEY,topology_id INTEGER,crate_name TEXT);
            CREATE TEMP TABLE cr_identity(crate_key BLOB PRIMARY KEY);").unwrap();
        conn.execute_batch(foreign_summary_schema!()).unwrap();
    }

    /// Publish `topology` of `unit` as a complete summary (same id, digest `[topology; 32]`)
    /// live from revision `topology`, with its context publication read.
    fn publish_summary(conn: &Connection, topology: i64, unit: [u8; 32], crate_name: &str) {
        conn.execute(
            "INSERT INTO resolution_unit_summaries(summary_id,publication_state,derivation_identity,producer_epoch,lang,unit_kind,unit_key,summary_digest)
             VALUES(?1,'complete',?2,'p','rust','rust_crate',?3,?4)",
            params![
                topology,
                super::super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                    .as_slice(),
                unit.as_slice(),
                [topology as u8; 32].as_slice()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1)",
            [topology],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_reads
             SELECT ?1,0,'context_publication',zeroblob(32),topology_digest FROM rust_crate_topologies WHERE topology_id=?1",
            [topology],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_contexts VALUES(?1,?2)",
            params![topology, crate_name],
        )
        .unwrap();
        select_publication(conn, topology, topology, unit);
    }

    /// Publish an existing summary again from `topology`: the same immutable
    /// summary digest, a new topology id and a later validity start.
    fn republish_summary(conn: &Connection, topology: i64, summary: i64, unit: [u8; 32]) {
        select_publication(conn, topology, summary, unit);
    }

    fn select_publication(conn: &Connection, topology: i64, summary: i64, unit: [u8; 32]) {
        let workspace = "a".repeat(64);
        conn.execute(
            "UPDATE rust_crate_topologies SET crate_key=?1 WHERE topology_id=?2",
            params![unit.as_slice(), topology],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),?3,NULL,?4)",
            params![workspace, unit.as_slice(), topology, summary],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),?3,?4,?3)",
            params![workspace, unit.as_slice(), topology, summary],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO temp.cr_foreign_summary VALUES(?1,?2)",
            params![unit.as_slice(), summary],
        )
        .unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13317: reloaded frontiers must validate republished provider digests"
    )]
    fn republished_provider_equal_identity_reuses_and_changed_projection_refuses() {
        use super::super::super::cache_budget::{RustFrontierEvidence, StoreCacheBudget};
        use super::super::super::{GenerationId, WorkspaceId};
        use foreign_capture::{LookupKey, Reader};
        let conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_durable(&conn);
        create_publication_fixture(&conn);
        let unit = [11; 32];
        conn.execute(
            "INSERT INTO rust_crate_topologies(topology_id,crate_name,topology_digest) VALUES(7,'dep',?1)",
            [[7u8; 32].as_slice()],
        )
        .unwrap();
        publish_summary(&conn, 7, unit, "dep");
        conn.execute(
            "INSERT INTO cr_foreign VALUES(?1,7,'dep')",
            [unit.as_slice()],
        )
        .unwrap();
        let captured = foreign_capture::capture(
            &conn,
            Reader::CrateName,
            &[LookupKey::Unit { unit_key: unit }],
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .unwrap()
        .pop()
        .unwrap();
        let witness = foreign_capture::evidence(
            Reader::CrateName,
            captured
                .captures
                .iter()
                .map(|capture| {
                    (
                        capture.key.clone(),
                        foreign_capture::key_digest(Reader::CrateName, capture),
                    )
                })
                .collect(),
        );
        let read = TopologyRead {
            unit_key: unit,
            selected: Some(7),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 100,
        };
        let budget = StoreCacheBudget::new(&RetentionBudget::for_test_capacity(1024 * 1024));
        budget
            .remember_rust_content_frontier(
                &snapshot,
                [1; 32],
                RustFrontierEvidence {
                    raw_input: [9; 32],
                    content_key: TopologyDigest([8; 32]),
                    reads: std::slice::from_ref(&read),
                    witnesses: &witness,
                    identities: vec![(unit, Some(SummaryDigest([7; 32])))],
                },
            )
            .unwrap();
        // Reallocated provider publication with the same immutable identity.
        conn.execute(
            "INSERT INTO rust_crate_topologies(topology_id,crate_name,topology_digest) VALUES(8,'dep',?1)",
            [[7u8; 32].as_slice()],
        )
        .unwrap();
        republish_summary(&conn, 8, 7, unit);
        assert!(
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [1; 32],
                    content_key: TopologyDigest([8; 32])
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(TopologyRead {
                    selected: Some(8),
                    ..read.clone()
                })
            )
            .unwrap()
            .is_some()
        );
        let events = std::mem::take(&mut *budget.rust_verification_events.lock().unwrap());
        assert!(
            events.iter().all(|event| event.skipped_unchanged),
            "equal digest {events:?}"
        );
        // A changed publication also changes the reader's canonical projection.
        conn.execute(
            "INSERT INTO rust_crate_topologies(topology_id,crate_name,topology_digest) VALUES(9,'changed',?1)",
            [[9u8; 32].as_slice()],
        )
        .unwrap();
        publish_summary(&conn, 9, unit, "changed");
        assert!(
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [1; 32],
                    content_key: TopologyDigest([8; 32])
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(TopologyRead {
                    selected: Some(9),
                    ..read.clone()
                })
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn a_provider_republished_under_other_topologies_cannot_keep_a_proof_captured_in_between() {
        use super::super::super::cache_budget::{RustFrontierEvidence, StoreCacheBudget};
        use super::super::super::{GenerationId, WorkspaceId};
        use foreign_capture::{LookupKey, Reader};
        let conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_durable(&conn);
        create_publication_fixture(&conn);
        let unit = [11; 32];
        conn.execute(
            "INSERT INTO rust_crate_topologies(topology_id,crate_name,topology_digest) VALUES(7,'dep',?1)",
            [[7u8; 32].as_slice()],
        )
        .unwrap();
        publish_summary(&conn, 7, unit, "dep");
        conn.execute(
            "INSERT INTO cr_foreign VALUES(?1,7,'dep')",
            [unit.as_slice()],
        )
        .unwrap();
        let captured = foreign_capture::capture(
            &conn,
            Reader::CrateName,
            &[LookupKey::Unit { unit_key: unit }],
            &RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .unwrap()
        .pop()
        .unwrap();
        let witness = foreign_capture::evidence(
            Reader::CrateName,
            captured
                .captures
                .iter()
                .map(|capture| {
                    (
                        capture.key.clone(),
                        foreign_capture::key_digest(Reader::CrateName, capture),
                    )
                })
                .collect(),
        );
        let read = TopologyRead {
            unit_key: unit,
            selected: Some(7),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 100,
        };
        let budget = StoreCacheBudget::new(&RetentionBudget::for_test_capacity(1024 * 1024));
        budget
            .remember_rust_content_frontier(
                &snapshot,
                [1; 32],
                RustFrontierEvidence {
                    raw_input: [9; 32],
                    content_key: TopologyDigest([8; 32]),
                    reads: std::slice::from_ref(&read),
                    witnesses: &witness,
                    identities: vec![(unit, Some(SummaryDigest([7; 32])))],
                },
            )
            .unwrap();
        // The same immutable summary 7 (context topology 7, obligation A) is
        // republished under topology 8 (obligation B) and topology 9 (A again).
        // The consumer's proof above stands for whichever topology was selected
        // when it was recorded; that is not stored, so comparing the context
        // topology with the selected one cannot tell a B-era proof from an A-era
        // one (topology 7 and 9 agree). Only the topology the summary read keeps
        // the proof.
        for (topology, digest) in [(8, 8u8), (9, 9u8)] {
            conn.execute(
                "INSERT INTO rust_crate_topologies(topology_id,crate_name,topology_digest) VALUES(?1,'dep',?2)",
                params![topology, [digest; 32].as_slice()],
            )
            .unwrap();
            republish_summary(&conn, topology, 7, unit);
        }
        conn.execute(
            "INSERT INTO rust_crate_gaps VALUES(7,'open_export_inventory','crate',x'7b7d')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_crate_gaps VALUES(9,'open_export_inventory','crate',x'7b7d')",
            [],
        )
        .unwrap();
        let verify = |selected: i64| {
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [1; 32],
                    content_key: TopologyDigest([8; 32]),
                },
                None,
                &crate::CancellationToken::default(),
                |_| {
                    Ok(TopologyRead {
                        selected: Some(selected),
                        ..read.clone()
                    })
                },
            )
            .unwrap()
        };
        assert!(verify(8).is_none(), "topology 8 owes different obligations");
        assert!(
            verify(9).is_none(),
            "topology 9 agrees with the context topology 7, but a proof captured under topology 8 must not return"
        );
        assert!(
            verify(7).is_some(),
            "the topology the summary read keeps the proof"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: frontier verification accepted a provider whose shared and Rust version rows named different summaries"
    )]
    fn an_unpublished_selection_cannot_be_verified() {
        use super::super::super::cache_budget::{RustFrontierEvidence, StoreCacheBudget};
        use super::super::super::{GenerationId, WorkspaceId};
        use foreign_capture::{LookupKey, Reader, WitnessEvidence};
        let conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_durable(&conn);
        create_publication_fixture(&conn);
        let unit = [11; 32];
        conn.execute(
            "INSERT INTO rust_crate_topologies(topology_id,crate_name,topology_digest) VALUES(12,'dep',?1)",
            [[12u8; 32].as_slice()],
        )
        .unwrap();
        publish_summary(&conn, 12, unit, "dep");
        conn.execute(
            "INSERT INTO cr_foreign VALUES(?1,12,'dep')",
            [unit.as_slice()],
        )
        .unwrap();
        let keys = vec![LookupKey::Unit { unit_key: unit }];
        let digest = foreign_capture::capture(
            &conn,
            Reader::CrateName,
            &keys,
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .unwrap()[0]
            .digest;
        let selected = TopologyRead {
            unit_key: unit,
            selected: Some(12),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 100,
        };
        let evidence = [WitnessEvidence {
            reader: Reader::CrateName,
            unit_key: unit,
            keys,
            key_digests: Vec::new(),
            digest,
        }];
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let verify = |consumer: CrateKey| {
            budget
                .remember_rust_content_frontier(
                    &snapshot,
                    consumer,
                    RustFrontierEvidence {
                        raw_input: [9; 32],
                        content_key: TopologyDigest([8; 32]),
                        reads: std::slice::from_ref(&selected),
                        witnesses: &evidence,
                        // The unit moved since the frontier was remembered, so its witness is verified.
                        identities: vec![(unit, Some(SummaryDigest([77; 32])))],
                    },
                )
                .unwrap();
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: consumer,
                    content_key: TopologyDigest([8; 32]),
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(selected.clone()),
            )
            .unwrap()
        };
        assert!(verify([1; 32]).is_some(), "a published selection verifies");
        // The shared version row names another summary than the Rust row does.
        // Request-time selection rejects that pair, so verification must too.
        conn.execute(
            "UPDATE resolution_unit_summary_versions SET summary_id = summary_id + 1000",
            [],
        )
        .unwrap();
        assert!(
            verify([4; 32]).is_none(),
            "version rows that disagree on the summary are not a publication"
        );
        conn.execute(
            "UPDATE resolution_unit_summary_versions SET summary_id = summary_id - 1000",
            [],
        )
        .unwrap();
        // Topology 12 stays selected, but the summary published from it is gone.
        conn.execute("DELETE FROM rust_resolution_unit_summary_versions", [])
            .unwrap();
        assert!(
            verify([2; 32]).is_none(),
            "a selection without a publication cannot be proven, and is not read as an empty name"
        );
        // Even when the provider's topology identity did not change (records.is_empty()),
        // an unpublished selection must not pass frontier verification as Present.
        budget
            .remember_rust_content_frontier(
                &snapshot,
                [3; 32],
                RustFrontierEvidence {
                    raw_input: [9; 32],
                    content_key: TopologyDigest([8; 32]),
                    reads: std::slice::from_ref(&selected),
                    witnesses: &evidence,
                    identities: vec![(unit, Some(SummaryDigest([12; 32])))],
                },
            )
            .unwrap();
        assert!(
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [3; 32],
                    content_key: TopologyDigest([8; 32]),
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(selected.clone()),
            )
            .unwrap()
            .is_none(),
            "unchanged topology identity (records.is_empty()) must still reject an unpublished selection"
        );
        // Partial ForeignVerificationStaging: one changed published provider +
        // one unchanged unpublished provider must still fail verification.
        let other = [13; 32];
        conn.execute(
            "INSERT INTO rust_crate_topologies(topology_id,crate_name,topology_digest) VALUES(14,'other',?1)",
            [[14u8; 32].as_slice()],
        )
        .unwrap();
        publish_summary(&conn, 14, other, "other");
        conn.execute(
            "INSERT INTO cr_foreign VALUES(?1,14,'other')",
            [other.as_slice()],
        )
        .unwrap();
        let other_keys = vec![LookupKey::Unit { unit_key: other }];
        let other_digest = foreign_capture::capture(
            &conn,
            Reader::CrateName,
            &other_keys,
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .unwrap()[0]
            .digest;
        let other_selected = TopologyRead {
            unit_key: other,
            selected: Some(14),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let mixed_evidence = [
            evidence[0].clone(),
            WitnessEvidence {
                reader: Reader::CrateName,
                unit_key: other,
                keys: other_keys,
                key_digests: Vec::new(),
                digest: other_digest,
            },
        ];
        budget
            .remember_rust_content_frontier(
                &snapshot,
                [4; 32],
                RustFrontierEvidence {
                    raw_input: [9; 32],
                    content_key: TopologyDigest([8; 32]),
                    reads: &[selected.clone(), other_selected.clone()],
                    witnesses: &mixed_evidence,
                    identities: vec![
                        (unit, Some(SummaryDigest([12; 32]))),
                        (other, Some(SummaryDigest([99; 32]))),
                    ],
                },
            )
            .unwrap();
        let mut staging = ForeignVerificationStaging::new(&conn, &budget.owner);
        assert!(
            !matches!(
                verify_retained_frontier_at(
                    &conn,
                    &budget,
                    &snapshot,
                    SelectedFrontier {
                        unit_key: [4; 32],
                        content_key: TopologyDigest([8; 32]),
                    },
                    None,
                    &crate::CancellationToken::default(),
                    FrontierSelection {
                        identities: None,
                        changes: None,
                        staging: Some(&mut staging),
                        publications_verified: false,
                        read: &mut |key| {
                            Ok(if key == unit {
                                selected.clone()
                            } else {
                                other_selected.clone()
                            })
                        },
                    },
                )
                .unwrap(),
                RetainedFrontier::Verified(_)
            ),
            "partial unit-local staging must still reject an unchanged unpublished peer"
        );
    }

    #[test]
    #[hardwon("#11173: unchanged consumed units and repeated witnesses reread millions of rows")]
    fn foreign_verification_prunes_unchanged_units_and_scopes_mutable_memos() {
        use super::super::super::cache_budget::{RustFrontierEvidence, StoreCacheBudget};
        use super::super::super::{GenerationId, WorkspaceId};
        use foreign_capture::{LookupKey, Reader, WitnessEvidence};
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("foreign.sqlite");
        let conn = Connection::open(&database).unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_durable(&conn);
        create_publication_fixture(&conn);
        let unit = [2; 32];
        conn.execute(
            "INSERT INTO rust_crate_topologies(topology_id,crate_name,topology_digest) VALUES(7,'dep',?1)",
            [[7u8; 32].as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_foreign VALUES(?1,7,'dep')",
            [unit.as_slice()],
        )
        .unwrap();
        publish_summary(&conn, 7, unit, "dep");
        let keys = vec![LookupKey::Unit { unit_key: unit }];
        let captured = foreign_capture::capture(
            &conn,
            Reader::CrateName,
            &keys,
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .unwrap();
        let digest = captured[0].digest;
        let record = super::super::super::cache_budget::RustForeignWitness {
            keys: keys.clone(),
            key_digests: Vec::new(),
            digest,
        };
        let read = TopologyRead {
            unit_key: unit,
            selected: Some(7),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let base = StoreCacheBudget::new(&owner);
        let budget = base.for_rust_request(&owner);
        let memo = budget.rust_verification.as_ref().unwrap();
        let cancellation = crate::CancellationToken::default();
        let context = ForeignVerificationContext {
            consumer: [1; 32],
            selection: &read,
            summary_identity: Some(SummaryDigest([7; 32])),
            reads: std::slice::from_ref(&read),
            cancellation: &cancellation,
        };
        let first = memo
            .verify(
                &conn,
                &record,
                Reader::CrateName,
                ForeignVerificationContext {
                    consumer: [1; 32],
                    ..context
                },
            )
            .unwrap();
        assert!(!first.1);
        assert!(
            memo.verify(
                &conn,
                &record,
                Reader::CrateName,
                ForeignVerificationContext {
                    consumer: [3; 32],
                    ..context
                }
            )
            .unwrap()
            .1,
            "a consumer-independent projection shares its exact fixed-state result"
        );
        conn.execute(
            "UPDATE rust_resolution_unit_summary_contexts SET crate_name='changed' WHERE summary_id=7",
            [],
        )
        .unwrap();
        let moved = memo
            .verify(
                &conn,
                &record,
                Reader::CrateName,
                ForeignVerificationContext {
                    consumer: [1; 32],
                    ..context
                },
            )
            .unwrap();
        assert!(!moved.1, "an intervening writer change must miss");
        assert_ne!(moved.0.digest, first.0.digest);
        assert!(
            memo.verify(
                &conn,
                &record,
                Reader::CrateName,
                ForeignVerificationContext {
                    consumer: [1; 32],
                    ..context
                }
            )
            .unwrap()
            .1
        );
        conn.execute(
            "UPDATE rust_resolution_unit_summary_contexts SET crate_name='dep' WHERE summary_id=7",
            [],
        )
        .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 100,
        };
        let evidence = [WitnessEvidence {
            reader: Reader::CrateName,
            unit_key: unit,
            keys: keys.clone(),
            key_digests: Vec::new(),
            digest,
        }];
        for consumer in [[1; 32], [3; 32], [4; 32], [5; 32]] {
            budget
                .remember_rust_content_frontier(
                    &snapshot,
                    consumer,
                    RustFrontierEvidence {
                        raw_input: [9; 32],
                        content_key: TopologyDigest([8; 32]),
                        reads: std::slice::from_ref(&read),
                        witnesses: &evidence,
                        identities: vec![(unit, Some(SummaryDigest([7; 32])))],
                    },
                )
                .unwrap();
            assert!(
                verify_retained_frontier(
                    &conn,
                    &budget,
                    &snapshot,
                    SelectedFrontier {
                        unit_key: consumer,
                        content_key: TopologyDigest([8; 32])
                    },
                    None,
                    &crate::CancellationToken::default(),
                    |_| Ok(read.clone())
                )
                .unwrap()
                .is_some()
            );
        }
        let events = std::mem::take(&mut *budget.rust_verification_events.lock().unwrap());
        assert_eq!(events.len(), 4);
        assert!(
            events
                .iter()
                .all(|event| event.skipped_unchanged && event.rows == 0),
            "unchanged topology identities must execute zero foreign captures: {events:?}"
        );
        // A changed identity with the same actual projection is verified once,
        // then advanced. A second barrier attempt cannot reread that projection.
        conn.execute(
            "INSERT INTO rust_crate_topologies(topology_id,crate_name,topology_digest) VALUES(8,'dep',?1)",
            [[6u8; 32].as_slice()],
        )
        .unwrap();
        // The changed topology is published with an unchanged projection: same name.
        publish_summary(&conn, 8, unit, "dep");
        let changed_read = TopologyRead {
            selected: Some(8),
            ..read.clone()
        };
        assert_eq!(
            summary_identities(
                &conn,
                &snapshot,
                std::slice::from_ref(&read),
                &RetentionBudget::for_test_capacity(1024 * 1024)
            )
            .unwrap(),
            vec![(unit, Some(SummaryDigest([7; 32])))]
        );
        assert!(
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [1; 32],
                    content_key: TopologyDigest([8; 32])
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(changed_read.clone())
            )
            .unwrap()
            .is_some()
        );
        let first_events = std::mem::take(&mut *budget.rust_verification_events.lock().unwrap());
        assert_eq!(first_events.len(), 1);
        assert!(!first_events[0].skipped_unchanged && !first_events[0].cache_hit);
        assert_eq!(first_events[0].rows, 1);
        assert!(
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [1; 32],
                    content_key: TopologyDigest([8; 32])
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(changed_read.clone())
            )
            .unwrap()
            .is_some()
        );
        let second_events = std::mem::take(&mut *budget.rust_verification_events.lock().unwrap());
        assert_eq!(second_events.len(), 1);
        assert!(
            second_events[0].skipped_unchanged && second_events[0].rows == 0,
            "verified hot identities must skip the repeated capture: {second_events:?}"
        );
        conn.execute(
            "INSERT INTO rust_crate_topologies(topology_id,crate_name,topology_digest) VALUES(9,'unchanged',?1)",
            [[9u8; 32].as_slice()],
        )
        .unwrap();
        publish_summary(&conn, 9, [9; 32], "unchanged");
        let session =
            Connection::open_with_flags(&database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_session(&session);
        let pinned = session.unchecked_transaction().unwrap();
        let unchanged = TopologyRead {
            unit_key: [9; 32],
            selected: Some(9),
            availability: TopologyAvailability::Present,
            kind: read.kind,
        };
        let unchanged_keys = vec![LookupKey::Unit { unit_key: [9; 32] }];
        conn.execute(
            "INSERT INTO cr_foreign VALUES(?1,9,'unchanged')",
            [[9u8; 32].as_slice()],
        )
        .unwrap();
        let unchanged_digest = foreign_capture::capture(
            &conn,
            Reader::CrateName,
            &unchanged_keys,
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .unwrap()[0]
            .digest;
        let many_evidence = [
            evidence[0].clone(),
            WitnessEvidence {
                reader: Reader::CrateName,
                unit_key: [9; 32],
                keys: unchanged_keys,
                key_digests: Vec::new(),
                digest: unchanged_digest,
            },
        ];
        for number in 16..24 {
            let consumer = [number; 32];
            budget
                .remember_rust_content_frontier(
                    &snapshot,
                    consumer,
                    RustFrontierEvidence {
                        raw_input: [9; 32],
                        content_key: TopologyDigest([8; 32]),
                        reads: &[read.clone(), unchanged.clone()],
                        witnesses: &many_evidence,
                        identities: vec![
                            (unit, Some(SummaryDigest([7; 32]))),
                            ([9; 32], Some(SummaryDigest([9; 32]))),
                        ],
                    },
                )
                .unwrap();
            assert!(
                verify_retained_frontier(
                    &pinned,
                    &budget,
                    &snapshot,
                    SelectedFrontier {
                        unit_key: consumer,
                        content_key: TopologyDigest([8; 32])
                    },
                    None,
                    &crate::CancellationToken::default(),
                    |key| Ok(if key == unit {
                        changed_read.clone()
                    } else {
                        unchanged.clone()
                    })
                )
                .unwrap()
                .is_some()
            );
        }
        let events = std::mem::take(&mut *budget.rust_verification_events.lock().unwrap());
        let captures: Vec<_> = events
            .iter()
            .filter(|event| !event.skipped_unchanged)
            .collect();
        assert_eq!(captures.len(), 8);
        assert_eq!(
            captures.iter().filter(|event| !event.cache_hit).count(),
            1,
            "one fixed-state capture, shared across eight affected consumers: {events:?}"
        );
        assert!(
            events
                .iter()
                .filter(|event| event.consumed == [9; 32])
                .all(|event| event.skipped_unchanged && event.rows == 0),
            "unchanged foreign units must not be recaptured: {events:?}"
        );
        assert!(
            verify_retained_frontier(
                &pinned,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [16; 32],
                    content_key: TopologyDigest([8; 32])
                },
                None,
                &crate::CancellationToken::default(),
                |key| Ok(if key == unit {
                    changed_read.clone()
                } else {
                    unchanged.clone()
                })
            )
            .unwrap()
            .is_some()
        );
        let noop = std::mem::take(&mut *budget.rust_verification_events.lock().unwrap());
        assert!(
            noop.iter()
                .all(|event| (event.skipped_unchanged || event.cache_hit) && event.rows == 0)
        );
        // A fresh request cannot rely on the serial cohort's ready entry.
        // Parallel read-only connections must coalesce the same SQL capture.
        let parallel_budget = base.for_rust_request(&owner);
        for number in 32..40 {
            parallel_budget
                .remember_rust_content_frontier(
                    &snapshot,
                    [number; 32],
                    RustFrontierEvidence {
                        raw_input: [9; 32],
                        content_key: TopologyDigest([8; 32]),
                        reads: &[read.clone(), unchanged.clone()],
                        witnesses: &many_evidence,
                        identities: vec![
                            (unit, Some(SummaryDigest([7; 32]))),
                            ([9; 32], Some(SummaryDigest([9; 32]))),
                        ],
                    },
                )
                .unwrap();
        }
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let sql_rows = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for number in 32..40 {
                let budget = &parallel_budget;
                let database = &database;
                let snapshot = &snapshot;
                let changed = &changed_read;
                let unchanged = &unchanged;
                let barrier = barrier.clone();
                let sql_rows = sql_rows.clone();
                workers.push(scope.spawn(move || {
                    let connection = Connection::open_with_flags(
                        database,
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                    )
                    .unwrap();
                    brokk_bifrost_core::cache_db::sql_profile::install_catalog_session(&connection);
                    let lookup = Reader::CrateName.lookup_sql().trim();
                    let _listener = brokk_bifrost_core::cache_db::sql_profile::attach_listener(
                        &connection,
                        std::sync::Arc::new(move |event| {
                            if let brokk_bifrost_core::cache_db::sql_profile::ListenerEvent::Row {
                                sql: Some(sql),
                                ..
                            } = event
                                && sql.trim() == lookup
                            {
                                sql_rows.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                // Keep the leader live while same-key followers join.
                                std::thread::sleep(std::time::Duration::from_millis(20));
                            }
                        }),
                    );
                    let pinned = connection.unchecked_transaction().unwrap();
                    let token = crate::CancellationToken::default();
                    barrier.wait();
                    verify_retained_frontier(
                        &pinned,
                        budget,
                        snapshot,
                        SelectedFrontier {
                            unit_key: [number; 32],
                            content_key: TopologyDigest([8; 32]),
                        },
                        None,
                        &token,
                        |key| {
                            Ok(if key == unit {
                                changed.clone()
                            } else {
                                unchanged.clone()
                            })
                        },
                    )
                    .unwrap()
                    .is_some()
                }));
            }
            for worker in workers {
                assert!(worker.join().expect("parallel capture worker"));
            }
        });
        assert_eq!(
            sql_rows.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "eight concurrent consumers execute exactly one fixed-state capture"
        );
        let parallel_events =
            std::mem::take(&mut *parallel_budget.rust_verification_events.lock().unwrap());
        assert_eq!(
            parallel_events
                .iter()
                .filter(|event| !event.skipped_unchanged && !event.cache_hit)
                .count(),
            1
        );
        let parallel_region = parallel_budget
            .rust_verification
            .as_ref()
            .unwrap()
            .results
            .region()
            .clone();
        drop(parallel_budget);
        parallel_region.run_pending_tasks();
        assert_eq!(parallel_region.stats().accounted_bytes, 0);
        let region = memo.results.region().clone();
        drop(budget);
        region.run_pending_tasks();
        assert_eq!(
            region.stats().accounted_bytes,
            0,
            "request Drop releases verification proofs and keys"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn topology_initialization_clears_a_pooled_verifiers_partial_frontier() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.read_conn().unwrap();
        conn.execute_batch("CREATE TEMP TABLE cr_identity(crate_key BLOB PRIMARY KEY) WITHOUT ROWID;
            CREATE TEMP TABLE cr_foreign(crate_key BLOB PRIMARY KEY, topology_id INTEGER NOT NULL, crate_name TEXT NOT NULL) WITHOUT ROWID, STRICT;
            INSERT INTO cr_identity VALUES(zeroblob(32));
            INSERT INTO cr_foreign VALUES(zeroblob(32),1,'previous-consumer');").unwrap();
        prepare_tables(&conn).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT (SELECT count(*) FROM cr_identity)+(SELECT count(*) FROM cr_foreign)",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn foreign_topology_diff_requires_both_complete_content_identities() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::super::sealed_families::Fixture::new(&conn);
        conn.execute(
            "INSERT OR REPLACE INTO resolution_producer_epochs VALUES('rust','test')",
            [],
        )
        .unwrap();
        for (id, digest, state) in [
            (7, [7u8; 32], "complete"),
            (9, [9u8; 32], "complete"),
            (11, [11u8; 32], "building"),
        ] {
            conn.execute(
                "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,
                producer_epoch,derivation_identity,complete,output_digest,publication_state,interface_digest,consumed_count)
                VALUES(?1,'rust','rust_crate',zeroblob(32),?2,'test',?4,?3='complete',
                CASE WHEN ?3='complete' THEN zeroblob(32) END,?3,zeroblob(32),0)",
                params![
                    id,
                    digest.as_slice(),
                    state,
                    super::super::derivation_identity().as_slice()
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
                [id],
            )
            .unwrap();
            conn.execute("INSERT INTO rust_resolution_unit_summary_contexts VALUES(?1,'lib','dep','2021','std',jsonb('[]'),1,0,?2='complete')", params![id, state]).unwrap();
            conn.execute("INSERT INTO rust_summary_inventory_seals VALUES(?1)", [id])
                .unwrap();
        }
        let key = foreign_capture::LookupKey::Unit { unit_key: [0; 32] };
        let footprint = foreign_capture::Reader::Containers.footprint(&key).unwrap();
        let equal =
            foreign_capture::summary_changes(&conn, SummaryDigest([7; 32]), SummaryDigest([9; 32]))
                .unwrap()
                .unwrap();
        assert!(!equal.intersects(Some(&footprint)));
        for (old, new) in [([8; 32], [9; 32]), ([11; 32], [9; 32]), ([9; 32], [11; 32])] {
            assert!(
                foreign_capture::summary_changes(&conn, SummaryDigest(old), SummaryDigest(new))
                    .unwrap()
                    .is_none(),
                "missing or partial rows never prove an empty change set"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: a request's accumulated provider captures were charged only after the provider loop, so each later provider's memo admission saw the budget without them"
    )]
    fn accumulated_captures_are_charged_as_each_provider_joins() {
        use foreign_capture::{CapturedRow, KeyCapture, LookupKey, Reader, Witness};
        let owner = RetentionBudget::for_test_capacity(1 << 30);
        let batch = |unit: u8| {
            vec![Witness {
                reader: Reader::CrateName,
                unit_key: [unit; 32],
                captures: vec![KeyCapture {
                    key: LookupKey::Unit {
                        unit_key: [unit; 32],
                    },
                    rows: vec![CapturedRow {
                        canonical: Vec::new(),
                        execution: vec![serde_json::json!("x".repeat(4096))],
                    }],
                }],
                digest: [0; 32],
            }]
        };
        owner.run_pending_tasks();
        let baseline = owner.occupied_bytes();
        let mut witnesses = ChargedWitnesses::empty();
        witnesses.extend(&owner, batch(1));
        let first = owner.occupied_bytes();
        assert!(
            first >= baseline + 4096,
            "the first provider's captures are charged before the next provider is acquired: {first} < {baseline} + 4096"
        );
        witnesses.extend(&owner, batch(2));
        let both = owner.occupied_bytes();
        assert!(
            both >= first + 4096,
            "each joining batch adds its charge: {both} < {first} + 4096"
        );
        assert_eq!(witnesses.len(), 2);
        drop(witnesses);
        owner.run_pending_tasks();
        assert_eq!(
            owner.occupied_bytes(),
            baseline,
            "the charges end with the witnesses"
        );
    }

    #[test]
    fn an_unregistered_foreign_topology_read_is_rejected() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE rust_crate_exports(topology_id INTEGER, name TEXT); INSERT INTO rust_crate_exports(topology_id,name) VALUES(7,'item'); CREATE TEMP TABLE cr_foreign(topology_id INTEGER, crate_key BLOB, crate_name TEXT); INSERT INTO cr_foreign VALUES(7, zeroblob(32), 'dep'); CREATE TABLE rust_crate_topologies(topology_id INTEGER, crate_name TEXT); INSERT INTO rust_crate_topologies VALUES(7,'dep'); CREATE TEMP TABLE cr_captured_foreign(reader INTEGER NOT NULL, crate_key BLOB NOT NULL, lookup_kind TEXT NOT NULL, lookup_path TEXT NOT NULL, lookup_namespace TEXT NOT NULL, lookup_name TEXT NOT NULL, t0 TEXT, i0 INTEGER);").unwrap();
        let _guard = topology_read_guard(&conn).unwrap();
        assert!(
            conn.execute("INSERT INTO cr_foreign VALUES(9, X'02', 'injected')", [])
                .is_err(),
            "an injected unconsumed unit must be refused at admission"
        );
        assert!(
            conn.prepare("SELECT name FROM main.rust_crate_exports")
                .is_err()
        );
        assert!(topology_statement(&conn, "SELECT exports.name FROM cr_foreign JOIN rust_crate_exports AS exports USING(topology_id)").is_err(),
            "an injected unregistered reader must fail even when it joins cr_foreign");
        let mut registered = topology_statement(&conn, INSERT_FOREIGN_SQL.as_str()).unwrap();
        assert!(
            conn.prepare("SELECT name FROM main.rust_crate_exports")
                .is_err(),
            "an open registered statement must not authorize a nested raw prepare"
        );
        registered.execute([]).unwrap();
        assert!(
            conn.prepare("SELECT name FROM main.rust_crate_exports")
                .is_err(),
            "execution must restore authorization before returning to the caller"
        );
        drop(_guard);
        let unit = [0; 32];
        let reads = [TopologyRead {
            unit_key: unit,
            selected: Some(7),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        }];
        // One module key can return many symbolic declarations. Required compact
        // proofs stay charged if owner pressure refuses the optional row cache.
        conn.execute_batch("ALTER TABLE rust_crate_exports ADD COLUMN module_path TEXT;
            ALTER TABLE rust_crate_exports ADD COLUMN namespace TEXT;
            ALTER TABLE rust_crate_exports ADD COLUMN origin TEXT;
            ALTER TABLE rust_crate_exports ADD COLUMN visibility TEXT;
            ALTER TABLE rust_crate_exports ADD COLUMN restricted_module_path TEXT;
            ALTER TABLE rust_crate_exports ADD COLUMN declaration_blob_id INTEGER;
            ALTER TABLE rust_crate_exports ADD COLUMN declaration_site INTEGER;
            CREATE TABLE blobs(id INTEGER PRIMARY KEY,blob_oid TEXT,lang TEXT,parse_variant BLOB);
            WITH RECURSIVE numbers(id) AS(SELECT 1 UNION ALL SELECT id+1 FROM numbers WHERE id<16)
            INSERT INTO blobs SELECT id,printf('%040x',id),'rust',zeroblob(0) FROM numbers;
            INSERT INTO rust_crate_exports SELECT 7,'item'||id,'crate','value','declaration','public',NULL,id,id FROM blobs;
            CREATE TABLE rust_resolution_unit_summary_exports(summary_id INTEGER,module_path TEXT,namespace TEXT,name TEXT,origin TEXT,visibility TEXT,restricted_module_path TEXT,declaration_member_ordinal INTEGER,declaration_site INTEGER,surface TEXT);
            INSERT INTO rust_resolution_unit_summary_exports SELECT 7,'crate','value','item'||id,'declaration','public',NULL,id,id,'test' FROM blobs;
            CREATE TABLE resolution_unit_summary_members(summary_id INTEGER,member_ordinal INTEGER,blob_id INTEGER);
            INSERT INTO resolution_unit_summary_members SELECT 7,id,id FROM blobs;
            ALTER TABLE rust_resolution_unit_summary_exports ADD COLUMN target_unit_key BLOB;
            ALTER TABLE rust_resolution_unit_summary_exports ADD COLUMN target_module_path TEXT;
            ALTER TABLE rust_resolution_unit_summary_exports ADD COLUMN target_name TEXT;
            ALTER TABLE rust_resolution_unit_summary_exports ADD COLUMN occurrences INTEGER DEFAULT 1;").unwrap();
        conn.execute_batch(foreign_summary_schema!()).unwrap();
        conn.execute("INSERT INTO cr_foreign_summary VALUES(zeroblob(32),7)", [])
            .unwrap();
        let keys = [foreign_capture::LookupKey::Module {
            unit_key: unit,
            module_path: "crate".to_owned(),
        }];
        let mut digests = Vec::new();
        for (capacity, pressure) in [(1024 * 1024, false), (1, true)] {
            let owner = RetentionBudget::for_test_capacity(capacity);
            let mut memo = ForeignCaptureMemo::new(&owner);
            let first = memo
                .capture(
                    &conn,
                    foreign_capture::Reader::DependencyExports,
                    &keys,
                    &reads,
                )
                .unwrap();
            assert_eq!(
                first[0].captures[0].rows.len(),
                16,
                "one key returns all symbolic declarations"
            );
            // Handed-out witnesses carry their own charge while they live;
            // compare the memo's charges with none of them alive.
            let first_digest = first[0].digest;
            drop(first);
            owner.run_pending_tasks();
            let charged = owner.accounted_bytes();
            assert!(charged > 0, "compact capture proofs must be charged");
            let second = memo
                .capture(
                    &conn,
                    foreign_capture::Reader::DependencyExports,
                    &keys,
                    &reads,
                )
                .unwrap();
            assert_eq!(first_digest, second[0].digest);
            drop(second);
            owner.run_pending_tasks();
            assert_eq!(
                owner.accounted_bytes(),
                charged,
                "rereads do not charge a captured proof twice"
            );
            assert_eq!(
                memo.pressure_rereads > 0,
                pressure,
                "only owner pressure may force the same capture SELECT to rerun"
            );
            digests.push(first_digest);
            if pressure {
                conn.execute(
                    "UPDATE rust_resolution_unit_summary_exports SET name='changed-'||name WHERE module_path='crate'",
                    [],
                )
                .unwrap();
                assert!(
                    memo.capture(
                        &conn,
                        foreign_capture::Reader::DependencyExports,
                        &keys,
                        &reads
                    )
                    .is_err(),
                    "a changed projection under the same selected id must fail closed"
                );
            }
            drop(memo);
            owner.run_pending_tasks();
            assert_eq!(
                owner.accounted_bytes(),
                0,
                "request-private memo and compact proof charges end on every exit"
            );
        }
        assert_eq!(
            digests[0], digests[1],
            "tiny and roomy owners compute identical captured answers"
        );
    }

    #[test]
    #[hardwon("#11904: INSERT OR IGNORE silently discarded invalid unresolved endpoint reasons")]
    fn unresolved_impl_writer_rejects_unknown_reason() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        conn.execute_batch("INSERT INTO rust_crate_topologies(topology_id,topology_digest,crate_key,producer_epoch,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,publication_state)
            VALUES(1,zeroblob(32),zeroblob(32),'test','lib','fixture','2021','std',jsonb('[]'),1,'building')").unwrap();
        let error = conn
            .execute(
                UNRESOLVED_IMPL_INSERT_SQL,
                params![
                    1,
                    "trait",
                    "Missing",
                    1,
                    1,
                    "src/lib.rs",
                    Value::Null,
                    "invalid",
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    "crate",
                    Value::Null,
                    Value::Null,
                    Value::Null
                ],
            )
            .unwrap_err();
        assert!(
            matches!(error, rusqlite::Error::SqliteFailure(ref code, Some(ref detail))
            if code.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK && detail.contains("reason IN")),
            "{error:?}"
        );
    }

    #[test]
    #[hardwon("#5133: forwarded module surfaces need bounded exact-topology reads")]
    fn public_module_surface_statements_seek_reached_keys_in_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::super::sealed_families::Fixture::new(&conn);
        // This schema/SQL boundary fixture needs no source producer. Keep the
        // real table shapes and checks; unrelated manifest FKs are immaterial.
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        prepare_tables(&conn).unwrap();
        let local = [1_u8; 32];
        let foreign = [2_u8; 32];
        conn.execute("INSERT INTO cr_identity VALUES(?1)", [local.as_slice()])
            .unwrap();
        conn.execute(
            "INSERT INTO cr_foreign VALUES(?1, 10, 'foreign')",
            [foreign.as_slice()],
        )
        .unwrap();
        for key in [local, foreign] {
            conn.execute(
                "INSERT INTO cr_surface_frontier VALUES(?1, 'crate')",
                [key.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cr_surface_pending VALUES(?1, 'crate', 'type', 'api', ?2, 'crate', 'api')",
                params![local.as_slice(), key.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cr_surface_lookup VALUES(?1, 'crate', 'type', 'api', ?2, 'crate', 'api', 'glob_reexport')",
                params![local.as_slice(), key.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cr_containers_all VALUES(?1, 'crate'), (?1, 'crate::api')",
                [key.as_slice()],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO cr_exports(crate_key,module_path,namespace,name,origin,visibility,restricted_module_path,declaration_blob_id,declaration_site) VALUES(?1, 'crate', 'type', 'api', 'glob_reexport', 'public', NULL, 1, 1)",
            [local.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_glob_reexports VALUES('crate', ?1, 'crate', 'public', NULL)",
            [foreign.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_reexports VALUES('crate', 'root_alias', ?1, 'crate', 'self', 'public', NULL)",
            [foreign.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_crate_reexport_routes VALUES(10, 'crate', 'root_alias', ?1, 'crate', 'self', 'public', NULL)",
            [foreign.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_crate_glob_reexport_routes VALUES(10, 'crate', ?1, 'crate', 'public', NULL)",
            [foreign.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_reexport_closure VALUES(?1, 'crate', 'root_alias', ?2, 'crate')",
            params![local.as_slice(), foreign.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_surface_lookup VALUES(?1, 'crate', 'type', 'root_alias', ?1, 'crate', 'root_alias', 'reexport')",
            [local.as_slice()],
        )
        .unwrap();
        conn.execute(
            "UPDATE cr_surface_lookup SET origin = 'declaration' WHERE crate_key = ?1 AND name = 'api'",
            [foreign.as_slice()],
        )
        .unwrap();
        conn.execute("INSERT INTO rust_crate_exports(topology_id,module_path,namespace,name,origin,visibility,restricted_module_path,declaration_blob_id,declaration_site,owner_crate_key,target_crate_key,target_module_path,target_name)
            VALUES(10,'crate','type','api','declaration','public',NULL,2,2,?1,?1,'crate','api')", [foreign.as_slice()]).unwrap();
        conn.execute_batch(
            "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes, occurrence_count, declaration_count,
               declaration_unit_count, node_count, role_count, occurrence_role_count,
               logical_rows, payload_bytes, publication_state, native_bridge_count,
               rust_declaration_property_count)
             SELECT blob_id, 1, 0, 0, 1, 0, 0, 0, 0, 3, 0, 'building', 1, 1
             FROM (SELECT 1 AS blob_id UNION ALL SELECT 2);
             INSERT INTO source_native_declaration_bridges VALUES(1, 1, 1), (2, 2, 2);
             INSERT INTO source_rust_declaration_properties(blob_id, declaration_id, visibility, cfg_condition, declaration_kind)
               VALUES(1, 1, 'public', 'true', 4), (2, 2, 'public', 'true', 4);",
        )
        .unwrap();
        let reads = foreign_reads_for_plan(&conn).unwrap();
        let mut memo = ForeignCaptureMemo::new(store.retention_budget());
        let mut partitions = CapturePartitions::default();
        let mut foreign = ForeignCaptureContext::new(&mut memo, &reads, &mut partitions);
        execute_derivation_statement(&conn, &mut foreign, PUBLIC_SURFACE_BINDINGS_SQL.as_str())
            .unwrap();
        conn.execute(PUBLIC_SURFACE_CANDIDATES_SQL, []).unwrap();
        conn.execute(PUBLIC_SURFACE_TERMINALS_SQL, []).unwrap();
        conn.execute(PUBLIC_SURFACE_FACTS_SQL, []).unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for mut pin in pinned_queries()
                .into_iter()
                .filter(|pin| pin.name.starts_with("rust_crate_public_surface_"))
            {
                // Capture probes bind reached logical keys; writers read rows
                // staged into temp.cr_captured_foreign / cr_captured_secondary.
                if let Some(reader) = captured_writer_reader(&pin.sql) {
                    materialize_captured(
                        &conn,
                        &mut foreign,
                        reader,
                        pin.sql.contains("captured_secondary"),
                        None,
                    )
                    .unwrap();
                    pin.params = Vec::new();
                } else if pin.name.ends_with("_capture") {
                    let kind = if pin.name == "rust_crate_public_surface_lookup_capture"
                        || pin.name == "rust_crate_public_surface_lookup_aliases_capture"
                    {
                        "name"
                    } else {
                        "module"
                    };
                    conn.execute("DELETE FROM temp.cr_capture_keys", [])
                        .unwrap();
                    conn.execute(
                        "INSERT INTO temp.cr_capture_keys VALUES(0,?1,?2,'crate','type','api')",
                        params![foreign.reads[0].unit_key.as_slice(), kind],
                    )
                    .unwrap();
                    pin.params = if matches!(
                        pin.name.as_str(),
                        "rust_crate_public_surface_lookup_capture"
                            | "rust_crate_public_surface_bindings_capture"
                            | "rust_crate_public_surface_aliases_capture"
                            | "rust_crate_public_surface_lookup_aliases_capture"
                    ) {
                        vec![Value::Text("test".into())]
                    } else {
                        Vec::new()
                    };
                }
                let plan = explain_pin(&conn, &pin);
                // The capture SELECT owns foreign-table access and must seek
                // those immutable tables. Writers cannot read foreign tables
                // (the authorizer enforces that); scanning/indexing their
                // actual captured JSON parameter rows is bounded by this
                // statement's demands, rather than the foreign inventory.
                if captured_writer_reader(&pin.sql).is_none() {
                    for forbidden in [
                        "AUTOMATIC",
                        "SCAN exports",
                        "SCAN foreign_crate",
                        "SCAN bridge",
                        "SCAN properties",
                        "SCAN routes",
                        "SCAN named",
                        "SCAN target",
                    ] {
                        assert!(
                            !plan.iter().any(|row| row.contains(forbidden)),
                            "{state:?} {} must seek reached keys, not {forbidden}: {plan:?}",
                            pin.name
                        );
                    }
                }
                if matches!(
                    pin.name.as_str(),
                    "rust_crate_public_surface_bindings"
                        | "rust_crate_public_surface_inventories"
                        | "rust_crate_public_surface_aliases"
                ) {
                    let owner = if pin.name == "rust_crate_public_surface_aliases" {
                        "demand"
                    } else {
                        "frontier"
                    };
                    assert!(
                        plan.iter().any(|row| row.contains(&format!(
                            "SEARCH {owner} USING PRIMARY KEY (crate_key=? AND module_path=?"
                        ))),
                        "{state:?} {} must seek the reached owner from captured rows: {plan:?}",
                        pin.name
                    );
                }
                if pin.name == "rust_crate_public_surface_lookup_aliases" {
                    assert!(
                        plan.iter().any(|row| row.contains("SCAN demand"))
                            && plan.iter().any(|row| {
                                row.contains(
                                    "SEARCH cr_captured_foreign USING INDEX cr_captured_foreign_exec",
                                )
                            })
                            && !plan.iter().any(|row| row.contains("AUTOMATIC")),
                        "{state:?} keyed aliases must iterate reached requests and seek staged captured routes via explicit index: {plan:?}"
                    );
                }
                if pin.name == "rust_crate_public_surface_bindings_capture" {
                    // Every public export of the selected publication's module, through the
                    // module index, not a scan of the summary's exports.
                    assert!(
                        plan.iter().any(|row| row.contains(
                            "USING INDEX rust_resolution_unit_summary_exports_module (summary_id=? AND module_path=?"
                        )),
                        "{state:?} {} must seek the exact selected summary/module: {plan:?}",
                        pin.name
                    );
                }
                if pin.name == "rust_crate_public_surface_lookup_capture" {
                    // The selected publication's exact public name: every key column of the
                    // name index, not a scan of the summary's exports.
                    assert!(
                        plan.iter().any(|row| row.contains(
                            "USING INDEX rust_resolution_unit_summary_exports_name (name=? AND namespace=? AND visibility=? AND summary_id=? AND module_path=?)"
                        )),
                        "{state:?} {} must seek the exact selected summary/module/name: {plan:?}",
                        pin.name
                    );
                }
                if pin.name == "rust_crate_public_surface_reachability" {
                    for keyed_read in [
                        "SEARCH edge USING PRIMARY KEY (kind=? AND crate_key=? AND module_path=? AND namespace=?",
                        "SEARCH uncertainty USING PRIMARY KEY (kind=? AND crate_key=? AND module_path=? AND namespace=? AND name=?",
                    ] {
                        assert!(
                            plan.iter().any(|row| row.contains(keyed_read)),
                            "{state:?} {} must seek graph owner keys: {plan:?}",
                            pin.name
                        );
                    }
                    assert!(
                        !plan.iter().any(
                            |row| row.contains("SCAN edge") || row.contains("SCAN uncertainty")
                        ),
                        "{state:?} {} must not scan graph facts: {plan:?}",
                        pin.name
                    );
                }
                if pin.name == "rust_crate_public_surface_lookup_capture" {
                    assert!(
                        plan.iter().any(|row| row
                            .contains("summary_id=? AND module_path=? AND namespace=? AND name=?")
                            || row.contains("name=? AND namespace=? AND visibility=?")),
                        "{state:?} {} must seek the selected foreign namespace/name: {plan:?}",
                        pin.name
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#5133: a module edge hid a competing glob-exported type and falsely proved membership"
    )]
    fn public_module_surface_preserves_mixed_type_ambiguity() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::super::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        prepare_tables(&conn).unwrap();
        let local = [1_u8; 32];
        conn.execute("INSERT INTO cr_identity VALUES(?1)", [local.as_slice()])
            .unwrap();
        // Schema boundary: private a exports a module, private b exports a struct,
        // and the root globs both. Feed selected structured rows directly because
        // naming collision::Event in this surface is rejected by rustc (E0659).
        for path in ["crate", "crate::a", "crate::b", "crate::a::collision"] {
            conn.execute(
                "INSERT INTO cr_containers_all VALUES(?1, ?2)",
                params![local.as_slice(), path],
            )
            .unwrap();
        }
        for path in ["crate::a", "crate::b"] {
            conn.execute(
                "INSERT INTO cr_glob_reexports VALUES('crate', ?1, ?2, 'public', NULL)",
                params![local.as_slice(), path],
            )
            .unwrap();
        }
        for (module, name, origin, blob, site) in [
            ("crate", "collision", "glob_reexport", 1, 1),
            ("crate::a", "collision", "declaration", 1, 1),
            ("crate::b", "collision", "declaration", 2, 2),
            ("crate::a::collision", "Event", "declaration", 1, 3),
        ] {
            conn.execute(
                "INSERT INTO cr_exports(crate_key,module_path,namespace,name,origin,visibility,restricted_module_path,declaration_blob_id,declaration_site) VALUES(?1, ?2, 'type', ?3, ?4, 'public', NULL, ?5, ?6)",
                params![local.as_slice(), module, name, origin, blob, site],
            )
            .unwrap();
        }
        conn.execute_batch(
            "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes, occurrence_count, declaration_count,
               declaration_unit_count, node_count, role_count, occurrence_role_count,
               logical_rows, payload_bytes, publication_state, native_bridge_count,
               rust_declaration_property_count)
             SELECT blob_id, 1, 0, 0, 2, 0, 0, 0, 0, 5, 0, 'building', 2, 2
             FROM (SELECT 1 AS blob_id UNION ALL SELECT 2);
             INSERT INTO source_native_declaration_bridges VALUES(1, 1, 1), (2, 2, 2), (1, 3, 3);
             INSERT INTO source_rust_declaration_properties(blob_id, declaration_id, visibility, cfg_condition, declaration_kind)
               VALUES(1, 1, 'public', 'true', 4), (2, 2, 'public', 'true', 0), (1, 3, 'public', 'true', 0);",
        )
        .unwrap();
        let project = || {
            conn.execute_batch(
                "DELETE FROM cr_surface_nodes; DELETE FROM cr_surface_facts; DELETE FROM cr_gaps;",
            )
            .unwrap();
            let reads = foreign_reads_for_plan(&conn).unwrap();
            let mut memo = ForeignCaptureMemo::new(store.retention_budget());
            let mut partitions = CapturePartitions::default();
            let mut foreign = ForeignCaptureContext::new(&mut memo, &reads, &mut partitions);
            derive_public_module_surface(&conn, &mut foreign).unwrap();
        };
        let surface_digest = || {
            let mut digest = Sha256::new();
            for row in query_values(&conn, PUBLIC_SURFACE_SELECT_SQL).unwrap() {
                for value in row {
                    match value {
                        Value::Text(text) => hash_cell(&mut digest, text.as_bytes()),
                        Value::Blob(bytes) => hash_cell(&mut digest, &bytes),
                        other => panic!("unexpected graph cell {other:?}"),
                    }
                }
            }
            <[u8; 32]>::from(digest.finalize())
        };
        let root = vec![Value::Blob(local.to_vec()), Value::Text("crate".into())];
        let module = vec![
            Value::Blob(local.to_vec()),
            Value::Text("crate::a::collision".into()),
        ];
        project();
        let ambiguous_digest = surface_digest();
        assert_eq!(
            query_values(&conn, PUBLIC_SURFACE_REACHABILITY_SQL).unwrap(),
            vec![root.clone()]
        );
        assert_eq!(
            query_values(
                &conn,
                "SELECT gap_kind, json_extract(detail, '$.reason') FROM cr_gaps",
            )
            .unwrap(),
            vec![vec![
                Value::Text("open_export_inventory".into()),
                Value::Text("public_module_ambiguous".into()),
            ]]
        );
        assert_eq!(
            query_values(
                &conn,
                "SELECT json_extract(candidate.value, '$.module_path')
                 FROM cr_gaps AS gap, json_each(gap.detail, '$.candidates') AS candidate ORDER BY 1",
            )
            .unwrap(),
            vec![
                vec![Value::Text("crate::a::collision".into())],
                vec![Value::Text("crate::b::collision".into())],
            ]
        );
        // Withdrawing only the competing declaration must change the graph digest
        // and permit the previously ambiguous first-hop membership proof.
        conn.execute("DELETE FROM cr_exports WHERE module_path = 'crate::b'", [])
            .unwrap();
        project();
        let unambiguous_digest = surface_digest();
        assert_ne!(ambiguous_digest, unambiguous_digest);
        assert_eq!(
            query_values(&conn, PUBLIC_SURFACE_REACHABILITY_SQL).unwrap(),
            vec![root.clone(), module.clone()]
        );
        assert!(
            query_values(&conn, "SELECT * FROM cr_gaps")
                .unwrap()
                .is_empty()
        );
        // Two public routes to the same canonical module are one candidate.
        conn.execute(
            "INSERT INTO cr_exports(crate_key,module_path,namespace,name,origin,visibility,restricted_module_path,declaration_blob_id,declaration_site) VALUES(?1, 'crate::b', 'type', 'collision', 'reexport', 'public', NULL, 1, 1)",
            [local.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_reexport_steps VALUES(?1, 'crate::b', 'collision', ?1, 'crate::a', 'collision', 1)",
            [local.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_reexport_closure VALUES(?1, 'crate::b', 'collision', ?1, 'crate::a::collision')",
            [local.as_slice()],
        )
        .unwrap();
        project();
        assert_eq!(surface_digest(), unambiguous_digest);
        assert!(
            query_values(&conn, "SELECT * FROM cr_gaps")
                .unwrap()
                .is_empty()
        );
        // A same-spelling function occupies value, never the module's type key.
        conn.execute_batch(
            "UPDATE source_rust_declaration_properties SET declaration_kind = 6 WHERE blob_id = 2 AND declaration_id = 2;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_exports(crate_key,module_path,namespace,name,origin,visibility,restricted_module_path,declaration_blob_id,declaration_site) VALUES(?1, 'crate', 'value', 'collision', 'glob_reexport', 'public', NULL, 2, 2),
                                          (?1, 'crate::b', 'value', 'collision', 'declaration', 'public', NULL, 2, 2)",
            [local.as_slice()],
        )
        .unwrap();
        project();
        assert_eq!(
            query_values(&conn, PUBLIC_SURFACE_REACHABILITY_SQL).unwrap(),
            vec![root, module]
        );
        assert!(
            query_values(&conn, "SELECT * FROM cr_gaps")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    #[hardwon("#5133: ambiguous module candidates cannot prove first-hop membership")]
    fn public_module_membership_requires_a_proven_path_through_cycles_and_diamonds() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        prepare_tables(&conn).unwrap();
        let local = [1_u8; 32];
        let foreign = [2_u8; 32];
        let remote = [3_u8; 32];
        conn.execute("INSERT INTO cr_identity VALUES(?1)", [local.as_slice()])
            .unwrap();
        // Both sides of the diamond reach one canonical module. The public
        // cycle returns to the root, so UNION must deduplicate whole nodes.
        for (owner, module, name, target, target_module) in [
            (local, "crate", "api", foreign, "crate::api"),
            (local, "crate", "left", local, "crate::left"),
            (local, "crate", "right", local, "crate::right"),
            (local, "crate::left", "shared", foreign, "crate::diamond"),
            (local, "crate::right", "shared", foreign, "crate::diamond"),
            (foreign, "crate::api", "back", local, "crate"),
            (local, "crate", "blocked", foreign, "crate::blocked_a"),
            (local, "crate", "blocked", foreign, "crate::blocked_b"),
            (foreign, "crate::blocked_a", "leak", foreign, "crate::leak"),
            (local, "crate", "uncertain", remote, "crate::rescued"),
            (local, "crate", "uncertain", remote, "crate::rejected"),
            // The same candidate has a different proven path outside its
            // physical subtree. Uncertainty belongs to a binding, not a node.
            (foreign, "crate::api", "alias", remote, "crate::rescued"),
            (
                remote,
                "crate::rescued",
                "child",
                remote,
                "crate::rescued::child",
            ),
            (local, "crate", "unavailable", foreign, "crate::unavailable"),
        ] {
            conn.execute(
                "INSERT INTO cr_surface_facts VALUES('public_module_edge', ?1, ?2, 'type', ?3, ?4, ?5)",
                params![owner.as_slice(), module, name, target.as_slice(), target_module],
            )
            .unwrap();
        }
        for (kind, owner, name) in [
            ("public_module_ambiguous", local, "blocked"),
            ("public_module_ambiguous", local, "uncertain"),
            ("public_module_unavailable", local, "unavailable"),
            // A marker on another owner must not poison the root's api edge.
            ("public_module_ambiguous", foreign, "api"),
        ] {
            conn.execute(
                "INSERT INTO cr_surface_facts VALUES(?1, ?2, 'crate', 'type', ?3, X'', '')",
                params![kind, owner.as_slice(), name],
            )
            .unwrap();
        }
        let rows = query_values(&conn, PUBLIC_SURFACE_REACHABILITY_SQL).unwrap();
        let expected = [
            (local, "crate"),
            (local, "crate::left"),
            (local, "crate::right"),
            (foreign, "crate::api"),
            (foreign, "crate::diamond"),
            (remote, "crate::rescued"),
            (remote, "crate::rescued::child"),
        ]
        .into_iter()
        .map(|(key, module)| vec![Value::Blob(key.to_vec()), Value::Text(module.into())])
        .collect::<Vec<_>>();
        assert_eq!(rows, expected);
        let tx = conn.unchecked_transaction().unwrap();
        for row in &rows {
            tx.execute(
                INSERT_PUBLIC_MODULE_REACHABILITY_SQL,
                params![10, row[0], row[1]],
            )
            .unwrap();
        }
        // Membership is selected by topology; unrelated publications coexist.
        tx.execute(
            INSERT_PUBLIC_MODULE_REACHABILITY_SQL,
            params![11, foreign.as_slice(), "crate::decoy"],
        )
        .unwrap();
        assert_eq!(
            query_values(
                &tx,
                "SELECT target_crate_key, target_module_path FROM rust_crate_public_module_reachability WHERE topology_id = 10 ORDER BY target_crate_key, target_module_path",
            )
            .unwrap(),
            expected
        );
        assert_eq!(
            tx.execute(
                INSERT_PUBLIC_MODULE_REACHABILITY_SQL,
                params![10, local.as_slice(), "crate"],
            )
            .unwrap_err()
            .sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation)
        );
        tx.rollback().unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM rust_crate_public_module_reachability",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: staged foreign-capture partitions in TEMP were a second cache invisible to the owner budget, and their charge ended before the caller deleted the rows"
    )]
    fn staged_capture_partition_is_charged_while_it_lives() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use foreign_capture::{CapturedRow, KeyCapture, LookupKey, Reader, Witness};

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_tables(&conn).unwrap();
        let owner = RetentionBudget::for_test_capacity(1);
        let mut memo = ForeignCaptureMemo::new(&owner);
        let reads = Vec::new();
        let unit = [7_u8; 32];
        let target = "09".repeat(32);
        let witnesses = vec![Witness {
            reader: Reader::Uncertain,
            unit_key: unit,
            captures: (0..300)
                .map(|item| KeyCapture {
                    key: LookupKey::BindingSubject {
                        unit_key: unit,
                        subject: format!("crate::module::n{item}"),
                        namespace: "type".into(),
                    },
                    rows: vec![CapturedRow {
                        canonical: Vec::new(),
                        execution: vec![
                            serde_json::json!(target),
                            serde_json::json!("crate::t"),
                            serde_json::json!("T"),
                        ],
                    }],
                })
                .collect(),
            digest: [0; 32],
        }];
        // Lower bound of what each staged row holds: the reader id, the unit key
        // blob, and the 64-character target hex.
        let staged_bytes = 300 * (8 + 32 + 64) as u64;
        let mut partitions = CapturePartitions::default();
        let mut foreign = ForeignCaptureContext::new(&mut memo, &reads, &mut partitions);
        assert_eq!(owner.snapshot().accounted_bytes, 0);
        // The first chunk is charged before its rows are inserted.
        let at_first_insert = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let listener = {
            let observed = at_first_insert.clone();
            let observed_owner = owner.clone();
            brokk_bifrost_core::cache_db::sql_profile::attach_listener(
                &conn,
                std::sync::Arc::new(move |event| {
                    if let brokk_bifrost_core::cache_db::sql_profile::ListenerEvent::Statement {
                        sql: Some(sql),
                        ..
                    } = event
                        && sql.starts_with("INSERT INTO temp.cr_captured_foreign")
                        && observed.load(std::sync::atomic::Ordering::Relaxed) == 0
                    {
                        observed.store(
                            observed_owner.snapshot().accounted_bytes,
                            std::sync::atomic::Ordering::Relaxed,
                        );
                    }
                }),
            )
        };
        assert_eq!(
            foreign
                .stage_primary(&conn, Reader::Uncertain, &witnesses, [1; 32])
                .unwrap(),
            300
        );
        drop(listener);
        let first_chunk = 64 * (8 + 32 + 64) as u64;
        let at_first_insert = at_first_insert.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            at_first_insert >= first_chunk,
            "the first insert ran with {at_first_insert} accounted bytes for a {first_chunk}-byte chunk"
        );
        let held = owner.snapshot().accounted_bytes;
        assert!(
            held >= staged_bytes,
            "a live partition holds {held} accounted bytes for at least {staged_bytes} staged bytes"
        );
        // Restaging replaces the partition and its charge; it is not added twice.
        foreign
            .stage_primary(&conn, Reader::Uncertain, &witnesses, [2; 32])
            .unwrap();
        assert_eq!(owner.snapshot().accounted_bytes, held);
        // The attempt ends before its caller deletes the rows; the charge
        // must cover the rows until then (#14219 review of 2ef08bf725).
        drop(foreign);
        assert_eq!(
            owner.snapshot().accounted_bytes,
            held,
            "the staged rows stay charged after the attempt, until they are deleted"
        );
        conn.execute_batch("DELETE FROM temp.cr_captured_foreign")
            .unwrap();
        drop(partitions);
        assert_eq!(
            owner.snapshot().accounted_bytes,
            0,
            "the charge ends once the rows are deleted"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: witnesses handed to a writer were uncharged copies of memo rows"
    )]
    fn handed_out_witnesses_are_charged_while_they_live() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use foreign_capture::{CapturedRow, KeyCapture, LookupKey, Reader, Witness};

        let owner = RetentionBudget::for_test_capacity(1);
        let unit = [7_u8; 32];
        let captures: Vec<KeyCapture> = (0..300)
            .map(|item| KeyCapture {
                key: LookupKey::BindingSubject {
                    unit_key: unit,
                    subject: format!("crate::module::n{item}"),
                    namespace: "type".into(),
                },
                rows: vec![CapturedRow {
                    canonical: Vec::new(),
                    execution: vec![serde_json::json!("09".repeat(32))],
                }],
            })
            .collect();
        let copied = captures.retained_bytes() as u64;
        let witnesses = ChargedWitnesses::new(
            &owner,
            vec![Witness {
                reader: Reader::Uncertain,
                unit_key: unit,
                captures,
                digest: [0; 32],
            }],
        );
        let held = owner.snapshot().accounted_bytes;
        assert!(
            held >= copied,
            "{held} accounted bytes for {copied} copied bytes"
        );
        assert_eq!(witnesses.len(), 1);
        drop(witnesses);
        assert_eq!(owner.snapshot().accounted_bytes, 0);
    }

    #[test]
    fn captured_writer_temp_materialization_matches_json_cte_for_every_writer() {
        use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;
        use foreign_capture::{CapturedRow, KeyCapture, LookupKey, Reader, Witness};
        use serde_json::json;

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_tables(&conn).unwrap();

        let local = [1_u8; 32];
        let dep = [2_u8; 32];
        let target = [3_u8; 32];
        let dep_hex = lower_hex_string(&dep);
        let target_hex = lower_hex_string(&target);

        // Populate minimal TEMP context tables so every one of the 26 captured
        // writers matches at least one row and produces non-empty output.
        conn.execute("INSERT INTO cr_identity VALUES(?1)", [local.as_slice()])
            .unwrap();
        conn.execute(
            "INSERT INTO cr_foreign VALUES(?1, 7, 'old_name')",
            [dep.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_dependencies VALUES('dep', ?1, 7)",
            [dep.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_extern_inventory VALUES('dep', ?1, 7)",
            [dep.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_source_imports VALUES(1, 0, 'crate', 0, NULL, 'dep', 0, 'private', NULL, 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_surface_frontier VALUES(?1, 'crate::api')",
            [dep.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_surface_pending VALUES(?1, 'crate', 'type', 'Item', ?2, 'crate::api', 'Item')",
            params![local.as_slice(), dep.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_surface_lookup VALUES(?1, 'crate', 'type', 'Item', ?2, 'crate::api', 'Item', 'glob_reexport')",
            params![local.as_slice(), dep.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_owners VALUES(1, ?1, 'crate', 0, 0, NULL, 0)",
            [local.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_owners VALUES(2, ?1, 'crate::api', 0, 0, NULL, 0)",
            [dep.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_nodes VALUES(1, 1, 'type', 'Item')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_nodes VALUES(2, 2, 'type', 'Item')",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO cr_binding_names VALUES(2, 'type', 'Item')", [])
            .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_name_delta VALUES(2, 'type', 'Item')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_targets VALUES(1, 'type', 'Item', ?1, 'crate::api', 'Item', NULL, NULL, 'reexport', 'public', NULL)",
            [dep.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_targets VALUES(2, 'type', 'Item', ?1, 'crate::api', 'Item', NULL, NULL, 'reexport', 'public', NULL)",
            [dep.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_certain VALUES(1, ?1, 'crate::api', 'Item')",
            [dep.as_slice()],
        )
        .unwrap();
        conn.execute("INSERT INTO cr_binding_edges VALUES(1, 2, 0, 1)", [])
            .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_owners VALUES(3, ?1, 'crate::open_mod', 0, 0, NULL, 1)",
            [dep.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_nodes VALUES(3, 3, 'type', 'PendingItem')",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO cr_binding_edges VALUES(1, 3, 0, 1)", [])
            .unwrap();

        let make_row = |execution: Vec<serde_json::Value>| CapturedRow {
            canonical: Vec::new(),
            execution,
        };
        let witness = |reader: Reader, unit_key: [u8; 32], captures: Vec<KeyCapture>| Witness {
            reader,
            unit_key,
            captures,
            digest: [0; 32],
        };
        let miss = |key: LookupKey| KeyCapture {
            key,
            rows: Vec::new(),
        };
        let hit = |key: LookupKey, rows: Vec<Vec<serde_json::Value>>| KeyCapture {
            key,
            rows: rows.into_iter().map(make_row).collect(),
        };

        let unit_key = LookupKey::Unit { unit_key: dep };
        let mod_key = LookupKey::Module {
            unit_key: dep,
            module_path: "crate::api".into(),
        };
        let miss_mod_key = LookupKey::Module {
            unit_key: dep,
            module_path: "crate::absent".into(),
        };
        let name_key = LookupKey::Name {
            unit_key: dep,
            module_path: "crate::api".into(),
            namespace: "type".into(),
            name: "Item".into(),
        };
        let miss_name_key = LookupKey::Name {
            unit_key: dep,
            module_path: "crate::api".into(),
            namespace: "value".into(),
            name: "Absent".into(),
        };
        let subj_key = LookupKey::BindingSubject {
            unit_key: dep,
            subject: "crate::api::Item".into(),
            namespace: "type".into(),
        };
        let miss_subj_key = LookupKey::BindingSubject {
            unit_key: dep,
            subject: "crate::api::Absent".into(),
            namespace: "value".into(),
        };
        let rankless_key = LookupKey::Rankless {
            unit_key: dep,
            module_path: "crate::api".into(),
            namespace: "type".into(),
            name: "Item".into(),
        };

        // Every one of the 26 captured writers: (reader, sql, output_select, primary, secondary).
        type WriterCase<'a> = (Reader, &'a str, Option<&'a str>, Vec<Witness>, Vec<Witness>);
        let cases: Vec<WriterCase<'_>> = vec![
            (
                Reader::CrateName,
                INSERT_FOREIGN_SQL.as_str(),
                Some("SELECT crate_key, topology_id, crate_name FROM cr_foreign"),
                vec![witness(
                    Reader::CrateName,
                    dep,
                    vec![hit(
                        unit_key.clone(),
                        vec![vec![json!(1), json!("dep_renamed")]],
                    )],
                )],
                vec![],
            ),
            (
                Reader::Containers,
                CONTAINERS_SQL.as_str(),
                Some("SELECT crate_key, container_path FROM cr_containers_all"),
                vec![witness(
                    Reader::Containers,
                    dep,
                    vec![
                        hit(unit_key.clone(), vec![vec![json!(1), json!("crate::api")]]),
                        miss(LookupKey::Unit { unit_key: target }),
                    ],
                )],
                vec![],
            ),
            (
                Reader::ReexportSteps,
                FOREIGN_REEXPORT_STEPS_SQL.as_str(),
                Some("SELECT * FROM cr_reexport_steps"),
                vec![witness(
                    Reader::ReexportSteps,
                    dep,
                    vec![hit(
                        unit_key.clone(),
                        vec![vec![
                            json!(1),
                            json!("crate::api"),
                            json!("Item"),
                            json!(target_hex),
                            json!("crate::inner"),
                            json!("Target"),
                            json!(1),
                        ]],
                    )],
                )],
                vec![],
            ),
            (
                Reader::GlobSteps,
                FOREIGN_GLOB_STEPS_SQL.as_str(),
                Some("SELECT * FROM cr_glob_steps"),
                vec![witness(
                    Reader::GlobSteps,
                    dep,
                    vec![hit(
                        unit_key.clone(),
                        vec![vec![
                            json!(1),
                            json!("crate::api"),
                            json!(target_hex),
                            json!("crate::inner"),
                            json!("public"),
                        ]],
                    )],
                )],
                vec![],
            ),
            (
                Reader::CanonicalDeclarations,
                CANONICAL_DEPENDENCY_DECLARATIONS_SQL.as_str(),
                Some("SELECT * FROM cr_exports"),
                vec![witness(
                    Reader::CanonicalDeclarations,
                    dep,
                    vec![
                        hit(
                            name_key.clone(),
                            vec![vec![
                                json!(1),
                                json!("crate::api"),
                                json!("type"),
                                json!("Item"),
                                json!("declaration"),
                                json!("public"),
                                serde_json::Value::Null,
                                json!(target_hex),
                                json!("crate::inner"),
                                json!("declaration"),
                                json!("Target"),
                                json!("declaration"),
                                json!(2),
                            ]],
                        ),
                        miss(miss_name_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::DependencyExports,
                DEPENDENCY_EXPORTS_SQL.as_str(),
                Some("SELECT * FROM cr_exports"),
                vec![witness(
                    Reader::DependencyExports,
                    dep,
                    vec![
                        hit(
                            mod_key.clone(),
                            vec![vec![
                                json!(1),
                                json!("crate::api"),
                                json!("type"),
                                json!("Item"),
                                json!("declaration"),
                                json!("public"),
                                serde_json::Value::Null,
                                json!(target_hex),
                                json!("crate::inner"),
                                json!("declaration"),
                                json!("Target"),
                                json!("declaration"),
                                json!(3),
                            ]],
                        ),
                        miss(miss_mod_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::MacroUse,
                MACRO_USE_IMPORTS_SQL.as_str(),
                Some("SELECT * FROM cr_imports"),
                vec![witness(
                    Reader::MacroUse,
                    dep,
                    vec![hit(
                        unit_key.clone(),
                        vec![vec![
                            json!(1),
                            json!("my_macro"),
                            json!(target_hex),
                            json!("crate"),
                            json!("my_macro"),
                        ]],
                    )],
                )],
                vec![],
            ),
            (
                Reader::SurfaceLookup,
                PUBLIC_SURFACE_LOOKUP_SQL.as_str(),
                Some("SELECT * FROM cr_surface_lookup"),
                vec![witness(
                    Reader::SurfaceLookup,
                    dep,
                    vec![
                        hit(
                            name_key.clone(),
                            vec![vec![
                                json!(1),
                                json!("crate::api"),
                                json!("type"),
                                json!("Item"),
                                json!("declaration"),
                            ]],
                        ),
                        miss(miss_name_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::BindingForeign,
                binding_relation::FOREIGN_SQL.as_str(),
                Some("SELECT * FROM cr_foreign_binding_symbols"),
                vec![witness(
                    Reader::BindingForeign,
                    dep,
                    vec![
                        hit(
                            mod_key.clone(),
                            vec![vec![
                                json!(1),
                                json!("crate::api"),
                                json!("type"),
                                json!("Item"),
                                json!("declaration"),
                                json!("public"),
                                serde_json::Value::Null,
                                serde_json::Value::Null,
                                serde_json::Value::Null,
                                json!(target_hex),
                                json!("crate::inner"),
                                json!("Target"),
                                json!("struct"),
                                json!(1),
                            ]],
                        ),
                        miss(miss_mod_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::SurfaceBindings,
                PUBLIC_SURFACE_BINDINGS_SQL.as_str(),
                Some("SELECT * FROM cr_surface_bindings"),
                vec![witness(
                    Reader::SurfaceBindings,
                    dep,
                    vec![
                        hit(
                            mod_key.clone(),
                            vec![vec![
                                json!(1),
                                json!("crate::api"),
                                json!("type"),
                                json!("Item"),
                                json!("declaration"),
                                json!(1),
                            ]],
                        ),
                        miss(miss_mod_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::SurfaceGlobs,
                PUBLIC_SURFACE_GLOBS_SQL.as_str(),
                Some("SELECT * FROM cr_surface_requests"),
                vec![witness(
                    Reader::SurfaceGlobs,
                    dep,
                    vec![
                        hit(
                            mod_key.clone(),
                            vec![vec![
                                json!(1),
                                json!("crate::api"),
                                json!(target_hex),
                                json!("crate::inner"),
                                json!("public"),
                            ]],
                        ),
                        miss(miss_mod_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::SurfaceInventories,
                PUBLIC_SURFACE_INVENTORIES_SQL.as_str(),
                Some("SELECT * FROM cr_surface_facts"),
                vec![witness(
                    Reader::SurfaceInventories,
                    dep,
                    vec![
                        hit(mod_key.clone(), vec![vec![json!(1)]]),
                        miss(miss_mod_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::BindingMacro,
                binding_relation::FOREIGN_MACRO_SQL.as_str(),
                Some("SELECT * FROM cr_binding_targets"),
                vec![witness(
                    Reader::BindingMacro,
                    dep,
                    vec![
                        hit(
                            mod_key.clone(),
                            vec![vec![
                                json!(1),
                                json!("crate::api"),
                                json!("type"),
                                json!("Item"),
                                json!("public"),
                                serde_json::Value::Null,
                                json!(1),
                            ]],
                        ),
                        miss(miss_mod_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::BindingRoot,
                binding_relation::FOREIGN_ROOT_SQL.as_str(),
                Some("SELECT * FROM cr_binding_targets"),
                vec![witness(
                    Reader::BindingRoot,
                    dep,
                    vec![
                        hit(
                            mod_key.clone(),
                            vec![vec![
                                json!(7),
                                json!("crate::api"),
                                json!("RootAlias"),
                                json!(target_hex),
                                json!("crate"),
                                json!("self"),
                                json!("public"),
                                serde_json::Value::Null,
                            ]],
                        ),
                        miss(miss_mod_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::Unproven,
                binding_relation::UNPROVEN_SQL.as_str(),
                Some("SELECT * FROM cr_binding_unproven"),
                vec![witness(
                    Reader::Unproven,
                    dep,
                    vec![
                        hit(rankless_key.clone(), vec![vec![json!(2)]]),
                        miss(LookupKey::Rankless {
                            unit_key: dep,
                            module_path: "crate::api".into(),
                            namespace: "value".into(),
                            name: "Absent".into(),
                        }),
                    ],
                )],
                vec![],
            ),
            (
                Reader::SurfaceAliases,
                PUBLIC_SURFACE_ALIASES_SQL.as_str(),
                Some("SELECT * FROM cr_surface_aliases"),
                vec![witness(
                    Reader::SurfaceAliases,
                    dep,
                    vec![
                        hit(
                            mod_key.clone(),
                            vec![
                                vec![
                                    json!(1),
                                    json!("crate::api"),
                                    json!("KeptAlias"),
                                    json!(target_hex),
                                    json!("crate"),
                                    json!("self"),
                                    json!("public"),
                                    serde_json::Value::Null,
                                ],
                                vec![
                                    json!(1),
                                    json!("crate::api"),
                                    json!("ShadowedAlias"),
                                    json!(target_hex),
                                    json!("crate"),
                                    json!("self"),
                                    json!("public"),
                                    serde_json::Value::Null,
                                ],
                            ],
                        ),
                        miss(miss_mod_key.clone()),
                    ],
                )],
                vec![witness(
                    Reader::SurfaceAliases,
                    dep,
                    vec![
                        hit(
                            LookupKey::ExportPresence {
                                unit_key: dep,
                                module_path: "crate::api".into(),
                                name: "ShadowedAlias".into(),
                            },
                            vec![vec![json!(1)]],
                        ),
                        miss(LookupKey::ExportPresence {
                            unit_key: dep,
                            module_path: "crate::api".into(),
                            name: "KeptAlias".into(),
                        }),
                    ],
                )],
            ),
            (
                Reader::SurfaceLookupAliases,
                PUBLIC_SURFACE_LOOKUP_ALIASES_SQL.as_str(),
                Some("SELECT * FROM cr_surface_lookup"),
                vec![witness(
                    Reader::SurfaceLookupAliases,
                    dep,
                    vec![
                        hit(
                            name_key.clone(),
                            vec![vec![
                                json!(1),
                                json!("crate::api"),
                                json!("Item"),
                                json!(target_hex),
                                json!("crate"),
                                json!("self"),
                                json!("public"),
                                serde_json::Value::Null,
                            ]],
                        ),
                        miss(miss_name_key.clone()),
                    ],
                )],
                vec![witness(
                    Reader::SurfaceLookupAliases,
                    dep,
                    vec![miss(LookupKey::ExportPresence {
                        unit_key: dep,
                        module_path: "crate::api".into(),
                        name: "Item".into(),
                    })],
                )],
            ),
            (
                Reader::BindingOpen,
                binding_relation::FOREIGN_OPEN_SQL.as_str(),
                Some("SELECT * FROM cr_binding_captured_openness"),
                vec![witness(
                    Reader::BindingOpen,
                    dep,
                    vec![
                        hit(
                            mod_key.clone(),
                            vec![vec![json!("module"), serde_json::Value::Null]],
                        ),
                        miss(miss_mod_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::AuthorityBlockers,
                binding_authority::BLOCKERS_SQL.as_str(),
                Some("SELECT * FROM cr_authority_blockers"),
                vec![witness(
                    Reader::AuthorityBlockers,
                    dep,
                    vec![
                        hit(
                            mod_key.clone(),
                            vec![vec![
                                json!(1),
                                serde_json::Value::Null,
                                json!("crate::api"),
                                json!("type"),
                                json!(""),
                                json!("OpenBoundary"),
                                json!("workspace_local"),
                                json!(dep_hex),
                                json!("crate::api"),
                                json!(""),
                                json!("owner"),
                                json!(0),
                                json!("OpenBoundary"),
                                json!(""),
                                json!("type"),
                                json!(1),
                            ]],
                        ),
                        miss(miss_mod_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::ExplicitNames,
                binding_authority::EXPLICIT_NAMES_SQL.as_str(),
                Some("SELECT * FROM cr_authority_explicit_names"),
                vec![witness(
                    Reader::ExplicitNames,
                    dep,
                    vec![
                        hit(name_key.clone(), vec![vec![json!(1)]]),
                        miss(miss_name_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::AuthorityAlternatives,
                binding_authority::ALTERNATIVES_SQL.as_str(),
                None,
                vec![witness(
                    Reader::AuthorityAlternatives,
                    dep,
                    vec![
                        hit(
                            name_key.clone(),
                            vec![vec![
                                json!(1),
                                json!("crate::api"),
                                json!("type"),
                                json!("Item"),
                                serde_json::Value::Null,
                                serde_json::Value::Null,
                                serde_json::Value::Null,
                                json!(2),
                            ]],
                        ),
                        miss(miss_name_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::ForeignConflict,
                binding_relation::FOREIGN_CONFLICT_SQL.as_str(),
                Some("SELECT * FROM cr_binding_targets"),
                vec![witness(
                    Reader::ForeignConflict,
                    dep,
                    vec![
                        hit(
                            subj_key.clone(),
                            vec![vec![
                                json!(7),
                                json!("crate::api::Item"),
                                json!("type"),
                                json!(target_hex),
                                json!("crate::inner"),
                                json!("ConflictTarget"),
                                json!("reexport"),
                                json!("public"),
                                serde_json::Value::Null,
                            ]],
                        ),
                        miss(miss_subj_key.clone()),
                    ],
                )],
                vec![witness(
                    Reader::ForeignConflict,
                    target,
                    vec![hit(
                        LookupKey::ConflictDeclaration {
                            unit_key: target,
                            module_path: "crate::inner".into(),
                            namespace: "type".into(),
                            name: "ConflictTarget".into(),
                        },
                        vec![vec![json!(42), json!(99)]],
                    )],
                )],
            ),
            (
                Reader::Uncertain,
                binding_relation::UNCERTAIN_SQL.as_str(),
                Some("SELECT * FROM cr_binding_uncertain"),
                vec![witness(
                    Reader::Uncertain,
                    dep,
                    vec![
                        hit(
                            subj_key.clone(),
                            vec![vec![json!(target_hex), json!("crate::inner"), json!("T")]],
                        ),
                        miss(miss_subj_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::Ambiguity,
                binding_relation::AMBIGUITY_SQL.as_str(),
                Some("SELECT gap_kind,subject,detail FROM cr_gaps"),
                vec![witness(
                    Reader::Ambiguity,
                    dep,
                    vec![
                        hit(subj_key.clone(), vec![vec![json!(1)]]),
                        hit(rankless_key.clone(), vec![vec![json!(2)]]),
                        miss(miss_subj_key.clone()),
                    ],
                )],
                vec![witness(
                    Reader::Ambiguity,
                    dep,
                    vec![hit(
                        LookupKey::DiagnosticMacro {
                            unit_key: dep,
                            module_path: "crate::api".into(),
                            namespace: "type".into(),
                            name: "Item".into(),
                        },
                        vec![vec![json!(1)]],
                    )],
                )],
            ),
            (
                Reader::Pending,
                binding_relation::PENDING_SQL.as_str(),
                Some("SELECT gap_kind,subject,detail FROM cr_gaps"),
                vec![witness(
                    Reader::Pending,
                    dep,
                    vec![
                        hit(
                            LookupKey::Module {
                                unit_key: dep,
                                module_path: "crate::open_mod".into(),
                            },
                            vec![vec![json!("null")]],
                        ),
                        miss(miss_mod_key.clone()),
                    ],
                )],
                vec![],
            ),
            (
                Reader::GapNames,
                binding_relation::GAP_NAMES_SQL.as_str(),
                Some("SELECT * FROM cr_binding_open_names"),
                vec![witness(
                    Reader::GapNames,
                    dep,
                    vec![
                        hit(
                            subj_key.clone(),
                            vec![vec![
                                json!("OpenBoundary"),
                                json!("workspace_local"),
                                json!("null"),
                            ]],
                        ),
                        miss(miss_subj_key.clone()),
                    ],
                )],
                vec![],
            ),
        ];

        assert_eq!(
            cases.len(),
            Reader::ALL.len() - 1,
            "every captured writer reader (all except ImplDeclarationGroups) must be covered"
        );
        let mut tested = BTreeSet::new();
        for (reader, writer, output_select, primary, secondary) in cases {
            assert_eq!(captured_writer_reader(writer), Some(reader));
            assert!(tested.insert(reader), "duplicate case for {reader:?}");

            let uses_secondary = writer.contains("captured_secondary");
            reader.check_execution_types(&primary).unwrap();
            if uses_secondary {
                reader.check_execution_types(&secondary).unwrap();
            }

            let oracle_sql = captured_writer_json_oracle_sql(reader, writer);
            let primary_json = foreign_capture::execution_json(&primary);
            let secondary_json = foreign_capture::execution_json(&secondary);

            // Leg 1: legacy JSON-CTE writer inside a savepoint.
            conn.execute_batch("SAVEPOINT diff_oracle").unwrap();
            let oracle_rows = {
                let mut stmt = conn.prepare(&oracle_sql).unwrap();
                for (name, value) in [
                    (":foreign_rows", primary_json.as_str()),
                    (":secondary_rows", secondary_json.as_str()),
                ] {
                    if let Some(index) = stmt.parameter_index(name).unwrap() {
                        stmt.raw_bind_parameter(index, value).unwrap();
                    }
                }
                if let Some(select_sql) = output_select {
                    stmt.raw_execute().unwrap();
                    drop(stmt);
                    summary_equality_probes::values(&conn, select_sql).unwrap()
                } else {
                    let cols = stmt.column_count();
                    let mut rows = stmt.raw_query();
                    let mut out = summary_equality_probes::Multiset::new();
                    while let Some(row) = rows.next().unwrap() {
                        let cells = (0..cols)
                            .map(|i| match row.get_ref(i).unwrap() {
                                rusqlite::types::ValueRef::Null => {
                                    summary_equality_probes::Cell::Null
                                }
                                rusqlite::types::ValueRef::Integer(v) => {
                                    summary_equality_probes::Cell::Integer(v)
                                }
                                rusqlite::types::ValueRef::Real(v) => {
                                    summary_equality_probes::Cell::Real(v.to_bits())
                                }
                                rusqlite::types::ValueRef::Text(v) => {
                                    summary_equality_probes::Cell::Text(v.to_vec())
                                }
                                rusqlite::types::ValueRef::Blob(v) => {
                                    summary_equality_probes::Cell::Blob(v.to_vec())
                                }
                            })
                            .collect::<Vec<_>>();
                        *out.entry(cells).or_default() += 1;
                    }
                    out
                }
            };
            conn.execute_batch("ROLLBACK TO diff_oracle; RELEASE diff_oracle")
                .unwrap();

            // Leg 2: typed TEMP-table writer inside a savepoint.
            conn.execute_batch("SAVEPOINT diff_temp").unwrap();
            conn.execute(
                "DELETE FROM temp.cr_captured_foreign WHERE reader=?1",
                [reader.family_index() as i64],
            )
            .unwrap();
            reader
                .populate_temp_primary(
                    &conn,
                    &primary,
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &crate::CancellationToken::default(),
                )
                .unwrap();
            if uses_secondary {
                conn.execute("DELETE FROM temp.cr_captured_secondary", [])
                    .unwrap();
                reader
                    .populate_temp_secondary(
                        &conn,
                        &secondary,
                        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                        &crate::CancellationToken::default(),
                    )
                    .unwrap();
            }
            let temp_rows = if let Some(select_sql) = output_select {
                conn.execute(writer, []).unwrap();
                summary_equality_probes::values(&conn, select_sql).unwrap()
            } else {
                summary_equality_probes::values(&conn, writer).unwrap()
            };
            conn.execute_batch("ROLLBACK TO diff_temp; RELEASE diff_temp")
                .unwrap();

            assert!(
                !oracle_rows.is_empty(),
                "{reader:?}: fixture must produce at least one output row"
            );
            assert_eq!(
                oracle_rows, temp_rows,
                "{reader:?}: TEMP writer output must be byte-identical to JSON CTE oracle"
            );
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: test checks per-store connection scoping on pooled readers without producing answers"
    )]
    fn json_cte_writer_override_is_scoped_to_one_store_and_resets_on_unwind() {
        let store_a = AnalyzerStore::open_ephemeral().unwrap();
        let store_b = AnalyzerStore::open_ephemeral().unwrap();
        let memory = Connection::open_in_memory().unwrap();

        assert!(!json_cte_writers_enabled_for_store_for_test(&store_a));
        assert!(!json_cte_writers_enabled_for_store_for_test(&store_b));

        let ((), executions) = with_json_cte_writers_for_store_for_test(&store_a, || {
            assert!(json_cte_writers_enabled_for_store_for_test(&store_a));
            assert!(!json_cte_writers_enabled_for_store_for_test(&store_b));
            assert!(
                store_a
                    .conn
                    .execute(|conn| use_json_cte_writers_for_connection(conn))
            );
            let reader_a = store_a.read_conn().unwrap();
            assert!(use_json_cte_writers_for_connection(&reader_a));
            assert!(
                !store_b
                    .conn
                    .execute(|conn| use_json_cte_writers_for_connection(conn))
            );
            let reader_b = store_b.read_conn().unwrap();
            assert!(!use_json_cte_writers_for_connection(&reader_b));
            assert!(!use_json_cte_writers_for_connection(&memory));
        });
        assert_eq!(executions, 2);
        assert!(!json_cte_writers_enabled_for_store_for_test(&store_a));
        assert!(
            !store_a
                .conn
                .execute(|conn| use_json_cte_writers_for_connection(conn))
        );

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_json_cte_writers_for_store_for_test(&store_a, || {
                assert!(json_cte_writers_enabled_for_store_for_test(&store_a));
                panic!("simulated failure inside scoped override");
            });
        }));
        assert!(panicked.is_err());
        assert!(!json_cte_writers_enabled_for_store_for_test(&store_a));
        assert!(
            !store_a
                .conn
                .execute(|conn| use_json_cte_writers_for_connection(conn))
        );
    }
}

#[cfg(test)]
mod seed_memo_charge_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#14219: the seed memo held unbounded route rows outside the retention budget")]
    fn a_wide_seed_memo_value_is_charged_and_returns_to_baseline() {
        let owner = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let baseline = owner.occupied_bytes();
        let mut charges = SeedMemoCharges::new(&owner);

        // A route value with thousands of rows, as a wide facade module publishes.
        let rows: Vec<SeedNamedHit> = (0..4000)
            .map(|index| {
                (
                    Some(vec![7_u8; 32]),
                    format!("crate::module_{index}::nested_path"),
                    format!("exported_name_{index}"),
                )
            })
            .collect();
        let bytes = seed_entry_bytes::<(CrateKey, String, String), _>(
            "crate::facade".len() + "Item".len(),
            &rows,
            |(target, module, name): &SeedNamedHit| {
                target.as_ref().map_or(0, |key| {
                    brokk_bifrost_core::allocation_size::allocation_size(key.len())
                }) + seed_text_bytes(module)
                    + seed_text_bytes(name)
            },
        );
        let held: usize = rows
            .iter()
            .map(|(_, module, name)| module.len() + name.len())
            .sum();
        assert!(
            bytes >= held && bytes > SEED_MEMO_CHARGE_CHUNK,
            "the estimate covers the strings the rows own: {bytes} vs {held}"
        );

        // A small entry waits for its chunk; the wide one is charged at once.
        charges.admit(64);
        assert_eq!(owner.occupied_bytes(), baseline);
        charges.admit(bytes);
        assert!(
            owner.occupied_bytes() >= baseline + u64::try_from(bytes).unwrap(),
            "the memo's bytes are charged to the owner: {} vs {baseline} + {bytes}",
            owner.occupied_bytes()
        );

        // The memo's own allocations go with the cap drop: the maps are replaced, not
        // cleared, so no bucket capacity outlives its released charge.
        let mut memo = SeedMemo::default();
        for index in 0..64 {
            memo.named.insert(
                (
                    [index as u8; 32],
                    "crate".to_owned(),
                    format!("name{index}"),
                ),
                rows.clone(),
            );
        }
        assert!(memo.len() == 64 && memo.named.capacity() >= 64);
        memo.reset();
        assert_eq!(
            (
                memo.len(),
                memo.named.capacity(),
                memo.exports.capacity(),
                memo.globs.capacity()
            ),
            (0, 0, 0, 0),
            "the memo keeps no allocation after the cap drop"
        );

        // Dropping the memo whole releases the charge, as does the end of the seed.
        charges.release();
        assert_eq!(owner.occupied_bytes(), baseline);
        charges.admit(bytes);
        drop(charges);
        assert_eq!(owner.occupied_bytes(), baseline);
    }
}
