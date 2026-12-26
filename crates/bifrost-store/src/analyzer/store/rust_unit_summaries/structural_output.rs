//! Shared structural projections of Rust summary rows (#11173).
//!
//! One summary is the unit of work. Dense values only join or pair producer
//! rows; the digest receives structural names and identities. Temporary state
//! dies with publication; only the resulting digest is stored in SQLite.
use super::Result;
use crate::analyzer::canonical_hash::CanonicalHasher;
use rusqlite::{Connection, types::ValueRef};
use sha2::{Digest as _, Sha256};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher as _};
use std::sync::{Arc, Mutex};

use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};

/// Every distinct name-level export, of every visibility. Identities are hashed by their
/// digest: a row id is local to one store. Positions 1 to 13 are the sort key, which makes
/// the set order independent of the insertion order of the rows.
#[cfg(any(test, feature = "test-support"))]
macro_rules! export_projection {
    () => { export_projection!("") };
    ($extra:expr) => {
        concat!("SELECT DISTINCT exports.module_path, exports.namespace,
        exports.name, exports.visibility, exports.restricted_module_path, exports.origin,
        identity.identity_digest, alias.identity_digest, exports.target_unit_key,
        exports.target_module_path, exports.target_name, exports.declaration_kind, exports.occurrences",
        $extra,
        " FROM main.rust_resolution_unit_summary_exports_surface AS exports
    JOIN main.resolution_identities AS identity ON identity.id = exports.identity_id
    LEFT JOIN main.resolution_identities AS alias ON alias.id = exports.alias_identity_id
")
    };
}
#[cfg(any(test, feature = "test-support"))]
pub(crate) const EXPORTS_SQL: &str = concat!(
    export_projection!(),
    " WHERE exports.summary_id = ?1 ORDER BY 1,2,3,4,5,6,7,8,9,10,11,12,13"
);

// Exact union of selectable rows: CanonicalDeclarations reads all declarations;
// SurfaceAliases' export_presence arm reads all type rows; DependencyExports,
// MacroUse, SurfaceBindings, SurfaceLookup and the walk read public rows.
// Parameters select arbitrary module/name/surface values; no lexical filter is
// sound here, especially for crate-root macro_export declarations.
#[cfg(any(test, feature = "test-support"))]
pub(super) const INTERFACE_EXPORTS_SQL: &str = concat!(
    export_projection!(),
    " WHERE exports.summary_id=?1 AND
      (exports.origin='declaration' OR exports.namespace='type' OR exports.visibility='public')
      ORDER BY 1,2,3,4,5,6,7,8,9,10,11,12,13"
);

#[cfg(any(test, feature = "test-support"))]
pub(crate) const BINDINGS_SQL: &str = "SELECT DISTINCT bindings.module_path, bindings.name,
        bindings.namespace, bindings.visibility_kind, bindings.visibility_crate_root,
        bindings.visibility_module_path, bindings.target_unit_key, identity.identity_digest,
        bindings.target_module_path, bindings.target_name
    FROM main.rust_resolution_unit_summary_effective_bindings AS bindings
    LEFT JOIN main.resolution_identities AS identity ON identity.id = bindings.target_identity_id
    WHERE bindings.summary_id = ?1
    ORDER BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10";

#[cfg(any(test, feature = "test-support"))]
pub(crate) const ROUTES_SQL: &str = "SELECT DISTINCT routes.module_path, routes.bound_name,
        routes.target_unit_key, routes.target_module_path, routes.target_name,
        routes.visibility, routes.restricted_module_path
    FROM main.rust_resolution_unit_summary_reexport_routes AS routes
    WHERE routes.summary_id = ?1
    ORDER BY 1, 2, 3, 4, 5, 6, 7";

// Foreign crate selectors and public glob endpoints must invalidate independently of
// the retained topology public-surface digest (#11173 M5).
// Evidence and targets are sets for these readers; UNION canonicalizes duplicates.
// Pin the gap primary key: the subject index starts with gap_kind and can
// otherwise read that kind across every summary in a UNION arm.
// Target tuples stay paired with their evidence predicates. Producers use SQLite hex()
// for crate and unit keys (uppercase), so no case normalization is needed.
// Macro dense referents still require the placement gate; this hashes only names.
// Expand evidence once. Many gap subjects carry the same inventory object; decode its
// structural fields once per distinct JSONB value, then attach every original subject.
// The final UNION and ordering retain the exact canonical sets and typed JSON tuples.
// Used directly as the exact SQLite fallback when gap detail contains non-trivial JSON
// values (nested arrays/objects, floats, JSON5, or >i64 ints), and as the test oracle.
pub(super) const GAPS_SQL: &str = r#"
WITH e AS MATERIALIZED (
 SELECT g.gap_kind,g.subject,j.value AS v,j.type AS jtype,
        (g.gap_kind='conditional_binding' AND (
          json_type(g.detail,'$.evidence') IS NOT 'array'
          OR json_type(g.detail,'$.evidence_count') IS NOT 'integer'
          OR json_extract(g.detail,'$.evidence_count')<=0
          OR json_array_length(g.detail,'$.evidence')<>json_extract(g.detail,'$.evidence_count')
          OR j.type IS NOT 'object'
        )) AS damaged
 FROM rust_resolution_unit_summary_gaps AS g
      INDEXED BY sqlite_autoindex_rust_resolution_unit_summary_gaps_1
 LEFT JOIN jsonb_each(g.detail,'$.evidence') AS j
   ON (g.gap_kind<>'conditional_binding' OR json_type(g.detail,'$.evidence')='array')
 WHERE g.summary_id=?1
 AND g.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility','conditional_binding')
), base AS (
 SELECT gap_kind,subject FROM rust_resolution_unit_summary_gaps
 WHERE summary_id=?1
), scalar_values AS MATERIALIZED (
 SELECT v, json_array(json_extract(v,'$.subject_level'),json_extract(v,'$.reason'),
   json_extract(v,'$.namespace'),
   json_extract(v,'$.member_blob')=0,
   json_extract(v,'$.binder_scope')=0,
   json_extract(v,'$.binder_scope') IS NULL,
   COALESCE(json_extract(v,'$.boundary'),'workspace_local')) AS k,
 json_extract(v,'$.reason') AS reason,
 CASE WHEN json_extract(v,'$.reason')='UnsupportedMacroGeneratedModule' THEN json_array(json_extract(v,'$.subject_level'),json_extract(v,'$.reason'),
   json_extract(v,'$.macro'),json_extract(v,'$.replay_covered'),
   json_extract(v,'$.decided'),json_extract(v,'$.kind'),json_extract(v,'$.module_path'),json_extract(v,'$.name'),json_extract(v,'$.namespace'),json_extract(v,'$.origin'),json_extract(v,'$.unit_key')) END AS macro_payload,
 CASE WHEN json_type(v,'$.inventory')='object' THEN json_array(json_extract(v,'$.inventory.subject_level'),
   json_extract(v,'$.inventory.reason'),json_extract(v,'$.inventory.macro'),
   json_extract(v,'$.inventory.replay_covered'),json_extract(v,'$.inventory.decided'),json_extract(v,'$.inventory.kind'),json_extract(v,'$.inventory.module_path'),json_extract(v,'$.inventory.name'),json_extract(v,'$.inventory.namespace'),json_extract(v,'$.inventory.origin'),json_extract(v,'$.inventory.unit_key')) END AS inventory_payload
 FROM (SELECT DISTINCT v FROM e WHERE gap_kind<>'conditional_binding' AND jtype IS NOT NULL)
), scalar AS (
 SELECT e.gap_kind,e.subject,e.v,s.k,s.reason,s.macro_payload,s.inventory_payload
 FROM e JOIN scalar_values s ON s.v IS e.v
 WHERE e.gap_kind<>'conditional_binding' AND e.jtype IS NOT NULL
), rows AS (
 SELECT gap_kind,subject,'presence' AS tag,'' AS evidence,'' AS payload FROM base
 UNION
 SELECT gap_kind,subject,
        CASE WHEN json_type(v,'$.access_domain')='text'
              AND (json_extract(v,'$.access_domain')='crate'
                   OR (length(json_extract(v,'$.access_domain'))>7
                       AND substr(json_extract(v,'$.access_domain'),1,7)='crate::'
                       AND substr(json_extract(v,'$.access_domain'),-2)<>'::'
                       AND instr(json_extract(v,'$.access_domain'),'::::')=0))
              AND CASE WHEN substr(subject,1,7)='module:' THEN (
                   substr(subject,8)=json_extract(v,'$.access_domain')
                   OR (length(substr(subject,8))>length(json_extract(v,'$.access_domain'))+2
                       AND substr(substr(subject,8),1,length(json_extract(v,'$.access_domain'))+2)
                           =json_extract(v,'$.access_domain') || '::')
                  ) ELSE (
                   length(subject)>length(json_extract(v,'$.access_domain'))+2
                   AND substr(subject,1,length(json_extract(v,'$.access_domain'))+2)
                       =json_extract(v,'$.access_domain') || '::'
                  ) END
             THEN 'conditional-restricted'
             ELSE 'conditional-public' END,
        json_array(json_extract(v,'$.subject_level'),json_extract(v,'$.reason'),
          json_extract(v,'$.namespace'),json_extract(v,'$.access_domain'),
          json_type(v,'$.access_domain'),
          json_extract(v,'$.cfg_condition'),json_extract(v,'$.origin_unit_key'),
          json_extract(v,'$.origin_module'),json_extract(v,'$.rel_path'),
          CASE WHEN substr(subject,1,7)='module:' THEN 1
               WHEN (json_type(v,'$.origin_unit_key') IS NULL
                     AND json_type(v,'$.member_blob') IS 'integer'
                     AND (json_type(v,'$.declaration_id') IS 'integer'
                          OR json_type(v,'$.import_ordinal') IS 'integer'))
                 OR (json_type(v,'$.origin_unit_key') IS 'text'
                     AND COALESCE(length(json_extract(v,'$.origin_unit_key')), -1)=64
                     AND json_type(v,'$.member_blob') IS NULL
                     AND json_type(v,'$.declaration_id') IS NULL
                     AND json_type(v,'$.import_ordinal') IS NULL)
               THEN 1 ELSE 0 END),
        CASE WHEN json_type(v,'$.shadowed') IS NULL THEN ''
             ELSE json_type(v,'$.shadowed') || ':' || COALESCE(json(v->'$.shadowed'),'') END
 FROM e WHERE gap_kind='conditional_binding' AND jtype='object'
 UNION
 SELECT gap_kind,subject,'conditional-damaged','',''
 FROM e WHERE gap_kind='conditional_binding' AND damaged
 UNION
 SELECT gap_kind,subject,'evidence',k,'' FROM scalar
 UNION
 SELECT gap_kind,subject,'target',k,
 json_array(json_extract(t.value,'$.crate'),json_extract(t.value,'$.module'),
   json_extract(t.value,'$.name'),
   COALESCE(json_extract(t.value,'$.binding.binding_origin'),
            json_extract(t.value,'$.binding.origin')),
   json_extract(t.value,'$.binding.visibility'),
   json_extract(t.value,'$.binding.restriction'))
 FROM scalar,jsonb_each(v,'$.targets') AS t
 WHERE gap_kind='open_export_inventory'
 AND reason IN
     ('InconsistentPrecedence','UnsupportedGlobConflictVisibility')
 UNION
 SELECT gap_kind,subject,'macro-payload',k,
 macro_payload
 FROM scalar WHERE reason='UnsupportedMacroGeneratedModule'
 UNION
 SELECT gap_kind,subject,'inventory-payload',k,
 inventory_payload
 FROM scalar WHERE inventory_payload IS NOT NULL
)
SELECT gap_kind,subject,tag,evidence,payload FROM rows
ORDER BY gap_kind COLLATE BINARY,subject COLLATE BINARY,tag COLLATE BINARY,
 evidence COLLATE BINARY,payload COLLATE BINARY
"#;

// The endpoints that gap evidence names, with the owner's count of sites per inventory key.
// UNION in GAPS_SQL collapses two invocations of one macro in one module to one payload; the
// count restores them. Positions (member, coordinate, evidence and target ordinals) are left
// out: they move when a file is edited without a name changing.
#[cfg(any(test, feature = "test-support"))]
pub(in super::super) const GAP_REFERENCES_SQL: &str =
    "SELECT DISTINCT gap_kind, subject, ref_role, ref_form,
    unit_key, module_path, kind, namespace, name, origin, macro_name, reason, replay_covered,
    decided, occurrences
    FROM rust_resolution_unit_summary_gap_references WHERE summary_id = ?1
    ORDER BY gap_kind COLLATE BINARY, subject COLLATE BINARY, ref_role, ref_form, unit_key,
    module_path COLLATE BINARY, kind, namespace, name COLLATE BINARY, origin,
    macro_name COLLATE BINARY, reason, replay_covered, decided, occurrences";

#[cfg(any(test, feature = "test-support"))]
pub(crate) const CONTEXT_NAME_SQL: &str = "SELECT crate_name
    FROM main.rust_resolution_unit_summary_contexts WHERE summary_id = ?1";
#[cfg(any(test, feature = "test-support"))]
pub(crate) const PUBLIC_GLOBS_SQL: &str = "SELECT module_path, target_unit_key,
        target_module_path, visibility
    FROM main.rust_resolution_unit_summary_glob_reexport_routes
    WHERE summary_id = ?1 AND visibility = 'public'
    ORDER BY 1, 2, 3, 4";

#[cfg(any(test, feature = "test-support"))]
pub(crate) const CONTAINERS_SQL: &str = "SELECT containers.module_path, containers.kind
    FROM main.rust_resolution_unit_summary_container_attributes AS containers
    WHERE containers.summary_id = ?1
    ORDER BY 1, 2";

// Module owners have no lexical member/scope coordinate. Preserve duplicate
// alternatives: sorting the projection must not deduplicate equal name-level rows.
#[cfg(any(test, feature = "test-support"))]
pub(super) const OWNERS_SQL: &str = "SELECT o.module_path,o.kind,p.module_path,o.closed
 FROM rust_resolution_unit_summary_binding_owners o
 LEFT JOIN rust_resolution_unit_summary_binding_owners p
 ON p.summary_id=o.summary_id AND p.owner_handle=o.parent_owner_handle
 WHERE o.summary_id=?1 AND o.kind='module' ORDER BY 1,2,3,4";
#[cfg(any(test, feature = "test-support"))]
macro_rules! names_projection {
    () => {
        names_projection!("")
    };
    ($extra:expr) => {
        concat!(
            "SELECT o.module_path,n.namespace,n.name,n.complete",
            $extra,
            " FROM rust_resolution_unit_summary_binding_names n
 JOIN rust_resolution_unit_summary_binding_owners o
 ON o.summary_id=n.summary_id AND o.owner_handle=n.owner_handle
"
        )
    };
}
#[cfg(any(test, feature = "test-support"))]
macro_rules! output_names_filter {
    () => {
        " WHERE n.summary_id=?1 AND o.kind='module'
      AND (EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_alternatives a
        WHERE a.summary_id=n.summary_id AND a.owner_handle=n.owner_handle
          AND a.namespace=n.namespace AND a.name=n.name)
        OR EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_blockers b
          WHERE b.summary_id=n.summary_id AND b.owner_handle=n.owner_handle
            AND b.namespace=n.namespace AND b.name=n.name))"
    };
}
#[cfg(any(test, feature = "test-support"))]
macro_rules! interface_names_condition {
    () => {
        "n.complete=1 AND EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_alternatives a
        INDEXED BY rust_summary_alternatives_owner
        WHERE a.summary_id=n.summary_id AND a.owner_handle=n.owner_handle
          AND a.namespace=n.namespace AND a.name=n.name
          AND a.origin IN ('declaration','named_import'))"
    };
}
#[cfg(any(test, feature = "test-support"))]
pub(super) const NAMES_SQL: &str = concat!(
    names_projection!(),
    output_names_filter!(),
    " ORDER BY 1,2,3,4"
);

// ExplicitNames is the only foreign name-inventory reader. It selects complete
// names only when a declaration/named-import alternative exists for that exact
// owner/name/namespace (rust_crate_capture_explicit_names.sql). A body's lookup
// probes also create module name rows, so hashing the whole table would include
// point-only negative probes. Keep every namespace the statement can select.
// The primary key starts with (summary_id, alternative_handle), so its
// summary-only probe repeats the whole summary for each name. Pin the existing
// owner index to seek all four equality columns, with or without statistics.
#[cfg(any(test, feature = "test-support"))]
pub(super) const INTERFACE_NAMES_SQL: &str = concat!(
    names_projection!(),
    " WHERE n.summary_id=?1 AND o.kind='module' AND ",
    interface_names_condition!(),
    " ORDER BY 1,2,3,4"
);
// Read module owners first and seek their alternatives by the owner key.
// A primary-key probe here repeats the whole summary for every module owner.
#[cfg(any(test, feature = "test-support"))]
pub(super) const ALTERNATIVES_SQL: &str = "SELECT o.module_path,o.kind,a.namespace,a.name,
 a.target_unit_key,a.target_module_path,a.target_name,a.target_container_path,a.origin,
 a.target_form,a.target_kind,a.target_namespace,a.target_origin,tm.rel_path,
 a.visibility,a.restricted_module_path,a.provider_form,a.provider_unit_key,
 a.provider_module_path,a.provider_kind,a.provider_namespace,a.provider_name,
 a.provider_origin,pm.rel_path,a.glob_visibility,a.glob_restricted_module_path
 FROM rust_resolution_unit_summary_binding_owners o
 CROSS JOIN rust_resolution_unit_summary_binding_alternatives a
 INDEXED BY rust_summary_alternatives_owner
 ON o.summary_id=a.summary_id AND o.owner_handle=a.owner_handle
 LEFT JOIN resolution_unit_summary_members tm
 ON tm.summary_id=a.summary_id AND tm.member_ordinal=a.target_member_ordinal
 LEFT JOIN resolution_unit_summary_members pm
 ON pm.summary_id=a.summary_id AND pm.member_ordinal=a.provider_member_ordinal
 WHERE o.summary_id=?1 AND o.kind='module'
 ORDER BY 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26";
#[cfg(any(test, feature = "test-support"))]
macro_rules! blockers_projection {
    () => {
        blockers_projection!("")
    };
    ($extra:expr) => {
        concat!(
            "SELECT o.module_path,b.namespace,b.name,b.reason,b.boundary,
 b.evidence_unit_key,b.evidence_module_path,m.rel_path,b.evidence_kind,b.evidence_form",
            $extra,
            " FROM rust_resolution_unit_summary_binding_blockers b
 JOIN rust_resolution_unit_summary_binding_owners o
 ON o.summary_id=b.summary_id AND o.owner_handle=b.owner_handle
 LEFT JOIN resolution_unit_summary_members m
 ON m.summary_id=b.summary_id AND m.member_ordinal=b.evidence_member_ordinal
 WHERE b.summary_id=?1 AND o.kind='module'"
        )
    };
}
#[cfg(any(test, feature = "test-support"))]
pub(super) const BLOCKERS_SQL: &str =
    concat!(blockers_projection!(), " ORDER BY 1,2,3,4,5,6,7,8,9,10");
// AuthorityBlockers reads exactly module-owner inventory blockers, independent
// of evidence placement. The selector and count are interface facts.
#[cfg(any(test, feature = "test-support"))]
pub(super) const INTERFACE_BLOCKERS_SQL: &str =
    "SELECT o.module_path,b.namespace,b.name,b.reason,b.boundary,
 b.evidence_unit_key,b.evidence_module_path,b.evidence_kind,
 b.evidence_reason,b.evidence_name,b.evidence_namespace,b.evidence_occurrences,b.evidence_form
 FROM rust_resolution_unit_summary_binding_blockers b
 JOIN rust_resolution_unit_summary_binding_owners o
 ON o.summary_id=b.summary_id AND o.owner_handle=b.owner_handle
 WHERE b.summary_id=?1 AND o.kind='module' AND b.name=''
 ORDER BY 1,2,3,4,5,6,7,8,9,10,11,12,13";
#[cfg(any(test, feature = "test-support"))]
pub(super) const GENERATED_NAMES_SQL: &str = "SELECT module_path,namespace,name,visibility,
 restricted_module_path,module_item,exact_fqn,fqn_ambiguous,name_occurrences FROM rust_resolution_unit_summary_generated_names
 WHERE summary_id=?1 ORDER BY 1,2,3,4,5,6,7,8,9";

/// The two ends of one impl are paired by the impl's member and relation numbers, which
/// order the rows and are not hashed.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const TRAIT_ENDPOINTS_SQL: &str = "SELECT endpoints.member_ordinal,
        endpoints.relation_surface_ordinal, endpoints.owner_module_path, endpoints.endpoint_role,
        endpoints.endpoint_state, endpoints.target_unit_key, endpoints.target_module_path,
        identity.identity_digest, endpoints.unresolved_spelling, endpoints.unresolved_reason
    FROM main.rust_resolution_unit_summary_trait_endpoints_surface AS endpoints
    LEFT JOIN main.resolution_identities AS identity ON identity.id = endpoints.target_identity_id
    WHERE endpoints.summary_id = ?1
    ORDER BY endpoints.member_ordinal, endpoints.owner_module_path,
             endpoints.relation_surface_ordinal, endpoints.endpoint_role";

/// One column value, with its type, so that NULL, an empty string and a number differ.
pub(super) fn put(hash: &mut CanonicalHasher, value: ValueRef<'_>) {
    match value {
        ValueRef::Null => hash.field("null", &[]),
        ValueRef::Integer(value) => hash.field("integer", &value.to_be_bytes()),
        ValueRef::Text(text) => hash.field("text", text),
        ValueRef::Blob(blob) => hash.field("blob", blob),
        ValueRef::Real(_) => unreachable!("a Rust child row holds no real number"),
    }
}

/// One native scalar stream, kept as the canonical oracle for test-only
/// contract checks and planner/column-coverage registries.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy)]
struct Projection {
    label: &'static str,
    sql: &'static str,
    columns: usize,
}

#[cfg(any(test, feature = "test-support"))]
impl Projection {
    const fn new(label: &'static str, sql: &'static str, columns: usize) -> Self {
        assert!(columns > 0);
        Self {
            label,
            sql,
            columns,
        }
    }
}

// Generated target exact-FQN source facts still belong to the retained topology
// witness, until the placement gate supplies a symbolic endpoint and an
// independently invalidating read. These summary projections do not invent an
// FQN from names or replace that pending coverage.
#[cfg(any(test, feature = "test-support"))]
fn output_projections() -> [Projection; 13] {
    [
        Projection::new("crate_name", CONTEXT_NAME_SQL, 1),
        Projection::new("public_globs", PUBLIC_GLOBS_SQL, 4),
        Projection::new("exports", EXPORTS_SQL, 13),
        Projection::new("bindings", BINDINGS_SQL, 10),
        Projection::new("routes", ROUTES_SQL, 7),
        Projection::new("containers", CONTAINERS_SQL, 2),
        Projection::new("gaps", GAPS_SQL, 5),
        Projection::new("gap_references", GAP_REFERENCES_SQL, 15),
        Projection::new("owners", OWNERS_SQL, 4),
        Projection::new("names", NAMES_SQL, 4),
        Projection::new("alternatives", ALTERNATIVES_SQL, 26),
        Projection::new("blockers", BLOCKERS_SQL, 10),
        Projection::new("generated_names", GENERATED_NAMES_SQL, 9),
    ]
}

// BindingOpen and Pending select exactly these three gap kinds; Uncertain,
// ForeignConflict, SurfaceInventories and Ambiguity select subsets. GapNames
// also selects the public and damaged conditional_binding evidence.
// Reuse the structural evidence computation while excluding point-only gaps.
// Canonical evidence slots 3/4 identify the zero module owner; slot 5 means
// no binder scope. Presence survives only if some module evidence survives.
pub(super) static INTERFACE_GAPS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        format!("WITH projected AS MATERIALIZED ({GAPS_SQL})
 SELECT * FROM projected p WHERE
 (gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility') AND (
  (tag<>'presence' AND (json_extract(NULLIF(evidence,''),'$[5]')=1
   OR (json_extract(NULLIF(evidence,''),'$[3]')=1 AND json_extract(NULLIF(evidence,''),'$[4]')=1)))
  OR (tag='presence' AND (
   NOT EXISTS(SELECT 1 FROM projected e WHERE e.gap_kind=p.gap_kind AND e.subject=p.subject AND e.tag='evidence')
   OR EXISTS(SELECT 1 FROM projected e WHERE e.gap_kind=p.gap_kind AND e.subject=p.subject AND e.tag='evidence'
    AND (json_extract(NULLIF(e.evidence,''),'$[5]')=1 OR (json_extract(NULLIF(e.evidence,''),'$[3]')=1 AND json_extract(NULLIF(e.evidence,''),'$[4]')=1)))))))
 OR (gap_kind='conditional_binding' AND tag IN ('conditional-damaged','conditional-public'))
 ORDER BY 1,2,3,4,5")
    },
);

// References belong to evidence items, not to the complete rendered subject.
macro_rules! interface_gap_reference_condition {
    () => {
        "NOT EXISTS(SELECT 1 FROM rust_resolution_unit_summary_gaps g
 WHERE g.summary_id=rust_resolution_unit_summary_gap_references.summary_id
 AND g.gap_kind=rust_resolution_unit_summary_gap_references.gap_kind
 AND g.subject=rust_resolution_unit_summary_gap_references.subject
 AND json_extract(g.detail,'$.evidence[' || evidence_ordinal || '].binder_scope') IS NOT NULL
 AND NOT (json_extract(g.detail,'$.evidence[' || evidence_ordinal || '].member_blob') IS 0
  AND json_extract(g.detail,'$.evidence[' || evidence_ordinal || '].binder_scope') IS 0))"
    };
}
#[cfg(any(test, feature = "test-support"))]
pub(super) static INTERFACE_GAP_REFERENCES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        GAP_REFERENCES_SQL.replace("WHERE summary_id = ?1", &format!("WHERE summary_id = ?1 AND gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility') AND {}", interface_gap_reference_condition!()))
    });

#[cfg(any(test, feature = "test-support"))]
fn interface_projections() -> [Projection; 15] {
    [
        Projection::new("crate_name", CONTEXT_NAME_SQL, 1),
        Projection::new("public_globs", PUBLIC_GLOBS_SQL, 4),
        Projection::new("exports", INTERFACE_EXPORTS_SQL, 13),
        Projection::new("bindings", BINDINGS_SQL, 10),
        Projection::new("routes", ROUTES_SQL, 7),
        Projection::new("containers", CONTAINERS_SQL, 2),
        Projection::new("gaps", INTERFACE_GAPS_SQL.as_str(), 5),
        Projection::new("gap_references", INTERFACE_GAP_REFERENCES_SQL.as_str(), 15),
        Projection::new("owners", OWNERS_SQL, 4),
        Projection::new("names", INTERFACE_NAMES_SQL, 4),
        Projection::new("alternatives", ALTERNATIVES_SQL, 26),
        Projection::new("blockers", INTERFACE_BLOCKERS_SQL, 13),
        Projection::new("generated_names", GENERATED_NAMES_SQL, 9),
        Projection::new("placed-members", PLACED_MEMBERS_SQL, 2),
        Projection::new("inherent-impls", INHERENT_IMPLS_SQL, 10),
    ]
}

// Keep the component projections available to the reader-coverage and plan
// registries; production executes their single combined statement.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn interface_queries() -> [(&'static str, &'static str); 15] {
    interface_projections().map(|projection| (projection.label, projection.sql))
}

// ImplSourceGroups can select each member placed at an arbitrary module, when
// its canonical defining blob is supplied as the key. Its EXISTS on placements
// gives these exact member/module pairs. No source span or content OID enters
// the projection; the retained foreign-content witness versions those separately.
#[cfg(any(test, feature = "test-support"))]
pub(super) const PLACED_MEMBERS_SQL: &str = "SELECT m.rel_path,p.container_path
 FROM resolution_unit_summary_members m JOIN resolution_unit_summary_placements p
 ON p.summary_id=m.summary_id AND p.member_ordinal=m.member_ordinal
 WHERE m.summary_id=?1 ORDER BY 1,2";

// Impl headers remain interface facts even inside function bodies: Rust permits
// their methods to participate outside the lexical block. Select every published
// impl, without any position/owner-range filter. Resolve a local subject through
// the producer's declaration CodeUnit rather than hashing its source site.
#[cfg(any(test, feature = "test-support"))]
pub(super) const INHERENT_IMPLS_SQL: &str = "SELECT m.rel_path, i.subject_form,
 i.subject_unit_key,i.subject_module_path,i.subject_kind,i.subject_namespace,
 i.subject_name,i.subject_origin,u.exact_fqn,u.kind
 FROM rust_resolution_unit_summary_inherent_impls_surface i
 JOIN resolution_unit_summary_members m ON m.summary_id=i.summary_id
 AND m.member_ordinal=i.impl_member_ordinal
 LEFT JOIN resolution_unit_summary_members subject ON subject.summary_id=i.summary_id
 AND subject.member_ordinal=i.subject_member_ordinal
 LEFT JOIN resolution_rust_declaration_authorities a ON a.blob_id=subject.blob_id
 AND a.source_site=(SELECT dense_id FROM temp.surface_dense WHERE blob_id=subject.blob_id AND id_space=0 AND surface_ordinal=i.subject_site_surface_ordinal)
 LEFT JOIN source_declaration_units d ON d.blob_id=a.blob_id AND d.declaration_id=a.declaration
 LEFT JOIN code_units u ON u.blob_id=d.blob_id AND u.unit_key=d.unit_key
 WHERE i.summary_id=?1 ORDER BY 1,2,3,4,5,6,7,8,9,10";

// Both digests consume the same physical row streams in a single statement,
// using per-projection narrow Rust aggregates instead of a 26-column padded
// UNION ALL with two SQLite ordered-aggregate sorters (#14175).
const BLOCKER_INTERFACE_COLUMNS: [usize; 13] = [0, 1, 2, 3, 4, 5, 6, 8, 10, 11, 12, 13, 9];
const STREAM_LABELS: [&str; 15] = [
    "crate_name",
    "public_globs",
    "exports",
    "bindings",
    "routes",
    "containers",
    "gaps",
    "gap_references",
    "owners",
    "names",
    "alternatives",
    "blockers",
    "generated_names",
    "placed-members",
    "inherent-impls",
];

pub(crate) const PUBLICATION_DIGESTS_SQL: &str = concat!("SELECT rust_summary_publication_digests(
 (SELECT rust_digest_rows_1(crate_name)
  FROM main.rust_resolution_unit_summary_contexts WHERE summary_id=?1),
 (SELECT rust_digest_rows_4(module_path,target_unit_key,target_module_path,visibility)
  FROM main.rust_resolution_unit_summary_glob_reexport_routes
  WHERE summary_id=?1 AND visibility='public'),
 (SELECT rust_digest_exports(
    exports.module_path,exports.namespace,exports.name,exports.visibility,
    exports.restricted_module_path,exports.origin,identity.identity_digest,
    alias.identity_digest,exports.target_unit_key,exports.target_module_path,
    exports.target_name,exports.declaration_kind,exports.occurrences,exports.surface)
  FROM main.rust_resolution_unit_summary_exports_surface AS exports
  JOIN main.resolution_identities AS identity ON identity.id=exports.identity_id
  LEFT JOIN main.resolution_identities AS alias ON alias.id=exports.alias_identity_id
  WHERE exports.summary_id=?1),
 (SELECT rust_digest_distinct_10(
    bindings.module_path,bindings.name,bindings.namespace,bindings.visibility_kind,
    bindings.visibility_crate_root,bindings.visibility_module_path,bindings.target_unit_key,
    identity.identity_digest,bindings.target_module_path,bindings.target_name)
  FROM main.rust_resolution_unit_summary_effective_bindings AS bindings
  LEFT JOIN main.resolution_identities AS identity ON identity.id=bindings.target_identity_id
  WHERE bindings.summary_id=?1),
 (SELECT rust_digest_distinct_7(
    routes.module_path,routes.bound_name,routes.target_unit_key,routes.target_module_path,
    routes.target_name,routes.visibility,routes.restricted_module_path)
  FROM main.rust_resolution_unit_summary_reexport_routes AS routes
  WHERE routes.summary_id=?1),
 (SELECT rust_digest_rows_2(containers.module_path,containers.kind)
  FROM main.rust_resolution_unit_summary_container_attributes AS containers
  WHERE containers.summary_id=?1),
 (SELECT rust_digest_gaps(
    g.gap_kind,g.subject,
    CASE WHEN g.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility','conditional_binding')
         THEN g.detail END)
  FROM rust_resolution_unit_summary_gaps AS g
       INDEXED BY sqlite_autoindex_rust_resolution_unit_summary_gaps_1
  WHERE g.summary_id=?1),
 (SELECT rust_digest_gap_refs(
    gap_kind,subject,ref_role,ref_form,unit_key,module_path,kind,namespace,name,
    origin,macro_name,reason,replay_covered,decided,occurrences, ", interface_gap_reference_condition!(), ")
  FROM rust_resolution_unit_summary_gap_references WHERE summary_id=?1),
 (SELECT rust_digest_rows_4(o.module_path,o.kind,p.module_path,o.closed)
  FROM rust_resolution_unit_summary_binding_owners o
  LEFT JOIN rust_resolution_unit_summary_binding_owners p
    ON p.summary_id=o.summary_id AND p.owner_handle=o.parent_owner_handle
  WHERE o.summary_id=?1 AND o.kind='module'),
 (SELECT rust_digest_names(n.owner_handle,o.module_path,n.namespace,n.name,n.complete)
  FROM rust_resolution_unit_summary_binding_owners o
  CROSS JOIN rust_resolution_unit_summary_binding_names n
    ON n.summary_id=o.summary_id AND n.owner_handle=o.owner_handle
  WHERE o.summary_id=?1 AND o.kind='module'
    AND (EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_alternatives a
                INDEXED BY rust_summary_alternatives_owner
                WHERE a.summary_id=n.summary_id AND a.owner_handle=n.owner_handle
                  AND a.namespace=n.namespace AND a.name=n.name)
      OR EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_blockers b
                WHERE b.summary_id=n.summary_id AND b.owner_handle=n.owner_handle
                  AND b.namespace=n.namespace AND b.name=n.name))),
 (SELECT rust_digest_alternatives(
    o.module_path,o.kind,a.namespace,a.name,a.target_unit_key,a.target_module_path,
    a.target_name,a.target_container_path,a.origin,a.target_form,a.target_kind,
    a.target_namespace,a.target_origin,tm.rel_path,a.visibility,a.restricted_module_path,
    a.provider_form,a.provider_unit_key,a.provider_module_path,a.provider_kind,
    a.provider_namespace,a.provider_name,a.provider_origin,pm.rel_path,
    a.glob_visibility,a.glob_restricted_module_path,a.owner_handle)
  FROM rust_resolution_unit_summary_binding_owners o
  CROSS JOIN rust_resolution_unit_summary_binding_alternatives a
       INDEXED BY rust_summary_alternatives_owner
    ON o.summary_id=a.summary_id AND o.owner_handle=a.owner_handle
  LEFT JOIN resolution_unit_summary_members tm
    ON tm.summary_id=a.summary_id AND tm.member_ordinal=a.target_member_ordinal
  LEFT JOIN resolution_unit_summary_members pm
    ON pm.summary_id=a.summary_id AND pm.member_ordinal=a.provider_member_ordinal
  WHERE o.summary_id=?1 AND o.kind='module'),
 (SELECT rust_digest_blockers(
    o.module_path,b.namespace,b.name,b.reason,b.boundary,b.evidence_unit_key,
    b.evidence_module_path,m.rel_path,b.evidence_kind,b.evidence_form,b.evidence_reason,
    b.evidence_name,b.evidence_namespace,b.evidence_occurrences)
  FROM rust_resolution_unit_summary_binding_owners o
  CROSS JOIN rust_resolution_unit_summary_binding_blockers b
    ON b.summary_id=o.summary_id AND b.owner_handle=o.owner_handle
  LEFT JOIN resolution_unit_summary_members m
    ON m.summary_id=b.summary_id AND m.member_ordinal=b.evidence_member_ordinal
  WHERE o.summary_id=?1 AND o.kind='module'),
 (SELECT rust_digest_rows_9(
    module_path,namespace,name,visibility,restricted_module_path,module_item,
    exact_fqn,fqn_ambiguous,name_occurrences)
  FROM rust_resolution_unit_summary_generated_names WHERE summary_id=?1),
 (SELECT rust_digest_rows_2(m.rel_path,p.container_path)
  FROM resolution_unit_summary_members m
  JOIN resolution_unit_summary_placements p
    ON p.summary_id=m.summary_id AND p.member_ordinal=m.member_ordinal
  WHERE m.summary_id=?1),
 (SELECT rust_digest_rows_10(
    m.rel_path,i.subject_form,i.subject_unit_key,i.subject_module_path,i.subject_kind,
    i.subject_namespace,i.subject_name,i.subject_origin,u.exact_fqn,u.kind)
  FROM rust_resolution_unit_summary_inherent_impls_surface i
  JOIN resolution_unit_summary_members m
    ON m.summary_id=i.summary_id AND m.member_ordinal=i.impl_member_ordinal
  LEFT JOIN resolution_unit_summary_members subject
    ON subject.summary_id=i.summary_id AND subject.member_ordinal=i.subject_member_ordinal
  LEFT JOIN resolution_rust_declaration_authorities a
    ON a.blob_id=subject.blob_id AND a.source_site=(SELECT dense_id FROM temp.surface_dense WHERE blob_id=subject.blob_id AND id_space=0 AND surface_ordinal=i.subject_site_surface_ordinal)
  LEFT JOIN source_declaration_units d
    ON d.blob_id=a.blob_id AND d.declaration_id=a.declaration
  LEFT JOIN code_units u
    ON u.blob_id=d.blob_id AND u.unit_key=d.unit_key
  WHERE i.summary_id=?1),
 (SELECT rust_digest_traits(
    endpoints.member_ordinal,endpoints.relation_surface_ordinal,endpoints.owner_module_path,
    endpoints.endpoint_role,endpoints.endpoint_state,endpoints.target_unit_key,
    endpoints.target_module_path,identity.identity_digest,endpoints.unresolved_spelling,
    endpoints.unresolved_reason)
  FROM main.rust_resolution_unit_summary_trait_endpoints_surface AS endpoints
  LEFT JOIN main.resolution_identities AS identity ON identity.id=endpoints.target_identity_id
  WHERE endpoints.summary_id=?1)
)");

// CanonicalHasher framing byte constants (length-prefixed name + length-prefixed value).
const NULL_FRAME: &[u8] = b"\x00\x00\x00\x00\x00\x00\x00\x04null\x00\x00\x00\x00\x00\x00\x00\x00";
const ROW_END_FRAME: &[u8] = b"\x00\x00\x00\x00\x00\x00\x00\x03row\x00\x00\x00\x00\x00\x00\x00\x00";
const INT_PREFIX: &[u8] =
    b"\x00\x00\x00\x00\x00\x00\x00\x07integer\x00\x00\x00\x00\x00\x00\x00\x08";
const TEXT_PREFIX: &[u8] = b"\x00\x00\x00\x00\x00\x00\x00\x04text";
const BLOB_PREFIX: &[u8] = b"\x00\x00\x00\x00\x00\x00\x00\x04blob";

#[inline]
fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).expect("slice length fits u64");
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

#[inline]
fn update_field(hasher: &mut Sha256, name: &str, value: &[u8]) {
    update_len_prefixed(hasher, name.as_bytes());
    update_len_prefixed(hasher, value);
}

#[inline]
fn push_text_frame(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(TEXT_PREFIX);
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

#[inline]
fn push_int_frame(buf: &mut Vec<u8>, value: i64) {
    buf.extend_from_slice(INT_PREFIX);
    buf.extend_from_slice(&value.to_be_bytes());
}

#[inline]
fn push_arena_val(buf: &mut Vec<u8>, val: ArenaVal, arena: &[u8]) {
    match val {
        ArenaVal::Null => buf.extend_from_slice(NULL_FRAME),
        ArenaVal::Int(value) => push_int_frame(buf, value),
        ArenaVal::Text(offset, len) => {
            let start = offset as usize;
            let bytes = &arena[start..start + len as usize];
            push_text_frame(buf, bytes);
        }
        ArenaVal::Blob(offset, len) => {
            let start = offset as usize;
            let bytes = &arena[start..start + len as usize];
            buf.extend_from_slice(BLOB_PREFIX);
            buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            buf.extend_from_slice(bytes);
        }
    }
}

#[inline]
fn push_row<const N: usize>(buf: &mut Vec<u8>, row: &[ArenaVal; N], arena: &[u8]) {
    for &val in row {
        push_arena_val(buf, val, arena);
    }
    buf.extend_from_slice(ROW_END_FRAME);
}

#[inline]
fn push_value_ref_frame(buf: &mut Vec<u8>, value: ValueRef<'_>) {
    match value {
        ValueRef::Null => buf.extend_from_slice(NULL_FRAME),
        ValueRef::Integer(v) => push_int_frame(buf, v),
        ValueRef::Text(bytes) => push_text_frame(buf, bytes),
        ValueRef::Blob(bytes) => {
            buf.extend_from_slice(BLOB_PREFIX);
            buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            buf.extend_from_slice(bytes);
        }
        ValueRef::Real(_) => unreachable!("a Rust child row holds no real number"),
    }
}

#[inline]
fn is_interface_gap_kind(kind: &[u8]) -> bool {
    matches!(
        kind,
        b"open_export_inventory" | b"unknown_activation" | b"unresolved_visibility"
    )
}

#[derive(Default)]
struct FxHasher(u64);

impl FxHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;

    #[inline]
    fn write_word(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }

    #[inline]
    fn hash_bytes(bytes: &[u8]) -> u64 {
        let mut h = Self(0);
        h.write(bytes);
        h.0
    }
}

impl std::hash::Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let word = u64::from_ne_bytes(bytes[..8].try_into().expect("8 bytes"));
            self.write_word(word);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let word = u32::from_ne_bytes(bytes[..4].try_into().expect("4 bytes")) as u64;
            self.write_word(word);
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let word = u16::from_ne_bytes(bytes[..2].try_into().expect("2 bytes")) as u64;
            self.write_word(word);
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.write_word(b as u64);
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.write_word(i as u64);
    }

    #[inline]
    fn write_i64(&mut self, i: i64) {
        self.write_word(i as u64);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.write_word(i);
    }
}

type FxBuildHasher = BuildHasherDefault<FxHasher>;

#[inline]
fn hash_owner_ns_name(owner: i64, ns: &[u8], name: &[u8]) -> u64 {
    let mut h = FxHasher(0);
    h.write_i64(owner);
    h.write(ns);
    h.write_u8(0xff);
    h.write(name);
    h.0
}

#[derive(Clone, Copy)]
enum ArenaVal {
    Null,
    Int(i64),
    Text(u64, u32),
    Blob(u64, u32),
}

impl ArenaVal {
    #[inline]
    fn tag(self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Int(_) => 1,
            Self::Text(_, _) => 2,
            Self::Blob(_, _) => 3,
        }
    }

    #[inline]
    fn as_bytes(self, arena: &[u8]) -> &[u8] {
        match self {
            Self::Text(offset, len) | Self::Blob(offset, len) => {
                let start = offset as usize;
                &arena[start..start + len as usize]
            }
            Self::Null | Self::Int(_) => unreachable!("expected text or blob arena value"),
        }
    }
}

#[inline]
fn intern_bytes(arena: &mut Vec<u8>, bytes: &[u8]) -> (u64, u32) {
    let offset = u64::try_from(arena.len()).expect("projection arena fits u64");
    let len = u32::try_from(bytes.len()).expect("projection value fits u32");
    arena.extend_from_slice(bytes);
    (offset, len)
}

#[inline]
fn push_value_ref(arena: &mut Vec<u8>, value: ValueRef<'_>) -> ArenaVal {
    match value {
        ValueRef::Null => ArenaVal::Null,
        ValueRef::Integer(v) => ArenaVal::Int(v),
        ValueRef::Text(bytes) => {
            let (offset, len) = intern_bytes(arena, bytes);
            ArenaVal::Text(offset, len)
        }
        ValueRef::Blob(bytes) => {
            let (offset, len) = intern_bytes(arena, bytes);
            ArenaVal::Blob(offset, len)
        }
        ValueRef::Real(_) => unreachable!("a Rust child row holds no real number"),
    }
}

#[inline]
fn cmp_arena_val(a: ArenaVal, b: ArenaVal, arena: &[u8]) -> std::cmp::Ordering {
    match (a, b) {
        (ArenaVal::Null, ArenaVal::Null) => std::cmp::Ordering::Equal,
        (ArenaVal::Int(x), ArenaVal::Int(y)) => x.cmp(&y),
        (ArenaVal::Text(o1, l1), ArenaVal::Text(o2, l2))
        | (ArenaVal::Blob(o1, l1), ArenaVal::Blob(o2, l2)) => {
            let s1 = &arena[o1 as usize..o1 as usize + l1 as usize];
            let s2 = &arena[o2 as usize..o2 as usize + l2 as usize];
            s1.cmp(s2)
        }
        _ => a.tag().cmp(&b.tag()),
    }
}

#[inline]
fn eq_arena_val(a: ArenaVal, b: ArenaVal, arena: &[u8]) -> bool {
    cmp_arena_val(a, b, arena) == std::cmp::Ordering::Equal
}

#[inline]
fn cmp_row<const N: usize>(
    a: &[ArenaVal; N],
    b: &[ArenaVal; N],
    arena: &[u8],
) -> std::cmp::Ordering {
    for i in 0..N {
        let ord = cmp_arena_val(a[i], b[i], arena);
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    std::cmp::Ordering::Equal
}

#[inline]
fn eq_row<const N: usize>(a: &[ArenaVal; N], b: &[ArenaVal; N], arena: &[u8]) -> bool {
    for i in 0..N {
        if !eq_arena_val(a[i], b[i], arena) {
            return false;
        }
    }
    true
}

#[inline]
fn eq_ref_arena(v: ValueRef<'_>, a: ArenaVal, arena: &[u8]) -> bool {
    match (v, a) {
        (ValueRef::Null, ArenaVal::Null) => true,
        (ValueRef::Integer(x), ArenaVal::Int(y)) => x == y,
        (ValueRef::Text(s), ArenaVal::Text(o, l)) | (ValueRef::Blob(s), ArenaVal::Blob(o, l)) => {
            s == &arena[o as usize..o as usize + l as usize]
        }
        _ => false,
    }
}

#[inline]
fn hash_value_refs(values: &[ValueRef<'_>]) -> u64 {
    let mut hasher = FxHasher(0);
    for v in values {
        match v {
            ValueRef::Null => hasher.write_u8(0),
            ValueRef::Integer(x) => {
                hasher.write_u8(1);
                hasher.write_i64(*x);
            }
            ValueRef::Text(s) => {
                hasher.write_u8(2);
                hasher.write(s);
            }
            ValueRef::Blob(b) => {
                hasher.write_u8(3);
                hasher.write(b);
            }
            ValueRef::Real(_) => unreachable!("a Rust child row holds no real number"),
        }
    }
    hasher.finish()
}

struct TupleTable<const N: usize> {
    arena: Vec<u8>,
    rows: Vec<[ArenaVal; N]>,
}

impl<const N: usize> TupleTable<N> {
    fn new() -> Self {
        Self {
            arena: Vec::new(),
            rows: Vec::new(),
        }
    }

    fn push_ctx(&mut self, ctx: &rusqlite::functions::Context<'_>) {
        let row = std::array::from_fn(|i| push_value_ref(&mut self.arena, ctx.get_raw(i)));
        self.rows.push(row);
    }

    fn sort(&mut self) {
        let arena = &self.arena;
        self.rows.sort_unstable_by(|a, b| cmp_row(a, b, arena));
    }

    fn sort_and_dedup(&mut self) {
        self.sort();
        let arena = &self.arena;
        self.rows.dedup_by(|a, b| eq_row(a, b, arena));
    }
}

trait IntoTuplePayload {
    fn into_payload(self) -> StreamPayload;
}

impl IntoTuplePayload for TupleTable<1> {
    fn into_payload(self) -> StreamPayload {
        StreamPayload::Tuple1(self)
    }
}
impl IntoTuplePayload for TupleTable<2> {
    fn into_payload(self) -> StreamPayload {
        StreamPayload::Tuple2(self)
    }
}
impl IntoTuplePayload for TupleTable<4> {
    fn into_payload(self) -> StreamPayload {
        StreamPayload::Tuple4(self)
    }
}
impl IntoTuplePayload for TupleTable<7> {
    fn into_payload(self) -> StreamPayload {
        StreamPayload::Tuple7(self)
    }
}
impl IntoTuplePayload for TupleTable<9> {
    fn into_payload(self) -> StreamPayload {
        StreamPayload::Tuple9(self)
    }
}
impl IntoTuplePayload for TupleTable<10> {
    fn into_payload(self) -> StreamPayload {
        StreamPayload::Tuple10(self)
    }
}

enum StreamPayload {
    Tuple1(TupleTable<1>),
    Tuple2(TupleTable<2>),
    Tuple4(TupleTable<4>),
    Tuple7(TupleTable<7>),
    Tuple9(TupleTable<9>),
    Tuple10(TupleTable<10>),
    Exports(TupleTable<13>),
    Gaps(GapsPayload),
    GapsNeedSqliteExact,
    GapRefs(TupleTable<16>),
    Names(NamesState),
    Alternatives(AlternativesState),
    Blockers(BlockersState),
    Traits(Vec<[u8; 32]>),
}

// Staging table passed by `i64` handle from each per-projection aggregate to
// `rust_summary_publication_digests`. Keeping sorted row tables in Rust memory
// instead of serializing a crate's rows into a single SQLite BLOB bounds every
// intermediate SQLite value to 8 bytes (an integer handle or NULL) regardless
// of crate size, avoiding SQLITE_LIMIT_LENGTH failures (#14175) and avoiding a
// full-crate wire-framing copy.
//
// `digests()` enters a thread-local `StagingScope` whose `Drop` unconditionally
// frees every staged payload in pure Rust without executing any cleanup SQL,
// so failed, interrupted, or OOM-aborted queries cannot retain payloads on the
// connection. Direct SQL callers outside `digests()` fall back to the
// per-connection `SharedStaging`.
#[derive(Default)]
struct DigestStaging {
    next_slot: i64,
    slots: HashMap<i64, StreamPayload, FxBuildHasher>,
    // Held temporarily when `GapsNeedSqliteExact` defers final hashing to
    // `digests()` so SQLite's canonical `GAPS_SQL` supplies exact JSON bytes
    // while reusing all other 15 already-computed streams.
    deferred: Option<[Option<StreamPayload>; 16]>,
    // The owner the buffers are charged to. `digests()` supplies it; the
    // per-connection fallback for direct SQL callers has none.
    budget: Option<RetentionBudget>,
    // Bytes the aggregate buffers have grown by, and the required charges
    // that cover them. A publication holds every projection's rows until the
    // combiner hashes them, so the charges stay held until the scope ends,
    // after the combiner has freed the buffers.
    grown: usize,
    charged: usize,
    charges: Vec<AllocationCharge>,
}

/// Charges are taken in chunks so a step that grows a buffer by a few bytes
/// does not take a charge of its own.
const BUFFER_CHARGE_CHUNK: usize = 64 * 1024;

impl DigestStaging {
    fn insert(&mut self, payload: StreamPayload) -> i64 {
        self.next_slot = self.next_slot.wrapping_add(1);
        if self.next_slot == 0 {
            self.next_slot = 1;
        }
        let slot = self.next_slot;
        self.slots.insert(slot, payload);
        slot
    }

    fn take(&mut self, slot: i64) -> Option<StreamPayload> {
        self.slots.remove(&slot)
    }

    fn grow(&mut self, bytes: usize) {
        let Some(budget) = &self.budget else {
            return;
        };
        self.grown += bytes;
        if self.grown > self.charged {
            let charge =
                (self.grown - self.charged).div_ceil(BUFFER_CHARGE_CHUNK) * BUFFER_CHARGE_CHUNK;
            self.charges
                .push(AllocationCharge::acquire_required(budget, charge));
            self.charged += charge;
        }
    }
}

type SharedStaging = Arc<Mutex<DigestStaging>>;

thread_local! {
    static ACTIVE_STAGING: RefCell<Option<DigestStaging>> = const { RefCell::new(None) };
}

struct StagingScope {
    prev: Option<DigestStaging>,
}

impl StagingScope {
    fn enter(budget: &RetentionBudget) -> Self {
        let staging = DigestStaging {
            budget: Some(budget.clone()),
            ..DigestStaging::default()
        };
        let prev = ACTIVE_STAGING.with(|cell| cell.replace(Some(staging)));
        Self { prev }
    }
}

impl Drop for StagingScope {
    fn drop(&mut self) {
        let prev = self.prev.take();
        ACTIVE_STAGING.with(|cell| {
            // The charges are still held here, after the combiner freed the
            // buffers, so the owner's occupancy still includes them.
            #[cfg(test)]
            if let Some(staging) = cell.borrow().as_ref() {
                let occupied = staging
                    .budget
                    .as_ref()
                    .map_or(0, RetentionBudget::occupied_bytes);
                LAST_SCOPE_CHARGE.with(|last| last.set((staging.grown, staging.charged, occupied)));
            }
            drop(cell.replace(prev));
        });
    }
}

#[cfg(test)]
thread_local! {
    /// Bytes grown, bytes charged, and the owner's occupancy while the charges
    /// were held, for the last ended scope on this thread.
    static LAST_SCOPE_CHARGE: std::cell::Cell<(usize, usize, u64)> = const { std::cell::Cell::new((0, 0, 0)) };
}

/// Heap bytes an aggregate state holds, by capacity, so growth can be charged.
trait Footprint {
    fn footprint(&self) -> usize;
}

fn vec_bytes<T>(vec: &Vec<T>) -> usize {
    vec.capacity() * std::mem::size_of::<T>()
}

/// A hash table's whole backing: spare buckets and control bytes, not only
/// the entries its capacity admits.
fn map_bytes<K, V, S>(map: &HashMap<K, V, S>) -> usize {
    brokk_bifrost_core::hash::allocated_table_slot_bytes::<(K, V)>(map.capacity())
}

/// Run one aggregate step and charge what it added to the state's buffers.
fn charge_step<S: Footprint>(
    staging: &SharedStaging,
    state: &mut S,
    step: impl FnOnce(&mut S) -> rusqlite::Result<()>,
) -> rusqlite::Result<()> {
    let before = state.footprint();
    let result = step(state);
    note_growth(staging, before, state.footprint());
    result
}

/// Charge what a step added to an aggregate's buffers to the active scope.
fn note_growth(staging: &SharedStaging, before: usize, after: usize) {
    if after > before {
        with_staging(staging, |table| table.grow(after - before));
    }
}

fn decoded_detail_bytes(detail: &gap_jsonb::DecodedGapDetail) -> usize {
    vec_bytes(&detail.before_presence)
        + vec_bytes(&detail.targets)
        + detail
            .before_presence
            .iter()
            .map(|(_, evidence, payload, _)| evidence.capacity() + payload.capacity())
            .sum::<usize>()
        + detail
            .targets
            .iter()
            .map(|(evidence, payload, _)| evidence.capacity() + payload.capacity())
            .sum::<usize>()
}

impl<const N: usize> Footprint for TupleTable<N> {
    fn footprint(&self) -> usize {
        self.arena.capacity() + vec_bytes(&self.rows)
    }
}

impl Footprint for GapRefsState {
    fn footprint(&self) -> usize {
        self.table.footprint() + map_bytes(&self.seen) + self.seen_bucket_bytes
    }
}

impl Footprint for GapsState {
    fn footprint(&self) -> usize {
        self.arena.capacity()
            + vec_bytes(&self.rows)
            + vec_bytes(&self.raw_details)
            + vec_bytes(&self.decoded_details)
            + map_bytes(&self.detail_index)
            + self.detail_bucket_bytes
            + self.nested_bytes
            + self.evidence_cache.footprint()
    }
}

impl Footprint for NamesState {
    fn footprint(&self) -> usize {
        self.arena.capacity() + vec_bytes(&self.rows)
    }
}

impl Footprint for AlternativesState {
    fn footprint(&self) -> usize {
        self.table.footprint()
            + map_bytes(&self.explicit_key_index)
            + vec_bytes(&self.explicit_keys)
            + self.key_bucket_bytes
    }
}

impl Footprint for BlockersState {
    fn footprint(&self) -> usize {
        self.arena.capacity() + vec_bytes(&self.out_rows) + vec_bytes(&self.iface_rows)
    }
}

fn with_staging<R>(fallback: &SharedStaging, f: impl FnOnce(&mut DigestStaging) -> R) -> R {
    ACTIVE_STAGING.with(|cell| {
        let mut borrow = cell.borrow_mut();
        if let Some(staging) = borrow.as_mut() {
            f(staging)
        } else {
            drop(borrow);
            let mut guard = fallback
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            f(&mut guard)
        }
    })
}

fn stage_payload(staging: &SharedStaging, payload: StreamPayload) -> i64 {
    with_staging(staging, |table| table.insert(payload))
}

struct TupleStreamAgg<const N: usize, const DISTINCT: bool> {
    staging: SharedStaging,
}

impl<const N: usize, const DISTINCT: bool>
    rusqlite::functions::Aggregate<TupleTable<N>, Option<i64>> for TupleStreamAgg<N, DISTINCT>
where
    TupleTable<N>: IntoTuplePayload,
{
    fn init(&self, _: &mut rusqlite::functions::Context<'_>) -> rusqlite::Result<TupleTable<N>> {
        Ok(TupleTable::new())
    }

    fn step(
        &self,
        ctx: &mut rusqlite::functions::Context<'_>,
        state: &mut TupleTable<N>,
    ) -> rusqlite::Result<()> {
        charge_step(&self.staging, state, |state| {
            state.push_ctx(ctx);
            Ok(())
        })
    }

    fn finalize(
        &self,
        _: &mut rusqlite::functions::Context<'_>,
        state: Option<TupleTable<N>>,
    ) -> rusqlite::Result<Option<i64>> {
        let Some(mut table) = state else {
            return Ok(None);
        };
        if table.rows.is_empty() {
            return Ok(None);
        }
        if DISTINCT {
            table.sort_and_dedup();
        } else {
            table.sort();
        }
        Ok(Some(stage_payload(&self.staging, table.into_payload())))
    }
}

struct ExportsAgg {
    staging: SharedStaging,
}
impl rusqlite::functions::Aggregate<TupleTable<13>, Option<i64>> for ExportsAgg {
    fn init(&self, _: &mut rusqlite::functions::Context<'_>) -> rusqlite::Result<TupleTable<13>> {
        Ok(TupleTable::new())
    }

    fn step(
        &self,
        ctx: &mut rusqlite::functions::Context<'_>,
        state: &mut TupleTable<13>,
    ) -> rusqlite::Result<()> {
        charge_step(&self.staging, state, |state| {
            let ValueRef::Text(surface) = ctx.get_raw(13) else {
                panic!("export surface must be text")
            };
            // All surfaces are hashed. Adding a surface requires including it
            // in the tuple and moving the Rust derivation identity.
            match crate::analyzer::store::rust_crates::derivation::Surface::from_column(
                std::str::from_utf8(surface).expect("surface is UTF-8"),
            ) {
                crate::analyzer::store::rust_crates::derivation::Surface::Test => {}
            }
            state.push_ctx(ctx);
            Ok(())
        })
    }

    fn finalize(
        &self,
        _: &mut rusqlite::functions::Context<'_>,
        state: Option<TupleTable<13>>,
    ) -> rusqlite::Result<Option<i64>> {
        let Some(mut table) = state else {
            return Ok(None);
        };
        if table.rows.is_empty() {
            return Ok(None);
        }
        table.sort_and_dedup();
        Ok(Some(stage_payload(
            &self.staging,
            StreamPayload::Exports(table),
        )))
    }
}

struct GapRefsState {
    // The last column is interface eligibility, not part of the local row.
    table: TupleTable<16>,
    seen: HashMap<u64, Vec<usize>, FxBuildHasher>,
    // Heap bytes of the `seen` buckets, counted as their capacity grows.
    seen_bucket_bytes: usize,
}

struct GapRefsAgg {
    staging: SharedStaging,
}
impl rusqlite::functions::Aggregate<GapRefsState, Option<i64>> for GapRefsAgg {
    fn init(&self, _: &mut rusqlite::functions::Context<'_>) -> rusqlite::Result<GapRefsState> {
        Ok(GapRefsState {
            table: TupleTable::new(),
            seen: HashMap::with_hasher(FxBuildHasher::default()),
            seen_bucket_bytes: 0,
        })
    }

    fn step(
        &self,
        ctx: &mut rusqlite::functions::Context<'_>,
        state: &mut GapRefsState,
    ) -> rusqlite::Result<()> {
        charge_step(&self.staging, state, |state| {
            let refs: [ValueRef<'_>; 15] = std::array::from_fn(|i| ctx.get_raw(i));
            let h = hash_value_refs(&refs);
            let bucket = state.seen.entry(h).or_default();
            for &idx in bucket.iter() {
                let existing = &state.table.rows[idx];
                if (0..15).all(|i| eq_ref_arena(refs[i], existing[i], &state.table.arena)) {
                    if ctx.get_raw(15) == ValueRef::Integer(1) {
                        state.table.rows[idx][15] = ArenaVal::Int(1);
                    }
                    return Ok(());
                }
            }
            let idx = state.table.rows.len();
            let row =
                std::array::from_fn(|i| push_value_ref(&mut state.table.arena, ctx.get_raw(i)));
            state.table.rows.push(row);
            let slots = bucket.capacity();
            bucket.push(idx);
            state.seen_bucket_bytes += (bucket.capacity() - slots) * std::mem::size_of::<usize>();
            Ok(())
        })
    }

    fn finalize(
        &self,
        _: &mut rusqlite::functions::Context<'_>,
        state: Option<GapRefsState>,
    ) -> rusqlite::Result<Option<i64>> {
        let Some(mut state) = state else {
            return Ok(None);
        };
        if state.table.rows.is_empty() {
            return Ok(None);
        }
        state.table.sort();
        Ok(Some(stage_payload(
            &self.staging,
            StreamPayload::GapRefs(state.table),
        )))
    }
}

// Fast-path SQLite JSONB decoder for GAPS_SQL evidence extraction.
// Handles only the provably byte-exact scalar subset (NULL, TRUE, FALSE,
// i64 INT, and NUL-free RFC-8259 TEXT/TEXTJ/TEXTRAW) for object/array
// evidence structures. Any nested ARRAY/OBJECT in a projected field, any
// FLOAT/FLOAT5/INT5/TEXT5, any >i64 INT, any NUL/lone-surrogate string, or
// non-array evidence/targets immediately returns `Err(NeedsSqliteExact)` so
// `digests()` executes SQLite's canonical `GAPS_SQL` directly and preserves
// SQLite's exact JSON text bytes (e.g. `1e0`, unrounded floats, large ints).
mod gap_jsonb {
    use super::*;

    const NULL: u8 = 0;
    const TRUE: u8 = 1;
    const FALSE: u8 = 2;
    const INT: u8 = 3;
    const TEXT: u8 = 7;
    const TEXTJ: u8 = 8;
    const TEXTRAW: u8 = 10;
    const ARRAY: u8 = 11;
    const OBJECT: u8 = 12;

    #[derive(Clone, Copy, Debug)]
    pub(super) struct NeedsSqliteExact;

    #[derive(Clone, Debug)]
    enum SqlVal<'a> {
        Null,
        Int(i64),
        Text(Cow<'a, str>),
    }

    impl SqlVal<'_> {
        fn eq_zero(&self) -> SqlVal<'static> {
            match self {
                Self::Null => SqlVal::Null,
                Self::Int(0) => SqlVal::Int(1),
                _ => SqlVal::Int(0),
            }
        }

        fn is_null_flag(&self) -> SqlVal<'static> {
            match self {
                Self::Null => SqlVal::Int(1),
                _ => SqlVal::Int(0),
            }
        }

        fn as_str(&self) -> Option<&str> {
            match self {
                Self::Text(s) => Some(s.as_ref()),
                _ => None,
            }
        }
    }

    #[inline]
    fn read_elem(data: &[u8], pos: usize) -> (u8, usize, usize) {
        let h = data[pos];
        let ty = h & 0x0f;
        let sz = h >> 4;
        let (hdr, len) = match sz {
            0..=11 => (1, sz as usize),
            12 => (2, data[pos + 1] as usize),
            13 => (
                3,
                u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize,
            ),
            14 => (
                5,
                u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]])
                    as usize,
            ),
            _ => (
                9,
                u64::from_be_bytes([
                    data[pos + 1],
                    data[pos + 2],
                    data[pos + 3],
                    data[pos + 4],
                    data[pos + 5],
                    data[pos + 6],
                    data[pos + 7],
                    data[pos + 8],
                ]) as usize,
            ),
        };
        let start = pos + hdr;
        (ty, start, start + len)
    }

    fn decode_text<'a>(
        ty: u8,
        payload: &'a [u8],
    ) -> std::result::Result<Cow<'a, str>, NeedsSqliteExact> {
        let raw = std::str::from_utf8(payload).map_err(|_| NeedsSqliteExact)?;
        match ty {
            TEXT | TEXTRAW => {
                if raw.as_bytes().contains(&0) {
                    return Err(NeedsSqliteExact);
                }
                Ok(Cow::Borrowed(raw))
            }
            TEXTJ => {
                let mut quoted = String::with_capacity(raw.len() + 2);
                quoted.push('"');
                quoted.push_str(raw);
                quoted.push('"');
                let decoded =
                    serde_json::from_str::<String>(&quoted).map_err(|_| NeedsSqliteExact)?;
                if decoded.as_bytes().contains(&0) {
                    return Err(NeedsSqliteExact);
                }
                Ok(Cow::Owned(decoded))
            }
            _ => Err(NeedsSqliteExact),
        }
    }

    fn write_json_string(out: &mut String, s: &str) {
        out.push('"');
        let bytes = s.as_bytes();
        let mut last = 0;
        for (i, &b) in bytes.iter().enumerate() {
            let esc = match b {
                b'"' => Some("\\\""),
                b'\\' => Some("\\\\"),
                0x08 => Some("\\b"),
                0x0C => Some("\\f"),
                b'\n' => Some("\\n"),
                b'\r' => Some("\\r"),
                b'\t' => Some("\\t"),
                0x00..=0x1F => None,
                _ => continue,
            };
            out.push_str(&s[last..i]);
            if let Some(esc) = esc {
                out.push_str(esc);
            } else {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{b:04x}");
            }
            last = i + 1;
        }
        out.push_str(&s[last..]);
        out.push('"');
    }

    fn elem_to_sql_val<'a>(
        data: &'a [u8],
        pos: usize,
    ) -> std::result::Result<SqlVal<'a>, NeedsSqliteExact> {
        let (ty, start, end) = read_elem(data, pos);
        let payload = &data[start..end];
        match ty {
            NULL => Ok(SqlVal::Null),
            TRUE => Ok(SqlVal::Int(1)),
            FALSE => Ok(SqlVal::Int(0)),
            INT => {
                let s = std::str::from_utf8(payload).map_err(|_| NeedsSqliteExact)?;
                let n = s.parse::<i64>().map_err(|_| NeedsSqliteExact)?;
                Ok(SqlVal::Int(n))
            }
            TEXT | TEXTJ | TEXTRAW => decode_text(ty, payload).map(SqlVal::Text),
            // Any FLOAT/FLOAT5/INT5/TEXT5/ARRAY/OBJECT delegates to SQLite's
            // canonical GAPS_SQL so exact JSON bytes and numeric formatting are
            // preserved without f64 rounding or reserialization drift.
            _ => Err(NeedsSqliteExact),
        }
    }

    fn write_json_array(vals: &[SqlVal<'_>]) -> String {
        let mut out = String::with_capacity(vals.len() * 16 + 2);
        out.push('[');
        for (i, v) in vals.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            match v {
                SqlVal::Null => out.push_str("null"),
                SqlVal::Int(n) => {
                    use std::fmt::Write as _;
                    let _ = write!(out, "{n}");
                }
                SqlVal::Text(s) => write_json_string(&mut out, s),
            }
        }
        out.push(']');
        out
    }

    fn format_inventory_or_macro(fields: &[Option<SqlVal<'_>>; 11]) -> String {
        let vals: [SqlVal<'_>; 11] = std::array::from_fn(|i| match &fields[i] {
            Some(v) => v.clone(),
            None => SqlVal::Null,
        });
        write_json_array(&vals)
    }

    #[derive(Default)]
    pub(super) struct DecodedGapDetail {
        /// Deduplicated, sorted (tag_id, evidence, payload, module_scope).
        /// module_scope is interface metadata; the local output omits it.
        /// tag_id is:
        /// 0 = "conditional-damaged", 1 = "conditional-public",
        /// 2 = "conditional-restricted", 3 = "evidence",
        /// 4 = "inventory-payload", 5 = "macro-payload"
        pub before_presence: Vec<(u8, String, String, bool)>,
        /// Deduplicated, sorted (evidence, payload, module_scope) for tag = "target"
        /// (emitted only when gap_kind == "open_export_inventory").
        pub targets: Vec<(String, String, bool)>,
    }

    #[derive(Clone)]
    struct DecodedEvidence {
        k: String,
        module_scope: bool,
        macro_payload: Option<String>,
        inventory_payload: Option<String>,
        targets: Vec<String>,
    }

    fn decode_inventory_object<'a>(
        data: &'a [u8],
        start: usize,
        end: usize,
    ) -> std::result::Result<String, NeedsSqliteExact> {
        let mut fields: [Option<SqlVal<'a>>; 11] = std::array::from_fn(|_| None);
        let mut cur = start;
        while cur < end {
            let (kty, ks, ke) = read_elem(data, cur);
            let (_, _, ve) = read_elem(data, ke);
            let key = decode_text(kty, &data[ks..ke])?;
            let slot = match key.as_ref() {
                "subject_level" => Some(0),
                "reason" => Some(1),
                "macro" => Some(2),
                "replay_covered" => Some(3),
                "decided" => Some(4),
                "kind" => Some(5),
                "module_path" => Some(6),
                "name" => Some(7),
                "namespace" => Some(8),
                "origin" => Some(9),
                "unit_key" => Some(10),
                _ => None,
            };
            if let Some(idx) = slot
                && fields[idx].is_none()
            {
                fields[idx] = Some(elem_to_sql_val(data, ke)?);
            }
            cur = ve;
        }
        Ok(format_inventory_or_macro(&fields))
    }

    fn decode_target_elem(
        data: &[u8],
        pos: usize,
    ) -> std::result::Result<String, NeedsSqliteExact> {
        let (ty, start, end) = read_elem(data, pos);
        if ty != OBJECT {
            return Err(NeedsSqliteExact);
        }
        let mut t_crate = None;
        let mut t_module = None;
        let mut t_name = None;
        let mut binding_seen = false;
        let mut b_binding_origin = None;
        let mut b_origin = None;
        let mut b_visibility = None;
        let mut b_restriction = None;
        let mut cur = start;
        while cur < end {
            let (kty, ks, ke) = read_elem(data, cur);
            let (vty, vs, ve) = read_elem(data, ke);
            let key = decode_text(kty, &data[ks..ke])?;
            match key.as_ref() {
                "crate" if t_crate.is_none() => t_crate = Some(elem_to_sql_val(data, ke)?),
                "module" if t_module.is_none() => t_module = Some(elem_to_sql_val(data, ke)?),
                "name" if t_name.is_none() => t_name = Some(elem_to_sql_val(data, ke)?),
                "binding" if !binding_seen => {
                    binding_seen = true;
                    if vty == OBJECT {
                        let mut bcur = vs;
                        while bcur < ve {
                            let (bkty, bks, bke) = read_elem(data, bcur);
                            let (_, _, bve) = read_elem(data, bke);
                            let bkey = decode_text(bkty, &data[bks..bke])?;
                            match bkey.as_ref() {
                                "binding_origin" if b_binding_origin.is_none() => {
                                    b_binding_origin = Some(elem_to_sql_val(data, bke)?);
                                }
                                "origin" if b_origin.is_none() => {
                                    b_origin = Some(elem_to_sql_val(data, bke)?);
                                }
                                "visibility" if b_visibility.is_none() => {
                                    b_visibility = Some(elem_to_sql_val(data, bke)?);
                                }
                                "restriction" if b_restriction.is_none() => {
                                    b_restriction = Some(elem_to_sql_val(data, bke)?);
                                }
                                _ => {}
                            }
                            bcur = bve;
                        }
                    } else if vty != NULL {
                        return Err(NeedsSqliteExact);
                    }
                }
                _ => {}
            }
            cur = ve;
        }
        let origin = match b_binding_origin {
            Some(SqlVal::Null) | None => b_origin.unwrap_or(SqlVal::Null),
            Some(v) => v,
        };
        Ok(write_json_array(&[
            t_crate.unwrap_or(SqlVal::Null),
            t_module.unwrap_or(SqlVal::Null),
            t_name.unwrap_or(SqlVal::Null),
            origin,
            b_visibility.unwrap_or(SqlVal::Null),
            b_restriction.unwrap_or(SqlVal::Null),
        ]))
    }

    fn decode_evidence_jsonb(
        data: &[u8],
        pos: usize,
    ) -> std::result::Result<DecodedEvidence, NeedsSqliteExact> {
        let (ty, start, end) = read_elem(data, pos);
        if ty != OBJECT {
            return Err(NeedsSqliteExact);
        }
        let mut subject_level = None;
        let mut reason = None;
        let mut namespace = None;
        let mut member_blob = None;
        let mut binder_scope = None;
        let mut boundary = None;
        let mut macro_name = None;
        let mut replay_covered = None;
        let mut decided = None;
        let mut kind = None;
        let mut module_path = None;
        let mut name = None;
        let mut origin = None;
        let mut unit_key = None;
        let mut inventory_payload = None;
        let mut inventory_seen = false;
        let mut targets_span: Option<(u8, usize, usize)> = None;

        let mut cur = start;
        while cur < end {
            let (kty, ks, ke) = read_elem(data, cur);
            let (vty, vs, ve) = read_elem(data, ke);
            let key = decode_text(kty, &data[ks..ke])?;
            match key.as_ref() {
                "subject_level" if subject_level.is_none() => {
                    subject_level = Some(elem_to_sql_val(data, ke)?);
                }
                "reason" if reason.is_none() => reason = Some(elem_to_sql_val(data, ke)?),
                "namespace" if namespace.is_none() => {
                    namespace = Some(elem_to_sql_val(data, ke)?);
                }
                "member_blob" if member_blob.is_none() => {
                    member_blob = Some(elem_to_sql_val(data, ke)?);
                }
                "binder_scope" if binder_scope.is_none() => {
                    binder_scope = Some(elem_to_sql_val(data, ke)?);
                }
                "boundary" if boundary.is_none() => boundary = Some(elem_to_sql_val(data, ke)?),
                "macro" if macro_name.is_none() => macro_name = Some(elem_to_sql_val(data, ke)?),
                "replay_covered" if replay_covered.is_none() => {
                    replay_covered = Some(elem_to_sql_val(data, ke)?);
                }
                "decided" if decided.is_none() => decided = Some(elem_to_sql_val(data, ke)?),
                "kind" if kind.is_none() => kind = Some(elem_to_sql_val(data, ke)?),
                "module_path" if module_path.is_none() => {
                    module_path = Some(elem_to_sql_val(data, ke)?);
                }
                "name" if name.is_none() => name = Some(elem_to_sql_val(data, ke)?),
                "origin" if origin.is_none() => origin = Some(elem_to_sql_val(data, ke)?),
                "unit_key" if unit_key.is_none() => unit_key = Some(elem_to_sql_val(data, ke)?),
                "inventory" if !inventory_seen => {
                    inventory_seen = true;
                    if vty == OBJECT {
                        inventory_payload = Some(decode_inventory_object(data, vs, ve)?);
                    }
                }
                "targets" if targets_span.is_none() => {
                    targets_span = Some((vty, vs, ve));
                }
                _ => {}
            }
            cur = ve;
        }

        let mb = member_blob.unwrap_or(SqlVal::Null);
        let bs = binder_scope.unwrap_or(SqlVal::Null);
        let bnd = match boundary {
            Some(SqlVal::Null) | None => SqlVal::Text(Cow::Borrowed("workspace_local")),
            Some(v) => v,
        };
        let k = write_json_array(&[
            subject_level.clone().unwrap_or(SqlVal::Null),
            reason.clone().unwrap_or(SqlVal::Null),
            namespace.clone().unwrap_or(SqlVal::Null),
            mb.eq_zero(),
            bs.eq_zero(),
            bs.is_null_flag(),
            bnd,
        ]);

        let reason_str = reason.as_ref().and_then(SqlVal::as_str);
        let macro_payload = if reason_str == Some("UnsupportedMacroGeneratedModule") {
            Some(format_inventory_or_macro(&[
                subject_level,
                reason.clone(),
                macro_name,
                replay_covered,
                decided,
                kind,
                module_path,
                name,
                namespace,
                origin,
                unit_key,
            ]))
        } else {
            None
        };

        let mut targets = Vec::new();
        if matches!(
            reason_str,
            Some("InconsistentPrecedence" | "UnsupportedGlobConflictVisibility")
        ) && let Some((tty, ts, te)) = targets_span
        {
            if tty != ARRAY {
                return Err(NeedsSqliteExact);
            }
            let mut tcur = ts;
            while tcur < te {
                let (_, _, next) = read_elem(data, tcur);
                targets.push(decode_target_elem(data, tcur)?);
                tcur = next;
            }
        }

        Ok(DecodedEvidence {
            module_scope: matches!(bs, SqlVal::Null)
                || (matches!(mb, SqlVal::Int(0)) && matches!(bs, SqlVal::Int(0))),
            k,
            macro_payload,
            inventory_payload,
            targets,
        })
    }

    pub(super) struct EvidenceCache {
        index: HashMap<u64, Vec<(Vec<u8>, DecodedEvidence)>, FxBuildHasher>,
        // Heap bytes of each retained raw fragment and decoded value.
        retained_bytes: usize,
    }

    impl EvidenceCache {
        pub(super) fn new() -> Self {
            Self {
                index: HashMap::with_hasher(FxBuildHasher::default()),
                retained_bytes: 0,
            }
        }

        /// Heap bytes the cache holds, so a gap aggregate can charge them.
        pub(super) fn footprint(&self) -> usize {
            super::map_bytes(&self.index) + self.retained_bytes
        }

        fn decode_or_get(
            &mut self,
            data: &[u8],
            pos: usize,
            end: usize,
        ) -> std::result::Result<DecodedEvidence, NeedsSqliteExact> {
            let slice = &data[pos..end];
            let h = FxHasher::hash_bytes(slice);
            if let Some(bucket) = self.index.get(&h) {
                for (raw, decoded) in bucket {
                    if raw.as_slice() == slice {
                        return Ok(decoded.clone());
                    }
                }
            }
            let decoded = decode_evidence_jsonb(data, pos)?;
            let raw = slice.to_vec();
            self.retained_bytes += raw.capacity()
                + decoded.k.capacity()
                + decoded.macro_payload.as_ref().map_or(0, String::capacity)
                + decoded
                    .inventory_payload
                    .as_ref()
                    .map_or(0, String::capacity)
                + decoded.targets.capacity() * std::mem::size_of::<String>()
                + decoded.targets.iter().map(String::capacity).sum::<usize>();
            // A bucket allocates more slots than it fills, so charge what its
            // capacity grew by, not the one entry pushed.
            let bucket = self.index.entry(h).or_default();
            let before = bucket.capacity();
            bucket.push((raw, decoded.clone()));
            self.retained_bytes +=
                (bucket.capacity() - before) * std::mem::size_of::<(Vec<u8>, DecodedEvidence)>();
            Ok(decoded)
        }
    }

    fn push_decoded(out: &mut DecodedGapDetail, ev: DecodedEvidence) {
        out.before_presence
            .push((3, ev.k.clone(), String::new(), ev.module_scope));
        if let Some(inv) = ev.inventory_payload {
            out.before_presence
                .push((4, ev.k.clone(), inv, ev.module_scope));
        }
        if let Some(mac) = ev.macro_payload {
            out.before_presence
                .push((5, ev.k.clone(), mac, ev.module_scope));
        }
        for target in ev.targets {
            out.targets.push((ev.k.clone(), target, ev.module_scope));
        }
    }

    fn is_valid_restricted_domain_for_subject(domain: &str, subject: &[u8]) -> bool {
        let valid_syntax = domain == "crate"
            || (domain.len() > 7
                && domain.starts_with("crate::")
                && !domain.ends_with("::")
                && !domain.contains("::::"));
        if !valid_syntax {
            return false;
        }
        let d = domain.as_bytes();
        if let Some(module_path) = subject.strip_prefix(b"module:") {
            module_path == d
                || (module_path.len() > d.len() + 2
                    && module_path.starts_with(d)
                    && &module_path[d.len()..d.len() + 2] == b"::")
        } else {
            subject.len() > d.len() + 2
                && subject.starts_with(d)
                && &subject[d.len()..d.len() + 2] == b"::"
        }
    }

    pub(super) fn decode_conditional_detail_jsonb(
        subject: &[u8],
        data: &[u8],
    ) -> std::result::Result<DecodedGapDetail, NeedsSqliteExact> {
        if data.is_empty() {
            return Err(NeedsSqliteExact);
        }
        let (ty, start, end) = read_elem(data, 0);
        if ty != OBJECT {
            return Err(NeedsSqliteExact);
        }
        let mut evidence_span: Option<(usize, usize)> = None;
        let mut evidence_count: Option<i64> = None;
        let mut cur = start;
        while cur < end {
            let (kty, ks, ke) = read_elem(data, cur);
            let (vty, vs, ve) = read_elem(data, ke);
            let key = decode_text(kty, &data[ks..ke])?;
            match key.as_ref() {
                "evidence" => {
                    if evidence_span.is_some() || vty != ARRAY {
                        return Err(NeedsSqliteExact);
                    }
                    evidence_span = Some((vs, ve));
                }
                "evidence_count" => {
                    if evidence_count.is_some() || vty != INT {
                        return Err(NeedsSqliteExact);
                    }
                    let s = std::str::from_utf8(&data[vs..ve]).map_err(|_| NeedsSqliteExact)?;
                    let n = s.parse::<i64>().map_err(|_| NeedsSqliteExact)?;
                    if n <= 0 {
                        return Err(NeedsSqliteExact);
                    }
                    evidence_count = Some(n);
                }
                _ => {}
            }
            cur = ve;
        }
        let (Some((vs, ve)), Some(expected_count)) = (evidence_span, evidence_count) else {
            return Err(NeedsSqliteExact);
        };
        let mut out = DecodedGapDetail::default();
        let mut actual_count: i64 = 0;
        let mut ecur = vs;
        while ecur < ve {
            let (ety, estart, eend) = read_elem(data, ecur);
            if ety != OBJECT {
                return Err(NeedsSqliteExact);
            }
            actual_count += 1;
            let mut subject_level = None;
            let mut reason = None;
            let mut namespace = None;
            let mut access_domain = None;
            let mut access_domain_type: Option<&'static str> = None;
            let mut cfg_condition = None;
            let mut origin_unit_key = None;
            let mut origin_module = None;
            let mut rel_path = None;
            let mut member_blob_int: Option<bool> = None;
            let mut declaration_id_int: Option<bool> = None;
            let mut import_ordinal_int: Option<bool> = None;
            let mut icur = estart;
            while icur < eend {
                let (kty, ks, ke) = read_elem(data, icur);
                let (vty, _, ive) = read_elem(data, ke);
                let key = decode_text(kty, &data[ks..ke])?;
                match key.as_ref() {
                    "subject_level" if subject_level.is_none() => {
                        subject_level = Some(elem_to_sql_val(data, ke)?);
                    }
                    "reason" if reason.is_none() => reason = Some(elem_to_sql_val(data, ke)?),
                    "namespace" if namespace.is_none() => {
                        namespace = Some(elem_to_sql_val(data, ke)?);
                    }
                    "access_domain" if access_domain.is_none() => {
                        access_domain = Some(elem_to_sql_val(data, ke)?);
                        access_domain_type = Some(match vty {
                            NULL => "null",
                            TRUE => "true",
                            FALSE => "false",
                            INT => "integer",
                            TEXT | TEXTJ | TEXTRAW => "text",
                            _ => return Err(NeedsSqliteExact),
                        });
                    }
                    "cfg_condition" if cfg_condition.is_none() => {
                        cfg_condition = Some(elem_to_sql_val(data, ke)?);
                    }
                    "origin_unit_key" if origin_unit_key.is_none() => {
                        origin_unit_key = Some(elem_to_sql_val(data, ke)?);
                    }
                    "origin_module" if origin_module.is_none() => {
                        origin_module = Some(elem_to_sql_val(data, ke)?);
                    }
                    "rel_path" if rel_path.is_none() => {
                        rel_path = Some(elem_to_sql_val(data, ke)?);
                    }
                    "member_blob" if member_blob_int.is_none() => {
                        let val = elem_to_sql_val(data, ke)?;
                        member_blob_int = Some(vty == INT && matches!(val, SqlVal::Int(_)));
                    }
                    "declaration_id" if declaration_id_int.is_none() => {
                        let val = elem_to_sql_val(data, ke)?;
                        declaration_id_int = Some(vty == INT && matches!(val, SqlVal::Int(_)));
                    }
                    "import_ordinal" if import_ordinal_int.is_none() => {
                        let val = elem_to_sql_val(data, ke)?;
                        import_ordinal_int = Some(vty == INT && matches!(val, SqlVal::Int(_)));
                    }
                    "shadowed" => return Err(NeedsSqliteExact),
                    _ => {}
                }
                icur = ive;
            }
            let is_restricted = matches!(
                &access_domain,
                Some(SqlVal::Text(s)) if is_valid_restricted_domain_for_subject(s.as_ref(), subject)
            );
            let coords_valid = if subject.starts_with(b"module:") {
                true
            } else if origin_unit_key.is_none() {
                member_blob_int == Some(true)
                    && (declaration_id_int == Some(true) || import_ordinal_int == Some(true))
            } else if matches!(&origin_unit_key, Some(SqlVal::Text(s)) if s.chars().count() == 64) {
                member_blob_int.is_none()
                    && declaration_id_int.is_none()
                    && import_ordinal_int.is_none()
            } else {
                false
            };
            let tag_id = if is_restricted { 2 } else { 1 };
            let ev_json = write_json_array(&[
                subject_level.unwrap_or(SqlVal::Null),
                reason.unwrap_or(SqlVal::Null),
                namespace.unwrap_or(SqlVal::Null),
                access_domain.unwrap_or(SqlVal::Null),
                access_domain_type.map_or(SqlVal::Null, |t| SqlVal::Text(Cow::Borrowed(t))),
                cfg_condition.unwrap_or(SqlVal::Null),
                origin_unit_key.unwrap_or(SqlVal::Null),
                origin_module.unwrap_or(SqlVal::Null),
                rel_path.unwrap_or(SqlVal::Null),
                SqlVal::Int(i64::from(coords_valid)),
            ]);
            out.before_presence
                .push((tag_id, ev_json, String::new(), true));
            ecur = eend;
        }
        if actual_count != expected_count {
            return Err(NeedsSqliteExact);
        }
        out.before_presence.sort_unstable();
        out.before_presence.dedup();
        Ok(out)
    }

    pub(super) fn decode_detail_jsonb(
        data: &[u8],
        cache: &mut EvidenceCache,
    ) -> std::result::Result<DecodedGapDetail, NeedsSqliteExact> {
        let mut out = DecodedGapDetail::default();
        if data.is_empty() {
            return Ok(out);
        }
        let (ty, start, end) = read_elem(data, 0);
        if ty != OBJECT {
            return Err(NeedsSqliteExact);
        }
        let mut cur = start;
        while cur < end {
            let (kty, ks, ke) = read_elem(data, cur);
            let (vty, vs, ve) = read_elem(data, ke);
            let key = decode_text(kty, &data[ks..ke])?;
            if key.as_ref() == "evidence" {
                if vty != ARRAY {
                    return Err(NeedsSqliteExact);
                }
                let mut ecur = vs;
                while ecur < ve {
                    let (_, _, next) = read_elem(data, ecur);
                    let ev = cache.decode_or_get(data, ecur, next)?;
                    push_decoded(&mut out, ev);
                    ecur = next;
                }
                break;
            }
            cur = ve;
        }
        out.before_presence.sort_unstable();
        out.before_presence.dedup();
        out.targets.sort_unstable();
        out.targets.dedup();
        Ok(out)
    }
}

struct GapRow {
    gap_kind: (u64, u32),
    subject: (u64, u32),
    detail_id: u32,
}

struct GapsPayload {
    arena: Vec<u8>,
    rows: Vec<GapRow>,
    decoded_details: Vec<gap_jsonb::DecodedGapDetail>,
}

struct RawGapDetail {
    is_conditional: bool,
    subject_span: Option<(u64, u32)>,
    bytes: Vec<u8>,
}

struct GapsState {
    needs_sqlite_exact: bool,
    arena: Vec<u8>,
    rows: Vec<GapRow>,
    raw_details: Vec<RawGapDetail>,
    decoded_details: Vec<gap_jsonb::DecodedGapDetail>,
    detail_index: HashMap<u64, Vec<u32>, FxBuildHasher>,
    // Heap bytes of the `detail_index` buckets, counted as their capacity grows.
    detail_bucket_bytes: usize,
    evidence_cache: gap_jsonb::EvidenceCache,
    // Heap bytes of each raw and decoded detail, counted when it is created.
    nested_bytes: usize,
}

struct GapsAgg {
    staging: SharedStaging,
}
impl rusqlite::functions::Aggregate<GapsState, Option<i64>> for GapsAgg {
    fn init(&self, _: &mut rusqlite::functions::Context<'_>) -> rusqlite::Result<GapsState> {
        Ok(GapsState {
            needs_sqlite_exact: false,
            arena: Vec::new(),
            rows: Vec::new(),
            raw_details: Vec::new(),
            nested_bytes: 0,
            decoded_details: Vec::new(),
            detail_index: HashMap::with_hasher(FxBuildHasher::default()),
            detail_bucket_bytes: 0,
            evidence_cache: gap_jsonb::EvidenceCache::new(),
        })
    }

    fn step(
        &self,
        ctx: &mut rusqlite::functions::Context<'_>,
        state: &mut GapsState,
    ) -> rusqlite::Result<()> {
        charge_step(&self.staging, state, |state| {
            if state.needs_sqlite_exact {
                return Ok(());
            }
            let ValueRef::Text(gap_kind) = ctx.get_raw(0) else {
                panic!("gap_kind must be text")
            };
            let ValueRef::Text(subject) = ctx.get_raw(1) else {
                panic!("gap subject must be text")
            };
            let is_conditional = gap_kind == b"conditional_binding";
            let gap_kind_span = intern_bytes(&mut state.arena, gap_kind);
            let subject_span = intern_bytes(&mut state.arena, subject);
            let detail_id = match ctx.get_raw(2) {
                ValueRef::Null => u32::MAX,
                ValueRef::Blob(bytes) => {
                    let h = if is_conditional {
                        FxHasher::hash_bytes(bytes) ^ FxHasher::hash_bytes(subject).rotate_left(17)
                    } else {
                        FxHasher::hash_bytes(bytes)
                    };
                    let mut found = None;
                    if let Some(bucket) = state.detail_index.get(&h) {
                        for &id in bucket {
                            let entry = &state.raw_details[id as usize];
                            let subject_matches = match entry.subject_span {
                                Some(span) => span_bytes(&state.arena, span) == subject,
                                None => true,
                            };
                            if entry.is_conditional == is_conditional
                                && subject_matches
                                && entry.bytes.as_slice() == bytes
                            {
                                found = Some(id);
                                break;
                            }
                        }
                    }
                    if let Some(id) = found {
                        id
                    } else {
                        let decoded = if is_conditional {
                            gap_jsonb::decode_conditional_detail_jsonb(subject, bytes)
                        } else {
                            gap_jsonb::decode_detail_jsonb(bytes, &mut state.evidence_cache)
                        };
                        match decoded {
                            Ok(decoded) => {
                                let id = u32::try_from(state.raw_details.len())
                                    .expect("detail count fits u32");
                                state.nested_bytes += bytes.len() + decoded_detail_bytes(&decoded);
                                state.raw_details.push(RawGapDetail {
                                    is_conditional,
                                    subject_span: is_conditional.then_some(subject_span),
                                    bytes: bytes.to_vec(),
                                });
                                state.decoded_details.push(decoded);
                                let bucket = state.detail_index.entry(h).or_default();
                                let slots = bucket.capacity();
                                bucket.push(id);
                                state.detail_bucket_bytes +=
                                    (bucket.capacity() - slots) * std::mem::size_of::<u32>();
                                id
                            }
                            Err(gap_jsonb::NeedsSqliteExact) => {
                                state.needs_sqlite_exact = true;
                                state.arena.clear();
                                state.rows.clear();
                                state.raw_details.clear();
                                state.decoded_details.clear();
                                state.detail_index.clear();
                                state.detail_bucket_bytes = 0;
                                state.evidence_cache = gap_jsonb::EvidenceCache::new();
                                return Ok(());
                            }
                        }
                    }
                }
                other => panic!("gap detail must be JSONB blob or null, got {other:?}"),
            };
            state.rows.push(GapRow {
                gap_kind: gap_kind_span,
                subject: subject_span,
                detail_id,
            });
            Ok(())
        })
    }

    fn finalize(
        &self,
        _: &mut rusqlite::functions::Context<'_>,
        state: Option<GapsState>,
    ) -> rusqlite::Result<Option<i64>> {
        let Some(mut state) = state else {
            return Ok(None);
        };
        if state.needs_sqlite_exact {
            return Ok(Some(stage_payload(
                &self.staging,
                StreamPayload::GapsNeedSqliteExact,
            )));
        }
        if state.rows.is_empty() {
            return Ok(None);
        }
        let arena = &state.arena;
        state.rows.sort_unstable_by(|a, b| {
            let ak = &arena[a.gap_kind.0 as usize..a.gap_kind.0 as usize + a.gap_kind.1 as usize];
            let bk = &arena[b.gap_kind.0 as usize..b.gap_kind.0 as usize + b.gap_kind.1 as usize];
            ak.cmp(bk).then_with(|| {
                let asub =
                    &arena[a.subject.0 as usize..a.subject.0 as usize + a.subject.1 as usize];
                let bsub =
                    &arena[b.subject.0 as usize..b.subject.0 as usize + b.subject.1 as usize];
                asub.cmp(bsub)
            })
        });
        Ok(Some(stage_payload(
            &self.staging,
            StreamPayload::Gaps(GapsPayload {
                arena: state.arena,
                rows: state.rows,
                decoded_details: state.decoded_details,
            }),
        )))
    }
}

struct NameEntry {
    owner_handle: i64,
    complete: i64,
    module_path: (u64, u32),
    ns: (u64, u32),
    name: (u64, u32),
}

struct NamesState {
    arena: Vec<u8>,
    rows: Vec<NameEntry>,
}

struct NamesAgg {
    staging: SharedStaging,
}
impl rusqlite::functions::Aggregate<NamesState, Option<i64>> for NamesAgg {
    fn init(&self, _: &mut rusqlite::functions::Context<'_>) -> rusqlite::Result<NamesState> {
        Ok(NamesState {
            arena: Vec::new(),
            rows: Vec::new(),
        })
    }

    fn step(
        &self,
        ctx: &mut rusqlite::functions::Context<'_>,
        state: &mut NamesState,
    ) -> rusqlite::Result<()> {
        charge_step(&self.staging, state, |state| {
            let ValueRef::Integer(owner_handle) = ctx.get_raw(0) else {
                panic!("owner_handle must be integer")
            };
            let ValueRef::Text(module_path) = ctx.get_raw(1) else {
                panic!("module_path must be text")
            };
            let ValueRef::Text(namespace) = ctx.get_raw(2) else {
                panic!("namespace must be text")
            };
            let ValueRef::Text(name) = ctx.get_raw(3) else {
                panic!("name must be text")
            };
            let ValueRef::Integer(complete) = ctx.get_raw(4) else {
                panic!("complete must be integer")
            };
            let module_path = intern_bytes(&mut state.arena, module_path);
            let ns = intern_bytes(&mut state.arena, namespace);
            let name = intern_bytes(&mut state.arena, name);
            state.rows.push(NameEntry {
                owner_handle,
                complete,
                module_path,
                ns,
                name,
            });
            Ok(())
        })
    }

    fn finalize(
        &self,
        _: &mut rusqlite::functions::Context<'_>,
        state: Option<NamesState>,
    ) -> rusqlite::Result<Option<i64>> {
        let Some(mut state) = state else {
            return Ok(None);
        };
        if state.rows.is_empty() {
            return Ok(None);
        }
        let arena = &state.arena;
        state.rows.sort_unstable_by(|a, b| {
            span_bytes(arena, a.module_path)
                .cmp(span_bytes(arena, b.module_path))
                .then_with(|| span_bytes(arena, a.ns).cmp(span_bytes(arena, b.ns)))
                .then_with(|| span_bytes(arena, a.name).cmp(span_bytes(arena, b.name)))
                .then_with(|| a.complete.cmp(&b.complete))
        });
        Ok(Some(stage_payload(
            &self.staging,
            StreamPayload::Names(state),
        )))
    }
}

struct AlternativesState {
    table: TupleTable<26>,
    // Deduplicates (owner_handle, ns_span, name_span) for explicit
    // (`declaration` / `named_import`) alternatives, referencing table.arena.
    explicit_key_index: HashMap<u64, Vec<usize>, FxBuildHasher>,
    // Heap bytes of the `explicit_key_index` buckets, counted as they grow.
    key_bucket_bytes: usize,
    explicit_keys: Vec<(i64, ArenaVal, ArenaVal)>,
}

impl AlternativesState {
    fn has_explicit_key(&self, owner_handle: i64, ns: &[u8], name: &[u8]) -> bool {
        let h = hash_owner_ns_name(owner_handle, ns, name);
        let Some(bucket) = self.explicit_key_index.get(&h) else {
            return false;
        };
        bucket.iter().any(|&idx| {
            let entry = self.explicit_keys[idx];
            entry.0 == owner_handle
                && entry.1.as_bytes(&self.table.arena) == ns
                && entry.2.as_bytes(&self.table.arena) == name
        })
    }
}

struct AlternativesAgg {
    staging: SharedStaging,
}
impl rusqlite::functions::Aggregate<AlternativesState, Option<i64>> for AlternativesAgg {
    fn init(
        &self,
        _: &mut rusqlite::functions::Context<'_>,
    ) -> rusqlite::Result<AlternativesState> {
        Ok(AlternativesState {
            table: TupleTable::new(),
            explicit_key_index: HashMap::with_hasher(FxBuildHasher::default()),
            key_bucket_bytes: 0,
            explicit_keys: Vec::new(),
        })
    }

    fn step(
        &self,
        ctx: &mut rusqlite::functions::Context<'_>,
        state: &mut AlternativesState,
    ) -> rusqlite::Result<()> {
        charge_step(&self.staging, state, |state| {
            state.table.push_ctx(ctx);
            let is_explicit = matches!(
                ctx.get_raw(8),
                ValueRef::Text(b"declaration" | b"named_import")
            );
            if !is_explicit {
                return Ok(());
            }
            let row = *state.table.rows.last().expect("row pushed");
            let ValueRef::Integer(owner_handle) = ctx.get_raw(26) else {
                panic!("alternative owner_handle must be integer")
            };
            let ns_bytes = row[2].as_bytes(&state.table.arena);
            let name_bytes = row[3].as_bytes(&state.table.arena);
            let h = hash_owner_ns_name(owner_handle, ns_bytes, name_bytes);
            let bucket = state.explicit_key_index.entry(h).or_default();
            let already = bucket.iter().any(|&idx| {
                let entry = state.explicit_keys[idx];
                entry.0 == owner_handle
                    && entry.1.as_bytes(&state.table.arena) == ns_bytes
                    && entry.2.as_bytes(&state.table.arena) == name_bytes
            });
            if !already {
                let idx = state.explicit_keys.len();
                state.explicit_keys.push((owner_handle, row[2], row[3]));
                let slots = bucket.capacity();
                bucket.push(idx);
                state.key_bucket_bytes +=
                    (bucket.capacity() - slots) * std::mem::size_of::<usize>();
            }
            Ok(())
        })
    }

    fn finalize(
        &self,
        _: &mut rusqlite::functions::Context<'_>,
        state: Option<AlternativesState>,
    ) -> rusqlite::Result<Option<i64>> {
        let Some(mut state) = state else {
            return Ok(None);
        };
        if state.table.rows.is_empty() {
            return Ok(None);
        }
        state.table.sort();
        Ok(Some(stage_payload(
            &self.staging,
            StreamPayload::Alternatives(state),
        )))
    }
}

struct BlockersState {
    arena: Vec<u8>,
    out_rows: Vec<[ArenaVal; 10]>,
    iface_rows: Vec<[ArenaVal; 13]>,
}

struct BlockersAgg {
    staging: SharedStaging,
}
impl rusqlite::functions::Aggregate<BlockersState, Option<i64>> for BlockersAgg {
    fn init(&self, _: &mut rusqlite::functions::Context<'_>) -> rusqlite::Result<BlockersState> {
        Ok(BlockersState {
            arena: Vec::new(),
            out_rows: Vec::new(),
            iface_rows: Vec::new(),
        })
    }

    fn step(
        &self,
        ctx: &mut rusqlite::functions::Context<'_>,
        state: &mut BlockersState,
    ) -> rusqlite::Result<()> {
        charge_step(&self.staging, state, |state| {
            let is_iface = matches!(ctx.get_raw(2), ValueRef::Text(b""));
            if is_iface {
                let all: [ArenaVal; 14] =
                    std::array::from_fn(|i| push_value_ref(&mut state.arena, ctx.get_raw(i)));
                state.out_rows.push(std::array::from_fn(|i| all[i]));
                state
                    .iface_rows
                    .push(std::array::from_fn(|i| all[BLOCKER_INTERFACE_COLUMNS[i]]));
            } else {
                let out_row: [ArenaVal; 10] =
                    std::array::from_fn(|i| push_value_ref(&mut state.arena, ctx.get_raw(i)));
                state.out_rows.push(out_row);
            }
            Ok(())
        })
    }

    fn finalize(
        &self,
        _: &mut rusqlite::functions::Context<'_>,
        state: Option<BlockersState>,
    ) -> rusqlite::Result<Option<i64>> {
        let Some(mut state) = state else {
            return Ok(None);
        };
        if state.out_rows.is_empty() && state.iface_rows.is_empty() {
            return Ok(None);
        }
        let arena = &state.arena;
        state.out_rows.sort_unstable_by(|a, b| cmp_row(a, b, arena));
        state
            .iface_rows
            .sort_unstable_by(|a, b| cmp_row(a, b, arena));
        Ok(Some(stage_payload(
            &self.staging,
            StreamPayload::Blockers(state),
        )))
    }
}

struct OpenImpl {
    key: (i64, Vec<u8>, i64),
    hash: CanonicalHasher,
}
struct TraitRows {
    current: Option<OpenImpl>,
    impls: Vec<[u8; 32]>,
}
impl TraitRows {
    fn new() -> Self {
        Self {
            current: None,
            impls: Vec::new(),
        }
    }
    fn row(&mut self, values: &[ValueRef<'_>]) {
        assert_eq!(values.len(), 10);
        let ValueRef::Integer(member) = values[0] else {
            panic!("trait member must be an integer")
        };
        let ValueRef::Integer(relation) = values[1] else {
            panic!("trait relation must be an integer")
        };
        let ValueRef::Text(owner) = values[2] else {
            panic!("trait owner must be text")
        };
        let key = (member, owner.to_vec(), relation);
        if self.current.as_ref().is_none_or(|open| open.key != key) {
            if let Some(finished) = self.current.take() {
                self.impls.push(finished.hash.finish());
            }
            let mut hash = CanonicalHasher::new(b"bifrost-rust-unit-summary-impl-ends:v1");
            hash.field("owner", owner);
            self.current = Some(OpenImpl { key, hash });
        }
        let hash = &mut self.current.as_mut().expect("an impl is open").hash;
        for value in &values[3..] {
            put(hash, *value);
        }
        hash.field("end", &[]);
    }
    fn finish(mut self) -> Vec<[u8; 32]> {
        if let Some(finished) = self.current.take() {
            self.impls.push(finished.hash.finish());
        }
        self.impls.sort_unstable();
        self.impls
    }
}

struct TraitEndpointsAgg {
    staging: SharedStaging,
}
impl rusqlite::functions::Aggregate<TupleTable<10>, Option<i64>> for TraitEndpointsAgg {
    fn init(&self, _: &mut rusqlite::functions::Context<'_>) -> rusqlite::Result<TupleTable<10>> {
        Ok(TupleTable::new())
    }

    fn step(
        &self,
        ctx: &mut rusqlite::functions::Context<'_>,
        state: &mut TupleTable<10>,
    ) -> rusqlite::Result<()> {
        charge_step(&self.staging, state, |state| {
            state.push_ctx(ctx);
            Ok(())
        })
    }

    fn finalize(
        &self,
        _: &mut rusqlite::functions::Context<'_>,
        state: Option<TupleTable<10>>,
    ) -> rusqlite::Result<Option<i64>> {
        let Some(mut table) = state else {
            return Ok(None);
        };
        if table.rows.is_empty() {
            return Ok(None);
        }
        const TRAIT_ORDER: [usize; 10] = [0, 2, 1, 3, 4, 5, 6, 7, 8, 9];
        let arena = &table.arena;
        table.rows.sort_unstable_by(|a, b| {
            for &col in &TRAIT_ORDER {
                let ord = cmp_arena_val(a[col], b[col], arena);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            std::cmp::Ordering::Equal
        });
        let mut traits = TraitRows::new();
        for row in &table.rows {
            let refs: [ValueRef<'_>; 10] = std::array::from_fn(|i| match row[i] {
                ArenaVal::Null => ValueRef::Null,
                ArenaVal::Int(v) => ValueRef::Integer(v),
                ArenaVal::Text(o, l) => {
                    ValueRef::Text(&table.arena[o as usize..o as usize + l as usize])
                }
                ArenaVal::Blob(o, l) => {
                    ValueRef::Blob(&table.arena[o as usize..o as usize + l as usize])
                }
            });
            traits.row(&refs);
        }
        let impls = traits.finish();
        if impls.is_empty() {
            return Ok(None);
        }
        Ok(Some(stage_payload(
            &self.staging,
            StreamPayload::Traits(impls),
        )))
    }
}

#[inline]
fn span_bytes(arena: &[u8], span: (u64, u32)) -> &[u8] {
    let start = span.0 as usize;
    &arena[start..start + span.1 as usize]
}

fn hash_tuple_rows_into_both<const N: usize>(
    row_buf: &mut Vec<u8>,
    out_hash: &mut Sha256,
    iface_hash: &mut Sha256,
    table: &TupleTable<N>,
) {
    for row in &table.rows {
        row_buf.clear();
        push_row(row_buf, row, &table.arena);
        out_hash.update(row_buf.as_slice());
        iface_hash.update(row_buf.as_slice());
    }
}

fn hash_tuple_rows_into_one<const N: usize>(
    row_buf: &mut Vec<u8>,
    hasher: &mut Sha256,
    table: &TupleTable<N>,
) {
    for row in &table.rows {
        row_buf.clear();
        push_row(row_buf, row, &table.arena);
        hasher.update(row_buf.as_slice());
    }
}

fn unexpected_stream_error(idx: usize, expected: &str) -> rusqlite::Error {
    rusqlite::Error::UserFunctionError(
        format!("digest stream {idx} payload mismatch (expected {expected})").into(),
    )
}

fn combine_publication_digests(
    staging: &SharedStaging,
    ctx: &rusqlite::functions::Context<'_>,
) -> rusqlite::Result<Vec<u8>> {
    // Take every staged slot referenced by this call up front so all handles
    // are freed even if an argument validation error occurs.
    let mut payloads: [Option<StreamPayload>; 16] = std::array::from_fn(|_| None);
    let mut first_error: Option<rusqlite::Error> = None;
    with_staging(staging, |table| {
        for (idx, slot_out) in payloads.iter_mut().enumerate() {
            match ctx.get_raw(idx) {
                ValueRef::Null => {}
                ValueRef::Blob(b"") => {}
                ValueRef::Integer(slot_id) => match table.take(slot_id) {
                    Some(payload) => *slot_out = Some(payload),
                    None if first_error.is_none() => {
                        first_error = Some(rusqlite::Error::UserFunctionError(
                            format!("digest stream {idx} references unknown slot {slot_id}").into(),
                        ));
                    }
                    None => {}
                },
                other if first_error.is_none() => {
                    first_error = Some(rusqlite::Error::UserFunctionError(
                        format!("digest stream {idx} must be slot integer or null, got {other:?}")
                            .into(),
                    ));
                }
                _ => {}
            }
        }
    });
    if let Some(err) = first_error {
        return Err(err);
    }

    if matches!(payloads[6], Some(StreamPayload::GapsNeedSqliteExact)) {
        let deferred = ACTIVE_STAGING.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if let Some(active) = borrow.as_mut() {
                active.deferred = Some(payloads);
                true
            } else {
                false
            }
        });
        if deferred {
            // Empty sentinel tells `digests()` to finish hashing stream 6 via
            // SQLite's canonical `GAPS_SQL` while reusing the other 15 streams.
            return Ok(Vec::new());
        }
        return Err(rusqlite::Error::UserFunctionError(
            "exotic gap JSON requires structural_output::digests()".into(),
        ));
    }

    hash_publication_digests(payloads, None)
}

fn hash_publication_digests(
    mut payloads: [Option<StreamPayload>; 16],
    sqlite_gaps: Option<(&Connection, i64)>,
) -> rusqlite::Result<Vec<u8>> {
    let mut out_hash = Sha256::new();
    update_len_prefixed(&mut out_hash, b"bifrost-rust-unit-summary-child-rows:v6");
    let mut iface_hash = Sha256::new();
    update_len_prefixed(&mut iface_hash, b"bifrost-rust-unit-summary-interface:v1");
    let mut row_buf = Vec::with_capacity(1024);

    for (i, label) in STREAM_LABELS[..13].iter().enumerate() {
        update_field(&mut out_hash, "rows", label.as_bytes());
        update_field(&mut iface_hash, "rows", label.as_bytes());
        match i {
            0 | 1 | 3 | 4 | 5 | 8 | 12 => {
                let Some(payload) = payloads[i].take() else {
                    continue;
                };
                match (i, payload) {
                    (0, StreamPayload::Tuple1(table)) => {
                        hash_tuple_rows_into_both(
                            &mut row_buf,
                            &mut out_hash,
                            &mut iface_hash,
                            &table,
                        );
                    }
                    (5, StreamPayload::Tuple2(table)) => {
                        hash_tuple_rows_into_both(
                            &mut row_buf,
                            &mut out_hash,
                            &mut iface_hash,
                            &table,
                        );
                    }
                    (1 | 8, StreamPayload::Tuple4(table)) => {
                        hash_tuple_rows_into_both(
                            &mut row_buf,
                            &mut out_hash,
                            &mut iface_hash,
                            &table,
                        );
                    }
                    (4, StreamPayload::Tuple7(table)) => {
                        hash_tuple_rows_into_both(
                            &mut row_buf,
                            &mut out_hash,
                            &mut iface_hash,
                            &table,
                        );
                    }
                    (12, StreamPayload::Tuple9(table)) => {
                        hash_tuple_rows_into_both(
                            &mut row_buf,
                            &mut out_hash,
                            &mut iface_hash,
                            &table,
                        );
                    }
                    (3, StreamPayload::Tuple10(table)) => {
                        hash_tuple_rows_into_both(
                            &mut row_buf,
                            &mut out_hash,
                            &mut iface_hash,
                            &table,
                        );
                    }
                    _ => return Err(unexpected_stream_error(i, "tuple stream")),
                }
            }
            2 => {
                let Some(payload) = payloads[2].take() else {
                    continue;
                };
                let StreamPayload::Exports(table) = payload else {
                    return Err(unexpected_stream_error(2, "exports"));
                };
                for row in &table.rows {
                    row_buf.clear();
                    push_row(&mut row_buf, row, &table.arena);
                    out_hash.update(row_buf.as_slice());
                    let is_interface = row[5].as_bytes(&table.arena) == b"declaration"
                        || row[1].as_bytes(&table.arena) == b"type"
                        || row[3].as_bytes(&table.arena) == b"public";
                    if is_interface {
                        iface_hash.update(row_buf.as_slice());
                    }
                }
            }
            6 => {
                let Some(payload) = payloads[6].take() else {
                    continue;
                };
                match payload {
                    StreamPayload::Gaps(gaps) => {
                        const TAGS: [&[u8]; 6] = [
                            b"conditional-damaged",
                            b"conditional-public",
                            b"conditional-restricted",
                            b"evidence",
                            b"inventory-payload",
                            b"macro-payload",
                        ];
                        let emit = |row_buf: &mut Vec<u8>,
                                    out_hash: &mut Sha256,
                                    iface_hash: &mut Sha256,
                                    in_interface: bool,
                                    kind: &[u8],
                                    subject: &[u8],
                                    tag: &[u8],
                                    evidence: &[u8],
                                    payload_bytes: &[u8]| {
                            row_buf.clear();
                            push_text_frame(row_buf, kind);
                            push_text_frame(row_buf, subject);
                            push_text_frame(row_buf, tag);
                            push_text_frame(row_buf, evidence);
                            push_text_frame(row_buf, payload_bytes);
                            row_buf.extend_from_slice(ROW_END_FRAME);
                            out_hash.update(row_buf.as_slice());
                            if in_interface {
                                iface_hash.update(row_buf.as_slice());
                            }
                        };
                        for row in &gaps.rows {
                            let kind = span_bytes(&gaps.arena, row.gap_kind);
                            let subject = span_bytes(&gaps.arena, row.subject);
                            let in_interface = is_interface_gap_kind(kind)
                                && (row.detail_id == u32::MAX
                                    || gaps.decoded_details[row.detail_id as usize]
                                        .before_presence
                                        .is_empty()
                                    || gaps.decoded_details[row.detail_id as usize]
                                        .before_presence
                                        .iter()
                                        .any(|r| r.3));
                            if row.detail_id != u32::MAX {
                                let detail = &gaps.decoded_details[row.detail_id as usize];
                                for (tag_id, ev, pay, module_scope) in &detail.before_presence {
                                    let row_in_interface = (in_interface && *module_scope)
                                        || (kind == b"conditional_binding"
                                            && (*tag_id == 0 || *tag_id == 1));
                                    emit(
                                        &mut row_buf,
                                        &mut out_hash,
                                        &mut iface_hash,
                                        row_in_interface,
                                        kind,
                                        subject,
                                        TAGS[*tag_id as usize],
                                        ev.as_bytes(),
                                        pay.as_bytes(),
                                    );
                                }
                            }
                            emit(
                                &mut row_buf,
                                &mut out_hash,
                                &mut iface_hash,
                                in_interface,
                                kind,
                                subject,
                                b"presence",
                                b"",
                                b"",
                            );
                            if row.detail_id != u32::MAX && kind == b"open_export_inventory" {
                                let detail = &gaps.decoded_details[row.detail_id as usize];
                                for (ev, pay, module_scope) in &detail.targets {
                                    emit(
                                        &mut row_buf,
                                        &mut out_hash,
                                        &mut iface_hash,
                                        in_interface && *module_scope,
                                        kind,
                                        subject,
                                        b"target",
                                        ev.as_bytes(),
                                        pay.as_bytes(),
                                    );
                                }
                            }
                        }
                    }
                    StreamPayload::GapsNeedSqliteExact => {
                        let Some((conn, summary_id)) = sqlite_gaps else {
                            return Err(unexpected_stream_error(6, "gaps"));
                        };
                        let mut stmt = conn.prepare_cached(GAPS_SQL)?;
                        let mut rows = stmt.query([summary_id])?;
                        while let Some(row) = rows.next()? {
                            row_buf.clear();
                            let kind = row.get_ref(0)?;
                            push_value_ref_frame(&mut row_buf, kind);
                            for col in 1..5 {
                                push_value_ref_frame(&mut row_buf, row.get_ref(col)?);
                            }
                            row_buf.extend_from_slice(ROW_END_FRAME);
                            out_hash.update(row_buf.as_slice());
                        }
                        let mut stmt = conn.prepare_cached(INTERFACE_GAPS_SQL.as_str())?;
                        let mut rows = stmt.query([summary_id])?;
                        while let Some(row) = rows.next()? {
                            row_buf.clear();
                            for col in 0..5 {
                                push_value_ref_frame(&mut row_buf, row.get_ref(col)?);
                            }
                            row_buf.extend_from_slice(ROW_END_FRAME);
                            iface_hash.update(row_buf.as_slice());
                        }
                    }
                    _ => return Err(unexpected_stream_error(6, "gaps")),
                }
            }
            7 => {
                let Some(payload) = payloads[7].take() else {
                    continue;
                };
                let StreamPayload::GapRefs(table) = payload else {
                    return Err(unexpected_stream_error(7, "gap_refs"));
                };
                for row in &table.rows {
                    row_buf.clear();
                    let output_row: &[ArenaVal; 15] =
                        row[..15].try_into().expect("15 reference columns");
                    push_row(&mut row_buf, output_row, &table.arena);
                    out_hash.update(row_buf.as_slice());
                    if matches!(row[0], ArenaVal::Text(_, _))
                        && is_interface_gap_kind(row[0].as_bytes(&table.arena))
                        && matches!(row[15], ArenaVal::Int(1))
                    {
                        iface_hash.update(row_buf.as_slice());
                    }
                }
            }
            9 => {
                let Some(payload) = payloads[9].take() else {
                    continue;
                };
                let StreamPayload::Names(names) = payload else {
                    return Err(unexpected_stream_error(9, "names"));
                };
                let alts = match payloads[10].as_ref() {
                    None => None,
                    Some(StreamPayload::Alternatives(alts)) => Some(alts),
                    Some(_) => return Err(unexpected_stream_error(10, "alternatives")),
                };
                for entry in &names.rows {
                    let ns = span_bytes(&names.arena, entry.ns);
                    let name = span_bytes(&names.arena, entry.name);
                    let in_interface = entry.complete == 1
                        && alts.is_some_and(|a| a.has_explicit_key(entry.owner_handle, ns, name));
                    row_buf.clear();
                    push_text_frame(&mut row_buf, span_bytes(&names.arena, entry.module_path));
                    push_text_frame(&mut row_buf, ns);
                    push_text_frame(&mut row_buf, name);
                    push_int_frame(&mut row_buf, entry.complete);
                    row_buf.extend_from_slice(ROW_END_FRAME);
                    out_hash.update(row_buf.as_slice());
                    if in_interface {
                        iface_hash.update(row_buf.as_slice());
                    }
                }
            }
            10 => {
                let Some(payload) = payloads[10].take() else {
                    continue;
                };
                let StreamPayload::Alternatives(alts) = payload else {
                    return Err(unexpected_stream_error(10, "alternatives"));
                };
                hash_tuple_rows_into_both(
                    &mut row_buf,
                    &mut out_hash,
                    &mut iface_hash,
                    &alts.table,
                );
            }
            11 => {
                let Some(payload) = payloads[11].take() else {
                    continue;
                };
                let StreamPayload::Blockers(blockers) = payload else {
                    return Err(unexpected_stream_error(11, "blockers"));
                };
                for row in &blockers.out_rows {
                    row_buf.clear();
                    push_row(&mut row_buf, row, &blockers.arena);
                    out_hash.update(row_buf.as_slice());
                }
                for row in &blockers.iface_rows {
                    row_buf.clear();
                    push_row(&mut row_buf, row, &blockers.arena);
                    iface_hash.update(row_buf.as_slice());
                }
            }
            _ => unreachable!("stream index in 0..13"),
        }
    }

    update_field(&mut iface_hash, "rows", STREAM_LABELS[13].as_bytes());
    if let Some(payload) = payloads[13].take() {
        let StreamPayload::Tuple2(table) = payload else {
            return Err(unexpected_stream_error(13, "placed-members"));
        };
        hash_tuple_rows_into_one(&mut row_buf, &mut iface_hash, &table);
    }

    update_field(&mut iface_hash, "rows", STREAM_LABELS[14].as_bytes());
    if let Some(payload) = payloads[14].take() {
        let StreamPayload::Tuple10(table) = payload else {
            return Err(unexpected_stream_error(14, "inherent-impls"));
        };
        hash_tuple_rows_into_one(&mut row_buf, &mut iface_hash, &table);
    }

    update_field(&mut out_hash, "rows", b"trait_endpoints");
    let mut ends = CanonicalHasher::new(b"bifrost-rust-interface-trait-ends:v1");
    if let Some(payload) = payloads[15].take() {
        let StreamPayload::Traits(trait_impls) = payload else {
            return Err(unexpected_stream_error(15, "traits"));
        };
        for digest in &trait_impls {
            update_field(&mut out_hash, "impl", digest);
            ends.field("impl", digest);
        }
    }
    update_field(&mut iface_hash, "trait-ends", &ends.finish());

    let mut combined = Vec::with_capacity(64);
    combined.extend_from_slice(&out_hash.finalize());
    combined.extend_from_slice(&iface_hash.finalize());
    Ok(combined)
}

pub(in super::super) fn register_functions(conn: &Connection) -> rusqlite::Result<()> {
    use rusqlite::functions::FunctionFlags;
    let scalar_flags = FunctionFlags::SQLITE_UTF8
        | FunctionFlags::SQLITE_DETERMINISTIC
        | FunctionFlags::SQLITE_INNOCUOUS;
    conn.create_scalar_function(
        "rust_feature_projection_read_key",
        1,
        scalar_flags,
        |context| {
            let key: [u8; 32] = context.get(0)?;
            Ok(super::read_key(
                "rust-feature-projection",
                Some(&super::lower_hex_string(&key)),
            )
            .to_vec())
        },
    )?;
    // Omit SQLITE_DETERMINISTIC: aggregate handles reference single-use entries
    // in the per-connection staging table consumed by combine_publication_digests.
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_INNOCUOUS;
    let staging: SharedStaging = Arc::new(Mutex::new(DigestStaging::default()));
    conn.create_aggregate_function(
        "rust_digest_rows_1",
        1,
        flags,
        TupleStreamAgg::<1, false> {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_rows_2",
        2,
        flags,
        TupleStreamAgg::<2, false> {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_rows_4",
        4,
        flags,
        TupleStreamAgg::<4, false> {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_rows_9",
        9,
        flags,
        TupleStreamAgg::<9, false> {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_rows_10",
        10,
        flags,
        TupleStreamAgg::<10, false> {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_distinct_7",
        7,
        flags,
        TupleStreamAgg::<7, true> {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_distinct_10",
        10,
        flags,
        TupleStreamAgg::<10, true> {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_exports",
        14,
        flags,
        ExportsAgg {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_gaps",
        3,
        flags,
        GapsAgg {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_gap_refs",
        16,
        flags,
        GapRefsAgg {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_names",
        5,
        flags,
        NamesAgg {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_alternatives",
        27,
        flags,
        AlternativesAgg {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_blockers",
        14,
        flags,
        BlockersAgg {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_aggregate_function(
        "rust_digest_traits",
        10,
        flags,
        TraitEndpointsAgg {
            staging: Arc::clone(&staging),
        },
    )?;
    conn.create_scalar_function("rust_summary_publication_digests", 16, flags, move |ctx| {
        combine_publication_digests(&staging, ctx)
    })
}

pub(super) struct Digests {
    pub output_supplement: [u8; 32],
    pub interface: [u8; 32],
}

#[cfg(test)]
thread_local! {
    static EXACT_GAP_FALLBACK_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn digests(
    conn: &Connection,
    summary_id: i64,
    budget: &RetentionBudget,
) -> Result<Digests> {
    let _scope = StagingScope::enter(budget);
    let mut combined: Vec<u8> = conn
        .prepare_cached(PUBLICATION_DIGESTS_SQL)?
        .query_row([summary_id], |row| row.get(0))?;
    if combined.is_empty() {
        #[cfg(test)]
        EXACT_GAP_FALLBACK_COUNT.with(|c| c.set(c.get() + 1));
        let deferred = ACTIVE_STAGING.with(|cell| {
            cell.borrow_mut()
                .as_mut()
                .and_then(|staging| staging.deferred.take())
        });
        let payloads = deferred.expect("deferred payloads must be present on empty sentinel");
        combined = hash_publication_digests(payloads, Some((conn, summary_id)))?;
    }
    assert_eq!(combined.len(), 64, "publication digests must be 64 bytes");
    let mut output_supplement = [0u8; 32];
    let mut interface = [0u8; 32];
    output_supplement.copy_from_slice(&combined[..32]);
    interface.copy_from_slice(&combined[32..]);
    Ok(Digests {
        output_supplement,
        interface,
    })
}
#[cfg(test)]
pub(super) fn digest(conn: &Connection, summary_id: i64) -> Result<[u8; 32]> {
    Ok(digests(conn, summary_id, &RetentionBudget::for_tests())?.output_supplement)
}
#[cfg(test)]
pub(super) fn interface_digest(conn: &Connection, summary_id: i64) -> Result<[u8; 32]> {
    Ok(digests(conn, summary_id, &RetentionBudget::for_tests())?.interface)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) mod oracle {
    use super::*;

    const TRAITS: usize = 15;

    // Independent canonical framing oracle for contract verification.
    pub(super) struct ProjectionHash {
        hash: CanonicalHasher,
        projections: Vec<Projection>,
        next: usize,
        traits: TraitRows,
    }
    impl ProjectionHash {
        pub(super) fn new(domain: &[u8], projections: Vec<Projection>) -> Self {
            Self {
                hash: CanonicalHasher::new(domain),
                projections,
                next: 0,
                traits: TraitRows::new(),
            }
        }
        fn labels_through(&mut self, end: usize) {
            while self.next < end {
                self.hash
                    .field("rows", self.projections[self.next].label.as_bytes());
                self.next += 1;
            }
        }
        pub(super) fn row(&mut self, stream: usize, values: &[ValueRef<'_>]) {
            if stream == TRAITS {
                self.traits.row(values);
                return;
            }
            assert!(stream < self.projections.len());
            assert_eq!(values.len(), self.projections[stream].columns);
            assert!(
                self.next <= stream + 1,
                "projection streams must be ordered"
            );
            self.labels_through(stream + 1);
            for value in values {
                put(&mut self.hash, *value);
            }
            self.hash.field("row", &[]);
        }
        fn finish_parts(mut self) -> (CanonicalHasher, Vec<[u8; 32]>) {
            self.labels_through(self.projections.len());
            (self.hash, self.traits.finish())
        }
    }

    pub(super) trait Recipe {
        fn state() -> ProjectionHash;
        fn finish(state: ProjectionHash) -> [u8; 32];
    }
    pub(super) struct Output;
    impl Recipe for Output {
        fn state() -> ProjectionHash {
            ProjectionHash::new(
                b"bifrost-rust-unit-summary-child-rows:v6",
                output_projections().to_vec(),
            )
        }
        fn finish(state: ProjectionHash) -> [u8; 32] {
            let (mut hash, impls) = state.finish_parts();
            hash.field("rows", b"trait_endpoints");
            for digest in impls {
                hash.field("impl", &digest);
            }
            hash.finish()
        }
    }
    pub(super) struct Interface;
    impl Recipe for Interface {
        fn state() -> ProjectionHash {
            ProjectionHash::new(
                b"bifrost-rust-unit-summary-interface:v1",
                interface_projections().to_vec(),
            )
        }
        fn finish(state: ProjectionHash) -> [u8; 32] {
            let (mut hash, impls) = state.finish_parts();
            let mut ends = CanonicalHasher::new(b"bifrost-rust-interface-trait-ends:v1");
            for digest in impls {
                ends.field("impl", &digest);
            }
            hash.field("trait-ends", &ends.finish());
            hash.finish()
        }
    }

    pub(super) fn rust_digest<R: Recipe>(
        conn: &Connection,
        summary_id: i64,
        projections: &[Projection],
        require_non_empty: bool,
    ) -> Result<[u8; 32]> {
        let mut state = R::state();
        for (stream, projection) in projections.iter().enumerate() {
            let mut statement = conn.prepare_cached(projection.sql)?;
            let mut rows = statement.query([summary_id])?;
            let mut count = 0;
            while let Some(row) = rows.next()? {
                let mut values = Vec::with_capacity(projection.columns);
                for column in 0..projection.columns {
                    values.push(row.get_ref(column)?);
                }
                state.row(stream, &values);
                count += 1;
            }
            if require_non_empty {
                assert!(count > 0, "empty fixture projection {}", projection.label);
            }
        }
        let mut statement = conn.prepare_cached(TRAIT_ENDPOINTS_SQL)?;
        let mut rows = statement.query([summary_id])?;
        while let Some(row) = rows.next()? {
            let mut values = Vec::with_capacity(10);
            for column in 0..10 {
                values.push(row.get_ref(column)?);
            }
            state.row(TRAITS, &values);
        }
        Ok(R::finish(state))
    }

    pub(in crate::analyzer::store) fn digests(
        conn: &Connection,
        summary_id: i64,
    ) -> Result<Digests> {
        Ok(Digests {
            output_supplement: rust_digest::<Output>(
                conn,
                summary_id,
                &output_projections(),
                false,
            )?,
            interface: rust_digest::<Interface>(conn, summary_id, &interface_projections(), false)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::oracle::{Interface, Output, ProjectionHash, Recipe, rust_digest};
    use super::*;
    use crate::analyzer::store::AnalyzerStore;
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15545: gap reference readers must retain primary-key seeks after dropping the endpoint index"
    )]
    fn gap_reference_readers_seek_the_primary_key_without_the_endpoint_index() {
        use crate::analyzer::store::planner_statistics::pinned_plans::{pinned, plan_rows};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let readers = [
            ("rust_macro_invocations", "reference"),
            ("rust_foreign_summary_diff", "gap_ref"),
            (
                "rust_summary_gap_references",
                "rust_resolution_unit_summary_gap_references",
            ),
            (
                "rust_summary_publication_digests",
                "rust_resolution_unit_summary_gap_references",
            ),
        ]
        .map(|(name, alias)| (pinned(name), alias));
        let mut failures = Vec::new();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (query, alias) in &readers {
                let plan = plan_rows(&conn, query)
                    .unwrap_or_else(|err| panic!("{state:?} {}: {err}", query.name));
                let search = format!("SEARCH {alias} USING ");
                if !plan.iter().any(|step| {
                    step.starts_with(&search)
                        && (step.contains("USING PRIMARY KEY")
                            || step.contains(
                                "sqlite_autoindex_rust_resolution_unit_summary_gap_references_1",
                            ))
                }) || plan.iter().any(|step| {
                    step.contains("rust_resolution_unit_summary_gap_references_endpoint")
                }) {
                    failures.push(format!("{state:?} {}: {plan:?}", query.name));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn aggregate_digests_match_independent_native_projections() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        super::super::output_supplement::tests::authority_fixture(&conn);
        conn.execute_batch("INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32)),(2,x'0101010101010101010101010101010101010101010101010101010101010101');
          INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
          VALUES(1,'lib','sample','2021','std',jsonb('[]'),1,0);
          INSERT INTO rust_resolution_unit_summary_exports_surface(summary_id,module_path,namespace,name,identity_id,visibility,origin,surface,declaration_kind,occurrences)
          VALUES(1,'crate','value','Own',1,'private','declaration','test','function',1),
                (1,'crate','type','OwnType',2,'private','declaration','test','struct',2);
          INSERT INTO rust_resolution_unit_summary_exports_surface(summary_id,module_path,namespace,name,identity_id,visibility,origin,surface,declaration_kind,occurrences,target_unit_key,alias_identity_id,target_module_path,target_name)
          VALUES(1,'crate','value','Hidden',1,'private','reexport','test','function',1,zeroblob(32),2,'crate','Own'),
                (1,'crate','type','Alias',1,'private','reexport','test','struct',1,zeroblob(32),2,'crate','OwnType');
          INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
          VALUES(1,'point-only','a',jsonb('{}')),
                (1,'open_export_inventory','b',jsonb('{\"evidence\":[]}')),
                (1,'open_export_inventory','c',jsonb('{\"evidence\":[{\"subject_level\":\"module\",\"reason\":\"InconsistentPrecedence\",\"namespace\":\"type\",\"member_blob\":0,\"binder_scope\":0,\"boundary\":\"external\",\"targets\":[{\"crate\":\"dep\",\"module\":\"m\",\"name\":\"T\",\"binding\":{\"binding_origin\":\"reexport\",\"visibility\":\"public\",\"restriction\":null}},{\"crate\":\"dep2\",\"module\":\"m2\",\"name\":\"T2\",\"binding\":{\"origin\":\"declaration\",\"visibility\":\"restricted\",\"restriction\":\"crate\"}}]},{\"subject_level\":\"module\",\"reason\":\"UnsupportedMacroGeneratedModule\",\"macro\":\"m!\",\"replay_covered\":true,\"decided\":false,\"kind\":\"macro\",\"module_path\":\"crate\",\"name\":\"Gen\",\"namespace\":\"macro\",\"origin\":\"invocation\",\"unit_key\":\"AA\",\"member_blob\":2,\"binder_scope\":null,\"inventory\":{\"subject_level\":\"binding\",\"reason\":\"OpenBoundary\",\"macro\":\"inner\\\"\\\\\\n\",\"replay_covered\":false,\"decided\":true,\"kind\":\"item\",\"module_path\":\"crate::m\",\"name\":\"X\",\"namespace\":\"value\",\"origin\":\"decl\",\"unit_key\":\"BB\"}},{\"subject_level\":\"module\",\"reason\":\"UnsupportedGlobConflictVisibility\",\"targets\":[{\"crate\":\"c\",\"module\":\"m\",\"name\":\"N\",\"binding\":{\"origin\":\"glob\"}}]}]}')),
                (1,'unknown_activation','d',jsonb('{\"evidence\":[{\"subject_level\":\"binding\",\"reason\":\"InconsistentPrecedence\",\"member_blob\":null,\"binder_scope\":3,\"targets\":[{\"crate\":\"ignored\",\"module\":\"m\",\"name\":\"X\",\"binding\":{\"origin\":\"glob\"}}]}]}')),
                (1,'conditional_binding','crate::pub_fn',jsonb('{\"evidence_count\":1,\"evidence\":[{\"subject_level\":\"binding\",\"reason\":\"UnknownActivation\",\"namespace\":\"value\",\"access_domain\":null,\"cfg_condition\":\"atom unknown_flag\",\"origin_module\":\"crate::inner\",\"rel_path\":\"src/lib.rs\",\"member_blob\":7,\"declaration_id\":3}]}')),
                (1,'conditional_binding','crate::priv_fn',jsonb('{\"evidence_count\":1,\"evidence\":[{\"subject_level\":\"binding\",\"reason\":\"UnknownActivation\",\"namespace\":\"value\",\"access_domain\":\"crate\",\"cfg_condition\":\"atom unknown_flag\",\"origin_module\":\"crate::inner\",\"rel_path\":\"src/lib.rs\",\"member_blob\":7,\"declaration_id\":4}]}')),
                (1,'conditional_binding','crate::foreign_fn',jsonb('{\"evidence_count\":1,\"evidence\":[{\"subject_level\":\"binding\",\"reason\":\"UnknownActivation\",\"namespace\":\"type\",\"access_domain\":null,\"cfg_condition\":\"atom flag\",\"origin_unit_key\":\"0101010101010101010101010101010101010101010101010101010101010101\",\"origin_module\":\"crate\",\"rel_path\":\"a/src/lib.rs\"}]}'));
          INSERT INTO rust_resolution_unit_summary_binding_names VALUES(1,0,'value','Missing',0),(1,0,'value','GlobOnly',1);
          INSERT INTO rust_resolution_unit_summary_binding_blockers
          (summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,evidence_member_ordinal,evidence_reason,evidence_name,evidence_namespace,evidence_occurrences)
          VALUES(1,0,'value','Missing','OpenBoundary','crate',zeroblob(32),'crate','declaration',1,'local',0,NULL,NULL,NULL,NULL),
          (1,0,'value','','OpenBoundary','crate',zeroblob(32),'crate','z',2,'local',0,'reason','name','value',1),
          (1,0,'value','','OpenBoundary','crate',zeroblob(32),'crate','a',3,'local',1,'reason','name','value',2);
          UPDATE resolution_unit_summary_members SET rel_path='src/z.rs' WHERE member_ordinal=1;
          INSERT INTO rust_resolution_unit_summary_binding_alternatives
          (summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,target_member_ordinal,visibility,provider_form,provider_member_ordinal)
          SELECT summary_id,1,owner_handle,namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,target_member_ordinal,visibility,provider_form,provider_member_ordinal FROM rust_resolution_unit_summary_binding_alternatives;
          INSERT INTO rust_resolution_unit_summary_binding_alternatives
          (summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,target_member_ordinal,visibility,provider_form,provider_member_ordinal)
          SELECT summary_id,2,owner_handle,'value','GlobOnly',target_unit_key,target_module_path,target_name,'glob_import',target_form,target_member_ordinal,visibility,provider_form,provider_member_ordinal FROM rust_resolution_unit_summary_binding_alternatives WHERE alternative_handle=0;
          INSERT INTO rust_resolution_unit_summary_trait_endpoints_surface(summary_id,member_ordinal,owner_module_path,relation_surface_ordinal,endpoint_role,endpoint_state,impl_site_surface_ordinal,target_unit_key,target_module_path,target_identity_id,unresolved_spelling,unresolved_reason)
          VALUES(1,0,'crate',1,'trait','unresolved',0,NULL,NULL,NULL,'Trait','unknown'),
          (1,0,'crate',1,'subject','resolved',0,zeroblob(32),'crate',1,NULL,NULL),
          (1,1,'crate',2,'trait','unresolved',0,NULL,NULL,NULL,'Trait','unknown'),
          (1,1,'crate',2,'subject','resolved',0,zeroblob(32),'crate',1,NULL,NULL);").unwrap();
        conn.execute_batch("INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id,container_path,kind) VALUES(1,'','module');
          INSERT INTO rust_resolution_unit_summary_effective_bindings(summary_id,member_ordinal,module_path,binder_scope,name,namespace,visibility_kind,target_unit_key,target_identity_id,target_module_path,target_name,route_provenance_ordinal)
          VALUES(1,0,'crate',0,'Item','type','public',zeroblob(32),1,'crate','Item',0),
                (1,1,'crate',0,'Item','type','public',zeroblob(32),1,'crate','Item',1);
          INSERT INTO rust_resolution_unit_summary_reexport_routes(summary_id,module_path,bound_name,target_unit_key,target_module_path,target_name,visibility)
          VALUES(1,'crate','Alias',zeroblob(32),'crate','Item','public');
          INSERT INTO rust_resolution_unit_summary_glob_reexport_routes(summary_id,module_path,target_unit_key,target_module_path,visibility)
          VALUES(1,'crate',zeroblob(32),'crate','public');
          INSERT INTO rust_resolution_unit_summary_gap_references(summary_id,gap_kind,subject,evidence_ordinal,ref_role,ref_ordinal,ref_form,unit_key,module_path,kind,namespace,name,origin,macro_name,reason,replay_covered,decided,occurrences)
          VALUES(1,'open_export_inventory','b',0,'inventory',0,'foreign',zeroblob(32),'crate','macro','macro','','declaration','m','unknown',1,0,NULL),
                (1,'open_export_inventory','b',1,'inventory',0,'foreign',zeroblob(32),'crate','macro','macro','','declaration','m','unknown',1,0,NULL),
                (1,'point-only','a',0,'target',0,'foreign',zeroblob(32),'crate','type','type','Item','declaration',NULL,NULL,NULL,NULL,NULL);
          INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal) VALUES(1,'crate',0),(1,'crate',1);
          INSERT INTO rust_resolution_unit_summary_inherent_impls_surface(summary_id,impl_member_ordinal,impl_site_surface_ordinal,impl_declaration_surface_ordinal,subject_ordinal,subject_form,subject_unit_key,subject_module_path,subject_kind,subject_namespace,subject_name,subject_origin)
          VALUES(1,0,0,0,0,'foreign',zeroblob(32),'crate','struct','type','Item','declaration');").unwrap();
        // Keep each logical query as the oracle for its predicate, column
        // mapping and ordering.
        for summary_id in [1, 2] {
            let actual = digests(&conn, summary_id, &RetentionBudget::for_tests()).unwrap();
            assert_eq!(
                actual.output_supplement,
                rust_digest::<Output>(&conn, summary_id, &output_projections(), summary_id == 1)
                    .unwrap()
            );
            assert_eq!(
                actual.interface,
                rust_digest::<Interface>(
                    &conn,
                    summary_id,
                    &interface_projections(),
                    summary_id == 1
                )
                .unwrap()
            );
        }
    }
    #[test]
    fn aggregate_native_values_keep_types_arities_duplicates_and_empty_labels() {
        let conn = Connection::open_in_memory().unwrap();
        register_functions(&conn).unwrap();
        conn.execute_batch(
            "CREATE TABLE t0(v0 ANY) STRICT;
            INSERT INTO t0 VALUES(x'00'),(x'00'),(x''),(''),(0),(NULL);
            CREATE TABLE t1(v0 ANY,v1 ANY,v2 ANY,v3 ANY) STRICT;
            INSERT INTO t1 VALUES('',0,NULL,x''),('',0,NULL,x'');",
        )
        .unwrap();
        let combined: Vec<u8> = conn
            .query_row(
                "SELECT rust_summary_publication_digests(
                    (SELECT rust_digest_rows_1(v0) FROM t0),
                    (SELECT rust_digest_rows_4(v0,v1,v2,v3) FROM t1),
                    x'',x'',x'',x'',x'',x'',x'',x'',x'',x'',x'',x'',x'',x''
                )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(combined.len(), 64);

        let check =
            |projections: &[Projection], finish: fn(ProjectionHash) -> [u8; 32], domain: &[u8]| {
                let mut state = ProjectionHash::new(domain, projections.to_vec());
                let mut stmt0 = conn.prepare("SELECT v0 FROM t0 ORDER BY v0").unwrap();
                let mut rows0 = stmt0.query([]).unwrap();
                while let Some(row) = rows0.next().unwrap() {
                    state.row(0, &[row.get_ref(0).unwrap()]);
                }
                let mut stmt1 = conn
                    .prepare("SELECT v0,v1,v2,v3 FROM t1 ORDER BY 1,2,3,4")
                    .unwrap();
                let mut rows1 = stmt1.query([]).unwrap();
                while let Some(row) = rows1.next().unwrap() {
                    let vals = [
                        row.get_ref(0).unwrap(),
                        row.get_ref(1).unwrap(),
                        row.get_ref(2).unwrap(),
                        row.get_ref(3).unwrap(),
                    ];
                    state.row(1, &vals);
                }
                finish(state)
            };
        assert_eq!(
            &combined[..32],
            &check(
                &output_projections(),
                Output::finish,
                b"bifrost-rust-unit-summary-child-rows:v6"
            )
        );
        assert_eq!(
            &combined[32..],
            &check(
                &interface_projections(),
                Interface::finish,
                b"bifrost-rust-unit-summary-interface:v1"
            )
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: publishing a wide Rust unit held every projection's digest buffers in Rust heap without charging the owner's retention budget"
    )]
    fn publication_digest_buffers_are_charged_to_the_owner_while_live() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        super::super::output_supplement::tests::authority_fixture(&conn);
        conn.execute_batch(
            "INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32));
             INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
             VALUES(1,'lib','wide_sample','2021','std',jsonb('[]'),1,0);
             WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<1999)
             INSERT INTO rust_resolution_unit_summary_binding_alternatives
              (summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,target_member_ordinal,visibility,provider_form,provider_member_ordinal)
             SELECT 1,10+i,0,'type',printf('wide_item_%05d',i),zeroblob(32),'crate::deep::module',printf('wide_item_%05d',i),'declaration','local_site',0,'public','local',0 FROM n;
             WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<1999)
             INSERT INTO rust_resolution_unit_summary_binding_names(summary_id,owner_handle,namespace,name,complete)
             SELECT 1,0,'type',printf('wide_item_%05d',i),i%2 FROM n;",
        )
        .unwrap();
        let owner = RetentionBudget::for_test_capacity(1 << 30);
        owner.run_pending_tasks();
        let baseline = owner.occupied_bytes();
        digests(&conn, 1, &owner).unwrap();
        let (grown, charged, during) = LAST_SCOPE_CHARGE.with(std::cell::Cell::get);
        assert!(
            grown > BUFFER_CHARGE_CHUNK,
            "the wide unit's buffers grew: {grown}"
        );
        assert!(
            charged >= grown,
            "the charges cover the buffers: {charged} < {grown}"
        );
        assert!(
            during >= baseline + charged as u64,
            "the owner's occupancy included the charges while they were held: {during} < {baseline} + {charged}"
        );
        owner.run_pending_tasks();
        assert_eq!(
            owner.occupied_bytes(),
            baseline,
            "the charges are released with the buffers"
        );
    }

    #[test]
    fn publication_digests_stay_bounded_below_sqlite_length_limit() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        super::super::output_supplement::tests::authority_fixture(&conn);
        conn.execute_batch(
            "INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32)),(2,x'0101010101010101010101010101010101010101010101010101010101010101');
             INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
             VALUES(1,'lib','bounded_sample','2021','std',jsonb('[]'),1,0);",
        )
        .unwrap();

        // Populate every multi-row projection well above 512 bytes of framed
        // output while keeping every individual column value short (< 256 B).
        for i in 0..200_i64 {
            let name = format!("alt_item_{i:04}");
            let origin = if i % 3 == 0 {
                "declaration"
            } else if i % 3 == 1 {
                "named_import"
            } else {
                "glob"
            };
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_binding_alternatives
                 (summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,target_member_ordinal,visibility,provider_form,provider_member_ordinal)
                 VALUES(1,?1,0,'type',?2,zeroblob(32),'crate::deep::module',?2,?3,'local_site',0,'public','local',0)",
                rusqlite::params![10 + i, name, origin],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_binding_names(summary_id,owner_handle,namespace,name,complete)
                 VALUES(1,0,'type',?1,?2)",
                rusqlite::params![name, i % 2],
            )
            .unwrap();
        }
        for i in 0..60_i64 {
            let name = format!("sym_{i:03}");
            let module = format!("crate::mod_{i:03}");
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_exports_surface
                 (summary_id,module_path,namespace,name,identity_id,visibility,origin,surface,declaration_kind,occurrences)
                 VALUES(1,?1,'value',?2,1,?3,?4,'test','function',1)",
                rusqlite::params![
                    module,
                    name,
                    if i % 2 == 0 { "public" } else { "private" },
                    if i % 3 == 0 { "declaration" } else { "reexport" }
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_effective_bindings
                 (summary_id,member_ordinal,module_path,binder_scope,name,namespace,visibility_kind,target_unit_key,target_identity_id,target_module_path,target_name,route_provenance_ordinal)
                 VALUES(1,0,?1,0,?2,'type','public',zeroblob(32),1,?1,?2,?3)",
                rusqlite::params![module, name, i],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_reexport_routes
                 (summary_id,module_path,bound_name,target_unit_key,target_module_path,target_name,visibility)
                 VALUES(1,?1,?2,zeroblob(32),'crate',?2,'public')",
                rusqlite::params![module, name],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_glob_reexport_routes
                 (summary_id,module_path,target_unit_key,target_module_path,visibility)
                 VALUES(1,?1,zeroblob(32),?1,'public')",
                rusqlite::params![module],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id,container_path,kind)
                 VALUES(1,?1,'module')",
                rusqlite::params![module],
            )
            .unwrap();
            let blocker_name = if i % 2 == 0 { "" } else { name.as_str() };
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_binding_blockers
                 (summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,evidence_member_ordinal,evidence_reason,evidence_name,evidence_namespace,evidence_occurrences)
                 VALUES(1,0,'value',?1,'OpenBoundary','crate',zeroblob(32),?2,'declaration',?3,'local',0,'reason',?4,'value',1)",
                rusqlite::params![blocker_name, module, 100 + i, name],
            )
            .unwrap();
        }
        for i in 0..40_i64 {
            let subject = format!("crate::gap_mod_{i:03}");
            let kind = match i % 4 {
                0 => "open_export_inventory",
                1 => "unknown_activation",
                2 => "unresolved_visibility",
                _ => "point-only",
            };
            let detail = format!(
                "{{\"evidence\":[{{\"subject_level\":\"module\",\"reason\":\"OpenBoundary\",\"namespace\":\"type\",\"member_blob\":0,\"binder_scope\":0,\"boundary\":\"workspace_local\",\"name\":\"g_{i:03}\"}}]}}"
            );
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
                 VALUES(1,?1,?2,jsonb(?3))",
                rusqlite::params![kind, subject, detail],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_gap_references
                 (summary_id,gap_kind,subject,evidence_ordinal,ref_role,ref_ordinal,ref_form,unit_key,module_path,kind,namespace,name,origin,macro_name,reason,replay_covered,decided,occurrences)
                 VALUES(1,?1,?2,0,'inventory',0,'foreign',zeroblob(32),?2,'macro','macro','','declaration','m','unknown',1,0,?3)",
                rusqlite::params![kind, subject, i + 1],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_generated_names
                 (summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,module_item,exact_fqn,fqn_ambiguous,name_occurrences)
                 VALUES(1,?1,0,?2,?2,'type',?3,'public',0,?4,0,1)",
                rusqlite::params![subject, i + 1, format!("Gen_{i:03}"), format!("crate.Gen_{i:03}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal)
                 VALUES(1,?1,0)",
                rusqlite::params![subject],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_inherent_impls_surface
                 (summary_id,impl_member_ordinal,impl_site_surface_ordinal,impl_declaration_surface_ordinal,subject_ordinal,subject_form,subject_unit_key,subject_module_path,subject_kind,subject_namespace,subject_name,subject_origin)
                 VALUES(1,0,?1,?1,0,'foreign',zeroblob(32),?2,'struct','type',?3,'declaration')",
                rusqlite::params![i + 1, subject, format!("Item_{i:03}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_trait_endpoints_surface
                 (summary_id,member_ordinal,owner_module_path,relation_surface_ordinal,endpoint_role,endpoint_state,impl_site_surface_ordinal,target_unit_key,target_module_path,target_identity_id,unresolved_spelling,unresolved_reason)
                 VALUES(1,0,?1,?2,'trait','unresolved',0,NULL,NULL,NULL,'Trait','unknown'),
                       (1,0,?1,?2,'subject','resolved',0,zeroblob(32),?1,1,NULL,NULL)",
                rusqlite::params![subject, i + 10],
            )
            .unwrap();
        }

        let expected_default = digests(&conn, 1, &RetentionBudget::for_tests()).unwrap();
        let expected_oracle = oracle::digests(&conn, 1).unwrap();
        assert_eq!(
            expected_default.output_supplement,
            expected_oracle.output_supplement
        );
        assert_eq!(expected_default.interface, expected_oracle.interface);

        // Lower SQLITE_LIMIT_LENGTH far below the aggregate input size of every
        // populated projection (e.g. 200 alternatives alone exceed 100 KB framed).
        const ARTIFICIAL_LIMIT: i32 = 512;
        let previous = conn
            .set_limit(
                rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH,
                ARTIFICIAL_LIMIT,
            )
            .unwrap();
        let over_limit = conn.query_row("SELECT zeroblob(?1)", [ARTIFICIAL_LIMIT + 1], |row| {
            row.get::<_, Vec<u8>>(0)
        });
        let bounded = digests(&conn, 1, &RetentionBudget::for_tests());
        conn.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, previous)
            .unwrap();

        assert!(
            matches!(
                over_limit,
                Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error {
                        code: rusqlite::ErrorCode::TooBig,
                        ..
                    },
                    _
                ))
            ),
            "expected SQLITE_LIMIT_LENGTH={ARTIFICIAL_LIMIT} to reject a 513-byte blob, got {over_limit:?}"
        );
        let bounded =
            bounded.expect("publication digests must succeed under tight SQLITE_LIMIT_LENGTH");
        assert_eq!(bounded.output_supplement, expected_oracle.output_supplement);
        assert_eq!(bounded.interface, expected_oracle.interface);

        // Staging scope is torn down in Rust without executing cleanup SQL.
        assert!(
            ACTIVE_STAGING.with(|cell| cell.borrow().is_none()),
            "thread-local staging scope must be dropped after digests()"
        );

        // Verify mid-query failure releases staged payloads on Drop without any
        // extra SQL statement, even when combine_publication_digests never runs.
        {
            let _scope = StagingScope::enter(&RetentionBudget::for_tests());
            let staged_then_failed: rusqlite::Result<i64> = conn.query_row(
                "SELECT length(zeroblob(
                    (SELECT rust_digest_rows_1(crate_name) FROM rust_resolution_unit_summary_contexts WHERE summary_id = 1) * 0
                    + 1000000000000
                ))",
                [],
                |row| row.get(0),
            );
            assert!(staged_then_failed.is_err());
            let staged_count = ACTIVE_STAGING.with(|cell| {
                cell.borrow()
                    .as_ref()
                    .map_or(0, |staging| staging.slots.len())
            });
            assert_eq!(
                staged_count, 1,
                "first subquery must have staged a slot before the second failed"
            );
        }
        assert!(
            ACTIVE_STAGING.with(|cell| cell.borrow().is_none()),
            "StagingScope::drop must release abandoned payloads without SQL"
        );
    }

    #[test]
    fn scoped_gap_evidence_and_references_stay_out_of_interfaces() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        super::super::output_supplement::tests::authority_fixture(&conn);
        conn.execute_batch("INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
            VALUES(1,'lib','scope','2021','std',jsonb('[]'),1,0)").unwrap();
        let budget = RetentionBudget::for_tests();
        let before = digests(&conn, 1, &budget).unwrap();
        conn.execute_batch(r#"INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'unknown_activation','crate::maybe',jsonb('{"evidence":[{"subject_level":"binding","member_blob":7,"binder_scope":8}]}'));
            INSERT INTO rust_resolution_unit_summary_gap_references(summary_id,gap_kind,subject,evidence_ordinal,ref_role,ref_ordinal,ref_form,unit_key,module_path,kind,namespace,name,origin)
            VALUES(1,'unknown_activation','crate::maybe',0,'target',0,'foreign',zeroblob(32),'crate','function','value','same','declaration')"#).unwrap();
        let local = digests(&conn, 1, &budget).unwrap();
        assert_eq!(before.interface, local.interface);
        assert_ne!(before.output_supplement, local.output_supplement);
        conn.execute_batch(r#"UPDATE rust_resolution_unit_summary_gaps SET detail=jsonb_insert(detail,'$.evidence[#]',jsonb('{"subject_level":"binding","member_blob":0,"binder_scope":0}'));
            INSERT INTO rust_resolution_unit_summary_gap_references(summary_id,gap_kind,subject,evidence_ordinal,ref_role,ref_ordinal,ref_form,unit_key,module_path,kind,namespace,name,origin)
            VALUES(1,'unknown_activation','crate::maybe',1,'target',0,'foreign',zeroblob(32),'crate','function','value','same','declaration')"#).unwrap();
        let mixed = digests(&conn, 1, &budget).unwrap();
        assert_ne!(local.interface, mixed.interface);
        for sql in [
            "UPDATE rust_resolution_unit_summary_gap_references SET name='local_only' WHERE evidence_ordinal=0",
            "UPDATE rust_resolution_unit_summary_gaps SET detail=jsonb_set(detail,'$.evidence[0].namespace',jsonb('[1,2]'))",
        ] {
            conn.execute_batch(sql).unwrap();
            let actual = digests(&conn, 1, &budget).unwrap();
            let expected = oracle::digests(&conn, 1).unwrap();
            assert_eq!(mixed.interface, actual.interface);
            assert_eq!(actual.interface, expected.interface);
            assert_eq!(actual.output_supplement, expected.output_supplement);
        }
    }

    #[test]
    fn gap_evidence_preserves_nested_json_array_and_object_types() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        super::super::output_supplement::tests::authority_fixture(&conn);
        conn.execute_batch(
            r#"INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
               VALUES(1,'lib','nested_json_gap','2021','std',jsonb('[]'),1,0);
               INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
               VALUES(
                 1,
                 'open_export_inventory',
                 'crate::nested',
                 jsonb('{
                   "evidence": [
                     {
                       "subject_level": {"nested": [1, true, "a"]},
                       "reason": "InconsistentPrecedence",
                       "namespace": ["type"],
                       "member_blob": [0],
                       "binder_scope": {"x": 0},
                       "boundary": ["external"],
                       "targets": [
                         {
                           "crate": {"c": 1},
                           "module": ["m"],
                           "name": "T",
                           "binding": {
                             "binding_origin": ["reexport"],
                             "visibility": {"v": "pub"},
                             "restriction": ["crate"]
                           }
                         },
                         {
                           "crate": "dep",
                           "module": "m",
                           "name": "T2",
                           "binding": {
                             "origin": {"orig": "glob"},
                             "visibility": "public",
                             "restriction": null
                           }
                         }
                       ]
                     },
                     {
                       "subject_level": "module",
                       "reason": "UnsupportedMacroGeneratedModule",
                       "namespace": ["macro"],
                       "macro": ["m!"],
                       "replay_covered": true,
                       "decided": false,
                       "kind": {"k": "macro"},
                       "module_path": "crate",
                       "name": ["Gen"],
                       "origin": "invocation",
                       "unit_key": ["AA"],
                       "inventory": {
                         "subject_level": ["binding"],
                         "reason": "OpenBoundary",
                         "macro": {"inner": 1},
                         "replay_covered": false,
                         "decided": true,
                         "kind": "item",
                         "module_path": "crate::m",
                         "name": ["X"],
                         "namespace": {"ns": "value"},
                         "origin": "decl",
                         "unit_key": "BB"
                       }
                     }
                   ]
                 }')
               );"#,
        )
        .unwrap();
        let actual = digests(&conn, 1, &RetentionBudget::for_tests()).unwrap();
        let expected = oracle::digests(&conn, 1).unwrap();
        assert_eq!(
            actual.output_supplement, expected.output_supplement,
            "output_supplement digest must match SQLite JSON subtype handling"
        );
        assert_eq!(
            actual.interface, expected.interface,
            "interface digest must match SQLite JSON subtype handling"
        );

        // Preserve SQLite's exact JSON text bytes for embedded numeric literals
        // (`1e0` vs `1.0`) and distinct numeric literals that collide as f64
        // (both floating-point literals and large integers above 2^53 / 2^64).
        let digest_for_detail = |json_detail: &str| -> Digests {
            conn.execute(
                "UPDATE rust_resolution_unit_summary_gaps
                 SET detail = jsonb(?1)
                 WHERE summary_id = 1 AND gap_kind = 'open_export_inventory' AND subject = 'crate::nested'",
                [json_detail],
            )
            .unwrap();
            let actual = digests(&conn, 1, &RetentionBudget::for_tests()).unwrap();
            let expected = oracle::digests(&conn, 1).unwrap();
            assert_eq!(
                actual.output_supplement, expected.output_supplement,
                "output_supplement mismatch for detail {json_detail}"
            );
            assert_eq!(
                actual.interface, expected.interface,
                "interface mismatch for detail {json_detail}"
            );
            actual
        };

        // 1e0 vs 1.0 inside an embedded object/array.
        let exp_form = digest_for_detail(
            r#"{"evidence":[{"subject_level":{"nested":[1e0]},"reason":"OpenBoundary","namespace":"type"}]}"#,
        );
        let dec_form = digest_for_detail(
            r#"{"evidence":[{"subject_level":{"nested":[1.0]},"reason":"OpenBoundary","namespace":"type"}]}"#,
        );
        assert_ne!(
            exp_form.output_supplement, dec_form.output_supplement,
            "1e0 and 1.0 must stay distinct in output_supplement digest"
        );
        assert_ne!(
            exp_form.interface, dec_form.interface,
            "1e0 and 1.0 must stay distinct in interface digest"
        );

        // Distinct float literals that round to the exact same IEEE-754 f64 (1.0).
        let f64_a = digest_for_detail(
            r#"{"evidence":[{"subject_level":{"nested":[1.00000000000000000001]},"reason":"OpenBoundary","namespace":"type"}]}"#,
        );
        let f64_b = digest_for_detail(
            r#"{"evidence":[{"subject_level":{"nested":[1.00000000000000000002]},"reason":"OpenBoundary","namespace":"type"}]}"#,
        );
        assert_ne!(
            f64_a.output_supplement, f64_b.output_supplement,
            "f64-colliding float literals must stay distinct in output_supplement digest"
        );
        assert_ne!(
            f64_a.interface, f64_b.interface,
            "f64-colliding float literals must stay distinct in interface digest"
        );

        // Distinct large integers (> 2^64) that round to the exact same f64.
        let big_int_a = digest_for_detail(
            r#"{"evidence":[{"subject_level":{"nested":[18446744073709551616]},"reason":"OpenBoundary","namespace":"type"}]}"#,
        );
        let big_int_b = digest_for_detail(
            r#"{"evidence":[{"subject_level":{"nested":[18446744073709551617]},"reason":"OpenBoundary","namespace":"type"}]}"#,
        );
        assert_ne!(
            big_int_a.output_supplement, big_int_b.output_supplement,
            "f64-colliding large integers must stay distinct in output_supplement digest"
        );
        assert_ne!(
            big_int_a.interface, big_int_b.interface,
            "f64-colliding large integers must stay distinct in interface digest"
        );

        // Scalar float and >i64 integer fields, plus escaped JSON inside nested objects.
        let _ = digest_for_detail(
            r#"{"evidence":[{"subject_level":1e20,"reason":"OpenBoundary","namespace":18446744073709551617,"member_blob":0.0,"binder_scope":1.5}]}"#,
        );
        let _ = digest_for_detail(
            r#"{"evidence":[{"subject_level":{"esc":"\u0041\/b"},"reason":"OpenBoundary","namespace":"type"}]}"#,
        );
    }

    #[test]
    fn negative_binding_probes_are_excluded_before_names_aggregate() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        super::super::output_supplement::tests::authority_fixture(&conn);
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
             VALUES(1,'lib','probe_filter','2021','std',jsonb('[]'),1,0);
             INSERT INTO rust_resolution_unit_summary_binding_names(summary_id,owner_handle,namespace,name,complete)
             VALUES(1,0,'value','BlockedName',0);
             INSERT INTO rust_resolution_unit_summary_binding_blockers
             (summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,evidence_member_ordinal)
             VALUES(1,0,'value','BlockedName','OpenBoundary','crate',zeroblob(32),'crate','declaration',99,'local',0);",
        )
        .unwrap();
        for i in 0..200_i64 {
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_binding_names(summary_id,owner_handle,namespace,name,complete)
                 VALUES(1,0,'value',?1,0)",
                [format!("negative_probe_{i:04}")],
            )
            .unwrap();
        }
        // Inspect the staged NamesState produced by the filtered names subquery:
        // only the names backed by an alternative or blocker may be materialized.
        let expected_names: i64 = conn
            .query_row(
                "SELECT count(*) FROM (SELECT o.module_path,n.namespace,n.name,n.complete
                 FROM rust_resolution_unit_summary_binding_owners o
                 CROSS JOIN rust_resolution_unit_summary_binding_names n
                   ON n.summary_id=o.summary_id AND n.owner_handle=o.owner_handle
                 WHERE o.summary_id=1 AND o.kind='module'
                   AND (EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_alternatives a
                               INDEXED BY rust_summary_alternatives_owner
                               WHERE a.summary_id=n.summary_id AND a.owner_handle=n.owner_handle
                                 AND a.namespace=n.namespace AND a.name=n.name)
                     OR EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_blockers b
                               WHERE b.summary_id=n.summary_id AND b.owner_handle=n.owner_handle
                                 AND b.namespace=n.namespace AND b.name=n.name)))",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            (2..10).contains(&expected_names),
            "expected only real names, got {expected_names}"
        );
        {
            let _scope = StagingScope::enter(&RetentionBudget::for_tests());
            let slot: i64 = conn
                .query_row(
                    "SELECT rust_digest_names(n.owner_handle,o.module_path,n.namespace,n.name,n.complete)
                     FROM rust_resolution_unit_summary_binding_owners o
                     CROSS JOIN rust_resolution_unit_summary_binding_names n
                       ON n.summary_id=o.summary_id AND n.owner_handle=o.owner_handle
                     WHERE o.summary_id=1 AND o.kind='module'
                       AND (EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_alternatives a
                                   INDEXED BY rust_summary_alternatives_owner
                                   WHERE a.summary_id=n.summary_id AND a.owner_handle=n.owner_handle
                                     AND a.namespace=n.namespace AND a.name=n.name)
                         OR EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_blockers b
                                   WHERE b.summary_id=n.summary_id AND b.owner_handle=n.owner_handle
                                     AND b.namespace=n.namespace AND b.name=n.name))",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let materialized = ACTIVE_STAGING.with(|cell| {
                let mut borrow = cell.borrow_mut();
                match borrow.as_mut().unwrap().take(slot) {
                    Some(StreamPayload::Names(names)) => names.rows.len(),
                    _ => panic!("expected Names payload"),
                }
            });
            assert_eq!(
                materialized, expected_names as usize,
                "negative binding probes must not be materialized into NamesState"
            );
        }
        let actual = digests(&conn, 1, &RetentionBudget::for_tests()).unwrap();
        let expected = oracle::digests(&conn, 1).unwrap();
        assert_eq!(actual.output_supplement, expected.output_supplement);
        assert_eq!(actual.interface, expected.interface);
    }

    #[test]
    fn conditional_binding_digest_sensitivity_and_damaged_parity() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        super::super::output_supplement::tests::authority_fixture(&conn);
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
             VALUES(1,'lib','sample','2021','std',jsonb('[]'),1,0);
             INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
             VALUES(1,'conditional_binding','crate::pub_item',jsonb('{\"evidence_count\":1,\"evidence\":[{\"subject_level\":\"binding\",\"reason\":\"UnknownActivation\",\"namespace\":\"value\",\"access_domain\":null,\"cfg_condition\":\"atom f\",\"origin_module\":\"crate\",\"rel_path\":\"src/lib.rs\",\"member_blob\":10,\"declaration_id\":1}]}')),
                   (1,'conditional_binding','crate::priv_item',jsonb('{\"evidence_count\":1,\"evidence\":[{\"subject_level\":\"binding\",\"reason\":\"UnknownActivation\",\"namespace\":\"value\",\"access_domain\":\"crate\",\"cfg_condition\":\"atom f\",\"origin_module\":\"crate\",\"rel_path\":\"src/lib.rs\",\"member_blob\":10,\"declaration_id\":2}]}'));",
        )
        .unwrap();
        let check = || {
            let actual = digests(&conn, 1, &RetentionBudget::for_tests()).unwrap();
            let expected = oracle::digests(&conn, 1).unwrap();
            assert_eq!(actual.output_supplement, expected.output_supplement);
            assert_eq!(actual.interface, expected.interface);
            actual
        };
        let base = check();
        // Dense leaf coordinates (`member_blob`, `declaration_id`, `import_ordinal`) must move neither digest.
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps
             SET detail=jsonb_set(detail,'$.evidence[0].member_blob',999,'$.evidence[0].declaration_id',777)
             WHERE summary_id=1 AND gap_kind='conditional_binding' AND subject='crate::pub_item'",
            [],
        )
        .unwrap();
        let dense = check();
        assert_eq!(dense.interface, base.interface);
        assert_eq!(dense.output_supplement, base.output_supplement);
        // Restricted conditional_binding edit moves output_supplement ONLY, never interface.
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps
             SET detail=jsonb_set(detail,'$.evidence[0].cfg_condition','atom g')
             WHERE summary_id=1 AND gap_kind='conditional_binding' AND subject='crate::priv_item'",
            [],
        )
        .unwrap();
        let restricted = check();
        assert_eq!(restricted.interface, base.interface);
        assert_ne!(restricted.output_supplement, base.output_supplement);
        // Public conditional_binding edit moves BOTH interface and output_supplement.
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps
             SET detail=jsonb_set(detail,'$.evidence[0].cfg_condition','atom h')
             WHERE summary_id=1 AND gap_kind='conditional_binding' AND subject='crate::pub_item'",
            [],
        )
        .unwrap();
        let public_changed = check();
        assert_ne!(public_changed.interface, restricted.interface);
        assert_ne!(
            public_changed.output_supplement,
            restricted.output_supplement
        );
        // Damaged rows (mismatched count, non-object element, malformed or non-ancestor access_domain) match oracle and move interface.
        for (label, sql) in [
            ("count mismatch", "jsonb_set(detail,'$.evidence_count',2)"),
            (
                "non-object element",
                "jsonb('{\"evidence_count\":1,\"evidence\":[\"bad\"]}')",
            ),
            (
                "invalid access_domain text",
                "jsonb_set(detail,'$.evidence[0].access_domain','crate::')",
            ),
            (
                "non-ancestor access_domain",
                "jsonb_set(detail,'$.evidence[0].access_domain','crate::unrelated')",
            ),
        ] {
            let before = check();
            conn.execute(
                &format!(
                    "UPDATE rust_resolution_unit_summary_gaps
                     SET detail={sql}
                     WHERE summary_id=1 AND gap_kind='conditional_binding' AND subject='crate::priv_item'"
                ),
                [],
            )
            .unwrap();
            let damaged = check();
            assert_ne!(damaged.interface, before.interface, "{label}");
            assert_ne!(
                damaged.output_supplement, before.output_supplement,
                "{label}"
            );
            // Restore valid restricted row before next case.
            conn.execute(
                "UPDATE rust_resolution_unit_summary_gaps
                 SET detail=jsonb('{\"evidence_count\":1,\"evidence\":[{\"subject_level\":\"binding\",\"reason\":\"UnknownActivation\",\"namespace\":\"value\",\"access_domain\":\"crate\",\"cfg_condition\":\"atom g\",\"origin_module\":\"crate\",\"rel_path\":\"src/lib.rs\",\"member_blob\":10,\"declaration_id\":2}]}')
                 WHERE summary_id=1 AND gap_kind='conditional_binding' AND subject='crate::priv_item'",
                [],
            )
            .unwrap();
        }
        // Identical JSONB detail bytes on two subjects: valid ancestor on crate::a::item
        // (excluded from interface) vs non-ancestor on crate::b::item (included in interface),
        // plus module-level subject module:crate::a.
        let shared = r#"{"evidence_count":1,"evidence":[{"subject_level":"binding","reason":"UnknownActivation","namespace":"value","access_domain":"crate::a","cfg_condition":"atom g","origin_module":"crate::a","rel_path":"src/lib.rs","member_blob":10,"declaration_id":9}]}"#;
        let before_shared = check();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
             VALUES(1,'conditional_binding','crate::a::item',jsonb(?1))",
            [shared],
        )
        .unwrap();
        let with_valid_a = check();
        assert_eq!(
            with_valid_a.interface, before_shared.interface,
            "valid ancestor domain crate::a on crate::a::item stays restricted"
        );
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
             VALUES(1,'conditional_binding','crate::b::item',jsonb(?1))",
            [shared],
        )
        .unwrap();
        let with_non_ancestor_b = check();
        assert_ne!(
            with_non_ancestor_b.interface, with_valid_a.interface,
            "identical detail bytes with non-ancestor domain crate::a on crate::b::item must enter interface"
        );
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
             VALUES(1,'conditional_binding','module:crate::a',jsonb('{\"evidence_count\":1,\"evidence\":[{\"subject_level\":\"module\",\"reason\":\"UnknownActivation\",\"access_domain\":\"crate::a\",\"origin_unit_key\":\"0101010101010101010101010101010101010101010101010101010101010101\",\"origin_module\":\"crate\"}]}'))",
            [],
        )
        .unwrap();
        let with_mod_restricted = check();
        assert_eq!(
            with_mod_restricted.interface, with_non_ancestor_b.interface,
            "module:crate::a with access_domain=crate::a stays restricted"
        );
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps
             SET detail=jsonb_set(detail,'$.evidence[0].access_domain','crate::other')
             WHERE summary_id=1 AND gap_kind='conditional_binding' AND subject='module:crate::a'",
            [],
        )
        .unwrap();
        let with_mod_non_ancestor = check();
        assert_ne!(
            with_mod_non_ancestor.interface, with_mod_restricted.interface,
            "module:crate::a with non-ancestor access_domain=crate::other must enter interface"
        );
        // Removing declaration_id (with import_ordinal absent) invalidates local provenance
        // and must move interface_digest while matching oracle bit-for-bit.
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps
             SET detail=jsonb_remove(detail,'$.evidence[0].declaration_id')
             WHERE summary_id=1 AND gap_kind='conditional_binding' AND subject='crate::pub_item'",
            [],
        )
        .unwrap();
        let with_missing_decl = check();
        assert_ne!(
            with_missing_decl.interface, with_mod_non_ancestor.interface,
            "removing local declaration_id without import_ordinal must move interface digest"
        );
        // Removing access_domain key (absent vs explicit null) must move interface digest.
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps
             SET detail=jsonb('{\"evidence_count\":1,\"evidence\":[{\"subject_level\":\"binding\",\"reason\":\"UnknownActivation\",\"namespace\":\"value\",\"access_domain\":null,\"cfg_condition\":\"atom h\",\"origin_module\":\"crate\",\"rel_path\":\"src/lib.rs\",\"member_blob\":10,\"declaration_id\":1}]}')
             WHERE summary_id=1 AND gap_kind='conditional_binding' AND subject='crate::pub_item'",
            [],
        )
        .unwrap();
        let with_explicit_null_domain = check();
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps
             SET detail=jsonb_remove(detail,'$.evidence[0].access_domain')
             WHERE summary_id=1 AND gap_kind='conditional_binding' AND subject='crate::pub_item'",
            [],
        )
        .unwrap();
        let with_missing_domain_key = check();
        assert_ne!(
            with_missing_domain_key.interface, with_explicit_null_domain.interface,
            "missing access_domain key must hash differently from explicit null access_domain"
        );
        // Boolean member_blob: true must NOT pass as an integer in the fast JSONB decoder.
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps
             SET detail=jsonb('{\"evidence_count\":1,\"evidence\":[{\"subject_level\":\"binding\",\"reason\":\"UnknownActivation\",\"namespace\":\"value\",\"access_domain\":null,\"cfg_condition\":\"atom h\",\"origin_module\":\"crate\",\"rel_path\":\"src/lib.rs\",\"member_blob\":true,\"declaration_id\":1}]}')
             WHERE summary_id=1 AND gap_kind='conditional_binding' AND subject='crate::pub_item'",
            [],
        )
        .unwrap();
        EXACT_GAP_FALLBACK_COUNT.with(|c| c.set(0));
        let with_bool_blob = check();
        assert_eq!(
            EXACT_GAP_FALLBACK_COUNT.with(std::cell::Cell::get),
            0,
            "boolean member_blob should stay on fast JSONB path and still match SQLite oracle"
        );
        assert_ne!(
            with_bool_blob.interface, with_explicit_null_domain.interface,
            "boolean member_blob must not hash as valid integer coordinates"
        );
        // Changing `shadowed` on a public module-level witness (#15292) must move
        // interface and output_supplement digests and match SQLite GAPS_SQL oracle.
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
             VALUES(1,'conditional_binding','module:crate',
                    jsonb('{\"evidence_count\":1,\"evidence\":[{\"subject_level\":\"module\",\"reason\":\"UnknownActivation\",\"origin_unit_key\":\"0101010101010101010101010101010101010101010101010101010101010101\",\"origin_module\":\"crate\",\"access_domain\":null}]}'))",
            [],
        )
        .unwrap();
        let mod_no_shadow = check();
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps
             SET detail=jsonb('{\"evidence_count\":1,\"evidence\":[{\"subject_level\":\"module\",\"reason\":\"UnknownActivation\",\"origin_unit_key\":\"0101010101010101010101010101010101010101010101010101010101010101\",\"origin_module\":\"crate\",\"access_domain\":null,\"shadowed\":[[\"value\",\"foo\"]]}]}')
             WHERE summary_id=1 AND gap_kind='conditional_binding' AND subject='module:crate'",
            [],
        )
        .unwrap();
        let mod_with_shadow = check();
        assert_ne!(
            mod_with_shadow.interface, mod_no_shadow.interface,
            "adding shadowed names to a public module conditional witness must move interface_digest"
        );
        assert_ne!(
            mod_with_shadow.output_supplement, mod_no_shadow.output_supplement,
            "adding shadowed names to a public module conditional witness must move output_supplement_digest"
        );
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps
             SET detail=jsonb('{\"evidence_count\":1,\"evidence\":[{\"subject_level\":\"module\",\"reason\":\"UnknownActivation\",\"origin_unit_key\":\"0101010101010101010101010101010101010101010101010101010101010101\",\"origin_module\":\"crate\",\"access_domain\":null,\"shadowed\":[[\"type\",\"Bar\"],[\"value\",\"foo\"]]}]}')
             WHERE summary_id=1 AND gap_kind='conditional_binding' AND subject='module:crate'",
            [],
        )
        .unwrap();
        let mod_more_shadow = check();
        assert_ne!(
            mod_more_shadow.interface, mod_with_shadow.interface,
            "changing shadowed names on a public module conditional witness must move interface_digest"
        );
    }

    #[test]
    #[ignore = "differential equality proof against an external populated store (set BIFROST_14175_PROOF_DB)"]
    fn publication_digests_match_oracle_on_populated_store() {
        let db_path = std::env::var("BIFROST_14175_PROOF_DB")
            .expect("set BIFROST_14175_PROOF_DB to a populated SQLite cache path");
        let conn =
            Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        register_functions(&conn).unwrap();
        let summary_ids: Vec<i64> = conn
            .prepare("SELECT summary_id FROM resolution_unit_summaries WHERE lang='rust' ORDER BY summary_id")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(!summary_ids.is_empty(), "store has no Rust unit summaries");
        EXACT_GAP_FALLBACK_COUNT.with(|c| c.set(0));
        let t_new_cold = std::time::Instant::now();
        let mut new_digests = Vec::with_capacity(summary_ids.len());
        for &sid in &summary_ids {
            new_digests.push((
                sid,
                digests(&conn, sid, &RetentionBudget::for_tests()).unwrap(),
            ));
        }
        let new_cold_ms = t_new_cold.elapsed().as_secs_f64() * 1000.0;
        let fallbacks = EXACT_GAP_FALLBACK_COUNT.with(std::cell::Cell::get);
        assert_eq!(
            fallbacks, 0,
            "real corpus summaries should stay on the fast JSONB path"
        );
        let t_new_warm = std::time::Instant::now();
        let mut max_sid = (0i64, 0.0f64);
        let mut sid2_ms = None;
        for (sid, prev) in &new_digests {
            let t0 = std::time::Instant::now();
            let again = digests(&conn, *sid, &RetentionBudget::for_tests()).unwrap();
            let dt = t0.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(again.output_supplement, prev.output_supplement);
            assert_eq!(again.interface, prev.interface);
            if dt > max_sid.1 {
                max_sid = (*sid, dt);
            }
            if *sid == 2 {
                sid2_ms = Some(dt);
            }
        }
        let new_warm_ms = t_new_warm.elapsed().as_secs_f64() * 1000.0;
        let t_old = std::time::Instant::now();
        for (sid, actual) in &new_digests {
            let expected_out =
                rust_digest::<Output>(&conn, *sid, &output_projections(), false).unwrap();
            let expected_iface =
                rust_digest::<Interface>(&conn, *sid, &interface_projections(), false).unwrap();
            assert_eq!(
                actual.output_supplement, expected_out,
                "output_supplement digest mismatch on summary_id={sid}"
            );
            assert_eq!(
                actual.interface, expected_iface,
                "interface digest mismatch on summary_id={sid}"
            );
        }
        let oracle_ms = t_old.elapsed().as_secs_f64() * 1000.0;
        eprintln!(
            "PROOF PASS: db={db_path} summaries={} new_cold_ms={new_cold_ms:.2} new_warm_ms={new_warm_ms:.2} sid2_ms={sid2_ms:?} max_sid={max_sid:?} oracle_warm_ms={oracle_ms:.2}",
            summary_ids.len()
        );
    }
}
