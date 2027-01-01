//! Bounded lexical reads for one exact selected resolution inventory.
//!
//! This source borrows the retained reader and mount inventory produced by
//! `resolution_selection`. Construction indexes mount metadata only. Lexical
//! dictionaries, reference seeds, candidate heads, and path children remain
//! demand-loaded, and no read constructs a workspace graph or a compatibility
//! preload.
//!
//! Endpoint classification reads `resolution_member_scope_properties` by its
//! unique `(blob_id, scope_head_node_key)` key because the incumbent batch
//! contract includes that owner. That one companion read is not a general
//! typed source and does not strengthen the legacy semantic contract. Commit D
//! replaces the explicit typed-transfer error at the bottom of this module.

/// The digest of a stage path by runtime key. The identity index
/// `(host_ordinal, identity_digest, runtime_key)` also covers this predicate, and
/// scanning a host's range there is far costlier than this seek.
pub(in crate::analyzer::store) const STAGED_PATH_IDENTITY_SQL: &str = "SELECT identity_digest FROM temp.selected_resolution_stage_path_coordinates INDEXED BY selected_resolution_stage_path_runtime WHERE host_ordinal=?1 AND runtime_key=?2";
const ORDINARY_SYNTHETIC_REFERENCE_SITES_SQL: &str = "SELECT s.site, s.namespace, c.source_occurrence, s.owner FROM resolution_sites s JOIN resolution_rust_reference_contexts c ON c.blob_id=s.blob_id AND c.semantic_key=s.site WHERE s.blob_id=?1 AND s.site IN (SELECT value FROM json_each(?2)) AND s.role=0 AND s.site_kind IS NULL";

use super::resolution_operation::PointReadRowsExt;
use super::resolution_stage::lexical_readers as stage;

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashSet};

use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionCallableReceiverOrigin, ResolutionNamespace, ResolutionScopeId, ResolutionSiteId,
    ResolutionSiteKind,
};

use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use rusqlite::functions::FunctionFlags;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Deserialize;

use crate::CancellationToken;
use crate::analyzer::resolution::{
    BatchCandidateCompletionOutcome, BatchCandidateMatch, BatchCandidateOutcome,
    BatchCandidateRequest, BatchDefinitionNode, BatchEndpointClassification, BatchReferenceSeed,
    BatchResolutionFragmentSource, BindingFragmentId, BindingNodeId, BindingNodeKind,
    CandidatePathIdentity, CompletionReasons, EndpointSignature, FactReferenceSiteMetadata,
    LoweredCandidateDirection, MAX_SOURCE_ROWS_PER_BATCH, PartialPath, PartialPathId,
    PartialScopedSymbol, PrecedenceStep, ReferenceLocalPathEvidence, ReferenceSeed,
    ReferenceSeedBatch, ReferenceSeedReadOutcome, ResolutionCompletion, ResolutionIncompleteReason,
    ResolutionLocalKey, ResolutionLookupSemanticRecipe, ResolutionNodeIdentity,
    ResolutionPathIdentity, ResolutionQuery, ResolutionSemanticIdentity,
    ResolutionStackVariableIdentity, ReverseCandidateGapCoverage,
    ReverseCandidateGapCoverageBuilder, ReverseCandidateGapExclusionPlan, ReverseCandidateGapRow,
    ReverseReferenceSeedRequest, SelectedNodeMount, SelectedNodeProvenance,
    SelectedResolutionMount, SelectedResolutionMountOrdinal, SelectedSemanticLocator,
    SelectedSemanticMount, SelectedSemanticProvenance, SemanticId, SharedNameId,
    SharedNameInterner, StackPattern, StackVariableId, TypeTransferRule, WitnessStep,
    definition_node_identity, reference_node_identity, scope_head_node_identity,
};

use crate::analyzer::structural::{
    BoundaryStatus, CandidateOutcome, CandidateOutcomeKind, PrecedenceTier, RejectionReason,
    ResolutionCompletionKind, ResolutionCompletionReasonKind, ResolutionWitnessKind,
};

use crate::hash::HashMap;

use super::resolution::{
    EndpointLookupShape, endpoint_lookup_shape, json_array, mount_ordinal, nonnegative_i64,
    nonnegative_i64_value, read_resolution_statement, require_selected_mount_record,
};

use super::resolution_prepare::resolution_rows::{
    ParsedEndpointCells, ParsedPathBody, PathBodyContext, RESOLUTION_FORWARD_CANDIDATE_MATCH_SQL,
    RESOLUTION_PATHS_BY_KEY_SQL, RESOLUTION_REVERSE_CANDIDATE_MATCH_SQL,
    RESOLUTION_ROOT_TERMINAL_PATHS_SQL, RESOLUTION_SITES_BY_KEY_SQL, RootKeyBuilder,
    covers_candidate_endpoint, covers_candidate_inventory, decode_lookup_recipe, decode_path_row,
    decode_selected_endpoint, parse_endpoint_cells, parse_path_body,
};

use super::resolution_selection::{
    SelectedResolutionMountInventory, SelectedResolutionMountRecord, SelectedResolutionReadStamp,
};

use super::resolution_typed::SelectedResolutionTypedSource;
use super::selected_read_memo::{ExactReadByteBudget, ExactReadMemo};
use super::{Result as StoreResult, StoreError};

pub(super) fn lookup_scope_step(
    session: &ResolutionSession,
    cancellation: &CancellationToken,
) -> StoreResult<bool> {
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    if session.scope_step() {
        return Ok(true);
    }
    if session.store_failed() {
        return Err(StoreError::new("request already failed reading the store"));
    }
    Ok(false)
}

fn json_array_of_arrays(elements: &[String]) -> String {
    format!("[{}]", elements.join(","))
}

// A reference's runtime ID already carries its ordinary mount and local key.
// Catalog membership and site payload are one indexed question for the batch.
pub(super) const REFERENCE_SITES_BY_KEY_SQL: &str = r#"
SELECT site.site, site.role, site.namespace, site.site_kind, site.start_byte,
       site.end_byte, site.unqualified, site.owner, site.receiver_origin, site.go_spelling_namespace, site.go_definition_namespaces, site.go_package_qualifier, site.prefix
FROM json_each(?2) requested
CROSS JOIN resolution_semantic_catalog catalog
 ON catalog.blob_id=?1 AND catalog.local_key=requested.value
CROSS JOIN resolution_sites site
 ON site.blob_id=catalog.blob_id AND site.site=catalog.local_key
WHERE catalog.identity_digest IS NOT NULL AND site.role=0
"#;

// The lexical walk's pass-through step from `walk.node` to the checkpoint it
// continues to, and its probe for a binding of `walk`'s lead at `walk.node`.
// Confirmation and rename share both relations; each keeps its own row shape.
macro_rules! lexical_walk_step {
    () => {
        r#" CROSS JOIN main.resolution_paths AS path INDEXED BY resolution_paths_forward
   ON path.blob_id=?1 AND path.start_node=walk.node
 CROSS JOIN main.resolution_node_catalog AS endpoint
   ON endpoint.blob_id=path.blob_id AND endpoint.local_key=path.end_node
 WHERE path.start_lead_local IS NULL AND path.start_lead_identity IS NULL
   AND path.end_node>=0 AND path.root_terminal IS NULL
   AND endpoint.kind=1 AND endpoint.semantic_local_key IS NULL
"#
    };
}

macro_rules! lexical_binding_probe {
    () => {
        r#" CROSS JOIN main.resolution_paths AS binding INDEXED BY resolution_paths_forward
   ON binding.blob_id=?1 AND binding.start_node=walk.node
  AND binding.start_lead_local IS walk.lookup_local
  AND binding.start_lead_identity IS walk.lookup_identity
 CROSS JOIN main.resolution_node_catalog AS endpoint
   ON endpoint.blob_id=binding.blob_id AND endpoint.local_key=binding.end_node
  AND endpoint.semantic_local_key IS NOT NULL
 WHERE binding.end_node>=0 AND binding.root_terminal IS NULL
"#
    };
}

// One blob's edited sites in one query: ?2 is a JSON array of site keys and
// ?3 the proposed name's lookup identities. Rename needs only reachability, so
// the walk is a set of checkpoint nodes (recursive UNION, no depth and no lead)
// and the leads are joined at the binding probe. Per file this costs one seed
// per site, one step per distinct reachable checkpoint and one keyed probe per
// checkpoint and lead; UNION also stops on a cycle. Kind 0 rows are bindings
// (declaration bounds, NULL when unresolved); kind 1 rows are sites with no
// starting checkpoint. Both refuse, so the first row in a fixed order is
// reported.
pub(crate) const RENAME_LOCAL_BINDINGS_SQL: &str = concat!(
    r#"
WITH RECURSIVE names(identity_id) AS (
 SELECT CAST(value AS INTEGER) FROM json_each(?3)
), leads(lookup_local,lookup_identity) AS (
 SELECT NULL,identity_id FROM names
 UNION ALL
 SELECT semantic.local_key,NULL
 FROM names
 CROSS JOIN main.resolution_semantic_catalog AS semantic
   ON semantic.blob_id=?1 AND semantic.shared_identity=names.identity_id
), site_checkpoints(site,node) AS (
 SELECT DISTINCT requested.value,path.end_node
 FROM json_each(?2) AS requested
 CROSS JOIN main.resolution_paths AS path INDEXED BY resolution_paths_forward
   ON path.blob_id=?1 AND path.start_node=requested.value
 CROSS JOIN main.resolution_node_catalog AS endpoint
   ON endpoint.blob_id=?1 AND endpoint.local_key=path.end_node
 WHERE endpoint.kind=1 AND endpoint.semantic_local_key IS NULL
   AND (path.end_lead_local IS NOT NULL OR path.end_lead_identity IS NOT NULL)
), reachable(node) AS (
 SELECT node FROM site_checkpoints
 UNION
 SELECT path.end_node
 FROM reachable AS walk
"#,
    lexical_walk_step!(),
    r#"), lexical_walk(lookup_local,lookup_identity,node) AS (
 SELECT leads.lookup_local,leads.lookup_identity,reachable.node
 FROM reachable CROSS JOIN leads
), matched_local_bindings AS MATERIALIZED (
 SELECT endpoint.semantic_local_key
 FROM lexical_walk AS walk
"#,
    lexical_binding_probe!(),
    r#"), missing(site) AS (
 SELECT value FROM json_each(?2)
 EXCEPT
 SELECT site FROM site_checkpoints
)
SELECT kind,name_start_byte,name_end_byte,site FROM (
 SELECT 0 AS kind,declaration.name_start_byte AS name_start_byte,
        declaration.name_end_byte AS name_end_byte,NULL AS site
 FROM matched_local_bindings AS binding
 LEFT JOIN main.resolution_semantic_sites AS semantic_site
   ON semantic_site.blob_id=?1 AND semantic_site.semantic_role='definition'
  AND semantic_site.semantic_key=binding.semantic_local_key
 LEFT JOIN main.source_native_declaration_bridges AS bridge
   ON bridge.blob_id=?1 AND bridge.source_site=semantic_site.source_site
 LEFT JOIN main.source_declarations AS declaration
   ON declaration.blob_id=?1 AND declaration.declaration_id=bridge.declaration_id
 UNION ALL
 SELECT 1,NULL,NULL,site FROM missing
)
ORDER BY kind,name_start_byte IS NULL,name_start_byte,name_end_byte,site
LIMIT 1
"#
);

pub(crate) const REFERENCE_LOCAL_PATH_EVIDENCE_SQL: &str = concat!(
    r#"
WITH RECURSIVE selected_site AS (
 SELECT site.site,site.role,site.namespace,site.site_kind,site.start_byte,
        site.end_byte,site.unqualified,site.owner,site.receiver_origin,
        site.go_spelling_namespace,site.go_definition_namespaces,site.go_package_qualifier
 FROM main.resolution_sites AS site
 WHERE site.blob_id=?1 AND site.site=?2 AND site.role=0
), site_paths AS MATERIALIZED (
 SELECT paths.path,paths.end_node,paths.root_terminal,paths.end_lead_local,
        paths.end_lead_identity,nodes.semantic_local_key,nodes.source_scope,nodes.kind
 FROM main.resolution_paths AS paths INDEXED BY resolution_paths_forward
 LEFT JOIN main.resolution_node_catalog AS nodes
   ON nodes.blob_id=paths.blob_id AND nodes.local_key=paths.end_node
 WHERE paths.blob_id=?1 AND paths.start_node=?2
), lexical_walk(lookup_local,lookup_identity,node,depth) AS (
 SELECT end_lead_local,end_lead_identity,end_node,0
 FROM site_paths
 WHERE end_node>=0 AND semantic_local_key IS NULL
   AND (end_lead_local IS NOT NULL OR end_lead_identity IS NOT NULL)
   AND kind=1
 UNION ALL
 SELECT walk.lookup_local,walk.lookup_identity,path.end_node,walk.depth+1
 FROM lexical_walk AS walk
"#,
    lexical_walk_step!(),
    r#"), matched_local_bindings AS MATERIALIZED (
 SELECT walk.lookup_local,walk.lookup_identity,walk.depth,
        endpoint.semantic_local_key,walk.node AS binding_head
 FROM lexical_walk AS walk
"#,
    lexical_binding_probe!(),
    r#"), root_prefix_sites(candidate_site,prefix_site) AS MATERIALIZED (
 -- The candidate path carries the qualifier semantic key even when no route
 -- row exists. Resolve it to its reference site before reading path starts:
 -- semantic keys and resolution site keys are separate key spaces.
 SELECT root.start_node,semantic.source_site
 FROM main.resolution_paths AS root INDEXED BY resolution_paths_forward
 JOIN main.resolution_semantic_sites AS semantic
   ON semantic.blob_id=root.blob_id AND semantic.semantic_role='reference'
  AND semantic.semantic_key=CAST(json_extract(root.body,'$[4][1]') AS INTEGER)
 JOIN main.resolution_sites AS qualifier
   ON qualifier.blob_id=semantic.blob_id AND qualifier.site=semantic.source_site
  AND qualifier.role=0 AND qualifier.go_package_qualifier=1
 WHERE root.blob_id=?1 AND root.start_node=?2
   AND root.end_node=-1 AND root.root_terminal IS NOT NULL
   AND json_array_length(root.body,'$[4]')>=2
   AND json_type(root.body,'$[4][1]')='integer'
   AND CAST(json_extract(root.body,'$[4][1]') AS INTEGER)>=0
 GROUP BY root.start_node
 HAVING COUNT(DISTINCT semantic.source_site)=1
), prefix_site_paths AS MATERIALIZED (
 SELECT prefix.candidate_site,paths.path,paths.end_node,paths.root_terminal,
        paths.end_lead_local,paths.end_lead_identity,nodes.semantic_local_key,
        nodes.source_scope,nodes.kind
 FROM root_prefix_sites AS prefix
 CROSS JOIN main.resolution_paths AS paths INDEXED BY resolution_paths_forward
   ON paths.blob_id=?1 AND paths.start_node=prefix.prefix_site
 LEFT JOIN main.resolution_node_catalog AS nodes
   ON nodes.blob_id=paths.blob_id AND nodes.local_key=paths.end_node
), prefix_lexical_walk(candidate_site,lookup_local,lookup_identity,node,depth) AS (
 SELECT candidate_site,end_lead_local,end_lead_identity,end_node,0
 FROM prefix_site_paths
 WHERE end_node>=0 AND semantic_local_key IS NULL
   AND (end_lead_local IS NOT NULL OR end_lead_identity IS NOT NULL)
   AND kind=1
 UNION ALL
 SELECT walk.candidate_site,walk.lookup_local,walk.lookup_identity,path.end_node,
        walk.depth+1
 FROM prefix_lexical_walk AS walk
 CROSS JOIN main.resolution_paths AS path INDEXED BY resolution_paths_forward
   ON path.blob_id=?1 AND path.start_node=walk.node
 CROSS JOIN main.resolution_node_catalog AS endpoint
   ON endpoint.blob_id=path.blob_id AND endpoint.local_key=path.end_node
 WHERE path.start_lead_local IS NULL AND path.start_lead_identity IS NULL
   AND path.end_node>=0 AND path.root_terminal IS NULL
   AND endpoint.kind=1 AND endpoint.semantic_local_key IS NULL
), prefix_scope_identities AS MATERIALIZED (
 SELECT DISTINCT walk.candidate_site,walk.node,walk.lookup_identity
 FROM prefix_lexical_walk AS walk
 WHERE walk.node>=0 AND walk.lookup_identity IS NOT NULL
), prefix_matched_bindings AS MATERIALIZED (
 SELECT walk.candidate_site,walk.lookup_local,walk.lookup_identity,walk.depth,
        endpoint.semantic_local_key
 FROM prefix_lexical_walk AS walk
 CROSS JOIN main.resolution_paths AS binding INDEXED BY resolution_paths_forward
   ON binding.blob_id=?1 AND binding.start_node=walk.node
  AND binding.start_lead_local IS walk.lookup_local
  AND binding.start_lead_identity IS walk.lookup_identity
 CROSS JOIN main.resolution_node_catalog AS endpoint
   ON endpoint.blob_id=binding.blob_id AND endpoint.local_key=binding.end_node
  AND endpoint.semantic_local_key IS NOT NULL
 WHERE binding.end_node>=0 AND binding.root_terminal IS NULL
), prefix_binding_depths AS (
 SELECT candidate_site,lookup_local,lookup_identity,MIN(depth) AS depth
 FROM prefix_matched_bindings
 GROUP BY candidate_site,lookup_local,lookup_identity
), prefix_definitions(candidate_site,semantic_local_key) AS (
 SELECT candidate_site,semantic_local_key
 FROM prefix_site_paths
 WHERE end_node>=0 AND semantic_local_key IS NOT NULL
 UNION
 SELECT binding.candidate_site,binding.semantic_local_key
 FROM prefix_matched_bindings AS binding
 JOIN prefix_binding_depths AS nearest
   ON nearest.candidate_site=binding.candidate_site
  AND nearest.lookup_local IS binding.lookup_local
  AND nearest.lookup_identity IS binding.lookup_identity
  AND nearest.depth=binding.depth
), prefix_shadow_definitions(candidate_site,semantic_local_key) AS MATERIALIZED (
 SELECT DISTINCT prefix_definition_row.candidate_site,
        prefix_definition_row.semantic_local_key
 FROM prefix_definitions AS prefix_definition_row
 JOIN selected_site AS site ON site.site=prefix_definition_row.candidate_site
 LEFT JOIN main.resolution_semantic_sites AS semantic
   ON semantic.blob_id=?1
  AND semantic.semantic_key=prefix_definition_row.semantic_local_key
  AND semantic.semantic_role='definition'
 LEFT JOIN main.source_native_declaration_bridges AS bridge
   ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
 LEFT JOIN main.source_declarations AS declaration
   ON declaration.blob_id=bridge.blob_id
  AND declaration.declaration_id=bridge.declaration_id
 WHERE declaration.declaration_id IS NULL
    OR declaration.end_byte<=site.start_byte
)
SELECT site.site,site.role,site.namespace,site.site_kind,site.start_byte,
       site.end_byte,site.unqualified,site.owner,site.receiver_origin,
       site.go_spelling_namespace,site.go_definition_namespaces,site.go_package_qualifier,
       paths.end_node,paths.root_terminal,paths.semantic_local_key,paths.source_scope,
       NULL,NULL,NULL,NULL,NULL,
       EXISTS(
         SELECT 1 FROM main.resolution_package_references AS package_root
           INDEXED BY resolution_package_references_scope
         WHERE package_root.blob_id=?1
           AND package_root.root_scope_key=paths.end_node),
       prefix_definition.semantic_local_key,
       prefix_scope.node,prefix_scope.lookup_identity,NULL,
       (SELECT walk.node FROM lexical_walk AS walk
        CROSS JOIN main.resolution_paths AS binding INDEXED BY resolution_paths_forward
          ON binding.blob_id=?1 AND binding.start_node=walk.node
         AND binding.end_node=paths.end_node
         AND binding.start_lead_local IS walk.lookup_local
         AND binding.start_lead_identity IS walk.lookup_identity
        ORDER BY walk.depth LIMIT 1)
FROM selected_site AS site
LEFT JOIN site_paths AS paths ON TRUE
LEFT JOIN prefix_shadow_definitions AS prefix_definition
  ON prefix_definition.candidate_site=?2
LEFT JOIN prefix_scope_identities AS prefix_scope
  ON prefix_scope.candidate_site=?2
UNION ALL
SELECT site.site,site.role,site.namespace,site.site_kind,site.start_byte,
       site.end_byte,site.unqualified,site.owner,site.receiver_origin,
       site.go_spelling_namespace,site.go_definition_namespaces,site.go_package_qualifier,
       NULL,NULL,NULL,NULL,walk.lookup_local,walk.lookup_identity,walk.depth,
       scope.source_scope,binding.semantic_local_key,
       EXISTS(
         SELECT 1 FROM main.resolution_package_references AS package_root
           INDEXED BY resolution_package_references_scope
         WHERE package_root.blob_id=?1
           AND package_root.root_scope_key=walk.node),
       prefix_definition.semantic_local_key,
       prefix_scope.node,prefix_scope.lookup_identity,walk.node,binding.binding_head
FROM selected_site AS site
CROSS JOIN lexical_walk AS walk
-- CROSS JOIN keeps the walk as the outer loop. With a plain JOIN the planner
-- may put the node catalog outside instead, and then reads every node of the
-- blob once per site. The walk is small, and the lookup below is a key seek.
CROSS JOIN main.resolution_node_catalog AS scope
  ON scope.blob_id=?1 AND scope.local_key=walk.node
LEFT JOIN matched_local_bindings AS binding
  ON binding.lookup_local IS walk.lookup_local
 AND binding.lookup_identity IS walk.lookup_identity
 AND binding.depth=walk.depth
LEFT JOIN prefix_shadow_definitions AS prefix_definition
  ON prefix_definition.candidate_site=?2
LEFT JOIN prefix_scope_identities AS prefix_scope
  ON prefix_scope.candidate_site=?2
"#
);

// Keep the coverage arms disjoint so ORDER BY cannot make SQLite scan every
// gap in a blob. Each arm seeks the existing (blob_id,covers,subject) prefix.
// The planner registry uses this same statement, including stage suppression.
pub(in crate::analyzer::store) fn reference_gap_completions_sql() -> String {
    format!(
        r#"WITH raw_gaps(host,covers,subject,reason_key,origin) AS (
 SELECT :host,fact.covers,fact.subject,:mount_base+fact.reason,reason.origin
 FROM main.resolution_gaps fact
 JOIN main.resolution_gap_reasons reason
   ON reason.blob_id=fact.blob_id AND reason.reason=fact.reason
 WHERE fact.blob_id=:blob AND fact.covers=0 AND fact.subject=0
 UNION ALL
 SELECT :host,fact.covers,fact.subject,:mount_base+fact.reason,reason.origin
 FROM main.resolution_gaps fact
 JOIN main.resolution_gap_reasons reason
   ON reason.blob_id=fact.blob_id AND reason.reason=fact.reason
 WHERE fact.blob_id=:blob AND fact.covers=4
   AND fact.subject IN(SELECT value FROM json_each(:keys))
)
SELECT g.covers,g.subject,g.reason_key,g.origin FROM raw_gaps g
WHERE {} ORDER BY g.covers,g.subject"#,
        super::resolution_stage::frontier_completion::effective_gap_remains_sql()
    )
}

/// Query-owned lexical scope assignments for requested selected nodes.
pub(crate) type NodeSourceScopes =
    HashMap<BindingNodeId, Option<(BindingFragmentId, ResolutionScopeId)>>;

pub(super) fn register_resolution_identity_functions(
    connection: &Connection,
) -> rusqlite::Result<()> {
    connection.create_scalar_function(
        "resolution_node_identity",
        3,
        FunctionFlags::SQLITE_DETERMINISTIC | FunctionFlags::SQLITE_INNOCUOUS,
        |context| {
            let kind = context.get::<Option<String>>(0)?;
            let ordinal = context.get::<Option<i64>>(1)?;
            let key = context.get::<Option<i64>>(2)?;
            let Some(_key) = key else {
                return Ok(None::<Vec<u8>>);
            };
            let identity = match (kind.as_deref(), ordinal) {
                (Some("scope"), Some(ordinal)) => scope_head_node_identity(ResolutionScopeId::new(
                    u32::try_from(ordinal).expect("scope ordinal fits u32"),
                )),
                (Some("reference"), Some(ordinal)) => {
                    reference_node_identity(ResolutionSiteId::new(
                        u32::try_from(ordinal).expect("reference site ordinal fits u32"),
                    ))
                }
                (Some("definition"), Some(ordinal)) => {
                    definition_node_identity(ResolutionSiteId::new(
                        u32::try_from(ordinal).expect("definition site ordinal fits u32"),
                    ))
                }
                // A node the row does not name a producer identity for used
                // to get one invented from its key, which was only correct
                // while `rekey_dense` overwrote a dense node's identity with
                // exactly that value. Nothing translates now, so there is no
                // identity to state and the function says so.
                _ => return Ok(None::<Vec<u8>>),
            };
            Ok(Some(identity.digest().to_vec()))
        },
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SelectedLookupRecipeRequest {
    pub(crate) fragment: BindingFragmentId,
    pub(crate) semantic: SemanticId,
}

#[derive(Debug)]
pub(crate) enum SelectedLookupRecipeReadOutcome {
    Ready(Box<[Option<ResolutionLookupSemanticRecipe>]>),
    Cancelled,
}

// Tier-1 boundary discovery. `resolution_path_endpoint_headers` holds one row
// per distinct (blob, direction, first-symbol identity, fixed symbol count,
// open tail) of a universal-root-rooted partial path, so this join names every
// blob whose interior can hold a match without opening any of them. A request
// whose first symbol does not compare across blobs binds `?2` to NULL and still
// admits the open-tail wildcard rows.
//
// `temp.selected_resolution_scope_mounts` is the request's scope: the whole
// selection for a reverse request and for every request that names no crate,
// and one crate's dependency closure for a forward Rust request. Every
// membership read joins it, so the scope is not a predicate a reader can
// forget.
//
// Each arm states one header shape, so each is a seek of
// `resolution_path_endpoint_headers_search`
// `(direction, identity_id, symbol_fixed_count, open_tail, blob_id)`:
//
// 1. the rows keyed by the request's first symbol, `(direction, identity_id)`;
// 2. the rows with no fixed symbol, which match any first symbol. The schema's
//    `CHECK(symbol_fixed_count > 0 OR identity_id IS NULL)` makes every such
//    row unkeyed, so `identity_id IS NULL` selects nothing away and completes
//    the seek to `(direction, identity_id, symbol_fixed_count)`;
// 3. the wildcard: a request with no fixed symbol and an open tail
//    (`?3 = 0 AND ?4 = 1`) admits every header of its direction.
//
// Arms 1 and 3 each carry a term that names only parameters. SQLite evaluates
// such a term once, before the loop, and skips the arm when it is false, so a
// request pays only for the arms its shape can match. The second arm used to
// fold the wildcard into its predicate: `(?3 = 0 AND ?4 = 1)` in an OR with
// the zero-fixed-symbol test left `direction` as its only seekable term, so
// every execution walked the direction's whole header range. On tract that is
// 7,491 forward or 4,339 reverse rows, about 150 us an execution, to answer a
// probe that the zero-fixed-symbol rows (none on tract) decide.
#[doc(hidden)]
pub const PATH_ENDPOINT_HEADER_MOUNTS_SQL: &str = r#"
SELECT DISTINCT m.mount_ordinal
FROM main.resolution_path_endpoint_headers AS h
CROSS JOIN temp.selected_resolution_mounts AS m
     INDEXED BY selected_resolution_mounts_blob_ordinal
JOIN temp.selected_resolution_scope_mounts AS scope
     ON scope.mount_ordinal = m.mount_ordinal
WHERE h.direction = ?1
  AND ?2 IS NOT NULL
  AND h.identity_id = ?2
  AND (h.symbol_fixed_count = ?3
       OR (h.symbol_fixed_count > ?3 AND ?4 = 1)
       OR (h.symbol_fixed_count < ?3 AND h.open_tail = 1))
  AND m.blob_id = h.blob_id
UNION
SELECT DISTINCT m.mount_ordinal
FROM main.resolution_path_endpoint_headers AS h
     INDEXED BY resolution_path_endpoint_headers_search
CROSS JOIN temp.selected_resolution_mounts AS m
     INDEXED BY selected_resolution_mounts_blob_ordinal
JOIN temp.selected_resolution_scope_mounts AS scope
     ON scope.mount_ordinal = m.mount_ordinal
WHERE h.direction = ?1
  AND h.identity_id IS NULL
  AND h.symbol_fixed_count = 0
  AND (?3 = 0 OR h.open_tail = 1)
  AND m.blob_id = h.blob_id
UNION
SELECT DISTINCT m.mount_ordinal
FROM main.resolution_path_endpoint_headers AS h
CROSS JOIN temp.selected_resolution_mounts AS m
     INDEXED BY selected_resolution_mounts_blob_ordinal
JOIN temp.selected_resolution_scope_mounts AS scope
     ON scope.mount_ordinal = m.mount_ordinal
WHERE ?3 = 0
  AND ?4 = 1
  AND h.direction = ?1
  AND m.blob_id = h.blob_id
"#;

// The same question as `PATH_ENDPOINT_HEADER_MOUNTS_SQL`, asked of one root
// read's mount scope rather than of the whole selection.
//
// The unscoped statement's wildcard arm has no identity predicate: an
// open-tail request with no fixed symbol (`?3 = 0 AND ?4 = 1`) admits every
// blob that carries any endpoint header in its direction, which is exactly the
// shape the scoped root readers send. Filtering that in Rust afterwards still
// charged the caller for the workspace. Here `json_each` over the scope is the
// only thing that can drive the join, so the read costs one primary-key seek
// and one index range per scoped mount and never names a mount the caller may
// not use. `rust_crate_context.rs` already binds a set this way
// (`json_each(gap.detail, '$.imports')`).
//
// The header rows split by identity, because their two blob-leading indexes
// are partial: `..._keyed` covers the rows that name a first-symbol identity
// and `..._unkeyed` the rows that do not, so each branch states which half it
// reads. `CHECK(symbol_fixed_count > 0 OR identity_id IS NULL)` makes every
// keyed row a fixed-symbol row, which is why the keyed branch's wildcard term
// reduces to `?3 = 0 AND ?4 = 1`.
//
// Two scopes meet here and they intersect: `?5` is the root read's own mount
// set, and `temp.selected_resolution_scope_mounts` is the request's, the whole
// selection unless a forward Rust request narrowed it to its crate's
// dependency closure.
#[doc(hidden)]
pub const SCOPED_PATH_ENDPOINT_HEADER_MOUNTS_SQL: &str = r#"
SELECT DISTINCT m.mount_ordinal
FROM json_each(?5) AS root
JOIN temp.selected_resolution_scope_mounts AS scope
     ON scope.mount_ordinal = root.value
JOIN temp.selected_resolution_mounts AS m
     ON m.mount_ordinal = scope.mount_ordinal
JOIN main.resolution_path_endpoint_headers AS h
     INDEXED BY resolution_path_endpoint_headers_keyed
     ON h.blob_id = m.blob_id
    AND h.direction = ?1
    AND h.identity_id IS NOT NULL
WHERE (?3 = 0 AND ?4 = 1)
   OR (?2 IS NOT NULL
       AND h.identity_id = ?2
       AND (h.symbol_fixed_count = ?3
            OR (h.symbol_fixed_count > ?3 AND ?4 = 1)
            OR (h.symbol_fixed_count < ?3 AND h.open_tail = 1)))
UNION
SELECT DISTINCT m.mount_ordinal
FROM json_each(?5) AS root
JOIN temp.selected_resolution_scope_mounts AS scope
     ON scope.mount_ordinal = root.value
JOIN temp.selected_resolution_mounts AS m
     ON m.mount_ordinal = scope.mount_ordinal
JOIN main.resolution_path_endpoint_headers AS h
     INDEXED BY resolution_path_endpoint_headers_unkeyed
     ON h.blob_id = m.blob_id
    AND h.direction = ?1
    AND h.identity_id IS NULL
WHERE (?3 = 0 AND (h.symbol_fixed_count = 0 OR ?4 = 1))
   OR (h.symbol_fixed_count = 0 AND h.open_tail = 1)
"#;

// Tier-1 terminal discovery for the root-import demand. The header holds one
// row per distinct (blob, direction, last-symbol identity, fixed symbol count)
// of a universal-root-terminated partial path; the demand needs at least three
// fixed symbols, which is the shape a root import half carries.
pub(super) const PATH_TERMINAL_HEADER_MOUNTS_SQL: &str = r#"
SELECT DISTINCT m.mount_ordinal
FROM main.resolution_path_terminal_headers AS h
CROSS JOIN temp.selected_resolution_mounts AS m
     INDEXED BY selected_resolution_mounts_blob_ordinal
JOIN temp.selected_resolution_scope_mounts AS scope
     ON scope.mount_ordinal = m.mount_ordinal
WHERE h.direction = 'reverse'
  AND h.identity_id = ?1
  AND h.symbol_fixed_count >= 3
  AND m.blob_id = h.blob_id
"#;

// One candidate direction's operation-wide unconditional completion, from
// `resolution_gaps` (milestone 6, port block 3, lane GR).
//
// A fragment-blocking gap and a candidate-inventory gap both qualify every
// candidate read of their own blob without naming an endpoint, so the box is a
// property of the selection and the direction alone. Each row carries the
// gap's blob-local reason key, which the reader remounts on that blob's own
// fragment, so the whole box is one indexed query and no blob's interior is
// produced to state it.
//
// The key is the question. `resolution_gaps` is keyed
// `(blob_id, covers, subject, lookup, gap)`, so "this blob's fragment-wide
// gaps of this direction" is two primary-key prefix seeks: `covers = 0`, the
// gaps that block the whole fragment in both directions, and `covers = 2` or
// `3`, this direction's candidate inventory. That is the same pair of row sets
// the deleted `resolution_candidate_gap_headers` held under
// `coverage_scope = 'fragment'`, with no index of its own and no text column.
//
// Completion honesty under a narrowed scope: a gap in a blob the request
// cannot bind into cannot qualify that request's answer, because nothing that
// blob hides was ever a candidate. A gap in a blob inside the scope still
// does, and the scope join is what separates the two. Narrowing therefore
// removes reasons that were never about this request; it can never turn a gap
// inside the scope into completeness, because a mount inside the scope is a
// row of `temp.selected_resolution_scope_mounts` and the join keeps it.
//
// The scope is what the read walks. Driving from the gap table instead would
// make one execution walk every gap the workspace holds for that direction
// (122,728 rows on tract), so the cost would be a property of the workspace
// and not of the request. Driving from the scope makes it one seek per
// in-scope mount, and a mount the request cannot bind into costs nothing.
//
// Why the partial index and not the primary key. `resolution_gaps` is keyed
// `(blob_id, covers, ...)`, so a seek for a `covers` a blob has no row of
// still descends that blob's rows before it fails: on tract the forward
// direction has no fragment-wide gap at all and the read paid 958 b-tree
// descents to say so, where the deleted header table's index led on
// `direction` and answered the same empty question in one trivial probe per
// mount (0.15 ms against 1.75 ms, measured on the two stores). Leading on
// `covers` restores that, and the index is partial and narrow -- 132,435 of
// tract's 866,258 gap rows, 2.29 MB -- because the fragment-wide question is
// the only one that asks it. `h.covers <= 3` is what lets SQLite prove the
// partial index applies; it selects nothing away, because the two `covers`
// this statement binds are 0 and 2 or 3.
//
// No `DISTINCT`: one blob's rows of one `covers` differ in `gap`, and the
// reader sorts and dedups the reasons it builds.
#[doc(hidden)]
pub const CANDIDATE_GAP_UNCONDITIONAL_SQL: &str = r#"
SELECT m.mount_ordinal, h.reason, (SELECT origin FROM main.resolution_gap_reasons r WHERE r.blob_id=h.blob_id AND r.reason=h.reason)
FROM temp.selected_resolution_scope_mounts AS scope
CROSS JOIN temp.selected_resolution_mounts AS m
     ON m.mount_ordinal = scope.mount_ordinal
CROSS JOIN main.resolution_gaps AS h
     INDEXED BY resolution_gaps_fragment_wide
     ON h.covers <= 3
    AND h.covers IN (0, ?1)
    AND h.blob_id = m.blob_id
"#;

// Restrict the indexed gap read to the mounts this candidate visit admits.
pub(super) const CANDIDATE_GAP_UNCONDITIONAL_IN_MOUNTS_SQL: &str = r#"
SELECT m.mount_ordinal, h.reason, (SELECT origin FROM main.resolution_gap_reasons r WHERE r.blob_id=h.blob_id AND r.reason=h.reason)
FROM json_each(?2) AS wanted
CROSS JOIN temp.selected_resolution_scope_mounts AS scope
     ON scope.mount_ordinal = wanted.value
CROSS JOIN temp.selected_resolution_mounts AS m
     ON m.mount_ordinal = scope.mount_ordinal
CROSS JOIN main.resolution_gaps AS h
     INDEXED BY resolution_gaps_fragment_wide
     ON h.covers <= 3
    AND h.covers IN (0, ?1)
    AND h.blob_id = m.blob_id
UNION ALL
SELECT -1, 0, 0
WHERE NOT EXISTS (
    SELECT 1 FROM main.resolution_gaps AS absent
         INDEXED BY resolution_gaps_fragment_wide
    WHERE absent.covers <= 3 AND absent.covers IN (0, ?1)
)
"#;

// One candidate direction's finite boundary-rooted lookup set. Every request
// takes lookup 0, the unkeyed bucket, and requests with a fixed shared name add
// only that lookup. The partial index is ordered
// `(covers, blob_id, lookup, reason)` for rows whose subject is the universal
// root, so binding all three leading columns reads only the requested buckets
// in each in-scope mount. Open-tail requests use the all-lookups statement
// below because their selector deliberately admits every shared lookup.
// `INDEXED BY` keeps the primary-key path from walking a blob's unrelated gap
// rows to reach these roots or prove a miss. Scope mounts drive both
// statements, so gaps outside the request closure do not qualify the answer.
// First seek the coverage bucket once. An empty bucket cannot contribute any
// mounted rows; driving from its existence avoids walking every scope mount
// and requested lookup just to prove that global absence. For nonempty buckets,
// scope still drives the selective (covers, blob_id, lookup) header seeks.
pub(super) const CANDIDATE_GAP_BOUNDARY_BRANCHES_SQL: &str = r#"
SELECT m.mount_ordinal, h.lookup, h.reason, (SELECT origin FROM main.resolution_gap_reasons r WHERE r.blob_id=h.blob_id AND r.reason=h.reason)
FROM (
  SELECT 1 FROM main.resolution_gaps AS available
       INDEXED BY resolution_gaps_root_branches
  WHERE available.subject = -1 AND available.covers = ?1
  LIMIT 1
) AS root_bucket
CROSS JOIN temp.selected_resolution_scope_mounts AS scope
CROSS JOIN temp.selected_resolution_mounts AS m
     ON m.mount_ordinal = scope.mount_ordinal
CROSS JOIN json_each(?2) AS requested
CROSS JOIN main.resolution_gaps AS h
     INDEXED BY resolution_gaps_root_branches
     ON h.subject = -1
    AND h.covers = ?1
    AND h.blob_id = m.blob_id
    AND h.lookup = requested.value
"#;

// The same two reads for a scoped visit. A visit that names its mounts keeps
// only those mounts' boundary rows (the caller filters by scope after the
// read), so reading every scope mount's rows only to drop them returned
// about 66,000 rows per execution for a one-mount Go import visit. The mount
// list drives the join; the request-scope join keeps the closure rule.
pub(super) const CANDIDATE_GAP_BOUNDARY_BRANCHES_IN_MOUNTS_SQL: &str = r#"
SELECT m.mount_ordinal, h.lookup, h.reason, (SELECT origin FROM main.resolution_gap_reasons r WHERE r.blob_id=h.blob_id AND r.reason=h.reason)
FROM json_each(?3) AS wanted
CROSS JOIN temp.selected_resolution_scope_mounts AS scope
     ON scope.mount_ordinal = wanted.value
CROSS JOIN temp.selected_resolution_mounts AS m
     ON m.mount_ordinal = scope.mount_ordinal
CROSS JOIN json_each(?2) AS requested
CROSS JOIN main.resolution_gaps AS h
     INDEXED BY resolution_gaps_root_branches
     ON h.subject = -1
    AND h.covers = ?1
    AND h.blob_id = m.blob_id
    AND h.lookup = requested.value
"#;

pub(super) const CANDIDATE_GAP_BOUNDARY_BRANCHES_ALL_IN_MOUNTS_SQL: &str = r#"
SELECT m.mount_ordinal, h.lookup, h.reason, (SELECT origin FROM main.resolution_gap_reasons r WHERE r.blob_id=h.blob_id AND r.reason=h.reason)
FROM json_each(?2) AS wanted
CROSS JOIN temp.selected_resolution_scope_mounts AS scope
     ON scope.mount_ordinal = wanted.value
CROSS JOIN temp.selected_resolution_mounts AS m
     ON m.mount_ordinal = scope.mount_ordinal
CROSS JOIN main.resolution_gaps AS h
     INDEXED BY resolution_gaps_root_branches
     ON h.subject = -1
    AND h.covers = ?1
    AND h.blob_id = m.blob_id
"#;

// An open-tail selector has no finite lookup set; its completion is the union
// of every keyed bucket plus lookup 0, so it necessarily reads all root rows.
pub(super) const CANDIDATE_GAP_BOUNDARY_BRANCHES_ALL_SQL: &str = r#"
SELECT m.mount_ordinal, h.lookup, h.reason, (SELECT origin FROM main.resolution_gap_reasons r WHERE r.blob_id=h.blob_id AND r.reason=h.reason)
FROM temp.selected_resolution_scope_mounts AS scope
CROSS JOIN temp.selected_resolution_mounts AS m
     ON m.mount_ordinal = scope.mount_ordinal
CROSS JOIN main.resolution_gaps AS h
     INDEXED BY resolution_gaps_root_branches
     ON h.subject = -1
    AND h.covers = ?1
    AND h.blob_id = m.blob_id
"#;

// One mount's candidate-endpoint branch coverage, for the endpoint nodes one
// batch names (milestone 6, port block 3, lane GR).
//
// This is the read that lets `lazy_candidate_completion` stop opening a blob.
// It used to run the blob's whole candidate match with a discard callback and
// keep only the completion the visit returned, so every request matched its
// candidates twice: once to learn its branch completion and once, through
// `lazy_candidate_matches`, for the rows. Against the rows it is one seek per
// endpoint node.
//
// Fixed-symbol requests seek the unkeyed bucket and their exact lookup bucket.
// Only an open tail with no fixed symbol reads every lookup for its subject.
// The caller deduplicates both key arrays and removes exact keys for subjects
// already covered by the all-lookup arm, so UNION ALL cannot duplicate a row.
pub(super) const CANDIDATE_GAP_ENDPOINT_BRANCHES_SQL: &str = r#"
SELECT h.subject, h.lookup, h.reason, (SELECT origin FROM main.resolution_gap_reasons r WHERE r.blob_id=h.blob_id AND r.reason=h.reason)
FROM json_each(?3) AS requested
CROSS JOIN main.resolution_gaps AS h
  ON h.blob_id = ?1 AND h.covers = ?2
 AND h.subject = json_extract(requested.value, '$[0]')
 AND h.lookup = json_extract(requested.value, '$[1]')
UNION ALL
SELECT h.subject, h.lookup, h.reason, (SELECT origin FROM main.resolution_gap_reasons r WHERE r.blob_id=h.blob_id AND r.reason=h.reason)
FROM json_each(?4) AS requested
CROSS JOIN main.resolution_gaps AS h
  ON h.blob_id = ?1 AND h.covers = ?2 AND h.subject = requested.value
"#;

// Whether a selected member implements a trait contract, on its own blob.
//
// The producer writes one contract reference for every member of a declared
// trait implementation with a lowered trait reference. Lowering withholds the
// trait half of an impl from an embedded macro fragment, so such a member has
// no row here; today it also has no selected definition, so the selected
// inverse already reports its inventory incomplete before this read runs.
pub(super) const RUST_UNENUMERABLE_MEMBER_DISPATCH_SQL: &str = "SELECT EXISTS(SELECT 1 FROM resolution_contract_references WHERE blob_id=?1 AND definition=?2)";

// The lowest selected mount ordinal one blob is mounted at.
//
// `selected_resolution_mounts_blob_ordinal` is `(blob_id, mount_ordinal)`, so
// this is the first row of one index range and the selection never has to be
// indexed by blob in Rust to answer it.
pub(super) const SELECTED_MOUNT_OF_BLOB_SQL: &str = r#"
SELECT m.mount_ordinal
FROM temp.selected_resolution_mounts AS m
     INDEXED BY selected_resolution_mounts_blob_ordinal
WHERE m.blob_id = ?1
ORDER BY m.mount_ordinal
LIMIT 1
"#;

// Question #10's third field: which definition owns the member scope whose
// head is this node.
//
// `resolution_member_scope_properties` already carries
// `UNIQUE(blob_id, scope_head_node_key)`, so this is one seek per key over an
// index that exists; port block 2 adds no index for it.
//
// The keys drive it. Written as `scope_head_node_key IN (SELECT value FROM
// json_each(?2))` SQLite built a bloom filter and read the blob's whole
// prefix instead, so the cost was a property of the blob and not of the
// batch; `CROSS JOIN` from `json_each` is what makes it one two-column seek
// per key, and the plan pin is what holds it there.
pub(super) const SCOPE_OWNERS_BY_NODE_SQL: &str = r#"
SELECT p.scope_head_node_key, p.definition_semantic_key, p.scope_kind
FROM json_each(?2) AS k
CROSS JOIN main.resolution_member_scope_properties AS p
     ON p.blob_id = ?1
    AND p.scope_head_node_key = k.value
"#;

pub(super) const MEMBER_SCOPE_OWNERS_BY_NODE_SQL: &str = r#"
SELECT p.scope_head_node_key, p.definition_semantic_key, p.scope_kind
FROM json_each(?2) AS k
CROSS JOIN main.resolution_member_scope_properties AS p
     ON p.blob_id = ?1
    AND p.scope_head_node_key = k.value
    AND p.scope_kind = 'type_body'
"#;

// The sentinel asks one question of the whole selection -- does every selected
// mount still have its own exact complete interior -- and the answer is two
// counts. `resolution_fragment_interiors` is keyed on `blob_id` alone, so the
// left join produces exactly one row per selected mount: the first count is
// the selection's size as the temp table holds it, and the second counts the
// mounts whose interior still matches. Aggregating in SQLite keeps the read
// one row whatever the selection's size, where the row-by-row form decoded a
// mount ordinal per mount and looked each one up again in an inventory the
// temp table's primary key already agrees with.
const SELECTED_INTERIOR_VALIDATION_SQL: &str = r#"
SELECT COUNT(*), COUNT(interior.blob_id)
FROM temp.selected_resolution_mounts AS m
LEFT JOIN main.resolution_fragment_interiors AS interior
  ON interior.blob_id = m.blob_id
 AND interior.lang = m.storage_language
 AND interior.semantic_language = m.semantic_language
 AND interior.producer_epoch = m.producer_epoch
 AND interior.interior_digest = m.interior_digest
 AND interior.publication_state = 'complete'
"#;

pub use brokk_bifrost_resolution::operation::jvm::{
    SelectedSemanticLookupOutcome, SelectedSemanticSite,
};

#[derive(Debug)]
struct BoundaryPresenceDirectory {
    stamp: SelectedResolutionReadStamp,
    mounts: HashSet<SelectedResolutionMountOrdinal>,
}

type BoundaryWildcardProbeMask = for<'selection, 'store> fn(
    &SelectedResolutionLexicalSource<'selection, 'store>,
    &[CandidateProbe],
    &CancellationToken,
) -> StoreResult<Option<Vec<bool>>>;

/// One candidate direction's unconditional completion box, published once as a
/// shared completion base.
///
/// The box is the union of every in-scope blob's fragment-wide gap reasons, so
/// it is the same value for every candidate read of that direction in one
/// operation, and on a workspace of tract's size it is about 122,000 reasons.
/// Every request then combines it with a small per-reference completion
/// thousands of times. Built raw, each of those combines copied, sorted and
/// set-inserted the whole box, which is where a profile of a warm tract
/// `usage_graph` spent about half its CPU. Built as a shared base, each one is
/// a merge of two sparse deltas over one `Arc`, and every combine site in the
/// engine already takes that path when it sees a shared value.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct UnconditionalCandidateBox {
    /// The whole box: a shared base with no removals and no additions. This is
    /// what a read with no scope and no restated mount returns, by cloning the
    /// handle.
    #[doc(hidden)]
    pub whole: ResolutionCompletion,
    /// The selected mount position each base reason came from, in the base's
    /// own order, so a scoped or restated read names the positions it drops
    /// without rebuilding the set.
    #[doc(hidden)]
    pub positions: Box<[usize]>,
}

// Persisted-only reads: capsule commits do not change gaps or paths in main.
// Scope identifies the active crate closure. Direct TEMP writes can change
// mount/scope rows without moving that identity, so include their epoch too.
// The owning operation fixes the selection and immutable blob facts.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct UnconditionalCandidateReadKey {
    pub(crate) mounts: Option<Box<[SelectedResolutionMountOrdinal]>>,
    pub(crate) direct_write_epoch: u64,
    pub(crate) scope: [u8; 32],
    pub(crate) direction: usize,
}

type ContextPathRows = Vec<(CandidatePathIdentity, PartialPath)>;

type ContextPathsMemo = RefCell<
    ExactReadMemo<ContextPathReadKey, std::rc::Rc<Vec<(CandidatePathIdentity, PartialPath)>>>,
>;

/// The shared memo of reverse candidate rows read for one selected context.
pub(crate) type ReverseCandidateRowsMemo = std::rc::Rc<
    RefCell<ExactReadMemo<ReverseCandidateReadKey, std::rc::Rc<Vec<Vec<OfferedCandidateRow>>>>>,
>;

fn offered_candidate_rows_bytes(
    key_base_bytes: usize,
    arrays: &[Vec<String>],
    rows: &[Vec<OfferedCandidateRow>],
) -> usize {
    let key_bytes = key_base_bytes
        .saturating_add(
            arrays
                .len()
                .saturating_mul(std::mem::size_of::<Vec<String>>()),
        )
        .saturating_add(
            arrays
                .iter()
                .map(|array| {
                    array
                        .capacity()
                        .saturating_mul(std::mem::size_of::<String>())
                        .saturating_add(array.iter().map(String::capacity).sum::<usize>())
                })
                .sum::<usize>(),
        );
    let value_bytes = std::mem::size_of::<Vec<Vec<OfferedCandidateRow>>>()
        .saturating_add(
            rows.len()
                .saturating_mul(std::mem::size_of::<Vec<OfferedCandidateRow>>()),
        )
        .saturating_add(
            rows.iter()
                .map(|group| {
                    group
                        .capacity()
                        .saturating_mul(std::mem::size_of::<OfferedCandidateRow>())
                        .saturating_add(
                            group
                                .iter()
                                .map(|row| row.endpoint.estimated_heap_bytes())
                                .sum::<usize>(),
                        )
                })
                .sum::<usize>(),
        );
    key_bytes.saturating_add(value_bytes)
}

fn boundary_candidate_branches_bytes(
    key: &BoundaryCandidateReadKey,
    branches: &BoundaryCandidateBranches,
) -> usize {
    let key_bytes = std::mem::size_of::<BoundaryCandidateReadKey>()
        .saturating_add(key.lookup_set.as_ref().map_or(0, |v| {
            v.capacity().saturating_mul(std::mem::size_of::<i64>())
        }))
        .saturating_add(key.visit_mounts.as_ref().map_or(0, |v| {
            v.capacity().saturating_mul(std::mem::size_of::<u32>())
        }));
    let entry_size = std::mem::size_of::<(usize, ResolutionIncompleteReason)>();
    let value_bytes = std::mem::size_of::<BoundaryCandidateBranches>()
        .saturating_add(branches.unkeyed.capacity().saturating_mul(entry_size))
        .saturating_add(branches.by_shared_lookup.capacity().saturating_mul(
            std::mem::size_of::<(SharedNameId, Vec<(usize, ResolutionIncompleteReason)>)>() + 1,
        ))
        .saturating_add(
            branches
                .by_shared_lookup
                .values()
                .map(|bucket| bucket.capacity().saturating_mul(entry_size))
                .sum::<usize>(),
        );
    key_bytes.saturating_add(value_bytes)
}

fn unconditional_candidate_box_bytes(
    key: &UnconditionalCandidateReadKey,
    published: &UnconditionalCandidateBox,
) -> usize {
    std::mem::size_of::<UnconditionalCandidateReadKey>()
        .saturating_add(key.mounts.as_ref().map_or(0, |v| {
            v.len()
                .saturating_mul(std::mem::size_of::<SelectedResolutionMountOrdinal>())
        }))
        .saturating_add(std::mem::size_of::<UnconditionalCandidateBox>())
        .saturating_add(published.positions.len().saturating_mul(
            std::mem::size_of::<usize>() + std::mem::size_of::<ResolutionIncompleteReason>(),
        ))
}

fn context_path_rows_bytes(
    key_bytes: usize,
    rows: &[(CandidatePathIdentity, PartialPath)],
) -> usize {
    let mut heap = super::cache_budget::RetainedHeap::default();
    heap.add(key_bytes);
    heap.add(
        rows.len()
            .saturating_mul(std::mem::size_of::<(CandidatePathIdentity, PartialPath)>()),
    );
    for (_, path) in rows {
        path.charge_retained(&mut heap);
    }
    heap.bytes()
}

type JvmRootPresenceReadKey = (String, [u8; 32], (u64, u64));

pub(crate) struct JvmRootPresenceReadMemo {
    entries: ExactReadMemo<JvmRootPresenceReadKey, MemoizedRootPresence>,
    opening_scope: [u8; 32],
    opening_stage_epoch: (u64, u64),
}

// A cancelled read returns before memo admission. The only admitted NotReady
// comes from the selected package-member uncertainty query.
#[derive(Clone, Copy)]
enum MemoizedRootPresence {
    Ready(bool),
    OpenInventory,
}

impl MemoizedRootPresence {
    fn presence(self) -> crate::analyzer::resolution::JvmSelectedRootPresence {
        match self {
            Self::Ready(value) => {
                crate::analyzer::resolution::JvmSelectedRootPresence::Ready(value)
            }
            Self::OpenInventory => crate::analyzer::resolution::JvmSelectedRootPresence::NotReady,
        }
    }

    fn exported_presence(self) -> crate::analyzer::resolution::JvmSelectedRootPresence {
        let presence = self.presence();
        assert!(
            presence != crate::analyzer::resolution::JvmSelectedRootPresence::NotReady
                || matches!(self, Self::OpenInventory),
            "a cancelled root-presence read cannot be exported"
        );
        presence
    }
}

impl JvmRootPresenceReadMemo {
    pub(crate) fn new(opening_scope: [u8; 32], opening_stage_epoch: (u64, u64)) -> Self {
        Self {
            entries: ExactReadMemo::default(),
            opening_scope,
            opening_stage_epoch,
        }
    }

    fn get(
        &self,
        key: &JvmRootPresenceReadKey,
    ) -> Option<crate::analyzer::resolution::JvmSelectedRootPresence> {
        self.entries
            .get(key)
            .copied()
            .map(MemoizedRootPresence::presence)
    }

    fn insert(&mut self, key: JvmRootPresenceReadKey, value: MemoizedRootPresence) {
        use brokk_bifrost_core::analyzer::Language;
        assert!(
            [Language::Java, Language::Kotlin, Language::Scala]
                .into_iter()
                .filter_map(brokk_bifrost_jvm::intrinsics::implicit_superclass_root)
                .any(|root| root == key.0)
        );
        assert_eq!(
            key.1, self.opening_scope,
            "JVM root presence requires the whole selected scope"
        );
        assert_eq!(
            key.2, self.opening_stage_epoch,
            "JVM root presence requires the opening stage epoch"
        );
        assert!(
            self.entries.insert_bounded(key, value),
            "the finite JVM root presence memo must admit every consumed answer"
        );
    }

    pub(crate) fn consumed(
        &self,
    ) -> Vec<(String, crate::analyzer::resolution::JvmSelectedRootPresence)> {
        self.entries
            .iter()
            .map(|((root, scope, epoch), presence)| {
                assert_eq!(*scope, self.opening_scope);
                assert_eq!(*epoch, self.opening_stage_epoch);
                (root.clone(), presence.exported_presence())
            })
            .collect()
    }

    pub(crate) fn drain(
        &mut self,
    ) -> Vec<(String, crate::analyzer::resolution::JvmSelectedRootPresence)> {
        let entries = std::mem::take(&mut self.entries);
        entries
            .iter()
            .map(|((root, scope, epoch), presence)| {
                assert_eq!(*scope, self.opening_scope);
                assert_eq!(*epoch, self.opening_stage_epoch);
                (root.clone(), presence.exported_presence())
            })
            .collect()
    }
}

// Only reverse reads use this memo, hence one SQL shape and decoding direction.
// Arrays are the exact ordered SQL inputs; fragment also fixes remounted IDs.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ReverseCandidateReadKey {
    pub(crate) direct_write_epoch: u64,
    pub(crate) scope: [u8; 32],
    pub(crate) fragment: BindingFragmentId,
    pub(crate) blob_id: i64,
    pub(crate) request_count: usize,
    pub(crate) arrays: Vec<Vec<String>>,
}

/// Forward candidate SQL reads only persisted paths. Stage writes change
/// later admission, not these raw rows.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ForwardCandidateReadKey {
    pub(crate) fragment: BindingFragmentId,
    pub(crate) blob_id: i64,
    pub(crate) request_count: usize,
    pub(crate) arrays: Vec<Vec<String>>,
}

#[derive(Hash, PartialEq, Eq)]
struct ContextReadIdentity {
    selection: [u8; 32],
    request: u64,
    stage: (u64, u64),
    context_id: i64,
}

#[derive(Hash, PartialEq, Eq)]
struct ContextPathReadKey {
    identity: ContextReadIdentity,
    candidates: Vec<CandidatePathIdentity>,
}

pub(crate) use brokk_bifrost_resolution::graph_stage::GraphStageReaderStats;

/// Exact lexical answers shared by one semantic operation or one graph-stage unit.
/// Graph-stage instances are removed by the unit guard before the next unit.
#[doc(hidden)]
pub struct UnconditionalCandidateCache {
    gap_boxes: std::rc::Rc<
        RefCell<ExactReadMemo<UnconditionalCandidateReadKey, UnconditionalCandidateBox>>,
    >,
    reverse_rows: ReverseCandidateRowsMemo,
    context_paths: ContextPathsMemo,
    context_snapshots: RefCell<ExactReadMemo<ContextReadIdentity, ContextPathRows>>,
    graph_stage_read_batch_size: Option<usize>,
    graph_stage_reader_stats: Cell<GraphStageReaderStats>,
    offered_hits: Cell<usize>,
    offered_misses: Cell<usize>,
}

impl UnconditionalCandidateCache {
    pub(crate) fn exceeds_bounds(&self, max_entries: usize, max_bytes: usize) -> bool {
        let gap_boxes = self.gap_boxes.borrow();
        let reverse_rows = self.reverse_rows.borrow();
        let context_paths = self.context_paths.borrow();
        let context_snapshots = self.context_snapshots.borrow();
        let entries =
            gap_boxes.len() + reverse_rows.len() + context_paths.len() + context_snapshots.len();
        let bytes = gap_boxes.weighed_bytes()
            + reverse_rows.weighed_bytes()
            + context_paths.weighed_bytes()
            + context_snapshots.weighed_bytes();
        entries > max_entries || bytes > max_bytes
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn is_empty_for_test(&self) -> bool {
        self.gap_boxes.borrow().is_empty()
            && self.reverse_rows.borrow().is_empty()
            && self.context_paths.borrow().is_empty()
            && self.context_snapshots.borrow().is_empty()
    }

    #[doc(hidden)]
    pub fn for_operation() -> Self {
        Self::new(None)
    }

    pub(crate) fn for_graph_stage(read_batch_size: usize) -> Self {
        assert!((1..=MAX_SOURCE_ROWS_PER_BATCH).contains(&read_batch_size));
        Self::new(Some(read_batch_size))
    }

    fn new(graph_stage_read_batch_size: Option<usize>) -> Self {
        Self {
            gap_boxes: std::rc::Rc::new(RefCell::new(ExactReadMemo::default())),
            reverse_rows: std::rc::Rc::new(RefCell::new(ExactReadMemo::default())),
            context_paths: RefCell::new(ExactReadMemo::default()),
            context_snapshots: RefCell::new(ExactReadMemo::default()),
            graph_stage_read_batch_size,
            graph_stage_reader_stats: Cell::new(GraphStageReaderStats::default()),
            offered_hits: Cell::new(0),
            offered_misses: Cell::new(0),
        }
    }

    pub(crate) fn graph_stage_reader_stats(&self) -> GraphStageReaderStats {
        self.graph_stage_reader_stats.get()
    }

    pub(crate) fn offered_row_stats(&self) -> (usize, usize) {
        (self.offered_hits.get(), self.offered_misses.get())
    }

    fn update_graph_stage_reader_stats(&self, update: impl FnOnce(&mut GraphStageReaderStats)) {
        let mut stats = self.graph_stage_reader_stats.get();
        update(&mut stats);
        self.graph_stage_reader_stats.set(stats);
    }
}

/// The requested boundary-rooted buckets, as tier-1 rows.
///
/// A blob's interior keeps its universal-root coverage as one bucket that
/// every boundary-rooted request takes and one bucket per lookup symbol that
/// only a request naming that symbol takes. This carries just lookup 0 plus
/// the requested names, or every name for an open-tail request. Each reason
/// retains the selected mount it came from so a scoped read can drop mounts it
/// may not use.
#[derive(Clone, Debug, Default)]
pub(crate) struct BoundaryCandidateBranches {
    /// Gaps that name no lookup symbol: the interior's `all_lookups` bucket,
    /// which qualifies every boundary-rooted request of this direction.
    unkeyed: Vec<(usize, ResolutionIncompleteReason)>,
    /// Gaps keyed by a workspace-shared lookup symbol. A request takes one of
    /// these buckets when its own first fixed symbol is the same shared name.
    ///
    /// There is no blob-local bucket. A candidate-endpoint gap's lookup is
    /// always a shared lookup recipe, which the writer asserts where the row
    /// is built (lane ID, confirmed by reading both production constructions),
    /// so a request whose first fixed symbol is blob-local can never match a
    /// keyed bucket and takes the unkeyed rows alone.
    by_shared_lookup: HashMap<SharedNameId, Vec<(usize, ResolutionIncompleteReason)>>,
}

// Covers includes direction; lookup_set selects finite versus open-tail SQL,
// and visit_mounts selects the restricted versus unrestricted SQL shape.
// Like unconditional gaps, these are persisted-only reads.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct BoundaryCandidateReadKey {
    pub(crate) direct_write_epoch: u64,
    pub(crate) covers: i64,
    pub(crate) mount_set: [u8; 32],
    pub(crate) lookup_set: Option<Vec<i64>>,
    /// The visit's own mounts, when it names any; the rows are limited to them.
    pub(crate) visit_mounts: Option<Vec<u32>>,
}

pub(crate) type BoundaryCandidateReadMemo = std::rc::Rc<
    RefCell<ExactReadMemo<BoundaryCandidateReadKey, std::rc::Rc<BoundaryCandidateBranches>>>,
>;

/// What one batch's completion read needs from the selection.
struct CandidateCompletionPlan {
    /// The mounts whose authority state their own coverage for this batch.
    positions: Vec<usize>,
    /// One selector per request, in request order.
    selectors: Vec<BoundaryBranchSelector>,
    /// For each request whose endpoint is a node of a selected blob, that
    /// blob's position in the selection and the endpoint's own local node key,
    /// which is what `resolution_gaps.subject` holds. `None` for a
    /// universal-root or context-boundary endpoint: no blob owns a branch
    /// bucket for it.
    endpoints: Vec<Option<(usize, i64)>>,
}

/// Which of one direction's boundary-rooted gap buckets qualify one request.
///
/// This mirrors `CandidateCoverage::completion_for_with_poll`: the unkeyed
/// bucket always, then the bucket the endpoint's own first fixed symbol names,
/// or every bucket when the endpoint has an open tail and no fixed symbol.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum BoundaryBranchSelector {
    /// The endpoint is not the universal root, so no other blob's gap can
    /// qualify it and its own mount states its whole branch box.
    OwnMount,
    /// Only the unkeyed bucket. A first fixed symbol that is blob-local also
    /// lands here, because every keyed bucket is keyed on a shared name.
    Unkeyed,
    /// The unkeyed bucket plus the bucket this shared lookup identity names.
    SharedLookup(SharedNameId),
    /// Every bucket, which is what an open tail with no fixed symbol takes.
    EveryLookup,
}

/// Which of one endpoint's candidate gap buckets qualify one request.
///
/// The same three-way choice `CandidateCoverage::completion_for_with_poll`
/// makes, over `resolution_gaps.lookup` instead of over a `HashMap` key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WantedLookup {
    /// The unkeyed bucket alone.
    Unkeyed,
    /// The unkeyed bucket plus the one this shared name keys.
    Shared(i64),
    /// Every bucket, which is what an open tail with no fixed symbol takes.
    Every,
}

/// A result owned by one user request, invalidated by committed stage changes.
#[doc(hidden)]
pub struct OrdinaryCompletionSuppression {
    #[doc(hidden)]
    pub authority: [u8; 32],
    reasons: Vec<ResolutionIncompleteReason>,
}

/// Operation-local lexical reader over one retained selected inventory.
///
/// The source owns no connection and starts no transaction. It stages every
/// mounted identity named by one logical read, then registers the whole stage
/// only after every parent and child row has exhausted with a live token.
#[doc(hidden)]
pub struct SelectedResolutionLexicalSource<'selection, 'store> {
    selection: &'selection SelectedResolutionMountInventory<'store>,
    typed: SelectedResolutionTypedSource<'selection, 'store>,
    forward_reference_fragments: Option<&'selection crate::hash::HashSet<BindingFragmentId>>,
    /// Sorted, disjoint byte ranges that default forward seeds must start in.
    forward_reference_starts: Option<&'selection [std::ops::Range<usize>]>,
    selected_interiors_validated: OnceCell<()>,
    /// Immutable SQL payloads demanded by this lexical source. Classification
    /// against mutable staged endpoints is recomputed after every lookup.
    reference_local_path_read_memo: std::rc::Rc<RefCell<ReferenceLocalPathReadMemo>>,
    /// The outer request's share of those payloads, behind the memo above.
    point_reads: Option<&'selection (dyn super::resolution_operation::PointReadShare + 'selection)>,
    /// Parsed candidate-path rows by content OID and path key, shared by the
    /// point operations of one native point batch (#8166). Fragment decoding,
    /// completion decisions and suppression stay per call.
    candidate_path_read_memo: std::rc::Rc<RefCell<CandidatePathReadMemo>>,
    jvm_root_presence_memo: std::rc::Rc<RefCell<JvmRootPresenceReadMemo>>,
    #[doc(hidden)]
    pub ordinary_completion_suppression: RefCell<Option<OrdinaryCompletionSuppression>>,
    /// One candidate direction's unconditional completion box, forward then
    /// reverse. Every live candidate read of one direction operation must
    /// repeat the exact same box, and the box is a property of the selection
    /// rather than of any request, so it is read from tier 1 once and reused.
    #[doc(hidden)]
    pub unconditional_candidate_reasons: [OnceCell<UnconditionalCandidateBox>; 2],
    unconditional_candidate_read_memo: Option<
        std::rc::Rc<
            RefCell<ExactReadMemo<UnconditionalCandidateReadKey, UnconditionalCandidateBox>>,
        >,
    >,
    reverse_candidate_read_memo: Option<ReverseCandidateRowsMemo>,
    candidate_cache: Option<std::rc::Rc<UnconditionalCandidateCache>>,
    /// Boundary-rooted branch rows shared by identical reads for this selected
    /// operation. The key includes coverage, the active mount-set identity,
    /// and either the finite requested lookups or the all-lookups case.
    boundary_candidate_read_memo: Option<BoundaryCandidateReadMemo>,
    authority: std::rc::Rc<super::resolution_authority::SelectedResolutionAuthority<'selection>>,
}

/// Candidate rows examined between cooperative cancellation checks.
///
/// The same deterministic work quantum the in-heap candidate walk uses
/// (`resolution/engine.rs`'s `CANCELLATION_QUANTUM`), stated again here
/// because that module is private to `resolution` and the constant tunes how
/// often an atomic is read, not what any read answers.
const CANDIDATE_ROW_CANCELLATION_QUANTUM: usize = 32;

/// Point lookup (hover / go-to-definition by source range) never returns a
/// convention reference: its anchor range spells a different token than the
/// member it resolves to, so answering at that range would mislead. Usage
/// projection still reports it. Applied to staged and authority rows alike,
/// before the staged rows win over authority rows.
fn retain_non_convention_sites(
    rows: &mut Vec<(
        SemanticId,
        BindingNodeId,
        ResolutionNamespace,
        Option<ResolutionSiteKind>,
    )>,
) {
    rows.retain(|(_, _, _, kind)| *kind != Some(ResolutionSiteKind::ConventionReference));
}

impl<'selection, 'store> SelectedResolutionLexicalSource<'selection, 'store> {
    /// Hydrate the selected file's persisted path rows through the ordinary
    /// candidate reader. Test-only: this deliberately bypasses answer rebuilding.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn hydrated_file_paths_for_test(
        &self,
        language: &str,
        path: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<PartialPath>> {
        let Some(mount) = self.selection.mount_record_for_path(language, path)? else {
            return Ok(Vec::new());
        };
        let fragment = BindingFragmentId::at_ordinal(mount.ordinal().get());
        let mut statement = self
            .selection
            .connection()
            .prepare_cached("SELECT path FROM resolution_paths WHERE blob_id=?1 ORDER BY path")?;
        let candidates = statement
            .query_map([mount.blob_id()], |row| row.get::<_, u32>(0))?
            .map(|row| {
                row.map(|key| {
                    CandidatePathIdentity::new(
                        fragment,
                        PartialPathId::local(fragment.ordinal(), key),
                    )
                })
            })
            .collect::<rusqlite::Result<Vec<_>>>()?;
        self.hydrate_candidate_paths(&candidates, cancellation)
            .map(|rows| rows.into_iter().map(|(_, path)| path).collect())
    }

    fn canonical_content_digest(
        &self,
        key: crate::analyzer::resolution::ResolutionIdentityDigestKey,
    ) -> StoreResult<Option<[u8; 32]>> {
        self.canonical_digest_with_mount(key, |mount| Ok(mount.fragment_digest().as_bytes()))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn canonical_digest_with_mount(
        &self,
        key: crate::analyzer::resolution::ResolutionIdentityDigestKey,
        mount_digest: impl Fn(
            &super::resolution_selection::SelectedResolutionMountRecord,
        ) -> StoreResult<[u8; 32]>,
    ) -> StoreResult<Option<[u8; 32]>> {
        use crate::analyzer::resolution::{
            ResolutionIdentityDigestKey as Key, mounted_identity_digest,
        };

        // This bounded authority lookup also runs while retaining already
        // returned cancellation evidence. Resolve its finite content keys;
        // the enclosing work loop owns semantic cancellation.
        // Nested SQLite cancellation can cancel the child token. Never share
        // it with another authority lookup or a retry of this operation.
        let content_lookup = CancellationToken::new();
        let cancellation = &content_lookup;
        let (mount, kind, digest) = match key {
            Key::Fragment(fragment) => {
                return Ok(Some(mount_digest(
                    self.mount_record_of_fragment(fragment)?.as_ref(),
                )?));
            }
            Key::Semantic(semantic) => {
                if semantic.shared_name_id().is_some() {
                    return self
                        .authority
                        .shared_name_digest_for_identity(semantic, cancellation);
                }
                // A persisted gap has source provenance instead of a semantic
                // catalog row. Reconstruct its producer's exact digest from
                // those rows with the same shared helper as lowering.
                if let (Some(ordinal), Some(local_key)) = (semantic.ordinal(), semantic.local_key())
                    && super::resolution_stage::allocation::is_ordinary_key(local_key)
                {
                    let mount = self.mount_record(SelectedResolutionMountOrdinal::new(ordinal))?;
                    if let Some(SelectedSemanticProvenance::FragmentLocal(value)) = self
                        .authority
                        .semantic_catalog_provenance(semantic, cancellation)?
                        .flatten()
                    {
                        return Ok(Some(mounted_identity_digest(
                            b"semantic",
                            mount_digest(&mount)?,
                            value.identity().fragment_local_digest(),
                        )));
                    }
                    let gap = self.selection.connection().prepare_cached(
                            "SELECT site,origin FROM resolution_gap_reasons WHERE blob_id=?1 AND reason=?2",
                        )?.query_row(params![mount.blob_id(),local_key], |row| Ok((row.get::<_,u32>(0)?,row.get::<_,i64>(1)?))).optional()?;
                    if let Some((site, origin)) = gap {
                        let identity = crate::analyzer::resolution::gap_reason_semantic_identity(
                            ResolutionSiteId::new(site),
                            super::resolution_prepare::resolution_rows::gap_origin_from_code(
                                origin,
                            )?,
                        );
                        return Ok(Some(mounted_identity_digest(
                            b"semantic",
                            mount_digest(&mount)?,
                            identity.fragment_local_digest(),
                        )));
                    }
                }
                let Some(provenance) = self.semantic_provenance(semantic, cancellation)? else {
                    return Ok(None);
                };
                let (ordinal, digest) = match provenance {
                    SelectedSemanticProvenance::FragmentLocal(value) => (
                        value.mount().ordinal(),
                        value.identity().fragment_local_digest(),
                    ),
                    SelectedSemanticProvenance::Stage(value) => (
                        value.mount().ordinal(),
                        value.identity().fragment_local_digest(),
                    ),
                    SelectedSemanticProvenance::Shared(_) => {
                        unreachable!("shared semantics were resolved above")
                    }
                };
                (self.mount_record(ordinal)?, b"semantic".as_slice(), digest)
            }
            Key::Node(node) => {
                if node == BindingNodeId::universal_root() {
                    return Ok(Some(
                        brokk_bifrost_core::analyzer::canonical_hash::hash_domain_bytes(
                            b"bifrost-resolution-universal-root:v1",
                            &[],
                        ),
                    ));
                }
                if let (Some(ordinal), Some(key)) = (node.ordinal(), node.local_key())
                    && super::resolution_stage::allocation::is_ordinary_key(key)
                    && let Some(SelectedNodeProvenance::FragmentLocal(value)) = self
                        .authority
                        .node_catalog_provenance(node, cancellation)?
                        .flatten()
                {
                    let mount = self.mount_record(SelectedResolutionMountOrdinal::new(ordinal))?;
                    return Ok(Some(mounted_identity_digest(
                        b"node",
                        mount_digest(&mount)?,
                        value.identity().digest(),
                    )));
                }
                let Some(provenance) = self.node_provenance(node, cancellation)? else {
                    return Ok(None);
                };
                let (ordinal, digest) = match provenance {
                    Some(SelectedNodeProvenance::FragmentLocal(value)) => {
                        (value.mount().ordinal(), value.identity().digest())
                    }
                    Some(SelectedNodeProvenance::Stage(value)) => {
                        (value.mount().ordinal(), value.identity().digest())
                    }
                    other => {
                        return Err(invalid_fact(format!(
                            "node has no canonical selected content: {node:?}, {other:?}"
                        )));
                    }
                };
                (self.mount_record(ordinal)?, b"node".as_slice(), digest)
            }
            Key::Path(path) => {
                let ordinal = path
                    .ordinal()
                    .expect("context and operation paths resolve in their number registry");
                let local_key = path
                    .local_key()
                    .expect("a mounted path carries its content catalog position");
                let mount = self.mount_record(SelectedResolutionMountOrdinal::new(ordinal))?;
                let digest = if super::resolution_stage::allocation::is_ordinary_key(local_key) {
                    let present: bool=self.selection.connection().prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM resolution_paths WHERE blob_id=?1 AND path=?2)",
                    )?.query_row(params![mount.blob_id(),local_key],|row| row.get(0))?;
                    assert!(
                        present,
                        "a demanded ordinary path has its immutable publication: {path:?}"
                    );
                    // Ordinary path positions are assigned by canonical content
                    // order at publication, not by this operation. The artifact
                    // content key plus its position is a stable content locator.
                    brokk_bifrost_core::analyzer::canonical_hash::hash_domain_bytes(
                        b"bifrost-resolution-published-path-position:v1",
                        &local_key.to_be_bytes(),
                    )
                } else {
                    self.selection
                        .connection()
                        .prepare_cached(STAGED_PATH_IDENTITY_SQL)?
                        .query_row(
                            params![
                                ordinal,
                                super::resolution_stage::codec::encode_path_id(path)
                            ],
                            |row| row.get::<_, [u8; 32]>(0),
                        )?
                };
                (mount, b"path".as_slice(), digest)
            }
        };
        Ok(Some(mounted_identity_digest(
            kind,
            mount_digest(&mount)?,
            digest,
        )))
    }

    /// Exact binding-target and authored-definition identities for one batch.
    /// The semantic-sites crosswalk is published from aligned lexical semantics;
    /// source site numbers alone are not runtime semantic keys.
    #[doc(hidden)]
    pub fn binding_declaration_projection_facts(
        &self,
        batch: &crate::analyzer::resolution::FactReferenceBatchAnswer,
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<(SemanticId, SemanticId)>> {
        let mut ordinary = BTreeMap::<SelectedResolutionMountOrdinal, Vec<u32>>::new();
        for answer in batch.answers() {
            if let (Some(ordinal), Some(key)) =
                (answer.reference().ordinal(), answer.reference().local_key())
            {
                let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
                if self.selected_position(ordinal).is_some() {
                    ordinary.entry(ordinal).or_default().push(key);
                }
            }
        }
        let mut declarations = Vec::new();
        for (ordinal, keys) in ordinary {
            let Some(mount) = self.selected_mount(ordinal)? else {
                continue;
            };
            let rows = self.authority.read_authority(&mount, cancellation, |connection| {
                let mut statement = connection.prepare_cached(
                    "SELECT reference.semantic_key, authored.semantic_key \
                     FROM json_each(?2) requested \
                     CROSS JOIN resolution_semantic_sites reference ON reference.blob_id=?1 \
                      AND reference.semantic_role='reference' AND reference.semantic_key=requested.value \
                     CROSS JOIN resolution_binding_events event INDEXED BY resolution_binding_events_target ON event.blob_id=reference.blob_id AND event.target=reference.source_site \
                     LEFT JOIN resolution_semantic_sites authored ON authored.blob_id=event.blob_id \
                      AND authored.source_site=event.authored AND authored.semantic_role='definition' \
                     WHERE event.authored IS NOT NULL"
                )?;
                Ok(statement.query_map(params![mount.blob_id(), serde_json::to_string(&keys).expect("reference keys serialize")], |row| {
                    Ok((row.get::<_, u32>(0)?, row.get::<_, Option<u32>>(1)?))
                })?.collect::<rusqlite::Result<Vec<_>>>()?)
            })?;
            let Some(rows) = rows else {
                return Ok(Vec::new());
            };
            for (reference, authored) in rows {
                let authored = authored.ok_or_else(|| StoreError::corrupt(format!(
                    "binding target {reference} lacks an aligned authored definition in {mount:?}"
                )))?;
                declarations.push((
                    SemanticId::local(ordinal.get(), reference),
                    SemanticId::local(ordinal.get(), authored),
                ));
            }
        }
        Ok(declarations)
    }

    /// Query-local projection input. Names come from native lookup recipes;
    /// internal Rust references recover their source span through the existing
    /// reference-context/occurrence join, without publishing them as usages.
    #[doc(hidden)]
    pub fn reference_projection_facts(
        &self,
        batch: &crate::analyzer::resolution::FactReferenceBatchAnswer,
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<(SemanticId, String, FactReferenceSiteMetadata)>> {
        use super::resolution_prepare::resolution_rows::{from_code, namespace_from_code};
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ALL_RESOLUTION_CALLABLE_RECEIVER_ORIGINS, ALL_RESOLUTION_SITE_KINDS,
        };
        let mut metadata = HashMap::default();
        let mut spellings = HashMap::default();
        let mut ordinary = BTreeMap::<SelectedResolutionMountOrdinal, Vec<u32>>::new();
        for answer in batch.answers() {
            if let Some(site) = answer.site_metadata() {
                metadata.insert(answer.reference(), site);
            }
            if let (Some(ordinal), Some(key)) =
                (answer.reference().ordinal(), answer.reference().local_key())
            {
                let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
                if self.selected_position(ordinal).is_some() {
                    ordinary.entry(ordinal).or_default().push(key);
                }
            }
        }
        // Ordinary synthetic references suppress their public usage metadata,
        // but retain the original source occurrence and explicit owner.
        for (ordinal, keys) in ordinary {
            let Some(mount) = self.selected_mount(ordinal)? else {
                continue;
            };
            let missing = keys
                .iter()
                .copied()
                .filter(|key| !metadata.contains_key(&SemanticId::local(ordinal.get(), *key)))
                .collect::<Vec<_>>();
            let rows = if missing.is_empty() {
                Some(Vec::new())
            } else {
                self.authority
                    .read_authority(&mount, cancellation, |connection| {
                        let mut statement =
                            connection.prepare_cached(ORDINARY_SYNTHETIC_REFERENCE_SITES_SQL)?;
                        let rows = statement
                            .query_map(
                                params![
                                    mount.blob_id(),
                                    serde_json::to_string(&missing)
                                        .expect("reference keys serialize")
                                ],
                                |row| {
                                    Ok((
                                        row.get::<_, u32>(0)?,
                                        row.get::<_, i64>(1)?,
                                        row.get::<_, i64>(2)?,
                                        row.get::<_, Option<i64>>(3)?,
                                    ))
                                },
                            )?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                        if rows.is_empty() {
                            return Ok(Vec::new());
                        }
                        let Some(spans) = super::source_facts::load_occurrence_arena_byte_spans(
                            connection,
                            mount.blob_id(),
                        )?
                        else {
                            return Ok(Vec::new());
                        };
                        rows.into_iter()
                            .map(|(site, namespace, occurrence, owner)| {
                                let (start, end) =
                                    super::source_facts::lookup_occurrence_byte_span(
                                        &spans,
                                        occurrence,
                                        "synthetic reference span",
                                    )?;
                                Ok((site, namespace, start, end, owner))
                            })
                            .collect()
                    })?
            };
            let names = self.authority.read_authority(&mount, cancellation, |connection| {
                let mut statement = connection.prepare_cached(
                    "SELECT p.start_node,i.spelling FROM resolution_paths p JOIN resolution_identities i ON i.id=COALESCE(p.root_terminal,p.end_lead_identity) WHERE p.blob_id=?1 AND p.start_node IN (SELECT value FROM json_each(?2)) \
                     UNION SELECT q.reference,i.spelling FROM resolution_qualified_routes q JOIN resolution_identities i ON i.id=q.source_lookup WHERE q.blob_id=?1 AND q.reference IN (SELECT value FROM json_each(?2))"
                )?;
                Ok(statement.query_map(params![mount.blob_id(),serde_json::to_string(&keys).expect("reference keys serialize")], |row| Ok((row.get::<_,u32>(0)?,row.get::<_,String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
            })?;
            let Some(names) = names else {
                return Ok(Vec::new());
            };
            for (key, name) in names {
                let reference = SemanticId::local(ordinal.get(), key);
                if let Some(previous) = spellings.insert(reference, name.clone()) {
                    assert_eq!(
                        previous, name,
                        "structured reference alternatives must agree on spelling: {reference:?}"
                    );
                }
            }
            let Some(rows) = rows else {
                return Ok(Vec::new());
            };
            for (key, namespace, start, end, owner) in rows {
                metadata.insert(
                    SemanticId::local(ordinal.get(), key),
                    FactReferenceSiteMetadata::new(
                        ResolutionSiteId::new(key),
                        namespace_from_code(namespace)?,
                        ResolutionSiteKind::SyntheticReference,
                        start,
                        end,
                        false,
                        owner.map(|key| {
                            if key == -1 {
                                None
                            } else {
                                Some(SemanticId::local(
                                    ordinal.get(),
                                    u32::try_from(key).expect("owner key"),
                                ))
                            }
                        }),
                        None,
                    ),
                );
            }
        }
        // Stage metadata and names have independent authority: semantics may
        // be absent while a staged path still supplies a lookup spelling.
        {
            let requests = serde_json::to_string(
                &batch
                    .answers()
                    .iter()
                    .map(|answer| {
                        super::resolution_stage::lexical::semantic_cells(answer.reference())
                    })
                    .collect::<Vec<_>>(),
            )
            .expect("reference requests serialize");
            let staged = if self
                .selection
                .stage_family_is_empty(super::resolution_stage::StageFamily::Semantics)?
            {
                (!cancellation.is_cancelled()).then(Vec::new)
            } else {
                self.read_statement(cancellation, |connection| {
                let mut statement = connection.prepare_cached(
                    "SELECT input.key,s.source_site,s.namespace,s.site_kind,s.start_byte,s.end_byte,s.unqualified,s.owner_kind,s.owner_key,s.owner_shared,s.receiver_origin \
                     FROM json_each(?1) input JOIN temp.selected_resolution_stage_semantics s ON s.semantic_key IS input.value->>0 AND s.semantic_shared IS input.value->>1 \
                     JOIN temp.selected_resolution_scope_mounts m ON m.mount_ordinal=s.host_ordinal WHERE s.role=0 AND s.site_kind IS NOT NULL"
                )?;
                Ok(Some(statement.query_map([&requests], |row| {
                    Ok((row.get::<_,usize>(0)?,row.get::<_,u32>(1)?,row.get::<_,i64>(2)?,row.get::<_,i64>(3)?,row.get::<_,usize>(4)?,row.get::<_,usize>(5)?,row.get::<_,bool>(6)?,row.get::<_,i64>(7)?,row.get::<_,Option<i64>>(8)?,row.get::<_,Option<i64>>(9)?,row.get::<_,Option<i64>>(10)?))
                })?.collect::<rusqlite::Result<Vec<_>>>()?))
            })?
            };
            let Some(staged) = staged else {
                return Ok(Vec::new());
            };
            let names = if self
                .selection
                .stage_family_is_globally_empty(super::resolution_stage::StageFamily::Recipes)?
                || (self
                    .selection
                    .stage_family_is_empty(super::resolution_stage::StageFamily::QualifiedRoutes)?
                    && (self.selection.stage_family_is_globally_empty(
                        super::resolution_stage::StageFamily::Nodes,
                    )? || self
                        .selection
                        .stage_family_is_empty(super::resolution_stage::StageFamily::Paths)?))
            {
                (!cancellation.is_cancelled()).then(Vec::new)
            } else {
                self.read_statement(cancellation, |connection| {
                let mut statement = connection.prepare_cached(
                    "WITH requests AS (SELECT key AS input,value->>0 AS semantic_key,value->>1 AS semantic_shared FROM json_each(?1)), \
                     names AS (SELECT r.input,p.producer_id,p.host_ordinal,CASE WHEN p.root_terminal_shared IS NULL THEN p.end_lead_key END AS name_key,COALESCE(p.root_terminal_shared,p.end_lead_shared) AS name_shared \
                     FROM requests r JOIN temp.selected_resolution_stage_nodes n ON n.kind IN(8,9) AND n.kind_semantic_key IS r.semantic_key AND n.kind_shared_id IS r.semantic_shared \
                     JOIN temp.selected_resolution_stage_paths p ON p.start_node=n.node \
                     UNION SELECT r.input,q.producer_id,q.host_ordinal,q.source_lookup_key,q.source_lookup_shared FROM requests r \
                     JOIN temp.selected_resolution_stage_qualified_routes q ON q.reference_key IS r.semantic_key AND q.reference_shared IS r.semantic_shared) \
                     SELECT n.input,recipe.spelling FROM names n JOIN temp.selected_resolution_scope_mounts m ON m.mount_ordinal=n.host_ordinal \
                     JOIN temp.selected_resolution_stage_recipes recipe ON recipe.producer_id=n.producer_id AND recipe.semantic_key IS n.name_key AND recipe.semantic_shared IS n.name_shared"
                )?;
                Ok(Some(statement.query_map([requests], |row| Ok((row.get::<_,usize>(0)?,row.get::<_,String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?))
            })?
            };
            let Some(names) = names else {
                return Ok(Vec::new());
            };
            for (input, name) in names {
                let reference = batch.answers()[input].reference();
                if let Some(previous) = spellings.insert(reference, name.clone()) {
                    assert_eq!(
                        previous, name,
                        "structured reference alternatives must agree on spelling: {reference:?}"
                    );
                }
            }
            for (
                input,
                site,
                namespace,
                kind,
                start,
                end,
                unqualified,
                owner_kind,
                owner_key,
                owner_shared,
                origin,
            ) in staged
            {
                let owner = match owner_kind {
                    0 => None,
                    1 => Some(None),
                    2 => Some(Some(
                        super::resolution_stage::lexical_readers::semantic_from_cells(
                            owner_key,
                            owner_shared,
                        ),
                    )),
                    _ => unreachable!("validated stage owner kind"),
                };
                let site_kind = from_code(ALL_RESOLUTION_SITE_KINDS, kind, "site kind")?;
                let receiver_origin = origin
                    .map(|code| {
                        from_code(
                            ALL_RESOLUTION_CALLABLE_RECEIVER_ORIGINS,
                            code,
                            "receiver origin",
                        )
                    })
                    .transpose()?;
                validate_reference_receiver_origin(site_kind, receiver_origin)?;
                metadata.insert(
                    batch.answers()[input].reference(),
                    FactReferenceSiteMetadata::new(
                        ResolutionSiteId::new(site),
                        namespace_from_code(namespace)?,
                        site_kind,
                        start,
                        end,
                        unqualified,
                        owner,
                        receiver_origin,
                    ),
                );
            }
        }
        let mut result = Vec::new();
        for (reference, name) in spellings {
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            if let Some(site) = metadata.get(&reference) {
                result.push((reference, name, *site));
            }
        }
        Ok(result)
    }

    /// Read a page of positioned reference names from their native lookup
    /// paths, in the namespace the reference spells them in. The stored
    /// lookup recipes retain parser-derived identifiers.
    ///
    /// The namespace is the caller's, not a constant: a bare path root is a
    /// Type-namespace lookup, and an unqualified macro name is a Macro one.
    #[doc(hidden)]
    pub fn reference_lookup_spellings(
        &self,
        references: &[SemanticId],
        namespace: ResolutionNamespace,
        cancellation: &CancellationToken,
    ) -> StoreResult<HashMap<SemanticId, String>> {
        assert!(references.len() <= MAX_SOURCE_ROWS_PER_BATCH);
        let namespaces = if self.selection.has_go_semantics() {
            super::resolution_prepare::go_reference_lookup_namespace_codes(namespace)
        } else {
            super::resolution_prepare::reference_lookup_namespace_codes(namespace)
        };
        let Some(mut spellings) = stage::reference_lookup_spellings(
            self.selection,
            references,
            &namespaces,
            cancellation,
        )?
        else {
            return Ok(HashMap::default());
        };
        let mut groups = BTreeMap::<SelectedResolutionMountOrdinal, Vec<u32>>::new();
        for &reference in references {
            if cancellation.is_cancelled() {
                return Ok(HashMap::default());
            }
            // Decode only a possible ordinary address. The batched query's
            // published blob and actual Reference site establish authority;
            // a stage-local numeric key alone never does.
            if let (Some(ordinal), Some(key)) = (reference.ordinal(), reference.local_key()) {
                let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
                if self.selected_position(ordinal).is_some() {
                    groups.entry(ordinal).or_default().push(key);
                }
            }
        }
        for (ordinal, keys) in groups {
            let Some(mount) = self.selected_mount(ordinal)? else {
                continue;
            };
            let Some(rows) = self.authority.reference_lookup_spellings(
                &mount,
                &keys,
                &namespaces,
                cancellation,
            )?
            else {
                return Ok(HashMap::default());
            };
            for (reference, spelling) in rows {
                if let Some(previous) = spellings.insert(reference, spelling.clone())
                    && previous != spelling
                {
                    return Err(invalid_fact(format!(
                        "ordinary and stage reference lookup spellings disagree: {reference:?}, {previous:?}, {spelling:?}"
                    )));
                }
            }
        }
        Ok(spellings)
    }

    /// Read the immutable outgoing bindings of one include-splice scope.
    pub(crate) fn include_scope_paths(
        &self,
        fragment: BindingFragmentId,
        scope: brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<(CandidatePathIdentity, PartialPath)>> {
        let mount = &*self.mount_record_of_fragment(fragment)?;
        let Some(paths) = self
            .authority
            .scope_start_paths(mount, scope, cancellation)?
        else {
            return Ok(Vec::new());
        };
        let candidates = paths
            .into_iter()
            .map(|path| CandidatePathIdentity::new(fragment, path))
            .collect::<Vec<_>>();
        let mut hydrated = Vec::with_capacity(candidates.len());
        for page in candidates.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
            hydrated.extend(self.hydrate_candidate_paths(page, cancellation)?);
        }
        Ok(hydrated)
    }

    /// The position one mount ordinal occupies in the selected inventory, or
    /// `None` when the ordinal is not this persisted selection's.
    ///
    /// `read_selected_mounts` numbers the inventory densely from zero, so the
    /// ordinal *is* the position and inverting it needs no index. A transient
    /// replacement is numbered past the persisted inventory's end
    /// (`prepare_transient_selection`), which is the bounds miss this reports.
    fn selected_position(&self, mount: SelectedResolutionMountOrdinal) -> Option<usize> {
        let position = usize::try_from(mount.get()).expect("mount ordinal fits usize");
        (position < self.selection.persisted_mount_count()).then_some(position)
    }

    /// The selected mount one ordinal names, or `None` when the ordinal is not
    /// this persisted selection's.
    fn selected_mount(
        &self,
        mount: SelectedResolutionMountOrdinal,
    ) -> StoreResult<
        Option<std::sync::Arc<super::resolution_selection::SelectedResolutionMountRecord>>,
    > {
        self.selection.persisted_mount_record(mount)
    }

    /// The position of the mount that owns one fragment.
    ///
    /// The operation's mount rebaser indexes every mount it registers by
    /// fragment, and the selection registers its whole inventory there when it
    /// is staged, so this reads an index the operation already owns instead of
    /// a second copy of it.
    fn selected_position_of_fragment(&self, fragment: BindingFragmentId) -> Option<usize> {
        self.selection
            .mount_ordinal_for_fragment(fragment)
            .and_then(|mount| self.selected_position(mount))
    }

    /// Resolve only the requested positions before applying the stable blob order.
    fn sort_mount_positions(&self, positions: &mut [usize]) -> StoreResult<()> {
        let mut keyed = positions
            .iter()
            .map(|&position| {
                let mount = self.mount_record(SelectedResolutionMountOrdinal::new(
                    u32::try_from(position).expect("mount position fits u32"),
                ))?;
                Ok(((mount.blob_id(), mount.ordinal().get()), position))
            })
            .collect::<StoreResult<Vec<_>>>()?;
        keyed.sort_by_key(|&(key, _)| key);
        for (position, (_, sorted)) in positions.iter_mut().zip(keyed) {
            *position = sorted;
        }
        Ok(())
    }

    /// The selected mount record one ordinal names.
    fn mount_record(
        &self,
        mount: SelectedResolutionMountOrdinal,
    ) -> StoreResult<std::sync::Arc<super::resolution_selection::SelectedResolutionMountRecord>>
    {
        self.selection.mount_record_by_ordinal(mount)
    }

    fn mount_record_of_fragment(
        &self,
        fragment: BindingFragmentId,
    ) -> StoreResult<std::sync::Arc<super::resolution_selection::SelectedResolutionMountRecord>>
    {
        self.mount_record(SelectedResolutionMountOrdinal::new(fragment.ordinal()))
    }

    /// Full selected provenance for one runtime semantic: the mount its own
    /// prefix names, and the storage-local key and recipe that mount's
    /// interior identity catalog gives it.
    ///
    /// `None` reports cancellation. Unknown identities are structured errors.
    #[doc(hidden)]
    pub fn semantic_provenance(
        &self,
        semantic: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SelectedSemanticProvenance>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if let Some(name) = semantic.shared_name_id() {
            return Ok(Some(SelectedSemanticProvenance::Shared(
                ResolutionSemanticIdentity::shared(name),
            )));
        }
        let Some(staged) = stage::semantic_provenance(self.selection, semantic, cancellation)?
        else {
            return Ok(None);
        };
        let Some(ordinary) = self
            .authority
            .semantic_catalog_provenance(semantic, cancellation)?
        else {
            return Ok(None);
        };
        if let Some((host, identity)) = staged {
            if let Some(SelectedSemanticProvenance::FragmentLocal(local)) = ordinary {
                if local.identity() != identity {
                    return Err(invalid_fact(format!(
                        "ordinary and stage semantic identity disagree: {semantic:?}, {ordinary:?}, {identity:?}"
                    )));
                }
                return Ok(ordinary);
            }
            let mount = self.mount_record(host)?;
            return Ok(Some(SelectedSemanticProvenance::stage(
                SelectedResolutionMount::from_ordinal(mount.ordinal()),
                identity,
            )));
        }
        if ordinary.is_some() {
            return Ok(ordinary);
        }
        // Context-owned reasons retain only their explicit request registration.
        // A missing ordinary/stage row never invents a shared identity.
        if let Some(provenance @ SelectedSemanticProvenance::Shared(_)) = self
            .selection
            .mount_rebaser()
            .borrow()
            .registered_semantic_provenance(semantic)
        {
            return Ok(Some(provenance));
        }
        Err(invalid_fact(format!(
            "semantic has no selected authority: {semantic:?}"
        )))
    }

    /// Ordinary and stage catalogs establish node identity. Explicit request
    /// registration preserves intrinsic root and context boundaries.
    /// The outer None is cancellation; inner None is an unknown node.
    #[doc(hidden)]
    pub fn node_provenance(
        &self,
        node: BindingNodeId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<SelectedNodeProvenance>>> {
        let Some(staged) = stage::node_provenance(self.selection, node, cancellation)? else {
            return Ok(None);
        };
        let Some(ordinary) = self.authority.node_catalog_provenance(node, cancellation)? else {
            return Ok(None);
        };
        if let Some((_, identity)) = staged
            && let Some(SelectedNodeProvenance::FragmentLocal(local)) = ordinary
            && local.identity() != identity
        {
            return Err(invalid_fact(format!(
                "ordinary and stage node identity disagree: {node:?}, {ordinary:?}, {identity:?}"
            )));
        }
        if ordinary.is_some() {
            return Ok(Some(ordinary));
        }
        let boundary = self
            .selection
            .mount_rebaser()
            .borrow()
            .node_provenance(node);
        if matches!(
            boundary,
            Some(
                SelectedNodeProvenance::UniversalRoot
                    | SelectedNodeProvenance::ContextBoundary
                    | SelectedNodeProvenance::ModelDefinition(_)
            )
        ) {
            return Ok(Some(boundary));
        }
        if let Some((host, identity)) = staged {
            let mount = self.mount_record(host)?;
            return Ok(Some(Some(SelectedNodeProvenance::stage(
                SelectedResolutionMount::from_ordinal(mount.ordinal()),
                identity,
            ))));
        }
        Ok(Some(None))
    }

    /// The source site one definition node declares.
    #[doc(hidden)]
    pub fn definition_source_site(
        &self,
        mount: SelectedResolutionMountOrdinal,
        definition: BindingNodeId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<ResolutionSiteId>>> {
        self.authority
            .definition_source_site(&*self.mount_record(mount)?, definition, cancellation)
    }

    /// Resolve a request's already-held definition nodes with one site read per mount.
    #[doc(hidden)]
    pub fn definition_source_sites(
        &self,
        requests: &[(SelectedResolutionMountOrdinal, BindingNodeId)],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<Option<ResolutionSiteId>>>> {
        let mut groups = BTreeMap::<SelectedResolutionMountOrdinal, Vec<(usize, i64)>>::new();
        let mut result = vec![None; requests.len()];
        for (position, &(ordinal, node)) in requests.iter().enumerate() {
            if node.ordinal() == Some(ordinal.get()) {
                groups.entry(ordinal).or_default().push((
                    position,
                    i64::from(node.local_key().expect("local definition")),
                ));
            } else {
                if self
                    .authority
                    .ensure_authority(&*self.mount_record(ordinal)?, cancellation)?
                    .is_none()
                {
                    return Ok(None);
                }
            }
        }
        for (ordinal, keys) in groups {
            let mount = &*self.mount_record(ordinal)?;
            if self
                .authority
                .ensure_authority(mount, cancellation)?
                .is_none()
            {
                return Ok(None);
            }
            let Some(rows) = self.read_site_rows(
                mount.blob_id(),
                keys.iter().map(|(_, key)| *key),
                cancellation,
            )?
            else {
                return Ok(None);
            };
            for (position, key) in keys {
                if let Some(row) = rows.get(&key).filter(|row| row.role == 1) {
                    result[position] = Some(ResolutionSiteId::new(
                        u32::try_from(row.site).expect("source site"),
                    ));
                }
            }
        }
        Ok(Some(result))
    }

    /// The names under which the universal root reaches the declaration at
    /// one source site.
    pub(crate) fn root_export_halves(
        &self,
        mount: SelectedResolutionMountOrdinal,
        site: ResolutionSiteId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<super::resolution_authority::RootExportHalf>>> {
        self.authority
            .root_export_halves(&*self.mount_record(mount)?, site, cancellation)
    }

    /// Every lookup recipe the blob's own catalog carries.
    pub(crate) fn lookup_recipes(
        &self,
        mount: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<ResolutionLookupSemanticRecipe>>> {
        self.authority
            .lookup_recipes(&*self.mount_record(mount)?, cancellation)
    }

    /// The selected mount this blob is mounted at, if the selection holds it.
    ///
    /// One blob can be mounted at several paths; they share one interior, so
    /// any of them answers an interior question about the blob, and the lowest
    /// ordinal is the one this names. `selected_resolution_mounts_blob_ordinal`
    /// is `(blob_id, mount_ordinal)`, so the first row of that index range is
    /// the answer and no blob-keyed map has to be built to hold it.
    ///
    /// The outer `None` is a cancelled read; the inner one is a blob this
    /// selection does not mount.
    fn mount_of_blob(
        &self,
        blob: i64,
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<Option<std::sync::Arc<super::resolution_selection::SelectedResolutionMountRecord>>>,
    > {
        let Some(ordinal) = self.read_statement(cancellation, |conn| {
            let mut statement = conn.prepare_cached(SELECTED_MOUNT_OF_BLOB_SQL)?;
            let mut rows = statement.query([blob])?;
            let Some(row) = rows.next()? else {
                return Ok(Some(None));
            };
            Ok(Some(Some(mount_ordinal(row, 0, "selected mount of blob")?)))
        })?
        else {
            return Ok(None);
        };
        Ok(Some(
            ordinal
                .map(|ordinal| self.mount_record(ordinal))
                .transpose()?,
        ))
    }

    fn with_blob_mount(
        &self,
        blob: i64,
        cancellation: &CancellationToken,
        query: impl FnOnce(
            &SelectedResolutionMountRecord,
            &CancellationToken,
        ) -> StoreResult<Option<Vec<ResolutionSiteId>>>,
    ) -> StoreResult<Option<Vec<ResolutionSiteId>>> {
        match self.mount_of_blob(blob, cancellation)? {
            None => Ok(None),
            Some(None) => Ok(Some(Vec::new())),
            Some(Some(mount)) => query(&mount, cancellation),
        }
    }

    /// Validate the same lowest-ordinal blob authority used by keyed readers.
    pub(crate) fn validate_reverse_candidate_blob(
        &self,
        blob: i64,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<()>> {
        let Some(mount) = self.mount_of_blob(blob, cancellation)? else {
            return Ok(None);
        };
        let mount = mount.expect("reverse candidate keys name selected blobs");
        self.authority.ensure_authority(&mount, cancellation)
    }

    /// Every reference in one blob that looks a name up, optionally narrowed
    /// to the scope chain a named import binder governs.
    pub(crate) fn lookup_reference_sites(
        &self,
        blob: i64,
        lookup: SemanticId,
        binder_scope: Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<ResolutionSiteId>>> {
        self.with_blob_mount(blob, cancellation, |mount, cancellation| {
            self.authority
                .lookup_reference_sites(mount, lookup, binder_scope, cancellation)
        })
    }

    /// Every reference in one blob whose route to the crate root ends in a
    /// name.
    pub(crate) fn root_demand_reference_sites(
        &self,
        blob: i64,
        terminal: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<ResolutionSiteId>>> {
        self.with_blob_mount(blob, cancellation, |mount, cancellation| {
            self.authority
                .root_demand_reference_sites(mount, terminal, cancellation)
        })
    }

    /// Root-demand references whose head is a declared named import.
    pub(crate) fn imported_root_demand_reference_sites(
        &self,
        blob: i64,
        terminal: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<ResolutionSiteId>>> {
        self.with_blob_mount(blob, cancellation, |mount, cancellation| {
            self.authority
                .imported_root_demand_reference_sites(mount, terminal, cancellation)
        })
    }

    /// The type references one reference site observes through its
    /// type-identity projection and the blob's identity transfers.
    pub(crate) fn type_identity_observation_sites(
        &self,
        blob: i64,
        site: ResolutionSiteId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<ResolutionSiteId>>> {
        self.with_blob_mount(blob, cancellation, |mount, cancellation| {
            self.authority
                .type_identity_observation_sites(mount, site, cancellation)
        })
    }

    /// The trait references one member definition declares as a
    /// trait-implementation member of one kind.
    #[doc(hidden)]
    pub fn contract_reference_sites(
        &self,
        mount: SelectedResolutionMountOrdinal,
        definition: SemanticId,
        kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<ResolutionSiteId>>> {
        self.authority.contract_reference_sites(
            &*self.mount_record(mount)?,
            definition,
            kind,
            cancellation,
        )
    }

    /// A Rust member may be reached through dispatch absent from named reverse rows.
    #[doc(hidden)]
    pub fn rust_unenumerable_member_dispatch(
        &self,
        mount: SelectedResolutionMountOrdinal,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<bool>> {
        let mount = self.mount_record(mount)?;
        self.authority.read_authority(&mount, cancellation, |conn| {
            let key = definition
                .local_key()
                .expect("selected definition is local");
            Ok(conn
                .prepare_cached(RUST_UNENUMERABLE_MEMBER_DISPATCH_SQL)?
                .query_row(rusqlite::params![mount.blob_id(), key], |row| row.get(0))?)
        })
    }

    /// Producer reasons attached to this exact declaration/reference site.
    /// This does not import unrelated scope-wide publisher gaps.
    pub fn site_gap_reasons(
        &self,
        mount: SelectedResolutionMountOrdinal,
        site: ResolutionSiteId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        self.authority
            .site_gap_reasons(&*self.mount_record(mount)?, site, cancellation)
    }

    /// The reason semantics one unsupported scope, binder or expression at a
    /// source site publishes. A replayed macro closes exactly these.
    #[doc(hidden)]
    pub fn unsupported_gap_reasons(
        &self,
        mount: SelectedResolutionMountOrdinal,
        site: ResolutionSiteId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        self.authority
            .unsupported_gap_reasons(&*self.mount_record(mount)?, site, cancellation)
    }

    /// The staged definitions whose name is exactly `start..end` in the
    /// host's source: the definitions a capsule lowered for the item replay
    /// declared at that name. Empty when the request did not stage the host.
    pub(crate) fn stage_definitions_at_range(
        &self,
        host: SelectedResolutionMountOrdinal,
        start: usize,
        end: usize,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<(SemanticId, BindingNodeId)>>> {
        Ok(stage::semantic_sites_at_range(
            self.selection,
            host,
            start,
            end,
            crate::analyzer::resolution::LoweredSemanticRole::Definition,
            cancellation,
        )?
        .map(|rows| {
            rows.into_iter()
                .map(|(semantic, node, _, _)| (semantic, node))
                .collect()
        }))
    }

    #[doc(hidden)]
    pub fn stage_lexical_definitions(
        &self,
        requests: &[(SelectedResolutionMountOrdinal, SemanticId)],
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<
            Vec<(
                SemanticId,
                crate::analyzer::resolution::lexical_definition::LexicalDefinition,
            )>,
        >,
    > {
        stage::lexical_definitions(self.selection, requests, cancellation)
    }

    /// Remove only exact active-stage UnsupportedSemantic closure claims.
    #[doc(hidden)]
    pub fn close_completion(
        &self,
        completion: &ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<ResolutionCompletion>> {
        stage::close_completion(self.selection, completion, cancellation)
    }

    /// Apply exact closure claims to one caller-owned batch in a single query.
    pub(crate) fn close_completions(
        &self,
        completions: &[ResolutionCompletion],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<ResolutionCompletion>>> {
        stage::close_completions(self.selection, completions, cancellation)
    }

    /// Restrict only default forward seed enumeration, borrowing caller state.
    #[doc(hidden)]
    pub fn with_forward_reference_fragments(
        mut self,
        fragments: &'selection crate::hash::HashSet<BindingFragmentId>,
    ) -> Self {
        self.forward_reference_fragments = Some(fragments);
        self
    }

    /// Restrict default forward seed enumeration to references that start in
    /// `starts`. A reference without a source site stays enumerated.
    #[doc(hidden)]
    pub fn with_forward_reference_starts(
        mut self,
        starts: &'selection [std::ops::Range<usize>],
    ) -> Self {
        assert!(
            starts.iter().all(|range| range.start < range.end)
                && starts.windows(2).all(|pair| pair[0].end <= pair[1].start),
            "selected reference starts are sorted, disjoint and nonempty: {starts:?}"
        );
        self.forward_reference_starts = Some(starts);
        self
    }

    #[doc(hidden)]
    pub fn new_on_demand(selection: &'selection SelectedResolutionMountInventory<'store>) -> Self {
        Self::with_authority(
            selection,
            std::rc::Rc::new(
                super::resolution_authority::SelectedResolutionAuthority::from_selection(selection),
            ),
        )
    }

    pub(crate) fn with_authority(
        selection: &'selection SelectedResolutionMountInventory<'store>,
        authority: std::rc::Rc<
            super::resolution_authority::SelectedResolutionAuthority<'selection>,
        >,
    ) -> Self {
        Self::with_authority_and_read_memos(selection, authority, None, None, None)
    }

    pub(crate) fn new_on_demand_with_read_memos(
        selection: &'selection SelectedResolutionMountInventory<'store>,
        unconditional_candidate_read_memo: std::rc::Rc<
            RefCell<ExactReadMemo<UnconditionalCandidateReadKey, UnconditionalCandidateBox>>,
        >,
        reverse_candidate_read_memo: ReverseCandidateRowsMemo,
        boundary_candidate_read_memo: BoundaryCandidateReadMemo,
    ) -> Self {
        Self::with_authority_and_read_memos(
            selection,
            std::rc::Rc::new(
                super::resolution_authority::SelectedResolutionAuthority::from_selection(selection),
            ),
            Some(unconditional_candidate_read_memo),
            Some(reverse_candidate_read_memo),
            Some(boundary_candidate_read_memo),
        )
    }

    #[doc(hidden)]
    pub fn new_on_demand_with_unconditional_cache(
        selection: &'selection SelectedResolutionMountInventory<'store>,
        candidate_cache: std::rc::Rc<UnconditionalCandidateCache>,
    ) -> Self {
        let mut source = Self::new_on_demand_with_read_memos(
            selection,
            std::rc::Rc::clone(&candidate_cache.gap_boxes),
            std::rc::Rc::clone(&candidate_cache.reverse_rows),
            std::rc::Rc::new(RefCell::new(ExactReadMemo::default())),
        );
        source.candidate_cache = Some(candidate_cache);
        source
    }

    pub(crate) fn with_boundary_read_memo(
        mut self,
        boundary_candidate_read_memo: BoundaryCandidateReadMemo,
    ) -> Self {
        self.boundary_candidate_read_memo = Some(boundary_candidate_read_memo);
        self
    }

    pub(crate) fn with_candidate_path_read_memo(
        mut self,
        memo: std::rc::Rc<RefCell<CandidatePathReadMemo>>,
    ) -> Self {
        self.candidate_path_read_memo = memo;
        self
    }

    pub(crate) fn with_reference_read_memo(
        mut self,
        memo: std::rc::Rc<RefCell<ReferenceLocalPathReadMemo>>,
    ) -> Self {
        self.reference_local_path_read_memo = memo;
        self
    }

    pub(crate) fn with_point_reads(
        mut self,
        share: Option<&'selection (dyn super::resolution_operation::PointReadShare + 'selection)>,
    ) -> Self {
        self.point_reads = share;
        self
    }

    pub(crate) fn with_jvm_root_presence_memo(
        mut self,
        memo: std::rc::Rc<RefCell<JvmRootPresenceReadMemo>>,
    ) -> Self {
        self.jvm_root_presence_memo = memo;
        self
    }

    fn with_authority_and_read_memos(
        selection: &'selection SelectedResolutionMountInventory<'store>,
        authority: std::rc::Rc<
            super::resolution_authority::SelectedResolutionAuthority<'selection>,
        >,
        unconditional_candidate_read_memo: Option<
            std::rc::Rc<
                RefCell<ExactReadMemo<UnconditionalCandidateReadKey, UnconditionalCandidateBox>>,
            >,
        >,
        reverse_candidate_read_memo: Option<ReverseCandidateRowsMemo>,
        boundary_candidate_read_memo: Option<BoundaryCandidateReadMemo>,
    ) -> Self {
        Self {
            selection,
            typed: SelectedResolutionTypedSource::with_authority(
                selection,
                std::rc::Rc::clone(&authority),
            ),
            forward_reference_fragments: None,
            forward_reference_starts: None,
            selected_interiors_validated: OnceCell::new(),
            candidate_path_read_memo: std::rc::Rc::default(),
            jvm_root_presence_memo: std::rc::Rc::new(RefCell::new(JvmRootPresenceReadMemo::new(
                selection.scope_identity(),
                selection.staged_read_epoch(),
            ))),
            reference_local_path_read_memo: std::rc::Rc::default(),
            point_reads: None,
            ordinary_completion_suppression: RefCell::new(None),
            unconditional_candidate_reasons: [OnceCell::new(), OnceCell::new()],
            unconditional_candidate_read_memo,
            reverse_candidate_read_memo,
            candidate_cache: None,
            boundary_candidate_read_memo,
            authority,
        }
    }

    #[doc(hidden)]
    pub fn lookup_semantic_sites(
        &self,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> StoreResult<SelectedSemanticLookupOutcome> {
        let authority = &self.authority;
        if !lookup_scope_step(session, cancellation)? {
            return Ok(SelectedSemanticLookupOutcome::Cancelled);
        }
        let Some(mount) = self
            .selection
            .mount_record_for_path(locator.storage_language(), locator.relative_path())?
        else {
            return Ok(SelectedSemanticLookupOutcome::Missing);
        };
        // Capsule source-site ordinals are producer-local. Only actual source
        // ranges participate in the stage locator override.
        let point_lookup = locator.reference_range().is_some();
        let mut staged = if let Some((start, end)) = locator.reference_range() {
            let Some(staged) = stage::semantic_sites_at_range(
                self.selection,
                mount.ordinal(),
                start,
                end,
                crate::analyzer::resolution::LoweredSemanticRole::Reference,
                cancellation,
            )?
            else {
                return Ok(SelectedSemanticLookupOutcome::Cancelled);
            };
            staged
        } else {
            Vec::new()
        };
        if locator.is_convention_reference() {
            staged.retain(|(_, _, _, kind)| *kind == Some(ResolutionSiteKind::ConventionReference));
        } else if point_lookup {
            retain_non_convention_sites(&mut staged);
        }
        let mut rows = if staged.is_empty() {
            let Some(mut rows) = authority.semantic_sites(&mount, locator, cancellation)? else {
                return Ok(SelectedSemanticLookupOutcome::Cancelled);
            };
            if point_lookup && !locator.is_convention_reference() {
                retain_non_convention_sites(&mut rows);
            }
            rows
        } else {
            staged
        };
        if let Some(namespace) = locator.reference_namespace() {
            let selected_namespace = if rows
                .iter()
                .any(|(_, _, candidate_namespace, _)| *candidate_namespace == namespace)
            {
                namespace
            } else {
                locator.fallback_reference_namespace().unwrap_or(namespace)
            };
            rows.retain(|(_, _, candidate_namespace, _)| {
                *candidate_namespace == selected_namespace
            });
        }
        if rows.is_empty() {
            return Ok(SelectedSemanticLookupOutcome::Missing);
        }
        if locator.source_site().is_some() && rows.len() != 1 {
            return Err(invalid_fact(format!(
                "selected source-site locator {locator:?} returned rows {rows:?}"
            )));
        }
        if cancellation.is_cancelled() || !session.observe_cancellation() {
            return Ok(SelectedSemanticLookupOutcome::Cancelled);
        }
        Ok(SelectedSemanticLookupOutcome::Found(
            rows.into_iter()
                .map(|(semantic, node, namespace, _)| {
                    SelectedSemanticSite::new(semantic, node, namespace)
                })
                .collect(),
        ))
    }

    /// Read the canonical spelling and namespace for shared lookup semantics
    /// owned by selected persisted fragments.
    ///
    /// A route can contain many shared semantic IDs, so this deliberately
    /// accepts a bounded batch instead of preparing one statement per
    /// reference. The semantic digest is the request key; the recipe relation
    /// is the only authority for its spelling and namespace.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(crate) fn lookup_semantic_recipes(
        &self,
        requests: &[SelectedLookupRecipeRequest],
        cancellation: &CancellationToken,
        resolution_session: Option<&ResolutionSession>,
    ) -> StoreResult<SelectedLookupRecipeReadOutcome> {
        assert!(
            requests.len() <= MAX_SOURCE_ROWS_PER_BATCH,
            "lookup recipe batch has {} entries; maximum is {MAX_SOURCE_ROWS_PER_BATCH}",
            requests.len()
        );
        if requests.is_empty() {
            return Ok(SelectedLookupRecipeReadOutcome::Ready(
                Vec::new().into_boxed_slice(),
            ));
        }
        if cancellation.is_cancelled()
            || resolution_session.is_some_and(|session| !session.scope_step())
        {
            return Ok(SelectedLookupRecipeReadOutcome::Cancelled);
        }

        // Milestone 6's checkpoint. A recipe is a property of the name and not
        // of a file, so it lives once per store on `resolution_identities` and
        // the whole batch is one statement keyed by the digest a shared
        // `SemanticId` already is. The request's fragment is now only a
        // validity check: it no longer selects which blob's recipe page to
        // open, and the `Recipes` page is not produced on this route at all.
        for request in requests {
            assert!(
                self.selected_position_of_fragment(request.fragment)
                    .is_some(),
                "lookup recipe request names unselected fragment {}",
                request.fragment
            );
        }
        // Ordinary recipes bind the persisted alias of the request name.
        // A missing alias removes only that main seek; active stage recipes
        // remain keyed by the original request semantic.
        let shared_names = self
            .selection
            .shared_name_table()
            .interner(self.selection.connection());
        let names = requests
            .iter()
            .filter_map(|request| request.semantic.shared_name_id())
            .filter_map(|name| shared_names.to_persisted(name))
            .map(|name| i64::from(name.get()))
            .collect::<Vec<_>>();

        let stage_requests = serde_json::to_string(
            &requests
                .iter()
                .map(|request| {
                    let (key, shared) =
                        super::resolution_stage::lexical::semantic_cells(request.semantic);
                    (request.fragment.ordinal(), key, shared)
                })
                .collect::<Vec<_>>(),
        )
        .expect("lookup recipe coordinates serialize");
        let Some(stored) = self.read_statement(cancellation, |conn| {
            let Some(recipes) = super::resolution_prepare::resolution_rows::read_stored_lookup_recipes(self.selection, &names, cancellation)? else { return Ok(None); };
            let mut stored: HashMap<SemanticId, ResolutionLookupSemanticRecipe> = HashMap::default();
            for (id, recipe) in recipes {
                let stored_id = SharedNameId::interned(id);
                let name = SemanticId::shared_name(shared_names.from_persisted(stored_id));
                self.selection.shared_name_table().remember_stored_identity(
                    recipe.name_digest,
                    stored_id,
                    name.shared_name_id().expect("a persisted recipe has a shared name"),
                );
                stored.insert(name, recipe);
            }
            if !self.selection.stage_family_is_empty(super::resolution_stage::StageFamily::Recipes)? {
            let mut statement = conn.prepare_cached(r#"
SELECT input.key,recipe.semantic_language,recipe.namespace,recipe.spelling
FROM json_each(?1) input
JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=input.value->>0
JOIN temp.selected_resolution_stage_recipes recipe
 ON recipe.host_ordinal=scope.mount_ordinal
 AND recipe.semantic_key IS input.value->>1
 AND recipe.semantic_shared IS input.value->>2
"#)?;
            let mut rows = statement.query([stage_requests])?;
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let position: usize = row.get(0)?;
                let semantic = requests[position].semantic;
                let recipe = decode_lookup_recipe(row.get(1)?, row.get(2)?, &row.get::<_, String>(3)?)?;
                if let Some(previous) = stored.get(&semantic) {
                    if previous != &recipe {
                        return Err(invalid_fact(format!("selected semantic has conflicting lookup recipes: {semantic:?}, {previous:?}, {recipe:?}")));
                    }
                } else {
                    stored.insert(semantic, recipe);
                }
            }
            }
            Ok(Some(stored))
        })?
        else {
            return Ok(SelectedLookupRecipeReadOutcome::Cancelled);
        };
        Ok(SelectedLookupRecipeReadOutcome::Ready(
            requests
                .iter()
                .map(|request| stored.get(&request.semantic).cloned())
                .collect(),
        ))
    }

    fn mount(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> StoreResult<std::sync::Arc<SelectedResolutionMountRecord>> {
        require_selected_mount_record(self.selected_mount(ordinal)?, ordinal, "lexical")
    }

    // Tokens name immutable context publications. The selected revision, request
    // and both stage epochs prevent reuse after direct TEMP writes or a changed
    // publication. The owner is dropped with this operation, never pooled.
    fn context_read_identity(
        &self,
        context: crate::analyzer::resolution::SelectedContextPathToken,
    ) -> ContextReadIdentity {
        ContextReadIdentity {
            selection: self.selection.fingerprint(),
            request: self.selection.seed_read_authority().request,
            stage: self.selection.staged_read_epoch(),
            context_id: context.get(),
        }
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn read_statement<T>(
        &self,
        cancellation: &CancellationToken,
        job: impl FnOnce(&Connection) -> StoreResult<Option<T>>,
    ) -> StoreResult<Option<T>> {
        read_resolution_statement(self.selection.connection(), cancellation, job)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn validate_selected_interiors_for_test(
        &self,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.validate_selected_interiors(cancellation)
    }

    fn validate_selected_interiors(&self, cancellation: &CancellationToken) -> StoreResult<bool> {
        let Some(stamp) = self.read_statement(cancellation, |_conn| {
            Ok(Some(self.selection.interior_validation_stamp()?))
        })?
        else {
            return Ok(false);
        };
        let certificate = &self.selection.retained().interior_certificates.lexical;
        if stamp.is_some() && certificate.get() == stamp {
            return Ok(!cancellation.is_cancelled());
        }
        let expected = self.selection.persisted_mount_count();
        let Some((mounted, with_authority)) = self.read_statement(cancellation, |conn| {
            let mut statement = conn.prepare_cached(SELECTED_INTERIOR_VALIDATION_SQL)?;
            let counts = statement
                .query_row([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?;
            Ok(Some(counts))
        })?
        else {
            return Ok(false);
        };
        if with_authority != mounted {
            return Err(StoreError::stale_resolution(format!(
                "selected resolution interior changed during shared-root candidate validation: {} of {mounted} selected mounts no longer name a complete interior",
                mounted - with_authority
            )));
        }
        let mounted = usize::try_from(mounted).expect("selected mount count fits usize");
        if mounted != expected {
            return Err(invalid_fact(format!(
                "selected lexical sentinel expected {expected} mounts, decoded {mounted}"
            )));
        }
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        // Retain the pre-scan witness so a concurrent main commit forces a rescan.
        certificate.set(stamp);
        Ok(true)
    }

    /// Read only the source-owned gaps of one admitted fragment. An empty
    /// reference list is not an inventory certificate without this evidence.
    pub(crate) fn reference_inventory_completion(
        &self,
        fragment: BindingFragmentId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> StoreResult<ResolutionCompletion> {
        if !session.scope_step() || cancellation.is_cancelled() {
            return Ok(with_cancelled(ResolutionCompletion::Complete));
        }
        let position = self
            .selected_position_of_fragment(fragment)
            .ok_or_else(|| {
                invalid_fact(format!(
                    "reference inventory requested an unselected persisted fragment {fragment}"
                ))
            })?;
        // The source certification entry retains the mounted service's scope charge.
        if !session.scope_step() || cancellation.is_cancelled() {
            return Ok(with_cancelled(ResolutionCompletion::Complete));
        }
        let mount = &*self.mount_record(SelectedResolutionMountOrdinal::new(
            u32::try_from(position).expect("mount position fits u32"),
        ))?;
        if self
            .authority
            .ensure_authority(mount, cancellation)?
            .is_none()
        {
            return Ok(with_cancelled(ResolutionCompletion::Complete));
        }
        let fragments = std::iter::once(fragment).collect();
        let completion =
            stage::reference_inventory_completion(self.selection, Some(&fragments), cancellation)?;
        Ok(
            crate::analyzer::resolution::reference_inventory_completion_with_session(
                completion,
                cancellation,
                session,
            ),
        )
    }

    /// The mount one fragment-local semantic names in its own bytes.
    ///
    /// Every read below wants the blob to open, not the key inside it, so this
    /// reads the ID's prefix and stops there.
    fn local_semantic_mount(
        &self,
        semantic: SemanticId,
        description: &str,
    ) -> StoreResult<SelectedResolutionMount> {
        match self
            .selection
            .mount_rebaser()
            .borrow()
            .semantic_mount(semantic)
        {
            SelectedSemanticMount::FragmentLocal(mount) => Ok(mount),
            SelectedSemanticMount::Shared(_) => Err(invalid_fact(format!(
                "{description} {semantic} is shared, but persisted reference and definition semantics are fragment-local"
            ))),
        }
    }

    fn local_node_mount(
        &self,
        node: BindingNodeId,
        description: &str,
    ) -> StoreResult<SelectedNodeMount> {
        self.selection
            .mount_rebaser()
            .borrow()
            .node_mount(node)
            .ok_or_else(|| {
                invalid_fact(format!(
                    "{description} {node} has no selected-mount provenance"
                ))
            })
    }

    /// Read the source scopes of a request's already-held nodes once per mount.
    #[doc(hidden)]
    pub fn node_scope_ordinals(
        &self,
        nodes: impl Iterator<Item = BindingNodeId>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<NodeSourceScopes>> {
        let nodes = nodes.collect::<Vec<_>>();
        let Some(mut authority) = stage::scope_nodes(self.selection, &nodes, cancellation)? else {
            return Ok(None);
        };
        let mut groups = BTreeMap::<SelectedResolutionMountOrdinal, Vec<u32>>::new();
        for &node in &nodes {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if let Some(ordinal) = node.ordinal() {
                let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
                if self.selected_position(ordinal).is_some() {
                    groups
                        .entry(ordinal)
                        .or_default()
                        .push(node.local_key().expect("local scope node"));
                }
            }
        }
        for (ordinal, keys) in groups {
            let Some(rows) = self.authority.scope_catalog_nodes(
                &*self.mount_record(ordinal)?,
                &keys,
                cancellation,
            )?
            else {
                return Ok(None);
            };
            let fragment = BindingFragmentId::at_ordinal(ordinal.get());
            for (node, (identity, scope)) in rows {
                let ordinary = (identity, scope.map(|scope| (fragment, scope)));
                if let Some(staged) = authority.get(&node) {
                    if staged != &ordinary {
                        return Err(invalid_fact(format!(
                            "ordinary and stage node scope authority disagree: {node:?}, {ordinary:?}, {staged:?}"
                        )));
                    }
                } else {
                    authority.insert(node, ordinary);
                }
            }
        }
        Ok(Some(
            nodes
                .into_iter()
                .map(|node| (node, authority.get(&node).and_then(|(_, scope)| *scope)))
                .collect(),
        ))
    }

    #[doc(hidden)]
    pub fn node_is_scope_head_in(
        &self,
        scopes: &HashMap<BindingNodeId, Option<(BindingFragmentId, ResolutionScopeId)>>,
        node: BindingNodeId,
        fragment: BindingFragmentId,
        scope: ResolutionScopeId,
    ) -> bool {
        scopes
            .get(&node)
            .expect("scope batch includes every compared node")
            == &Some((fragment, scope))
    }

    /// Whether one selected node is the head of one scope of one mount.
    ///
    /// The scope head used to be computed: a node id was a pure function of
    /// its identity and its fragment, so a caller holding a scope ordinal
    /// could state the node and compare. A node id is a catalog position now,
    /// and the blob's catalog indexes its scope heads the way the producer
    /// published them, node to ordinal, so the same comparison is one forward
    /// read of the node the caller already holds.
    pub(crate) fn node_is_scope_head(
        &self,
        node: BindingNodeId,
        fragment: BindingFragmentId,
        scope: ResolutionScopeId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        Ok(self.scope_head_node_of(fragment, scope, cancellation)? == Some(node))
    }

    /// The runtime semantic from actual stage and ordinary identity authority.
    pub(crate) fn semantic_for_identity(
        &self,
        fragment: BindingFragmentId,
        identity: crate::analyzer::resolution::ResolutionSemanticIdentity,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<SemanticId>>> {
        let Some(staged) =
            stage::semantic_identities(self.selection, &[(fragment, identity)], cancellation)?
        else {
            return Ok(None);
        };
        let ordinal = SelectedResolutionMountOrdinal::new(fragment.ordinal());
        let ordinary = if self.selected_position(ordinal).is_some() {
            let Some(ordinary) = self.authority.semantic_for_identity(
                &*self.mount_record(ordinal)?,
                identity,
                cancellation,
            )?
            else {
                return Ok(None);
            };
            ordinary
        } else {
            None
        };
        Ok(Some(reconcile_stage_identity(
            fragment, &identity, ordinary, staged[0],
        )?))
    }

    pub(crate) fn local_semantics_for_identities(
        &self,
        requests: &[(
            BindingFragmentId,
            crate::analyzer::resolution::ResolutionSemanticIdentity,
        )],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<Option<SemanticId>>>> {
        use crate::analyzer::resolution::ResolutionSemanticIdentity;
        let mut groups = BTreeMap::<SelectedResolutionMountOrdinal, Vec<(usize, String)>>::new();
        let Some(mut result) = stage::semantic_identities(self.selection, requests, cancellation)?
        else {
            return Ok(None);
        };
        for (position, &(fragment, identity)) in requests.iter().enumerate() {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let ResolutionSemanticIdentity::FragmentLocal(digest) = identity else {
                return Err(invalid_fact(format!(
                    "selected context anchor identity is not fragment-local: {identity:?}"
                )));
            };
            let ordinal = SelectedResolutionMountOrdinal::new(fragment.ordinal());
            if self.selected_position(ordinal).is_some() {
                groups
                    .entry(ordinal)
                    .or_default()
                    .push((position, hex_digest(digest)));
            }
        }
        for (ordinal, keys) in groups {
            let digests = keys
                .iter()
                .map(|(_, digest)| digest.clone())
                .collect::<Vec<_>>();
            let Some(rows) = self.authority.semantics_for_identities(
                &*self.mount_record(ordinal)?,
                &digests,
                cancellation,
            )?
            else {
                return Ok(None);
            };
            for (index, runtime) in rows {
                let position = keys[index].0;
                if let Some(staged) = result[position]
                    && staged != runtime
                {
                    return Err(invalid_fact(format!(
                        "ordinary and stage semantic identity coordinates disagree: {:?}, {runtime:?}, {staged:?}",
                        requests[position]
                    )));
                }
                result[position] = Some(runtime);
            }
        }
        Ok(Some(result))
    }

    /// The runtime node from actual stage and ordinary identity authority.
    pub(crate) fn node_for_identity(
        &self,
        fragment: BindingFragmentId,
        identity: crate::analyzer::resolution::ResolutionNodeIdentity,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<BindingNodeId>>> {
        let Some(staged) =
            stage::node_identities(self.selection, &[(fragment, identity)], cancellation)?
        else {
            return Ok(None);
        };
        let ordinal = SelectedResolutionMountOrdinal::new(fragment.ordinal());
        let ordinary = if self.selected_position(ordinal).is_some() {
            let Some(ordinary) = self.authority.node_for_identity(
                &*self.mount_record(ordinal)?,
                identity,
                cancellation,
            )?
            else {
                return Ok(None);
            };
            ordinary
        } else {
            None
        };
        Ok(Some(reconcile_stage_identity(
            fragment, &identity, ordinary, staged[0],
        )?))
    }

    /// The node one mount gives one source scope's head.
    ///
    /// This is the direction [`Self::node_is_scope_head`] does not answer: a
    /// caller that has no node yet, because it is about to name one. The
    /// operation's own registrations answer first, which is what covers a
    /// transient mount that has no interior to open.
    #[doc(hidden)]
    pub fn scope_head_node_of(
        &self,
        fragment: BindingFragmentId,
        scope: ResolutionScopeId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<BindingNodeId>> {
        Ok(self
            .node_for_identity(fragment, scope_head_node_identity(scope), cancellation)?
            .flatten())
    }

    /// Lexical lookup ancestry follows symbol-preserving selected paths, not
    /// containment. Stage and ordinary rows use the same reconciled authority
    /// as candidate matching and scope classification for this rules value.
    pub(crate) fn lookup_scope_parent(
        &self,
        fragment: BindingFragmentId,
        scope: ResolutionScopeId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<ResolutionScopeId>> {
        let Some(head) = self.scope_head_node_of(fragment, scope, cancellation)? else {
            return Ok(None);
        };
        let mut pending = vec![head];
        let mut seen = HashSet::new();
        let mut parents = BTreeSet::new();
        while let Some(node) = pending.pop() {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if !seen.insert(node) {
                continue;
            }
            if node != head {
                let Some(scopes) = self.node_scope_ordinals(std::iter::once(node), cancellation)?
                else {
                    return Ok(None);
                };
                if let Some(Some((owner, parent))) = scopes.get(&node) {
                    assert_eq!(
                        *owner, fragment,
                        "lookup parent stays in its source fragment"
                    );
                    parents.insert(*parent);
                    continue;
                }
            }
            let request = BatchCandidateRequest::new(
                0,
                EndpointSignature::new(node, StackPattern::closed([]), StackPattern::closed([])),
            );
            let outcome = self.match_forward_candidates(&[request], cancellation)?;
            let candidates = outcome
                .matches()
                .iter()
                .map(|matched| matched.candidate())
                .collect::<Vec<_>>();
            for page in candidates.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
                for (_, path) in self.hydrate_candidate_paths(page, cancellation)? {
                    if path.start().node() == node
                        && path.start().symbols().fixed().is_empty()
                        && path.end().symbols().fixed().is_empty()
                    {
                        pending.push(path.end().node());
                    }
                }
            }
        }
        assert!(
            parents.len() <= 1,
            "lexical lookup parent is unique: {scope:?}, {parents:?}"
        );
        Ok(parents.first().copied())
    }

    fn forward_candidate_completion(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
        _resolution_session: Option<&ResolutionSession>,
    ) -> StoreResult<(BatchCandidateCompletionOutcome, bool)> {
        self.lazy_candidate_completion(
            CandidateDirection::Forward,
            requests,
            None,
            None,
            cancellation,
        )
    }

    /// One candidate direction's unconditional completion reasons, read from
    /// tier-1 gap rows over the active scope intersected with the visit's
    /// mounts, with the selected mount each reason came from.
    ///
    /// A blob's fragment-blocking and candidate-inventory gaps qualify every
    /// candidate read of that blob in the named direction, whatever the
    /// request asked for, so the box is a property of the selection and this
    /// reads it with one indexed query instead of producing every blob's
    /// interior to ask. The reason identity each row carries is blob-local, so
    /// it remounts on that blob's own fragment and reproduces exactly the
    /// mounted reason the interior would have reported.
    ///
    /// Exact visit restrictions participate in the operation memo key. An
    /// unrestricted visit additionally retains the shared base in this source;
    /// a restricted visit never decodes unrelated mounts to subtract them later.
    fn selection_unconditional_box(
        &self,
        direction: CandidateDirection,
        scope: Option<&[SelectedResolutionMountOrdinal]>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<std::borrow::Cow<'_, UnconditionalCandidateBox>>> {
        if let Some(published) = self.unconditional_candidate_reasons[direction.position()].get() {
            return Ok(Some(std::borrow::Cow::Borrowed(published)));
        }
        let key = UnconditionalCandidateReadKey {
            mounts: scope.map(Into::into),
            direct_write_epoch: self.selection.staged_read_epoch().1,
            scope: self.selection.scope_identity(),
            direction: direction.position(),
        };
        // A previously demanded whole-scope base also answers a restricted
        // visit: ordinary_candidate_completion removes the unvisited mounts.
        if scope.is_some()
            && let Some(memo) = &self.unconditional_candidate_read_memo
        {
            let whole_key = UnconditionalCandidateReadKey {
                mounts: None,
                ..key.clone()
            };
            if let Some(published) = memo.borrow().get(&whole_key).cloned() {
                return Ok(Some(std::borrow::Cow::Borrowed(
                    self.unconditional_candidate_reasons[direction.position()]
                        .get_or_init(|| published),
                )));
            }
        }
        if let Some(memo) = &self.unconditional_candidate_read_memo
            && let Some(published) = memo.borrow().get(&key).cloned()
        {
            return Ok(Some(if scope.is_none() {
                std::borrow::Cow::Borrowed(
                    self.unconditional_candidate_reasons[direction.position()]
                        .get_or_init(|| published),
                )
            } else {
                std::borrow::Cow::Owned(published)
            }));
        }
        // The mounted reason is the identity mounted on the blob's own
        // fragment, which is what producing the interior would have reported.
        // Registering it as well used to be how a later read found its
        // storage coordinate; the ID names its own mount now, so a read of
        // the whole selection's gap headers leaves nothing behind.
        // The runtime semantic a reason names is the position it occupies in
        // its blob's catalog, and the row carries that position: the writer
        // puts the gap reason's dense local key in `reason_semantic_key`. The
        // read used to reconstruct the identity from the row's digest and ask
        // the mount's catalog for the position, which opened one interior per
        // mount in scope -- the cost this statement exists to avoid.
        let mut reasons = Vec::new();
        let mut globally_empty = false;
        let live = self.read_statement(cancellation, |conn| {
            let (sql, parameters) = match scope {
                Some(mounts) => (
                    CANDIDATE_GAP_UNCONDITIONAL_IN_MOUNTS_SQL,
                    Some(
                        serde_json::to_string(
                            &mounts.iter().map(|mount| mount.get()).collect::<Vec<_>>(),
                        )
                        .expect("mount ordinals serialize"),
                    ),
                ),
                None => (CANDIDATE_GAP_UNCONDITIONAL_SQL, None),
            };
            let mut statement = conn.prepare_cached(sql)?;
            let covers = covers_candidate_inventory(direction.lowered());
            let mut decoded = match &parameters {
                Some(mounts) => statement.query(params![covers, mounts])?,
                None => statement.query(params![covers])?,
            };
            while let Some(row) = decoded.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                // The covers-leading index can prove there is no ordinary
                // fragment-wide gap anywhere without walking selected mounts.
                // That proof also answers every later visit in this operation.
                if row.get::<_, i64>(0)? == -1 {
                    globally_empty = true;
                    continue;
                }
                let ordinal = mount_ordinal(row, 0, "unconditional candidate gap mount")?;
                let Some(position) = self.selected_position(ordinal) else {
                    continue;
                };
                let semantic =
                    gap_reason_semantic(row, 1, ordinal, "unconditional candidate gap reason")?;
                let origin = row
                    .get::<_, Option<i64>>(2)?
                    .map(super::resolution_prepare::resolution_rows::gap_origin_from_code)
                    .transpose()?;
                reasons.push((coverage_gap_reason(semantic, origin), position));
            }
            Ok(Some(()))
        })?;
        if live.is_none() {
            return Ok(None);
        }
        // Sorted by reason, because that is the order a shared base is indexed
        // in and the order the positions run parallel to.
        reasons.sort_unstable();
        reasons.dedup();
        let published = if reasons.is_empty() {
            UnconditionalCandidateBox {
                whole: ResolutionCompletion::Complete,
                positions: Box::new([]),
            }
        } else {
            // A reason is the gap's blob-local digest mounted on one mount's
            // own fragment, so two mounts cannot mint the same reason and the
            // position each base reason came from is a function of it.
            assert!(
                reasons.windows(2).all(|pair| pair[0].0 < pair[1].0),
                "one unconditional candidate gap reason came from two selected mounts"
            );
            let positions = reasons
                .iter()
                .map(|&(_, position)| position)
                .collect::<Box<[usize]>>();
            let base = reasons
                .into_iter()
                .map(|(reason, _)| reason)
                .collect::<Box<[ResolutionIncompleteReason]>>();
            UnconditionalCandidateBox {
                whole: ResolutionCompletion::Incomplete(CompletionReasons::from_canonical_box(
                    base,
                )),
                positions,
            }
        };
        if let Some(memo) = &self.unconditional_candidate_read_memo {
            let mut memo = memo.borrow_mut();
            if globally_empty {
                assert!(matches!(published.whole, ResolutionCompletion::Complete));
                let global_key = UnconditionalCandidateReadKey {
                    mounts: None,
                    ..key.clone()
                };
                let global_bytes = unconditional_candidate_box_bytes(&global_key, &published);
                memo.insert_bounded_weighed(global_key, published.clone(), global_bytes);
            }
            let bytes = unconditional_candidate_box_bytes(&key, &published);
            memo.insert_bounded_weighed(key, published.clone(), bytes);
        }
        Ok(Some(if scope.is_none() || globally_empty {
            std::borrow::Cow::Borrowed(
                self.unconditional_candidate_reasons[direction.position()]
                    .get_or_init(|| published),
            )
        } else {
            std::borrow::Cow::Owned(published)
        }))
    }

    /// The requested boundary-rooted branch coverage, read from tier-1 gap
    /// headers over the active mount set.
    ///
    /// A gap endpoint is either the universal root or a node of the gap's own
    /// blob, so a boundary-rooted request is the only kind another blob can
    /// qualify, and the rows named here are exactly the gaps that qualify it.
    /// Reading them replaces opening every one of those blobs' authority and
    /// running the candidate visitor with a discard callback: on tract that was
    /// 282 productions for one candidate read. The reason identity each row
    /// carries is blob-local, so it remounts on that blob's own fragment and
    /// reproduces the mounted reason the interior would have reported. Fixed
    /// lookups issue one index seek per requested identity, including lookup
    /// zero; an open-tail read uses the all-lookups statement. Identical reads
    /// are retained only in the owning semantic operation's exact-read memo.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn boundary_candidate_branches(
        &self,
        direction: CandidateDirection,
        selectors: &[BoundaryBranchSelector],
        visit_mounts: Option<&[SelectedResolutionMountOrdinal]>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<std::rc::Rc<BoundaryCandidateBranches>>> {
        let covers = covers_candidate_endpoint(direction.lowered());
        let mut lookup_set = vec![0];
        let mut every_lookup = false;
        for selector in selectors {
            match selector {
                BoundaryBranchSelector::SharedLookup(lookup) => {
                    lookup_set.push(i64::from(lookup.get()))
                }
                BoundaryBranchSelector::EveryLookup => every_lookup = true,
                BoundaryBranchSelector::OwnMount | BoundaryBranchSelector::Unkeyed => {}
            }
        }
        let lookup_set = if every_lookup {
            None
        } else {
            lookup_set.sort_unstable();
            lookup_set.dedup();
            Some(lookup_set)
        };
        let visit_mounts = visit_mounts.map(|mounts| {
            debug_assert!(
                mounts.is_sorted(),
                "a visit's mount scope is sorted: {mounts:?}"
            );
            mounts.iter().map(|mount| mount.get()).collect::<Vec<_>>()
        });
        let key = BoundaryCandidateReadKey {
            direct_write_epoch: self.selection.staged_read_epoch().1,
            covers,
            mount_set: self.selection.scope_identity(),
            lookup_set: lookup_set.clone(),
            visit_mounts: visit_mounts.clone(),
        };
        if let Some(memo) = &self.boundary_candidate_read_memo
            && let Some(branches) = memo.borrow().get(&key).cloned()
        {
            return Ok(Some(branches));
        }
        let mut rows = Vec::new();
        let live = self.read_statement(cancellation, |conn| {
            let sql = match (lookup_set.is_some(), visit_mounts.is_some()) {
                (true, false) => CANDIDATE_GAP_BOUNDARY_BRANCHES_SQL,
                (false, false) => CANDIDATE_GAP_BOUNDARY_BRANCHES_ALL_SQL,
                (true, true) => CANDIDATE_GAP_BOUNDARY_BRANCHES_IN_MOUNTS_SQL,
                (false, true) => CANDIDATE_GAP_BOUNDARY_BRANCHES_ALL_IN_MOUNTS_SQL,
            };
            let mut statement = conn.prepare_cached(sql)?;
            let lookup_json = lookup_set
                .as_ref()
                .map(|lookups| json_array(lookups.iter()));
            let mounts_json = visit_mounts
                .as_ref()
                .map(|mounts| json_array(mounts.iter()));
            let mut decoded = match (lookup_json.as_deref(), mounts_json.as_deref()) {
                (Some(lookups), None) => statement.query(params![covers, lookups])?,
                (None, None) => statement.query(params![covers])?,
                (Some(lookups), Some(mounts)) => {
                    statement.query(params![covers, lookups, mounts])?
                }
                (None, Some(mounts)) => statement.query(params![covers, mounts])?,
            };
            while let Some(row) = decoded.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let ordinal = mount_ordinal(row, 0, "boundary candidate gap mount")?;
                rows.push((
                    ordinal,
                    nonnegative_i64(row, 1, "boundary candidate gap lookup")?,
                    gap_reason_semantic(row, 2, ordinal, "boundary candidate gap reason")?,
                    row.get::<_, Option<i64>>(3)?
                        .map(super::resolution_prepare::resolution_rows::gap_origin_from_code)
                        .transpose()?,
                ));
            }
            Ok(Some(()))
        })?;
        if live.is_none() {
            return Ok(None);
        }
        let mut branches = BoundaryCandidateBranches::default();
        // As above: the reason is the row's dense local key on the gap's own
        // mount, so nothing is opened to state one. `lookup` is 0 or a shared
        // name; no local lookup can reach a row, which the writer asserts.
        for (ordinal, lookup, semantic, origin) in rows {
            let Some(position) = self.selected_position(ordinal) else {
                continue;
            };
            let reason = (position, coverage_gap_reason(semantic, origin));
            if lookup == 0 {
                branches.unkeyed.push(reason);
            } else {
                branches
                    .by_shared_lookup
                    .entry(
                        self.selection
                            .shared_name_table()
                            .interner(self.selection.connection())
                            .from_persisted(SharedNameId::interned(lookup)),
                    )
                    .or_default()
                    .push(reason);
            }
        }
        branches.unkeyed.sort_unstable();
        branches.unkeyed.dedup();
        for bucket in branches.by_shared_lookup.values_mut() {
            bucket.sort_unstable();
            bucket.dedup();
        }
        let branches = std::rc::Rc::new(branches);
        if let Some(memo) = &self.boundary_candidate_read_memo {
            let bytes = boundary_candidate_branches_bytes(&key, &branches);
            memo.borrow_mut()
                .insert_bounded_weighed(key, std::rc::Rc::clone(&branches), bytes);
        }
        Ok(Some(branches))
    }

    /// The selected mounts whose authority one completion read must open, and
    /// the tier-1 boundary bucket each request takes from every other mount.
    ///
    /// A request rooted at a fragment-local node is qualified only by its own
    /// mount. A boundary-rooted request is qualified by every blob that owns a
    /// boundary-rooted gap, which `boundary_candidate_branches` states without
    /// opening any of them. The unconditional box is not read here: it comes
    /// from `selection_unconditional_reasons`.
    fn completion_mount_positions(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<CandidateCompletionPlan>> {
        let mut positions = BTreeSet::new();
        let mut selectors = Vec::with_capacity(requests.len());
        let mut endpoints = Vec::with_capacity(requests.len());
        for request in requests {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let endpoint = request.endpoint();
            if endpoint.node() == BindingNodeId::universal_root() {
                let selector = match endpoint_lookup_shape(
                    endpoint.symbols().fixed().first(),
                    endpoint.symbols().tail().is_some(),
                ) {
                    EndpointLookupShape::Every => BoundaryBranchSelector::EveryLookup,
                    EndpointLookupShape::Unkeyed => BoundaryBranchSelector::Unkeyed,
                    EndpointLookupShape::Fixed(symbol) => symbol.symbol().shared_name_id().map_or(
                        BoundaryBranchSelector::Unkeyed,
                        BoundaryBranchSelector::SharedLookup,
                    ),
                };
                endpoints.push(None);
                selectors.push(selector);
            } else {
                let coordinate = endpoint.node().ordinal().and_then(|ordinal| {
                    let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
                    let position = self.selected_position(ordinal)?;
                    positions.insert(position);
                    Some((
                        position,
                        i64::from(endpoint.node().local_key().expect("local gap endpoint key")),
                    ))
                });
                endpoints.push(coordinate);
                selectors.push(BoundaryBranchSelector::OwnMount);
            }
        }
        Ok(Some(CandidateCompletionPlan {
            positions: positions.into_iter().collect(),
            selectors,
            endpoints,
        }))
    }

    /// Each request's own candidate-endpoint branch completion, from
    /// `resolution_gaps`.
    ///
    /// This is what `lazy_candidate_completion` used to get by running the
    /// blob's whole candidate match with a discard callback: every request
    /// matched its candidates twice, once for the completion the visit
    /// returned and once for the rows. The gap rows answer the completion half
    /// directly, one seek per endpoint node, so the completion pass opens no
    /// blob at all when no exclusion plan is in play.
    ///
    /// The selection rule is `CandidateCoverage::completion_for_with_poll`'s,
    /// unchanged: the unkeyed bucket (`lookup = 0`) always, then the bucket the
    /// endpoint's first fixed symbol names when that symbol is a shared name,
    /// or every bucket when the endpoint has an open tail and no fixed symbol.
    /// A blob-local first fixed symbol names no bucket, because every keyed
    /// bucket is keyed on a shared name.
    ///
    /// `Ok(None)` means the read was cancelled.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn endpoint_branch_completions(
        &self,
        direction: CandidateDirection,
        endpoints: &[Option<(usize, i64)>],
        requests: &[BatchCandidateRequest],
        scope: Option<&[SelectedResolutionMountOrdinal]>,
        branches: &mut [ResolutionCompletion],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<()>> {
        let mut by_position = BTreeMap::<usize, BTreeMap<i64, Vec<(usize, WantedLookup)>>>::new();
        {
            let names = self
                .selection
                .shared_name_table()
                .interner(self.selection.connection());
            for (index, request) in requests.iter().enumerate() {
                let Some((position, node)) = endpoints[index] else {
                    continue;
                };
                if !scope.is_none_or(|scope| {
                    scope_admits(
                        scope,
                        SelectedResolutionMountOrdinal::new(
                            u32::try_from(position).expect("mount position fits u32"),
                        ),
                    )
                }) {
                    continue;
                }
                let endpoint = request.endpoint();
                let wanted = match endpoint_lookup_shape(
                    endpoint.symbols().fixed().first(),
                    endpoint.symbols().tail().is_some(),
                ) {
                    EndpointLookupShape::Every => WantedLookup::Every,
                    EndpointLookupShape::Unkeyed => WantedLookup::Unkeyed,
                    EndpointLookupShape::Fixed(symbol) => symbol
                        .symbol()
                        .shared_name_id()
                        .and_then(|shared| names.to_persisted(shared))
                        .map_or(WantedLookup::Unkeyed, |shared| {
                            WantedLookup::Shared(i64::from(shared.get()))
                        }),
                };
                by_position
                    .entry(position)
                    .or_default()
                    .entry(node)
                    .or_default()
                    .push((index, wanted));
            }
        }
        let covers = covers_candidate_endpoint(direction.lowered());
        let mut reasons = vec![Vec::new(); requests.len()];
        let mut live = true;
        for (position, nodes) in &by_position {
            let mount = &*self.mount_record(SelectedResolutionMountOrdinal::new(
                u32::try_from(*position).expect("mount position fits u32"),
            ))?;
            let mut exact = BTreeSet::new();
            let mut every = Vec::new();
            for (&node, wanted) in nodes {
                if wanted
                    .iter()
                    .any(|(_, wanted)| *wanted == WantedLookup::Every)
                {
                    every.push(node);
                } else {
                    exact.insert([node, 0]);
                    for (_, wanted) in wanted {
                        if let WantedLookup::Shared(lookup) = wanted {
                            exact.insert([node, *lookup]);
                        }
                    }
                }
            }
            let exact = serde_json::to_string(&exact).expect("integer tuples serialize");
            let every = json_array(every);
            let result = self.read_statement(cancellation, |conn| {
                let mut statement = conn.prepare_cached(CANDIDATE_GAP_ENDPOINT_BRANCHES_SQL)?;
                let mut decoded =
                    statement.query(params![mount.blob_id(), covers, exact, every])?;
                while let Some(row) = decoded.next()? {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    let node = row.get::<_, i64>(0)?;
                    let lookup = nonnegative_i64(row, 1, "candidate endpoint gap lookup")?;
                    let reason = gap_reason_semantic(
                        row,
                        2,
                        mount.ordinal(),
                        "candidate endpoint gap reason",
                    )?;
                    let origin = row
                        .get::<_, Option<i64>>(3)?
                        .map(super::resolution_prepare::resolution_rows::gap_origin_from_code)
                        .transpose()?;
                    for &(index, wanted) in &nodes[&node] {
                        if match wanted {
                            WantedLookup::Every => true,
                            WantedLookup::Unkeyed => lookup == 0,
                            WantedLookup::Shared(name) => lookup == 0 || lookup == name,
                        } {
                            reasons[index].push(coverage_gap_reason(reason, origin));
                        }
                    }
                }
                Ok(Some(()))
            })?;
            if result.is_none() {
                live = false;
                break;
            }
        }
        // Cancellation stops further reads, not the publication of evidence
        // already decoded. This also retains rows from an interrupted SQLite
        // statement, whose read_statement result is None.
        for (branch, reasons) in branches.iter_mut().zip(reasons) {
            if !reasons.is_empty() {
                *branch = branch.combine(&ResolutionCompletion::incomplete(reasons));
            }
        }
        Ok(live.then_some(()))
    }

    /// Validate exclusions against immutable all-host raw authority. The same
    /// read classifies scoped effective eligibility so cancellation cannot lose
    /// decoded evidence or resurrect closed reasons. Only certified exact gap
    /// exclusions apply; cached reason overlays never determine scoped answers.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn reverse_completion_with_exclusions(
        &self,
        requests: &[BatchCandidateRequest],
        scope: Option<&[SelectedResolutionMountOrdinal]>,
        plan: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
    ) -> StoreResult<(BatchCandidateCompletionOutcome, bool)> {
        let authority = self.selection.candidate_coverage_fingerprint();
        let already_prepared = !plan.needs_preparation_for_authority(authority)?;
        let mut ordinary_excluded = Vec::new();
        for identity in plan.identities() {
            self.selected_position_of_fragment(identity.fragment())
                .ok_or_else(|| {
                    invalid_fact(format!(
                        "excluded gap belongs to an unselected fragment: {identity:?}"
                    ))
                })?;
            // Ordinary gaps are dense per-blob ordinals below the stage
            // floor; a stage gap keeps the host's ordinal at or above it.
            if identity.gap_id().ordinal() == Some(identity.fragment().ordinal()) {
                let key = identity
                    .gap_id()
                    .local_key()
                    .expect("ordinary gap local key");
                if i64::from(key) < super::resolution_stage::allocation::BASE {
                    ordinary_excluded.push((identity.fragment().ordinal(), key));
                }
            }
        }
        let Some(keys) = self.candidate_request_keys(requests, cancellation)? else {
            return Ok((
                BatchCandidateCompletionOutcome::new(
                    requests.len(),
                    with_cancelled(ResolutionCompletion::Complete),
                    vec![ResolutionCompletion::Complete; requests.len()],
                ),
                true,
            ));
        };
        let nodes = keys
            .iter()
            .filter_map(|key| match key.node {
                CandidateRequestNode::UniversalRoot => Some((-1i64, -1i64)),
                CandidateRequestNode::Local(host, key) => Some((i64::from(host.get()), key)),
                CandidateRequestNode::Unmounted => None,
            })
            .collect::<BTreeSet<_>>();
        // The read below drops the reasons the stage closed. A derive-helper
        // gap is keyed by an endpoint node of its own mount, never by the
        // universal root.
        if !self.selection.decide_derive_helpers_of_mounts(
            nodes
                .iter()
                .filter_map(|&(host, _)| u32::try_from(host).ok()),
            cancellation,
        )? {
            return Ok((
                BatchCandidateCompletionOutcome::new(
                    requests.len(),
                    with_cancelled(ResolutionCompletion::Complete),
                    vec![ResolutionCompletion::Complete; requests.len()],
                ),
                true,
            ));
        }
        let nodes =
            serde_json::to_string(&nodes).expect("ordinary reverse endpoint requests serialize");
        let excluded = serde_json::to_string(&ordinary_excluded)
            .expect("ordinary reverse exclusions serialize");
        let scope_json = scope.map(|scope| {
            serde_json::to_string(&scope.iter().map(|host| host.get()).collect::<Vec<_>>())
                .expect("reverse scope serializes")
        });
        let qualified_origin = super::resolution_prepare::resolution_rows::gap_origin_code(
            crate::analyzer::resolution::LoweringGapOrigin::QualifiedReference,
        );
        let local_base = super::resolution_stage::codec::encode_semantic(SemanticId::local(0, 0));
        let names = self
            .selection
            .shared_name_table()
            .interner(self.selection.connection());
        let sql = ordinary_reverse_gap_rows_sql();
        let mut evidence = Vec::new();
        let live=self.read_statement(cancellation,|connection| {
            let mut statement=connection.prepare_cached(&sql)?;
            let mut rows=statement.query(rusqlite::named_params! {":nodes":nodes,":excluded":excluded,":scope":scope_json,":qualified_origin":qualified_origin,":local_base":local_base})?;
            while let Some(row)=rows.next()? {
                evidence.push(ReverseCoverageEvidence::from_row(row,&names)?);
                if cancellation.is_cancelled() {return Ok(None);}
            }
            Ok(Some(()))
        })?;
        let mut cancelled = live.is_none();
        if !cancelled {
            let (staged, observed) = stage::raw_reverse_candidate_rows(
                self.selection,
                requests,
                plan.identities(),
                scope,
                cancellation,
            )?;
            evidence.extend(staged);
            cancelled |= observed;
        }
        // Preserve every decoded row even if cancellation won during its read.
        // Raw tuples remain available for proof; eligibility already records
        // exact closure and current scope and never requires a second query.
        let mut raw = HashMap::default();
        for row in &evidence {
            if let Some(gap) = row.gap
                && let Some(previous) = raw.insert(gap.identity(), gap)
                && previous != gap
            {
                return Err(invalid_fact(format!(
                    "selected reverse gap authority disagrees: {previous:?}, {gap:?}"
                )));
            }
        }
        cancelled |= cancellation.is_cancelled();
        let prepared = if already_prepared {
            true
        } else if cancelled {
            false
        } else {
            let mut proof = ReverseCandidateGapCoverageBuilder::default();
            for row in raw.values() {
                proof.push(*row)?;
            }
            let (proof, observed) = proof.finish_with_authority(authority, cancellation)?;
            cancelled |= observed;
            !cancelled && proof.prepare_exclusions(plan, cancellation)?
        };
        cancelled |= !prepared;
        let excluded = if prepared { plan.identities() } else { &[] };
        let (completion, observed) =
            finish_reverse_evidence(evidence, excluded, requests, cancellation)?;
        cancelled |= observed || cancellation.is_cancelled();
        let completion = candidate_completion_after_visit(
            requests.len(),
            completion,
            if cancelled {
                CandidatePageVisit::Cancelled
            } else {
                CandidatePageVisit::Exhausted
            },
            cancellation,
        )?;
        Ok((completion, cancelled))
    }

    /// Load the reasons the selected stage closed for the current candidate
    /// authority, unless they are already loaded. `false` means cancelled.
    fn refresh_ordinary_completion_suppression(
        &self,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        let authority = self.selection.candidate_coverage_fingerprint();
        let refresh = self
            .ordinary_completion_suppression
            .borrow()
            .as_ref()
            .is_none_or(|cached| cached.authority != authority);
        if refresh {
            let Some(reasons) =
                stage::ordinary_completion_suppression(self.selection, cancellation)?
            else {
                return Ok(false);
            };
            *self.ordinary_completion_suppression.borrow_mut() =
                Some(OrdinaryCompletionSuppression { authority, reasons });
        }
        Ok(true)
    }

    #[doc(hidden)]
    pub fn lazy_candidate_completion(
        &self,
        direction: CandidateDirection,
        requests: &[BatchCandidateRequest],
        scope: Option<&[SelectedResolutionMountOrdinal]>,
        exclusions: Option<&mut ReverseCandidateGapExclusionPlan>,
        cancellation: &CancellationToken,
    ) -> StoreResult<(BatchCandidateCompletionOutcome, bool)> {
        if let Some(plan) = exclusions {
            assert_eq!(direction, CandidateDirection::Reverse);
            return self.reverse_completion_with_exclusions(requests, scope, plan, cancellation);
        }
        let (ordinary, mut cancelled) =
            self.ordinary_candidate_completion(direction, requests, scope, cancellation)?;
        // Only an endpoint branch carries a derive-helper reason; the
        // unconditional box holds fragment and inventory coverage.
        if !self
            .selection
            .decide_derive_helpers_of_completions(ordinary.branch_completions(), cancellation)?
            || !self.refresh_ordinary_completion_suppression(cancellation)?
        {
            return Ok((
                BatchCandidateCompletionOutcome::new(
                    requests.len(),
                    with_cancelled(ordinary.unconditional_completion().clone()),
                    ordinary.branch_completions().to_vec(),
                ),
                true,
            ));
        }
        let cached = self.ordinary_completion_suppression.borrow();
        let cached = cached
            .as_ref()
            .expect("current suppression result was loaded");
        let mut suppress = |completion: &ResolutionCompletion| match completion {
            ResolutionCompletion::Complete => ResolutionCompletion::Complete,
            ResolutionCompletion::Incomplete(reasons) => reasons
                .without_reasons_with_poll(cached.reasons.iter().copied(), &mut || {
                    cancelled |= cancellation.is_cancelled();
                    false
                })
                .expect("observational polling finishes returned evidence")
                .map_or(
                    ResolutionCompletion::Complete,
                    ResolutionCompletion::Incomplete,
                ),
        };
        let unconditional = suppress(ordinary.unconditional_completion());
        let branches = ordinary
            .branch_completions()
            .iter()
            .map(&mut suppress)
            .collect::<Vec<_>>();
        let staged = stage::candidate_completion(
            self.selection,
            direction.lowered(),
            requests,
            scope,
            &[],
            cancellation,
        )?;
        let mut unconditional = unconditional.combine(staged.unconditional_completion());
        let branches = branches
            .into_iter()
            .zip(staged.branch_completions())
            .map(|(ordinary, staged)| ordinary.combine(staged))
            .collect::<Vec<_>>();
        cancelled |= cancellation.is_cancelled()
            || unconditional.contains_reason(ResolutionIncompleteReason::Cancelled);
        if cancelled {
            unconditional = with_cancelled(unconditional);
        }
        Ok((
            BatchCandidateCompletionOutcome::new(requests.len(), unconditional, branches),
            cancelled,
        ))
    }

    fn ordinary_candidate_completion(
        &self,
        direction: CandidateDirection,
        requests: &[BatchCandidateRequest],
        scope: Option<&[SelectedResolutionMountOrdinal]>,
        cancellation: &CancellationToken,
    ) -> StoreResult<(BatchCandidateCompletionOutcome, bool)> {
        let mut branches = vec![ResolutionCompletion::Complete; requests.len()];
        let cancelled_outcome = |unconditional: ResolutionCompletion, branches| {
            (
                BatchCandidateCompletionOutcome::new(
                    requests.len(),
                    with_cancelled(unconditional),
                    branches,
                ),
                true,
            )
        };
        let Some(published) = self.selection_unconditional_box(direction, scope, cancellation)?
        else {
            return Ok(cancelled_outcome(ResolutionCompletion::Complete, branches));
        };
        // An exclusion plan subtracts gaps that a macro replay closed. Only a
        // fragment the plan names can lose a reason, so those mounts restate
        // their own box from their authority and the tier-1 rows supply the
        // rest.
        let mut restated = HashSet::<usize>::default();
        // A scoped read names the only mounts whose candidates it can use, so
        // only those mounts' gaps qualify its answer. A read that drops no
        // mount is the common one and takes the published box by its handle;
        // any other read names the base positions it drops, which keeps one
        // base for the whole operation however many scopes ask for it.
        let unconditional = if restated.is_empty() && scope.is_none() {
            published.whole.clone()
        } else {
            let dropped = published
                .positions
                .iter()
                .enumerate()
                .filter(|&(_, &position)| {
                    restated.contains(&position)
                        || !scope.is_none_or(|scope| {
                            scope_admits(
                                scope,
                                SelectedResolutionMountOrdinal::new(
                                    u32::try_from(position).expect("mount position fits u32"),
                                ),
                            )
                        })
                })
                .map(|(index, _)| index)
                .collect::<Box<[usize]>>();
            match &published.whole {
                ResolutionCompletion::Complete => ResolutionCompletion::Complete,
                ResolutionCompletion::Incomplete(_) if dropped.is_empty() => {
                    published.whole.clone()
                }
                ResolutionCompletion::Incomplete(base) => base
                    .shared_without_positions(dropped)
                    .map_or(ResolutionCompletion::Complete, |kept| {
                        ResolutionCompletion::Incomplete(kept)
                    }),
            }
        };
        let Some(CandidateCompletionPlan {
            mut positions,
            selectors,
            endpoints,
        }) = self.completion_mount_positions(requests, cancellation)?
        else {
            return Ok(cancelled_outcome(unconditional, branches));
        };
        if let Some(scope) = scope {
            positions.retain(|&position| {
                scope_admits(
                    scope,
                    SelectedResolutionMountOrdinal::new(
                        u32::try_from(position).expect("mount position fits u32"),
                    ),
                )
            });
            restated.retain(|&position| {
                scope_admits(
                    scope,
                    SelectedResolutionMountOrdinal::new(
                        u32::try_from(position).expect("mount position fits u32"),
                    ),
                )
            });
        }
        // An exclusion plan is the one thing the rows cannot answer: it is
        // prepared against a blob's raw reverse coverage and the interior is
        // the authority that prepared it, so a read that carries one restates
        // its mounts from their authority as before, and only then does an
        // opened mount also supply its own boundary buckets. Without a plan --
        // every forward read and every reverse read that closes no gap -- the
        // completion pass opens nothing: the endpoint branches come from
        // `resolution_gaps` and the boundary branches from the tier-1 box over
        // the whole scope.
        {
            debug_assert!(restated.is_empty(), "an exclusion plan is what restates");
            positions.clear();
            if self
                .endpoint_branch_completions(
                    direction,
                    &endpoints,
                    requests,
                    scope,
                    &mut branches,
                    cancellation,
                )?
                .is_none()
            {
                return Ok(cancelled_outcome(unconditional, branches));
            }
        }
        if selectors
            .iter()
            .any(|selector| *selector != BoundaryBranchSelector::OwnMount)
        {
            let Some(boundary) =
                self.boundary_candidate_branches(direction, &selectors, scope, cancellation)?
            else {
                return Ok(cancelled_outcome(unconditional, branches));
            };
            positions.sort_unstable();
            positions.dedup();
            // Every mount this read opens states its own boundary coverage
            // exactly, including the buckets an exclusion plan subtracts, so
            // the tier-1 rows supply the rest of the selection and nothing
            // twice.
            let opened = positions.iter().copied().collect::<HashSet<usize>>();
            let keep = |&(position, _): &(usize, ResolutionIncompleteReason)| {
                !opened.contains(&position)
                    && scope.is_none_or(|scope| {
                        scope_admits(
                            scope,
                            SelectedResolutionMountOrdinal::new(
                                u32::try_from(position).expect("mount position fits u32"),
                            ),
                        )
                    })
            };
            // Requests that take the same buckets take the same completion, and
            // a batch has at most one selector per request, so this builds each
            // distinct box once instead of once per request.
            let mut by_selector =
                HashMap::<BoundaryBranchSelector, ResolutionCompletion>::default();
            for (branch, selector) in branches.iter_mut().zip(&selectors) {
                if *selector == BoundaryBranchSelector::OwnMount {
                    continue;
                }
                let completion = by_selector.entry(*selector).or_insert_with(|| {
                    let keyed = match selector {
                        BoundaryBranchSelector::OwnMount | BoundaryBranchSelector::Unkeyed => {
                            Vec::new()
                        }
                        BoundaryBranchSelector::SharedLookup(digest) => boundary
                            .by_shared_lookup
                            .get(digest)
                            .map_or_else(Vec::new, |bucket| {
                                bucket.iter().filter(|row| keep(row)).collect()
                            }),
                        BoundaryBranchSelector::EveryLookup => boundary
                            .by_shared_lookup
                            .values()
                            .flatten()
                            .filter(|row| keep(row))
                            .collect(),
                    };
                    let kept = boundary
                        .unkeyed
                        .iter()
                        .filter(|row| keep(row))
                        .chain(keyed)
                        .map(|&(_, reason)| reason)
                        .collect::<Vec<_>>();
                    if kept.is_empty() {
                        ResolutionCompletion::Complete
                    } else {
                        ResolutionCompletion::incomplete(kept)
                    }
                });
                *branch = branch.combine(completion);
            }
        }
        let cancelled = cancellation.is_cancelled()
            || unconditional.contains_reason(ResolutionIncompleteReason::Cancelled);
        Ok((
            BatchCandidateCompletionOutcome::new(requests.len(), unconditional, branches),
            cancelled,
        ))
    }

    /// Emit candidate matches from every selected mount whose tier-1 headers
    /// admit one of these requests, from `resolution_paths` rows. Completion is
    /// owned by `lazy_candidate_completion`, which runs first over the whole
    /// selection.
    ///
    /// Port block 2 of milestone 6. What changed against the interior: a mount
    /// that can offer a candidate is read with one statement over
    /// `resolution_paths_forward` or `_reverse` instead of having its whole
    /// `Facts` page produced, so a request that matches candidates in a hundred
    /// blobs opens none of them. It still opens each matching blob's `Catalog`
    /// page, because a stored body holds integers and today's engine holds
    /// digests; milestone 4's stage 1b-ii removes that.
    ///
    /// The unbounded emitted set and candidate-identity order retain the
    /// interior contract. Reverse root seeks exclude incompatible fixed
    /// prefixes before decoding; all offered endpoints still pass the full
    /// Rust admission test. Charging remains one scope step per request and
    /// per examined row, so excluding rejected rows can advance a bounded read.
    #[allow(clippy::too_many_arguments)]
    fn lazy_candidate_matches(
        &self,
        direction: CandidateDirection,
        requests: &[BatchCandidateRequest],
        scope: Option<&[SelectedResolutionMountOrdinal]>,
        maximum_page_rows: usize,
        resolution_session: Option<&ResolutionSession>,
        exclusions: Option<&mut ReverseCandidateGapExclusionPlan>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<CandidatePageVisit> {
        self.lazy_candidate_matches_with_stage(
            direction,
            requests,
            scope,
            maximum_page_rows,
            resolution_session,
            exclusions,
            true,
            cancellation,
            visitor,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn lazy_candidate_matches_with_stage(
        &self,
        direction: CandidateDirection,
        requests: &[BatchCandidateRequest],
        scope: Option<&[SelectedResolutionMountOrdinal]>,
        maximum_page_rows: usize,
        resolution_session: Option<&ResolutionSession>,
        exclusions: Option<&mut ReverseCandidateGapExclusionPlan>,
        include_stage: bool,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<CandidatePageVisit> {
        assert!((1..=MAX_SOURCE_ROWS_PER_BATCH).contains(&maximum_page_rows));
        // An exclusion plan subtracts reasons from the completion and never
        // changes which candidates match, which is what the interior does too:
        // its gap-exclusion reverse read runs the same index walk as the plain
        // one. `lazy_candidate_completion` has already prepared the plan.
        let _ = exclusions;
        let mut stopped = false;
        let mut emitted = HashSet::new();
        // A root request names the mounts whose halves its caller can use, and
        // the tier-1 headers name the mounts that carry a matching path. Only
        // their intersection can contribute, and the scope is bound into the
        // header statement, so this already holds only mounts that will open.
        let positions = self.candidate_mount_positions(direction, requests, scope, cancellation)?;
        let Some(keys) = self.candidate_request_keys(requests, cancellation)? else {
            return Ok(CandidatePageVisit::Cancelled);
        };
        for &position in &positions {
            let mount = &*self.mount_record(SelectedResolutionMountOrdinal::new(
                u32::try_from(position).expect("mount position fits u32"),
            ))?;
            let mut forward = |page: &[BatchCandidateMatch]| {
                if stopped {
                    return Ok(false);
                }
                for row in page {
                    let identity = (row.request_ordinal(), row.candidate());
                    if !emitted.insert(identity) {
                        return Err(invalid_fact(format!(
                            "selected candidate source repeated row {identity:?}"
                        )));
                    }
                }
                let keep_going = visitor(page)?;
                stopped = !keep_going;
                Ok(keep_going)
            };
            let visit = self.visit_candidate_match_rows(
                direction,
                mount,
                requests,
                &keys,
                maximum_page_rows,
                resolution_session,
                cancellation,
                &mut forward,
            )?;
            if matches!(visit, CandidatePageVisit::Cancelled) || cancellation.is_cancelled() {
                return Ok(CandidatePageVisit::Cancelled);
            }
            if stopped {
                return Ok(CandidatePageVisit::Stopped);
            }
        }
        if !include_stage {
            return Ok(CandidatePageVisit::Exhausted);
        }
        let mut forward = |page: &[BatchCandidateMatch]| {
            for row in page {
                let identity = (row.request_ordinal(), row.candidate());
                if !emitted.insert(identity) {
                    return Err(invalid_fact(format!(
                        "selected candidate source repeated row {identity:?}"
                    )));
                }
            }
            visitor(page)
        };
        match direction {
            CandidateDirection::Forward => stage::visit_forward_candidates(
                self.selection,
                requests,
                scope,
                maximum_page_rows,
                resolution_session,
                cancellation,
                &mut forward,
            ),
            CandidateDirection::Reverse => stage::visit_reverse_candidates(
                self.selection,
                requests,
                scope,
                maximum_page_rows,
                resolution_session,
                cancellation,
                &mut forward,
            ),
        }
    }

    /// What each request of one batch seeks, computed once for the whole call.
    ///
    /// A request names one node and at most one first fixed cell. The node
    /// decides which blobs can answer at all; the cell decides which bucket of
    /// that blob's index the request reads, exactly as `CandidateLeadCell` and
    /// `CandidateNodeIndex::extend_buckets_for` do in the heap.
    // None is cancellation, never an empty completed request inventory.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn candidate_request_keys(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<CandidateRequestKey>>> {
        let mut keys = Vec::with_capacity(requests.len());
        for request in requests {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let endpoint = request.endpoint();
            let node = if endpoint.node() == BindingNodeId::universal_root() {
                CandidateRequestNode::UniversalRoot
            } else {
                match self
                    .authority
                    .node_catalog_provenance(endpoint.node(), cancellation)?
                {
                    None => return Ok(None),
                    Some(Some(SelectedNodeProvenance::FragmentLocal(local))) => {
                        CandidateRequestNode::Local(
                            local.mount().ordinal(),
                            local.local_key().get(),
                        )
                    }
                    Some(_) => CandidateRequestNode::Unmounted,
                }
            };
            let lead = match endpoint.symbols().fixed().first() {
                None => CandidateRequestLead::Open,
                Some(symbol)
                    if symbol.symbol().ordinal().is_none()
                        && symbol.symbol().shared_name_id().is_none() =>
                {
                    CandidateRequestLead::Unrepresentable
                }
                Some(symbol) => {
                    let scoped = symbol.scopes().is_some();
                    if let Some(shared) = symbol.symbol().shared_name_id() {
                        match self
                            .selection
                            .shared_name_table()
                            .interner(self.selection.connection())
                            .to_persisted(shared)
                        {
                            Some(identity) => CandidateRequestLead::Shared { identity, scoped },
                            None => CandidateRequestLead::Unrepresentable,
                        }
                    } else if let Some(ordinal) = symbol.symbol().ordinal() {
                        CandidateRequestLead::Local {
                            mount: SelectedResolutionMountOrdinal::new(ordinal),
                            semantic: symbol.symbol(),
                            scoped,
                        }
                    } else {
                        CandidateRequestLead::Unrepresentable
                    }
                }
            };
            keys.push(CandidateRequestKey { node, lead });
        }
        Ok(Some(keys))
    }

    /// One mount's candidate matches, from its `resolution_paths` rows.
    #[allow(clippy::too_many_arguments)]
    fn visit_candidate_match_rows(
        &self,
        direction: CandidateDirection,
        mount: &SelectedResolutionMountRecord,
        requests: &[BatchCandidateRequest],
        keys: &[CandidateRequestKey],
        maximum_page_rows: usize,
        resolution_session: Option<&ResolutionSession>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<CandidatePageVisit> {
        assert_eq!(keys.len(), requests.len());
        let read_batch_size = self
            .candidate_cache
            .as_ref()
            .and_then(|cache| cache.graph_stage_read_batch_size)
            .unwrap_or_else(|| requests.len().max(1));
        let mut request_ordinal_base = 0;
        for (request_page, key_page) in requests
            .chunks(read_batch_size)
            .zip(keys.chunks(read_batch_size))
        {
            match self.visit_candidate_match_rows_page(
                direction,
                mount,
                request_page,
                key_page,
                request_ordinal_base,
                maximum_page_rows,
                resolution_session,
                cancellation,
                visitor,
            )? {
                CandidatePageVisit::Exhausted => {
                    request_ordinal_base += request_page.len();
                }
                other => return Ok(other),
            }
        }
        Ok(CandidatePageVisit::Exhausted)
    }

    #[allow(clippy::too_many_arguments)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn visit_candidate_match_rows_page(
        &self,
        direction: CandidateDirection,
        mount: &SelectedResolutionMountRecord,
        requests: &[BatchCandidateRequest],
        keys: &[CandidateRequestKey],
        request_ordinal_base: usize,
        maximum_page_rows: usize,
        _resolution_session: Option<&ResolutionSession>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<CandidatePageVisit> {
        assert!(
            requests.len() <= MAX_SOURCE_ROWS_PER_BATCH,
            "candidate request page has {} entries; maximum is {MAX_SOURCE_ROWS_PER_BATCH}",
            requests.len()
        );
        assert_eq!(keys.len(), requests.len());
        assert!(
            direction == CandidateDirection::Reverse
                || requests
                    .iter()
                    .all(|request| !request.uses_root_terminal_targets()),
            "root-terminal target requests use the reverse candidate reader"
        );
        let fragment = mount.fragment_id();
        let Some(()) = self.authority.ensure_authority(mount, cancellation)? else {
            return Ok(CandidatePageVisit::Cancelled);
        };
        // Three non-root bucket arrays and two structured root arrays. Every
        // reverse batch is still one statement for this blob. Root-prefix keys
        // are bound once with cell boundaries; exact root-terminal targets are
        // keyed by their shared identity.
        let mut keyed = Vec::new();
        let mut open = Vec::new();
        let mut whole_node = Vec::new();
        let mut root_prefix = Vec::new();
        let mut root_terminals = Vec::new();
        let names = self
            .selection
            .shared_name_table()
            .interner(self.selection.connection());
        for (ordinal, key) in keys.iter().enumerate() {
            let Some(node) = key.node.local_key(mount.ordinal()) else {
                continue;
            };
            if direction == CandidateDirection::Reverse && node == -1 {
                if let Some(targets) = requests[ordinal].root_terminal_targets() {
                    let mut seen = HashSet::<SharedNameId>::default();
                    for target in targets {
                        if let Some(persisted) = names.to_persisted(*target)
                            && seen.insert(persisted)
                        {
                            root_terminals.push(format!(
                                "[{ordinal},{},{}]",
                                persisted.get(),
                                i64::from(requests[ordinal].root_terminal_targets_are_imports())
                            ));
                        }
                    }
                    continue;
                }
                let Some(prefix) = root_candidate_request(
                    &names,
                    ordinal,
                    &requests[ordinal],
                    mount.ordinal(),
                    cancellation,
                ) else {
                    return Ok(CandidatePageVisit::Cancelled);
                };
                root_prefix.push(prefix);
                continue;
            }
            match key.lead {
                CandidateRequestLead::Unrepresentable => open.push(format!("[{ordinal},{node}]")),
                CandidateRequestLead::Open => whole_node.push(format!("[{ordinal},{node}]")),
                CandidateRequestLead::Shared { identity, scoped } => {
                    keyed.push(format!(
                        "[{ordinal},{node},{},null,{}]",
                        identity.get(),
                        i64::from(scoped)
                    ));
                    open.push(format!("[{ordinal},{node}]"));
                }
                CandidateRequestLead::Local {
                    mount: lead_mount,
                    semantic,
                    scoped,
                } => {
                    // A blob-local first symbol is a position in its own
                    // blob's catalog, so only that blob's lead bucket can hold
                    // it; every other blob answers this request from its open
                    // bucket alone.
                    if lead_mount == mount.ordinal()
                        && let Some(local) = semantic.local_key()
                    {
                        keyed.push(format!(
                            "[{ordinal},{node},null,{},{}]",
                            local,
                            i64::from(scoped)
                        ));
                    }
                    open.push(format!("[{ordinal},{node}]"));
                }
            }
        }
        let statement = match direction {
            CandidateDirection::Forward => RESOLUTION_FORWARD_CANDIDATE_MATCH_SQL,
            CandidateDirection::Reverse => RESOLUTION_REVERSE_CANDIDATE_MATCH_SQL,
        };
        let blob_id = mount.blob_id();
        // A mount whose rows can answer no request of this batch is still
        // walked below, because the in-heap reader charged one scope step per
        // request per opened mount and the budget a request spends is part of
        // what it answers. What is skipped is the statement.
        let arrays = [
            keyed.as_slice(),
            open.as_slice(),
            whole_node.as_slice(),
            root_prefix.as_slice(),
            root_terminals.as_slice(),
        ];
        let arrays = &arrays[..match direction {
            CandidateDirection::Forward => 3,
            CandidateDirection::Reverse => 5,
        }];
        let empty = arrays.iter().all(|array| array.is_empty());
        let Some(offered) = self.read_offered_candidates(
            empty,
            direction,
            statement,
            blob_id,
            fragment,
            requests.len(),
            arrays,
            cancellation,
        )?
        else {
            return Ok(CandidatePageVisit::Cancelled);
        };
        // #15855: a placed child cannot add non-macro names to its parent.
        // Filter only its dedicated terminal at the current lookup step.
        // Never close the reason globally or alter a shared hydrated path.
        // Parent item/attribute/derive uses keep their own surface markers;
        // statement-generated local items are the separate baseline #15879.
        // Macro channels from descendants (#15837/#15863) keep this terminal.
        let mut non_macro_requests = std::collections::BTreeSet::new();
        let mut placed = HashSet::new();
        if direction == CandidateDirection::Forward
            && mount.semantic_language() == crate::analyzer::Language::Rust
            && offered.iter().any(|rows| !rows.is_empty())
        {
            let Some(proofs) = self
                .selection
                .active_placed_module_boundaries_of_mounts([mount.ordinal().get()], cancellation)?
            else {
                return Ok(CandidatePageVisit::Cancelled);
            };
            placed.extend(proofs.into_iter().map(|proof| proof.terminal));
            // The cached structural proof must have an offered terminal before
            // a request pays for namespace classification. Ordinary mounts and
            // unrelated requests keep their existing work accounting (#15855).
            let recipes = requests
                .iter()
                .enumerate()
                .filter(|(ordinal, _)| {
                    offered[*ordinal]
                        .iter()
                        .any(|row| placed.contains(&row.end_node))
                })
                .filter_map(|(ordinal, request)| {
                    request.endpoint().symbols().fixed().first().map(|symbol| {
                        (
                            ordinal,
                            SelectedLookupRecipeRequest {
                                fragment,
                                semantic: symbol.symbol(),
                            },
                        )
                    })
                })
                .collect::<Vec<_>>();
            if !recipes.is_empty() {
                let lookups = recipes
                    .iter()
                    .map(|(_, request)| *request)
                    .collect::<Vec<_>>();
                let SelectedLookupRecipeReadOutcome::Ready(classified) =
                    // Candidate admission owns the request/row charges. This
                    // filter must not consume an aggregate allowance or withhold
                    // other candidates in the same page (#15855).
                    self.lookup_semantic_recipes(&lookups, cancellation, None)?
                else {
                    return Ok(CandidatePageVisit::Cancelled);
                };
                for ((ordinal, _), recipe) in recipes.iter().zip(classified.iter()) {
                    if recipe.as_ref().is_some_and(|recipe| {
                        recipe.identity_domain()
                            == crate::analyzer::resolution::fact_source::language_identity_domain(
                                crate::analyzer::Language::Rust,
                            )
                            && recipe.namespace() != ResolutionNamespace::Macro
                    }) {
                        non_macro_requests.insert(*ordinal);
                    }
                }
            }
        }
        let context = PathBodyContext { fragment };
        let mut page = Vec::with_capacity(maximum_page_rows);
        let mut work = 0_usize;
        let mut visit = CandidatePageVisit::Exhausted;
        'requests: for ((ordinal, request), rows) in requests.iter().enumerate().zip(offered.iter())
        {
            assert_eq!(
                request.request_ordinal(),
                request_ordinal_base + ordinal,
                "candidate requests retain canonical whole-batch ordinals"
            );
            work += 1;
            if work.is_multiple_of(CANDIDATE_ROW_CANCELLATION_QUANTUM)
                && cancellation.is_cancelled()
            {
                break;
            }
            for row in rows.iter() {
                work += 1;
                if work.is_multiple_of(CANDIDATE_ROW_CANCELLATION_QUANTUM)
                    && cancellation.is_cancelled()
                {
                    break 'requests;
                }
                if non_macro_requests.contains(&ordinal) && placed.contains(&row.end_node) {
                    continue;
                }
                let offered_endpoint = decode_selected_endpoint(&context, row.node, &row.endpoint)?;
                if !request.admits_candidate(&offered_endpoint) {
                    continue;
                }
                page.push(BatchCandidateMatch::new(
                    row.identity,
                    request.request_ordinal(),
                ));
                if page.len() == maximum_page_rows {
                    if !visitor(&page)? {
                        return Ok(CandidatePageVisit::Stopped);
                    }
                    page.clear();
                }
            }
        }
        if !page.is_empty() && !cancellation.is_cancelled() && !visitor(&page)? {
            visit = CandidatePageVisit::Stopped;
        }
        if cancellation.is_cancelled() {
            return Ok(CandidatePageVisit::Cancelled);
        }
        Ok(visit)
    }

    /// The candidate rows one mount offers a whole batch, grouped by the
    /// request that asked for them.
    ///
    /// `empty` says the batch names nothing this mount can hold, which happens
    /// when the mount was opened for another request of the same batch. The
    /// statement is then not issued and every request gets an empty group.
    #[allow(clippy::too_many_arguments)]
    fn read_offered_candidates(
        &self,
        empty: bool,
        direction: CandidateDirection,
        statement: &str,
        blob_id: i64,
        fragment: BindingFragmentId,
        requests: usize,
        arrays: &[&[String]],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<std::rc::Rc<Vec<Vec<OfferedCandidateRow>>>>> {
        if let Some(cache) = &self.candidate_cache
            && let Some(batch_size) = cache.graph_stage_read_batch_size
        {
            assert!(
                requests <= batch_size,
                "graph-stage candidate batch exceeds its bound"
            );
        }
        if empty {
            return Ok(Some(std::rc::Rc::new(
                (0..requests).map(|_| Vec::new()).collect::<Vec<_>>(),
            )));
        }
        let forward_key = ForwardCandidateReadKey {
            fragment,
            blob_id,
            request_count: requests,
            arrays: arrays.iter().map(|array| array.to_vec()).collect(),
        };
        let reverse_key =
            (direction == CandidateDirection::Reverse).then(|| ReverseCandidateReadKey {
                direct_write_epoch: self.selection.staged_read_epoch().1,
                scope: self.selection.scope_identity(),
                fragment,
                blob_id,
                request_count: requests,
                arrays: forward_key.arrays.clone(),
            });
        let cached = match direction {
            CandidateDirection::Forward => self
                .selection
                .forward_candidate_rows
                .borrow()
                .get(&forward_key)
                .cloned(),
            CandidateDirection::Reverse => {
                self.reverse_candidate_read_memo.as_ref().and_then(|memo| {
                    memo.borrow()
                        .get(reverse_key.as_ref().expect("reverse key"))
                        .cloned()
                })
            }
        };
        if let Some(rows) = cached {
            if let Some(cache) = &self.candidate_cache {
                cache.offered_hits.set(cache.offered_hits.get() + 1);
                if cache.graph_stage_read_batch_size.is_some()
                    && direction == CandidateDirection::Forward
                {
                    cache.update_graph_stage_reader_stats(|stats| {
                        stats.forward_memo_hits += 1;
                    });
                }
            }
            return Ok(Some(rows));
        }
        if let Some(cache) = &self.candidate_cache {
            cache.offered_misses.set(cache.offered_misses.get() + 1);
        }
        let result = self.read_statement(cancellation, |conn| {
            let mut prepared = conn.prepare_cached(statement)?;
            let parameters = std::iter::once(rusqlite::types::Value::Integer(blob_id)).chain(
                arrays
                    .iter()
                    .map(|array| rusqlite::types::Value::Text(json_array_of_arrays(array))),
            );
            let mut rows = prepared.query(rusqlite::params_from_iter(parameters))?;
            let mut offered: Vec<Vec<OfferedCandidateRow>> =
                (0..requests).map(|_| Vec::new()).collect();
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let ordinal = usize_from_nonnegative(row, 0, "candidate request ordinal")?;
                offered[ordinal].push(OfferedCandidateRow {
                    identity: CandidatePathIdentity::new(
                        fragment,
                        PartialPathId::local(fragment.ordinal(), row.get(1)?),
                    ),
                    node: match direction {
                        CandidateDirection::Forward => row.get(2)?,
                        CandidateDirection::Reverse => row.get(3)?,
                    },
                    end_node: row.get(3)?,
                    endpoint: parse_endpoint_cells(&super::stored_json_column::<_, String>(
                        row, 4,
                    )?)?,
                });
            }
            // Candidate-identity order inside a request is what the interior's
            // merge of its sorted buckets produced, and it is what keeps a
            // page-limited read's answer identical across memo hits without
            // cloning or re-sorting the row vectors.
            for group in &mut offered {
                group.sort_unstable_by_key(|row| row.identity);
            }
            Ok(Some(std::rc::Rc::new(offered)))
        })?;
        if let Some(rows) = result.as_ref() {
            match direction {
                CandidateDirection::Forward => {
                    let bytes = offered_candidate_rows_bytes(
                        std::mem::size_of::<ForwardCandidateReadKey>(),
                        &forward_key.arrays,
                        rows,
                    );
                    self.selection
                        .forward_candidate_rows
                        .borrow_mut()
                        .insert_bounded_weighed(forward_key, std::rc::Rc::clone(rows), bytes);
                }
                CandidateDirection::Reverse => {
                    if let Some(memo) = &self.reverse_candidate_read_memo {
                        let reverse_key = reverse_key.expect("reverse key");
                        let bytes = offered_candidate_rows_bytes(
                            std::mem::size_of::<ReverseCandidateReadKey>(),
                            &reverse_key.arrays,
                            rows,
                        );
                        memo.borrow_mut().insert_bounded_weighed(
                            reverse_key,
                            std::rc::Rc::clone(rows),
                            bytes,
                        );
                    }
                }
            }
        }
        if let (Some(cache), Some(rows)) = (&self.candidate_cache, result.as_ref())
            && cache.graph_stage_read_batch_size.is_some()
            && direction == CandidateDirection::Forward
        {
            cache.update_graph_stage_reader_stats(|stats| {
                stats.forward_executions += 1;
                stats.forward_decoded_rows += rows.iter().map(Vec::len).sum::<usize>();
                stats.forward_max_batch = stats.forward_max_batch.max(requests);
            });
        }
        Ok(result)
    }

    fn reference_gap_completions(
        &self,
        mount: &SelectedResolutionMountRecord,
        keys: &[i64],
        cancellation: &CancellationToken,
    ) -> StoreResult<(
        ResolutionCompletion,
        HashMap<i64, ResolutionCompletion>,
        bool,
    )> {
        use super::resolution_operation::{PointReadKey, PointReadRows, read_through_point_share};
        use super::resolution_stage::StageFamily;
        let sql = reference_gap_completions_sql();
        let key_array = json_array(keys.iter().copied());
        // A cancelled read still reports the gaps it reached.
        let mut reached = Vec::new();
        type ReferenceGapRows = Vec<(i64, i64, i64, i64)>;
        let mut read = || -> StoreResult<Option<ReferenceGapRows>> {
            reached.clear();
            let read = self.read_statement(cancellation, |conn| {
                let mut statement = conn.prepare_cached(&sql)?;
                let mut rows = statement.query(rusqlite::named_params! {
                    ":blob":mount.blob_id(), ":host":mount.ordinal().get(), ":keys":key_array,
                    ":mount_base":super::resolution_stage::codec::encode_semantic(SemanticId::local(mount.ordinal().get(),0)),
                    ":qualified_origin":super::resolution_prepare::resolution_rows::gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::QualifiedReference),
                    ":local_base":super::resolution_stage::codec::encode_semantic(SemanticId::local(0,0)),
                })?;
                while let Some(row) = rows.next()? {
                    reached.push((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?));
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                }
                Ok(Some(()))
            })?;
            Ok(read.map(|()| std::mem::take(&mut reached)))
        };
        // The statement also consults what this operation staged: a closed
        // reason or a staged qualified route removes a gap. With neither,
        // its answer follows from the selection and the blob alone.
        let share = match self.point_reads {
            Some(share)
                if self
                    .selection
                    .stage_family_is_globally_empty(StageFamily::ClosedReasons)?
                    && self
                        .selection
                        .stage_family_is_globally_empty(StageFamily::QualifiedRoutes)? =>
            {
                Some(share)
            }
            _ => None,
        };
        let rows = match share {
            Some(share) => read_through_point_share(
                share,
                PointReadKey::reference_gaps(
                    self.selection.routing_digest(),
                    mount.ordinal(),
                    mount.blob_id(),
                    mount.blob_oid(),
                    keys.to_vec(),
                ),
                &sql,
                self.memo_connection_tag(),
                &mut || Ok(read()?.map(PointReadRows::reference_gaps)),
            )?
            .map(PointReadRows::into_reference_gaps)
            .transpose()?,
            None => read()?,
        };
        let cancelled = rows.is_none();
        let mut fragment = ResolutionCompletion::Complete;
        let mut local = HashMap::<i64, ResolutionCompletion>::default();
        for (covers, subject, reason, origin) in rows.unwrap_or(reached) {
            let completion =
                ResolutionCompletion::incomplete([ResolutionIncompleteReason::from_coverage_gap(
                    super::resolution_stage::codec::decode_semantic(reason),
                    super::resolution_prepare::resolution_rows::gap_origin_from_code(origin)?,
                )]);
            if covers == 0 {
                fragment = fragment.combine(&completion);
            } else {
                let previous = local
                    .entry(subject)
                    .or_insert(ResolutionCompletion::Complete);
                *previous = previous.combine(&completion);
            }
        }
        Ok((fragment, local, cancelled))
    }

    /// Every reference-seed read of this source passes through here: both seam
    /// methods, the reverse issue and the inventory walk call it. That is why
    /// the seed-key profile counts here and not at the seam: the selection's
    /// request identity, its committed stage epoch and its scope are the other
    /// half of a seed read's identity, and only this side holds them.
    fn persisted_reference_seeds(
        &self,
        queries: &[ResolutionQuery],
        cancellation: &CancellationToken,
    ) -> StoreResult<ReferenceSeedReadOutcome> {
        let outcome = self.read_persisted_reference_seeds(queries, cancellation)?;
        crate::analyzer::resolution::seed_key_profile::record_seed_reads(
            self.selection.seed_read_authority(),
            queries,
            outcome.rows(),
        );
        Ok(outcome)
    }

    fn read_persisted_reference_seeds(
        &self,
        queries: &[ResolutionQuery],
        cancellation: &CancellationToken,
    ) -> StoreResult<ReferenceSeedReadOutcome> {
        let Some(staged) = stage::reference_seed_rows(self.selection, queries, cancellation)?
        else {
            return Ok(ReferenceSeedReadOutcome::cancelled(
                ResolutionCompletion::Complete,
            ));
        };
        let (stage_completions, mut evidence, stage_cancelled) =
            stage::reference_completions(self.selection, queries, &staged, cancellation)?;
        if stage_cancelled {
            return Ok(ReferenceSeedReadOutcome::cancelled(evidence));
        }
        let mut result = staged
            .into_iter()
            .zip(stage_completions)
            .enumerate()
            .map(|(position, (seed, completion))| {
                seed.map(|seed| {
                    ReferenceSeed::new_with_site_metadata(
                        seed.host,
                        queries[position],
                        seed.node,
                        seed.metadata,
                        completion,
                    )
                    .with_prefix_reference(seed.prefix_reference)
                })
            })
            .collect::<Vec<_>>();
        let mut groups = BTreeMap::<SelectedResolutionMountOrdinal, Vec<(usize, i64)>>::new();
        for (position, query) in queries.iter().enumerate() {
            if cancellation.is_cancelled() {
                return Ok(ReferenceSeedReadOutcome::cancelled(evidence));
            }
            let reference = query.reference();
            let (Some(ordinal), Some(key)) = (reference.ordinal(), reference.local_key()) else {
                continue;
            };
            if (ordinal as usize) < self.selection.persisted_mount_count() {
                groups
                    .entry(SelectedResolutionMountOrdinal::new(ordinal))
                    .or_default()
                    .push((position, i64::from(key)));
            }
        }
        for (ordinal, members) in groups {
            let Some(mount) = self.selection.persisted_mount_record(ordinal)? else {
                continue;
            };
            let mount = &*mount;
            if self
                .authority
                .ensure_authority(mount, cancellation)?
                .is_none()
            {
                return Ok(ReferenceSeedReadOutcome::cancelled(evidence));
            }
            let keys = members.iter().map(|(_, key)| *key).collect::<Vec<_>>();
            let Some(sites) = self.read_reference_site_rows(mount, &keys, cancellation)? else {
                return Ok(ReferenceSeedReadOutcome::cancelled(evidence));
            };
            let reference_keys = keys
                .iter()
                .copied()
                .filter(|key| sites.get(key).is_some_and(|site| site.role == 0))
                .collect::<Vec<_>>();
            if reference_keys.is_empty() {
                continue;
            }
            let (fragment, local, cancelled) =
                self.reference_gap_completions(mount, &reference_keys, cancellation)?;
            evidence = local
                .values()
                .fold(evidence.combine(&fragment), |evidence, completion| {
                    evidence.combine(completion)
                });
            if cancelled {
                return Ok(ReferenceSeedReadOutcome::cancelled(evidence));
            }
            for (position, key) in members {
                let Some(site) = sites.get(&key).filter(|site| site.role == 0) else {
                    continue;
                };
                let completion = local
                    .get(&key)
                    .map_or_else(|| fragment.clone(), |local| fragment.combine(local));
                let node = BindingNodeId::local(
                    ordinal.get(),
                    u32::try_from(key).expect("local reference key"),
                );
                let mut metadata = site.metadata(ordinal)?;
                let mut completion = completion;
                if let Some(staged) = &result[position] {
                    if staged.node() != node || staged.fragment() != mount.fragment_id() {
                        return Err(invalid_fact(format!(
                            "ordinary and stage reference seed coordinates disagree: {:?}, {staged:?}, {:?}, {node:?}",
                            queries[position],
                            mount.fragment_id()
                        )));
                    }
                    if let (Some(ordinary), Some(stage)) = (metadata, staged.site_metadata())
                        && ordinary != stage
                    {
                        return Err(invalid_fact(format!(
                            "ordinary and stage reference seed metadata disagree: {:?}, {ordinary:?}, {stage:?}",
                            queries[position]
                        )));
                    }
                    metadata = metadata.or(staged.site_metadata());
                    completion = completion.combine(staged.completion());
                }
                result[position] = Some(
                    ReferenceSeed::new_with_site_metadata(
                        mount.fragment_id(),
                        queries[position],
                        node,
                        metadata,
                        completion,
                    )
                    .with_prefix_reference(site.prefix_reference(ordinal))
                    .with_language(mount.semantic_language()),
                );
            }
        }
        if cancellation.is_cancelled() {
            return Ok(ReferenceSeedReadOutcome::cancelled(evidence));
        }
        let completions = result
            .iter()
            .filter_map(|seed| seed.as_ref().map(|seed| seed.completion().clone()))
            .collect::<Vec<_>>();
        let Some(closed) = stage::close_completions(self.selection, &completions, cancellation)?
        else {
            return Ok(ReferenceSeedReadOutcome::cancelled(evidence));
        };
        for (seed, completion) in result.iter_mut().filter_map(Option::as_mut).zip(closed) {
            let language = seed.language();
            *seed = ReferenceSeed::new_with_site_metadata(
                seed.fragment(),
                seed.query(),
                seed.node(),
                seed.site_metadata(),
                completion,
            )
            .with_prefix_reference(seed.prefix_reference())
            .with_language(language);
        }
        Ok(ReferenceSeedReadOutcome::exhausted(
            queries
                .iter()
                .copied()
                .zip(result)
                .enumerate()
                .map(|(ordinal, (query, seed))| BatchReferenceSeed::new(ordinal, query, seed))
                .collect::<Vec<_>>(),
        ))
    }

    fn visit_reference_inventory(
        &self,
        fragments: Option<&crate::hash::HashSet<BindingFragmentId>>,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        assert!(
            (1..=crate::analyzer::resolution::MAX_REFERENCE_SEEDS_PER_BATCH)
                .contains(&maximum_batch_size)
        );
        let (windows, completion, cancelled) = stage::reference_inventory_windows(
            self.selection,
            fragments,
            maximum_batch_size,
            cancellation,
        )?;
        if cancelled {
            return Ok(with_cancelled(completion));
        }
        for window in windows {
            let seeds = self.persisted_reference_seeds(&window, cancellation)?;
            if seeds.is_cancelled() {
                return Ok(with_cancelled(completion.combine(seeds.evidence())));
            }
            let batch = ReferenceSeedBatch::new(seeds.rows().iter().map(|row| {
                row.seed()
                    .expect("enumerated actual reference has a seed")
                    .clone()
            }));
            let keep_going = visitor(&batch)?;
            if cancellation.is_cancelled() {
                return Ok(with_cancelled(completion));
            }
            if !keep_going {
                return Ok(completion);
            }
        }
        Ok(if cancellation.is_cancelled() {
            with_cancelled(completion)
        } else {
            completion
        })
    }

    fn read_reference_site_rows(
        &self,
        mount: &SelectedResolutionMountRecord,
        keys: &[i64],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<HashMap<i64, RawSiteRow>>> {
        use super::resolution_operation::{PointReadKey, PointReadRows, read_through_point_share};
        let read = || {
            let key_array = json_array(keys.iter().copied());
            self.read_site_rows_with_sql(
                REFERENCE_SITES_BY_KEY_SQL,
                mount.blob_id(),
                &key_array,
                cancellation,
            )
        };
        let Some(share) = self.point_reads else {
            return read();
        };
        read_through_point_share(
            share,
            PointReadKey::reference_sites(
                self.selection.routing_digest(),
                mount.blob_id(),
                mount.blob_oid(),
                keys.to_vec(),
            ),
            REFERENCE_SITES_BY_KEY_SQL,
            self.memo_connection_tag(),
            &mut || Ok(read()?.map(PointReadRows::reference_sites)),
        )?
        .map(PointReadRows::into_reference_sites)
        .transpose()
    }

    /// One blob's site rows, by key, in one statement for the whole call.
    ///
    /// Site, semantic and node are one number (lane NB), so the caller passes
    /// whichever of the three it holds and the primary key answers.
    fn read_site_rows(
        &self,
        blob_id: i64,
        keys: impl Iterator<Item = i64>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<HashMap<i64, RawSiteRow>>> {
        let mut keys = keys.collect::<Vec<_>>();
        keys.sort_unstable();
        keys.dedup();
        let reuse = self
            .selection
            .site_row_memo()
            .borrow_mut()
            .enter(self.selection.site_row_memo_epoch());
        let mut sites = HashMap::default();
        let mut missing = Vec::new();
        let mut hit = false;
        {
            let memo = self.selection.site_row_memo().borrow();
            for site in keys {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                match reuse.then(|| memo.get(blob_id, site)).flatten() {
                    Some(Some(row)) => {
                        hit = true;
                        sites.insert(site, row);
                    }
                    Some(None) => hit = true,
                    None => missing.push(site),
                }
            }
        }
        if missing.is_empty() {
            if hit {
                Self::note_cached_main_read(
                    RESOLUTION_SITES_BY_KEY_SQL,
                    self.memo_connection_tag(),
                );
            }
            return Ok(Some(sites));
        }

        let key_array = json_array(missing.iter().copied());
        let Some(fetched) = self.read_site_rows_with_sql(
            RESOLUTION_SITES_BY_KEY_SQL,
            blob_id,
            &key_array,
            cancellation,
        )?
        else {
            return Ok(None);
        };
        {
            let mut memo = self.selection.site_row_memo().borrow_mut();
            for site in missing {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                if reuse {
                    memo.insert(blob_id, site, fetched.get(&site).copied());
                }
            }
        }
        sites.extend(fetched);
        Ok(Some(sites))
    }

    fn read_site_rows_with_sql(
        &self,
        sql: &str,
        blob_id: i64,
        key_array: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<HashMap<i64, RawSiteRow>>> {
        let Some(sites) = self.read_statement(cancellation, |conn| {
            let mut statement = conn.prepare_cached(sql)?;
            let mut rows = statement.query(params![blob_id, key_array])?;
            let mut sites: HashMap<i64, RawSiteRow> = HashMap::default();
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let site = RawSiteRow::from_site_row(row)?;
                sites.insert(site.site, site);
            }
            Ok(Some(sites))
        })?
        else {
            return Ok(None);
        };
        Ok(Some(sites))
    }

    /// Group admitted local endpoints by their selected mount for bounded reads.
    fn grouped_endpoint_node_keys(
        &self,
        nodes: &[BindingNodeId],
        cancellation: &CancellationToken,
    ) -> Option<BTreeMap<SelectedResolutionMountOrdinal, Vec<(BindingNodeId, i64)>>> {
        let mut groups =
            BTreeMap::<SelectedResolutionMountOrdinal, Vec<(BindingNodeId, i64)>>::new();
        for &node in nodes {
            if cancellation.is_cancelled() {
                return None;
            }
            // A local tag supplies a seek coordinate, never catalog authority.
            if let Some(ordinal) = node.ordinal() {
                let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
                if self.selected_position(ordinal).is_some() {
                    groups.entry(ordinal).or_default().push((
                        node,
                        i64::from(node.local_key().expect("local endpoint key")),
                    ));
                }
            }
        }
        Some(groups)
    }

    /// One blob's member-scope owners, by scope head node key, in one
    /// statement.
    ///
    /// `resolution_member_scope_properties` already carries
    /// `UNIQUE(blob_id, scope_head_node_key)`, which is the key this seeks by,
    /// so this read needs no new index.
    fn read_member_scope_owners(
        &self,
        blob_id: i64,
        keys: impl Iterator<Item = i64>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<HashMap<i64, (i64, String)>>> {
        self.read_scope_owner_rows(blob_id, keys, MEMBER_SCOPE_OWNERS_BY_NODE_SQL, cancellation)
    }

    fn note_cached_main_read(
        sql: &str,
        connection: brokk_bifrost_core::attribution::ConnectionTag,
    ) {
        // A memo hit skips SQLite's statement-start callback, whose attribution
        // refusal is needed even when the cached answer is absence. The hit
        // carries the tag of the connection whose answer the memo cached, so
        // that connection classifies the text when it is released.
        brokk_bifrost_core::attribution::statement_started(sql, connection);
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn memo_connection_tag(&self) -> brokk_bifrost_core::attribution::ConnectionTag {
        brokk_bifrost_core::cache_db::sql_profile::connection_tag(self.selection.connection())
            .unwrap_or(brokk_bifrost_core::attribution::ConnectionTag::NONE)
    }

    fn read_scope_owner_rows(
        &self,
        blob_id: i64,
        keys: impl Iterator<Item = i64>,
        query: &'static str,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<HashMap<i64, (i64, String)>>> {
        let keys = keys.collect::<Vec<_>>();
        let epoch = self.selection.site_row_memo_epoch();
        let reuse = self.selection.site_row_memo().borrow_mut().enter(epoch);
        let (missing, hit) = {
            let memo = self.selection.site_row_memo().borrow();
            let mut hit = false;
            let missing = keys
                .iter()
                .copied()
                .filter(|key| {
                    let cached = reuse && memo.scope_owners.contains_key(&(query, blob_id, *key));
                    hit |= cached;
                    !cached
                })
                .collect::<Vec<_>>();
            (missing, hit)
        };
        if hit && missing.is_empty() && !cancellation.is_cancelled() {
            Self::note_cached_main_read(query, self.memo_connection_tag());
        }
        let mut fetched = HashMap::default();
        if !reuse || !missing.is_empty() {
            let key_array = json_array(missing.iter().copied());
            let Some(owners) = self.read_statement(cancellation, |conn| {
                let mut statement = conn.prepare_cached(query)?;
                let mut rows = statement.query(params![blob_id, &key_array])?;
                let mut owners: HashMap<i64, (i64, String)> = HashMap::default();
                while let Some(row) = rows.next()? {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    owners.insert(row.get(0)?, (row.get(1)?, row.get(2)?));
                }
                Ok(Some(owners))
            })?
            else {
                return Ok(None);
            };
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if reuse {
                let mut memo = self.selection.site_row_memo().borrow_mut();
                for key in &missing {
                    memo.insert_owner((query, blob_id, *key), owners.get(key).cloned());
                }
            }
            fetched = owners;
        }
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let memo = self.selection.site_row_memo().borrow();
        Ok(Some(
            keys.into_iter()
                .filter_map(|key| {
                    fetched
                        .get(&key)
                        .cloned()
                        .or_else(|| {
                            memo.scope_owners
                                .get(&(query, blob_id, key))
                                .cloned()
                                .flatten()
                        })
                        .map(|owner| (key, owner))
                })
                .collect(),
        ))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn read_node_catalog(
        &self,
        record: &SelectedResolutionMountRecord,
        members: &[(BindingNodeId, i64)],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<HashMap<i64, Option<BindingNodeKind>>>> {
        const SQL: &str = "SELECT node.local_key,node.kind,node.semantic_local_key,node.semantic_shared_identity,node.target_local_key,node.target_boundary_key FROM json_each(?2) input CROSS JOIN main.resolution_node_catalog node ON node.blob_id=?1 AND node.local_key=input.value";
        let ordinal = record.ordinal();
        let epoch = self.selection.site_row_memo_epoch();
        let reuse = self.selection.site_row_memo().borrow_mut().enter(epoch);
        let (missing, hit) = {
            let memo = self.selection.site_row_memo().borrow();
            let mut hit = false;
            let missing = members
                .iter()
                .map(|(_, key)| *key)
                .filter(|key| {
                    let cached = reuse
                        && memo
                            .nodes
                            .contains_key(&(record.blob_id(), ordinal.get(), *key));
                    hit |= cached;
                    !cached
                })
                .collect::<Vec<_>>();
            (missing, hit)
        };
        if hit && missing.is_empty() && !cancellation.is_cancelled() {
            Self::note_cached_main_read(SQL, self.memo_connection_tag());
        }
        let mut fetched = HashMap::default();
        if !reuse || !missing.is_empty() {
            let keys = json_array(missing.iter().copied());
            let names = self
                .selection
                .shared_name_table()
                .interner(self.selection.connection());
            let Some(ordinary) = self.read_statement(cancellation, |connection| {
                let mut statement = connection.prepare_cached(SQL)?;
                let mut rows = statement.query(params![record.blob_id(), keys])?;
                let mut result = HashMap::default();
                while let Some(row) = rows.next()? {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    let payload = super::resolution_stage::lexical::decode_ordinary_node_kind(
                        ordinal.get(),
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        &names,
                    );
                    result.insert(row.get::<_, i64>(0)?, payload);
                }
                Ok(Some(result))
            })?
            else {
                return Ok(None);
            };
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if reuse {
                let mut memo = self.selection.site_row_memo().borrow_mut();
                for key in &missing {
                    memo.insert_node(
                        (record.blob_id(), ordinal.get(), *key),
                        ordinary.get(key).copied(),
                    );
                }
            }
            fetched = ordinary;
        }
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let memo = self.selection.site_row_memo().borrow();
        Ok(Some(
            members
                .iter()
                .filter_map(|(_, key)| {
                    fetched
                        .get(key)
                        .copied()
                        .or_else(|| {
                            memo.nodes
                                .get(&(record.blob_id(), ordinal.get(), *key))
                                .copied()
                                .flatten()
                        })
                        .map(|payload| (*key, payload))
                })
                .collect(),
        ))
    }

    /// The fragment-local key one runtime semantic occupies in its own blob's
    /// catalog, and the mount that owns it.
    ///
    /// The catalog page is what turns a 32-byte digest into the integer a row
    /// is keyed by; milestone 4's stage 1b-ii makes the identity that integer
    /// and this whole step disappears.
    fn local_semantic_key(
        &self,
        semantic: SemanticId,
        description: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<(SelectedResolutionMount, i64)>>> {
        match self
            .authority
            .semantic_catalog_provenance(semantic, cancellation)?
        {
            None => Ok(None),
            Some(Some(SelectedSemanticProvenance::FragmentLocal(local))) => {
                Ok(Some(Some((local.mount(), local.local_key().get()))))
            }
            Some(None) => Ok(Some(None)),
            Some(Some(other)) => Err(invalid_fact(format!(
                "{description} ordinary catalog returned nonordinary provenance: {semantic:?}, {other:?}"
            ))),
        }
    }

    /// Read the Go namespace bits from the same ordinary site rows and staged
    /// semantic rows used by endpoint classification.
    pub(crate) fn go_definition_namespaces(
        &self,
        nodes: &[BindingNodeId],
        definitions: &[(BindingNodeId, SemanticId)],
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<HashMap<BindingNodeId, crate::analyzer::resolution::GoDefinitionNamespaces>>,
    > {
        let Some(mut namespaces) =
            stage::go_definition_namespaces(self.selection, nodes, cancellation)?
        else {
            return Ok(None);
        };
        let definition_keys = definitions
            .iter()
            .filter_map(|(node, definition)| {
                definition.local_key().map(|key| (*node, i64::from(key)))
            })
            .collect::<HashMap<_, _>>();
        let Some(groups) = self.grouped_endpoint_node_keys(nodes, cancellation) else {
            return Ok(None);
        };
        for (ordinal, members) in groups {
            let record = &*self.mount_record(ordinal)?;
            if record.semantic_language() != crate::analyzer::Language::Go {
                continue;
            }
            let Some(sites) = self.read_site_rows(
                record.blob_id(),
                members
                    .iter()
                    .filter_map(|(node, _)| definition_keys.get(node).copied()),
                cancellation,
            )?
            else {
                return Ok(None);
            };
            for (node, _) in members {
                if let Some(bits) = definition_keys
                    .get(&node)
                    .and_then(|key| sites.get(key))
                    .and_then(|site| site.go_definition_namespaces)
                {
                    let value =
                        crate::analyzer::resolution::GoDefinitionNamespaces::from_bits(bits);
                    if let Some(previous) = namespaces.insert(node, value)
                        && previous != value
                    {
                        return Err(invalid_fact(format!(
                            "ordinary and stage Go endpoint namespaces disagree: {node:?}, {previous:?}, {value:?}"
                        )));
                    }
                }
            }
        }
        Ok(Some(namespaces))
    }

    /// Group fragment-local semantics by owning mount for batched reads.
    #[allow(clippy::type_complexity)]
    fn group_semantics_by_mount(
        &self,
        semantics: &[SemanticId],
        description: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<(SelectedResolutionMount, Vec<(SemanticId, i64)>)>>> {
        let mut groups: Vec<(SelectedResolutionMount, Vec<(SemanticId, i64)>)> = Vec::new();
        for &semantic in semantics {
            let Some(coordinate) = self.local_semantic_key(semantic, description, cancellation)?
            else {
                return Ok(None);
            };
            let Some((mount, key)) = coordinate else {
                continue;
            };
            match groups.iter_mut().find(|(known, _)| *known == mount) {
                Some((_, members)) => members.push((semantic, key)),
                None => groups.push((mount, vec![(semantic, key)])),
            }
        }
        Ok(Some(groups))
    }

    /// The selected mounts whose tier-1 headers admit one of these requests.
    ///
    /// A request rooted at a fragment-local node names exactly one mount. A
    /// boundary-rooted request is answered from `resolution_path_endpoint_headers`,
    /// the tier-1 relation that says which blobs carry a boundary-rooted partial
    /// path of the requested shape, so a demand opens only the authority that can
    /// contribute a match. Coverage reasons are not read here: the unconditional
    /// box is tier-1 rows and the branch boxes name their own mounts.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn candidate_mount_positions(
        &self,
        direction: CandidateDirection,
        requests: &[BatchCandidateRequest],
        scope: Option<&[SelectedResolutionMountOrdinal]>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<usize>> {
        let admitted = |mount: SelectedResolutionMountOrdinal| {
            scope.is_none_or(|scope| scope_admits(scope, mount))
        };
        let mut positions = BTreeSet::new();
        let mut boundary_probes = Vec::new();
        for request in requests {
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            let endpoint = request.endpoint();
            if endpoint.node() != BindingNodeId::universal_root() {
                if let Some(ordinal) = endpoint.node().ordinal() {
                    let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
                    if admitted(ordinal)
                        && let Some(position) = self.selected_position(ordinal)
                    {
                        positions.insert(position);
                    }
                }
                continue;
            }
            let symbol_fixed_count = endpoint.symbols().fixed().len();
            let symbol_has_tail = endpoint.symbols().tail().is_some();
            let first_symbol = if let Some(symbol) = endpoint.symbols().fixed().first() {
                if let Some(shared) = symbol.symbol().shared_name_id() {
                    self.selection
                        .shared_name_table()
                        .interner(self.selection.connection())
                        .to_persisted(shared)
                } else {
                    if let Some(ordinal) = symbol.symbol().ordinal() {
                        let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
                        if admitted(ordinal)
                            && let Some(position) = self.selected_position(ordinal)
                        {
                            positions.insert(position);
                        }
                    }
                    None
                }
            } else {
                None
            };
            boundary_probes.push(BoundaryHeaderProbe {
                first_symbol,
                symbol_fixed_count,
                symbol_has_tail,
            });
        }
        // One array for the whole batch: the scope does not change between
        // probes, and a batch can carry up to `MAX_SOURCE_ROWS_PER_BATCH` of
        // them.
        let scope_array = scope.map(scope_ordinal_array);
        for probe in boundary_probes {
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            self.extend_boundary_header_mounts(
                direction,
                probe,
                scope_array.as_deref(),
                &mut positions,
                cancellation,
            )?;
        }
        let mut positions = positions.into_iter().collect::<Vec<_>>();
        self.sort_mount_positions(&mut positions)?;
        Ok(positions)
    }

    /// Add the mounts whose tier-1 endpoint headers admit one probe.
    ///
    /// A scoped read binds its scope into the statement, so the rows it
    /// decodes are bounded by the scope; an unscoped read asks the same
    /// question of the whole selection, which is what a whole-selection
    /// candidate read means.
    #[doc(hidden)]
    pub fn extend_boundary_header_mounts(
        &self,
        direction: CandidateDirection,
        probe: BoundaryHeaderProbe,
        scope_array: Option<&str>,
        positions: &mut BTreeSet<usize>,
        cancellation: &CancellationToken,
    ) -> StoreResult<()> {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let key = PathEndpointHeaderReadKey {
            direction: direction.position(),
            scope: self.selection.scope_identity(),
            probe,
            explicit_mounts: scope_array.map(str::to_owned),
        };
        if let Some(ordinals) = self
            .selection
            .path_endpoint_header_memo()
            .borrow()
            .get(&key)
        {
            positions.extend(
                ordinals
                    .iter()
                    .filter_map(|&ordinal| self.selected_position(ordinal)),
            );
            return Ok(());
        }
        let mut parameters = vec![
            rusqlite::types::Value::Text(direction.label().to_owned()),
            probe
                .first_symbol
                .map_or(rusqlite::types::Value::Null, |name| {
                    rusqlite::types::Value::Integer(i64::from(name.get()))
                }),
            rusqlite::types::Value::Integer(super::usize_to_i64(probe.symbol_fixed_count)?),
            rusqlite::types::Value::Integer(i64::from(probe.symbol_has_tail)),
        ];
        let sql = match scope_array {
            None => PATH_ENDPOINT_HEADER_MOUNTS_SQL,
            Some(scope_array) => {
                parameters.push(rusqlite::types::Value::Text(scope_array.to_owned()));
                SCOPED_PATH_ENDPOINT_HEADER_MOUNTS_SQL
            }
        };
        let mut ordinals = Vec::new();
        let live = self.read_statement(cancellation, |conn| {
            let mut statement = conn.prepare_cached(sql)?;
            let mut rows = statement.query(rusqlite::params_from_iter(parameters.iter()))?;
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                ordinals.push(mount_ordinal(row, 0, "candidate header mount")?);
            }
            Ok(Some(()))
        })?;
        if live.is_none() {
            return Ok(());
        }
        positions.extend(
            ordinals
                .iter()
                .filter_map(|&ordinal| self.selected_position(ordinal)),
        );
        let bytes = std::mem::size_of::<PathEndpointHeaderReadKey>()
            .saturating_add(key.explicit_mounts.as_ref().map_or(0, String::capacity))
            .saturating_add(
                ordinals
                    .capacity()
                    .saturating_mul(std::mem::size_of::<SelectedResolutionMountOrdinal>()),
            );
        self.selection
            .path_endpoint_header_memo()
            .borrow_mut()
            .insert_bounded_weighed(key, ordinals, bytes);
        Ok(())
    }

    fn reverse_candidate_completion(
        &self,
        requests: &[BatchCandidateRequest],
        exclusions: Option<&mut ReverseCandidateGapExclusionPlan>,
        cancellation: &CancellationToken,
    ) -> StoreResult<(BatchCandidateCompletionOutcome, bool)> {
        self.lazy_candidate_completion(
            CandidateDirection::Reverse,
            requests,
            None,
            exclusions,
            cancellation,
        )
    }

    fn is_open_universal_root_request(request: &BatchCandidateRequest) -> bool {
        let endpoint = request.endpoint();
        endpoint.node() == BindingNodeId::universal_root()
            && endpoint.scopes().fixed().is_empty()
            && endpoint.scopes().tail().is_none()
            && endpoint.symbols().fixed().is_empty()
            && endpoint.symbols().tail().is_some()
    }

    fn requests_are_universal_root(requests: &[BatchCandidateRequest]) -> bool {
        !requests.is_empty()
            && requests.iter().enumerate().all(|(ordinal, request)| {
                request.request_ordinal() == ordinal
                    && request.endpoint().node() == BindingNodeId::universal_root()
                    && request.endpoint().scopes().fixed().is_empty()
                    && request.endpoint().scopes().tail().is_none()
            })
    }

    fn requests_are_open_universal_root(requests: &[BatchCandidateRequest]) -> bool {
        Self::requests_are_universal_root(requests)
            && requests.iter().all(|request| {
                request.endpoint().symbols().fixed().is_empty()
                    && request.endpoint().symbols().tail().is_some()
            })
    }

    fn root_candidate_completion(
        &self,
        direction: CandidateDirection,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<(BatchCandidateCompletionOutcome, bool)> {
        self.lazy_candidate_completion(direction, requests, None, None, cancellation)
    }

    /// Match forward candidates from persisted base fragments only, excluding
    /// staged rows in `temp.selected_resolution_stage_paths`.
    pub(super) fn match_persisted_forward_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        self.materialize_candidate_matches_with_stage(
            CandidateDirection::Forward,
            requests,
            false,
            cancellation,
        )
    }

    fn materialize_candidate_matches(
        &self,
        direction: CandidateDirection,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        self.materialize_candidate_matches_with_stage(direction, requests, true, cancellation)
    }

    fn materialize_candidate_matches_with_stage(
        &self,
        direction: CandidateDirection,
        requests: &[BatchCandidateRequest],
        include_stage: bool,
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        let (mut completion, initially_cancelled) =
            self.lazy_candidate_completion(direction, requests, None, None, cancellation)?;
        let mut matches = Vec::new();
        let visit = if initially_cancelled {
            CandidatePageVisit::Cancelled
        } else {
            self.lazy_candidate_matches_with_stage(
                direction,
                requests,
                None,
                MAX_SOURCE_ROWS_PER_BATCH,
                None,
                None,
                include_stage,
                cancellation,
                &mut |page| {
                    matches.extend_from_slice(page);
                    Ok(true)
                },
            )?
        };
        if matches!(visit, CandidatePageVisit::Cancelled) || cancellation.is_cancelled() {
            matches.clear();
            if !completion
                .unconditional_completion()
                .contains_reason(ResolutionIncompleteReason::Cancelled)
            {
                completion = BatchCandidateCompletionOutcome::new(
                    requests.len(),
                    with_cancelled(completion.unconditional_completion().clone()),
                    completion.branch_completions().iter().cloned(),
                );
            }
        }
        Ok(BatchCandidateOutcome::new(
            requests.len(),
            matches,
            completion.unconditional_completion().clone(),
            completion.branch_completions().iter().cloned(),
        ))
    }
}

impl SelectedResolutionLexicalSource<'_, '_> {
    /// Demand-local root-half discovery. Inputs retain shared
    /// lookup identity; source routes still come only from sealed path bodies.
    /// Duplicate demands are canonicalized before SQL. Rows retain the full
    /// reverse-root inventory evidence and each selected content mount.
    #[doc(hidden)]
    pub fn visit_root_import_half_pages_for_demands(
        &self,
        demands: &[SemanticId],
        cancellation: &CancellationToken,
        visitor: &mut crate::analyzer::resolution::FactPageVisitor<
            '_,
            crate::analyzer::resolution::SelectedRootPathHalf,
        >,
    ) -> StoreResult<crate::analyzer::resolution::FactReadOutcome> {
        use crate::analyzer::resolution::{
            FactReadOutcome, SelectedRootPathHalf, classify_selected_root_path_half,
        };

        assert!(demands.len() <= MAX_SOURCE_ROWS_PER_BATCH);
        if cancellation.is_cancelled() {
            return Ok(FactReadOutcome::cancelled(ResolutionCompletion::Complete));
        }
        let mut names = BTreeSet::new();
        {
            let rebaser = self.selection.mount_rebaser().borrow();
            for &demand in demands {
                match rebaser.semantic_mount(demand) {
                    SelectedSemanticMount::Shared(identity) => {
                        names.insert(
                            identity
                                .shared_name()
                                .expect("a shared semantic mount names a shared name"),
                        );
                    }
                    SelectedSemanticMount::FragmentLocal(mount) => {
                        return Err(invalid_fact(format!(
                            "root terminal demand {demand} requires selected shared provenance, but its ID names mount {} at fragment {}",
                            mount.ordinal().get(),
                            mount.fragment()
                        )));
                    }
                }
            }
        }
        // The reverse root inventory is the same evidence an open universal-root
        // reverse candidate request carries, so it is read through the one
        // candidate-completion path instead of a second completion reader.
        let root_request = [BatchCandidateRequest::new(
            0,
            EndpointSignature::new(
                BindingNodeId::universal_root(),
                StackPattern::new(Vec::new(), None),
                StackPattern::new(Vec::new(), None),
            ),
        )];
        let (root_completion, root_cancelled) = self.lazy_candidate_completion(
            CandidateDirection::Reverse,
            &root_request,
            None,
            None,
            cancellation,
        )?;
        let evidence = root_completion
            .unconditional_completion()
            .combine(&root_completion.branch_completions()[0]);
        if root_cancelled {
            return Ok(FactReadOutcome::cancelled(evidence));
        }

        let mut candidates = Vec::new();
        for name in names {
            for &position in &self.terminal_header_mount_positions(name, cancellation)? {
                let mount = &*self.mount_record(SelectedResolutionMountOrdinal::new(
                    u32::try_from(position).expect("mount position fits u32"),
                ))?;
                let Some(ordinary) = self.root_terminal_candidates(mount, name, cancellation)?
                else {
                    return Ok(FactReadOutcome::cancelled(evidence));
                };
                candidates.extend(ordinary);
            }
        }
        let Some(staged) = stage::root_terminal_candidates(self.selection, demands, cancellation)?
        else {
            return Ok(FactReadOutcome::cancelled(evidence));
        };
        candidates.extend(staged);
        let mut seen = HashSet::new();
        let mut halves = Vec::new();
        for page in candidates.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
            for candidate in page {
                if !seen.insert(*candidate) {
                    return Err(invalid_fact(format!(
                        "selected root terminal source repeated candidate {candidate:?}"
                    )));
                }
            }
            for (identity, row) in self.hydrate_candidate_paths_with_origin(page, cancellation)? {
                let path = row.path;
                match classify_selected_root_path_half(self, identity, &path, cancellation)?
                    .map(|half| half.with_source_origin(row.origin))
                {
                    Some(
                        half @ (SelectedRootPathHalf::Import { demand, .. }
                        | SelectedRootPathHalf::Reference { demand, .. }),
                    ) => {
                        if demands.contains(&demand) {
                            halves.push(half);
                        }
                    }
                    Some(SelectedRootPathHalf::Export { .. }) | None => {}
                }
            }
            if cancellation.is_cancelled() {
                return Ok(FactReadOutcome::cancelled(evidence));
            }
        }
        let mut start = 0_usize;
        while start < halves.len() {
            let end = (start + visitor.maximum_rows()).min(halves.len());
            if !visitor.visit_page(&halves[start..end])? {
                return Ok(FactReadOutcome::stopped(evidence));
            }
            if cancellation.is_cancelled() {
                return Ok(FactReadOutcome::cancelled(evidence));
            }
            start = end;
        }
        Ok(FactReadOutcome::exhausted(evidence))
    }

    /// The blob's universal-root-terminated paths that end in one shared name,
    /// in path-key order, which is the order the interior's own index holds.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn root_terminal_candidates(
        &self,
        mount: &SelectedResolutionMountRecord,
        name: SharedNameId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<CandidatePathIdentity>>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(name) = self
            .selection
            .shared_name_table()
            .interner(self.selection.connection())
            .to_persisted(name)
        else {
            return Ok(Some(Vec::new()));
        };
        let fragment = mount.fragment_id();
        let blob_id = mount.blob_id();
        self.read_statement(cancellation, |conn| {
            let mut statement = conn.prepare_cached(RESOLUTION_ROOT_TERMINAL_PATHS_SQL)?;
            let mut rows = statement.query(params![blob_id, i64::from(name.get())])?;
            let mut candidates = Vec::new();
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                candidates.push(CandidatePathIdentity::new(
                    fragment,
                    PartialPathId::local(fragment.ordinal(), row.get(0)?),
                ));
            }
            Ok(Some(candidates))
        })
    }

    /// Blobs whose tier-1 terminal header names this shared identity as the
    /// last fixed symbol of a universal-root-terminated path.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn terminal_header_mount_positions(
        &self,
        name: SharedNameId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<usize>> {
        let Some(name) = self
            .selection
            .shared_name_table()
            .interner(self.selection.connection())
            .to_persisted(name)
        else {
            return Ok(Vec::new());
        };
        let mut ordinals = Vec::new();
        let live = self.read_statement(cancellation, |conn| {
            let mut statement = conn.prepare_cached(PATH_TERMINAL_HEADER_MOUNTS_SQL)?;
            let mut rows = statement.query(params![i64::from(name.get())])?;
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                ordinals.push(mount_ordinal(row, 0, "root terminal header mount")?);
            }
            Ok(Some(()))
        })?;
        if live.is_none() {
            return Ok(Vec::new());
        }
        let mut positions = ordinals
            .into_iter()
            .filter_map(|ordinal| self.selected_position(ordinal))
            .collect::<Vec<_>>();
        self.sort_mount_positions(&mut positions)?;
        positions.dedup();
        Ok(positions)
    }
}

/// The blob that owns a root route's first symbol is what says which anchor
/// it is, and this source is what can ask it.
impl crate::analyzer::resolution::SelectedRootImportAnchors
    for SelectedResolutionLexicalSource<'_, '_>
{
    fn anchor_of(
        &self,
        semantic: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportAnchor>,
    > {
        let Some(provenance) = self.semantic_provenance(semantic, cancellation)? else {
            return Ok(None);
        };
        let identity = match provenance {
            SelectedSemanticProvenance::FragmentLocal(provenance) => provenance.identity(),
            SelectedSemanticProvenance::Stage(provenance) => provenance.identity(),
            SelectedSemanticProvenance::Shared(_) => return Ok(None),
        };
        Ok(crate::analyzer::resolution::root_import_anchor_for_identity(&identity))
    }
}

impl SelectedResolutionLexicalSource<'_, '_> {
    fn visit_candidate_match_pages(
        &self,
        direction: CandidateDirection,
        requests: &[BatchCandidateRequest],
        mounts: Option<&[SelectedResolutionMountOrdinal]>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        let (completion, cancelled) =
            self.lazy_candidate_completion(direction, requests, mounts, None, cancellation)?;
        if cancelled {
            return Ok(completion);
        }
        let visit = self.lazy_candidate_matches(
            direction,
            requests,
            mounts,
            MAX_SOURCE_ROWS_PER_BATCH,
            None,
            None,
            cancellation,
            visitor,
        )?;
        candidate_completion_after_visit(requests.len(), completion, visit, cancellation)
    }
}

/// Result of the persisted-only lexical query, before interpreting endpoint
/// namespaces. Stage changes affect classification, never these blob/site rows.
#[derive(Clone)]
pub(crate) struct RawReferenceLocalPathEvidence {
    metadata: FactReferenceSiteMetadata,
    local_definitions: Vec<SemanticId>,
    definition_endpoints: Vec<(SemanticId, BindingNodeId)>,
    prefix_local_definitions: Vec<SemanticId>,
    prefix_scope_identities: Vec<(u32, i64)>,
    scope_endpoints: Vec<u32>,
    lexical_scopes: Vec<(u32, u32, bool)>,
    binding_candidates: Vec<(Option<i64>, Option<i64>, i64, u32)>,
    reaches_root: bool,
    reaches_package_root_scope: bool,
}

impl RawReferenceLocalPathEvidence {
    /// The heap these rows own, for a retaining memo's weigher.
    pub(crate) fn charge_retained(&self, heap: &mut super::cache_budget::RetainedHeap) {
        heap.vec(&self.local_definitions);
        heap.vec(&self.definition_endpoints);
        heap.vec(&self.prefix_local_definitions);
        heap.vec(&self.prefix_scope_identities);
        heap.vec(&self.scope_endpoints);
        heap.vec(&self.lexical_scopes);
        heap.vec(&self.binding_candidates);
    }
}

pub(crate) type ReferenceLocalPathReadMemo = ExactReadMemo<
    (SelectedResolutionMountOrdinal, i64, git2::Oid, i64),
    Option<RawReferenceLocalPathEvidence>,
>;

fn read_reference_local_path_rows(
    statement: &mut rusqlite::Statement<'_>,
    ordinal: SelectedResolutionMountOrdinal,
    blob_id: i64,
    site: i64,
    cancellation: &CancellationToken,
) -> StoreResult<Option<RawReferenceLocalPathEvidence>> {
    let mut rows = statement.query(params![blob_id, site])?;
    let mut metadata = None;
    let mut local_definitions = Vec::new();
    let mut definition_endpoints = Vec::new();
    let mut prefix_local_definitions = Vec::new();
    let mut prefix_scope_identities = Vec::new();
    let mut scope_endpoints = Vec::new();
    let mut lexical_scopes = Vec::new();
    let mut binding_candidates = Vec::<(Option<i64>, Option<i64>, i64, u32)>::new();
    let mut reaches_root = false;
    let mut reaches_package_root_scope = false;
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let site = RawSiteRow::from_row(row)?;
        let site_metadata = site.metadata(ordinal)?.ok_or_else(|| {
            StoreError::corrupt(format!(
                "selected reference site has no metadata: blob={blob_id}, site={}",
                site.site
            ))
        })?;
        if let Some(previous) = metadata {
            if previous != site_metadata {
                return Err(StoreError::corrupt(format!(
                    "selected reference path rows disagree on site metadata: blob={blob_id}, site={}",
                    site.site
                )));
            }
        } else {
            metadata = Some(site_metadata);
        }
        let walk_depth: Option<i64> = row.get(18)?;
        reaches_package_root_scope |= row.get::<_, bool>(21)?;
        if let Some(local_key) = row.get::<_, Option<i64>>(22)? {
            prefix_local_definitions.push(SemanticId::local(
                ordinal.get(),
                u32::try_from(local_key).expect("prefix local binding semantic key fits u32"),
            ));
        }
        if let (Some(scope_key), Some(identity)) = (
            row.get::<_, Option<i64>>(23)?,
            row.get::<_, Option<i64>>(24)?,
        ) {
            prefix_scope_identities.push((
                u32::try_from(scope_key).expect("prefix path scope key fits u32"),
                identity,
            ));
        }
        if let Some(depth) = walk_depth {
            if let Some(node) = row.get::<_, Option<u32>>(25)? {
                lexical_scopes.push((
                    node,
                    u32::try_from(depth).expect("scope depth fits u32"),
                    row.get::<_, Option<u32>>(19)?.is_some(),
                ));
            }
            let lookup_local: Option<i64> = row.get(16)?;
            let lookup_identity: Option<i64> = row.get(17)?;
            if let Some(scope) = row.get::<_, Option<i64>>(19)? {
                scope_endpoints.push(u32::try_from(scope).expect("path scope ordinal fits u32"));
            }
            if let Some(local_key) = row.get::<_, Option<i64>>(20)? {
                let endpoint = row.get::<_, Option<u32>>(26)?;
                if let Some(endpoint) = endpoint {
                    definition_endpoints.push((
                        SemanticId::local(
                            ordinal.get(),
                            u32::try_from(local_key).expect("definition key fits u32"),
                        ),
                        BindingNodeId::local(ordinal.get(), endpoint),
                    ));
                }
                binding_candidates.push((
                    lookup_local,
                    lookup_identity,
                    depth,
                    u32::try_from(local_key).expect("local binding semantic key fits u32"),
                ));
            }
        } else {
            let end_node: Option<i64> = row.get(12)?;
            reaches_root |= row.get::<_, Option<i64>>(13)?.is_some();
            if end_node.is_some_and(|node| node >= 0)
                && let Some(local_key) = row.get::<_, Option<i64>>(14)?
            {
                local_definitions.push(SemanticId::local(
                    ordinal.get(),
                    u32::try_from(local_key).expect("path endpoint semantic key fits u32"),
                ));
                if let Some(endpoint) = row.get::<_, Option<u32>>(26)? {
                    definition_endpoints.push((
                        SemanticId::local(
                            ordinal.get(),
                            u32::try_from(local_key).expect("definition key fits u32"),
                        ),
                        BindingNodeId::local(ordinal.get(), endpoint),
                    ));
                }
            }
        }
    }
    let Some(metadata) = metadata else {
        return Ok(None);
    };
    Ok(Some(RawReferenceLocalPathEvidence {
        metadata,
        local_definitions,
        definition_endpoints,
        prefix_local_definitions,
        // The statement repeats these pairs once per path row. Keep one copy,
        // grouped by identity, so every cache hit seeks each identity once.
        prefix_scope_identities: {
            prefix_scope_identities.sort_unstable_by_key(|&(scope, identity)| (identity, scope));
            prefix_scope_identities.dedup();
            prefix_scope_identities
        },
        scope_endpoints,
        lexical_scopes,
        binding_candidates,
        reaches_root,
        reaches_package_root_scope,
    }))
}

pub(crate) const PREFIX_SCOPE_SPELLING_SQL: &str =
    "SELECT spelling FROM main.resolution_identities WHERE id=?1 AND spelling IS NOT NULL";

fn read_reference_local_path_evidence(
    source: &SelectedResolutionLexicalSource<'_, '_>,
    connection: &Connection,
    ordinal: SelectedResolutionMountOrdinal,
    blob_id: i64,
    site: i64,
    cancellation: &CancellationToken,
) -> StoreResult<Option<ReferenceLocalPathEvidence>> {
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let key = (
        ordinal,
        blob_id,
        source.mount_record(ordinal)?.blob_oid(),
        site,
    );
    let cached = source
        .reference_local_path_read_memo
        .borrow()
        .get(&key)
        .cloned();
    let raw = if let Some(raw) = cached {
        raw
    } else {
        let read = || -> StoreResult<Option<Option<RawReferenceLocalPathEvidence>>> {
            let mut statement = connection.prepare_cached(REFERENCE_LOCAL_PATH_EVIDENCE_SQL)?;
            let raw = read_reference_local_path_rows(
                &mut statement,
                ordinal,
                blob_id,
                site,
                cancellation,
            )?;
            Ok((!cancellation.is_cancelled()).then_some(raw))
        };
        let raw = match source.point_reads {
            Some(share) => {
                use super::resolution_operation::{
                    PointReadKey, PointReadRows, read_through_point_share,
                };
                read_through_point_share(
                    share,
                    PointReadKey::reference_evidence(
                        source.selection.routing_digest(),
                        key.0,
                        key.1,
                        key.2,
                        key.3,
                    ),
                    REFERENCE_LOCAL_PATH_EVIDENCE_SQL,
                    source.memo_connection_tag(),
                    &mut || Ok(read()?.map(PointReadRows::reference_evidence)),
                )?
                .map(PointReadRows::into_reference_evidence)
                .transpose()?
            }
            None => read()?,
        };
        let Some(raw) = raw else {
            return Ok(None);
        };
        source
            .reference_local_path_read_memo
            .borrow_mut()
            .insert_bounded(key, raw.clone());
        raw
    };
    let Some(RawReferenceLocalPathEvidence {
        metadata,
        mut local_definitions,
        mut definition_endpoints,
        mut prefix_local_definitions,
        prefix_scope_identities,
        mut scope_endpoints,
        mut lexical_scopes,
        mut binding_candidates,
        reaches_root,
        reaches_package_root_scope,
    }) = raw
    else {
        return Ok(None);
    };
    // A digest-only identity can acquire its recipe after either memo filled,
    // so spellings are read after the hit. The pairs are grouped by identity.
    let mut prefix_scope_spellings = Vec::new();
    if !prefix_scope_identities.is_empty() {
        let mut statement = connection.prepare_cached(PREFIX_SCOPE_SPELLING_SQL)?;
        for group in prefix_scope_identities.chunk_by(|a, b| a.1 == b.1) {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if let Some(spelling) = statement
                .query_row([group[0].1], |row| row.get::<_, String>(0))
                .optional()?
            {
                for &(scope, _) in group {
                    prefix_scope_spellings.push((scope, spelling.clone()));
                }
            }
        }
    }
    let mut local_bindings_certified = true;
    if metadata.go_spelling_namespace().is_some() {
        // Classify every candidate before selecting nearest depths. A field
        // ignored by Go's lexical type rules cannot shadow a deeper binding.
        let mut nodes = local_definitions
            .iter()
            .copied()
            .chain(
                binding_candidates
                    .iter()
                    .map(|(_, _, _, key)| SemanticId::local(ordinal.get(), *key)),
            )
            .map(|definition| {
                BindingNodeId::local(
                    ordinal.get(),
                    definition.local_key().expect("local definition key"),
                )
            })
            .collect::<Vec<_>>();
        nodes.sort_unstable();
        nodes.dedup();
        let classifications = source.classify_endpoint_nodes(&nodes, cancellation)?;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let mut ignored = HashSet::<SemanticId>::default();
        for classification in classifications {
            let Some(definition) = classification.definition() else {
                local_bindings_certified = false;
                continue;
            };
            match crate::analyzer::resolution::classify_go_binding(
                metadata.go_spelling_namespace(),
                metadata.go_package_qualifier(),
                classification.go_definition_namespaces(),
            ) {
                crate::analyzer::resolution::GoBindingClassification::Ignored => {
                    ignored.insert(definition);
                }
                crate::analyzer::resolution::GoBindingClassification::Admitted(
                    crate::analyzer::resolution::BindingCandidateAdmission::Target,
                ) => {}
                _ => local_bindings_certified = false,
            }
        }
        local_definitions.retain(|definition| !ignored.contains(definition));
        binding_candidates
            .retain(|(_, _, _, key)| !ignored.contains(&SemanticId::local(ordinal.get(), *key)));
        // Removing the only completed paths does not prove lexical absence:
        // the engine may continue through package/context routes that this
        // scope-only walk cannot enumerate.
        if !ignored.is_empty() && local_definitions.is_empty() && binding_candidates.is_empty() {
            local_bindings_certified = false;
        }
    }
    let mut nearest_binding_depths = HashMap::<(Option<i64>, Option<i64>), i64>::default();
    for (lookup_local, lookup_identity, depth, _) in &binding_candidates {
        nearest_binding_depths
            .entry((*lookup_local, *lookup_identity))
            .and_modify(|nearest| *nearest = (*nearest).min(*depth))
            .or_insert(*depth);
    }
    local_definitions.extend(
        binding_candidates
            .into_iter()
            .filter(|(lookup_local, lookup_identity, depth, _)| {
                nearest_binding_depths.get(&(*lookup_local, *lookup_identity)) == Some(depth)
            })
            .map(|(_, _, _, local_key)| SemanticId::local(ordinal.get(), local_key)),
    );
    local_definitions.sort_unstable();
    local_definitions.dedup();
    definition_endpoints
        .retain(|(definition, _)| local_definitions.binary_search(definition).is_ok());
    definition_endpoints.sort_unstable();
    definition_endpoints.dedup();
    prefix_local_definitions.sort_unstable();
    prefix_local_definitions.dedup();
    prefix_scope_spellings.sort_unstable();
    prefix_scope_spellings.dedup();
    scope_endpoints.sort_unstable();
    scope_endpoints.dedup();
    let ordered_checkpoint_ancestry = raw_ordered_checkpoint_ancestry(&lexical_scopes, ordinal);
    lexical_scopes.sort_unstable();
    lexical_scopes.dedup();
    let mut enclosing_scope_depths = lexical_scopes
        .iter()
        .filter(|(_, _, original)| *original)
        .map(|(_, depth, _)| *depth)
        .collect::<Vec<_>>();
    enclosing_scope_depths.sort_unstable();
    enclosing_scope_depths.dedup();
    Ok(Some(
        ReferenceLocalPathEvidence::new(
            metadata,
            local_definitions,
            prefix_local_definitions,
            prefix_scope_spellings,
            scope_endpoints,
            reaches_root,
            reaches_package_root_scope,
        )
        .with_local_bindings_certified(local_bindings_certified)
        .with_definition_endpoints(definition_endpoints)
        .with_lexical_scopes(
            lexical_scopes
                .into_iter()
                .map(|(node, depth, _)| {
                    // Checkpoints carry source order inside a scope, not another
                    // lexical level. Count only completed enclosing scopes.
                    let level = enclosing_scope_depths.partition_point(|outer| *outer < depth);
                    (
                        BindingNodeId::local(ordinal.get(), node),
                        u32::try_from(level).expect("lexical level fits u32"),
                    )
                })
                .collect(),
        )
        .with_ordered_checkpoint_ancestry(ordered_checkpoint_ancestry),
    ))
}

/// Read the unnormalized reference walk in source-outward order. The depth
/// comes from the recursive path walk; normalizing it to lexical levels would
/// collapse distinct checkpoints in one Scala scope.
fn raw_ordered_checkpoint_ancestry(
    scopes: &[(u32, u32, bool)],
    ordinal: SelectedResolutionMountOrdinal,
) -> Vec<(BindingNodeId, u32)> {
    let mut ancestry = scopes
        .iter()
        .map(|(node, depth, _)| (BindingNodeId::local(ordinal.get(), *node), *depth))
        .collect::<Vec<_>>();
    ancestry.sort_unstable_by_key(|(node, depth)| (*depth, *node));
    ancestry.dedup();
    ancestry
}

impl BatchResolutionFragmentSource for SelectedResolutionLexicalSource<'_, '_> {
    fn root_reference_token(
        &self,
        reference: SemanticId,
        candidate: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        if reference.ordinal() != candidate.ordinal() {
            return Ok(false);
        }
        let Some(site) = reference.local_key().map(ResolutionSiteId::new) else {
            return Ok(false);
        };
        let Some(provenance) = self.semantic_provenance(candidate, cancellation)? else {
            return Ok(false);
        };
        let identity = match provenance {
            SelectedSemanticProvenance::FragmentLocal(value) => value.identity(),
            SelectedSemanticProvenance::Stage(value) => value.identity(),
            SelectedSemanticProvenance::Shared(_) => return Ok(false),
        };
        Ok([
            ResolutionNamespace::Type,
            ResolutionNamespace::Value,
            ResolutionNamespace::Callable,
            ResolutionNamespace::Constructor,
            ResolutionNamespace::Constant,
            ResolutionNamespace::Macro,
            ResolutionNamespace::Package,
        ]
        .into_iter()
        .any(|namespace| {
            identity
                == crate::analyzer::resolution::fact_lowering::root_reference_token_identity(
                    site, namespace,
                )
        }))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn jvm_selected_root_presence(
        &self,
        root_fqn: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<crate::analyzer::resolution::JvmSelectedRootPresence> {
        use crate::analyzer::resolution::JvmSelectedRootPresence;
        let key = (
            root_fqn.to_owned(),
            self.selection.scope_identity(),
            self.selection.staged_read_epoch(),
        );
        if cancellation.is_cancelled() {
            return Ok(JvmSelectedRootPresence::NotReady);
        }
        if let Some(presence) = self.jvm_root_presence_memo.borrow().get(&key) {
            return Ok(presence);
        }
        let Some((package, simple)) = root_fqn.rsplit_once('.') else {
            return Err(StoreError::corrupt("JVM intrinsic root has no package"));
        };
        if cancellation.is_cancelled() {
            return Ok(JvmSelectedRootPresence::NotReady);
        }
        let names = self.selection.shared_names();
        let lookups = [
            brokk_bifrost_core::analyzer::Language::Java,
            brokk_bifrost_core::analyzer::Language::Kotlin,
            brokk_bifrost_core::analyzer::Language::Scala,
        ]
        .map(|language| {
            ResolutionLookupSemanticRecipe::new(language, ResolutionNamespace::Type, simple)
                .semantic(&names)
        });
        let persisted = lookups
            .iter()
            .filter_map(|lookup| {
                lookup
                    .shared_name_id()
                    .and_then(|name| names.to_persisted(name))
                    .map(|name| name.get())
            })
            .collect::<Vec<_>>();
        let staged = lookups
            .iter()
            .map(|lookup| {
                lookup
                    .shared_name_id()
                    .expect("root lookup is shared")
                    .get()
            })
            .collect::<Vec<_>>();
        let conn = self.selection.connection();
        let ordinary = if persisted.is_empty() {
            false
        } else {
            let sql =
                super::resolution_operation::jvm_context::jvm_named_package_member_presence_sql();
            let mut statement = conn.prepare_cached(&sql)?;
            statement.exists(rusqlite::params![
                package,
                serde_json::to_string(&persisted).expect("shared IDs serialize"),
                "java",
                "kotlin",
                "scala"
            ])?
        };
        if cancellation.is_cancelled() {
            return Ok(JvmSelectedRootPresence::NotReady);
        }
        let staged_present = if ordinary {
            false
        } else {
            let sql =
                super::resolution_operation::jvm_context::jvm_staged_root_member_targets_sql();
            let mut statement = conn.prepare_cached(&sql)?;
            statement.exists(rusqlite::params![
                package,
                serde_json::to_string(&staged).expect("shared IDs serialize"),
                "java",
                "kotlin",
                "scala"
            ])?
        };
        if cancellation.is_cancelled() {
            return Ok(JvmSelectedRootPresence::NotReady);
        }
        // A selected mount with an open package-member inventory cannot prove
        // that the root declaration is absent, even if no indexed member hit.
        if !ordinary && !staged_present {
            let sql = super::resolution_operation::jvm_context::jvm_root_member_uncertainty_sql();
            let mut statement = conn.prepare_cached(&sql)?;
            if statement.exists(rusqlite::params![package, "java", "kotlin", "scala"])? {
                if cancellation.is_cancelled() {
                    return Ok(JvmSelectedRootPresence::NotReady);
                }
                self.jvm_root_presence_memo
                    .borrow_mut()
                    .insert(key, MemoizedRootPresence::OpenInventory);
                return Ok(JvmSelectedRootPresence::NotReady);
            }
        }
        if cancellation.is_cancelled() {
            return Ok(JvmSelectedRootPresence::NotReady);
        }
        let present = JvmSelectedRootPresence::Ready(ordinary || staged_present);
        self.jvm_root_presence_memo
            .borrow_mut()
            .insert(key, MemoizedRootPresence::Ready(ordinary || staged_present));
        Ok(present)
    }
    fn proof_identity_content_digest(
        &self,
        key: crate::analyzer::resolution::ResolutionIdentityDigestKey,
        _cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        if let Some(digest) = self
            .selection
            .authority_request_memo()
            .borrow()
            .proof_digest(&key)
        {
            return Ok(Some(digest));
        }
        // Retain already-returned cancellation evidence just like the mounted
        // identity lookup. The enclosing proof reader owns cancellation.
        let content_lookup = CancellationToken::new();
        let digest = self.canonical_digest_with_mount(key, |mount| {
            let source = self
                .typed
                .receiver_proof_source(mount, &content_lookup)?
                .ok_or_else(|| invalid_fact("proof identity has no selected source publication"))?;
            Ok(*source.canonical_digest().as_bytes())
        })?;
        if let Some(digest) = digest {
            self.selection
                .authority_request_memo()
                .borrow_mut()
                .insert_proof_digest(key, digest);
        }
        Ok(digest)
    }

    fn identity_content_digest(
        &self,
        key: crate::analyzer::resolution::ResolutionIdentityDigestKey,
        _cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        if let Some(digest) = self
            .selection
            .authority_request_memo()
            .borrow()
            .canonical_digest(&key)
        {
            return Ok(Some(digest));
        }
        let digest = self.canonical_content_digest(key)?;
        if let Some(digest) = digest {
            self.selection
                .authority_request_memo()
                .borrow_mut()
                .insert_canonical_digest(key, digest);
        }
        Ok(digest)
    }

    /// This source answers under its selection, and the selection already
    /// carries the three values that name it for the seed-key profile.
    fn selection_authority(&self) -> Option<crate::analyzer::resolution::SeedReadAuthority> {
        Some(self.selection.seed_read_authority())
    }

    fn reference_seed(
        &self,
        query: ResolutionQuery,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<ReferenceSeed>> {
        let read = self.persisted_reference_seeds(&[query], cancellation)?;
        Ok(read.rows().first().and_then(|row| row.seed().cloned()))
    }

    fn reference_local_path_evidence(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<ReferenceLocalPathEvidence>> {
        let (Some(ordinal), Some(site)) = (reference.ordinal(), reference.local_key()) else {
            return Ok(None);
        };
        let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
        let Some(mount) = self.selected_mount(ordinal)? else {
            return Ok(None);
        };
        let Some(evidence) = self.read_statement(cancellation, |connection| {
            read_reference_local_path_evidence(
                self,
                connection,
                ordinal,
                mount.blob_id(),
                i64::from(site),
                cancellation,
            )
        })?
        else {
            return Ok(None);
        };
        Ok(Some(evidence))
    }

    fn namespace_definition_languages(&self) -> Vec<crate::analyzer::Language> {
        self.selection
            .namespace_definition_providers()
            .iter()
            .map(|(_, language, _)| *language)
            .collect()
    }

    fn semantic_language_of(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::Language>> {
        SelectedResolutionLexicalSource::semantic_language_of(self, identity, cancellation)
    }

    fn universe_entry(
        &self,
        reference: SemanticId,
        namespace: ResolutionNamespace,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::resolution::UniverseEntry>> {
        if !self.selection.has_universe_semantics() {
            return Ok(None);
        }
        if reference.ordinal().is_none() {
            return Ok(None);
        }
        // The spelling read loads the reference's mount record, so the
        // language read below is a memo hit for a persisted mount.
        let mut spellings =
            self.reference_lookup_spellings(&[reference], namespace, cancellation)?;
        let Some(spelling) = spellings.remove(&reference) else {
            return Ok(None);
        };
        let language = self.semantic_language_of(reference, cancellation)?;
        Ok(language.and_then(|language| {
            if crate::analyzer::resolution::universe::requires_selected_scope(language) {
                return None;
            }
            crate::analyzer::resolution::universe_lookup(language, namespace, &spelling)
        }))
    }

    fn intern_shared_name_digest(
        &self,
        digest: [u8; 32],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SemanticId>> {
        self.authority
            .intern_shared_name_digest(digest, cancellation)
    }

    fn shared_name_digest_for_identity(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        self.authority
            .shared_name_digest_for_identity(identity, cancellation)
    }

    fn supports_direct_type_shapes(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        let Some(language) = self.semantic_language_of(reference, cancellation)? else {
            return Ok(false);
        };
        Ok(crate::analyzer::store::store_language_support(language)
            .is_some_and(|support| support.supports_direct_type_shapes()))
    }

    fn supports_exact_type_argument_links(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        let Some(language) = self.semantic_language_of(reference, cancellation)? else {
            return Ok(false);
        };
        Ok(crate::analyzer::store::store_language_support(language)
            .is_some_and(|support| support.supports_exact_type_argument_links()))
    }

    fn supports_go_universe(&self) -> bool {
        self.selection.has_go_semantics()
    }

    fn lookup_reference_seeds(
        &self,
        queries: &[ResolutionQuery],
        cancellation: &CancellationToken,
    ) -> StoreResult<ReferenceSeedReadOutcome> {
        self.persisted_reference_seeds(queries, cancellation)
    }

    /// Question #5, from `resolution_sites` by primary key.
    ///
    /// Site, semantic and node are one number, so "which node does this
    /// definition declare" is one seek on `(blob_id, site)` plus the row's
    /// role. The catalog page still turns the digest into that number and the
    /// number back into the node; milestone 4's stage 1b-ii removes both.
    fn lookup_definition_node(
        &self,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<BindingNodeId>> {
        let rows = self.lookup_definition_nodes(&[definition], cancellation)?;
        Ok(rows.first().and_then(|row| row.node()))
    }

    /// Question #6, the batched form of #5: one statement per blob for the
    /// whole batch.
    fn lookup_definition_nodes(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<BatchDefinitionNode>> {
        let Some(staged) = stage::definition_nodes(self.selection, definitions, cancellation)?
        else {
            return Ok(Vec::new());
        };
        let mut rows = Vec::with_capacity(definitions.len());
        let Some(groups) =
            self.group_semantics_by_mount(definitions, "definition node", cancellation)?
        else {
            return Ok(Vec::new());
        };
        let mut nodes: HashMap<SemanticId, BindingNodeId> = HashMap::default();
        for (mount, members) in &groups {
            let record = &*self.mount_record(mount.ordinal())?;
            let Some(sites) = self.read_site_rows(
                record.blob_id(),
                members.iter().map(|(_, key)| *key),
                cancellation,
            )?
            else {
                return Ok(Vec::new());
            };
            for (definition, key) in members {
                let Some(row) = sites.get(key) else {
                    continue;
                };
                if row.role != DEFINITION_SITE_ROLE {
                    continue;
                }
                nodes.insert(
                    *definition,
                    BindingNodeId::local(
                        record.ordinal().get(),
                        u32::try_from(*key).expect("stored node key"),
                    ),
                );
            }
        }
        for (definition, staged) in definitions.iter().zip(staged) {
            let ordinary = nodes.get(definition).copied();
            if let (Some(ordinary), Some(staged)) = (ordinary, staged)
                && ordinary != staged
            {
                return Err(invalid_fact(format!(
                    "ordinary and stage definition nodes disagree: {definition:?}, {ordinary:?}, {staged:?}"
                )));
            }
            rows.push(BatchDefinitionNode::new(*definition, ordinary.or(staged)));
        }
        Ok(rows)
    }

    fn issue_reverse_reference_seeds(
        &self,
        requests: &[ReverseReferenceSeedRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<ReferenceSeed>> {
        let queries = requests
            .iter()
            .map(|request| ResolutionQuery::new(request.reference()))
            .collect::<Vec<_>>();
        let seeds = self.persisted_reference_seeds(&queries, cancellation)?;
        Ok(requests
            .iter()
            .zip(seeds.rows())
            .filter_map(|(request, row)| {
                row.seed()
                    .filter(|seed| seed.node() == request.expected_node())
                    .cloned()
            })
            .collect())
    }

    fn visit_reference_seed_batches(
        &self,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        let Some(starts) = self.forward_reference_starts else {
            return self.visit_reference_inventory(
                self.forward_reference_fragments,
                maximum_batch_size,
                cancellation,
                visitor,
            );
        };
        self.visit_reference_inventory(
            self.forward_reference_fragments,
            maximum_batch_size,
            cancellation,
            &mut |batch| {
                let selected = batch
                    .seeds()
                    .iter()
                    .filter(|seed| {
                        seed.site_metadata().is_none_or(|site| {
                            let start = site.start_byte();
                            let next = starts.partition_point(|range| range.end <= start);
                            starts.get(next).is_some_and(|range| range.start <= start)
                        })
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                if selected.is_empty() {
                    return Ok(true);
                }
                visitor(&ReferenceSeedBatch::new(selected))
            },
        )
    }

    fn visit_reference_seed_batches_in_fragments(
        &self,
        fragments: &crate::hash::HashSet<BindingFragmentId>,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        self.visit_reference_inventory(Some(fragments), maximum_batch_size, cancellation, visitor)
    }

    /// Read type-body and executable owners by admitted scope head.
    fn scope_owners_for_heads(
        &self,
        heads: &[BindingNodeId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<crate::analyzer::resolution::LoweredMemberScopeProperty>> {
        assert!(heads.len() <= crate::analyzer::resolution::MAX_SOURCE_ROWS_PER_BATCH);
        let Some(mut owners) = stage::scope_owners(self.selection, heads, cancellation)? else {
            return Ok(Vec::new());
        };
        let Some(groups) = self.grouped_endpoint_node_keys(heads, cancellation) else {
            return Ok(Vec::new());
        };
        for (ordinal, members) in groups {
            let record = &*self.mount_record(ordinal)?;
            let Some(rows) = self.read_scope_owner_rows(
                record.blob_id(),
                members.iter().map(|(_, key)| *key),
                SCOPE_OWNERS_BY_NODE_SQL,
                cancellation,
            )?
            else {
                return Ok(Vec::new());
            };
            for (head, key) in members {
                if cancellation.is_cancelled() {
                    return Ok(Vec::new());
                }
                if let Some((definition, kind)) = rows.get(&key) {
                    let owner = crate::analyzer::resolution::LoweredMemberScopeProperty::new(
                        SemanticId::local(
                            ordinal.get(),
                            u32::try_from(*definition).expect("stored scope owner key"),
                        ),
                        head,
                    )
                    .with_scope_kind_label(kind);
                    if let Some(previous) = owners.insert(head, owner)
                        && previous != owner
                    {
                        return Err(invalid_fact(format!(
                            "ordinary and staged scope owners disagree: {head:?}, {previous:?}, {owner:?}"
                        )));
                    }
                }
            }
        }
        Ok(heads
            .iter()
            .filter_map(|head| owners.remove(head))
            .collect())
    }

    /// Question #10, from `resolution_sites` by primary key.
    ///
    /// With site, semantic and node one number, "is this node a reference or a
    /// definition, and of what" is one seek on `(blob_id, node)`; the third
    /// field, the member-scope owner, is one seek on the unique index
    /// `resolution_member_scope_properties` already carries. This reader opens
    /// no blob's `Facts` page any more, which is what lets a request that
    /// matched candidates in a hundred blobs classify their endpoints without
    /// producing one of them.
    fn classify_endpoint_nodes(
        &self,
        nodes: &[BindingNodeId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<BatchEndpointClassification>> {
        use crate::analyzer::resolution::{
            FactPageVisitor, SelectedTypedFactSource, TypedFactRequest,
        };

        self.classify_endpoint_nodes_with_member_owners(nodes, cancellation, &mut |definitions| {
            let mut rows = Vec::new();
            let read = self.typed.visit_member_owner_pages_for_definitions(
                TypedFactRequest::new(definitions),
                cancellation,
                &mut FactPageVisitor::new(&mut |page| {
                    rows.extend_from_slice(page);
                    Ok(true)
                }),
            )?;
            if cancellation.is_cancelled() || read.is_cancelled() {
                return Ok(None);
            }
            assert!(
                read.is_exhausted(),
                "member-owner classification visitor exhausts its selected pages"
            );
            Ok(Some(rows))
        })
        .map(Option::unwrap_or_default)
    }

    fn classify_endpoint_nodes_with_member_owners(
        &self,
        nodes: &[BindingNodeId],
        cancellation: &CancellationToken,
        member_owners: &mut crate::analyzer::resolution::ClassificationMemberOwnerReader<'_>,
    ) -> StoreResult<Option<Vec<BatchEndpointClassification>>> {
        let Some(mut payloads) = stage::node_payloads(self.selection, nodes, cancellation)? else {
            return Ok(None);
        };
        let Some(mut owners) = stage::member_scope_owners(self.selection, nodes, cancellation)?
        else {
            return Ok(None);
        };
        let Some(stage_catalog) = stage::scope_nodes(self.selection, nodes, cancellation)? else {
            return Ok(None);
        };
        // Generated include boundaries have catalog identity without a node
        // payload. Registration proves membership, not a synthetic node kind.
        let mut catalog_only = stage_catalog.into_keys().collect::<HashSet<_>>();
        let Some(groups) = self.grouped_endpoint_node_keys(nodes, cancellation) else {
            return Ok(None);
        };
        let mut go_mounts = HashSet::<SelectedResolutionMountOrdinal>::default();
        let mut ordinary_definitions = Vec::new();

        for (ordinal, members) in groups {
            let record = &*self.mount_record(ordinal)?;
            if record.semantic_language() == crate::analyzer::Language::Go {
                go_mounts.insert(ordinal);
            }
            let Some(ordinary) = self.read_node_catalog(record, &members, cancellation)? else {
                return Ok(None);
            };
            let Some(ordinary_owners) = self.read_member_scope_owners(
                record.blob_id(),
                members.iter().map(|(_, key)| *key),
                cancellation,
            )?
            else {
                return Ok(None);
            };
            for (node, key) in members {
                let Some(payload) = ordinary.get(&key) else {
                    continue;
                };
                if let Some(BindingNodeKind::Definition(definition)) = payload {
                    ordinary_definitions.push((node, *definition));
                }
                match payload {
                    Some(payload) => {
                        if let Some(staged) = payloads.get(&node) {
                            if staged != payload {
                                return Err(invalid_fact(format!(
                                    "ordinary and stage node payloads disagree: {node:?}, {payload:?}, {staged:?}"
                                )));
                            }
                        } else {
                            payloads.insert(node, *payload);
                        }
                    }
                    None => {
                        catalog_only.insert(node);
                    }
                }
                if let Some((owner, kind)) = ordinary_owners.get(&key) {
                    let owner = SemanticId::local(
                        ordinal.get(),
                        u32::try_from(*owner).expect("stored member scope owner key"),
                    );
                    let owner =
                        crate::analyzer::resolution::LoweredMemberScopeProperty::new(owner, node)
                            .with_scope_kind_label(kind);
                    if let Some(staged) = owners.insert(node, owner)
                        && staged != owner
                    {
                        return Err(invalid_fact(format!(
                            "ordinary and stage member scope owners disagree: {node:?}, {owner:?}, {staged:?}"
                        )));
                    }
                }
            }
        }
        let mut go_namespaces = if self.selection.has_go_semantics() {
            let Some(namespaces) =
                self.go_definition_namespaces(nodes, &ordinary_definitions, cancellation)?
            else {
                return Ok(None);
            };
            namespaces
        } else {
            HashMap::default()
        };
        let mut go_members = HashMap::default();
        if self.selection.has_go_semantics() {
            let mut definitions = payloads
                .iter()
                .filter_map(|(node, payload)| match payload {
                    BindingNodeKind::Definition(semantic)
                        if node.ordinal().is_some_and(|ordinal| {
                            go_mounts.contains(&SelectedResolutionMountOrdinal::new(ordinal))
                        }) =>
                    {
                        Some(*semantic)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            definitions.sort_unstable();
            definitions.dedup();
            if !definitions.is_empty() {
                let Some(rows) = member_owners(&definitions)? else {
                    return Ok(None);
                };
                let support = super::store_language_support_for_hook(
                    crate::analyzer::Language::Go,
                    "go_member_definition_namespaces",
                )
                .expect("Go resolution has language support");
                for row in rows {
                    if let Some(namespaces) =
                        support.go_member_definition_namespaces(row.row().kind())
                    {
                        assert!(
                            go_members
                                .insert(row.row().definition(), namespaces)
                                .is_none(),
                            "one selected Go membership per definition"
                        );
                    }
                }
            }
        }
        for (&node, payload) in &payloads {
            if let BindingNodeKind::Definition(definition) = payload
                && let Some(&namespaces) = go_members.get(definition)
                && let Some(previous) = go_namespaces.insert(node, namespaces)
            {
                assert_eq!(
                    previous, namespaces,
                    "a selected Go member has matching namespace authority"
                );
            }
        }
        let mut classified = Vec::with_capacity(nodes.len());
        for &node in nodes {
            if cancellation.is_cancelled() {
                break;
            }
            let (reference, definition) = match payloads.get(&node) {
                Some(BindingNodeKind::Reference(semantic)) => (Some(*semantic), None),
                Some(BindingNodeKind::Definition(semantic)) => (None, Some(*semantic)),
                Some(_) => (None, None),
                None if catalog_only.contains(&node) => (None, None),
                None => match self.selection.mount_rebaser().borrow().node_mount(node) {
                    Some(SelectedNodeMount::ModelDefinition(token)) => (None, Some(token)),
                    Some(SelectedNodeMount::UniversalRoot | SelectedNodeMount::ContextBoundary) => {
                        (None, None)
                    }
                    _ => {
                        return Err(invalid_fact(format!(
                            "cannot classify unknown selected endpoint {node}"
                        )));
                    }
                },
            };
            classified.push(
                BatchEndpointClassification::new_with_member_scope_owner(
                    node,
                    reference,
                    definition,
                    owners.get(&node).map(|owner| owner.definition()),
                )
                .with_go_definition_namespaces(go_namespaces.get(&node).copied()),
            );
        }
        Ok(Some(classified))
    }

    fn match_forward_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        self.materialize_candidate_matches(CandidateDirection::Forward, requests, cancellation)
    }

    fn visit_forward_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_candidate_match_pages(
            CandidateDirection::Forward,
            requests,
            None,
            cancellation,
            visitor,
        )
    }

    fn visit_forward_root_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        mounts: Option<&[SelectedResolutionMountOrdinal]>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        if !Self::requests_are_open_universal_root(requests) {
            return self.visit_forward_candidate_match_pages(requests, cancellation, visitor);
        }
        self.visit_candidate_match_pages(
            CandidateDirection::Forward,
            requests,
            mounts,
            cancellation,
            visitor,
        )
    }

    fn visit_forward_candidate_match_pages_limited(
        &self,
        requests: &[BatchCandidateRequest],
        maximum_page_rows: usize,
        resolution_session: Option<&ResolutionSession>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        let (completion, cancelled) = self.lazy_candidate_completion(
            CandidateDirection::Forward,
            requests,
            None,
            None,
            cancellation,
        )?;
        if cancelled {
            return Ok(completion);
        }
        let mut visit = self.lazy_candidate_matches(
            CandidateDirection::Forward,
            requests,
            None,
            maximum_page_rows,
            resolution_session,
            None,
            cancellation,
            visitor,
        )?;
        // The former aggregate stage source charged each completion branch
        // after the candidate walk, including when its visitor stopped early.
        // Preserve the already-read evidence when this budget is exhausted.
        for _ in requests {
            if resolution_session.is_some_and(|session| !session.scope_step()) {
                visit = CandidatePageVisit::Cancelled;
                break;
            }
        }
        candidate_completion_after_visit(requests.len(), completion, visit, cancellation)
    }

    fn match_reverse_candidates(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
    ) -> StoreResult<BatchCandidateOutcome> {
        self.materialize_candidate_matches(CandidateDirection::Reverse, requests, cancellation)
    }

    fn visit_reverse_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_candidate_match_pages(
            CandidateDirection::Reverse,
            requests,
            None,
            cancellation,
            visitor,
        )
    }

    fn visit_reverse_root_candidate_match_pages(
        &self,
        requests: &[BatchCandidateRequest],
        mounts: Option<&[SelectedResolutionMountOrdinal]>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        let scoped_root_visit = mounts.is_some() && Self::requests_are_universal_root(requests);
        if !Self::requests_are_open_universal_root(requests) && !scoped_root_visit {
            return self.visit_reverse_candidate_match_pages(requests, cancellation, visitor);
        }
        self.visit_candidate_match_pages(
            CandidateDirection::Reverse,
            requests,
            mounts,
            cancellation,
            visitor,
        )
    }

    fn visit_reverse_candidate_match_pages_with_gap_exclusions_shared(
        &self,
        requests: &[BatchCandidateRequest],
        exclusions: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        if exclusions.is_empty() {
            return self.visit_reverse_candidate_match_pages(requests, cancellation, visitor);
        }
        let (completion, cancelled) = self.lazy_candidate_completion(
            CandidateDirection::Reverse,
            requests,
            None,
            Some(exclusions),
            cancellation,
        )?;
        if cancelled {
            return Ok(completion);
        }
        let visit = self.lazy_candidate_matches(
            CandidateDirection::Reverse,
            requests,
            None,
            MAX_SOURCE_ROWS_PER_BATCH,
            None,
            Some(exclusions),
            cancellation,
            visitor,
        )?;
        candidate_completion_after_visit(requests.len(), completion, visit, cancellation)
    }

    /// Question 19, the most-called reader-seam question on every point route
    /// and in `missing_tests` (lane SC), answered from `resolution_paths`.
    ///
    /// Milestone 6's checkpoint. What changed against the interior: the
    /// candidates of one call are grouped by blob and each group's keys travel
    /// as one JSON array in one primary-key seek, so a call issues one
    /// statement per blob instead of one interior dispatch per candidate, and
    /// a hydration no longer opens the interior's `Facts` page. It still opens
    /// that blob's `Catalog` page, because a stored body holds integers and
    /// today's engine holds digests; milestone 4 removes that.
    fn hydrate_candidate_paths(
        &self,
        candidates: &[CandidatePathIdentity],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<(CandidatePathIdentity, PartialPath)>> {
        Ok(self
            .hydrate_candidate_paths_with_origin(candidates, cancellation)?
            .into_iter()
            .map(|(id, row)| (id, row.path))
            .collect())
    }

    fn hydrate_candidate_paths_with_origin(
        &self,
        candidates: &[CandidatePathIdentity],
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Vec<(
            CandidatePathIdentity,
            crate::analyzer::resolution::HydratedCandidatePath,
        )>,
    > {
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let Some(hydrated) =
            stage::hydrate_candidate_paths_with_origin(self.selection, candidates, cancellation)?
        else {
            return Ok(Vec::new());
        };
        let mut origins = hydrated
            .iter()
            .map(|row| row.as_ref().map(|row| row.origin).unwrap_or_default())
            .collect::<Vec<_>>();
        let mut hydrated = hydrated
            .into_iter()
            .map(|row| row.map(|row| row.path))
            .collect::<Vec<_>>();
        // Only ordinary candidates use the host's content-local path key.
        // Stage bodies already retained their full runtime and foreign keys.
        let mut groups: Vec<(BindingFragmentId, Vec<(usize, i64)>)> = Vec::new();
        for (position, candidate) in candidates.iter().enumerate() {
            if hydrated[position].is_some() {
                continue;
            }
            // The key is in the id. It used to be read back out of the
            // rebaser, which had registered every persisted path's coordinate
            // for exactly this; a local id carries its catalog position now,
            // so nothing has to have registered anything.
            let key = i64::from(candidate.path().local_key().unwrap_or_else(|| {
                panic!("tier-1 candidate {candidate:?} is not a blob's own path")
            }));
            match groups
                .iter_mut()
                .find(|(fragment, _)| *fragment == candidate.fragment())
            {
                Some((_, keys)) => keys.push((position, key)),
                None => groups.push((candidate.fragment(), vec![(position, key)])),
            }
        }
        for (fragment, keys) in &groups {
            let mount = &*self.mount_record_of_fragment(*fragment)?;
            let blob_id = mount.blob_id();
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            let oid = mount.blob_oid();
            let mut bodies = HashMap::default();
            let mut missing = Vec::new();
            for (_, key) in keys {
                if let Some(body) = self
                    .candidate_path_read_memo
                    .borrow()
                    .rows
                    .get(&(blob_id, oid, *key))
                {
                    bodies.insert(*key, std::rc::Rc::clone(body));
                } else {
                    missing.push(*key);
                }
            }
            if !missing.is_empty() {
                #[cfg(any(test, feature = "test-support"))]
                {
                    self.candidate_path_read_memo.borrow_mut().statements += 1;
                }
                let key_array = json_array(missing);
                let Some(fetched) = self.read_statement(cancellation, |conn| {
                    let mut statement = conn.prepare_cached(RESOLUTION_PATHS_BY_KEY_SQL)?;
                    let mut rows = statement.query(params![blob_id, &key_array])?;
                    let mut bodies: HashMap<i64, CandidatePathRow> = HashMap::default();
                    while let Some(row) = rows.next()? {
                        let key: i64 = row.get(0)?;
                        let start_node: i64 = row.get(1)?;
                        let end_node: i64 = row.get(2)?;
                        let origin = crate::analyzer::resolution::CandidatePathOrigin {
                            role: row.get(3)?,
                            site_kind: row.get(4)?,
                        };
                        let body: String = super::stored_json_column(row, 5)?;
                        let activation: Option<i64> = row.get(6)?;
                        bodies.insert(
                            key,
                            CandidatePathRow {
                                start_node,
                                end_node,
                                body: parse_path_body(&body)?,
                                activation: activation
                                    .map(|ordinal| {
                                        u32::try_from(ordinal).map_err(|_| {
                                            StoreError::corrupt(format!(
                                                "invalid root import activation: {ordinal}"
                                            ))
                                        })
                                    })
                                    .transpose()?,
                                origin,
                            },
                        );
                    }
                    Ok(Some(bodies))
                })?
                else {
                    return Ok(Vec::new());
                };
                for (key, row) in fetched {
                    let row = std::rc::Rc::new(row);
                    let bytes = row.body.estimated_heap_bytes() + CANDIDATE_PATH_ROW_OVERHEAD_BYTES;
                    self.candidate_path_read_memo
                        .borrow_mut()
                        .rows
                        .insert_bounded_weighed(
                            (blob_id, oid, key),
                            std::rc::Rc::clone(&row),
                            bytes,
                        );
                    bodies.insert(key, row);
                }
            }
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            let context = PathBodyContext {
                fragment: *fragment,
            };
            for (position, key) in keys {
                let CandidatePathRow {
                    start_node,
                    end_node,
                    body,
                    activation,
                    origin,
                } = bodies.get(key).map(|row| row.as_ref()).unwrap_or_else(|| {
                    panic!("blob {blob_id} has no path row for candidate key {key}")
                });
                origins[*position] = *origin;
                hydrated[*position] = Some(decode_path_row(
                    &context,
                    mount.semantic_language(),
                    *start_node,
                    *end_node,
                    body,
                    *activation,
                )?);
            }
        }
        // A persisted path carries the reasons of the gaps it passes; one the
        // stage closed leaves the path as it leaves a candidate completion.
        let closed = if hydrated.iter().flatten().any(|path| {
            path.completion() != &crate::analyzer::resolution::ResolutionCompletion::Complete
        }) {
            if !self.selection.decide_derive_helpers_of_completions(
                hydrated.iter().flatten().map(|path| path.completion()),
                cancellation,
            )? || !self.refresh_ordinary_completion_suppression(cancellation)?
            {
                return Ok(Vec::new());
            }
            self.ordinary_completion_suppression
                .borrow()
                .as_ref()
                .expect("current suppression result was loaded")
                .reasons
                .clone()
        } else {
            Vec::new()
        };
        let result: Vec<_> = candidates
            .iter()
            .zip(hydrated)
            .zip(origins)
            .map(|((candidate, path), origin)| {
                let path =
                    path.expect("every requested candidate path hydrates from its blob's rows");
                (
                    *candidate,
                    crate::analyzer::resolution::HydratedCandidatePath {
                        path: if closed.is_empty() {
                            path
                        } else {
                            path.without_closed_reasons(&closed)
                        },
                        origin,
                    },
                )
            })
            .collect();
        #[cfg(any(test, feature = "test-support"))]
        if let Some(observed) = self.candidate_path_read_memo.borrow_mut().observed.as_mut() {
            observed.push(
                result
                    .iter()
                    .map(|(id, row)| (*id, row.path.clone()))
                    .collect(),
            );
        }
        Ok(result)
    }

    fn visit_type_transfer_rules(
        &self,
        source_slot: SemanticId,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&TypeTransferRule) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        use crate::analyzer::resolution::{
            FactPageVisitor, SelectedTypedFactSource, TypedFactRequest,
        };

        let mut rules = Vec::new();
        let mut collect_rules = |rows: &[crate::analyzer::resolution::SelectedTypedRow<
            crate::analyzer::resolution::LoweredTypeTransfer,
        >]| {
            rules.extend(rows.iter().map(|row| row.row().rule().clone()));
            Ok(true)
        };
        let read = self.typed.visit_type_transfer_pages_from_sources(
            TypedFactRequest::new(&[source_slot]),
            cancellation,
            &mut FactPageVisitor::new(&mut collect_rules),
        )?;
        let Some(staged) = stage::semantic_provenance(self.selection, source_slot, cancellation)?
        else {
            return Ok(with_cancelled(read.evidence().clone()));
        };
        let Some(ordinary) = self
            .authority
            .semantic_catalog_provenance(source_slot, cancellation)?
        else {
            return Ok(with_cancelled(read.evidence().clone()));
        };
        let mut coverage = ResolutionCompletion::Complete;
        if let Some(SelectedSemanticProvenance::FragmentLocal(ordinary)) = ordinary {
            if let Some((_, identity)) = staged
                && identity != ordinary.identity()
            {
                return Err(invalid_fact(format!(
                    "ordinary and stage type-transfer slot identities disagree: {source_slot:?}, {identity:?}, {ordinary:?}"
                )));
            }
            let (fragment, _, cancelled) = self.reference_gap_completions(
                &*self.mount_record(ordinary.mount().ordinal())?,
                &[],
                cancellation,
            )?;
            coverage = coverage.combine(&fragment);
            if cancelled {
                return Ok(with_cancelled(coverage.combine(read.evidence())));
            }
        }
        if staged.is_some() || source_slot.shared_name_id().is_some() {
            coverage = coverage.combine(&stage::fragment_completion(self.selection, cancellation)?);
        }
        let mut collect_coverage =
            |rows: &[crate::analyzer::resolution::SelectedTypeFrontierCompletion]| {
                for row in rows {
                    coverage = coverage.combine(row.completion());
                }
                Ok(true)
            };
        let frontier = self.typed.visit_type_frontier_completion_pages(
            TypedFactRequest::new(&[source_slot]),
            cancellation,
            &mut FactPageVisitor::new(&mut collect_coverage),
        )?;
        if read.is_cancelled() || frontier.is_cancelled() || cancellation.is_cancelled() {
            return Ok(with_cancelled(
                coverage
                    .combine(read.evidence())
                    .combine(frontier.evidence()),
            ));
        }
        for rule in &rules {
            if cancellation.is_cancelled() {
                break;
            }
            if !visitor(rule)? {
                break;
            }
        }
        Ok(if cancellation.is_cancelled() {
            with_cancelled(rules.iter().fold(coverage, |completion, rule| {
                completion.combine(rule.completion())
            }))
        } else {
            coverage
        })
    }
}

/// One batch of integer keys as the JSON array a `json_each(?)` statement
/// takes.
///
/// Milestone 6's rule: where a reader issues many seeks with keys it already
/// holds, it passes them as one JSON array in one statement.
/// A batch of already-rendered JSON arrays as the one array a `json_each(?)`
/// statement takes.
#[doc(hidden)]
pub fn finish_reverse_evidence(
    evidence: impl IntoIterator<Item = ReverseCoverageEvidence>,
    excluded: &[crate::analyzer::resolution::ReverseCandidateGapIdentity],
    requests: &[BatchCandidateRequest],
    cancellation: &CancellationToken,
) -> StoreResult<(BatchCandidateCompletionOutcome, bool)> {
    let excluded = excluded.iter().copied().collect::<HashSet<_>>();
    let mut effective = HashMap::default();
    let mut fragment_reasons = Vec::new();
    // Finish all returned rows after cancellation: eligibility was certified
    // by the read, and no further SQL or source authority is required here.
    for row in evidence {
        if !row.eligible {
            continue;
        }
        if let Some(gap) = row.gap {
            debug_assert_eq!(gap.identity().fragment(), row.host);
            if !excluded.contains(&gap.identity()) {
                effective.insert(gap.identity(), gap);
            }
        } else {
            fragment_reasons.push(row.reason);
        }
    }
    let fragment = if fragment_reasons.is_empty() {
        ResolutionCompletion::Complete
    } else {
        ResolutionCompletion::incomplete(fragment_reasons)
    };
    let (completion, observed) =
        reverse_completion_from_rows(effective.into_values(), fragment, requests, cancellation)?;
    let cancelled = observed || cancellation.is_cancelled();
    let completion = candidate_completion_after_visit(
        requests.len(),
        completion,
        if cancelled {
            CandidatePageVisit::Cancelled
        } else {
            CandidatePageVisit::Exhausted
        },
        cancellation,
    )?;
    Ok((completion, cancelled))
}

fn reverse_completion_from_rows(
    rows: impl IntoIterator<Item = ReverseCandidateGapRow>,
    fragment: ResolutionCompletion,
    requests: &[BatchCandidateRequest],
    cancellation: &CancellationToken,
) -> StoreResult<(BatchCandidateCompletionOutcome, bool)> {
    let mut builder = ReverseCandidateGapCoverageBuilder::default();
    for row in rows {
        builder.push(row)?;
    }
    let (coverage, mut cancelled) = builder.finish(cancellation)?;
    let mut work = 0;
    let mut branches = Vec::with_capacity(requests.len());
    for request in requests {
        let (completion, observed) =
            coverage.branch_completion_for_with_poll(request.endpoint(), cancellation, &mut work);
        cancelled |= observed;
        branches.push(completion);
    }
    let unconditional = fragment.combine(coverage.inventory_completion());
    Ok((
        BatchCandidateCompletionOutcome::new(requests.len(), unconditional, branches),
        cancelled,
    ))
}

/// Shared raw ordinary projection. Scope and effective closure are applied by
/// the answer query, never by the all-host exclusion proof query.
pub(in crate::analyzer::store) fn ordinary_reverse_gap_rows_sql() -> String {
    format!(
        "{} SELECT g.host,g.covers,g.node,g.lookup,g.gap_key,g.reason_key,g.origin,EXISTS(SELECT 1 FROM temp.selected_resolution_scope_mounts scope WHERE scope.mount_ordinal=g.host) AND (:scope IS NULL OR g.host IN(SELECT value FROM json_each(:scope))) AND ({}) FROM raw_gaps g WHERE {}",
        ordinary_reverse_gap_projection_sql(),
        super::resolution_stage::frontier_completion::effective_gap_remains_sql(),
        super::resolution_stage::frontier_completion::QUALIFIED_GAP_REMAINS_SQL
    )
}

fn ordinary_reverse_gap_projection_sql() -> &'static str {
    r#"WITH ordinary(host,covers,node,lookup,gap,reason,blob) AS (
SELECT mount.mount_ordinal,fact.covers,fact.subject,fact.lookup,fact.gap,fact.reason,mount.blob_id
FROM temp.selected_resolution_mounts mount
CROSS JOIN main.resolution_gaps fact ON fact.blob_id=mount.blob_id AND fact.covers IN(0,3)
UNION
SELECT mount.mount_ordinal,fact.covers,fact.subject,fact.lookup,fact.gap,fact.reason,mount.blob_id
FROM json_each(:nodes) input
CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=input.value->>0
CROSS JOIN main.resolution_gaps fact ON fact.blob_id=mount.blob_id AND fact.covers=6 AND fact.subject=input.value->>1
WHERE input.value->>0>=0
UNION
SELECT mount.mount_ordinal,fact.covers,fact.subject,fact.lookup,fact.gap,fact.reason,mount.blob_id
FROM json_each(:nodes) input CROSS JOIN temp.selected_resolution_mounts mount
CROSS JOIN main.resolution_gaps fact ON fact.blob_id=mount.blob_id AND fact.covers=6 AND fact.subject=-1
WHERE input.value->>0=-1
UNION
SELECT mount.mount_ordinal,fact.covers,fact.subject,fact.lookup,fact.gap,fact.reason,mount.blob_id
FROM json_each(:excluded) input
CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=input.value->>0
CROSS JOIN main.resolution_gaps fact ON fact.blob_id=mount.blob_id AND fact.gap=input.value->>1 AND fact.covers IN(3,6)
), raw_gaps(host,covers,node,lookup,gap_key,reason_key,origin) AS (
SELECT ordinary.host,ordinary.covers,ordinary.node,ordinary.lookup,
 :local_base+(ordinary.host<<32)+ordinary.gap,
 :local_base+(ordinary.host<<32)+ordinary.reason,reason.origin
FROM ordinary CROSS JOIN main.resolution_gap_reasons reason ON reason.blob_id=ordinary.blob AND reason.reason=ordinary.reason
)"#
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct ReverseCoverageEvidence {
    pub host: BindingFragmentId,
    pub gap: Option<ReverseCandidateGapRow>,
    pub reason: ResolutionIncompleteReason,
    pub eligible: bool,
}

impl ReverseCoverageEvidence {
    fn from_row(
        row: &Row<'_>,
        names: &dyn crate::analyzer::resolution::SharedNameInterner,
    ) -> StoreResult<Self> {
        use crate::analyzer::resolution::{
            ReverseCandidateGapIdentity, ReverseCandidateGapLocation,
        };

        let host = BindingFragmentId::at_ordinal(row.get(0)?);
        let reason = ResolutionIncompleteReason::from_coverage_gap(
            super::resolution_stage::codec::decode_semantic(row.get(5)?),
            super::resolution_prepare::resolution_rows::gap_origin_from_code(row.get(6)?)?,
        );
        let covers: i64 = row.get(1)?;
        let gap = if covers == 0 {
            None
        } else {
            let location = if covers == 3 {
                ReverseCandidateGapLocation::Inventory
            } else {
                let node: i64 = row.get(2)?;
                let lookup: i64 = row.get(3)?;
                ReverseCandidateGapLocation::Endpoint {
                    endpoint: if node == -1 {
                        BindingNodeId::universal_root()
                    } else {
                        BindingNodeId::local(
                            host.ordinal(),
                            u32::try_from(node).expect("ordinary endpoint local key"),
                        )
                    },
                    lookup: (lookup != 0).then(|| {
                        SemanticId::shared_name(
                            names.from_persisted(SharedNameId::interned(lookup)),
                        )
                    }),
                }
            };
            Some(ReverseCandidateGapRow::new(
                ReverseCandidateGapIdentity::new(
                    host,
                    super::resolution_stage::codec::decode_semantic(row.get(4)?),
                ),
                location,
                reason,
            ))
        };
        Ok(Self {
            host,
            gap,
            reason,
            eligible: row.get(7)?,
        })
    }
}

/// Which node one candidate request is rooted at, in the terms a stored row
/// uses: the universal root is `-1`, a fragment-local node is its own blob's
/// node key, and anything else is a node no blob's rows can hold.
#[derive(Clone, Copy, Debug)]
enum CandidateRequestNode {
    UniversalRoot,
    Local(SelectedResolutionMountOrdinal, i64),
    Unmounted,
}

impl CandidateRequestNode {
    /// The stored `start_node` or `end_node` this request seeks in one mount's
    /// rows, or `None` when that mount can hold no path leaving this node.
    const fn local_key(self, mount: SelectedResolutionMountOrdinal) -> Option<i64> {
        match self {
            Self::UniversalRoot => Some(-1),
            Self::Local(owner, key) if owner.get() == mount.get() => Some(key),
            Self::Local(..) | Self::Unmounted => None,
        }
    }
}

/// One request's first fixed cell, as the candidate index keys it.
#[derive(Clone, Copy, Debug)]
enum CandidateRequestLead {
    /// An operation/context-local symbol can match only an empty open bucket.
    Unrepresentable,
    /// The endpoint fixes no symbol, so it shares a decidable cell with every
    /// stored endpoint of its node and reads them all.
    Open,
    Shared {
        identity: SharedNameId,
        scoped: bool,
    },
    Local {
        mount: SelectedResolutionMountOrdinal,
        semantic: SemanticId,
        scoped: bool,
    },
}

/// One root request's linear-sized SQL parameter, or cancellation evidence.
///
/// Cells and byte boundaries are constructed together from structured IDs.
/// A foreign/context-local identity ends representability without discarding
/// shorter open candidates. SQLite forms each proper-prefix string during its
/// indexed seek; it never receives a quadratic collection of prefix strings.
pub(super) fn root_candidate_request(
    names: &dyn crate::analyzer::resolution::SharedNameInterner,
    ordinal: usize,
    request: &BatchCandidateRequest,
    mount: SelectedResolutionMountOrdinal,
    cancellation: &CancellationToken,
) -> Option<String> {
    let mut key = RootKeyBuilder::default();
    let mut complete = true;
    for symbol in request.endpoint().symbols().fixed() {
        if cancellation.is_cancelled() {
            return None;
        }
        let semantic = symbol.symbol();
        if let Some(shared) = semantic.shared_name_id() {
            let Some(shared) = names.to_persisted(shared) else {
                complete = false;
                break;
            };
            key.push(
                None,
                Some(i64::from(shared.get())),
                symbol.scopes().is_some(),
            );
        } else if semantic.ordinal() == Some(mount.get()) {
            key.push(
                Some(i64::from(
                    semantic
                        .local_key()
                        .expect("a mounted semantic has a local key"),
                )),
                None,
                symbol.scopes().is_some(),
            );
        } else {
            complete = false;
            break;
        }
    }
    if cancellation.is_cancelled() {
        return None;
    }
    let (key, mut boundaries) = key.finish();
    if complete {
        boundaries
            .pop()
            .expect("every canonical key has its final boundary");
    }
    Some(
        serde_json::to_string(&(
            ordinal,
            key,
            i64::from(request.endpoint().symbols().tail().is_some()),
            i64::from(complete),
            boundaries,
        ))
        .expect("a structured root request serializes to JSON"),
    )
}

/// What one candidate request seeks, for the whole batch.
#[derive(Clone, Copy, Debug)]
struct CandidateRequestKey {
    node: CandidateRequestNode,
    lead: CandidateRequestLead,
}

/// `resolution_sites.role`: `0` a reference, `1` a definition.
const DEFINITION_SITE_ROLE: i64 = 1;

type ScopeOwnerReadMemo = HashMap<(&'static str, i64, i64), Option<(i64, String)>>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct GapDetailsReadKey {
    pub(super) selection: [u8; 32],
    pub(super) stamp: super::resolution_selection::SelectedResolutionReadStamp,
    pub(super) selected_rows_generation: u64,
    pub(super) rel_path: String,
}

/// One inventory's exact main-blob reads. Admission is shared across all
/// three maps; a refused entry is returned by its reader but not retained.
#[derive(Default)]
pub(super) struct SiteRowMemo {
    rows: HashMap<(i64, i64), Option<RawSiteRow>>,
    nodes: HashMap<(i64, u32, i64), Option<Option<BindingNodeKind>>>,
    scope_owners: ScopeOwnerReadMemo,
    rust_point_gap_details: HashMap<GapDetailsReadKey, Vec<String>>,
    epoch: Option<u64>,
    budget: ExactReadByteBudget,
}

impl SiteRowMemo {
    pub(super) fn enter(&mut self, epoch: Option<u64>) -> bool {
        if self.epoch != epoch {
            self.rows.clear();
            self.nodes.clear();
            self.scope_owners.clear();
            self.budget.clear();
            // GAP_DETAILS reads selection rows and main tables, not the stage
            // or scope TEMP rows guarded by `epoch`. Retain and reweigh it.
            for (key, rows) in &self.rust_point_gap_details {
                assert!(self.budget.admit(Self::gap_details_bytes(key, rows)));
            }
            self.epoch = epoch;
        }
        epoch.is_some()
    }

    fn get(&self, blob_id: i64, site: i64) -> Option<Option<RawSiteRow>> {
        self.rows.get(&(blob_id, site)).copied()
    }

    fn insert(&mut self, blob_id: i64, site: i64, row: Option<RawSiteRow>) {
        let bytes = std::mem::size_of::<((i64, i64), Option<RawSiteRow>)>() + 32;
        if self.budget.admit(bytes) {
            self.rows.insert((blob_id, site), row);
        }
    }

    fn insert_node(&mut self, key: (i64, u32, i64), value: Option<Option<BindingNodeKind>>) {
        let bytes = std::mem::size_of::<((i64, u32, i64), Option<Option<BindingNodeKind>>)>() + 32;
        if self.budget.admit(bytes) {
            self.nodes.insert(key, value);
        }
    }

    fn insert_owner(&mut self, key: (&'static str, i64, i64), value: Option<(i64, String)>) {
        let bytes = std::mem::size_of::<((&'static str, i64, i64), Option<(i64, String)>)>()
            + 32
            + value.as_ref().map_or(0, |(_, kind)| kind.capacity());
        if self.budget.admit(bytes) {
            self.scope_owners.insert(key, value);
        }
    }

    pub(super) fn gap_details(&self, key: &GapDetailsReadKey) -> Option<&Vec<String>> {
        self.rust_point_gap_details.get(key)
    }

    /// A new content witness makes every older GAP_DETAILS answer unreachable.
    /// Release those bytes from the shared cap before admitting the new read.
    pub(super) fn retain_gap_details_for(&mut self, current: &GapDetailsReadKey) {
        let budget = &mut self.budget;
        self.rust_point_gap_details.retain(|key, rows| {
            let live = key.selection == current.selection
                && key.stamp == current.stamp
                && key.selected_rows_generation == current.selected_rows_generation;
            if !live {
                budget.release(Self::gap_details_bytes(key, rows));
            }
            live
        });
    }

    #[cfg(test)]
    pub(super) fn has_gap_details_for_path(&self, rel_path: &str) -> bool {
        self.rust_point_gap_details
            .keys()
            .any(|key| key.rel_path == rel_path)
    }

    fn gap_details_bytes(key: &GapDetailsReadKey, rows: &Vec<String>) -> usize {
        std::mem::size_of::<(GapDetailsReadKey, Vec<String>)>()
            + 32
            + key.rel_path.capacity()
            + rows.capacity() * std::mem::size_of::<String>()
            + rows.iter().map(String::capacity).sum::<usize>()
    }

    pub(super) fn insert_gap_details(&mut self, key: GapDetailsReadKey, rows: Vec<String>) {
        if self.rust_point_gap_details.contains_key(&key) {
            return;
        }
        let bytes = Self::gap_details_bytes(&key, &rows);
        if self.budget.admit(bytes) {
            self.rust_point_gap_details.insert(key, rows);
        }
    }
}

#[cfg(test)]
mod site_row_memo_tests {
    use super::{GapDetailsReadKey, SiteRowMemo};

    #[test]
    fn stale_gap_answers_release_the_shared_budget() {
        use crate::analyzer::store::resolution_selection::SelectedResolutionReadStamp;

        let mut memo = SiteRowMemo::default();
        for generation in 0..24 {
            assert!(memo.enter(Some(generation + 1)));
            let key = GapDetailsReadKey {
                selection: [1; 32],
                stamp: SelectedResolutionReadStamp {
                    main_data_version: generation as i64,
                    main_schema_version: 1,
                    temp_schema_version: 1,
                    unowned_changes: 0,
                    rolled_back: false,
                },
                selected_rows_generation: generation,
                rel_path: "file.rs".to_owned(),
            };
            memo.retain_gap_details_for(&key);
            memo.insert_gap_details(key, vec!["x".repeat(1024 * 1024)]);
            assert_eq!(memo.rust_point_gap_details.len(), 1);
        }
        memo.insert_node((1, 2, 3), None);
        assert!(memo.nodes.contains_key(&(1, 2, 3)));
    }

    #[test]
    fn cached_absence_replays_unscoped_frame_refusal() {
        use super::SelectedResolutionLexicalSource;
        use brokk_bifrost_core::attribution::{AttributionFrame, enter_frame};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Counter(AtomicUsize);
        impl AttributionFrame for Counter {
            fn mark_unattributed(
                &self,
                _: &str,
                _: Option<&'static str>,
                _: brokk_bifrost_core::attribution::ConnectionTag,
            ) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let mut memo = SiteRowMemo::default();
        assert!(memo.enter(Some(1)));
        const QUERY: &str = "SELECT owner FROM main.resolution_member_scope_properties";
        memo.insert_owner((QUERY, 2, 3), None);
        assert!(memo.scope_owners.contains_key(&(QUERY, 2, 3)));

        let frame = Arc::new(Counter(AtomicUsize::new(0)));
        let _guard = enter_frame(frame.clone());
        SelectedResolutionLexicalSource::note_cached_main_read(
            QUERY,
            brokk_bifrost_core::attribution::ConnectionTag::NONE,
        );
        assert_eq!(frame.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn one_cap_and_epoch_fence_cover_all_admissions() {
        let mut memo = SiteRowMemo::default();
        assert!(memo.enter(Some(1)));
        memo.insert_owner(("SELECT owner", 2, 3), Some((4, "type_body".to_owned())));
        assert!(memo.scope_owners.contains_key(&("SELECT owner", 2, 3)));
        memo.insert_owner(
            ("SELECT oversized", 2, 5),
            Some((4, "x".repeat(16 * 1024 * 1024))),
        );
        assert!(!memo.scope_owners.contains_key(&("SELECT oversized", 2, 5)));
        assert!(memo.enter(Some(2)));
        assert!(memo.scope_owners.is_empty());
        memo.insert_node((2, 1, 3), None);
        assert!(memo.nodes.contains_key(&(2, 1, 3)));
        assert!(!memo.enter(None));
    }
}

/// One `resolution_sites` row as it comes off the statement.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RawSiteRow {
    site: i64,
    role: i64,
    namespace: i64,
    site_kind: Option<i64>,
    start_byte: Option<i64>,
    end_byte: Option<i64>,
    unqualified: Option<i64>,
    owner: Option<i64>,
    receiver_origin: Option<i64>,
    go_spelling_namespace: Option<i64>,
    go_definition_namespaces: Option<u8>,
    go_package_qualifier: bool,
    prefix: Option<i64>,
}

impl RawSiteRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            site: row.get(0)?,
            role: row.get(1)?,
            namespace: row.get(2)?,
            site_kind: row.get(3)?,
            start_byte: row.get(4)?,
            end_byte: row.get(5)?,
            unqualified: row.get(6)?,
            owner: row.get(7)?,
            receiver_origin: row.get(8)?,
            go_spelling_namespace: row.get(9)?,
            go_definition_namespaces: row.get(10)?,
            go_package_qualifier: row.get(11)?,
            prefix: None,
        })
    }

    fn from_site_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        let mut site = Self::from_row(row)?;
        site.prefix = row.get(12)?;
        Ok(site)
    }

    fn prefix_reference(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> Option<Option<SemanticId>> {
        self.prefix.map(|key| {
            if key == -1 {
                None
            } else {
                Some(SemanticId::local(
                    ordinal.get(),
                    u32::try_from(key).expect("reference prefix local key"),
                ))
            }
        })
    }

    fn metadata(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> StoreResult<Option<FactReferenceSiteMetadata>> {
        use super::resolution_prepare::resolution_rows::{from_code, namespace_from_code};
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ALL_RESOLUTION_CALLABLE_RECEIVER_ORIGINS, ALL_RESOLUTION_SITE_KINDS,
        };

        let Some(kind) = self.site_kind else {
            return Ok(None);
        };
        let site_kind = from_code(ALL_RESOLUTION_SITE_KINDS, kind, "site kind")?;
        let receiver_origin = self
            .receiver_origin
            .map(|origin| {
                from_code(
                    ALL_RESOLUTION_CALLABLE_RECEIVER_ORIGINS,
                    origin,
                    "receiver origin",
                )
            })
            .transpose()?;
        validate_reference_receiver_origin(site_kind, receiver_origin)?;
        Ok(Some(
            FactReferenceSiteMetadata::new(
                ResolutionSiteId::new(u32::try_from(self.site).expect("source site")),
                namespace_from_code(self.namespace)?,
                site_kind,
                usize::try_from(self.start_byte.expect("reference start"))
                    .expect("reference start"),
                usize::try_from(self.end_byte.expect("reference end")).expect("reference end"),
                self.unqualified.expect("reference qualification") != 0,
                self.owner.map(|owner| {
                    if owner == -1 {
                        None
                    } else {
                        Some(SemanticId::local(
                            ordinal.get(),
                            u32::try_from(owner).expect("reference owner"),
                        ))
                    }
                }),
                receiver_origin,
            )
            .with_go_spelling_namespace(
                self.go_spelling_namespace
                    .map(namespace_from_code)
                    .transpose()?,
            )
            .with_go_package_qualifier(self.go_package_qualifier),
        ))
    }
}

/// One row the candidate index offered, before the full admission test.
///
/// It carries the endpoint admission decides on and not the path: almost every
/// offered row is rejected, and a rejected row must not cost a whole body.
#[derive(Clone)]
pub(crate) struct OfferedCandidateRow {
    identity: CandidatePathIdentity,
    node: i64,
    end_node: i64,
    endpoint: ParsedEndpointCells,
}

fn json_integer_array(keys: impl Iterator<Item = i64>) -> String {
    let mut out = String::from("[");
    for (position, key) in keys.enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(&key.to_string());
    }
    out.push(']');
    out
}

/// One 32-byte digest as the uppercase hexadecimal text `unhex()` reads.
///
/// `json_each` yields JSON values, and JSON has no blob, so a batch of digests
/// travels as text and SQLite turns each one back into the blob the unique
/// index is over.
#[doc(hidden)]
pub fn hex_digest(digest: [u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum CandidateDirection {
    Forward,
    Reverse,
}

impl CandidateDirection {
    const fn label(self) -> &'static str {
        match self {
            Self::Forward => "forward",
            Self::Reverse => "reverse",
        }
    }

    const fn position(self) -> usize {
        match self {
            Self::Forward => 0,
            Self::Reverse => 1,
        }
    }

    /// The lowering's own direction, which is what the gap rows are coded by.
    const fn lowered(self) -> LoweredCandidateDirection {
        match self {
            Self::Forward => LoweredCandidateDirection::Forward,
            Self::Reverse => LoweredCandidateDirection::Reverse,
        }
    }

    fn from_label(label: &str) -> StoreResult<Self> {
        match label {
            "forward" => Ok(Self::Forward),
            "reverse" => Ok(Self::Reverse),
            _ => Err(invalid_fact(format!(
                "unknown candidate-gap direction {label:?}"
            ))),
        }
    }
}

struct RawCandidateGapDemandBatchRow {
    gap: RawCandidateGap,
    mount: SelectedResolutionMountOrdinal,
    demand_ordinal: usize,
}

impl RawCandidateGapDemandBatchRow {
    fn from_row(row: &Row<'_>) -> StoreResult<Self> {
        Ok(Self {
            gap: RawCandidateGap::from_row(row)?,
            mount: mount_ordinal(row, 1, "candidate-gap batch mount")?,
            demand_ordinal: usize_from_nonnegative(row, 21, "candidate-gap demand ordinal")?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MountedCandidateGapLocation {
    Inventory,
    Endpoint {
        endpoint: BindingNodeId,
        lookup: Option<SemanticId>,
    },
}

#[derive(Debug)]
struct RawCandidateGap {
    direction: String,
    gap_key: i64,
    coverage_scope: String,
    endpoint_node_key: Option<i64>,
    endpoint_node_digest: Option<[u8; 32]>,
    endpoint_boundary_key: Option<i64>,
    lookup_semantic_key: Option<i64>,
    lookup_semantic_space: Option<String>,
    lookup_semantic_digest: Option<[u8; 32]>,
    reason: RawCompletionReason,
    gap_semantic_key: i64,
    gap_semantic_space: String,
    gap_semantic_digest: [u8; 32],
}

impl RawCandidateGap {
    fn from_row(row: &Row<'_>) -> StoreResult<Self> {
        let gap_key = nonnegative_i64(row, 3, "candidate gap key")?;
        Ok(Self {
            direction: row.get(2)?,
            gap_key,
            coverage_scope: row.get(4)?,
            endpoint_node_key: optional_nonnegative_i64(row, 5, "candidate gap endpoint node key")?,
            endpoint_node_digest: optional_digest(row, 6, "candidate gap endpoint node digest")?,
            endpoint_boundary_key: optional_nonnegative_i64(
                row,
                7,
                "candidate gap endpoint boundary key",
            )?,
            lookup_semantic_key: optional_nonnegative_i64(
                row,
                8,
                "candidate gap lookup semantic key",
            )?,
            lookup_semantic_space: row.get(9)?,
            lookup_semantic_digest: optional_digest(
                row,
                10,
                "candidate gap lookup semantic digest",
            )?,
            reason: RawCompletionReason::from_columns(row, gap_key, 11, "candidate gap")?,
            gap_semantic_key: nonnegative_i64(row, 18, "candidate gap semantic key")?,
            gap_semantic_space: row.get(19)?,
            gap_semantic_digest: required_digest(row, 20, "candidate gap semantic digest")?,
        })
    }

    fn mount(
        self,
        mount: &SelectedResolutionMountRecord,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<MountedCandidateGap> {
        if self.gap_semantic_space != "fragment_local" {
            return Err(invalid_fact(format!(
                "candidate gap {} does not rejoin its fragment-local semantic identity",
                self.gap_key
            )));
        }
        let gap_id = identities.semantic(
            mount,
            self.gap_semantic_key,
            self.gap_semantic_space,
            self.gap_semantic_digest,
        )?;
        let lookup = mount_optional_semantic(
            identities,
            mount,
            self.lookup_semantic_key,
            self.lookup_semantic_space,
            self.lookup_semantic_digest,
        )?;
        let endpoint = match (self.endpoint_node_key, self.endpoint_node_digest) {
            (None, None) => None,
            (Some(key), Some(digest)) => Some(identities.node(mount, key, digest)?),
            values => {
                return Err(invalid_fact(format!(
                    "candidate gap endpoint node key and digest disagree: {values:?}"
                )));
            }
        };
        let boundary = self
            .endpoint_boundary_key
            .map(boundary_node_from_key)
            .transpose()?;
        let location = match self.coverage_scope.as_str() {
            "fragment" if endpoint.is_none() && boundary.is_none() && lookup.is_none() => {
                MountedCandidateGapLocation::Inventory
            }
            "endpoint" if endpoint.is_some() ^ boundary.is_some() => {
                MountedCandidateGapLocation::Endpoint {
                    endpoint: endpoint.or(boundary).expect("one endpoint location exists"),
                    lookup,
                }
            }
            scope => {
                return Err(invalid_fact(format!(
                    "candidate gap {} has inconsistent coverage scope {scope:?}",
                    self.gap_key
                )));
            }
        };
        let reason = self.reason.mount(mount, identities)?;
        Ok(MountedCandidateGap {
            direction: CandidateDirection::from_label(&self.direction)?,
            gap_id,
            location,
            reason,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct MountedCandidateGap {
    direction: CandidateDirection,
    gap_id: SemanticId,
    location: MountedCandidateGapLocation,
    reason: ResolutionIncompleteReason,
}

#[derive(Debug, Clone)]
struct SelectedDirectionCandidateInventory {
    coverage: ReverseCandidateGapCoverage,
    authority: [u8; 32],
}

impl SelectedDirectionCandidateInventory {
    fn new(
        rows: Vec<ReverseCandidateGapRow>,
        authority: [u8; 32],
        cancellation: &CancellationToken,
    ) -> StoreResult<(Self, bool)> {
        let mut builder = ReverseCandidateGapCoverageBuilder::default();
        for row in rows {
            // Returned evidence is retained even if the read was interrupted.
            builder.push(row)?;
        }
        #[cfg(test)]
        SELECTED_CANDIDATE_INVENTORY_AGGREGATIONS.with(|count| count.set(count.get() + 1));
        let (coverage, cancelled) = builder.finish_with_authority(authority, cancellation)?;
        Ok((
            Self {
                coverage,
                authority,
            },
            cancelled,
        ))
    }

    const fn authority(&self) -> [u8; 32] {
        self.authority
    }
}

struct DirectionCandidateInventoryRead<'source> {
    inventory: std::borrow::Cow<'source, SelectedDirectionCandidateInventory>,
    cancelled: bool,
}

impl DirectionCandidateInventoryRead<'_> {
    fn inventory(&self) -> &SelectedDirectionCandidateInventory {
        &self.inventory
    }

    const fn is_cancelled(&self) -> bool {
        self.cancelled
    }
}

#[cfg(test)]
thread_local! {
    static SELECTED_CANDIDATE_INVENTORY_AGGREGATIONS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Completion evidence needed by the selected root stitcher.
///
/// This is intentionally independent from [`SelectedDirectionCandidateInventory`].
/// The latter is the complete direction-wide candidate-gap cache used by
/// arbitrary endpoint requests; root stitching needs only fragment-wide
/// evidence and the universal-root endpoint bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RootCandidateCompletion {
    unconditional: ResolutionCompletion,
    branch: ResolutionCompletion,
}

enum RootCandidateCompletionRead<'source> {
    Exhausted(&'source RootCandidateCompletion),
    Cancelled(RootCandidateCompletion),
}

impl RootCandidateCompletionRead<'_> {
    fn completion(&self) -> &RootCandidateCompletion {
        match self {
            Self::Exhausted(completion) => completion,
            Self::Cancelled(completion) => completion,
        }
    }

    const fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled(_))
    }
}

struct CandidateGapCoverageRead<'source> {
    inventory: DirectionCandidateInventoryRead<'source>,
    coverage: ReverseCandidateGapCoverage,
    cancelled: bool,
}

impl CandidateGapCoverageRead<'_> {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CandidateEndpointCoordinate {
    Local(ResolutionLocalKey),
    Boundary(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct CandidateSemanticDescriptor {
    space: &'static str,
    digest: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
struct CandidateProbe {
    mount: SelectedResolutionMountOrdinal,
    endpoint: CandidateEndpointCoordinate,
    symbol_fixed_count: usize,
    first_symbol: Option<CandidateSemanticDescriptor>,
    symbol_has_tail: bool,
}

/// Every input of one selected header read. Mount rows are fixed for the
/// inventory lifetime; the request scope and an explicit mount restriction
/// are separate inputs because Rust may narrow and restore the scope.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct PathEndpointHeaderReadKey {
    direction: usize,
    scope: [u8; 32],
    probe: BoundaryHeaderProbe,
    explicit_mounts: Option<String>,
}

/// One boundary-rooted candidate request reduced to the tier-1 header
/// predicate that decides which blobs can answer it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct BoundaryHeaderProbe {
    /// The shared identity of the request's first fixed symbol, when it has
    /// one that compares across blobs. A fragment-local first symbol names its
    /// own mount directly and leaves this `None`, which still admits every
    /// blob whose header carries an open symbol tail.
    #[doc(hidden)]
    pub first_symbol: Option<SharedNameId>,
    #[doc(hidden)]
    pub symbol_fixed_count: usize,
    #[doc(hidden)]
    pub symbol_has_tail: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SharedRootCandidateProbe {
    first_symbol_digest: [u8; 32],
    symbol_fixed_count: usize,
    symbol_has_tail: bool,
}

#[derive(Clone, Copy, Debug)]
struct RawCandidateMatch {
    mount: SelectedResolutionMountOrdinal,
    path_key: i64,
    path_digest: [u8; 32],
}

impl RawCandidateMatch {
    fn from_row(row: &Row<'_>) -> StoreResult<Self> {
        let (mount, path_key, path_digest) = candidate_match_identity_from_row(
            row,
            "candidate match mount",
            "candidate path key",
            "candidate path digest",
        )?;
        Ok(Self {
            mount,
            path_key,
            path_digest,
        })
    }
}

struct RawBoundaryCandidateMatch {
    mount: SelectedResolutionMountOrdinal,
    path_key: i64,
    path_digest: [u8; 32],
    probe_ordinal: usize,
}

impl RawBoundaryCandidateMatch {
    fn from_row(row: &Row<'_>) -> StoreResult<Self> {
        let (mount, path_key, path_digest) = candidate_match_identity_from_row(
            row,
            "boundary candidate mount",
            "boundary candidate path key",
            "boundary candidate path digest",
        )?;
        Ok(Self {
            mount,
            path_key,
            path_digest,
            probe_ordinal: usize_from_nonnegative(row, 4, "boundary candidate probe ordinal")?,
        })
    }
}

fn candidate_match_identity_from_row(
    row: &Row<'_>,
    mount_label: &str,
    path_key_label: &str,
    path_digest_label: &str,
) -> StoreResult<(SelectedResolutionMountOrdinal, i64, [u8; 32])> {
    Ok((
        mount_ordinal(row, 1, mount_label)?,
        nonnegative_i64(row, 2, path_key_label)?,
        required_digest(row, 3, path_digest_label)?,
    ))
}

#[derive(Debug)]
struct RawSharedRootSemantic {
    blob_id: i64,
    semantic_key: i64,
    mount: SelectedResolutionMountOrdinal,
}

impl RawSharedRootSemantic {
    fn from_row(row: &Row<'_>) -> StoreResult<Self> {
        Ok(Self {
            blob_id: nonnegative_i64(row, 1, "shared-root semantic blob")?,
            semantic_key: nonnegative_i64(row, 2, "shared-root semantic key")?,
            mount: mount_ordinal(row, 3, "shared-root representative mount")?,
        })
    }
}

#[derive(Debug)]
struct RawSharedRootCandidateMatch {
    mount: SelectedResolutionMountOrdinal,
    blob_id: i64,
    path_key: i64,
    path_digest: [u8; 32],
}

impl RawSharedRootCandidateMatch {
    fn from_row(row: &Row<'_>) -> StoreResult<Self> {
        Ok(Self {
            mount: mount_ordinal(row, 1, "shared-root wildcard mount")?,
            blob_id: nonnegative_i64(row, 2, "shared-root wildcard blob")?,
            path_key: nonnegative_i64(row, 3, "shared-root wildcard path key")?,
            path_digest: required_digest(row, 4, "shared-root wildcard path digest")?,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct SharedRootCandidateCursor {
    blob_id: i64,
    path_key: i64,
}

impl SharedRootCandidateCursor {
    fn advance(self, blob_id: i64, path_key: i64) -> StoreResult<Self> {
        if (blob_id, path_key) <= (self.blob_id, self.path_key) {
            return Err(invalid_fact(format!(
                "shared-root wildcard page did not advance after ({}, {})",
                self.blob_id, self.path_key
            )));
        }
        Ok(Self { blob_id, path_key })
    }
}

struct CandidateMatchPage<'names> {
    rows: Vec<BatchCandidateMatch>,
    maximum_rows: usize,
    identities: IdentityStage<'names>,
    // A selected mount inventory has unique fragments, and each physical path
    // occurs in exactly one of the disjoint keyed/wildcard query buckets. A
    // page-local check therefore proves the bounded publisher did not repeat a
    // logical result without retaining an unbounded operation-wide set.
    returned: BTreeSet<(usize, CandidatePathIdentity)>,
    validate_after_publish: bool,
}

impl<'names> CandidateMatchPage<'names> {
    fn new(
        maximum_rows: usize,
        names: &'names dyn crate::analyzer::resolution::SharedNameInterner,
    ) -> Self {
        assert!((1..=MAX_SOURCE_ROWS_PER_BATCH).contains(&maximum_rows));
        Self {
            rows: Vec::with_capacity(maximum_rows),
            maximum_rows,
            identities: IdentityStage::new(names),
            returned: BTreeSet::new(),
            validate_after_publish: false,
        }
    }

    fn len(&self) -> usize {
        self.rows.len()
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        source: &SelectedResolutionLexicalSource<'_, '_>,
        request_ordinal: usize,
        mount: &SelectedResolutionMountRecord,
        path_key: i64,
        path_digest: [u8; 32],
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<Option<CandidatePageVisit>> {
        if cancellation.is_cancelled() {
            return Ok(Some(CandidatePageVisit::Cancelled));
        }
        let path = self.identities.path(mount, path_key, path_digest)?;
        let candidate = CandidatePathIdentity::new(mount.fragment_id(), path);
        if !self.returned.insert((request_ordinal, candidate)) {
            return Err(invalid_fact(format!(
                "candidate request {request_ordinal} returned duplicate {candidate:?}"
            )));
        }
        self.rows
            .push(BatchCandidateMatch::new(candidate, request_ordinal));
        if self.rows.len() != self.maximum_rows {
            return Ok(None);
        }
        if cancellation.is_cancelled() {
            return Ok(Some(CandidatePageVisit::Cancelled));
        }
        let keep_going = visitor(&self.rows)?;
        if self.validate_after_publish && !source.validate_selected_interiors(cancellation)? {
            return Ok(Some(CandidatePageVisit::Cancelled));
        }
        if cancellation.is_cancelled() {
            return Ok(Some(CandidatePageVisit::Cancelled));
        }
        if !keep_going {
            return Ok(Some(CandidatePageVisit::Stopped));
        }
        self.rows.clear();
        self.returned.clear();
        Ok(None)
    }

    fn finish(
        self,
        source: &SelectedResolutionLexicalSource<'_, '_>,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<CandidatePageVisit> {
        if cancellation.is_cancelled() {
            return Ok(CandidatePageVisit::Cancelled);
        }
        if !self.rows.is_empty() {
            let keep_going = visitor(&self.rows)?;
            if self.validate_after_publish && !source.validate_selected_interiors(cancellation)? {
                return Ok(CandidatePageVisit::Cancelled);
            }
            if cancellation.is_cancelled() {
                return Ok(CandidatePageVisit::Cancelled);
            }
            if !keep_going {
                return Ok(CandidatePageVisit::Stopped);
            }
        }
        Ok(if cancellation.is_cancelled() {
            CandidatePageVisit::Cancelled
        } else {
            CandidatePageVisit::Exhausted
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum CandidatePageVisit {
    Exhausted,
    Stopped,
    Cancelled,
}

fn candidate_completion_after_visit(
    request_count: usize,
    completion: BatchCandidateCompletionOutcome,
    visit: CandidatePageVisit,
    cancellation: &CancellationToken,
) -> StoreResult<BatchCandidateCompletionOutcome> {
    if !matches!(visit, CandidatePageVisit::Cancelled) && !cancellation.is_cancelled() {
        return Ok(completion);
    }
    Ok(BatchCandidateCompletionOutcome::new(
        request_count,
        with_cancelled(completion.unconditional_completion().clone()),
        completion.branch_completions().iter().cloned(),
    ))
}

#[derive(Debug, Clone, Copy)]
struct LocalPathRequest {
    request_ordinal: usize,
    candidate: CandidatePathIdentity,
    mount: SelectedResolutionMountOrdinal,
    path_key: ResolutionLocalKey,
}

#[derive(Debug)]
struct RawPathHead {
    blob_id: i64,
    request_ordinal: usize,
    mount: SelectedResolutionMountOrdinal,
    path_key: i64,
    path_digest: [u8; 32],
    start_node: RawNodeCoordinate,
    end_node: RawNodeCoordinate,
    start_symbol_tail: RawVariableCoordinate,
    end_symbol_tail: RawVariableCoordinate,
    completion_kind: String,
    start_symbol_count: usize,
    end_symbol_count: usize,
    start_first_symbol: RawSemanticCoordinate,
    end_first_symbol: RawSemanticCoordinate,
    body: String,
    semantic_catalog: Option<String>,
    node_catalog: Option<String>,
    variable_catalog: Option<String>,
    path_catalog: Option<String>,
}

impl RawPathHead {
    fn from_row(row: &Row<'_>) -> StoreResult<Self> {
        Ok(Self {
            blob_id: row.get(0)?,
            request_ordinal: usize_from_nonnegative(row, 1, "path request ordinal")?,
            mount: mount_ordinal(row, 2, "path head mount")?,
            path_key: nonnegative_i64(row, 3, "path head key")?,
            path_digest: required_digest(row, 4, "path head digest")?,
            start_node: RawNodeCoordinate::from_row(row, 5, 6, 7, "start node")?,
            end_node: RawNodeCoordinate::from_row(row, 8, 9, 10, "end node")?,
            start_symbol_tail: RawVariableCoordinate::from_row(row, 11, 12, "start symbol tail")?,
            end_symbol_tail: RawVariableCoordinate::from_row(row, 13, 14, "end symbol tail")?,
            completion_kind: row.get(15)?,
            start_symbol_count: usize_from_nonnegative(row, 16, "start symbol count")?,
            end_symbol_count: usize_from_nonnegative(row, 17, "end symbol count")?,
            start_first_symbol: RawSemanticCoordinate::from_row(
                row,
                18,
                19,
                20,
                "start first symbol",
            )?,
            end_first_symbol: RawSemanticCoordinate::from_row(row, 21, 22, 23, "end first symbol")?,
            body: row.get(24)?,
            semantic_catalog: row.get(25)?,
            node_catalog: row.get(26)?,
            variable_catalog: row.get(27)?,
            path_catalog: row.get(28)?,
        })
    }

    fn mount(
        self,
        source: &SelectedResolutionLexicalSource<'_, '_>,
        request: &LocalPathRequest,
        catalog: &RawPathIdentityCatalog,
        identities: &mut IdentityStage<'_>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<(CandidatePathIdentity, PartialPath)>> {
        if self.mount != request.mount || self.path_key != request.path_key.get() {
            return Err(invalid_fact(format!(
                "path request {} returned coordinate ({}, {}) instead of ({}, {})",
                request.request_ordinal,
                self.mount.get(),
                self.path_key,
                request.mount.get(),
                request.path_key.get()
            )));
        }
        let mount = &*source.mount(self.mount)?;
        let catalog_path_digest = catalog.path_digest(self.path_key)?;
        if catalog_path_digest != self.path_digest {
            return Err(invalid_fact(format!(
                "path head digest disagrees with the body identity catalog for key {}",
                self.path_key
            )));
        }
        let path = identities.path(mount, self.path_key, self.path_digest)?;
        if path != request.candidate.path() || mount.fragment_id() != request.candidate.fragment() {
            return Err(invalid_fact(format!(
                "path head does not reconstruct requested candidate {:?}",
                request.candidate
            )));
        }
        let body = serde_json::from_str::<RawPartialPathBody>(&self.body)
            .map_err(|error| invalid_fact(format!("invalid partial-path JSON body: {error}")))?;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let start_first_symbol = self.start_first_symbol.mount(mount, identities)?;
        let end_first_symbol = self.end_first_symbol.mount(mount, identities)?;
        let start = body.start.mount(
            self.start_node.mount(mount, identities)?,
            self.start_symbol_tail.mount(mount, identities)?,
            self.start_symbol_count,
            start_first_symbol,
            mount,
            catalog,
            identities,
            cancellation,
        )?;
        let Some(start) = start else {
            return Ok(None);
        };
        let end = body.end.mount(
            self.end_node.mount(mount, identities)?,
            self.end_symbol_tail.mount(mount, identities)?,
            self.end_symbol_count,
            end_first_symbol,
            mount,
            catalog,
            identities,
            cancellation,
        )?;
        let Some(end) = end else {
            return Ok(None);
        };
        let mut precedence = Vec::with_capacity(body.precedence.len());
        for raw in body.precedence {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let tier = PrecedenceTier::from_label(&raw.tier).ok_or_else(|| {
                invalid_fact(format!("unknown path precedence tier {:?}", raw.tier))
            })?;
            namespace_from_label(&raw.namespace)?;
            precedence.push(PrecedenceStep {
                tier,
                ordinal: raw.ordinal,
                semantic: catalog.mount_semantic(raw.semantic, mount, identities)?,
            });
        }
        let mut witness = Vec::with_capacity(body.witness.len());
        for raw in body.witness {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            witness.push(raw.mount(mount, catalog, identities)?);
        }
        let mut reasons = BTreeSet::new();
        for raw in body.reasons {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let reason = raw.mount(mount, catalog, identities)?;
            if !reasons.insert(reason) {
                return Err(invalid_fact(format!(
                    "path {} repeats completion reason {reason:?}",
                    request.candidate.path()
                )));
            }
        }
        let completion = completion_from_parent(
            &self.completion_kind,
            reasons.len(),
            reasons,
            "candidate path",
        )?;
        let Some(path) = PartialPath::new_with_poll(
            start,
            end,
            precedence.into_boxed_slice(),
            witness.into_boxed_slice(),
            completion,
            &mut || cancellation.is_cancelled(),
        ) else {
            return Ok(None);
        };
        Ok(Some((request.candidate, path)))
    }
}

#[derive(Debug, Deserialize)]
struct RawPartialPathBody {
    start: RawPathBodyEndpoint,
    end: RawPathBodyEndpoint,
    precedence: Vec<RawPathBodyPrecedence>,
    witness: Vec<RawPathBodyWitness>,
    reasons: Vec<RawPathBodyCompletionReason>,
}

#[derive(Debug, Deserialize)]
struct RawPathBodyEndpoint {
    symbols: Vec<RawPathBodySymbol>,
    scopes: Vec<RawPathBodyNode>,
    scope_tail: Option<i64>,
}

impl RawPathBodyEndpoint {
    #[allow(clippy::too_many_arguments)]
    fn mount(
        self,
        node: BindingNodeId,
        symbol_tail: Option<StackVariableId>,
        expected_symbol_count: usize,
        expected_first_symbol: Option<SemanticId>,
        mount: &SelectedResolutionMountRecord,
        catalog: &RawPathIdentityCatalog,
        identities: &mut IdentityStage<'_>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<EndpointSignature>> {
        if self.symbols.len() != expected_symbol_count {
            return Err(invalid_fact(format!(
                "partial-path body has {} symbols but its head declares {expected_symbol_count}",
                self.symbols.len()
            )));
        }
        let mut symbols = Vec::with_capacity(self.symbols.len());
        for raw in self.symbols {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            symbols.push(raw.mount(mount, catalog, identities)?);
        }
        if symbols.first().map(PartialScopedSymbol::symbol) != expected_first_symbol {
            return Err(invalid_fact(
                "partial-path body's first symbol disagrees with its indexed head predicate",
            ));
        }
        let mut scopes = Vec::with_capacity(self.scopes.len());
        for raw in self.scopes {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            scopes.push(raw.mount(mount, catalog, identities)?);
        }
        let scope_tail = self
            .scope_tail
            .map(|key| catalog.mount_variable(key, mount, identities))
            .transpose()?;
        Ok(Some(EndpointSignature::new_scoped(
            node,
            StackPattern::new(symbols, symbol_tail),
            StackPattern::new(scopes, scope_tail),
        )))
    }
}

#[derive(Debug, Deserialize)]
struct RawPathBodySymbol {
    symbol: i64,
    scopes: Option<Vec<RawPathBodyNode>>,
    scope_tail: Option<i64>,
}

impl RawPathBodySymbol {
    fn mount(
        self,
        mount: &SelectedResolutionMountRecord,
        catalog: &RawPathIdentityCatalog,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<PartialScopedSymbol> {
        let symbol = catalog.mount_semantic(self.symbol, mount, identities)?;
        match self.scopes {
            None if self.scope_tail.is_none() => Ok(PartialScopedSymbol::unscoped(symbol)),
            None => Err(invalid_fact(
                "unscoped partial-path symbol carries an attached scope tail",
            )),
            Some(raw_scopes) => {
                let scopes = raw_scopes
                    .into_iter()
                    .map(|raw| raw.mount(mount, catalog, identities))
                    .collect::<StoreResult<Vec<_>>>()?;
                let tail = self
                    .scope_tail
                    .map(|key| catalog.mount_variable(key, mount, identities))
                    .transpose()?;
                Ok(PartialScopedSymbol::scoped(
                    symbol,
                    StackPattern::new(scopes, tail),
                ))
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum RawPathBodyNode {
    Local { key: i64 },
    Boundary { key: i64 },
}

impl RawPathBodyNode {
    fn mount(
        self,
        mount: &SelectedResolutionMountRecord,
        catalog: &RawPathIdentityCatalog,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<BindingNodeId> {
        match self {
            Self::Local { key } => catalog.mount_node(key, mount, identities),
            Self::Boundary { key } => boundary_node_from_key(key),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawPathBodyPrecedence {
    tier: String,
    ordinal: u32,
    namespace: String,
    semantic: i64,
}

#[derive(Debug, Deserialize)]
struct RawPathBodyWitness {
    kind: String,
    node: Option<RawPathBodyNode>,
    semantic: Option<i64>,
    outcome: Option<String>,
    rejection: Option<String>,
    status: Option<String>,
}

impl RawPathBodyWitness {
    fn mount(
        self,
        mount: &SelectedResolutionMountRecord,
        catalog: &RawPathIdentityCatalog,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<WitnessStep> {
        let kind = ResolutionWitnessKind::from_label(&self.kind).ok_or_else(|| {
            invalid_fact(format!("unknown partial-path witness kind {:?}", self.kind))
        })?;
        match (
            kind,
            self.node,
            self.semantic,
            self.outcome,
            self.rejection,
            self.status,
        ) {
            (ResolutionWitnessKind::Node, Some(node), None, None, None, None) => {
                Ok(WitnessStep::Node(node.mount(mount, catalog, identities)?))
            }
            (
                ResolutionWitnessKind::Candidate,
                None,
                Some(semantic),
                Some(outcome),
                rejection,
                None,
            ) => {
                let outcome_kind = CandidateOutcomeKind::from_label(&outcome).ok_or_else(|| {
                    invalid_fact(format!("unknown candidate witness outcome {outcome:?}"))
                })?;
                let outcome = match (outcome_kind, rejection.as_deref()) {
                    (CandidateOutcomeKind::Selected, None) => CandidateOutcome::Selected,
                    (CandidateOutcomeKind::Rejected, Some(reason)) => CandidateOutcome::Rejected(
                        RejectionReason::from_label(reason).ok_or_else(|| {
                            invalid_fact(format!("unknown candidate rejection reason {reason:?}"))
                        })?,
                    ),
                    values => {
                        return Err(invalid_fact(format!(
                            "candidate witness has inconsistent outcome {values:?}"
                        )));
                    }
                };
                Ok(WitnessStep::Candidate {
                    semantic: catalog.mount_semantic(semantic, mount, identities)?,
                    outcome,
                })
            }
            (ResolutionWitnessKind::Boundary, None, Some(semantic), None, None, Some(status)) => {
                let status = BoundaryStatus::from_label(&status).ok_or_else(|| {
                    invalid_fact(format!("unknown witness boundary status {status:?}"))
                })?;
                Ok(WitnessStep::Boundary {
                    semantic: catalog.mount_semantic(semantic, mount, identities)?,
                    status,
                })
            }
            shape => Err(invalid_fact(format!(
                "partial-path witness has inconsistent shape {shape:?}"
            ))),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawPathBodyCompletionReason {
    kind: String,
    path: Option<i64>,
    semantic: Option<i64>,
    status: Option<String>,
}

impl RawPathBodyCompletionReason {
    fn mount(
        self,
        mount: &SelectedResolutionMountRecord,
        catalog: &RawPathIdentityCatalog,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<ResolutionIncompleteReason> {
        let kind = ResolutionCompletionReasonKind::from_label(&self.kind).ok_or_else(|| {
            invalid_fact(format!(
                "unknown partial-path completion reason kind {:?}",
                self.kind
            ))
        })?;
        let (path, semantic, status) = match (kind, self.path, self.semantic, self.status) {
            (ResolutionCompletionReasonKind::CyclicExpansion, Some(path), None, None) => (
                Some(catalog.mount_path(path, mount, identities)?),
                None,
                None,
            ),
            (
                ResolutionCompletionReasonKind::InconsistentPrecedence,
                None,
                Some(semantic),
                None,
            ) => (
                None,
                Some(catalog.mount_semantic(semantic, mount, identities)?),
                None,
            ),
            (ResolutionCompletionReasonKind::OpenBoundary, None, Some(semantic), Some(status)) => {
                let status = BoundaryStatus::from_label(&status).ok_or_else(|| {
                    invalid_fact(format!("unknown resolution boundary status {status:?}"))
                })?;
                (
                    None,
                    Some(catalog.mount_semantic(semantic, mount, identities)?),
                    Some(status),
                )
            }
            (ResolutionCompletionReasonKind::UnsupportedSemantic, None, Some(semantic), None) => (
                None,
                Some(catalog.mount_semantic(semantic, mount, identities)?),
                None,
            ),
            shape => {
                return Err(invalid_fact(format!(
                    "partial-path completion reason has inconsistent shape {shape:?}"
                )));
            }
        };
        Ok(completion_reason(kind, path, semantic, status)
            .expect("validated partial-path completion reason has a valid payload"))
    }
}

#[derive(Debug, Deserialize)]
struct RawSemanticCatalogEntry {
    key: i64,
    space: String,
    digest: String,
}

#[derive(Debug, Deserialize)]
struct RawLocalCatalogEntry {
    key: i64,
    digest: String,
}

struct RawPathIdentityCatalog {
    semantics: BTreeMap<i64, (String, [u8; 32])>,
    nodes: BTreeMap<i64, [u8; 32]>,
    variables: BTreeMap<i64, [u8; 32]>,
    paths: BTreeMap<i64, [u8; 32]>,
}

impl RawPathIdentityCatalog {
    fn path_digest(&self, key: i64) -> StoreResult<[u8; 32]> {
        self.paths
            .get(&key)
            .copied()
            .ok_or_else(|| invalid_fact(format!("partial-path body names absent path key {key}")))
    }

    fn mount_semantic(
        &self,
        key: i64,
        mount: &SelectedResolutionMountRecord,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<SemanticId> {
        let (space, digest) = self.semantics.get(&key).ok_or_else(|| {
            invalid_fact(format!("partial-path body names absent semantic key {key}"))
        })?;
        identities.semantic(mount, key, space.clone(), *digest)
    }

    fn mount_node(
        &self,
        key: i64,
        mount: &SelectedResolutionMountRecord,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<BindingNodeId> {
        let digest = self.nodes.get(&key).copied().ok_or_else(|| {
            invalid_fact(format!("partial-path body names absent node key {key}"))
        })?;
        identities.node(mount, key, digest)
    }

    fn mount_variable(
        &self,
        key: i64,
        mount: &SelectedResolutionMountRecord,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<StackVariableId> {
        let digest = self.variables.get(&key).copied().ok_or_else(|| {
            invalid_fact(format!(
                "partial-path body names absent stack-variable key {key}"
            ))
        })?;
        identities.variable(mount, key, digest)
    }

    fn mount_path(
        &self,
        key: i64,
        mount: &SelectedResolutionMountRecord,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<PartialPathId> {
        identities.path(mount, key, self.path_digest(key)?)
    }
}

#[derive(Debug)]
struct RawSemanticCoordinate {
    key: Option<i64>,
    space: Option<String>,
    digest: Option<[u8; 32]>,
}

impl RawSemanticCoordinate {
    fn from_row(
        row: &Row<'_>,
        key: usize,
        space: usize,
        digest: usize,
        description: &str,
    ) -> StoreResult<Self> {
        Ok(Self {
            key: optional_nonnegative_i64(row, key, description)?,
            space: row.get(space)?,
            digest: optional_digest(row, digest, description)?,
        })
    }

    fn mount(
        self,
        mount: &SelectedResolutionMountRecord,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<Option<SemanticId>> {
        mount_optional_semantic(identities, mount, self.key, self.space, self.digest)
    }
}

#[derive(Debug)]
struct RawNodeCoordinate {
    key: Option<i64>,
    digest: Option<[u8; 32]>,
    boundary_key: Option<i64>,
}

impl RawNodeCoordinate {
    fn from_row(
        row: &Row<'_>,
        key: usize,
        digest: usize,
        boundary_key: usize,
        description: &str,
    ) -> StoreResult<Self> {
        Ok(Self {
            key: optional_nonnegative_i64(row, key, description)?,
            digest: optional_digest(row, digest, description)?,
            boundary_key: optional_nonnegative_i64(row, boundary_key, description)?,
        })
    }

    fn mount(
        self,
        mount: &SelectedResolutionMountRecord,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<BindingNodeId> {
        self.mount_optional(mount, identities)?
            .ok_or_else(|| invalid_fact("required path node coordinate is absent"))
    }

    fn mount_optional(
        self,
        mount: &SelectedResolutionMountRecord,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<Option<BindingNodeId>> {
        let local = optional_key_digest(self.key, self.digest, "path node")?
            .map(|(key, digest)| identities.node(mount, key, digest))
            .transpose()?;
        let boundary = self.boundary_key.map(boundary_node_from_key).transpose()?;
        match (local, boundary) {
            (None, None) => Ok(None),
            (Some(node), None) | (None, Some(node)) => Ok(Some(node)),
            (Some(_), Some(_)) => Err(invalid_fact(
                "path node names both a local and universal-boundary coordinate",
            )),
        }
    }
}

#[derive(Debug)]
struct RawVariableCoordinate {
    key: Option<i64>,
    digest: Option<[u8; 32]>,
}

impl RawVariableCoordinate {
    fn from_row(row: &Row<'_>, key: usize, digest: usize, description: &str) -> StoreResult<Self> {
        Ok(Self {
            key: optional_nonnegative_i64(row, key, description)?,
            digest: optional_digest(row, digest, description)?,
        })
    }

    fn mount(
        self,
        mount: &SelectedResolutionMountRecord,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<Option<StackVariableId>> {
        match (self.key, self.digest) {
            (None, None) => Ok(None),
            (Some(key), Some(digest)) => identities.variable(mount, key, digest).map(Some),
            values => Err(invalid_fact(format!(
                "stack variable key and digest disagree: {values:?}"
            ))),
        }
    }
}

#[derive(Clone, Copy)]
struct LocalSemanticRequest {
    request_ordinal: usize,
    query: ResolutionQuery,
    mount: SelectedResolutionMountOrdinal,
    semantic_key: ResolutionLocalKey,
}

#[derive(Clone, Copy)]
struct LocalNodeRequest {
    request_ordinal: usize,
    mount: SelectedResolutionMountOrdinal,
    node_key: ResolutionLocalKey,
}

enum ReferenceCompletionBatchRead {
    Exhausted(Vec<ResolutionCompletion>),
    Cancelled(ResolutionCompletion),
}

#[derive(Debug)]
struct RawReferenceHead {
    request_ordinal: usize,
    mount: SelectedResolutionMountOrdinal,
    semantic_key: i64,
    semantic_space: String,
    semantic_digest: [u8; 32],
    node_key: i64,
    node_digest: [u8; 32],
    site: Option<i64>,
    namespace: Option<String>,
    site_kind: Option<String>,
    start_byte: Option<i64>,
    end_byte: Option<i64>,
    unqualified: Option<i64>,
    owner_known: i64,
    owner_key: Option<i64>,
    owner_space: Option<String>,
    owner_digest: Option<[u8; 32]>,
    callable_receiver_origin: Option<String>,
    completion_kind: String,
    expected_reason_count: usize,
}

impl RawReferenceHead {
    fn from_row(row: &Row<'_>, request_ordinal: usize, base: usize) -> StoreResult<Self> {
        Ok(Self {
            request_ordinal,
            mount: mount_ordinal(row, base, "reference mount")?,
            semantic_key: nonnegative_i64(row, base + 1, "reference semantic key")?,
            semantic_space: row.get(base + 2)?,
            semantic_digest: required_digest(row, base + 3, "reference semantic digest")?,
            node_key: nonnegative_i64(row, base + 4, "reference node key")?,
            node_digest: required_digest(row, base + 5, "reference node digest")?,
            site: row.get(base + 6)?,
            namespace: row.get(base + 7)?,
            site_kind: row.get(base + 8)?,
            start_byte: row.get(base + 9)?,
            end_byte: row.get(base + 10)?,
            unqualified: row.get(base + 11)?,
            owner_known: row.get(base + 12)?,
            owner_key: optional_nonnegative_i64(row, base + 13, "reference owner key")?,
            owner_space: row.get(base + 14)?,
            owner_digest: optional_digest(row, base + 15, "reference owner digest")?,
            callable_receiver_origin: row.get(base + 16)?,
            completion_kind: row.get(base + 17)?,
            expected_reason_count: usize_from_nonnegative(
                row,
                base + 18,
                "reference expected reason count",
            )?,
        })
    }

    fn semantic(
        &self,
        source: &SelectedResolutionLexicalSource<'_, '_>,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<SemanticId> {
        identities.semantic(
            &*source.mount(self.mount)?,
            self.semantic_key,
            self.semantic_space.clone(),
            self.semantic_digest,
        )
    }

    fn mount(
        self,
        source: &SelectedResolutionLexicalSource<'_, '_>,
        query: ResolutionQuery,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<DecodedReferenceHead> {
        let mount = &*source.mount(self.mount)?;
        if self.semantic_space != "fragment_local" {
            return Err(invalid_fact(format!(
                "reference node uses nonlocal semantic identity space {:?}",
                self.semantic_space
            )));
        }
        let semantic = identities.semantic(
            mount,
            self.semantic_key,
            self.semantic_space,
            self.semantic_digest,
        )?;
        if semantic != query.reference() {
            return Err(invalid_fact(format!(
                "reference head semantic {semantic} disagrees with query {}",
                query.reference()
            )));
        }
        let node = identities.node(mount, self.node_key, self.node_digest)?;
        let owner = mount_optional_semantic(
            identities,
            mount,
            self.owner_key,
            self.owner_space,
            self.owner_digest,
        )?;
        let site_metadata = reference_site_metadata(
            self.site,
            self.namespace,
            self.site_kind,
            self.start_byte,
            self.end_byte,
            self.unqualified,
            self.owner_known,
            owner,
            self.callable_receiver_origin,
        )?;
        Ok(DecodedReferenceHead {
            mount: self.mount,
            fragment: mount.fragment_id(),
            semantic_key: self.semantic_key,
            semantic,
            node_key: self.node_key,
            node,
            site_metadata,
            completion_kind: self.completion_kind,
            expected_reason_count: self.expected_reason_count,
        })
    }
}

#[derive(Clone)]
struct DecodedReferenceHead {
    mount: SelectedResolutionMountOrdinal,
    fragment: BindingFragmentId,
    semantic_key: i64,
    semantic: SemanticId,
    node_key: i64,
    node: BindingNodeId,
    site_metadata: Option<FactReferenceSiteMetadata>,
    completion_kind: String,
    expected_reason_count: usize,
}

#[derive(Debug)]
struct RawDefinitionNode {
    request_ordinal: usize,
    mount: SelectedResolutionMountOrdinal,
    node_key: i64,
    node_digest: [u8; 32],
}

impl RawDefinitionNode {
    fn from_row(row: &Row<'_>) -> StoreResult<Option<Self>> {
        ensure_selected_interior(row, 0, "definition lookup")?;
        if row.get::<_, Option<i64>>(3)?.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            request_ordinal: usize_from_nonnegative(row, 1, "definition request ordinal")?,
            mount: mount_ordinal(row, 2, "definition mount")?,
            node_key: nonnegative_i64(row, 3, "definition node key")?,
            node_digest: required_digest(row, 4, "definition node digest")?,
        }))
    }
}

#[derive(Debug)]
struct RawEndpointClassification {
    local_request_ordinal: usize,
    kind: String,
    semantic_key: Option<i64>,
    semantic_space: Option<String>,
    semantic_digest: Option<[u8; 32]>,
    member_owner_key: Option<i64>,
    member_owner_space: Option<String>,
    member_owner_digest: Option<[u8; 32]>,
}

impl RawEndpointClassification {
    fn from_row(row: &Row<'_>) -> StoreResult<Self> {
        ensure_selected_interior(row, 0, "endpoint classification")?;
        if row.get::<_, Option<i64>>(3)?.is_none() {
            return Err(invalid_fact(
                "endpoint classification names a missing selected node",
            ));
        }
        Ok(Self {
            local_request_ordinal: usize_from_nonnegative(
                row,
                1,
                "endpoint local request ordinal",
            )?,
            kind: row.get(4)?,
            semantic_key: optional_nonnegative_i64(row, 5, "endpoint semantic key")?,
            semantic_space: row.get(6)?,
            semantic_digest: optional_digest(row, 7, "endpoint semantic digest")?,
            member_owner_key: optional_nonnegative_i64(row, 8, "member-scope owner key")?,
            member_owner_space: row.get(9)?,
            member_owner_digest: optional_digest(row, 10, "member-scope owner digest")?,
        })
    }
}

/// Reject invalid persisted receiver metadata before constructing a trusted site.
pub(super) fn validate_reference_receiver_origin(
    site_kind: ResolutionSiteKind,
    origin: Option<ResolutionCallableReceiverOrigin>,
) -> StoreResult<()> {
    if !site_kind.permits_receiver_origin(origin) {
        return Err(StoreError::corrupt(format!(
            "invalid reference receiver origin: {site_kind:?}, {origin:?}"
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reference_site_metadata(
    site: Option<i64>,
    namespace: Option<String>,
    site_kind: Option<String>,
    start_byte: Option<i64>,
    end_byte: Option<i64>,
    unqualified: Option<i64>,
    owner_known: i64,
    owner: Option<SemanticId>,
    callable_receiver_origin: Option<String>,
) -> StoreResult<Option<FactReferenceSiteMetadata>> {
    let reference_owner = match (owner_known, owner) {
        (0, None) => None,
        (1, owner) => Some(owner),
        (0, Some(owner)) => {
            return Err(invalid_fact(format!(
                "unknown reference owner carries semantic {owner}"
            )));
        }
        (known, _) => {
            return Err(invalid_fact(format!(
                "reference owner-known flag must be 0 or 1, found {known}"
            )));
        }
    };
    let callable_receiver_origin = callable_receiver_origin
        .as_deref()
        .map(callable_receiver_origin_from_label)
        .transpose()?;
    let Some(site) = site else {
        if namespace.is_some()
            || site_kind.is_some()
            || start_byte.is_some()
            || end_byte.is_some()
            || unqualified.is_some()
            || reference_owner.is_some()
            || callable_receiver_origin.is_some()
        {
            return Err(invalid_fact(
                "reference without a source site carries partial metadata",
            ));
        }
        return Ok(None);
    };
    let site = u32::try_from(site)
        .map(ResolutionSiteId::new)
        .map_err(|_| invalid_fact(format!("reference source site is outside u32: {site}")))?;
    let namespace = namespace
        .as_deref()
        .ok_or_else(|| invalid_fact("reference site omits namespace"))
        .and_then(namespace_from_label)?;
    let site_kind = site_kind
        .as_deref()
        .ok_or_else(|| invalid_fact("reference site omits site kind"))
        .and_then(site_kind_from_label)?;
    let start_byte = start_byte
        .and_then(|value| usize::try_from(value).ok())
        .ok_or_else(|| invalid_fact("reference site has invalid start byte"))?;
    let end_byte = end_byte
        .and_then(|value| usize::try_from(value).ok())
        .ok_or_else(|| invalid_fact("reference site has invalid end byte"))?;
    let unqualified = match unqualified {
        Some(0) => false,
        Some(1) => true,
        value => {
            return Err(invalid_fact(format!(
                "reference unqualified flag must be 0 or 1, found {value:?}"
            )));
        }
    };
    if start_byte > end_byte {
        return Err(invalid_fact(format!(
            "reference source range is reversed: {start_byte}..{end_byte}"
        )));
    }
    validate_reference_receiver_origin(site_kind, callable_receiver_origin)?;
    if callable_receiver_origin
        .is_some_and(|origin| !origin.is_reference_valid(namespace, site_kind, unqualified))
    {
        return Err(invalid_fact(
            "receiver origin belongs to an invalid callable or field reference",
        ));
    }
    Ok(Some(FactReferenceSiteMetadata::new(
        site,
        namespace,
        site_kind,
        start_byte,
        end_byte,
        unqualified,
        reference_owner,
        callable_receiver_origin,
    )))
}

fn site_kind_from_label(label: &str) -> StoreResult<ResolutionSiteKind> {
    ResolutionSiteKind::from_label(label)
        .ok_or_else(|| invalid_fact(format!("unknown resolution site kind {label:?}")))
}

fn callable_receiver_origin_from_label(
    label: &str,
) -> StoreResult<ResolutionCallableReceiverOrigin> {
    ResolutionCallableReceiverOrigin::from_label(label)
        .ok_or_else(|| invalid_fact(format!("unknown callable receiver origin {label:?}")))
}

fn completion_from_parent(
    kind: &str,
    decoded: usize,
    reasons: BTreeSet<ResolutionIncompleteReason>,
    description: &str,
) -> StoreResult<ResolutionCompletion> {
    let kind = ResolutionCompletionKind::from_label(kind)
        .ok_or_else(|| invalid_fact(format!("unknown {description} completion kind {kind:?}")))?;
    match (kind, decoded) {
        (ResolutionCompletionKind::Complete, 0) => Ok(ResolutionCompletion::Complete),
        (ResolutionCompletionKind::Complete, count) => Err(invalid_fact(format!(
            "complete {description} carries {count} incompleteness rows"
        ))),
        (ResolutionCompletionKind::Incomplete, 0) => Err(invalid_fact(format!(
            "incomplete {description} has no incompleteness row"
        ))),
        (ResolutionCompletionKind::Incomplete, _) => Ok(completion_from_set(reasons)),
    }
}

fn combine_evidence(
    completions: impl IntoIterator<Item = ResolutionCompletion>,
) -> ResolutionCompletion {
    let mut evidence = crate::analyzer::resolution::ResolutionCompletionAccumulator::default();
    for completion in completions {
        evidence.include(&completion);
    }
    evidence.finish()
}

fn with_cancelled(completion: ResolutionCompletion) -> ResolutionCompletion {
    combine_evidence([
        completion,
        crate::analyzer::resolution::cancelled_completion(),
    ])
}

/// One candidate page's decoded identities, checked against each other.
///
/// This used to be a staging area for the operation rebaser: every identity a
/// page decoded was registered there when the page published, so that a later
/// reader could map the runtime ID back to its storage coordinate. A runtime
/// ID now names its own mount, and a persisted node, path or stack variable
/// carries its local key in its own last eight bytes, so there is nothing to
/// hand on. What is left is worth keeping on its own: one coordinate of one
/// mount names one identity, and a page that decodes the same coordinate
/// twice with different identities has read inconsistent rows.
pub(super) struct IdentityStage<'names> {
    /// Where a persisted shared semantic's stored digest becomes the id the
    /// heap holds. It is the request's own memoized table, so a name repeated
    /// across a batch's rows is one seek.
    names: &'names dyn crate::analyzer::resolution::SharedNameInterner,
    semantics:
        BTreeMap<(SelectedResolutionMountOrdinal, ResolutionLocalKey), ResolutionSemanticIdentity>,
    nodes: BTreeMap<(SelectedResolutionMountOrdinal, ResolutionLocalKey), ResolutionNodeIdentity>,
    paths: BTreeMap<(SelectedResolutionMountOrdinal, ResolutionLocalKey), ResolutionPathIdentity>,
    variables: BTreeMap<
        (SelectedResolutionMountOrdinal, ResolutionLocalKey),
        ResolutionStackVariableIdentity,
    >,
}

impl<'names> IdentityStage<'names> {
    pub(super) fn new(names: &'names dyn crate::analyzer::resolution::SharedNameInterner) -> Self {
        Self {
            names,
            semantics: BTreeMap::new(),
            nodes: BTreeMap::new(),
            paths: BTreeMap::new(),
            variables: BTreeMap::new(),
        }
    }

    pub(super) fn semantic(
        &mut self,
        mount: &SelectedResolutionMountRecord,
        key: i64,
        space: String,
        digest: [u8; 32],
    ) -> StoreResult<SemanticId> {
        let key = ResolutionLocalKey::new(key);
        let identity = match space.as_str() {
            "fragment_local" => ResolutionSemanticIdentity::fragment_local(digest),
            "shared" => ResolutionSemanticIdentity::shared(self.names.intern(digest)),
            _ => {
                return Err(invalid_fact(format!(
                    "unknown resolution semantic identity space {space:?}"
                )));
            }
        };
        insert_staged_identity(
            &mut self.semantics,
            (mount.ordinal(), key),
            identity,
            "semantic",
        )?;
        // A row's storage-local key is the position the identity occupies in
        // its blob's catalog, and a local runtime id is the mount ordinal and
        // that position. So the key the row already carries *is* the id, and
        // the identity the row also carries is evidence rather than input.
        Ok(identity.mounted(mount.ordinal().get(), local_key_u32(key)?))
    }

    pub(super) fn node(
        &mut self,
        mount: &SelectedResolutionMountRecord,
        key: i64,
        digest: [u8; 32],
    ) -> StoreResult<BindingNodeId> {
        let key = ResolutionLocalKey::new(key);
        let identity = ResolutionNodeIdentity::new(digest);
        insert_staged_identity(&mut self.nodes, (mount.ordinal(), key), identity, "node")?;
        Ok(BindingNodeId::local(
            mount.ordinal().get(),
            local_key_u32(key)?,
        ))
    }

    pub(super) fn path(
        &mut self,
        mount: &SelectedResolutionMountRecord,
        key: i64,
        digest: [u8; 32],
    ) -> StoreResult<PartialPathId> {
        let key = ResolutionLocalKey::new(key);
        let identity = ResolutionPathIdentity::new(digest);
        insert_staged_identity(&mut self.paths, (mount.ordinal(), key), identity, "path")?;
        Ok(PartialPathId::local(
            mount.ordinal().get(),
            local_key_u32(key)?,
        ))
    }

    fn variable(
        &mut self,
        mount: &SelectedResolutionMountRecord,
        key: i64,
        digest: [u8; 32],
    ) -> StoreResult<StackVariableId> {
        let key = ResolutionLocalKey::new(key);
        let identity = ResolutionStackVariableIdentity::new(digest);
        insert_staged_identity(
            &mut self.variables,
            (mount.ordinal(), key),
            identity,
            "stack variable",
        )?;
        Ok(StackVariableId::local(
            mount.ordinal().get(),
            local_key_u32(key)?,
        ))
    }
}

/// One storage-local key as the catalog position it is.
fn local_key_u32(key: ResolutionLocalKey) -> StoreResult<u32> {
    key.try_u32().ok_or_else(|| {
        invalid_fact(format!(
            "a persisted local key is a catalog position and fits u32: {key:?}"
        ))
    })
}

fn insert_staged_identity<Key, Identity>(
    identities: &mut BTreeMap<Key, Identity>,
    key: Key,
    identity: Identity,
    label: &str,
) -> StoreResult<()>
where
    Key: Copy + Ord + std::fmt::Debug,
    Identity: Copy + Eq + std::fmt::Debug,
{
    if let Some(previous) = identities.insert(key, identity)
        && previous != identity
    {
        return Err(invalid_fact(format!(
            "selected resolution {label} coordinate {key:?} has conflicting identities {previous:?} and {identity:?}"
        )));
    }
    Ok(())
}

#[derive(Debug)]
struct RawSemanticSite {
    mount: SelectedResolutionMountOrdinal,
    namespace: String,
    role: String,
    semantic_key: i64,
    semantic_space: String,
    semantic_digest: [u8; 32],
    node_key: i64,
    node_digest: [u8; 32],
}

impl RawSemanticSite {
    fn from_row(row: &Row<'_>, base: usize) -> StoreResult<Self> {
        Ok(Self {
            mount: mount_ordinal(row, base, "semantic site mount")?,
            namespace: row.get(base + 2)?,
            role: row.get(base + 3)?,
            semantic_key: nonnegative_i64(row, base + 4, "semantic site semantic key")?,
            semantic_space: row.get(base + 5)?,
            semantic_digest: required_digest(row, base + 6, "semantic site identity digest")?,
            node_key: nonnegative_i64(row, base + 7, "semantic site node key")?,
            node_digest: required_digest(row, base + 8, "semantic site node digest")?,
        })
    }
}

enum CompletionRead {
    Exhausted(ResolutionCompletion),
    Cancelled(ResolutionCompletion),
}

impl CompletionRead {
    fn completion(&self) -> &ResolutionCompletion {
        match self {
            Self::Exhausted(completion) | Self::Cancelled(completion) => completion,
        }
    }

    fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled(_))
    }
}

#[derive(Debug)]
struct RawCompletionReason {
    position: i64,
    kind: String,
    cyclic_path_key: Option<i64>,
    cyclic_path_digest: Option<[u8; 32]>,
    semantic_key: Option<i64>,
    semantic_space: Option<String>,
    semantic_digest: Option<[u8; 32]>,
    boundary_status: Option<String>,
}

impl RawCompletionReason {
    fn from_gap_row(row: &Row<'_>, base: usize) -> StoreResult<Self> {
        let position = nonnegative_i64(row, base, "gap key")?;
        Self::from_columns(row, position, base + 1, "")
    }

    fn from_columns(
        row: &Row<'_>,
        position: i64,
        kind_column: usize,
        label_prefix: &str,
    ) -> StoreResult<Self> {
        let label = |field: &str| {
            if label_prefix.is_empty() {
                field.to_owned()
            } else {
                format!("{label_prefix} {field}")
            }
        };
        Ok(Self {
            position,
            kind: row.get(kind_column)?,
            cyclic_path_key: optional_nonnegative_i64(
                row,
                kind_column + 1,
                &label("cyclic path key"),
            )?,
            cyclic_path_digest: optional_digest(
                row,
                kind_column + 2,
                &label("cyclic path digest"),
            )?,
            semantic_key: optional_nonnegative_i64(
                row,
                kind_column + 3,
                &label("reason semantic key"),
            )?,
            semantic_space: row.get(kind_column + 4)?,
            semantic_digest: optional_digest(
                row,
                kind_column + 5,
                &label("reason semantic digest"),
            )?,
            boundary_status: row.get(kind_column + 6)?,
        })
    }

    fn mount(
        self,
        mount: &SelectedResolutionMountRecord,
        identities: &mut IdentityStage<'_>,
    ) -> StoreResult<ResolutionIncompleteReason> {
        let path = mount_optional_path(
            identities,
            mount,
            self.cyclic_path_key,
            self.cyclic_path_digest,
        )?;
        let semantic = mount_optional_semantic(
            identities,
            mount,
            self.semantic_key,
            self.semantic_space,
            self.semantic_digest,
        )?;
        incomplete_reason_from_parts(&self.kind, path, semantic, self.boundary_status.as_deref())
    }
}

struct RawCompletionBatchRow {
    mount: SelectedResolutionMountOrdinal,
    mount_ordinal: usize,
    reason: RawCompletionReason,
}

/// One SQL-grouped root completion reason. The source row count is retained
/// so the reader can prove that aggregation did not amplify or invent rows
/// relative to the sealed per-mount candidate count.
struct RawRootCandidateCompletionRow {
    mount: SelectedResolutionMountOrdinal,
    reason: RawCompletionReason,
    reason_count: usize,
    is_fragment_scope: bool,
}

impl RawRootCandidateCompletionRow {
    fn from_row(row: &Row<'_>) -> StoreResult<Self> {
        let scope = row.get::<_, String>(10)?;
        let is_fragment_scope = match scope.as_str() {
            "fragment" => true,
            "endpoint" => false,
            _ => {
                return Err(invalid_fact(format!(
                    "root candidate completion returned unknown coverage scope {scope:?}"
                )));
            }
        };
        Ok(Self {
            mount: mount_ordinal(row, 0, "root candidate completion mount")?,
            reason: RawCompletionReason::from_gap_row(row, 1)?,
            reason_count: usize_from_nonnegative(row, 9, "root candidate completion row count")?,
            is_fragment_scope,
        })
    }
}

impl RawCompletionBatchRow {
    fn from_row(row: &Row<'_>) -> StoreResult<Self> {
        Ok(Self {
            mount: mount_ordinal(row, 1, "selected gap batch mount")?,
            mount_ordinal: usize_from_nonnegative(row, 10, "selected gap batch ordinal")?,
            reason: RawCompletionReason::from_gap_row(row, 2)?,
        })
    }
}

fn completion_from_set(reasons: BTreeSet<ResolutionIncompleteReason>) -> ResolutionCompletion {
    if reasons.is_empty() {
        ResolutionCompletion::Complete
    } else {
        ResolutionCompletion::Incomplete(reasons.into_iter().collect::<Vec<_>>().into())
    }
}

fn namespace_from_label(label: &str) -> StoreResult<ResolutionNamespace> {
    ResolutionNamespace::from_label(label)
        .ok_or_else(|| invalid_fact(format!("unknown resolution namespace {label:?}")))
}

fn mount_optional_path(
    identities: &mut IdentityStage<'_>,
    mount: &SelectedResolutionMountRecord,
    key: Option<i64>,
    digest: Option<[u8; 32]>,
) -> StoreResult<Option<PartialPathId>> {
    optional_key_digest(key, digest, "partial path")?
        .map(|(key, digest)| identities.path(mount, key, digest))
        .transpose()
}

fn optional_key_digest(
    key: Option<i64>,
    digest: Option<[u8; 32]>,
    description: &str,
) -> StoreResult<Option<(i64, [u8; 32])>> {
    match (key, digest) {
        (None, None) => Ok(None),
        (Some(key), Some(digest)) => Ok(Some((key, digest))),
        values => Err(invalid_fact(format!(
            "{description} key and digest disagree: {values:?}"
        ))),
    }
}

fn mount_optional_semantic(
    identities: &mut IdentityStage<'_>,
    mount: &SelectedResolutionMountRecord,
    key: Option<i64>,
    space: Option<String>,
    digest: Option<[u8; 32]>,
) -> StoreResult<Option<SemanticId>> {
    match (key, space, digest) {
        (None, None, None) => Ok(None),
        (Some(key), Some(space), Some(digest)) => {
            identities.semantic(mount, key, space, digest).map(Some)
        }
        values => Err(invalid_fact(format!(
            "semantic key and identity descriptor disagree: {values:?}"
        ))),
    }
}

fn boundary_node_from_key(key: i64) -> StoreResult<BindingNodeId> {
    if key != BindingNodeId::UNIVERSAL_ROOT_BOUNDARY_KEY {
        return Err(invalid_fact(format!(
            "unknown resolution boundary node key {key}"
        )));
    }
    Ok(BindingNodeId::universal_root())
}

fn incomplete_reason_from_parts(
    kind: &str,
    path: Option<PartialPathId>,
    semantic: Option<SemanticId>,
    boundary_status: Option<&str>,
) -> StoreResult<ResolutionIncompleteReason> {
    let kind = ResolutionCompletionReasonKind::from_label(kind)
        .ok_or_else(|| invalid_fact(format!("unknown completion reason kind {kind:?}")))?;
    if !matches!(kind, ResolutionCompletionReasonKind::OpenBoundary) && boundary_status.is_some() {
        return Err(invalid_fact(format!(
            "completion reason {kind:?} has inconsistent local payload"
        )));
    }
    let status = if matches!(kind, ResolutionCompletionReasonKind::OpenBoundary)
        && path.is_none()
        && semantic.is_some()
    {
        boundary_status
            .map(|status| {
                BoundaryStatus::from_label(status).ok_or_else(|| {
                    invalid_fact(format!("unknown resolution boundary status {status:?}"))
                })
            })
            .transpose()?
    } else {
        None
    };
    completion_reason(kind, path, semantic, status).ok_or_else(|| {
        invalid_fact(format!(
            "completion reason {kind:?} has inconsistent local payload"
        ))
    })
}

fn completion_reason(
    kind: ResolutionCompletionReasonKind,
    path: Option<PartialPathId>,
    semantic: Option<SemanticId>,
    status: Option<BoundaryStatus>,
) -> Option<ResolutionIncompleteReason> {
    match (kind, path, semantic, status) {
        (ResolutionCompletionReasonKind::CyclicExpansion, Some(path), None, None) => {
            Some(ResolutionIncompleteReason::CyclicExpansion(path))
        }
        (ResolutionCompletionReasonKind::InconsistentPrecedence, None, Some(semantic), None) => {
            Some(ResolutionIncompleteReason::InconsistentPrecedence(semantic))
        }
        (ResolutionCompletionReasonKind::OpenBoundary, None, Some(semantic), Some(status)) => {
            Some(ResolutionIncompleteReason::OpenBoundary {
                semantic,
                status,
                provenance: None,
            })
        }
        (ResolutionCompletionReasonKind::UnsupportedSemantic, None, Some(semantic), None) => {
            Some(ResolutionIncompleteReason::UnsupportedSemantic(semantic))
        }
        _ => None,
    }
}

/// Is one selected mount inside a root read's mount scope?
///
/// `RustRootHalfMounts::new` sorts and deduplicates the ordinals it collects,
/// so membership is a binary search. The linear `contains` this replaces was
/// evaluated once per unconditional reason, once per boundary branch row and
/// once per candidate position, making a scoped read quadratic in its scope.
fn scope_admits(
    scope: &[SelectedResolutionMountOrdinal],
    mount: SelectedResolutionMountOrdinal,
) -> bool {
    debug_assert!(
        scope.is_sorted(),
        "a root read's mount scope is sorted and deduplicated: {scope:?}"
    );
    scope.binary_search(&mount).is_ok()
}

/// One root read's mount scope as the JSON array `json_each` binds.
fn scope_ordinal_array(scope: &[SelectedResolutionMountOrdinal]) -> String {
    use std::fmt::Write as _;
    let mut array = String::with_capacity(scope.len() * 8 + 2);
    array.push('[');
    for (index, ordinal) in scope.iter().enumerate() {
        let separator = if index == 0 { "" } else { "," };
        write!(array, "{separator}{}", ordinal.get()).expect("writing to a String cannot fail");
    }
    array.push(']');
    array
}

/// One candidate gap header identity column, as the 32-byte digest the schema
/// requires. The `CHECK` constraint holds it on write; this states the same
/// width at the read boundary so a corrupt cache reports the column and the
/// mount instead of passing a short slice into identity construction.
/// One candidate gap header row's reason, as the row states it.
///
/// A local runtime id is its mount's ordinal and the position the identity
/// occupies in that mount's catalog. The header row carries that position in
/// `reason_semantic_key`, so a reader that has the row and the mount has the
/// reason, with nothing to open and nothing to translate.
fn gap_reason_semantic(
    row: &Row<'_>,
    column: usize,
    ordinal: SelectedResolutionMountOrdinal,
    description: &str,
) -> StoreResult<SemanticId> {
    let key = nonnegative_i64(row, column, description)?;
    let key = u32::try_from(key).map_err(|_| {
        invalid_fact(format!(
            "{description} key for mount {ordinal:?} does not fit a local key: {key}"
        ))
    })?;
    Ok(SemanticId::local(ordinal.get(), key))
}

/// A gap names its origin only when its reason row exists. Synthetic rows and
/// rows written before provenance was stored keep the semantic-only reason
/// instead of failing the whole read.
fn coverage_gap_reason(
    semantic: SemanticId,
    origin: Option<crate::analyzer::resolution::LoweringGapOrigin>,
) -> ResolutionIncompleteReason {
    match origin {
        Some(origin) => ResolutionIncompleteReason::from_coverage_gap(semantic, origin),
        None => ResolutionIncompleteReason::UnsupportedSemantic(semantic),
    }
}

fn gap_identity_digest(
    digest: &[u8],
    ordinal: SelectedResolutionMountOrdinal,
    description: &str,
) -> StoreResult<[u8; 32]> {
    digest.try_into().map_err(|_| {
        invalid_fact(format!(
            "{description} identity for mount {ordinal:?} is {} bytes, not 32",
            digest.len()
        ))
    })
}

fn usize_from_nonnegative(row: &Row<'_>, column: usize, description: &str) -> StoreResult<usize> {
    let value = nonnegative_i64(row, column, description)?;
    usize::try_from(value)
        .map_err(|_| invalid_fact(format!("{description} does not fit usize: {value}")))
}

fn reconcile_stage_identity<T: Copy + std::fmt::Debug + PartialEq, I: std::fmt::Debug>(
    fragment: BindingFragmentId,
    identity: &I,
    ordinary: Option<T>,
    staged: Option<T>,
) -> StoreResult<Option<T>> {
    if let (Some(ordinary), Some(staged)) = (ordinary, staged)
        && ordinary != staged
    {
        return Err(invalid_fact(format!(
            "ordinary and stage identity coordinates disagree: {fragment:?}, {identity:?}, {ordinary:?}, {staged:?}"
        )));
    }
    Ok(ordinary.or(staged))
}

fn optional_nonnegative_i64(
    row: &Row<'_>,
    column: usize,
    description: &str,
) -> StoreResult<Option<i64>> {
    row.get::<_, Option<i64>>(column)?
        .map(|value| nonnegative_i64_value(value, description))
        .transpose()
}

fn required_digest(row: &Row<'_>, column: usize, description: &str) -> StoreResult<[u8; 32]> {
    let value = row.get::<_, Vec<u8>>(column)?;
    super::checked_fixed_digest(value).map_err(|length| {
        invalid_fact(format!(
            "{description} must contain 32 bytes, found {length}"
        ))
    })
}

fn optional_digest(
    row: &Row<'_>,
    column: usize,
    description: &str,
) -> StoreResult<Option<[u8; 32]>> {
    row.get::<_, Option<Vec<u8>>>(column)?
        .map(|value| {
            super::checked_fixed_digest(value).map_err(|length| {
                invalid_fact(format!(
                    "{description} must contain 32 bytes, found {length}"
                ))
            })
        })
        .transpose()
}

fn invalid_fact(message: impl Into<String>) -> StoreError {
    StoreError::new(format!(
        "invalid selected resolution fact: {}",
        message.into()
    ))
}

fn ensure_selected_interior(row: &Row<'_>, column: usize, operation: &str) -> StoreResult<()> {
    if row.get::<_, Option<i64>>(column)?.is_none() {
        return Err(StoreError::stale_resolution(format!(
            "selected resolution interior changed during {operation}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod root_prefix_tests {
    use super::*;

    pub(super) fn request(symbols: Vec<SemanticId>) -> BatchCandidateRequest {
        BatchCandidateRequest::new(
            0,
            EndpointSignature::new_scoped(
                BindingNodeId::universal_root(),
                StackPattern::new(
                    symbols
                        .into_iter()
                        .map(PartialScopedSymbol::unscoped)
                        .collect::<Vec<_>>(),
                    None,
                ),
                StackPattern::new(Vec::<BindingNodeId>::new(), None),
            ),
        )
    }

    #[cfg(test)]
    #[test]
    fn root_prefix_uses_stored_alias_and_keeps_unmapped_open_prefix() {
        #[derive(Debug)]
        struct AliasedNames;
        impl crate::analyzer::resolution::SharedNameInterner for AliasedNames {
            fn intern(&self, _: [u8; 32]) -> SharedNameId {
                unimplemented!()
            }
            fn to_persisted(&self, name: SharedNameId) -> Option<SharedNameId> {
                (name == SharedNameId::per_request(7)).then(|| SharedNameId::interned(42))
            }
        }
        let token = CancellationToken::new();
        for (symbols, complete) in [
            (
                vec![SemanticId::shared_name(SharedNameId::per_request(7))],
                1,
            ),
            (
                vec![
                    SemanticId::shared_name(SharedNameId::per_request(7)),
                    SemanticId::shared_name(SharedNameId::per_request(8)),
                ],
                0,
            ),
        ] {
            let encoded = root_candidate_request(
                &AliasedNames,
                0,
                &request(symbols),
                SelectedResolutionMountOrdinal::new(7),
                &token,
            )
            .unwrap();
            let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
            assert_eq!(value[1], "[[null,42,0]]");
            assert_eq!(value[3], complete);
            assert_eq!(
                value[4].as_array().unwrap().len(),
                if complete == 1 { 1 } else { 2 }
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn root_prefix_preparation_is_linear_and_observes_cancellation() {
        let mount = SelectedResolutionMountOrdinal::new(7);
        let cancellation = CancellationToken::new();
        let mut sizes = Vec::new();
        for length in [1024, 2048, 4096] {
            let req = request((0..length).map(|key| SemanticId::local(7, key)).collect());
            let encoded = root_candidate_request(
                crate::analyzer::resolution::test_shared_names(),
                0,
                &req,
                mount,
                &cancellation,
            )
            .unwrap();
            let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
            assert_eq!(value[4].as_array().unwrap().len(), length as usize);
            assert!(encoded.len() < length as usize * 24);
            sizes.push(encoded.len());
        }
        assert!(sizes[2] < sizes[0] * 5, "{sizes:?}");
        cancellation.cancel();
        assert!(
            root_candidate_request(
                crate::analyzer::resolution::test_shared_names(),
                0,
                &request(vec![]),
                mount,
                &cancellation
            )
            .is_none()
        );
        assert!(
            root_candidate_request(
                crate::analyzer::resolution::test_shared_names(),
                0,
                &request(vec![SemanticId::local(7, 0)]),
                mount,
                &cancellation
            )
            .is_none()
        );
    }

    #[cfg(test)]
    #[test]
    fn root_prefix_production_batch_matches_admission_oracle_after_endpoint_decode() {
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        let mount = SelectedResolutionMountOrdinal::new(7);
        let cancellation = CancellationToken::new();
        let alphabet = [(0, false), (1, false), (10, true), (-1, false), (-10, true)];
        let mut sequences = vec![Vec::new()];
        for length in 1..=3 {
            for number in 0usize..alphabet.len().pow(length) {
                let mut number = number;
                sequences.push(
                    (0..length)
                        .map(|_| {
                            let cell = alphabet[number % alphabet.len()];
                            number /= alphabet.len();
                            cell
                        })
                        .collect(),
                );
            }
        }
        let endpoint = |sequence: &Vec<(i64, bool)>, tail: bool| {
            EndpointSignature::new_scoped(
                BindingNodeId::universal_root(),
                StackPattern::new(
                    sequence
                        .iter()
                        .map(|&(id, scoped)| {
                            let id = if id < 0 {
                                SemanticId::shared_name(SharedNameId::interned(-id))
                            } else {
                                SemanticId::local(7, u32::try_from(id).unwrap())
                            };
                            if scoped {
                                PartialScopedSymbol::scoped(
                                    id,
                                    StackPattern::new(Vec::<BindingNodeId>::new(), None),
                                )
                            } else {
                                PartialScopedSymbol::unscoped(id)
                            }
                        })
                        .collect::<Vec<_>>(),
                    tail.then(|| StackVariableId::local(7, 0)),
                ),
                StackPattern::new(Vec::<BindingNodeId>::new(), None),
            )
        };
        let mut candidates = sequences
            .iter()
            .flat_map(|sequence| [false, true].map(|tail| endpoint(sequence, tail)))
            .collect::<Vec<_>>();
        candidates.push(candidates[0].clone()); // Equal endpoints retain distinct path identities.
        let mut requests = candidates
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, e)| BatchCandidateRequest::new(i, e))
            .collect::<Vec<_>>();
        for foreign in [SemanticId::local(8, 1), SemanticId::operation_local(1)] {
            for sequence in &sequences {
                let mut symbols = endpoint(sequence, false).symbols().fixed().to_vec();
                symbols.push(PartialScopedSymbol::unscoped(foreign));
                requests.push(BatchCandidateRequest::new(
                    requests.len(),
                    EndpointSignature::new_scoped(
                        BindingNodeId::universal_root(),
                        StackPattern::new(symbols, None),
                        StackPattern::new(Vec::<BindingNodeId>::new(), None),
                    ),
                ));
            }
        }
        let nonroot_endpoint = EndpointSignature::new_scoped(
            BindingNodeId::local(7, 0),
            StackPattern::new(
                vec![PartialScopedSymbol::unscoped(SemanticId::shared_name(
                    SharedNameId::interned(1),
                ))],
                None,
            ),
            StackPattern::new(Vec::<BindingNodeId>::new(), None),
        );
        let context = PathBodyContext {
            fragment: BindingFragmentId::at_ordinal(7),
        };
        for state in PlannerStatisticsState::BOTH {
            let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            // The fixture isolates path reads; schema seal/FK laws have separate core fixtures.
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            for (path, candidate) in candidates.iter().enumerate() {
                let mut key = RootKeyBuilder::default();
                let symbols = candidate
                    .symbols()
                    .fixed()
                    .iter()
                    .map(|symbol| {
                        let signed = if let Some(id) = symbol.symbol().shared_name_id() {
                            let id = i64::from(id.get());
                            key.push(None, Some(id), symbol.scopes().is_some());
                            -id
                        } else {
                            let id = i64::from(symbol.symbol().local_key().unwrap());
                            key.push(Some(id), None, symbol.scopes().is_some());
                            id
                        };
                        if symbol.scopes().is_some() {
                            serde_json::json!([signed, [], null])
                        } else {
                            serde_json::json!(signed)
                        }
                    })
                    .collect::<Vec<_>>();
                let tail = candidate.symbols().tail().map(|_| 0);
                let body =
                    serde_json::json!([[], null, [], null, symbols, tail, [], null, [], [], []])
                        .to_string();
                conn.execute("INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,body,end_fixed_key,end_open_tail) VALUES(1,?1,-1,0,-1,0,jsonb(?2),?3,?4)", params![path as i64, body, key.finish().0, i64::from(tail.is_some())]).unwrap();
            }
            conn.execute("INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_identity,end_lead_scoped,body) VALUES(1,1000000,-1,0,0,1,0,jsonb('[[],null,[],null,[-1],null,[],null,[],[],[]]'))", []).unwrap();
            state.install(&conn);
            for batch in requests.chunks(MAX_SOURCE_ROWS_PER_BATCH - 2) {
                let encoded = format!(
                    "[{}]",
                    batch
                        .iter()
                        .enumerate()
                        .map(|(ordinal, request)| root_candidate_request(
                            crate::analyzer::resolution::test_shared_names(),
                            ordinal,
                            request,
                            mount,
                            &cancellation
                        )
                        .unwrap())
                        .collect::<Vec<_>>()
                        .join(",")
                );
                let mut statement = conn
                    .prepare(RESOLUTION_REVERSE_CANDIDATE_MATCH_SQL)
                    .unwrap();
                assert_eq!(statement.parameter_count(), 6);
                let keyed = format!("[[{},0,1,null,0]]", batch.len());
                let open = format!("[[{},0]]", batch.len());
                let whole = format!("[[{},0]]", batch.len() + 1);
                let mut rows = statement
                    .query(params![1, keyed, open, whole, encoded, "[]"])
                    .unwrap();
                let mut actual = Vec::new();
                while let Some(row) = rows.next().unwrap() {
                    let ordinal: usize = row.get(0).unwrap();
                    let path: usize = row.get(1).unwrap();
                    let cells: String = row.get(4).unwrap();
                    let decoded = decode_selected_endpoint(
                        &context,
                        row.get(3).unwrap(),
                        &parse_endpoint_cells(&cells).unwrap(),
                    )
                    .unwrap();
                    if ordinal < batch.len() {
                        assert!(
                            batch[ordinal].admits_candidate(&decoded),
                            "{state}: {ordinal} {path}"
                        );
                    } else {
                        assert!(ordinal <= batch.len() + 1);
                        assert_eq!(decoded, nonroot_endpoint);
                        assert_eq!(path, 1000000);
                    }
                    actual.push((ordinal, path));
                }
                actual.sort_unstable();
                let mut expected = batch
                    .iter()
                    .enumerate()
                    .flat_map(|(ordinal, request)| {
                        candidates
                            .iter()
                            .enumerate()
                            .filter_map(move |(path, candidate)| {
                                request
                                    .admits_candidate(candidate)
                                    .then_some((ordinal, path))
                            })
                    })
                    .collect::<Vec<_>>();
                expected.extend([(batch.len(), 1000000), (batch.len() + 1, 1000000)]);
                assert_eq!(actual, expected, "{state}");
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn root_prefix_sql_work_ignores_unrelated_rows_and_cancels_long_seeks() {
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        let mount = SelectedResolutionMountOrdinal::new(7);
        let cancellation = CancellationToken::new();
        let short_request = request(vec![SemanticId::shared_name(SharedNameId::interned(1)); 3]);
        for state in PlannerStatisticsState::BOTH {
            let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            let insert = |path: i64, last: i64| {
                let mut key = RootKeyBuilder::default();
                for id in [1, 1, last] {
                    key.push(None, Some(id), false);
                }
                let body = serde_json::json!([
                    [],
                    null,
                    [],
                    null,
                    [-1, -1, -last],
                    null,
                    [],
                    null,
                    [],
                    [],
                    []
                ])
                .to_string();
                conn.execute("INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_identity,end_lead_scoped,body,end_fixed_key,end_open_tail) VALUES(1,?1,-1,0,-1,1,0,jsonb(?2),?3,0)", params![path, body, key.finish().0]).unwrap();
            };
            insert(0, 1);
            state.install(&conn);
            let measure = |count: usize| {
                let array = format!(
                    "[{}]",
                    (0..count)
                        .map(|ordinal| root_candidate_request(
                            crate::analyzer::resolution::test_shared_names(),
                            ordinal,
                            &short_request,
                            mount,
                            &cancellation
                        )
                        .unwrap())
                        .collect::<Vec<_>>()
                        .join(",")
                );
                let mut statement = conn
                    .prepare(RESOLUTION_REVERSE_CANDIDATE_MATCH_SQL)
                    .unwrap();
                let rows = statement
                    .query_map(params![1, "[]", "[]", "[]", array, "[]"], |row| {
                        Ok((
                            row.get::<_, usize>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, String>(4)?,
                        ))
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(rows.len(), count);
                assert!(
                    rows.iter()
                        .all(|(_, path, body)| *path == 0 && body == "[[-1,-1,-1],null,[],null]")
                );
                statement.get_status(rusqlite::StatementStatus::VmStep)
            };
            let before = [1, 16, 256].map(measure);
            for path in 1..=4096 {
                insert(path, path + 1000);
            }
            state.install(&conn);
            let after = [1, 16, 256].map(measure);
            // A matching row that is no longer the index's final row adds
            // one boundary check per request, not a scan of unrelated rows.
            for ((before, after), requests) in before.into_iter().zip(after).zip([1, 16, 256]) {
                assert!(
                    after <= before + requests,
                    "{state}: unrelated rows added unbounded work: {before} -> {after}"
                );
            }
            eprintln!("root prefix {state} VM work for batches 1/16/256: {after:?}");
            let long = request(vec![
                SemanticId::shared_name(SharedNameId::interned(1));
                4096
            ]);
            let encoded = format!(
                "[{}]",
                root_candidate_request(
                    crate::analyzer::resolution::test_shared_names(),
                    0,
                    &long,
                    mount,
                    &cancellation
                )
                .unwrap()
            );
            let stopped = CancellationToken::new();
            let result = crate::analyzer::store::resolution::with_resolution_read_progress_handler(
                &conn,
                &stopped,
                |conn| {
                    stopped.cancel();
                    let mut statement = conn.prepare(RESOLUTION_REVERSE_CANDIDATE_MATCH_SQL)?;
                    let mut rows = statement.query(params![1, "[]", "[]", "[]", encoded, "[]"])?;
                    while rows.next()?.is_some() {}
                    Ok(())
                },
            );
            assert!(result.unwrap_err().to_string().contains("interrupted"));
            assert_eq!(
                conn.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                    .unwrap(),
                1
            );
        }
    }
}

impl crate::analyzer::resolution::SelectedContextPathSource
    for SelectedResolutionLexicalSource<'_, '_>
{
    fn visit_context_forward_additions(
        &self,
        context: crate::analyzer::resolution::SelectedContextPathToken,
        requests: &[BatchCandidateRequest],
        completion: BatchCandidateCompletionOutcome,
        maximum_page_rows: usize,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_context_additions(
            context,
            requests,
            completion,
            maximum_page_rows,
            cancellation,
            session,
            visitor,
            stage::CONTEXT_FORWARD_CANDIDATES_SQL,
        )
    }

    fn visit_context_reverse_additions(
        &self,
        context: crate::analyzer::resolution::SelectedContextPathToken,
        requests: &[BatchCandidateRequest],
        completion: BatchCandidateCompletionOutcome,
        maximum_page_rows: usize,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_context_additions(
            context,
            requests,
            completion,
            maximum_page_rows,
            cancellation,
            session,
            visitor,
            stage::CONTEXT_REVERSE_CANDIDATES_SQL,
        )
    }

    fn context_paths(
        &self,
        context: crate::analyzer::resolution::SelectedContextPathToken,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<(CandidatePathIdentity, PartialPath)>>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(cache) = &self.candidate_cache else {
            return stage::context_paths(self.selection, context, cancellation);
        };
        if cache.graph_stage_read_batch_size.is_some() {
            return stage::context_paths(self.selection, context, cancellation);
        }
        let key = self.context_read_identity(context);
        if let Some(paths) = cache.context_snapshots.borrow().get(&key) {
            return Ok(Some(paths.clone()));
        }
        let paths = stage::context_paths(self.selection, context, cancellation)?;
        if let Some(paths) = &paths {
            let bytes = context_path_rows_bytes(std::mem::size_of::<ContextReadIdentity>(), paths);
            cache
                .context_snapshots
                .borrow_mut()
                .insert_bounded_weighed(key, paths.clone(), bytes);
        }
        Ok(paths)
    }

    fn hydrate_context_paths(
        &self,
        context: crate::analyzer::resolution::SelectedContextPathToken,
        candidates: &[CandidatePathIdentity],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<(CandidatePathIdentity, PartialPath)>>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(cache) = self.candidate_cache.as_ref() else {
            return Ok(stage::hydrate_context_paths(
                self.selection,
                context,
                candidates,
                cancellation,
            )?
            .map(|(paths, _)| paths));
        };
        let batch_size = cache
            .graph_stage_read_batch_size
            .unwrap_or(MAX_SOURCE_ROWS_PER_BATCH);
        if candidates.is_empty() {
            // Operation reads validate the token even for an empty hydration.
            if cache.graph_stage_read_batch_size.is_none() {
                return Ok(stage::hydrate_context_paths(
                    self.selection,
                    context,
                    candidates,
                    cancellation,
                )?
                .map(|(paths, _)| paths));
            }
            return Ok(Some(Vec::new()));
        }
        let mut hydrated = Vec::new();
        for page in candidates.chunks(batch_size) {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let key = ContextPathReadKey {
                identity: self.context_read_identity(context),
                candidates: page.to_vec(),
            };
            if let Some(cached) = cache.context_paths.borrow().get(&key).cloned() {
                cache.update_graph_stage_reader_stats(|stats| {
                    stats.context_memo_hits += 1;
                });
                hydrated.extend(cached.iter().cloned());
                continue;
            }
            let Some((rows, decoded_rows)) =
                stage::hydrate_context_paths(self.selection, context, page, cancellation)?
            else {
                return Ok(None);
            };
            cache.update_graph_stage_reader_stats(|stats| {
                stats.context_executions += 1;
                stats.context_decoded_rows += decoded_rows;
                stats.context_max_batch = stats.context_max_batch.max(page.len());
            });
            let bytes = context_path_rows_bytes(
                std::mem::size_of::<ContextPathReadKey>().saturating_add(
                    key.candidates
                        .capacity()
                        .saturating_mul(std::mem::size_of::<CandidatePathIdentity>()),
                ),
                &rows,
            );
            cache.context_paths.borrow_mut().insert_bounded_weighed(
                key,
                std::rc::Rc::new(rows.clone()),
                bytes,
            );
            hydrated.extend(rows);
        }
        let mut seen = crate::hash::HashSet::default();
        hydrated.retain(|(identity, _)| seen.insert(*identity));
        Ok(Some(hydrated))
    }
}

impl SelectedResolutionLexicalSource<'_, '_> {
    #[allow(clippy::too_many_arguments)]
    fn visit_context_additions(
        &self,
        context: crate::analyzer::resolution::SelectedContextPathToken,
        requests: &[BatchCandidateRequest],
        completion: BatchCandidateCompletionOutcome,
        maximum_page_rows: usize,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
        sql: &str,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        assert!((1..=MAX_SOURCE_ROWS_PER_BATCH).contains(&maximum_page_rows));
        assert_eq!(requests.len(), completion.branch_completions().len());
        if cancellation.is_cancelled()
            || completion
                .unconditional_completion()
                .contains_reason(ResolutionIncompleteReason::Cancelled)
        {
            return candidate_completion_after_visit(
                requests.len(),
                completion,
                CandidatePageVisit::Cancelled,
                cancellation,
            );
        }
        let visit = stage::visit_context_candidates(
            self.selection,
            context,
            requests,
            sql,
            maximum_page_rows,
            session,
            cancellation,
            visitor,
        )?;
        candidate_completion_after_visit(requests.len(), completion, visit, cancellation)
    }
}

#[cfg(test)]
mod stage_completion_cache_tests {
    use super::*;

    #[cfg(test)]
    #[test]
    fn root_prefix_offsets_preserve_empty_foreign_and_context_boundaries() {
        let mount = SelectedResolutionMountOrdinal::new(7);
        let cancellation = CancellationToken::new();
        for foreign in [SemanticId::local(8, 12), SemanticId::operation_local(12)] {
            let req = super::root_prefix_tests::request(vec![SemanticId::local(7, 1), foreign]);
            let encoded = root_candidate_request(
                crate::analyzer::resolution::test_shared_names(),
                3,
                &req,
                mount,
                &cancellation,
            )
            .unwrap();
            let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
            assert_eq!(value, serde_json::json!([3, "[[1,null,0]]", 0, 0, [1, 11]]));
        }
        let empty = root_candidate_request(
            crate::analyzer::resolution::test_shared_names(),
            0,
            &super::root_prefix_tests::request(vec![]),
            mount,
            &cancellation,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&empty).unwrap(),
            serde_json::json!([0, "[]", 0, 1, []])
        );
        let complete = root_candidate_request(
            crate::analyzer::resolution::test_shared_names(),
            0,
            &super::root_prefix_tests::request(vec![SemanticId::local(7, 1)]),
            mount,
            &cancellation,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&complete).unwrap(),
            serde_json::json!([0, "[[1,null,0]]", 0, 1, [1]])
        );
    }
}

impl SelectedResolutionLexicalSource<'_, '_> {
    fn semantic_language_of(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::Language>> {
        let Some(ordinal) = reference.ordinal() else {
            return Ok(None);
        };
        let language = if (ordinal as usize) < self.selection.persisted_mount_count() {
            self.selected_mount(SelectedResolutionMountOrdinal::new(ordinal))?
                .map(|mount| mount.semantic_language())
        } else {
            // A transient replacement mount has no persisted record.
            let Some(label) = self.read_statement(cancellation, |conn| {
                let label = conn
                    .query_row(
                        "SELECT semantic_language FROM temp.selected_resolution_mounts WHERE mount_ordinal=?1",
                        [ordinal],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?;
                Ok(Some(label))
            })?
            else {
                return Ok(None);
            };
            label
                .map(|label| {
                    crate::analyzer::Language::from_config_label(&label).ok_or_else(|| {
                        StoreError::corrupt(format!("unknown selected language {label:?}"))
                    })
                })
                .transpose()?
        };
        Ok(language)
    }
}

// Parsed rows only: fragment decoding and completion decisions remain per call.
struct CandidatePathRow {
    start_node: i64,
    end_node: i64,
    body: ParsedPathBody,
    activation: Option<u32>,
    origin: crate::analyzer::resolution::CandidatePathOrigin,
}
// The key, the row tuple, the Rc and the hash-table slot, beyond the body.
const CANDIDATE_PATH_ROW_OVERHEAD_BYTES: usize = 160;
// A path key is a position in one blob row's catalog. One OID can own several
// blob rows (lang, parse_variant) whose path rows differ, so the key names the
// blob row as well; the OID still guards a blob id reused across selections.
#[derive(Default)]
pub(crate) struct CandidatePathReadMemo {
    rows: ExactReadMemo<(i64, git2::Oid, i64), std::rc::Rc<CandidatePathRow>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) observed: Option<Vec<Vec<(CandidatePathIdentity, PartialPath)>>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) statements: usize,
}
impl CandidatePathReadMemo {
    pub(crate) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(crate) fn weighed_bytes(&self) -> usize {
        self.rows.weighed_bytes()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn is_empty_for_test(&self) -> bool {
        self.rows.is_empty()
    }

    /// Statements run, fills, refused admissions and admitted bytes.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn counts_for_test(&self) -> (usize, usize, usize, usize) {
        let (fills, refusals) = self.rows.bounded_counts();
        (self.statements, fills, refusals, self.rows.weighed_bytes())
    }
}

#[cfg(test)]
mod reverse_memo_bounds_tests {
    use super::*;

    fn sample_offered_row(label: &str) -> OfferedCandidateRow {
        let endpoint_json = format!(r#"[["{label}","extra"],null,[],null]"#);
        OfferedCandidateRow {
            identity: CandidatePathIdentity::new(
                BindingFragmentId::at_ordinal(1),
                PartialPathId::local(1, 1),
            ),
            node: 7,
            end_node: 7,
            endpoint: parse_endpoint_cells(&endpoint_json).unwrap(),
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14266: unbounded reverse_rows and boundary_candidate_read_memo grew to 466 MiB across long-lived selected operations"
    )]
    fn reverse_and_boundary_memos_charge_weighed_bytes_and_trigger_dormant_bounds() {
        let cache = UnconditionalCandidateCache::for_operation();
        let big_label = "x".repeat(4096);
        let rows = std::rc::Rc::new(vec![
            (0..256)
                .map(|_| sample_offered_row(&big_label))
                .collect::<Vec<_>>(),
        ]);
        let key = ReverseCandidateReadKey {
            direct_write_epoch: 0,
            scope: [1; 32],
            fragment: BindingFragmentId::at_ordinal(1),
            blob_id: 42,
            request_count: 1,
            arrays: vec![vec!["root".to_string()]],
        };
        let single_bytes = offered_candidate_rows_bytes(
            std::mem::size_of::<ReverseCandidateReadKey>(),
            &key.arrays,
            &rows,
        );
        assert!(
            single_bytes > 1024 * 1024,
            "nested ParsedEndpointCells heap bytes must be weighed (got {single_bytes})"
        );
        // Only 3 entries (< 512 entry cap) must still cross a 2 MiB dormant byte threshold
        // and refuse admission past the 16 MiB ExactReadMemo byte cap.
        let mut admitted = 0_usize;
        let mut refused = 0_usize;
        for blob_id in 0..32_i64 {
            let entry_key = ReverseCandidateReadKey {
                blob_id,
                ..key.clone()
            };
            if cache.reverse_rows.borrow_mut().insert_bounded_weighed(
                entry_key,
                std::rc::Rc::clone(&rows),
                single_bytes,
            ) {
                admitted += 1;
            } else {
                refused += 1;
            }
            if blob_id == 2 {
                assert!(
                    cache.exceeds_bounds(512, 2 * 1024 * 1024),
                    "exceeds_bounds must detect weighed reverse_rows bytes even with 3 entries"
                );
            }
        }
        assert!(
            admitted > 0 && refused > 0,
            "admitted={admitted} refused={refused}"
        );
        assert!(
            cache.reverse_rows.borrow().weighed_bytes() <= 16 * 1024 * 1024,
            "reverse_rows must stay within ExactReadMemo byte cap"
        );

        let mut branches = BoundaryCandidateBranches::default();
        let reason = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::local(1, 1));
        branches.unkeyed = vec![(0, reason); 4096];
        branches
            .by_shared_lookup
            .insert(SharedNameId::interned(1), vec![(1, reason); 4096]);
        let branches = std::rc::Rc::new(branches);
        let bkey = BoundaryCandidateReadKey {
            direct_write_epoch: 0,
            covers: 1,
            mount_set: [2; 32],
            lookup_set: Some(vec![0, 1]),
            visit_mounts: None,
        };
        let bbytes = boundary_candidate_branches_bytes(&bkey, &branches);
        assert!(
            bbytes > 128 * 1024,
            "BoundaryCandidateBranches heap bytes must be weighed (got {bbytes})"
        );
        let mut bmemo: ExactReadMemo<
            BoundaryCandidateReadKey,
            std::rc::Rc<BoundaryCandidateBranches>,
        > = ExactReadMemo::default();
        let mut badmitted = 0_usize;
        let mut brefused = 0_usize;
        for epoch in 0..256_u64 {
            let entry_key = BoundaryCandidateReadKey {
                direct_write_epoch: epoch,
                ..bkey.clone()
            };
            if bmemo.insert_bounded_weighed(entry_key, std::rc::Rc::clone(&branches), bbytes) {
                badmitted += 1;
            } else {
                brefused += 1;
            }
        }
        assert!(
            badmitted > 0 && brefused > 0,
            "boundary_candidate_read_memo must stop admitting past its byte cap (admitted={badmitted} refused={brefused})"
        );
        assert!(bmemo.weighed_bytes() <= 16 * 1024 * 1024);

        let endpoint = EndpointSignature::new(
            BindingNodeId::local(1, 1),
            StackPattern::closed(Vec::<SemanticId>::new()),
            StackPattern::closed(Vec::<BindingNodeId>::new()),
        );
        let small_path = PartialPath::new(
            endpoint.clone(),
            endpoint.clone(),
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        let large_witness = vec![WitnessStep::Node(BindingNodeId::local(1, 2)); 1024];
        let large_path = PartialPath::new(
            endpoint.clone(),
            endpoint,
            Vec::new(),
            large_witness,
            ResolutionCompletion::Complete,
        );
        let cid = CandidatePathIdentity::new(
            BindingFragmentId::at_ordinal(1),
            PartialPathId::local(1, 1),
        );
        let small_bytes = context_path_rows_bytes(0, &[(cid, small_path)]);
        let large_bytes = context_path_rows_bytes(0, &[(cid, large_path)]);
        assert!(
            large_bytes >= small_bytes + 1024 * std::mem::size_of::<WitnessStep>(),
            "context_path_rows_bytes must count owned PartialPath heap allocations (small={small_bytes} large={large_bytes})"
        );
    }
}

#[cfg(test)]
mod occurrence_arena_synthetic_reference_tests {
    use super::ORDINARY_SYNTHETIC_REFERENCE_SITES_SQL;
    use crate::analyzer::store::AnalyzerStore;
    use crate::analyzer::store::source_facts::{
        SOURCE_OCCURRENCE_ARENA_SPANS_JSON_SQL, load_occurrence_arena_byte_spans,
        lookup_occurrence_byte_span,
    };
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use rusqlite::params;

    #[test]
    fn ordinary_synthetic_reference_sites_seek_and_match_legacy_arena_join() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys = OFF;")
            .expect("disable fk for focused fixture");

        // Blob 1: 3 sites (2 synthetic role=0 site_kind IS NULL, 1 non-synthetic).
        conn.execute(
            "INSERT INTO source_occurrence_arenas(blob_id, spans) VALUES(1, jsonb(?1))",
            ["[[10,20,1,1,0],[30,45,2,2,0],[50,60,3,3,0]]"],
        )
        .unwrap();
        for (site, site_kind, occ, owner) in [
            (100i64, None::<i64>, 2i64, Some(7i64)),
            (101, None, 0, None),
            (102, Some(1), 1, None),
        ] {
            let (sb, eb, unq) = if site_kind.is_some() {
                (Some(0i64), Some(1i64), Some(0i64))
            } else {
                (None, None, None)
            };
            conn.execute(
                "INSERT INTO resolution_sites(blob_id, site, role, namespace, site_kind, start_byte, end_byte, unqualified, owner)
                 VALUES(1, ?1, 0, 1, ?2, ?3, ?4, ?5, ?6)",
                params![site, site_kind, sb, eb, unq, owner],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_rust_reference_contexts(blob_id, semantic_key, source_site, source_occurrence, module_context, module_declaration, cfg_condition)
                 VALUES(1, ?1, ?1, ?2, 0, NULL, jsonb('[]'))",
                params![site, occ],
            )
            .unwrap();
        }
        // Blob 2: multi-blob isolation decoy.
        conn.execute(
            "INSERT INTO source_occurrence_arenas(blob_id, spans) VALUES(2, jsonb(?1))",
            ["[[900,999,9,9,0]]"],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_sites(blob_id, site, role, namespace, site_kind, start_byte, end_byte, unqualified, owner)
             VALUES(2, 100, 0, 1, NULL, NULL, NULL, NULL, NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_rust_reference_contexts(blob_id, semantic_key, source_site, source_occurrence, module_context, module_declaration, cfg_condition)
             VALUES(2, 100, 100, 0, 0, NULL, jsonb('[]'))",
            [],
        )
        .unwrap();
        // Blob 3: missing source_occurrence_arenas row (inner join returns empty).
        conn.execute(
            "INSERT INTO resolution_sites(blob_id, site, role, namespace, site_kind, start_byte, end_byte, unqualified, owner)
             VALUES(3, 100, 0, 1, NULL, NULL, NULL, NULL, NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_rust_reference_contexts(blob_id, semantic_key, source_site, source_occurrence, module_context, module_declaration, cfg_condition)
             VALUES(3, 100, 100, 0, 0, NULL, jsonb('[]'))",
            [],
        )
        .unwrap();
        // Blob 4: out-of-range source_occurrence (must fail cleanly).
        conn.execute(
            "INSERT INTO source_occurrence_arenas(blob_id, spans) VALUES(4, jsonb('[[1,2,1,1,0]]'))",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_sites(blob_id, site, role, namespace, site_kind, start_byte, end_byte, unqualified, owner)
             VALUES(4, 100, 0, 1, NULL, NULL, NULL, NULL, NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_rust_reference_contexts(blob_id, semantic_key, source_site, source_occurrence, module_context, module_declaration, cfg_condition)
             VALUES(4, 100, 100, 5, 0, NULL, jsonb('[]'))",
            [],
        )
        .unwrap();

        let query_new = |blob_id: i64, sites_json: &str| {
            let mut stmt = conn
                .prepare_cached(ORDINARY_SYNTHETIC_REFERENCE_SITES_SQL)
                .unwrap();
            let raw = stmt
                .query_map(params![blob_id, sites_json], |row| {
                    Ok((
                        row.get::<_, u32>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            if raw.is_empty() {
                return Ok(Vec::new());
            }
            let Some(spans) = load_occurrence_arena_byte_spans(&conn, blob_id)? else {
                return Ok(Vec::new());
            };
            raw.into_iter()
                .map(|(site, ns, occ, owner)| {
                    let (start, end) = lookup_occurrence_byte_span(&spans, occ, "synthetic")?;
                    Ok((site, ns, start, end, owner))
                })
                .collect::<crate::analyzer::store::Result<Vec<_>>>()
        };

        let legacy_sql = "SELECT s.site, s.namespace, json_extract(a.spans,'$['||c.source_occurrence||'][0]'), json_extract(a.spans,'$['||c.source_occurrence||'][1]'), s.owner \
                          FROM resolution_sites s JOIN resolution_rust_reference_contexts c ON c.blob_id=s.blob_id AND c.semantic_key=s.site \
                          JOIN source_occurrence_arenas a ON a.blob_id=s.blob_id \
                          WHERE s.blob_id=?1 AND s.site IN (SELECT value FROM json_each(?2)) AND s.role=0 AND s.site_kind IS NULL";
        let legacy: Vec<(u32, i64, usize, usize, Option<i64>)> = conn
            .prepare(legacy_sql)
            .unwrap()
            .query_map(params![1i64, "[100,101,102]"], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(query_new(1, "[100,101,102]").unwrap(), legacy);
        assert_eq!(query_new(1, "[]").unwrap(), Vec::new());
        assert_eq!(
            query_new(2, "[100]").unwrap(),
            vec![(100, 1, 900, 999, None)]
        );
        assert_eq!(query_new(3, "[100]").unwrap(), Vec::new());
        assert!(query_new(4, "[100]").is_err());

        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let sites_plan: Vec<String> = conn
                .prepare(&format!(
                    "EXPLAIN QUERY PLAN {ORDINARY_SYNTHETIC_REFERENCE_SITES_SQL}"
                ))
                .unwrap()
                .query_map(params![1i64, "[100,101]"], |row| row.get(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                sites_plan
                    .iter()
                    .any(|step| step.contains("SEARCH s USING PRIMARY KEY")),
                "{state:?}: {sites_plan:#?}"
            );
            assert!(
                sites_plan
                    .iter()
                    .any(|step| step.contains("SEARCH c USING PRIMARY KEY")),
                "{state:?}: {sites_plan:#?}"
            );
            assert!(
                sites_plan.iter().all(|step| {
                    !step.contains("AUTOMATIC")
                        && !step.contains("source_occurrence_arenas")
                        && !step.contains("SCAN s")
                        && !step.contains("SCAN c")
                }),
                "{state:?}: {sites_plan:#?}"
            );

            let arena_plan: Vec<String> = conn
                .prepare(&format!(
                    "EXPLAIN QUERY PLAN {SOURCE_OCCURRENCE_ARENA_SPANS_JSON_SQL}"
                ))
                .unwrap()
                .query_map([1i64], |row| row.get(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                arena_plan.iter().any(|step| step.contains(
                    "SEARCH source_occurrence_arenas USING INTEGER PRIMARY KEY (rowid=?)"
                )),
                "{state:?}: {arena_plan:#?}"
            );
            assert!(
                arena_plan
                    .iter()
                    .all(|step| !step.contains("SCAN") && !step.contains("json_each")),
                "{state:?}: {arena_plan:#?}"
            );
        }
    }
}

#[cfg(test)]
mod convention_reference_point_lookup_tests {
    use super::*;
    use crate::analyzer::store::resolution_selection::{
        SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
    };
    use brokk_bifrost_core::analyzer::Language;
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    use rusqlite::params;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20950: ReferenceEvidence point-read share replayed a stale NULL resolution_identities.spelling after an in-place recipe fill"
    )]
    fn reference_evidence_observes_prefix_recipe_fill() {
        use super::super::resolution_operation::{
            PointRead, PointReadKey, PointReadRows, PointReadShare,
        };
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Default)]
        struct Share {
            entries: Mutex<HashMap<PointReadKey, PointReadRows>>,
            hits: AtomicUsize,
        }

        impl PointReadShare for Share {
            fn rows(
                &self,
                key: PointReadKey,
                read: &mut dyn FnMut() -> StoreResult<Option<PointReadRows>>,
            ) -> StoreResult<Option<PointReadRows>> {
                assert!(matches!(key.read, PointRead::ReferenceEvidence { .. }));
                let mut entries = self.entries.lock().unwrap();
                if let Some(rows) = entries.get(&key) {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(Some(rows.clone()));
                }
                let rows = read()?.expect("fixture publishes evidence");
                entries.insert(key, rows.clone());
                Ok(Some(rows))
            }
        }

        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        let cancellation = CancellationToken::new();
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("go", Language::Go)],
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture unavailable");
        };
        let share = Share::default();
        let source = || {
            SelectedResolutionLexicalSource::new_on_demand(&selection)
                .with_point_reads(Some(&share))
        };
        let first = source();
        // The root at site 1 names qualifier 2, whose path reaches scope 3
        // with a digest-only shared lookup identity.
        {
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute_batch(
                "INSERT INTO resolution_identities(id,identity_digest) VALUES(42,zeroblob(32));
                 INSERT INTO resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,
                    unqualified,go_spelling_namespace,go_package_qualifier)
                 VALUES(1,1,0,1,11,4,5,0,NULL,0),(1,2,0,6,11,0,3,1,6,1);
                 INSERT INTO resolution_semantic_sites VALUES(1,2,'package','reference',2);
                 INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,kind)
                 VALUES(1,3,zeroblob(32),1);
                 INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,
                    end_lead_identity,end_lead_scoped,root_terminal,body,end_fixed_key,end_open_tail)
                 VALUES(1,1,1,0,-1,NULL,0,42,jsonb('[0,0,0,0,[1,2],null]'),'[1,2]',0),
                       (1,2,2,0,3,42,0,NULL,jsonb('[]'),NULL,NULL);",
            )
            .unwrap();
        }
        let read = |lexical: &SelectedResolutionLexicalSource<'_, '_>| {
            lexical
                .reference_local_path_evidence(SemanticId::local(0, 1), &cancellation)
                .unwrap()
                .unwrap()
        };
        assert!(read(&first).prefix_scope_spellings().is_empty());
        assert_eq!(share.entries.lock().unwrap().len(), 1);
        assert_eq!(first.reference_local_path_read_memo.borrow().len(), 1);
        {
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute(
                "UPDATE resolution_identities SET semantic_language=1,namespace=6,spelling='pkg'
                 WHERE id=42 AND semantic_language IS NULL",
                [],
            )
            .unwrap();
        }
        let second = source();
        assert!(second.reference_local_path_read_memo.borrow().is_empty());
        let replayed = read(&second);
        assert_eq!(share.hits.load(Ordering::Relaxed), 1);
        let expected = [(3, "pkg".to_owned())];
        assert_eq!(replayed.prefix_scope_spellings(), &expected);
        assert_eq!(read(&first).prefix_scope_spellings(), &expected);
        assert_eq!(share.hits.load(Ordering::Relaxed), 1);
    }

    /// Hand-built tract and staged rows of kind 31 (convention_reference):
    /// a convention-only range answers Missing and a range shared with a
    /// value reference answers only the value site, on both paths.
    #[test]
    fn convention_sites_are_never_returned_by_point_lookup_on_either_path() {
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        let cancellation = CancellationToken::new();
        let selected = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("go", Language::Go)],
                &[],
                &cancellation,
            )
            .unwrap();
        let selection = match selected {
            SelectedResolutionMountInventoryOutcome::Ready(selection) => selection,
            SelectedResolutionMountInventoryOutcome::Unavailable(reason) => {
                panic!("fixture unavailable: {reason:?}")
            }
            SelectedResolutionMountInventoryOutcome::Stale(reason) => {
                panic!("fixture stale: {reason:?}")
            }
            SelectedResolutionMountInventoryOutcome::Cancelled => panic!("fixture cancelled"),
        };
        let lexical = SelectedResolutionLexicalSource::new_on_demand(&selection);

        // Authority (tract) rows: convention-only at 100..104, value and
        // convention sharing 200..204. Namespace codes: Value=1, Callable=2.
        // Site-kind codes: value_reference=11, convention_reference=31.
        {
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            let blob_id: i64 = conn
                .query_row(
                    "SELECT id FROM blobs WHERE blob_oid=?1 AND lang='go' AND parse_variant=x''",
                    params!["0000000000000000000000000000000000000001"],
                    |row| row.get(0),
                )
                .expect("fixture blob");
            for (site, namespace, site_kind, start, end) in [
                (7001_i64, 2_i64, 31_i64, 100_i64, 104_i64),
                (7002, 1, 11, 200, 204),
                (7003, 2, 31, 200, 204),
            ] {
                conn.execute(
                    "INSERT INTO resolution_sites(blob_id, site, role, namespace, site_kind, start_byte, end_byte, unqualified, owner)
                     VALUES(?1, ?2, 0, ?3, ?4, ?5, ?6, 0, NULL)",
                    params![blob_id, site, namespace, site_kind, start, end],
                )
                .expect("insert authority site row");
            }
        }

        // Staged rows: convention-only at 300..304, value and convention
        // sharing 400..404, both published with real ranges.
        selection
            .with_owned_temp_write(|conn| {
                conn.execute_batch(crate::analyzer::store::resolution_stage::schema_sql())?;
                conn.execute(
                    "INSERT OR IGNORE INTO temp.selected_resolution_scope_mounts(mount_ordinal) VALUES(0)",
                    [],
                )?;
                conn.execute(
                    "INSERT INTO temp.selected_resolution_stage_producers(host_ordinal, bridge_identity, content_digest) VALUES(0, ?1, ?2)",
                    params![[7_u8; 32].as_slice(), [7_u8; 32].as_slice()],
                )?;
                let producer = conn.last_insert_rowid();
                for (sequence, semantic_key, namespace, site_kind, start, end) in [
                    (0_i64, 8001_i64, 2_i64, 31_i64, 300_i64, 304_i64),
                    (1, 8002, 1, 11, 400, 404),
                    (2, 8003, 2, 31, 400, 404),
                ] {
                    conn.execute(
                        "INSERT INTO temp.selected_resolution_stage_semantics(host_ordinal, producer_id, sequence, semantic_key, semantic_shared, node, source_site, role, namespace, site_kind, start_byte, end_byte, unqualified, owner_kind, owner_key, owner_shared)
                         VALUES(0, ?1, ?2, ?3, NULL, ?3, ?3, 0, ?4, ?5, ?6, ?7, 0, 0, NULL, NULL)",
                        params![producer, sequence, semantic_key, namespace, site_kind, start, end],
                    )?;
                }
                Ok(())
            })
            .expect("stage convention rows");

        let lookup = |start: usize, end: usize| {
            let locator =
                SelectedSemanticLocator::for_reference_range("go", "fixture.go", start, end);
            lexical
                .lookup_semantic_sites(&locator, &cancellation, &ResolutionSession::unbounded())
                .expect("point lookup")
        };

        // Authority path.
        assert!(
            matches!(lookup(100, 104), SelectedSemanticLookupOutcome::Missing),
            "authority convention-only range must answer Missing"
        );
        match lookup(200, 204) {
            SelectedSemanticLookupOutcome::Found(sites) => {
                assert_eq!(
                    sites.len(),
                    1,
                    "authority shared range keeps only the value site"
                );
                assert_eq!(sites[0].namespace(), ResolutionNamespace::Value);
                assert_eq!(sites[0].semantic(), SemanticId::local(0, 7002));
            }
            other => panic!("authority shared range must find the value site: {other:?}"),
        }

        // Staged path.
        assert!(
            matches!(lookup(300, 304), SelectedSemanticLookupOutcome::Missing),
            "staged convention-only range must answer Missing"
        );
        match lookup(400, 404) {
            SelectedSemanticLookupOutcome::Found(sites) => {
                assert_eq!(
                    sites.len(),
                    1,
                    "staged shared range keeps only the value site"
                );
                assert_eq!(sites[0].namespace(), ResolutionNamespace::Value);
            }
            other => panic!("staged shared range must find the value site: {other:?}"),
        }

        // Namespace-restricted lookup: the convention rows are the only
        // Callable-namespace sites at the shared ranges, so a Callable
        // locator there must answer Missing on both paths — the filter
        // runs before namespace selection, never returning the convention
        // site as the callable answer.
        for (start, end) in [(200, 204), (400, 404)] {
            let locator = SelectedSemanticLocator::for_reference_range_in_namespace(
                "go",
                "fixture.go",
                start,
                end,
                ResolutionNamespace::Callable,
            );
            let outcome = lexical
                .lookup_semantic_sites(&locator, &cancellation, &ResolutionSession::unbounded())
                .expect("namespace-restricted point lookup");
            assert!(
                matches!(outcome, SelectedSemanticLookupOutcome::Missing),
                "callable locator at shared range {start}..{end} must answer Missing: {outcome:?}"
            );
        }
    }
}

#[cfg(test)]
mod convention_receiver_corruption_tests {
    use super::super::resolution_prepare::resolution_rows::{namespace_code, receiver_origin_code};
    use super::*;

    #[test]
    fn sqlite_row_with_convention_super_origin_is_corrupt() {
        let conn = Connection::open_in_memory().unwrap();
        let site = conn
            .query_row(
                "SELECT 1, 0, ?1, ?2, 0, 1, 0, NULL, ?3, NULL, NULL, 0, NULL",
                params![
                    namespace_code(ResolutionNamespace::Callable),
                    crate::analyzer::resolution::vocabulary_codes::site_kind_code(
                        ResolutionSiteKind::ConventionReference
                    ),
                    receiver_origin_code(ResolutionCallableReceiverOrigin::Super),
                ],
                RawSiteRow::from_site_row,
            )
            .unwrap();
        let error = site
            .metadata(SelectedResolutionMountOrdinal::new(0))
            .unwrap_err();
        assert!(error.is_corrupt(), "{error:?}");
        let error = reference_site_metadata(
            Some(1),
            Some("callable".into()),
            Some("convention_reference".into()),
            Some(0),
            Some(1),
            Some(0),
            0,
            None,
            Some("super".into()),
        )
        .unwrap_err();
        assert!(error.is_corrupt(), "{error:?}");
    }
}
